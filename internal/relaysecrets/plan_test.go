package relaysecrets

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const (
	testName     = "kestrelynx-relay"
	testRenew    = 30 * 24 * time.Hour
	testPeriod   = 825 * 24 * time.Hour
	testCAPeriod = 3650 * 24 * time.Hour
)

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func mustCA(t *testing.T, now time.Time) *CA {
	t.Helper()
	ca, err := newCA(now, testCAPeriod)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func tlsSecret(t *testing.T, ca *CA, now time.Time) Secret {
	t.Helper()
	crt, key, err := issue(ca, testName, now, testPeriod)
	if err != nil {
		t.Fatal(err)
	}
	return Secret{Exists: true, Type: "kubernetes.io/tls", Data: map[string][]byte{KeyCert: crt, KeyPrivate: key}}
}

// goodState is every Secret as a run at testNow leaves it.
func goodState(t *testing.T) (State, *CA) {
	t.Helper()
	ca := mustCA(t, testNow)
	tok, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	return State{
		CA:     Secret{Exists: true, Type: "Opaque", Data: map[string][]byte{KeyCA: ca.CertPEM, KeyCAPrivate: ca.KeyPEM}},
		TLS:    tlsSecret(t, ca, testNow),
		Token:  Secret{Exists: true, Type: "Opaque", Data: map[string][]byte{KeyToken: []byte(tok)}},
		Client: Secret{Exists: true, Type: "Opaque", Data: map[string][]byte{KeyCA: ca.CertPEM, KeyToken: []byte(tok)}},
	}, ca
}

func cloneSecret(s Secret) Secret {
	d := map[string][]byte{}
	for k, v := range s.Data {
		d[k] = v
	}
	s.Data = d
	return s
}

func cloneState(s State) State {
	s.CA, s.TLS, s.Token, s.Client = cloneSecret(s.CA), cloneSecret(s.TLS), cloneSecret(s.Token), cloneSecret(s.Client)
	return s
}

// planOf plans the way Run does: the kept CA is used unless it is unusable.
func planOf(t *testing.T, s State, now time.Time) (Plan, *CA) {
	t.Helper()
	ca, reason := LoadCA(s.CA, now, testRenew)
	isNew := ca == nil
	if isNew {
		ca = mustCA(t, now)
	}
	return MakePlan(s, now, testName, testRenew, ca.Cert, isNew, reason), ca
}

func TestLoadCA(t *testing.T) {
	s, _ := goodState(t)
	other := mustCA(t, testNow)
	srv, _ := goodState(t)
	cases := []struct {
		name   string
		mutate func(*Secret)
		now    time.Time
		want   string
	}{
		{"good", func(*Secret) {}, testNow, ""},
		{"missing", func(c *Secret) { *c = Secret{} }, testNow, "missing"},
		{"no key", func(c *Secret) { delete(c.Data, KeyCAPrivate) }, testNow, "no certificate or no key"},
		{"no certificate", func(c *Secret) { c.Data[KeyCA] = nil }, testNow, "no certificate or no key"},
		{"unreadable certificate", func(c *Secret) { c.Data[KeyCA] = []byte("junk") }, testNow, "cannot be read"},
		{"unreadable key", func(c *Secret) { c.Data[KeyCAPrivate] = []byte("junk") }, testNow, "key cannot be read"},
		{"key of another CA", func(c *Secret) { c.Data[KeyCAPrivate] = other.KeyPEM }, testNow, "does not belong"},
		{"not a CA", func(c *Secret) { c.Data[KeyCA] = srv.TLS.Data[KeyCert] }, testNow, "not a CA"},
		{"expires within the margin", func(*Secret) {}, testNow.Add(testCAPeriod - testRenew + time.Hour), "expires within"},
		{"just outside the margin", func(*Secret) {}, testNow.Add(testCAPeriod - testRenew - time.Hour), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sec := cloneSecret(s.CA)
			c.mutate(&sec)
			ca, reason := LoadCA(sec, c.now, testRenew)
			if c.want == "" {
				if ca == nil || reason != "" {
					t.Fatalf("not usable: %q", reason)
				}
				return
			}
			if ca != nil || !strings.Contains(reason, c.want) {
				t.Fatalf("ca = %v, reason = %q, want %q", ca != nil, reason, c.want)
			}
		})
	}
}

func TestMakePlan(t *testing.T) {
	type want struct {
		ca, token, client, tls bool
		newToken               bool
		bundle                 int // number of certificates in the Pod's bundle after the plan; 0 = not checked
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, s *State, ca *CA)
		now    time.Time
		want   want
		reason string
	}{
		{"everything fits", func(*testing.T, *State, *CA) {}, testNow, want{bundle: 1}, ""},
		{"certificate near its end: only the certificate", func(*testing.T, *State, *CA) {},
			testNow.Add(testPeriod - testRenew + time.Hour), want{tls: true, bundle: 1}, "expires within"},
		{"certificate missing", func(_ *testing.T, s *State, _ *CA) { s.TLS = Secret{} }, testNow, want{tls: true, bundle: 1}, "certificate Secret is missing"},
		{"certificate empty", func(_ *testing.T, s *State, _ *CA) { s.TLS.Data[KeyCert] = nil }, testNow, want{tls: true, bundle: 1}, "no certificate or no key"},
		{"certificate unreadable", func(_ *testing.T, s *State, _ *CA) { s.TLS.Data[KeyCert] = []byte("junk") }, testNow, want{tls: true, bundle: 1}, "cannot be read"},
		{"key of another certificate", func(t *testing.T, s *State, ca *CA) {
			s.TLS.Data[KeyPrivate] = tlsSecret(t, ca, testNow).Data[KeyPrivate]
		}, testNow, want{tls: true, bundle: 1}, "do not belong together"},
		{"another server name", func(t *testing.T, s *State, ca *CA) {
			crt, key, err := issue(ca, "other-name", testNow, testPeriod)
			if err != nil {
				t.Fatal(err)
			}
			s.TLS.Data[KeyCert], s.TLS.Data[KeyPrivate] = crt, key
		}, testNow, want{tls: true, bundle: 1}, "not made for"},
		{"signed by a CA the Pod does not trust", func(t *testing.T, s *State, _ *CA) { s.TLS = tlsSecret(t, mustCA(t, testNow), testNow) },
			testNow, want{tls: true, bundle: 1}, "not signed by a CA the client trusts"},
		{"signed by an earlier CA the Pod's bundle still holds: left alone", func(t *testing.T, s *State, ca *CA) {
			old := mustCA(t, testNow)
			s.TLS = tlsSecret(t, old, testNow)
			s.Client.Data[KeyCA] = append(append([]byte(nil), ca.CertPEM...), old.CertPEM...)
		}, testNow, want{bundle: 2}, ""},
		{"the earlier CA is dropped once the certificate no longer needs it", func(t *testing.T, s *State, ca *CA) {
			s.Client.Data[KeyCA] = append(append([]byte(nil), ca.CertPEM...), mustCA(t, testNow).CertPEM...)
		}, testNow.Add(2 * time.Hour), want{client: true, bundle: 1}, "CA bundle"},
		{"the earlier CA stays for an hour after the certificate was made", func(t *testing.T, s *State, ca *CA) {
			s.Client.Data[KeyCA] = append(append([]byte(nil), ca.CertPEM...), mustCA(t, testNow).CertPEM...)
		}, testNow.Add(30 * time.Minute), want{bundle: 2}, ""},
		{"the Pod's bundle lacks the kept CA: the bundle is written, the certificate stays", func(t *testing.T, s *State, _ *CA) {
			s.Client.Data[KeyCA] = mustCA(t, testNow).CertPEM
		}, testNow.Add(2 * time.Hour), want{client: true, bundle: 1}, "CA bundle"},
		{"token too short on both sides", func(_ *testing.T, s *State, _ *CA) {
			s.Token.Data[KeyToken], s.Client.Data[KeyToken] = []byte("short"), []byte("short")
		}, testNow, want{token: true, client: true, newToken: true, bundle: 1}, "too short"},
		{"tokens differ", func(_ *testing.T, s *State, _ *CA) {
			s.Client.Data[KeyToken] = []byte(strings.Repeat("a", 64))
		}, testNow, want{token: true, client: true, newToken: true, bundle: 1}, "differ"},
		{"token Secret missing", func(_ *testing.T, s *State, _ *CA) { s.Token = Secret{} }, testNow, want{token: true, client: true, newToken: true, bundle: 1}, "token Secret is missing"},
		{"client Secret missing", func(_ *testing.T, s *State, _ *CA) { s.Client = Secret{} }, testNow, want{token: true, client: true, newToken: true, bundle: 1}, "client Secret is missing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, ca := goodState(t)
			s = cloneState(s)
			c.mutate(t, &s, ca)
			p, _ := planOf(t, s, c.now)
			got := want{p.WriteCA, p.WriteToken, p.WriteClient, p.WriteTLS, p.NewToken, len(p.Bundle)}
			w := c.want
			if w.bundle == 0 {
				got.bundle = 0
			}
			if got != w {
				t.Fatalf("plan = %+v, want %+v (reasons %v)", got, w, p.Reasons)
			}
			if c.reason == "" && len(p.Reasons) != 0 {
				t.Fatalf("reasons = %v, want none", p.Reasons)
			}
			if c.reason != "" && !strings.Contains(strings.Join(p.Reasons, "; "), c.reason) {
				t.Fatalf("reasons = %v, want one with %q", p.Reasons, c.reason)
			}
			if !p.NewToken && !bytes.Equal(p.Token, s.Client.Data[KeyToken]) {
				t.Error("the token changed without a reason")
			}
		})
	}
}

// A CA made in this run does not make the relay's certificate be made again
// while the present one is good and the Pod's bundle, with the old CA in it,
// verifies it.
func TestMakePlanNewCAPutsTheCertificateOff(t *testing.T) {
	s, old := goodState(t)
	s.CA = Secret{} // legacy environment or a lost CA Secret
	p, ca := planOf(t, s, testNow)
	if !p.WriteCA || !p.WriteClient || p.WriteTLS || p.WriteToken {
		t.Fatalf("plan = %+v", p)
	}
	if len(p.Bundle) != 2 || !bytes.Equal(p.Bundle[0].Raw, ca.Cert.Raw) || !bytes.Equal(p.Bundle[1].Raw, old.Cert.Raw) {
		t.Fatalf("bundle is not [new CA, old CA]: %d certificates", len(p.Bundle))
	}

	// The same CA is replaced because it ends soon, and the certificate is
	// good for longer than the CA is: the certificate is left for the next run.
	ca2 := mustCA(t, testNow)
	signer := mustCA(t, testNow)
	s2, _ := goodState(t)
	s2.TLS = tlsSecret(t, signer, testNow)
	s2.Client.Data[KeyCA] = append(append([]byte(nil), ca2.CertPEM...), signer.CertPEM...)
	p2 := MakePlan(s2, testNow, testName, testRenew, ca2.Cert, true, "the CA expires within 720h0m0s")
	if !p2.WriteCA || p2.WriteTLS {
		t.Fatalf("plan = %+v, want the CA written and the certificate left", p2)
	}
}

// handshake serves certPEM/keyPEM and connects with a client that trusts
// bundlePEM and expects testName.
func handshake(t *testing.T, crt, key, bundle []byte, at time.Time) error {
	t.Helper()
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatalf("the relay cannot load the pair: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		t.Fatal("the bundle holds no certificate")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: testName, Time: func() time.Time { return at }, MinVersion: tls.VersionTLS13}}}
	resp, err := hc.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
	}
	return err
}
