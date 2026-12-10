package relaysecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAPI is an API server that keeps Secrets in memory.
type fakeAPI struct {
	mu       sync.Mutex
	secrets  map[string]*secretObject // "ns/name"
	rv       int
	requests []string // "METHOD ns/name"
	// conflictOnce makes the next write answer 409 and does nothing else.
	conflictOnce bool
	// authSeen is the Authorization header of the last request.
	authSeen string
	// clock is the time of the last run.
	clock time.Time
}

func newFake() *fakeAPI { return &fakeAPI{secrets: map[string]*secretObject{}} }

func (f *fakeAPI) status(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": msg})
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authSeen = r.Header.Get("Authorization")
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // api v1 namespaces ns secrets [name]
	if len(parts) < 5 || parts[0] != "api" || parts[2] != "namespaces" || parts[4] != "secrets" {
		f.status(w, 404, "no such path")
		return
	}
	ns := parts[3]
	name := ""
	if len(parts) > 5 {
		name = parts[5]
	}
	var obj secretObject
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
			f.status(w, 400, "bad body")
			return
		}
		if r.Method == http.MethodPost {
			name = obj.Metadata.Name
		}
	}
	key := ns + "/" + name
	f.requests = append(f.requests, r.Method+" "+key)
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		s, ok := f.secrets[key]
		if !ok {
			f.status(w, 404, "not found")
			return
		}
		json.NewEncoder(w).Encode(s)
	case http.MethodPost, http.MethodPut:
		if f.conflictOnce {
			f.conflictOnce = false
			f.status(w, 409, "conflict")
			return
		}
		cur, ok := f.secrets[key]
		if r.Method == http.MethodPost && ok {
			f.status(w, 409, "already exists")
			return
		}
		if r.Method == http.MethodPut {
			if !ok {
				f.status(w, 404, "not found")
				return
			}
			if obj.Metadata.ResourceVersion != cur.Metadata.ResourceVersion {
				f.status(w, 409, "stale")
				return
			}
			if obj.Type != cur.Type {
				f.status(w, 422, "type is immutable")
				return
			}
		}
		f.rv++
		obj.Metadata.ResourceVersion = strconv.Itoa(f.rv)
		f.secrets[key] = &obj
		json.NewEncoder(w).Encode(&obj)
	default:
		f.status(w, 405, "method")
	}
}

func (f *fakeAPI) writes() int {
	n := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, "POST ") || strings.HasPrefix(r, "PUT ") {
			n++
		}
	}
	return n
}

func setup(t *testing.T) (*fakeAPI, Options, *bytes.Buffer) {
	t.Helper()
	f := newFake()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("sa-credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	return f, Options{
		RuntimeNamespace: "kestrelynx-runtime",
		MainNamespace:    "kestrelynx",
		ServerName:       testName,
		Validity:         testPeriod,
		RenewBefore:      testRenew,
		CAValidity:       testCAPeriod,
		APIServer:        srv.URL,
		TokenFile:        tokFile,
		HTTPClient:       srv.Client(),
		Now:              func() time.Time { return testNow },
		Out:              out,
	}, out
}

const (
	kCA     = "kestrelynx/" + CASecret
	kClient = "kestrelynx/" + ClientSecret
	kTLS    = "kestrelynx-runtime/" + TLSSecret
	kToken  = "kestrelynx-runtime/" + TokenSecret
)

func (f *fakeAPI) data(key string) map[string][]byte {
	if s := f.secrets[key]; s != nil {
		return s.Data
	}
	return nil
}

func (f *fakeAPI) put(key, typ string, data map[string][]byte) {
	f.rv++
	o := &secretObject{Type: typ, Data: data}
	o.Metadata.ResourceVersion = strconv.Itoa(f.rv)
	f.secrets[key] = o
}

func (f *fakeAPI) written() []string {
	var w []string
	for _, r := range f.requests {
		if strings.HasPrefix(r, "POST ") || strings.HasPrefix(r, "PUT ") {
			w = append(w, r)
		}
	}
	return w
}

func runAt(t *testing.T, f *fakeAPI, o Options, now time.Time) string {
	t.Helper()
	f.clock = now
	o.Now = func() time.Time { return now }
	out := &bytes.Buffer{}
	o.Out = out
	f.requests = nil
	if err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func mustHandshake(t *testing.T, f *fakeAPI, crt, key []byte) {
	t.Helper()
	if err := handshake(t, crt, key, f.data(kClient)[KeyCA], f.clock); err != nil {
		t.Fatalf("the Pod cannot verify the relay: %v", err)
	}
}

func TestRunCreatesEverythingInOneRun(t *testing.T) {
	f, o, _ := setup(t)
	out := runAt(t, f, o, testNow)
	if !strings.Contains(out, "created") {
		t.Errorf("output = %q", out)
	}
	if f.authSeen != "Bearer sa-credential" {
		t.Error("the service account credential was not sent")
	}
	want := []string{"POST " + kCA, "POST " + kToken, "POST " + kClient, "POST " + kTLS}
	if got := f.written(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("written = %v, want %v", got, want)
	}
	if f.secrets[kTLS].Type != "kubernetes.io/tls" || f.secrets[kCA].Type != "Opaque" {
		t.Error("types of the new Secrets")
	}
	if _, ok := f.data(kToken)[KeyPreviousToken]; ok {
		t.Error("a first token has a previous one")
	}
	if !bytes.Equal(f.data(kClient)[KeyToken], f.data(kToken)[KeyToken]) {
		t.Error("the tokens differ")
	}
	if !bytes.Equal(f.data(kClient)[KeyCA], f.data(kCA)[KeyCA]) {
		t.Error("the Pod does not trust exactly the kept CA")
	}
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])

	// The CA's key is kept in its Secret and in no other.
	for _, k := range []string{kClient, kTLS, kToken} {
		if _, ok := f.data(k)[KeyCAPrivate]; ok {
			t.Errorf("%s holds the CA key", k)
		}
	}

	// A second run changes nothing.
	out = runAt(t, f, o, testNow)
	if len(f.written()) != 0 || !strings.Contains(out, "unchanged") {
		t.Errorf("second run wrote %v, output %q", f.written(), out)
	}
}

func TestRunRenewalKeepsTheCAAndTheToken(t *testing.T) {
	f, o, _ := setup(t)
	runAt(t, f, o, testNow)
	oldCert := f.data(kTLS)[KeyCert]
	oldKey := f.data(kTLS)[KeyPrivate]
	bundle := append([]byte(nil), f.data(kClient)[KeyCA]...)
	tokens := [2][]byte{f.data(kToken)[KeyToken], f.data(kClient)[KeyToken]}

	late := testNow.Add(testPeriod - testRenew + time.Hour)
	out := runAt(t, f, o, late)
	if !strings.Contains(out, "renewed (the certificate expires within") {
		t.Errorf("output = %q", out)
	}
	if got := f.written(); len(got) != 1 || got[0] != "PUT "+kTLS {
		t.Fatalf("written = %v, want only the certificate", got)
	}
	if bytes.Equal(f.data(kTLS)[KeyCert], oldCert) {
		t.Error("the certificate was not replaced")
	}
	if !bytes.Equal(f.data(kClient)[KeyCA], bundle) {
		t.Error("the Pod's CA changed with a renewal")
	}
	if !bytes.Equal(f.data(kToken)[KeyToken], tokens[0]) || !bytes.Equal(f.data(kClient)[KeyToken], tokens[1]) {
		t.Error("the token changed with a renewal")
	}
	// The Pod's bundle verifies the old and the new certificate.
	mustHandshake(t, f, oldCert, oldKey)
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])
}

// An environment made with the script that kept no CA: the first run keeps a
// CA and widens the Pod's bundle; the certificate is replaced only when it
// nears its end, and the old CA leaves the bundle after that.
func TestRunMigratesAnEnvironmentWithoutAKeptCA(t *testing.T) {
	f, o, _ := setup(t)
	old := mustCA(t, testNow)
	tlsSec := tlsSecret(t, old, testNow)
	tok := []byte(strings.Repeat("ab", 32))
	f.put(kTLS, "kubernetes.io/tls", tlsSec.Data)
	f.put(kToken, "Opaque", map[string][]byte{KeyToken: tok})
	f.put(kClient, "Opaque", map[string][]byte{KeyCA: old.CertPEM, KeyToken: tok})
	oldCert, oldKey := tlsSec.Data[KeyCert], tlsSec.Data[KeyPrivate]

	out := runAt(t, f, o, testNow)
	if !strings.Contains(out, "renewed (the CA Secret is missing") {
		t.Errorf("output = %q", out)
	}
	want := []string{"POST " + kCA, "PUT " + kClient}
	if got := f.written(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("written = %v, want %v", got, want)
	}
	if !bytes.Equal(f.data(kTLS)[KeyCert], oldCert) || !bytes.Equal(f.data(kToken)[KeyToken], tok) || !bytes.Equal(f.data(kClient)[KeyToken], tok) {
		t.Fatal("the certificate or the token changed")
	}
	if n := len(parseCerts(f.data(kClient)[KeyCA])); n != 2 {
		t.Fatalf("the Pod's bundle holds %d certificates, want the new CA and the old one", n)
	}
	mustHandshake(t, f, oldCert, oldKey)

	runAt(t, f, o, testNow.Add(24*time.Hour))
	if len(f.written()) != 0 {
		t.Fatalf("a second run wrote %v", f.written())
	}

	// The certificate nears its end: it is signed by the kept CA now, and the
	// old CA stays in the bundle for that run.
	late := testNow.Add(testPeriod - testRenew + time.Hour)
	runAt(t, f, o, late)
	if got := f.written(); len(got) != 1 || got[0] != "PUT "+kTLS {
		t.Fatalf("written = %v, want only the certificate", got)
	}
	if n := len(parseCerts(f.data(kClient)[KeyCA])); n != 2 {
		t.Fatalf("the bundle holds %d certificates", n)
	}
	mustHandshake(t, f, oldCert, oldKey)
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])

	// The next run takes the old CA out, and the new certificate still verifies.
	runAt(t, f, o, late.Add(24*time.Hour))
	if got := f.written(); len(got) != 1 || got[0] != "PUT "+kClient {
		t.Fatalf("written = %v, want only the Pod's Secret", got)
	}
	if n := len(parseCerts(f.data(kClient)[KeyCA])); n != 1 {
		t.Fatalf("the bundle holds %d certificates, want 1", n)
	}
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])
}

// The kept CA is replaced while it still has longer to live than a
// certificate does: the new one is stored and handed to the Pod, and the
// relay's certificate, signed by the old CA and still good, is left. The
// certificate is signed by the new CA when it nears its own end, long after
// the Pod was given that CA.
func TestRunReplacesTheCAWithoutAGap(t *testing.T) {
	f, o, _ := setup(t)
	const early = 10 * 24 * time.Hour
	o.CAValidity = testPeriod + testRenew + early
	runAt(t, f, o, testNow)
	oldCA := append([]byte(nil), f.data(kCA)[KeyCA]...)
	oldCert, oldKey := append([]byte(nil), f.data(kTLS)[KeyCert]...), append([]byte(nil), f.data(kTLS)[KeyPrivate]...)
	relayTok, podTok := append([]byte(nil), f.data(kToken)[KeyToken]...), append([]byte(nil), f.data(kClient)[KeyToken]...)

	// The CA that follows lives as long as a CA does.
	o.CAValidity = testCAPeriod
	runAt(t, f, o, testNow.Add(early+time.Hour))
	if bytes.Equal(f.data(kCA)[KeyCA], oldCA) {
		t.Fatal("the CA was not replaced")
	}
	if got := f.written(); len(got) != 2 || got[0] != "PUT "+kCA || got[1] != "PUT "+kClient {
		t.Fatalf("written = %v, want the CA and the Pod's Secret and nothing else", got)
	}
	if !bytes.Equal(f.data(kTLS)[KeyCert], oldCert) {
		t.Fatal("the certificate changed in the run that made the CA")
	}
	if !bytes.Equal(f.data(kToken)[KeyToken], relayTok) || !bytes.Equal(f.data(kClient)[KeyToken], podTok) {
		t.Error("the token changed with a CA")
	}
	if n := len(parseCerts(f.data(kClient)[KeyCA])); n != 2 {
		t.Fatalf("the bundle holds %d certificates, want 2", n)
	}
	mustHandshake(t, f, oldCert, oldKey)

	runAt(t, f, o, testNow.Add(testPeriod-testRenew+time.Hour))
	if got := f.written(); len(got) != 1 || got[0] != "PUT "+kTLS {
		t.Fatalf("written = %v, want only the certificate", got)
	}
	mustHandshake(t, f, oldCert, oldKey)
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])
}

// An environment without a kept CA whose certificate is already near its
// end: the run that makes the CA hands it to the Pod and leaves the
// certificate, which still works; the next run replaces the certificate.
func TestRunPutsANearEndCertificateOffInTheRunOfANewCA(t *testing.T) {
	f, o, _ := setup(t)
	old := mustCA(t, testNow)
	tlsSec := tlsSecret(t, old, testNow)
	tok := []byte(strings.Repeat("ab", 32))
	f.put(kTLS, "kubernetes.io/tls", tlsSec.Data)
	f.put(kToken, "Opaque", map[string][]byte{KeyToken: tok})
	f.put(kClient, "Opaque", map[string][]byte{KeyCA: old.CertPEM, KeyToken: tok})
	oldCert, oldKey := append([]byte(nil), tlsSec.Data[KeyCert]...), append([]byte(nil), tlsSec.Data[KeyPrivate]...)

	nearEnd := testNow.Add(testPeriod - testRenew + time.Hour)
	out := runAt(t, f, o, nearEnd)
	if !strings.Contains(out, "replaced by a later run") {
		t.Errorf("output = %q", out)
	}
	want := []string{"POST " + kCA, "PUT " + kClient}
	if got := f.written(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("written = %v, want %v", got, want)
	}
	if !bytes.Equal(f.data(kTLS)[KeyCert], oldCert) {
		t.Fatal("the certificate changed in the run that made the CA")
	}
	mustHandshake(t, f, oldCert, oldKey)

	runAt(t, f, o, nearEnd.Add(24*time.Hour))
	if got := f.written(); len(got) != 1 || got[0] != "PUT "+kTLS {
		t.Fatalf("written = %v, want only the certificate", got)
	}
	mustHandshake(t, f, oldCert, oldKey)
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])

	// A relay may show the earlier certificate for a while after the new
	// one is stored, so a run that follows at once keeps the earlier CA in
	// the Pod's Secret; a later one takes it out.
	runAt(t, f, o, nearEnd.Add(24*time.Hour+time.Minute))
	if got := f.written(); len(got) != 0 {
		t.Fatalf("a run a minute after the certificate wrote %v", got)
	}
	mustHandshake(t, f, oldCert, oldKey)
	runAt(t, f, o, nearEnd.Add(26*time.Hour))
	if got := f.written(); len(got) != 1 || got[0] != "PUT "+kClient {
		t.Fatalf("two hours after the certificate: written = %v, want only the Pod's Secret", got)
	}
	if n := len(parseCerts(f.data(kClient)[KeyCA])); n != 1 {
		t.Fatalf("the Pod's bundle holds %d CAs, want 1", n)
	}
	mustHandshake(t, f, f.data(kTLS)[KeyCert], f.data(kTLS)[KeyPrivate])

	// A run that stored the CA and failed before it reached the Pod's Secret
	// is followed by one that hands the CA over and still leaves the
	// certificate; so is one that comes within the hour of the CA.
	h, o3, _ := setup(t)
	h.put(kTLS, "kubernetes.io/tls", tlsSec.Data)
	h.put(kToken, "Opaque", map[string][]byte{KeyToken: tok})
	h.put(kClient, "Opaque", map[string][]byte{KeyCA: old.CertPEM, KeyToken: tok})
	kept := mustCA(t, nearEnd.Add(-24*time.Hour))
	h.put(kCA, "Opaque", map[string][]byte{KeyCA: kept.CertPEM, KeyCAPrivate: kept.KeyPEM})
	runAt(t, h, o3, nearEnd)
	if got := h.written(); len(got) != 1 || got[0] != "PUT "+kClient {
		t.Fatalf("after a run that stored the CA alone: written = %v, want only the Pod's Secret", got)
	}
	runAt(t, h, o3, nearEnd.Add(time.Minute))
	if got := h.written(); len(got) != 0 {
		t.Fatalf("a run a minute later wrote %v", got)
	}
	runAt(t, h, o3, nearEnd.Add(2*time.Hour))
	if got := h.written(); len(got) != 1 || got[0] != "PUT "+kTLS {
		t.Fatalf("two hours later: written = %v, want only the certificate", got)
	}
	mustHandshake(t, h, oldCert, oldKey)
	mustHandshake(t, h, h.data(kTLS)[KeyCert], h.data(kTLS)[KeyPrivate])
	h.put(kTLS, "kubernetes.io/tls", tlsSec.Data)
	recent := mustCA(t, nearEnd.Add(-10*time.Minute))
	h.put(kCA, "Opaque", map[string][]byte{KeyCA: recent.CertPEM, KeyCAPrivate: recent.KeyPEM})
	h.put(kClient, "Opaque", map[string][]byte{KeyCA: append(append([]byte(nil), recent.CertPEM...), old.CertPEM...), KeyToken: tok})
	runAt(t, h, o3, nearEnd)
	if got := h.written(); len(got) != 0 {
		t.Fatalf("within the hour of the CA: written = %v, want nothing", got)
	}

	// A certificate with less left than two runs is not put off.
	g, o2, _ := setup(t)
	g.put(kTLS, "kubernetes.io/tls", tlsSec.Data)
	g.put(kToken, "Opaque", map[string][]byte{KeyToken: tok})
	g.put(kClient, "Opaque", map[string][]byte{KeyCA: old.CertPEM, KeyToken: tok})
	runAt(t, g, o2, testNow.Add(testPeriod-time.Hour))
	want = []string{"POST " + kCA, "PUT " + kClient, "PUT " + kTLS}
	if got := g.written(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("written = %v, want %v", got, want)
	}
}

func TestRunRotatesTheTokenWithTheClientsAsPrevious(t *testing.T) {
	f, o, _ := setup(t)
	runAt(t, f, o, testNow)
	clientTok := append([]byte(nil), f.data(kClient)[KeyToken]...)
	relayTok := append([]byte(nil), f.data(kToken)[KeyToken]...)
	if !bytes.Equal(clientTok, relayTok) {
		t.Fatal("setup")
	}
	// The relay's token falls out of step with the Pod's.
	f.data(kToken)[KeyToken] = []byte(strings.Repeat("c", 64))
	cert := append([]byte(nil), f.data(kTLS)[KeyCert]...)
	out := runAt(t, f, o, testNow)
	if !strings.Contains(out, "differ") {
		t.Errorf("output = %q", out)
	}
	want := []string{"PUT " + kToken, "PUT " + kClient}
	if got := f.written(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("written = %v, want %v", got, want)
	}
	if !bytes.Equal(f.data(kToken)[KeyPreviousToken], clientTok) {
		t.Error("the previous token is not the Pod's token")
	}
	if bytes.Equal(f.data(kToken)[KeyToken], clientTok) || !bytes.Equal(f.data(kToken)[KeyToken], f.data(kClient)[KeyToken]) {
		t.Error("the token was not rotated on both sides")
	}
	if !bytes.Equal(f.data(kTLS)[KeyCert], cert) {
		t.Error("the certificate changed with the token")
	}
	for _, k := range []string{kToken, kClient} {
		for _, v := range f.data(k) {
			if strings.Contains(out, string(v)) {
				t.Fatal("the output contains a value of a Secret")
			}
		}
	}
}

func TestRunRetriesOnceOnConflict(t *testing.T) {
	f, o, _ := setup(t)
	f.conflictOnce = true
	if err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if f.secrets["kestrelynx/"+ClientSecret] == nil {
		t.Fatal("the Secrets were not created after the retry")
	}
	gets := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, "GET ") {
			gets++
		}
	}
	if gets != 8 {
		t.Errorf("GETs = %d, want 8 (everything read twice)", gets)
	}
}

func TestRunGivesUpOnSecondConflict(t *testing.T) {
	_, o, _ := setup(t)
	o.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		code := 404
		if r.Method != http.MethodGet {
			code = 409
		}
		return &http.Response{StatusCode: code, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
	})}
	if err := Run(context.Background(), o); !isCode(err, http.StatusConflict) {
		t.Fatalf("err = %v, want a 409", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRunRejectsBadOptions(t *testing.T) {
	_, o, _ := setup(t)
	bad := []func(*Options){
		func(o *Options) { o.RuntimeNamespace = "Bad_NS" },
		func(o *Options) { o.MainNamespace = "" },
		func(o *Options) { o.ServerName = "" },
		func(o *Options) { o.Validity = 0 },
		func(o *Options) { o.RenewBefore = o.Validity },
		func(o *Options) { o.RenewBefore = -1 },
		func(o *Options) { o.APIServer = "http://example" },
	}
	for i, m := range bad {
		oo := o
		m(&oo)
		if err := Run(context.Background(), oo); err == nil {
			t.Errorf("case %d: no error", i)
		}
	}
}
