// Package relaysecrets keeps the Secrets the evidence relay and the KestreLynx
// Pod share: a private CA that is kept and reused, the certificate it signs
// for the relay, and the bearer token the relay accepts. Each part is made
// again only when it needs to be, in an order that lets the Pod and the relay
// follow without a gap: a renewed certificate is signed by the same CA, so the
// Pod's trusted CA does not change, and when the CA itself is replaced the Pod
// trusts the old and the new one until the relay's certificate has moved on.
package relaysecrets

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Names of the Secrets and of the keys in them.
const (
	CASecret     = "kestrelynx-relay-ca"
	TLSSecret    = "kestrelynx-relay-tls"
	TokenSecret  = "kestrelynx-relay-token"
	ClientSecret = "kestrelynx-relay-client"

	KeyCert          = "tls.crt"
	KeyPrivate       = "tls.key"
	KeyToken         = "token"
	KeyPreviousToken = "previous-token"
	KeyCA            = "ca.crt"
	KeyCAPrivate     = "ca.key"
	// KeyCAHandedAt is the key of the Pod's Secret that says when its bundle
	// last took in a CA.
	KeyCAHandedAt = "ca-handed-at"

	// minTokenBytes is the shortest token the relay accepts.
	minTokenBytes = 32
)

// Secret is what is known of one Secret.
type Secret struct {
	Exists          bool
	Type            string
	ResourceVersion string
	Data            map[string][]byte
}

// State is the Secrets as read.
type State struct {
	CA     Secret // in the main namespace: the CA's certificate and key
	TLS    Secret // in the runtime namespace
	Token  Secret // in the runtime namespace
	Client Secret // in the main namespace: the CA bundle and the token
}

// CA is a certificate authority with its key.
type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	Key     crypto.Signer
	KeyPEM  []byte
}

// LoadCA reads the kept CA. When it cannot be used it returns nil and why.
// replaceBefore is how long before its end the CA is replaced. It is longer
// than a certificate lives: a certificate is then never issued by a CA that
// ends before it, and the CA that follows has reached whoever checks the
// certificates long before the first certificate it signs.
func LoadCA(sec Secret, now time.Time, replaceBefore time.Duration) (*CA, string) {
	if !sec.Exists {
		return nil, "the CA Secret is missing"
	}
	certPEM, keyPEM := sec.Data[KeyCA], sec.Data[KeyCAPrivate]
	if len(bytes.TrimSpace(certPEM)) == 0 || len(bytes.TrimSpace(keyPEM)) == 0 {
		return nil, "the CA Secret has no certificate or no key"
	}
	certs := parseCerts(certPEM)
	if len(certs) != 1 {
		return nil, "the CA certificate cannot be read"
	}
	cert := certs[0]
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, "the CA certificate is not a CA"
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, "the CA key cannot be read"
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(cert.PublicKey) {
		return nil, "the CA key does not belong to the CA certificate"
	}
	if !now.Add(replaceBefore).Before(cert.NotAfter) {
		return nil, "the CA expires within " + replaceBefore.String()
	}
	return &CA{Cert: cert, CertPEM: certPEM, Key: key, KeyPEM: keyPEM}, ""
}

// Plan says what is to be written. Nothing in it or in its reasons is a value
// of a Secret.
type Plan struct {
	// Reasons say why something is written; empty when nothing is.
	Reasons []string

	WriteCA     bool // a new CA is stored
	WriteToken  bool // the relay's token Secret
	WriteClient bool // the Pod's Secret: the CA bundle and the token
	WriteTLS    bool // the relay's certificate

	// NewToken is set when a token is made; PreviousToken is what the relay
	// keeps accepting besides it.
	NewToken      bool
	PreviousToken []byte
	// Token is the token the Pod's Secret holds after the plan.
	Token []byte
	// Bundle is the CA bundle the Pod's Secret holds after the plan.
	Bundle []*x509.Certificate
	// CAHandedAt is when the bundle last took in a CA it did not hold, as
	// the Pod's Secret keeps it; empty when that is not known.
	CAHandedAt []byte
}

// newCAGrace is how long a certificate must still be valid to be left alone
// while the Pod has not had the CA of the next one: two of the daily runs.
// caSettle is how long after a CA was put into the Pod's Secret the Pod is
// taken not to have read it yet.
const (
	newCAGrace = 48 * time.Hour
	caSettle   = time.Hour
	// backdate is how far before its making a certificate starts.
	backdate = 5 * time.Minute
)

// nearEndOnly says that nothing is wrong with the certificate of sec but how
// near its end is.
func nearEndOnly(sec Secret, leaf *x509.Certificate, serverName string, now time.Time) bool {
	_, reason := checkCert(sec, serverName, now, 0)
	return reason == "" && now.Before(leaf.NotAfter)
}

// MakePlan decides what to write. ca is the CA that signs the relay's
// certificate and newCA says that it is not the one kept in the CA Secret
// (it is to be stored).
func MakePlan(s State, now time.Time, serverName string, renewBefore time.Duration, ca *x509.Certificate, newCA bool, caReason string) Plan {
	var p Plan
	if newCA {
		p.WriteCA = true
		p.Reasons = append(p.Reasons, caReason)
	}

	// The token.
	tok := bytes.TrimSpace(s.Token.Data[KeyToken])
	clientTok := bytes.TrimSpace(s.Client.Data[KeyToken])
	var tokenReason string
	switch {
	case !s.Token.Exists:
		tokenReason = "the token Secret is missing"
	case !s.Client.Exists:
		tokenReason = "the client Secret is missing"
	case len(tok) < minTokenBytes || len(clientTok) < minTokenBytes:
		tokenReason = "the token is missing or too short"
	case !bytes.Equal(tok, clientTok):
		tokenReason = "the two token Secrets differ"
	}
	if tokenReason != "" {
		p.WriteToken, p.NewToken, p.WriteClient = true, true, true
		p.Reasons = append(p.Reasons, tokenReason)
		switch {
		case s.Client.Exists && len(clientTok) >= minTokenBytes:
			p.PreviousToken = clientTok
		case len(tok) > 0:
			p.PreviousToken = tok
		}
	} else {
		p.Token = s.Client.Data[KeyToken]
	}

	// The certificate: what is wrong with it by itself.
	leaf, certReason := checkCert(s.TLS, serverName, now, renewBefore)

	// The bundle: the CA, and the older CAs of the Pod's bundle that still
	// verify the relay's present certificate. For an hour after that
	// certificate was made, a relay may still show the one before it, so
	// the older CAs stay that long too.
	fresh := leaf != nil && now.Before(leaf.NotBefore.Add(backdate+caSettle))
	p.Bundle = []*x509.Certificate{ca}
	for _, old := range parseCerts(s.Client.Data[KeyCA]) {
		if bytes.Equal(old.Raw, ca.Raw) || containsCert(p.Bundle, old) {
			continue
		}
		if leaf == nil {
			continue
		}
		if verifies(leaf, []*x509.Certificate{old}, serverName, now) || (fresh && now.Before(old.NotAfter)) {
			p.Bundle = append(p.Bundle, old)
		}
	}
	if !sameCerts(parseCerts(s.Client.Data[KeyCA]), p.Bundle) {
		p.WriteClient = true
		p.Reasons = append(p.Reasons, "the CA bundle of the client Secret changes")
	}

	// The certificate is made again when it is bad itself or the Pod could
	// not verify it; one that is good and verifies is left, whoever signed it,
	// which also puts a new CA's first run off from the certificate.
	if certReason == "" && !verifies(leaf, p.Bundle, serverName, now) {
		certReason = "the certificate is not signed by a CA the client trusts"
	}
	// A certificate that is only near its end still works. Until the Pod
	// has had the CA that would sign the next one, it is left for a later
	// run: the relay never shows a certificate of a CA the Pod has not been
	// given. Whether the Pod has it is read from the Pod's Secret as it was
	// found, not from what this run did, so a run that stored a CA and then
	// failed is followed by one that still waits; and for an hour after the
	// CA was put into that Secret (the time is kept beside it) the Pod is
	// taken not to have read it. A certificate that ends before a later run
	// could be counted on is made again at once.
	had := containsCert(parseCerts(s.Client.Data[KeyCA]), ca)
	p.CAHandedAt = s.Client.Data[KeyCAHandedAt]
	if !had {
		p.CAHandedAt = []byte(now.UTC().Format(time.RFC3339))
	}
	since := ca.NotBefore
	if t, err := time.Parse(time.RFC3339, string(bytes.TrimSpace(s.Client.Data[KeyCAHandedAt]))); err == nil && t.After(since) {
		since = t
	}
	handed := had && !now.Before(since.Add(caSettle))
	if !handed && certReason != "" && leaf != nil && nearEndOnly(s.TLS, leaf, serverName, now) &&
		verifies(leaf, p.Bundle, serverName, now) && now.Add(newCAGrace).Before(leaf.NotAfter) {
		p.Reasons = append(p.Reasons, "the certificate is replaced by a later run, after the client has the new CA")
		certReason = ""
	}
	if certReason != "" {
		p.WriteTLS = true
		p.Reasons = append(p.Reasons, certReason)
	}
	return p
}

// checkCert reports what is wrong with the relay's certificate by itself and
// returns the certificate when it can be read.
func checkCert(sec Secret, serverName string, now time.Time, renewBefore time.Duration) (*x509.Certificate, string) {
	if !sec.Exists {
		return nil, "the certificate Secret is missing"
	}
	crt, key := sec.Data[KeyCert], sec.Data[KeyPrivate]
	if len(bytes.TrimSpace(crt)) == 0 || len(bytes.TrimSpace(key)) == 0 {
		return nil, "the certificate Secret has no certificate or no key"
	}
	leaf, err := parseLeaf(crt)
	if err != nil {
		return nil, "the certificate cannot be read"
	}
	if _, err := tls.X509KeyPair(crt, key); err != nil {
		return leaf, "the certificate and its key do not belong together"
	}
	if err := leaf.VerifyHostname(serverName); err != nil {
		return leaf, "the certificate is not made for " + serverName
	}
	if !now.Add(renewBefore).Before(leaf.NotAfter) {
		return leaf, "the certificate expires within " + renewBefore.String()
	}
	return leaf, ""
}

func verifies(leaf *x509.Certificate, roots []*x509.Certificate, serverName string, now time.Time) bool {
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		DNSName:     serverName,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

func containsCert(list []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range list {
		if bytes.Equal(x.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func sameCerts(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].Raw, b[i].Raw) {
			return false
		}
	}
	return true
}

// parseCerts returns every certificate of a PEM bundle that can be read.
func parseCerts(pemBytes []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, pemBytes = pem.Decode(pemBytes)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// parseLeaf returns the first certificate of a PEM bundle.
func parseLeaf(pemBytes []byte) (*x509.Certificate, error) {
	certs := parseCerts(pemBytes)
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	return certs[0], nil
}

func parseKey(keyPEM []byte) (crypto.Signer, error) {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil, errors.New("no PEM block")
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("unsupported key")
	}
	if s, ok := k.(*ecdsa.PrivateKey); ok {
		return s, nil
	}
	return nil, errors.New("the CA key is not an ECDSA key")
}
