package evidencerelay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

const (
	tokenA = "current-token-0123456789-abcdefghijklmnop"
	tokenB = "previous-token-0123456789-abcdefghijklmno"
)

// evidenceBytes builds a file CheckFile accepts: a body and its trailer.
func evidenceBytes(body string) []byte {
	sum := sha256.Sum256([]byte(body))
	return []byte(fmt.Sprintf("%s\n#kestrelynx-evidence length=%d sha256=%x\n", body, len(body), sum))
}

type fixture struct {
	t   *testing.T
	cfg Config
	h   *handler
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{
		EvidenceDir:       filepath.Join(dir, "evidence"),
		TokenFile:         filepath.Join(dir, "token"),
		PreviousTokenFile: filepath.Join(dir, "previous"),
	}
	if err := os.Mkdir(cfg.EvidenceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, cfg: cfg, h: newHandler(cfg)}
	f.h.logger = log.New(io.Discard, "", 0)
	f.h.retryWait = func() {}
	f.write(cfg.TokenFile, tokenA+"\n")
	return f
}

func (f *fixture) write(path, content string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) evidencePath() string { return filepath.Join(f.cfg.EvidenceDir, evidence.FileName) }

func (f *fixture) get(path, auth string) *httptest.ResponseRecorder {
	return f.do(http.MethodGet, path, auth)
}

func (f *fixture) do(method, path, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "192.0.2.1:1234"
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func TestServesExactBytes(t *testing.T) {
	f := newFixture(t)
	want := evidenceBytes(`{"schema":2}`)
	f.write(f.evidencePath(), string(want))

	rec := f.get("/v1/evidence?file=/etc/passwd", "Bearer "+tokenA)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Errorf("body differs from the file")
	}
	for k, v := range map[string]string{
		"Content-Type":   "application/octet-stream",
		"Content-Length": fmt.Sprint(len(want)),
		"Cache-Control":  "no-store",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestNotReporting(t *testing.T) {
	f := newFixture(t)
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != http.StatusNotFound {
		t.Errorf("missing file: status = %d, want 404", rec.Code)
	}
	f.h.cfg.EvidenceDir = filepath.Join(f.cfg.EvidenceDir, "absent")
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != http.StatusNotFound {
		t.Errorf("missing dir: status = %d, want 404", rec.Code)
	}
}

func TestAuthorization(t *testing.T) {
	f := newFixture(t)
	f.write(f.evidencePath(), string(evidenceBytes(`{}`)))

	for _, tc := range []struct {
		name, header string
		want         int
	}{
		{"missing", "", 401},
		{"scheme only", "Bearer", 401},
		{"empty token", "Bearer ", 401},
		{"wrong scheme", "Basic " + tokenA, 401},
		{"raw token", tokenA, 401},
		{"wrong token", "Bearer " + tokenA + "x", 401},
		{"prefix of token", "Bearer " + tokenA[:20], 401},
		{"correct", "Bearer " + tokenA, 200},
		{"scheme case", "bearer " + tokenA, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.get("/v1/evidence", tc.header)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if tc.want == 401 {
				if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
					t.Errorf("WWW-Authenticate = %q", got)
				}
				if strings.Contains(rec.Body.String(), tokenA) {
					t.Errorf("body contains the token")
				}
			}
		})
	}
}

func TestLogsNeverContainTokens(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.h.logger = log.New(&buf, "", 0)
	f.get("/v1/evidence", "Bearer "+tokenB)
	if buf.Len() == 0 {
		t.Fatal("refusal not logged")
	}
	if strings.Contains(buf.String(), tokenA) || strings.Contains(buf.String(), tokenB) {
		t.Errorf("log contains a token: %q", buf.String())
	}
}

func TestPreviousToken(t *testing.T) {
	f := newFixture(t)
	f.write(f.evidencePath(), string(evidenceBytes(`{}`)))
	auth := "Bearer " + tokenB

	if rec := f.get("/v1/evidence", auth); rec.Code != 401 {
		t.Fatalf("no previous file: status = %d, want 401", rec.Code)
	}
	f.write(f.cfg.PreviousTokenFile, tokenB)
	if rec := f.get("/v1/evidence", auth); rec.Code != 200 {
		t.Fatalf("previous token: status = %d, want 200", rec.Code)
	}
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != 200 {
		t.Fatalf("current token with previous file: status = %d, want 200", rec.Code)
	}
	if err := os.Remove(f.cfg.PreviousTokenFile); err != nil {
		t.Fatal(err)
	}
	if rec := f.get("/v1/evidence", auth); rec.Code != 401 {
		t.Fatalf("previous removed: status = %d, want 401", rec.Code)
	}
}

func TestPreviousTokenPathEmpty(t *testing.T) {
	f := newFixture(t)
	f.h.cfg.PreviousTokenFile = ""
	f.write(f.evidencePath(), string(evidenceBytes(`{}`)))
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != 200 {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestTokenFileRewritten(t *testing.T) {
	f := newFixture(t)
	f.write(f.evidencePath(), string(evidenceBytes(`{}`)))
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != 200 {
		t.Fatalf("before: status = %d", rec.Code)
	}
	f.write(f.cfg.TokenFile, "\n  "+tokenB+"  \n")
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != 401 {
		t.Errorf("old token after rewrite: status = %d, want 401", rec.Code)
	}
	if rec := f.get("/v1/evidence", "Bearer "+tokenB); rec.Code != 200 {
		t.Errorf("new token after rewrite: status = %d, want 200", rec.Code)
	}
}

func TestUnusableTokenFiles(t *testing.T) {
	short := "short-token-1234567890123456789" // 31 bytes
	for _, tc := range []struct {
		name    string
		content string
		remove  bool
		presend string
	}{
		{"short", short, false, short},
		{"empty", "", false, ""},
		{"whitespace", " \n", false, " "},
		{"too large", strings.Repeat("a", maxTokenFileBytes+1), false, strings.Repeat("a", maxTokenFileBytes+1)},
		{"missing", "", true, tokenA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.write(f.evidencePath(), string(evidenceBytes(`{}`)))
			if tc.remove {
				os.Remove(f.cfg.TokenFile)
			} else {
				f.write(f.cfg.TokenFile, tc.content)
			}
			if rec := f.get("/v1/evidence", "Bearer "+tc.presend); rec.Code != 401 {
				t.Errorf("status = %d, want 401", rec.Code)
			}
		})
	}
}

func TestTornFile(t *testing.T) {
	f := newFixture(t)
	good := evidenceBytes(`{"schema":2}`)
	torn := bytes.Replace(good, []byte("length=12"), []byte("length=13"), 1)
	if bytes.Equal(good, torn) {
		t.Fatal("test file not torn")
	}

	f.write(f.evidencePath(), string(torn))
	waits := 0
	f.h.retryWait = func() { waits++ }
	rec := f.get("/v1/evidence", "Bearer "+tokenA)
	if rec.Code != 503 || rec.Header().Get("Retry-After") != "1" {
		t.Errorf("torn: status = %d, Retry-After = %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if waits != tornAttempts-1 {
		t.Errorf("waits = %d, want %d", waits, tornAttempts-1)
	}

	waits = 0
	f.h.retryWait = func() {
		waits++
		if waits == 1 {
			f.write(f.evidencePath(), string(good))
		}
	}
	f.write(f.evidencePath(), string(torn))
	rec = f.get("/v1/evidence", "Bearer "+tokenA)
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), good) {
		t.Errorf("fixed between attempts: status = %d", rec.Code)
	}
	if waits != 1 {
		t.Errorf("waits = %d, want 1", waits)
	}
}

func TestInvalidFiles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *fixture)
	}{
		{"no trailer", func(f *fixture) { f.write(f.evidencePath(), `{"schema":2}`) }},
		{"symlink", func(f *fixture) {
			target := filepath.Join(f.cfg.EvidenceDir, "target")
			f.write(target, string(evidenceBytes(`{}`)))
			if err := os.Symlink(target, f.evidencePath()); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(f *fixture) {
			if err := os.Mkdir(f.evidencePath(), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"too large", func(f *fixture) {
			f.write(f.evidencePath(), strings.Repeat("x", evidence.MaxFileBytes+1))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			rec := f.get("/v1/evidence", "Bearer "+tokenA)
			if rec.Code != 500 {
				t.Fatalf("status = %d, want 500", rec.Code)
			}
			if strings.Contains(rec.Body.String(), f.cfg.EvidenceDir) {
				t.Errorf("body leaks a path: %q", rec.Body.String())
			}
		})
	}
}

func TestRouting(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		method, path, auth string
		want               int
		allow              string
	}{
		{"GET", "/healthz", "", 200, ""},
		{"GET", "/healthz?x=1", "", 200, ""},
		{"POST", "/healthz", "", 405, "GET"},
		{"POST", "/v1/evidence", "Bearer " + tokenA, 405, "GET"},
		{"POST", "/v1/evidence", "", 405, "GET"},
		{"DELETE", "/v1/evidence", "Bearer " + tokenA, 405, "GET"},
		{"GET", "/", "", 404, ""},
		{"GET", "/v1/other", "Bearer " + tokenA, 404, ""},
		{"GET", "/v1/evidence/", "Bearer " + tokenA, 404, ""},
		{"GET", "/procfs.json", "Bearer " + tokenA, 404, ""},
	} {
		rec := f.do(tc.method, tc.path, tc.auth)
		if rec.Code != tc.want {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if got := rec.Header().Get("Allow"); got != tc.allow {
			t.Errorf("%s %s: Allow = %q, want %q", tc.method, tc.path, got, tc.allow)
		}
	}
	if rec := f.get("/healthz", ""); rec.Body.String() != "ok\n" {
		t.Errorf("healthz body = %q", rec.Body.String())
	}
}

func TestInFlightLimit(t *testing.T) {
	f := newFixture(t)
	f.write(f.evidencePath(), string(evidenceBytes(`{}`)))
	entered := make(chan struct{}, maxInFlight)
	release := make(chan struct{})
	f.h.hold = func() {
		entered <- struct{}{}
		<-release
	}

	var wg sync.WaitGroup
	codes := make(chan int, maxInFlight)
	for i := 0; i < maxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- f.get("/v1/evidence", "Bearer "+tokenA).Code
		}()
	}
	for i := 0; i < maxInFlight; i++ {
		<-entered
	}
	rec := f.get("/v1/evidence", "Bearer "+tokenA)
	if rec.Code != 503 || rec.Header().Get("Retry-After") != "1" {
		t.Errorf("extra request: status = %d, Retry-After = %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := f.get("/healthz", ""); rec.Code != 200 {
		t.Errorf("healthz while busy: status = %d", rec.Code)
	}
	close(release)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Errorf("held request: status = %d, want 200", c)
		}
	}
	if rec := f.get("/v1/evidence", "Bearer "+tokenA); rec.Code != 200 {
		t.Errorf("after release: status = %d, want 200", rec.Code)
	}
}

func TestConfigValidation(t *testing.T) {
	full := Config{EvidenceDir: "d", Listen: "127.0.0.1:0", CertFile: "c", KeyFile: "k", TokenFile: "t"}
	for name, mut := range map[string]func(*Config){
		"evidence dir": func(c *Config) { c.EvidenceDir = "" },
		"listen":       func(c *Config) { c.Listen = "" },
		"cert":         func(c *Config) { c.CertFile = "" },
		"key":          func(c *Config) { c.KeyFile = "" },
		"token":        func(c *Config) { c.TokenFile = "" },
	} {
		c := full
		mut(&c)
		if err := Run(context.Background(), c); err == nil {
			t.Errorf("%s missing: Run succeeded", name)
		}
	}
}

// writeCert writes a self-signed certificate for 127.0.0.1 and its key.
func writeCert(t *testing.T, certFile, keyFile string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "relay test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTLS(t *testing.T) {
	f := newFixture(t)
	want := evidenceBytes(`{"schema":2}`)
	f.write(f.evidencePath(), string(want))
	dir := t.TempDir()
	cfg := f.cfg
	cfg.CertFile = filepath.Join(dir, "tls.crt")
	cfg.KeyFile = filepath.Join(dir, "tls.key")
	cfg.Listen = "127.0.0.1:0"
	writeCert(t, cfg.CertFile, cfg.KeyFile, 1)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, cfg) }()
	addr := ln.Addr().String()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		},
	}
	fetch := func() (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/v1/evidence", nil)
		req.Header.Set("Authorization", "Bearer "+tokenA)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, body
	}

	resp, body := fetch()
	if resp.StatusCode != 200 || !bytes.Equal(body, want) {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("TLS version = %x, want 1.3", resp.TLS.Version)
	}
	if got := resp.TLS.PeerCertificates[0].SerialNumber.Int64(); got != 1 {
		t.Errorf("serial = %d, want 1", got)
	}

	// A client that offers only TLS 1.2 is refused.
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	if err == nil {
		conn.Close()
		t.Error("TLS 1.2 handshake succeeded")
	}

	// Replaced files are picked up by a later connection.
	writeCert(t, cfg.CertFile, cfg.KeyFile, 2)
	later := time.Now().Add(10 * time.Second)
	for _, p := range []string{cfg.CertFile, cfg.KeyFile} {
		if err := os.Chtimes(p, later, later); err != nil {
			t.Fatal(err)
		}
	}
	resp, _ = fetch()
	if got := resp.TLS.PeerCertificates[0].SerialNumber.Int64(); got != 2 {
		t.Errorf("serial after rotation = %d, want 2", got)
	}

	// A failed reload keeps the certificate that was loaded.
	if err := os.WriteFile(cfg.CertFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, _ = fetch()
	if got := resp.TLS.PeerCertificates[0].SerialNumber.Int64(); got != 2 {
		t.Errorf("serial after bad reload = %d, want 2", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after cancel")
	}
}

func TestStartFailures(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	cfg := f.cfg
	cfg.Listen = "127.0.0.1:0"
	cfg.CertFile = filepath.Join(dir, "tls.crt")
	cfg.KeyFile = filepath.Join(dir, "tls.key")

	if err := Run(context.Background(), cfg); err == nil {
		t.Error("missing certificate: Run succeeded")
	}
	writeCert(t, cfg.CertFile, cfg.KeyFile, 1)
	cfg.TokenFile = filepath.Join(dir, "absent")
	if err := Run(context.Background(), cfg); err == nil {
		t.Error("missing token file: Run succeeded")
	}
}
