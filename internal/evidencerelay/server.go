// Package evidencerelay serves a node's evidence file over HTTPS.
//
// The relay is the only process that other Pods talk to on a node: it holds
// the evidence directory read-only, never observes containers, never talks to
// the Kubernetes API and never writes anything. It has two routes: an
// unauthenticated health check and the evidence itself, which needs a bearer
// token. No part of a request selects a file or a path; the one file served
// is the one evidence.ReadFileBytes opens by its fixed name.
package evidencerelay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

const (
	// maxTokenFileBytes bounds how much of a token file is read.
	maxTokenFileBytes = 4096
	// minTokenBytes is the shortest token a token file may hold; a shorter
	// one is treated as an empty file, so every request is refused.
	minTokenBytes = 32
	// maxInFlight is how many evidence requests are served at once.
	maxInFlight = 4
	// maxAuthInFlight is how many requests may be having their token
	// checked at once. Checking reads the token files, and a request is
	// checked before anything shows that it comes from the main body.
	maxAuthInFlight = 16
	// tornAttempts is how many times the file is read when the Sensor is
	// caught in the middle of writing it.
	tornAttempts = 3
	// shutdownTimeout bounds the graceful shutdown on cancellation.
	shutdownTimeout = 5 * time.Second
)

// tornRetryDelay is the wait between two reads of a file caught mid-write.
// It is a variable so tests can shorten it.
var tornRetryDelay = 200 * time.Millisecond

// Config is what the relay is started with.
type Config struct {
	// EvidenceDir is the directory holding the evidence file.
	EvidenceDir string
	// Listen is the address the HTTPS server listens on.
	Listen string
	// CertFile and KeyFile are the PEM server certificate and key. They are
	// loaded again when either file changes.
	CertFile string
	KeyFile  string
	// TokenFile holds the bearer token that is accepted. It is read on every
	// request, so a rotated file takes effect without a restart.
	TokenFile string
	// PreviousTokenFile optionally holds the token that was current before the
	// last rotation, so a client that has not caught up yet is still served.
	// It may be empty or name a file that does not exist.
	PreviousTokenFile string
}

func (c Config) validate() error {
	for _, f := range []struct{ name, value string }{
		{"evidence directory", c.EvidenceDir},
		{"listen address", c.Listen},
		{"TLS certificate file", c.CertFile},
		{"TLS key file", c.KeyFile},
		{"token file", c.TokenFile},
	} {
		if f.value == "" {
			return fmt.Errorf("evidence relay: %s is required", f.name)
		}
	}
	return nil
}

// Run serves the relay on cfg.Listen until ctx is cancelled, then shuts down
// gracefully. It fails at start when the certificate cannot be loaded or the
// token file cannot be read.
func Run(ctx context.Context, cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("evidence relay: listen: %w", err)
	}
	return serve(ctx, ln, cfg)
}

// serve runs the relay on an already bound listener and closes it on return.
func serve(ctx context.Context, ln net.Listener, cfg Config) error {
	if err := cfg.validate(); err != nil {
		ln.Close()
		return err
	}
	certs := &certReloader{certFile: cfg.CertFile, keyFile: cfg.KeyFile}
	if _, err := certs.get(); err != nil {
		ln.Close()
		return fmt.Errorf("evidence relay: load certificate: %w", err)
	}
	if _, err := readTokenFile(cfg.TokenFile); err != nil {
		ln.Close()
		return fmt.Errorf("evidence relay: read token file: %w", err)
	}

	logger := log.New(os.Stderr, "kestrelynx sensor-relay: ", log.LstdFlags)
	h := newHandler(cfg)
	h.logger = logger

	srv := &http.Server{
		Handler: h,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return certs.get()
			},
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8192,
		ErrorLog:          logger,
	}

	logger.Printf("serving evidence from %s on %s", cfg.EvidenceDir, ln.Addr())

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			srv.Close()
		}
	}()

	err := srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		<-shutdownDone
		return nil
	}
	return fmt.Errorf("evidence relay: serve: %w", err)
}

// certReloader hands out the server certificate and loads it again when the
// certificate or key file changed, so a rotated Secret is picked up. When a
// reload fails the certificate loaded before keeps being served.
type certReloader struct {
	certFile, keyFile string

	mu    sync.Mutex
	cert  *tls.Certificate
	stamp [2]fileStamp
}

type fileStamp struct {
	mod  time.Time
	size int64
}

func stampOf(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{mod: fi.ModTime(), size: fi.Size()}, nil
}

func (c *certReloader) get() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// The stamps are taken before the files are read: a change that lands
	// during the load leaves them older than the content, which only causes
	// one more reload.
	certStamp, err1 := stampOf(c.certFile)
	keyStamp, err2 := stampOf(c.keyFile)
	if err := errors.Join(err1, err2); err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	stamp := [2]fileStamp{certStamp, keyStamp}
	if c.cert != nil && stamp == c.stamp {
		return c.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		if c.cert != nil {
			return c.cert, nil
		}
		return nil, err
	}
	c.cert, c.stamp = &cert, stamp
	return c.cert, nil
}

// NewHandler returns the relay's HTTP handler. It does no TLS of its own.
func NewHandler(cfg Config) http.Handler {
	return newHandler(cfg)
}

type handler struct {
	cfg     Config
	sem     chan struct{}
	authSem chan struct{}
	logger  *log.Logger

	// retryWait pauses between two reads of a torn file; hold, when set, runs
	// while an evidence request holds one of the in-flight slots. Both are
	// seams for tests.
	retryWait func()
	hold      func()
}

func newHandler(cfg Config) *handler {
	return &handler{
		cfg:     cfg,
		sem:     make(chan struct{}, maxInFlight),
		authSem: make(chan struct{}, maxAuthInFlight),
		logger:  log.New(os.Stderr, "kestrelynx sensor-relay: ", log.LstdFlags),
		retryWait: func() {
			time.Sleep(tornRetryDelay)
		},
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	case "/v1/evidence":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		h.serveEvidence(w, r)
	default:
		plain(w, http.StatusNotFound, "not found\n")
	}
}

func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	plain(w, http.StatusMethodNotAllowed, "method not allowed\n")
}

func plain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

// refuse answers an evidence request with a fixed text and logs the request
// by its remote address, the status and a fixed reason word only.
func (h *handler) refuse(w http.ResponseWriter, r *http.Request, status int, reason, body string) {
	h.logger.Printf("%s %d %s", r.RemoteAddr, status, reason)
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	plain(w, status, body)
}

func (h *handler) serveEvidence(w http.ResponseWriter, r *http.Request) {
	select {
	case h.authSem <- struct{}{}:
	default:
		h.refuse(w, r, http.StatusServiceUnavailable, "busy", "busy\n")
		return
	}
	authorized := h.authorized(r)
	<-h.authSem
	if !authorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
		h.refuse(w, r, http.StatusUnauthorized, "unauthorized", "unauthorized\n")
		return
	}

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		h.refuse(w, r, http.StatusServiceUnavailable, "busy", "busy\n")
		return
	}
	if h.hold != nil {
		h.hold()
	}

	var data []byte
	var err error
	for attempt := 0; attempt < tornAttempts; attempt++ {
		if attempt > 0 {
			h.retryWait()
		}
		data, err = evidence.ReadFileBytes(h.cfg.EvidenceDir)
		if err != nil {
			break
		}
		// data is what is sent if it passes: the file is never read again
		// after the check.
		if err = evidence.CheckFile(data); err == nil || !errors.Is(err, evidence.ErrTorn) {
			break
		}
	}

	switch {
	case err == nil:
		hd := w.Header()
		hd.Set("Content-Type", "application/octet-stream")
		hd.Set("Content-Length", strconv.Itoa(len(data)))
		hd.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		w.Write(data)
	case errors.Is(err, evidence.ErrNotReporting):
		h.refuse(w, r, http.StatusNotFound, "not_reporting", "no evidence\n")
	case errors.Is(err, evidence.ErrTorn):
		h.refuse(w, r, http.StatusServiceUnavailable, "torn", "evidence is being written\n")
	default:
		h.refuse(w, r, http.StatusInternalServerError, "invalid", "evidence unavailable\n")
	}
}

// authorized says whether the request carries the current or the previous
// token. Both token files are read for every request, and the presented token
// is compared with each by the digests of both sides, so neither the content
// nor the length of a token is learned from timing.
func (h *handler) authorized(r *http.Request) bool {
	const scheme = "Bearer "
	v := r.Header.Get("Authorization")
	if len(v) <= len(scheme) || !strings.EqualFold(v[:len(scheme)], scheme) {
		return false
	}
	presented := sha256.Sum256([]byte(v[len(scheme):]))

	ok := 0
	for _, path := range []string{h.cfg.TokenFile, h.cfg.PreviousTokenFile} {
		tok, err := readTokenFile(path)
		if err != nil || len(tok) < minTokenBytes {
			continue
		}
		want := sha256.Sum256(tok)
		ok |= subtle.ConstantTimeCompare(presented[:], want[:])
	}
	return ok == 1
}

// readTokenFile returns the trimmed content of a token file. An empty path
// yields no token and no error; a file that cannot be opened or read is an
// error; content over maxTokenFileBytes is unusable and yields no token.
func readTokenFile(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTokenFileBytes {
		return nil, nil
	}
	return []byte(strings.TrimSpace(string(data))), nil
}
