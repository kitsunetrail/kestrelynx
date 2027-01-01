package github_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
)

const (
	pxDefault = "px-default-credential"
	pxOwner   = "px-owner-credential"
	pxSHA     = "0123456789abcdef0123456789abcdef01234567"
)

// pxIssuer never issues: the requests of these tests are refused or answered
// before any installation access token is needed.
type pxIssuer struct{}

func (pxIssuer) Installation(context.Context, string, string, string) (int64, error) {
	return 0, github.ErrInstallationNotFound
}

func (pxIssuer) InstallationToken(context.Context, string, int64) (github.InstallationToken, error) {
	return github.InstallationToken{}, github.ErrInstallationNotFound
}

func pxRegister(t *testing.T, dir, owner string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	s := githubapp.Store{Dir: dir}
	reg := githubapp.Registration{AppID: 7, Slug: "px-app", Owner: owner, OwnerType: githubapp.OwnerTypeOrganization}
	if err := s.SavePending(reg, pemKey); err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(reg); err != nil {
		t.Fatal(err)
	}
}

// pxServer answers the renamed repository's old URL with a redirect to a URL
// that names no owner, and records the Authorization of the answered ones.
func pxServer(t *testing.T) (*httptest.Server, func() map[string]string) {
	t.Helper()
	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/repos/example/") {
			http.Redirect(w, r, "/repositories/42/git/ref/heads/main", http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + pxSHA + `"}}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]string{}
		for k, v := range got {
			out[k] = v
		}
		return out
	}
}

// pxRead reads the branch of a renamed repository with a client made now over
// creds, as the process makes one for each cycle.
func pxRead(t *testing.T, srv *httptest.Server, creds github.Credentials) error {
	t.Helper()
	c := github.New(github.Options{
		Credentials: creds,
		HTTPClient:  srv.Client(),
		AllowAddr:   func(ip net.IP, port string) bool { return ip.IsLoopback() },
	})
	c.SetBaseForTest(srv.URL)
	_, err := c.ResolveBranch(context.Background(), "example/app", "main")
	return err
}

func pxCreds(dir string, def github.Token, owners []github.OwnerToken) *githubapp.Credentials {
	return githubapp.NewCredentials(githubapp.CredentialsOptions{
		Store:    githubapp.Store{Dir: dir},
		Fallback: github.StaticCredentials(def, owners),
		Issuer:   pxIssuer{},
	})
}

func TestRenamedRepositoryWithNoRegistrationAndOneToken(t *testing.T) {
	srv, got := pxServer(t)
	creds := pxCreds(filepath.Join(t.TempDir(), "github-apps"), pxDefault, nil)
	creds.BeginCycle()
	if err := pxRead(t, srv, creds); err != nil {
		t.Fatalf("the redirect to a URL with no owner was refused: %v", err)
	}
	if a := got()["/repositories/42/git/ref/heads/main"]; a != "Bearer "+pxDefault {
		t.Errorf("Authorization after the redirect = %q, want the default token", a)
	}
}

func TestRenamedRepositoryWithNoRegistrationAndTokensOfOwners(t *testing.T) {
	srv, got := pxServer(t)
	creds := pxCreds(filepath.Join(t.TempDir(), "github-apps"), pxDefault, []github.OwnerToken{{Owner: "other", Token: pxOwner}})
	creds.BeginCycle()
	err := pxRead(t, srv, creds)
	if err == nil || !strings.Contains(err.Error(), "names no repository owner") {
		t.Fatalf("err = %v, want the redirect refused", err)
	}
	if _, reached := got()["/repositories/42/git/ref/heads/main"]; reached {
		t.Error("the redirect was followed")
	}
}

func TestRenamedRepositoryWithARegistrationIsRefused(t *testing.T) {
	srv, got := pxServer(t)
	dir := filepath.Join(t.TempDir(), "github-apps")
	pxRegister(t, dir, "acme")
	creds := pxCreds(dir, pxDefault, nil)
	creds.BeginCycle()
	if err := pxRead(t, srv, creds); err == nil || !strings.Contains(err.Error(), "names no repository owner") {
		t.Fatalf("err = %v, want the redirect refused", err)
	}
	if _, reached := got()["/repositories/42/git/ref/heads/main"]; reached {
		t.Error("the redirect was followed")
	}
}

func TestARegistrationMadeLaterChangesTheNextCycleOnly(t *testing.T) {
	srv, _ := pxServer(t)
	dir := filepath.Join(t.TempDir(), "github-apps")
	creds := pxCreds(dir, pxDefault, nil)
	creds.BeginCycle()
	if err := pxRead(t, srv, creds); err != nil {
		t.Fatalf("before the registration: %v", err)
	}
	pxRegister(t, dir, "acme")
	// Still the same cycle: what was looked at holds.
	if err := pxRead(t, srv, creds); err != nil {
		t.Errorf("in the cycle the registration was made: %v", err)
	}
	creds.BeginCycle()
	if err := pxRead(t, srv, creds); err == nil || !strings.Contains(err.Error(), "names no repository owner") {
		t.Errorf("next cycle: err = %v, want the redirect refused", err)
	}
}

func TestRenamedRepositoryIsRefusedWhenTheRegistrationsCannotBeLookedAt(t *testing.T) {
	srv, got := pxServer(t)
	root := t.TempDir()
	real := filepath.Join(root, "real")
	pxRegister(t, real, "acme")
	link := filepath.Join(root, "github-apps")
	if err := osSymlink(real, link); err != nil {
		t.Skipf("no symbolic links: %v", err)
	}
	creds := pxCreds(link, pxDefault, nil)
	creds.BeginCycle()
	// The read fails whichever way it is refused: no credential for the owner
	// of the first request, or the redirect to a URL with no owner.
	if err := pxRead(t, srv, creds); err == nil {
		t.Error("the read was sent with the fallback although the registrations could not be looked at")
	}
	if len(got()) != 0 {
		t.Errorf("requests reached the server: %v", got())
	}
}

func osSymlink(oldname, newname string) error { return os.Symlink(oldname, newname) }

// pxOKIssuer issues a token for every installation.
type pxOKIssuer struct{}

func (pxOKIssuer) Installation(context.Context, string, string, string) (int64, error) { return 5, nil }

func (pxOKIssuer) InstallationToken(context.Context, string, int64) (github.InstallationToken, error) {
	return github.InstallationToken{Token: "px-installation-token", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

// A cycle that began with no registration and found one on the way: what was
// sent as the app is not followed to a destination with no owner, and once
// the registration is found no request goes to such a destination with the
// default token either. Before it is found, another owner's redirect is read
// as it always was.
func TestRegistrationFoundInTheCycleKeepsTheDefaultTokenFromUnownedDestinations(t *testing.T) {
	var mu sync.Mutex
	hits := map[string][]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path] = append(hits[r.URL.Path], r.Header.Get("Authorization"))
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/acme/"):
			http.Redirect(w, r, "/repositories/43/git/ref/heads/main", http.StatusMovedPermanently)
		case strings.HasPrefix(r.URL.Path, "/repos/example/"):
			http.Redirect(w, r, "/repositories/42/git/ref/heads/main", http.StatusMovedPermanently)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + pxSHA + `"}}`))
		}
	}))
	t.Cleanup(srv.Close)
	hitsOf := func(path string) []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), hits[path]...)
	}
	dir := filepath.Join(t.TempDir(), "github-apps")
	creds := githubapp.NewCredentials(githubapp.CredentialsOptions{
		Store:    githubapp.Store{Dir: dir},
		Fallback: github.StaticCredentials(pxDefault, nil),
		Issuer:   pxOKIssuer{},
	})
	creds.BeginCycle()
	read := func(repo string) error {
		c := github.New(github.Options{
			Credentials: creds,
			HTTPClient:  srv.Client(),
			AllowAddr:   func(ip net.IP, port string) bool { return ip.IsLoopback() },
		})
		c.SetBaseForTest(srv.URL)
		_, err := c.ResolveBranch(context.Background(), repo, "main")
		return err
	}

	// Before any registration is found: read as before.
	if err := read("example/app"); err != nil {
		t.Fatalf("example before the registration: %v", err)
	}
	if got := hitsOf("/repositories/42/git/ref/heads/main"); len(got) != 1 || got[0] != "Bearer "+pxDefault {
		t.Fatalf("destination of example: Authorization %q, want the default token", got)
	}

	// An app is registered for acme in the middle of the cycle.
	pxRegister(t, dir, "acme")
	err := read("acme/app")
	if err == nil || !strings.Contains(err.Error(), "owner is not known") {
		t.Fatalf("acme: err = %v, want the redirect refused", err)
	}
	if got := hitsOf("/repos/acme/app/git/ref/heads/main"); len(got) != 1 || got[0] != "Bearer px-installation-token" {
		t.Errorf("the first request to acme: Authorization %q, want the app's token", got)
	}
	if got := hitsOf("/repositories/43/git/ref/heads/main"); len(got) != 0 {
		t.Errorf("the destination of acme's redirect was reached: %q", got)
	}

	// Once a registration was found, no destination with no owner is read.
	if err := read("example/app"); err == nil {
		t.Error("example after the registration was found: the redirect was followed")
	}
	if got := hitsOf("/repositories/42/git/ref/heads/main"); len(got) != 1 {
		t.Errorf("the destination of example was reached %d times, want only the first", len(got))
	}
}

func (pxIssuer) App(context.Context, string) (github.AppInfo, error) {
	return github.AppInfo{}, github.ErrAppUnauthorized
}

func (pxOKIssuer) App(context.Context, string) (github.AppInfo, error) {
	return github.AppInfo{Slug: "px-app"}, nil
}
