package githubapp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

var (
	credKeyOnce [2]sync.Once
	credKeys    [2]*rsa.PrivateKey
)

func credKey(i int) *rsa.PrivateKey {
	credKeyOnce[i].Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		credKeys[i] = k
	})
	return credKeys[i]
}

func credPEM(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func credStore(t *testing.T) Store {
	return Store{Dir: filepath.Join(t.TempDir(), "github-apps")}
}

func credRegister(t *testing.T, s Store, owner string, appID int64, key int) {
	t.Helper()
	credRegisterType(t, s, owner, appID, key, OwnerTypeOrganization)
}

func credRegisterType(t *testing.T, s Store, owner string, appID int64, key int, ownerType string) {
	t.Helper()
	reg := Registration{AppID: appID, Slug: "kestrelynx-test", Owner: owner, OwnerType: ownerType}
	if err := s.SavePending(reg, credPEM(credKey(key))); err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(reg); err != nil {
		t.Fatal(err)
	}
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeIssuer stands in for *github.AppAPI. Installation IDs are 100 plus the
// number of owners seen so far; tokens are numbered.
type fakeIssuer struct {
	clock *fakeClock

	mu       sync.Mutex
	instErr  error
	tokErr   error
	ids      map[string]int64
	instN    int
	tokN     int
	jwts     []string
	owners   []string
	types    []string
	tokIDs   []int64
	blockID  int64         // InstallationToken for this ID waits on release
	release  chan struct{} // closed to let blocked calls go on
	entered  chan struct{} // receives once per call that blocks
	lifetime time.Duration

	perms   map[string]string // what each installation access token is granted
	app     github.AppInfo    // what App answers
	appErr  error
	appN    int
	appJWTs []string
}

func newFakeIssuer(clock *fakeClock) *fakeIssuer {
	return &fakeIssuer{clock: clock, ids: map[string]int64{}, lifetime: time.Hour, entered: make(chan struct{}, 64)}
}

func (f *fakeIssuer) Installation(ctx context.Context, jwt, owner, ownerType string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instN++
	f.jwts = append(f.jwts, jwt)
	f.owners = append(f.owners, owner)
	f.types = append(f.types, ownerType)
	if f.instErr != nil {
		return 0, f.instErr
	}
	id, ok := f.ids[owner]
	if !ok {
		id = int64(100 + len(f.ids))
		f.ids[owner] = id
	}
	return id, nil
}

func (f *fakeIssuer) InstallationToken(ctx context.Context, jwt string, id int64) (github.InstallationToken, error) {
	f.mu.Lock()
	f.tokN++
	n := f.tokN
	f.jwts = append(f.jwts, jwt)
	f.tokIDs = append(f.tokIDs, id)
	perms := f.perms
	err, block, release := f.tokErr, f.blockID == id && f.release != nil, f.release
	f.mu.Unlock()
	if block {
		f.entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return github.InstallationToken{}, ctx.Err()
		}
	}
	if err != nil {
		return github.InstallationToken{}, err
	}
	if err := ctx.Err(); err != nil {
		return github.InstallationToken{}, err
	}
	return github.InstallationToken{
		Token:       github.Token(fmt.Sprintf("tok-%d-%d", id, n)),
		ExpiresAt:   f.clock.Now().Add(f.lifetime),
		Permissions: perms,
	}, nil
}

func (f *fakeIssuer) App(ctx context.Context, jwt string) (github.AppInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appN++
	f.appJWTs = append(f.appJWTs, jwt)
	if f.appErr != nil {
		return github.AppInfo{}, f.appErr
	}
	return f.app, nil
}

func (f *fakeIssuer) setPerms(p map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.perms = p
}

func (f *fakeIssuer) counts() (inst, tok int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.instN, f.tokN
}

type credEnv struct {
	t     *testing.T
	store Store
	clock *fakeClock
	iss   *fakeIssuer
	c     *Credentials
}

func newCredEnv(t *testing.T, fallback github.Credentials) *credEnv {
	t.Helper()
	clock := &fakeClock{t: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)}
	e := &credEnv{t: t, store: credStore(t), clock: clock, iss: newFakeIssuer(clock)}
	e.c = NewCredentials(CredentialsOptions{Store: e.store, Fallback: fallback, Issuer: e.iss, Now: clock.Now})
	return e
}

func (e *credEnv) auth(owner string) (string, error) {
	return e.c.Authorization(context.Background(), owner)
}

func fallbackCreds() github.Credentials { return github.StaticCredentials("fb-secret", nil) }

func wantCredErr(t *testing.T, err error, contains string) *github.CredentialError {
	t.Helper()
	var ce *github.CredentialError
	if !errors.As(err, &ce) {
		t.Fatalf("error = %v, want a *CredentialError", err)
	}
	if !strings.Contains(ce.Reason, contains) {
		t.Fatalf("Reason = %q, want it to contain %q", ce.Reason, contains)
	}
	return ce
}

func TestCredentialsSelection(t *testing.T) {
	t.Run("empty owner", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		if a, err := e.auth(""); a != "Bearer fb-secret" || err != nil {
			t.Errorf("no registration: got %q, %v, want the fallback's", a, err)
		}
		credRegister(t, e.store, "acme", 7, 0)
		e.c.BeginCycle()
		if a, err := e.auth(""); a != "" || err != nil {
			t.Errorf("with a registration: got %q, %v", a, err)
		}
	})
	t.Run("malformed owner is refused without asking the fallback", func(t *testing.T) {
		fb := &countingFallback{}
		e := newCredEnv(t, fb)
		a, err := e.auth("bad owner!")
		if a != "" {
			t.Errorf("got %q", a)
		}
		wantCredErr(t, err, "not a valid account name")
		if !errors.Is(err, github.ErrAuthRequired) {
			t.Error("not ErrAuthRequired")
		}
		if _, ok, err := e.c.Registration("bad owner!"); ok || err == nil {
			t.Errorf("Registration of a malformed owner = %v, %v", ok, err)
		}
		if fb.calls != 0 {
			t.Errorf("the fallback was asked %d times", fb.calls)
		}
	})
	t.Run("unregistered uses the fallback as it answers", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		if a, err := e.auth("Acme"); a != "Bearer fb-secret" || err != nil {
			t.Errorf("got %q, %v", a, err)
		}
		e = newCredEnv(t, nil)
		if a, err := e.auth("acme"); a != "" || err != nil {
			t.Errorf("anonymous: got %q, %v", a, err)
		}
		boom := errors.New("fallback failed")
		e = newCredEnv(t, errFallback{boom})
		if _, err := e.auth("acme"); err != boom {
			t.Errorf("fallback error = %v", err)
		}
	})
	t.Run("lookup error", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		e.c.BeginCycle()
		appFile := filepath.Join(e.store.Dir, "acme", "app.json")
		good, err := os.ReadFile(appFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(appFile, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		a, err := e.auth("acme")
		if a != "" {
			t.Errorf("got %q", a)
		}
		wantCredErr(t, err, "unregister acme")
		if !errors.Is(err, github.ErrAuthRequired) {
			t.Error("not ErrAuthRequired")
		}
		// The same answer for the rest of the cycle, even once the file is fine.
		if err := os.WriteFile(appFile, good, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err2 := e.auth("acme"); err2 == nil {
			t.Error("the error was not kept for the cycle")
		}
		if _, _, err := e.c.Registration("acme"); err == nil {
			t.Error("Registration did not report the read error")
		}
		// The next cycle reads the repaired registration.
		e.c.BeginCycle()
		if a, err := e.auth("acme"); err != nil || !strings.HasPrefix(a, "Bearer tok-") {
			t.Errorf("after the next cycle: %q, %v", a, err)
		}
	})
	t.Run("registered", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "Acme", 7, 0)
		a, err := e.auth("acme")
		if err != nil || !strings.HasPrefix(a, "Bearer tok-") {
			t.Fatalf("got %q, %v", a, err)
		}
		if a2, _ := e.auth("ACME"); a2 != a {
			t.Errorf("owner case changed the token: %q", a2)
		}
		reg, ok, err := e.c.Registration("ACME")
		if err != nil || !ok || reg.AppID != 7 {
			t.Errorf("Registration = %+v, %v, %v", reg, ok, err)
		}
		if e.iss.owners[0] != "Acme" || e.iss.types[0] != OwnerTypeOrganization {
			t.Errorf("installation lookup used %q %q", e.iss.owners[0], e.iss.types[0])
		}
	})
	t.Run("issuing failure never falls back", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		e.iss.instErr = github.ErrInstallationNotFound
		a, err := e.auth("acme")
		if a != "" {
			t.Errorf("got %q", a)
		}
		wantCredErr(t, err, "not installed")
	})
	if !NewCredentials(CredentialsOptions{}).PerOwner() {
		t.Error("PerOwner is not true")
	}
}

type countingFallback struct{ calls int }

func (f *countingFallback) Authorization(context.Context, string) (string, error) {
	f.calls++
	return "Bearer counted", nil
}
func (f *countingFallback) Secrets() []string { return nil }
func (f *countingFallback) PerOwner() bool    { return false }

type errFallback struct{ err error }

func (e errFallback) Authorization(context.Context, string) (string, error) { return "", e.err }
func (e errFallback) Secrets() []string                                     { return nil }
func (e errFallback) PerOwner() bool                                        { return false }

func TestCredentialsTokenReuseAndExpiry(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	a1, err := e.auth("acme")
	if err != nil {
		t.Fatal(err)
	}
	e.c.BeginCycle()
	e.clock.Advance(54 * time.Minute)
	if a, _ := e.auth("acme"); a != a1 {
		t.Errorf("token was replaced early: %q", a)
	}
	e.clock.Advance(2 * time.Minute) // 56 minutes: inside the last five
	a2, err := e.auth("acme")
	if err != nil || a2 == a1 {
		t.Fatalf("got %q, %v; want a new token", a2, err)
	}
	if inst, tok := e.iss.counts(); inst != 1 || tok != 2 {
		t.Errorf("Installation called %d times and InstallationToken %d times; want 1 and 2", inst, tok)
	}
	if e.iss.tokIDs[0] != e.iss.tokIDs[1] {
		t.Errorf("installation ID changed: %v", e.iss.tokIDs)
	}
}

func TestCredentialsConcurrentIssuance(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	credRegister(t, e.store, "other", 8, 0)
	e.iss.mu.Lock()
	e.iss.ids["acme"], e.iss.ids["other"] = 100, 101
	e.iss.blockID = 100
	e.iss.release = make(chan struct{})
	e.iss.mu.Unlock()

	waiting := make(chan struct{}, 64)
	gateWaitHook = func() { waiting <- struct{}{} }
	t.Cleanup(func() { gateWaitHook = nil })

	const n = 16
	var wg sync.WaitGroup
	results := make([]string, n)
	errs := make([]error, n)
	start := func(i int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = e.auth("acme")
		}()
	}
	start(0)
	<-e.iss.entered // the issuance is under way and blocked
	for i := 1; i < n; i++ {
		start(i)
	}
	for i := 1; i < n; i++ {
		<-waiting // every other request is waiting for it
	}

	// Another owner is not made to wait.
	done := make(chan error, 1)
	go func() { _, err := e.auth("other"); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("other owner: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("another owner waited for a blocked issuance")
	}

	close(e.iss.release)
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil || results[i] != results[0] {
			t.Fatalf("request %d: %q, %v (first %q)", i, results[i], errs[i], results[0])
		}
	}
	e.iss.mu.Lock()
	defer e.iss.mu.Unlock()
	tokensFor100 := 0
	for _, id := range e.iss.tokIDs {
		if id == 100 {
			tokensFor100++
		}
	}
	if tokensFor100 != 1 {
		t.Errorf("InstallationToken was called %d times for one owner; want 1", tokensFor100)
	}
}

// A request waiting its turn leaves when its context ends; that is not a
// failure of the issuance in progress, nor remembered as one.
func TestCredentialsWaitingRequestCanLeave(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.mu.Lock()
	e.iss.ids["acme"] = 100
	e.iss.blockID = 100
	e.iss.release = make(chan struct{})
	e.iss.mu.Unlock()
	waiting := make(chan struct{}, 4)
	gateWaitHook = func() { waiting <- struct{}{} }
	t.Cleanup(func() { gateWaitHook = nil })

	first := make(chan error, 1)
	var firstAuth string
	go func() {
		var err error
		firstAuth, err = e.auth("acme")
		first <- err
	}()
	<-e.iss.entered

	ctx, cancel := context.WithCancel(context.Background())
	second := make(chan error, 1)
	go func() {
		_, err := e.c.Authorization(ctx, "acme")
		second <- err
	}()
	<-waiting
	cancel()
	wantCredErr(t, <-second, "ended")

	close(e.iss.release)
	if err := <-first; err != nil {
		t.Fatalf("the issuance in progress failed: %v", err)
	}
	if a, err := e.auth("acme"); err != nil || a != firstAuth {
		t.Errorf("after the waiter left: %q, %v (want %q)", a, err, firstAuth)
	}
	if inst, tok := e.iss.counts(); inst != 1 || tok != 1 {
		t.Errorf("issuer calls = %d, %d; want 1, 1", inst, tok)
	}
}

func TestCredentialsFailureIsKeptForTheCycle(t *testing.T) {
	e := newCredEnv(t, fallbackCreds())
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.tokErr = &github.RateLimitedError{RetryAfter: time.Minute}
	_, err1 := e.auth("acme")
	wantCredErr(t, err1, "rate limiting")
	_, err2 := e.auth("acme")
	if err2 == nil || err2.Error() != err1.Error() {
		t.Errorf("second answer = %v", err2)
	}
	if inst, tok := e.iss.counts(); inst != 1 || tok != 1 {
		t.Errorf("issuer called %d and %d times within one cycle; want 1 and 1", inst, tok)
	}
	e.iss.mu.Lock()
	e.iss.tokErr = nil
	e.iss.mu.Unlock()
	e.c.BeginCycle()
	a, err := e.auth("acme")
	if err != nil || !strings.HasPrefix(a, "Bearer tok-") {
		t.Fatalf("after the next cycle: %q, %v", a, err)
	}
	if inst, _ := e.iss.counts(); inst != 2 {
		t.Errorf("Installation called %d times; the next cycle must search again (want 2)", inst)
	}
}

// Once an issuance has started, its failure is the cycle's, whatever caused
// it, a cancelled context included.
func TestCredentialsCancelAfterIssuanceStartedIsRemembered(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.mu.Lock()
	e.iss.ids["acme"] = 100
	e.iss.blockID = 100
	e.iss.release = make(chan struct{})
	e.iss.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	res := make(chan error, 1)
	go func() {
		_, err := e.c.Authorization(ctx, "acme")
		res <- err
	}()
	<-e.iss.entered
	cancel()
	err1 := <-res
	wantCredErr(t, err1, "could be obtained from GitHub")

	// A bounded context keeps a wrongly repeated issuance from hanging.
	again, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if _, err := e.c.Authorization(again, "acme"); err == nil || err.Error() != err1.Error() {
		t.Fatalf("same cycle: %v", err)
	}
	if inst, tok := e.iss.counts(); inst != 1 || tok != 1 {
		t.Errorf("issuer calls = %d, %d within the cycle; want 1, 1", inst, tok)
	}
	e.iss.mu.Lock()
	e.iss.release = nil
	e.iss.mu.Unlock()
	e.c.BeginCycle()
	if a, err := e.auth("acme"); err != nil || !strings.HasPrefix(a, "Bearer tok-") {
		t.Fatalf("next cycle: %q, %v", a, err)
	}
	if inst, _ := e.iss.counts(); inst != 2 {
		t.Errorf("Installation called %d times; the next cycle must search again (want 2)", inst)
	}
}

func TestCredentialsRegistrationChanges(t *testing.T) {
	t.Run("removed", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		a1, _ := e.auth("acme")
		if !strings.HasPrefix(a1, "Bearer tok-") {
			t.Fatalf("got %q", a1)
		}
		if _, err := e.store.Remove("acme"); err != nil {
			t.Fatal(err)
		}
		// The store is not read again within the cycle.
		if a, _ := e.auth("acme"); a != a1 {
			t.Errorf("answer changed within the cycle: %q", a)
		}
		if _, ok, _ := e.c.Registration("acme"); !ok {
			t.Error("Registration changed within the cycle")
		}
		e.c.BeginCycle()
		if a, err := e.auth("acme"); a != "Bearer fb-secret" || err != nil {
			t.Errorf("after removal: %q, %v", a, err)
		}
		if _, ok, _ := e.c.Registration("acme"); ok {
			t.Error("still registered")
		}
	})
	for _, tc := range []struct {
		name  string
		appID int64
		key   int
	}{{"another app", 8, 0}, {"another key", 7, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCredEnv(t, nil)
			credRegister(t, e.store, "acme", 7, 0)
			a1, _ := e.auth("acme")
			if _, err := e.store.Remove("acme"); err != nil {
				t.Fatal(err)
			}
			credRegister(t, e.store, "acme", tc.appID, tc.key)
			e.c.BeginCycle()
			a2, err := e.auth("acme")
			if err != nil || a2 == a1 {
				t.Fatalf("got %q, %v; want a new token", a2, err)
			}
			if inst, tok := e.iss.counts(); inst != 2 || tok != 2 {
				t.Errorf("issuer calls = %d, %d; want 2, 2", inst, tok)
			}
		})
	}
	t.Run("same registration keeps the token", func(t *testing.T) {
		e := newCredEnv(t, nil)
		credRegister(t, e.store, "acme", 7, 0)
		a1, _ := e.auth("acme")
		e.c.BeginCycle()
		if a2, _ := e.auth("acme"); a2 != a1 {
			t.Errorf("token changed: %q", a2)
		}
		if inst, tok := e.iss.counts(); inst != 1 || tok != 1 {
			t.Errorf("issuer calls = %d, %d; want 1, 1", inst, tok)
		}
	})
}

func TestCredentialErrorsAreClassified(t *testing.T) {
	const inner = "INNER-ERROR-TEXT"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"unauthorized", fmt.Errorf("%w %s", github.ErrAppUnauthorized, inner), "clock"},
		{"not installed", fmt.Errorf("%w %s", github.ErrInstallationNotFound, inner), "not installed"},
		{"suspended", fmt.Errorf("%w %s", github.ErrInstallationSuspended, inner), "suspended"},
		{"rate limited", &github.RateLimitedError{RetryAfter: time.Hour}, "rate limiting"},
		{"status", &github.StatusError{Status: 502, Message: inner}, "HTTP 502"},
		{"connection", fmt.Errorf("dial: %w %s", context.DeadlineExceeded, inner), "could be obtained from GitHub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCredEnv(t, nil)
			credRegister(t, e.store, "acme", 7, 0)
			e.iss.instErr = tc.err
			_, err := e.auth("acme")
			ce := wantCredErr(t, err, tc.want)
			if strings.Contains(ce.Reason, inner) || strings.Contains(err.Error(), inner) {
				t.Errorf("the inner text is in the error: %v", err)
			}
			if !errors.Is(err, github.ErrAuthRequired) {
				t.Error("not ErrAuthRequired")
			}
			var se *github.StatusError
			if errors.Is(err, github.ErrRateLimited) || errors.As(err, &se) || errors.Is(err, context.DeadlineExceeded) {
				t.Error("the error unwraps to the inner error")
			}
			for _, v := range e.c.Secrets() {
				if strings.Contains(err.Error(), v) {
					t.Errorf("the error holds a secret")
				}
			}
		})
	}
}

func TestCredentialsSecrets(t *testing.T) {
	e := newCredEnv(t, fallbackCreds())
	credRegister(t, e.store, "acme", 7, 0)
	a, err := e.auth("acme")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimPrefix(a, "Bearer ")
	has := func(list []string, v string) bool {
		for _, s := range list {
			if s == v {
				return true
			}
		}
		return false
	}
	secrets := e.c.Secrets()
	if !has(secrets, "fb-secret") || !has(secrets, tok) || !has(secrets, e.iss.jwts[0]) {
		t.Fatalf("Secrets() = %d values, missing the fallback, the token or the JWT", len(secrets))
	}
	for i := range secrets {
		secrets[i] = "changed"
	}
	if s := e.c.Secrets(); !has(s, tok) || !has(s, "fb-secret") {
		t.Error("changing the returned slice changed the state")
	}

	// Past the expiry, the values stay until the next cycle begins.
	e.clock.Advance(2 * time.Hour)
	if !has(e.c.Secrets(), tok) {
		t.Error("an expired token left Secrets before BeginCycle")
	}
	e.c.BeginCycle()
	s := e.c.Secrets()
	if has(s, tok) || has(s, e.iss.jwts[0]) {
		t.Error("expired values stayed after BeginCycle")
	}
	if !has(s, "fb-secret") {
		t.Error("the fallback value was lost")
	}
}

func TestSignJWT(t *testing.T) {
	key := credKey(0)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	jwt, exp, err := signJWT(4242, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if !exp.Equal(now.Add(9 * time.Minute)) {
		t.Errorf("exp = %v", exp)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	enc := base64.RawURLEncoding
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("signature: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&credKey(1).PublicKey, crypto.SHA256, sum[:], sig); err == nil {
		t.Error("another key verifies the signature")
	}
	hdr, _ := enc.DecodeString(parts[0])
	if string(hdr) != `{"alg":"RS256","typ":"JWT"}` {
		t.Errorf("header = %s", hdr)
	}
	pl, _ := enc.DecodeString(parts[1])
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(pl, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "4242" || claims.Iat != now.Add(-time.Minute).Unix() || claims.Exp != now.Add(9*time.Minute).Unix() {
		t.Errorf("claims = %+v", claims)
	}
	if _, _, err := signJWT(0, key, now); err == nil {
		t.Error("app id 0 accepted")
	}
	if _, _, err := signJWT(1, nil, now); err == nil {
		t.Error("nil key accepted")
	}
}

func TestCredentialsAreNeverPrinted(t *testing.T) {
	e := newCredEnv(t, fallbackCreds())
	credRegister(t, e.store, "acme", 7, 0)
	a, err := e.auth("acme")
	if err != nil {
		t.Fatal(err)
	}
	tok := strings.TrimPrefix(a, "Bearer ")
	secrets := []string{tok, e.iss.jwts[0], "fb-secret"}
	for _, v := range []any{e.c, *e.c} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%d", "%q"} {
			out := fmt.Sprintf(f, v)
			for _, s := range secrets {
				if strings.Contains(out, s) {
					t.Errorf("%s of %T holds a secret", f, v)
				}
			}
		}
		var sb strings.Builder
		slog.New(slog.NewTextHandler(&sb, nil)).Info("x", slog.Any("c", v))
		slog.New(slog.NewJSONHandler(&sb, nil)).Info("x", slog.Any("c", v))
		if b, err := json.Marshal(v); err == nil {
			sb.Write(b)
		}
		for _, s := range secrets {
			if strings.Contains(sb.String(), s) {
				t.Errorf("slog or json of %T holds a secret", v)
			}
		}
	}
}

func TestCredentialsFailedRefreshDoesNotReuseTheOldID(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.mu.Lock()
	e.iss.ids["acme"] = 100
	e.iss.mu.Unlock()
	if _, err := e.auth("acme"); err != nil {
		t.Fatal(err)
	}
	e.c.BeginCycle()
	e.clock.Advance(56 * time.Minute) // the refresh is due
	e.iss.mu.Lock()
	e.iss.tokErr = &github.StatusError{Status: 500}
	e.iss.mu.Unlock()
	if _, err := e.auth("acme"); err == nil {
		t.Fatal("the refresh did not fail")
	}
	if _, err := e.auth("acme"); err == nil {
		t.Fatal("the failure was not kept")
	}
	if inst, tok := e.iss.counts(); inst != 1 || tok != 2 {
		t.Errorf("issuer calls = %d, %d; want 1, 2 (the failed refresh is not repeated in its cycle)", inst, tok)
	}
	e.iss.mu.Lock()
	e.iss.tokErr = nil
	e.iss.ids["acme"] = 200 // the installation was recreated
	e.iss.mu.Unlock()
	e.c.BeginCycle()
	if a, err := e.auth("acme"); err != nil || !strings.HasPrefix(a, "Bearer tok-200-") {
		t.Fatalf("next cycle: %q, %v", a, err)
	}
	if inst, _ := e.iss.counts(); inst != 2 {
		t.Errorf("Installation called %d times; want 2", inst)
	}
}

func TestCredentialsShortLivedTokenIsAFailure(t *testing.T) {
	for _, life := range []time.Duration{4 * time.Minute, 5 * time.Minute} {
		e := newCredEnv(t, nil)
		credRegister(t, e.store, "acme", 7, 0)
		e.iss.lifetime = life
		a, err := e.auth("acme")
		if a != "" {
			t.Errorf("lifetime %v: got %q", life, a)
		}
		ce := wantCredErr(t, err, "about to expire")
		if _, err2 := e.auth("acme"); err2 == nil || err2.Error() != err.Error() {
			t.Errorf("lifetime %v: not kept for the cycle: %v", life, err2)
		}
		if inst, tok := e.iss.counts(); inst != 1 || tok != 1 {
			t.Errorf("lifetime %v: issuer calls = %d, %d; want 1, 1", life, inst, tok)
		}
		for _, v := range e.c.Secrets() {
			if strings.Contains(ce.Reason, v) {
				t.Error("Reason holds a secret")
			}
		}
	}
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.lifetime = 6 * time.Minute
	if _, err := e.auth("acme"); err != nil {
		t.Errorf("a token with six minutes left was refused: %v", err)
	}
}

func TestCredentialsOwnerTypeChangeDiscardsTheInstallation(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegisterType(t, e.store, "acme", 7, 0, OwnerTypeOrganization)
	a1, err := e.auth("acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Remove("acme"); err != nil {
		t.Fatal(err)
	}
	credRegisterType(t, e.store, "acme", 7, 0, OwnerTypeUser) // same app and key
	e.c.BeginCycle()
	a2, err := e.auth("acme")
	if err != nil || a2 == a1 {
		t.Fatalf("got %q, %v; want a new token", a2, err)
	}
	if inst, tok := e.iss.counts(); inst != 2 || tok != 2 {
		t.Errorf("issuer calls = %d, %d; want 2, 2", inst, tok)
	}
	if e.iss.types[1] != OwnerTypeUser {
		t.Errorf("the installation was searched for as %q", e.iss.types[1])
	}
}

func TestCredentialsIdleOwnersAreDropped(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	credRegister(t, e.store, "broken", 8, 0)
	e.iss.mu.Lock()
	e.iss.ids["acme"], e.iss.ids["broken"] = 100, 101
	e.iss.mu.Unlock()
	for _, o := range []string{"acme", "broken", "nobody"} {
		e.auth(o)
	}
	if n := e.c.ownerCount(); n != 3 {
		t.Fatalf("%d owners have state; want 3", n)
	}
	e.c.BeginCycle()
	// "nobody" has no registration, so nothing is kept for it.
	if n := e.c.ownerCount(); n != 2 {
		t.Errorf("after a cycle: %d owners; want 2", n)
	}
	// A failed owner has neither a token nor an ID after the next failure.
	e.iss.mu.Lock()
	e.iss.tokErr = &github.StatusError{Status: 500}
	e.iss.mu.Unlock()
	e.clock.Advance(56 * time.Minute)
	e.c.BeginCycle()
	e.auth("broken")
	e.c.BeginCycle()
	if n := e.c.ownerCount(); n != 1 {
		t.Errorf("after a failure: %d owners; want 1 (acme keeps its ID)", n)
	}
	// An expired token is dropped but the ID is kept: no new search is needed.
	e.iss.mu.Lock()
	e.iss.tokErr = nil
	e.iss.mu.Unlock()
	e.clock.Advance(2 * time.Hour)
	e.c.BeginCycle()
	before, _ := e.iss.counts()
	if a, err := e.auth("acme"); err != nil || !strings.HasPrefix(a, "Bearer tok-") {
		t.Fatalf("%q, %v", a, err)
	}
	if after, _ := e.iss.counts(); after != before {
		t.Error("the installation was searched again")
	}
}

func TestCredentialsSecretsAcrossARefresh(t *testing.T) {
	e := newCredEnv(t, nil)
	credRegister(t, e.store, "acme", 7, 0)
	a1, err := e.auth("acme")
	if err != nil {
		t.Fatal(err)
	}
	tok1 := strings.TrimPrefix(a1, "Bearer ")
	jwt1 := e.iss.jwts[0]
	e.c.BeginCycle()
	e.clock.Advance(56 * time.Minute)
	a2, err := e.auth("acme")
	if err != nil || a2 == a1 {
		t.Fatalf("got %q, %v", a2, err)
	}
	tok2 := strings.TrimPrefix(a2, "Bearer ")
	jwt2 := e.iss.jwts[len(e.iss.jwts)-1]
	if jwt1 == jwt2 {
		t.Fatal("the JWT was not renewed")
	}
	has := func(v string) bool {
		for _, s := range e.c.Secrets() {
			if s == v {
				return true
			}
		}
		return false
	}
	for name, v := range map[string]string{"old token": tok1, "new token": tok2, "old JWT": jwt1, "new JWT": jwt2} {
		if !has(v) {
			t.Errorf("Secrets() lacks the %s", name)
		}
	}
	e.clock.Advance(5 * time.Minute) // the old token has expired, the new one has not
	e.c.BeginCycle()
	if has(tok1) || has(jwt1) {
		t.Error("the old values stayed after they expired")
	}
	if !has(tok2) {
		t.Error("the new token was dropped")
	}
}
