package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
)

const (
	testDefaultCred = "default-credential-value"
	testOwnerCred   = "owner-credential-value"
)

func authTestConfig(t *testing.T) config.RemediationConfig {
	t.Helper()
	return config.RemediationConfig{
		Enabled:    true,
		StorageDir: t.TempDir(),
		GitHub: config.RemediationGitHubConfig{
			Token:  config.Secret(testDefaultCred),
			Tokens: []config.RemediationGitHubToken{{Owner: "Acme", Token: config.Secret(testOwnerCred)}},
		},
		Mappings: []config.RemediationMapping{
			{Workload: "compose/a/web", Repository: "ACME/web"},
			{Workload: "compose/a/api", Repository: "acme/api"},
			{Workload: "compose/b/db", Repository: "Zeta/db"},
			{Workload: "compose/c/x", Repository: "beta/x"},
		},
	}
}

var (
	authKeyOnce sync.Once
	authKey     *rsa.PrivateKey
	authKeyErr  error
)

// authTestKey is the one RSA key the tests of this package register apps
// with: which key an app has does not matter to them, and making one is slow.
func authTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	authKeyOnce.Do(func() { authKey, authKeyErr = rsa.GenerateKey(rand.Reader, 2048) })
	if authKeyErr != nil {
		t.Fatal(authKeyErr)
	}
	return authKey
}

func authTestRegister(t *testing.T, dir, owner, slug string) {
	t.Helper()
	k := authTestKey(t)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	s := githubapp.Store{Dir: filepath.Join(dir, githubAuthDirName)}
	reg := githubapp.Registration{AppID: 7, Slug: slug, Owner: owner, OwnerType: githubapp.OwnerTypeOrganization}
	if err := s.SavePending(reg, pemKey); err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(reg); err != nil {
		t.Fatal(err)
	}
}

func authLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

func TestMappingOwnersAreLowerCaseDistinctAndSorted(t *testing.T) {
	got := mappingOwners(authTestConfig(t).Mappings)
	if want := []string{"acme", "beta", "zeta"}; !reflect.DeepEqual(got, want) {
		t.Errorf("owners = %v, want %v", got, want)
	}
}

func TestTokenKindFollowsWhatTheCredentialsChoose(t *testing.T) {
	g := config.RemediationGitHubConfig{
		Token:  config.Secret(testDefaultCred),
		Tokens: []config.RemediationGitHubToken{{Owner: "Acme", Token: config.Secret(testOwnerCred)}, {Owner: "empty", Token: ""}},
	}
	for owner, want := range map[string]string{"acme": authOwnerToken, "ACME": authOwnerToken, "empty": authDefaultToken, "other": authDefaultToken} {
		if got := tokenKind(g, owner); got != want {
			t.Errorf("tokenKind(%s) = %q, want %q", owner, got, want)
		}
	}
	if got := tokenKind(config.RemediationGitHubConfig{}, "x"); got != authAnonymous {
		t.Errorf("without tokens: %q", got)
	}
}

func TestGitHubAuthLogsWhatEachOwnerIsSentWithAndWhenItChanges(t *testing.T) {
	rc := authTestConfig(t)
	a := newGitHubAuthWith(rc, &notInstalledIssuer{})
	log, buf := authLogger()

	a.beginCycle(context.Background(), log)
	first := buf.String()
	for _, want := range []string{
		`owner=acme auth="owner token"`,
		`owner=beta auth="default token"`,
		`owner=zeta auth="default token"`,
	} {
		if !strings.Contains(first, want) {
			t.Errorf("first cycle: log lacks %q:\n%s", want, first)
		}
	}
	if strings.Contains(first, "level=WARN") {
		t.Errorf("the first cycle compared with nothing:\n%s", first)
	}
	if strings.Index(first, "owner=acme") > strings.Index(first, "owner=beta") || strings.Index(first, "owner=beta") > strings.Index(first, "owner=zeta") {
		t.Errorf("owners are not in name order:\n%s", first)
	}

	// Nothing changed: no warning.
	buf.Reset()
	a.beginCycle(context.Background(), log)
	if strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("unchanged cycle warned:\n%s", buf.String())
	}

	// An app is registered for acme: it is picked up at the next cycle.
	authTestRegister(t, rc.StorageDir, "acme", "first-app")
	buf.Reset()
	a.beginCycle(context.Background(), log)
	out := buf.String()
	if !strings.Contains(out, `owner=acme auth=app app=first-app`) {
		t.Errorf("no app line:\n%s", out)
	}
	warn := lineWith(out, `msg="github credentials changed"`)
	if !strings.Contains(warn, "level=WARN") {
		t.Errorf("the change is not a warning: %s", warn)
	}
	for _, want := range []string{"owner=acme", `from="owner token"`, "to=app", "to_app=first-app"} {
		if !strings.Contains(warn, want) {
			t.Errorf("warning lacks %q: %s", want, warn)
		}
	}
	if n := strings.Count(out, `msg="github credentials changed"`); n != 1 {
		t.Errorf("%d warnings, want 1 (only acme changed):\n%s", n, out)
	}

	// The app's slug changes.
	if err := os.RemoveAll(filepath.Join(rc.StorageDir, githubAuthDirName)); err != nil {
		t.Fatal(err)
	}
	authTestRegister(t, rc.StorageDir, "acme", "second-app")
	buf.Reset()
	a.beginCycle(context.Background(), log)
	warn = lineWith(buf.String(), `msg="github credentials changed"`)
	for _, want := range []string{"owner=acme", "from=app", "from_app=first-app", "to=app", "to_app=second-app"} {
		if !strings.Contains(warn, want) {
			t.Errorf("slug change: warning lacks %q: %s", want, warn)
		}
	}

	// A registration that cannot be read.
	if err := os.WriteFile(filepath.Join(rc.StorageDir, githubAuthDirName, "acme", "app.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	a.beginCycle(context.Background(), log)
	out = buf.String()
	if !strings.Contains(out, "owner=acme auth=error") || !strings.Contains(lineWith(out, `msg="github credentials changed"`), "to=error") {
		t.Errorf("unreadable registration:\n%s", out)
	}

	for _, secret := range []string{testDefaultCred, testOwnerCred} {
		if strings.Contains(out, secret) || strings.Contains(first, secret) {
			t.Errorf("the log holds a token")
		}
	}
}

func TestGitHubAuthWithoutTokensIsAnonymous(t *testing.T) {
	rc := authTestConfig(t)
	rc.GitHub = config.RemediationGitHubConfig{}
	a := newGitHubAuth(rc)
	log, buf := authLogger()
	a.beginCycle(context.Background(), log)
	if !strings.Contains(buf.String(), "owner=acme auth=anonymous") {
		t.Errorf("log:\n%s", buf.String())
	}
}

func lineWith(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return ""
}

// notInstalledIssuer refuses every installation, and counts the lookups.
type notInstalledIssuer struct {
	mu    sync.Mutex
	calls int
}

func (i *notInstalledIssuer) Installation(context.Context, string, string, string) (int64, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.calls++
	return 0, github.ErrInstallationNotFound
}

func (i *notInstalledIssuer) InstallationToken(context.Context, string, int64) (github.InstallationToken, error) {
	return github.InstallationToken{}, github.ErrInstallationNotFound
}

func (i *notInstalledIssuer) App(context.Context, string) (github.AppInfo, error) {
	return github.AppInfo{}, github.ErrAppUnauthorized
}

func (i *notInstalledIssuer) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.calls
}

// The clients the process builds in a cycle choose their credentials in that
// cycle: an app registered between two cycles is used by the clients of the
// second. The reads are made with a context that is already canceled, so
// nothing goes out: the credentials are chosen before the request is sent,
// and what they choose shows in the error.
func TestPlanClientsUseTheAppFromTheCycleAfterItIsRegistered(t *testing.T) {
	rc := config.RemediationConfig{
		Enabled:    true,
		StorageDir: t.TempDir(),
		GitHub:     config.RemediationGitHubConfig{Token: config.Secret(testDefaultCred)},
		Limits:     config.RemediationLimits{NewPRsPerCycle: 1, OpenPRs: 1},
		Mappings: []config.RemediationMapping{
			{Workload: "compose/p/web", Repository: "ex/deploy", BaseBranch: "main", Compose: &config.RemediationComposeSource{Path: "c.yml", Service: "web"}},
		},
		PullRequests: config.RemediationPullRequestsConfig{Enabled: true},
	}
	iss := &notInstalledIssuer{}
	auth := newGitHubAuthWith(rc, iss)
	pc := buildPlanConfig(config.Config{Remediation: rc}, auth)
	log, _ := authLogger()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	auth.beginCycle(context.Background(), log)
	_, err := pc.NewGitHub().ResolveBranch(ctx, "ex/deploy", "main")
	if !errors.Is(err, context.Canceled) || iss.count() != 0 {
		t.Fatalf("before the registration: err = %v, installation lookups = %d, want the default token to be chosen", err, iss.count())
	}

	authTestRegister(t, rc.StorageDir, "ex", "ex-app")
	auth.beginCycle(context.Background(), log)
	_, err = pc.NewGitHub().ResolveBranch(ctx, "ex/deploy", "main")
	var ce *github.CredentialError
	if !errors.As(err, &ce) || iss.count() == 0 || !strings.Contains(ce.Reason, "not installed") {
		t.Fatalf("after the registration: err = %v, installation lookups = %d, want the app to be chosen", err, iss.count())
	}

	// The clients of the pull request and rebuild stages are built over the
	// same credentials, in the cycle.
	if _, err := pc.PullRequests.NewStage(fakeResolver{}); err != nil {
		t.Errorf("pull request stage: %v", err)
	}
}

// The pull requests the registered apps switched on are never written with a
// token of the configuration: when the registration is gone before the
// credentials of the cycle read it, the requests of the owner fail where the
// credentials under them would send the token.
func TestAppCredentialsNeverSendATokenOfTheConfiguration(t *testing.T) {
	rc := config.RemediationConfig{
		StorageDir: t.TempDir(),
		GitHub:     config.RemediationGitHubConfig{Token: config.Secret(testDefaultCred)},
	}
	iss := &notInstalledIssuer{}
	auth := newGitHubAuthWith(rc, iss)
	creds := appCredentials{auth.creds}
	log, _ := authLogger()
	ctx := context.Background()

	// Registered when the cycle was decided, removed before its requests.
	authTestRegister(t, rc.StorageDir, "acme", "acme-app")
	if removed, err := githubAppStore(rc).Remove("acme"); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	auth.beginCycle(ctx, log)
	a, err := creds.Authorization(ctx, "acme")
	var ce *github.CredentialError
	if !errors.As(err, &ce) || a != "" || !strings.Contains(ce.Reason, "no GitHub App is registered") {
		t.Fatalf("without a registration: %v, want a credential error and nothing to send", err)
	}
	if strings.Contains(err.Error(), testDefaultCred) {
		t.Error("the error holds the token")
	}
	if under, err := auth.creds.Authorization(ctx, "acme"); err != nil || !strings.Contains(under, testDefaultCred) {
		t.Fatalf("the credentials under them: %v, want the token of the configuration to be chosen", err)
	}
	if iss.count() != 0 {
		t.Errorf("%d installation lookups without a registration", iss.count())
	}

	// With the registration the owner is sent as the app.
	authTestRegister(t, rc.StorageDir, "acme", "acme-app")
	auth.beginCycle(ctx, log)
	_, err = creds.Authorization(ctx, "acme")
	if !errors.As(err, &ce) || iss.count() == 0 || !strings.Contains(ce.Reason, "not installed") {
		t.Fatalf("with a registration: err = %v, installation lookups = %d, want the app to be chosen", err, iss.count())
	}
}

// A cycle that has its pull requests on by the registered apps is marked so,
// and builds its stage over credentials that send as an app only; one that
// has them written on is not.
func TestPlanCycleMarksPullRequestsTheAppsSwitchedOn(t *testing.T) {
	for name, explicit := range map[string]bool{"left out": false, "written on": true} {
		t.Run(name, func(t *testing.T) {
			p, _ := cycleSetup(t, func(rc *config.RemediationConfig) {
				rc.GitHub.Token = config.Secret(testDefaultCred)
				rc.Limits = config.RemediationLimits{NewPRsPerCycle: 1, OpenPRs: 1}
				rc.Mappings = append(rc.Mappings, cycleMapping(0, "acme/app"))
				if explicit {
					rc.Enabled, rc.EnabledUnset = true, false
					rc.PullRequests = config.RemediationPullRequestsConfig{Enabled: true}
				}
			})
			authTestRegister(t, p.cfg.Remediation.StorageDir, "acme", "acme-app")
			_, st := p.choose()
			if !st.rc.PullRequests.Enabled || st.appsOnly == explicit {
				t.Fatalf("pull requests %v, by the apps alone %v", st.rc.PullRequests.Enabled, st.appsOnly)
			}
		})
	}
}
