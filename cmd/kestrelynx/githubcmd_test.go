package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
)

const (
	cmdOwner      = "example-user"
	cmdCode       = "code_0123456789-abcdef"
	cmdMarkerPEM  = "MARKER-PRIVATE-KEY-BODY"
	cmdStateBytes = "0123456789abcdef0123456789abcdef"
)

var (
	cmdKeyOnce sync.Once
	cmdKeyPEM  string
)

// testKeyPEM is one RSA key, made once, in PEM.
func testKeyPEM(t *testing.T) string {
	t.Helper()
	cmdKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		cmdKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	})
	return cmdKeyPEM
}

func cmdState() string { return base64.RawURLEncoding.EncodeToString([]byte(cmdStateBytes)) }

// fakeGitHub answers the three calls the subcommand makes.
type fakeGitHub struct {
	ownerType string
	ownerErr  error
	app       github.ManifestApp
	convErr   error
	// installs are the answers of Installation in turn; the last one repeats.
	installs []error

	ownerCalls, convCalls, installCalls int
	gotCode                             string
	gotOwner, gotType                   string
	jwts                                []string
	onInstall                           func(n int)
}

func (f *fakeGitHub) OwnerType(ctx context.Context, owner string) (string, error) {
	f.ownerCalls++
	return f.ownerType, f.ownerErr
}

func (f *fakeGitHub) ConvertManifest(ctx context.Context, code string) (github.ManifestApp, error) {
	f.convCalls++
	f.gotCode = code
	return f.app, f.convErr
}

func (f *fakeGitHub) Installation(ctx context.Context, jwt, owner, ownerType string) (int64, error) {
	f.installCalls++
	f.gotOwner, f.gotType = owner, ownerType
	f.jwts = append(f.jwts, jwt)
	if f.onInstall != nil {
		f.onInstall(f.installCalls)
	}
	if len(f.installs) == 0 {
		return 7, nil
	}
	i := f.installCalls - 1
	if i >= len(f.installs) {
		i = len(f.installs) - 1
	}
	if f.installs[i] != nil {
		return 0, f.installs[i]
	}
	return 7, nil
}

type harness struct {
	c      *githubCommand
	api    *fakeGitHub
	out    *bytes.Buffer
	errb   *bytes.Buffer
	store  githubapp.Store
	slept  []time.Duration
	clock  time.Time
	pasted string
	pem    string
}

func goodApp(t *testing.T, pemText string) github.ManifestApp {
	return github.ManifestApp{
		ID: 4242, Slug: "kestrelynx-example-user", OwnerLogin: "Example-User", OwnerType: "User",
		Permissions: map[string]string{"contents": "write", "pull_requests": "write", "actions": "write", "metadata": "read"},
		PEM:         github.Token(pemText),
	}
}

// newHarness makes a command over fakes. The input is the lines the user
// types; "<paste>" stands for the line the page would show.
func newHarness(t *testing.T, rc config.RemediationConfig, input string) *harness {
	t.Helper()
	rc.StorageDir = t.TempDir()
	h := &harness{out: &bytes.Buffer{}, errb: &bytes.Buffer{}, clock: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	h.pem = testKeyPEM(t)
	h.pasted = cmdState() + "." + cmdCode
	h.api = &fakeGitHub{ownerType: "User", app: goodApp(t, h.pem)}
	h.store = githubAppStore(rc)
	h.c = &githubCommand{
		rc: rc, store: h.store, api: h.api, pages: githubAppPages,
		in:  strings.NewReader(strings.ReplaceAll(input, "<paste>", h.pasted)),
		out: h.out, errw: h.errb,
		now:  func() time.Time { return h.clock },
		rand: strings.NewReader(cmdStateBytes),
	}
	h.c.sleep = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		h.slept = append(h.slept, d)
		h.clock = h.clock.Add(d)
		return nil
	}
	return h
}

func prConfig(owners ...string) config.RemediationConfig {
	rc := config.RemediationConfig{Enabled: true}
	rc.PullRequests.Enabled = true
	for _, o := range owners {
		rc.Mappings = append(rc.Mappings, config.RemediationMapping{Workload: "compose/p/" + o, Repository: o + "/app"})
	}
	return rc
}

func (h *harness) all() string { return h.out.String() + h.errb.String() }

func (h *harness) mustNotShow(t *testing.T, secrets ...string) {
	t.Helper()
	for _, s := range append(secrets, cmdCode, h.pasted, cmdMarkerPEM, h.pem) {
		if s != "" && strings.Contains(h.all(), s) {
			t.Errorf("the output shows %q", s)
		}
	}
	for _, j := range h.api.jwts {
		if strings.Contains(h.all(), j) {
			t.Error("the output shows a JWT")
		}
	}
}

func (h *harness) pending(t *testing.T) bool {
	t.Helper()
	_, _, ok, err := h.store.Pending(cmdOwner)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func (h *harness) registered(t *testing.T) bool {
	t.Helper()
	_, _, ok, err := h.store.Lookup(cmdOwner)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestGitHubCommandRequested(t *testing.T) {
	for args, want := range map[string]bool{"github register x": true, "github": true, "": false, "-config x": false, "sensor": false, "register github": false} {
		if got := githubCommandRequested(strings.Fields(args)); got != want {
			t.Errorf("githubCommandRequested(%q) = %v; want %v", args, got, want)
		}
	}
}

func TestParseGitHubArgs(t *testing.T) {
	for _, tc := range []struct {
		args      string
		exit      int
		done      bool
		action    string
		owner     string
		configArg string
	}{
		{"", 2, true, "", "", ""},
		{"login", 2, true, "", "", ""},
		{"register", 2, true, "", "", ""},
		{"register a b", 2, true, "", "", ""},
		{"register -bogus a", 2, true, "", "", ""},
		{"register bad_owner", 2, true, "", "", ""},
		{"unregister -config", 2, true, "", "", ""},
		{"register -h", 0, true, "", "", ""},
		{"register example-user", 0, false, "register", "example-user", "/etc/kestrelynx/config.yml"},
		{"unregister -config /x.yml example-user", 0, false, "unregister", "example-user", "/x.yml"},
	} {
		var errb bytes.Buffer
		a, exit, done := parseGitHubArgs(strings.Fields(tc.args), &errb)
		if exit != tc.exit || done != tc.done {
			t.Errorf("%q: exit %d done %v; want %d %v", tc.args, exit, done, tc.exit, tc.done)
			continue
		}
		if done && exit == 2 && !strings.Contains(errb.String(), "usage") && !strings.Contains(errb.String(), "not a valid") && !strings.Contains(errb.String(), "flag") {
			t.Errorf("%q: nothing says what is wrong: %q", tc.args, errb.String())
		}
		if !done && (a.action != tc.action || a.owner != tc.owner || a.configPath != tc.configArg) {
			t.Errorf("%q: parsed %+v", tc.args, a)
		}
	}
}

func TestRunGitHubCommandExitCodes(t *testing.T) {
	var out, errb bytes.Buffer
	if got := runGitHubCommand(nil, strings.NewReader(""), &out, &errb); got != 2 {
		t.Errorf("no arguments: exit %d", got)
	}
	if got := runGitHubCommand([]string{"register", "-config", filepath.Join(t.TempDir(), "missing.yml"), cmdOwner}, strings.NewReader(""), &out, &errb); got != 1 {
		t.Errorf("a missing config file: exit %d", got)
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q", out.String())
	}
}

// startFragment reads the three values of the start address in the output.
func startFragment(t *testing.T, out string) url.Values {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "/start/#") {
			continue
		}
		_, frag, _ := strings.Cut(line, "#")
		v, err := url.ParseQuery(frag)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	t.Fatalf("no start address in %q", out)
	return nil
}

func writeFileForTest(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

func TestRegisterFlow(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.onInstall = func(n int) {
		if h.registered(t) {
			t.Error("registered before the installation was seen")
		}
		if !h.pending(t) {
			t.Error("not saved while the installation is awaited")
		}
	}
	h.api.installs = []error{github.ErrInstallationNotFound, github.ErrInstallationNotFound, nil}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	v := startFragment(t, h.out.String())
	if len(v["state"]) != 1 || len(v["state"][0]) != 43 || v.Get("state") != cmdState() || v.Get("owner") != cmdOwner || v.Get("type") != "User" || len(v) != 3 {
		t.Errorf("start address values = %v", v)
	}
	if !strings.Contains(h.out.String(), "https://kestrelynx.dev/github-app/start/#state=") {
		t.Errorf("the start address is not under the default pages: %s", h.out.String())
	}
	if !strings.Contains(h.out.String(), "https://github.com/apps/kestrelynx-example-user/installations/new") {
		t.Error("no install link")
	}
	if !strings.Contains(h.out.String(), "Do not install the app yet") {
		t.Error("no note to wait with the installation")
	}
	if h.api.gotCode != cmdCode || h.api.ownerCalls != 1 || h.api.convCalls != 1 || h.api.installCalls != 3 {
		t.Errorf("calls: code %q owner %d convert %d install %d", h.api.gotCode, h.api.ownerCalls, h.api.convCalls, h.api.installCalls)
	}
	if h.pending(t) || !h.registered(t) {
		t.Error("the registration was not made final")
	}
	if len(h.slept) != 2 || h.slept[0] != 5*time.Second {
		t.Errorf("waits = %v", h.slept)
	}
	h.mustNotShow(t)
	reg, key, _, _ := h.store.Lookup(cmdOwner)
	if reg.AppID != 4242 || reg.Slug != "kestrelynx-example-user" || reg.OwnerType != "User" || key.RSA() == nil {
		t.Errorf("registration = %+v", reg)
	}
}

func TestRegisterOrganizationStartAddress(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.ownerType = "Organization"
	h.api.app.OwnerType = "Organization"
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	if startFragment(t, h.out.String()).Get("type") != "Organization" {
		t.Error("type is not Organization")
	}
}

func TestRegisterUsesBuildPages(t *testing.T) {
	old := githubAppPages
	githubAppPages = "http://localhost:8765/"
	t.Cleanup(func() { githubAppPages = old })
	h3 := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h3.c.register(context.Background(), cmdOwner)
	if !strings.Contains(h3.out.String(), "http://localhost:8765/start/#state="+cmdState()) {
		t.Errorf("output = %s", h3.out.String())
	}
}

func TestRegisterOwnerLookupFailures(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.ownerErr = github.ErrAccountNotFound
	if got := h.c.register(context.Background(), cmdOwner); got != 1 || h.api.convCalls != 0 || strings.Contains(h.all(), "/start/#") {
		t.Errorf("exit %d, convert %d\n%s", got, h.api.convCalls, h.all())
	}
	h = newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.ownerErr = errors.New("network down")
	if got := h.c.register(context.Background(), cmdOwner); got != 1 || !strings.Contains(h.errb.String(), "network down") || strings.Contains(h.all(), "/start/#") {
		t.Errorf("exit %d\n%s", got, h.all())
	}
}

func TestRegisterPastedChecks(t *testing.T) {
	state := cmdState()
	for _, tc := range []struct {
		name, line, problem string
	}{
		{"too long", state + "." + strings.Repeat("a", 201), "too long"},
		{"much too long", strings.Repeat("a", 10000), "too long"},
		{"no dot", state + cmdCode, "no \".\""},
		{"bad characters", state + ".code with space", "characters"},
		{"second dot", state + ".co.de", "characters"},
		{"other state", strings.Repeat("A", 43) + "." + cmdCode, "not from this registration"},
		{"short state", "abc." + cmdCode, "not from this registration"},
		{"empty code", state + ".", "no code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, prConfig(cmdOwner), tc.line+"\n<paste>\n")
			if got := h.c.register(context.Background(), cmdOwner); got != 0 {
				t.Fatalf("exit %d\n%s", got, h.all())
			}
			if !strings.Contains(h.errb.String(), tc.problem) || !strings.Contains(h.errb.String(), "2 of 3 tries left") {
				t.Errorf("stderr = %q", h.errb.String())
			}
			if strings.Contains(h.all(), tc.line) && len(tc.line) > 5 {
				t.Error("the wrong input is echoed")
			}
			h.mustNotShow(t)
		})
	}
}

func TestRegisterThreeWrongLines(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "a\nb\nc\n<paste>\n")
	if got := h.c.register(context.Background(), cmdOwner); got != 1 {
		t.Errorf("exit %d", got)
	}
	if h.api.convCalls != 0 || h.pending(t) || !strings.Contains(h.errb.String(), "wrong 3 times") {
		t.Errorf("convert %d\n%s", h.api.convCalls, h.all())
	}
	if !strings.Contains(h.errb.String(), "https://github.com/settings/apps") {
		t.Error("no place to delete an app already made")
	}
}

func TestRegisterExpiredState(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	calls := 0
	t0 := h.clock
	h.c.now = func() time.Time {
		calls++
		if calls == 1 {
			return t0
		}
		return t0.Add(time.Hour + time.Second)
	}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 || h.api.convCalls != 0 {
		t.Errorf("exit %d convert %d", got, h.api.convCalls)
	}
	if !strings.Contains(h.errb.String(), "more than an hour") {
		t.Errorf("stderr = %q", h.errb.String())
	}
	h.mustNotShow(t)
}

func TestRegisterEndOfInput(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "")
	if got := h.c.register(context.Background(), cmdOwner); got != 1 || h.api.convCalls != 0 {
		t.Errorf("exit %d", got)
	}
	if !strings.Contains(h.errb.String(), "input ended") {
		t.Errorf("stderr = %q", h.errb.String())
	}
	// The input is not a terminal here: the way to run the command with one
	// is named.
	if !strings.Contains(h.errb.String(), "docker exec -it") || !strings.Contains(h.errb.String(), "kubectl exec -it") {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

// On a terminal the input ends when the user closes it; nothing about running
// the command with a terminal is said then.
func TestRegisterEndOfInputOnATerminal(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "")
	h.c.hide = func() (func(), error) { return func() {}, nil }
	if got := h.c.register(context.Background(), cmdOwner); got != 1 {
		t.Errorf("exit %d", got)
	}
	if e := h.errb.String(); !strings.Contains(e, "input ended") || strings.Contains(e, "exec -it") {
		t.Errorf("stderr = %q", e)
	}
}

func TestRegisterLastLineWithoutNewline(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "  <paste>  ")
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Errorf("exit %d\n%s", got, h.all())
	}
}

func TestRegisterInterruptedWhilePasting(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "")
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	h.c.in = pr
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	if got := h.c.register(ctx, cmdOwner); got != 1 || h.api.convCalls != 0 {
		t.Errorf("exit %d", got)
	}
	if !strings.Contains(h.errb.String(), "Interrupted") {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

func TestRegisterHidesTerminalInput(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	hidden, restored := 0, 0
	h.c.hide = func() (func(), error) {
		hidden++
		return func() { restored++ }, nil
	}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d", got)
	}
	if hidden != 1 || restored != 1 || !strings.Contains(h.out.String(), "not shown") {
		t.Errorf("hidden %d restored %d\n%s", hidden, restored, h.out.String())
	}
	h = newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.c.hide = func() (func(), error) { return nil, errors.New("no") }
	if got := h.c.register(context.Background(), cmdOwner); got != 0 || !strings.Contains(h.out.String(), "cannot be hidden") {
		t.Errorf("exit %d\n%s", got, h.out.String())
	}
}

func TestRegisterConvertFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"unusable code", github.ErrManifestCodeUnusable, "expired, was used already, or is wrong"},
		{"other", errors.New("connection reset"), "connection reset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
			h.api.convErr = tc.err
			if got := h.c.register(context.Background(), cmdOwner); got != 1 {
				t.Errorf("exit %d", got)
			}
			e := h.errb.String()
			if !strings.Contains(e, tc.want) || !strings.Contains(e, "Do not install") || !strings.Contains(e, "https://github.com/settings/apps") || !strings.Contains(e, "Delete GitHub App") {
				t.Errorf("stderr = %q", e)
			}
			if h.pending(t) || h.api.installCalls != 0 || strings.Contains(h.all(), "installations/new") {
				t.Error("the registration went on")
			}
			h.mustNotShow(t)
		})
	}
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.ownerType = "Organization"
	h.api.convErr = github.ErrManifestCodeUnusable
	h.c.register(context.Background(), cmdOwner)
	if !strings.Contains(h.errb.String(), "https://github.com/organizations/"+cmdOwner+"/settings/apps") {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

func TestRegisterConvertErrorHidesCode(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.convErr = fmt.Errorf("POST /app-manifests/%s/conversions failed", cmdCode)
	h.c.register(context.Background(), cmdOwner)
	h.mustNotShow(t)
}

func TestRegisterMismatchedApp(t *testing.T) {
	const userPage = "https://github.com/settings/apps/kestrelynx-example-user"
	for _, tc := range []struct {
		name      string
		askedType string // "" is User
		change    func(*fakeGitHub)
		want      string
		deleteAt  string
		signIn    bool
	}{
		{"owner", "", func(f *fakeGitHub) { f.app.OwnerLogin = "someone-else" }, "belongs to the account", userPage, true},
		{"owner of an organization", "Organization", func(f *fakeGitHub) {
			f.app.OwnerLogin = "someone-else"
			f.app.OwnerType = "Organization"
		}, "belongs to the account", "https://github.com/organizations/someone-else/settings/apps/kestrelynx-example-user", false},
		{"type", "", func(f *fakeGitHub) { f.app.OwnerType = "Organization" }, "account type",
			"https://github.com/organizations/Example-User/settings/apps/kestrelynx-example-user", false},
		{"owner and type", "", func(f *fakeGitHub) {
			f.app.OwnerLogin = "other-org"
			f.app.OwnerType = "Organization"
		}, "account type", "https://github.com/organizations/other-org/settings/apps/kestrelynx-example-user", true},
		{"owner that is not a name", "", func(f *fakeGitHub) { f.app.OwnerLogin = "not a name!" }, "belongs to the account",
			"the account the app was made in", true},
		{"type that is not a type", "", func(f *fakeGitHub) { f.app.OwnerType = "Bot" }, "account type",
			"the account the app was made in", false},
		{"extra permission", "", func(f *fakeGitHub) { f.app.Permissions["issues"] = "read" }, "was not asked for", userPage, false},
		{"missing permission", "", func(f *fakeGitHub) { delete(f.app.Permissions, "actions") }, "is missing", userPage, false},
		{"lower permission", "", func(f *fakeGitHub) { f.app.Permissions["contents"] = "read" }, "is \"read\", not \"write\"", userPage, false},
		{"events", "", func(f *fakeGitHub) { f.app.Events = []string{"push"} }, "subscribes to 1 events", userPage, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
			if tc.askedType != "" {
				h.api.ownerType = tc.askedType
				h.api.app.OwnerType = tc.askedType
			}
			tc.change(h.api)
			if got := h.c.register(context.Background(), cmdOwner); got != 1 {
				t.Errorf("exit %d", got)
			}
			e := h.errb.String()
			if !strings.Contains(e, tc.want) || !strings.Contains(e, "was not saved") || !strings.Contains(e, tc.deleteAt) {
				t.Errorf("stderr = %q", e)
			}
			if got := strings.Contains(e, "Sign in to GitHub as "+cmdOwner+" in the browser before you open the address, then register again."); got != tc.signIn {
				t.Errorf("sign-in line shown = %v", got)
			}
			if tc.deleteAt == userPage && strings.Contains(e, "organizations") {
				t.Errorf("stderr = %q", e)
			}
			if h.pending(t) || h.registered(t) || h.api.installCalls != 0 || strings.Contains(h.all(), "installations/new") {
				t.Error("the app was kept or its installation offered")
			}
			h.mustNotShow(t)
		})
	}
}

func TestRegisterSaveRaces(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.c.in = &racingInput{r: strings.NewReader(h.pasted + "\n"), before: func() {
		if err := h.store.SavePending(githubapp.Registration{AppID: 1, Slug: "other-app", Owner: cmdOwner, OwnerType: "User"}, []byte(h.pem)); err != nil {
			t.Error(err)
		}
	}}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 {
		t.Errorf("exit %d\n%s", got, h.all())
	}
	if !strings.Contains(h.errb.String(), "Another command saved an app for "+cmdOwner+" while this one was running, so the app made now was not saved.") || !strings.Contains(h.errb.String(), "https://github.com/settings/apps/kestrelynx-example-user") {
		t.Errorf("stderr = %q", h.errb.String())
	}
	// The other command's app only waits for its installation: nothing says
	// that the owner is registered.
	if strings.Contains(h.errb.String(), "registered") || h.registered(t) {
		t.Errorf("stderr = %q", h.errb.String())
	}
	if h.api.installCalls != 0 {
		t.Error("went on to the installation")
	}
}

// racingInput runs before once, when the first byte is asked for.
type racingInput struct {
	r      io.Reader
	before func()
	once   sync.Once
}

func (i *racingInput) Read(p []byte) (int, error) {
	i.once.Do(i.before)
	return i.r.Read(p)
}

func TestRegisterAlreadyRegistered(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	reg := githubapp.Registration{AppID: 1, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
	if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Promote(reg); err != nil {
		t.Fatal(err)
	}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 {
		t.Errorf("exit %d", got)
	}
	if h.api.ownerCalls != 0 || h.api.convCalls != 0 || !strings.Contains(h.errb.String(), "kestrelynx github unregister "+cmdOwner) {
		t.Errorf("owner %d convert %d\n%s", h.api.ownerCalls, h.api.convCalls, h.all())
	}
}

func TestRegisterDamagedRegistration(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	reg := githubapp.Registration{AppID: 1, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
	if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Promote(reg); err != nil {
		t.Fatal(err)
	}
	// A registered entry whose files cannot be read.
	damaged := filepath.Join(h.store.Dir, cmdOwner)
	if err := writeFileForTest(filepath.Join(damaged, "app.json"), "{not json"); err != nil {
		t.Fatal(err)
	}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 || h.api.convCalls != 0 {
		t.Errorf("exit %d", got)
	}
	if !strings.Contains(h.errb.String(), "kestrelynx github unregister "+cmdOwner) {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

func TestRegisterResumesPending(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "")
	reg := githubapp.Registration{AppID: 4242, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
	if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
		t.Fatal(err)
	}
	h.api.installs = []error{github.ErrInstallationNotFound, nil}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	if h.api.ownerCalls != 0 || h.api.convCalls != 0 || h.api.installCalls != 2 {
		t.Errorf("owner %d convert %d install %d", h.api.ownerCalls, h.api.convCalls, h.api.installCalls)
	}
	if strings.Contains(h.out.String(), "/start/#") || !strings.Contains(h.out.String(), "no new app is made") || !h.registered(t) {
		t.Errorf("output = %s", h.out.String())
	}
}

func TestAwaitInstallationTimeout(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.installs = []error{github.ErrInstallationNotFound}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 {
		t.Errorf("exit %d", got)
	}
	if !h.pending(t) || h.registered(t) {
		t.Error("the saved app was not kept as pending")
	}
	if h.api.installCalls != 180 {
		t.Errorf("%d checks in 15 minutes", h.api.installCalls)
	}
	distinct := map[string]bool{}
	for _, j := range h.api.jwts {
		distinct[j] = true
	}
	if len(distinct) != 2 {
		t.Errorf("%d different JWTs over 15 minutes; want 2", len(distinct))
	}
	e := h.errb.String()
	if !strings.Contains(e, "15 minutes") || !strings.Contains(e, "Run the same command again") || !strings.Contains(strings.ToLower(e), "unregister "+cmdOwner) {
		t.Errorf("stderr = %q", e)
	}
	h.mustNotShow(t)
}

func TestAwaitInstallationAppUnauthorized(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.installs = []error{github.ErrInstallationNotFound, github.ErrAppUnauthorized}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 || h.api.installCalls != 2 {
		t.Errorf("exit %d calls %d", got, h.api.installCalls)
	}
	if !strings.Contains(h.errb.String(), "clock") || !h.pending(t) {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

func TestAwaitInstallationTransientErrorIsToldOnce(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.installs = []error{errors.New("connection reset"), errors.New("connection reset"), errors.New("timeout"), nil}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	if n := strings.Count(h.out.String(), "could not be checked just now"); n != 1 {
		t.Errorf("told %d times", n)
	}
}

func TestAwaitInstallationSuspendedKeepsWaiting(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.installs = []error{github.ErrInstallationSuspended, github.ErrInstallationSuspended, nil}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d", got)
	}
	if strings.Count(h.out.String(), "suspended") != 1 {
		t.Errorf("output = %s", h.out.String())
	}
}

func TestAwaitInstallationInterrupted(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	ctx, cancel := context.WithCancel(context.Background())
	h.api.installs = []error{github.ErrInstallationNotFound}
	h.api.onInstall = func(n int) {
		if n == 2 {
			cancel()
		}
	}
	if got := h.c.register(ctx, cmdOwner); got != 1 {
		t.Errorf("exit %d", got)
	}
	if !h.pending(t) || h.registered(t) || !strings.Contains(h.errb.String(), "Run the same command again") {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

func TestAwaitInstallationInterruptedInTheWait(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "")
	reg := githubapp.Registration{AppID: 4242, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
	if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
		t.Fatal(err)
	}
	h.api.installs = []error{github.ErrInstallationNotFound}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	h.c.sleep = func(ctx context.Context, d time.Duration) error {
		close(entered)
		return sleepContext(ctx, time.Hour)
	}
	go func() {
		<-entered
		cancel()
	}()
	if got := h.c.register(ctx, cmdOwner); got != 1 {
		t.Errorf("exit %d", got)
	}
	select {
	case <-entered:
	default:
		t.Fatal("the wait was never entered")
	}
	if h.api.installCalls != 1 || !h.pending(t) || h.registered(t) {
		t.Errorf("checks %d", h.api.installCalls)
	}
	if !strings.Contains(h.errb.String(), "Stopped.") || !strings.Contains(h.errb.String(), "Run the same command again") {
		t.Errorf("stderr = %q", h.errb.String())
	}
}

// leftOut is a configuration that writes nothing about remediation.
func leftOut() config.RemediationConfig {
	return config.RemediationConfig{EnabledUnset: true, PullRequests: config.RemediationPullRequestsConfig{Unset: true}}
}

func TestAfterRegisterGuidance(t *testing.T) {
	withToken := prConfig(cmdOwner)
	withToken.GitHub.Token = "x"
	ownerToken := prConfig(cmdOwner)
	ownerToken.GitHub.Tokens = []config.RemediationGitHubToken{{Owner: "Example-User", Token: "t"}}
	readOnly := config.RemediationConfig{Enabled: true}
	readOnly.Mappings = []config.RemediationMapping{{Workload: "compose/p/s", Repository: cmdOwner + "/app", Dependencies: &config.RemediationDependenciesSource{}}}
	rebuild := config.RemediationConfig{Enabled: true}
	rebuild.Mappings = []config.RemediationMapping{{Workload: "compose/p/s", Repository: cmdOwner + "/app", Dockerfile: &config.RemediationDockerfileSource{}, RebuildWorkflow: "build.yml"}}
	disabled := prConfig(cmdOwner)
	disabled.Enabled = false

	for _, tc := range []struct {
		name string
		rc   config.RemediationConfig
		want []string
		not  []string
	}{
		{"pull requests, no token", prConfig(cmdOwner), []string{"KestreLynx makes fix plans and opens pull requests. No change of the configuration file and no restart is needed."}, []string{"stay off", "token of the configuration"}},
		{"rebuild, no token", rebuild, []string{"makes fix plans and starts the rebuild workflows. No change", "remediation.pull_requests.enabled is false"}, []string{"opens pull requests"}},
		{"default token", withToken, []string{"makes fix plans and opens pull requests.", "are sent with the app, not with the token of the configuration"}, []string{"stay off"}},
		{"owner token", ownerToken, []string{"makes fix plans and opens pull requests.", "not with the token of the configuration"}, []string{"stay off"}},
		{"read only", readOnly, []string{"KestreLynx makes fix plans. No change", "remediation.pull_requests.enabled is false in the configuration file, so no pull request is opened."}, []string{"opens pull requests", "token of the configuration", "rebuild"}},
		{"not mapped", prConfig("someone-else"), []string{"KestreLynx makes fix plans. No change", "Pull requests stay off until each of these owners of the mappings has a GitHub App, or a token in the configuration file:", "kestrelynx github register someone-else"}, []string{"opens pull requests", "pull_requests.enabled to true"}},
		{"remediation off", disabled, []string{"remediation.enabled is false", "the app is not used"}, []string{"From the next cycle"}},
		{"another owner lacks one", prConfig(cmdOwner, "other-owner"), []string{"Pull requests stay off", "kestrelynx github register other-owner"}, []string{"opens pull requests", "kestrelynx github register " + cmdOwner}},
		{"another owner has a token", func() config.RemediationConfig {
			rc := prConfig(cmdOwner, "other-owner")
			rc.GitHub.Tokens = []config.RemediationGitHubToken{{Owner: "other-owner", Token: "t"}}
			return rc
		}(), []string{"makes fix plans and opens pull requests."}, []string{"kestrelynx github register", "stay off"}},
		{"nothing written", leftOut(), []string{"From the next cycle, KestreLynx makes fix plans and opens pull requests. No change of the configuration file and no restart is needed.", "is looked for among the repositories the app is installed on"}, []string{"stay off", "is false", "rebuild"}},
		{"nothing written but a mapping of an owner with a token", func() config.RemediationConfig {
			rc := leftOut()
			rc.Mappings = prConfig("other-owner").Mappings
			rc.GitHub.Token = "x"
			return rc
		}(), []string{"KestreLynx makes fix plans. No change", "Pull requests stay off until each of these owners of the mappings has a GitHub App too:", "kestrelynx github register other-owner", "set remediation.pull_requests.enabled to true and restart KestreLynx"}, []string{"opens pull requests"}},
		{"pull requests written off", func() config.RemediationConfig {
			rc := leftOut()
			rc.PullRequests.Unset = false
			return rc
		}(), []string{"KestreLynx makes fix plans. No change", "remediation.pull_requests.enabled is false"}, []string{"opens pull requests"}},
		{"rebuilds switched on", func() config.RemediationConfig {
			rc := leftOut()
			rc.Enabled, rc.EnabledUnset = true, false
			rc.Rebuild.Enabled = true
			return rc
		}(), []string{"From the next cycle, KestreLynx makes fix plans, opens pull requests and starts the rebuild workflows."}, []string{"kestrelynx github register", "are not started"}},
		{"a rebuild workflow of an owner without a credential", func() config.RemediationConfig {
			rc := leftOut()
			rc.Enabled, rc.EnabledUnset = true, false
			rc.Rebuild.Enabled = true
			rc.Mappings = []config.RemediationMapping{{Workload: "compose/p/web", Repository: "other-owner/app", BaseBranch: "main",
				Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"}, RebuildWorkflow: "build.yml"}}
			return rc
		}(), []string{"The rebuild workflows are not started until each of these owners has a GitHub App, or a token in the configuration file:", "kestrelynx github register other-owner"}, []string{"starts the rebuild"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, tc.rc, "<paste>\n")
			if got := h.c.register(context.Background(), cmdOwner); got != 0 {
				t.Fatalf("exit %d\n%s", got, h.all())
			}
			for _, w := range tc.want {
				if !strings.Contains(h.out.String(), w) {
					t.Errorf("missing %q in\n%s", w, h.out.String())
				}
			}
			for _, w := range tc.not {
				if strings.Contains(h.out.String(), w) {
					t.Errorf("unexpected %q in\n%s", w, h.out.String())
				}
			}
		})
	}
}

// What the choice of the repositories decides is said with the link that
// installs the app, also when a registration is taken up again, and not when
// the configuration switches the fixes off.
func TestBeforeInstallGuidance(t *testing.T) {
	const notice = "Choose only the repositories KestreLynx may work on."
	h := newHarness(t, leftOut(), "<paste>\n")
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	out := h.out.String()
	link, said, waiting := strings.Index(out, "/installations/new"), strings.Index(out, notice), strings.Index(out, "Waiting for the installation")
	if link < 0 || said < link || waiting < said {
		t.Errorf("the notice is not between the link and the wait:\n%s", out)
	}
	if !strings.Contains(out, "give a repository to the app of one host only") {
		t.Errorf("nothing on several hosts:\n%s", out)
	}

	off := prConfig(cmdOwner)
	off.Enabled = false
	h = newHarness(t, off, "<paste>\n")
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	if strings.Contains(h.out.String(), notice) {
		t.Errorf("the notice is shown though the fixes are off:\n%s", h.out.String())
	}
}

func TestAfterRegisterSkipsOwnersWithAnApp(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner, "other-owner"), "")
	reg := githubapp.Registration{AppID: 2, Slug: "kestrelynx-other-owner", Owner: "other-owner", OwnerType: "User"}
	if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Promote(reg); err != nil {
		t.Fatal(err)
	}
	// The owner this test never registered is the only one named.
	h.c.afterRegister(cmdOwner)
	if out := h.out.String(); strings.Contains(out, "kestrelynx github register other-owner") || !strings.Contains(out, "kestrelynx github register "+cmdOwner) {
		t.Errorf("output = %s", out)
	}
}

// Removing the last app of a host that wrote nothing about remediation ends
// the fix plan, and the command says so.
func TestUnregisterTheLastAppOfAHostThatWroteNothing(t *testing.T) {
	h := newHarness(t, leftOut(), "<paste>\n")
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	kept := filepath.Join(h.c.rc.StorageDir, indexDirName)
	if err := repoindex.New(kept).Save(); err != nil {
		t.Fatal(err)
	}
	h.out.Reset()
	if got := h.c.unregister(cmdOwner); got != 0 {
		t.Fatalf("exit %d", got)
	}
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Errorf("what was kept of the repositories is still there: %v", err)
	}
	out := h.out.String()
	if !strings.Contains(out, "No GitHub App is registered on this host now, and remediation.enabled is not set: from the next cycle no fix plan is made and no pull request is opened.") {
		t.Errorf("output = %s", out)
	}
	if strings.Contains(out, "Pull requests are off") {
		t.Errorf("output = %s", out)
	}
}

// With the plan written on and the pull requests left out, removing the last
// app ends the pull requests only.
func TestUnregisterTheLastAppWithThePlanWrittenOn(t *testing.T) {
	rc := leftOut()
	rc.Enabled, rc.EnabledUnset = true, false
	rc.Mappings = prConfig(cmdOwner).Mappings
	h := newHarness(t, rc, "<paste>\n")
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	h.out.Reset()
	h.c.unregister(cmdOwner)
	if out := h.out.String(); !strings.Contains(out, "remediation.pull_requests.enabled is not set: from the next cycle no pull request is opened.") || strings.Contains(out, "no fix plan") {
		t.Errorf("output = %s", out)
	}
}

func TestUnregister(t *testing.T) {
	reg := githubapp.Registration{AppID: 4242, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
	save := func(t *testing.T, h *harness, promote bool) {
		if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
			t.Fatal(err)
		}
		if promote {
			if err := h.store.Promote(reg); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("registered", func(t *testing.T) {
		h := newHarness(t, prConfig(cmdOwner), "")
		save(t, h, true)
		if got := h.c.unregister(cmdOwner); got != 0 {
			t.Fatalf("exit %d", got)
		}
		out := h.out.String()
		for _, w := range []string{"Removed the registration", "private key from this host", "stay on GitHub", "https://github.com/settings/apps/kestrelynx-example-user", "no token (public repositories only)",
			"Pull requests are off from the next cycle, until each of these owners of the mappings has a GitHub App, or a token in the configuration file:",
			"kestrelynx github register " + cmdOwner, "on again from the next cycle, with no restart", "only when it starts"} {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in\n%s", w, out)
			}
		}
		if h.registered(t) || h.pending(t) {
			t.Error("still saved")
		}
		h.mustNotShow(t)
	})
	t.Run("pending", func(t *testing.T) {
		h := newHarness(t, prConfig(cmdOwner), "")
		save(t, h, false)
		// No repository was read for a registration that waits, so its removal
		// takes nothing that was kept of any.
		kept := filepath.Join(h.c.rc.StorageDir, indexDirName)
		if err := repoindex.New(kept).Save(); err != nil {
			t.Fatal(err)
		}
		if got := h.c.unregister(cmdOwner); got != 0 || h.pending(t) {
			t.Fatalf("exit %d", got)
		}
		if _, err := os.Stat(filepath.Join(kept, "index.json")); err != nil {
			t.Error(err)
		}
		if !strings.Contains(h.out.String(), "settings/apps/kestrelynx-example-user") {
			t.Errorf("output = %s", h.out.String())
		}
	})
	t.Run("none", func(t *testing.T) {
		h := newHarness(t, prConfig(cmdOwner), "")
		if got := h.c.unregister(cmdOwner); got != 0 || !strings.Contains(h.out.String(), "Nothing to do") {
			t.Errorf("exit %d\n%s", got, h.out.String())
		}
	})
	t.Run("organization", func(t *testing.T) {
		h := newHarness(t, prConfig(cmdOwner), "")
		reg.OwnerType = "Organization"
		defer func() { reg.OwnerType = "User" }()
		save(t, h, true)
		h.c.unregister(cmdOwner)
		if !strings.Contains(h.out.String(), "https://github.com/organizations/"+cmdOwner+"/settings/apps/kestrelynx-example-user") {
			t.Errorf("output = %s", h.out.String())
		}
	})
	t.Run("owner token remains", func(t *testing.T) {
		rc := prConfig(cmdOwner)
		rc.GitHub.Tokens = []config.RemediationGitHubToken{{Owner: cmdOwner, Token: "t"}}
		h := newHarness(t, rc, "")
		save(t, h, true)
		h.c.unregister(cmdOwner)
		if !strings.Contains(h.out.String(), "token set for this owner") || strings.Contains(h.out.String(), "Pull requests are off") {
			t.Errorf("output = %s", h.out.String())
		}
	})
	t.Run("default token remains", func(t *testing.T) {
		rc := prConfig(cmdOwner)
		rc.GitHub.Token = "t"
		h := newHarness(t, rc, "")
		save(t, h, true)
		h.c.unregister(cmdOwner)
		if !strings.Contains(h.out.String(), "default token") || strings.Contains(h.out.String(), "Pull requests are off") {
			t.Errorf("output = %s", h.out.String())
		}
	})
	t.Run("read only owner", func(t *testing.T) {
		rc := config.RemediationConfig{Enabled: true}
		rc.Mappings = []config.RemediationMapping{{Workload: "compose/p/s", Repository: cmdOwner + "/app", Dependencies: &config.RemediationDependenciesSource{}}}
		h := newHarness(t, rc, "")
		save(t, h, true)
		h.c.unregister(cmdOwner)
		if strings.Contains(h.out.String(), "Pull requests are off") {
			t.Errorf("output = %s", h.out.String())
		}
	})
	t.Run("a registration that cannot be read", func(t *testing.T) {
		h := newHarness(t, prConfig(cmdOwner), "")
		save(t, h, true)
		if err := writeFileForTest(filepath.Join(h.store.Dir, cmdOwner, "app.json"), "{not json"); err != nil {
			t.Fatal(err)
		}
		if got := h.c.unregister(cmdOwner); got != 0 {
			t.Fatalf("exit %d", got)
		}
		if !strings.Contains(h.out.String(), "https://github.com/organizations/"+cmdOwner+"/settings/apps") {
			t.Errorf("output = %s", h.out.String())
		}
	})
}

func TestOutputHoldsNoSecretOnAnyPath(t *testing.T) {
	// A run that goes through every stage, with wrong lines on the way.
	h := newHarness(t, prConfig(cmdOwner), "junk\n"+cmdCode+"\n<paste>\n")
	h.api.installs = []error{github.ErrInstallationNotFound, errors.New("blip"), nil}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	h.mustNotShow(t, cmdMarkerPEM)
	if h.api.gotCode != cmdCode {
		t.Errorf("code = %q", h.api.gotCode)
	}
}

func TestResumeUsesTheSavedRegistration(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "")
	reg := githubapp.Registration{AppID: 4242, Slug: "kestrelynx-org-app", Owner: cmdOwner, OwnerType: "Organization"}
	if err := h.store.SavePending(reg, []byte(h.pem)); err != nil {
		t.Fatal(err)
	}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	if h.api.gotOwner != cmdOwner || h.api.gotType != "Organization" {
		t.Errorf("the installation was looked up for %q (%q)", h.api.gotOwner, h.api.gotType)
	}
	if !strings.Contains(h.out.String(), "https://github.com/apps/kestrelynx-org-app/installations/new") {
		t.Errorf("output = %s", h.out.String())
	}
}

func TestPromoteOfAnotherApp(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, h *harness)
	}{
		{"made again", func(t *testing.T, h *harness) {
			if _, err := h.store.Remove(cmdOwner); err != nil {
				t.Fatal(err)
			}
			other := githubapp.Registration{AppID: 999, Slug: "kestrelynx-other", Owner: cmdOwner, OwnerType: "User"}
			if err := h.store.SavePending(other, []byte(h.pem)); err != nil {
				t.Fatal(err)
			}
		}},
		{"cancelled", func(t *testing.T, h *harness) {
			if _, err := h.store.Remove(cmdOwner); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
			h.api.installs = []error{github.ErrInstallationNotFound, nil}
			h.api.onInstall = func(n int) {
				if n == 2 {
					tc.swap(t, h)
				}
			}
			if got := h.c.register(context.Background(), cmdOwner); got != 1 {
				t.Errorf("exit %d\n%s", got, h.all())
			}
			if h.registered(t) {
				t.Error("an app was registered")
			}
			if tc.name == "made again" {
				reg, _, ok, _ := h.store.Pending(cmdOwner)
				if !ok || reg.AppID != 999 {
					t.Error("the other command's saved app was touched")
				}
			}
			e := h.errb.String()
			if !strings.Contains(e, "this command did not register the app") || !strings.Contains(e, "another command cancelled the registration or made it again") || !strings.Contains(strings.ToLower(e), "kestrelynx github register "+cmdOwner) {
				t.Errorf("stderr = %q", e)
			}
			// What is saved now is another command's: nothing tells the user
			// to remove it, or that this command's app is still saved.
			if strings.Contains(e, "unregister") || strings.Contains(e, "stays saved") {
				t.Errorf("stderr = %q", e)
			}
			if strings.Contains(h.out.String(), "is installed on") {
				t.Errorf("stdout = %q", h.out.String())
			}
		})
	}
}

func TestCommandLineHonoursTheConfigPath(t *testing.T) {
	c := &githubCommand{}
	for path, want := range map[string]string{
		"":                    "kestrelynx github register example-user",
		defaultConfigPath:     "kestrelynx github register example-user",
		"/custom/config.yml":  "kestrelynx github register -config /custom/config.yml example-user",
		"/my dir/config.yml":  "kestrelynx github register -config '/my dir/config.yml' example-user",
		"/it's/config.yml":    "kestrelynx github register -config '/it'\\''s/config.yml' example-user",
		"/a$b/c.yml":          "kestrelynx github register -config '/a$b/c.yml' example-user",
		"relative/config.yml": "kestrelynx github register -config relative/config.yml example-user",
	} {
		c.configPath = path
		if got := c.command("register", cmdOwner); got != want {
			t.Errorf("path %q: %q; want %q", path, got, want)
		}
	}
}

func TestGuidanceNamesTheConfigPath(t *testing.T) {
	const custom = "/custom dir/config.yml"
	const quoted = "-config '/custom dir/config.yml' "
	run := func(t *testing.T, path string, f func(h *harness)) string {
		h := newHarness(t, prConfig(cmdOwner, "other-owner"), "<paste>\n")
		h.c.configPath = path
		f(h)
		return h.all()
	}
	t.Run("custom path", func(t *testing.T) {
		// A wait that runs out: the resume and the start-over commands.
		out := run(t, custom, func(h *harness) {
			h.api.installs = []error{github.ErrInstallationNotFound}
			h.c.register(context.Background(), cmdOwner)
		})
		for _, w := range []string{"kestrelynx github register " + quoted + "Example-User", "kestrelynx github unregister " + quoted + "Example-User"} {
			if !strings.Contains(out, w) {
				t.Errorf("missing %q in\n%s", w, out)
			}
		}
		// A registered owner.
		out = run(t, custom, func(h *harness) {
			reg := githubapp.Registration{AppID: 1, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
			mustOK(t, h.store.SavePending(reg, []byte(h.pem)))
			mustOK(t, h.store.Promote(reg))
			h.c.register(context.Background(), cmdOwner)
		})
		if !strings.Contains(out, "kestrelynx github unregister "+quoted+cmdOwner) {
			t.Errorf("registered: %s", out)
		}
		// Another owner that has nothing to write with, after a registration.
		out = run(t, custom, func(h *harness) { h.c.register(context.Background(), cmdOwner) })
		if !strings.Contains(out, "kestrelynx github register "+quoted+"other-owner") {
			t.Errorf("others: %s", out)
		}
		// unregister: the command to register again.
		out = run(t, custom, func(h *harness) {
			reg := githubapp.Registration{AppID: 1, Slug: "kestrelynx-example-user", Owner: cmdOwner, OwnerType: "User"}
			mustOK(t, h.store.SavePending(reg, []byte(h.pem)))
			mustOK(t, h.store.Promote(reg))
			h.c.unregister(cmdOwner)
		})
		if !strings.Contains(out, "kestrelynx github register "+quoted+cmdOwner) {
			t.Errorf("unregister: %s", out)
		}
	})
	t.Run("default path", func(t *testing.T) {
		for _, path := range []string{"", defaultConfigPath} {
			out := run(t, path, func(h *harness) {
				h.api.installs = []error{github.ErrInstallationNotFound}
				h.c.register(context.Background(), cmdOwner)
			})
			if strings.Contains(out, "-config") || !strings.Contains(out, "kestrelynx github register Example-User") {
				t.Errorf("path %q:\n%s", path, out)
			}
		}
	})
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Two commands can wait for the installation of the same saved app. The one
// that finds the registration already made final reports the registration,
// which is what it was run for.
func TestFinishAfterAnotherCommandRegisteredTheSameApp(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.installs = []error{github.ErrInstallationNotFound, nil}
	h.api.onInstall = func(n int) {
		if n != 2 {
			return
		}
		reg, _, ok, err := h.store.Pending(cmdOwner)
		if err != nil || !ok {
			t.Fatalf("pending: %v %v", ok, err)
		}
		if err := h.store.Promote(reg); err != nil {
			t.Fatal(err)
		}
	}
	if got := h.c.register(context.Background(), cmdOwner); got != 0 {
		t.Fatalf("exit %d\n%s", got, h.all())
	}
	if !h.registered(t) {
		t.Fatal("not registered")
	}
	if !strings.Contains(h.out.String(), "is installed on Example-User and registered.") {
		t.Errorf("stdout = %q", h.out.String())
	}
	if e := h.errb.String(); e != "" {
		t.Errorf("stderr = %q", e)
	}
}

// When another command cancels the registration, makes it again or finishes
// it during the wait, a command that then stops says so: it does not say that
// its app is still saved, and it names no command that would remove what
// another command saved.
func TestLeavingTheWaitAfterTheSavedAppChanged(t *testing.T) {
	cancelled := func(t *testing.T, h *harness) {
		if _, err := h.store.Remove(cmdOwner); err != nil {
			t.Fatal(err)
		}
	}
	madeAgain := func(t *testing.T, h *harness) {
		cancelled(t, h)
		other := githubapp.Registration{AppID: 999, Slug: "kestrelynx-other", Owner: cmdOwner, OwnerType: "User"}
		if err := h.store.SavePending(other, []byte(h.pem)); err != nil {
			t.Fatal(err)
		}
	}
	finished := func(t *testing.T, h *harness) {
		reg, _, ok, err := h.store.Pending(cmdOwner)
		if err != nil || !ok {
			t.Fatalf("pending: %v %v", ok, err)
		}
		if err := h.store.Promote(reg); err != nil {
			t.Fatal(err)
		}
	}
	for _, end := range []struct {
		name string
		// last is the answer of the check during which the saved app changes.
		last error
		cut  bool
	}{
		{"timeout", github.ErrInstallationNotFound, false},
		{"stopped", github.ErrInstallationNotFound, true},
		{"signature refused", github.ErrAppUnauthorized, false},
	} {
		for _, change := range []struct {
			name string
			do   func(t *testing.T, h *harness)
			want string
		}{
			{"cancelled", cancelled, "another command cancelled the registration or made it again"},
			{"made again", madeAgain, "another command cancelled the registration or made it again"},
			{"finished", finished, "Another command has made the registration of the app kestrelynx-example-user for Example-User final"},
		} {
			t.Run(end.name+"/"+change.name, func(t *testing.T) {
				h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				h.api.installs = []error{github.ErrInstallationNotFound, end.last}
				h.api.onInstall = func(n int) {
					if n != 2 {
						return
					}
					change.do(t, h)
					if end.cut {
						cancel()
					}
				}
				if got := h.c.register(ctx, cmdOwner); got != 1 {
					t.Fatalf("exit %d\n%s", got, h.all())
				}
				e := h.errb.String()
				if !strings.Contains(e, change.want) {
					t.Errorf("stderr = %q", e)
				}
				for _, bad := range []string{"stays saved", "unregister", "continue from the installation check"} {
					if strings.Contains(e, bad) {
						t.Errorf("stderr says %q: %q", bad, e)
					}
				}
				if strings.Contains(h.out.String(), "is installed on") {
					t.Errorf("stdout = %q", h.out.String())
				}
			})
		}
	}
}

// The advice for an app that still waits is unchanged when nothing else
// touched what is saved.
func TestLeavingTheWaitWithTheAppStillSaved(t *testing.T) {
	h := newHarness(t, prConfig(cmdOwner), "<paste>\n")
	h.api.installs = []error{github.ErrInstallationNotFound, github.ErrAppUnauthorized}
	if got := h.c.register(context.Background(), cmdOwner); got != 1 {
		t.Fatalf("exit %d", got)
	}
	e := h.errb.String()
	if !strings.Contains(e, "The app stays saved on this host. Run the same command again after fixing it: kestrelynx github register Example-User") {
		t.Errorf("stderr = %q", e)
	}
	if !h.pending(t) {
		t.Error("the saved app was not kept")
	}
}
