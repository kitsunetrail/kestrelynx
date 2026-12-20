package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// permIssuer is an issuer whose installation access tokens are granted the
// permissions in tokenPerms, and whose app is given the permissions in
// appPerms. An owner in failInst has no installation.
type permIssuer struct {
	mu        sync.Mutex
	tokenPerm map[string]string
	appPerm   map[string]string
	failInst  map[string]bool
	tokens    int
	appReads  int
	installs  int
	appFail   map[string]bool // owners whose app cannot be read, by the slug asked about
}

const permTestToken = "ghs_permission_test_token"

func (p *permIssuer) Installation(_ context.Context, _, owner, _ string) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installs++
	if p.failInst[strings.ToLower(owner)] {
		return 0, github.ErrInstallationNotFound
	}
	return 11, nil
}

func (p *permIssuer) InstallationToken(context.Context, string, int64) (github.InstallationToken, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens++
	return github.InstallationToken{
		Token:       github.Token(permTestToken),
		ExpiresAt:   time.Now().Add(time.Hour),
		Permissions: p.tokenPerm,
	}, nil
}

func (p *permIssuer) App(context.Context, string) (github.AppInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.appReads++
	if p.appFail != nil && p.appFail["all"] {
		return github.AppInfo{}, github.ErrAppUnauthorized
	}
	return github.AppInfo{Slug: "acme-app", Permissions: p.appPerm}, nil
}

func (p *permIssuer) set(token, app map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenPerm, p.appPerm = token, app
}

func (p *permIssuer) tokenCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tokens
}

var (
	fullPerms = map[string]string{"contents": "write", "metadata": "read", "pull_requests": "write", "actions": "write"}
	readPerms = map[string]string{"contents": "read", "metadata": "read"}
)

func permConfig(t *testing.T, pullRequests bool, rebuild string) config.RemediationConfig {
	t.Helper()
	rc := config.RemediationConfig{
		Enabled:      true,
		StorageDir:   t.TempDir(),
		PullRequests: config.RemediationPullRequestsConfig{Enabled: pullRequests},
		Mappings: []config.RemediationMapping{
			{Workload: "compose/p/web", Repository: "acme/app", BaseBranch: "main", RebuildWorkflow: rebuild,
				Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"}},
		},
	}
	authTestRegister(t, rc.StorageDir, "acme", "acme-app")
	return rc
}

func warnLines(out string) []string {
	var ls []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "level=WARN") {
			ls = append(ls, l)
		}
	}
	return ls
}

func TestPermissionsThatAreEnoughSayNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		pr      bool
		rebuild string
		perms   map[string]string
	}{
		"everything on":                {true, "build.yml", fullPerms},
		"more than is needed":          {false, "", fullPerms},
		"reading only, nothing writes": {false, "", readPerms},
		"admin is more than write":     {true, "", map[string]string{"contents": "admin", "metadata": "read", "pull_requests": "admin"}},
	} {
		t.Run(name, func(t *testing.T) {
			rc := permConfig(t, tc.pr, tc.rebuild)
			iss := &permIssuer{}
			iss.set(tc.perms, tc.perms)
			a := newGitHubAuthWith(rc, iss)
			log, buf := authLogger()
			a.beginCycle(context.Background(), log)
			if w := warnLines(buf.String()); len(w) != 0 {
				t.Errorf("warnings:\n%s", strings.Join(w, "\n"))
			}
			if iss.appReads != 0 {
				t.Errorf("the app was read %d times though the token was enough", iss.appReads)
			}
		})
	}
}

func TestWhatEachPermissionIsRequiredFor(t *testing.T) {
	// Pull requests need contents and pull requests at write; a rebuild
	// workflow needs actions at write; the plan alone needs reads.
	for name, tc := range map[string]struct {
		pr      bool
		rebuild string
		want    []string
		absent  []string
	}{
		"plan only":     {false, "", nil, []string{"contents", "pull_requests", "actions"}},
		"pull requests": {true, "", []string{"permission=contents", "permission=pull_requests"}, []string{"permission=actions"}},
		"rebuild":       {false, "build.yml", []string{"permission=actions"}, []string{"permission=contents", "permission=pull_requests"}},
	} {
		t.Run(name, func(t *testing.T) {
			rc := permConfig(t, tc.pr, tc.rebuild)
			iss := &permIssuer{}
			iss.set(readPerms, readPerms)
			a := newGitHubAuthWith(rc, iss)
			log, buf := authLogger()
			a.beginCycle(context.Background(), log)
			out := strings.Join(warnLines(buf.String()), "\n")
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("no warning with %q:\n%s", w, out)
				}
			}
			for _, w := range tc.absent {
				if strings.Contains(out, w) {
					t.Errorf("a warning with %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestAppThatLacksAPermissionIsToldToChangeIt(t *testing.T) {
	rc := permConfig(t, true, "")
	iss := &permIssuer{}
	iss.set(readPerms, map[string]string{"contents": "read", "metadata": "read", "pull_requests": "read"})
	a := newGitHubAuthWith(rc, iss)
	log, buf := authLogger()
	a.beginCycle(context.Background(), log)
	ws := warnLines(buf.String())
	if len(ws) != 2 {
		t.Fatalf("%d warnings, want 2:\n%s", len(ws), strings.Join(ws, "\n"))
	}
	for _, w := range ws {
		for _, want := range []string{"github app lacks a permission", "owner=acme", "app=acme-app", "required=write", "Permissions & events"} {
			if !strings.Contains(w, want) {
				t.Errorf("warning lacks %q: %s", want, w)
			}
		}
		if strings.Contains(w, "approve") {
			t.Errorf("the app lacks it, it is not a matter of approval: %s", w)
		}
	}
	if !strings.Contains(ws[0], "permission=contents") || !strings.Contains(ws[0], "current=read") ||
		!strings.Contains(ws[1], "permission=pull_requests") || !strings.Contains(ws[1], "current=read") {
		t.Errorf("warnings:\n%s", strings.Join(ws, "\n"))
	}
	if strings.Contains(buf.String(), permTestToken) {
		t.Error("the log holds a token")
	}
}

func TestPermissionNotYetApprovedIsToldApart(t *testing.T) {
	rc := permConfig(t, true, "")
	iss := &permIssuer{}
	iss.set(readPerms, fullPerms) // the app has them, the installation does not
	a := newGitHubAuthWith(rc, iss)
	log, buf := authLogger()
	a.beginCycle(context.Background(), log)
	ws := warnLines(buf.String())
	if len(ws) != 2 {
		t.Fatalf("%d warnings, want 2:\n%s", len(ws), strings.Join(ws, "\n"))
	}
	for _, w := range ws {
		for _, want := range []string{"not yet approved", "owner=acme", "app=acme-app", "required=write", "Settings > GitHub Apps"} {
			if !strings.Contains(w, want) {
				t.Errorf("warning lacks %q: %s", want, w)
			}
		}
		if strings.Contains(w, "Permissions & events") {
			t.Errorf("the app has the permission, nothing is to change on it: %s", w)
		}
	}
	if !strings.Contains(ws[0], "permission=contents") || !strings.Contains(ws[0], "current=read") ||
		!strings.Contains(ws[1], "permission=pull_requests") || !strings.Contains(ws[1], "current=none") {
		t.Errorf("warnings:\n%s", strings.Join(ws, "\n"))
	}
}

func TestPermissionCheckIsRepeatedWithANewTokenUntilItPasses(t *testing.T) {
	rc := permConfig(t, true, "")
	iss := &permIssuer{}
	iss.set(readPerms, fullPerms)
	a := newGitHubAuthWith(rc, iss)
	log, buf := authLogger()
	ctx := context.Background()

	a.beginCycle(ctx, log)
	if len(warnLines(buf.String())) != 2 || iss.tokenCount() != 1 {
		t.Fatalf("first cycle: tokens = %d\n%s", iss.tokenCount(), buf)
	}
	// Still not approved: the token is made again and the warnings stay.
	buf.Reset()
	a.beginCycle(ctx, log)
	if len(warnLines(buf.String())) != 2 || iss.tokenCount() != 2 {
		t.Fatalf("second cycle: tokens = %d\n%s", iss.tokenCount(), buf)
	}
	// Approved: the next token carries the permissions and the warnings end.
	iss.set(fullPerms, fullPerms)
	buf.Reset()
	a.beginCycle(ctx, log)
	if w := warnLines(buf.String()); len(w) != 0 || iss.tokenCount() != 3 {
		t.Fatalf("third cycle: tokens = %d, warnings:\n%s", iss.tokenCount(), strings.Join(w, "\n"))
	}
	// Nothing lacked in the cycle before: the token of the cycle is kept.
	buf.Reset()
	a.beginCycle(ctx, log)
	if w := warnLines(buf.String()); len(w) != 0 || iss.tokenCount() != 3 {
		t.Fatalf("fourth cycle: tokens = %d, warnings:\n%s", iss.tokenCount(), strings.Join(w, "\n"))
	}
}

func TestPermissionCheckFailureSaysWhyAndGoesOn(t *testing.T) {
	rc := permConfig(t, true, "")
	rc.Mappings = append(rc.Mappings, config.RemediationMapping{Workload: "compose/p/api", Repository: "beta/app", BaseBranch: "main"})
	authTestRegister(t, rc.StorageDir, "beta", "beta-app")
	iss := &permIssuer{failInst: map[string]bool{"acme": true}}
	iss.set(readPerms, fullPerms)
	a := newGitHubAuthWith(rc, iss)
	log, buf := authLogger()
	a.beginCycle(context.Background(), log)
	out := buf.String()
	ws := warnLines(out)
	failed := lineWith(out, "could not be checked")
	if !strings.Contains(failed, "owner=acme") || !strings.Contains(failed, "not installed") {
		t.Errorf("the failure is not explained: %q", failed)
	}
	if !strings.Contains(strings.Join(ws, "\n"), "owner=beta") {
		t.Errorf("the next owner was not checked:\n%s", out)
	}
	if strings.Contains(out, permTestToken) {
		t.Error("the log holds a token")
	}
}

func TestUsesAppIsTrueOnlyForRegisteredOwners(t *testing.T) {
	rc := permConfig(t, true, "")
	a := newGitHubAuthWith(rc, &permIssuer{})
	a.creds.BeginCycle()
	for owner, want := range map[string]bool{"acme": true, "ACME": true, "beta": false, "": false} {
		if got := a.usesApp(owner); got != want {
			t.Errorf("usesApp(%q) = %v, want %v", owner, got, want)
		}
	}
}

func TestOwnersWithNoRequestsAreNotChecked(t *testing.T) {
	rc := permConfig(t, false, "")
	// The workloads are Kubernetes ones. kube is mapped for a manifest only:
	// nothing is read from, or written to, its repositories with pull
	// requests off.
	rc.Mappings = []config.RemediationMapping{
		{Workload: "deployment/a/b/c", Repository: "acme/app", BaseBranch: "main", Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"}},
		{Workload: "deployment/a/d/e", Repository: "kube/app", BaseBranch: "main", Manifest: &config.RemediationManifestSource{Path: "d.yaml"}},
	}
	authTestRegister(t, rc.StorageDir, "kube", "kube-app")
	iss := &permIssuer{}
	iss.set(nil, nil)
	a := newGitHubAuthWith(rc, iss)
	log, buf := authLogger()
	a.beginCycle(context.Background(), log)
	out := buf.String()
	if !strings.Contains(out, "owner=kube auth=app") {
		t.Errorf("the credentials of kube are not logged:\n%s", out)
	}
	if strings.Contains(strings.Join(warnLines(out), "\n"), "owner=kube") {
		t.Errorf("kube was checked:\n%s", out)
	}
	// acme is read by the plan, so acme alone is checked.
	iss.mu.Lock()
	installs, tokens, reads := iss.installs, iss.tokens, iss.appReads
	iss.mu.Unlock()
	if installs != 1 || tokens != 1 || reads != 1 {
		t.Errorf("installation lookups = %d, tokens = %d, app reads = %d, want 1 each (acme only)", installs, tokens, reads)
	}

	// With nothing read by the plan either, no request is made.
	rc2 := permConfig(t, false, "")
	rc2.Mappings = []config.RemediationMapping{
		{Workload: "deployment/a/b/c", Repository: "acme/app", BaseBranch: "main", Manifest: &config.RemediationManifestSource{Path: "d.yaml"}},
	}
	iss2 := &permIssuer{}
	newGitHubAuthWith(rc2, iss2).beginCycle(context.Background(), log)
	if iss2.installs != 0 || iss2.tokens != 0 || iss2.appReads != 0 {
		t.Errorf("requests were made: %d %d %d", iss2.installs, iss2.tokens, iss2.appReads)
	}
}

func TestEachMissingPermissionIsWarnedAbout(t *testing.T) {
	for name, tc := range map[string]struct {
		pr      bool
		rebuild string
		have    map[string]string
		want    []string
	}{
		"metadata":              {false, "", map[string]string{"contents": "read"}, []string{"permission=metadata"}},
		"contents for the plan": {false, "", map[string]string{"metadata": "read"}, []string{"permission=contents"}},
		"actions at read":       {false, "build.yml", map[string]string{"contents": "read", "metadata": "read", "actions": "read"}, []string{"permission=actions"}},
		"a rebuild alone":       {false, "build.yml", map[string]string{"actions": "write"}, []string{"permission=contents", "permission=metadata"}},
	} {
		t.Run(name, func(t *testing.T) {
			rc := permConfig(t, tc.pr, tc.rebuild)
			iss := &permIssuer{}
			iss.set(tc.have, fullPerms)
			log, buf := authLogger()
			newGitHubAuthWith(rc, iss).beginCycle(context.Background(), log)
			ws := warnLines(buf.String())
			if len(ws) != len(tc.want) {
				t.Fatalf("%d warnings, want %d:\n%s", len(ws), len(tc.want), strings.Join(ws, "\n"))
			}
			for i, w := range tc.want {
				if !strings.Contains(ws[i], w) && !strings.Contains(strings.Join(ws, "\n"), w) {
					t.Errorf("no warning with %q:\n%s", w, strings.Join(ws, "\n"))
				}
			}
		})
	}
}

func TestAWorkflowOfAnotherOwnerChangesNothingForThisOne(t *testing.T) {
	rc := permConfig(t, false, "")
	rc.Mappings = append(rc.Mappings, config.RemediationMapping{
		Workload: "compose/p/api", Repository: "beta/app", BaseBranch: "main", RebuildWorkflow: "build.yml",
		Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"}})
	authTestRegister(t, rc.StorageDir, "beta", "beta-app")
	iss := &permIssuer{}
	iss.set(readPerms, fullPerms)
	log, buf := authLogger()
	newGitHubAuthWith(rc, iss).beginCycle(context.Background(), log)
	ws := strings.Join(warnLines(buf.String()), "\n")
	if strings.Contains(ws, "owner=acme") || !strings.Contains(ws, "owner=beta") || !strings.Contains(ws, "permission=actions") {
		t.Errorf("warnings:\n%s", ws)
	}
}

func TestAFailedIssuanceIsCheckedAgainInTheNextCycle(t *testing.T) {
	rc := permConfig(t, true, "")
	iss := &permIssuer{failInst: map[string]bool{"acme": true}}
	iss.set(fullPerms, fullPerms)
	a := newGitHubAuthWith(rc, iss)
	log, buf := authLogger()
	ctx := context.Background()
	a.beginCycle(ctx, log)
	if !strings.Contains(buf.String(), "could not be checked") {
		t.Fatalf("first cycle:\n%s", buf)
	}
	iss.mu.Lock()
	first := iss.installs
	iss.failInst = nil
	iss.mu.Unlock()
	buf.Reset()
	a.beginCycle(ctx, log)
	if iss.installs <= first || len(warnLines(buf.String())) != 0 {
		t.Errorf("second cycle: installation lookups %d -> %d\n%s", first, iss.installs, buf)
	}
}

func TestAFailedReadOfTheAppGoesOnToTheNextOwner(t *testing.T) {
	rc := permConfig(t, true, "")
	rc.Mappings = append(rc.Mappings, config.RemediationMapping{Workload: "compose/p/api", Repository: "beta/app", BaseBranch: "main"})
	authTestRegister(t, rc.StorageDir, "beta", "beta-app")
	iss := &permIssuer{appFail: map[string]bool{"all": true}}
	iss.set(readPerms, fullPerms)
	log, buf := authLogger()
	newGitHubAuthWith(rc, iss).beginCycle(context.Background(), log)
	out := buf.String()
	for _, owner := range []string{"acme", "beta"} {
		var line string
		for _, l := range warnLines(out) {
			if strings.Contains(l, "owner="+owner) && strings.Contains(l, "could not be checked") {
				line = l
			}
		}
		if !strings.Contains(line, "refused the app's signature") {
			t.Errorf("no explained failure for %s:\n%s", owner, out)
		}
	}
	if iss.appReads != 2 {
		t.Errorf("app reads = %d, want one per owner", iss.appReads)
	}
}
