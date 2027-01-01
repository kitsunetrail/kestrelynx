package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
)

// cycleSetup is a planSetup over a configuration whose remediation switches
// are left out, with a storage directory of its own.
func cycleSetup(t *testing.T, edit func(rc *config.RemediationConfig)) (*planSetup, *bytes.Buffer) {
	t.Helper()
	c := disableConfig(t, nil)
	rc := &c.Remediation
	rc.Enabled, rc.EnabledUnset = false, true
	rc.PullRequests = config.RemediationPullRequestsConfig{Unset: true}
	rc.PackageRemoval.Enabled = false
	if edit != nil {
		edit(rc)
	}
	log, buf := authLogger()
	// No test of a cycle asks GitHub for anything: the apps get no token, and
	// their installations reach no repository.
	return &planSetup{
		cfg: c, log: log, store: githubAppStore(c.Remediation),
		issuer: &notInstalledIssuer{}, indexSource: func() repoindex.Source { return &fakeIndexSource{} },
	}, buf
}

func cycleMapping(entry int, repo string) config.RemediationMapping {
	return config.RemediationMapping{
		Entry: entry, Workload: "compose/p/s" + string(rune('a'+entry)), Repository: repo, BaseBranch: "main",
		Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"},
	}
}

func TestPlanChoice(t *testing.T) {
	const tok = "ghp_cycle_test_secret_value"
	for name, tc := range map[string]struct {
		edit     func(rc *config.RemediationConfig)
		register []string
		want     planChoice
		warns    int
	}{
		"nothing written and no app": {want: planChoice{}},
		"nothing written and an app": {
			register: []string{"acme"},
			want:     planChoice{plan: true, pullRequests: true},
		},
		"an app, and a mapping of its owner": {
			edit:     func(rc *config.RemediationConfig) { rc.Mappings = append(rc.Mappings, cycleMapping(0, "Acme/app")) },
			register: []string{"acme"},
			want:     planChoice{plan: true, pullRequests: true, mappings: 1},
		},
		"an app, and a mapping of an owner that has a token only": {
			edit: func(rc *config.RemediationConfig) {
				rc.Mappings = append(rc.Mappings, cycleMapping(0, "acme/app"), cycleMapping(1, "beta/app"))
				rc.GitHub.Token = config.Secret(tok)
			},
			register: []string{"acme"},
			want:     planChoice{plan: true, mappings: 2},
			warns:    1,
		},
		"the plan written on, the pull requests left out, no app": {
			edit: func(rc *config.RemediationConfig) {
				rc.Enabled, rc.EnabledUnset = true, false
				rc.Mappings = append(rc.Mappings, cycleMapping(0, "acme/app"))
				rc.GitHub.Token = config.Secret(tok)
			},
			want: planChoice{plan: true, mappings: 1},
		},
		"the pull requests written on with a token, no app": {
			edit: func(rc *config.RemediationConfig) {
				rc.Enabled, rc.EnabledUnset = true, false
				rc.PullRequests = config.RemediationPullRequestsConfig{Enabled: true}
				rc.Mappings = append(rc.Mappings, cycleMapping(0, "acme/app"))
				rc.GitHub.Token = config.Secret(tok)
			},
			want: planChoice{plan: true, pullRequests: true, mappings: 1},
		},
		"the pull requests written off, and an app": {
			edit: func(rc *config.RemediationConfig) {
				rc.PullRequests = config.RemediationPullRequestsConfig{}
			},
			register: []string{"acme"},
			want:     planChoice{plan: true},
		},
		"package removal follows the pull requests of the apps": {
			edit: func(rc *config.RemediationConfig) {
				rc.Enabled, rc.EnabledUnset = true, false
				rc.PackageRemoval.Enabled = true
			},
			// Without a reader of image files no removal runs, and none is
			// said to; the switch of the cycle's configuration is what the
			// next test looks at.
			register: []string{"acme"},
			want:     planChoice{plan: true, pullRequests: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, buf := cycleSetup(t, tc.edit)
			for _, owner := range tc.register {
				authTestRegister(t, p.cfg.Remediation.StorageDir, owner, owner+"-app")
			}
			got, _ := p.choose()
			if got != tc.want {
				t.Errorf("choice = %+v, want %+v\n%s", got, tc.want, buf)
			}
			if n := strings.Count(buf.String(), "level=WARN"); n != tc.warns {
				t.Errorf("%d warnings, want %d:\n%s", n, tc.warns, buf)
			}
			if strings.Contains(buf.String(), tok) {
				t.Errorf("the log holds a token:\n%s", buf)
			}
		})
	}
}

// The configuration of a cycle carries the switches as the cycle has them,
// and the one of the file stays as it was read.
func TestPlanChoiceSetsTheSwitchesOfTheCycleOnly(t *testing.T) {
	p, _ := cycleSetup(t, func(rc *config.RemediationConfig) {
		rc.Enabled, rc.EnabledUnset = true, false
		rc.PackageRemoval.Enabled = true
	})
	if _, st := p.choose(); st.rc.PullRequests.Enabled || st.rc.PackageRemoval.Enabled || st.appsOnly {
		t.Errorf("without an app: pull requests %v, removal %v, want both off", st.rc.PullRequests.Enabled, st.rc.PackageRemoval.Enabled)
	}
	authTestRegister(t, p.cfg.Remediation.StorageDir, "acme", "acme-app")
	if _, st := p.choose(); !st.rc.Enabled || !st.rc.PullRequests.Enabled || !st.rc.PackageRemoval.Enabled || !st.appsOnly {
		t.Errorf("with an app: %+v, want the plan, the pull requests and the removal on, by the apps", st.rc)
	}
	if rc := p.cfg.Remediation; rc.PullRequests.Enabled || !rc.PullRequests.Unset || !rc.PackageRemoval.Enabled {
		t.Errorf("the configuration of the file was changed: %+v", rc)
	}
}

// Registrations that cannot be read switch nothing on.
func TestPlanChoiceWithRegistrationsThatCannotBeRead(t *testing.T) {
	p, buf := cycleSetup(t, nil)
	dir := p.cfg.Remediation.StorageDir
	authTestRegister(t, dir, "acme", "acme-app")
	authTestRegister(t, dir, "beta", "beta-app")
	if err := os.WriteFile(filepath.Join(dir, githubAuthDirName, "beta", "app.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.choose(); got != (planChoice{}) {
		t.Errorf("choice = %+v, want no plan", got)
	}
	if n := strings.Count(buf.String(), "level=ERROR"); n != 1 || !strings.Contains(buf.String(), "switch nothing on") {
		t.Errorf("log:\n%s", buf)
	}
	// The state lasts: the next cycle does not say it again.
	p.choose()
	if n := strings.Count(buf.String(), "level=ERROR"); n != 1 {
		t.Errorf("%d errors after two cycles, want one:\n%s", n, buf)
	}
}

// What a cycle warns of is said when it begins, and again only after it had
// gone.
func TestPlanChoiceWarnsOncePerStateThatLasts(t *testing.T) {
	p, buf := cycleSetup(t, func(rc *config.RemediationConfig) {
		rc.Mappings = append(rc.Mappings, cycleMapping(0, "acme/app"), cycleMapping(1, "beta/app"))
	})
	dir := p.cfg.Remediation.StorageDir
	authTestRegister(t, dir, "acme", "acme-app")
	warnings := func() int { return strings.Count(buf.String(), "are left off for this cycle") }
	p.choose()
	p.choose()
	if warnings() != 1 {
		t.Fatalf("%d warnings after two cycles, want one:\n%s", warnings(), buf)
	}
	authTestRegister(t, dir, "beta", "beta-app")
	if got, _ := p.choose(); !got.pullRequests || warnings() != 1 {
		t.Fatalf("after the second registration: %+v, %d warnings", got, warnings())
	}
	if removed, err := p.store.Remove("beta"); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	if got, _ := p.choose(); got.pullRequests || warnings() != 2 {
		t.Errorf("after the registration was removed: %+v, %d warnings, want it said again", got, warnings())
	}
}

// A registration takes effect in the next cycle and so does its removal,
// with no restart between.
func TestPlanForCycleFollowsTheRegistrations(t *testing.T) {
	p, buf := cycleSetup(t, nil)
	dir := p.cfg.Remediation.StorageDir
	ctx := context.Background()
	p.start()
	if pc := p.forCycle(ctx); pc != nil {
		t.Fatalf("a cycle without an app has a plan: %+v", pc)
	}
	if buf.Len() != 0 {
		t.Errorf("a process without a plan says something:\n%s", buf)
	}

	authTestRegister(t, dir, "acme", "acme-app")
	pc := p.forCycle(ctx)
	if pc == nil || pc.PullRequests == nil {
		t.Fatalf("the cycle after the registration: plan %v", pc)
	}
	if pc.Language != nil || pc.Removal != nil || pc.Rebuilds != nil {
		t.Errorf("stages nothing asked for: language %v, removal %v, rebuilds %v", pc.Language, pc.Removal, pc.Rebuilds)
	}
	if l := lineWith(buf.String(), "fix plan enabled"); !strings.Contains(l, "pull_requests=true") || !strings.Contains(l, "mappings=0") {
		t.Errorf("the log of the choice: %q", l)
	}
	// The same choice is not said again.
	p.forCycle(ctx)
	if n := strings.Count(buf.String(), "fix plan enabled"); n != 1 {
		t.Errorf("the choice was said %d times", n)
	}

	kept := filepath.Join(dir, indexDirName)
	p.auto.index = repoindex.New(kept)
	if err := p.auto.index.Save(); err != nil {
		t.Fatal(err)
	}
	p.forCycle(ctx)
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("what is kept of the repositories is gone while the app is registered: %v", err)
	}
	p.decided = []config.RemediationMapping{{}}
	if removed, err := p.store.Remove("acme"); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	if pc := p.forCycle(ctx); pc != nil {
		t.Errorf("the cycle after the removal has a plan")
	}
	if p.decided != nil {
		t.Errorf("the fix targets of the app that was removed are kept: %+v", p.decided)
	}
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Errorf("what was kept of the repositories is still there: %v", err)
	}
	if !strings.Contains(buf.String(), "fix plan off") {
		t.Errorf("the end of the plan is not in the log:\n%s", buf)
	}
}

// A process that never had an app removes nothing, whatever lies where the
// repositories of the apps would be kept.
func TestPlanForCycleWithoutAnAppRemovesNothing(t *testing.T) {
	p, _ := cycleSetup(t, nil)
	other := filepath.Join(p.cfg.Remediation.StorageDir, indexDirName, "index.json")
	if err := os.MkdirAll(filepath.Dir(other), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.start()
	p.forCycle(context.Background())
	if _, err := os.Stat(other); err != nil {
		t.Error(err)
	}
}

// Rebuilds switched on for the fix targets decided from what runs make no
// stage of their own while no app is registered: a process that runs with
// tokens alone sends what it sent before.
func TestPlanForCycleFollowsRebuildsOnlyWithAnApp(t *testing.T) {
	p, _ := cycleSetup(t, func(rc *config.RemediationConfig) {
		rc.Enabled, rc.EnabledUnset = true, false
		rc.GitHub.Token = "ghp_exampletoken"
		rc.Rebuild.Enabled = true
	})
	p.start()
	ctx := context.Background()
	if pc := p.forCycle(ctx); pc == nil || pc.Rebuilds != nil {
		t.Fatalf("a cycle with tokens alone: %+v", pc)
	}
	authTestRegister(t, p.cfg.Remediation.StorageDir, "acme", "acme-app")
	if pc := p.forCycle(ctx); pc == nil || pc.Rebuilds == nil {
		t.Fatalf("the cycle after the registration has no rebuild stage: %+v", pc)
	}
}

// A plan the configuration switches on is announced when the process
// starts, and its cycles leave the pull requests off as a process started
// with them off does while an owner has nothing to be written with.
func TestPlanForCycleWithThePlanWrittenOn(t *testing.T) {
	p, buf := cycleSetup(t, func(rc *config.RemediationConfig) {
		rc.Enabled, rc.EnabledUnset = true, false
		rc.PullRequests = config.RemediationPullRequestsConfig{Enabled: true}
		rc.Mappings = append(rc.Mappings, cycleMapping(0, "acme/app"))
	})
	p.start()
	if l := lineWith(buf.String(), "fix plan enabled"); !strings.Contains(l, "pull_requests=false") || !strings.Contains(l, "mappings=1") {
		t.Fatalf("the log at the start: %q\n%s", l, buf)
	}
	if n := strings.Count(buf.String(), "pull requests are turned off for this cycle"); n != 1 {
		t.Fatalf("%d warnings at the start, want one:\n%s", n, buf)
	}
	ctx := context.Background()
	pc := p.forCycle(ctx)
	if pc == nil || pc.PullRequests != nil || pc.Language != nil || len(pc.Dockerfiles) != 1 || pc.NewGitHub == nil {
		t.Fatalf("the first cycle: %+v", pc)
	}
	if n := strings.Count(buf.String(), "pull requests are turned off for this cycle"); n != 1 {
		t.Errorf("the warning was repeated by the first cycle:\n%s", buf)
	}
	authTestRegister(t, p.cfg.Remediation.StorageDir, "acme", "acme-app")
	if got, _ := p.choose(); !got.pullRequests {
		t.Errorf("the cycle after the registration: %+v, want pull requests on", got)
	}
}
