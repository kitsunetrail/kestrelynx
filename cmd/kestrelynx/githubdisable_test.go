package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/config"
)

// disableConfig is a remediation configuration with pull requests, package
// removal and rebuild workflows on for the repositories given, one mapping
// each. rebuild names the repositories that name a workflow.
func disableConfig(t *testing.T, repos []string, rebuild ...string) config.Config {
	t.Helper()
	rc := config.RemediationConfig{
		Enabled:        true,
		StorageDir:     t.TempDir(),
		Limits:         config.RemediationLimits{NewPRsPerCycle: 1, OpenPRs: 1},
		PullRequests:   config.RemediationPullRequestsConfig{Enabled: true},
		PackageRemoval: config.RemediationPackageRemoval{Enabled: true},
	}
	for i, r := range repos {
		m := config.RemediationMapping{
			Workload: "compose/p/s" + string(rune('a'+i)), Repository: r, BaseBranch: "main",
			Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"},
		}
		for _, w := range rebuild {
			if w == r {
				m.RebuildWorkflow = "build.yml"
			}
		}
		rc.Mappings = append(rc.Mappings, m)
	}
	return config.Config{Remediation: rc}
}

type flags struct{ pr, removal, rebuild bool }

func flagsOf(c config.Config) flags {
	f := flags{pr: c.Remediation.PullRequests.Enabled, removal: c.Remediation.PackageRemoval.Enabled}
	for _, m := range c.Remediation.Mappings {
		f.rebuild = f.rebuild || m.RebuildWorkflow != ""
	}
	return f
}

func TestTurnOffWithoutGitHubCredentials(t *testing.T) {
	const tok = "ghp_disable_test_secret_value"
	withToken := func(c *config.Config, owner string) {
		c.Remediation.GitHub.Tokens = append(c.Remediation.GitHub.Tokens, config.RemediationGitHubToken{Owner: owner, Token: tok})
	}
	for name, tc := range map[string]struct {
		build func(t *testing.T) config.Config
		want  flags
		warns int
	}{
		"no credential turns off pull requests, package removal and the rebuild": {
			build: func(t *testing.T) config.Config { return disableConfig(t, []string{"acme/app"}, "acme/app") },
			want:  flags{}, warns: 2,
		},
		"only the rebuild lacks a credential": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"acme/app", "beta/app"}, "beta/app")
				c.Remediation.PullRequests.Enabled = false
				c.Remediation.PackageRemoval.Enabled = false
				withToken(&c, "acme")
				return c
			},
			want: flags{}, warns: 1,
		},
		"a rebuild owner with a credential keeps the rebuild while pull requests go": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"acme/app", "beta/app"}, "acme/app")
				withToken(&c, "acme")
				return c
			},
			want: flags{rebuild: true}, warns: 1,
		},
		"pull requests on for owners the rebuild does not name keep working": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"acme/app", "beta/app"}, "acme/app")
				withToken(&c, "acme")
				withToken(&c, "beta")
				return c
			},
			want: flags{pr: true, removal: true, rebuild: true},
		},
		"a registration is enough": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"acme/app"}, "acme/app")
				authTestRegister(t, c.Remediation.StorageDir, "acme", "acme-app")
				return c
			},
			want: flags{pr: true, removal: true, rebuild: true},
		},
		"a default token is enough": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"acme/app"}, "acme/app")
				c.Remediation.GitHub.Token = tok
				return c
			},
			want: flags{pr: true, removal: true, rebuild: true},
		},
		"a token for one owner and a registration for the other": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"acme/app", "beta/app"}, "acme/app", "beta/app")
				withToken(&c, "acme")
				authTestRegister(t, c.Remediation.StorageDir, "beta", "beta-app")
				return c
			},
			want: flags{pr: true, removal: true, rebuild: true},
		},
		"the case of the owner does not matter": {
			build: func(t *testing.T) config.Config {
				c := disableConfig(t, []string{"Acme/app"})
				authTestRegister(t, c.Remediation.StorageDir, "acme", "acme-app")
				return c
			},
			want: flags{pr: true, removal: true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := tc.build(t)
			log, buf := authLogger()
			turnOffWithoutGitHubCredentials(&c, log)
			if got := flagsOf(c); got != tc.want {
				t.Errorf("flags = %+v, want %+v\n%s", got, tc.want, buf)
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

func TestTurnOffWithoutCredentialsSaysWhatToDo(t *testing.T) {
	c := disableConfig(t, []string{"acme/app", "acme/other", "beta/app"}, "beta/app")
	log, buf := authLogger()
	turnOffWithoutGitHubCredentials(&c, log)
	out := buf.String()
	pr := lineWith(out, "pull requests and package removal are turned off")
	for _, want := range []string{
		`owners="acme, beta"`,
		"remediation.mappings[0].repository (acme/app)", "remediation.mappings[1].repository (acme/other)", "remediation.mappings[2].repository (beta/app)",
		"kestrelynx github register acme", "kestrelynx github register beta", "restart KestreLynx", "to turn them back on",
	} {
		if !strings.Contains(pr, want) {
			t.Errorf("the pull request warning lacks %q:\n%s", want, pr)
		}
	}
	rb := lineWith(out, "the rebuild workflows are turned off")
	if !strings.Contains(rb, "remediation.mappings[2].repository (beta/app)") || strings.Contains(rb, "acme") ||
		!strings.Contains(rb, "kestrelynx github register beta") {
		t.Errorf("the rebuild warning: %s", rb)
	}
}

func TestTurnOffKeepsAnUnreadableRegistrationOnAndSaysSo(t *testing.T) {
	c := disableConfig(t, []string{"acme/app", "acme/other"}, "acme/app")
	authTestRegister(t, c.Remediation.StorageDir, "acme", "acme-app")
	if err := os.WriteFile(filepath.Join(c.Remediation.StorageDir, githubAuthDirName, "acme", "app.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, buf := authLogger()
	turnOffWithoutGitHubCredentials(&c, log)
	if got := flagsOf(c); got != (flags{pr: true, removal: true, rebuild: true}) {
		t.Errorf("flags = %+v, want everything kept", got)
	}
	out := buf.String()
	if n := strings.Count(out, "level=ERROR"); n != 1 {
		t.Fatalf("%d errors, want one for the owner:\n%s", n, out)
	}
	e := lineWith(out, "level=ERROR")
	for _, want := range []string{"owner=acme", "kestrelynx github unregister acme", "kestrelynx github register acme"} {
		if !strings.Contains(e, want) {
			t.Errorf("the error lacks %q: %s", want, e)
		}
	}
	if strings.Contains(out, "level=WARN") {
		t.Errorf("a warning was logged:\n%s", out)
	}
}

func TestTurnOffDoesNotLookWhenRemediationIsOff(t *testing.T) {
	c := disableConfig(t, []string{"acme/app"}, "acme/app")
	c.Remediation.Enabled = false
	dir := filepath.Join(t.TempDir(), "missing")
	c.Remediation.StorageDir = dir
	log, buf := authLogger()
	turnOffWithoutGitHubCredentials(&c, log)
	if buf.Len() != 0 || !c.Remediation.PullRequests.Enabled {
		t.Errorf("something was done: %q", buf.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the storage directory was touched: %v", err)
	}
}

func TestPlanConfigAfterTurningOffBuildsNeitherStage(t *testing.T) {
	c := disableConfig(t, []string{"acme/app"}, "acme/app")
	before := buildPlanConfig(c, newGitHubAuth(c.Remediation))
	if before.PullRequests == nil || before.Rebuilds == nil {
		t.Fatalf("the stages are not built to begin with: PullRequests = %v, Rebuilds = %v", before.PullRequests, before.Rebuilds)
	}
	log, _ := authLogger()
	turnOffWithoutGitHubCredentials(&c, log)
	pc := buildPlanConfig(c, newGitHubAuth(c.Remediation))
	if pc.PullRequests != nil || pc.Rebuilds != nil {
		t.Errorf("PullRequests = %v, Rebuilds = %v, want neither", pc.PullRequests, pc.Rebuilds)
	}
	if pc.NewGitHub == nil {
		t.Error("the plan's reader is not built")
	}
	if len(pc.Dockerfiles) != 1 {
		t.Errorf("the plan's reading was cut too: Dockerfiles = %v", pc.Dockerfiles)
	}
}

func TestTurnOffReadsTheRegistrationOfEveryMappedOwner(t *testing.T) {
	breakRegistration := func(t *testing.T, c config.Config, owner string) {
		t.Helper()
		authTestRegister(t, c.Remediation.StorageDir, owner, owner+"-app")
		if err := os.WriteFile(filepath.Join(c.Remediation.StorageDir, githubAuthDirName, owner, "app.json"), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("an owner that is only read", func(t *testing.T) {
		c := disableConfig(t, []string{"acme/app"})
		c.Remediation.PullRequests.Enabled = false
		c.Remediation.PackageRemoval.Enabled = false
		breakRegistration(t, c, "acme")
		log, buf := authLogger()
		turnOffWithoutGitHubCredentials(&c, log)
		e := lineWith(buf.String(), "level=ERROR")
		if strings.Count(buf.String(), "level=ERROR") != 1 || !strings.Contains(e, "owner=acme") || !strings.Contains(e, "kestrelynx github unregister acme") {
			t.Errorf("log:\n%s", buf)
		}
	})
	t.Run("an owner without a rebuild workflow next to one with it", func(t *testing.T) {
		c := disableConfig(t, []string{"acme/app", "beta/app"}, "acme/app")
		c.Remediation.PullRequests.Enabled = false
		c.Remediation.PackageRemoval.Enabled = false
		authTestRegister(t, c.Remediation.StorageDir, "acme", "acme-app")
		breakRegistration(t, c, "beta")
		log, buf := authLogger()
		turnOffWithoutGitHubCredentials(&c, log)
		if strings.Count(buf.String(), "level=ERROR") != 1 || !strings.Contains(lineWith(buf.String(), "level=ERROR"), "owner=beta") {
			t.Errorf("log:\n%s", buf)
		}
		if !flagsOf(c).rebuild {
			t.Errorf("the rebuild was turned off:\n%s", buf)
		}
	})
}

func TestTurnOffTurnsOffTheRebuildOfEveryOwnerWhenOneLacks(t *testing.T) {
	c := disableConfig(t, []string{"acme/app", "beta/app", "gamma/app"}, "acme/app", "beta/app", "gamma/app")
	c.Remediation.PullRequests.Enabled = false
	c.Remediation.PackageRemoval.Enabled = false
	c.Remediation.GitHub.Tokens = []config.RemediationGitHubToken{{Owner: "acme", Token: "t-acme"}}
	authTestRegister(t, c.Remediation.StorageDir, "beta", "beta-app")
	log, buf := authLogger()
	turnOffWithoutGitHubCredentials(&c, log)
	for i, m := range c.Remediation.Mappings {
		if m.RebuildWorkflow != "" {
			t.Errorf("mapping %d (%s) still names a workflow", i, m.Repository)
		}
	}
	w := lineWith(buf.String(), "the rebuild workflows are turned off")
	if !strings.Contains(w, "gamma") || strings.Contains(w, "kestrelynx github register acme") || strings.Contains(w, "kestrelynx github register beta") {
		t.Errorf("warning: %s", w)
	}
}

func TestTurnOffDoesNotReadAStorageDirectoryItCannotReadWhenRemediationIsOff(t *testing.T) {
	c := disableConfig(t, []string{"acme/app"})
	c.Remediation.Enabled = false
	// A regular file where the owner's directory goes: reading it is an
	// error.
	dir := filepath.Join(c.Remediation.StorageDir, githubAuthDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "acme"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, buf := authLogger()
	turnOffWithoutGitHubCredentials(&c, log)
	if buf.Len() != 0 {
		t.Errorf("the log:\n%s", buf)
	}
	// With remediation on the same directory is looked at, and says so.
	c.Remediation.Enabled = true
	turnOffWithoutGitHubCredentials(&c, log)
	if !strings.Contains(buf.String(), "level=ERROR") {
		t.Errorf("the directory was not looked at:\n%s", buf)
	}
}
