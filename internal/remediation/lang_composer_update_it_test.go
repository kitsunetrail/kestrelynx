package remediation

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestIntegrationComposerUpdate runs the update of laminas/laminas-diactoros
// 2.8.0, an old release with a vulnerability rated high, in the work container of
// the Composer image of the runtime table, with the real Packagist and a real
// Trivy, and requires it to be a pull request candidate that takes the
// package to a higher version of the same major without them. It runs when
// KESTRELYNX_WORKER_IT is 1 (see itSetup).
func TestIntegrationComposerUpdate(t *testing.T) {
	e := itSetup(t)
	files := map[string]string{}
	for _, name := range []string{composerManifestName, composerLockName} {
		b, err := os.ReadFile("testdata/composer/it/" + name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(b)
	}
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", files)
	in := phpInputWith("8.1.30", composerFinding("CVE-2023-29530", "laminas/laminas-diactoros", "2.8.0", "2.18.1"))
	it := composerItem(t, phpPlan(t, gh, in))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("the fixture is not an update candidate: %s %s %s", it.Category, it.Reason, it.Detail)
	}
	cfg := e.config(LangUpdateConfig{GitHub: gh, Packagist: &PackagistClient{}, MaxJobs: 4, JobIDPrefix: "it"})
	up, err := NewLangUpdater(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plan := &Plan{LanguageItems: []LanguageItem{it}}
	start := time.Now()
	up.Run(e.ctx, plan)
	got := plan.LanguageItems[0]
	t.Logf("category=%s reason=%s detail=%q took=%s", got.Category, got.Reason, got.Detail, time.Since(start).Round(time.Millisecond))
	if got.Update != nil {
		t.Logf("steps=%+v notes=%v composer=%+v", got.Update.Steps, got.Update.Notes, got.Update.Composer)
	}
	if got.Category != CategoryPRCandidate {
		for _, p := range got.Packages {
			t.Logf("package %s: %s %s %s", p.Name, p.Action, p.Reason, p.Detail)
		}
		t.Fatalf("category = %s (%s: %s), want pr_candidate", got.Category, got.Reason, got.Detail)
	}
	p := got.Packages[0]
	v, ok := parseComposerVersion(p.AdoptedVersion)
	floor, _ := parseComposerVersion("2.18.1")
	if !ok || !strings.HasPrefix(p.AdoptedVersion, "2.") || v.compare(floor) < 0 {
		t.Errorf("adopted = %q, want 2.18.1 or above within 2.x", p.AdoptedVersion)
	}
	if r := got.Update.Runtime; r == nil || r.Digest == "" || r.ID != "composer2" || r.PHP == "" || r.ComposerPluginAPI == "" {
		t.Errorf("runtime = %+v", got.Update.Runtime)
	}
	if sc := got.SourceCheck; sc == nil || !sc.Passed || len(sc.Resolved) == 0 || len(sc.SourceBefore) != 1 || len(sc.SourceAfter) != 1 {
		t.Fatalf("source check = %+v", sc)
	}
	if len(got.Artifacts) != 1 || got.Artifacts[0].Path != "svc/composer.lock" {
		t.Fatalf("artifacts = %+v", got.Artifacts)
	}
	lock, err := parseComposerLock(got.Artifacts[0].Content)
	if err != nil {
		t.Fatalf("the lock of the update: %v", err)
	}
	if pk := lock.pkg("laminas/laminas-diactoros"); pk == nil || pk.Version != p.AdoptedVersion {
		t.Errorf("laminas/laminas-diactoros in the lock = %+v", pk)
	}
	if c := got.Update.Composer; c == nil || len(c.Targets) != 1 || c.Targets[0].Name != "laminas/laminas-diactoros" || c.Targets[0].From != "2.8.0" {
		t.Errorf("composer = %+v", c)
	}
	if lock.ContentHash != "42f24c04a8b7d8743a45956bf5e0516c" {
		t.Errorf("content-hash = %s", lock.ContentHash)
	}
}
