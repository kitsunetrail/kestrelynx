package remediation

import (
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// itBundlerFiles are the files of the project itBundlerUpdate updates, in the
// directory of the unit.
func itBundlerFiles(rt worker.RuntimeSpec) map[string]string {
	lock := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rexml (3.2.5)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rexml\n\n" +
		"RUBY VERSION\n   ruby " + rt.Version + "\n\nBUNDLED WITH\n   2.6.9\n"
	return map[string]string{"Gemfile": "source \"https://rubygems.org\"\n\ngem \"rexml\"\n", "Gemfile.lock": lock}
}

// itBundlerUpdate runs the update of rexml 3.2.5, the single gem of a small
// project, in the work container of the Ruby image of the row, with the real
// compact index, the real Bundler gem and a real Trivy, and requires it to be a
// pull request candidate that takes rexml to a version without its
// vulnerability.
func itBundlerUpdate(t *testing.T, e *itEnv, rt worker.RuntimeSpec) LanguageItem {
	t.Helper()
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", itBundlerFiles(rt))
	in := langInput("shop", "api", gemFinding("CVE-2024-49761", "rexml", "3.2.5", "3.3.9", appGemDir+"rexml-3.2.5.gemspec"))
	it := rubyItem(t, rubyPlan(t, gh, in))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("the fixture is not an update candidate: %s %s %s", it.Category, it.Reason, it.Detail)
	}
	cfg := e.config(LangUpdateConfig{GitHub: gh, MaxJobs: 4, JobIDPrefix: "it"})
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
		t.Logf("steps=%+v notes=%v bundler=%+v", got.Update.Steps, got.Update.Notes, got.Update.Bundler)
	}
	if got.Category != CategoryPRCandidate {
		for _, p := range got.Packages {
			t.Logf("package %s: %s %s %s", p.Name, p.Action, p.Reason, p.Detail)
		}
		t.Fatalf("category = %s (%s: %s), want pr_candidate", got.Category, got.Reason, got.Detail)
	}
	p := got.Packages[0]
	if c, ok := compareVersions(schemeRubyGems, p.AdoptedVersion, "3.3.9"); !ok || c < 0 || !strings.HasPrefix(p.AdoptedVersion, "3.") {
		t.Errorf("adopted = %q, want 3.3.9 or above", p.AdoptedVersion)
	}
	if r := got.Update.Runtime; r == nil || r.Digest == "" || r.ID != rt.ID {
		t.Errorf("runtime = %+v", got.Update.Runtime)
	}
	if sc := got.SourceCheck; sc == nil || !sc.Passed || len(sc.Resolved) == 0 {
		t.Fatalf("source check = %+v", sc)
	}
	if len(got.Artifacts) != 1 || got.Artifacts[0].Path != "svc/Gemfile.lock" || !strings.Contains(string(got.Artifacts[0].Content), "BUNDLED WITH\n   2.6.9") {
		t.Errorf("artifacts = %+v", got.Artifacts)
	}
	return got
}
