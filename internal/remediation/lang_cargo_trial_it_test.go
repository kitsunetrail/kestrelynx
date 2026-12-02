package remediation

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// TestIntegrationCargoTrialProject runs the trials of a project's crate from
// the plan on, with the work container, Trivy and the crates.io index of the
// integration environment. The project is a directory of the files of a
// release (its Cargo.toml files, Cargo.lock, .cargo/config.toml and the
// files of its build targets, whose content does not matter), and the crate a
// finding written name@version@vulnerability@fixed.
func TestIntegrationCargoTrialProject(t *testing.T) {
	dir := os.Getenv("KESTRELYNX_IT_CARGO_TRIAL_DIR")
	finding := os.Getenv("KESTRELYNX_IT_CARGO_TRIAL_FINDING")
	if dir == "" || finding == "" {
		t.Skip("set KESTRELYNX_IT_CARGO_TRIAL_DIR and KESTRELYNX_IT_CARGO_TRIAL_FINDING to try a crate of a project")
	}
	parts := strings.Split(finding, "@")
	if len(parts) != 4 {
		t.Fatalf("KESTRELYNX_IT_CARGO_TRIAL_FINDING is name@version@vulnerability@fixed, not %q", finding)
	}
	e := itSetup(t)
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "target") {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if len(data) == 0 {
			// The fake repository has no empty file; what a build target holds
			// does not matter.
			data = []byte("// a build target\n")
		}
		files[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", files)
	in := langInput("shop", "api", rustFinding(parts[2], typeCargo, "app/Cargo.lock", parts[0], parts[1], parts[3]))
	it := cargoItem(t, cargoPlan(t, gh, in))
	for _, p := range it.Packages {
		t.Logf("planned %s %s: %s %s (%s)", p.Name, p.Installed, p.Action, p.Reason, p.Detail)
	}

	tr := e.trivy
	tr.Severity = []string{"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	prepared, err := tr.CurrentConditions(e.ctx)
	if err != nil {
		t.Fatalf("trivy conditions: %v", err)
	}
	cfg := e.config(LangUpdateConfig{GitHub: gh, MaxJobs: 4, JobIDPrefix: "it"})
	cfg.Scanner, cfg.Prepared = tr, prepared
	for _, r := range worker.Runtimes() {
		if r.Kind == worker.KindRust && r.HasImage() {
			cfg.cargoRuntimeID = r.ID
		}
	}
	up, err := NewLangUpdater(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plan := &Plan{LanguageItems: []LanguageItem{it}}
	if !HasCargoTrials(plan) {
		t.Fatalf("the plan has no crate to try")
	}
	start := time.Now()
	use := up.TryCargoDependents(e.ctx, plan, CargoTrialOptions{})
	t.Logf("usage %+v, took %s", use, time.Since(start).Round(time.Millisecond))
	got := false
	for _, p := range plan.LanguageItems[0].Packages {
		if p.Name != parts[0] || p.Installed != parts[1] {
			continue
		}
		if p.FixHint == nil || p.FixHint.CargoTrial == nil {
			t.Fatalf("no trial hint for %s %s", p.Name, p.Installed)
		}
		b, _ := json.MarshalIndent(p.FixHint.CargoTrial, "", "  ")
		t.Logf("trial of %s %s:\n%s", p.Name, p.Installed, b)
		got = true
	}
	if !got {
		t.Fatalf("the plan has no package %s %s", parts[0], parts[1])
	}
	if want := os.Getenv("KESTRELYNX_IT_CARGO_TRIAL_OUTCOME"); want != "" {
		for _, p := range plan.LanguageItems[0].Packages {
			if p.Name == parts[0] && p.Installed == parts[1] && p.FixHint.CargoTrial.Outcome != want {
				t.Errorf("outcome %s, want %s", p.FixHint.CargoTrial.Outcome, want)
			}
		}
	}
}
