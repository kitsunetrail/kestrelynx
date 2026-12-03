package remediation

import (
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// TestIntegrationCargoDependents runs Cargo units whose crates the update of
// a single crate does not reach, through the plan and the update stage, with
// the work container, Trivy and the crates.io index:
//
//   - rand 0.8.5 next to rand 0.9.5, where only the 0.8.5 is updated;
//   - protobuf 3.7.1, which protobuf-codegen 3.7.1 requires as =3.7.1, so that
//     protobuf moves only with it;
//   - remove_dir_all 0.5.3, fixed only in another series, which tempfile 3.3.0
//     brings in and newer tempfile 3 releases do not use.
//
// KESTRELYNX_WORKER_IT and the settings of TestIntegrationLangUpdate apply.
func TestIntegrationCargoDependents(t *testing.T) {
	e := itSetup(t)
	var runtimeID string
	now := time.Now()
	for _, r := range worker.Runtimes() {
		if r.Kind == worker.KindRust && r.HasImage() && !r.EndOfLife(now) {
			runtimeID = r.ID
		}
	}
	if runtimeID == "" {
		t.Fatal("no Rust runtime of the table is in support")
	}

	t.Run("two_versions", func(t *testing.T) {
		gh := cargoITRepo(t, "two_rand")
		it := itCargoPlanned(t, gh, rustFinding("GHSA-cq8v-f236-94qc", typeCargo, "app/Cargo.lock", "rand", "0.8.5", "0.9.3, 0.10.1, 0.8.6"))
		if it.Category != CategoryDependencyUpdateCandidate {
			t.Fatalf("the fixture is not an update candidate: %s %s %s", it.Category, it.Reason, it.Detail)
		}
		got := itCargoRun(t, e, gh, it, runtimeID)
		p := cargoITPackage(t, got, "rand", "0.8.5")
		if c, ok := compareVersions(schemeSemver, p.AdoptedVersion, "0.8.6"); !ok || c < 0 || !strings.HasPrefix(p.AdoptedVersion, "0.8.") {
			t.Errorf("adopted = %q, want 0.8.6 or above in the 0.8 series", p.AdoptedVersion)
		}
		lock := cargoITLock(t, got)
		cargoITHas(t, lock, "rand", "0.8.5", false)
		cargoITHas(t, lock, "rand", p.AdoptedVersion, true)
		cargoITHas(t, lock, "rand", "0.9.5", true)
		cargoITResolved(t, got, "GHSA-cq8v-f236-94qc")
	})

	t.Run("held_by_dependents", func(t *testing.T) {
		gh := cargoITRepo(t, "dep_protobuf")
		it := itCargoPlanned(t, gh, rustFinding("CVE-2025-53605", typeCargo, "app/Cargo.lock", "protobuf", "3.7.1", "3.7.2"))
		if it.Category != CategoryDependencyUpdateCandidate {
			t.Fatalf("the fixture is not an update candidate: %s %s %s", it.Category, it.Reason, it.Detail)
		}
		got := itCargoRun(t, e, gh, it, runtimeID)
		p := cargoITPackage(t, got, "protobuf", "3.7.1")
		if c, ok := compareVersions(schemeSemver, p.AdoptedVersion, "3.7.2"); !ok || c < 0 || !strings.HasPrefix(p.AdoptedVersion, "3.") {
			t.Errorf("adopted = %q, want 3.7.2 or above in the 3 series", p.AdoptedVersion)
		}
		if len(p.Through) != 1 || p.Through[0] != "protobuf-codegen@3.7.1" {
			t.Errorf("through = %v, want [protobuf-codegen@3.7.1]", p.Through)
		}
		d := got.Update.CargoDependents
		if d == nil || d.Adopted < 0 {
			t.Fatalf("dependents = %+v", d)
		}
		want := CargoHold{Name: "protobuf", From: "3.7.1", Fix: "3.7.2", Parent: "protobuf-codegen", ParentVersion: "3.7.1", Req: "=3.7.1"}
		held := false
		for _, h := range d.Held {
			held = held || h == want
		}
		if !held {
			t.Errorf("held = %+v, want one %+v", d.Held, want)
		}
		lock := cargoITLock(t, got)
		cargoITHas(t, lock, "protobuf", "3.7.1", false)
		cargoITHas(t, lock, "protobuf", p.AdoptedVersion, true)
		cargoITHas(t, lock, "protobuf-codegen", "3.7.1", false)
		cargoITMoved(t, got, lock, "protobuf-codegen@3.7.1")
		cargoITResolved(t, got, "CVE-2025-53605")
	})

	t.Run("removed_through_dependents", func(t *testing.T) {
		gh := cargoITRepo(t, "dep_tempfile")
		it := itCargoPlanned(t, gh, rustFinding("GHSA-mc8h-8q98-g5hr", typeCargo, "app/Cargo.lock", "remove_dir_all", "0.5.3", "0.8.0"))
		if it.Category != CategoryManual || it.Packages[0].Reason != ReasonCargoFixInOtherSeries {
			t.Fatalf("the fixture is not a crate fixed in another series: %s %s %s", it.Category, it.Reason, it.Detail)
		}
		got := itCargoRun(t, e, gh, it, runtimeID)
		p := cargoITPackage(t, got, "remove_dir_all", "0.5.3")
		if !p.Removed || p.AdoptedVersion != "" {
			t.Errorf("removed = %v adopted = %q, want removed", p.Removed, p.AdoptedVersion)
		}
		if len(p.Through) != 1 || p.Through[0] != "tempfile@3.3.0" {
			t.Errorf("through = %v, want [tempfile@3.3.0]", p.Through)
		}
		lock := cargoITLock(t, got)
		if len(lock.byName["remove_dir_all"]) != 0 {
			t.Errorf("remove_dir_all is still in the updated Cargo.lock")
		}
		cargoITHas(t, lock, "tempfile", "3.3.0", false)
		cargoITMoved(t, got, lock, "tempfile@3.3.0")
		cargoITResolved(t, got, "GHSA-mc8h-8q98-g5hr")
	})
}

// cargoITRepo is a repository with the Cargo fixture of the name in svc, with
// a binary target.
func cargoITRepo(t *testing.T, name string) *fakeGitHub {
	t.Helper()
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", map[string]string{
		"Cargo.toml":  cargoFixture(t, name+".Cargo.toml"),
		"Cargo.lock":  cargoFixture(t, name+".Cargo.lock"),
		"src/main.rs": "fn main() {}\n",
	})
	return gh
}

// itCargoPlanned is the Cargo item the plan makes of the finding.
func itCargoPlanned(t *testing.T, gh *fakeGitHub, f scanner.Finding) LanguageItem {
	t.Helper()
	return cargoItem(t, cargoPlan(t, gh, langInput("shop", "api", f)))
}

// itCargoRun runs the update stage over the item in the Rust runtime and
// wants a pull request candidate whose checks ran.
func itCargoRun(t *testing.T, e *itEnv, gh *fakeGitHub, it LanguageItem, runtimeID string) LanguageItem {
	t.Helper()
	tr := e.trivy
	tr.Severity = []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}
	prepared, err := tr.CurrentConditions(e.ctx)
	if err != nil {
		t.Fatalf("trivy conditions: %v", err)
	}
	cfg := e.config(LangUpdateConfig{GitHub: gh, MaxJobs: 4, JobIDPrefix: "it"})
	cfg.Scanner, cfg.Prepared = tr, prepared
	cfg.cargoRuntimeID = runtimeID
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
		t.Logf("steps=%+v cargo=%+v dependents=%+v", got.Update.Steps, got.Update.Cargo, got.Update.CargoDependents)
	}
	if got.Category != CategoryPRCandidate {
		t.Fatalf("category = %s (%s: %s), want pr_candidate", got.Category, got.Reason, got.Detail)
	}
	if !got.UpdateExecuted || !got.PostUpdateCheckExecuted {
		t.Errorf("executed flags = %v %v", got.UpdateExecuted, got.PostUpdateCheckExecuted)
	}
	if rt := got.Update.Runtime; rt == nil || rt.Digest == "" || rt.ID != runtimeID {
		t.Errorf("runtime = %+v", got.Update.Runtime)
	}
	if len(got.Artifacts) != 1 || got.Artifacts[0].Path != "svc/Cargo.lock" || len(got.Artifacts[0].Content) == 0 {
		t.Fatalf("artifacts = %+v", got.Artifacts)
	}
	return got
}

// cargoITPackage is the package of the item with the name and version.
func cargoITPackage(t *testing.T, it LanguageItem, name, version string) LanguagePackage {
	t.Helper()
	for _, p := range it.Packages {
		if p.Name == name && p.Installed == version {
			return p
		}
	}
	t.Fatalf("no package %s %s in %+v", name, version, it.Packages)
	return LanguagePackage{}
}

// cargoITLock is the Cargo.lock the item gives the pull request.
func cargoITLock(t *testing.T, it LanguageItem) *cargoLock {
	t.Helper()
	l, err := parseCargoLock(it.Artifacts[0].Content)
	if err != nil {
		t.Fatalf("the Cargo.lock of the pull request: %v", err)
	}
	return l
}

// cargoITHas wants the crates.io crate of the name and version to be in the
// Cargo.lock, or not to be.
func cargoITHas(t *testing.T, l *cargoLock, name, version string, want bool) {
	t.Helper()
	if got := l.find(name, version, cratesIOSource) >= 0; got != want {
		t.Errorf("%s %s in the Cargo.lock of the pull request = %v, want %v", name, version, got, want)
	}
}

// cargoITMoved wants the crate of the old Cargo.lock ("name@version") to have
// moved to one version in the same series, which is in the Cargo.lock.
func cargoITMoved(t *testing.T, it LanguageItem, l *cargoLock, key string) {
	t.Helper()
	moves := it.Update.Cargo.MovesOf(key)
	if len(moves) != 1 {
		t.Fatalf("moves of %s = %+v, want one", key, moves)
	}
	m := moves[0]
	from, ok1 := parseCargoVersion(m.From)
	to, ok2 := parseCargoVersion(m.To)
	if !ok1 || !ok2 || cargoSeries(from) != cargoSeries(to) {
		t.Errorf("%s moved to %s, outside its series", key, m.To)
	}
	cargoITHas(t, l, m.Name, m.To, true)
}

// cargoITResolved wants the source check to have passed and resolved the
// vulnerability.
func cargoITResolved(t *testing.T, it LanguageItem, vuln string) {
	t.Helper()
	sc := it.SourceCheck
	if sc == nil || !sc.Passed {
		t.Fatalf("source check = %+v", sc)
	}
	for _, r := range sc.Resolved {
		if r.VulnID == vuln {
			return
		}
	}
	t.Errorf("%s is not among the resolved findings %+v", vuln, sc.Resolved)
}
