package remediation

import (
	"os"
	"path/filepath"
	"testing"
)

// A Cargo record made under the previous generation of the checks gets this
// generation's fingerprint when the update made now has the same key and the
// same fix targets, so that the unit is tied to it from the next cycle.
func TestPRStageCargoRecordOfThePreviousGeneration(t *testing.T) {
	fx := langFixtures()["cargo"]
	prepare := func(t *testing.T) (*prHarness, LanguageItem) {
		h := langHarness(t, fx)
		done := h.langItem(fx)
		h.run(prLangPlan(done))
		f := h.load()
		if len(f.PRs) != 1 {
			t.Fatalf("pull requests %d", len(f.PRs))
		}
		f.PRs[0].Lang.InputFingerprint = legacyCargoFingerprint(done)
		if err := h.store.Save(f); err != nil {
			t.Fatal(err)
		}
		return h, done
	}

	t.Run("the same fix targets", func(t *testing.T) {
		h, done := prepare(t)
		wantStatus(t, onlyUnit(t, h.run(prLangPlan(done))), PRStatusOpen, "")
		if got := h.load().PRs[0].Lang.InputFingerprint; got != LanguageInputFingerprint(done) {
			t.Errorf("fingerprint %q, want this generation's", got)
		}
		plan := prLangPlan(candidateOf(done))
		if _, bound := BindProposedLanguageUpdates(&plan, h.store); bound != 1 {
			t.Error("the next cycle is not tied to the pull request")
		}
	})

	t.Run("other fix targets", func(t *testing.T) {
		h, done := prepare(t)
		f := h.load()
		extra := f.PRs[0].FixTargets[0]
		extra.VulnID = "CVE-0000-0001"
		f.PRs[0].FixTargets = append(f.PRs[0].FixTargets, extra)
		if err := h.store.Save(f); err != nil {
			t.Fatal(err)
		}
		h.run(prLangPlan(done))
		if got := h.load().PRs[0].Lang.InputFingerprint; got != legacyCargoFingerprint(done) {
			t.Errorf("fingerprint %q, want the one of the previous generation kept", got)
		}
	})

	t.Run("a fingerprint of other inputs", func(t *testing.T) {
		h, done := prepare(t)
		f := h.load()
		f.PRs[0].Lang.InputFingerprint = "inputs-of-another-cycle"
		if err := h.store.Save(f); err != nil {
			t.Fatal(err)
		}
		h.run(prLangPlan(done))
		if got := h.load().PRs[0].Lang.InputFingerprint; got != "inputs-of-another-cycle" {
			t.Errorf("fingerprint %q, want it kept", got)
		}
	})
}

// legacyCargoFingerprint is empty for another manager.
func TestLegacyCargoFingerprintOtherManagers(t *testing.T) {
	if got := legacyCargoFingerprint(LanguageItem{Manager: ManagerNpm}); got != "" {
		t.Errorf("npm item: %q", got)
	}
}

func TestCargoCheckDeclaredEdges(t *testing.T) {
	targets := []cargoCheckTarget{tgt("tokio", "1.18.0", "1.18.4")}
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tokio 1.18.0"}, decl: []string{"tokio=^1"}},
		{name: "bytes", ver: "1.0.0"},
		{name: "tokio", ver: "1.18.0", deps: []string{"bytes 1.0.0"}, decl: []string{"bytes=^1"}},
	}
	after := func() []tcr {
		return []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"tokio 1.18.4"}, decl: []string{"tokio=^1"}},
			{name: "bytes", ver: "1.0.0"},
			{name: "tokio", ver: "1.18.4", deps: []string{"bytes 1.0.0"}, decl: []string{"bytes=^1"}},
		}
	}

	// A new crate keeps every dependency it declares and is not optional,
	// one for a platform included.
	a := after()
	a[2].decl = []string{"bytes=^1", "mio=^0.8"}
	idx := tindex(before, a)
	idx.rels["tokio"][1].Deps[1].Target = "cfg(unix)"
	wantManual(t, tcase{before: before, after: a, targets: targets, idx: idx}, ReasonUnexplainedDiff, "declarations of tokio 1.18.4 on mio")

	// An optional one may be left out.
	a = after()
	a[2].decl = []string{"bytes=^1", "mio?=^0.8"}
	wantOK(t, tcase{before: before, after: a, targets: targets})

	// One declaration resolves to one crate: two versions of a name from one
	// declaration are refused.
	b2 := append(before[:len(before):len(before)], tcr{name: "bytes", ver: "2.0.0"})
	a = after()
	a = append(a, tcr{name: "bytes", ver: "2.0.0"})
	a[2].deps = []string{"bytes 1.0.0", "bytes 2.0.0"}
	a[2].decl = []string{"bytes=>=1, <3"}
	b2[0].deps = []string{"bytes 2.0.0", "tokio 1.18.0"}
	b2[0].decl = []string{"bytes=^2", "tokio=^1"}
	a[0].deps = []string{"bytes 2.0.0", "tokio 1.18.4"}
	a[0].decl = []string{"bytes=^2", "tokio=^1"}
	wantManual(t, tcase{before: b2, after: a, targets: targets}, ReasonUnexplainedDiff, "declarations of tokio 1.18.4 on bytes")
	// Two declarations may resolve to the two.
	a[2].decl = []string{"bytes=^1", "bytes2=^2"}
	idx = tindex(b2, a)
	idx.rels["tokio"][1].Deps[1] = CargoIndexDep{Name: "bytes2", Package: "bytes", Req: "^2", Kind: "normal"}
	wantOK(t, tcase{before: b2, after: a, targets: targets, idx: idx})
}

// A crate kept at its version is matched only for the names whose
// dependencies changed: a declaration this program does not evaluate on a
// name the update did not touch does not stop it.
func TestCargoCheckDeclaredEdgesOfAKeptCrate(t *testing.T) {
	targets := []cargoCheckTarget{tgt("spki", "0.8.0", "0.8.1")}
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"pkcs8 0.11.0"}, decl: []string{"pkcs8=^0.11"}},
		{name: "der", ver: "0.8.0"},
		{name: "pkcs8", ver: "0.11.0", deps: []string{"der 0.8.0", "spki 0.8.0"}, decl: []string{"der=^0.8.0-rc.12", "spki=^0.8"}},
		{name: "spki", ver: "0.8.0"},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"pkcs8 0.11.0"}, decl: []string{"pkcs8=^0.11"}},
		{name: "der", ver: "0.8.0"},
		{name: "pkcs8", ver: "0.11.0", deps: []string{"der 0.8.0", "spki 0.8.1"}, decl: []string{"der=^0.8.0-rc.12", "spki=^0.8"}},
		{name: "spki", ver: "0.8.1"},
	}
	wantOK(t, tcase{before: before, after: after, targets: targets})

	// In what the targets lead to, the edge of a name that goes away, though
	// declared and not optional, is refused (der is still used by app).
	tt := []cargoCheckTarget{tgt("tokio", "1.18.0", "1.18.4")}
	b := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"der 0.8.0", "tokio 1.18.0"}, decl: []string{"der=^0.8", "tokio=^1"}},
		{name: "der", ver: "0.8.0"},
		{name: "helper", ver: "1.0.0", deps: []string{"der 0.8.0", "spki 0.8.0"}, decl: []string{"der=^0.8", "spki=^0.8"}},
		{name: "spki", ver: "0.8.0"},
		{name: "tokio", ver: "1.18.0", deps: []string{"helper 1.0.0"}, decl: []string{"helper=^1"}},
	}
	a := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"der 0.8.0", "tokio 1.18.4"}, decl: []string{"der=^0.8", "tokio=^1"}},
		{name: "der", ver: "0.8.0"},
		{name: "helper", ver: "1.0.0", deps: []string{"spki 0.8.0"}, decl: []string{"der=^0.8", "spki=^0.8"}},
		{name: "spki", ver: "0.8.0"},
		{name: "tokio", ver: "1.18.4", deps: []string{"helper 1.0.0"}, decl: []string{"helper=^1"}},
	}
	wantManual(t, tcase{before: b, after: a, targets: tt}, ReasonUnexplainedDiff, "declarations of helper 1.0.0 on der")
	// As an optional dependency it may go.
	a[2].decl = []string{"der?=^0.8", "spki=^0.8"}
	b[2].decl = a[2].decl
	wantOK(t, tcase{before: b, after: a, targets: tt})
}

func TestCargoCheckCycles(t *testing.T) {
	targets := []cargoCheckTarget{tgt("tokio", "1.18.0", "1.18.4")}
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tokio 1.18.0"}, decl: []string{"tokio=^1"}},
		{name: "loopy", ver: "1.0.0"},
		{name: "tokio", ver: "1.18.0"},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tokio 1.18.4"}, decl: []string{"tokio=^1"}},
		{name: "loopy", ver: "1.0.1", deps: []string{"tokio 1.18.4"}, decl: []string{"tokio=^1"}},
		{name: "tokio", ver: "1.18.4", deps: []string{"loopy 1.0.1"}, decl: []string{"loopy=^1"}},
	}
	before[2].deps, before[2].decl = []string{"loopy 1.0.0"}, []string{"loopy=^1"}
	wantManual(t, tcase{before: before, after: after, targets: targets}, ReasonUnexplainedDiff, "cycle")
}

// A crate kept at its version with no dependency changed is not looked up.
func TestCargoCheckDeclaredEdgesLookUpOnlyWhatChanged(t *testing.T) {
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"quiet 1.0.0", "tokio 1.18.0"}, decl: []string{"quiet=^1", "tokio=^1"}},
		{name: "quiet", ver: "1.0.0"},
		{name: "tokio", ver: "1.18.0"},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"quiet 1.0.0", "tokio 1.18.4"}, decl: []string{"quiet=^1", "tokio=^1"}},
		{name: "quiet", ver: "1.0.0"},
		{name: "tokio", ver: "1.18.4"},
	}
	idx := tindex(before, after)
	delete(idx.rels, "quiet")
	wantOK(t, tcase{before: before, after: after, targets: []cargoCheckTarget{tgt("tokio", "1.18.0", "1.18.4")}, idx: idx})
}

func TestCargoDeclsExplainEdges(t *testing.T) {
	edge := func(vs ...string) []cargoCrate {
		var out []cargoCrate
		for _, v := range vs {
			out = append(out, cargoCrate{name: "bar", version: v, source: cratesIOSource})
		}
		return out
	}
	decl := func(req string, optional bool) CargoIndexDep {
		return CargoIndexDep{Name: "bar", Req: req, Kind: "normal", Optional: optional}
	}
	// Many declarations may resolve to one crate.
	var many []CargoIndexDep
	for i := 0; i < 20; i++ {
		many = append(many, decl("^1", false))
	}
	if !cargoDeclsExplainEdges(many, edge("1.5.0")) {
		t.Error("twenty declarations of one crate were refused")
	}
	// Declarations that overlap but cannot each take a crate of their own.
	if cargoDeclsExplainEdges([]CargoIndexDep{decl(">=1, <3", false), decl(">=1, <3", false)}, edge("1.5.0", "2.1.0", "2.2.0")) {
		t.Error("three crates from two declarations were accepted")
	}
	if !cargoDeclsExplainEdges([]CargoIndexDep{decl(">=1, <3", false), decl("^2", false)}, edge("1.5.0", "2.1.0")) {
		t.Error("two crates from two declarations were refused")
	}
	// The wide declaration first takes 1.5.0 and has to give it up for 2.1.0.
	if !cargoDeclsExplainEdges([]CargoIndexDep{decl(">=1, <3", false), decl("^1", false)}, edge("1.5.0", "2.1.0")) {
		t.Error("a matching that moves a declaration was not found")
	}
	// As many declarations as crates, each with a candidate, and still the
	// first two crates have only the wide declaration.
	if cargoDeclsExplainEdges([]CargoIndexDep{decl(">=1, <3", false), decl("^3", false), decl("^3", false)}, edge("1.5.0", "2.1.0", "3.0.0")) {
		t.Error("two crates were given one declaration")
	}
	// A declaration that is not optional and allows none of them.
	if cargoDeclsExplainEdges([]CargoIndexDep{decl("^1", false), decl("^3", false)}, edge("1.5.0")) {
		t.Error("a declaration that allows none was accepted")
	}
	if !cargoDeclsExplainEdges([]CargoIndexDep{decl("^1", false), decl("^3", true)}, edge("1.5.0")) {
		t.Error("an optional declaration that allows none was refused")
	}
}

// A parent outside what the targets lead to is matched for the name whose
// dependency moved: its two declarations resolve to one crate, both must
// allow it.
func TestCargoCheckDeclaredEdgesOfAParentOutsideTheScope(t *testing.T) {
	targets := []cargoCheckTarget{tgt("bar", "1.3.0", "1.5.0")}
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"bar 1.3.0", "parent 1.0.0"}, decl: []string{"bar=^1", "parent=^1"}},
		{name: "bar", ver: "1.3.0"},
		{name: "parent", ver: "1.0.0", deps: []string{"bar 1.3.0"}},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"bar 1.5.0", "parent 1.0.0"}, decl: []string{"bar=^1", "parent=^1"}},
		{name: "bar", ver: "1.5.0"},
		{name: "parent", ver: "1.0.0", deps: []string{"bar 1.5.0"}},
	}
	idx := tindex(before, after)
	idx.rels["parent"][0].Deps = []CargoIndexDep{{Name: "bar", Req: "^1", Kind: "normal"}, {Name: "bar", Req: ">=1, <1.4", Kind: "build"}}
	wantManual(t, tcase{before: before, after: after, targets: targets, idx: idx}, ReasonUnexplainedDiff, "declarations of parent 1.0.0 on bar")
	idx.rels["parent"][0].Deps[1].Req = ">=1, <2"
	wantOK(t, tcase{before: before, after: after, targets: targets, idx: idx})
}

// Packages of the workspace that depend on each other (by dev-dependencies)
// are not a cycle the check refuses.
func TestCargoCheckCyclesThroughTheWorkspace(t *testing.T) {
	targets := []cargoCheckTarget{tgt("tokio", "1.18.0", "1.18.4")}
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tokio 1.18.0", "util 0.1.0"}, decl: []string{"tokio=^1"}},
		{name: "tokio", ver: "1.18.0"},
		{name: "util", ver: "0.1.0", member: true, deps: []string{"app 0.1.0"}},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tokio 1.18.4", "util 0.1.0"}, decl: []string{"tokio=^1"}},
		{name: "tokio", ver: "1.18.4"},
		{name: "util", ver: "0.1.0", member: true, deps: []string{"app 0.1.0"}},
	}
	wantOK(t, tcase{before: before, after: after, targets: targets})
}

// A record rebuilt from a marker is verified for a Cargo update only when
// the fix targets the marker gave are the update's.
func TestPRStageCargoMarkerRecordNeedsTheSameFixTargets(t *testing.T) {
	fx := langFixtures()["cargo"]
	h := langHarness(t, fx)
	done := h.langItem(fx)
	h.run(prLangPlan(done))
	if err := os.Remove(filepath.Join(h.dir, "prs.json")); err != nil {
		t.Fatal(err)
	}
	h.run(prLangPlan(done)) // rebuilt from the marker, and verified
	f := h.load()
	f.PRs[0].InputVerified = false
	f.PRs[0].Lang.InputFingerprint = legacyCargoFingerprint(done)
	f.PRs[0].FixTargets[0].VulnID = "CVE-0000-0002"
	if err := h.store.Save(f); err != nil {
		t.Fatal(err)
	}
	h.run(prLangPlan(done))
	rec := h.load().PRs[0]
	if rec.InputVerified || rec.Lang.InputFingerprint == LanguageInputFingerprint(done) {
		t.Errorf("record = verified %v, fingerprint %q", rec.InputVerified, rec.Lang.InputFingerprint)
	}
}
