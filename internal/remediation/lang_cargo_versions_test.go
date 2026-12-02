package remediation

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// A Cargo.lock can hold one crate at several versions, one in each series.
// worldV is an application that uses rustls 0.23 itself and rustls 0.21
// through reqwest; the update moves rustls 0.23.40 to 0.23.46 and leaves 0.21.
func worldV() (before, after []tcr) {
	before = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"reqwest 0.11.27", "rustls 0.23.40"}, decl: []string{"rustls=^0.23", "reqwest=^0.11"}},
		{name: "reqwest", ver: "0.11.27", deps: []string{"rustls 0.21.12"}, decl: []string{"rustls=^0.21"}},
		{name: "ring", ver: "0.16.20"},
		{name: "ring", ver: "0.17.3"},
		{name: "rustls", ver: "0.21.12", deps: []string{"ring 0.16.20"}, decl: []string{"ring=^0.16"}},
		{name: "rustls", ver: "0.23.40", deps: []string{"ring 0.17.3"}, decl: []string{"ring=^0.17"}},
	}
	after = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"reqwest 0.11.27", "rustls 0.23.46"}, decl: []string{"rustls=^0.23", "reqwest=^0.11"}},
		{name: "reqwest", ver: "0.11.27", deps: []string{"rustls 0.21.12"}, decl: []string{"rustls=^0.21"}},
		{name: "ring", ver: "0.16.20"},
		{name: "ring", ver: "0.17.3"},
		{name: "rustls", ver: "0.21.12", deps: []string{"ring 0.16.20"}, decl: []string{"ring=^0.16"}},
		{name: "rustls", ver: "0.23.46", deps: []string{"ring 0.17.3"}, decl: []string{"ring=^0.17"}},
	}
	return
}

func caseV() tcase {
	b, a := worldV()
	return tcase{before: b, after: a, targets: []cargoCheckTarget{tgt("rustls", "0.23.40", "0.23.46")}}
}

// The other version stays as it was, with what depends on it.
func TestCargoCheckOneOfTwoVersions(t *testing.T) {
	ch := wantOK(t, caseV())
	if len(ch.Targets) != 1 || ch.Targets[0] != (CargoCrateChange{"rustls", "0.23.40", "0.23.46"}) || len(ch.Others) != 0 {
		t.Errorf("change = %+v", ch)
	}
}

// Both versions are targets, each moved within its series.
func TestCargoCheckBothVersions(t *testing.T) {
	tc := caseV()
	tpick(tc.after, "reqwest").deps = []string{"rustls 0.21.13"}
	for i := range tc.after {
		if tc.after[i].name == "rustls" && tc.after[i].ver == "0.21.12" {
			tc.after[i].ver = "0.21.13"
		}
	}
	tc.targets = append(tc.targets, tgt("rustls", "0.21.12", "0.21.13"))
	wantOK(t, tc)
	// Every version of the name is a target: what depended on an installed
	// version must still depend on its new version.
	bad := tcase{before: tc.before, after: append([]tcr(nil), tc.after...), targets: tc.targets}
	for i := range bad.after {
		if bad.after[i].name == "reqwest" {
			bad.after[i].deps = nil
		}
	}
	wantManual(t, bad, ReasonUnexplainedDiff, "does not depend on rustls 0.21.13")
	// The same crate twice is refused.
	tc.targets = append(tc.targets, tgt("rustls", "0.21.12", "0.21.13"))
	_, f, _ := tc.run(t)
	if f == nil || f.reason != ReasonUpdateInputInvalid || !strings.Contains(f.detail, "given twice") {
		t.Errorf("a target given twice: %+v", f)
	}
}

// What used the target's installed version is moved to its new version, not
// to the other version of the name.
func TestCargoCheckUseMovedToOtherVersion(t *testing.T) {
	tc := caseV()
	tpick(tc.after, "app").deps = []string{"reqwest 0.11.27", "rustls 0.21.12"}
	wantManual(t, tc, ReasonUnexplainedDiff, "does not depend on rustls 0.23.46")
}

// The other version keeps the crates that depend on it and its own
// dependencies.
func TestCargoCheckOtherVersionKept(t *testing.T) {
	tc := caseV()
	tc.after = append(tc.after, tcr{name: "extra", ver: "1.0.0", deps: []string{"rustls 0.21.12"}, decl: []string{"rustls=^0.21"}})
	wantManual(t, tc, ReasonUnexplainedDiff, "changed which crates depend on rustls 0.21.12")

	tc = caseV()
	for i := range tc.after {
		if tc.after[i].name == "rustls" && tc.after[i].ver == "0.21.12" {
			tc.after[i].deps = nil
		}
	}
	wantManual(t, tc, ReasonUnexplainedDiff, "changed the dependencies of rustls 0.21.12")

	tc = caseV()
	tc.after = tdrop2(tc.after, "rustls", "0.21.12")
	tpick(tc.after, "reqwest").deps = nil
	wantManual(t, tc, ReasonUnexplainedDiff, "removed rustls 0.21.12")
}

// A crate whose dependencies the update changed, though its version did not,
// may not lead to the other version: the way to it through that crate is new.
func TestCargoCheckChangedCrateReachesOtherVersion(t *testing.T) {
	b, a := worldV()
	// app uses s, s uses q 1; q 2 uses rustls 0.21 and is used by app too.
	add := func(w []tcr, sDep string) []tcr {
		w = append(w,
			tcr{name: "q", ver: "1.0.0"},
			tcr{name: "q", ver: "2.0.0", deps: []string{"rustls 0.21.12"}, decl: []string{"rustls=^0.21"}},
			tcr{name: "s", ver: "1.0.0", deps: []string{sDep}, decl: []string{"q=>=1"}},
		)
		app := tpick(w, "app")
		app.deps = append(app.deps, "q 2.0.0", "s 1.0.0")
		app.decl = append(app.decl, "q=^2", "s=^1")
		return w
	}
	tc := tcase{before: add(b, "q 1.0.0"), after: add(a, "q 2.0.0"), targets: []cargoCheckTarget{tgt("rustls", "0.23.40", "0.23.46")}}
	wantManual(t, tc, ReasonUnexplainedDiff, "rustls 0.21.12, another version of a target's name, can be reached from what the update changed")
}

// The requirements of a package of the workspace are judged for the version
// they resolved to: a package that declares two series of a crate under two
// keys has the declaration of the other series left out, and two declarations
// of one series (for the build and for tests) must both allow the target.
func TestCargoMemberRequirements(t *testing.T) {
	one := map[string][]string{"app": {"0.8.5"}}
	two := map[string][]string{"app": {"0.8.5", "0.9.3"}}
	rq := func(req string) cargoRequirement {
		return cargoRequirement{file: "Cargo.toml", pkg: "app", table: "dependencies", key: "rand", req: req}
	}
	for name, c := range map[string]struct {
		reqs              []cargoRequirement
		users             map[string][]string
		installed, target string
		want              Reason
	}{
		"two series under two keys":              {[]cargoRequirement{rq("0.8"), rq("0.9")}, two, "0.8.5", "0.8.6", ""},
		"the other series is the one held":       {[]cargoRequirement{rq("=0.8.5"), rq("0.9")}, two, "0.8.5", "0.8.6", ReasonRangeExcludesFix},
		"the build and the tests":                {[]cargoRequirement{rq("0.8"), rq("=0.8.5")}, one, "0.8.5", "0.8.6", ReasonRangeExcludesFix},
		"none allows the installed version":      {[]cargoRequirement{rq("=0.9.0")}, one, "0.8.5", "0.8.6", ReasonRangeExcludesFix},
		"none allows it, one allows the target":  {[]cargoRequirement{rq(">=0.8.6, <0.9")}, one, "0.8.5", "0.8.6", ReasonRangeNotEvaluable},
		"a package that does not depend on it":   {[]cargoRequirement{rq("=0.8.5")}, map[string][]string{}, "0.8.5", "0.8.6", ""},
		"a requirement that cannot be judged":    {[]cargoRequirement{rq("0.8.0-beta.1")}, one, "0.8.5", "0.8.6", ReasonRangeNotEvaluable},
		"a pre-release in the lock":              {[]cargoRequirement{rq("^1")}, map[string][]string{"app": {"1.2.0-beta.1"}}, "1.2.0-beta.1", "1.2.0", ReasonRangeNotEvaluable},
		"a package that declares nothing of it":  {nil, one, "0.8.5", "0.8.6", ReasonRangeNotEvaluable},
		"one declaration for both series, fixed": {[]cargoRequirement{rq(">=0.8, <0.10"), rq("0.9")}, two, "0.8.5", "0.8.6", ReasonRangeNotEvaluable},
		// A declaration that allows both versions the package depends on may
		// be the one of either: it holds the target back only as not judged.
		"one declaration for both series, held": {[]cargoRequirement{rq(">=0.8, <=0.9.3"), rq("0.9")}, two, "0.9.3", "0.9.4", ReasonRangeNotEvaluable},
	} {
		if got, detail := cargoMemberRequirements(c.reqs, c.users, "rand", c.installed, c.target); got != c.want {
			t.Errorf("%s: got %q (%s), want %q", name, got, detail, c.want)
		}
	}
}

// A target whose name the file has once is not held to the checks of a name
// it has twice, in the same update: the old version of a moved crate that
// depended on it may go.
func TestCargoCheckMixedTargets(t *testing.T) {
	tc := caseV()
	// rustls 0.23 depends on ring 0.17, which the update moves as well.
	for _, w := range []*[]tcr{&tc.before, &tc.after} {
		for i := range *w {
			if (*w)[i].name == "ring" && (*w)[i].ver == "0.16.20" {
				(*w)[i].name = "untrusted"
			}
		}
	}
	tpick(tc.before, "rustls").deps = []string{"untrusted 0.16.20"}
	tpick(tc.before, "rustls").decl = []string{"untrusted=^0.16"}
	tpick(tc.after, "rustls").deps = []string{"untrusted 0.16.20"}
	tpick(tc.after, "rustls").decl = []string{"untrusted=^0.16"}
	for i := range tc.after {
		if tc.after[i].name == "ring" {
			tc.after[i].ver = "0.17.14"
		}
		if tc.after[i].name == "rustls" && tc.after[i].ver == "0.23.46" {
			tc.after[i].deps = []string{"ring 0.17.14"}
		}
	}
	tc.targets = append(tc.targets, tgt("ring", "0.17.3", "0.17.14"))
	wantOK(t, tc)
}

// A package of the workspace of the target's name, at another version, is
// another version of the name: its dependencies stay as they were.
func TestCargoCheckWorkspacePackageOfTheName(t *testing.T) {
	world := func(target, helper string) []tcr {
		return []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"foo " + target, "foo 2.0.0"}, decl: []string{"foo=^1"}},
			{name: "foo", ver: "2.0.0", member: true, deps: []string{"helper " + helper}, decl: []string{"helper=^1"}},
			{name: "foo", ver: target, deps: []string{"helper " + helper}, decl: []string{"helper=^1"}},
			{name: "helper", ver: helper},
		}
	}
	tc := tcase{before: world("1.0.0", "1.0.0"), after: world("1.0.1", "1.0.1"), targets: []cargoCheckTarget{tgt("foo", "1.0.0", "1.0.1")}}
	wantManual(t, tc, ReasonUnexplainedDiff, "changed the dependencies of foo 2.0.0 (workspace)")
	tc.after = world("1.0.1", "1.0.0")
	wantOK(t, tc)
}

// The update tells the versions of a crate apart by its key; every other
// manager keeps the matching name.
func TestUpdateKeyOfCargoVersions(t *testing.T) {
	a := LanguagePackage{Ecosystem: typeCargo, Name: "rustls", Installed: "0.23.40"}
	b := LanguagePackage{Ecosystem: typeCargo, Name: "rustls", Installed: "0.21.12"}
	if a.updateKey() == b.updateKey() || a.updateKey() != "rustls@0.23.40" {
		t.Errorf("keys = %q %q", a.updateKey(), b.updateKey())
	}
	n := LanguagePackage{Ecosystem: typeNodePkg, Name: "lodash", Installed: "4.17.20"}
	if n.updateKey() != "lodash" {
		t.Errorf("npm key = %q", n.updateKey())
	}
	if cargoFrom(a) != "0.23.40" || cargoFrom(n) != "" {
		t.Errorf("from = %q %q", cargoFrom(a), cargoFrom(n))
	}
}

// A fix target of a Cargo crate is of its version; one without a version (of
// a record made before versions were kept) is another target.
func TestFixTargetKeyVersion(t *testing.T) {
	coord := PackageCoord{Ecosystem: "cargo", Class: "lang", Name: "rustls"}
	a := FixTarget{Location: "svc/Cargo.lock", VulnID: "GHSA-1", Package: coord, Version: "0.23.40"}
	b := a
	b.Version = "0.21.12"
	old := a
	old.Version = ""
	if a.key() == b.key() || a.key() == old.key() {
		t.Errorf("keys = %q %q %q", a.key(), b.key(), old.key())
	}
	if !strings.HasPrefix(a.key(), old.key()) {
		t.Errorf("a key without a version changed: %q", old.key())
	}
}

// The update key of a Cargo record is of the Cargo.lock it wrote; a record of
// another manager has the key it had.
func TestLangRecordUpdateKeyLock(t *testing.T) {
	entries := []LangKeyEntry{{Ecosystem: "cargo", Name: "rustls", From: "0.23.40", Adopted: "0.23.46", Positions: []string{"svc/Cargo.lock"}}}
	r1 := LangRecord{Manager: "cargo", Packages: entries, LockSHA256: "aa"}
	r2 := r1
	r2.LockSHA256 = "bb"
	if r1.updateKey("t") == r2.updateKey("t") {
		t.Error("the Cargo.lock does not change the key")
	}
	npm := LangRecord{Manager: "npm", Packages: []LangKeyEntry{{Ecosystem: "npm", Name: "lodash", Adopted: "4.17.21"}}}
	if npm.updateKey("t") != LangUpdateKey("t", npm.Packages, nil) {
		t.Error("the key of an npm record changed")
	}
	// Two versions of one crate are two entries, in the order of their
	// versions.
	two := sortedLangEntries([]LangKeyEntry{
		{Ecosystem: "cargo", Name: "rustls", From: "0.23.40", Adopted: "0.23.46"},
		{Ecosystem: "cargo", Name: "rustls", From: "0.21.12", Adopted: "0.21.13"},
	})
	if two[0].From != "0.21.12" {
		t.Errorf("order = %+v", two)
	}
}

// The fingerprint of a Cargo item names the vulnerabilities of each crate with
// the fixes they name.
func TestCargoFingerprintVulns(t *testing.T) {
	p := LanguagePackage{Ecosystem: typeCargo, Name: "rustls", Installed: "0.23.40", SelectionLowerBound: "0.23.46", Action: ActionUpdate,
		CVEs: []CVERef{{VulnID: "GHSA-1", FixedVers: []string{"0.23.46, 0.21.13"}}}}
	it := LanguageItem{Key: "deps:ex/app@main:svc#cargo", Manager: ManagerCargo, Packages: []LanguagePackage{p}}
	if got := cargoVulnKeys(p); len(got) != 1 || got[0] != "GHSA-1=0.21.13,0.23.46" {
		t.Errorf("vulns = %v", got)
	}
	fp := LanguageInputFingerprint(it)
	it.Packages[0].CVEs = []CVERef{{VulnID: "GHSA-1", FixedVers: []string{"0.23.47, 0.21.13"}}}
	if LanguageInputFingerprint(it) == fp {
		t.Error("a fix named again does not change the fingerprint")
	}
}

// The body lists the other versions of an updated crate, which stay.
func TestCargoOtherVersions(t *testing.T) {
	in := []SourceOccurrence{{Path: "svc/Cargo.lock", Matched: true}}
	up := LanguagePackage{Ecosystem: typeCargo, Name: "rustls", Installed: "0.23.40", Action: ActionUpdate, Occurrences: in}
	other := LanguagePackage{Ecosystem: typeCargo, Name: "rustls", Installed: "0.21.12", Action: ActionManual, Reason: ReasonCargoFixInOtherSeries, Occurrences: in}
	// A version the image runs that Cargo.lock does not have is not one the
	// file keeps.
	absent := LanguagePackage{Ecosystem: typeCargo, Name: "rustls", Installed: "0.22.0", Action: ActionManual, Reason: ReasonNotFoundInSource}
	unrelated := LanguagePackage{Ecosystem: typeCargo, Name: "ring", Installed: "0.16.20", Action: ActionManual, Occurrences: in}
	it := &LanguageItem{Manager: ManagerCargo, Packages: []LanguagePackage{up, other, absent, unrelated}}
	got := cargoOtherVersions(it, []LanguagePackage{up})
	if len(got) != 1 || got[0].Installed != "0.21.12" {
		t.Errorf("others = %+v", got)
	}
	it.Manager = ManagerNpm
	if cargoOtherVersions(it, []LanguagePackage{up}) != nil {
		t.Error("an npm item lists other versions")
	}
}

// One of two versions of a crate is planned and updated on its own; the
// other, whose fix is only in another series, stays. The same vulnerability
// is reported for both: it is resolved for the version that moved and remains
// for the other, and the update passes.
func TestCargoUpdate_OneOfTwoVersions(t *testing.T) {
	before, after := worldV()
	files := map[string]string{
		"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrustls = \"0.23\"\nreqwest = \"0.11\"\n",
		"Cargo.lock":  string(tlock(4, before)),
		"src/main.rs": cargoLibRS,
	}
	in := langInput("shop", "api",
		rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.23.40", "0.23.46"),
		rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.21.12", "0.23.46"),
	)
	f := newCargoFlow(t, files, tindex(before, after), in, nil)
	f.vulns = map[string][]string{"rustls@0.23.40": {"GHSA-R"}, "rustls@0.21.12": {"GHSA-R"}}
	f.lock = func(map[string][]byte) []byte { return tlock(4, after) }
	it := f.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// The other version is first tried by moving the crates on its way; it
	// stays, so the candidate is updated on its own after that.
	if len(f.work.jobs) != 2 || len(f.work.jobs[0].Steps) != 1 || f.work.jobs[0].Steps[0].Op != worker.OpCargoUnlock ||
		len(f.work.jobs[1].Steps) != 1 ||
		f.work.jobs[1].Steps[0].Packages[0] != (worker.Package{Name: "rustls", From: "0.23.40", Version: "0.23.46"}) {
		t.Fatalf("jobs = %+v", f.work.jobs)
	}
	if d := it.Update.CargoDependents; d == nil || len(d.Runs) != 2 || d.Adopted != 1 || d.Runs[0].Outcome != CargoRunAdoptable {
		t.Fatalf("dependents = %+v", d)
	}
	// The index entry of the name is read once, for the release and the check.
	if n := f.idx.calls["rustls"]; n != 1 {
		t.Errorf("rustls was looked up %d times", n)
	}
	got := cargoPackages(it)
	if p := got["rustls@0.23.40"]; p.AdoptedVersion != "0.23.46" || p.Reason != ReasonUpdateVerified {
		t.Errorf("0.23.40 = %+v", p)
	}
	if p := got["rustls@0.21.12"]; p.Action != ActionManual || p.Reason != ReasonCargoFixInOtherSeries || p.AdoptedVersion != "" {
		t.Errorf("0.21.12 = %+v", p)
	}
	sc := it.SourceCheck
	if sc == nil || !sc.Passed || len(sc.Resolved) != 1 || sc.Resolved[0].Version != "0.23.40" ||
		len(sc.Remaining) != 1 || sc.Remaining[0].Version != "0.21.12" || len(sc.Introduced) != 0 {
		t.Fatalf("source check = %+v", sc)
	}
}

// Both versions of a crate with the same vulnerability are updated, each in
// its series, in one job of two steps; the vulnerability is resolved for both.
func TestCargoUpdate_BothVersions(t *testing.T) {
	before, after := worldV()
	tpick(after, "reqwest").deps = []string{"rustls 0.21.13"}
	for i := range after {
		if after[i].name == "rustls" && after[i].ver == "0.21.12" {
			after[i].ver = "0.21.13"
		}
	}
	files := map[string]string{
		"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrustls = \"0.23\"\nreqwest = \"0.11\"\n",
		"Cargo.lock":  string(tlock(4, before)),
		"src/main.rs": cargoLibRS,
	}
	in := langInput("shop", "api",
		rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.23.40", "0.23.46, 0.21.13"),
		rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.21.12", "0.23.46, 0.21.13"),
	)
	f := newCargoFlow(t, files, tindex(before, after), in, nil)
	f.vulns = map[string][]string{"rustls@0.23.40": {"GHSA-R"}, "rustls@0.21.12": {"GHSA-R"}}
	// The first step moves 0.21 only, the second 0.23 as well.
	half := append([]tcr(nil), before...)
	for i := range half {
		if half[i].name == "rustls" && half[i].ver == "0.21.12" {
			half[i].ver = "0.21.13"
		}
	}
	tpick(half, "reqwest").deps = []string{"rustls 0.21.13"}
	f.lock = func(map[string][]byte) []byte { return tlock(4, half) }
	f.outcome = func(o *fakeOutcome) {
		o.edit[stepUpdate+"-2"] = map[string][]byte{"Cargo.lock": tlock(4, after)}
	}
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	steps := f.work.jobs[0].Steps
	if len(steps) != 2 || steps[0].Packages[0] != (worker.Package{Name: "rustls", From: "0.21.12", Version: "0.21.13"}) ||
		steps[1].Packages[0] != (worker.Package{Name: "rustls", From: "0.23.40", Version: "0.23.46"}) {
		t.Fatalf("steps = %+v", steps)
	}
	got := cargoPackages(it)
	if got["rustls@0.21.12"].AdoptedVersion != "0.21.13" || got["rustls@0.23.40"].AdoptedVersion != "0.23.46" {
		t.Errorf("packages = %+v", it.Packages)
	}
	sc := it.SourceCheck
	if sc == nil || !sc.Passed || len(sc.Resolved) != 2 || len(sc.Remaining) != 0 || sc.Resolved[0].Version == sc.Resolved[1].Version {
		t.Fatalf("source check = %+v", sc)
	}
}

// The vulnerability left on the version the update moved to fails the update,
// whatever is reported for the other version.
func TestCargoUpdate_StillOnTheMovedVersion(t *testing.T) {
	before, after := worldV()
	files := map[string]string{
		"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrustls = \"0.23\"\nreqwest = \"0.11\"\n",
		"Cargo.lock":  string(tlock(4, before)),
		"src/main.rs": cargoLibRS,
	}
	in := langInput("shop", "api", rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.23.40", "0.23.46"))
	f := newCargoFlow(t, files, tindex(before, after), in, nil)
	f.vulns = map[string][]string{"rustls@0.23.40": {"GHSA-R"}, "rustls@0.23.46": {"GHSA-R"}}
	f.lock = func(map[string][]byte) []byte { return tlock(4, after) }
	it := f.run()
	wantCargoOutcome(t, it, CategoryManual, ReasonSourceTargetStillDetected, "GHSA-R for rustls 0.23.46")
}

// A Cargo pull request replaces an older one of the same lockfile only when it
// fixes every version the older one fixed: one that fixes the other version of
// the crate, or a record made before versions were kept, is not replaced.
func TestCargoReplacementByVersion(t *testing.T) {
	coord := PackageCoord{Ecosystem: "cargo", Class: "lang", Name: "rustls"}
	ft := func(v string) FixTarget {
		return FixTarget{Location: "svc/Cargo.lock", VulnID: "GHSA-R", Package: coord, Version: v}
	}
	rec := func(n int, uk string, fts ...FixTarget) *PRRecord {
		return &PRRecord{Number: n, RepoID: 1, Kind: string(prKindLanguage), State: PRStateOpen, TargetKey: "tk", UpdateKey: uk,
			BaseBranch: "main", Path: "svc/Cargo.lock", Locations: []string{"svc/Cargo.lock"}, FixTargets: fts}
	}
	inherits := func(r *PRRecord) func(FixTarget) bool {
		have := map[string]bool{}
		for _, f := range r.FixTargets {
			have[f.key()] = true
		}
		return func(f FixTarget) bool { return have[f.key()] }
	}
	for name, c := range map[string]struct {
		old, now []FixTarget
		want     bool
	}{
		"the same version":                   {[]FixTarget{ft("0.23.40")}, []FixTarget{ft("0.23.40")}, true},
		"both versions over one":             {[]FixTarget{ft("0.23.40")}, []FixTarget{ft("0.23.40"), ft("0.21.12")}, true},
		"the other version only":             {[]FixTarget{ft("0.23.40")}, []FixTarget{ft("0.21.12")}, false},
		"one version over both":              {[]FixTarget{ft("0.23.40"), ft("0.21.12")}, []FixTarget{ft("0.23.40")}, false},
		"a record made before versions kept": {[]FixTarget{ft("")}, []FixTarget{ft("0.23.40"), ft("0.21.12")}, false},
	} {
		old, now := rec(1, "old", c.old...), rec(2, "new", c.now...)
		if got := replaceable(now, old, inherits(now)); got != c.want {
			t.Errorf("%s: replaceable = %v, want %v", name, got, c.want)
		}
	}
}

// cargoVersionsItem is a Cargo item the update stage left: the versions of
// rustls in ups were updated and those in manual were not, and the update
// wrote lock.
func cargoVersionsItem(h *prHarness, lock string, ups [][2]string, manual ...string) LanguageItem {
	fx := langFixtures()["cargo"]
	fx.updated = map[string]string{"svc/Cargo.lock": lock}
	fx.pkgs = nil
	for _, u := range ups {
		fx.pkgs = append(fx.pkgs, cargoPackage("rustls", u[0], u[1], "GHSA-R", "svc/Cargo.lock"))
	}
	it := h.langItem(fx)
	for _, v := range manual {
		p := cargoPackage("rustls", v, "", "GHSA-R", "svc/Cargo.lock")
		p.Action, p.Reason, p.AdoptedVersion, p.SelectionLowerBound = ActionManual, ReasonCargoFixInOtherSeries, "", ""
		it.Packages = append(it.Packages, p)
	}
	return it
}

// Two versions of one crate with the same vulnerability, through the pull
// request stage: a pull request that fixes one version is of that version; a
// later one that fixes both replaces it, and one that fixes only the other
// version does not and waits for it.
func TestPRStageCargoVersionsOfOneCrate(t *testing.T) {
	fx := langFixtures()["cargo"]

	// One version, then both.
	h := langHarness(t, fx)
	u := onlyUnit(t, h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}}, "0.21.12"))))
	wantStatus(t, u, PRStatusCreated, "")
	if len(u.FixTargets) != 1 || u.FixTargets[0].Version != "0.23.40" {
		t.Fatalf("fix targets = %+v", u.FixTargets)
	}
	pr := h.gh.pulls(testRepo)[0]
	for _, want := range []string{"`rustls`: `0.23.40` to `0.23.46`", "`rustls`: `0.21.12` (`cargo_fix_in_other_series`)"} {
		if !strings.Contains(pr.Body, want) {
			t.Errorf("the description lacks %q:\n%s", want, pr.Body)
		}
	}
	m, err := parsePRMarker(pr.Body)
	if err != nil || m.verify(testRepoID) != nil || len(m.Lang.Packages) != 1 || m.Lang.Packages[0].From != "0.23.40" || m.Lang.LockSHA256 == "" {
		t.Fatalf("marker %+v err %v", m.Lang, err)
	}
	both := onlyUnit(t, h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# both\n", [][2]string{{"0.23.40", "0.23.46"}, {"0.21.12", "0.21.13"}}))))
	wantStatus(t, both, PRStatusCreated, "")
	var versions []string
	for _, ft := range both.FixTargets {
		if ft.VulnID == "GHSA-R" {
			versions = append(versions, ft.Version)
		}
	}
	sort.Strings(versions)
	if strings.Join(versions, " ") != "0.21.12 0.23.40" {
		t.Errorf("fix targets = %+v", both.FixTargets)
	}
	if len(both.Replaced) != 1 || both.Replaced[0] != 1 {
		t.Errorf("replaced = %v", both.Replaced)
	}

	// One version, then the other.
	h = langHarness(t, fx)
	h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}}, "0.21.12")))
	other := onlyUnit(t, h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# other\n", [][2]string{{"0.21.12", "0.21.13"}}, "0.23.40"))))
	wantStatus(t, other, PRStatusDeferred, ReasonOpenPRNotInherited)
	if pulls := h.gh.pulls(testRepo); len(pulls) != 1 || pulls[0].State != "open" {
		t.Errorf("pulls = %+v", pulls)
	}

	// The same targets that wrote another Cargo.lock are another update.
	h = langHarness(t, fx)
	h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}})))
	again := onlyUnit(t, h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}}))))
	wantStatus(t, again, PRStatusOpen, "")
	moved := onlyUnit(t, h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# newer\n", [][2]string{{"0.23.40", "0.23.46"}}))))
	if moved.UpdateKey == again.UpdateKey {
		t.Error("another Cargo.lock has the same update key")
	}
}

// A pull request made before versions were kept is not replaced, and a new
// one for the same Cargo.lock waits while it is open.
func TestPRStageCargoRecordWithoutVersions(t *testing.T) {
	fx := langFixtures()["cargo"]
	h := langHarness(t, fx)
	h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}})))
	f := h.load()
	for i := range f.PRs[0].FixTargets {
		f.PRs[0].FixTargets[i].Version = ""
	}
	if err := (PRStore{Dir: h.dir}).Save(f); err != nil {
		t.Fatal(err)
	}
	u := onlyUnit(t, h.run(prLangPlan(cargoVersionsItem(h, "version = 4\n# both\n", [][2]string{{"0.23.40", "0.23.46"}, {"0.21.12", "0.21.13"}}))))
	wantStatus(t, u, PRStatusDeferred, ReasonOpenPRNotInherited)
	if pulls := h.gh.pulls(testRepo); len(pulls) != 1 || pulls[0].State != "open" {
		t.Errorf("pulls = %+v", pulls)
	}
}

// Before an update is run, an item is tied to the pull request made from the
// same inputs: the same versions with the same vulnerabilities and fixes. The
// other version of the crate is not the same input and is updated.
func TestBindCargoVersions(t *testing.T) {
	fx := langFixtures()["cargo"]
	h := langHarness(t, fx)
	made := cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}}, "0.21.12")
	h.run(prLangPlan(made))
	candidate := func(it LanguageItem) LanguageItem {
		it.Category, it.Reason, it.Artifacts, it.Update, it.UpdateExecuted, it.PostUpdateCheckExecuted = CategoryDependencyUpdateCandidate, ReasonUpdateCandidateInSource, nil, nil, false, false
		for i := range it.Packages {
			it.Packages[i].AdoptedVersion = ""
		}
		return it
	}
	same := candidate(made)
	other := candidate(cargoVersionsItem(h, "version = 4\n# other\n", [][2]string{{"0.21.12", "0.21.13"}}, "0.23.40"))
	plan := prLangPlan(same)
	if _, bound := BindProposedLanguageUpdatesAt(&plan, h.store, h.clock); bound != 1 || plan.LanguageItems[0].Category != CategoryPRCandidate {
		t.Errorf("the same inputs: bound %d, %s %s", bound, plan.LanguageItems[0].Category, plan.LanguageItems[0].Reason)
	}
	plan = prLangPlan(other)
	if _, bound := BindProposedLanguageUpdatesAt(&plan, h.store, h.clock); bound != 0 || plan.LanguageItems[0].Category != CategoryDependencyUpdateCandidate {
		t.Errorf("the other version: bound %d, %s", bound, plan.LanguageItems[0].Category)
	}
}

// A plan read back from its file has the SHA-256 of the Cargo.lock the update
// wrote, not its content; its update key is the one of the pull request.
func TestCargoUpdateKeyFromAPlanReadBack(t *testing.T) {
	fx := langFixtures()["cargo"]
	h := langHarness(t, fx)
	it := cargoVersionsItem(h, "version = 4\n# one\n", [][2]string{{"0.23.40", "0.23.46"}})
	first := onlyUnit(t, h.run(prLangPlan(it)))
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	var back LanguageItem
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Artifacts) != 1 || len(back.Artifacts[0].Content) != 0 {
		t.Fatalf("artifacts = %+v", back.Artifacts)
	}
	again := onlyUnit(t, h.run(prLangPlan(back)))
	wantStatus(t, again, PRStatusOpen, "")
	if again.UpdateKey != first.UpdateKey {
		t.Errorf("update key %s, first %s", again.UpdateKey, first.UpdateKey)
	}
}
