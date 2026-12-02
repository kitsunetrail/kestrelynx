package remediation

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// The units whose crates fixed only in other series are the only thing a
// dependents run can take (no update candidate) are run last, in turn, and
// the turn each had is kept in the pull request records.

var turnsNow = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

// onlyWorld is an application whose po depends on oth, a crate fixed only in
// another series; the next release of po no longer depends on it.
func onlyWorld(po, oth string) []tcr {
	app := tcr{name: "app", ver: "0.1.0", member: true, deps: []string{"po " + po}, decl: []string{"po=*"}}
	p := tcr{name: "po", ver: po}
	cs := []tcr{app}
	if oth != "" {
		p.deps, p.decl = []string{"oth " + oth}, []string{"oth=^0.5"}
		cs = append(cs, tcr{name: "oth", ver: oth})
	}
	return append(cs, p)
}

// newOnlyFlow plans the unit of onlyWorld, which has no update candidate.
func newOnlyFlow(t *testing.T, worlds ...[]tcr) *cargoFlow {
	t.Helper()
	f := newOnlyFlowOf(t, onlyWorld("1.0.0", "0.5.0"), depFindings(depOthFinding()), map[string][]string{"oth@0.5.0": {"GHSA-O"}}, append([][]tcr{onlyWorld("1.0.1", "")}, worlds...)...)
	f.work.script = func(n int, job worker.Job, src map[string][]byte) fakeOutcome {
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {"Cargo.lock": tlock(4, onlyWorld("1.0.1", ""))}}}
	}
	return f
}

// newOnlyFlowOf plans the unit of the world before for the findings.
func newOnlyFlowOf(t *testing.T, before []tcr, in ImageInput, vulns map[string][]string, worlds ...[]tcr) *cargoFlow {
	t.Helper()
	files := map[string]string{"Cargo.toml": depTOML(before), "Cargo.lock": string(tlock(4, before)), "src/main.rs": cargoLibRS}
	f := &cargoFlow{t: t, gh: newFakeGitHub(), idx: tindex(append([][]tcr{before}, worlds...)...), vulns: vulns}
	cargoRepo(f.gh, "ex/app", "svc", files)
	f.item = cargoItem(t, cargoPlan(t, f.gh, in))
	f.work = &fakeWork{script: func(n int, job worker.Job, src map[string][]byte) fakeOutcome { return fakeOutcome{} }}
	f.fs = &fakeFS{fn: f.scanLock}
	f.cfg = LangUpdateConfig{Scanner: f.fs, Work: f.work, PyPI: &fakePyPI{}, Npm: &fakeNpm{}, Cargo: f.idx, GitHub: f.gh,
		Prepared: fsConds, MaxJobs: 5, Now: func() time.Time { return turnsNow }}
	f.cfg = withTestTools(t, f.cfg)
	return f
}

// runItems runs the update stage over copies of the unit, with keys of their own.
func (f *cargoFlow) runItems(ctx context.Context, n int) []LanguageItem {
	f.t.Helper()
	plan := &Plan{}
	for i := 0; i < n; i++ {
		it := f.item
		it.Key = fmt.Sprintf("%s#%d", f.item.Key, i)
		it.Packages = append([]LanguagePackage(nil), f.item.Packages...)
		plan.LanguageItems = append(plan.LanguageItems, it)
	}
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	up.Run(ctx, plan)
	return plan.LanguageItems
}

// turnPkg is a crate fixed only in other series that the workspace does not use
// directly.
func turnPkg(name, from string) LanguagePackage {
	return LanguagePackage{
		Name: name, Ecosystem: typeCargo, Installed: from, Action: ActionManual, Reason: ReasonCargoFixInOtherSeries,
		FixHint:     &FixHint{Fix: &FixRelease{Version: "0.6.1"}},
		CVEs:        []CVERef{{VulnID: "GHSA-" + name, FixedVers: []string{"0.6.1"}}},
		Occurrences: []SourceOccurrence{{Path: "Cargo.lock", Version: from, Matched: true}},
	}
}

// turnItem is the unit of a repository that has crates fixed only in other
// series and no update candidate.
func turnItem(repo string, pkgs ...LanguagePackage) LanguageItem {
	return LanguageItem{
		Key: "deps:" + repo + "@main:.#cargo", Manager: ManagerCargo, Category: CategoryManual, Reason: ReasonCargoFixInOtherSeries,
		Cargo:    &CargoRecord{LockVersion: 4},
		Source:   SourceRecord{Repository: repo, BaseBranch: "main", Directory: ".", Files: []SourceFile{{Path: "Cargo.lock", BlobSHA: "b"}, {Path: "Cargo.toml", BlobSHA: "a"}}},
		Packages: pkgs,
	}
}

func TestCargoTurnsPlanShape(t *testing.T) {
	f := newOnlyFlow(t)
	it := f.item
	if !cargoDependentsOnly(&it) {
		t.Fatalf("not a dependents-only unit: %s %s, packages %+v", it.Category, it.Reason, it.Packages)
	}
}

// The fingerprint of a unit takes in the crates fixed only in other series
// whether or not the update took them, so it is the same before and after.
func TestCargoTurnsFingerprint(t *testing.T) {
	planned := turnItem("o/r", turnPkg("oth", "0.5.0"))
	adopted := planned
	adopted.Packages = []LanguagePackage{turnPkg("oth", "0.5.0")}
	p := &adopted.Packages[0]
	p.Action, p.Reason, p.Removed, p.Through = ActionUpdate, ReasonUpdateVerified, true, []string{"po@1.0.0"}
	adopted.Category, adopted.Reason = CategoryPRCandidate, ReasonUpdateVerified
	if LanguageInputFingerprint(planned) != LanguageInputFingerprint(adopted) {
		t.Error("the fingerprint of a unit changes when the update takes its crate")
	}
	none := turnItem("o/r")
	if LanguageInputFingerprint(planned) == LanguageInputFingerprint(none) {
		t.Error("the fingerprint ignores a crate fixed only in other series")
	}
	// The earlier generation of the checks did not take them in.
	if legacyCargoFingerprint(planned) != legacyCargoFingerprint(none) || legacyCargoFingerprint(planned) == LanguageInputFingerprint(planned) {
		t.Error("the fingerprint of the earlier generation depends on the crates")
	}
	if legacyCargoFingerprint(planned) != languageInputFingerprint(none, cargoCheckVersion-1) {
		t.Error("the earlier generation's fingerprint is not the one without the crate")
	}
	// A crate the workspace uses directly and one with no hint are not taken in.
	direct := turnItem("o/r", turnPkg("oth", "0.5.0"))
	direct.Packages[0].Occurrences[0].Direct = true
	nohint := turnItem("o/r", turnPkg("oth", "0.5.0"))
	nohint.Packages[0].FixHint = nil
	for name, it := range map[string]LanguageItem{"direct": direct, "no hint": nohint} {
		if LanguageInputFingerprint(it) != LanguageInputFingerprint(none) {
			t.Errorf("the fingerprint takes in a crate that is %s", name)
		}
	}
}

func turnsStore(t *testing.T, f PRStoreFile) PRStore {
	t.Helper()
	if f.NextSeq == 0 {
		f.NextSeq = 1
	}
	s := PRStore{Dir: t.TempDir()}
	if err := s.Save(f); err != nil {
		t.Fatal(err)
	}
	return s
}

func turnsLoad(t *testing.T, s PRStore) PRStoreFile {
	t.Helper()
	f, found, err := s.Load()
	if err != nil || !found {
		t.Fatalf("load: %v %v", found, err)
	}
	return f
}

// A unit with no update candidate is tied to the pull request made from the
// same inputs, and the crates the record lists are put back as part of it.
func TestCargoTurnsBindToTheRecord(t *testing.T) {
	it := turnItem("o/r", turnPkg("oth", "0.5.0"), turnPkg("oth2", "0.5.0"), turnPkg("oth3", "0.5.0"))
	rec := PRRecord{
		Repo: "o/r", RepoID: 7, Kind: prKindLanguage, State: PRStateOpen, Number: 12, UpdateKey: "k", BaseBranch: "main", Path: "Cargo.lock",
		TargetKey: TargetKeyOf(prKindLanguage, 7, "main", "Cargo.lock", []string{"."}),
		Lang: &LangRecord{Manager: "cargo", InputFingerprint: LanguageInputFingerprint(it), Packages: []LangKeyEntry{
			{Ecosystem: typeCargo, Name: "oth", From: "0.5.0", Removed: true, Through: []string{"po@1.0.0"}},
			{Ecosystem: typeCargo, Name: "oth2", From: "0.5.0", Adopted: "0.5.9"},
			{Ecosystem: typeCargo, Name: "oth3", From: "0.4.0", Adopted: "0.4.9"},
		}},
	}
	store := turnsStore(t, PRStoreFile{PRs: []PRRecord{rec}})
	plan := &Plan{LanguageItems: []LanguageItem{it}}
	order, bound := BindProposedLanguageUpdatesAt(plan, store, turnsNow)
	if len(order) != 0 || bound != 1 {
		t.Fatalf("order %v, bound %d", order, bound)
	}
	got := plan.LanguageItems[0]
	if got.Category != CategoryPRCandidate || got.Reason != ReasonUpdateAlreadyProposed {
		t.Fatalf("got %s %s (%s)", got.Category, got.Reason, got.Detail)
	}
	oth, oth2, oth3 := got.Packages[0], got.Packages[1], got.Packages[2]
	if oth.Action != ActionUpdate || oth.Reason != ReasonUpdateAlreadyProposed || !oth.Removed || oth.AdoptedVersion != "" || fmt.Sprint(oth.Through) != "[po@1.0.0]" {
		t.Errorf("oth = %+v", oth)
	}
	if oth2.Action != ActionUpdate || oth2.Reason != ReasonUpdateAlreadyProposed || oth2.Removed || oth2.AdoptedVersion != "0.5.9" {
		t.Errorf("oth2 = %+v", oth2)
	}
	// The record has the crate at another version: it is not part of it.
	if oth3.Action != ActionManual || oth3.Reason != ReasonCargoFixInOtherSeries || oth3.AdoptedVersion != "" {
		t.Errorf("oth3 = %+v", oth3)
	}
}

// The units with no update candidate come after the candidates, the one whose
// turn came longest ago (none: first).
func TestCargoTurnsOrder(t *testing.T) {
	a := turnItem("o/a", turnPkg("oth", "0.5.0"))
	b := turnItem("o/b", turnPkg("oth", "0.5.0"))
	c := turnItem("o/c", turnPkg("oth", "0.5.0"))
	cand := waitsItem("deps:o/r@main:.#npm")
	rec := func(repo string, ago time.Duration) CargoTurnRecord {
		return CargoTurnRecord{Repo: repo, BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow.Add(-ago)}
	}
	store := turnsStore(t, PRStoreFile{CargoTurns: []CargoTurnRecord{rec("o/a", time.Hour), rec("O/C", 5*time.Hour)}})
	plan := &Plan{LanguageItems: []LanguageItem{a, b, c, cand}}
	order, bound := BindProposedLanguageUpdatesAt(plan, store, turnsNow)
	if bound != 0 || fmt.Sprint(order) != "[3 1 2 0]" {
		t.Fatalf("order %v, bound %d", order, bound)
	}
	if plan.LanguageItems[1].depTurn != nil || plan.LanguageItems[0].depTurn == nil || !plan.LanguageItems[2].depTurn.LastAt.Equal(turnsNow.Add(-5*time.Hour)) {
		t.Errorf("turns = %+v %+v %+v", plan.LanguageItems[0].depTurn, plan.LanguageItems[1].depTurn, plan.LanguageItems[2].depTurn)
	}
	if !HasCargoDependentsOnly(plan) {
		t.Error("the plan has units with no update candidate")
	}
	if HasCargoDependentsOnly(&Plan{LanguageItems: []LanguageItem{cand}}) {
		t.Error("a candidate is not one")
	}
}

// With the jobs of the pass used, a unit with no update candidate stays as
// planned; the ones that had a job are marked.
func TestCargoTurnsRunLimit(t *testing.T) {
	f := newOnlyFlow(t)
	f.cfg.MaxJobs = 3
	items := f.runItems(context.Background(), 4)
	for i, it := range items {
		taken := i < 3
		if it.depTurnTaken != taken {
			t.Errorf("unit %d: taken %v", i, it.depTurnTaken)
		}
		if taken && (it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified) {
			t.Errorf("unit %d = %s %s (%s)", i, it.Category, it.Reason, it.Detail)
		}
		if !taken && (it.Category != f.item.Category || it.Reason != f.item.Reason || it.Update != nil) {
			t.Errorf("unit %d = %s %s", i, it.Category, it.Reason)
		}
	}
	if len(f.work.jobs) != 3 {
		t.Errorf("jobs = %d", len(f.work.jobs))
	}
}

// A cycle whose time is up leaves the units as planned.
func TestCargoTurnsRunAfterTheDeadline(t *testing.T) {
	f := newOnlyFlow(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i, it := range f.runItems(ctx, 2) {
		if it.depTurnTaken || it.Category != f.item.Category || it.Reason != f.item.Reason || it.Update != nil {
			t.Errorf("unit %d = %s %s taken %v", i, it.Category, it.Reason, it.depTurnTaken)
		}
	}
	if len(f.work.jobs) != 0 {
		t.Errorf("jobs = %d", len(f.work.jobs))
	}
}

// The run that takes the crate away is adopted: the unit is a pull request
// candidate and the crate is a package that is removed.
func TestCargoTurnsRunAdopts(t *testing.T) {
	f := newOnlyFlow(t)
	it := f.runItems(context.Background(), 1)[0]
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	p := wantPkg(t, it, "oth@0.5.0", ActionUpdate, ReasonUpdateVerified, "")
	if !p.Removed || fmt.Sprint(p.Through) != "[po@1.0.0]" {
		t.Errorf("oth = removed %v through %v", p.Removed, p.Through)
	}
	if fmt.Sprint(it.depTried) != "[oth@0.5.0]" || !it.depTurnTaken {
		t.Errorf("tried %v taken %v", it.depTried, it.depTurnTaken)
	}
	if len(it.Artifacts) != 1 || string(it.Artifacts[0].Content) != string(tlock(4, onlyWorld("1.0.1", ""))) {
		t.Errorf("artifacts = %+v", it.Artifacts)
	}
	if sc := it.SourceCheck; sc == nil || !sc.Passed || len(sc.Resolved) != 1 {
		t.Errorf("source check = %+v", sc)
	}
	// Whatever the update did, the fingerprint of the unit is as it was.
	it.Key = f.item.Key
	if LanguageInputFingerprint(it) != LanguageInputFingerprint(f.item) {
		t.Error("the fingerprint changed with the update")
	}
}

// A run that cannot be adopted leaves the item as planned, with the record of
// what was done.
func TestCargoTurnsRunNotAdopted(t *testing.T) {
	bad := onlyWorld("1.0.1", "0.5.1")
	f := newOnlyFlow(t, bad)
	f.vulns["oth@0.5.1"] = []string{"GHSA-O"}
	f.work.script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {"Cargo.lock": tlock(4, bad)}}}
	}
	it := f.runItems(context.Background(), 1)[0]
	if it.Category != f.item.Category || it.Reason != f.item.Reason || it.Detail != f.item.Detail || len(it.Artifacts) != 0 {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := cargoPackages(it)["oth@0.5.0"]; p.Action != ActionManual || p.Reason != ReasonCargoFixInOtherSeries {
		t.Errorf("oth = %+v", p)
	}
	if it.Update == nil || it.SourceCheck == nil || it.Update.CargoDependents == nil {
		t.Fatalf("update = %+v, source check = %+v", it.Update, it.SourceCheck)
	}
	if d := it.Update.CargoDependents; d.Adopted != -1 || len(d.Runs) != 1 || d.Runs[0].Outcome != CargoRunProblem {
		t.Errorf("dependents = %+v", d)
	}
	if !strings.Contains(strings.Join(it.Update.Notes, " "), "no run that moved the crates on the way could be adopted") {
		t.Errorf("notes = %v", it.Update.Notes)
	}
	if fmt.Sprint(it.depTried) != "[oth@0.5.0]" || !it.depTurnTaken {
		t.Errorf("tried %v taken %v", it.depTried, it.depTurnTaken)
	}
}

func turnsPlanOf(it LanguageItem) *Plan {
	it.inputFingerprint = "fp"
	return &Plan{LanguageItems: []LanguageItem{it}}
}

func turnOf(f PRStoreFile, repo string) *CargoTurnRecord {
	for i := range f.CargoTurns {
		if f.CargoTurns[i].Repo == repo {
			return &f.CargoTurns[i]
		}
	}
	return nil
}

// The unit that had a job is written with the time it was given the job, and the
// crates it put in a run with it. A record is updated; a unit in the plan is
// seen, and a record goes away only when its unit has not been in a plan for 30
// days, not for the time its turn or its crates' turns came.
func TestCargoTurnsRecord(t *testing.T) {
	day := 24 * time.Hour
	taken := turnItem("o/a", turnPkg("oth", "0.5.0"), turnPkg("keep", "1.0.0"), turnPkg("t2", "1.0.0"))
	taken.depTurnTaken, taken.depTried = true, []string{"oth@0.5.0", "t2@1.0.0"}
	taken.depTurnAt = turnsNow.Add(-10 * time.Minute)
	store := turnsStore(t, PRStoreFile{CargoTurns: []CargoTurnRecord{
		{Repo: "o/a", BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow.Add(-2 * day), LastSeenAt: turnsNow.Add(-2 * day), Targets: []CargoTurnTarget{
			{Name: "oth", From: "0.5.0", LastAt: turnsNow.Add(-2 * day)},
			{Name: "keep", From: "1.0.0", LastAt: turnsNow.Add(-90 * day)},
			{Name: "stale", From: "1.0.0", LastAt: turnsNow.Add(-1 * day)},
		}},
		{Repo: "o/old", BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow.Add(-day), LastSeenAt: turnsNow.Add(-31 * day)},
		{Repo: "o/away", BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow.Add(-90 * day), LastSeenAt: turnsNow.Add(-20 * day)},
	}})
	if err := RecordLanguageWaits(context.Background(), store, turnsPlanOf(taken), turnsNow); err != nil {
		t.Fatal(err)
	}
	f := turnsLoad(t, store)
	a := turnOf(f, "o/a")
	if a == nil || !a.LastAt.Equal(turnsNow.Add(-10*time.Minute)) || !a.LastSeenAt.Equal(turnsNow) {
		t.Fatalf("records = %+v", f.CargoTurns)
	}
	times := map[string]time.Time{}
	for _, x := range a.Targets {
		times[x.Name] = x.LastAt
	}
	// The crates tried take the time of the turn; one not tried keeps its time,
	// however old; one the unit no longer has is forgotten.
	if len(a.Targets) != 3 || !times["oth"].Equal(a.LastAt) || !times["t2"].Equal(a.LastAt) || !times["keep"].Equal(turnsNow.Add(-90*day)) {
		t.Errorf("targets = %+v", a.Targets)
	}
	if turnOf(f, "o/old") != nil || turnOf(f, "o/away") == nil {
		t.Errorf("records = %+v", f.CargoTurns)
	}

	// A new unit is added.
	fresh := turnItem("o/new", turnPkg("oth", "0.5.0"))
	fresh.depTurnTaken, fresh.depTried = true, []string{"oth@0.5.0"}
	if err := RecordLanguageWaits(context.Background(), store, turnsPlanOf(fresh), turnsNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f = turnsLoad(t, store)
	if n := turnOf(f, "o/new"); n == nil || !n.LastAt.Equal(turnsNow.Add(time.Hour)) || len(n.Targets) != 1 {
		t.Fatalf("records = %+v", f.CargoTurns)
	}
	if a := turnOf(f, "o/a"); a == nil || !a.LastAt.Equal(turnsNow.Add(-10*time.Minute)) {
		t.Errorf("a unit that is not in this plan changed: %+v", a)
	}
}

// A unit seen again with no job has its record seen and nothing else changed;
// one that has not been in a plan for 30 days goes away; and the next pass puts
// the unit that had its turn last.
func TestCargoTurnsRecordSeenAndNextPass(t *testing.T) {
	day := 24 * time.Hour
	store := turnsStore(t, PRStoreFile{CargoTurns: []CargoTurnRecord{
		{Repo: "o/old", BaseBranch: "main", LockPath: "Cargo.lock", LastSeenAt: turnsNow.Add(-31 * day)},
		{Repo: "o/b", BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow.Add(-5 * day), LastSeenAt: turnsNow.Add(-10 * day)},
	}})
	idle := turnItem("o/b", turnPkg("oth", "0.5.0"))
	if err := RecordLanguageWaits(context.Background(), store, turnsPlanOf(idle), turnsNow); err != nil {
		t.Fatal(err)
	}
	f := turnsLoad(t, store)
	if b := turnOf(f, "o/b"); len(f.CargoTurns) != 1 || b == nil || !b.LastSeenAt.Equal(turnsNow) || !b.LastAt.Equal(turnsNow.Add(-5*day)) {
		t.Fatalf("records = %+v", f.CargoTurns)
	}

	a := turnItem("o/a", turnPkg("oth", "0.5.0"))
	a.depTurnTaken = true
	if err := RecordLanguageWaits(context.Background(), store, turnsPlanOf(a), turnsNow); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{LanguageItems: []LanguageItem{turnItem("o/a", turnPkg("oth", "0.5.0")), turnItem("o/b", turnPkg("oth", "0.5.0"))}}
	order, _ := BindProposedLanguageUpdatesAt(plan, store, turnsNow.Add(time.Hour))
	// b's turn was 5 days ago, a's now.
	if fmt.Sprint(order) != "[1 0]" {
		t.Errorf("order = %v", order)
	}
}

// manyWorld is an application with n crates, each brought in by its own
// parent; the parents of the crates moved no longer depend on them.
func manyWorld(n int, moved func(i int) bool) []tcr {
	app := tcr{name: "app", ver: "0.1.0", member: true}
	var cs []tcr
	for i := 0; i < n; i++ {
		pv, tv := "1.0.0", fmt.Sprintf("t%02d", i)
		p := tcr{name: fmt.Sprintf("p%02d", i), ver: pv}
		if moved != nil && moved(i) {
			p.ver = "1.0.1"
		} else {
			p.deps, p.decl = []string{tv + " 0.5.0"}, []string{tv + "=^0.5"}
			cs = append(cs, tcr{name: tv, ver: "0.5.0"})
		}
		app.deps, app.decl = append(app.deps, p.name+" "+p.ver), append(app.decl, p.name+"=*")
		cs = append(cs, p)
	}
	return append([]tcr{app}, cs...)
}

// More crates than one cargo update names: the ones last in a run longest ago
// (or never) are put in first.
func TestCargoTurnsTheOldestTriedGoFirst(t *testing.T) {
	const n = 70
	in := depFindings()
	vulns := map[string][]string{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("t%02d", i)
		in.Scan.Findings = append(in.Scan.Findings, rustFinding("GHSA-"+name, typeCargo, "app/Cargo.lock", name, "0.5.0", "0.6.1"))
		vulns[name+"@0.5.0"] = []string{"GHSA-" + name}
	}
	// t00 to t39 were tried, t00 longest ago; t40 to t69 never.
	turn := &CargoTurnRecord{Repo: "ex/app", BaseBranch: "main", LockPath: "svc/Cargo.lock", LastAt: turnsNow.Add(-24 * time.Hour)}
	for i := 0; i < 40; i++ {
		turn.Targets = append(turn.Targets, CargoTurnTarget{Name: fmt.Sprintf("t%02d", i), From: "0.5.0", LastAt: turnsNow.Add(-time.Duration(100-i) * time.Hour)})
	}
	taken := func(i int) bool { return i >= 40 || i < 2 }
	after := manyWorld(n, taken)
	f := newOnlyFlowOf(t, manyWorld(n, nil), in, vulns, after)
	f.work.script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {"Cargo.lock": tlock(4, after)}}}
	}
	f.item.depTurn = turn
	it := f.runItems(context.Background(), 1)[0]
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 1 || len(f.work.jobs[0].Steps[0].Packages) != worker.MaxCargoUnlock {
		t.Fatalf("jobs = %+v", f.work.jobs)
	}
	var tried []string
	for _, k := range it.depTried {
		tried = append(tried, k)
	}
	sort.Strings(tried)
	var want []string
	for i := 0; i < n; i++ {
		if taken(i) {
			want = append(want, fmt.Sprintf("t%02d@0.5.0", i))
		}
	}
	sort.Strings(want)
	if fmt.Sprint(tried) != fmt.Sprint(want) {
		t.Errorf("tried = %v, want %v", tried, want)
	}
	for _, name := range []string{"t00@0.5.0", "t01@0.5.0", "t40@0.5.0", "t69@0.5.0"} {
		if p := cargoPackages(it)[name]; p.Action != ActionUpdate || !p.Removed {
			t.Errorf("%s = %+v", name, p)
		}
	}
	if p := cargoPackages(it)["t02@0.5.0"]; p.Action != ActionManual {
		t.Errorf("t02 = %+v", p)
	}
}

// A process that cannot run the work containers does not touch a unit that
// has no update candidate.
func TestCargoTurnsStayWhenTheWorkCannotRun(t *testing.T) {
	only := turnItem("o/a", turnPkg("oth", "0.5.0"))
	cand := waitsItem("deps:o/r@main:.#npm")
	for name, fn := range map[string]func(*Plan, []int) int{
		"manual": func(p *Plan, idx []int) int {
			return MarkLanguageManual(p, idx, ReasonWorkImageUnavailable, "no image")
		},
		"defer": func(p *Plan, idx []int) int {
			return DeferLanguageUpdates(p, idx, ReasonWorkImageUnavailable, "no image")
		},
	} {
		plan := &Plan{LanguageItems: []LanguageItem{only, cand}}
		if n := fn(plan, []int{0, 1}); n != 1 {
			t.Errorf("%s changed %d", name, n)
		}
		got := plan.LanguageItems[0]
		if got.Category != only.Category || got.Reason != only.Reason || got.Detail != only.Detail {
			t.Errorf("%s: unit = %s %s (%s)", name, got.Category, got.Reason, got.Detail)
		}
		if plan.LanguageItems[1].Reason != ReasonWorkImageUnavailable {
			t.Errorf("%s: candidate = %s %s", name, plan.LanguageItems[1].Category, plan.LanguageItems[1].Reason)
		}
	}
}

// onlyFiles are the files of the unit of onlyWorld.
func onlyFiles() map[string]string {
	before := onlyWorld("1.0.0", "0.5.0")
	return map[string]string{"Cargo.toml": depTOML(before), "Cargo.lock": string(tlock(4, before)), "src/main.rs": cargoLibRS}
}

// unit is a copy of the flow's unit in a repository of its own, which has the
// same files.
func (f *cargoFlow) unit(name string) LanguageItem {
	repo := "ex/" + name
	cargoRepo(f.gh, repo, "svc", onlyFiles())
	it := f.item
	it.Key = "deps:" + repo + "@main:svc#cargo"
	it.Source.Repository = repo
	it.Packages = append([]LanguagePackage(nil), f.item.Packages...)
	return it
}

// cycle is one pass of the update stage as the runner makes it: the units are
// bound and ordered from the records, run in that order with the jobs the
// updater has, and the turns are recorded. The units in the plan are returned.
func (f *cargoFlow) cycle(store PRStorage, units []LanguageItem, now time.Time) []LanguageItem {
	f.t.Helper()
	f.cfg.Now = func() time.Time { return now }
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	plan := &Plan{LanguageItems: append([]LanguageItem(nil), units...)}
	for i := range plan.LanguageItems {
		plan.LanguageItems[i].Packages = append([]LanguagePackage(nil), units[i].Packages...)
	}
	order, _ := BindProposedLanguageUpdatesAt(plan, store, now)
	RunLanguageUpdatesInOrder(context.Background(), up.Run, plan, order)
	if err := RecordLanguageWaits(context.Background(), store, plan, now); err != nil {
		f.t.Fatal(err)
	}
	return plan.LanguageItems
}

func takenOf(items []LanguageItem) []string {
	var out []string
	for _, it := range items {
		if it.depTurnTaken {
			out = append(out, it.Source.Repository)
		}
	}
	return out
}

// manyWorldP is manyWorld with plain, a crate with a release in its own series,
// that the application uses.
func manyWorldP(n int, moved func(i int) bool, plain string) []tcr {
	w := manyWorld(n, moved)
	w[0].deps, w[0].decl = append(w[0].deps, "plain "+plain), append(w[0].decl, "plain=*")
	return append(w, tcr{name: "plain", ver: plain})
}

// A unit that has an update candidate too is put in turn as well: the crates
// fixed only in other series that did not fit the limit of one cargo update in
// one pass are put in the next, once the records are saved and read again.
func TestCargoTurnsMixedUnitTakesTheOthersNextPass(t *testing.T) {
	const n = 70
	in := depFindings(depPlainFinding())
	vulns := map[string][]string{"plain@2.0.0": {"GHSA-P"}}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("t%02d", i)
		in.Scan.Findings = append(in.Scan.Findings, rustFinding("GHSA-"+name, typeCargo, "app/Cargo.lock", name, "0.5.0", "0.6.1"))
		vulns[name+"@0.5.0"] = []string{"GHSA-" + name}
	}
	all := manyWorldP(n, func(int) bool { return true }, "2.0.1")
	f := newOnlyFlowOf(t, manyWorldP(n, nil, "2.0.0"), in, vulns, all)
	if f.item.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("the unit is %s %s", f.item.Category, f.item.Reason)
	}
	// The container does what it is asked: the crates named move with their
	// parents, plain goes to its release.
	f.work.script = func(_ int, job worker.Job, _ map[string][]byte) fakeOutcome {
		named := map[int]bool{}
		for _, p := range job.Steps[0].Packages {
			var i int
			if len(p.Name) == 3 {
				if _, err := fmt.Sscanf(p.Name, "p%02d", &i); err == nil {
					named[i] = true
				}
			}
		}
		world := manyWorldP(n, func(i int) bool { return named[i] }, "2.0.1")
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {"Cargo.lock": tlock(4, world)}}}
	}
	store := turnsStore(t, PRStoreFile{})
	first := f.cycle(store, []LanguageItem{f.item}, turnsNow)[0]
	if first.Category != CategoryPRCandidate || len(first.depTried) == 0 {
		t.Fatalf("first pass: %s %s (%s), tried %v", first.Category, first.Reason, first.Detail, first.depTried)
	}
	if file := turnsLoad(t, store); len(file.CargoTurns) != 1 || len(file.CargoTurns[0].Targets) != len(first.depTried) {
		t.Fatalf("records = %+v", file.CargoTurns)
	}
	second := f.cycle(store, []LanguageItem{f.item}, turnsNow.Add(24*time.Hour))[0]
	if second.Category != CategoryPRCandidate || len(second.depTried) == 0 {
		t.Fatalf("second pass: %s %s (%s), tried %v", second.Category, second.Reason, second.Detail, second.depTried)
	}
	seen := map[string]bool{}
	for _, k := range first.depTried {
		seen[k] = true
	}
	for _, k := range second.depTried {
		if seen[k] {
			t.Errorf("%s was put in a run in both passes", k)
		}
	}
	if len(first.depTried) != len(second.depTried) || len(first.depTried) < 30 {
		t.Errorf("tried %d then %d", len(first.depTried), len(second.depTried))
	}
}

// With one job a day for 33 units, every unit has its turn: the units that had
// one are seen each day, so their records stay.
func TestCargoTurnsEveryUnitHasATurn(t *testing.T) {
	const n = 33
	f := newOnlyFlow(t)
	f.cfg.MaxJobs = 1
	var units []LanguageItem
	for i := 0; i < n; i++ {
		units = append(units, f.unit(fmt.Sprintf("app%02d", i)))
	}
	store := turnsStore(t, PRStoreFile{})
	had := map[string]int{}
	for d := 0; d < n; d++ {
		got := takenOf(f.cycle(store, units, turnsNow.Add(time.Duration(d)*24*time.Hour)))
		if len(got) != 1 {
			t.Fatalf("day %d: %v had a job", d, got)
		}
		had[got[0]]++
	}
	if len(had) != n {
		t.Errorf("%d units had a turn in %d days: %v", len(had), n, had)
	}
	if file := turnsLoad(t, store); len(file.CargoTurns) != n {
		t.Errorf("%d records", len(file.CargoTurns))
	}
}

// The first pass has no records file: the turns are written when the pull
// request stage makes it, and the next pass puts the unit that had its turn
// last.
func TestCargoTurnsWrittenWhenTheStageMakesTheFile(t *testing.T) {
	bad := onlyWorld("1.0.1", "0.5.1")
	f := newOnlyFlow(t, bad)
	f.vulns["oth@0.5.1"] = []string{"GHSA-O"}
	f.work.script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {"Cargo.lock": tlock(4, bad)}}}
	}
	f.cfg.MaxJobs = 1
	units := []LanguageItem{f.unit("appA"), f.unit("appB")}
	h := newPRHarness(t)
	first := f.cycle(h.store, units, turnsNow)
	if got := takenOf(first); fmt.Sprint(got) != "[ex/appA]" {
		t.Fatalf("taken = %v", got)
	}
	if _, found, _ := h.store.Load(); found {
		t.Fatal("the update stage made the records file")
	}
	h.run(prLangPlan(first...))
	file := h.load()
	if a := turnOf(file, "ex/appA"); a == nil || !a.LastAt.Equal(turnsNow) || len(a.Targets) != 1 || a.Targets[0].Name != "oth" {
		t.Fatalf("records = %+v", file.CargoTurns)
	}
	if turnOf(file, "ex/appB") != nil {
		t.Errorf("records = %+v", file.CargoTurns)
	}
	second := f.cycle(h.store, units, turnsNow.Add(24*time.Hour))
	if got := takenOf(second); fmt.Sprint(got) != "[ex/appB]" {
		t.Errorf("second pass: taken = %v", got)
	}
}

// Of two units given turns in one pass, the one given its turn first is the one
// to run first in the next, whatever the order of the records.
func TestCargoTurnsTheFirstGivenGoesFirst(t *testing.T) {
	f := newOnlyFlow(t)
	var tick int
	f.cfg.MaxJobs = 2
	units := []LanguageItem{f.unit("appB"), f.unit("appA")} // the plan, and so the records, list B first
	f.cfg.Now = func() time.Time { tick++; return turnsNow.Add(time.Duration(tick) * time.Second) }
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	store := turnsStore(t, PRStoreFile{})
	plan := &Plan{LanguageItems: append([]LanguageItem(nil), units...)}
	for i := range plan.LanguageItems {
		plan.LanguageItems[i].Packages = append([]LanguagePackage(nil), units[i].Packages...)
	}
	BindProposedLanguageUpdatesAt(plan, store, turnsNow)
	RunLanguageUpdatesInOrder(context.Background(), up.Run, plan, []int{1, 0}) // A, then B
	if err := RecordLanguageWaits(context.Background(), store, plan, turnsNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	file := turnsLoad(t, store)
	if len(file.CargoTurns) != 2 || file.CargoTurns[0].Repo != "ex/appB" || !turnOf(file, "ex/appA").LastAt.Before(turnOf(file, "ex/appB").LastAt) {
		t.Fatalf("records = %+v", file.CargoTurns)
	}
	f.cfg.MaxJobs = 1
	got := takenOf(f.cycle(store, units, turnsNow.Add(24*time.Hour)))
	if fmt.Sprint(got) != "[ex/appA]" {
		t.Errorf("next pass: taken = %v", got)
	}
}

// When the scan of the original Cargo.lock does not list every crate, the crate
// is not put in a run: the unit stays as planned, has used its turn, and says
// why the crate was left out.
func TestCargoTurnsScanBeforeIsIncomplete(t *testing.T) {
	f := newOnlyFlow(t)
	f.scan = func(n int, pkgs [][2]string, vulns [][3]string) ([][2]string, [][3]string) {
		if n != 0 {
			return pkgs, vulns
		}
		var kept [][2]string
		for _, p := range pkgs {
			if p[0] != "po" {
				kept = append(kept, p)
			}
		}
		return kept, vulns
	}
	it := f.runItems(context.Background(), 1)[0]
	if it.Category != f.item.Category || it.Reason != f.item.Reason || it.Detail != f.item.Detail || len(it.Artifacts) != 0 {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 0 || !it.depTurnTaken {
		t.Errorf("jobs = %d, taken = %v", len(f.work.jobs), it.depTurnTaken)
	}
	if it.Update == nil || it.Update.CargoDependents == nil || len(it.Update.CargoDependents.Excluded) != 1 {
		t.Fatalf("update = %+v", it.Update)
	}
	x := it.Update.CargoDependents.Excluded[0]
	if x.Name != "oth" || x.From != "0.5.0" || x.Kind != CargoRunOtherSeries || !strings.Contains(x.Detail, "not whole") {
		t.Errorf("excluded = %+v", x)
	}
}

// countingStore counts the saves of the records.
type countingStore struct {
	PRStorage
	saves int
	first PRStoreFile // what the first save wrote
}

func (c *countingStore) Save(f PRStoreFile) error {
	if c.saves == 0 {
		c.first = f
	}
	c.saves++
	return c.PRStorage.Save(f)
}

// runStage runs the pull request stage of the harness with a store of its own.
func (h *prHarness) runStage(store PRStorage, plan Plan) PRStageResult {
	h.t.Helper()
	h.clock = h.clock.Add(24 * time.Hour)
	now := h.clock
	stage, err := NewPRStage(PRStageConfig{GitHub: h.gh, Source: h.gh, Resolver: h.gh, Store: store, Limits: h.limits, Now: func() time.Time { return now }})
	if err != nil {
		h.t.Fatal(err)
	}
	return stage.Run(context.Background(), PRStageInput{Plan: plan, Containers: h.containers, Mappings: h.mappings})
}

// With no records file, the turns are written with the rebuilt records in the
// first save, and only when every repository could be rebuilt: when one cannot, no
// file is made.
func TestCargoTurnsWrittenWithTheRebuiltRecords(t *testing.T) {
	h := newPRHarness(t)
	h.gh.addRepo("example/other", 202, map[string]string{"compose.yml": composeYML})
	h.mappings = append(h.mappings, ComposeMapping{Workload: "compose/other/svc", Project: "other", Service: "svc", Repository: "example/other", BaseBranch: "main", Path: "compose.yml", ComposeService: "web"})
	taken := turnItem("o/a", turnPkg("oth", "0.5.0"))
	taken.depTurnTaken, taken.depTried = true, []string{"oth@0.5.0"}
	taken.depTurnAt = turnsNow
	plan := testPlan()
	plan.LanguageItems = []LanguageItem{taken}
	store := &countingStore{PRStorage: h.store}

	h.gh.failNext("ListPulls example/other", failError)
	h.runStage(store, plan)
	if _, err := os.Stat(filepath.Join(h.dir, "prs.json")); !os.IsNotExist(err) || store.saves != 0 {
		t.Fatalf("records were written although a repository failed: %v, %d saves", err, store.saves)
	}

	h.runStage(store, plan)
	file := h.load()
	// The first save of the stage holds the rebuilt records and the turns.
	if first := store.first; len(first.Repos) != 2 || first.InitializedAt.IsZero() || turnOf(first, "o/a") == nil {
		t.Errorf("the first save = %+v", first)
	}
	if len(file.Repos) != 2 {
		t.Errorf("repos %+v", file.Repos)
	}
	if a := turnOf(file, "o/a"); a == nil || !a.LastAt.Equal(turnsNow) || len(a.Targets) != 1 || a.LastSeenAt.IsZero() {
		t.Errorf("records = %+v", file.CargoTurns)
	}
}

// A unit that had its turn and then stays in the plan for a month with only
// crates it uses directly (not a unit of crates fixed only in other series)
// is seen every pass, so its record stays; when it is one again, its turn
// counts.
func TestCargoTurnsKeptWhileTheUnitIsInThePlan(t *testing.T) {
	day := 24 * time.Hour
	direct := func(repo string) LanguageItem {
		it := turnItem(repo, turnPkg("oth", "0.5.0"))
		it.Packages[0].Occurrences[0].Direct = true
		return it
	}
	store := turnsStore(t, PRStoreFile{CargoTurns: []CargoTurnRecord{
		{Repo: "o/a", BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow, LastSeenAt: turnsNow},
		{Repo: "o/b", BaseBranch: "main", LockPath: "Cargo.lock", LastAt: turnsNow.Add(10 * day), LastSeenAt: turnsNow.Add(10 * day)},
	}})
	for d := 1; d <= 31; d++ {
		plan := &Plan{LanguageItems: []LanguageItem{direct("o/a"), direct("o/b")}}
		if err := RecordLanguageWaits(context.Background(), store, plan, turnsNow.Add(time.Duration(d)*day)); err != nil {
			t.Fatal(err)
		}
	}
	file := turnsLoad(t, store)
	a, b := turnOf(file, "o/a"), turnOf(file, "o/b")
	if a == nil || b == nil || !a.LastSeenAt.Equal(turnsNow.Add(31*day)) || !a.LastAt.Equal(turnsNow) || !b.LastAt.Equal(turnsNow.Add(10*day)) {
		t.Fatalf("records = %+v", file.CargoTurns)
	}
	plan := &Plan{LanguageItems: []LanguageItem{turnItem("o/b", turnPkg("oth", "0.5.0")), turnItem("o/a", turnPkg("oth", "0.5.0"))}}
	order, _ := BindProposedLanguageUpdatesAt(plan, store, turnsNow.Add(32*day))
	if fmt.Sprint(order) != "[1 0]" {
		t.Errorf("order = %v", order)
	}
}
