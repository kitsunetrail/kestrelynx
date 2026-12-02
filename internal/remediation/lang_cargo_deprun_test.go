package remediation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// The dependents runs of a Cargo update are run against the fake flow of the
// Cargo update tests, with a work container that returns a Cargo.lock made
// for each job by its number, and a scanner that reports the vulnerabilities
// of f.vulns for every Cargo.lock it is given.
//
// The world of most tests is an application that uses
//
//   - plain, a crate with a release in its own series;
//   - pv, which depends on victim and, in its first release, pins it, so that
//     victim, fixed in its own series, is held back by pv;
//   - mid, which depends on po, which depends on oth, a crate fixed only in
//     another series; the next release of po no longer depends on it. mid is
//     not moved, so the application's own dependencies stay as they are when
//     only po moves.

// depOpts is a world: the version of each crate ("" for none of it), and the
// declaration of pv 1.0.0 of victim. po is reached through mid.
type depOpts struct {
	plain, po, pv, victim, pvDecl string
}

// depW makes the crates of a world. pv 1.0.0 depends on the victim version
// given (1.2.3 when none), pv 1.0.1 on the one given with a requirement that
// allows its series; po 1.0.0 depends on oth 0.5.0, po 1.0.1 on nothing.
func depW(o depOpts) []tcr {
	app := tcr{name: "app", ver: "0.1.0", member: true}
	var cs []tcr
	if o.plain != "" {
		app.deps, app.decl = append(app.deps, "plain "+o.plain), append(app.decl, "plain=*")
		cs = append(cs, tcr{name: "plain", ver: o.plain})
	}
	if o.po != "" {
		app.deps, app.decl = append(app.deps, "mid 1.0.0"), append(app.decl, "mid=*")
		cs = append(cs, tcr{name: "mid", ver: "1.0.0", deps: []string{"po " + o.po}, decl: []string{"po=^1"}})
		po := tcr{name: "po", ver: o.po}
		if o.po == "1.0.0" {
			po.deps, po.decl = []string{"oth 0.5.0"}, []string{"oth=^0.5"}
			cs = append(cs, tcr{name: "oth", ver: "0.5.0"})
		}
		cs = append(cs, po)
	}
	if o.pv != "" {
		app.deps, app.decl = append(app.deps, "pv "+o.pv), append(app.decl, "pv=*")
		v := o.victim
		if v == "" {
			v = "1.2.3"
		}
		decl := o.pvDecl
		if decl == "" {
			decl = "victim==1.2.3"
		}
		if o.pv != "1.0.0" {
			decl = "victim=^1.2"
		}
		cs = append(cs, tcr{name: "pv", ver: o.pv, deps: []string{"victim " + v}, decl: []string{decl}}, tcr{name: "victim", ver: v})
	}
	return append([]tcr{app}, cs...)
}

// depTOML is the Cargo.toml of the package app of a world.
func depTOML(w []tcr) string {
	var b strings.Builder
	b.WriteString("[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n")
	for _, d := range w[0].decl {
		n, _ := splitDecl(d)
		fmt.Fprintf(&b, "%s = \"*\"\n", n)
	}
	return b.String()
}

// depFindings are the findings of the crates of the world that its files have.
func depFindings(fs ...scanner.Finding) ImageInput { return langInput("shop", "api", fs...) }

func depVictimFinding() scanner.Finding {
	return rustFinding("GHSA-V", typeCargo, "app/Cargo.lock", "victim", "1.2.3", "1.2.5")
}

func depPlainFinding() scanner.Finding {
	return rustFinding("GHSA-P", typeCargo, "app/Cargo.lock", "plain", "2.0.0", "2.0.1")
}

// depOthFinding is fixed only in another series of oth.
func depOthFinding() scanner.Finding {
	return rustFinding("GHSA-O", typeCargo, "app/Cargo.lock", "oth", "0.5.0", "0.6.1")
}

// the vulnerabilities a scan reports for the crates of the worlds.
func depVulns() map[string][]string {
	return map[string][]string{"victim@1.2.3": {"GHSA-V"}, "plain@2.0.0": {"GHSA-P"}, "oth@0.5.0": {"GHSA-O"}}
}

// depBase is the world the files are in.
func depBase() []tcr { return depW(depOpts{plain: "2.0.0", po: "1.0.0", pv: "1.0.0"}) }

// depFull is the world a run that moves everything returns.
func depFull() []tcr { return depW(depOpts{plain: "2.0.1", po: "1.0.1", pv: "1.0.1", victim: "1.2.5"}) }

// newDepFlow plans the item of the findings for the world before, with an
// index that lists the crates of every world given.
func newDepFlow(t *testing.T, before []tcr, in ImageInput, worlds ...[]tcr) *cargoFlow {
	t.Helper()
	files := map[string]string{"Cargo.toml": depTOML(before), "Cargo.lock": string(tlock(4, before)), "src/main.rs": cargoLibRS}
	all := append([][]tcr{before, depFull()}, worlds...)
	f := newCargoFlow(t, files, tindex(all...), in, nil)
	f.vulns = depVulns()
	return f
}

// depJob is what the work container does for a job.
type depJob struct {
	world []tcr // the Cargo.lock it returns, the one it was given when nil
	fail  bool  // its first step fails
}

// script sets what the work container does for the n-th job.
func (f *cargoFlow) script(fn func(n int, job worker.Job) depJob) {
	f.work.script = func(n int, job worker.Job, src map[string][]byte) fakeOutcome {
		j := fn(n, job)
		o := fakeOutcome{edit: map[string]map[string][]byte{}}
		for _, s := range job.Steps {
			lock := src["Cargo.lock"]
			if j.world != nil {
				lock = tlock(4, j.world)
			}
			o.edit[s.ID] = map[string][]byte{"Cargo.lock": lock}
		}
		if j.fail {
			o.failStep = job.Steps[0].ID
		}
		return o
	}
}

// worlds makes the n-th job return the n-th world (the last one for the
// jobs after it).
func (f *cargoFlow) worlds(ws ...[]tcr) {
	f.script(func(n int, _ worker.Job) depJob {
		if n >= len(ws) {
			n = len(ws) - 1
		}
		return depJob{world: ws[n]}
	})
}

// unlockOf is the crates a job's cargo.unlock step names, as name@version.
func unlockOf(t *testing.T, job worker.Job) string {
	t.Helper()
	if len(job.Steps) != 1 || job.Steps[0].Op != worker.OpCargoUnlock {
		t.Fatalf("steps = %+v, want one cargo.unlock", job.Steps)
	}
	var ks []string
	for _, p := range job.Steps[0].Packages {
		if p.Version != "" {
			t.Errorf("%s is named with the version %s", p.Name, p.Version)
		}
		ks = append(ks, p.Name+"@"+p.From)
	}
	return strings.Join(ks, ",")
}

func wantPreciseJob(t *testing.T, job worker.Job, name, from, to string) {
	t.Helper()
	if len(job.Steps) != 1 || job.Steps[0].Op != worker.OpCargoUpdate || len(job.Steps[0].Packages) != 1 ||
		job.Steps[0].Packages[0] != (worker.Package{Name: name, From: from, Version: to}) {
		t.Fatalf("steps = %+v, want one cargo.update of %s %s to %s", job.Steps, name, from, to)
	}
}

func wantPkg(t *testing.T, it LanguageItem, key string, action PackageAction, reason Reason, adopted string) LanguagePackage {
	t.Helper()
	p, ok := cargoPackages(it)[key]
	if !ok {
		t.Fatalf("no package %s in %+v", key, it.Packages)
	}
	if p.Action != action || p.Reason != reason || p.AdoptedVersion != adopted {
		t.Fatalf("%s = %s %s adopted %q (%s), want %s %s adopted %q", key, p.Action, p.Reason, p.AdoptedVersion, p.Detail, action, reason, adopted)
	}
	return p
}

// victimOnly is the world of a unit whose one candidate is held back.
func victimOnly(o depOpts) []tcr {
	o.pv = "1.0.0"
	if o.victim != "" {
		o.pv = "1.0.1"
	}
	return depW(o)
}

// A candidate is held back by a parent whose declaration of it does not allow
// the fix; the parents of the others are not read for a hold that does not
// count.
func TestCargoDepsHeldDetection(t *testing.T) {
	for name, c := range map[string]struct {
		decl string
		held bool
	}{
		"pinned":   {"victim==1.2.3", true},
		"allowed":  {"victim=^1.2", false},
		"optional": {"victim?==1.2.3", false},
	} {
		t.Run(name, func(t *testing.T) {
			before := depW(depOpts{pv: "1.0.0", pvDecl: c.decl})
			moved := depW(depOpts{pv: "1.0.1", victim: "1.2.5"})
			precise := depW(depOpts{pv: "1.0.0", victim: "1.2.5", pvDecl: c.decl})
			f := newDepFlow(t, before, depFindings(depVictimFinding()), moved, precise)
			f.worlds(moved)
			if !c.held {
				f.worlds(precise)
			}
			it := f.run()
			job := f.work.jobs[0]
			d := it.Update.CargoDependents
			if !c.held {
				wantPreciseJob(t, job, "victim", "1.2.3", "1.2.5")
				if d != nil && len(d.Held) > 0 {
					t.Errorf("held = %+v", d.Held)
				}
				return
			}
			if got := unlockOf(t, job); got != "pv@1.0.0,victim@1.2.3" {
				t.Errorf("unlock = %s", got)
			}
			if d == nil || len(d.Held) != 1 || d.Held[0] != (CargoHold{Name: "victim", From: "1.2.3", Fix: "1.2.5", Parent: "pv", ParentVersion: "1.0.0", Req: "=1.2.3"}) {
				t.Fatalf("dependents = %+v", d)
			}
		})
	}
}

// A parent of two series of the name (one declared under another key, with
// the name it is of in package) is judged by the declaration that resolved to
// the edge to the target only.
func TestCargoDepsHeldRenamedSeries(t *testing.T) {
	// pv depends on victim 1.2.3 and on victim 0.9.0 under another key.
	two := func(w []tcr) []tcr {
		for i := range w {
			if w[i].name == "pv" {
				w[i].deps = append(w[i].deps, "victim 0.9.0")
			}
		}
		return append(w, tcr{name: "victim", ver: "0.9.0"})
	}
	before := two(depW(depOpts{pv: "1.0.0", pvDecl: "victim=^1.2"}))
	moved := two(depW(depOpts{pv: "1.0.0", victim: "1.2.5", pvDecl: "victim=^1.2"}))
	// The declaration of the other series refuses the target, and is not the
	// one that resolved to the edge: no hold.
	idx := func(rel string, decls ...CargoIndexDep) *fakeCargoIndex {
		ix := tindex(before, moved, depW(depOpts{pv: "1.0.1", victim: "1.2.5"}))
		rels := ix.rels["pv"]
		for i := range rels {
			if rels[i].Version == rel {
				rels[i].Deps = decls
			}
		}
		return ix
	}
	run := func(ix *fakeCargoIndex, w []tcr) (*cargoFlow, LanguageItem) {
		files := map[string]string{"Cargo.toml": depTOML(before), "Cargo.lock": string(tlock(4, before)), "src/main.rs": cargoLibRS}
		f := newCargoFlow(t, files, ix, depFindings(depVictimFinding()), nil)
		f.vulns = depVulns()
		f.worlds(w)
		return f, f.run()
	}
	f, it := run(idx("1.0.0",
		CargoIndexDep{Name: "victim", Req: "^1.2", Kind: "normal"},
		CargoIndexDep{Name: "old_victim", Package: "victim", Req: "=0.9.0", Kind: "normal"}), moved)
	wantPreciseJob(t, f.work.jobs[0], "victim", "1.2.3", "1.2.5")
	if d := it.Update.CargoDependents; d != nil && len(d.Held) > 0 {
		t.Errorf("held = %+v", d.Held)
	}
	// The declaration that resolved to the edge pins it, the other one is of
	// another series: held by that one only.
	f, it = run(idx("1.0.0",
		CargoIndexDep{Name: "victim", Req: "=1.2.3", Kind: "normal"},
		CargoIndexDep{Name: "old_victim", Package: "victim", Req: "^0.9", Kind: "normal"}), depW(depOpts{pv: "1.0.1", victim: "1.2.5"}))
	if got := unlockOf(t, f.work.jobs[0]); !strings.HasPrefix(got, "pv@1.0.0,victim@1.2.3") {
		t.Errorf("unlock = %s", got)
	}
	d := it.Update.CargoDependents
	if d == nil || len(d.Held) != 1 || d.Held[0].Req != "=1.2.3" {
		t.Fatalf("dependents = %+v", d)
	}
}

// The crates.io index entry of a parent that cannot be read fails the update
// as the lookup of any entry does.
func TestCargoDepsHeldParentLookupFails(t *testing.T) {
	before := depW(depOpts{pv: "1.0.0"})
	f := newDepFlow(t, before, depFindings(depVictimFinding()))
	f.idx.err = map[string]error{"pv": errors.New("the index is down")}
	it := f.run()
	wantCargoOutcome(t, it, CategoryFailed, ReasonDistributionLookup, "the crates.io index entry of pv")
	if len(f.work.jobs) != 0 {
		t.Errorf("jobs = %d", len(f.work.jobs))
	}
}

// The run moves the held candidate and its parent within their series: the
// candidate is adopted at the version the run left, with the crates of the
// workspace's dependencies it went through.
func TestCargoDepsHeldAdopted(t *testing.T) {
	before := victimOnly(depOpts{})
	after := victimOnly(depOpts{victim: "1.2.5"})
	f := newDepFlow(t, before, depFindings(depVictimFinding()), after)
	f.worlds(after)
	it := f.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 1 || unlockOf(t, f.work.jobs[0]) != "pv@1.0.0,victim@1.2.3" {
		t.Fatalf("jobs = %+v", f.work.jobs)
	}
	p := wantPkg(t, it, "victim@1.2.3", ActionUpdate, ReasonUpdateVerified, "1.2.5")
	if p.Removed || fmt.Sprint(p.Through) != "[pv@1.0.0]" {
		t.Errorf("victim = removed %v through %v", p.Removed, p.Through)
	}
	d := it.Update.CargoDependents
	if d == nil || len(d.Held) != 1 || len(d.Runs) != 1 || d.Adopted != 0 || d.Runs[0].Outcome != CargoRunAdoptable {
		t.Fatalf("dependents = %+v", d)
	}
	if rt := d.Runs[0].Targets; len(rt) != 1 || rt[0].Kind != CargoRunHeld || rt[0].Successor != "1.2.5" || rt[0].Outcome != CargoRunUpdated {
		t.Errorf("run targets = %+v", rt)
	}
	if len(it.Artifacts) != 1 || string(it.Artifacts[0].Content) != string(tlock(4, after)) {
		t.Errorf("artifacts = %+v", it.Artifacts)
	}
	sc := it.SourceCheck
	if sc == nil || !sc.Passed || len(sc.Resolved) != 1 || sc.Resolved[0].Package != "victim" || len(sc.Introduced) != 0 {
		t.Fatalf("source check = %+v", sc)
	}
}

// rustlsAfter is worldV after a run that moves reqwest to a release that does
// not depend on rustls 0.21 and rustls 0.23 within its series: nothing is
// left of rustls 0.21 and of what it depended on.
func rustlsAfter() []tcr {
	return []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"reqwest 0.11.28", "rustls 0.23.46"}, decl: []string{"rustls=^0.23", "reqwest=^0.11"}},
		{name: "reqwest", ver: "0.11.28"},
		{name: "ring", ver: "0.17.3"},
		{name: "rustls", ver: "0.23.46", deps: []string{"ring 0.17.3"}, decl: []string{"ring=^0.17"}},
	}
}

// newRustlsFlow is the flow of worldV with the vulnerability of rustls 0.23.40
// also reported for rustls 0.21.12, whose fix is only in 0.23.
func newRustlsFlow(t *testing.T, extra ...scanner.Finding) *cargoFlow {
	t.Helper()
	before, after := worldV()
	files := map[string]string{
		"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nrustls = \"0.23\"\nreqwest = \"0.11\"\n",
		"Cargo.lock":  string(tlock(4, before)),
		"src/main.rs": cargoLibRS,
	}
	in := langInput("shop", "api", append([]scanner.Finding{
		rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.23.40", "0.23.46"),
		rustFinding("GHSA-R", typeCargo, "app/Cargo.lock", "rustls", "0.21.12", "0.23.46"),
	}, extra...)...)
	f := newCargoFlow(t, files, tindex(before, after, rustlsAfter()), in, nil)
	f.vulns = map[string][]string{"rustls@0.23.40": {"GHSA-R"}, "rustls@0.21.12": {"GHSA-R"}}
	return f
}

// A crate fixed only in other series that the run drops from Cargo.lock (what
// depended on it moved within its series and no longer declares it) joins the
// update as a package that is removed; the other candidate is adopted at the
// version the run left.
func TestCargoDepsOtherSeriesRemoved(t *testing.T) {
	f := newRustlsFlow(t)
	f.worlds(rustlsAfter())
	it := f.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 1 || unlockOf(t, f.work.jobs[0]) != "reqwest@0.11.27,rustls@0.21.12,rustls@0.23.40" {
		t.Fatalf("jobs = %+v", f.work.jobs)
	}
	other := wantPkg(t, it, "rustls@0.21.12", ActionUpdate, ReasonUpdateVerified, "")
	if !other.Removed || fmt.Sprint(other.Through) != "[reqwest@0.11.27]" {
		t.Errorf("rustls 0.21.12 = removed %v through %v", other.Removed, other.Through)
	}
	cand := wantPkg(t, it, "rustls@0.23.40", ActionUpdate, ReasonUpdateVerified, "0.23.46")
	if cand.Removed || len(cand.Through) != 0 {
		t.Errorf("rustls 0.23.40 = removed %v through %v", cand.Removed, cand.Through)
	}
	d := it.Update.CargoDependents
	if d == nil || len(d.Held) != 0 || len(d.Runs) != 1 || d.Adopted != 0 {
		t.Fatalf("dependents = %+v", d)
	}
	var kinds []string
	for _, rt := range d.Runs[0].Targets {
		kinds = append(kinds, rt.Name+"@"+rt.From+"/"+rt.Kind+"/"+rt.Outcome)
	}
	if fmt.Sprint(kinds) != "[rustls@0.23.40/update_candidate/ rustls@0.21.12/other_series/removed]" {
		t.Errorf("run targets = %v", kinds)
	}
	sc := it.SourceCheck
	if sc == nil || !sc.Passed || len(sc.Resolved) != 2 || len(sc.Remaining) != 0 || len(sc.Introduced) != 0 {
		t.Fatalf("source check = %+v", sc)
	}
}

// The scan of the original Cargo.lock that does not list every crate leaves
// the held candidate out of the update, and the others are updated with
// --precise.
func TestCargoDepsScanIncomplete(t *testing.T) {
	precise := depW(depOpts{plain: "2.0.1", po: "1.0.0", pv: "1.0.0"})
	f := newDepFlow(t, depBase(), depFindings(depVictimFinding(), depPlainFinding()), precise)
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
	f.worlds(precise)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 1 {
		t.Fatalf("jobs = %d", len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[0], "plain", "2.0.0", "2.0.1")
	v := wantPkg(t, it, "victim@1.2.3", ActionManual, ReasonCargoFixHeldByDependents, "")
	if !v.LeftOut || !strings.Contains(v.Detail, "pv 1.0.0 requires victim =1.2.3") || !strings.Contains(v.Detail, "was not whole") {
		t.Errorf("victim = left out %v (%s)", v.LeftOut, v.Detail)
	}
	if len(v.CargoHolds) != 1 || v.CargoHolds[0].Parent != "pv" || v.CargoHolds[0].ParentVersion != "1.0.0" || v.CargoHolds[0].Name != "victim" || v.CargoHolds[0].Req != "=1.2.3" {
		t.Errorf("victim holds = %+v", v.CargoHolds)
	}
	wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	if d := it.Update.CargoDependents; d == nil || len(d.Held) != 1 || len(d.Runs) != 0 {
		t.Errorf("dependents = %+v", d)
	}
}

// A dependents target is in the run only when the scan reports every one of
// its vulnerabilities before.
func TestCargoDepsNotAllReported(t *testing.T) {
	// A held candidate with a second vulnerability the scan does not report.
	precise := depW(depOpts{plain: "2.0.1", po: "1.0.0", pv: "1.0.0"})
	second := rustFinding("GHSA-V2", typeCargo, "app/Cargo.lock", "victim", "1.2.3", "1.2.5")
	f := newDepFlow(t, depBase(), depFindings(depVictimFinding(), second, depPlainFinding()), precise)
	f.worlds(precise)
	it := f.run()
	if it.Category != CategoryPRCandidate || len(f.work.jobs) != 1 {
		t.Fatalf("got %s %s (%s), %d jobs", it.Category, it.Reason, it.Detail, len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[0], "plain", "2.0.0", "2.0.1")
	v := wantPkg(t, it, "victim@1.2.3", ActionManual, ReasonCargoFixHeldByDependents, "")
	if !v.LeftOut || !strings.Contains(v.Detail, "does not report all its vulnerabilities") {
		t.Errorf("victim = left out %v (%s)", v.LeftOut, v.Detail)
	}

	// A crate fixed only in other series is left out of the run as well and
	// stays as the plan had it.
	f = newRustlsFlow(t, rustFinding("GHSA-R2", typeCargo, "app/Cargo.lock", "rustls", "0.21.12", "0.23.46"))
	before, after := worldV()
	f.idx = tindex(before, after)
	f.cfg.Cargo = f.idx
	f.worlds(after)
	it = f.run()
	if it.Category != CategoryPRCandidate || len(f.work.jobs) != 1 {
		t.Fatalf("got %s %s (%s), %d jobs", it.Category, it.Reason, it.Detail, len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[0], "rustls", "0.23.40", "0.23.46")
	wantPkg(t, it, "rustls@0.21.12", ActionManual, ReasonCargoFixInOtherSeries, "")
}

// A crate on the way of a held candidate with build metadata cannot be named
// to cargo update: the candidate is left out.
func TestCargoDepsBuildMetadataOnTheWay(t *testing.T) {
	meta := func(w []tcr) []tcr {
		for i := range w {
			for j, d := range w[i].deps {
				if d == "pv 1.0.0" {
					w[i].deps[j] = "pv 1.0.0+b1"
				}
			}
			if w[i].name == "pv" && w[i].ver == "1.0.0" {
				w[i].ver = "1.0.0+b1"
			}
		}
		return w
	}
	precise := meta(depW(depOpts{plain: "2.0.1", po: "1.0.0", pv: "1.0.0"}))
	f := newDepFlow(t, meta(depBase()), depFindings(depVictimFinding(), depPlainFinding()), precise)
	f.worlds(precise)
	it := f.run()
	if it.Category != CategoryPRCandidate || len(f.work.jobs) != 1 {
		t.Fatalf("got %s %s (%s), %d jobs", it.Category, it.Reason, it.Detail, len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[0], "plain", "2.0.0", "2.0.1")
	v := wantPkg(t, it, "victim@1.2.3", ActionManual, ReasonCargoFixHeldByDependents, "")
	if !v.LeftOut || !strings.Contains(v.Detail, "build metadata") {
		t.Errorf("victim = left out %v (%s)", v.LeftOut, v.Detail)
	}
}

// depLimitWorld is a world with two held candidates: avic, held by pa, and
// bvic, held by the last of a chain of 62 crates, so that its way is 63
// crates and both do not fit the 64 one cargo update names with plain.
func depLimitWorld(moved bool) []tcr {
	plain, pa, avic := "2.0.0", "1.0.0", "1.2.3"
	if moved {
		plain, pa, avic = "2.0.1", "1.0.1", "1.2.5"
	}
	app := tcr{name: "app", ver: "0.1.0", member: true, deps: []string{"c01 1.0.0", "pa " + pa, "plain " + plain}, decl: []string{"c01=*", "pa=*", "plain=*"}}
	paDecl := "avic==1.2.3"
	if moved {
		paDecl = "avic=^1.2"
	}
	w := []tcr{app, {name: "avic", ver: avic}, {name: "bvic", ver: "1.2.3"},
		{name: "pa", ver: pa, deps: []string{"avic " + avic}, decl: []string{paDecl}}, {name: "plain", ver: plain}}
	const n = 62
	for i := 1; i <= n; i++ {
		c := tcr{name: fmt.Sprintf("c%02d", i), ver: "1.0.0"}
		if i < n {
			next := fmt.Sprintf("c%02d", i+1)
			c.deps, c.decl = []string{next + " 1.0.0"}, []string{next + "=^1"}
		} else {
			c.deps, c.decl = []string{"bvic 1.2.3"}, []string{"bvic==1.2.3"}
		}
		w = append(w, c)
	}
	return w
}

// What does not fit the limit of one cargo update is left out; the run is
// made with the crates that do.
func TestCargoDepsMoreThanTheLimit(t *testing.T) {
	findings := depFindings(
		rustFinding("GHSA-A", typeCargo, "app/Cargo.lock", "avic", "1.2.3", "1.2.5"),
		rustFinding("GHSA-B", typeCargo, "app/Cargo.lock", "bvic", "1.2.3", "1.2.5"),
		depPlainFinding())
	moved := depLimitWorld(true)
	// bvic 1.2.5 must be listed for the plan to pick it.
	f := newDepFlow(t, depLimitWorld(false), findings, moved, []tcr{{name: "bvic", ver: "1.2.5"}})
	f.vulns = map[string][]string{"avic@1.2.3": {"GHSA-A"}, "bvic@1.2.3": {"GHSA-B"}, "plain@2.0.0": {"GHSA-P"}}
	f.worlds(moved)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 1 || unlockOf(t, f.work.jobs[0]) != "avic@1.2.3,pa@1.0.0,plain@2.0.0" {
		t.Fatalf("jobs = %+v", f.work.jobs)
	}
	wantPkg(t, it, "avic@1.2.3", ActionUpdate, ReasonUpdateVerified, "1.2.5")
	wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	b := wantPkg(t, it, "bvic@1.2.3", ActionManual, ReasonCargoFixHeldByDependents, "")
	if !b.LeftOut || !strings.Contains(b.Detail, "more than the 64") {
		t.Errorf("bvic = left out %v (%s)", b.LeftOut, b.Detail)
	}
}

// newDepRunFlow is the flow of the world with the three kinds of crates the
// runs are for: victim is held, oth is fixed only in another series, plain is
// a candidate nothing holds back.
func newDepRunFlow(t *testing.T, worlds ...[]tcr) *cargoFlow {
	t.Helper()
	return newDepFlow(t, depBase(), depFindings(depVictimFinding(), depPlainFinding(), depOthFinding()), worlds...)
}

func wantRuns(t *testing.T, it LanguageItem, adopted int, outcomes ...string) *CargoDependentsUpdate {
	t.Helper()
	d := it.Update.CargoDependents
	if d == nil {
		t.Fatalf("no dependents record (%s %s: %s)", it.Category, it.Reason, it.Detail)
	}
	var got []string
	for _, r := range d.Runs {
		got = append(got, r.Outcome)
	}
	if d.Adopted != adopted || fmt.Sprint(got) != fmt.Sprint(outcomes) {
		t.Fatalf("runs = %v adopted %d, want %v adopted %d (%+v)", got, d.Adopted, outcomes, adopted, d.Runs)
	}
	return d
}

func wantLeftOut(t *testing.T, it LanguageItem, key, detail string) {
	t.Helper()
	p, ok := cargoPackages(it)[key]
	if !ok || p.Action != ActionManual || p.Reason != ReasonCargoFixHeldByDependents || !strings.Contains(p.Detail, detail) {
		t.Fatalf("%s = %+v, want manual %s with %q", key, p, ReasonCargoFixHeldByDependents, detail)
	}
	if len(p.CargoHolds) == 0 {
		t.Errorf("%s has none of the declarations that hold it back", key)
	}
}

func runTarget(t *testing.T, r CargoDependentsRun, name string) CargoDependentsRunTarget {
	t.Helper()
	for _, rt := range r.Targets {
		if rt.Name == name {
			return rt
		}
	}
	t.Fatalf("no target %s in %+v", name, r.Targets)
	return CargoDependentsRunTarget{}
}

// The first run is adoptable and fixes every crate it is for: it is the only
// run, one job.
func TestCargoDepsRunFirstAdopted(t *testing.T) {
	f := newDepRunFlow(t)
	f.worlds(depFull())
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 1 || unlockOf(t, f.work.jobs[0]) != "mid@1.0.0,oth@0.5.0,plain@2.0.0,po@1.0.0,pv@1.0.0,victim@1.2.3" {
		t.Fatalf("jobs = %+v", f.work.jobs)
	}
	d := wantRuns(t, it, 0, CargoRunAdoptable)
	if len(d.Held) != 1 {
		t.Errorf("held = %+v", d.Held)
	}
	wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	if v := wantPkg(t, it, "victim@1.2.3", ActionUpdate, ReasonUpdateVerified, "1.2.5"); fmt.Sprint(v.Through) != "[pv@1.0.0]" || v.Removed {
		t.Errorf("victim = removed %v through %v", v.Removed, v.Through)
	}
	if o := wantPkg(t, it, "oth@0.5.0", ActionUpdate, ReasonUpdateVerified, ""); !o.Removed || len(o.Through) != 0 {
		t.Errorf("oth = removed %v through %v", o.Removed, o.Through)
	}
}

// The first run fixes the candidate but leaves a dependents target in the
// file: the second run is made without it. It is adopted when it fixes at
// least what the first did, the first otherwise.
func TestCargoDepsRunSecondWithoutTheOneLeft(t *testing.T) {
	first := depW(depOpts{plain: "2.0.1", po: "1.0.1", pv: "1.0.0"}) // victim stays
	for name, c := range map[string]struct {
		second  []tcr
		adopted int
	}{
		"second covers the first": {first, 1},
		"second fixes less":       {depW(depOpts{plain: "2.0.1", po: "1.0.0", pv: "1.0.0"}), 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDepRunFlow(t)
			f.worlds(first, c.second)
			it := f.run()
			if it.Category != CategoryPRCandidate {
				t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			if len(f.work.jobs) != 2 || unlockOf(t, f.work.jobs[0]) != "mid@1.0.0,oth@0.5.0,plain@2.0.0,po@1.0.0,pv@1.0.0,victim@1.2.3" ||
				unlockOf(t, f.work.jobs[1]) != "mid@1.0.0,oth@0.5.0,plain@2.0.0,po@1.0.0" {
				t.Fatalf("jobs = %+v", f.work.jobs)
			}
			d := wantRuns(t, it, c.adopted, CargoRunAdoptable, CargoRunAdoptable)
			if o := runTarget(t, d.Runs[0], "victim"); o.Outcome != CargoRunNotFixed || o.Kind != CargoRunHeld {
				t.Errorf("victim in the first run = %+v", o)
			}
			if o := runTarget(t, d.Runs[1], "victim"); !o.Judged || o.Outcome != CargoRunNotFixed {
				t.Errorf("victim in the second run = %+v", o)
			}
			wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
			wantLeftOut(t, it, "victim@1.2.3", "left it in Cargo.lock")
			wantPkg(t, it, "oth@0.5.0", ActionUpdate, ReasonUpdateVerified, "")
		})
	}
}

// A dependents target moved to a version reported for its vulnerability makes
// the run a problem; the second run is made without it.
func TestCargoDepsRunMovedToVulnerable(t *testing.T) {
	bad := depW(depOpts{plain: "2.0.1", po: "1.0.1", pv: "1.0.1", victim: "1.2.4"})
	good := depW(depOpts{plain: "2.0.1", po: "1.0.1", pv: "1.0.0"})
	f := newDepRunFlow(t, bad)
	f.vulns["victim@1.2.4"] = []string{"GHSA-V"}
	f.worlds(bad, good)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	d := wantRuns(t, it, 1, CargoRunProblem, CargoRunAdoptable)
	if o := runTarget(t, d.Runs[0], "victim"); o.Outcome != CargoRunMovedVulnerable || o.Successor != "1.2.4" || o.PathProblem {
		t.Errorf("victim in the first run = %+v", o)
	}
	wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	wantPkg(t, it, "oth@0.5.0", ActionUpdate, ReasonUpdateVerified, "")
	// Why it was left out is what the run it was in did to it.
	wantLeftOut(t, it, "victim@1.2.3", "took it to a version reported for its vulnerabilities")
	sc := it.SourceCheck
	if sc == nil || !sc.Passed || len(sc.Introduced) != 0 {
		t.Fatalf("source check = %+v", sc)
	}

	// Nothing is adopted when the second run is no better.
	f = newDepRunFlow(t, bad)
	f.vulns["victim@1.2.4"] = []string{"GHSA-V"}
	f.script(func(n int, _ worker.Job) depJob {
		if n == 0 {
			return depJob{world: bad}
		}
		return depJob{world: good, fail: true}
	})
	it = f.run()
	if it.Category == CategoryPRCandidate || len(it.Artifacts) != 0 {
		t.Fatalf("got %s %s (%s), %d artifacts", it.Category, it.Reason, it.Detail, len(it.Artifacts))
	}
	wantRuns(t, it, -1, CargoRunProblem, CargoRunFailed)
	wantLeftOut(t, it, "victim@1.2.3", "")
	if p := cargoPackages(it)["plain@2.0.0"]; p.Action != ActionManual || p.AdoptedVersion != "" {
		t.Errorf("plain = %+v", p)
	}
}

// The job of the first run fails: the held candidate is left out, the others
// are updated with --precise.
func TestCargoDepsRunFirstJobFails(t *testing.T) {
	precise := depW(depOpts{plain: "2.0.1", po: "1.0.0", pv: "1.0.0"})
	f := newDepRunFlow(t, precise)
	f.script(func(n int, _ worker.Job) depJob {
		if n == 0 {
			return depJob{fail: true}
		}
		return depJob{world: precise}
	})
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 2 {
		t.Fatalf("jobs = %d", len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[1], "plain", "2.0.0", "2.0.1")
	if !strings.HasSuffix(f.work.ids[1], "-update2") {
		t.Errorf("the job ids are %v", f.work.ids)
	}
	// The --precise run is the second run, and the one adopted; the
	// dependents targets of the first are judged in it.
	d := wantRuns(t, it, 1, CargoRunFailed, CargoRunAdoptable)
	if d.Runs[0].Reason != ReasonUpdateStepFailed {
		t.Errorf("run = %+v", d.Runs[0])
	}
	if o := runTarget(t, d.Runs[1], "victim"); !o.Judged || o.Outcome != CargoRunNotFixed {
		t.Errorf("victim in the second run = %+v", o)
	}
	wantLeftOut(t, it, "victim@1.2.3", "the run with the crates on its way failed")
	wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	wantPkg(t, it, "oth@0.5.0", ActionManual, ReasonCargoFixInOtherSeries, "")
}

// The Cargo.lock comes back as it was and no other candidate is left: nothing
// is adopted, and the held candidate keeps why it was not updated.
func TestCargoDepsRunLockUnchanged(t *testing.T) {
	f := newDepFlow(t, victimOnly(depOpts{}), depFindings(depVictimFinding()))
	f.script(func(int, worker.Job) depJob { return depJob{} })
	it := f.run()
	wantCargoOutcome(t, it, CategoryManual, ReasonTargetNotUpdated, "fixed none of them")
	if len(f.work.jobs) != 1 || len(it.Artifacts) != 0 {
		t.Errorf("jobs = %d, artifacts = %d", len(f.work.jobs), len(it.Artifacts))
	}
	wantRuns(t, it, -1, CargoRunNothing)
	wantLeftOut(t, it, "victim@1.2.3", "left it in Cargo.lock")
}

// verdictOf runs cargoRunVerdict over the scans of a run whose check has
// passed: the findings before and after are given as package, version and
// vulnerability triples, and cves are the vulnerabilities of each crate the
// run is for.
func verdictOf(t *testing.T, rc trun, cves map[string]map[string]bool, was, now [][3]string) (map[cargoFindingKey]bool, *updateFailure, *cargoRunOut) {
	t.Helper()
	_, res := rc.wantOK(t)
	out := &cargoRunOut{outcome: map[string]string{}, problem: map[string]bool{}, pathProblem: map[string]bool{}, unseen: map[string]bool{}}
	r := &updateRun{depRun: &cargoRunState{in: &cargoRunInput{targets: rc.targets, unlock: rc.unlock}, res: res, out: out, cves: cves}}
	keys := func(l [][3]string) map[cargoFindingKey]scanner.Finding {
		m := map[cargoFindingKey]scanner.Finding{}
		for _, f := range l {
			m[cargoFindingKey{f[0], f[1], f[2]}] = scanner.Finding{}
		}
		return m
	}
	before := map[string]map[string]bool{}
	for _, c := range rc.before {
		if before[c.name] == nil {
			before[c.name] = map[string]bool{}
		}
		before[c.name][c.ver] = true
	}
	excluded, f := r.cargoRunVerdict(keys(was), keys(now), before)
	return excluded, f, out
}

// victimRun is a run for plain (a candidate) and victim (held by pv), which
// moves victim to the version victimTo.
func victimRun(victimTo string) trun {
	before := depW(depOpts{plain: "2.0.0", pv: "1.0.0"})
	after := depW(depOpts{plain: "2.0.1", pv: "1.0.1", victim: victimTo})
	return trun{before: before, after: after, unlock: []string{"plain@2.0.0", "pv@1.0.0", "victim@1.2.3"},
		targets: []cargoRunTarget{rbound("plain", "2.0.0", "2.0.1"), rdeps("victim", "1.2.3")}}
}

func depCVEs() map[string]map[string]bool {
	return map[string]map[string]bool{"plain@2.0.0": {"GHSA-P": true}, "victim@1.2.3": {"GHSA-V": true}}
}

func depWas() [][3]string {
	return [][3]string{{"plain", "2.0.0", "GHSA-P"}, {"victim", "1.2.3", "GHSA-V"}}
}

// A candidate whose successor is reported for its vulnerability fails the
// run, whatever else the run did.
func TestCargoDepsVerdictCandidateStillReported(t *testing.T) {
	_, f, _ := verdictOf(t, victimRun("1.2.5"), depCVEs(), depWas(), [][3]string{{"plain", "2.0.1", "GHSA-P"}})
	if f == nil || f.category != CategoryManual || f.reason != ReasonSourceTargetStillDetected || !strings.Contains(f.detail, "GHSA-P for plain 2.0.1") {
		t.Fatalf("got %+v", f)
	}
}

// A finding of a new version that is put down to a dependents target is not
// one the run introduced; the others are.
func TestCargoDepsVerdictMovedFindingNotIntroduced(t *testing.T) {
	// The successor of the candidate has a vulnerability that is not one of
	// the candidate's: it is a new finding, not put down to anything.
	now := [][3]string{{"victim", "1.2.4", "GHSA-V"}, {"zzz", "9.9.9", "GHSA-Z"}, {"plain", "2.0.1", "GHSA-NEW"}}
	excluded, f, out := verdictOf(t, victimRun("1.2.4"), depCVEs(), depWas(), now)
	if f != nil {
		t.Fatalf("got %s %s: %s", f.category, f.reason, f.detail)
	}
	if len(excluded) != 1 || !excluded[cargoFindingKey{"victim", "1.2.4", "GHSA-V"}] {
		t.Errorf("excluded = %v", excluded)
	}
	if out.outcome["victim@1.2.3"] != CargoRunMovedVulnerable || !out.problem["victim@1.2.3"] {
		t.Errorf("victim = %q problem %v", out.outcome["victim@1.2.3"], out.problem["victim@1.2.3"])
	}
	// A candidate has no outcome of its own.
	if _, ok := out.outcome["plain@2.0.0"]; ok {
		t.Errorf("outcomes = %v", out.outcome)
	}
}

// A version of a target's name that the file had, that is reported, and that
// a crate the run changed now reaches is a path problem of the target, though
// the target moved to a version nothing reports.
func TestCargoDepsVerdictPathProblem(t *testing.T) {
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "pv 1.0.0"}, decl: []string{"old=*", "pv=*"}},
		{name: "old", ver: "1.0.0", deps: []string{"victim 0.9.0"}, decl: []string{"victim=^0.9"}},
		{name: "pv", ver: "1.0.0", deps: []string{"victim 1.2.3"}, decl: []string{"victim==1.2.3"}},
		{name: "victim", ver: "0.9.0"},
		{name: "victim", ver: "1.2.3"},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "pv 1.0.1"}, decl: []string{"old=*", "pv=*"}},
		{name: "old", ver: "1.0.0", deps: []string{"victim 0.9.0"}, decl: []string{"victim=^0.9"}},
		{name: "pv", ver: "1.0.1", deps: []string{"victim 0.9.0", "victim 1.2.5"}, decl: []string{"victim=^0.9", "victim=^1.2"}},
		{name: "victim", ver: "0.9.0"},
		{name: "victim", ver: "1.2.5"},
	}
	rc := trun{before: before, after: after, unlock: []string{"pv@1.0.0", "victim@1.2.3"}, targets: []cargoRunTarget{rdeps("victim", "1.2.3")}}
	cves := map[string]map[string]bool{"victim@1.2.3": {"GHSA-V": true}}
	was := [][3]string{{"victim", "0.9.0", "GHSA-V"}, {"victim", "1.2.3", "GHSA-V"}}
	_, f, out := verdictOf(t, rc, cves, was, [][3]string{{"victim", "0.9.0", "GHSA-V"}})
	if f != nil {
		t.Fatalf("got %s %s: %s", f.category, f.reason, f.detail)
	}
	if out.outcome["victim@1.2.3"] != CargoRunUpdated || !out.problem["victim@1.2.3"] {
		t.Errorf("victim = %q problem %v", out.outcome["victim@1.2.3"], out.problem["victim@1.2.3"])
	}
}

// A new vulnerability that appears on the successor of a candidate, and is
// not one of the candidate's, is a finding the run introduced: it is not put
// down to a dependents target, whatever the target's vulnerabilities are.
func TestCargoDepsNewFindingOnCandidateSuccessor(t *testing.T) {
	for _, id := range []string{"GHSA-NEW", "GHSA-V"} {
		t.Run(id, func(t *testing.T) {
			f := newDepRunFlow(t)
			f.vulns["plain@2.0.1"] = []string{id}
			f.worlds(depFull(), depW(depOpts{plain: "2.0.1", po: "1.0.0", pv: "1.0.0"}))
			it := f.run()
			if it.Category != CategoryManual || it.Reason != ReasonSourceIntroduced {
				t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			d := it.Update.CargoDependents
			if d == nil || len(d.Runs) == 0 || d.Runs[0].Outcome != CargoRunFailed || d.Runs[0].Reason != ReasonSourceIntroduced || d.Adopted != -1 {
				t.Fatalf("dependents = %+v", d)
			}
		})
	}
}

// victimQ is a world in which pl, a candidate, pins victim and depends on oth
// (fixed only in another series); the next release of pl does neither.
func victimQ(next bool) []tcr {
	if next {
		return []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"pl 2.0.1"}, decl: []string{"pl=*"}},
			{name: "pl", ver: "2.0.1", deps: []string{"victim 1.2.5"}, decl: []string{"victim=^1.2"}},
			{name: "victim", ver: "1.2.5"},
		}
	}
	return []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"pl 2.0.0"}, decl: []string{"pl=*"}},
		{name: "oth", ver: "0.5.0"},
		{name: "pl", ver: "2.0.0", deps: []string{"oth 0.5.0", "victim 1.2.3"}, decl: []string{"oth=^0.5", "victim==1.2.3"}},
		{name: "victim", ver: "1.2.3"},
	}
}

func newQFlow(t *testing.T) *cargoFlow {
	t.Helper()
	in := depFindings(depVictimFinding(), depOthFinding(), rustFinding("GHSA-PL", typeCargo, "app/Cargo.lock", "pl", "2.0.0", "2.0.1"))
	f := newDepFlow(t, victimQ(false), in, victimQ(true))
	f.vulns = map[string][]string{"victim@1.2.3": {"GHSA-V"}, "oth@0.5.0": {"GHSA-O"}, "pl@2.0.0": {"GHSA-PL"}}
	return f
}

// The --precise run after the first run: when it returns the Cargo.lock that
// made the first run a problem, nothing is adopted.
func TestCargoDepsPreciseSecondRunSameProblem(t *testing.T) {
	// The first run leaves victim in place, where a crate it added reaches it.
	pathW := depW(depOpts{plain: "2.0.1", pv: "1.0.1", victim: "1.2.3"})
	f := newDepFlow(t, depW(depOpts{plain: "2.0.0", pv: "1.0.0"}), depFindings(depVictimFinding(), depPlainFinding()), pathW)
	f.worlds(pathW)
	it := f.run()
	if it.Category == CategoryPRCandidate || len(it.Artifacts) != 0 {
		t.Fatalf("got %s %s (%s), %d artifacts", it.Category, it.Reason, it.Detail, len(it.Artifacts))
	}
	d := it.Update.CargoDependents
	if d == nil || d.Adopted != -1 || len(d.Runs) != 2 || d.Runs[0].Outcome != CargoRunProblem || d.Runs[1].Outcome == CargoRunAdoptable {
		t.Fatalf("dependents = %+v", d)
	}
	if o := runTarget(t, d.Runs[0], "victim"); o.Outcome != CargoRunNotFixed || !o.PathProblem {
		t.Errorf("victim in the first run = %+v", o)
	}
	wantLeftOut(t, it, "victim@1.2.3", "")
}

// The --precise run that follows a failed first run is the second run, and
// what it fixes of the first run's dependents targets joins the update: a
// crate fixed only in another series is a package that is removed, a held
// candidate is not left out and has its version.
func TestCargoDepsPreciseSecondRunFixesTheTargets(t *testing.T) {
	f := newQFlow(t)
	f.script(func(n int, _ worker.Job) depJob {
		if n == 0 {
			return depJob{fail: true}
		}
		return depJob{world: victimQ(true)}
	})
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 2 {
		t.Fatalf("jobs = %d", len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[1], "pl", "2.0.0", "2.0.1")
	wantRuns(t, it, 1, CargoRunFailed, CargoRunAdoptable)
	wantPkg(t, it, "pl@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	v := wantPkg(t, it, "victim@1.2.3", ActionUpdate, ReasonUpdateVerified, "1.2.5")
	if v.LeftOut {
		t.Errorf("victim is left out: %+v", v)
	}
	if o := wantPkg(t, it, "oth@0.5.0", ActionUpdate, ReasonUpdateVerified, ""); !o.Removed {
		t.Errorf("oth = %+v", o)
	}
	if len(it.Artifacts) != 1 || string(it.Artifacts[0].Content) != string(tlock(4, victimQ(true))) {
		t.Errorf("artifacts = %+v", it.Artifacts)
	}
}

// What the verdict puts down to a dependents target is decided on every
// finding, not on the lists the check keeps for display (500 each): with more
// than that put down to a target, one finding that belongs to no crate of the
// run still fails the run.
func TestCargoDepsNewFindingsBeyondTheDisplayCut(t *testing.T) {
	const n = maxSourceVulns + 1
	var ids []string
	findings := []scanner.Finding{depPlainFinding()}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("GHSA-V%04d", i)
		ids = append(ids, id)
		findings = append(findings, rustFinding(id, typeCargo, "app/Cargo.lock", "victim", "1.2.3", "1.2.5"))
	}
	bad := depW(depOpts{plain: "2.0.1", pv: "1.0.1", victim: "1.2.4"})
	run := func(extra bool) LanguageItem {
		f := newDepFlow(t, depW(depOpts{plain: "2.0.0", pv: "1.0.0"}), depFindings(findings...), bad)
		f.vulns = map[string][]string{"victim@1.2.3": ids, "victim@1.2.4": ids, "plain@2.0.0": {"GHSA-P"}}
		if extra {
			f.vulns["plain@2.0.1"] = []string{"GHSA-NEW"}
		}
		f.worlds(bad)
		return f.run()
	}
	it := run(true)
	d := it.Update.CargoDependents
	if d == nil || len(d.Runs) == 0 || d.Runs[0].Outcome != CargoRunFailed || d.Runs[0].Reason != ReasonSourceIntroduced {
		t.Fatalf("with the one finding: %s %s (%s), dependents = %+v", it.Category, it.Reason, it.Detail, d)
	}
	// Without it the findings put down to victim are not introduced ones: the
	// run is a problem of victim, not a failure.
	d = run(false).Update.CargoDependents
	if d == nil || len(d.Runs) == 0 || d.Runs[0].Outcome != CargoRunProblem {
		t.Fatalf("without it: dependents = %+v", d)
	}
}

// With no dependents target in the unit, a candidate whose version has build
// metadata is left out and the others are updated.
func TestCargoDepsBuildMetadataOfACandidate(t *testing.T) {
	world := func(c string) []tcr {
		return []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"a 1.0.0+b1", "c " + c}, decl: []string{"a=*", "c=*"}},
			{name: "a", ver: "1.0.0+b1"},
			{name: "c", ver: c},
		}
	}
	after := append(world("2.0.1"), tcr{name: "a", ver: "1.0.1"})
	in := depFindings(
		rustFinding("GHSA-A", typeCargo, "app/Cargo.lock", "a", "1.0.0+b1", "1.0.1"),
		rustFinding("GHSA-C", typeCargo, "app/Cargo.lock", "c", "2.0.0", "2.0.1"))
	f := newDepFlow(t, world("2.0.0"), in, after)
	f.vulns = map[string][]string{"a@1.0.0+b1": {"GHSA-A"}, "c@2.0.0": {"GHSA-C"}}
	f.worlds(world("2.0.1"))
	it := f.run()
	if it.Category != CategoryPRCandidate || len(f.work.jobs) != 1 {
		t.Fatalf("got %s %s (%s), %d jobs", it.Category, it.Reason, it.Detail, len(f.work.jobs))
	}
	wantPreciseJob(t, f.work.jobs[0], "c", "2.0.0", "2.0.1")
	a := wantPkg(t, it, "a@1.0.0+b1", ActionManual, ReasonUpdateInputInvalid, "")
	if !a.LeftOut {
		t.Errorf("a = %+v", a)
	}
	wantPkg(t, it, "c@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
}

// The scan before the run that is cut short by the cycle's deadline leaves the
// unit deferred, as it does any update, and the held candidate as it was
// planned; a scan whose conditions are not known makes it not comparable.
func TestCargoDepsScanBeforeTheRunStops(t *testing.T) {
	newFlow := func() *cargoFlow {
		return newDepFlow(t, depW(depOpts{plain: "2.0.0", pv: "1.0.0"}), depFindings(depVictimFinding(), depPlainFinding()))
	}
	// The deadline.
	f := newFlow()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner := f.fs.fn
	f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
		if n == 0 {
			cancel()
			return scanner.FSScan{}, context.Canceled
		}
		return inner(n, files)
	}
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	plan := &Plan{LanguageItems: []LanguageItem{f.item}}
	up.Run(ctx, plan)
	it := plan.LanguageItems[0]
	if it.Category != CategoryDeferred || it.Reason != ReasonCycleDeadline {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := cargoPackages(it)["victim@1.2.3"]; p.Action != ActionUpdate || p.Reason == ReasonCargoFixHeldByDependents || p.LeftOut {
		t.Errorf("victim = %+v", p)
	}
	if len(f.work.jobs) != 0 {
		t.Errorf("jobs = %d", len(f.work.jobs))
	}

	// The conditions.
	f = newFlow()
	inner = f.fs.fn
	f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
		if n == 0 {
			return scanner.FSScan{}, scanner.ErrConditionsUnknown
		}
		return inner(n, files)
	}
	it = f.run()
	if it.Category != CategoryNotComparable || it.Reason != ReasonConditionsUnknown {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := cargoPackages(it)["victim@1.2.3"]; p.Reason == ReasonCargoFixHeldByDependents {
		t.Errorf("victim = %+v", p)
	}
	if len(f.work.jobs) != 0 {
		t.Errorf("jobs = %d", len(f.work.jobs))
	}
}

// What is read from the crates.io index for the first run's check is not read
// again for the second's.
func TestCargoDepsIndexReadOnceAcrossRuns(t *testing.T) {
	first := depW(depOpts{plain: "2.0.1", po: "1.0.1", pv: "1.0.0"})
	f := newDepRunFlow(t)
	f.worlds(first, first)
	it := f.run()
	wantRuns(t, it, 1, CargoRunAdoptable, CargoRunAdoptable)
	if n := f.idx.calls["po"]; n != 1 {
		t.Errorf("po was looked up %d times", n)
	}
	for name, n := range f.idx.calls {
		if n != 1 {
			t.Errorf("%s was looked up %d times", name, n)
		}
	}
}

// A unit whose runs are all refused keeps the record of the runs made and the
// scans of the last one.
func TestCargoDepsRecordsKeptWithoutAnAdoption(t *testing.T) {
	// plain 2.0.1 depends on newdep, which depends on victim.
	world := func(pv, victim string, pvVictim string) []tcr {
		decl := "victim=^1.2"
		if pv == "1.0.0" {
			decl = "victim==1.2.3"
		}
		return []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"plain 2.0.1", "pv " + pv}, decl: []string{"plain=*", "pv=*"}},
			{name: "newdep", ver: "1.0.0", deps: []string{"victim " + victim}, decl: []string{"victim=^1.2"}},
			{name: "plain", ver: "2.0.1", deps: []string{"newdep 1.0.0"}, decl: []string{"newdep=*"}},
			{name: "pv", ver: pv, deps: []string{"victim " + pvVictim}, decl: []string{decl}},
			{name: "victim", ver: victim},
		}
	}
	bad := world("1.0.1", "1.2.4", "1.2.4")
	// The second run is the --precise one: the new crate reaches victim where
	// it was, which the first run's judgement of victim takes for a way to it.
	again := world("1.0.0", "1.2.3", "1.2.3")
	f := newDepFlow(t, depW(depOpts{plain: "2.0.0", pv: "1.0.0"}), depFindings(depVictimFinding(), depPlainFinding()), bad, again)
	f.vulns["victim@1.2.4"] = []string{"GHSA-V"}
	f.worlds(bad, again)
	it := f.run()
	if it.Category == CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	d := wantRuns(t, it, -1, CargoRunProblem, CargoRunProblem)
	if len(d.Runs[0].Unlock) == 0 || len(it.Artifacts) != 0 {
		t.Errorf("runs = %+v, artifacts = %d", d.Runs, len(it.Artifacts))
	}
	if it.SourceCheck == nil {
		t.Error("the item has no source check")
	}
}

// The bounds of a requirement at the largest numbers a version has: the
// release after one is none, and no release lies above it.
func TestCargoReqOverlapsSeriesAtTheLargestNumbers(t *testing.T) {
	const m = "18446744073709551615"
	for _, c := range []struct {
		req, series string
		overlap     bool
	}{
		{"<=1.0." + m, "1.5.0", true},
		{">=1." + m + "." + m, "1.5.0", true},
		{">1." + m + "." + m, "1.5.0", false},
		{"<=" + m + ".0.0", "1.5.0", true},
		{"<=" + m + ".0.0", m + ".1.0", true},
		{">" + m + ".0.0", m + ".1.0", true},
		{">" + m + "." + m + "." + m, m + ".1.0", false},
		{"<=" + m + "." + m + "." + m, "1.5.0", true},
		{">=0.0." + m, "0.0." + m, true},
		{"<=0.0." + m, "0.0." + m, true},
		{">0.0." + m, "0.0." + m, false},
		{"<0.0." + m, "0.0." + m, false},
		{"=0.0." + m, "0.0." + m, true},
		{"=0.0." + m, "0.0.5", false},
	} {
		v, ok := parseCargoVersion(c.series)
		if !ok {
			t.Fatalf("%s is not a version", c.series)
		}
		got, evaluable := cargoReqOverlapsSeries(c.req, v)
		if !evaluable || got != c.overlap {
			t.Errorf("%q against the series of %s: got (%v, %v), want (%v, true)", c.req, c.series, got, evaluable, c.overlap)
		}
	}
}

// The new parent declares, not as optional, ">=1, <3" and "^3", and has an
// edge to a 2.x and a 3.x crate: each declaration is of one of the edges, so
// the series 1 is not asked for and the target going is backed.
func TestCargoCutBackedTwoDeclarationsTwoEdges(t *testing.T) {
	rc := cutWorld(
		tcr{name: "parent", ver: "1.1.0", deps: []string{"tgt 2.0.0", "tgt 3.0.0"}, decl: []string{"tgt=>=1, <3", "tgt=^3"}},
		tcr{name: "tgt", ver: "2.0.0"}, tcr{name: "tgt", ver: "3.0.0"})
	if ok, f := rc.runner(t).cutBacked(rdeps("tgt", "1.2.0")); f != nil || !ok {
		t.Fatalf("two declarations: %v %+v", ok, f)
	}
}

// victimQAt is victimQ's next world with victim at the version given.
func victimQAt(victim string) []tcr {
	w := victimQ(true)
	w[1].deps = []string{"victim " + victim}
	w[2].ver = victim
	return w
}

// firstRunFails makes the first job fail and every later one return the world.
func (f *cargoFlow) firstRunFails(world []tcr) {
	f.script(func(n int, _ worker.Job) depJob {
		if n == 0 {
			return depJob{fail: true}
		}
		return depJob{world: world}
	})
}

// A crate that is only judged in the second run is not shown fixed when the
// scan before that run does not report its vulnerability; the others are.
func TestCargoDepsJudgedTargetNotSeenBefore(t *testing.T) {
	f := newQFlow(t)
	f.firstRunFails(victimQ(true))
	f.scan = func(n int, pkgs [][2]string, vulns [][3]string) ([][2]string, [][3]string) {
		if n != 1 {
			return pkgs, vulns
		}
		var kept [][3]string
		for _, v := range vulns {
			if v[2] != "GHSA-O" {
				kept = append(kept, v)
			}
		}
		return pkgs, kept
	}
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	wantPkg(t, it, "pl@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
	wantPkg(t, it, "victim@1.2.3", ActionUpdate, ReasonUpdateVerified, "1.2.5")
	wantPkg(t, it, "oth@0.5.0", ActionManual, ReasonCargoFixInOtherSeries, "")
	d := wantRuns(t, it, 1, CargoRunFailed, CargoRunAdoptable)
	if o := runTarget(t, d.Runs[1], "oth"); !o.Judged || !o.UnseenBefore {
		t.Errorf("oth in the second run = %+v", o)
	}
	if o := runTarget(t, d.Runs[1], "victim"); o.UnseenBefore {
		t.Errorf("victim in the second run = %+v", o)
	}
}

// The --precise run that is the second run is scanned once before and once
// after, and judges the first run's crates in those scans.
func TestCargoDepsPreciseSecondRunScansOnce(t *testing.T) {
	f := newQFlow(t)
	f.firstRunFails(victimQ(true))
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// The scan of the original Cargo.lock, and one before and one after.
	if f.fs.calls != 3 {
		t.Errorf("scans = %d", f.fs.calls)
	}
	if sc := it.SourceCheck; sc == nil || !sc.Passed || len(sc.Resolved) != 3 {
		t.Errorf("source check = %+v", sc)
	}
}

// A crate judged in the --precise second run that it moved to a version
// reported for its vulnerability makes the run a problem, not a failure of
// introduced findings.
func TestCargoDepsPreciseSecondRunMovesJudgedToVulnerable(t *testing.T) {
	bad := victimQAt("1.2.4")
	f := newDepFlow(t, victimQ(false), depFindings(depVictimFinding(), depOthFinding(), rustFinding("GHSA-PL", typeCargo, "app/Cargo.lock", "pl", "2.0.0", "2.0.1")), victimQ(true), bad)
	f.vulns = map[string][]string{"victim@1.2.3": {"GHSA-V"}, "victim@1.2.4": {"GHSA-V"}, "oth@0.5.0": {"GHSA-O"}, "pl@2.0.0": {"GHSA-PL"}}
	f.firstRunFails(bad)
	it := f.run()
	if it.Category == CategoryPRCandidate || it.Reason == ReasonSourceIntroduced {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	d := wantRuns(t, it, -1, CargoRunFailed, CargoRunProblem)
	if o := runTarget(t, d.Runs[1], "victim"); o.Outcome != CargoRunMovedVulnerable || !o.Judged {
		t.Errorf("victim in the second run = %+v", o)
	}
}

// The scan after the --precise second run is missing a crate: the run cannot
// be compared, and the source check does not pass.
func TestCargoDepsPreciseSecondRunScanAfterMissing(t *testing.T) {
	f := newQFlow(t)
	f.firstRunFails(victimQ(true))
	f.scan = func(n int, pkgs [][2]string, vulns [][3]string) ([][2]string, [][3]string) {
		if n != 2 {
			return pkgs, vulns
		}
		var kept [][2]string
		for _, p := range pkgs {
			if p[0] != "victim" {
				kept = append(kept, p)
			}
		}
		return kept, vulns
	}
	it := f.run()
	if it.Category != CategoryNotComparable {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if it.SourceCheck == nil || it.SourceCheck.Passed {
		t.Errorf("source check = %+v", it.SourceCheck)
	}
	d := it.Update.CargoDependents
	if d == nil || len(d.Runs) != 2 {
		t.Fatalf("dependents = %+v", d)
	}
	for _, name := range []string{"victim", "oth"} {
		if o := runTarget(t, d.Runs[1], name); !o.Judged {
			t.Errorf("%s in the second run = %+v", name, o)
		}
	}
}

// The bounds of a requirement at the largest numbers, and past them.
func TestCargoReqOverlapsSeriesCarry(t *testing.T) {
	const m = "18446744073709551615"
	for _, c := range []struct {
		req, series        string
		overlap, evaluable bool
	}{
		{"^0.0." + m, "0.0." + m, true, true},
		{"~1." + m, "1.5.0", true, true},
		{"^" + m, m + ".0.0", true, true},
		{"<=1.0.18446744073709551617", "1.5.0", false, false},
		{">=18446744073709551617", "1.5.0", false, false},
		{"^1.18446744073709551617", "1.5.0", false, false},
	} {
		v, ok := parseCargoVersion(c.series)
		if !ok {
			t.Fatalf("%s is not a version", c.series)
		}
		overlap, evaluable := cargoReqOverlapsSeries(c.req, v)
		if overlap != c.overlap || evaluable != c.evaluable {
			t.Errorf("%q against the series of %s: got (%v, %v), want (%v, %v)", c.req, c.series, overlap, evaluable, c.overlap, c.evaluable)
		}
	}
}

// A held candidate whose own version has build metadata is left out for what
// holds it back, not as a candidate cargo update cannot be given.
func TestCargoDepsHeldCandidateWithBuildMetadata(t *testing.T) {
	meta := func(w []tcr) []tcr {
		for i := range w {
			for j, d := range w[i].deps {
				if d == "victim 1.2.3" {
					w[i].deps[j] = "victim 1.2.3+b1"
				}
			}
			if w[i].name == "victim" && w[i].ver == "1.2.3" {
				w[i].ver = "1.2.3+b1"
			}
		}
		return w
	}
	precise := meta(depW(depOpts{plain: "2.0.1", pv: "1.0.0"}))
	finding := rustFinding("GHSA-V", typeCargo, "app/Cargo.lock", "victim", "1.2.3+b1", "1.2.5")
	f := newDepFlow(t, meta(depW(depOpts{plain: "2.0.0", pv: "1.0.0"})), depFindings(finding, depPlainFinding()), precise)
	f.vulns = map[string][]string{"victim@1.2.3+b1": {"GHSA-V"}, "plain@2.0.0": {"GHSA-P"}}
	f.worlds(precise)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	wantLeftOut(t, it, "victim@1.2.3+b1", "pv 1.0.0 requires victim")
	if p := cargoPackages(it)["victim@1.2.3+b1"]; !p.LeftOut {
		t.Errorf("victim = %+v", p)
	}
	wantPkg(t, it, "plain@2.0.0", ActionUpdate, ReasonUpdateVerified, "2.0.1")
}

// Both the dependents run and the --precise run that follows fail: the
// candidate nothing holds back has the failure's own reason, the held one the
// reason it was left out.
func TestCargoDepsBothJobsFail(t *testing.T) {
	f := newDepFlow(t, depW(depOpts{plain: "2.0.0", pv: "1.0.0"}), depFindings(depVictimFinding(), depPlainFinding()))
	f.script(func(int, worker.Job) depJob { return depJob{fail: true} })
	it := f.run()
	wantCargoOutcome(t, it, CategoryManual, ReasonUpdateStepFailed, "")
	if len(f.work.jobs) != 2 {
		t.Fatalf("jobs = %d", len(f.work.jobs))
	}
	if p := cargoPackages(it)["plain@2.0.0"]; p.Action != ActionManual || p.Reason != ReasonUpdateStepFailed {
		t.Errorf("plain = %+v", p)
	}
	wantLeftOut(t, it, "victim@1.2.3", "")
}

// More than 500 new findings: the count of the KEV-listed ones and the first
// of them come from all, not from what the list keeps.
func TestCargoDepsKEVBeyondTheDisplayCut(t *testing.T) {
	const n = maxSourceVulns + 2
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, fmt.Sprintf("GHSA-N%04d", i))
	}
	f := newDepFlow(t, depW(depOpts{plain: "2.0.0"}), depFindings(depPlainFinding()), depW(depOpts{plain: "2.0.1"}))
	f.vulns = map[string][]string{"plain@2.0.0": {"GHSA-P"}, "plain@2.0.1": ids}
	last := ids[n-1]
	f.cfg.Intel = func(id string) (VulnIntel, bool) { return VulnIntel{KEV: id == last}, id == last }
	f.worlds(depW(depOpts{plain: "2.0.1"}))
	it := f.run()
	if it.Category != CategoryManual || it.Reason != ReasonSourceIntroducedKEV {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

// A new finding that no crate of the run owns fails the run whatever its
// place among the findings put down to a target, which the lists leave out.
func TestCargoDepsUnownedFindingAfterTheOwnedOnes(t *testing.T) {
	withZ := func(w []tcr) []tcr {
		w[0].deps, w[0].decl = append(w[0].deps, "zlast 1.0.0"), append(w[0].decl, "zlast=*")
		return append(w, tcr{name: "zlast", ver: "1.0.0"})
	}
	var ids []string
	findings := []scanner.Finding{depPlainFinding()}
	for i := 0; i < maxSourceVulns+1; i++ {
		id := fmt.Sprintf("GHSA-V%04d", i)
		ids = append(ids, id)
		findings = append(findings, rustFinding(id, typeCargo, "app/Cargo.lock", "victim", "1.2.3", "1.2.5"))
	}
	bad := withZ(depW(depOpts{plain: "2.0.1", pv: "1.0.1", victim: "1.2.4"}))
	f := newDepFlow(t, withZ(depW(depOpts{plain: "2.0.0", pv: "1.0.0"})), depFindings(findings...), bad)
	f.vulns = map[string][]string{"victim@1.2.3": ids, "victim@1.2.4": ids, "plain@2.0.0": {"GHSA-P"}}
	f.scan = func(n int, pkgs [][2]string, vulns [][3]string) ([][2]string, [][3]string) {
		if n == 2 {
			vulns = append(vulns, [3]string{"zlast", "1.0.0", "GHSA-Z"})
		}
		return pkgs, vulns
	}
	f.worlds(bad)
	it := f.run()
	d := it.Update.CargoDependents
	if d == nil || len(d.Runs) == 0 || d.Runs[0].Outcome != CargoRunFailed || d.Runs[0].Reason != ReasonSourceIntroduced {
		t.Fatalf("got %s %s (%s), dependents = %+v", it.Category, it.Reason, it.Detail, d)
	}
}

// A run that leaves Cargo.lock as it was records its dependents targets as
// not fixed.
func TestCargoDepsRecordLockUnchangedNotFixed(t *testing.T) {
	f := newDepFlow(t, victimOnly(depOpts{}), depFindings(depVictimFinding()))
	f.script(func(int, worker.Job) depJob { return depJob{} })
	it := f.run()
	d := wantRuns(t, it, -1, CargoRunNothing)
	if o := runTarget(t, d.Runs[0], "victim"); o.Outcome != CargoRunNotFixed || o.Kind != CargoRunHeld {
		t.Errorf("victim = %+v", o)
	}
}

// A target moved to a reported version while a reported version of its name
// became reachable from what the run changed has both: the move decides its
// outcome and the path problem is recorded as well.
func TestCargoDepsVerdictMovedAndPathProblem(t *testing.T) {
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "pv 1.0.0"}, decl: []string{"old=*", "pv=*"}},
		{name: "old", ver: "1.0.0", deps: []string{"victim 0.9.0"}, decl: []string{"victim=^0.9"}},
		{name: "pv", ver: "1.0.0", deps: []string{"victim 1.2.3"}, decl: []string{"victim==1.2.3"}},
		{name: "victim", ver: "0.9.0"},
		{name: "victim", ver: "1.2.3"},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "pv 1.0.1"}, decl: []string{"old=*", "pv=*"}},
		{name: "old", ver: "1.0.0", deps: []string{"victim 0.9.0"}, decl: []string{"victim=^0.9"}},
		{name: "pv", ver: "1.0.1", deps: []string{"victim 0.9.0", "victim 1.2.4"}, decl: []string{"victim=^0.9", "victim=^1.2"}},
		{name: "victim", ver: "0.9.0"},
		{name: "victim", ver: "1.2.4"},
	}
	rc := trun{before: before, after: after, unlock: []string{"pv@1.0.0", "victim@1.2.3"}, targets: []cargoRunTarget{rdeps("victim", "1.2.3")}}
	cves := map[string]map[string]bool{"victim@1.2.3": {"GHSA-V": true}}
	was := [][3]string{{"victim", "0.9.0", "GHSA-V"}, {"victim", "1.2.3", "GHSA-V"}}
	now := [][3]string{{"victim", "0.9.0", "GHSA-V"}, {"victim", "1.2.4", "GHSA-V"}}
	_, f, out := verdictOf(t, rc, cves, was, now)
	if f != nil {
		t.Fatalf("got %s %s: %s", f.category, f.reason, f.detail)
	}
	k := "victim@1.2.3"
	if out.outcome[k] != CargoRunMovedVulnerable || !out.problem[k] || !out.pathProblem[k] {
		t.Errorf("victim = %q problem %v path problem %v", out.outcome[k], out.problem[k], out.pathProblem[k])
	}
}

// The path problem of a target whose name has a reported version that the
// scan before does not show: the finding is put down to the target, so it is
// not a new finding of the run.
func TestCargoDepsVerdictPathProblemNotSeenBefore(t *testing.T) {
	rc, cves := pathProblemRun()
	was := [][3]string{{"victim", "1.2.3", "GHSA-V"}}
	now := [][3]string{{"victim", "0.9.0", "GHSA-V"}}
	excluded, f, out := verdictOf(t, rc, cves, was, now)
	if f != nil {
		t.Fatalf("got %s %s: %s", f.category, f.reason, f.detail)
	}
	if !excluded[cargoFindingKey{"victim", "0.9.0", "GHSA-V"}] {
		t.Errorf("excluded = %v", excluded)
	}
	if !out.problem["victim@1.2.3"] || !out.pathProblem["victim@1.2.3"] {
		t.Errorf("victim = problem %v path problem %v", out.problem["victim@1.2.3"], out.pathProblem["victim@1.2.3"])
	}
}

// pathProblemRun is a run for victim whose pv reaches victim 0.9.0 (which the
// file had) after the run.
func pathProblemRun() (trun, map[string]map[string]bool) {
	before, after := pathProblemWorlds()
	rc := trun{before: before, after: after, unlock: []string{"pv@1.0.0", "victim@1.2.3"}, targets: []cargoRunTarget{rdeps("victim", "1.2.3")}}
	return rc, map[string]map[string]bool{"victim@1.2.3": {"GHSA-V": true}}
}

func pathProblemWorlds() (before, after []tcr) {
	before = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "pv 1.0.0"}, decl: []string{"old=*", "pv=*"}},
		{name: "old", ver: "1.0.0", deps: []string{"victim 0.9.0"}, decl: []string{"victim=^0.9"}},
		{name: "pv", ver: "1.0.0", deps: []string{"victim 1.2.3"}, decl: []string{"victim==1.2.3"}},
		{name: "victim", ver: "0.9.0"},
		{name: "victim", ver: "1.2.3"},
	}
	after = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "pv 1.0.1"}, decl: []string{"old=*", "pv=*"}},
		{name: "old", ver: "1.0.0", deps: []string{"victim 0.9.0"}, decl: []string{"victim=^0.9"}},
		{name: "pv", ver: "1.0.1", deps: []string{"victim 0.9.0", "victim 1.2.5"}, decl: []string{"victim=^0.9", "victim=^1.2"}},
		{name: "victim", ver: "0.9.0"},
		{name: "victim", ver: "1.2.5"},
	}
	return
}

// In the flow, the same form makes the run a problem, not a failure of
// introduced findings.
func TestCargoDepsPathProblemNotSeenBeforeInTheFlow(t *testing.T) {
	before, after := pathProblemWorlds()
	files := map[string]string{"Cargo.toml": depTOML(before), "Cargo.lock": string(tlock(4, before)), "src/main.rs": cargoLibRS}
	f := newCargoFlow(t, files, tindex(before, after), depFindings(depVictimFinding()), nil)
	f.vulns = map[string][]string{"victim@1.2.3": {"GHSA-V"}}
	f.scan = func(n int, pkgs [][2]string, vulns [][3]string) ([][2]string, [][3]string) {
		if n == 2 {
			vulns = append(vulns, [3]string{"victim", "0.9.0", "GHSA-V"})
		}
		return pkgs, vulns
	}
	f.worlds(after)
	it := f.run()
	d := it.Update.CargoDependents
	if d == nil || len(d.Runs) == 0 || d.Runs[0].Outcome != CargoRunProblem {
		t.Fatalf("got %s %s (%s), dependents = %+v", it.Category, it.Reason, it.Detail, d)
	}
	if o := runTarget(t, d.Runs[0], "victim"); !o.PathProblem {
		t.Errorf("victim = %+v", o)
	}
}

// A candidate left out before the run for the build metadata of its version
// keeps that reason when the run cannot be compared.
func TestCargoDepsLeftOutBeforeTheRunKeepsItsReason(t *testing.T) {
	withB := func(w []tcr) []tcr {
		w[0].deps, w[0].decl = append(w[0].deps, "bplus 1.0.0+b1"), append(w[0].decl, "bplus=*")
		return append(w, tcr{name: "bplus", ver: "1.0.0+b1"})
	}
	full := withB(depW(depOpts{plain: "2.0.1", pv: "1.0.1", victim: "1.2.5"}))
	full[len(full)-1].ver = "1.0.0+b1"
	in := depFindings(depVictimFinding(), depPlainFinding(), rustFinding("GHSA-B", typeCargo, "app/Cargo.lock", "bplus", "1.0.0+b1", "1.0.1"))
	f := newDepFlow(t, withB(depW(depOpts{plain: "2.0.0", pv: "1.0.0"})), in, full, []tcr{{name: "bplus", ver: "1.0.1"}})
	f.vulns = map[string][]string{"victim@1.2.3": {"GHSA-V"}, "plain@2.0.0": {"GHSA-P"}, "bplus@1.0.0+b1": {"GHSA-B"}}
	f.scan = func(n int, pkgs [][2]string, vulns [][3]string) ([][2]string, [][3]string) {
		if n != 2 {
			return pkgs, vulns
		}
		var kept [][2]string
		for _, p := range pkgs {
			if p[0] != "plain" {
				kept = append(kept, p)
			}
		}
		return kept, vulns
	}
	f.worlds(full)
	it := f.run()
	if it.Category != CategoryNotComparable {
		t.Fatalf("got %s %s (%s) %+v", it.Category, it.Reason, it.Detail, it.Update.CargoDependents)
	}
	if p := cargoPackages(it)["bplus@1.0.0+b1"]; p.Reason != ReasonUpdateInputInvalid {
		t.Errorf("bplus = %+v", p)
	}
}

// The first run leaves Cargo.lock as it was though a candidate was to be
// updated: the run fails with that, and its dependents targets are recorded as
// not fixed.
func TestCargoDepsLockUnchangedWithACandidate(t *testing.T) {
	f := newDepFlow(t, depW(depOpts{plain: "2.0.0", pv: "1.0.0"}), depFindings(depVictimFinding(), depPlainFinding()))
	f.script(func(int, worker.Job) depJob { return depJob{} })
	it := f.run()
	d := it.Update.CargoDependents
	if d == nil || len(d.Runs) == 0 || d.Runs[0].Outcome != CargoRunFailed || d.Runs[0].Reason != ReasonTargetNotUpdated {
		t.Fatalf("got %s %s (%s), dependents = %+v", it.Category, it.Reason, it.Detail, d)
	}
	if o := runTarget(t, d.Runs[0], "victim"); o.Outcome != CargoRunNotFixed {
		t.Errorf("victim = %+v", o)
	}
}

// A finding put down to an update candidate fails the run, and the findings
// put down to a dependents target are still judged: the target's outcome is
// recorded and its finding is not counted as new.
func TestCargoDepsVerdictCandidateAndTargetBothReported(t *testing.T) {
	now := [][3]string{{"plain", "2.0.1", "GHSA-P"}, {"victim", "1.2.4", "GHSA-V"}}
	excluded, f, out := verdictOf(t, victimRun("1.2.4"), depCVEs(), depWas(), now)
	if f == nil || f.reason != ReasonSourceTargetStillDetected {
		t.Fatalf("got %+v", f)
	}
	if out.outcome["victim@1.2.3"] != CargoRunMovedVulnerable {
		t.Errorf("victim = %q", out.outcome["victim@1.2.3"])
	}
	if len(excluded) != 1 || !excluded[cargoFindingKey{"victim", "1.2.4", "GHSA-V"}] {
		t.Errorf("excluded = %v", excluded)
	}
}

// The scan before the run cannot be compared: the unit stops as not
// comparable, with no job, and a candidate left out before the scan for the
// build metadata of its version keeps why.
func TestCargoDepsScanBeforeNotComparableKeepsTheReasonOfACandidate(t *testing.T) {
	withB := func(w []tcr) []tcr {
		w[0].deps, w[0].decl = append(w[0].deps, "bplus 1.0.0+b1"), append(w[0].decl, "bplus=*")
		return append(w, tcr{name: "bplus", ver: "1.0.0+b1"})
	}
	in := depFindings(depVictimFinding(), depPlainFinding(), rustFinding("GHSA-B", typeCargo, "app/Cargo.lock", "bplus", "1.0.0+b1", "1.0.1"))
	f := newDepFlow(t, withB(depW(depOpts{plain: "2.0.0", pv: "1.0.0"})), in, []tcr{{name: "bplus", ver: "1.0.1"}})
	inner := f.fs.fn
	f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
		if n == 0 {
			return scanner.FSScan{}, scanner.ErrConditionsUnknown
		}
		return inner(n, files)
	}
	it := f.run()
	if it.Category != CategoryNotComparable {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(f.work.jobs) != 0 {
		t.Errorf("jobs = %d", len(f.work.jobs))
	}
	if p := cargoPackages(it)["bplus@1.0.0+b1"]; p.Reason != ReasonUpdateInputInvalid {
		t.Errorf("bplus = %+v", p)
	}
}
