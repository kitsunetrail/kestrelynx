package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// ReasonCargoFixHeldByDependents: a crate the dependency file could take to a
// fix in its own series is held back by a crate that depends on it, whose
// declaration does not allow the fix, and the update did not take it there
// by moving the crates on its way.
const ReasonCargoFixHeldByDependents Reason = "cargo_fix_held_by_dependents"

// Kinds of a crate of a dependents run.
const (
	CargoRunCandidate   = "update_candidate" // an update candidate nothing holds back
	CargoRunHeld        = "held"             // an update candidate a crate that depends on it holds back
	CargoRunOtherSeries = "other_series"     // a crate fixed only in other series, not used by the workspace directly
)

// Outcomes of a dependents target in a dependents run.
const (
	CargoRunMovedVulnerable = "moved_to_vulnerable" // a version the file did not have, reported for one of its vulnerabilities, took its place
	CargoRunNotFixed        = "not_fixed"           // it is still in the file
	CargoRunUpdated         = "updated"             // another version of its series, reported for none of them, took its place
	CargoRunRemoved         = "removed"             // nothing of its series is left, and the declarations back that
	CargoRunUnbacked        = "removed_unbacked"    // nothing of its series is left, and the declarations do not back that
)

// Outcomes of a dependents run.
const (
	CargoRunFailed    = "failed"
	CargoRunProblem   = "problem"
	CargoRunAdoptable = "adoptable"
	CargoRunNothing   = "nothing_fixed"
)

// CargoDependentsUpdate records the dependents runs of a Cargo update.
type CargoDependentsUpdate struct {
	// Held are the update candidates a crate that depends on them holds back.
	Held []CargoHold `json:"held,omitempty"`
	// Runs are the runs made, in order, and Adopted the index of the one whose
	// result the update proposes (-1 for none).
	Runs    []CargoDependentsRun `json:"runs"`
	Adopted int                  `json:"adopted"`
	// Excluded are the dependents targets not put in a run, with why.
	Excluded []CargoDependentsExcluded `json:"excluded,omitempty"`
}

// CargoDependentsExcluded is a dependents target not put in a run.
type CargoDependentsExcluded struct {
	Name   string `json:"name"`
	From   string `json:"from"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// CargoHold is a declaration of a crate that does not allow the fix of a
// crate it depends on.
type CargoHold struct {
	Name          string `json:"name"`
	From          string `json:"from"`
	Fix           string `json:"fix"`
	Parent        string `json:"parent"`
	ParentVersion string `json:"parent_version"`
	Req           string `json:"req"`
}

// cargoHoldsText names the declarations that hold a crate back, as the detail
// of a crate left out for them begins.
func cargoHoldsText(holds []CargoHold) string {
	var parts []string
	for _, h := range holds {
		parts = append(parts, fmt.Sprintf("%s %s requires %s %s", h.Parent, h.ParentVersion, h.Name, h.Req))
	}
	return strings.Join(parts, "; ")
}

// cargoHeldDetail is the detail of a crate left out because its dependents hold
// it back, from what the record keeps of it: the declarations, then the result
// of the update that was tried (the part the record keeps).
func cargoHeldDetail(holds []CargoHold, result string) string {
	var parts []string
	for _, s := range []string{cargoHoldsText(holds), result} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "; ")
}

// CargoDependentsRun is one run: the crates named to cargo update, the
// crates it is for and what became of each, and its outcome.
type CargoDependentsRun struct {
	Unlock  []string                   `json:"unlock"`
	Targets []CargoDependentsRunTarget `json:"targets"`
	Outcome string                     `json:"outcome"`
	// Precise says the run was the retry of the candidates with --precise,
	// not a run with the crates on the way of the dependents targets.
	Precise bool   `json:"precise,omitempty"`
	Reason  Reason `json:"reason,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// CargoDependentsRunTarget is a crate of a run, with the version that took its
// place in its series ("" for none) and its outcome; PathProblem says a
// version of its name reported for one of its vulnerabilities became
// reachable from what the run changed.
type CargoDependentsRunTarget struct {
	Name        string `json:"name"`
	From        string `json:"from"`
	Kind        string `json:"kind"`
	Judged      bool   `json:"judged,omitempty"`
	Successor   string `json:"successor,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
	PathProblem bool   `json:"path_problem,omitempty"`
	// UnseenBefore says the scan before the run did not report all its
	// vulnerabilities for it, so that it was not counted as fixed whatever
	// its outcome.
	UnseenBefore bool `json:"unseen_before,omitempty"`
}

// cargoDeps are the crates of an update that a dependents run is for.
type cargoDeps struct {
	// held are the update keys of the candidates held back, with the holds.
	held map[string][]CargoHold
	// other are the packages (by index) fixed only in other series.
	other []int
}

// cargoDepAdopt is what a dependents run made of a package fixed only in other
// series.
type cargoDepAdopt struct {
	version string
	removed bool
	through []string
}

// runDependentsOnly updates a Cargo unit that has no update candidate, only
// crates fixed only in other series: with the dependents runs alone. When no
// run is adopted the item stays as planned (manual, its crates with the hints
// of the trials to come); what the runs did is kept in its update record.
func (u *LangUpdater) runDependentsOnly(ctx context.Context, it *LanguageItem, n int) {
	cat, reason, detail := it.Category, it.Reason, it.Detail
	empty := updateSet{target: map[string]string{}, byName: map[string][]int{}, display: map[string]string{}, direct: map[string]bool{}, targets: map[string]bool{}}
	res := &updateRun{u: u, it: it, n: n, set: empty, full: empty, upd: &LanguageUpdate{}}
	fail := res.run(ctx)
	it.depTried = res.depTried
	if fail == nil {
		res.succeed()
		return
	}
	it.Category, it.Reason, it.Detail = cat, reason, detail
	it.Update, it.SourceCheck = res.upd, res.check
	if it.Update != nil {
		it.Update.Notes = uniqueSorted(append(it.Update.Notes, "no run that moved the crates on the way could be adopted: "+clip(fail.detail, 300)))
	}
}

// cargoDependentsOf finds the crates of the update a dependents run is for:
// the update candidates that a crate depending on them holds back, and the
// crates of the item fixed only in other series. nil when there are none.
func (r *updateRun) cargoDependentsOf(ctx context.Context, job *cargoJob, targets []cargoCheckTarget, keys []string) (*cargoDeps, *updateFailure) {
	d := &cargoDeps{held: map[string][]CargoHold{}}
	for i, t := range targets {
		holds, fail := r.cargoHolds(ctx, job.lock, t)
		if fail != nil {
			return nil, fail
		}
		if len(holds) > 0 {
			d.held[keys[i]] = holds
		}
	}
	for i := range r.it.Packages {
		if cargoOtherSeriesTarget(&r.it.Packages[i]) && job.lock.find(r.it.Packages[i].Name, r.it.Packages[i].Installed, cratesIOSource) >= 0 {
			d.other = append(d.other, i)
		}
	}
	if len(d.held) == 0 && len(d.other) == 0 {
		return nil, nil
	}
	return d, nil
}

// heldKey says whether the candidate with the update key is held back.
func (d *cargoDeps) heldKey(k string) ([]CargoHold, bool) {
	if d == nil {
		return nil, false
	}
	h, ok := d.held[k]
	return h, ok
}

// cargoOtherSeriesTarget says whether a package is a crate fixed only in
// other series that the workspace does not use directly, with a fix the
// advisories name.
func cargoOtherSeriesTarget(p *LanguagePackage) bool {
	if p.Ecosystem != typeCargo || p.Action != ActionManual || p.Reason != ReasonCargoFixInOtherSeries || p.FixHint == nil || len(p.CVEs) == 0 {
		return false
	}
	if p.FixHint.Fix == nil && len(p.FixHint.Advisories) == 0 {
		return false
	}
	for _, o := range p.Occurrences {
		if o.Direct {
			return false
		}
	}
	return true
}

// cargoHolds are the declarations of the crates of crates.io that depend on
// the target that do not allow its fix. Only the declarations that are not
// optional and resolved to the target count: those that allow its version
// and no other version of its name the crate depends on.
func (r *updateRun) cargoHolds(ctx context.Context, lock *cargoLock, t cargoCheckTarget) ([]CargoHold, *updateFailure) {
	ti := lock.find(t.name, t.from, cratesIOSource)
	from, ok1 := parseCargoVersion(t.from)
	to, ok2 := parseCargoVersion(t.to)
	if ti < 0 || !ok1 || !ok2 {
		return nil, nil
	}
	var holds []CargoHold
	for _, pi := range cargoParents(lock)[ti] {
		p := lock.crates[pi]
		if !p.registry() {
			continue
		}
		rel, found, fail := r.cargoRelease(ctx, p.name, p.version)
		if fail != nil {
			return nil, fail
		}
		if !found {
			continue
		}
		var others []semver
		for _, d := range p.deps {
			c := lock.crates[d]
			if c.registry() && cargoNorm(c.name) == cargoNorm(t.name) && d != ti {
				if v, ok := parseCargoVersion(c.version); ok {
					others = append(others, v)
				}
			}
		}
		for _, d := range rel.Deps {
			pkg := d.Package
			if pkg == "" {
				pkg = d.Name
			}
			if d.Kind == "dev" || d.Optional || cargoNorm(pkg) != cargoNorm(t.name) {
				continue
			}
			if in, ev := cargoReqAllows(d.Req, from); !in || !ev {
				continue
			}
			mine := true
			for _, o := range others {
				if in, ev := cargoReqAllows(d.Req, o); in || !ev {
					mine = false
				}
			}
			if !mine {
				continue
			}
			if in, ev := cargoReqAllows(d.Req, to); ev && !in {
				holds = append(holds, CargoHold{Name: t.name, From: t.from, Fix: t.to, Parent: p.name, ParentVersion: p.version, Req: d.Req})
			}
		}
	}
	return holds, nil
}

// cargoRelease reads a version of a crate from the index, once per name for
// the update; found is false when the index does not list the version.
func (r *updateRun) cargoRelease(ctx context.Context, name, version string) (CargoRelease, bool, *updateFailure) {
	if r.cargoRels == nil {
		r.cargoRels = map[string][]CargoRelease{}
	}
	rels, ok := r.cargoRels[name]
	if !ok {
		if err := r.spendCargoLookup(); err != nil {
			return CargoRelease{}, false, lookupFailure(ctx, err, "the crates.io index entry of "+name)
		}
		var err error
		if rels, err = r.cargoIndex.versions(ctx, r.u.cfg.Cargo, name); err != nil {
			return CargoRelease{}, false, lookupFailure(ctx, err, "the crates.io index entry of "+name)
		}
		r.cargoRels[name] = rels
	}
	for _, rel := range rels {
		if rel.Version == version {
			return rel, true, nil
		}
	}
	return CargoRelease{}, false, nil
}

// cargoDepTarget is a dependents target of an update: the package it is (an
// index of the item's packages, or of the set for a held candidate) and the
// crate.
type cargoDepTarget struct {
	t    cargoRunTarget
	kind string
	pkg  int    // index in it.Packages
	key  string // the update key of a held candidate, "" otherwise
	path []int  // the crates on its way, in the original Cargo.lock
}

// cargoRunOut is a dependents run made and judged.
type cargoRunOut struct {
	rec     CargoDependentsRun
	status  string
	fail    *updateFailure
	ch      *CargoLockChange
	res     *cargoRunResult
	newLock []byte
	after   *cargoLock
	check   *SourceCheck
	outcome map[string]string // by target key, for dependents targets
	problem map[string]bool
	// pathProblem says a reported version of the target's name that the file
	// had became reachable from what the run changed.
	pathProblem map[string]bool
	// unseen are judged targets the scan before the run did not report for
	// all their vulnerabilities, which are not counted as fixed.
	unseen   map[string]bool
	fixed    map[string]bool // by target key, update candidates included
	precise  bool            // the run was one of --precise steps
	upd      *LanguageUpdate
	adopted  map[string]string
	afterVer map[string][]string
}

// cargoDependents runs the update with dependents runs (at most two runs, see
// cargoDependentsFlow) and records what it adopted.
func (r *updateRun) cargoDependents(ctx context.Context, job *cargoJob, pkgs []worker.Package, targets []cargoCheckTarget, deps *cargoDeps, unnamed map[string]updateFailureDetail) *updateFailure {
	rec := &CargoDependentsUpdate{Adopted: -1}
	r.depRec = rec
	r.depHeld = deps.held
	for _, k := range cargoSortedKeys(deps.held) {
		rec.Held = append(rec.Held, deps.held[k]...)
	}
	leave := map[string]updateFailureDetail{} // candidates left out, by update key
	for k, d := range unnamed {
		leave[k] = d
	}
	holdText := func(k string) string { return cargoHoldsText(deps.held[k]) }
	leaveHeld := func(k, why string) {
		leave[k] = updateFailureDetail{ReasonCargoFixHeldByDependents, holdText(k) + "; " + why}
	}

	// The candidates nothing holds back, and the dependents targets.
	var regular []cargoRunTarget
	var dts []cargoDepTarget
	for i, k := range r.set.names {
		t := targets[i]
		if _, gone := leave[k]; gone {
			continue
		}
		if _, held := deps.held[k]; held {
			dts = append(dts, cargoDepTarget{t: cargoRunTarget{name: t.name, from: t.from, dependents: true}, kind: CargoRunHeld, pkg: r.set.byName[k][0], key: k})
			continue
		}
		regular = append(regular, cargoRunTarget{name: t.name, from: t.from, bound: r.set.target[k]})
	}
	for _, i := range deps.other {
		p := r.it.Packages[i]
		dts = append(dts, cargoDepTarget{t: cargoRunTarget{name: p.Name, from: p.Installed, dependents: true}, kind: CargoRunOtherSeries, pkg: i})
	}
	// The one last in a run longest ago (or never) first, so that a limit
	// leaves out a different crate in turn.
	sort.SliceStable(dts, func(a, b int) bool {
		ta, tb := r.it.depTurn.targetAt(dts[a].t.name, dts[a].t.from), r.it.depTurn.targetAt(dts[b].t.name, dts[b].t.from)
		if !ta.Equal(tb) {
			return ta.Before(tb)
		}
		return dts[a].pkg < dts[b].pkg
	})

	// The scan of the original Cargo.lock: each dependents target must be
	// reported for every one of its vulnerabilities.
	scan, whole, sfail := r.cargoScanWhole(ctx, job.origLock, job.lock)
	if sfail != nil {
		// The cycle ran out of time, or the scans cannot be compared: the
		// update stops as any update would, and the candidates already left
		// out keep why.
		return r.cargoHeldFailure(leave, sfail)
	}
	exclude := func(d cargoDepTarget, why string) {
		rec.Excluded = append(rec.Excluded, CargoDependentsExcluded{Name: d.t.name, From: d.t.from, Kind: d.kind, Detail: why})
		if d.key != "" {
			leaveHeld(d.key, why)
		}
	}
	var kept []cargoDepTarget
	for _, d := range dts {
		switch {
		case !whole:
			exclude(d, "the scan of the original Cargo.lock was not whole, so the crates on its way were not tried")
			continue
		case !cargoReportsAll(scan, d.t.name, d.t.from, r.it.Packages[d.pkg].CVEs):
			exclude(d, "the scan of the original Cargo.lock does not report all its vulnerabilities for it")
			continue
		}
		d.path = sortedInts(cargoPathTo(job.lock, job.lock.find(d.t.name, d.t.from, cratesIOSource)))
		meta := false
		for _, i := range d.path {
			meta = meta || strings.Contains(job.lock.crates[i].version, "+")
		}
		if meta {
			exclude(d, "a crate on its way has build metadata, which cargo update cannot be given")
			continue
		}
		kept = append(kept, d)
	}
	// The crates to name: the candidates and the ways of the dependents
	// targets, up to the limit of one step.
	names := map[string]bool{}
	for _, t := range regular {
		names[t.key()] = true
	}
	var inRun []cargoDepTarget
	for _, d := range kept {
		add := map[string]bool{}
		for _, i := range d.path {
			c := job.lock.crates[i]
			if k := c.name + "@" + c.version; !names[k] {
				add[k] = true
			}
		}
		if len(names)+len(add) > worker.MaxCargoUnlock {
			exclude(d, fmt.Sprintf("the crates on its way and the others of the update are more than the %d one cargo update names", worker.MaxCargoUnlock))
			continue
		}
		for k := range add {
			names[k] = true
		}
		inRun = append(inRun, d)
	}

	if len(inRun) == 0 {
		return r.cargoPreciseOnly(ctx, job, pkgs, targets, leave, "update")
	}

	for _, d := range inRun {
		r.depTried = append(r.depTried, d.t.key())
	}
	first := r.cargoDepRunOnce(ctx, job, regular, inRun, nil, "update")
	rec.Runs = append(rec.Runs, first.rec)
	var second *cargoRunOut
	keepRecords := func(o *cargoRunOut) {
		// The records of the last run made stay on the item.
		if o != nil && o.upd != nil {
			r.upd = o.upd
		}
		if o != nil && o.check != nil {
			r.check = o.check
		}
	}
	if first.fail != nil && (first.fail.category == CategoryDeferred || first.fail.category == CategoryNotComparable) {
		// The unit stops as any update would; the candidates left out before
		// the run keep why.
		r.depLeave = leave
		keepRecords(first)
		return r.cargoHeldFailure(leave, first.fail)
	}
	var adopt *cargoRunOut
	switch first.status {
	case CargoRunFailed:
		if len(regular) == 0 {
			break
		}
		second = r.cargoPreciseRunOut(ctx, job, pkgs, targets, deps, leave, inRun)
		rec.Runs = append(rec.Runs, second.rec)
		if second.status == CargoRunAdoptable {
			adopt = second
		}
	case CargoRunAdoptable, CargoRunProblem:
		var rest []cargoDepTarget
		for _, d := range inRun {
			k := d.t.key()
			if first.outcome[k] == CargoRunNotFixed || first.problem[k] {
				continue
			}
			rest = append(rest, d)
		}
		if first.status == CargoRunAdoptable && len(rest) == len(inRun) {
			adopt = first
			break
		}
		if len(rest) == 0 && len(regular) == 0 {
			// Nothing is left to run again.
			if first.status == CargoRunAdoptable {
				adopt = first
			}
			break
		}
		if len(rest) == 0 {
			second = r.cargoPreciseRunOut(ctx, job, pkgs, targets, deps, leave, inRun)
		} else {
			second = r.cargoDepRunOnce(ctx, job, regular, rest, inRun, "update2")
		}
		rec.Runs = append(rec.Runs, second.rec)
		switch {
		case second.status == CargoRunAdoptable && (first.status != CargoRunAdoptable || cargoFixedCovers(second.fixed, first.fixed)):
			adopt = second
		case first.status == CargoRunAdoptable:
			adopt = first
		}
	}
	if adopt == nil {
		for _, d := range inRun {
			if d.key != "" {
				leaveHeld(d.key, cargoDepWhy(first, second, d.t.key()))
			}
		}
		r.depLeave = leave
		last := first
		if second != nil {
			last = second
		}
		keepRecords(last)
		f := manualFailure(ReasonTargetNotUpdated, "moving the crates on the way of the crates of the update fixed none of them")
		switch {
		case second != nil && second.fail != nil:
			f = second.fail
		case second != nil && second.status == CargoRunProblem:
			f = manualFailure(ReasonTargetNotUpdated, "the second run with the crates on the way of the crates of the update has a problem, and the first could not be adopted")
		case first.fail != nil:
			f = first.fail
		case first.status == CargoRunProblem:
			f = manualFailure(ReasonTargetNotUpdated, "the run with the crates on the way of the crates of the update has a problem")
		}
		return r.cargoHeldFailure(leave, f)
	}
	for i := range rec.Runs {
		if (adopt == first && i == 0) || (adopt == second && i == 1) {
			rec.Adopted = i
		}
	}
	// What the adopted run did not fix is left out.
	for _, d := range inRun {
		k := d.t.key()
		if adopt.fixed[k] || d.key == "" {
			continue
		}
		leaveHeld(d.key, cargoDepWhy(first, second, k))
	}
	return r.cargoAdopt(adopt, job, regular, inRun, leave)
}

// cargoDepWhy says what became of a dependents target in the runs.
func cargoDepWhy(first, second *cargoRunOut, k string) string {
	for _, o := range []*cargoRunOut{second, first} {
		if o == nil || o.precise || o.judgedOnly(k) {
			continue
		}
		if out, ok := o.outcome[k]; ok {
			if o.problem[k] && out != CargoRunMovedVulnerable && out != CargoRunUnbacked {
				return "moving the crates on its way made a reported version of its name reachable from what changed"
			}
			switch out {
			case CargoRunNotFixed:
				return "moving the crates on its way left it in Cargo.lock"
			case CargoRunMovedVulnerable:
				return "moving the crates on its way took it to a version reported for its vulnerabilities"
			case CargoRunUnbacked:
				return "moving the crates on its way left nothing of its series, which the declarations do not back"
			}
		}
		if o.fail != nil {
			return "the run with the crates on its way failed: " + o.fail.detail
		}
	}
	return "the run with the crates on its way did not fix it"
}

// judgedOnly says whether the crate was only judged in the run, its way not
// named.
func (o *cargoRunOut) judgedOnly(k string) bool {
	for _, t := range o.rec.Targets {
		if t.Name+"@"+t.From == k {
			return t.Judged
		}
	}
	return false
}

// cargoFixedCovers says whether the targets fixed by one run include all
// those fixed by another.
func cargoFixedCovers(a, b map[string]bool) bool {
	for k := range b {
		if !a[k] {
			return false
		}
	}
	return true
}

// cargoHeldFailure is the failure of an update whose dependents runs were not
// adopted: the held candidates keep why they were left out.
func (r *updateRun) cargoHeldFailure(leave map[string]updateFailureDetail, f *updateFailure) *updateFailure {
	// The failure is the unit's; the candidates left out get their own
	// reason back after it is recorded (see keepLeftOutReasons), so that the
	// others keep the reason of the failure.
	if len(leave) > 0 {
		if r.leftOut == nil {
			r.leftOut = map[string]updateFailureDetail{}
		}
		for k, d := range leave {
			r.leftOut[k] = d
		}
	}
	return f
}

// cargoPreciseOnly runs the update of the candidates left with --precise
// steps, the others left out.
func (r *updateRun) cargoPreciseOnly(ctx context.Context, job *cargoJob, pkgs []worker.Package, targets []cargoCheckTarget, leave map[string]updateFailureDetail, role string) *updateFailure {
	if len(r.full.names) == 0 {
		return manualFailure(ReasonTargetNotUpdated, "no crate of the unit could be put in a run")
	}
	if len(leave) == 0 {
		return r.cargoPrecise(ctx, job, pkgs, targets, role)
	}
	r.depLeave = leave
	r.leftOut = leave
	r.set = r.full.without(leave)
	if len(r.set.names) == 0 {
		return r.cargoHeldFailure(leave, manualFailure(ReasonTargetNotUpdated, "no crate of the update is left to update"))
	}
	var ps []worker.Package
	var ts []cargoCheckTarget
	for i, k := range r.full.names {
		if _, gone := leave[k]; !gone {
			ps, ts = append(ps, pkgs[i]), append(ts, targets[i])
		}
	}
	return r.cargoPrecise(ctx, job, ps, ts, role)
}

// cargoPreciseRunOut makes the --precise run of the candidates nothing holds
// back as the second run. Its Cargo.lock is then judged like that of a
// dependents run for the dependents targets of the first run (judged), which
// it may have fixed too or have done harm to.
func (r *updateRun) cargoPreciseRunOut(ctx context.Context, job *cargoJob, pkgs []worker.Package, targets []cargoCheckTarget, deps *cargoDeps, leave map[string]updateFailureDetail, judged []cargoDepTarget) *cargoRunOut {
	saved := r.set
	drop := map[string]updateFailureDetail{}
	for k, d := range leave {
		drop[k] = d
	}
	for k := range deps.held {
		if _, ok := drop[k]; !ok {
			drop[k] = updateFailureDetail{ReasonCargoFixHeldByDependents, ""}
		}
	}
	r.set = r.full.without(drop)
	var ps []worker.Package
	var ts []cargoCheckTarget
	var regular []cargoRunTarget
	for i, k := range r.full.names {
		if _, gone := drop[k]; !gone {
			ps, ts = append(ps, pkgs[i]), append(ts, targets[i])
			regular = append(regular, cargoRunTarget{name: targets[i].name, from: targets[i].from, bound: r.full.target[k]})
		}
	}
	out := &cargoRunOut{precise: true, outcome: map[string]string{}, problem: map[string]bool{}, pathProblem: map[string]bool{}, unseen: map[string]bool{}, fixed: map[string]bool{}, rec: CargoDependentsRun{Outcome: CargoRunFailed, Precise: true}}
	for _, t := range ts {
		out.rec.Targets = append(out.rec.Targets, CargoDependentsRunTarget{Name: t.name, From: t.from, Kind: CargoRunCandidate})
	}
	r.upd, r.check = &LanguageUpdate{}, nil
	r.depSkipScan = true
	fail := r.cargoPrecise(ctx, job, ps, ts, "update2")
	r.depSkipScan = false
	out.upd, out.check = r.upd, r.check
	defer func() { r.set = saved }()
	if fail != nil {
		out.fail, out.status = fail, CargoRunFailed
		out.rec.Reason, out.rec.Detail = fail.reason, clip(fail.detail, 300)
		return out
	}
	out.adopted, out.afterVer = r.adopted, r.afterVersions
	out.newLock = r.cargoArtifacts[0].Content
	out.ch = r.upd.Cargo
	// The judgement of the dependents targets of the first run in this file.
	in := &cargoRunInput{}
	for _, t := range regular {
		in.targets = append(in.targets, t)
		in.unlock = append(in.unlock, t.key())
	}
	kindOf := map[string]string{}
	for _, d := range judged {
		t := d.t
		t.judged = true
		in.targets = append(in.targets, t)
		kindOf[d.t.key()] = d.kind
	}
	// The one pair of scans of this run, which judges every crate.
	jf := r.cargoJudge(ctx, job, out, in, kindOf, judged, regular, out.newLock)
	if jf != nil {
		r.cargoRunTargetsRec(out, in, kindOf)
		out.fail, out.status = jf, CargoRunFailed
		out.rec.Outcome, out.rec.Reason, out.rec.Detail = CargoRunFailed, jf.reason, clip(jf.detail, 300)
		return out
	}
	out.rec.Outcome = out.status
	return out
}

// cargoDepRunOnce makes one dependents run: one cargo update naming the
// update candidates and the crates on the way of the dependents targets in
// run, checked and scanned before and after. judged are dependents targets
// left out of the run (their ways not named) that are judged in it as well.
func (r *updateRun) cargoDepRunOnce(ctx context.Context, job *cargoJob, regular []cargoRunTarget, run []cargoDepTarget, judged []cargoDepTarget, role string) *cargoRunOut {
	out := &cargoRunOut{outcome: map[string]string{}, problem: map[string]bool{}, pathProblem: map[string]bool{}, unseen: map[string]bool{}, fixed: map[string]bool{}}
	in := &cargoRunInput{}
	named := map[string]bool{}
	name := func(k string) {
		if !named[k] {
			named[k] = true
			in.unlock = append(in.unlock, k)
		}
	}
	for _, t := range regular {
		in.targets = append(in.targets, t)
		name(t.key())
		out.rec.Targets = append(out.rec.Targets, CargoDependentsRunTarget{Name: t.name, From: t.from, Kind: CargoRunCandidate})
	}
	inRun := map[string]bool{}
	for _, d := range run {
		inRun[d.t.key()] = true
		in.targets = append(in.targets, d.t)
		for _, i := range d.path {
			c := job.lock.crates[i]
			name(c.name + "@" + c.version)
		}
	}
	for _, d := range judged {
		if !inRun[d.t.key()] {
			t := d.t
			t.judged = true
			in.targets = append(in.targets, t)
		}
	}
	sort.Strings(in.unlock)
	out.rec.Unlock = append([]string(nil), in.unlock...)
	kindOf := map[string]string{}
	for _, d := range append(append([]cargoDepTarget(nil), run...), judged...) {
		kindOf[d.t.key()] = d.kind
	}
	finish := func(f *updateFailure) *cargoRunOut {
		out.fail, out.status = f, CargoRunFailed
		out.rec.Outcome, out.rec.Reason, out.rec.Detail = CargoRunFailed, f.reason, clip(f.detail, 300)
		r.cargoRunTargetsRec(out, in, kindOf)
		return out
	}

	pkgs := make([]worker.Package, len(in.unlock))
	for i, k := range in.unlock {
		n, v, _ := strings.Cut(k, "@")
		pkgs[i] = worker.Package{Name: n, From: v}
	}
	steps := []worker.Step{{ID: stepUpdate, Op: worker.OpCargoUnlock, Packages: pkgs}}
	upd := &LanguageUpdate{}
	saved := r.upd
	r.upd = upd
	res, fail := r.exec(ctx, worker.ManagerCargo, job.inputs, steps, role)
	r.upd = saved
	out.upd = upd
	if fail != nil {
		return finish(fail)
	}
	r.it.PostUpdateCheckExecuted = true
	if f := cargoKeptInputs(job.files, "step "+stepUpdate, func(p string) ([]byte, bool) { return res.stepFile(stepUpdate, p) }); f != nil {
		return finish(f)
	}
	if f := cargoKeptInputs(job.files, "the final tree", res.finalFile); f != nil {
		return finish(f)
	}
	newLock, _ := res.finalFile("Cargo.lock")
	if bytes.Equal(newLock, job.origLock) {
		// Every dependents target stayed where it was.
		for _, t := range in.targets {
			if t.dependents {
				out.outcome[t.key()] = CargoRunNotFixed
			}
		}
		if len(regular) > 0 {
			f := manualFailure(ReasonTargetNotUpdated, "the update left Cargo.lock unchanged")
			f.lockUnchanged = true
			return finish(f)
		}
		out.status, out.rec.Outcome = CargoRunNothing, CargoRunNothing
		for _, t := range in.targets {
			if t.dependents {
				out.outcome[t.key()] = CargoRunNotFixed
			}
		}
		r.cargoRunTargetsRec(out, in, kindOf)
		return out
	}
	if f := r.cargoJudge(ctx, job, out, in, kindOf, append(append([]cargoDepTarget(nil), run...), judged...), regular, newLock); f != nil {
		return finish(f)
	}
	out.rec.Outcome = out.status
	return out
}

// cargoJudge checks a Cargo.lock a run returned as one of a dependents run,
// scans it before and after, and judges each crate (see cargoRunVerdict):
// what each dependents target became, which have a problem, which are fixed,
// and the run's status.
func (r *updateRun) cargoJudge(ctx context.Context, job *cargoJob, out *cargoRunOut, in *cargoRunInput, kindOf map[string]string, dts []cargoDepTarget, regular []cargoRunTarget, newLock []byte) *updateFailure {
	chk := &cargoChecker{index: r.u.cfg.Cargo, bytes: &r.cargoIndex, known: r.cargoRels, spend: func() *updateFailure {
		if err := r.spendCargoLookup(); err != nil {
			return lookupFailure(ctx, err, "the crates.io index")
		}
		return nil
	}}
	ch, rr, f := chk.checkRun(ctx, cargoCheckInput{before: job.origLock, after: newLock, members: job.ws.members, record: *r.it.Cargo, run: in})
	if f != nil {
		return f
	}
	if !out.precise {
		out.ch = ch
	}
	out.res, out.newLock, out.after = rr, newLock, rr.after
	r.depRun = &cargoRunState{in: in, res: rr, out: out, cves: r.cargoRunCVEs(dts, regular)}
	savedLocks, savedCheck := r.cargoLocks, r.check
	r.cargoLocks = [2]*cargoLock{job.lock, rr.after}
	f = r.sourceCheck(ctx, map[string][]byte{"Cargo.lock": job.origLock}, map[string][]byte{"Cargo.lock": newLock})
	out.check = r.check
	r.cargoLocks, r.check = savedLocks, savedCheck
	r.depRun = nil
	if f != nil {
		return f
	}
	r.cargoRunTargetsRec(out, in, kindOf)
	for _, t := range regular {
		out.fixed[t.key()] = true
	}
	for _, d := range dts {
		k := d.t.key()
		if o := out.outcome[k]; (o == CargoRunUpdated || o == CargoRunRemoved) && !out.problem[k] && !out.unseen[k] {
			out.fixed[k] = true
		}
	}
	switch {
	case len(out.problem) > 0:
		out.status = CargoRunProblem
	case len(out.fixed) == 0:
		out.status = CargoRunNothing
	default:
		out.status = CargoRunAdoptable
	}
	return nil
}

// cargoRunTargetsRec writes the crates of a run, with what became of them,
// into its record.
func (r *updateRun) cargoRunTargetsRec(out *cargoRunOut, in *cargoRunInput, kindOf map[string]string) {
	out.rec.Targets = out.rec.Targets[:0]
	for _, t := range in.targets {
		k := t.key()
		kind := kindOf[k]
		if !t.dependents {
			kind = CargoRunCandidate
		}
		e := CargoDependentsRunTarget{Name: t.name, From: t.from, Kind: kind, Judged: t.judged, Outcome: out.outcome[k], PathProblem: out.pathProblem[k], UnseenBefore: out.unseen[k]}
		if out.res != nil {
			e.Successor = out.res.successor[k]
		}
		out.rec.Targets = append(out.rec.Targets, e)
	}
}

// cargoRunCVEs are the vulnerabilities of each crate of a run, by target key.
func (r *updateRun) cargoRunCVEs(dts []cargoDepTarget, regular []cargoRunTarget) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(k string, p LanguagePackage) {
		if out[k] == nil {
			out[k] = map[string]bool{}
		}
		for _, c := range p.CVEs {
			out[k][c.VulnID] = true
		}
	}
	for _, t := range regular {
		for _, i := range r.full.byName[t.key()] {
			add(t.key(), r.it.Packages[i])
		}
	}
	for _, d := range dts {
		add(d.t.key(), r.it.Packages[d.pkg])
	}
	return out
}

// cargoRunState is the dependents run being judged by the source check.
type cargoRunState struct {
	in   *cargoRunInput
	res  *cargoRunResult
	out  *cargoRunOut
	cves map[string]map[string]bool
}

// cargoRunVerdict judges the scans of a dependents run crate by crate:
//
//   - before, each crate of the run is listed and reported for each of its
//     vulnerabilities;
//   - a vulnerability of a crate of the run reported for a version of its
//     name the file did not have, or for a version it had that became
//     reachable from what the run changed, is put down to a crate of the run:
//     the crate that version is the successor (or the original) of, when that
//     crate has the vulnerability, otherwise every crate of that name with it.
//     Put down to an update candidate, it fails the run; to a dependents
//     target, it is a problem of that target;
//   - each dependents target then gets its outcome.
//
// It returns the findings of new versions put down to a dependents target,
// which are not new findings of the run, and the failure, if any. It is called
// before the lists of the source check are made, so that every finding counts
// whatever the lists keep.
func (r *updateRun) cargoRunVerdict(was, now map[cargoFindingKey]scanner.Finding, pkgsBefore map[string]map[string]bool) (map[cargoFindingKey]bool, *updateFailure) {
	st := r.depRun
	res := st.res
	byName := map[string][]cargoRunTarget{}
	unseen := map[string]bool{} // judged targets the scan before does not report as planned
	for _, t := range st.in.targets {
		byName[t.name] = append(byName[t.name], t)
		if t.judged {
			// A crate only judged is not a reason for the run to fail, but
			// what the scan before does not show cannot be shown fixed.
			if !pkgsBefore[t.name][t.from] {
				unseen[t.key()] = true
			}
			for c := range st.cves[t.key()] {
				if _, ok := was[cargoFindingKey{t.name, t.from, c}]; !ok {
					unseen[t.key()] = true
				}
			}
			continue
		}
		if !pkgsBefore[t.name][t.from] {
			return nil, manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not list %s at %s", t.name, t.from)
		}
		for c := range st.cves[t.key()] {
			if _, ok := was[cargoFindingKey{t.name, t.from, c}]; !ok {
				return nil, manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not report %s for %s %s", c, t.name, t.from)
			}
		}
	}
	reach := cargoReachFrom(res.after, res.changed)
	newly := map[cargoFindingKey]bool{} // findings of new versions put down to a dependents target
	movedTo := map[string]bool{}        // dependents targets moved to a reported version
	pathHit := map[string]bool{}        // dependents targets whose name became reachable at a reported version
	// failed is the first finding put down to an update candidate, which
	// fails the run; the others are still judged, so that what is put down to
	// a dependents target is recorded and not counted as new.
	var failed *updateFailure
	// blame puts a finding down to the crates of the run it belongs to and
	// says whether there was one.
	blame := func(name, version, vuln string, isNew bool) (bool, *updateFailure) {
		var to []cargoRunTarget
		for _, t := range byName[name] {
			if !st.cves[t.key()][vuln] {
				continue
			}
			own := (isNew && res.successor[t.key()] == version) || (!isNew && t.from == version)
			if own {
				to = []cargoRunTarget{t}
				break
			}
			to = append(to, t)
		}
		for _, t := range to {
			if !t.dependents {
				if failed == nil {
					failed = manualFailure(ReasonSourceTargetStillDetected, "the scan of the updated files reports %s for %s %s, which the update of %s %s reaches", vuln, name, version, t.name, t.from)
				}
				return false, nil
			}
			if isNew {
				movedTo[t.key()] = true
			} else {
				pathHit[t.key()] = true
			}
		}
		return len(to) > 0, nil
	}
	keys := make([]cargoFindingKey, 0, len(now))
	for k := range now {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		if a.version != b.version {
			return a.version < b.version
		}
		return a.vuln < b.vuln
	})
	for _, k := range keys {
		if len(byName[k.pkg]) == 0 {
			continue
		}
		ai := res.after.find(k.pkg, k.version, cratesIOSource)
		if ai < 0 {
			continue
		}
		switch {
		case !pkgsBefore[k.pkg][k.version]:
			put, f := blame(k.pkg, k.version, k.vuln, true)
			if f != nil {
				return nil, f
			}
			if put {
				newly[k] = true
			}
		case reach[ai]:
			put, f := blame(k.pkg, k.version, k.vuln, false)
			if f != nil {
				return nil, f
			}
			if put {
				// A finding of the version that the scan before did not have
				// is the target's problem, not a new finding of the run.
				newly[k] = true
			}
		}
	}
	for _, t := range st.in.targets {
		if !t.dependents {
			continue
		}
		k := t.key()
		_, hasSucc := res.successor[k]
		var o string
		switch {
		case movedTo[k]:
			o = CargoRunMovedVulnerable
		case res.remains[k]:
			o = CargoRunNotFixed
		case hasSucc:
			o = CargoRunUpdated
		case res.cut[k]:
			o = CargoRunRemoved
		default:
			o = CargoRunUnbacked
		}
		st.out.outcome[k] = o
		if o == CargoRunMovedVulnerable || o == CargoRunUnbacked || pathHit[k] {
			st.out.problem[k] = true
		}
		if pathHit[k] {
			st.out.pathProblem[k] = true
		}
		if unseen[k] {
			st.out.unseen[k] = true
		}
	}
	return newly, failed
}

// cargoScanWhole scans the original Cargo.lock under the cycle's conditions;
// whole is false when the scan does not list every crate or failed for a
// reason of its own. A cycle out of time, and scan conditions unknown or
// changed, are the failure every update stops on.
func (r *updateRun) cargoScanWhole(ctx context.Context, data []byte, lock *cargoLock) (scanner.FSScan, bool, *updateFailure) {
	res, err := r.u.cfg.Scanner.ScanFS(ctx, map[string][]byte{"Cargo.lock": data}, r.u.cfg.Prepared)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return res, false, &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: ctx.Err().Error()}
	case errors.Is(err, scanner.ErrConditionsUnknown):
		return res, false, &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsUnknown, detail: "the scan conditions of the cycle are not known"}
	case errors.Is(err, scanner.ErrConditionsDiffer):
		return res, false, &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsDiffer, detail: clip(err.Error(), 300)}
	default:
		return res, false, nil
	}
	if res.Report.PackagesTruncated || cargoScanGap(lock, res.Report, typeCargo) != "" {
		return res, false, nil
	}
	return res, true, nil
}

// cargoReportsAll says whether the scan reports every vulnerability for the
// crate at its version.
func cargoReportsAll(scan scanner.FSScan, name, version string, cves []CVERef) bool {
	found := cargoFindings(scan.Report, typeCargo)
	for _, c := range cves {
		if _, ok := found[cargoFindingKey{name, version, c.VulnID}]; !ok {
			return false
		}
	}
	return len(cves) > 0
}

// cargoAdopt records the run adopted: Cargo.lock, the change, the scans, the
// version each candidate went to and what became of each dependents target.
func (r *updateRun) cargoAdopt(o *cargoRunOut, job *cargoJob, regular []cargoRunTarget, inRun []cargoDepTarget, leave map[string]updateFailureDetail) *updateFailure {
	r.depLeave = leave
	if o.precise {
		// The candidates nothing holds back were updated with --precise; a
		// dependents target that this fixed as well joins them.
		r.upd, r.check = o.upd, o.check
		r.leftOut = leave
		for k := range r.depAllHeld() {
			if _, ok := leave[k]; !ok {
				r.leftOut[k] = updateFailureDetail{ReasonCargoFixHeldByDependents, "the run with the crates on its way was not adopted"}
			}
		}
		r.adopted, r.afterVersions = o.adopted, o.afterVer
		r.cargoLocks = [2]*cargoLock{job.lock, o.after}
		r.depAdopted = map[int]cargoDepAdopt{}
		for _, d := range inRun {
			k := d.t.key()
			if !o.fixed[k] {
				continue
			}
			a := cargoDepAdopt{version: o.res.successor[k], removed: o.outcome[k] == CargoRunRemoved, through: cargoThrough(job.lock, o.after, d)}
			if d.key != "" {
				delete(r.leftOut, d.key)
				r.adopted[d.key], r.afterVersions[d.key] = a.version, nil
				if a.version != "" {
					r.afterVersions[d.key] = []string{a.version}
				}
			}
			r.depAdopted[d.pkg] = a
		}
		r.set = r.full.without(r.leftOut)
		r.cargoArtifacts = []ArtifactFile{{Path: job.lockPath, SHA256: sha256Hex(o.newLock), Size: int64(len(o.newLock)), Mode: cargoMode(job.mode), Content: o.newLock}}
		r.upd.CargoDependents = r.depRec
		return nil
	}
	o.upd.Cargo = o.ch
	o.upd.CargoDependents = r.depRec
	o.upd.Notes = append(r.upd.Notes, o.upd.Notes...)
	r.upd, r.check = o.upd, o.check
	r.cargoLocks = [2]*cargoLock{job.lock, o.after}
	r.leftOut = leave
	r.set = r.full.without(leave)
	r.adopted, r.afterVersions = map[string]string{}, map[string][]string{}
	for _, t := range regular {
		v := o.res.successor[t.key()]
		r.adopted[t.key()], r.afterVersions[t.key()] = v, []string{v}
	}
	r.depAdopted = map[int]cargoDepAdopt{}
	for _, d := range inRun {
		k := d.t.key()
		if !o.fixed[k] {
			continue
		}
		a := cargoDepAdopt{version: o.res.successor[k], removed: o.outcome[k] == CargoRunRemoved, through: cargoThrough(job.lock, o.after, d)}
		if d.key != "" {
			// A held candidate is one of the set.
			r.adopted[d.key], r.afterVersions[d.key] = a.version, nil
			if a.version != "" {
				r.afterVersions[d.key] = []string{a.version}
			}
		}
		r.depAdopted[d.pkg] = a
	}
	r.cargoArtifacts = []ArtifactFile{{Path: job.lockPath, SHA256: sha256Hex(o.newLock), Size: int64(len(o.newLock)), Mode: cargoMode(job.mode), Content: o.newLock}}
	return nil
}

// depAllHeld are the update keys of the held candidates of the update.
func (r *updateRun) depAllHeld() map[string]bool {
	out := map[string]bool{}
	if r.depRec == nil {
		return out
	}
	for _, h := range r.depRec.Held {
		for _, k := range r.full.names {
			if k == h.Name+"@"+h.From {
				out[k] = true
			}
		}
	}
	return out
}

func cargoMode(m string) string {
	if m == "" {
		return "100644"
	}
	return m
}

// cargoThrough are the crates the workspace depends on directly that are on
// the way to a dependents target and that the run moved, as name@version of
// the original Cargo.lock; the target itself is not one of them.
func cargoThrough(before, after *cargoLock, d cargoDepTarget) []string {
	direct := map[int]bool{}
	for _, c := range before.crates {
		if c.registry() {
			continue
		}
		for _, dd := range c.deps {
			if before.crates[dd].registry() {
				direct[dd] = true
			}
		}
	}
	var out []string
	for _, i := range d.path {
		c := before.crates[i]
		if !direct[i] || (c.name == d.t.name && c.version == d.t.from) {
			continue
		}
		if after.find(c.name, c.version, cratesIOSource) >= 0 {
			continue
		}
		out = append(out, c.name+"@"+c.version)
	}
	sort.Strings(out)
	return out
}

func sortedInts(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for i := range m {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

func cargoSortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
