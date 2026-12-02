package remediation

import (
	"fmt"
	"sort"
	"strings"
)

// A dependents run is an update of a Cargo workspace whose one step names
// crates to cargo update without --precise: the crates on the way from the
// workspace to the crates it is for, and the update candidates themselves.
// Cargo chooses the versions, within what the Cargo.toml files and the
// crates' own declarations allow; nothing is written to Cargo.toml. The
// check of its result does not know in advance where a crate goes. It finds,
// for each crate the run is for, the version that took its place in its
// series (its successor), or that none did.

// cargoRunTarget is a crate a dependents run is for, by its version in the
// original Cargo.lock. bound is, for an update candidate, the lowest version
// that fixes it, which its successor must reach; it is "" for a crate whose
// fix is to be reached through the crates that depend on it (a dependents
// target), which may also be left without a successor.
type cargoRunTarget struct {
	name, from string
	bound      string
	dependents bool
	// judged marks a dependents target whose way the run did not name; it is
	// judged in the run only, and what it reached does not widen the scope.
	judged bool
}

func (t cargoRunTarget) key() string { return t.name + "@" + t.from }

// cargoRunInput is what a dependents run asked for: the crates it is for and
// the crates of the original Cargo.lock it named, as name@version.
type cargoRunInput struct {
	targets []cargoRunTarget
	unlock  []string
}

// cargoRunResult is what the check of a dependents run found about its
// crates, for the judgement made with the scans.
type cargoRunResult struct {
	after *cargoLock
	// successor is the version that took the place of each crate in its
	// series, by cargoRunTarget.key; a crate without one is absent.
	successor map[string]string
	// remains says the crate is still in the file at its version.
	remains map[string]bool
	// cut says, for a dependents target left without a successor, that the
	// declarations of the crates that depended on it back its going (see
	// cutBacked).
	cut map[string]bool
	// changed are the crates of the file after the run (by index) where what
	// it changed starts (see runChanged).
	changed map[int]bool
}

// runSteps are the checks of a dependents run before the index is read; the
// rest follow in run.
func (r *cargoCheckRun) runSteps() []func() *updateFailure {
	return []func() *updateFailure{
		r.checkRunInput,
		r.checkLockVersion,
		r.checkMembers,
		r.checkKept,
		r.checkRunTargets,
		r.computeRunScope,
		r.checkMoves,
		r.checkEdges,
		r.checkMovedMemberDeps,
		r.checkSeries,
		r.checkReachable,
	}
}

// checkRunInput refuses what the caller should not have asked: no crate, a
// crate given twice, or a crate or a name to cargo that the original file
// does not have from crates.io.
func (r *cargoCheckRun) checkRunInput() *updateFailure {
	in := r.in.run
	if len(in.targets) == 0 || len(in.unlock) == 0 {
		return failedFailure(ReasonUpdateInputInvalid, "the dependents run names no crate")
	}
	seen := map[string]bool{}
	for _, t := range in.targets {
		k := cargoNorm(t.name) + "@" + t.from
		if seen[k] {
			return failedFailure(ReasonUpdateInputInvalid, "the crate %s %s is given twice", t.name, t.from)
		}
		seen[k] = true
		if r.before.find(t.name, t.from, cratesIOSource) < 0 {
			return failedFailure(ReasonUpdateInputInvalid, "the Cargo.lock has no %s %s from crates.io", t.name, t.from)
		}
		if t.dependents == (t.bound != "") {
			return failedFailure(ReasonUpdateInputInvalid, "the crate %s %s is both or neither an update candidate and a dependents target", t.name, t.from)
		}
		if t.bound != "" {
			if _, ok := parseCargoVersion(t.bound); !ok {
				return failedFailure(ReasonUpdateInputInvalid, "the bound %q of %s is not a version", t.bound, t.name)
			}
		}
	}
	for _, u := range in.unlock {
		name, version, ok := strings.Cut(u, "@")
		if !ok || r.before.find(name, version, cratesIOSource) < 0 {
			return failedFailure(ReasonUpdateInputInvalid, "the Cargo.lock has no %s from crates.io, which the run names", u)
		}
	}
	return nil
}

// successorOf is the crate of crates.io in the file after the run that is in
// the series of the crate name at version from and is not that version, -1
// for none (a file holds one version of a series).
func (r *cargoCheckRun) successorOf(name, from string) int {
	fv, _ := parseCargoVersion(from)
	for _, i := range r.after.byName[name] {
		c := r.after.crates[i]
		if !c.registry() || c.version == from {
			continue
		}
		if v, ok := parseCargoVersion(c.version); ok && cargoCompatible(v, fv) {
			return i
		}
	}
	return -1
}

// checkRunTargets finds the successor of each crate the run is for. An update
// candidate must have gone and have one at or above its bound. Of the names
// of the update candidates, a version the file did not have must be the
// successor of a crate the run is for, unless a dependents target has the
// name too: a dependents target may move the crates that used it to a version
// of another series.
func (r *cargoCheckRun) checkRunTargets() *updateFailure {
	res := &cargoRunResult{after: r.after, successor: map[string]string{}, remains: map[string]bool{}, cut: map[string]bool{}}
	r.runRes = res
	successors := map[string]bool{}
	regularName, dependentsName := map[string]bool{}, map[string]bool{}
	for _, t := range r.in.run.targets {
		k := t.key()
		res.remains[k] = r.after.find(t.name, t.from, cratesIOSource) >= 0
		if i := r.successorOf(t.name, t.from); i >= 0 {
			res.successor[k] = r.after.crates[i].version
			successors[t.name+"@"+r.after.crates[i].version] = true
		}
		if t.dependents {
			dependentsName[t.name] = true
			continue
		}
		regularName[t.name] = true
		to, ok := res.successor[k]
		if res.remains[k] || !ok {
			return pkgFailure(k, ReasonTargetNotUpdated, "the Cargo.lock the update returned does not take %s %s to another version of its series", t.name, t.from)
		}
		tv, _ := parseCargoVersion(to)
		bv, _ := parseCargoVersion(t.bound)
		if tv.compare(bv) < 0 {
			return pkgFailure(k, ReasonTargetNotUpdated, "the Cargo.lock the update returned has %s at %s, below %s", t.name, to, t.bound)
		}
	}
	for n := range regularName {
		if dependentsName[n] {
			continue
		}
		var others []string
		for _, i := range r.after.byName[n] {
			c := r.after.crates[i]
			if !c.registry() || successors[c.name+"@"+c.version] || r.before.find(c.name, c.version, cratesIOSource) >= 0 {
				continue
			}
			others = append(others, c.version)
		}
		if len(others) > 0 {
			sort.Strings(others)
			return manualFailure(ReasonMultipleVersions, "the Cargo.lock the update returned has %s at %s, which is not where a crate of the update went", n, strings.Join(others, ", "))
		}
	}
	return nil
}

// computeRunScope finds the crates a dependents run may change: what the
// crates it named and the crates it is for reached before, and what the
// crates of those names that are new in the file reach after.
func (r *cargoCheckRun) computeRunScope() *updateFailure {
	r.scope = map[string]bool{}
	names := map[string]bool{}
	from := func(l *cargoLock, i int) {
		for j := range reachRegistry(l, i) {
			r.scope[cargoKey(l.crates[j])] = true
		}
	}
	for _, u := range r.in.run.unlock {
		name, version, _ := strings.Cut(u, "@")
		names[name] = true
		from(r.before, r.before.find(name, version, cratesIOSource))
	}
	for _, t := range r.in.run.targets {
		if t.judged {
			continue
		}
		names[t.name] = true
		from(r.before, r.before.find(t.name, t.from, cratesIOSource))
	}
	for i, c := range r.after.crates {
		if _, kept := r.idxB[cargoKey(c)]; !kept && c.registry() && names[c.name] {
			from(r.after, i)
		}
	}
	return nil
}

// checkMovedMemberDeps judges every crate a package of the workspace
// depended on that the run put another version in place of against the
// declarations of the packages that depended on it, as the plan judges an
// update candidate (see memberDeclsAllow): each declaration that resolved to
// it must allow the new version. checkEdges has made the new version one of
// the same series.
func (r *cargoCheckRun) checkMovedMemberDeps() *updateFailure {
	moved := map[string][2]string{} // name@from -> name, to
	var keys []string
	for _, m := range r.before.crates {
		if m.registry() {
			continue
		}
		ai, ok := r.idxA[cargoKey(m)]
		if !ok {
			continue
		}
		now := map[string]bool{}
		for _, d := range r.after.crates[ai].deps {
			now[cargoKey(r.after.crates[d])] = true
		}
		for _, d := range m.deps {
			c := r.before.crates[d]
			if !c.registry() || now[cargoKey(c)] {
				continue
			}
			k := c.name + "@" + c.version
			if _, done := moved[k]; done {
				continue
			}
			for _, ad := range r.after.crates[ai].deps {
				n := r.after.crates[ad]
				if n.registry() && cargoSlot(n) == cargoSlot(c) {
					moved[k] = [2]string{c.name, n.version}
					keys = append(keys, k)
					break
				}
			}
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, from, _ := strings.Cut(k, "@")
		if f := r.memberDeclsAllow(moved[k][0], from, moved[k][1]); f != nil {
			return f
		}
	}
	return nil
}

// runChanged finds where what the run changed starts in the file after it:
// the crates of crates.io it added, and those whose dependencies differ from
// before, a dependency on a crate the run is for read as one on its
// successor. A package of the workspace stands for none: its dependencies only
// move within their series, so what it reaches anew it reaches through the
// crates it now depends on that it did not before, which stand in its place.
func (r *cargoCheckRun) runChanged() map[int]bool {
	moved := map[string]string{} // key of a crate the run is for -> key of its successor
	for _, t := range r.in.run.targets {
		if v, ok := r.runRes.successor[t.key()]; ok {
			bi := r.before.find(t.name, t.from, cratesIOSource)
			ai := r.after.find(t.name, v, cratesIOSource)
			moved[cargoKey(r.before.crates[bi])] = cargoKey(r.after.crates[ai])
		}
	}
	out := map[int]bool{}
	for ai, c := range r.after.crates {
		bi, kept := r.idxB[cargoKey(c)]
		if !kept {
			out[ai] = true
			continue
		}
		was := map[string]bool{}
		for _, d := range r.before.crates[bi].deps {
			k := cargoKey(r.before.crates[d])
			if m, ok := moved[k]; ok {
				k = m
			}
			was[k] = true
		}
		now := map[string]bool{}
		for _, d := range r.after.crates[ai].deps {
			now[cargoKey(r.after.crates[d])] = true
		}
		if sameKeySet(was, now) {
			continue
		}
		if c.registry() {
			out[ai] = true
			continue
		}
		for _, d := range r.after.crates[ai].deps {
			if !was[cargoKey(r.after.crates[d])] {
				out[d] = true
			}
		}
	}
	return out
}

// cutBacked says whether the going of a dependents target left without a
// successor is backed by declarations: every crate that depended on it
// before either has a version of its series in the file after whose
// declarations do not ask for the target's series (see seriesDeclared), or is
// itself a crate on the way to the target whose going is backed the same way.
// A package of the workspace never is: its Cargo.toml is as it was, and its
// dependencies only move within their series.
func (r *cargoCheckRun) cutBacked(t cargoRunTarget) (bool, *updateFailure) {
	ti := r.before.find(t.name, t.from, cratesIOSource)
	path := cargoPathTo(r.before, ti)
	parents := cargoParents(r.before)
	memo := map[int]int{} // 1 backed, 2 not, 3 being worked out
	var backed func(c int) (bool, *updateFailure)
	backed = func(c int) (bool, *updateFailure) {
		switch memo[c] {
		case 1:
			return true, nil
		case 2, 3:
			return false, nil
		}
		memo[c] = 3
		cc := r.before.crates[c]
		cv, _ := parseCargoVersion(cc.version)
		for _, p := range parents[c] {
			pc := r.before.crates[p]
			if !pc.registry() {
				memo[c] = 2
				return false, nil
			}
			if si := r.successorOrSelf(pc); si >= 0 {
				ok, f := r.seriesNotDeclared(si, cc.name, cv)
				if f != nil {
					return false, f
				}
				if ok {
					continue
				}
			}
			if !path[p] {
				memo[c] = 2
				return false, nil
			}
			ok, f := backed(p)
			if f != nil {
				return false, f
			}
			if !ok {
				memo[c] = 2
				return false, nil
			}
		}
		memo[c] = 1
		return true, nil
	}
	return backed(ti)
}

// successorOrSelf is the crate of the file after the run in the series of
// the crate c of the file before: c itself when it was kept, -1 for none.
func (r *cargoCheckRun) successorOrSelf(c cargoCrate) int {
	if i, ok := r.idxA[cargoKey(c)]; ok {
		return i
	}
	return r.successorOf(c.name, c.version)
}

// seriesNotDeclared says whether the crate at index pi of the file after the
// run does not ask for the series of v of the crate name: none of its
// declarations of the name (other than dev ones, optional ones included)
// allows a release of that series, as far as can be told. A declaration that
// is not optional and may allow the series is let pass when, of the crate's
// dependencies of the name, it allows exactly one, and that one is of another
// series: Cargo resolved the declaration to that crate.
func (r *cargoCheckRun) seriesNotDeclared(pi int, name string, v semver) (bool, *updateFailure) {
	p := r.after.crates[pi]
	rel, f := r.release(p.name, p.version)
	if f != nil {
		return false, f
	}
	var edges []cargoCrate
	for _, d := range p.deps {
		if c := r.after.crates[d]; c.registry() && cargoNorm(c.name) == cargoNorm(name) {
			edges = append(edges, c)
		}
	}
	for _, d := range rel.Deps {
		pkg := d.Package
		if pkg == "" {
			pkg = d.Name
		}
		if d.Kind == "dev" || cargoNorm(pkg) != cargoNorm(name) {
			continue
		}
		overlap, ev := cargoReqOverlapsSeries(d.Req, v)
		if ev && !overlap {
			continue
		}
		if !d.Optional {
			var allowed []semver
			for _, e := range edges {
				if ev2, ok := parseCargoVersion(e.version); ok {
					if in, ev3 := cargoReqAllows(d.Req, ev2); in && ev3 {
						allowed = append(allowed, ev2)
					}
				}
			}
			if len(allowed) == 1 && !cargoCompatible(allowed[0], v) {
				continue
			}
		}
		return false, nil
	}
	return true, nil
}

// finishRun completes the result of a dependents run once the index has been
// read: the going of the dependents targets left without a successor, and
// the crates the run changed.
func (r *cargoCheckRun) finishRun() *updateFailure {
	res := r.runRes
	for _, t := range r.in.run.targets {
		k := t.key()
		if !t.dependents || res.remains[k] {
			continue
		}
		if _, ok := res.successor[k]; ok {
			continue
		}
		ok, f := r.cutBacked(t)
		if f != nil {
			return f
		}
		res.cut[k] = ok
	}
	res.changed = r.runChanged()
	return nil
}

// describeRun fills in what a dependents run changed: each crate it is for,
// with the version that took its place ("" for none), and the others.
func (r *cargoCheckRun) describeRun(moved []cargoCrate, ch *CargoLockChange) {
	for _, c := range moved {
		ch.Moved = append(ch.Moved, CargoCrateRef{c.name, c.version})
	}
	isTarget := map[string]bool{}
	for _, t := range r.in.run.targets {
		to := r.runRes.successor[t.key()]
		if r.runRes.remains[t.key()] {
			to = t.from
		}
		ch.Targets = append(ch.Targets, CargoCrateChange{Name: t.name, From: t.from, To: to})
		fv, _ := parseCargoVersion(t.from)
		isTarget[t.name+"\x00"+cratesIOSource+"\x00"+cargoSeries(fv)] = true
	}
	type pair struct{ from, to string }
	slots := map[string]*pair{}
	names := map[string]string{}
	for _, c := range r.before.crates {
		if _, kept := r.idxA[cargoKey(c)]; !kept && c.registry() {
			s := cargoSlot(c)
			names[s] = c.name
			slots[s] = &pair{from: c.version}
		}
	}
	for _, c := range r.after.crates {
		if _, kept := r.idxB[cargoKey(c)]; !kept && c.registry() {
			s := cargoSlot(c)
			names[s] = c.name
			if p, ok := slots[s]; ok {
				p.to = c.version
			} else {
				slots[s] = &pair{to: c.version}
			}
		}
	}
	for s, p := range slots {
		if isTarget[s] {
			continue
		}
		ch.Others = append(ch.Others, CargoCrateChange{Name: names[s], From: p.from, To: p.to})
	}
	sort.Slice(ch.Others, func(i, j int) bool {
		a, b := ch.Others[i], ch.Others[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.From != b.From {
			return a.From < b.From
		}
		return a.To < b.To
	})
}

// cargoReachFrom are the crates of the lock reached from the crates at the
// indexes given, those included.
func cargoReachFrom(l *cargoLock, from map[int]bool) map[int]bool {
	seen := map[int]bool{}
	var stack []int
	for i := range from {
		seen[i] = true
		stack = append(stack, i)
	}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, d := range l.crates[i].deps {
			if !seen[d] {
				seen[d] = true
				stack = append(stack, d)
			}
		}
	}
	return seen
}

func (t cargoRunTarget) String() string { return fmt.Sprintf("%s %s", t.name, t.from) }
