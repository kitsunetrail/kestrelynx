package apkremoval

import (
	"sort"
)

// Usage is whether the containers of an image were seen to use a package.
type Usage int

const (
	// UsageUnavailable is a package whose use could not be judged. It is the
	// zero value: a package the caller says nothing about is never removed.
	UsageUnavailable Usage = iota
	UsageInUse
	UsageNotObserved
)

// Ref names one installed package.
type Ref struct {
	Name    string
	Version string
}

// Input is what a selection decides on. DB and World belong together: World
// is what ParseWorld returned for this DB.
type Input struct {
	DB    *DB
	World []WorldEntry
	Files Files
	// Usage answers for every package of the database, not only the
	// vulnerable ones: a removal takes dependencies with it.
	Usage func(Ref) Usage
	// Vulnerable holds the packages a finding was reported for, by name and
	// version: a finding for another version of a name is not about the
	// package the image holds.
	Vulnerable map[Ref]bool
	// Kept names packages that are never removed whatever was observed: the
	// ones the operator listed and the ones the containers' start-up
	// settings point at.
	Kept map[string]bool
	// Steps bounds the graph work of one selection; DefaultSteps when zero.
	Steps int
}

// DefaultSteps is the graph work one selection may spend: edges followed and
// install_if conditions checked. The limits of ParseInstalled bound one pass
// over the graph; this bounds how many passes the selection takes.
const DefaultSteps = 50_000_000

// Reason is why a selection, or one vulnerable package of it, came to
// nothing.
type Reason string

const (
	ReasonDBInconsistent    Reason = "removal_db_inconsistent"
	ReasonDBUnsupported     Reason = "removal_db_unsupported"
	ReasonProviderAmbiguous Reason = "removal_provider_ambiguous"
	ReasonNothingRemovable  Reason = "removal_nothing_removable"
	ReasonTooMany           Reason = "removal_too_many_packages"
	ReasonTooCostly         Reason = "removal_selection_too_costly"
	ReasonNeededByInUse     Reason = "removal_needed_by_in_use"
	ReasonUsageUnavailable  Reason = "removal_usage_unavailable"
	ReasonNeededByKept      Reason = "removal_needed_by_kept"
	ReasonDataOnly          Reason = "removal_data_only"
	ReasonWouldRemoveKept   Reason = "removal_would_remove_kept"
)

// Skipped is a vulnerable package no removal was found for.
type Skipped struct {
	Package Ref
	Reason  Reason
	// By names what holds the package in the image: the world entries that
	// need it and are not removed, or, for a package only its own world
	// entry holds, the packages a removal would wrongly take along. It holds
	// at most maxBy names, the first by name.
	By []string
}

// Selection is a removal that takes nothing with it that was seen in use.
type Selection struct {
	// Remove are the world entries to delete, by package name: the
	// arguments of `apk del`.
	Remove []string
	// Keep are data packages the deletion would take along. They are added
	// to the world first, the arguments of `apk add`, so they stay.
	Keep []string
	// Removed is every package the deletion purges, the roots included.
	Removed []Ref
	// Targets are the vulnerable packages among Removed.
	Targets []Ref
}

// Result is the outcome of Select: a selection, or the reason there is none,
// and in either case the vulnerable packages left in the image.
type Result struct {
	Selection *Selection
	Reason    Reason
	Skipped   []Skipped
	// SkippedMore is set when Skipped was cut at its limit: more vulnerable
	// packages stay than it lists.
	SkippedMore bool
}

const (
	maxSelected   = 64 // names written into one command line
	maxIterations = 64
	maxBy         = 8   // names one skipped package is explained with
	maxSkipped    = 256 // skipped packages one result lists
)

type graph struct {
	db    *DB
	deps  [][]int // package -> packages that satisfy one of its dependencies
	multi []bool  // package has a dependency more than one package satisfies
	// iif holds, per package, the providers of each install_if condition.
	iif [][][]int
	// steps is the work left; exhausted is set when it ran out, and every
	// result computed after that is void.
	steps     int
	exhausted bool
}

func (g *graph) spend(n int) bool {
	g.steps -= n
	if g.steps < 0 {
		g.exhausted = true
	}
	return !g.exhausted
}

// newGraph resolves every dependency to the installed packages that satisfy
// it. It reports false when a dependency has none: such a database does not
// describe a consistent installation.
func newGraph(db *DB, steps int) (*graph, bool) {
	g := &graph{db: db, deps: make([][]int, len(db.Packages)), multi: make([]bool, len(db.Packages)), iif: make([][][]int, len(db.Packages)), steps: steps}
	// seen[q] == i+1 while the edges of package i are collected: an edge to
	// q is added once without searching the ones already there.
	seen := make([]int, len(db.Packages))
	for i, p := range db.Packages {
		for _, e := range p.Depends {
			name, conflict, _, _ := constraintName(e)
			if conflict {
				continue
			}
			prov := db.providers[name]
			if len(prov) == 0 {
				return nil, false
			}
			if len(prov) > 1 {
				g.multi[i] = true
			}
			for _, q := range prov {
				if seen[q] != i+1 {
					seen[q] = i + 1
					g.deps[i] = append(g.deps[i], q)
				}
			}
		}
		for _, e := range p.InstallIf {
			name, _, _, _ := constraintName(e)
			g.iif[i] = append(g.iif[i], db.providers[name])
		}
	}
	return g, true
}

// closure returns the packages that stay installed when the given ones are
// required: everything they depend on, and every package whose install_if
// conditions the result satisfies, with what those depend on.
func (g *graph) closure(roots ...[]int) []bool {
	kept := make([]bool, len(g.db.Packages))
	var stack []int
	push := func(i int) {
		if !kept[i] {
			kept[i] = true
			stack = append(stack, i)
		}
	}
	drain := func() {
		for len(stack) > 0 && !g.exhausted {
			i := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			g.spend(len(g.deps[i]) + 1)
			for _, q := range g.deps[i] {
				push(q)
			}
		}
	}
	for _, list := range roots {
		if !g.spend(len(list) + 1) {
			return kept
		}
		for _, r := range list {
			push(r)
		}
	}
	drain()
	for changed := true; changed && !g.exhausted; {
		changed = false
		for i, conds := range g.iif {
			if kept[i] || len(conds) == 0 {
				continue
			}
			all := true
			for _, prov := range conds {
				if !g.spend(len(prov) + 1) {
					return kept
				}
				ok := false
				for _, q := range prov {
					if kept[q] {
						ok = true
						break
					}
				}
				if !ok {
					all = false
					break
				}
			}
			if all {
				push(i)
				drain()
				changed = true
			}
		}
	}
	return kept
}

// reach returns the packages reachable from one package over dependencies
// alone. install_if is left out: it holds only while all of its conditions
// do, so it is no reason to pick one root.
func (g *graph) reach(root int) []bool {
	seen := make([]bool, len(g.db.Packages))
	g.spend(len(seen))
	stack := []int{root}
	seen[root] = true
	for len(stack) > 0 && !g.exhausted {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		g.spend(len(g.deps[i]) + 1)
		for _, q := range g.deps[i] {
			if !seen[q] {
				seen[q] = true
				stack = append(stack, q)
			}
		}
	}
	return seen
}

type selector struct {
	in    Input
	g     *graph
	class []Class
	usage []Usage
	// fixed are the packages that are never removed whatever was observed.
	fixed []bool
	// worldPkgs are the packages each world entry requires.
	worldPkgs [][]int
	reachOf   map[int][]bool
}

// blocked reports whether a package may not be purged. A data package is not
// blocked here: it is kept by adding it to the world instead.
func (s *selector) blocked(i int) bool {
	if s.fixed[i] {
		return true
	}
	if s.class[i] == ClassData {
		return false
	}
	return s.usage[i] != UsageNotObserved
}

func (s *selector) reach(root int) []bool {
	if r, ok := s.reachOf[root]; ok {
		return r
	}
	r := s.g.reach(root)
	s.reachOf[root] = r
	return r
}

func (s *selector) rootOf(w int) int { return s.in.DB.byName[s.in.World[w].Name] }

// kept returns what stays installed when the world entries marked removed
// are deleted and the extra packages are required.
func (s *selector) kept(removed map[int]bool, extra []int) []bool {
	// The lists are handed over as they are: nothing is copied per call.
	roots := make([][]int, 0, len(s.worldPkgs)+1)
	for w, pkgs := range s.worldPkgs {
		if !removed[w] {
			roots = append(roots, pkgs)
		}
	}
	return s.g.closure(append(roots, extra)...)
}

// Select picks the world entries whose deletion removes vulnerable packages
// and nothing that was seen in use, could not be judged, or is kept on
// principle. It removes no more than the vulnerable packages need: a root
// that leads to none of them stays.
//
// What it returns is a prediction. apk decides what a deletion purges, and
// the caller must have apk confirm the predicted set before acting on it.
func Select(in Input) Result {
	s, reason := newSelector(in)
	if s == nil {
		return Result{Reason: reason}
	}
	res := s.run()
	if s.g.exhausted {
		return Result{Reason: ReasonTooCostly}
	}
	return res
}

// newSelector checks that the records can be judged and sets a selection up.
// It returns nil with the reason when they cannot.
func newSelector(in Input) (*selector, Reason) {
	db := in.DB
	if db == nil {
		return nil, ReasonDBInconsistent
	}
	if db.negatedInstallIf {
		return nil, ReasonDBUnsupported
	}
	for _, w := range in.World {
		if len(db.providers[w.Name]) == 0 {
			return nil, ReasonDBInconsistent
		}
		if _, installed := db.byName[w.Name]; w.Kind == WorldRemovable && (!installed || !ValidName(w.Name)) {
			return nil, ReasonDBInconsistent
		}
	}
	steps := in.Steps
	if steps <= 0 {
		steps = DefaultSteps
	}
	g, ok := newGraph(db, steps)
	if !ok {
		return nil, ReasonDBInconsistent
	}
	n := len(db.Packages)
	s := &selector{in: in, g: g, class: make([]Class, n), usage: make([]Usage, n), fixed: make([]bool, n), reachOf: map[int][]bool{}}
	for i, p := range db.Packages {
		s.class[i] = Classify(p, in.Files)
		if in.Usage != nil {
			s.usage[i] = in.Usage(Ref{p.Name, p.Version})
		}
		s.fixed[i] = in.Kept[p.Name] || HoldsShell(p)
	}
	for _, w := range in.World {
		s.worldPkgs = append(s.worldPkgs, db.providers[w.Name])
	}
	return s, ""
}

// Fixed is what a given removal does to an installation: deleting the world
// entries Remove after adding the packages Keep to the world. Nothing is
// chosen; the lists say what stands against the removal as it is.
type Fixed struct {
	// Reason is set, and the rest empty, when the records cannot be judged.
	Reason Reason
	// NotInWorld are the names to remove that the world does not hold as
	// entries that can be deleted; NotInstalled the names to keep that are
	// not installed, and AlreadyInWorld those the world holds already.
	NotInWorld     []string
	NotInstalled   []string
	AlreadyInWorld []string
	// Removed are the packages the deletion purges, sorted.
	Removed []Ref
	// Among the purged packages: InUse were seen in use, Unavailable cannot
	// be judged, Kept are ones that must stay (named by the caller, or
	// holding the shell) and Data hold data only.
	InUse       []Ref
	Unavailable []Ref
	Kept        []Ref
	Data        []Ref
	// Targets are the purged packages a finding was reported for. Idle are
	// the names to remove that lead to none of them, and Unneeded the names
	// to keep that would stay without being added to the world: a removal
	// chosen now would hold neither.
	Targets  []Ref
	Idle     []string
	Unneeded []string
}

// Recheck works out what a removal that was chosen before does on the
// records as they are now. Like Select it predicts; apk confirms.
func Recheck(in Input, remove, keep []string) Fixed {
	s, reason := newSelector(in)
	if s == nil {
		return Fixed{Reason: reason}
	}
	db := in.DB
	var out Fixed
	inWorld := map[string]int{}
	for w, e := range in.World {
		inWorld[e.Name] = w
	}
	removed := map[int]bool{}
	for _, n := range remove {
		w, ok := inWorld[n]
		if !ok || in.World[w].Kind != WorldRemovable {
			out.NotInWorld = append(out.NotInWorld, n)
			continue
		}
		removed[w] = true
	}
	var extra []int
	for _, n := range keep {
		i, installed := db.byName[n]
		switch _, held := inWorld[n]; {
		case !installed:
			out.NotInstalled = append(out.NotInstalled, n)
		case held:
			out.AlreadyInWorld = append(out.AlreadyInWorld, n)
		default:
			extra = append(extra, i)
		}
	}
	if len(out.NotInWorld) > 0 || len(out.NotInstalled) > 0 || len(out.AlreadyInWorld) > 0 {
		return out
	}
	// What holds for any removal chosen on these records holds for this one:
	// every installed package is accounted for by the world, and no
	// dependency of what the deleted entries lead to has more than one
	// provider.
	accounted := s.kept(nil, nil)
	if s.g.exhausted {
		// The graph was not followed to its end: nothing is known of it.
		return Fixed{Reason: ReasonTooCostly}
	}
	for _, k := range accounted {
		if !k {
			return Fixed{Reason: ReasonDBInconsistent}
		}
	}
	for w := range removed {
		reached := s.reach(s.rootOf(w))
		if s.g.exhausted {
			return Fixed{Reason: ReasonTooCostly}
		}
		for i, r := range reached {
			if r && s.g.multi[i] {
				return Fixed{Reason: ReasonProviderAmbiguous}
			}
		}
	}
	stays := s.kept(removed, extra)
	if s.g.exhausted {
		return Fixed{Reason: ReasonTooCostly}
	}
	for i, p := range db.Packages {
		if stays[i] {
			continue
		}
		ref := Ref{p.Name, p.Version}
		out.Removed = append(out.Removed, ref)
		switch {
		case s.usage[i] == UsageInUse:
			out.InUse = append(out.InUse, ref)
		case s.fixed[i]:
			out.Kept = append(out.Kept, ref)
		case s.class[i] == ClassData:
			out.Data = append(out.Data, ref)
		case s.usage[i] != UsageNotObserved:
			out.Unavailable = append(out.Unavailable, ref)
		}
	}
	var targets []int
	for i, p := range db.Packages {
		if !stays[i] && s.class[i] != ClassData && in.Vulnerable[Ref{p.Name, p.Version}] {
			targets = append(targets, i)
			out.Targets = append(out.Targets, Ref{p.Name, p.Version})
		}
	}
	for w := range removed {
		reach, leads := s.reach(s.rootOf(w)), false
		for _, t := range targets {
			leads = leads || reach[t]
		}
		if !leads {
			out.Idle = append(out.Idle, in.World[w].Name)
		}
	}
	for k, i := range extra {
		rest := append(append([]int(nil), extra[:k]...), extra[k+1:]...)
		if s.kept(removed, rest)[i] {
			out.Unneeded = append(out.Unneeded, db.Packages[i].Name)
		}
	}
	if s.g.exhausted {
		return Fixed{Reason: ReasonTooCostly}
	}
	sort.Strings(out.Idle)
	sort.Strings(out.Unneeded)
	for _, l := range []*[]Ref{&out.Removed, &out.InUse, &out.Unavailable, &out.Kept, &out.Data, &out.Targets} {
		sortRefs(*l)
	}
	return out
}

func (s *selector) run() Result {
	db, in, g := s.in.DB, s.in, s.g
	// Every installed package has to be accounted for by the world: apk
	// purges whatever nothing requires on its next transaction, so a
	// database with such packages would lose them along with the selection.
	for _, k := range s.kept(nil, nil) {
		if !k {
			return Result{Reason: ReasonDBInconsistent}
		}
	}

	elig, purged, ok := s.eligibleRoots()
	if !ok {
		return Result{Reason: ReasonTooMany}
	}

	targets := map[int]bool{}
	for i, p := range db.Packages {
		if in.Vulnerable[Ref{p.Name, p.Version}] && purged[i] && s.class[i] != ClassData {
			targets[i] = true
		}
	}

	worldNames := map[string]bool{}
	for _, w := range in.World {
		worldNames[w.Name] = true
	}
	var sel *Selection
	reason := ReasonNothingRemovable
	for iter := 0; len(targets) > 0 && !g.exhausted; iter++ {
		if iter >= maxIterations {
			return Result{Reason: ReasonTooMany}
		}
		remove := map[int]bool{}
		for w := range elig {
			r := s.reach(s.rootOf(w))
			for t := range targets {
				if r[t] {
					remove[w] = true
					break
				}
			}
		}
		gone := negate(s.kept(remove, nil))
		var keep []int
		for i := range gone {
			if gone[i] && s.class[i] == ClassData && !worldNames[db.Packages[i].Name] {
				keep = append(keep, i)
			}
		}
		gone = negate(s.kept(remove, keep))
		shrunk := false
		for t := range targets {
			if !gone[t] {
				delete(targets, t)
				shrunk = true
			}
		}
		if shrunk {
			continue
		}
		// The set is final. A dependency more than one package satisfies can
		// make a root look necessary when another provider would have kept
		// its dependant installed, so such a removal is not proposed.
		for w := range remove {
			for i, r := range s.reach(s.rootOf(w)) {
				if r && g.multi[i] {
					sk, more := s.skipped(nil)
					return Result{Reason: ReasonProviderAmbiguous, Skipped: sk, SkippedMore: more}
				}
			}
		}
		if len(remove) > maxSelected {
			reason = ReasonTooMany
			break
		}
		keep = s.neededKeep(remove, keep)
		if len(remove)+len(keep) > maxSelected {
			reason = ReasonTooMany
			break
		}
		sel = s.confirm(remove, keep, gone, targets)
		break
	}
	if g.exhausted {
		return Result{}
	}
	out := Result{Selection: sel}
	out.Skipped, out.SkippedMore = s.skipped(sel)
	if sel == nil {
		out.Reason = reason
	}
	return out
}

// eligibleRoots returns the world entries that may be deleted together, and
// what deleting all of them purges: none of it blocked. It starts from every
// entry that is removable by its form and by itself, and takes entries back
// until that holds, looking at the result again after each change.
func (s *selector) eligibleRoots() (elig map[int]bool, purged []bool, ok bool) {
	db, in := s.in.DB, s.in
	elig = map[int]bool{}
	for w, e := range in.World {
		if e.Kind != WorldRemovable {
			continue
		}
		if i := db.byName[e.Name]; !s.blocked(i) && s.class[i] != ClassData {
			elig[w] = true
		}
	}
	// Each round takes at least one entry back, so there are no more rounds
	// than entries, and the work of all of them is bounded by the steps.
	for round := 0; ; round++ {
		if round > len(in.World) || s.g.exhausted {
			return nil, nil, false
		}
		kept := s.kept(elig, nil)
		purged = negate(kept)
		// A root another requirement still needs is not removed by deleting
		// its line, so deleting the line would change nothing.
		held := false
		for w := range elig {
			if kept[s.rootOf(w)] {
				delete(elig, w)
				held = true
			}
		}
		if held {
			continue
		}
		bad := -1
		for i := range purged {
			if purged[i] && s.blocked(i) {
				bad = i
				break
			}
		}
		if bad < 0 {
			return elig, purged, true
		}
		if !s.takeBackFor(elig, bad) {
			// Nothing identifies the entries that take the package along:
			// no entry is deleted.
			return map[int]bool{}, make([]bool, len(db.Packages)), true
		}
	}
}

// takeBackFor takes back the entries whose deletion purges a blocked
// package: the ones that reach it over dependencies and, when install_if
// brought it or something that needs it in, the ones that reach a package
// satisfying one of those conditions — followed back through as many
// install_if steps as there are. It reports whether it took any back.
func (s *selector) takeBackFor(elig map[int]bool, bad int) bool {
	wanted := map[int]bool{bad: true}
	followed := map[int]bool{}
	for grew := true; grew && !s.g.exhausted; {
		grew = false
		for q, conds := range s.g.iif {
			if len(conds) == 0 || followed[q] {
				continue
			}
			r, leads := s.reach(q), false
			if !s.g.spend(len(wanted)) {
				return false
			}
			for w := range wanted {
				if r[w] {
					leads = true
					break
				}
			}
			if !leads {
				continue
			}
			followed[q] = true
			for _, prov := range conds {
				for _, c := range prov {
					if !wanted[c] {
						wanted[c] = true
						grew = true
					}
				}
			}
		}
	}
	took := false
	for _, w := range sortedKeys(elig) {
		r := s.reach(s.rootOf(w))
		if !s.g.spend(len(wanted)) {
			return false
		}
		for q := range wanted {
			if r[q] {
				delete(elig, w)
				took = true
				break
			}
		}
	}
	return took
}

// neededKeep drops the data packages that stay anyway once the others are
// kept: one data package another kept one depends on needs no world entry of
// its own.
func (s *selector) neededKeep(remove map[int]bool, keep []int) []int {
	sort.Ints(keep)
	for k := 0; k < len(keep) && !s.g.exhausted; {
		rest := append(append([]int(nil), keep[:k]...), keep[k+1:]...)
		if s.kept(remove, rest)[keep[k]] {
			keep = rest
			continue
		}
		k++
	}
	return keep
}

// confirm checks the final selection once more as a whole, and builds it.
func (s *selector) confirm(remove map[int]bool, keep []int, gone []bool, targets map[int]bool) *Selection {
	db := s.in.DB
	if len(remove) == 0 || len(targets) == 0 {
		return nil
	}
	for i := range gone {
		if gone[i] && (s.blocked(i) || s.class[i] == ClassData) {
			return nil
		}
	}
	for t := range targets {
		if !gone[t] {
			return nil
		}
	}
	for w := range remove {
		root := s.rootOf(w)
		if !gone[root] || !ValidName(s.in.World[w].Name) {
			return nil
		}
		r, leads := s.reach(root), false
		for t := range targets {
			if r[t] {
				leads = true
				break
			}
		}
		if !leads {
			return nil
		}
	}
	// Every kept data package has to be one the deletion would really take:
	// nothing is added to the world that would have stayed anyway.
	for k := range keep {
		if !ValidName(db.Packages[keep[k]].Name) {
			return nil
		}
		rest := append(append([]int(nil), keep[:k]...), keep[k+1:]...)
		if s.kept(remove, rest)[keep[k]] {
			return nil
		}
	}
	sel := &Selection{}
	for w := range remove {
		sel.Remove = append(sel.Remove, s.in.World[w].Name)
	}
	for _, i := range keep {
		sel.Keep = append(sel.Keep, db.Packages[i].Name)
	}
	for i := range gone {
		if gone[i] {
			sel.Removed = append(sel.Removed, Ref{db.Packages[i].Name, db.Packages[i].Version})
		}
	}
	for t := range targets {
		sel.Targets = append(sel.Targets, Ref{db.Packages[t].Name, db.Packages[t].Version})
	}
	sort.Strings(sel.Remove)
	sort.Strings(sel.Keep)
	sortRefs(sel.Removed)
	sortRefs(sel.Targets)
	return sel
}

// skipped lists the vulnerable packages that were not observed in use and
// that the selection still leaves in the image, with what holds each of them
// there. A vulnerable package that is in use is no candidate and is not
// listed.
func (s *selector) skipped(sel *Selection) (out []Skipped, more bool) {
	db := s.in.DB
	removed, removedRoot := map[string]bool{}, map[string]bool{}
	if sel != nil {
		for _, r := range sel.Removed {
			removed[r.Name] = true
		}
		for _, r := range sel.Remove {
			removedRoot[r] = true
		}
	}
	for i, p := range db.Packages {
		if s.g.exhausted {
			return nil, false
		}
		if !s.in.Vulnerable[Ref{p.Name, p.Version}] || removed[p.Name] {
			continue
		}
		if s.usage[i] == UsageInUse {
			continue
		}
		// The list is full: one more package stays, and nothing is worked
		// out for it.
		if len(out) >= maxSkipped {
			more = true
			break
		}
		sk := Skipped{Package: Ref{p.Name, p.Version}}
		switch {
		case s.fixed[i]:
			sk.Reason = ReasonNeededByKept
		case s.class[i] == ClassData:
			sk.Reason = ReasonDataOnly
		case s.usage[i] == UsageUnavailable:
			sk.Reason = ReasonUsageUnavailable
		default:
			sk.Reason, sk.By = s.holders(i, removedRoot)
		}
		out = append(out, sk)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Package.Name < out[b].Package.Name })
	return out, more
}

// addName puts a name into a sorted list that keeps the first maxBy names
// only, so the list never grows with what it is offered.
func addName(names []string, name string) []string {
	i := sort.SearchStrings(names, name)
	if i < len(names) && names[i] == name {
		return names
	}
	if i >= maxBy {
		return names
	}
	if len(names) < maxBy {
		names = append(names, "")
	}
	copy(names[i+1:], names[i:])
	names[i] = name
	return names
}

// holders says why a package that was not observed in use stays: the world
// entries, other than its own, that need it and are not removed, ranked by
// why they stay. A package only its own world entry holds stays because
// removing it would take along something that has to stay; those packages
// are named instead.
func (s *selector) holders(i int, removedRoot map[string]bool) (Reason, []string) {
	db := s.in.DB
	rank := func(r Reason) int {
		switch r {
		case ReasonNeededByInUse:
			return 2
		case ReasonUsageUnavailable:
			return 1
		}
		return 0
	}
	reason, by := ReasonNeededByKept, []string{}
	own := false
	for w, e := range s.in.World {
		if removedRoot[e.Name] {
			continue
		}
		if !s.g.spend(len(s.worldPkgs[w]) + 1) {
			return reason, nil
		}
		for _, root := range s.worldPkgs[w] {
			if !s.reach(root)[i] {
				continue
			}
			if root == i {
				own = true
				break
			}
			by = addName(by, e.Name)
			why := ReasonNeededByKept
			switch {
			case s.fixed[root] || s.class[root] == ClassData:
			case s.usage[root] == UsageInUse:
				why = ReasonNeededByInUse
			case s.usage[root] == UsageUnavailable:
				why = ReasonUsageUnavailable
			}
			if rank(why) > rank(reason) {
				reason = why
			}
			break
		}
	}
	if len(by) > 0 || !own {
		return reason, by
	}
	s.g.spend(len(db.Packages))
	for j, r := range s.reach(i) {
		if r && j != i && s.blocked(j) {
			by = addName(by, db.Packages[j].Name)
		}
	}
	return ReasonWouldRemoveKept, by
}

func negate(b []bool) []bool {
	out := make([]bool, len(b))
	for i := range b {
		out[i] = !b[i]
	}
	return out
}

func sortedKeys(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func sortRefs(r []Ref) {
	sort.Slice(r, func(a, b int) bool { return r[a].Name < r[b].Name })
}

// WorldWith returns the world file with the kept packages added as plain
// requirements: what `apk add` of names that are not in the world yet leaves
// behind. The existing bytes are kept as they are; a line break is put
// before the first added name only when the file does not end in one.
func WorldWith(world []byte, keep []string) []byte {
	out := append([]byte(nil), world...)
	for _, k := range keep {
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = append(append(out, k...), '\n')
	}
	return out
}
