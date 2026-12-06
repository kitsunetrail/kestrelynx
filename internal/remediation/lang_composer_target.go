package remediation

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Bounds of the search for the versions the packages of one composer.lock are
// taken to. The search, for all the packages together, checks at most
// maxComposerCandidates versions in at most maxComposerScanRuns scans, and a
// scan takes at most maxComposerScanFiles lockfiles (the checks of the
// installed versions included), the most a filesystem scan reads.
const (
	maxComposerScanFiles  = 128
	maxComposerCandidates = 512
	maxComposerScanRuns   = 8
	// maxComposerTargets bounds the packages searched for together, so that
	// each scan has room for candidates beside the check of every package.
	maxComposerTargets = 64
	// maxComposerAlignRounds bounds the rounds in which the targets are made
	// to fit each other.
	maxComposerAlignRounds = 8
)

// composerTargetInput is a package to find a fixed version of.
type composerTargetInput struct {
	// Name is the package's name as the lock writes it.
	Name string
	// Installed is the version the lock holds, as written.
	Installed string
	// VulnIDs are the vulnerabilities of the installed version that the
	// update has to clear.
	VulnIDs []string
	// Meta is what Packagist lists for the package.
	Meta *PackagistMetadata
}

// composerTargetEnv is what the candidates have to fit.
type composerTargetEnv struct {
	Graph *composerGraph
	// PHP is the PHP version of the project.
	PHP composerVersion
	// PHPText and PHPFrom say the version and where it was taken from, for
	// the messages.
	PHPText, PHPFrom string
	// Flex is the range extra.symfony.require holds the symfony packages to;
	// HasFlex is false when composer.json sets none.
	Flex    composerConstraint
	HasFlex bool
	// FlexText is that range as composer.json writes it, for the messages.
	FlexText string
	// Malware is the list of versions Packagist has flagged.
	Malware PackagistMalware
	// RequirePublished says a cooldown period applies, so that a release
	// Packagist gives no time of publication for cannot be taken.
	RequirePublished bool
}

// composerScanFile is a lockfile to scan, written as <Dir>/composer.lock,
// which is also the Target a scan reports it under.
type composerScanFile struct {
	Dir     string
	Content []byte
}

// composerScanTargetOf is the Target a scan reports a generated lockfile
// under.
func composerScanTargetOf(dir string) string { return dir + "/composer.lock" }

// composerScanFunc scans lockfiles with the scanner and database of the plan.
// The answer has the form of the gem search's (gemScanResult).
type composerScanFunc func(ctx context.Context, files []composerScanFile) (gemScanResult, error)

// composerTargetOutcome is the result of the search for one package. With
// Reason empty the package is to be taken to Version (as Packagist writes it)
// and Release is that release.
type composerTargetOutcome struct {
	Name    string
	Version string
	Release PackagistRelease
	Reason  Reason
	Detail  string
	// Checked is the number of candidate versions that were scanned.
	Checked int
}

// composerCandidateLock is the lockfile a candidate is scanned in: the one
// package at the version.
func composerCandidateLock(name, version string) ([]byte, error) {
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	return json.Marshal(struct {
		Packages []pkg `json:"packages"`
	}{[]pkg{{name, version}}})
}

// maxComposerSelectWork bounds the work of one lockfile's search that is not
// scanning: the declarations looked at while candidates are judged against
// the packages that stay.
const maxComposerSelectWork = 8000000

// composerCandidate is a release of a package above the installed version.
// What it declares of other packages is kept with the names in lower case.
type composerCandidate struct {
	rel                                 PackagistRelease
	ver                                 composerVersion
	require, conflict, replace, provide []composerLink
	// flagged: Packagist lists a security advisory or a malware flag for the
	// version, so Composer would not resolve to it. unjudged says why whether
	// it can be used could not be told (what Packagist lists against it could
	// not be read, its declarations are not in a form that is read, or it has
	// no time of publication while a cooldown applies).
	flagged  bool
	unjudged string
	// What the version fails of the conditions that do not depend on the
	// other targets, each "" when it passes: what composer.json requires of
	// the package, the project's PHP, and the range extra.symfony.require
	// gives. otherSeries is true for a version outside the series of the
	// installed one.
	failRequirement, failPHP, failFlex string
	otherSeries                        bool
}

// usable reports whether the candidate meets the conditions that do not
// depend on the other targets.
func (c *composerCandidate) usable() bool {
	return c.failRequirement == "" && c.failPHP == "" && c.failFlex == "" && !c.otherSeries
}

// Statuses of a scanned candidate.
const (
	composerScanUnknown = iota
	composerScanClean
	composerScanDirty
	// composerScanUnread: the scan of the version could not be relied on.
	composerScanUnread
)

// composerStay is a remembered answer of stays, for one set of targets.
type composerStay struct {
	gen int
	why string
}

// composerSearch is the search for one package.
type composerSearch struct {
	in     composerTargetInput
	node   *composerLockNode
	cands  []*composerCandidate
	status map[*composerCandidate]int
	unread map[*composerCandidate]string
	stay   map[*composerCandidate]composerStay
	// distrust, when set, says why no scan of this package can be relied on
	// (the scan of the installed version did not show its vulnerabilities).
	distrust string
	// excluded: the package has no release the update can take it to, so it
	// is not among the packages updated; its reason is found afterwards.
	excluded bool
	choice   *composerCandidate
	checked  int
	done     bool
	out      composerTargetOutcome
}

// composerPick is what looking for the lowest clean candidate came to.
type composerPick struct {
	cand *composerCandidate
	// incomplete says why the lowest clean candidate could not be told (a
	// version below it could not be judged, or the limits were reached);
	// empty with cand nil means every candidate was judged and none is clean.
	incomplete string
}

// composerSelection is the state of one lockfile's search.
type composerSelection struct {
	env      composerTargetEnv
	scan     composerScanFunc
	searches []*composerSearch
	byName   map[string]*composerSearch
	direct   map[string]bool
	// requiredBy and conflictedBy are, by name, the lock's packages that
	// require it or declare a conflict with it.
	requiredBy, conflictedBy map[string][]composerDependent
	// platformNames are the platform names something the project has
	// installed, or composer.json, requires.
	platformNames map[string]bool
	used, runs    int
	// gen counts the changes of the set of packages to update; reach are the
	// packages reached from that set, for the generation reachGen.
	gen, reachGen int
	reach         map[string]bool
	work          int
	// rootConflicts are the conflicts composer.json declares, by name.
	rootConflicts map[string][]composerLink
	// links keeps the declarations of releases with their names in lower
	// case, by the list they were read from: releases that carry a list on
	// from the one before share it.
	links map[*composerLink]composerLinksRead
}

// composerLinksRead is a list of declarations made ready, or why it could
// not be.
type composerLinksRead struct {
	links []composerLink
	err   error
}

// normalized returns a release's declarations with their names in lower
// case, read once for each list.
func (sel *composerSelection) normalized(where string, src []composerLink) ([]composerLink, error) {
	if len(src) == 0 {
		return nil, nil
	}
	key := &src[0]
	if r, ok := sel.links[key]; ok {
		return r.links, r.err
	}
	sel.spend(len(src))
	links, err := composerLinks(where, src)
	sel.links[key] = composerLinksRead{links, err}
	return links, err
}

// overspent reports whether the search, or the checks of the lock's graph
// it relies on, used up their bound: what was worked out after that is not
// to be relied on.
func (sel *composerSelection) overspent() bool {
	return sel.work > maxComposerSelectWork || sel.env.Graph.work > maxComposerGraphWork
}

// composerDependent is a package of the lock that declares something about
// another.
type composerDependent struct {
	node *composerLockNode
	link composerLink
}

// active reports whether the package is among those the update is to move.
func (sel *composerSelection) active(s *composerSearch) bool { return !s.done && !s.excluded }

// drop leaves a package to a person and takes it out of the packages to
// update.
func (sel *composerSelection) drop(s *composerSearch, reason Reason, detail string) {
	s.done, s.choice = true, nil
	s.out.Reason, s.out.Detail, s.out.Checked = reason, detail, s.checked
	sel.gen++
}

// spend counts work and reports whether the search is still within its
// bound.
func (sel *composerSelection) spend(n int) bool {
	sel.work += n
	return sel.work <= maxComposerSelectWork
}

// errComposerSelectWork ends a search that took more work than it may.
func errComposerSelectWork() error {
	return unsupported(ReasonComposerFixSearchIncomplete, "judging the versions against the packages of the lock took more work than one lockfile's search may")
}

// composerPlainTagRE is the form of a release an update takes a package to:
// numbers only, as the tag writes them. A tag with a suffix that Composer
// drops when it normalizes the version ("1.2.3-stable") is not one.
var composerPlainTagRE = regexp.MustCompile(`^[vV]?[0-9]+(\.[0-9]+){0,3}$`)

// composerSeriesOfAny is the series of a version that may be a pre-release:
// the series of the release it leads to.
func composerSeriesOfAny(v composerVersion) (string, bool) {
	if s, ok := composerSeriesOf(v); ok {
		return s, true
	}
	text := v.String()
	if i := strings.IndexByte(text, '-'); i > 0 {
		if r, ok := parseComposerVersion(text[:i]); ok {
			return composerSeriesOf(r)
		}
	}
	return "", false
}

// selectComposerTargets finds, for each package, the version the update takes
// it to: the lowest release of its series that composer.json, the packages
// that stay as they are and the project's PHP allow, that Packagist neither
// lists a security advisory for nor flags as malware, and that the scanner
// reports nothing for (an update is refused later for any finding of a
// version it brings in, so a version is clean only with none). The targets
// are then made to fit each other (see align).
//
// A package with no such release is not updated: it is manual, with the
// reason of the lowest clean release there is and the condition it does not
// meet, or ReasonComposerFixNotFound when there is none, or
// ReasonComposerFixSearchIncomplete when the search could not be finished.
// The packages that are updated are judged against it as a package that
// stays.
func selectComposerTargets(ctx context.Context, pkgs []composerTargetInput, env composerTargetEnv, scan composerScanFunc) ([]composerTargetOutcome, error) {
	if len(pkgs) > maxComposerTargets {
		return nil, unsupported(ReasonComposerFixSearchIncomplete, "%d packages are to be searched for in one lockfile; at most %d are", len(pkgs), maxComposerTargets)
	}
	g := env.Graph
	sel := &composerSelection{env: env, scan: scan, byName: map[string]*composerSearch{}, direct: g.directNames(),
		requiredBy: map[string][]composerDependent{}, conflictedBy: map[string][]composerDependent{}, platformNames: map[string]bool{}, reachGen: -1,
		rootConflicts: map[string][]composerLink{}, links: map[*composerLink]composerLinksRead{}}
	for _, l := range g.rootConflict {
		sel.rootConflicts[l.Name] = append(sel.rootConflicts[l.Name], l)
	}
	for _, n := range g.order {
		for _, l := range n.require {
			sel.requiredBy[l.Name] = append(sel.requiredBy[l.Name], composerDependent{n, l})
			if composerPlatformName(l.Name) {
				sel.platformNames[l.Name] = true
			}
		}
		for _, l := range n.conflict {
			sel.conflictedBy[l.Name] = append(sel.conflictedBy[l.Name], composerDependent{n, l})
		}
	}
	for _, l := range g.rootLinks() {
		if composerPlatformName(l.Name) {
			sel.platformNames[l.Name] = true
		}
	}
	for _, in := range pkgs {
		node := g.nodes[in.Name]
		if node == nil || sel.byName[in.Name] != nil {
			return nil, fmt.Errorf("%q is not a package of the lock or is given twice", clip(in.Name, 60))
		}
		if len(in.VulnIDs) == 0 {
			return nil, fmt.Errorf("%s has no vulnerability to clear", in.Name)
		}
		if in.Meta == nil {
			return nil, fmt.Errorf("%s has no metadata", in.Name)
		}
		s := &composerSearch{in: in, node: node, status: map[*composerCandidate]int{}, unread: map[*composerCandidate]string{},
			stay: map[*composerCandidate]composerStay{}, out: composerTargetOutcome{Name: in.Name}}
		s.cands = sel.candidates(ctx, s)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if sel.overspent() {
			return nil, errComposerSelectWork()
		}
		sel.searches = append(sel.searches, s)
		sel.byName[in.Name] = s
	}

	// The lowest clean release each package can be taken to on its own.
	wants := map[*composerSearch]func(*composerCandidate) bool{}
	for _, s := range sel.searches {
		s := s
		wants[s] = func(c *composerCandidate) bool { return c.usable() && sel.stays(s, c) == "" }
	}
	picks, err := sel.resolve(ctx, wants)
	if err != nil {
		return nil, err
	}
	var missing []*composerSearch
	for _, s := range sel.searches {
		switch p := picks[s]; {
		case p.cand != nil:
			s.choice = p.cand
		case p.incomplete != "":
			sel.drop(s, ReasonComposerFixSearchIncomplete, p.incomplete)
		default:
			// It stays where it is; the others are judged against that.
			s.excluded = true
			sel.gen++
			missing = append(missing, s)
		}
	}
	if err := sel.align(ctx); err != nil {
		return nil, err
	}
	if err := sel.explain(ctx, missing); err != nil {
		return nil, err
	}
	out := make([]composerTargetOutcome, len(sel.searches))
	for i, s := range sel.searches {
		if s.choice != nil {
			s.out.Version, s.out.Release, s.out.Checked = s.choice.rel.Version, s.choice.rel, s.checked
		}
		out[i] = s.out
	}
	return out, nil
}

// candidates lists, ascending, the releases of the package above the
// installed version that are plain versions (no pre-release, no patch
// suffix), each with what it fails of the conditions that do not depend on
// the other targets.
func (sel *composerSelection) candidates(ctx context.Context, s *composerSearch) []*composerCandidate {
	env, g := sel.env, sel.env.Graph
	series, _ := composerSeriesOfAny(s.node.ver)
	name := s.in.Name
	var rootLinks, rootConflicts []composerLink
	for _, l := range g.rootLinks() {
		if l.Name == name {
			rootLinks = append(rootLinks, l)
		}
	}
	for _, l := range g.rootConflict {
		if l.Name == name {
			rootConflicts = append(rootConflicts, l)
		}
	}
	var out []*composerCandidate
	for i, rel := range s.in.Meta.Releases {
		if i%256 == 0 && ctx.Err() != nil {
			return nil
		}
		v, ok := parseComposerVersion(rel.Version)
		if !ok || !v.plain() || !composerPlainTagRE.MatchString(rel.Version) || v.compare(s.node.ver) <= 0 {
			continue
		}
		if !sel.spend(1) {
			return out
		}
		c := &composerCandidate{rel: rel, ver: v}
		where := name + " " + rel.Version
		var err error
		for _, f := range []struct {
			what string
			src  []composerLink
			dst  *[]composerLink
		}{{"require", rel.Require, &c.require}, {"conflict", rel.Conflict, &c.conflict}, {"replace", rel.Replace, &c.replace}, {"provide", rel.Provide, &c.provide}} {
			if *f.dst, err = sel.normalized(where+" "+f.what, f.src); err != nil && c.unjudged == "" {
				c.unjudged = fmt.Sprintf("what %s declares could not be read: %v", where, clip(err.Error(), 160))
			}
		}
		ids, known := s.in.Meta.advisoryHits(v)
		mal, malKnown := env.Malware.flags(name, v)
		c.flagged = len(ids) > 0 || mal
		switch {
		case c.flagged || c.unjudged != "":
		case !known || !malKnown:
			c.unjudged = fmt.Sprintf("what Packagist lists against %s could not be read", where)
		case env.RequirePublished && !rel.PublishedOK:
			c.unjudged = fmt.Sprintf("Packagist gives no time of publication for %s, so the cooldown period composer.json sets cannot be applied", where)
		}
		if s, ok := composerSeriesOf(v); !ok || s != series {
			c.otherSeries = true
		}
		sel.staticFails(name, rootLinks, rootConflicts, c)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ver.compare(out[j].ver) < 0 })
	return out
}

// staticFails records what a candidate fails of the conditions that do not
// depend on the other targets: what composer.json requires of the package
// (and of the names the candidate stands for), the project's PHP, and the
// range extra.symfony.require gives.
func (sel *composerSelection) staticFails(name string, rootLinks, rootConflicts []composerLink, c *composerCandidate) {
	env, g := sel.env, sel.env.Graph
	where := name + " " + c.rel.Version
	for _, l := range rootLinks {
		want, ok := g.constraint(l.Constraint)
		switch {
		case c.failRequirement != "":
		case !ok:
			c.failRequirement = fmt.Sprintf("composer.json requires %s %s, a requirement that is not compared", name, clip(l.Constraint, 60))
		case !want.matches(c.ver):
			c.failRequirement = fmt.Sprintf("composer.json requires %s %s", name, clip(l.Constraint, 60))
		}
	}
	for _, l := range rootConflicts {
		if want, ok := g.constraint(l.Constraint); c.failRequirement == "" && (!ok || want.matches(c.ver)) {
			c.failRequirement = fmt.Sprintf("composer.json declares a conflict with %s %s", name, clip(l.Constraint, 60))
		}
	}
	// A conflict of composer.json with a name the candidate stands for.
	for _, decl := range append(append([]composerLink(nil), c.replace...), c.provide...) {
		for _, l := range sel.rootConflicts[decl.Name] {
			if c.failRequirement != "" {
				continue
			}
			want, ok := g.constraint(l.Constraint)
			if fits, _ := candidateDeclFits(g, decl, c.ver, want, ok); fits {
				c.failRequirement = fmt.Sprintf("composer.json declares a conflict with %s %s, which %s stands for", l.Name, clip(l.Constraint, 60), where)
			}
		}
	}
	if gaps := g.composerPHPFits(where, c.require, c.conflict, env.PHP, composerPHPName); len(gaps) > 0 {
		c.failPHP = fmt.Sprintf("%s, and the PHP of the project is %s (from %s)", gaps[0], env.PHPText, env.PHPFrom)
	}
	for _, l := range c.require {
		if c.failPHP == "" && (composerPHPName(l.Name) && l.Name != "php" || l.Name == "hhvm") && !sel.platformNames[l.Name] {
			c.failPHP = fmt.Sprintf("%s requires %s, which nothing the project has installed requires, and whether the PHP of the project has it is not known", where, l.Name)
		}
	}
	if env.HasFlex && strings.HasPrefix(name, "symfony/") && !env.Flex.matches(c.ver) {
		c.failFlex = fmt.Sprintf("extra.symfony.require of composer.json (%s) holds the symfony packages to a range it is outside", clip(env.FlexText, 60))
	}
}

// candidateDeclFits reports whether a name a candidate stands for (through
// replace or provide), at the versions it declares, meets a constraint.
// "self.version" is the candidate's own version. judged is false when either
// side is of a form that is not compared.
func candidateDeclFits(g *composerGraph, decl composerLink, ver composerVersion, want composerConstraint, wantOK bool) (fits, judged bool) {
	if !wantOK {
		return true, false
	}
	if decl.Constraint == "self.version" {
		return want.matches(ver), true
	}
	have, ok := g.constraint(decl.Constraint)
	if !ok {
		return true, false
	}
	return want.intersects(have), true
}

// reachSet are the packages reached, in the lock, from the packages the
// update is to move, worked out once for each set of them.
func (sel *composerSelection) reachSet() map[string]bool {
	if sel.reachGen != sel.gen {
		var names []string
		for _, s := range sel.searches {
			if sel.active(s) {
				names = append(names, s.in.Name)
			}
		}
		sel.reach, sel.reachGen = sel.env.Graph.reachableFrom(names), sel.gen
	}
	return sel.reach
}

// moves reports whether a package of the lock may be moved by an update that
// takes a target to the candidate c: it is itself among the packages to
// update, or composer.json does not require it directly and it is among the
// dependencies of those in the lock, or the candidate requires it. Composer
// moves the dependencies of the packages it is asked to update, except those
// composer.json requires.
func (sel *composerSelection) moves(name string, c *composerCandidate) bool {
	if t := sel.byName[name]; t != nil {
		// A package that was to be updated and is not stays where it is: it
		// has no release the update could take it to.
		return sel.active(t)
	}
	if sel.direct[name] {
		return false
	}
	if sel.reachSet()[name] {
		return true
	}
	for _, l := range c.require {
		if l.Name == name {
			return true
		}
	}
	return false
}

// stays says why the candidate c of the target s cannot be installed beside
// the packages of the lock that the update does not move, "" when it can.
// The answer is remembered for the current set of packages to update.
func (sel *composerSelection) stays(s *composerSearch, c *composerCandidate) string {
	if m, ok := s.stay[c]; ok && m.gen == sel.gen {
		return m.why
	}
	why := sel.judgeStays(s, c)
	s.stay[c] = composerStay{sel.gen, why}
	return why
}

// judgeStays checks a candidate against the packages that stay:
//
//   - each of them that requires the target has to allow the version, and
//     none may declare a conflict with it;
//   - a name the installed version stands for (replace, provide) that one of
//     them relies on still has to be supplied;
//   - none may declare a conflict with a name the candidate stands for, nor
//     be the package of a name the candidate replaces;
//   - what the candidate requires of them, or declares a conflict with, has
//     to hold at the versions they stay at.
//
// A requirement or a conflict that cannot be compared (its form, or a
// package locked at a branch) on a package that stays is a reason too: the
// candidate is the side that changes. What the root package supplies or is
// hit by is judged with the version composer.json states for it; without
// one it cannot be judged.
func (sel *composerSelection) judgeStays(s *composerSearch, c *composerCandidate) string {
	g := sel.env.Graph
	name := s.in.Name
	where := name + " " + c.rel.Version
	stays := func(n *composerLockNode) bool { return n != s.node && !sel.moves(n.pkg.Name, c) }
	at := func(n *composerLockNode) string { return n.pkg.Name + " " + n.pkg.Version }
	sel.spend(len(sel.requiredBy[name]) + len(sel.conflictedBy[name]) + len(c.require) + len(c.conflict) + len(c.replace) + len(c.provide) + 1)

	for _, d := range sel.requiredBy[name] {
		if !stays(d.node) {
			continue
		}
		want, ok := g.constraint(d.link.Constraint)
		switch {
		case !ok:
			return fmt.Sprintf("%s requires %s %s, a requirement that is not compared", at(d.node), name, clip(d.link.Constraint, 60))
		case !want.matches(c.ver):
			return fmt.Sprintf("%s requires %s %s", at(d.node), name, clip(d.link.Constraint, 60))
		}
	}
	for _, d := range sel.conflictedBy[name] {
		if !stays(d.node) {
			continue
		}
		want, ok := g.constraint(d.link.Constraint)
		switch {
		case !ok:
			return fmt.Sprintf("%s declares a conflict with %s %s, which is not compared", at(d.node), name, clip(d.link.Constraint, 60))
		case want.matches(c.ver):
			return fmt.Sprintf("%s declares a conflict with %s %s", at(d.node), name, clip(d.link.Constraint, 60))
		}
	}

	// The names the installed version stands for, which a package that stays
	// may rely on.
	declared := func(links []composerLink, n string) (composerLink, bool) {
		for _, l := range links {
			if l.Name == n {
				return l, true
			}
		}
		return composerLink{}, false
	}
	// stillSupplied reports whether a requirement of a name the installed
	// version stood for is met after the update: by the candidate, standing
	// for the name at fitting versions, or by another package of the lock
	// that stays, or the root package, known to fit. A supplier that may
	// move and one whose fit could not be told (the root package without a
	// stated version, where the fit depends on it) are not relied on.
	stillSupplied := func(link composerLink) bool {
		sel.spend(1)
		want, ok := g.constraint(link.Constraint)
		for _, links := range [][]composerLink{c.replace, c.provide} {
			if decl, has := declared(links, link.Name); has {
				if fits, judged := candidateDeclFits(g, decl, c.ver, want, ok); fits && judged {
					return true
				}
			}
		}
		for _, o := range g.suppliers(link, func(n *composerLockNode) bool { return n != s.node }) {
			if o.judged && (o.node == nil || stays(o.node)) {
				return true
			}
		}
		return false
	}
	for _, old := range append(append([]composerLink(nil), s.node.replace...), s.node.provide...) {
		for _, d := range sel.requiredBy[old.Name] {
			if stays(d.node) && !stillSupplied(d.link) {
				return fmt.Sprintf("%s requires %s %s, which %s %s stands for, and nothing that stays is known to supply it beside %s", at(d.node), old.Name, clip(d.link.Constraint, 60), name, s.in.Installed, where)
			}
		}
		for _, l := range g.rootLinks() {
			if l.Name == old.Name && !stillSupplied(l) {
				return fmt.Sprintf("composer.json requires %s %s, which %s %s stands for, and nothing that stays is known to supply it beside %s", old.Name, clip(l.Constraint, 60), name, s.in.Installed, where)
			}
		}
	}
	// The names the candidate stands for.
	for i, decl := range append(append([]composerLink(nil), c.replace...), c.provide...) {
		replaces := i < len(c.replace)
		if x := g.nodes[decl.Name]; replaces && x != nil && stays(x) {
			return fmt.Sprintf("%s replaces %s, and the lock holds %s", where, decl.Name, at(x))
		}
		if replaces {
			for _, d := range g.replaces[decl.Name] {
				switch {
				case d.node == nil:
					return fmt.Sprintf("%s replaces %s, which the root package replaces too", where, decl.Name)
				case stays(d.node):
					return fmt.Sprintf("%s replaces %s, which %s replaces too", where, decl.Name, at(d.node))
				}
			}
		}
		for _, d := range sel.conflictedBy[decl.Name] {
			if !stays(d.node) {
				continue
			}
			sel.spend(1)
			want, ok := g.constraint(d.link.Constraint)
			if fits, _ := candidateDeclFits(g, decl, c.ver, want, ok); fits {
				return fmt.Sprintf("%s declares a conflict with %s %s, which %s stands for", at(d.node), decl.Name, clip(d.link.Constraint, 60), where)
			}
		}
	}

	// What the root package supplies: its own name, and the names it
	// replaces or provides.
	rootSupplies := func(n string, want composerConstraint, ok bool) (related, fits, judged bool) {
		if n == g.rootName && n != "" {
			related = true
			switch {
			case !ok || !g.rootVersionOK || g.rootVersion.devBranch():
				fits = true
			case want.matches(g.rootVersion):
				fits, judged = true, true
			default:
				judged = true
			}
		}
		for _, decls := range [][]composerDecl{g.replaces[n], g.provides[n]} {
			for _, d := range decls {
				if d.node != nil {
					continue
				}
				related = true
				f, j := g.declFits(d, want, ok)
				if f && (j || !fits) {
					fits, judged = true, j
				} else if !f && !fits {
					judged = true
				}
			}
		}
		return related, fits, judged
	}

	for _, l := range c.require {
		if composerPlatformName(l.Name) {
			continue
		}
		want, ok := g.constraint(l.Constraint)
		x := g.nodes[l.Name]
		if x == s.node {
			continue
		}
		sel.spend(1 + len(g.replaces[l.Name]) + len(g.provides[l.Name]))
		met, heldByReplacer, unjudgedBy := false, "", ""
		switch {
		case x == nil:
		case !stays(x):
			met = true
		case !ok:
			return fmt.Sprintf("%s requires %s %s, a requirement that is not compared, and %s stays at %s", where, l.Name, clip(l.Constraint, 60), l.Name, x.pkg.Version)
		case x.ver.devBranch():
			return fmt.Sprintf("%s requires %s %s, and %s stays at the branch %s, which it cannot be compared with", where, l.Name, clip(l.Constraint, 60), l.Name, x.pkg.Version)
		case want.matches(x.ver):
			met = true
		}
		for i, decls := range [][]composerDecl{g.replaces[l.Name], g.provides[l.Name]} {
			for _, d := range decls {
				if d.node == nil || d.node == s.node || met {
					continue
				}
				if !stays(d.node) {
					met = true
					continue
				}
				switch fits, judged := g.declFits(d, want, ok); {
				case fits && judged:
					met = true
				case fits:
					unjudgedBy = at(d.node)
				case i == 0:
					heldByReplacer = at(d.node)
				}
			}
		}
		if met {
			continue
		}
		if unjudgedBy != "" {
			return fmt.Sprintf("%s requires %s %s, and whether %s, which stands for it and stays, meets that cannot be compared", where, l.Name, clip(l.Constraint, 60), unjudgedBy)
		}
		related, fits, judged := rootSupplies(l.Name, want, ok)
		switch {
		case related && fits && judged:
			continue
		case related && fits:
			return fmt.Sprintf("%s requires %s %s, which the root package stands for, and composer.json states no version the root package can be compared by", where, l.Name, clip(l.Constraint, 60))
		case related:
			return fmt.Sprintf("%s requires %s %s, and the root package, which stands for it, does not meet that", where, l.Name, clip(l.Constraint, 60))
		case x != nil:
			return fmt.Sprintf("%s requires %s %s, and %s stays at %s", where, l.Name, clip(l.Constraint, 60), l.Name, x.pkg.Version)
		case heldByReplacer != "":
			return fmt.Sprintf("%s requires %s %s, and %s, which replaces it, stays and does not meet that", where, l.Name, clip(l.Constraint, 60), heldByReplacer)
		}
		// Nothing of the lock goes by the name: Composer adds the package.
	}
	for _, l := range c.conflict {
		if composerPlatformName(l.Name) {
			continue
		}
		want, ok := g.constraint(l.Constraint)
		sel.spend(1 + len(g.replaces[l.Name]) + len(g.provides[l.Name]))
		if x := g.nodes[l.Name]; x != nil && stays(x) {
			switch {
			case !ok:
				return fmt.Sprintf("%s declares a conflict with %s %s, which is not compared, and the lock holds %s", where, l.Name, clip(l.Constraint, 60), at(x))
			case x.ver.devBranch():
				return fmt.Sprintf("%s declares a conflict with %s %s, and %s stays at the branch %s, which it cannot be compared with", where, l.Name, clip(l.Constraint, 60), l.Name, x.pkg.Version)
			case want.matches(x.ver):
				return fmt.Sprintf("%s declares a conflict with %s %s, and %s stays at %s", where, l.Name, clip(l.Constraint, 60), l.Name, x.pkg.Version)
			}
		}
		for _, decls := range [][]composerDecl{g.replaces[l.Name], g.provides[l.Name]} {
			for _, d := range decls {
				if d.node == nil || !stays(d.node) {
					continue
				}
				if fits, _ := g.declFits(d, want, ok); fits {
					return fmt.Sprintf("%s declares a conflict with %s %s, which %s stands for", where, l.Name, clip(l.Constraint, 60), at(d.node))
				}
			}
		}
		if related, fits, judged := rootSupplies(l.Name, want, ok); related && fits {
			if judged {
				return fmt.Sprintf("%s declares a conflict with %s %s, which the root package stands for", where, l.Name, clip(l.Constraint, 60))
			}
			return fmt.Sprintf("%s declares a conflict with %s %s, which the root package stands for, and composer.json states no version the root package can be compared by", where, l.Name, clip(l.Constraint, 60))
		}
	}
	return ""
}

// resolve finds, for each search asked about, the lowest candidate the
// predicate takes that the scanner reports nothing for and Packagist does not
// flag. The candidates are scanned in ascending order, the installed version
// of each package with them in every scan (see scanRound). A candidate that
// could not be judged ends the search for that package as incomplete, since
// the version it hid might have been the lowest; so does reaching the limits
// of the search.
func (sel *composerSelection) resolve(ctx context.Context, wants map[*composerSearch]func(*composerCandidate) bool) (map[*composerSearch]composerPick, error) {
	out := map[*composerSearch]composerPick{}
	order := make([]*composerSearch, 0, len(wants))
	for _, s := range sel.searches {
		if wants[s] != nil {
			order = append(order, s)
		}
	}
	for {
		// What each undecided search needs scanned next.
		pending := map[*composerSearch][]*composerCandidate{}
		var active []*composerSearch
		for _, s := range order {
			if _, decided := out[s]; decided {
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if s.distrust != "" {
				out[s] = composerPick{incomplete: s.distrust}
				continue
			}
			var need []*composerCandidate
			decided := false
			for _, c := range s.cands {
				if len(need) >= maxComposerScanFiles {
					break
				}
				if !sel.spend(1) {
					return nil, errComposerSelectWork()
				}
				if c.flagged || !wants[s](c) {
					continue
				}
				if c.unjudged != "" {
					if len(need) == 0 {
						out[s] = composerPick{incomplete: c.unjudged}
						decided = true
					}
					break
				}
				st := s.status[c]
				if st == composerScanDirty {
					continue
				}
				if st == composerScanUnknown {
					need = append(need, c)
					continue
				}
				if len(need) == 0 {
					if st == composerScanClean {
						out[s] = composerPick{cand: c}
					} else {
						out[s] = composerPick{incomplete: s.unread[c]}
					}
					decided = true
				}
				break
			}
			if sel.overspent() {
				return nil, errComposerSelectWork()
			}
			if decided {
				continue
			}
			if len(need) == 0 {
				out[s] = composerPick{}
				continue
			}
			pending[s] = need
			active = append(active, s)
		}
		if len(active) == 0 {
			return out, nil
		}
		if sel.runs >= maxComposerScanRuns || sel.used >= maxComposerCandidates {
			for _, s := range active {
				out[s] = composerPick{incomplete: fmt.Sprintf("checked %d versions of %s and reached the limit of the search with more left", s.checked, s.in.Name)}
			}
			return out, nil
		}
		if err := sel.scanRound(ctx, active, pending); err != nil {
			return nil, err
		}
	}
}

// scanRound scans the next candidates of the active searches, sharing the
// room of one scan among them, and records what it showed of each.
//
// The installed version of each package is scanned with its candidates: a
// scan in which it does not show all the vulnerabilities to clear, in which
// the scanner reported a problem comparing versions, or in which a lockfile's
// result is not the one package asked for, says nothing about the candidates
// of that package.
func (sel *composerSelection) scanRound(ctx context.Context, active []*composerSearch, pending map[*composerSearch][]*composerCandidate) error {
	capacity := maxComposerScanFiles - len(active)
	if left := maxComposerCandidates - sel.used; left < capacity {
		capacity = left
	}
	assigned := map[*composerSearch][]*composerCandidate{}
	quota := capacity / len(active)
	if quota < 1 {
		quota = 1
	}
	for capacity > 0 {
		progress := false
		for _, s := range active {
			avail := len(pending[s]) - len(assigned[s])
			take := quota
			if take > capacity {
				take = capacity
			}
			if take > avail {
				take = avail
			}
			if take > 0 {
				from := len(assigned[s])
				assigned[s] = append(assigned[s], pending[s][from:from+take]...)
				capacity -= take
				progress = true
			}
		}
		if !progress {
			break
		}
	}
	var files []composerScanFile
	n := 0
	add := func(name, version string) (string, error) {
		content, err := composerCandidateLock(name, version)
		if err != nil {
			return "", err
		}
		dir := fmt.Sprintf("c%d", n)
		n++
		files = append(files, composerScanFile{Dir: dir, Content: content})
		return dir, nil
	}
	control := map[*composerSearch]string{}
	dirOf := map[*composerCandidate]string{}
	for _, s := range active {
		if len(assigned[s]) == 0 {
			continue
		}
		dir, err := add(s.in.Name, s.in.Installed)
		if err != nil {
			return err
		}
		control[s] = dir
		for _, c := range assigned[s] {
			d, err := add(s.in.Name, c.rel.Version)
			if err != nil {
				return err
			}
			dirOf[c] = d
			sel.used++
		}
	}
	res, err := sel.scan(ctx, files)
	if err != nil {
		return err
	}
	sel.runs++
	byDir := map[string][]gemScanTarget{}
	for _, t := range res.Targets {
		d := path.Dir(t.Target)
		byDir[d] = append(byDir[d], t)
	}
	for _, s := range active {
		if len(assigned[s]) == 0 {
			continue
		}
		distrust := ""
		switch {
		case res.Warned:
			distrust = "the scan reported a problem comparing versions or its log could not be read, or its package list was cut short"
		default:
			t, why := composerScanSingle(byDir[control[s]], control[s], s.in.Name, s.in.Installed)
			if why != "" {
				distrust = "the scan of the installed version " + s.in.Installed + " of " + s.in.Name + ": " + why
			} else if missing := gemMissingIDs(t.VulnIDs, s.in.VulnIDs); len(missing) > 0 {
				distrust = fmt.Sprintf("the scan of the installed version %s of %s did not show %s, so the scans of the other versions of it cannot be relied on", s.in.Installed, s.in.Name, strings.Join(missing, ", "))
				// The installed version is the same in every scan.
				s.distrust = distrust
			}
		}
		for _, c := range assigned[s] {
			s.checked++
			if distrust != "" {
				s.status[c], s.unread[c] = composerScanUnread, distrust
				continue
			}
			t, why := composerScanSingle(byDir[dirOf[c]], dirOf[c], s.in.Name, c.rel.Version)
			switch {
			case why != "":
				s.status[c], s.unread[c] = composerScanUnread, fmt.Sprintf("the scan of %s %s: %s", s.in.Name, c.rel.Version, why)
			case len(t.VulnIDs) > 0:
				s.status[c] = composerScanDirty
			default:
				s.status[c] = composerScanClean
			}
		}
	}
	return nil
}

// composerScanSingle takes the one result a scan of a lockfile of one package
// has to have: a single result of type composer with the one package at the
// version as written. why says what is wrong when it is not.
func composerScanSingle(ts []gemScanTarget, dir, name, version string) (gemScanTarget, string) {
	switch {
	case len(ts) == 0:
		return gemScanTarget{}, "it has no result"
	case len(ts) > 1:
		return gemScanTarget{}, "it has more than one result"
	}
	t := ts[0]
	switch {
	case t.Target != composerScanTargetOf(dir):
		return gemScanTarget{}, fmt.Sprintf("its result is of %q, not %q", clip(t.Target, 60), composerScanTargetOf(dir))
	case t.Type != typeComposer:
		return gemScanTarget{}, fmt.Sprintf("its result is of type %q, not %s", clip(t.Type, 30), typeComposer)
	case len(t.Packages) != 1:
		return gemScanTarget{}, fmt.Sprintf("its result has %d packages, not one", len(t.Packages))
	case t.Packages[0].Name != name || t.Packages[0].Version != version:
		return gemScanTarget{}, fmt.Sprintf("its package is %s %s", clip(t.Packages[0].Name, 60), clip(t.Packages[0].Version, 40))
	}
	return t, ""
}

// composerMisfit is what a target's chosen release asks of another target
// that the other's chosen release does not give.
type composerMisfit struct {
	other *composerSearch
	// raise is the requirement the other has to meet; nil for a conflict (or
	// a requirement that cannot be compared), which no version of the other
	// this search looks at is known to lift.
	raise  *composerConstraint
	detail string
}

// misfit is the first requirement or conflict of the target's chosen release
// on another target that the other's chosen release does not fit, nil when
// they all fit. A conflict is looked for with the other's own name and with
// the names its chosen release stands for.
func (sel *composerSelection) misfit(s *composerSearch) *composerMisfit {
	g := sel.env.Graph
	where := s.in.Name + " " + s.choice.rel.Version
	for _, l := range s.choice.require {
		o := sel.byName[l.Name]
		if o == nil || o == s || o.choice == nil {
			continue
		}
		want, ok := g.constraint(l.Constraint)
		switch {
		case !ok:
			return &composerMisfit{other: o, detail: fmt.Sprintf("%s requires %s %s, a requirement that is not compared", where, l.Name, clip(l.Constraint, 60))}
		case !want.matches(o.choice.ver):
			w := want
			return &composerMisfit{other: o, raise: &w, detail: fmt.Sprintf("%s requires %s %s", where, l.Name, clip(l.Constraint, 60))}
		}
	}
	// A name the chosen release requires that no package of the lock goes
	// by: one of the other targets may have stood for it and, at its chosen
	// release, not do so any more.
	for _, l := range s.choice.require {
		if composerPlatformName(l.Name) || g.nodes[l.Name] != nil {
			continue
		}
		want, ok := g.constraint(l.Constraint)
		var lost *composerSearch
		met := false
		for _, decls := range [][]composerDecl{g.replaces[l.Name], g.provides[l.Name]} {
			for _, d := range decls {
				if d.node == nil {
					continue
				}
				o := sel.byName[d.node.pkg.Name]
				if o == s {
					met = true
					continue
				}
				if o == nil || o.choice == nil {
					// A package that is not taken to a chosen release
					// supplies the name as the lock declares it.
					if fits, judged := g.declFits(d, want, ok); fits && judged {
						met = true
					}
					continue
				}
				kept := false
				for _, decl := range append(append([]composerLink(nil), o.choice.replace...), o.choice.provide...) {
					if decl.Name != l.Name {
						continue
					}
					if fits, judged := candidateDeclFits(g, decl, o.choice.ver, want, ok); fits && judged {
						kept = true
					}
				}
				if kept {
					met = true
				} else if lost == nil {
					lost = o
				}
			}
		}
		if !met && lost != nil {
			return &composerMisfit{other: lost, detail: fmt.Sprintf("%s requires %s %s, which %s %s is not known to stand for", where, l.Name, clip(l.Constraint, 60), lost.in.Name, lost.choice.rel.Version)}
		}
	}
	// A name two chosen releases both replace, or that one replaces and the
	// other is.
	for _, decl := range s.choice.replace {
		for _, o := range sel.searches {
			if o == s || o.choice == nil {
				continue
			}
			if o.in.Name == decl.Name {
				return &composerMisfit{other: o, detail: fmt.Sprintf("%s replaces %s, which is updated too", where, decl.Name)}
			}
			for _, od := range o.choice.replace {
				if od.Name == decl.Name {
					return &composerMisfit{other: o, detail: fmt.Sprintf("%s replaces %s, which %s %s replaces too", where, decl.Name, o.in.Name, o.choice.rel.Version)}
				}
			}
		}
	}
	for _, l := range s.choice.conflict {
		if composerPlatformName(l.Name) {
			continue
		}
		want, ok := g.constraint(l.Constraint)
		if o := sel.byName[l.Name]; o != nil && o != s && o.choice != nil {
			switch {
			case !ok:
				return &composerMisfit{other: o, detail: fmt.Sprintf("%s declares a conflict with %s %s, which is not compared", where, l.Name, clip(l.Constraint, 60))}
			case want.matches(o.choice.ver):
				return &composerMisfit{other: o, detail: fmt.Sprintf("%s declares a conflict with %s %s, and %s is taken to %s", where, l.Name, clip(l.Constraint, 60), l.Name, o.choice.rel.Version)}
			}
		}
		for _, o := range sel.searches {
			if o == s || o.choice == nil {
				continue
			}
			for _, decl := range append(append([]composerLink(nil), o.choice.replace...), o.choice.provide...) {
				if decl.Name != l.Name {
					continue
				}
				if fits, _ := candidateDeclFits(g, decl, o.choice.ver, want, ok); fits {
					return &composerMisfit{other: o, detail: fmt.Sprintf("%s declares a conflict with %s %s, which %s %s stands for", where, l.Name, clip(l.Constraint, 60), o.in.Name, o.choice.rel.Version)}
				}
			}
		}
	}
	return nil
}

// incoming are the requirements the other targets' chosen releases have on
// the target s.
func (sel *composerSelection) incoming(s *composerSearch) []composerConstraint {
	var out []composerConstraint
	for _, o := range sel.searches {
		if o == s || o.choice == nil {
			continue
		}
		for _, l := range o.choice.require {
			if l.Name != s.in.Name {
				continue
			}
			if want, ok := sel.env.Graph.constraint(l.Constraint); ok {
				out = append(out, want)
			}
		}
	}
	return out
}

// align makes the chosen releases fit each other and the packages that
// stay. Composer holds each package it is given a version for to that
// version, so one target that requires another above its chosen release
// stops the whole update.
//
// In each round the targets are looked at by name. A target whose scans
// turned out not to be reliable loses its choice. A target whose chosen
// release does not fit the packages that stay (the set of those changes when
// a target is dropped) moves to its next clean release that does. A target
// that requires another above the release chosen for it raises that one to
// its lowest clean release that every target's requirement allows; when
// there is none, or when it declares a conflict with the other's release,
// the target itself is left to a person. What does not fit is worked out
// again after every change. The rounds are bounded: the targets that still
// do not fit at the bound are left to a person as a search that was not
// finished.
func (sel *composerSelection) align(ctx context.Context) error {
	byName := append([]*composerSearch(nil), sel.searches...)
	sort.Slice(byName, func(i, j int) bool { return byName[i].in.Name < byName[j].in.Name })
	cleared := func(s *composerSearch, v string) string {
		return fmt.Sprintf("%s %s clears %s", s.in.Name, v, strings.Join(s.in.VulnIDs, ", "))
	}
	for round := 0; ; round++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if sel.overspent() {
			return errComposerSelectWork()
		}
		changed := false
		for _, s := range byName {
			if s.choice != nil && s.distrust != "" {
				sel.drop(s, ReasonComposerFixSearchIncomplete, s.distrust)
				changed = true
			}
		}
		for _, s := range byName {
			if s.choice == nil {
				continue
			}
			if round >= maxComposerAlignRounds {
				if sel.stays(s, s.choice) != "" || sel.misfit(s) != nil {
					sel.drop(s, ReasonComposerFixSearchIncomplete, fmt.Sprintf("the versions the packages are taken to could not be made to fit each other within %d rounds", maxComposerAlignRounds))
					changed = true
				}
				continue
			}
			if why := sel.stays(s, s.choice); why != "" {
				cur := s.choice
				picks, err := sel.resolve(ctx, map[*composerSearch]func(*composerCandidate) bool{s: func(c *composerCandidate) bool {
					return c.usable() && c.ver.compare(cur.ver) > 0 && sel.stays(s, c) == ""
				}})
				if err != nil {
					return err
				}
				changed = true
				switch p := picks[s]; {
				case p.cand != nil:
					s.choice = p.cand
				case p.incomplete != "":
					sel.drop(s, ReasonComposerFixSearchIncomplete, p.incomplete)
				default:
					sel.drop(s, ReasonComposerFixConflictsWithPackage, fmt.Sprintf("%s, but %s", cleared(s, cur.rel.Version), why))
				}
			}
			for step := 0; s.choice != nil; step++ {
				sel.spend(len(s.choice.require) + len(s.choice.conflict)*(1+len(sel.searches)) + len(s.choice.replace)*len(sel.searches))
				if sel.overspent() {
					return errComposerSelectWork()
				}
				m := sel.misfit(s)
				if m == nil {
					break
				}
				changed = true
				if step >= maxComposerAlignRounds {
					sel.drop(s, ReasonComposerFixSearchIncomplete, fmt.Sprintf("%s, and the versions could not be made to fit within %d steps", m.detail, maxComposerAlignRounds))
					break
				}
				if m.raise == nil {
					sel.drop(s, ReasonComposerFixConflictsWithPackage, fmt.Sprintf("%s, but %s", cleared(s, s.choice.rel.Version), m.detail))
					break
				}
				o := m.other
				cur := o.choice
				reqs := append(sel.incoming(o), *m.raise)
				picks, err := sel.resolve(ctx, map[*composerSearch]func(*composerCandidate) bool{o: func(c *composerCandidate) bool {
					if !c.usable() || c.ver.compare(cur.ver) <= 0 || sel.stays(o, c) != "" {
						return false
					}
					for _, r := range reqs {
						if !r.matches(c.ver) {
							return false
						}
					}
					return true
				}})
				if err != nil {
					return err
				}
				switch p := picks[o]; {
				case o.distrust != "":
					// The scans of the other cannot be relied on any more:
					// it is not updated, and this one is judged again.
					sel.drop(o, ReasonComposerFixSearchIncomplete, o.distrust)
				case p.cand != nil:
					o.choice = p.cand
				case p.incomplete != "":
					sel.drop(s, ReasonComposerFixSearchIncomplete, fmt.Sprintf("%s, and whether a version of %s fits could not be told: %s", m.detail, o.in.Name, p.incomplete))
				default:
					sel.drop(s, ReasonComposerFixConflictsWithPackage, fmt.Sprintf("%s, but %s, and no fixed version of %s that the update can take fits (it is taken to %s)", cleared(s, s.choice.rel.Version), m.detail, o.in.Name, cur.rel.Version))
				}
			}
		}
		if !changed {
			return nil
		}
		if round > maxComposerAlignRounds+len(byName)+1 {
			// Past the bound a round only drops targets, so this is not
			// reached; it bounds the loop all the same.
			return fmt.Errorf("the targets of the lockfile did not settle")
		}
	}
}

// explain gives the packages that have no clean release among those the
// update can take them to their reason: the lowest clean release among the
// others tells which condition stands in the way. A release that fails more
// than one is reported by the first of: what composer.json requires, the
// packages that stay, the project's PHP, the series, and the range
// extra.symfony.require gives.
func (sel *composerSelection) explain(ctx context.Context, missing []*composerSearch) error {
	if len(missing) == 0 {
		return nil
	}
	wants := map[*composerSearch]func(*composerCandidate) bool{}
	for _, s := range missing {
		s := s
		wants[s] = func(c *composerCandidate) bool { return !c.usable() || sel.stays(s, c) != "" }
	}
	picks, err := sel.resolve(ctx, wants)
	if err != nil {
		return err
	}
	if sel.overspent() {
		return errComposerSelectWork()
	}
	for _, s := range missing {
		p := picks[s]
		ids := strings.Join(s.in.VulnIDs, ", ")
		switch {
		case p.incomplete != "":
			sel.drop(s, ReasonComposerFixSearchIncomplete, p.incomplete)
		case p.cand == nil:
			sel.drop(s, ReasonComposerFixNotFound, fmt.Sprintf("none of the %d versions checked of %s above %s is one the scanner reports nothing for and Packagist lists nothing against", s.checked, s.in.Name, s.in.Installed))
		default:
			c := p.cand
			fixed := fmt.Sprintf("%s %s clears %s", s.in.Name, c.rel.Version, ids)
			why := sel.stays(s, c)
			if sel.overspent() {
				return errComposerSelectWork()
			}
			switch {
			case c.failRequirement != "":
				sel.drop(s, ReasonComposerFixOutsideRequirement, fmt.Sprintf("%s, but %s", fixed, c.failRequirement))
			case why != "":
				sel.drop(s, ReasonComposerFixConflictsWithPackage, fmt.Sprintf("%s, but %s", fixed, why))
			case c.failPHP != "":
				sel.drop(s, ReasonComposerFixPHPUnsatisfied, fmt.Sprintf("%s, but %s", fixed, c.failPHP))
			case c.otherSeries:
				sel.drop(s, ReasonComposerFixInOtherSeries, fmt.Sprintf("%s, but it is not in the series of %s", fixed, s.in.Installed))
			default:
				sel.drop(s, ReasonComposerFixOutsideRequirement, fmt.Sprintf("%s, but %s", fixed, c.failFlex))
			}
		}
	}
	return nil
}
