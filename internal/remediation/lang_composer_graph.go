package remediation

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// composerPlatformNameRE is the form of the names Composer takes for parts
// of the platform rather than packages: PHP and its builds, extensions,
// libraries, and Composer itself.
var composerPlatformNameRE = regexp.MustCompile(`^(?i:php(?:-64bit|-ipv6|-zts|-debug)?|hhvm|(?:ext|lib)-[a-z0-9](?:[_.-]?[a-z0-9]+)*|composer(?:-(?:plugin|runtime)-api)?)$`)

// composerPHPNameRE is the form of the platform names whose version is the
// version of PHP: php itself and the builds of it (php-64bit and the like).
var composerPHPNameRE = regexp.MustCompile(`^(?i:php(?:-64bit|-ipv6|-zts|-debug)?)$`)

func composerPlatformName(name string) bool { return composerPlatformNameRE.MatchString(name) }
func composerPHPName(name string) bool      { return composerPHPNameRE.MatchString(name) }

// Bounds of the work on the graph of one lock: the requirements and conflicts
// its packages declare, together, and the suppliers tried for them (a name
// many packages stand for is tried once for each requirement of it).
const (
	maxComposerGraphLinks = 400000
	maxComposerGraphWork  = 4000000
)

// errComposerGraphWork says the checks of a lock's graph took more work than
// one lock may.
var errComposerGraphWork = errors.New("the checks of the lock's requirements took more work than one lock may")

// composerLockNode is a package of a lock with its version read. What it
// declares of other packages is kept with the names in lower case, as
// Composer compares them.
type composerLockNode struct {
	pkg                                 *composerPackage
	ver                                 composerVersion
	require, conflict, replace, provide []composerLink
}

// composerLinks returns links with their names in lower case, which is how
// Composer compares the names of packages. Two entries for one name, or a
// constraint too long or of too many terms to be read, are refused: the
// second would be dropped silently, and the third would pass for a
// requirement of a form that is not compared.
func composerLinks(where string, links []composerLink) ([]composerLink, error) {
	if len(links) == 0 {
		return nil, nil
	}
	out := make([]composerLink, len(links))
	seen := make(map[string]bool, len(links))
	for i, l := range links {
		name := strings.ToLower(l.Name)
		if len(name) > maxPackagistNameLen {
			return nil, unsupported(ReasonUnsupportedLockfile, "%s names %s..., a name too long to be one of a package", where, clip(name, 60))
		}
		if seen[name] {
			return nil, unsupported(ReasonUnsupportedLockfile, "%s names %s twice", where, clip(name, 60))
		}
		seen[name] = true
		if composerConstraintTooLarge(l.Constraint) {
			return nil, unsupported(ReasonUnsupportedLockfile, "%s gives %s a constraint too long to be read", where, clip(name, 60))
		}
		out[i] = composerLink{Name: name, Constraint: l.Constraint}
	}
	return out, nil
}

// composerConstraintTooLarge reports whether a constraint is over the bounds
// parseComposerConstraint reads within: its length, or the number of its
// terms, counted as the parser splits them.
func composerConstraintTooLarge(s string) bool {
	if len(s) > maxComposerConstraintLen {
		return true
	}
	terms := 0
	for _, or := range composerOrSplitRE.Split(composerTrim(s), -1) {
		if terms += len(composerAndSplit(or)); terms > maxComposerConstraintTerms {
			return true
		}
	}
	return false
}

// composerDecl is a package saying it stands for another name (replace or
// provide) at a version or a range of versions. node is nil for the root
// package.
type composerDecl struct {
	node       *composerLockNode
	constraint string
}

// composerSupplier is what a requirement is met by: a package of the lock
// (node) or the root package (node nil), under its own name or as one that
// replaces or provides the name asked for.
type composerSupplier struct {
	node *composerLockNode
	// declared is true when the supplier is not the package of that name but
	// one that replaces or provides it.
	declared bool
	// judged is false when whether the versions fit could not be told (a
	// requirement or a version of a form that is not compared), and the
	// supplier was taken for one.
	judged bool
}

// composerGraph is a lock and the composer.json beside it as the packages
// and what they ask of each other. The version of every package has been
// read; the root package has one only when composer.json states it.
type composerGraph struct {
	man   *composerManifest
	nodes map[string]*composerLockNode
	order []*composerLockNode
	// rootName is the name of the root package in lower case, "" for none.
	// rootRequire, rootRequireDev and rootConflict are what composer.json
	// declares, with the names in lower case.
	rootName                                  string
	rootRequire, rootRequireDev, rootConflict []composerLink
	// replaces and provides are, by the name stood for, the packages that
	// declare it.
	replaces, provides map[string][]composerDecl
	rootVersion        composerVersion
	rootVersionOK      bool
	// parsed keeps the constraints read so far; work counts the suppliers
	// tried (see spend).
	parsed map[string]composerParsed
	work   int
}

// composerParsed is a constraint and whether it could be read.
type composerParsed struct {
	c  composerConstraint
	ok bool
}

// constraint reads a constraint, once for each distinct text.
func (g *composerGraph) constraint(s string) (composerConstraint, bool) {
	if p, ok := g.parsed[s]; ok {
		return p.c, p.ok
	}
	c, ok := parseComposerConstraint(s)
	g.parsed[s] = composerParsed{c, ok}
	return c, ok
}

// spend counts n units of work and reports whether the lock's budget is
// still not used up.
func (g *composerGraph) spend(n int) bool {
	g.work += n
	return g.work <= maxComposerGraphWork
}

// overworked is errComposerGraphWork, as a reason to leave the lock to a
// person, once the budget is used up: a check that ran out of it stopped
// early, and what it returned is not to be relied on.
func (g *composerGraph) overworked() error {
	if g.work > maxComposerGraphWork {
		return unsupported(ReasonUnsupportedLockfile, "composer.lock: %v", errComposerGraphWork)
	}
	return nil
}

// newComposerGraph reads the versions of the lock's packages and indexes what
// stands for what. A package whose version is not one Composer reads, or a
// lock with more requirements than the checks take, is refused.
func newComposerGraph(lock *composerLock, man *composerManifest) (*composerGraph, error) {
	g := &composerGraph{man: man, nodes: map[string]*composerLockNode{}, replaces: map[string][]composerDecl{}, provides: map[string][]composerDecl{},
		parsed: map[string]composerParsed{}, rootName: strings.ToLower(man.Name)}
	links := len(man.Require) + len(man.RequireDev) + len(man.Conflict) + len(man.Replace) + len(man.Provide)
	for _, p := range lock.Packages {
		links += len(p.Require) + len(p.Conflict) + len(p.Replace) + len(p.Provide)
	}
	if links > maxComposerGraphLinks {
		return nil, composerLockUnsupported("and composer.json declare %d requirements and conflicts; at most %d are checked", links, maxComposerGraphLinks)
	}
	var err error
	for _, p := range lock.Packages {
		v, ok := parseComposerVersion(p.Version)
		if !ok {
			return nil, composerLockUnsupported("has %s at %q, which is not a version that can be compared", p.Name, clip(p.Version, 40))
		}
		if len(p.Name) > maxPackagistNameLen {
			return nil, composerLockUnsupported("has a package whose name is over %d bytes", maxPackagistNameLen)
		}
		n := &composerLockNode{pkg: p, ver: v}
		where := "composer.lock: " + p.Name
		for _, f := range []struct {
			what string
			src  []composerLink
			dst  *[]composerLink
		}{{"require", p.Require, &n.require}, {"conflict", p.Conflict, &n.conflict}, {"replace", p.Replace, &n.replace}, {"provide", p.Provide, &n.provide}} {
			if *f.dst, err = composerLinks(where+" "+f.what, f.src); err != nil {
				return nil, err
			}
		}
		g.nodes[p.Name] = n
		g.order = append(g.order, n)
		for _, l := range n.replace {
			g.replaces[l.Name] = append(g.replaces[l.Name], composerDecl{n, l.Constraint})
		}
		for _, l := range n.provide {
			g.provides[l.Name] = append(g.provides[l.Name], composerDecl{n, l.Constraint})
		}
	}
	var rootReplace, rootProvide []composerLink
	for _, f := range []struct {
		what string
		src  []composerLink
		dst  *[]composerLink
	}{{"require", man.Require, &g.rootRequire}, {"require-dev", man.RequireDev, &g.rootRequireDev}, {"conflict", man.Conflict, &g.rootConflict}, {"replace", man.Replace, &rootReplace}, {"provide", man.Provide, &rootProvide}} {
		if *f.dst, err = composerLinks("composer.json: "+f.what, f.src); err != nil {
			return nil, err
		}
	}
	for _, l := range rootReplace {
		g.replaces[l.Name] = append(g.replaces[l.Name], composerDecl{nil, l.Constraint})
	}
	for _, l := range rootProvide {
		g.provides[l.Name] = append(g.provides[l.Name], composerDecl{nil, l.Constraint})
	}
	if man.HasVersion {
		g.rootVersion, g.rootVersionOK = parseComposerVersion(man.Version)
	}
	return g, nil
}

// rootLinks are what composer.json requires, for both sections.
func (g *composerGraph) rootLinks() []composerLink {
	return append(append([]composerLink(nil), g.rootRequire...), g.rootRequireDev...)
}

// all is the scope of every package of the lock; prod that of the packages
// installed without the development requirements.
func composerScopeAll(*composerLockNode) bool    { return true }
func composerScopeProd(n *composerLockNode) bool { return !n.pkg.Dev }

// declFits reports whether a declaration (replace or provide) supplies a
// requirement: the declared versions and the required ones have a version in
// common. "self.version" is the version of the declaring package. judged is
// false when either side is of a form that is not compared.
func (g *composerGraph) declFits(d composerDecl, want composerConstraint, wantOK bool) (fits, judged bool) {
	if !wantOK {
		return true, false
	}
	if d.constraint == "self.version" {
		switch {
		case d.node == nil && !g.rootVersionOK:
			return true, false
		case d.node == nil:
			return want.matches(g.rootVersion) || g.rootVersion.devBranch(), !g.rootVersion.devBranch()
		case d.node.ver.devBranch():
			return true, false
		}
		return want.matches(d.node.ver), true
	}
	have, ok := g.constraint(d.constraint)
	if !ok {
		return true, false
	}
	return want.intersects(have), true
}

// suppliers are the packages in scope that meet a requirement, and the root
// package when it does. A requirement of a platform name has none: those are
// not packages.
//
// The package of the name asked for supplies it when its version meets the
// requirement. A version that is a branch (dev-main) is taken to meet a
// requirement it cannot be compared with, since a branch may stand for
// versions through an alias the lock entry does not make comparable; such a
// supplier is not judged.
func (g *composerGraph) suppliers(link composerLink, in func(*composerLockNode) bool) []composerSupplier {
	if composerPlatformName(link.Name) {
		return nil
	}
	want, ok := g.constraint(link.Constraint)
	var out []composerSupplier
	if !g.spend(1 + len(g.replaces[link.Name]) + len(g.provides[link.Name])) {
		return nil
	}
	if n := g.nodes[link.Name]; n != nil && in(n) {
		switch {
		case !ok || n.ver.devBranch():
			out = append(out, composerSupplier{node: n})
		case want.matches(n.ver):
			out = append(out, composerSupplier{node: n, judged: true})
		}
	}
	if link.Name == g.rootName && g.rootName != "" {
		switch {
		case !ok || !g.rootVersionOK || g.rootVersion.devBranch():
			out = append(out, composerSupplier{})
		case want.matches(g.rootVersion):
			out = append(out, composerSupplier{judged: true})
		}
	}
	for _, decls := range [][]composerDecl{g.replaces[link.Name], g.provides[link.Name]} {
		for _, d := range decls {
			if d.node != nil && !in(d.node) {
				continue
			}
			if fits, judged := g.declFits(d, want, ok); fits {
				out = append(out, composerSupplier{node: d.node, declared: true, judged: judged})
			}
		}
	}
	return out
}

// composerGap is a requirement that nothing in a scope meets.
type composerGap struct {
	From string // the package that asks, "composer.json" for the root
	Link composerLink
}

func (c composerGap) String() string {
	return fmt.Sprintf("%s requires %s %s", c.From, c.Link.Name, clip(c.Link.Constraint, 60))
}

// closure checks that the requirements of the root links and of every package
// in scope are met within the scope, and that every package in scope is
// reached from the root links through requirements met in scope. Where a
// requirement has more than one supplier, all of them are reached: which one
// Composer would install is not worked out. It returns the requirements that
// are not met and the packages that are not reached, both sorted.
func (g *composerGraph) closure(roots []composerLink, in func(*composerLockNode) bool) (gaps []composerGap, unreached []string) {
	reached := map[*composerLockNode]bool{}
	var queue []*composerLockNode
	visit := func(from string, links []composerLink) {
		for _, l := range links {
			if composerPlatformName(l.Name) {
				continue
			}
			sups := g.suppliers(l, in)
			if len(sups) == 0 {
				gaps = append(gaps, composerGap{From: from, Link: l})
				continue
			}
			for _, s := range sups {
				if s.node != nil && !reached[s.node] {
					reached[s.node] = true
					queue = append(queue, s.node)
				}
			}
		}
	}
	visit("composer.json", roots)
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		visit(n.pkg.Name, n.require)
	}
	for _, n := range g.order {
		if !in(n) {
			continue
		}
		if !reached[n] {
			unreached = append(unreached, n.pkg.Name)
			// Its requirements still have to be met.
			for _, l := range n.require {
				if !composerPlatformName(l.Name) && len(g.suppliers(l, in)) == 0 {
					gaps = append(gaps, composerGap{From: n.pkg.Name, Link: l})
				}
			}
		}
	}
	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].From != gaps[j].From {
			return gaps[i].From < gaps[j].From
		}
		return gaps[i].Link.Name < gaps[j].Link.Name
	})
	sort.Strings(unreached)
	return gaps, unreached
}

// checkSections checks that the lock's two sections are what composer.json
// leads to: the packages of "packages" are those reached from "require" among
// themselves with every requirement met there, and with "packages-dev" added
// every package is reached from "require" and "require-dev" and every
// requirement is met. A lock that fails this was not resolved from this
// composer.json alone (a plugin merged other requirements in, or the lock is
// of another composer.json).
func (g *composerGraph) checkSections() error {
	gaps, unreached := g.closure(g.rootRequire, composerScopeProd)
	if err := g.overworked(); err != nil {
		return err
	}
	if len(gaps) > 0 {
		return composerLockUnsupported("does not meet a requirement among the packages installed without the development ones: %s%s", gaps[0], moreOf(len(gaps)-1))
	}
	if len(unreached) > 0 {
		return composerLockUnsupported("lists %s among the packages installed without the development ones, but nothing composer.json requires leads to it%s", unreached[0], moreOf(len(unreached)-1))
	}
	gaps, unreached = g.closure(g.rootLinks(), composerScopeAll)
	if err := g.overworked(); err != nil {
		return err
	}
	if len(gaps) > 0 {
		return composerLockUnsupported("does not meet a requirement: %s%s", gaps[0], moreOf(len(gaps)-1))
	}
	if len(unreached) > 0 {
		return composerLockUnsupported("lists %s, but nothing composer.json requires leads to it%s", unreached[0], moreOf(len(unreached)-1))
	}
	return nil
}

// moreOf is the tail of a message that names one of several things.
func moreOf(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(" (and %d more)", n)
}

// checkNames checks that no two packages go by one name: Composer installs
// one package for a name, counting the names a package replaces (not those it
// provides) as its own.
func (g *composerGraph) checkNames() error {
	if n := g.nodes[g.rootName]; n != nil && g.rootName != "" {
		return composerLockUnsupported("holds the package %s, which is the name of the root package", n.pkg.Name)
	}
	names := make([]string, 0, len(g.replaces))
	for name := range g.replaces {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var holders []string
		if n := g.nodes[name]; n != nil {
			holders = append(holders, n.pkg.Name)
		}
		if name == g.rootName && name != "" {
			holders = append(holders, "the root package")
		}
		for _, d := range g.replaces[name] {
			switch {
			case d.node == nil:
				holders = append(holders, "the root package")
			case d.node.pkg.Name != name:
				holders = append(holders, d.node.pkg.Name)
			}
		}
		if len(holders) > 1 {
			return composerLockUnsupported("holds two packages that go by the name %s: %s and %s", name, holders[0], holders[1])
		}
	}
	return nil
}

// composerClash is a conflict a package declares that a package of the lock
// is hit by.
type composerClash struct {
	From string // the package that declares the conflict, "composer.json" for the root
	Link composerLink
	With string // the package hit
}

func (c composerClash) String() string {
	return fmt.Sprintf("%s conflicts with %s %s, and the lock holds %s", c.From, c.Link.Name, clip(c.Link.Constraint, 60), c.With)
}

// clashes are the conflicts declared by the root and the packages that a
// package of the lock is hit by: the package of the name at a version in the
// range, or one that replaces or provides the name at such a version. A
// conflict with a platform name, with the root package, or of a range that
// cannot be compared is not judged here. It returns the first of them and
// how many there are.
func (g *composerGraph) clashes() (first *composerClash, count int) {
	hit := func(from string, l composerLink, n *composerLockNode) {
		if count == 0 {
			first = &composerClash{From: from, Link: l, With: n.pkg.Name + " " + n.pkg.Version}
		}
		count++
	}
	check := func(from string, self *composerLockNode, links []composerLink) {
		for _, l := range links {
			if composerPlatformName(l.Name) {
				continue
			}
			want, ok := g.constraint(l.Constraint)
			if !ok {
				continue
			}
			if !g.spend(1 + len(g.replaces[l.Name]) + len(g.provides[l.Name])) {
				return
			}
			if n := g.nodes[l.Name]; n != nil && n != self && !n.ver.devBranch() && want.matches(n.ver) {
				hit(from, l, n)
			}
			for _, decls := range [][]composerDecl{g.replaces[l.Name], g.provides[l.Name]} {
				for _, d := range decls {
					if d.node == nil || d.node == self {
						continue
					}
					if fits, judged := g.declFits(d, want, true); fits && judged {
						hit(from, l, d.node)
					}
				}
			}
		}
	}
	check("composer.json", nil, g.rootConflict)
	for _, n := range g.order {
		check(n.pkg.Name, n, n.conflict)
	}
	return first, count
}

// composerPHPGap is a requirement or a conflict on PHP that a PHP version
// does not fit, or that could not be compared with it (Unjudged).
type composerPHPGap struct {
	From     string
	Link     composerLink
	Conflict bool
	Unjudged bool
}

func (c composerPHPGap) String() string {
	verb := "requires"
	if c.Conflict {
		verb = "conflicts with"
	}
	s := fmt.Sprintf("%s %s %s %s", c.From, verb, c.Link.Name, clip(c.Link.Constraint, 60))
	if c.Unjudged {
		s += ", which is not a range a PHP version can be compared with"
	}
	return s
}

// composerPHPFits checks the requirements and conflicts of one package (or
// of the root) on the names the filter takes against a PHP version. A range
// that cannot be read is a gap too: it is not known to fit.
func (g *composerGraph) composerPHPFits(from string, require, conflict []composerLink, php composerVersion, takes func(string) bool) []composerPHPGap {
	var out []composerPHPGap
	for _, l := range require {
		if !takes(l.Name) {
			continue
		}
		c, ok := g.constraint(l.Constraint)
		if !ok || !c.matches(php) {
			out = append(out, composerPHPGap{From: from, Link: l, Unjudged: !ok})
		}
	}
	for _, l := range conflict {
		if !takes(l.Name) {
			continue
		}
		c, ok := g.constraint(l.Constraint)
		if !ok || c.matches(php) {
			out = append(out, composerPHPGap{From: from, Link: l, Conflict: true, Unjudged: !ok})
		}
	}
	return out
}

// phpGaps are the requirements and conflicts on "php", of composer.json and
// of every package of the lock, that the PHP version does not fit. Composer
// checks them all even when it updates only some packages. The builds of PHP
// (php-64bit and the like) are not looked at here: whether the project's PHP
// is one is not known, and the lock was installed with what it holds of them.
func (g *composerGraph) phpGaps(php composerVersion) []composerPHPGap {
	isPHP := func(name string) bool { return name == "php" }
	out := g.composerPHPFits("composer.json", g.rootLinks(), g.rootConflict, php, isPHP)
	for _, n := range g.order {
		out = append(out, g.composerPHPFits(n.pkg.Name, n.require, n.conflict, php, isPHP)...)
	}
	return out
}

// directNames are the names composer.json requires itself, for either
// section.
func (g *composerGraph) directNames() map[string]bool {
	out := map[string]bool{}
	for _, l := range g.rootLinks() {
		out[l.Name] = true
	}
	return out
}

// reachableFrom are the packages reached from the named packages through the
// requirements the lock's packages declare, the named ones included.
func (g *composerGraph) reachableFrom(names []string) map[string]bool {
	out := map[string]bool{}
	var queue []*composerLockNode
	for _, name := range names {
		if n := g.nodes[name]; n != nil && !out[name] {
			out[name] = true
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, l := range n.require {
			for _, s := range g.suppliers(l, composerScopeAll) {
				if s.node != nil && !out[s.node.pkg.Name] {
					out[s.node.pkg.Name] = true
					queue = append(queue, s.node)
				}
			}
		}
	}
	return out
}
