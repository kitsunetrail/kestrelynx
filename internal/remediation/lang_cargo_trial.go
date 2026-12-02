package remediation

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// A crate whose advisories name no newer fix in its series (see cargoTarget)
// and that the workspace does not use directly is brought in by crates the
// workspace does use. The trials here find out, with the cargo of the work
// container, whether raising those crates in Cargo.toml and letting Cargo
// resolve the crates on the way again takes the crate to a version the
// scanner reports none of its vulnerabilities for, or out of Cargo.lock. Cargo
// applies its own rules; this program only makes the attempts and reads what
// comes back. The outcome is a hint for a person and is never proposed: the
// raised Cargo.toml is used in the trial alone.

// The outcomes of a trial for a crate.
const (
	CargoTrialGone     = "gone"      // no version of the crate from crates.io is left
	CargoTrialFixed    = "fixed"     // every version of it left is reported for none of its vulnerabilities
	CargoTrialNotFixed = "not_fixed" // a version of it left is reported for one of them
)

// Why a crate the workspace uses on the way was not raised.
const (
	CargoNotRaisedNoRelease         = "no_newer_release"               // no newer release that is neither yanked nor a pre-release
	CargoNotRaisedNoReleaseFeatures = "no_newer_release_with_features" // none of those has every feature the workspace asks of it
	CargoNotRaisedNotRewritable     = "declaration_not_rewritable"     // which declarations are its own is not known, or one has no requirement string
)

// CargoTrial is what the trials found for a crate: how the crates the
// workspace uses were raised and which crates Cargo resolved again, and what
// became of the crate.
type CargoTrial struct {
	Outcome string `json:"outcome"`
	// RustVersion is the Rust of the work container the trial ran with. Cargo
	// prefers the releases that Rust supports when a package declares no
	// rust-version, so another Rust may choose other versions.
	RustVersion string `json:"rust_version"`
	// Raised are the crates the workspace uses that were raised, with the
	// version Cargo chose, and Rewritten the requirements changed for them.
	Raised    []CargoTrialRaise `json:"raised,omitempty"`
	Rewritten []CargoTrialEdit  `json:"rewritten,omitempty"`
	// Unlock are the crates the trial named to cargo update, as
	// name@version of the original Cargo.lock.
	Unlock []string `json:"unlock"`
	// NotRaised are the crates the workspace uses on the way that could not
	// be raised, with why.
	NotRaised []CargoTrialNotRaised `json:"not_raised,omitempty"`
	// Holders are, when the crate was not fixed, the crates that depend on a
	// version of it left that is still reported.
	Holders []CargoTrialHolder `json:"holders,omitempty"`
	// WorkspacePackageRemains says, for a crate that is gone, that a package
	// of the workspace of the same name is still there.
	WorkspacePackageRemains bool `json:"workspace_package_remains,omitempty"`
	// NotFixedTogether says that a trial of every raise the unit's hints
	// found, made at once, left a reported version of the crate.
	NotFixedTogether bool `json:"not_fixed_together,omitempty"`
}

// CargoTrialRaise is a crate the workspace uses, raised from From to To.
type CargoTrialRaise struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

// CargoTrialEdit is a requirement changed in a Cargo.toml for a trial.
type CargoTrialEdit struct {
	File  string `json:"file"`
	Table string `json:"table"`
	Key   string `json:"key"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// CargoTrialNotRaised is a crate the workspace uses that was not raised.
type CargoTrialNotRaised struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// CargoTrialHolder is a crate that depends on a reported version of the crate
// after a trial. Member says it is a package of the workspace; otherwise Via
// are the crates the workspace uses that bring it in, as name@version.
type CargoTrialHolder struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	Parent        string   `json:"parent"`
	ParentVersion string   `json:"parent_version"`
	Member        bool     `json:"member,omitempty"`
	Via           []string `json:"via,omitempty"`
}

// The limits of the trials: per unit and per plan, the crates one trial
// names, and the index lookups of a plan with the bytes they may read.
const (
	maxCargoTrialsPerUnit = 24
	maxCargoTrialsPerPlan = 60
	maxCargoTrialLookups  = 40
)

// CargoTrialOptions bound the trials of a plan.
type CargoTrialOptions struct {
	// ReserveTime is how long before the deadline of the context the trials
	// stop, so that the pull request stage keeps its time.
	ReserveTime time.Duration
}

// CargoTrialUsage is what the trials of a plan did.
type CargoTrialUsage struct {
	Units, Targets, Trials, Hints int
}

// cargoTrialBudget is what is left to the trials of a plan.
type cargoTrialBudget struct {
	trials  int
	lookups int
	index   cargoIndexBudget
	rels    map[string][]CargoRelease
	failed  map[string]bool
}

// TryCargoDependents runs the trials of every Cargo unit of the plan that has
// a crate to try, within the limits, and records the hints on the crates.
// Nothing else of the plan changes.
func (u *LangUpdater) TryCargoDependents(ctx context.Context, plan *Plan, opts CargoTrialOptions) CargoTrialUsage {
	var use CargoTrialUsage
	stage := ctx
	if dl, ok := ctx.Deadline(); ok && opts.ReserveTime > 0 {
		var cancel context.CancelFunc
		stage, cancel = context.WithDeadline(ctx, dl.Add(-opts.ReserveTime))
		defer cancel()
	}
	if u.cfg.Cargo == nil || stage.Err() != nil {
		return use
	}
	spec, ok := u.cargoRuntime()
	if !ok {
		return use
	}
	b := &cargoTrialBudget{trials: maxCargoTrialsPerPlan, lookups: maxCargoTrialLookups, rels: map[string][]CargoRelease{}, failed: map[string]bool{}}
	for i := range plan.LanguageItems {
		it := &plan.LanguageItems[i]
		if it.Manager != ManagerCargo || it.Cargo == nil {
			continue
		}
		todo := cargoTrialPackages(it)
		if len(todo) == 0 {
			continue
		}
		if stage.Err() != nil || b.trials == 0 {
			break
		}
		use.Units++
		u.tryCargoUnit(stage, it, i, todo, spec, b, &use)
	}
	return use
}

// HasCargoTrials reports whether the plan has a crate to try.
func HasCargoTrials(plan *Plan) bool {
	for i := range plan.LanguageItems {
		if it := &plan.LanguageItems[i]; it.Manager == ManagerCargo && it.Cargo != nil && len(cargoTrialPackages(it)) > 0 {
			return true
		}
	}
	return false
}

// cargoTrialPackages are the crates of an item to try: manual for a fix only
// in other series, not used by the workspace directly, with a fix the
// advisories name.
func cargoTrialPackages(it *LanguageItem) []int {
	var out []int
	for i, p := range it.Packages {
		if p.Reason != ReasonCargoFixInOtherSeries || p.FixHint == nil {
			continue
		}
		if p.FixHint.Fix == nil && len(p.FixHint.Advisories) == 0 {
			continue
		}
		direct := false
		for _, o := range p.Occurrences {
			direct = direct || o.Direct
		}
		if direct || len(p.CVEs) == 0 {
			continue
		}
		out = append(out, i)
	}
	return out
}

// cargoTrialUnit is the state of the trials of one unit.
type cargoTrialUnit struct {
	u      *LangUpdater
	r      *updateRun
	it     *LanguageItem
	spec   worker.RuntimeSpec
	budget *cargoTrialBudget
	use    *CargoTrialUsage

	ws       *cargoWorkspaceInfo
	dir      string
	lock     *cargoLock
	files    []cargoFile            // the job's files as the repository has them
	manifest map[int]*cargoManifest // the manifest of each workspace package, by its index in lock
	direct   map[int]bool           // the crates of crates.io a workspace package depends on
	found    map[cargoFindingKey]scanner.Finding
	conds    scanner.ScanConditions
	trials   int
	cands    map[int]*cargoCand
	// cut says a trial of the crate being tried was not made, for a limit or
	// the time: a crate cut short gets no hint.
	cut bool
}

// cargoCand is a crate of crates.io the workspace uses that a trial may
// raise: its declarations in the Cargo.toml files and the version to raise it
// to, or why it is not raised.
type cargoCand struct {
	idx           int
	name, version string
	sites         []cargoSite
	features      []string
	to            string
	why           string
	lookupFailed  bool
	ready         bool
}

// cargoSite is a requirement string of a declaration: the repository path of
// its file and the bytes of the string there.
type cargoSite struct {
	file, table, key, req string
	span                  [2]int
}

func (s cargoSite) id() string { return fmt.Sprintf("%s\x00%d", s.file, s.span[0]) }

// cargoTrialTarget is one crate tried.
type cargoTrialTarget struct {
	pkg        *LanguagePackage
	name       string
	idx        int
	cves       map[string]bool
	vulnerable []int        // the versions of the name the original scan reports a target vulnerability for
	path       map[int]bool // the crates of crates.io from the workspace to the crate, itself included
	cands      []*cargoCand // the crates the workspace uses among them, and among the vulnerable versions
}

// tryCargoUnit runs the trials of one unit. Anything that stops the unit
// leaves its crates without a trial hint.
func (u *LangUpdater) tryCargoUnit(ctx context.Context, it *LanguageItem, n int, todo []int, spec worker.RuntimeSpec, b *cargoTrialBudget, use *CargoTrialUsage) {
	cp := *it
	r := &updateRun{u: u, it: &cp, n: n, upd: &LanguageUpdate{}, toolSpec: ToolSpec{Manager: ManagerCargo, Runtime: spec.ID}}
	tu := &cargoTrialUnit{u: u, r: r, it: it, spec: spec, budget: b, use: use, cands: map[int]*cargoCand{}}
	if !tu.load(ctx) {
		return
	}
	var targets []*cargoTrialTarget
	for _, i := range todo {
		if t := tu.target(&it.Packages[i]); t != nil {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return
	}
	tu.settleSites()
	var hinted []*cargoTrialTarget
	var runs []*cargoTrialRun
	for _, t := range targets {
		// A unit with no trial left looks nothing up.
		if ctx.Err() != nil || tu.trials >= maxCargoTrialsPerUnit || b.trials <= 0 {
			return
		}
		use.Targets++
		run, trial := tu.tryTarget(ctx, t)
		if trial == nil {
			continue
		}
		t.pkg.FixHint.CargoTrial = trial
		use.Hints++
		if trial.Outcome != CargoTrialNotFixed {
			hinted = append(hinted, t)
			runs = append(runs, run)
		}
	}
	if len(hinted) >= 2 {
		tu.together(ctx, hinted, runs)
	}
}

// load reads the files of the unit again, the workspace, Cargo.lock and the
// empty files of the build targets, and scans Cargo.lock as it is.
func (tu *cargoTrialUnit) load(ctx context.Context) bool {
	r := tu.r
	content, mode, fail := r.readRecordedSources(ctx)
	if fail != nil {
		return false
	}
	tu.dir = r.it.Source.Directory
	lockData, ok := content[pathIn(tu.dir, "Cargo.lock")]
	if !ok {
		return false
	}
	ws, fail := r.cargoWorkspace(ctx, content, mode)
	if fail != nil {
		return false
	}
	lock, err := parseCargoLock(lockData)
	if err != nil || cargoLockMismatch(lock, ws) != "" {
		return false
	}
	empties, fail := r.cargoBuildFiles(ctx, ws, content)
	if fail != nil {
		return false
	}
	tu.ws, tu.lock = ws, lock
	files := []cargoFile{{path: "Cargo.lock", role: worker.RoleLockfile, content: lockData}}
	seen := map[string]bool{}
	for _, m := range ws.members {
		rel := cargoRel(tu.dir, m.file)
		seen[rel] = true
		files = append(files, cargoFile{path: rel, role: worker.RoleManifest, content: content[m.file]})
	}
	if !seen["Cargo.toml"] {
		files = append(files, cargoFile{path: "Cargo.toml", role: worker.RoleManifest, content: content[pathIn(tu.dir, "Cargo.toml")]})
	}
	paths := make([]string, 0, len(empties))
	for p := range empties {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		files = append(files, cargoFile{path: cargoRel(tu.dir, p), role: worker.RoleEmpty})
	}
	if _, fail := cargoInputs(files); fail != nil {
		return false
	}
	tu.files = files
	r.cargoRoles = map[string]string{}
	for _, f := range files {
		r.cargoRoles[f.path] = f.role
	}
	tu.manifest, tu.direct = map[int]*cargoManifest{}, map[int]bool{}
	for _, m := range ws.members {
		i := lock.find(m.name, m.version, "")
		if i < 0 {
			return false
		}
		tu.manifest[i] = m
		for _, d := range lock.crates[i].deps {
			if lock.crates[d].registry() {
				tu.direct[d] = true
			}
		}
	}
	scan, ok := tu.scan(ctx, lockData, lock)
	if !ok {
		return false
	}
	tu.conds = scan.Conditions
	tu.found = cargoFindings(scan.Report, typeCargo)
	return true
}

// scan scans a Cargo.lock under the cycle's conditions and requires the
// result to be whole.
func (tu *cargoTrialUnit) scan(ctx context.Context, data []byte, lock *cargoLock) (scanner.FSScan, bool) {
	res, err := tu.u.cfg.Scanner.ScanFS(ctx, map[string][]byte{"Cargo.lock": data}, tu.u.cfg.Prepared)
	if err != nil || res.Report.PackagesTruncated || cargoScanGap(lock, res.Report, typeCargo) != "" {
		return res, false
	}
	return res, true
}

// target settles a crate to try: the scan of the original file must report
// every target vulnerability for it.
func (tu *cargoTrialUnit) target(p *LanguagePackage) *cargoTrialTarget {
	idx := tu.lock.find(p.Name, p.Installed, cratesIOSource)
	if idx < 0 {
		return nil
	}
	t := &cargoTrialTarget{pkg: p, name: p.Name, idx: idx, cves: map[string]bool{}}
	for _, c := range p.CVEs {
		t.cves[c.VulnID] = true
		if _, ok := tu.found[cargoFindingKey{p.Name, p.Installed, c.VulnID}]; !ok {
			return nil
		}
	}
	for _, i := range tu.lock.byName[p.Name] {
		c := tu.lock.crates[i]
		if c.registry() && tu.reported(t, c.version, tu.found) {
			t.vulnerable = append(t.vulnerable, i)
		}
	}
	t.path = tu.pathTo(idx)
	seen := map[int]bool{}
	add := func(i int) {
		if !seen[i] && tu.direct[i] {
			seen[i] = true
			t.cands = append(t.cands, tu.cand(i))
		}
	}
	for i := range t.path {
		add(i)
	}
	for _, i := range t.vulnerable {
		add(i)
	}
	sort.Slice(t.cands, func(a, b int) bool { return cargoIdxLess(tu.lock, t.cands[a].idx, t.cands[b].idx) })
	return t
}

// reported says whether a version of the target's name is reported for one
// of its target vulnerabilities in the findings.
func (tu *cargoTrialUnit) reported(t *cargoTrialTarget, version string, found map[cargoFindingKey]scanner.Finding) bool {
	for v := range t.cves {
		if _, ok := found[cargoFindingKey{t.name, version, v}]; ok {
			return true
		}
	}
	return false
}

// pathTo are the crates of crates.io on the way from the workspace packages
// to the crate at index i in the original Cargo.lock, i included.
func (tu *cargoTrialUnit) pathTo(i int) map[int]bool { return cargoPathTo(tu.lock, i) }

// cargoPathTo are the crates of crates.io of the lock on the way from the
// workspace packages to the crate at index i, i included: the crate and every
// crate that reaches it.
func cargoPathTo(l *cargoLock, i int) map[int]bool {
	parents := cargoParents(l)
	out := map[int]bool{}
	seen := map[int]bool{i: true}
	queue := []int{i}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		if l.crates[c].registry() {
			out[c] = true
		}
		for _, p := range parents[c] {
			if !seen[p] {
				seen[p] = true
				queue = append(queue, p)
			}
		}
	}
	return out
}

// cargoParents are the crates that depend on each crate of a Cargo.lock, by
// index.
func cargoParents(l *cargoLock) map[int][]int {
	out := map[int][]int{}
	for i, c := range l.crates {
		for _, d := range c.deps {
			out[d] = append(out[d], i)
		}
	}
	return out
}

func cargoIdxLess(l *cargoLock, a, b int) bool {
	ca, cb := l.crates[a], l.crates[b]
	if ca.name != cb.name {
		return ca.name < cb.name
	}
	return ca.version < cb.version
}

// cand is the candidate for the crate at index i, made once for the unit.
func (tu *cargoTrialUnit) cand(i int) *cargoCand {
	if c, ok := tu.cands[i]; ok {
		return c
	}
	cr := tu.lock.crates[i]
	c := &cargoCand{idx: i, name: cr.name, version: cr.version}
	tu.cands[i] = c
	c.sites, c.features, c.why = tu.sitesOf(i)
	return c
}

// sitesOf finds the declarations of the crate at index i: in every package
// of the workspace that depends on it, the declarations of its name that
// allow its version and no other version of the name the package depends
// on. A package of which no declaration is known to be the crate's, or one
// declaration that may be another version's, leaves the crate unraised. A
// declaration inherited from the workspace is the one of
// [workspace.dependencies].
func (tu *cargoTrialUnit) sitesOf(i int) ([]cargoSite, []string, string) {
	cr := tu.lock.crates[i]
	v, ok := parseCargoVersion(cr.version)
	if !ok {
		return nil, nil, CargoNotRaisedNotRewritable
	}
	var sites []cargoSite
	seenSite := map[string]bool{}
	features := map[string]bool{}
	pkgs := make([]int, 0, len(tu.manifest))
	for m := range tu.manifest {
		pkgs = append(pkgs, m)
	}
	sort.Ints(pkgs)
	for _, mi := range pkgs {
		m := tu.manifest[mi]
		uses := false
		var others []semver
		for _, d := range tu.lock.crates[mi].deps {
			c := tu.lock.crates[d]
			if c.name != cr.name || !c.registry() {
				continue
			}
			if d == i {
				uses = true
				continue
			}
			ov, ok := parseCargoVersion(c.version)
			if !ok {
				return nil, nil, CargoNotRaisedNotRewritable
			}
			others = append(others, ov)
		}
		if !uses {
			continue
		}
		own := 0
		for _, d := range m.deps {
			if d.pkg != cr.name || d.path != "" || d.req == "" {
				continue
			}
			in, ev := cargoReqAllows(d.req, v)
			if !ev {
				return nil, nil, CargoNotRaisedNotRewritable
			}
			if !in {
				continue
			}
			for _, ov := range others {
				if in, ev := cargoReqAllows(d.req, ov); !ev || in {
					return nil, nil, CargoNotRaisedNotRewritable
				}
			}
			s, fs, ok := tu.siteOf(m, d)
			if !ok {
				return nil, nil, CargoNotRaisedNotRewritable
			}
			// Packages that inherit one entry of the workspace share its
			// string, which is rewritten once.
			if !seenSite[s.id()] {
				seenSite[s.id()] = true
				sites = append(sites, s)
			}
			for _, f := range fs {
				features[f] = true
			}
			own++
		}
		if own == 0 {
			return nil, nil, CargoNotRaisedNotRewritable
		}
	}
	if len(sites) == 0 {
		return nil, nil, CargoNotRaisedNotRewritable
	}
	var fs []string
	for f := range features {
		fs = append(fs, f)
	}
	sort.Strings(fs)
	return sites, fs, ""
}

// siteOf is the requirement string a declaration of the package m is
// written with, and the features it asks for: for a declaration inherited
// from the workspace, those of the entry of [workspace.dependencies] with the
// declaration's own features added.
func (tu *cargoTrialUnit) siteOf(m *cargoManifest, d cargoDep) (cargoSite, []string, bool) {
	if d.wsKey == "" {
		if d.reqSpan[0] < 0 {
			return cargoSite{}, nil, false
		}
		return cargoSite{file: m.file, table: d.table, key: d.key, req: d.req, span: d.reqSpan}, d.features, true
	}
	root := tu.ws.root
	if root == nil || root.ws == nil {
		return cargoSite{}, nil, false
	}
	for _, w := range root.ws.deps {
		if w.key != d.wsKey {
			continue
		}
		if w.reqSpan[0] < 0 || w.req != d.req {
			return cargoSite{}, nil, false
		}
		fs := append(append([]string(nil), w.features...), d.features...)
		return cargoSite{file: root.file, table: w.table, key: w.key, req: w.req, span: w.reqSpan}, fs, true
	}
	return cargoSite{}, nil, false
}

// settleSites leaves unraised every candidate of a name when a requirement
// string of a crate of that name the workspace uses, a candidate or not, is
// also one of another crate's, or when which strings one of them is written
// with is not known: rewriting the string would move the other crate too.
func (tu *cargoTrialUnit) settleSites() {
	names := map[string]bool{}
	for _, c := range tu.cands {
		names[c.name] = true
	}
	idxs := make([]int, 0, len(tu.direct))
	for i := range tu.direct {
		if names[tu.lock.crates[i].name] {
			idxs = append(idxs, i)
		}
	}
	sort.Ints(idxs)
	owner := map[string]int{}
	shared := map[string]bool{}
	for _, i := range idxs {
		name := tu.lock.crates[i].name
		sites, _, why := tu.sitesOf(i)
		if why != "" {
			shared[name] = true
			continue
		}
		for _, s := range sites {
			if o, ok := owner[s.id()]; ok && o != i {
				shared[name] = true
			}
			owner[s.id()] = i
		}
	}
	for _, c := range tu.cands {
		if shared[c.name] {
			c.sites, c.why = nil, CargoNotRaisedNotRewritable
		}
	}
}

// prepare looks up the version to raise a candidate to: the newest release
// that is neither yanked nor a pre-release, newer than the version it has,
// and has every feature the workspace asks of it.
func (tu *cargoTrialUnit) prepare(ctx context.Context, c *cargoCand) {
	if c.ready {
		return
	}
	c.ready = true
	if c.why != "" {
		return
	}
	b := tu.budget
	rels, ok := b.rels[c.name]
	if !ok {
		if b.failed[c.name] || b.lookups == 0 {
			c.lookupFailed = true
			return
		}
		b.lookups--
		var err error
		rels, err = b.index.versions(ctx, tu.u.cfg.Cargo, c.name)
		if err != nil {
			b.failed[c.name] = true
			c.lookupFailed = true
			return
		}
		b.rels[c.name] = rels
	}
	cur, ok := parseCargoVersion(c.version)
	if !ok {
		c.why = CargoNotRaisedNotRewritable
		return
	}
	var best semver
	bestStr, newer := "", false
	for _, rel := range rels {
		v, ok := parseCargoVersion(rel.Version)
		if !ok || rel.Yanked || v.isPrerelease() || v.compare(cur) <= 0 {
			continue
		}
		newer = true
		if !cargoHasFeatures(rel, c.features) {
			continue
		}
		if bestStr == "" || v.compare(best) > 0 {
			best, bestStr = v, rel.Version
		}
	}
	switch {
	case bestStr != "":
		c.to = bestStr
	case newer:
		c.why = CargoNotRaisedNoReleaseFeatures
	default:
		c.why = CargoNotRaisedNoRelease
	}
}

// cargoHasFeatures says whether a release offers every feature asked of it.
// A feature written dep/feature names a dependency, or a feature that turns
// one on, before the slash.
func cargoHasFeatures(rel CargoRelease, want []string) bool {
	have := map[string]bool{}
	for _, f := range rel.Features {
		have[f] = true
	}
	deps := map[string]bool{}
	for _, d := range rel.Deps {
		deps[d.Name] = true
	}
	for _, f := range want {
		name := strings.TrimSuffix(f, "?")
		if before, _, ok := strings.Cut(f, "/"); ok {
			name = strings.TrimSuffix(before, "?")
			if have[name] || deps[name] {
				continue
			}
			return false
		}
		if !have[name] {
			return false
		}
	}
	return true
}

// cargoTrialRun is a trial that ran and whose Cargo.lock was read.
type cargoTrialRun struct {
	raise  []*cargoCand
	unlock []string
	data   []byte
	lock   *cargoLock
	found  map[cargoFindingKey]scanner.Finding
	// scanned says the scan of the result was whole and under the same
	// conditions as the scan of the original; without it nothing is judged.
	scanned bool
}

// tryTarget runs the trials of one crate and returns the hint, nil when none
// can be given, with the trial the hint is made from.
func (tu *cargoTrialUnit) tryTarget(ctx context.Context, t *cargoTrialTarget) (*cargoTrialRun, *CargoTrial) {
	tu.cut = false
	var raise []*cargoCand
	var notRaised []CargoTrialNotRaised
	for _, c := range t.cands {
		tu.prepare(ctx, c)
		if c.lookupFailed {
			return nil, nil
		}
		if c.to != "" {
			raise = append(raise, c)
			continue
		}
		notRaised = append(notRaised, CargoTrialNotRaised{Name: c.name, Version: c.version, Reason: c.why})
	}
	scope := func(raise []*cargoCand, wide bool) []int {
		set := map[int]bool{}
		for _, i := range t.vulnerable {
			set[i] = true
		}
		if wide {
			for i := range t.path {
				set[i] = true
			}
		} else {
			for _, c := range raise {
				set[c.idx] = true
			}
		}
		out := make([]int, 0, len(set))
		for i := range set {
			out = append(out, i)
		}
		sort.Slice(out, func(a, b int) bool { return cargoIdxLess(tu.lock, out[a], out[b]) })
		return out
	}
	wide := false
	narrow := scope(raise, false)
	first := tu.run(ctx, raise, narrow)
	if o := tu.outcome(first, t); o == "" || o == CargoTrialNotFixed {
		// The same trial with every crate on the way named. When that names
		// nothing more, a trial that was judged is not made again; one that
		// could not be judged is.
		wide = true
		if path := scope(raise, true); o == "" || !slices.Equal(path, narrow) {
			first = tu.run(ctx, raise, path)
		}
	}
	out := tu.outcome(first, t)
	switch out {
	case "":
		return nil, nil
	case CargoTrialNotFixed:
		if ctx.Err() != nil {
			return nil, nil
		}
		return first, &CargoTrial{Outcome: out, RustVersion: tu.spec.Version, Raised: tu.raised(first, raise), Rewritten: tu.edits(raise),
			Unlock: first.unlock, NotRaised: notRaised, Holders: tu.holders(first, t)}
	}
	best := first
	var back []*cargoCand
	for _, c := range raise {
		rest := cargoWithout(raise, c)
		run := tu.run(ctx, rest, scope(rest, wide))
		if o := tu.outcome(run, t); o == CargoTrialGone || o == CargoTrialFixed {
			back = append(back, c)
		}
	}
	final := raise
	if len(back) > 0 {
		rest := raise
		for _, c := range back {
			rest = cargoWithout(rest, c)
		}
		run := tu.run(ctx, rest, scope(rest, wide))
		if o := tu.outcome(run, t); o == CargoTrialGone || o == CargoTrialFixed {
			best, final = run, rest
		}
	}
	// A trial cut short, or the time running out while the last one ran,
	// leaves the crate without a hint.
	if tu.cut || ctx.Err() != nil {
		return nil, nil
	}
	trial := &CargoTrial{Outcome: tu.outcome(best, t), RustVersion: tu.spec.Version, Raised: tu.raised(best, final), Rewritten: tu.edits(final),
		Unlock: best.unlock, NotRaised: notRaised}
	if trial.Outcome == CargoTrialGone {
		for _, i := range best.lock.byName[t.name] {
			if best.lock.crates[i].source == "" {
				trial.WorkspacePackageRemains = true
			}
		}
	}
	return best, trial
}

func cargoWithout(cs []*cargoCand, drop *cargoCand) []*cargoCand {
	var out []*cargoCand
	for _, c := range cs {
		if c != drop {
			out = append(out, c)
		}
	}
	return out
}

// outcome judges a trial for a crate: "" when it did not run or could not be
// judged.
func (tu *cargoTrialUnit) outcome(run *cargoTrialRun, t *cargoTrialTarget) string {
	if run == nil || !run.scanned {
		return ""
	}
	left := 0
	for _, i := range run.lock.byName[t.name] {
		c := run.lock.crates[i]
		if !c.registry() {
			continue
		}
		left++
		if tu.reported(t, c.version, run.found) {
			return CargoTrialNotFixed
		}
	}
	if left == 0 {
		return CargoTrialGone
	}
	return CargoTrialFixed
}

// run makes one trial: the requirements of raise are rewritten to the
// versions chosen for them, and one cargo update names the crates at the
// indexes unlock of the original Cargo.lock. nil when it was not made (cut is
// then set when a limit or the time kept it from being made), or its result
// cannot be used.
func (tu *cargoTrialUnit) run(ctx context.Context, raise []*cargoCand, unlock []int) *cargoTrialRun {
	if len(unlock) == 0 || len(unlock) > worker.MaxCargoUnlock {
		tu.cut = true
		return nil
	}
	if tu.trials >= maxCargoTrialsPerUnit || tu.budget.trials <= 0 || ctx.Err() != nil {
		tu.cut = true
		return nil
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < minContainerTime {
		tu.cut = true
		return nil
	}
	edits := map[string][]cargoReqEdit{}
	for _, c := range raise {
		for _, s := range c.sites {
			edits[s.file] = append(edits[s.file], cargoReqEdit{span: s.span, req: cargoReqOf(c.to)})
		}
	}
	files := make([]cargoFile, len(tu.files))
	copy(files, tu.files)
	for i, f := range files {
		if f.role != worker.RoleManifest {
			continue
		}
		e := edits[pathIn(tu.dir, f.path)]
		if len(e) == 0 {
			continue
		}
		data, err := rewriteCargoReqs(f.content, e)
		if err != nil {
			return nil
		}
		files[i].content = data
	}
	inputs, fail := cargoInputs(files)
	if fail != nil {
		return nil
	}
	pkgs := make([]worker.Package, len(unlock))
	names := make([]string, len(unlock))
	for i, idx := range unlock {
		c := tu.lock.crates[idx]
		pkgs[i] = worker.Package{Name: c.name, From: c.version}
		names[i] = c.name + "@" + c.version
	}
	tu.trials++
	tu.budget.trials--
	tu.use.Trials++
	steps := []worker.Step{{ID: "trial", Op: worker.OpCargoUnlock, Packages: pkgs}}
	out, fail := tu.r.exec(ctx, worker.ManagerCargo, inputs, steps, fmt.Sprintf("trial%d", tu.trials))
	if fail != nil {
		return nil
	}
	if cargoKeptInputs(files, "the final tree", out.finalFile) != nil {
		return nil
	}
	data, ok := out.finalFile("Cargo.lock")
	if !ok {
		return nil
	}
	lock, err := parseCargoLock(data)
	if err != nil || cargoLockMismatch(lock, tu.ws) != "" || !tu.reached(lock, raise) {
		return nil
	}
	run := &cargoTrialRun{raise: raise, unlock: names, data: data, lock: lock}
	// The result is scanned even when it is the original: the conditions of
	// the scan are those of this time.
	res, ok := tu.scan(ctx, data, lock)
	if ok && res.Conditions.Equal(tu.conds) {
		run.found, run.scanned = cargoFindings(res.Report, typeCargo), true
	}
	return run
}

// reached says whether, in a trial's Cargo.lock, every package of the
// workspace that depended on a raised crate depends on a version of its name
// in the series of the version it was raised to, at that version or above,
// and, when that is another series, on none of the series it was raised from
// (the declarations of the crate were all rewritten, and no other
// declaration of the package is of that series).
func (tu *cargoTrialUnit) reached(after *cargoLock, raise []*cargoCand) bool {
	for _, c := range raise {
		to, ok := parseCargoVersion(c.to)
		from, ok2 := parseCargoVersion(c.version)
		if !ok || !ok2 {
			return false
		}
		for mi, m := range tu.manifest {
			if !cargoDependsOn(tu.lock, mi, c.idx) {
				continue
			}
			ai := after.find(m.name, m.version, "")
			if ai < 0 || cargoChosen(after, ai, c.name, c.to) == "" {
				return false
			}
			if cargoCompatible(from, to) {
				continue
			}
			// An edge in the series raised from is left only where another
			// declaration of the package was raised into that series.
			for _, d := range after.crates[ai].deps {
				dc := after.crates[d]
				v, ok := parseCargoVersion(dc.version)
				if dc.name != c.name || !dc.registry() || !ok || !cargoCompatible(v, from) {
					continue
				}
				into := false
				for _, o := range raise {
					ot, ok := parseCargoVersion(o.to)
					into = into || (o != c && o.name == c.name && ok && cargoCompatible(ot, from) && cargoDependsOn(tu.lock, mi, o.idx))
				}
				if !into {
					return false
				}
			}
		}
	}
	return true
}

// cargoReqOf is the requirement a crate is raised to a release with: the
// version without its build metadata, which a requirement does not take part
// in.
func cargoReqOf(version string) string {
	v, _, _ := strings.Cut(version, "+")
	return v
}

func cargoDependsOn(l *cargoLock, from, to int) bool {
	for _, d := range l.crates[from].deps {
		if d == to {
			return true
		}
	}
	return false
}

// cargoChosen is the version of the name the crate at index from depends on
// that the requirement a crate raised to the release to is written with
// allows; "" when there is none.
func cargoChosen(l *cargoLock, from int, name string, to string) string {
	for _, d := range l.crates[from].deps {
		c := l.crates[d]
		if c.name != name || !c.registry() {
			continue
		}
		// What the rewritten requirement allows: the series of to, from it
		// up, and no pre-release.
		v, ok := parseCargoVersion(c.version)
		if in, ev := cargoReqAllows(cargoReqOf(to), v); ok && in && ev {
			return c.version
		}
	}
	return ""
}

// raised are the crates a trial raised with the version Cargo chose for each.
func (tu *cargoTrialUnit) raised(run *cargoTrialRun, raise []*cargoCand) []CargoTrialRaise {
	var out []CargoTrialRaise
	for _, c := range raise {
		chosen := c.to
		for mi, m := range tu.manifest {
			if !cargoDependsOn(tu.lock, mi, c.idx) {
				continue
			}
			if ai := run.lock.find(m.name, m.version, ""); ai >= 0 {
				if v := cargoChosen(run.lock, ai, c.name, c.to); v != "" {
					chosen = v
					break
				}
			}
		}
		out = append(out, CargoTrialRaise{Name: c.name, From: c.version, To: chosen})
	}
	return out
}

// edits are the requirements a trial rewrote.
func (tu *cargoTrialUnit) edits(raise []*cargoCand) []CargoTrialEdit {
	var out []CargoTrialEdit
	for _, c := range raise {
		for _, s := range c.sites {
			out = append(out, CargoTrialEdit{File: s.file, Table: s.table, Key: s.key, From: s.req, To: cargoReqOf(c.to)})
		}
	}
	return out
}

// holders are the crates that depend on a reported version of the crate in
// a trial's Cargo.lock, each with the crates the workspace uses that bring it
// in.
func (tu *cargoTrialUnit) holders(run *cargoTrialRun, t *cargoTrialTarget) []CargoTrialHolder {
	l := run.lock
	parents := cargoParents(l)
	members := map[int]bool{}
	direct := map[int]bool{}
	for _, m := range tu.ws.members {
		if i := l.find(m.name, m.version, ""); i >= 0 {
			members[i] = true
			for _, d := range l.crates[i].deps {
				if l.crates[d].registry() {
					direct[d] = true
				}
			}
		}
	}
	var out []CargoTrialHolder
	for _, i := range l.byName[t.name] {
		c := l.crates[i]
		if !c.registry() || !tu.reported(t, c.version, run.found) {
			continue
		}
		for _, p := range parents[i] {
			pc := l.crates[p]
			h := CargoTrialHolder{Name: c.name, Version: c.version, Parent: pc.name, ParentVersion: pc.version}
			switch {
			case members[p]:
				h.Member = true
			case !direct[p]:
				for _, a := range cargoAncestors(l, parents, p) {
					if direct[a] {
						h.Via = append(h.Via, l.crates[a].name+"@"+l.crates[a].version)
					}
				}
				sort.Strings(h.Via)
			}
			out = append(out, h)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Version != out[b].Version {
			return out[a].Version < out[b].Version
		}
		if out[a].Parent != out[b].Parent {
			return out[a].Parent < out[b].Parent
		}
		return out[a].ParentVersion < out[b].ParentVersion
	})
	return out
}

// cargoAncestors are the crates that reach the crate at index i, i not
// included.
func cargoAncestors(l *cargoLock, parents map[int][]int, i int) []int {
	seen := map[int]bool{i: true}
	queue := []int{i}
	var out []int
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		for _, p := range parents[c] {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
				queue = append(queue, p)
			}
		}
	}
	return out
}

// together makes one trial of every raise the unit's hints found at once, and
// marks the crates it leaves reported.
func (tu *cargoTrialUnit) together(ctx context.Context, ts []*cargoTrialTarget, runs []*cargoTrialRun) {
	var raise []*cargoCand
	seenC := map[*cargoCand]bool{}
	set := map[int]bool{}
	for _, run := range runs {
		for _, c := range run.raise {
			if !seenC[c] {
				seenC[c] = true
				raise = append(raise, c)
			}
		}
		for _, n := range run.unlock {
			name, version, _ := strings.Cut(n, "@")
			if i := tu.lock.find(name, version, cratesIOSource); i >= 0 {
				set[i] = true
			}
		}
	}
	unlock := make([]int, 0, len(set))
	for i := range set {
		unlock = append(unlock, i)
	}
	sort.Slice(unlock, func(a, b int) bool { return cargoIdxLess(tu.lock, unlock[a], unlock[b]) })
	run := tu.run(ctx, raise, unlock)
	if ctx.Err() != nil {
		return
	}
	for _, t := range ts {
		if tu.outcome(run, t) == CargoTrialNotFixed {
			t.pkg.FixHint.CargoTrial.NotFixedTogether = true
		}
	}
}
