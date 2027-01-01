package remediation

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// depUnit is one shared dependency root: the same repository, base branch and
// directory, however many workloads are mapped to it.
type depUnit struct {
	key       string
	repo      string
	branch    string
	dir       string
	workloads map[string]bool
	order     []string               // workload keys in mapping order
	only      map[string][]Ecosystem // the ecosystems of the workloads whose mapping names some
	written   bool                   // a mapping of the configuration names the unit
	groups    []*findingGroup        // findings of verified scans
	unpinned  []*findingGroup        // findings of scans that did not confirm the running image
	priority  Priority
	rank      int // the best position among the planner's inputs of an image that maps to the unit
	// global are the node findings of verified scans in a global
	// node_modules, which no dependency file installs.
	global []*findingGroup
	// The Go findings are kept per running image and binary until go.mod
	// names the module they must come from (see goSelect): goPinned and
	// goUnpinned are those of verified and other scans, goBins and
	// goBinsUnpinned the binaries of those scans by entity and target.
	goPinned, goUnpinned   []srcFinding
	goBins, goBinsUnpinned map[string]*goBinary
	// The jar findings are kept per running image in the same way until the
	// pom files name the project's own archives (see mavenSelect): jarScans
	// and jarScansUnpinned are the archives of each scan.
	jarPinned, jarUnpinned     []srcFinding
	jarScans, jarScansUnpinned map[int]*jarScan
	// The Rust findings (a cargo-auditable binary's crates, or a Cargo.lock in
	// the image) are kept per running image and binary until Cargo.toml names
	// the packages they must come from (see rustSelect): rustPinned and
	// rustUnpinned are those of verified and other scans, rustBins and
	// rustBinsUnpinned the binaries of those scans by entity and target.
	rustPinned, rustUnpinned   []srcFinding
	rustBins, rustBinsUnpinned map[string]*rustBinary
	// The gem findings are placed by where the gemspec is in the running
	// image (see gemLocator) before anything is grouped: rubyApp are the
	// application's gems of verified scans, which Gemfile.lock can describe,
	// rubySide those of verified scans that are Ruby's own or of a place that
	// does not say, and rubyUnpinned all those of other scans.
	rubyApp, rubyUnpinned []srcFinding
	rubySide              []rubySideFinding
	// The Composer findings are those of the installed.json files of the
	// running images: phpPinned of verified scans, phpUnpinned of the others.
	// phpImages are the PHP versions the verified images with such findings
	// state.
	phpPinned, phpUnpinned []srcFinding
	phpImages              []phpImage
	// phpSeen are the Composer packages the verified images have a finding
	// of, whether or not the finding has a fix: which images run the
	// project is told from them.
	phpSeen []phpSeenPackage
}

// rubySideFinding is a gem finding that Gemfile.lock does not describe, with
// where its gemspec was found.
type rubySideFinding struct {
	srcFinding
	loc gemLocation
}

// dependencyPair is a manager's manifest and lockfile; lock is the file the
// packages are matched against.
type dependencyPair struct {
	manager  DependencyManager
	manifest string // package.json or pyproject.toml; empty for pip
	lock     string
	pkgType  string // the scanner result type the pair's packages are reported as
}

var dependencyPairs = []dependencyPair{
	{ManagerNpm, "package.json", "package-lock.json", typeNodePkg},
	{ManagerPnpm, "package.json", "pnpm-lock.yaml", typeNodePkg},
	{ManagerUv, "pyproject.toml", "uv.lock", typePythonPkg},
	{ManagerPip, "", "requirements.txt", typePythonPkg},
	// go.mod is what the packages are matched against; go.sum is read with
	// it as the second file, since an update changes both.
	{ManagerGo, "go.sum", "go.mod", typeGoBinary},
}

// unitsOf groups the mappings into units, in the order they first appear.
func unitsOf(ms []DependencyMapping) []*depUnit {
	var out []*depUnit
	idx := map[string]*depUnit{}
	for _, m := range ms {
		k := strings.ToLower(m.Repository) + "\x00" + m.BaseBranch + "\x00" + m.Directory
		u := idx[k]
		if u == nil {
			u = &depUnit{
				key:       "deps:" + strings.ToLower(m.Repository) + "@" + m.BaseBranch + ":" + m.Directory,
				repo:      m.Repository,
				branch:    m.BaseBranch,
				dir:       m.Directory,
				workloads: map[string]bool{},
				goBins:    map[string]*goBinary{},

				goBinsUnpinned:   map[string]*goBinary{},
				jarScans:         map[int]*jarScan{},
				jarScansUnpinned: map[int]*jarScan{},

				rustBins:         map[string]*rustBinary{},
				rustBinsUnpinned: map[string]*rustBinary{},
			}
			idx[k] = u
			out = append(out, u)
		}
		if !u.workloads[m.Workload] {
			u.workloads[m.Workload] = true
			u.order = append(u.order, m.Workload)
			if m.Ecosystems != nil {
				if u.only == nil {
					u.only = map[string][]Ecosystem{}
				}
				u.only[m.Workload] = m.Ecosystems
			}
		}
		u.written = u.written || !m.Automatic
	}
	return out
}

// resolves returns those of the workloads whose findings of the type the unit
// may be matched with.
func (u *depUnit) resolves(ws []string, typ string) []string {
	if len(u.only) == 0 || ecosystemOf(typ) == "" {
		return ws
	}
	var out []string
	for _, w := range ws {
		if only, set := u.only[w]; !set || slices.Contains(only, ecosystemOf(typ)) {
			out = append(out, w)
		}
	}
	return out
}

// workloadKey is the workload key of a service reference.
func workloadKey(s ServiceRef) string { return s.WorkloadKey() }

// languagePart builds the plan items of the dependency units: it reads each
// unit's dependency files at one commit and matches the findings of the
// workloads mapped to it. It runs after the distributed-image part and
// shares its deadline; nothing is executed and nothing is written.
func (r *run) languagePart(inputs []ImageInput) {
	cfg := r.p.cfg
	if cfg.GitHub == nil || len(cfg.Dependencies) == 0 {
		return
	}
	units := unitsOf(cfg.Dependencies)
	var active []*depUnit
	for _, u := range units {
		var pinned, global, unpinned []srcFinding
		for rank, in := range inputs {
			if in.Scan.Err != nil {
				continue
			}
			var ws []string
			for _, s := range in.Services {
				if k := workloadKey(s); u.workloads[k] && !containsString(ws, k) {
					ws = append(ws, k)
				}
			}
			if len(ws) == 0 {
				continue
			}
			entity := entityString(in.Scan.Subject.Key)
			// Only a scan that confirmed which image content it saw says
			// anything about the running image.
			verified := in.Scan.Pinned && in.Scan.Subject.Resolved
			goBins, jarScans, rustBins := u.goBins, u.jarScans, u.rustBins
			if !verified {
				goBins, jarScans, rustBins = u.goBinsUnpinned, u.jarScansUnpinned, u.rustBinsUnpinned
			}
			if len(u.resolves(ws, typeGoBinary)) > 0 {
				goBinariesOf(rank, in.Scan, goBins)
			}
			if len(u.resolves(ws, typeJar)) > 0 {
				jarPackagesOf(rank, in.Scan, jarScans)
			}
			if len(u.resolves(ws, typeCargo)) > 0 {
				rustBinariesOf(rank, in.Scan, rustBins)
			}
			// Where a gem's gemspec is decides what it can be matched with, so
			// it is told per running image, from that scan's own package list.
			var locator *gemLocator
			phpSeen := false
			for _, f := range in.Scan.Findings {
				ws := u.resolves(ws, f.Type)
				if len(ws) == 0 {
					continue
				}
				lf := srcFinding{f: f, entity: entity, workloads: ws, rank: rank}
				switch {
				case f.Type == typeComposerVendor && verified:
					u.phpPinned = append(u.phpPinned, lf)
					u.phpSeen = append(u.phpSeen, phpSeenPackage{entity: entity, name: f.Package, version: f.InstalledVer})
					if !phpSeen {
						// The PHP the image runs is what its configuration
						// states; an image built on the official php image
						// sets PHP_VERSION.
						phpSeen = true
						v, _ := envValue(in.Scan.ConfigEnv, "PHP_VERSION")
						u.phpImages = append(u.phpImages, phpImage{entity: entity, version: v, truncated: in.Scan.ConfigEnvTruncated})
					}
				case f.Type == typeComposerVendor:
					u.phpUnpinned = append(u.phpUnpinned, lf)
				case f.Type == typeGemspec && verified:
					if locator == nil {
						locator = newGemLocatorFromScan(&in.Scan)
					}
					if loc := locator.classify(f.PkgPath); loc == gemLocApp {
						u.rubyApp = append(u.rubyApp, lf)
					} else {
						u.rubySide = append(u.rubySide, rubySideFinding{lf, loc})
					}
				case f.Type == typeGemspec:
					u.rubyUnpinned = append(u.rubyUnpinned, lf)
				case f.Type == typeGoBinary && verified:
					u.goPinned = append(u.goPinned, lf)
				case f.Type == typeGoBinary:
					u.goUnpinned = append(u.goUnpinned, lf)
				case f.Type == typeJar && verified:
					u.jarPinned = append(u.jarPinned, lf)
				case f.Type == typeJar:
					u.jarUnpinned = append(u.jarUnpinned, lf)
				case isRustType(f.Type) && verified:
					u.rustPinned = append(u.rustPinned, lf)
				case isRustType(f.Type):
					u.rustUnpinned = append(u.rustUnpinned, lf)
				case verified && globalNodeFinding(f):
					global = append(global, lf)
				case verified:
					pinned = append(pinned, lf)
				default:
					unpinned = append(unpinned, lf)
				}
			}
		}
		u.groups = groupLanguageFindings(pinned, cfg.Intel)
		u.global = groupLanguageFindings(global, cfg.Intel)
		u.unpinned = groupLanguageFindings(unpinned, cfg.Intel)
		// The Go, jar, Rust and gem findings are grouped as they are only to place
		// the unit among the others.
		others := append(append(append(append(append(append([]srcFinding(nil), u.goPinned...), u.goUnpinned...), u.jarPinned...), u.jarUnpinned...), u.rustPinned...), u.rustUnpinned...)
		others = append(append(others, u.rubyApp...), u.rubyUnpinned...)
		others = append(append(others, u.phpPinned...), u.phpUnpinned...)
		for _, sf := range u.rubySide {
			others = append(others, sf.srcFinding)
		}
		goAll := groupLanguageFindings(others, cfg.Intel)
		if len(u.groups) == 0 && len(u.global) == 0 && len(u.unpinned) == 0 && len(goAll) == 0 {
			continue
		}
		u.rank = int(^uint(0) >> 1)
		for _, g := range append(append(append(append([]*findingGroup(nil), u.groups...), u.global...), u.unpinned...), goAll...) {
			if g.priority.Rank() > u.priority.Rank() {
				u.priority = g.priority
			}
			if g.rank < u.rank {
				u.rank = g.rank
			}
		}
		active = append(active, u)
	}
	// Strongest priority first; within one priority the planner's input order
	// (which callers set by their own preference) is kept.
	sort.SliceStable(active, func(i, j int) bool {
		a, b := active[i], active[j]
		if a.priority.Rank() != b.priority.Rank() {
			return a.priority.Rank() > b.priority.Rank()
		}
		return a.rank < b.rank
	})

	for _, u := range active {
		r.plan.LanguageItems = append(r.plan.LanguageItems, r.languageUnits(u)...)
	}
}

// stopReason says why no further GitHub work may start: the cycle's deadline
// has passed, or an earlier read ended the pass (rate limit, exhausted
// budgets). It is checked before each ecosystem's work and each file read.
func (r *run) stopReason() *halt {
	if err := r.ctx.Err(); err != nil {
		return &halt{ReasonCycleDeadline, err.Error()}
	}
	return r.srcHalt
}

// languageUnits plans one unit. The unit's findings are split by ecosystem
// and each part gets its own item, keyed by the manager once the files tell
// it (by the ecosystem before that): node packages are matched against an npm
// or pnpm pair, Python packages against a uv or pip pair, Go binaries against
// a go.mod, so a directory holding files of several ecosystems is several
// items, not an ambiguity. The branch is resolved and the directory listed
// once for all of them.
func (r *run) languageUnits(u *depUnit) []LanguageItem {
	var node, python []*findingGroup
	for _, g := range u.groups {
		switch g.Type {
		case typeNodePkg:
			node = append(node, g)
		case typePythonPkg:
			python = append(python, g)
		}
	}
	// The node packages of a global node_modules are in the node item, listed
	// apart from those matched against the files.
	type sub struct {
		typ            string
		groups, global []*findingGroup
	}
	var subs []sub
	if len(node) > 0 || len(u.global) > 0 {
		subs = append(subs, sub{typeNodePkg, node, u.global})
	}
	if len(python) > 0 {
		subs = append(subs, sub{typePythonPkg, python, nil})
	}
	hasGo := len(u.goPinned) > 0 || len(u.goUnpinned) > 0
	hasJar := len(u.jarPinned) > 0 || len(u.jarUnpinned) > 0
	hasRust := len(u.rustPinned) > 0 || len(u.rustUnpinned) > 0
	hasRuby := len(u.rubyApp) > 0 || len(u.rubySide) > 0 || len(u.rubyUnpinned) > 0
	hasPHP := len(u.phpPinned) > 0 || len(u.phpUnpinned) > 0

	var sha string
	var entries []github.Entry
	var srcErr error
	if (len(subs) > 0 || hasGo || hasJar || hasRust || hasRuby || hasPHP) && r.stopReason() == nil {
		gh := r.p.cfg.GitHub
		if sha, srcErr = gh.ResolveBranch(r.ctx, u.repo, u.branch); srcErr == nil {
			entries, srcErr = gh.ListDirectory(r.ctx, u.repo, sha, u.dir)
		}
	}

	newItem := func(kind string) LanguageItem {
		it := LanguageItem{
			Key:       u.key + "#" + kind,
			Workloads: append([]string(nil), u.resolves(u.order, kind)...),
			Source: SourceRecord{
				Repository: u.repo, BaseBranch: u.branch, Directory: u.dir, CommitSHA: sha,
				Origin: OriginAutomatic, Confidence: ConfidenceInferred,
			},
		}
		if u.written {
			// What a person wrote for one of the workloads stands for the
			// unit.
			it.Source.Origin, it.Source.Confidence = OriginConfig, ConfidenceAsserted
		}
		sort.Strings(it.Workloads)
		return it
	}

	var out []LanguageItem
	// A Go binary's findings belong to this source only if the directory is a
	// Go module, and then only those of the binaries built from that module:
	// an image may carry Go programs of its base image, and a directory of
	// another ecosystem says nothing about them. Go comes first, so that the
	// reads of the other ecosystems do not use up what it needs to learn the
	// module.
	var goModule string
	if _, isGo := byName(entries, "go.mod"); hasGo && srcErr == nil && isGo && r.stopReason() == nil {
		it := newItem(typeGoBinary)
		var keep bool
		var std *LanguageItem
		if goModule, keep, std = r.analyseGoUnit(&it, u, entries); keep {
			out = append(out, it)
		}
		if std != nil {
			out = append(out, *std)
		}
	}

	// A jar finding belongs to this source only if the directory is a Maven
	// project, and then only those of the project's own archives (see
	// mavenSelect).
	var reactor *mavenReactor
	_, isMaven := byName(entries, "pom.xml")
	if hasJar && srcErr == nil && isMaven && r.stopReason() == nil {
		it := newItem(typeJar)
		var keep bool
		if reactor, keep = r.analyseMavenUnit(&it, u, entries); keep {
			out = append(out, it)
		}
	}

	// A directory with a gradle.lockfile or a build script and no pom.xml is
	// a Gradle project. The application's own coordinates cannot be read from
	// it, so every jar finding is matched by name and version.
	gradleUnit := false
	_, hasLock := byName(entries, "gradle.lockfile")
	_, hasBuild := byName(entries, "build.gradle")
	_, hasBuildKts := byName(entries, "build.gradle.kts")
	if isGradle := hasLock || hasBuild || hasBuildKts; hasJar && srcErr == nil && !isMaven && isGradle && r.stopReason() == nil {
		gradleUnit = true
		it := newItem(typeJar)
		if r.analyseGradleUnit(&it, u, entries) {
			out = append(out, it)
		}
	}

	for _, s := range subs {
		it := newItem(s.typ)
		all := append(append([]*findingGroup(nil), s.groups...), s.global...)
		for _, g := range all {
			if g.priority.Rank() > it.Priority.Rank() {
				it.Priority = g.priority
			}
		}
		switch h := r.stopReason(); {
		case h != nil:
			r.deferUnit(&it, s.groups, h.reason, h.detail)
			it.Packages = append(it.Packages, globalNodePackages(s.global)...)
		case srcErr != nil:
			r.sourceFailure(&it, s.groups, srcErr, false)
			it.Packages = append(it.Packages, globalNodePackages(s.global)...)
		case len(s.groups) == 0:
			globalOnlyUnit(&it, u, s.global, entries)
		default:
			r.analyseUnit(&it, u, s.groups, s.global, entries)
		}
		out = append(out, it)
	}

	// Cargo is planned after the other ecosystems have read what they need,
	// with what is left of the budgets. A Rust finding belongs to this source only if the directory has a
	// Cargo.toml, and then only those of the binaries built from the packages
	// of its workspace (see rustSelect); a Cargo.lock in the image is matched
	// by name and version.
	var rustMembers map[string]bool
	if _, isRust := byName(entries, "Cargo.toml"); hasRust && srcErr == nil && isRust && r.stopReason() == nil {
		it := newItem(typeCargo)
		var keep bool
		if rustMembers, keep = r.analyseCargoUnit(&it, u, entries); keep {
			out = append(out, it)
		}
	}

	// Ruby is planned last, with what is left of the budgets. A gem finding
	// belongs to this source only if the directory has the files of a Bundler
	// project, whichever of the names Bundler reads they have.
	rubyDir := srcErr == nil && hasRubyFiles(entries)
	if hasVerifiedRuby := len(u.rubyApp) > 0 || len(u.rubySide) > 0; hasVerifiedRuby && (srcErr != nil || rubyDir || r.stopReason() != nil) {
		it := newItem(typeGemspec)
		keep := false
		if srcErr != nil || r.stopReason() != nil {
			// Where the findings come from is not known, but what the image
			// alone decides is kept, with the outcome of the read.
			keep = r.rubyUnread(&it, u, srcErr)
		} else {
			keep = r.analyseRubyUnit(&it, u, entries)
		}
		if keep {
			out = append(out, it)
		}
	}

	// Composer follows, in the same way: a finding of an installed.json
	// belongs to this source only if the directory has the files of a
	// Composer project.
	phpDir := srcErr == nil && hasComposerFiles(entries)
	if len(u.phpPinned) > 0 && (srcErr != nil || phpDir || r.stopReason() != nil) {
		it := newItem(typeComposerVendor)
		keep := false
		if srcErr != nil || r.stopReason() != nil {
			keep = r.composerUnread(&it, u, srcErr)
		} else {
			keep = r.analyseComposerUnit(&it, u, entries)
		}
		if keep {
			out = append(out, it)
		}
	}

	unpinned := u.unpinned
	if phpDir && len(u.phpUnpinned) > 0 {
		// The unverified scans' Composer findings are listed, not matched
		// against composer.lock.
		unpinned = append(append([]*findingGroup(nil), unpinned...), groupLanguageFindings(u.phpUnpinned, r.p.cfg.Intel)...)
	}
	if rubyDir && len(u.rubyUnpinned) > 0 {
		// The unverified scans' gem findings are listed, not matched against
		// Gemfile.lock.
		unpinned = append(append([]*findingGroup(nil), unpinned...), groupLanguageFindings(u.rubyUnpinned, r.p.cfg.Intel)...)
	}
	if goModule != "" && len(u.goUnpinned) > 0 {
		// The unverified scans' Go findings are those of binaries built from
		// the module; they are listed, not matched against go.mod.
		kept, _ := goSelect(u.goUnpinned, u.goBinsUnpinned, &goMod{module: goModule}, false)
		unpinned = append(append([]*findingGroup(nil), unpinned...), groupLanguageFindings(kept, r.p.cfg.Intel)...)
	}
	if reactor != nil && len(u.jarUnpinned) > 0 {
		// The unverified scans' jar findings are those of the project's own
		// archives; they are listed, not matched against the pom files.
		kept, _, _, _ := mavenSelect(u.jarUnpinned, u.jarScansUnpinned, reactor)
		unpinned = append(append([]*findingGroup(nil), unpinned...), groupLanguageFindings(kept, r.p.cfg.Intel)...)
	}
	if gradleUnit && len(u.jarUnpinned) > 0 {
		// The unverified scans' jar findings are listed, not matched against
		// the lockfile.
		unpinned = append(append([]*findingGroup(nil), unpinned...), groupLanguageFindings(u.jarUnpinned, r.p.cfg.Intel)...)
	}
	if rustMembers != nil && len(u.rustUnpinned) > 0 {
		// The unverified scans' Rust findings are those of binaries built from
		// the workspace's packages and of Cargo.lock files; they are listed, not
		// matched against Cargo.lock.
		kept, _, _ := rustSelect(u.rustUnpinned, u.rustBinsUnpinned, rustMembers)
		unpinned = append(append([]*findingGroup(nil), unpinned...), groupLanguageFindings(kept, r.p.cfg.Intel)...)
	}
	if len(unpinned) > 0 {
		it := newItem("unverified")
		it.Source.CommitSHA = ""
		for _, g := range unpinned {
			if g.priority.Rank() > it.Priority.Rank() {
				it.Priority = g.priority
			}
		}
		it.Category, it.Reason = CategoryNotComparable, ReasonScanNotPinned
		it.Detail = "the scan did not confirm which image content it saw, so its findings are not matched against the source"
		it.Packages = unitPackages(unpinned, "", "", "")
		if len(u.only) > 0 {
			// The item is of several ecosystems, and of the workloads that have
			// a finding in it.
			it.Workloads = nil
			for _, g := range unpinned {
				for _, from := range g.origins {
					if !slices.Contains(it.Workloads, from.Workload) {
						it.Workloads = append(it.Workloads, from.Workload)
					}
				}
			}
			sort.Strings(it.Workloads)
		}
		out = append(out, it)
	}
	return out
}

// analyseUnit reads and matches the dependency files for one ecosystem's
// findings of a unit (Go has its own, analyseGoUnit). The packages of a global
// node_modules are not matched; they are added to the item's packages with
// their own reason, and the item is classified with them once the files have
// been matched. An item that ends before that keeps the outcome of the files.
func (r *run) analyseUnit(it *LanguageItem, u *depUnit, groups, global []*findingGroup, entries []github.Entry) {
	matched := false
	defer func() {
		if !matched {
			it.Packages = append(it.Packages, globalNodePackages(global)...)
		}
	}()
	gh := r.p.cfg.GitHub
	sha := it.Source.CommitSHA
	pair, reason, detail := detectPair(entries, groups[0].Type)
	if reason != "" {
		unitManual(it, groups, reason, detail)
		return
	}
	it.Manager = pair.manager
	it.Key = u.key + "#" + string(pair.manager)

	read := func(name string) ([]byte, bool) {
		if h := r.stopReason(); h != nil {
			r.deferUnit(it, groups, h.reason, h.detail)
			return nil, false
		}
		f, err := gh.ReadFile(r.ctx, u.repo, sha, pathIn(u.dir, name))
		if err != nil {
			r.sourceFailure(it, groups, err, true)
			return nil, false
		}
		it.Source.Files = append(it.Source.Files, SourceFile{Path: f.Path, BlobSHA: f.SHA})
		return f.Content, true
	}
	var manifest []byte
	if pair.manifest != "" {
		var ok bool
		if manifest, ok = read(pair.manifest); !ok {
			return
		}
	}
	lockData, ok := read(pair.lock)
	if !ok {
		return
	}
	if pair.pkgType == typeNodePkg {
		// Where packages come from is also set outside the lockfile.
		if pair.manager == ManagerPnpm {
			// pnpm looks for pnpm-workspace.yaml in the directory and in each one
			// above it, up to the root of the repository: a file there may make
			// the directory a member of a workspace, or apply its settings. One
			// in a directory above is left to a person.
			if why, ok := r.ancestorWorkspace(it, groups, u, sha); !ok {
				return
			} else if why != "" {
				unitManual(it, groups, ReasonWorkspaceUnsupported, why)
				return
			}
			e, present := byName(entries, "pnpm-workspace.yaml")
			if !present {
				// That there is no settings file is part of what the update
				// is made from: one added later must be seen.
				it.Source.Absent = append(it.Source.Absent, pathIn(u.dir, pnpmWorkspaceName))
			}
			if present {
				if e.Type != github.EntryFile {
					unitManual(it, groups, ReasonDependencyFileUnusable, "pnpm-workspace.yaml is a "+string(e.Type))
					return
				}
				ws, ok := read("pnpm-workspace.yaml")
				if !ok {
					return
				}
				// A file of settings only makes the directory one project; a
				// workspace, or a setting that changes what is resolved, does not.
				if reason, why := pnpmWorkspaceProblem(ws); reason != "" {
					unitManual(it, groups, reason, why)
					return
				}
			}
		}
		if e, ok := byName(entries, ".npmrc"); ok {
			if e.Type != github.EntryFile {
				unitManual(it, groups, ReasonDependencyFileUnusable, ".npmrc is a "+string(e.Type))
				return
			}
			rc, ok := read(".npmrc")
			if !ok {
				return
			}
			if why := npmrcProblem(rc); why != "" {
				unitManual(it, groups, ReasonUnsupportedSource, why)
				return
			}
		}
	}

	var lock *lockfile
	var err error
	switch pair.manager {
	case ManagerNpm:
		lock, err = parseNpm(manifest, lockData)
	case ManagerPnpm:
		lock, err = parsePnpm(manifest, lockData)
	case ManagerUv:
		lock, err = parseUv(manifest, lockData)
	case ManagerPip:
		lock, err = parseRequirements(lockData)
	default:
		err = fmt.Errorf("no parser for %s", pair.manager)
	}
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			unitManual(it, groups, ue.Reason, ue.Detail)
			return
		}
		unitManual(it, groups, ReasonUnparsableSource, err.Error())
		return
	}

	// The runtime and tool versions the project declares, and the settings
	// that fetch tools, are settled before anything is matched or run.
	if !r.planToolSpec(it, u, groups, entries, pair, manifest, lockData, sha, read) {
		return
	}

	pkgs := make([]LanguagePackage, 0, len(groups))
	for _, g := range groups {
		pkgs = append(pkgs, matchPackage(lock, g))
	}
	reconcileVersions(lock, pkgs)
	it.Packages = append(pkgs, globalNodePackages(global)...)
	matched = true
	classify(it)
}

// globalOnlyUnit records a node item whose findings are all in a global
// node_modules. The files are not read; the item is named after the pair the
// directory has, as an analysed one is, so that the plan names its lockfile. A
// directory without one usable pair keeps that outcome.
func globalOnlyUnit(it *LanguageItem, u *depUnit, global []*findingGroup, entries []github.Entry) {
	it.Packages = globalNodePackages(global)
	pair, reason, detail := detectPair(entries, typeNodePkg)
	if reason != "" {
		it.Category, it.Reason, it.Detail = CategoryManual, reason, detail
		return
	}
	it.Manager = pair.manager
	it.Key = u.key + "#" + string(pair.manager)
	classify(it)
}

// analyseGoUnit plans the Go item of a unit whose directory has a go.mod:
// it reads go.mod for the module, keeps the findings of the binaries built
// from it (goSelect), and matches the module's own dependencies against
// go.mod, the standard library apart. Until go.mod has been read the module
// is not known, so an outcome reached before that (a failed read, a go.mod
// that does not parse) carries every Go finding of the unit. A workspace
// (go.work here or above) or a vendor directory sends the unit to a person;
// their absence is recorded, since one added later changes what an update is
// made from. The Go release an update runs with is chosen when it runs.
//
// The standard library's findings are an item of their own when the module's
// dependencies have findings too: they are fixed by building with a newer
// Go, which no pull request of go.mod does, and stay to be read when the
// module's item becomes one.
//
// It returns the module go.mod declares ("" when it was not read), whether
// the unit has an item (none when no finding comes from a binary built from
// the module) and the standard library's own item.
func (r *run) analyseGoUnit(it *LanguageItem, u *depUnit, entries []github.Entry) (string, bool, *LanguageItem) {
	gh := r.p.cfg.GitHub
	sha := it.Source.CommitSHA
	intel := r.p.cfg.Intel
	all := groupLanguageFindings(u.goPinned, intel)
	setPriority := func(gs []*findingGroup) { setPriorityOf(it, gs) }
	setPriority(all)
	it.Manager = ManagerGo
	it.Key = u.key + "#" + string(ManagerGo)
	read := func(groups []*findingGroup, name string) ([]byte, bool) {
		if e, _ := byName(entries, name); e.Type != github.EntryFile {
			unitManual(it, groups, ReasonDependencyFileUnusable, name+" is a "+string(e.Type))
			return nil, false
		}
		if h := r.stopReason(); h != nil {
			r.deferUnit(it, groups, h.reason, h.detail)
			return nil, false
		}
		f, err := gh.ReadFile(r.ctx, u.repo, sha, pathIn(u.dir, name))
		if err != nil {
			r.sourceFailure(it, groups, err, true)
			return nil, false
		}
		it.Source.Files = append(it.Source.Files, SourceFile{Path: f.Path, BlobSHA: f.SHA})
		return f.Content, true
	}
	refuse := func(groups []*findingGroup, err error) {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			unitManual(it, groups, ue.Reason, ue.Detail)
			return
		}
		unitManual(it, groups, ReasonUnparsableSource, err.Error())
	}
	keepAll := len(all) > 0

	modData, ok := read(all, "go.mod")
	if !ok {
		return "", keepAll, nil
	}
	gm, err := parseGoMod(modData)
	if err != nil {
		refuse(all, err)
		return "", keepAll, nil
	}

	kept, why := goSelect(u.goPinned, u.goBins, gm, true)
	groups := groupLanguageFindings(kept, intel)
	if len(groups) == 0 {
		return gm.module, false, nil
	}
	setPriority(groups)
	it.GoBuiltWith = goBuiltWith(u.goBins, gm.module)
	if why != "" {
		unitManual(it, groups, ReasonGoBinaryNotFromSource, why)
		return gm.module, true, nil
	}

	if _, present := byName(entries, "go.sum"); !present {
		unitManual(it, groups, ReasonDependencyFilesNotFound, "the directory has go.mod but no go.sum")
		return gm.module, true, nil
	}
	sumData, ok := read(groups, "go.sum")
	if !ok {
		return gm.module, true, nil
	}
	if err := checkGoSum(sumData); err != nil {
		refuse(groups, err)
		return gm.module, true, nil
	}
	if err := goModRefusal(gm); err != nil {
		refuse(groups, err)
		return gm.module, true, nil
	}
	lock, err := goLockfile(gm)
	if err != nil {
		refuse(groups, err)
		return gm.module, true, nil
	}

	for _, name := range []string{"go.work", "vendor"} {
		if _, found := byName(entries, name); found {
			unitManual(it, groups, ReasonWorkspaceUnsupported, pathIn(u.dir, name)+" exists; a Go workspace or a vendor directory is not handled")
			return gm.module, true, nil
		}
		it.Source.Absent = append(it.Source.Absent, pathIn(u.dir, name))
	}
	if found, ok := r.ancestorFile(it, groups, u, sha, "go.work"); !ok {
		return gm.module, true, nil
	} else if found != "" {
		unitManual(it, groups, ReasonWorkspaceUnsupported, found+" exists; a Go workspace applies to the modules below it and is not handled")
		return gm.module, true, nil
	}

	mods, stdlib := goSplit(groups)
	var std *LanguageItem
	if len(mods) > 0 && len(stdlib) > 0 {
		s := *it
		s.Key = it.Key + "-" + goStdlib
		s.Source.Files = append([]SourceFile(nil), it.Source.Files...)
		s.Source.Absent = append([]string(nil), it.Source.Absent...)
		s.Packages = nil
		for _, g := range stdlib {
			s.Packages = append(s.Packages, goStdlibPackage(g))
		}
		setPriorityOf(&s, stdlib)
		classify(&s)
		std = &s
		setPriority(mods)
		stdlib = nil
	}
	pkgs := make([]LanguagePackage, 0, len(groups))
	for _, g := range mods {
		p := matchPackage(lock, g)
		if p.Action == ActionUpdate {
			if why := goMajorProblem(g.Name, p.Installed, p.SelectionLowerBound); why != "" {
				p.SelectionLowerBound = ""
				manualPackage(&p, ReasonFixInOtherMajor, why)
			}
		}
		pkgs = append(pkgs, p)
	}
	reconcileVersions(lock, pkgs)
	for _, g := range stdlib {
		pkgs = append(pkgs, goStdlibPackage(g))
	}
	it.Packages = pkgs
	classify(it)
	return gm.module, true, std
}

// setPriorityOf sets an item's priority to the strongest of its groups'.
func setPriorityOf(it *LanguageItem, gs []*findingGroup) {
	it.Priority = ""
	for _, g := range gs {
		if g.priority.Rank() > it.Priority.Rank() {
			it.Priority = g.priority
		}
	}
}

// ancestorWorkspace looks for a pnpm-workspace.yaml in each directory above
// the unit's, up to the repository root. It returns a description when one
// exists. The directories without one are recorded on the item as places the
// file was looked for and not found. ok is false when a listing failed and the
// item has been given its outcome.
func (r *run) ancestorWorkspace(it *LanguageItem, groups []*findingGroup, u *depUnit, sha string) (why string, ok bool) {
	found, ok := r.ancestorFile(it, groups, u, sha, pnpmWorkspaceName)
	if found != "" {
		why = fmt.Sprintf("%s has a pnpm-workspace.yaml, which pnpm applies to this directory (it may be a member of a workspace)", found)
	}
	return why, ok
}

// ancestorFile looks for a file of the given name in each directory above
// the unit's, up to the repository root, and returns the path of the first
// one found. The directories without one are recorded on the item as places
// the file was looked for and not found. ok is false when a listing failed
// and the item has been given its outcome.
func (r *run) ancestorFile(it *LanguageItem, groups []*findingGroup, u *depUnit, sha, name string) (found string, ok bool) {
	for dir := u.dir; dir != "." && dir != ""; {
		parent := path.Dir(dir)
		if parent == "" || parent == "/" {
			parent = "."
		}
		dir = parent
		if h := r.stopReason(); h != nil {
			r.deferUnit(it, groups, h.reason, h.detail)
			return "", false
		}
		entries, err := r.p.cfg.GitHub.ListDirectory(r.ctx, u.repo, sha, dir)
		switch {
		case errors.Is(err, github.ErrNotFound):
			entries = nil
		case err != nil:
			r.sourceFailure(it, groups, err, false)
			return "", false
		}
		if _, found := byName(entries, name); found {
			return pathIn(dir, name), true
		}
		it.Source.Absent = append(it.Source.Absent, pathIn(dir, name))
	}
	return "", true
}

// classify sets the category of an analysed unit from its packages: a unit
// with any package that has a target is a candidate, one with only range
// requirements expects a rebuild, and the rest is manual. Packages that need
// a person stay listed in the unit with their reasons.
func classify(it *LanguageItem) {
	total := len(it.Packages)
	upd, reb := it.Count(ActionUpdate), it.Count(ActionRebuildExpected)
	switch {
	case upd > 0:
		it.Category, it.Reason = CategoryDependencyUpdateCandidate, ReasonUpdateCandidateInSource
		it.Detail = fmt.Sprintf("%d of %d packages have a target version in the dependency files; the update and its post-update check were not run", upd, total)
	case reb > 0:
		it.Category, it.Reason = CategoryRebuildExpected, ReasonRangeAllowsFix
		it.Detail = fmt.Sprintf("%d of %d packages are given as version ranges that allow the fix; rebuilding the image is expected to take it", reb, total)
	default:
		it.Category, it.Reason = CategoryManual, ReasonPackagesManual
		it.Detail = fmt.Sprintf("none of the %d packages can be proposed", total)
		if first := it.Packages[0].Reason; first != "" {
			same := true
			for _, p := range it.Packages {
				same = same && p.Reason == first
			}
			if same {
				it.Reason = first
			}
		}
	}
}

// ReasonPackagesManual is the reason of an analysed unit none of whose
// packages can be proposed, when they differ in why.
const ReasonPackagesManual Reason = "packages_need_manual_update"

// unitManual records a unit whose files cannot be used, listing its packages
// as manual with the same reason.
func unitManual(it *LanguageItem, gs []*findingGroup, reason Reason, detail string) {
	it.Category, it.Reason, it.Detail = CategoryManual, reason, detail
	it.Packages = unitPackages(gs, ActionManual, reason, detail)
}

// deferUnit records a unit left undone.
func (r *run) deferUnit(it *LanguageItem, gs []*findingGroup, reason Reason, detail string) {
	it.Category, it.Reason, it.Detail = CategoryDeferred, reason, detail
	it.Packages = unitPackages(gs, "", "", "")
}

// unitPackages lists the running packages of a unit that could not be
// matched, with the action and reason shared by all of them.
func unitPackages(gs []*findingGroup, action PackageAction, reason Reason, detail string) []LanguagePackage {
	out := make([]LanguagePackage, 0, len(gs))
	for _, g := range gs {
		p := LanguagePackage{Name: g.Name, Ecosystem: g.Type, Installed: g.Installed, CVEs: g.cves, Origins: g.origins, Action: action, Reason: reason, Detail: detail}
		if g.Type == typePythonPkg {
			p.Normalized = normalizePyName(g.Name)
		}
		out = append(out, p)
	}
	return out
}

// detectPair finds the one manager whose files are in the directory. Only the
// directory itself is looked at: no other location is searched, and several
// pairs are never ranked. A file that is not a regular file (a symlink, a
// submodule, a directory) is not read.
func detectPair(entries []github.Entry, pkgType string) (dependencyPair, Reason, string) {
	byName := map[string]github.Entry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	var pairs []dependencyPair
	for _, p := range dependencyPairs {
		if p.pkgType == pkgType {
			pairs = append(pairs, p)
		}
	}
	var bad []string
	for _, p := range pairs {
		for _, n := range []string{p.manifest, p.lock} {
			if e, ok := byName[n]; ok && n != "" && e.Type != github.EntryFile {
				bad = append(bad, fmt.Sprintf("%s is a %s", n, e.Type))
			}
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return dependencyPair{}, ReasonDependencyFileUnusable, strings.Join(bad, "; ")
	}
	var found []dependencyPair
	for _, p := range pairs {
		_, hasLock := byName[p.lock]
		_, hasManifest := byName[p.manifest]
		if hasLock && (p.manifest == "" || hasManifest) {
			found = append(found, p)
		}
	}
	switch len(found) {
	case 0:
		return dependencyPair{}, ReasonDependencyFilesNotFound, "the directory has none of: " + noPairText[pkgType]
	case 1:
		return found[0], "", ""
	}
	var names []string
	for _, p := range found {
		names = append(names, p.lock)
	}
	return dependencyPair{}, ReasonAmbiguousDependencyFile, "the directory holds more than one set of dependency files for the same ecosystem: " + strings.Join(names, ", ")
}

var noPairText = map[string]string{
	typeNodePkg:   "package.json with package-lock.json, package.json with pnpm-lock.yaml",
	typePythonPkg: "pyproject.toml with uv.lock, requirements.txt",
	typeGoBinary:  "go.mod with go.sum",
}

// byName finds a directory entry.
func byName(entries []github.Entry, name string) (github.Entry, bool) {
	for _, e := range entries {
		if e.Name == name {
			return e, true
		}
	}
	return github.Entry{}, false
}

// npmrcProblem returns why an .npmrc cannot be accepted: it points package
// downloads somewhere other than the public npm registry, or it has a line
// the plan cannot interpret (a section, a malformed quote, an escape). It
// reads the ini syntax npm does for the keys and values it looks at: keys and
// values may be quoted, ";" and "#" start comments, also after a value.
// Only the registry settings (registry= and @scope:registry=) are checked;
// credentials and other settings do not change where a package comes from.
func npmrcProblem(content []byte) string {
	// npm's ini parser breaks lines at CRLF, LF and a lone CR alike.
	for i, raw := range iniLines(string(content)) {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			return fmt.Sprintf(".npmrc line %d starts a section, which is not interpreted", i+1)
		}
		k, v, hasValue, ok := iniLine(line)
		if !ok {
			return fmt.Sprintf(".npmrc line %d cannot be interpreted", i+1)
		}
		if k != "registry" && !(strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry")) {
			continue
		}
		if !hasValue || strings.TrimRight(v, "/") != "https://"+publicNpmHost {
			return ".npmrc sets " + k + " to a registry other than the public npm registry"
		}
	}
	return ""
}

// iniLines splits ini text at "\r\n", "\n" and a lone "\r".
func iniLines(s string) []string {
	return strings.FieldsFunc(strings.ReplaceAll(s, "\r\n", "\n"), func(r rune) bool { return r == '\n' || r == '\r' })
}

// iniLine splits one non-blank, non-comment line of an ini file into a key
// and a value. ok is false for a line that is malformed or uses a feature
// (backslash escapes outside quotes) the plan does not interpret.
func iniLine(line string) (key, val string, hasValue, ok bool) {
	i := 0
	switch line[0] {
	case '"', '\'':
		k, n, ok := iniQuoted(line)
		if !ok {
			return "", "", false, false
		}
		// npm unquotes a quoted key further when it still looks quoted; a key
		// that holds quotes or escapes after one unquoting is not interpreted.
		if strings.ContainsAny(k, "\\\"'") {
			return "", "", false, false
		}
		key, i = k, n
	default:
		j := strings.IndexAny(line, "=;#")
		if j < 0 {
			j = len(line)
		}
		key = strings.TrimSpace(line[:j])
		if key == "" || strings.ContainsAny(key, "\\\"'") {
			return "", "", false, false
		}
		i = j
	}
	rest := strings.TrimSpace(line[i:])
	if rest == "" || rest[0] == ';' || rest[0] == '#' {
		return key, "", false, true
	}
	if rest[0] != '=' {
		return "", "", false, false
	}
	rest = strings.TrimSpace(rest[1:])
	if rest == "" {
		return key, "", true, true
	}
	if rest[0] == '"' || rest[0] == '\'' {
		v, n, ok := iniQuoted(rest)
		if !ok {
			return "", "", false, false
		}
		if tail := strings.TrimSpace(rest[n:]); tail != "" && tail[0] != ';' && tail[0] != '#' {
			return "", "", false, false
		}
		return key, v, true, true
	}
	if j := strings.IndexAny(rest, ";#"); j >= 0 {
		rest = rest[:j]
	}
	if strings.Contains(rest, "\\") {
		return "", "", false, false
	}
	return key, strings.TrimSpace(rest), true, true
}

// iniQuoted reads a quoted string at the start of s: double quotes take
// JSON-style escapes, single quotes are literal. n is the length consumed.
func iniQuoted(s string) (val string, n int, ok bool) {
	q := s[0]
	for j := 1; j < len(s); j++ {
		switch {
		case s[j] == '\\' && q == '"':
			j++
		case s[j] == q:
			if q == '\'' {
				return s[1:j], j + 1, true
			}
			v, err := strconv.Unquote(s[:j+1])
			return v, j + 1, err == nil
		}
	}
	return "", 0, false
}

func pathIn(dir, name string) string {
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

// sourceFailure maps a GitHub error to the unit's outcome. Rate limiting, an
// exhausted budget and a dead context stop all further reads in the pass and
// defer the rest; a missing or forbidden source is a failure of that unit.
//
// A file over its own size cap is a failure of that file (file is true when a
// file was being read); running out of the cycle's file bytes is a deferral,
// as the file itself is fine.
func (r *run) sourceFailure(it *LanguageItem, gs []*findingGroup, err error, file bool) {
	var limited *github.RateLimitedError
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		r.srcHalt = &halt{ReasonCycleDeadline, err.Error()}
		r.deferUnit(it, gs, r.srcHalt.reason, r.srcHalt.detail)
	case errors.Is(err, github.ErrBudgetExhausted):
		r.srcHalt = &halt{ReasonGitHubBudget, "GitHub request budget exhausted"}
		r.deferUnit(it, gs, r.srcHalt.reason, r.srcHalt.detail)
	case errors.As(err, &limited):
		r.srcHalt = &halt{ReasonRateLimited, err.Error()}
		r.deferUnit(it, gs, r.srcHalt.reason, r.srcHalt.detail)
	case errors.Is(err, github.ErrLFSPointer), errors.Is(err, github.ErrNotRegularFile):
		unitManual(it, gs, ReasonDependencyFileUnusable, err.Error())
	case errors.Is(err, github.ErrNotFound):
		it.Category, it.Reason, it.Detail = CategoryFailed, ReasonSourceNotFound, err.Error()
		it.Packages = unitPackages(gs, "", "", "")
	case errors.Is(err, github.ErrAuthRequired), errors.Is(err, github.ErrForbidden):
		it.Category, it.Reason, it.Detail = CategoryFailed, ReasonSourceAccessDenied, err.Error()
		it.Packages = unitPackages(gs, "", "", "")
	case errors.Is(err, github.ErrByteBudgetExhausted):
		r.srcHalt = &halt{ReasonByteBudget, err.Error()}
		r.deferUnit(it, gs, r.srcHalt.reason, r.srcHalt.detail)
	case errors.Is(err, github.ErrTooLarge):
		reason := ReasonSourceTooLarge
		if file {
			reason = ReasonFileTooLarge
		}
		it.Category, it.Reason, it.Detail = CategoryFailed, reason, err.Error()
		it.Packages = unitPackages(gs, "", "", "")
	default:
		it.Category, it.Reason, it.Detail = CategoryFailed, ReasonSourceError, err.Error()
		it.Packages = unitPackages(gs, "", "", "")
	}
}
