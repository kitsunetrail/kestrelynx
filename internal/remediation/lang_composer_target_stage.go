package remediation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// maxPackagistTotalBytes bounds the metadata files one item's update reads,
// together, and maxPackagistHeldRefs the fields the releases of the files it
// keeps carry, together (the files of the packages it updates and of those
// the update brings in; a package with some hundreds of releases carries
// tens of thousands).
const (
	maxPackagistTotalBytes = 256 << 20
	maxPackagistHeldRefs   = 4000000
)

var (
	// errPackagistNames: the item would look up more package names than one
	// lockfile's update may.
	errPackagistNames = errors.New("the item looks up more package names than one update may")
	// errPackagistTotal: the metadata files of the item come to more than one
	// update may read.
	errPackagistTotal = errors.New("the metadata files of the item come to more than one update may read")
	// errComposerScanStopped: a scan of the target search failed; the failure
	// is kept for the item.
	errComposerScanStopped = errors.New("the scan of the target search failed")
)

// composerRun is what the update of one Composer item has read from
// Packagist: the metadata files by package name, kept so that a later step of
// the same item does not read them again, the single releases kept of the
// files that were not (see release), the names looked up and the bytes that
// spent.
type composerRun struct {
	meta  map[string]*PackagistMetadata
	one   map[string]composerOneRelease
	names map[string]bool
	bytes int64
	// held is how many fields the releases of the files kept in meta carry
	// together.
	held int
	// st is the project as the choice of the targets read it, which the
	// update goes on from.
	st *composerState
}

// composerState is a Composer project read for an update: the two files as
// the plan recorded them, what they hold, and what the choice of the targets
// asked of Packagist about the repository as a whole.
type composerState struct {
	lockData, manData []byte
	// lockMode is the file mode of composer.lock in the repository.
	lockMode string
	lock     *composerLock
	man      *composerManifest
	graph    *composerGraph
	env      composerTargetEnv
	root     PackagistRoot
}

func newComposerRun() *composerRun {
	return &composerRun{meta: map[string]*PackagistMetadata{}, one: map[string]composerOneRelease{}, names: map[string]bool{}}
}

// fetch reads the metadata file of a package within the item's bounds: the
// names one update looks up, each counted once however often its file is
// read, and the bytes of the files together. A package Packagist lacks is
// ErrReleaseNotFound, now and each time after.
func (r *composerRun) fetch(ctx context.Context, idx PackagistIndex, name string) (*PackagistMetadata, error) {
	if !r.names[name] && len(r.names) >= maxComposerIndexNames {
		return nil, errPackagistNames
	}
	limit := int64(maxPackagistBytes)
	if left := maxPackagistTotalBytes - r.bytes; left < limit {
		limit = left
	}
	if limit <= 0 {
		return nil, errPackagistTotal
	}
	m, n, err := idx.Metadata(ctx, name, limit)
	r.bytes += n
	r.names[name] = true
	switch {
	case errors.Is(err, ErrReleaseNotFound):
		r.meta[name] = nil
		return nil, err
	case err != nil:
		return nil, err
	}
	return m, nil
}

// metadata is the metadata file of a package. A package looked up before is
// not looked up again; one Packagist lacks is ErrReleaseNotFound each time.
func (r *composerRun) metadata(ctx context.Context, idx PackagistIndex, name string) (*PackagistMetadata, error) {
	if m, ok := r.meta[name]; ok {
		if m == nil {
			return nil, ErrReleaseNotFound
		}
		return m, nil
	}
	m, err := r.fetch(ctx, idx, name)
	if err != nil {
		return nil, err
	}
	// What is kept of the files, together, is bounded too: a file describes
	// far more than its size (see maxPackagistFieldRefs).
	if r.held+m.refs > maxPackagistHeldRefs {
		return nil, errPackagistTotal
	}
	r.held += m.refs
	r.meta[name] = m
	return m, nil
}

// runComposer is the update of a Composer item. It chooses the version each
// package is to be taken to (see composerSelectTargets) and then updates
// composer.lock to them (see runComposerUpdate).
func (u *LangUpdater) runComposer(ctx context.Context, it *LanguageItem, n int) {
	run := newComposerRun()
	var upd []int
	for i, p := range it.Packages {
		if p.Action == ActionUpdate {
			upd = append(upd, i)
		}
	}
	was := make([]bool, len(it.Packages))
	for i, p := range it.Packages {
		was[i] = p.Action == ActionUpdate
	}
	fail := u.composerSelectTargets(ctx, it, run)
	if fail == nil {
		// The packages the search left to a person are marked: the update of
		// the others may still take one along.
		for i := range it.Packages {
			if i < len(was) && was[i] && it.Packages[i].Action == ActionManual {
				it.Packages[i].searchLeft = true
			}
		}
	}
	if fail != nil {
		// The packages the search already left to a person keep their own
		// reasons; the failure is of those still to be updated.
		upd = upd[:0]
		for i, p := range it.Packages {
			if p.Action == ActionUpdate {
				upd = append(upd, i)
			}
		}
		fail.apply(it, upd)
		applyBundlerWait(it, fail)
		return
	}
	if it.Count(ActionUpdate) == 0 {
		// Every package ended up with a reason of its own.
		classify(it)
		clearBundlerWait(it)
		return
	}
	set, fail := newUpdateSet(it)
	if fail != nil {
		fail.apply(it, set.idx)
		return
	}
	res := &updateRun{u: u, it: it, n: n, set: set, full: set, upd: &LanguageUpdate{}, composer: run}
	if fail := res.run(ctx); fail != nil {
		it.Update = res.upd
		it.SourceCheck = res.check
		fail.apply(it, set.idx)
		applyBundlerWait(it, fail)
		return
	}
	res.succeed()
	clearBundlerWait(it)
}

// composerEntryOrigin says what a lock entry is against the release
// Packagist lists under its name and version.
type composerEntryOrigin int

const (
	// composerEntryPackagist: the entry is that release: where it is taken
	// from and what it declares are all as Packagist lists them.
	composerEntryPackagist composerEntryOrigin = iota
	// composerEntryOutside: the entry is not shown to come from Packagist (a
	// branch, a version Packagist does not list, or another place to take it
	// from than Packagist gives).
	composerEntryOutside
	// composerEntryMismatch: the entry is taken from where Packagist says,
	// but declares other dependencies than the release does.
	composerEntryMismatch
)

// composerOriginOf compares a lock entry with what Packagist lists. meta is
// nil for a name Packagist does not have. why says what differs.
func composerOriginOf(p *composerPackage, v composerVersion, meta *PackagistMetadata) (composerEntryOrigin, string) {
	if v.devBranch() {
		return composerEntryOutside, "it is locked at a branch"
	}
	if meta == nil {
		return composerEntryOutside, "Packagist has no package of the name"
	}
	rel, ok := meta.release(p.Version)
	if !ok {
		return composerEntryOutside, "Packagist lists no such version"
	}
	switch {
	case (p.Source == nil) != (rel.Source == nil):
		return composerEntryOutside, "its source is not the one Packagist gives"
	case p.Source != nil && *p.Source != *rel.Source:
		return composerEntryOutside, fmt.Sprintf("its source (%s) is not the one Packagist gives (%s)", clip(p.Source.URL, 80), clip(rel.Source.URL, 80))
	case (p.Dist == nil) != (rel.Dist == nil):
		return composerEntryOutside, "its dist is not the one Packagist gives"
	case p.Dist != nil && *p.Dist != *rel.Dist:
		return composerEntryOutside, fmt.Sprintf("its dist (%s) is not the one Packagist gives (%s)", clip(p.Dist.URL, 80), clip(rel.Dist.URL, 80))
	}
	for _, f := range []struct {
		what       string
		lock, pack []composerLink
		self       bool
	}{{"require", p.Require, rel.Require, false}, {"conflict", p.Conflict, rel.Conflict, false}, {"replace", p.Replace, rel.Replace, true}, {"provide", p.Provide, rel.Provide, true}} {
		if !sameComposerLinks(f.lock, f.pack, p.Name, f.self) {
			return composerEntryMismatch, fmt.Sprintf("its %s is not what Packagist lists for the release", f.what)
		}
	}
	return composerEntryPackagist, ""
}

// sameComposerLinks reports whether two lists declare the same names with the
// same constraints, in any order. With dropSelf an entry for the package's
// own name is left out of both (Packagist lists a package replacing itself,
// which a lock does not write).
func sameComposerLinks(a, b []composerLink, self string, dropSelf bool) bool {
	self = strings.ToLower(self)
	index := func(ls []composerLink) (map[string]string, bool) {
		m := make(map[string]string, len(ls))
		for _, l := range ls {
			// Composer compares the names of packages in lower case.
			name := strings.ToLower(l.Name)
			if dropSelf && name == self {
				continue
			}
			if _, dup := m[name]; dup {
				return nil, false
			}
			m[name] = l.Constraint
		}
		return m, true
	}
	ma, oka := index(a)
	mb, okb := index(b)
	if !oka || !okb || len(ma) != len(mb) {
		return false
	}
	for name, c := range ma {
		if other, ok := mb[name]; !ok || other != c {
			return false
		}
	}
	return true
}

// composerSelectTargets chooses, for each package of the item that is to be
// updated, the version it is taken to, and sets it as the package's
// SelectionLowerBound.
//
// composer.lock and composer.json are read again from the commit the plan
// used and have to be the blobs it recorded. A package whose lock entry is
// not the release Packagist lists is manual: only what is shown to come from
// Packagist is updated from it. The target of each of the others is chosen by
// selectComposerTargets, not read from the fixes the findings report. A
// package for which none is found is manual with its own reason; the item is
// manual when no package is left to update.
//
// A target that the cooldown period of composer.json has not let go by yet
// puts the whole item off until the latest of them has, as for a Bundler
// item.
func (u *LangUpdater) composerSelectTargets(ctx context.Context, it *LanguageItem, run *composerRun) *updateFailure {
	cfg := u.cfg
	if cfg.Packagist == nil {
		return failedFailure(ReasonUpdateInputInvalid, "no Packagist client is configured")
	}
	if it.Composer == nil {
		return failedFailure(ReasonUpdateInputInvalid, "the plan has no record of the Composer project")
	}
	dir := it.Source.Directory
	lockFile, fail := u.rereadRecordedFile(ctx, it, pathIn(dir, composerLockName))
	if fail != nil {
		return fail
	}
	lockData := lockFile.Content
	manData, fail := u.rereadRecorded(ctx, it, pathIn(dir, composerManifestName))
	if fail != nil {
		return fail
	}
	refuse := func(err error) *updateFailure {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return manualFailure(ue.Reason, "%s", ue.Detail)
		}
		return manualFailure(ReasonUnparsableSource, "%v", err)
	}
	lock, err := parseComposerLock(lockData)
	if err != nil {
		return refuse(err)
	}
	man, err := parseComposerManifest(manData)
	if err != nil {
		return refuse(err)
	}
	graph, err := newComposerGraph(lock, man)
	if err != nil {
		return refuse(err)
	}
	php, ok := parseComposerVersion(it.Composer.PHPVersion)
	if !ok || !php.plain() {
		return failedFailure(ReasonUpdateInputInvalid, "the plan records the PHP version %q, which is not a version number", clip(it.Composer.PHPVersion, 40))
	}
	env := composerTargetEnv{Graph: graph, PHP: php, PHPText: it.Composer.PHPVersion, PHPFrom: it.Composer.PHPVersionFrom,
		FlexText: it.Composer.FlexRequire, RequirePublished: it.Composer.CooldownSeconds > 0}
	if it.Composer.FlexRequire != "" {
		if env.Flex, env.HasFlex = parseFlexRequire(it.Composer.FlexRequire); !env.HasFlex {
			return failedFailure(ReasonUpdateInputInvalid, "the plan records extra.symfony.require as %q, which is not a range that is read", clip(it.Composer.FlexRequire, 60))
		}
	}

	pkgs := append([]LanguagePackage(nil), it.Packages...)
	var inputs []composerTargetInput
	at := map[string]int{}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Action != ActionUpdate {
			continue
		}
		name := strings.ToLower(p.Name)
		node := graph.nodes[name]
		if node == nil || !sameComposerVersion(node.pkg.Version, p.Installed) {
			return failedFailure(ReasonUpdateInputInvalid, "composer.lock does not hold %s %s, which the plan updates", p.Name, p.Installed)
		}
		if _, dup := at[name]; dup {
			return failedFailure(ReasonUpdateInputInvalid, "%s is to be updated twice", p.Name)
		}
		ids := rubyVulnKeys(*p)
		if len(ids) == 0 {
			return failedFailure(ReasonUpdateInputInvalid, "%s has no vulnerability to clear in the plan", p.Name)
		}
		meta, err := run.metadata(ctx, cfg.Packagist, name)
		switch {
		case err == nil:
		case errors.Is(err, ErrReleaseNotFound):
			manualPackage(p, ReasonComposerPackageNotFromPackagist, fmt.Sprintf("Packagist has no package named %s", name))
			continue
		case errors.Is(err, errPackagistOverLimit), errors.Is(err, errPackagistNames), errors.Is(err, errPackagistTotal):
			manualPackage(p, ReasonComposerFixSearchIncomplete, fmt.Sprintf("the metadata of %s could not be read within the limits: %v", name, clip(err.Error(), 200)))
			continue
		default:
			// What was settled of the packages before this one is kept.
			it.Packages = pkgs
			return lookupFailure(ctx, err, "the Packagist metadata of "+name)
		}
		switch origin, why := composerOriginOf(node.pkg, node.ver, meta); origin {
		case composerEntryOutside:
			manualPackage(p, ReasonComposerPackageNotFromPackagist, fmt.Sprintf("the entry of %s %s in composer.lock is not the release Packagist lists: %s", name, node.pkg.Version, why))
			continue
		case composerEntryMismatch:
			manualPackage(p, ReasonComposerReleaseUnverifiable, fmt.Sprintf("the entry of %s %s in composer.lock points at the release Packagist lists, but %s", name, node.pkg.Version, why))
			continue
		}
		at[name] = i
		inputs = append(inputs, composerTargetInput{Name: name, Installed: node.pkg.Version, VulnIDs: ids, Meta: meta})
	}

	chosen := map[int]PackagistRelease{}
	var root PackagistRoot
	if len(inputs) > 0 {
		var err error
		root, err = cfg.Packagist.Root(ctx)
		if err != nil {
			it.Packages = pkgs
			return lookupFailure(ctx, err, "the root file of Packagist")
		}
		env.Malware, err = cfg.Packagist.Malware(ctx, root)
		switch {
		case err == nil:
		case errors.Is(err, errPackagistNoMalwareList), errors.Is(err, errPackagistOverLimit), errors.Is(err, ErrReleaseNotFound), errors.Is(err, errPackagistUnreadable):
			it.Packages = pkgs
			return manualFailure(ReasonComposerFixSearchIncomplete, "the list of versions Packagist has flagged as malware could not be read, so no version can be told to be free of a flag: %v", clip(err.Error(), 200))
		default:
			it.Packages = pkgs
			return lookupFailure(ctx, err, "the list of versions Packagist has flagged as malware")
		}
		var scanFail *updateFailure
		outcomes, err := selectComposerTargets(ctx, inputs, env, u.composerScanner(&scanFail))
		if scanFail != nil || err != nil {
			it.Packages = pkgs
		}
		switch {
		case scanFail != nil:
			return scanFail
		case err != nil:
			var ue *UnsupportedError
			if errors.As(err, &ue) {
				return manualFailure(ue.Reason, "%s", ue.Detail)
			}
			if ctx.Err() != nil {
				return &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: ctx.Err().Error()}
			}
			return failedFailure(ReasonUpdateInputInvalid, "the search for target versions: %v", clip(err.Error(), 200))
		}
		for _, o := range outcomes {
			i, ok := at[o.Name]
			if !ok {
				return failedFailure(ReasonUpdateInputInvalid, "the search for target versions answered for %s, which it was not asked about", clip(o.Name, 60))
			}
			switch {
			case o.Reason != "":
				detail := o.Detail
				if detail == "" {
					detail = "no fixed version was chosen"
				}
				manualPackage(&pkgs[i], o.Reason, detail)
			case o.Version == "":
				return failedFailure(ReasonUpdateInputInvalid, "the search for target versions chose no version for %s", o.Name)
			default:
				pkgs[i].SelectionLowerBound = o.Version
				chosen[i] = o.Release
			}
		}
	}

	if period := it.Composer.CooldownSeconds; period > 0 {
		now := u.now()
		var young []string
		var retry time.Time
		idx := make([]int, 0, len(chosen))
		for i := range chosen {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		for _, i := range idx {
			p, rel := &pkgs[i], chosen[i]
			if !rel.PublishedOK {
				// The search takes no release without a time while a
				// cooldown applies.
				return failedFailure(ReasonUpdateInputInvalid, "the search chose %s %s, which has no time of publication", p.Name, rel.Version)
			}
			if at := rel.Published.Add(time.Duration(period) * time.Second); now.Before(at) {
				young = append(young, p.Name+" "+rel.Version)
				if at.After(retry) {
					retry = at
				}
			}
		}
		if len(young) > 0 {
			// The packages the search left to a person keep their reasons
			// while the item waits; the targets are chosen again afterwards.
			for i := range chosen {
				pkgs[i].SelectionLowerBound = ""
			}
			it.Packages = pkgs
			return &updateFailure{category: CategoryDeferred, reason: ReasonReleaseTooNew,
				detail: fmt.Sprintf("%s was published less than %s ago, the cooldown period composer.json sets; it is tried again after %s", strings.Join(young, ", "), composerPeriodText(period), retry.UTC().Format(time.RFC3339)),
				wait:   &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}}
		}
	}
	it.Packages = pkgs
	run.st = &composerState{lockData: lockData, manData: manData, lockMode: lockFile.Mode, lock: lock, man: man, graph: graph, env: env, root: root}
	return nil
}

// composerPeriodText writes a cooldown period in the largest unit it is a
// whole number of.
func composerPeriodText(seconds int64) string {
	for _, u := range []struct {
		n    int64
		name string
	}{{86400, "day"}, {3600, "hour"}, {60, "minute"}} {
		if seconds%u.n == 0 {
			if k := seconds / u.n; k == 1 {
				return "1 " + u.name
			} else {
				return fmt.Sprintf("%d %ss", k, u.name)
			}
		}
	}
	return fmt.Sprintf("%d seconds", seconds)
}

// composerScanner is the scan of the target search: the lockfiles are scanned
// as files, as composer.lock under their directories, with the scanner's log
// read so that a comparison problem it reports is known. A scan that cannot
// be made gives the item its failure, in *fail.
func (u *LangUpdater) composerScanner(fail **updateFailure) composerScanFunc {
	return func(ctx context.Context, files []composerScanFile) (gemScanResult, error) {
		in := make(map[string][]byte, len(files))
		expected := make(map[string]bool, len(files))
		for _, f := range files {
			in[composerScanTargetOf(f.Dir)] = f.Content
			expected[composerScanTargetOf(f.Dir)] = true
		}
		res, err := u.cfg.Scanner.ScanFSWith(ctx, in, u.cfg.Prepared, scanner.FSOptions{ReadLog: true})
		if err != nil {
			*fail = scanFailure(ctx, err)
			return gemScanResult{}, errComposerScanStopped
		}
		return composerScanResultOf(res, expected), nil
	}
}

// composerScanResultOf reads what a scan reported of the generated
// lockfiles. The scan is not relied on (Warned) when its log held a warning
// or could not be read, when its package list was cut short, when a package
// or a finding is of a Target that is not one of the generated paths, or when
// a finding is not of the one package that its Target's result has, by name
// and version.
func composerScanResultOf(res scanner.FSScan, expected map[string]bool) gemScanResult {
	out := gemScanResult{Warned: res.Warned || !res.LogRead || res.Report.PackagesTruncated}
	type key struct{ target, typ string }
	packages := map[string][]gemScanPackage{}
	for _, rp := range res.Report.Packages {
		if !expected[rp.Target] {
			out.Warned = true
		}
		for _, p := range rp.Packages {
			packages[rp.Target] = append(packages[rp.Target], gemScanPackage{Name: p.Name, Version: p.Version})
		}
	}
	ids := map[key][]string{}
	for _, f := range res.Report.Findings {
		if !expected[f.Target] {
			out.Warned = true
			continue
		}
		if ps := packages[f.Target]; len(ps) != 1 || ps[0].Name != f.Package || ps[0].Version != f.InstalledVer {
			out.Warned = true
		}
		k := key{f.Target, f.Type}
		if !containsString(ids[k], f.VulnID) {
			ids[k] = append(ids[k], f.VulnID)
		}
	}
	for _, rp := range res.Report.Packages {
		t := gemScanTarget{Target: rp.Target, Type: rp.Type, VulnIDs: ids[key{rp.Target, rp.Type}]}
		sort.Strings(t.VulnIDs)
		for _, p := range rp.Packages {
			t.Packages = append(t.Packages, gemScanPackage{Name: p.Name, Version: p.Version})
		}
		out.Targets = append(out.Targets, t)
	}
	return out
}
