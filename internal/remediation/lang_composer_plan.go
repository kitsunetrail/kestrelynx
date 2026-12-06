package remediation

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// maxComposerIndexNames bounds the distinct package names one lockfile's
// update looks up on Packagist. A composer.lock with more packages than this
// is left to a person before composer.json is read.
const maxComposerIndexNames = 1200

// maxComposerListings bounds the directories the plan lists to learn whether
// the code of the dependencies is committed and whether a merge plugin has
// files to merge. maxComposerMergePatterns and maxComposerMergeMatches bound
// the include patterns of a merge plugin and the entries they are matched
// against.
const (
	maxComposerListings      = 48
	maxComposerMergePatterns = 32
	maxComposerMergeMatches  = 20000
)

// The places the PHP version of a project is taken from, in the order they
// are looked at.
const (
	phpVersionFromConfig = "config.platform"
	phpVersionFromLock   = "platform-overrides"
	phpVersionFromImage  = "image"
)

// composerBuiltinTypes are the package types Composer itself installs, into
// the vendor directory. A package of any other type is put where an
// installer plugin decides.
var composerBuiltinTypes = map[string]bool{"library": true, "metapackage": true, "composer-plugin": true, "project": true}

// ComposerRecord is what the plan read of a Composer project that the later
// stages go on from.
type ComposerRecord struct {
	// PHPVersion is the PHP version the update resolves for, and
	// PHPVersionFrom where it was taken from: config.platform of
	// composer.json, platform-overrides of composer.lock, or the PHP_VERSION
	// of the running images.
	PHPVersion     string `json:"php_version"`
	PHPVersionFrom string `json:"php_version_from"`
	// CooldownSeconds is the cooldown period composer.json sets for the
	// versions an update takes; 0 for none.
	CooldownSeconds int64 `json:"cooldown_seconds,omitempty"`
	// Packages is the number of packages in composer.lock.
	Packages int `json:"packages"`
	// HasRepositories says composer.json names repositories besides
	// Packagist, which the update does not read.
	HasRepositories bool `json:"has_repositories,omitempty"`
	// FlexRequire is extra.symfony.require of composer.json, the range
	// symfony/flex holds the Symfony packages to; "" for none.
	FlexRequire string `json:"flex_require,omitempty"`
}

// phpImage is the PHP version a running image with Composer findings states
// in its configuration.
type phpImage struct {
	entity string
	// version is the value of PHP_VERSION, "" when the image does not set it.
	version string
	// truncated says the environment of the image was cut short, so that
	// what it shows of PHP_VERSION says nothing: a later entry may have been
	// dropped.
	truncated bool
}

// phpSeenPackage is a Composer package a verified image has a finding of.
type phpSeenPackage struct {
	entity, name, version string
}

// hasComposerFiles reports whether a directory has a file of a Composer
// project.
func hasComposerFiles(entries []github.Entry) bool {
	for _, n := range []string{"composer.json", "composer.lock"} {
		if _, ok := byName(entries, n); ok {
			return true
		}
	}
	return false
}

// composerUnit is the state of the reading of one Composer unit's files. A
// method that returns false has given the item its outcome.
type composerUnit struct {
	rubyUnit
	listings int
	listed   map[string][]github.Entry
	// limitReason is the reason the unit is left to a person for when the
	// bound on listings is reached, which depends on what was being looked
	// for.
	limitReason Reason
	matches     int
}

// list lists a directory of the repository and records its tree, so that a
// file added to it later is seen as a change of what the plan read. found is
// false for a directory that is not there (or is not a directory); ok is
// false when the unit has been given an outcome.
func (c *composerUnit) list(dir string) (entries []github.Entry, found, ok bool) {
	if es, done := c.listed[dir]; done {
		return es, es != nil, true
	}
	if h := c.r.stopReason(); h != nil {
		c.r.deferUnit(c.it, c.app, h.reason, h.detail)
		return nil, false, false
	}
	if c.listings >= maxComposerListings {
		c.manual(c.limitReason, "more than %d directories would have to be listed to learn what the repository holds of the dependencies", maxComposerListings)
		return nil, false, false
	}
	c.listings++
	es, err := c.r.p.cfg.GitHub.ListDirectory(c.r.ctx, c.u.repo, c.sha, dir)
	switch {
	case errors.Is(err, github.ErrNotFound), errors.Is(err, github.ErrNotDirectory):
		c.listed[dir] = nil
		return nil, false, true
	case err != nil:
		c.r.sourceFailure(c.it, c.app, err, false)
		return nil, false, false
	}
	if es == nil {
		es = []github.Entry{}
	}
	c.listed[dir] = es
	if !c.recordTree(dir) {
		return nil, false, false
	}
	return es, true, true
}

// analyseComposerUnit plans the Composer item of a unit whose directory has
// the files of a Composer project: it reads composer.lock and composer.json,
// checks that the lock is the one of this composer.json and that the project
// is one the update can reproduce, decides the PHP version the update
// resolves for, and matches the packages of the findings against the lock.
// Nothing is resolved or updated here and no target version is chosen: the
// update stage looks for it on Packagist and with the scanner.
//
// It returns whether the unit has an item.
func (r *run) analyseComposerUnit(it *LanguageItem, u *depUnit, entries []github.Entry) bool {
	groups := groupLanguageFindings(u.phpPinned, r.p.cfg.Intel)
	if len(groups) == 0 {
		return false
	}
	setPriorityOf(it, groups)
	it.Manager = ManagerComposer
	it.Key = u.key + "#" + string(ManagerComposer)
	c := &composerUnit{rubyUnit: rubyUnit{r: r, it: it, u: u, sha: it.Source.CommitSHA, app: groups}, listed: map[string][]github.Entry{}, limitReason: ReasonUnsupportedSource}
	c.listed[path.Clean(u.dir)] = entries
	c.plan(entries)
	return true
}

// composerUnread gives the item of a unit whose files could not be looked at
// the outcome of that, as for the other ecosystems. It returns whether the
// unit has an item.
func (r *run) composerUnread(it *LanguageItem, u *depUnit, srcErr error) bool {
	groups := groupLanguageFindings(u.phpPinned, r.p.cfg.Intel)
	if len(groups) == 0 {
		return false
	}
	setPriorityOf(it, groups)
	it.Manager = ManagerComposer
	it.Key = u.key + "#" + string(ManagerComposer)
	if srcErr != nil {
		r.sourceFailure(it, groups, srcErr, false)
	} else if h := r.stopReason(); h != nil {
		r.deferUnit(it, groups, h.reason, h.detail)
	}
	return true
}

// plan reads the unit's files and gives the item its packages, or its
// outcome.
func (c *composerUnit) plan(entries []github.Entry) {
	it, u := c.it, c.u
	dir := u.dir
	for _, n := range []string{"composer.json", "composer.lock"} {
		e, found := byName(entries, n)
		switch {
		case !found:
			c.manual(ReasonDependencyFilesNotFound, "the directory has no %s", n)
			return
		case e.Type != github.EntryFile:
			c.manual(ReasonDependencyFileUnusable, "%s is a %s", pathIn(dir, n), e.Type)
			return
		}
	}

	// composer.lock first: a lock with more packages than an update looks up
	// is refused before anything else is read.
	lockPath, manPath := pathIn(dir, "composer.lock"), pathIn(dir, "composer.json")
	lockData, _, ok := c.read(lockPath)
	if !ok {
		return
	}
	lock, err := parseComposerLock(lockData)
	if err != nil {
		c.refuse(err)
		return
	}
	if len(lock.Packages) > maxComposerIndexNames {
		c.manual(ReasonUnsupportedLockfile, "composer.lock has %d packages; an update looks up at most %d", len(lock.Packages), maxComposerIndexNames)
		return
	}
	manData, _, ok := c.read(manPath)
	if !ok {
		return
	}
	man, err := parseComposerManifest(manData)
	if err != nil {
		c.refuse(err)
		return
	}
	if err := composerProjectSupported(lock, man, manData); err != nil {
		c.refuse(err)
		return
	}
	// The listing of the unit's directory decided which files were read, and
	// is looked at again below (a merge plugin's patterns, a vendor directory
	// that is the unit's own): a file added to it later changes what the plan
	// read.
	if !c.recordTree(dir) {
		return
	}
	// A merge plugin comes first: with files to merge, the lock would not be
	// the one composer.json alone leads to, and that is the reason to give.
	if man.HasMergePlugin && !c.mergePluginIdle(man) {
		return
	}
	graph, err := newComposerGraph(lock, man)
	if err != nil {
		c.refuse(err)
		return
	}
	if err := graph.checkNames(); err != nil {
		c.refuse(err)
		return
	}
	if err := graph.checkSections(); err != nil {
		c.refuse(err)
		return
	}
	first, clashes := graph.clashes()
	if err := graph.overworked(); err != nil {
		c.refuse(err)
		return
	}
	if clashes > 0 {
		c.manual(ReasonUnsupportedLockfile, "composer.lock holds packages that conflict: %s%s", first, moreOf(clashes-1))
		return
	}

	// Whether the code of the dependencies is committed: the file Composer
	// writes of what it installed, in the vendor directory.
	vendor := path.Clean(pathIn(dir, man.VendorDir))
	vendorEntries, vendorFound, ok := c.vendorListing(vendor, entries)
	if !ok {
		return
	}
	if vendorFound {
		if e, has := byName(vendorEntries, "composer"); has {
			if e.Type != github.EntryDir {
				c.manual(ReasonComposerVendorInRepository, "%s is committed as a %s", path.Join(vendor, "composer"), e.Type)
				return
			}
			es, found, ok := c.list(path.Join(vendor, "composer"))
			if !ok {
				return
			}
			if _, has := byName(es, "installed.json"); found && has {
				c.manual(ReasonComposerVendorInRepository, "%s is committed: the repository holds the code of the dependencies, which an update of composer.lock does not change", path.Join(vendor, "composer", "installed.json"))
				return
			}
		}
	}

	direct := graph.directNames()
	pkgs := make([]LanguagePackage, 0, len(c.app))
	// A package the findings report under two spellings of one version
	// ("v1.2.3" and "1.2.3") is one entry of the lock, and one package of the
	// plan: the vulnerabilities and the places it was found at are joined.
	matched := map[string]int{}
	for _, g := range c.app {
		p, node := composerMatch(graph, man, direct, lockPath, g)
		if node != nil {
			if i, dup := matched[node.pkg.Name]; dup {
				mergeComposerPackage(&pkgs[i], p)
				continue
			}
			matched[node.pkg.Name] = len(pkgs)
		}
		if p.Action == ActionUpdate && vendorFound {
			// The package's own directory, where Composer puts it.
			vname, pname, _ := strings.Cut(node.pkg.Name, "/")
			if e, has := byName(vendorEntries, vname); has {
				committed := e.Type != github.EntryDir
				if !committed {
					es, found, ok := c.list(path.Join(vendor, vname))
					if !ok {
						return
					}
					_, has := byName(es, pname)
					committed = found && has
				}
				if committed {
					manualPackage(&p, ReasonComposerVendorInRepository, fmt.Sprintf("%s is committed: the repository holds the code of the package, which an update of composer.lock does not change", path.Join(vendor, vname, pname)))
				}
			}
		}
		pkgs = append(pkgs, p)
	}
	if !vendorFound {
		it.Source.Absent = append(it.Source.Absent, vendor)
	}

	// The PHP the update resolves for is asked of the images whose findings
	// are of this lock: an image whose Composer findings are all of some
	// other installed.json says nothing of the project.
	// Every image a finding of which is of this lock counts, whatever came
	// of the package; the version is needed only when there is a package to
	// update.
	entities := map[string]bool{}
	candidates := false
	for _, i := range matched {
		candidates = candidates || pkgs[i].Action == ActionUpdate
	}
	// A finding without a fix is of the lock all the same: the image it is
	// of runs the project.
	for _, seen := range u.phpSeen {
		if n := graph.nodes[strings.ToLower(seen.name)]; n != nil && sameComposerVersion(n.pkg.Version, seen.version) {
			entities[seen.entity] = true
		}
	}
	// leave gives the packages that were to be updated a reason found after
	// the matching, and keeps what the matching made of the others.
	leave := func(reason Reason, detail string) {
		for i := range pkgs {
			if pkgs[i].Action == ActionUpdate {
				manualPackage(&pkgs[i], reason, detail)
			}
		}
		it.Packages = pkgs
		it.Category, it.Reason, it.Detail = CategoryManual, reason, detail
	}
	if candidates {
		var images []phpImage
		for _, im := range u.phpImages {
			if entities[im.entity] {
				images = append(images, im)
			}
		}
		php, from, err := composerPHPVersion(lock, man, images)
		if err != nil {
			var ue *UnsupportedError
			if errors.As(err, &ue) {
				leave(ue.Reason, ue.Detail)
			} else {
				leave(ReasonUnparsableSource, err.Error())
			}
			return
		}
		phpv, _ := parseComposerVersion(php)
		if gaps := graph.phpGaps(phpv); len(gaps) > 0 {
			leave(ReasonPHPVersionMismatch, fmt.Sprintf("PHP %s (from %s) does not fit: %s%s", php, from, gaps[0], moreOf(len(gaps)-1)))
			return
		}
		it.Composer = &ComposerRecord{PHPVersion: php, PHPVersionFrom: from, CooldownSeconds: man.CooldownSeconds, Packages: len(lock.Packages), HasRepositories: man.HasRepositories}
		if man.HasFlexRequire {
			it.Composer.FlexRequire = man.FlexRequire
		}
	}
	it.Packages = pkgs
	classify(it)
}

// mergeComposerPackage joins a second finding group of one lock entry into
// the package the first made: its vulnerabilities and the places it was
// found at.
func mergeComposerPackage(dst *LanguagePackage, src LanguagePackage) {
	for _, c := range src.CVEs {
		found := false
		for _, have := range dst.CVEs {
			if have.VulnID == c.VulnID {
				found = true
				break
			}
		}
		if !found {
			dst.CVEs = append(dst.CVEs, c)
		}
	}
	sort.Slice(dst.CVEs, func(i, j int) bool { return dst.CVEs[i].VulnID < dst.CVEs[j].VulnID })
	have := map[string]bool{}
	for _, o := range dst.Origins {
		have[o.key()] = true
	}
	for _, o := range src.Origins {
		if !have[o.key()] {
			dst.Origins = append(dst.Origins, o)
		}
	}
	sort.Slice(dst.Origins, func(i, j int) bool { return dst.Origins[i].key() < dst.Origins[j].key() })
}

// vendorListing lists the vendor directory, going down from the unit's
// directory one part of the path at a time. A vendor directory that is the
// unit's own directory is the listing the plan already has. found is false
// when the repository has no such directory. A part of the path that is some
// other kind of entry (a submodule, a link) may hold the code where it cannot
// be looked at: that counts as committed code and gives the unit its outcome.
func (c *composerUnit) vendorListing(vendor string, unitEntries []github.Entry) (entries []github.Entry, found, ok bool) {
	unitDir := path.Clean(c.u.dir)
	if vendor == unitDir {
		return unitEntries, true, true
	}
	rel := vendor
	if unitDir != "." {
		rel = strings.TrimPrefix(vendor, unitDir+"/")
	}
	cur, curEntries := unitDir, unitEntries
	for _, part := range strings.Split(rel, "/") {
		e, has := byName(curEntries, part)
		next := part
		if cur != "." {
			next = cur + "/" + part
		}
		switch {
		case !has:
			return nil, false, true
		case e.Type != github.EntryDir:
			c.manual(ReasonComposerVendorInRepository, "%s, on the way to the vendor directory, is committed as a %s, so what it holds of the dependencies cannot be looked at", next, e.Type)
			return nil, false, false
		}
		es, found, ok := c.list(next)
		if !ok {
			return nil, false, false
		}
		if !found {
			return nil, false, true
		}
		cur, curEntries = next, es
	}
	return curEntries, true, true
}

// composerProjectSupported checks what the two files say of the project
// before anything is matched: that composer.lock was written from this
// composer.json, and that the project is set up in a way the update
// reproduces.
func composerProjectSupported(lock *composerLock, man *composerManifest, manData []byte) error {
	switch {
	case man.LockDisabled:
		return unsupported(ReasonUnsupportedLockfile, "composer.json sets config.lock to false, so composer.lock is not what installs the dependencies")
	case man.PackagistDisabled:
		return unsupported(ReasonUnsupportedSource, "composer.json turns Packagist off, and the update reads no other repository")
	case man.VendorDirBad:
		return unsupported(ReasonUnsupportedSource, "config.vendor-dir of composer.json is not a path inside the repository")
	}
	withPolicy, withoutPolicy, err := composerContentHashes(manData)
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return unsupported(ReasonComposerLockUnverifiable, "%s", ue.Detail)
		}
		return unsupported(ReasonComposerLockUnverifiable, "the content-hash of composer.json could not be computed: %v", clip(err.Error(), 200))
	}
	if lock.ContentHash != withPolicy && lock.ContentHash != withoutPolicy {
		return unsupported(ReasonComposerLockOutOfDate, "the content-hash of composer.lock (%s) is not that of composer.json (%s): the lock was written from another composer.json", lock.ContentHash, withPolicy)
	}
	switch {
	case !lock.AliasesEmpty:
		return unsupported(ReasonUnsupportedLockfile, "composer.lock has aliases, which are not handled")
	case man.PlatformOther:
		return unsupported(ReasonComposerPlatformUnsupported, "config.platform of composer.json sets more than the PHP version")
	case lock.PlatformOverridesOther:
		return unsupported(ReasonComposerPlatformUnsupported, "platform-overrides of composer.lock sets more than the PHP version")
	case man.PolicyUnsupported != "":
		return unsupported(ReasonComposerPolicyUnsupported, "composer.json sets %s, which the update does not reproduce", man.PolicyUnsupported)
	case man.InstallerPathsBad:
		return unsupported(ReasonUnsupportedSource, "extra.installer-paths of composer.json is not in a form that is read")
	}
	for _, p := range lock.Packages {
		if p.HasVersionNormalized {
			return unsupported(ReasonUnsupportedLockfile, "composer.lock has a version_normalized for %s, which Composer would read in place of its version", p.Name)
		}
	}
	if man.HasFlexRequire {
		if man.HasFlexEndpoint {
			return unsupported(ReasonUnsupportedSource, "composer.json sets extra.symfony.endpoint, which changes the packages extra.symfony.require holds back")
		}
		if _, ok := parseFlexRequire(man.FlexRequire); !ok {
			return unsupported(ReasonUnsupportedSource, "extra.symfony.require of composer.json (%q) is not a range that is read", clip(man.FlexRequire, 60))
		}
	}
	return nil
}

// composerPHPVersion decides the PHP version the update resolves for:
// config.platform.php of composer.json, else platform-overrides.php of
// composer.lock (the value an install from the lock judges PHP by), else the
// PHP_VERSION of the running images the findings came from, which have to
// agree.
//
// A composer.json that sets the version needs a lock that records the same
// one: an install judges by the lock's value, so a lock without it would be
// judged by another PHP than the update was resolved for.
func composerPHPVersion(lock *composerLock, man *composerManifest, images []phpImage) (version, from string, err error) {
	plain := func(v, where string) error {
		if pv, ok := parseComposerVersion(v); !ok || !pv.plain() {
			return unsupported(ReasonPHPVersionUnknown, "%s gives the PHP version as %q, which is not a version number", where, clip(v, 40))
		}
		return nil
	}
	// A platform that is set (and sets nothing but PHP, which the caller has
	// checked) with no PHP version has it as an empty string: a value that is
	// there and is not a version, not a platform left unset.
	switch {
	case man.HasPlatform && man.PlatformPHP == "":
		return "", "", unsupported(ReasonPHPVersionUnknown, "config.platform.php of composer.json is empty")
	case !man.HasPlatform && lock.HasPlatformOverrides && lock.PlatformOverridesPHP == "":
		return "", "", unsupported(ReasonPHPVersionUnknown, "platform-overrides.php of composer.lock is empty")
	case man.HasPlatform:
		if !lock.HasPlatformOverrides || lock.PlatformOverridesPHP != man.PlatformPHP {
			return "", "", unsupported(ReasonComposerLockOutOfDate, "composer.json sets config.platform.php to %s and composer.lock records %q in platform-overrides", man.PlatformPHP, lock.PlatformOverridesPHP)
		}
		return man.PlatformPHP, phpVersionFromConfig, plain(man.PlatformPHP, "config.platform of composer.json")
	case lock.HasPlatformOverrides:
		return lock.PlatformOverridesPHP, phpVersionFromLock, plain(lock.PlatformOverridesPHP, "platform-overrides of composer.lock")
	}
	seen := map[string]bool{}
	var versions []string
	for _, im := range images {
		switch {
		case im.truncated:
			return "", "", unsupported(ReasonPHPVersionUnknown, "the environment of the image %s was cut short, so its PHP_VERSION cannot be relied on; composer.json sets no config.platform.php", im.entity)
		case im.version == "":
			return "", "", unsupported(ReasonPHPVersionUnknown, "the image %s sets no PHP_VERSION, and composer.json sets no config.platform.php", im.entity)
		}
		if !seen[im.version] {
			seen[im.version] = true
			versions = append(versions, im.version)
		}
	}
	sort.Strings(versions)
	switch len(versions) {
	case 0:
		return "", "", unsupported(ReasonPHPVersionUnknown, "composer.json sets no config.platform.php, and no running image tells its PHP version")
	case 1:
		return versions[0], phpVersionFromImage, plain(versions[0], "PHP_VERSION of the running image")
	}
	return "", "", unsupported(ReasonPHPVersionUnknown, "the running images run different PHP versions (%s), and composer.json sets no config.platform.php", strings.Join(versions, ", "))
}

// mergePluginIdle checks that a merge plugin (wikimedia/composer-merge-plugin)
// has nothing to merge: it would add the requirements of the files its
// settings name to those of composer.json, which the update, run without
// plugins, would not see. A "require" setting has to match files for the
// plugin to run at all, so any is refused; an "include" setting is followed
// through the repository, and the unit is left to a person when a file
// matches.
func (c *composerUnit) mergePluginIdle(man *composerManifest) bool {
	switch {
	case man.MergeUnreadable:
		c.manual(ReasonComposerPluginChangesDependencies, "extra.merge-plugin of composer.json is not in a form that is read")
		return false
	case len(man.MergeRequire) > 0:
		c.manual(ReasonComposerPluginChangesDependencies, "extra.merge-plugin of composer.json requires files to merge (%s)", clip(strings.Join(man.MergeRequire, ", "), 120))
		return false
	case len(man.MergeInclude) > maxComposerMergePatterns:
		c.manual(ReasonComposerPluginChangesDependencies, "extra.merge-plugin of composer.json includes %d patterns; at most %d are followed", len(man.MergeInclude), maxComposerMergePatterns)
		return false
	}
	// Running out of listings while following the patterns leaves whether the
	// plugin merges anything unknown.
	c.limitReason = ReasonComposerPluginChangesDependencies
	defer func() { c.limitReason = ReasonUnsupportedSource }()
	for _, pattern := range man.MergeInclude {
		matched, ok := c.globMatches(pattern)
		if !ok {
			return false
		}
		if matched != "" {
			c.manual(ReasonComposerPluginChangesDependencies, "extra.merge-plugin of composer.json merges %s (matched by %q), whose requirements composer.json does not show", matched, clip(pattern, 80))
			return false
		}
	}
	return true
}

// globMatches follows one include pattern of the merge plugin from the
// unit's directory and returns the first path it matches, "" for none. The
// pattern is a relative path whose parts may have "*"; any other wildcard, a
// part that leaves the directory, or an absolute path is not followed and
// the unit is left to a person. ok is false when the unit has its outcome.
func (c *composerUnit) globMatches(pattern string) (matched string, ok bool) {
	bad := func() (string, bool) {
		c.manual(ReasonComposerPluginChangesDependencies, "extra.merge-plugin of composer.json includes %q, a pattern that is not followed", clip(pattern, 80))
		return "", false
	}
	if pattern == "" || strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "?[]{}\\~$") || strings.Contains(pattern, "**") {
		return bad()
	}
	// "./composer.local.json" names the same file as "composer.local.json":
	// the parts that stay in place are dropped. A part that leaves the
	// directory is not followed.
	var parts []string
	for _, p := range strings.Split(pattern, "/") {
		switch p {
		case "", ".":
		case "..":
			return bad()
		default:
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return bad()
	}
	dirs := []string{path.Clean(c.u.dir)}
	for i, part := range parts {
		last := i == len(parts)-1
		var next []string
		for _, d := range dirs {
			es, found, ok := c.list(d)
			if !ok {
				return "", false
			}
			if !found {
				continue
			}
			if c.matches += len(es); c.matches > maxComposerMergeMatches {
				c.manual(ReasonComposerPluginChangesDependencies, "following the include patterns of extra.merge-plugin takes more than %d comparisons", maxComposerMergeMatches)
				return "", false
			}
			if h := c.r.stopReason(); h != nil {
				c.r.deferUnit(c.it, c.app, h.reason, h.detail)
				return "", false
			}
			for _, e := range es {
				if m, err := path.Match(part, e.Name); err != nil || !m {
					continue
				}
				full := pathIn(d, e.Name)
				if d == "." {
					full = e.Name
				}
				if last {
					return full, true
				}
				if e.Type == github.EntryDir {
					next = append(next, full)
				} else if e.Type != github.EntryFile {
					// A submodule or a link on the way may hold the files.
					return full, true
				}
			}
		}
		dirs = next
		if len(dirs) == 0 {
			break
		}
	}
	return "", true
}

// composerMatch matches one running package against composer.lock: the
// package the lock holds under the name at the installed version, in either
// section (an image may have the development packages installed). No target
// is chosen: the update stage finds the version. node is the lock entry the
// package was matched to at its version, nil when there is none.
//
// A package at a branch, one whose version has a patch suffix (which the
// scanner orders the other way round than Composer does), and one an
// installer plugin puts in a place of its own are left to a person.
func composerMatch(g *composerGraph, man *composerManifest, direct map[string]bool, lockPath string, fg *findingGroup) (LanguagePackage, *composerLockNode) {
	p := LanguagePackage{Name: fg.Name, Ecosystem: fg.Type, Installed: fg.Installed, CVEs: fg.cves, Origins: fg.origins}
	name := strings.ToLower(fg.Name)
	n := g.nodes[name]
	if n == nil {
		manualPackage(&p, ReasonNotFoundInSource, "composer.lock does not list the package")
		return p, nil
	}
	if !sameComposerVersion(n.pkg.Version, fg.Installed) {
		// The lock has the package at another version: that is kept, as for
		// the other managers, so that the difference is shown.
		p.Occurrences = []SourceOccurrence{{Path: lockPath, Version: n.pkg.Version, Direct: direct[name]}}
		p.Relation = relationOf(p.Occurrences)
		manualPackage(&p, ReasonNotFoundInSource, fmt.Sprintf("composer.lock lists the package at %s, not %s", n.pkg.Version, fg.Installed))
		return p, nil
	}
	p.Occurrences = []SourceOccurrence{{Path: lockPath, Version: n.pkg.Version, Direct: direct[name], Matched: true}}
	p.Relation = relationOf(p.Occurrences)
	_, hasSeries := composerSeriesOfAny(n.ver)
	switch {
	case n.ver.devBranch():
		manualPackage(&p, ReasonComposerPackageNotFromPackagist, fmt.Sprintf("%s is locked at the branch %s, not at a release", n.pkg.Name, n.pkg.Version))
		return p, n
	case n.ver.hasPatchSuffix():
		manualPackage(&p, ReasonComposerFixSearchIncomplete, fmt.Sprintf("%s is at %s, a version with a patch suffix, which the scanner places below the release and Composer above it", n.pkg.Name, n.pkg.Version))
		return p, n
	case !hasSeries:
		manualPackage(&p, ReasonComposerFixSearchIncomplete, fmt.Sprintf("%s is at %s, a version no series can be told of", n.pkg.Name, n.pkg.Version))
		return p, n
	case !composerBuiltinTypes[n.pkg.Type]:
		manualPackage(&p, ReasonComposerInstallLocationUnknown, fmt.Sprintf("%s is of the type %q, which an installer plugin puts in a place of its own", n.pkg.Name, clip(n.pkg.Type, 40)))
		return p, n
	}
	if sel := composerInstallerSelector(man, n.pkg); sel != "" {
		manualPackage(&p, ReasonComposerInstallLocationUnknown, fmt.Sprintf("extra.installer-paths of composer.json names %s (%q), so an installer plugin may put it in a place of its own", n.pkg.Name, clip(sel, 60)))
		return p, n
	}
	p.Action, p.Reason = ActionUpdate, ReasonUpdateCandidateInSource
	return p, n
}

// composerInstallerSelector is the entry of extra.installer-paths that names
// the package: by its name, by its vendor ("vendor:x") or by its type
// ("type:x"). "" when none does.
func composerInstallerSelector(man *composerManifest, p *composerPackage) string {
	vendor, _, _ := strings.Cut(p.Name, "/")
	for _, ip := range man.InstallerPaths {
		for _, s := range ip.Selectors {
			if s == p.Name || s == "vendor:"+vendor || s == "type:"+p.Type {
				return s
			}
		}
	}
	return ""
}
