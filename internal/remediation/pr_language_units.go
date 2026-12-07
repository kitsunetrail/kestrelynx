package remediation

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// languageUnitData is what a language update unit carries beyond a Compose
// unit's fields. The unit reuses those fields: path is the lockfile,
// locations hold the dependency directory, workloads and services are those of
// the plan item, and there is no candidate image.
type languageUnitData struct {
	// item is the plan item the unit was built from. Its artifacts are the
	// only place the files' content exists.
	item     *LanguageItem
	manager  DependencyManager
	root     string
	lockPath string

	// proposedFP, when set, says the item is bound to a pull request made from
	// the same inputs (its fingerprint): there is no update to write, and the
	// unit's outcome is that pull request's.
	proposedFP string

	record *LangRecord
	// legacyFP is the fingerprint the previous generation of the Cargo checks
	// gave the inputs (see legacyCargoFingerprint), "" for other managers.
	legacyFP   string
	fixTargets []FixTarget
	view       *PRLanguage
	title      string

	// artifacts and sources are the item's files by path; sources are the
	// files the plan read in the repository that is written to.
	artifacts map[string]ArtifactFile
	sources   map[string]SourceFile
}

// maxRemainingDetail is the most characters (runes, the ellipsis of a cut text
// included) of the detail of a package left out that the record of a pull
// request keeps.
const maxRemainingDetail = 300

// maxLanguageMarkerChars is the most characters the marker of a language
// pull request may take; the rest of the description has to fit beside it.
const maxLanguageMarkerChars = 30000

// buildLanguageUnits turns the pr_candidate language items of the plan into
// update units, one per item: the packages of one dependency directory that
// one update changes together. A unit that cannot be written is manual with a
// reason; the item stays in the plan alone.
func buildLanguageUnits(plan Plan) []*composeUnit {
	var out []*composeUnit
	for i := range plan.LanguageItems {
		it := &plan.LanguageItems[i]
		if it.Category != CategoryPRCandidate {
			continue
		}
		out = append(out, buildLanguageUnit(it, i))
	}
	return out
}

func buildLanguageUnit(it *LanguageItem, order int) *composeUnit {
	root := it.Source.Directory
	if root == "" {
		root = "."
	}
	u := &composeUnit{
		repo: it.Source.Repository, baseBranch: it.Source.BaseBranch, locations: []string{root},
		workloads: sortedCopy(it.Workloads), order: order,
	}
	for _, w := range it.Workloads {
		u.services = append(u.services, workloadService(w))
	}
	u.services = dedupeSorted(sortedCopy(u.services))
	ld := &languageUnitData{
		item: it, manager: it.Manager, root: root,
		artifacts: map[string]ArtifactFile{}, sources: map[string]SourceFile{},
	}
	u.lang = ld
	manual := func(reason Reason, format string, args ...any) *composeUnit {
		u.manual, u.manualReason, u.manualDetail = true, reason, fmt.Sprintf(format, args...)
		if u.path == "" {
			u.path = it.Manager.LockfileName()
		}
		u.key = strings.Join([]string{prKindLanguage, strings.ToLower(u.repo), u.baseBranch, u.path, it.Key}, "|")
		return u
	}

	var lockPaths []string
	for _, f := range it.Source.Files {
		if f.Repository != "" {
			continue
		}
		ld.sources[f.Path] = f
		if path.Base(f.Path) == it.Manager.LockfileName() && it.Manager != ManagerMaven {
			lockPaths = append(lockPaths, f.Path)
		}
	}
	if it.Manager == ManagerMaven {
		// The root pom stands for the reactor, whose modules' pom files the plan
		// read with it.
		if p := mavenRootPom(*it); p != "" {
			lockPaths = append(lockPaths, p)
		}
	}
	if len(lockPaths) != 1 {
		return manual(ReasonArtifactsUnusable, "the plan read %d files named %s, so the lockfile to update is not clear", len(lockPaths), it.Manager.LockfileName())
	}
	ld.lockPath = lockPaths[0]
	u.path = ld.lockPath
	u.key = strings.Join([]string{prKindLanguage, strings.ToLower(u.repo), u.baseBranch, u.path}, "|")
	if it.Reason == ReasonUpdateAlreadyProposed {
		ld.proposedFP = LanguageInputFingerprint(*it)
		return u
	}

	switch {
	case it.SourceCheck == nil || !it.SourceCheck.Passed:
		return manual(ReasonArtifactsUnusable, "the item has no passed check of its dependency files")
	case len(it.Artifacts) == 0:
		return manual(ReasonArtifactsUnusable, "the item has no files to write")
	}
	for _, a := range it.Artifacts {
		if _, dup := ld.artifacts[a.Path]; dup {
			return manual(ReasonArtifactsUnusable, "the item lists %s twice", a.Path)
		}
		ld.artifacts[a.Path] = a
	}

	if it.Manager == ManagerCargo && (len(it.Artifacts) != 1 || it.Artifacts[0].Path != ld.lockPath) {
		// A Cargo update changes Cargo.lock and nothing else.
		return manual(ReasonArtifactsUnusable, "a Cargo update changes %s only, and the item lists %d file(s)", ld.lockPath, len(it.Artifacts))
	}
	if it.Manager == ManagerBundler && (len(it.Artifacts) != 1 || it.Artifacts[0].Path != ld.lockPath) {
		// A Bundler update changes Gemfile.lock and nothing else.
		return manual(ReasonArtifactsUnusable, "a Bundler update changes %s only, and the item lists %d file(s)", ld.lockPath, len(it.Artifacts))
	}
	if it.Manager == ManagerComposer && (len(it.Artifacts) != 1 || it.Artifacts[0].Path != ld.lockPath) {
		// A Composer update changes composer.lock and nothing else.
		return manual(ReasonArtifactsUnusable, "a Composer update changes %s only, and the item lists %d file(s)", ld.lockPath, len(it.Artifacts))
	}

	rec := LangRecord{Manager: string(it.Manager), InputFingerprint: LanguageInputFingerprint(*it)}
	ld.legacyFP = legacyCargoFingerprint(*it)
	if it.Manager == ManagerCargo || it.Manager == ManagerBundler || it.Manager == ManagerComposer {
		// The SHA-256 the update recorded, which a plan read back from its
		// file still has (the content is not kept there). These managers move
		// more than the targets, so the same targets can make another file.
		rec.LockSHA256 = it.Artifacts[0].SHA256
	}
	seen := map[string]bool{}
	for _, p := range it.Packages {
		if p.Action != ActionUpdate {
			continue
		}
		switch {
		case p.Removed && !((it.Manager == ManagerCargo && p.Ecosystem == typeCargo) || (it.Manager == ManagerComposer && p.Ecosystem == typeComposerVendor)) || p.Removed && (p.Installed == "" || p.AdoptedVersion != ""):
			return manual(ReasonArtifactsUnusable, "%s is marked as no longer used, which only a Cargo crate or a Composer package with an installed version and no version it is updated to can be", p.Name)
		case !p.Removed && p.AdoptedVersion == "":
			return manual(ReasonArtifactsUnusable, "%s has no version the update resolved to", p.Name)
		}
		name := p.matchName()
		positions := languagePositions(p, ld.lockPath)
		entry := LangKeyEntry{Ecosystem: p.Ecosystem, Name: name, Positions: positions, Adopted: p.AdoptedVersion, From: cargoFrom(p), Through: p.Through, Removed: p.Removed}
		if k := hashCanonical(entry); !seen[k] {
			seen[k] = true
			rec.Packages = append(rec.Packages, entry)
		}
		coord := PackageCoord{Ecosystem: inventory.Ecosystem(p.Ecosystem), Class: inventory.ClassLang, Name: name}
		for _, pos := range positions {
			for _, c := range p.CVEs {
				ld.fixTargets = append(ld.fixTargets, FixTarget{Location: pos, VulnID: c.VulnID, Package: coord, Version: fixTargetVersion(p)})
			}
		}
		ld.view = ensureLanguageView(ld.view, it.Manager, root)
		ld.view.Packages = append(ld.view.Packages, PRLanguagePackage{
			Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed, To: p.AdoptedVersion,
			Major: !p.Removed && majorChanged(p.Installed, p.AdoptedVersion), Through: p.Through, Removed: p.Removed,
		})
	}
	if len(rec.Packages) == 0 {
		return manual(ReasonArtifactsUnusable, "the item has no package the update changed")
	}
	for _, p := range it.Packages {
		if !p.LeftOut {
			continue
		}
		x := LangRemaining{Ecosystem: p.Ecosystem, Name: p.matchName(), From: cargoFrom(p), Reason: p.Reason, MavenBOM: p.BOMRaise(), CargoHolds: p.CargoHolds}
		if p.Reason == ReasonCargoFixHeldByDependents {
			// The declarations are in CargoHolds; the detail kept is what came of
			// the update that was tried, which follows them.
			x.Detail = clipRunes(strings.TrimPrefix(p.Detail, cargoHoldsText(p.CargoHolds)+"; "), maxRemainingDetail)
		}
		rec.Remaining = append(rec.Remaining, x)
		ld.view.Remaining = append(ld.view.Remaining, PRLanguageRemaining{
			Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
			Target: p.SelectionLowerBound, Reason: p.Reason, Detail: p.Detail, MavenBOM: p.BOMRaise(), CargoHolds: p.CargoHolds,
		})
	}
	if it.Manager == ManagerCargo {
		// A crate fixed only in other series that the update did not take stays
		// with the person the plan left it to, and the pull request says so.
		for i := range it.Packages {
			p := it.Packages[i]
			if !cargoOtherSeriesTarget(&p) {
				continue
			}
			rec.Remaining = append(rec.Remaining, LangRemaining{Ecosystem: p.Ecosystem, Name: p.matchName(), From: cargoFrom(p), Reason: p.Reason, Planned: true, Detail: clipRunes(p.Detail, maxRemainingDetail)})
			ld.view.Remaining = append(ld.view.Remaining, PRLanguageRemaining{
				Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
				Target: p.SelectionLowerBound, Reason: p.Reason, Detail: p.Detail, Planned: true,
			})
		}
	}
	if it.Manager == ManagerBundler {
		// A gem the plan matched to Gemfile.lock for which the search for a
		// target found none stays with a person, with the reason it was left
		// for; the pull request says so, and a plan that ties its item to the
		// pull request gives the gem that reason again.
		for i := range it.Packages {
			p := it.Packages[i]
			if p.Action != ActionManual || !bundlerPlannedGem(p) {
				continue
			}
			rec.Remaining = append(rec.Remaining, LangRemaining{Ecosystem: p.Ecosystem, Name: p.matchName(), Reason: p.Reason, Planned: true, Detail: clipRunes(p.Detail, maxRemainingDetail)})
			ld.view.Remaining = append(ld.view.Remaining, PRLanguageRemaining{
				Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
				Target: p.SelectionLowerBound, Reason: p.Reason, Detail: p.Detail, Planned: true,
			})
		}
	}
	if it.Manager == ManagerComposer {
		// A package the plan matched to composer.lock for which the search for
		// a target found none stays with a person, with the reason it was left
		// for; the pull request says so, and a plan that ties its item to the
		// pull request gives the package that reason again.
		for i := range it.Packages {
			p := it.Packages[i]
			if p.Action != ActionManual || !composerPlannedPackage(p) {
				continue
			}
			rec.Remaining = append(rec.Remaining, LangRemaining{Ecosystem: p.Ecosystem, Name: p.matchName(), From: cargoFrom(p), Reason: p.Reason, Planned: true, Detail: clipRunes(p.Detail, maxRemainingDetail)})
			ld.view.Remaining = append(ld.view.Remaining, PRLanguageRemaining{
				Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
				Target: p.SelectionLowerBound, Reason: p.Reason, Detail: p.Detail, Planned: true,
			})
		}
	}
	if it.Update != nil {
		rec.Runtime, rec.Tool = it.Update.Runtime, it.Update.Tool
		rec.DeprecatedChanged = it.Update.DeprecatedChanged
		rec.DeprecatedNotes = it.Update.DeprecatedNotes
		if d := it.Update.Diff; d != nil {
			rec.Followed = d.Followed
		}
		if c := it.Update.Chain; c != nil && c.Outcome == ChainAdopted {
			rec.Chain = chainMovesOf(c)
		}
		if it.Manager == ManagerCargo {
			rec.Chain = cargoChainMoves(it.Update.Cargo, rec.Packages)
		}
		for _, e := range it.Update.ManifestEdits {
			rec.ManifestEdits = append(rec.ManifestEdits, LangEdit{File: e.File, Section: e.Section, Name: e.Name, From: e.From, To: e.To, Major: e.MajorChange})
		}
	}
	rec.Packages = sortedLangEntries(rec.Packages)
	rec.ManifestEdits = sortedLangEdits(rec.ManifestEdits)
	sort.Slice(rec.Remaining, func(i, j int) bool {
		a, b := rec.Remaining[i], rec.Remaining[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.From < b.From
	})
	sort.Slice(ld.view.Remaining, func(i, j int) bool {
		a, b := ld.view.Remaining[i], ld.view.Remaining[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.From < b.From
	})
	ld.record = &rec
	sortFixTargets(ld.fixTargets)
	ld.fixTargets = dedupeFixTargets(ld.fixTargets)
	sort.Slice(ld.view.Packages, func(i, j int) bool {
		a, b := ld.view.Packages[i], ld.view.Packages[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.From < b.From
	})
	ld.view.ManifestEdits = rec.ManifestEdits
	ld.view.Chain = rec.Chain
	ld.title = languageUnitTitle(ld.view.Packages, ld.lockPath)

	// The marker has to fit in the description with the rest of the text.
	var changes []FileChange
	for p := range ld.artifacts {
		changes = append(changes, FileChange{Path: p, Mode: "100644", BlobSHA: strings.Repeat("0", 40)})
	}
	probe := PRMarker{
		V: markerV, Kind: prKindLanguage, RepoID: 1 << 40, BaseBranch: u.baseBranch, Path: ld.lockPath, Locations: []string{root},
		BaseSHA: strings.Repeat("0", 40), HeadSHA: strings.Repeat("0", 40), InputBlobSHA: strings.Repeat("0", 40),
		Changes: changes, TargetKey: strings.Repeat("0", 64), UpdateKey: strings.Repeat("0", 64), AttemptKey: strings.Repeat("0", 64),
		FixTargets: ld.fixTargets, Lang: ld.record,
	}
	if n := len(encodeMarker(probe)); n > maxLanguageMarkerChars {
		return manual(ReasonLanguageSetTooLarge, "the marker of the pull request would take %d characters, more than the %d it may", n, maxLanguageMarkerChars)
	}
	return u
}

// languagePositions are the places in the lockfile a package is updated at:
// its occurrences of the version the image runs, else all occurrences, else
// the lockfile itself.
func languagePositions(p LanguagePackage, lockPath string) []string {
	var matched, all []string
	for _, o := range p.Occurrences {
		if o.Path == "" {
			continue
		}
		all = append(all, o.Path)
		if o.Matched {
			matched = append(matched, o.Path)
		}
	}
	switch {
	case len(matched) > 0:
		return dedupeSorted(sortedCopy(matched))
	case len(all) > 0:
		return dedupeSorted(sortedCopy(all))
	}
	return []string{lockPath}
}

func ensureLanguageView(v *PRLanguage, m DependencyManager, root string) *PRLanguage {
	if v == nil {
		return &PRLanguage{Manager: string(m), Root: root, Packages: []PRLanguagePackage{}}
	}
	return v
}

func dedupeFixTargets(in []FixTarget) []FixTarget {
	out := in[:0:0]
	var last string
	for i, f := range in {
		if k := f.key(); i == 0 || k != last {
			out = append(out, f)
			last = k
		}
	}
	return out
}

var releaseRE = regexp.MustCompile(`^[vV=\s]*(?:[0-9]+!)?([0-9]+)(?:\.([0-9]+))?`)

// releaseLineOf is the major version of v, or for a 0.x version the minor
// one too, "" when v has no release number.
func releaseLineOf(v string) string {
	m := releaseRE.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	if m[1] == "0" {
		return "0." + m[2]
	}
	return m[1]
}

// majorChanged reports whether moving from one version to the other changes
// the major version (for 0.x, the minor version). Versions that cannot be read
// are not reported as a change.
func majorChanged(from, to string) bool {
	a, b := releaseLineOf(from), releaseLineOf(to)
	return a != "" && b != "" && a != b
}

// chainMovesOf lists the direct dependencies a chain update moved, with the
// package each held back and the range it asked for.
func chainMovesOf(c *ChainUpdate) []LangChainMove {
	var out []LangChainMove
	for _, t := range c.Tops {
		if t.From == t.To {
			continue
		}
		m := LangChainMove{Name: t.Name, From: t.From, To: t.To}
		for _, b := range c.Blocked {
			if b.Parent == t.Name || containsString(b.Via, t.Name) {
				m.Held, m.HeldRange = b.Package, b.Range
				if b.Parent != t.Name {
					m.HeldBy = b.Parent
				}
				break
			}
		}
		out = append(out, m)
	}
	return sortedLangChain(out)
}

// MovesOf are the crates of the change whose name and old version make key
// ("name@version", as the Through of a package names a crate) and that moved to
// another version: a crate a dependents update is for moves as one of the
// targets, the others as one of Others. A crate that went away or stayed has no
// move. Each (name, from, to) is given once.
func (c *CargoLockChange) MovesOf(key string) []CargoCrateChange {
	if c == nil {
		return nil
	}
	var out []CargoCrateChange
	seen := map[CargoCrateChange]bool{}
	for _, list := range [][]CargoCrateChange{c.Targets, c.Others} {
		for _, o := range list {
			if o.From == "" || o.To == "" || o.To == o.From || o.Name+"@"+o.From != key || seen[o] {
				continue
			}
			seen[o] = true
			out = append(out, o)
		}
	}
	return out
}

// cargoChainMoves lists the crates the workspace uses directly that moved on
// the way to the packages of a Cargo update, from the entries' Through
// ("name@version" of the old Cargo.lock) and the crates the update changed:
// one move for each name and versions, however many packages it serves.
func cargoChainMoves(c *CargoLockChange, entries []LangKeyEntry) []LangChainMove {
	var out []LangChainMove
	seen := map[LangChainMove]bool{}
	for _, e := range entries {
		for _, t := range e.Through {
			for _, o := range c.MovesOf(t) {
				m := LangChainMove{Name: o.Name, From: o.From, To: o.To}
				if !seen[m] {
					seen[m] = true
					out = append(out, m)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return sortedLangChain(out)
}

// fixTargetVersion is the version a fix target names. Only a Cargo crate is
// told apart by its installed version there, since Cargo.lock can hold a crate
// at several versions that are updated one by one; the fix targets of the
// other managers name the package alone.
func fixTargetVersion(p LanguagePackage) string {
	if p.Ecosystem == typeCargo {
		return p.Installed
	}
	return ""
}

// cargoFrom is the installed version of a Cargo crate or a Composer package,
// which the records of a pull request tell them apart by, and "" for every
// other package. A Composer version is in its normalized form, so that a scan
// that writes it another way ("v2.1.0" for "2.1.0") is the same package.
func cargoFrom(p LanguagePackage) string {
	if p.Ecosystem == typeComposerVendor {
		if v, ok := parseComposerVersion(p.Installed); ok {
			return v.String()
		}
		return p.Installed
	}
	if p.Ecosystem == typeCargo {
		return p.Installed
	}
	return ""
}

// clipRunes is s with control characters replaced by spaces and cut to n
// characters at most: a longer text ends with "..." within that count.
func clipRunes(s string, n int) string {
	rs := []rune(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s))
	if len(rs) <= n {
		return string(rs)
	}
	return string(rs[:n-3]) + "..."
}
