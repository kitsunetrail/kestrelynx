package remediation

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// LanguageInputFingerprint names what a language update is made from: the
// item, the blobs of the files the plan read (not the commit they were read
// at) and the packages with their installed versions and target versions.
// The same fingerprint means the same update would be run, so a pull request
// made from it stands for it.
func LanguageInputFingerprint(it LanguageItem) string {
	return languageInputFingerprint(it, cargoCheckGeneration(it))
}

// legacyCargoFingerprint is the fingerprint the previous generation of the
// checks of a Cargo update gave the item's inputs, "" for an item of another
// manager. A record that has it stands for a pull request made from the same
// inputs under the checks of then.
func legacyCargoFingerprint(it LanguageItem) string {
	if it.Manager != ManagerCargo {
		return ""
	}
	return languageInputFingerprint(it, cargoCheckVersion-1)
}

// languageInputFingerprint is the fingerprint of the item's inputs with the
// generation of the Cargo checks given (0 for every other manager).
func languageInputFingerprint(it LanguageItem, cargoCheck int) string {
	type pkg struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Installed string `json:"installed"`
		Target    string `json:"target"`
		// Vulns are, for a Cargo crate, its vulnerabilities with the fixes
		// each names: the same crate, version and target can be the update for
		// another vulnerability, or for a fix that was named again, and a pull
		// request made for one is not the update for the other. For a gem they
		// are the identifiers only: its target is chosen when the update runs,
		// not from the fixes reported, so the vulnerabilities to clear are
		// what tells one update from another.
		Vulns []string `json:"vulns,omitempty"`
	}
	var files []string
	for _, f := range it.Source.Files {
		if f.Repository == "" {
			files = append(files, f.Path+"\x00"+f.BlobSHA)
		}
	}
	sort.Strings(files)
	absent := append([]string{}, it.Source.Absent...)
	sort.Strings(absent)
	// A directory whose listing decided what the plan read is part of what the
	// update was made from. A plan with none leaves the field out, so the
	// fingerprint of every other plan is the one it had without the field.
	var trees []string
	for _, tr := range it.Source.Trees {
		trees = append(trees, tr.Path+"\x00"+tr.SHA)
	}
	sort.Strings(trees)
	pkgs := []pkg{}
	for _, p := range it.Packages {
		// A package left out of the update was part of what the update was
		// made from, so it stays in the fingerprint: the unit has the same one
		// before and after the update stage. So is a Cargo crate fixed only in
		// other series that the update may take by moving the crates on its
		// way, whether it did or not (from the third generation of the checks).
		// So is a gem the plan matched to Gemfile.lock that the search for a
		// target left to a person.
		if p.Action == ActionUpdate || p.LeftOut || (cargoCheck >= 3 && cargoOtherSeriesTarget(&p)) || bundlerPlannedGem(p) || composerPlannedPackage(p) {
			target := p.SelectionLowerBound
			if p.Ecosystem == typeGemspec || p.Ecosystem == typeComposerVendor {
				// The target of a gem or a Composer package is chosen when the
				// update runs, so it is not an input of the update; the
				// vulnerabilities to clear are.
				target = ""
			}
			name, installed := p.matchName(), p.Installed
			if p.Ecosystem == typeComposerVendor {
				// A scan may write a Composer package's name and version in
				// another spelling than the lock ("v1.2.3" for "1.2.3"); the
				// update is the same one.
				name = strings.ToLower(name)
				if v, ok := parseComposerVersion(installed); ok {
					installed = v.String()
				}
			}
			pkgs = append(pkgs, pkg{p.Ecosystem, name, installed, target, vulnKeys(p)})
		}
	}
	sort.Slice(pkgs, func(i, j int) bool { return fmt.Sprint(pkgs[i]) < fmt.Sprint(pkgs[j]) })
	// The Go the running binaries were built with bounds the go line a Go
	// update may write, so it is part of what the update is made from.
	return hashCanonical(struct {
		Key         string   `json:"key"`
		Files       []string `json:"files"`
		Absent      []string `json:"absent,omitempty"`
		Trees       []string `json:"trees,omitempty"`
		Packages    []pkg    `json:"packages"`
		GoBuiltWith string   `json:"go_built_with,omitempty"`
		// CargoCheck is the generation of the checks a Cargo update is made
		// with; a pull request made by an earlier one does not stand for an
		// update made now.
		CargoCheck int `json:"cargo_check,omitempty"`
		// PHP is the PHP version a Composer update resolves for and where it
		// was taken from. The version the running images state is not in the
		// repository's files, so it is named here: an update made for one
		// PHP does not stand for an update made for another.
		PHP string `json:"php,omitempty"`
	}{it.Key, files, absent, trees, pkgs, it.GoBuiltWith, cargoCheck, composerPHPKey(it)})
}

// composerPHPKey names the PHP version of a Composer item and its source; ""
// for every other item.
func composerPHPKey(it LanguageItem) string {
	if it.Manager != ManagerComposer || it.Composer == nil {
		return ""
	}
	return it.Composer.PHPVersionFrom + "\x00" + it.Composer.PHPVersion
}

// composerPlannedPackage reports whether a package is one the plan matched to
// composer.lock as an update candidate, whatever the update stage made of
// it: a package for which no target was found is manual afterwards, and was
// part of the inputs all the same.
func composerPlannedPackage(p LanguagePackage) bool {
	if p.Ecosystem != typeComposerVendor || (p.Action != ActionUpdate && p.Action != ActionManual) {
		return false
	}
	for _, o := range p.Occurrences {
		if o.Matched {
			return true
		}
	}
	return false
}

// cargoCheckVersion is the generation of the checks of a Cargo update. The
// second tells the versions of one crate apart; the third matches the
// declarations of each crate with its dependencies and refuses cycles.
const cargoCheckVersion = 3

func cargoCheckGeneration(it LanguageItem) int {
	if it.Manager == ManagerCargo {
		return cargoCheckVersion
	}
	return 0
}

// vulnKeys lists the vulnerabilities of a package that its fingerprint names:
// those of a Cargo crate with their fixes, those of a gem by identifier, and
// none for every other package.
func vulnKeys(p LanguagePackage) []string {
	if p.Ecosystem == typeGemspec || p.Ecosystem == typeComposerVendor {
		return rubyVulnKeys(p)
	}
	return cargoVulnKeys(p)
}

// rubyVulnKeys lists the identifiers of a gem's vulnerabilities, sorted and
// without repeats.
func rubyVulnKeys(p LanguagePackage) []string {
	var out []string
	for _, c := range p.CVEs {
		if !containsString(out, c.VulnID) {
			out = append(out, c.VulnID)
		}
	}
	sort.Strings(out)
	return out
}

// bundlerPlannedGem reports whether a package is a gem the plan matched to
// Gemfile.lock as an update candidate, whatever the update stage made of it: a
// gem for which no target was found is manual afterwards, and was part of the
// inputs all the same.
func bundlerPlannedGem(p LanguagePackage) bool {
	if p.Ecosystem != typeGemspec || (p.Action != ActionUpdate && p.Action != ActionManual) {
		return false
	}
	for _, o := range p.Occurrences {
		if o.Matched {
			return true
		}
	}
	return false
}

// bundlerRestoreFromRecord gives the gems of a Bundler item that the pull
// request it is tied to leaves to a person what the record says of them: they
// are manual with the reason they had when the pull request was made.
func bundlerRestoreFromRecord(it *LanguageItem, rec *PRRecord) {
	if it.Manager != ManagerBundler || rec.Lang == nil {
		return
	}
	for i := range it.Packages {
		p := &it.Packages[i]
		if p.Ecosystem != typeGemspec || p.Action != ActionUpdate || !bundlerPlannedGem(*p) {
			continue
		}
		for _, x := range rec.Lang.Remaining {
			if x.Planned && x.Ecosystem == p.Ecosystem && x.Name == p.matchName() {
				manualPackage(p, x.Reason, x.Detail)
				break
			}
		}
	}
}

// composerRestoreFromRecord gives the packages of a Composer item that the pull
// request it is tied to leaves to a person what the record says of them: they
// are manual with the reason they had when the pull request was made.
func composerRestoreFromRecord(it *LanguageItem, rec *PRRecord) {
	if it.Manager != ManagerComposer || rec.Lang == nil {
		return
	}
	for i := range it.Packages {
		p := &it.Packages[i]
		if p.Ecosystem != typeComposerVendor || p.Action != ActionUpdate || !composerPlannedPackage(*p) {
			continue
		}
		// A package the update took to another version or took away,
		// though the search left it to a person, is part of the pull request.
		for _, e := range rec.Lang.Packages {
			if e.Ecosystem == p.Ecosystem && e.Name == p.matchName() && e.From == cargoFrom(*p) {
				p.AdoptedVersion, p.Removed, p.Reason, p.Detail = e.Adopted, e.Removed, ReasonUpdateAlreadyProposed, ""
				break
			}
		}
		for _, x := range rec.Lang.Remaining {
			if x.Planned && x.Ecosystem == p.Ecosystem && x.Name == p.matchName() {
				manualPackage(p, x.Reason, x.Detail)
				break
			}
		}
	}
}

// cargoVulnKeys lists the vulnerabilities of a Cargo crate with the fixes each
// names, sorted; nil for every other package.
func cargoVulnKeys(p LanguagePackage) []string {
	if p.Ecosystem != typeCargo {
		return nil
	}
	var out []string
	for _, c := range p.CVEs {
		var fixes []string
		for _, alt := range c.FixedVers {
			fixes = append(fixes, splitFixed(alt)...)
		}
		sort.Strings(fixes)
		out = append(out, c.VulnID+"="+strings.Join(fixes, ","))
	}
	sort.Strings(out)
	return out
}

// languageLockPath is the lockfile a language item updates, "" when the files
// the plan read do not name exactly one.
func languageLockPath(it LanguageItem) string {
	if it.Manager == ManagerMaven {
		return mavenRootPom(it)
	}
	found := ""
	n := 0
	for _, f := range it.Source.Files {
		if f.Repository == "" && path.Base(f.Path) == it.Manager.LockfileName() {
			found = f.Path
			n++
		}
	}
	if n != 1 {
		return ""
	}
	return found
}

// mavenRootPom is the pom.xml of the directory of a Maven item, the file
// that stands for the reactor (its modules' pom files are read with it), ""
// when the plan did not read it.
func mavenRootPom(it LanguageItem) string {
	root := it.Source.Directory
	if root == "" {
		root = "."
	}
	want := pathIn(root, "pom.xml")
	for _, f := range it.Source.Files {
		if f.Repository == "" && f.Path == want {
			return want
		}
	}
	return ""
}

// proposalFor returns the record of a pull request of this tool made from the
// inputs of the item (its fingerprint): an open one first, then a merged one,
// then a closed one. A replaced one was closed in favour of another and does
// not stand for the inputs.
//
// The record has to be the item's own: the same repository (by ID when repoID
// is not 0), the same manager, and the target key the item's repository, base
// branch, dependency directory and lockfile give. A record rebuilt from a
// marker is never used: a marker can be written by anyone with push access, so
// the fingerprint in it proves nothing; only a record this tool made itself,
// after creating the pull request, or one whose inputs this program has
// checked by running the update again (InputVerified), stands for an update.
func (f PRStoreFile) proposalFor(it LanguageItem, fingerprint string, repoID int64) *PRRecord {
	lock := languageLockPath(it)
	root := it.Source.Directory
	if root == "" {
		root = "."
	}
	var best *PRRecord
	rank := func(s PRState) int {
		switch s {
		case PRStateOpen:
			return 3
		case PRStateMerged:
			return 2
		case PRStateClosed:
			return 1
		}
		return 0
	}
	for i := range f.PRs {
		rec := &f.PRs[i]
		if kindOf(rec.Kind) != prKindLanguage || rec.Lang == nil || rec.Lang.InputFingerprint != fingerprint ||
			((rec.MarkerOnly || rec.Recovered) && !rec.InputVerified) || rank(rec.State) == 0 ||
			!strings.EqualFold(rec.Repo, it.Source.Repository) || (repoID != 0 && rec.RepoID != repoID) ||
			rec.Lang.Manager != string(it.Manager) || lock == "" ||
			rec.TargetKey != TargetKeyOf(prKindLanguage, rec.RepoID, it.Source.BaseBranch, lock, []string{root}) {
			continue
		}
		if best == nil || rank(rec.State) > rank(best.State) {
			best = rec
		}
	}
	return best
}

// BindProposedLanguageUpdates is the step before the update stage. A
// dependency update candidate whose inputs have a fingerprint a pull request
// of the records was made from is not run again: it becomes a pr_candidate
// with ReasonUpdateAlreadyProposed, and the pull request stage ties it to that
// pull request. It returns the indexes of the items left to run, in the order
// to run them: items whose lockfile has no open pull request first, those that
// have one (made from other inputs) after, each group in plan order. Without
// readable records nothing is bound.
func BindProposedLanguageUpdates(plan *Plan, store PRStorage) (order []int, bound int) {
	return BindProposedLanguageUpdatesAt(plan, store, time.Now())
}

// BindProposedLanguageUpdatesAt is BindProposedLanguageUpdates at the given
// time. It also gives each candidate the fingerprint of its inputs as they are
// before the update stage changes any package, and settles it against the
// waits the records hold, in this order:
//
//   - a pull request made from the same inputs wins; the item's wait is over;
//   - a stop of the chain update is noted on the item, which is then run;
//   - an item put off for the age of a release is deferred, without a job,
//     until the time the record gives;
//   - any other item is run.
func BindProposedLanguageUpdatesAt(plan *Plan, store PRStorage, now time.Time) (order []int, bound int) {
	var file PRStoreFile
	if store != nil {
		if f, found, err := store.Load(); err == nil && found {
			file = f
		}
	}
	openOn := func(it LanguageItem) bool {
		lock := languageLockPath(it)
		for _, rec := range file.PRs {
			if rec.State == PRStateOpen && kindOf(rec.Kind) == prKindLanguage && strings.EqualFold(rec.Repo, it.Source.Repository) &&
				rec.BaseBranch == it.Source.BaseBranch && lock != "" && rec.Path == lock {
				return true
			}
		}
		return false
	}
	var first, later, deps []int
	for i := range plan.LanguageItems {
		it := &plan.LanguageItems[i]
		depsOnly := cargoDependentsOnly(it)
		if it.Category != CategoryDependencyUpdateCandidate && !depsOnly {
			continue
		}
		fingerprint := LanguageInputFingerprint(*it)
		it.inputFingerprint = fingerprint
		if it.Manager == ManagerCargo {
			// When each crate was last tried orders them under the limit of a
			// dependents run, in any Cargo unit.
			it.depTurn = file.cargoTurnOf(*it)
		}
		if rec := file.proposalFor(*it, fingerprint, 0); rec != nil {
			it.Category, it.Reason = CategoryPRCandidate, ReasonUpdateAlreadyProposed
			it.Detail = fmt.Sprintf("the inputs are those of pull request #%d, so the update was not run again", rec.Number)
			it.waitIntent = &langWaitIntent{Clear: true}
			cargoRestoreFromRecord(it, rec)
			bundlerRestoreFromRecord(it, rec)
			composerRestoreFromRecord(it, rec)
			bound++
			continue
		}
		if depsOnly {
			deps = append(deps, i)
			continue
		}
		for _, w := range file.LangWaits {
			if !w.sameItem(it.Source.Repository, it.Source.BaseBranch, languageLockPath(*it), fingerprint) {
				continue
			}
			w := w
			if w.isStop() {
				it.chainStopped = &w
			} else {
				it.priorWait = &w
			}
		}
		if w := it.priorWait; it.chainStopped == nil && w != nil && w.Kind == releaseAgeWait && w.RetryAfter.After(now) && composerWaitHolds(it, w) {
			retry := w.RetryAfter
			deferItem(it, ReasonReleaseTooNew, releaseAgeWaitDetail(it, retry))
			it.RetryAfter = &retry
			composerRestoreWaited(it, w)
			continue
		}
		if openOn(*it) {
			later = append(later, i)
		} else {
			first = append(first, i)
		}
	}
	// The units of crates fixed only in other series come last, the one whose
	// turn came longest ago (or never) first.
	sort.SliceStable(deps, func(a, b int) bool {
		return plan.LanguageItems[deps[a]].depTurn.lastAt().Before(plan.LanguageItems[deps[b]].depTurn.lastAt())
	})
	return append(append(first, later...), deps...), bound
}

// releaseAgeWaitDetail is the detail of an item put off, without a job, until
// the release it waits for is old enough. The wait of a Bundler item is for
// the cooldown of the project's Gemfile, which is given in days.
func releaseAgeWaitDetail(it *LanguageItem, retry time.Time) string {
	if it.Manager == ManagerBundler && it.Ruby != nil && it.Ruby.CooldownDays > 0 {
		return fmt.Sprintf("a version the update brings in was published less than %d days ago, the cooldown the Gemfile asks for; it is tried again after %s", it.Ruby.CooldownDays, retry.UTC().Format(time.RFC3339))
	}
	if it.Manager == ManagerComposer && it.Composer != nil && it.Composer.CooldownSeconds > 0 {
		return fmt.Sprintf("a version the update brings in was published less than %s ago, the cooldown period composer.json sets; it is tried again after %s", composerPeriodText(it.Composer.CooldownSeconds), retry.UTC().Format(time.RFC3339))
	}
	return "a version the update brings in was published less than the minimum age ago; it is tried again after " + retry.UTC().Format(time.RFC3339)
}

// cargoDependentsOnly says whether an item is a Cargo unit with no update
// candidate whose crates fixed only in other series a dependents run may
// take: the update stage runs it after the units of update candidates.
func cargoDependentsOnly(it *LanguageItem) bool {
	if it.Manager != ManagerCargo || it.Cargo == nil || it.Category != CategoryManual {
		return false
	}
	found := false
	for i := range it.Packages {
		p := &it.Packages[i]
		if p.Action == ActionUpdate {
			return false
		}
		found = found || cargoOtherSeriesTarget(p)
	}
	return found
}

// HasCargoDependentsOnly reports whether the plan has a unit cargoDependentsOnly
// is true of.
func HasCargoDependentsOnly(plan *Plan) bool {
	for i := range plan.LanguageItems {
		if cargoDependentsOnly(&plan.LanguageItems[i]) {
			return true
		}
	}
	return false
}

// cargoRestoreFromRecord gives the crates fixed only in other series that the
// record of the pull request an item is tied to took what the record says of
// them: they are part of the pull request, not crates for a person.
func cargoRestoreFromRecord(it *LanguageItem, rec *PRRecord) {
	if it.Manager != ManagerCargo || rec.Lang == nil {
		return
	}
	for i := range it.Packages {
		p := &it.Packages[i]
		if !cargoOtherSeriesTarget(p) {
			continue
		}
		for _, e := range rec.Lang.Packages {
			if e.Ecosystem == p.Ecosystem && e.Name == p.matchName() && e.From == p.Installed {
				p.Action, p.Reason, p.Detail = ActionUpdate, ReasonUpdateAlreadyProposed, ""
				p.AdoptedVersion, p.Removed, p.Through = e.Adopted, e.Removed, e.Through
				break
			}
		}
	}
}

// RunLanguageUpdates binds the candidates to the pull requests already made
// from their inputs, then runs the update stage over the rest in the order
// BindProposedLanguageUpdates gives, so that a limit on the jobs of a pass
// defers the units that already have a pull request rather than those that
// have none. run is the stage's Run.
func RunLanguageUpdates(ctx context.Context, run func(context.Context, *Plan) LangUpdateUsage, plan *Plan, store PRStorage) (use LangUpdateUsage, bound int) {
	order, bound := BindProposedLanguageUpdates(plan, store)
	return RunLanguageUpdatesInOrder(ctx, run, plan, order), bound
}

// RunLanguageUpdatesInOrder runs the update stage over the items at the
// indexes, in that order, and puts their results back in the plan. It is the
// second half of RunLanguageUpdates, for a caller that needs to know whether
// anything is left to run before it sets the stage up.
func RunLanguageUpdatesInOrder(ctx context.Context, run func(context.Context, *Plan) LangUpdateUsage, plan *Plan, order []int) (use LangUpdateUsage) {
	if len(order) == 0 {
		return use
	}
	sub := &Plan{LanguageItems: make([]LanguageItem, len(order))}
	for k, i := range order {
		sub.LanguageItems[k] = plan.LanguageItems[i]
	}
	use = run(ctx, sub)
	for k, i := range order {
		plan.LanguageItems[i] = sub.LanguageItems[k]
	}
	return use
}
