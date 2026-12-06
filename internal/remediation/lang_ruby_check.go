package remediation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ReasonGemRubyRequirementUnmet: a version of a gem the update brings in asks
// for a newer Ruby than the project runs, or a newer RubyGems than the work
// image has.
const ReasonGemRubyRequirementUnmet Reason = "gem_ruby_requirement_unmet"

// BundlerLockChange is what a checked update did to Gemfile.lock.
type BundlerLockChange struct {
	// Targets are the gems asked for, before and after.
	Targets []BundlerGemChange `json:"targets"`
	// Others are the gems other than the targets whose version changed (both
	// versions set), that were added (From empty) or that were removed (To
	// empty).
	Others []BundlerGemChange `json:"others,omitempty"`
	// MaxRubyGems is the highest RubyGems version the distributions the
	// update brings in ask for, "" when none asks for one.
	MaxRubyGems string `json:"max_rubygems,omitempty"`
	// MaxRubyGemsOp is the operator of the requirement that sets it (">",
	// ">=", "=" or "~>"), "" in a record made before it was kept.
	MaxRubyGemsOp string `json:"max_rubygems_op,omitempty"`
}

// BundlerGemChange is a gem whose version changed, appeared or went away.
type BundlerGemChange struct {
	Name string `json:"name"`
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

// bundlerChecker checks the Gemfile.lock a work container returned against the
// one it was given. The container is not trusted: the file may have been made
// to look like the result of an update, so everything that is accepted is
// either what a Bundler update does (and the compact index confirms) or is
// left as it was.
type bundlerChecker struct {
	index GemIndex
	// run is what the update has read of the index; a gem looked up before is
	// not looked up again, and the names it holds count against the budget of
	// names one lockfile's update may look up.
	run *rubyRun
}

// bundlerCheckInput is what the check works from.
type bundlerCheckInput struct {
	// Before is the original lockfile, and Inputs what the job was given.
	Before *bundlerLock
	Inputs *bundlerInputs
	// Result is the Gemfile.lock the job returned.
	Result  []byte
	Targets []bundlerTarget
	// Ruby is the Ruby version of the project and RubyGems the version of
	// the work image's RubyGems.
	Ruby, RubyGems string
	// CooldownDays is the cooldown of the Gemfile; 0 for none.
	CooldownDays int
	Now          time.Time
}

// bundlerChecked is a result that passed the checks.
type bundlerChecked struct {
	// Restored is the lockfile with the original GIT and PATH sections put
	// back; After is it read.
	Restored []byte
	After    *bundlerLock
	Change   *BundlerLockChange
}

// bundlerGraph is a lockfile by gem name.
type bundlerGraph struct {
	lock     *bundlerLock
	versions map[string]string
	rows     map[string][]bundlerSpec
	// gem marks the gems of the GEM section.
	gem map[string]bool
}

func newBundlerGraph(l *bundlerLock) *bundlerGraph {
	g := &bundlerGraph{lock: l, versions: map[string]string{}, rows: map[string][]bundlerSpec{}, gem: map[string]bool{}}
	add := func(src *bundlerSource, fromGem bool) {
		for _, sp := range src.Specs {
			g.versions[sp.Name] = sp.Version
			g.rows[sp.Name] = append(g.rows[sp.Name], sp)
			if fromGem {
				g.gem[sp.Name] = true
			}
		}
	}
	add(l.Gem, true)
	for _, s := range l.Sources {
		add(s, false)
	}
	return g
}

// resolve is the version a dependency on a gem of that name goes to: bundler
// is the version that wrote the lockfile.
func (g *bundlerGraph) resolve(name string) (string, bool) {
	if name == "bundler" {
		return g.lock.BundledWith, true
	}
	v, ok := g.versions[name]
	return v, ok
}

// platforms are the platforms of a gem's rows, sorted ("" is ruby).
func (g *bundlerGraph) platforms(name string) []string {
	var out []string
	for _, sp := range g.rows[name] {
		out = append(out, sp.Platform)
	}
	sort.Strings(out)
	return out
}

// rowText is the lines of a gem's rows, by platform, as written.
func (g *bundlerGraph) rowText(name string) string {
	rows := append([]bundlerSpec(nil), g.rows[name]...)
	sort.Slice(rows, func(i, j int) bool { return rows[i].Platform < rows[j].Platform })
	var parts []string
	for _, sp := range rows {
		parts = append(parts, strings.Join(sp.Lines, "\n"))
	}
	return strings.Join(parts, "\n--\n")
}

// edgeNames are the gems a gem's rows depend on, other than bundler, that the
// lockfile holds.
func (g *bundlerGraph) edgeNames(name string) []string {
	seen := map[string]bool{}
	var out []string
	for _, sp := range g.rows[name] {
		for _, d := range sp.Deps {
			if d.Name == "bundler" || seen[d.Name] {
				continue
			}
			if _, ok := g.versions[d.Name]; ok {
				seen[d.Name] = true
				out = append(out, d.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// reach is the gems the gems of start lead to through the rows of gems of the
// GEM section: start itself, and what each gem reached depends on. A gem of a
// git or path source is not entered, and so is not reached.
func (g *bundlerGraph) reach(start map[string]bool) map[string]bool {
	seen := map[string]bool{}
	var queue []string
	for n := range start {
		if g.gem[n] {
			seen[n] = true
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, t := range g.edgeNames(n) {
			if g.gem[t] && !seen[t] {
				seen[t] = true
				queue = append(queue, t)
			}
		}
	}
	return seen
}

// cycle returns a gem on a dependency cycle, "" when the graph has none.
func (g *bundlerGraph) cycle() string {
	const white, grey, black = 0, 1, 2
	color := map[string]int{}
	var names []string
	for n := range g.versions {
		names = append(names, n)
	}
	sort.Strings(names)
	var found string
	var visit func(n string) bool
	visit = func(n string) bool {
		color[n] = grey
		for _, t := range g.edgeNames(n) {
			switch color[t] {
			case grey:
				found = t
				return true
			case white:
				if visit(t) {
					return true
				}
			}
		}
		color[n] = black
		return false
	}
	for _, n := range names {
		if color[n] == white && visit(n) {
			return found
		}
	}
	return ""
}

// sectionText is the text of the section of a lockfile with the title, "" when
// it has none.
func sectionText(l *bundlerLock, title string) string {
	for _, s := range l.Sections {
		if s.Title == title {
			return s.Raw
		}
	}
	return ""
}

// depKeys writes the dependencies of a row so that two rows that depend on the
// same gems by the same requirements have the same keys, whatever the order of
// the lines and of the requirements and the way the default requirement is
// spelled. ok is false when a requirement is not one this version reads.
func depKeys(names []string, reqs [][]string) ([]string, bool) {
	out := make([]string, len(names))
	for i := range names {
		n, ok := normalizeGemRequirements(reqs[i])
		if !ok {
			return nil, false
		}
		out[i] = names[i] + " " + strings.Join(n, ",")
	}
	sort.Strings(out)
	return out, true
}

func lockDepKeys(deps []bundlerDep) ([]string, bool) {
	names, reqs := make([]string, len(deps)), make([][]string, len(deps))
	for i, d := range deps {
		names[i], reqs[i] = d.Name, d.Reqs
	}
	return depKeys(names, reqs)
}

func indexDepKeys(deps []GemIndexDep) ([]string, bool) {
	names, reqs := make([]string, len(deps)), make([][]string, len(deps))
	for i, d := range deps {
		names[i], reqs[i] = d.Name, d.Reqs
	}
	return depKeys(names, reqs)
}

// findIndexRow finds the distribution of a gem the index lists under a version
// and platform as the lockfile writes them. A distribution with a content
// address is not one.
func findIndexRow(rows []GemIndexRow, version, platform string) (GemIndexRow, bool) {
	for _, r := range rows {
		if !r.ContentAddressed && r.Version == version && r.Platform == platform {
			return r, true
		}
	}
	return GemIndexRow{}, false
}

// specRowName writes a lockfile row as the index names it.
func specRowName(name string, sp bundlerSpec) string {
	if sp.Platform == "" {
		return name + " " + sp.Version
	}
	return name + " " + sp.Version + "-" + sp.Platform
}

// gemRequirementFloor is the highest version the requirements ask for at
// least, "" when none of them asks for a lowest version.
func gemRequirementFloor(list []string) string {
	v, _ := gemRequirementFloorOp(list)
	return v
}

// gemRequirementFloorOp is gemRequirementFloor with the operator of the
// requirement that sets it (">", ">=", "=" or "~>"); at the same version the
// one that leaves out more (">") is the one given.
func gemRequirementFloorOp(list []string) (version, op string) {
	reqs, ok := parseGemRequirements(list)
	if !ok {
		return "", ""
	}
	var best gemVersion
	have := false
	for _, r := range reqs {
		switch r.op {
		case ">=", ">", "=", "~>":
			c := 0
			if have {
				c = r.v.compare(best)
			}
			if !have || c > 0 || (c == 0 && r.op == ">") {
				best, op, have = r.v, r.op, true
			}
		}
	}
	if !have {
		return "", ""
	}
	return best.String(), op
}

// exactRequirement is the version a list of requirements asks for with "=".
func exactRequirement(list []string) (string, bool) {
	for _, s := range list {
		if r, ok := parseGemRequirement(s); ok && r.op == "=" {
			return r.v.String(), true
		}
	}
	return "", false
}

// sameVersion reports whether two versions are equal as RubyGems compares them.
func sameGemVersion(a, b string) bool { return versionsEqual(schemeRubyGems, a, b) }

// check judges the file the job returned. A nil failure means the update is
// what a Bundler update of the targets does, as far as these checks go; the
// change is then described.
func (c *bundlerChecker) check(ctx context.Context, in bundlerCheckInput) (*bundlerChecked, *updateFailure) {
	if c.index == nil || c.run == nil || in.Before == nil || in.Inputs == nil {
		return nil, failedFailure(ReasonUpdateInputInvalid, "the Gemfile.lock check has no compact index, lookup record or inputs")
	}
	r := &bundlerCheckRun{ctx: ctx, c: c, in: in, before: newBundlerGraph(in.Before)}
	return r.run()
}

// bundlerCheckRun is the state of one check.
type bundlerCheckRun struct {
	ctx    context.Context
	c      *bundlerChecker
	in     bundlerCheckInput
	before *bundlerGraph
	after  *bundlerGraph
	// restored is the lockfile read after the original sections are back.
	restored *bundlerLock

	// changed, added and removed are the gems of the GEM section by name.
	changed, added, removed map[string]bool
	// rows are the compact index files of the gems looked at.
	rows map[string][]GemIndexRow
	// maxRubyGems is the highest RubyGems version the distributions the
	// update brings in ask for.
	maxRubyGems, maxRubyGemsOp string
}

func (r *bundlerCheckRun) run() (*bundlerChecked, *updateFailure) {
	in := r.in
	res, err := parseBundlerLock(in.Result)
	if err != nil {
		return nil, manualFailure(ReasonOutputFilesInvalid, "the updated Gemfile.lock cannot be read: %v", err)
	}
	if fail := r.sections(res); fail != nil {
		return nil, fail
	}
	text, err := in.Inputs.restore(res)
	if err != nil {
		return nil, manualFailure(ReasonOutputFilesInvalid, "the updated Gemfile.lock: %v", err)
	}
	r.restored, err = parseBundlerLock([]byte(text))
	if err != nil {
		return nil, manualFailure(ReasonOutputFilesInvalid, "the updated Gemfile.lock with its sections put back cannot be read: %v", err)
	}
	if fail := r.sameOutsideGems(); fail != nil {
		return nil, fail
	}
	r.after = newBundlerGraph(r.restored)
	if text == in.Before.Raw {
		f := manualFailure(ReasonTargetNotUpdated, "the update left Gemfile.lock unchanged")
		f.lockUnchanged = true
		return nil, f
	}
	if fail := r.versions(); fail != nil {
		return nil, fail
	}
	if fail := r.index(); fail != nil {
		return nil, fail
	}
	if fail := r.graph(); fail != nil {
		return nil, fail
	}
	if fail := r.cooldown(); fail != nil {
		return nil, fail
	}
	return &bundlerChecked{Restored: []byte(text), After: r.restored, Change: r.change()}, nil
}

// sections requires the sections of the job's result that the update may not
// change to be as they were sent.
func (r *bundlerCheckRun) sections(res *bundlerLock) *updateFailure {
	for _, title := range []string{"PLATFORMS", "DEPENDENCIES", "RUBY VERSION", "BUNDLED WITH", "RUBY ABIS"} {
		if sectionText(r.in.Before, title) != sectionText(res, title) {
			return manualFailure(ReasonLockfileFormatChanged, "the update changed the section %s of Gemfile.lock", title)
		}
	}
	if r.in.Before.HasChecksums != res.HasChecksums {
		return manualFailure(ReasonLockfileFormatChanged, "the update changed whether Gemfile.lock has the section CHECKSUMS")
	}
	return nil
}

// sameOutsideGems requires the lockfile with its sections put back to have the
// sections of the original in the same order, and every one of them but the GEM
// section and CHECKSUMS to be as it was.
func (r *bundlerCheckRun) sameOutsideGems() *updateFailure {
	was, now := r.in.Before.Sections, r.restored.Sections
	if len(was) != len(now) {
		return manualFailure(ReasonLockfileFormatChanged, "the update changed the sections of Gemfile.lock (%d, now %d)", len(was), len(now))
	}
	for i := range was {
		if was[i].Title != now[i].Title {
			return manualFailure(ReasonLockfileFormatChanged, "the update changed the order of the sections of Gemfile.lock (%s, now %s)", was[i].Title, now[i].Title)
		}
		if was[i].Title == "GEM" || was[i].Title == "CHECKSUMS" {
			continue
		}
		if was[i].Raw != now[i].Raw {
			return manualFailure(ReasonUnexplainedDiff, "the update changed the section %s of Gemfile.lock", was[i].Title)
		}
	}
	return nil
}

// versions classifies the gems of the GEM section and checks what needs no
// index: the targets, the rows of the gems that are not changed, the platform
// rows and the versions that go down.
func (r *bundlerCheckRun) versions() *updateFailure {
	b, a := r.before, r.after
	r.changed, r.added, r.removed = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for n := range b.gem {
		v, ok := a.versions[n]
		switch {
		case !ok || !a.gem[n]:
			r.removed[n] = true
		case !sameGemVersion(v, b.versions[n]):
			r.changed[n] = true
		}
	}
	for n := range a.gem {
		if !b.gem[n] {
			r.added[n] = true
		}
	}
	for _, t := range r.in.Targets {
		switch {
		case !b.gem[t.Name] || !sameGemVersion(b.versions[t.Name], t.From):
			return failedFailure(ReasonUpdateInputInvalid, "Gemfile.lock does not hold %s %s from rubygems.org, which the update starts from", t.Name, t.From)
		case r.removed[t.Name]:
			return pkgFailure(t.Name, ReasonTargetRemoved, "%s is no longer in the updated Gemfile.lock", t.Name)
		case !sameGemVersion(a.versions[t.Name], t.To):
			return pkgFailure(t.Name, ReasonTargetNotUpdated, "%s is at %s in the updated Gemfile.lock, not at the target %s", t.Name, a.versions[t.Name], t.To)
		}
	}
	for n := range b.gem {
		if r.removed[n] {
			continue
		}
		if !sameStrings(b.platforms(n), a.platforms(n)) {
			return manualFailure(ReasonUnexplainedDiff, "the update changed the platforms %s is locked for", n)
		}
		if r.changed[n] {
			if c, ok := compareVersions(schemeRubyGems, a.versions[n], b.versions[n]); !ok || c < 0 {
				return manualFailure(ReasonUnexplainedDiff, "the update lowered %s from %s to %s", n, b.versions[n], a.versions[n])
			}
			continue
		}
		if b.rowText(n) != a.rowText(n) {
			return manualFailure(ReasonUnexplainedDiff, "the update changed the rows of %s, whose version it did not change", n)
		}
	}
	return nil
}

// lookupNames are the gems whose index files the check needs: every gem of the
// GEM section after the update, and the gems whose old rows are compared.
func (r *bundlerCheckRun) lookupNames() []string {
	set := map[string]bool{}
	for n := range r.after.gem {
		set[n] = true
	}
	for n := range r.removed {
		set[n] = true
	}
	var names []string
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// rowFailure is the failure of the lookup of an index file.
func (r *bundlerCheckRun) lookupFailure(err error, name string) *updateFailure {
	switch {
	case errors.Is(err, errGemIndexNames), errors.Is(err, errGemIndexTotal), errors.Is(err, errGemIndexOverLimit):
		return manualFailure(ReasonRegistryCheckLimit, "the index files the update reads are over what one update may read (at %s): %v", name, clip(err.Error(), 200))
	}
	return lookupFailure(r.ctx, err, "the compact index file of "+name)
}

// missingRow is a row of the lockfile as it was that the index no longer lists
// under that version and platform.
type missingRow struct {
	name string
	sp   bundlerSpec
}

// index checks every row of the gems of the GEM section against the compact
// index: that each row the update brought is there, that its requirements
// match, and that the rows as they were were listed too.
func (r *bundlerCheckRun) index() *updateFailure {
	names := r.lookupNames()
	fresh := 0
	for _, n := range names {
		if _, ok := r.c.run.rows[n]; !ok {
			fresh++
		}
	}
	if len(r.c.run.rows)+fresh > maxGemIndexNames {
		return manualFailure(ReasonRegistryCheckLimit, "the update needs the index files of %d more gems, and one update may look up %d in all (%d already read)", fresh, maxGemIndexNames, len(r.c.run.rows))
	}
	r.rows = map[string][]GemIndexRow{}
	for _, n := range names {
		rows, err := r.c.run.info(r.ctx, r.c.index, n)
		switch {
		case err == nil:
			r.rows[n] = rows
		case errors.Is(err, ErrReleaseNotFound) && !(r.after.gem[n] && (r.changed[n] || r.added[n])):
			// A gem the index no longer has: its rows are looked for in the
			// list of withdrawn distributions.
			r.rows[n] = nil
		case errors.Is(err, ErrReleaseNotFound):
			return manualFailure(ReasonDistributionMismatch, "%s is not published on rubygems.org", n)
		default:
			return r.lookupFailure(err, n)
		}
	}

	var missing []missingRow
	var maxRubyGems, maxRubyGemsOp string
	for _, n := range gemSetKeys(r.after.gem) {
		for _, sp := range r.after.rows[n] {
			row, found := findIndexRow(r.rows[n], sp.Version, sp.Platform)
			isNew := r.changed[n] || r.added[n]
			switch {
			case !found && isNew:
				return manualFailure(ReasonDistributionMismatch, "the compact index of rubygems.org does not list %s", specRowName(n, sp))
			case !found:
				missing = append(missing, missingRow{n, sp})
				continue
			}
			if fail := r.sameDependencies(n, sp, row); fail != nil {
				return fail
			}
			if !isNew {
				continue
			}
			if fail := r.requirements(n, sp, row); fail != nil {
				return fail
			}
			// ">= 0" is what a gem that asks nothing of RubyGems declares.
			if f, op := gemRequirementFloorOp(row.RubyGems); f != "" && (op != ">=" || compareGem(f, "0") != 0) {
				if maxRubyGems == "" || compareGem(f, maxRubyGems) > 0 || (compareGem(f, maxRubyGems) == 0 && op == ">") {
					maxRubyGems, maxRubyGemsOp = f, op
				}
			}
		}
	}
	r.maxRubyGems, r.maxRubyGemsOp = maxRubyGems, maxRubyGemsOp
	// The rows of the gems the update changed or took out, as they were.
	for _, n := range gemSetKeys(r.changed, r.removed) {
		for _, sp := range r.before.rows[n] {
			row, found := findIndexRow(r.rows[n], sp.Version, sp.Platform)
			if !found {
				missing = append(missing, missingRow{n, sp})
				continue
			}
			if fail := r.sameDependencies(n, sp, row); fail != nil {
				return fail
			}
		}
	}
	if fail := r.unlisted(missing); fail != nil {
		return fail
	}
	return r.checksums()
}

func compareGem(a, b string) int {
	c, _ := compareVersions(schemeRubyGems, a, b)
	return c
}

func gemSetKeys(sets ...map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range sets {
		for k := range s {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// sameDependencies requires the dependencies a lockfile row has to be those of
// the same distribution in the index.
func (r *bundlerCheckRun) sameDependencies(name string, sp bundlerSpec, row GemIndexRow) *updateFailure {
	got, ok1 := lockDepKeys(sp.Deps)
	want, ok2 := indexDepKeys(row.Deps)
	if !ok1 || !ok2 || !sameStrings(got, want) {
		return manualFailure(ReasonDistributionMismatch, "the dependencies of %s in Gemfile.lock are not the ones the compact index lists for it", specRowName(name, sp))
	}
	return nil
}

// requirements requires the Ruby of the project and the RubyGems of the work
// image to meet what a distribution the update brings in asks for.
func (r *bundlerCheckRun) requirements(name string, sp bundlerSpec, row GemIndexRow) *updateFailure {
	for _, c := range []struct {
		what, have string
		reqs       []string
	}{{"Ruby", r.in.Ruby, row.Ruby}, {"RubyGems", r.in.RubyGems, row.RubyGems}} {
		if len(c.reqs) == 0 {
			continue
		}
		if ok, valid := gemRequirementsAllow(c.reqs, c.have); !valid || !ok {
			return manualFailure(ReasonGemRubyRequirementUnmet, "%s asks for %s %s, which %s does not meet", specRowName(name, sp), c.what, strings.Join(c.reqs, ", "), c.have)
		}
	}
	return nil
}

// unlisted explains the rows of the lockfile that the index no longer lists:
// the list of versions of the index says whether each was withdrawn.
func (r *bundlerCheckRun) unlisted(missing []missingRow) *updateFailure {
	if len(missing) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, m := range missing {
		if !seen[m.name] {
			seen[m.name] = true
			names = append(names, m.name)
		}
	}
	sort.Strings(names)
	left := maxGemIndexTotalBytes - r.c.run.bytes
	if left <= 0 {
		return manualFailure(ReasonGemReleaseUnverifiable, "%s is not in the compact index, and the update has no room left to read the list of withdrawn versions", specRowName(missing[0].name, missing[0].sp))
	}
	yanks, n, err := r.c.index.Yanks(r.ctx, names, left)
	r.c.run.bytes += n
	switch {
	case errors.Is(err, errGemIndexOverLimit):
		return manualFailure(ReasonGemReleaseUnverifiable, "%s is not in the compact index, and the list of withdrawn versions is over the limit of what is read", specRowName(missing[0].name, missing[0].sp))
	case err != nil:
		return lookupFailure(r.ctx, err, "the list of versions of the index")
	}
	var unconfirmed []string
	var yanked []string
	for _, m := range missing {
		was := false
		for _, y := range yanks[m.name] {
			if y.Version == m.sp.Version && y.Platform == m.sp.Platform {
				was = true
			}
		}
		if was {
			yanked = append(yanked, specRowName(m.name, m.sp))
		} else {
			unconfirmed = append(unconfirmed, specRowName(m.name, m.sp))
		}
	}
	if len(unconfirmed) > 0 {
		return manualFailure(ReasonGemReleaseUnverifiable, "%s is not in the compact index of rubygems.org, and the list of versions does not say it was withdrawn", strings.Join(firstN(unconfirmed, 3), ", "))
	}
	return manualFailure(ReasonReleaseYanked, "%s was withdrawn from rubygems.org", strings.Join(firstN(yanked, 3), ", "))
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// checksums applies the rules of the CHECKSUMS section: a row the update
// brought has the checksum the index gives it, and every other entry is as it
// was.
func (r *bundlerCheckRun) checksums() *updateFailure {
	if !r.in.Before.HasChecksums {
		return nil
	}
	b, a := r.in.Before, r.restored
	type key struct{ name, version, platform string }
	was := map[key]bundlerChecksum{}
	for _, c := range b.Checksums {
		was[key{c.Name, c.Version, c.Platform}] = c
	}
	got := map[key]bundlerChecksum{}
	for _, c := range a.Checksums {
		got[key{c.Name, c.Version, c.Platform}] = c
	}
	rowKeys := map[key]bool{}
	for n := range r.after.gem {
		for _, sp := range r.after.rows[n] {
			rowKeys[key{n, sp.Version, sp.Platform}] = true
		}
	}
	for k, c := range got {
		_, listed := r.after.versions[k.name]
		switch {
		case k.name == "bundler" || (listed && !r.after.gem[k.name]):
			// The bundler entry and the entries of git and path gems are not
			// for the update to change.
			if old, had := was[k]; !had || old.Raw != c.Raw {
				return manualFailure(ReasonLockfileFormatChanged, "the update changed the CHECKSUMS entry of %s", k.name)
			}
		case !rowKeys[k]:
			return manualFailure(ReasonOutputFilesInvalid, "CHECKSUMS has an entry for %s (%s), which Gemfile.lock has no row for", k.name, k.version)
		case r.changed[k.name] || r.added[k.name]:
			row, ok := findIndexRow(r.rows[k.name], k.version, k.platform)
			if !ok || row.Checksum == "" || c.Sha256 != row.Checksum {
				return manualFailure(ReasonDistributionMismatch, "the checksum of %s %s in Gemfile.lock is not the one the compact index gives", k.name, k.version)
			}
		default:
			if old, had := was[k]; !had || old.Raw != c.Raw {
				return manualFailure(ReasonLockfileFormatChanged, "the update changed the CHECKSUMS entry of %s, whose version it did not change", k.name)
			}
		}
	}
	for k := range rowKeys {
		if _, has := got[k]; has {
			continue
		}
		if _, had := was[k]; had && !(r.changed[k.name] || r.added[k.name]) {
			return manualFailure(ReasonLockfileFormatChanged, "the update took the CHECKSUMS entry of %s out", k.name)
		}
		if r.changed[k.name] || r.added[k.name] {
			return manualFailure(ReasonDistributionMismatch, "CHECKSUMS has no entry for %s %s, which the update brought", k.name, k.version)
		}
	}
	for k, c := range was {
		if _, has := got[k]; has {
			continue
		}
		if k.name == "bundler" || (r.after.versions[k.name] != "" && !r.after.gem[k.name]) {
			return manualFailure(ReasonLockfileFormatChanged, "the update took the CHECKSUMS entry of %s out", c.Name)
		}
	}
	return nil
}

// graph checks the dependency graph of the result: that every edge is met, that
// what changed is only what the targets need, and that nothing else did.
func (r *bundlerCheckRun) graph() *updateFailure {
	b, a := r.before, r.after
	if g := b.cycle(); g != "" {
		return manualFailure(ReasonUnsupportedLockfile, "the dependencies of %s in Gemfile.lock lead back to it", g)
	}
	if fail := r.edges(); fail != nil {
		return fail
	}
	set, fail := r.changeSet()
	if fail != nil {
		return fail
	}
	if fail := r.platformFit(); fail != nil {
		return fail
	}
	within := a.reach(set)
	for n := range b.reach(set) {
		within[n] = true
	}
	for _, class := range []map[string]bool{r.changed, r.added, r.removed} {
		for _, n := range gemSetKeys(class) {
			if !within[n] {
				return manualFailure(ReasonUnexplainedDiff, "the update changed %s, which the targets do not lead to", n)
			}
		}
	}
	if orphan := r.orphan(); orphan != "" {
		return manualFailure(ReasonUnexplainedDiff, "%s is in the updated Gemfile.lock and nothing depends on it", orphan)
	}
	if g := a.cycle(); g != "" {
		return manualFailure(ReasonUnexplainedDiff, "the update made the dependencies of %s lead back to it", g)
	}
	return nil
}

// edges requires every dependency of the result, those of DEPENDENCIES and of
// every row, to go to a gem the lockfile holds at a version it allows. A gem
// that DEPENDENCIES lists and no section lists stays so.
func (r *bundlerCheckRun) edges() *updateFailure {
	a := r.after
	absent := map[string]bool{}
	for _, n := range r.in.Before.MissingFromSpecs {
		absent[n] = true
	}
	// root says the edge is one of DEPENDENCIES: only those may go to a gem no
	// section lists. Every edge of a row has to go to a gem of the lockfile.
	check := func(from, name string, reqs []string, root bool) *updateFailure {
		v, ok := a.resolve(name)
		switch {
		case !ok && root && absent[name]:
			return nil
		case !ok:
			return manualFailure(ReasonUnexplainedDiff, "%s depends on %s, which the updated Gemfile.lock does not hold", from, name)
		case root && absent[name]:
			return manualFailure(ReasonUnexplainedDiff, "the updated Gemfile.lock holds %s, which was not in it", name)
		}
		if allowed, valid := gemRequirementsAllow(reqs, v); !valid || !allowed {
			return manualFailure(ReasonUnexplainedDiff, "%s asks for %s %s, which the updated version %s does not meet", from, name, strings.Join(reqs, ", "), v)
		}
		return nil
	}
	for _, d := range r.restored.Dependencies {
		if fail := check("DEPENDENCIES", d.Name, d.Reqs, true); fail != nil {
			return fail
		}
	}
	for _, n := range gemSetKeys(a.gemNames()) {
		for _, sp := range a.rows[n] {
			for _, d := range sp.Deps {
				if fail := check(specRowName(n, sp), d.Name, d.Reqs, false); fail != nil {
					return fail
				}
			}
		}
	}
	return nil
}

// gemNames are all the gems of the lockfile.
func (g *bundlerGraph) gemNames() map[string]bool {
	out := map[string]bool{}
	for n := range g.versions {
		out[n] = true
	}
	return out
}

// changeSet is the gems the update has to change: the targets, and the gems
// that depended on one of them by an exact requirement its new version does not
// meet, which move with it. Such a gem has to ask for the new version of the
// gem it moves with by an exact requirement again; a requirement of another
// kind that stood in the way is not made up for by moving the gem that asked.
func (r *bundlerCheckRun) changeSet() (map[string]bool, *updateFailure) {
	b, a := r.before, r.after
	set := map[string]bool{}
	for _, t := range r.in.Targets {
		set[t.Name] = true
	}
	names := gemSetKeys(b.gemNames())
	// unmet is an edge of the lockfile as it was that asks for a gem of the set
	// by an exact version its new version is not.
	unmet := func(d bundlerDep) (now string, yes bool) {
		if !set[d.Name] {
			return "", false
		}
		exact, ok := exactRequirement(d.Reqs)
		if !ok {
			return "", false
		}
		now, held := a.versions[d.Name]
		return now, !(held && sameGemVersion(exact, now))
	}
	// The set grows to a fixed point first: a gem added late is asked of what
	// the ones before it were.
	for grew := true; grew; {
		grew = false
		for _, p := range names {
			if set[p] {
				continue
			}
		rows:
			for _, sp := range b.rows[p] {
				for _, d := range sp.Deps {
					if _, yes := unmet(d); yes {
						set[p] = true
						grew = true
						break rows
					}
				}
			}
		}
	}
	isTarget := map[string]bool{}
	for _, t := range r.in.Targets {
		isTarget[t.Name] = true
	}
	for _, p := range names {
		for _, sp := range b.rows[p] {
			for _, d := range sp.Deps {
				if now, yes := unmet(d); yes {
					if fail := r.movesWith(p, d.Name, now, sp.Platform); fail != nil {
						return nil, fail
					}
					continue
				}
				if !set[d.Name] || isTarget[p] {
					continue
				}
				// A gem that moved because a requirement other than "=" stood in
				// the way of the set is not one the update may move. The targets
				// are asked for by name, and are left out.
				now, held := a.versions[d.Name]
				if ok, valid := gemRequirementsAllow(d.Reqs, now); held && valid && ok {
					continue
				}
				if v, in := a.versions[p]; in && !sameGemVersion(v, b.versions[p]) {
					return nil, manualFailure(ReasonUnexplainedDiff, "%s moved to %s, and its requirement %s %s was not met by the new %s", p, v, d.Name, strings.Join(d.Reqs, ", "), now)
				}
			}
		}
	}
	return set, nil
}

// movesWith requires the gem p, which asked for the gem x at a version it is no
// longer at (by a row of the platform given), to have moved with it: p is in the
// updated lockfile and its row of that platform asks for the version x is now
// at, exactly.
func (r *bundlerCheckRun) movesWith(p, x, now, platform string) *updateFailure {
	if len(r.after.rows[p]) == 0 {
		return manualFailure(ReasonUnexplainedDiff, "%s asked for %s by an exact version, and the update took it out", p, x)
	}
	for _, sp := range r.after.rows[p] {
		if sp.Platform != platform {
			continue
		}
		for _, d := range sp.Deps {
			if d.Name != x {
				continue
			}
			exact, ok := exactRequirement(d.Reqs)
			if !ok || now == "" || !sameGemVersion(exact, now) {
				return manualFailure(ReasonUnexplainedDiff, "%s at %s does not ask for %s %s by an exact version, as the update needs it to", specRowName(p, sp), r.after.versions[p], x, now)
			}
			return nil
		}
		return manualFailure(ReasonUnexplainedDiff, "%s no longer depends on %s, which it asked for by an exact version", specRowName(p, sp), x)
	}
	return manualFailure(ReasonUnexplainedDiff, "%s has no row for the platform %q the update needed to keep, which asked for %s by an exact version", p, platform, x)
}

// platformFit requires each dependency of a row of a gem the update changed or
// added to go to a gem that has a row for the platform of the row or for ruby;
// a row for ruby goes to a gem that has a row for ruby.
func (r *bundlerCheckRun) platformFit() *updateFailure {
	a := r.after
	for _, n := range gemSetKeys(r.changed, r.added) {
		for _, sp := range a.rows[n] {
			for _, d := range sp.Deps {
				if d.Name == "bundler" {
					continue
				}
				if _, ok := a.versions[d.Name]; !ok {
					return manualFailure(ReasonUnexplainedDiff, "%s depends on %s, which the updated Gemfile.lock does not hold", specRowName(n, sp), d.Name)
				}
				fits := false
				for _, dp := range a.rows[d.Name] {
					if dp.Platform == "" || dp.Platform == sp.Platform {
						fits = true
					}
				}
				if !fits {
					return manualFailure(ReasonUnexplainedDiff, "%s depends on %s, which has no row for the platform of that row", specRowName(n, sp), d.Name)
				}
			}
		}
	}
	return nil
}

// orphan is a gem of the result that nothing leads to from DEPENDENCIES, "" when
// there is none.
func (r *bundlerCheckRun) orphan() string {
	a := r.after
	seen := map[string]bool{}
	var queue []string
	for _, d := range r.restored.Dependencies {
		if _, ok := a.versions[d.Name]; ok && !seen[d.Name] {
			seen[d.Name] = true
			queue = append(queue, d.Name)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, t := range a.edgeNames(n) {
			if !seen[t] {
				seen[t] = true
				queue = append(queue, t)
			}
		}
	}
	for _, n := range gemSetKeys(a.gemNames()) {
		if !seen[n] {
			return n
		}
	}
	return ""
}

// cooldown requires every version the update brings in to be as old as the
// Gemfile's cooldown asks. When some are not, the update waits until the
// youngest is.
func (r *bundlerCheckRun) cooldown() *updateFailure {
	days := r.in.CooldownDays
	if days <= 0 {
		return nil
	}
	var young []string
	var retry time.Time
	for _, n := range gemSetKeys(r.changed, r.added) {
		v := r.after.versions[n]
		cd, err := gemVersionCooldown(r.rows[n], v, days, r.in.Now)
		var ue *UnsupportedError
		switch {
		case errors.As(err, &ue):
			return manualFailure(ue.Reason, "%s", ue.Detail)
		case err != nil:
			return failedFailure(ReasonUpdateInputInvalid, "the cooldown of %s %s: %v", n, v, clip(err.Error(), 200))
		case cd.Wait:
			young = append(young, n+" "+v)
			if cd.RetryAt.After(retry) {
				retry = cd.RetryAt
			}
		}
	}
	if len(young) == 0 {
		return nil
	}
	return &updateFailure{category: CategoryDeferred, reason: ReasonReleaseTooNew,
		detail: fmt.Sprintf("%s was published less than %d days ago, the cooldown the Gemfile asks for; it is tried again after %s", strings.Join(firstN(young, 5), ", "), days, retry.UTC().Format(time.RFC3339)),
		wait:   &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}}
}

// change describes the update.
func (r *bundlerCheckRun) change() *BundlerLockChange {
	ch := &BundlerLockChange{MaxRubyGems: r.maxRubyGems, MaxRubyGemsOp: r.maxRubyGemsOp}
	target := map[string]bool{}
	for _, t := range r.in.Targets {
		target[t.Name] = true
		ch.Targets = append(ch.Targets, BundlerGemChange{Name: t.Name, From: r.before.versions[t.Name], To: r.after.versions[t.Name]})
	}
	for _, n := range gemSetKeys(r.changed, r.added, r.removed) {
		if target[n] {
			continue
		}
		ch.Others = append(ch.Others, BundlerGemChange{Name: n, From: r.before.versions[n], To: r.after.versions[n]})
	}
	sort.Slice(ch.Targets, func(i, j int) bool { return ch.Targets[i].Name < ch.Targets[j].Name })
	return ch
}
