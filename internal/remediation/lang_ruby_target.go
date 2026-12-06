package remediation

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// Bounds of the search for the version of a gem that clears its
// vulnerabilities. One lockfile's search, for all its gems together, checks at
// most maxGemCandidates versions in at most maxGemScanRuns scans, and a scan
// takes at most maxGemScanFiles lockfiles (the checks of the installed
// versions included), the most a filesystem scan reads.
const (
	maxGemScanFiles  = 128
	maxGemCandidates = 512
	maxGemScanRuns   = 8
	// maxGemTargetGems bounds the gems searched for together, so that each
	// scan has room for candidates beside the check of every gem.
	maxGemTargetGems = 64
)

// gemCandidateBundler is the Bundler version written into a candidate
// lockfile. It takes no part in what the scan finds.
const gemCandidateBundler = "2.6.9"

// gemTargetInput is a gem to find a fixed version of.
type gemTargetInput struct {
	Name      string
	Installed string
	// VulnIDs are the vulnerabilities of the installed version that the
	// update has to clear.
	VulnIDs []string
	// Platforms are the platforms of the rows the lockfile has for the gem
	// ("" for ruby).
	Platforms []string
	// Index is what the compact index lists for the gem.
	Index []GemIndexRow
}

// gemTargetEnv is what the candidates have to be able to run on.
type gemTargetEnv struct {
	Ruby     string // the Ruby version of the project, x.y.z
	RubyGems string // the RubyGems version of the work image
}

// gemScanFile is a lockfile to scan, written as <Dir>/Gemfile.lock, which is
// also the Target a scan reports it under (see gemScanTargetOf).
type gemScanFile struct {
	Dir     string
	Content []byte
}

// gemScanPackage is a package a scan found in a lockfile.
type gemScanPackage struct{ Name, Version string }

// gemScanTargetOf is the Target a scan reports a generated lockfile under.
func gemScanTargetOf(dir string) string { return dir + "/Gemfile.lock" }

// gemScanTarget is what one scan reported for one result: the Target as the
// scan wrote it, the result type, its packages and the identifiers of the
// vulnerabilities of that Target. A result belongs to a generated lockfile
// only when its Target is exactly gemScanTargetOf its directory.
type gemScanTarget struct {
	Target   string
	Type     string
	Packages []gemScanPackage
	VulnIDs  []string
}

// gemScanResult is the answer of a scan of several lockfiles. Warned says the
// scan reported a problem with comparing versions (or that its log could not
// be read to the end, or that its package list was cut short), so that
// nothing in it can be relied on.
type gemScanResult struct {
	Warned  bool
	Targets []gemScanTarget
}

// gemScanFunc scans lockfiles with the scanner and database of the plan.
type gemScanFunc func(ctx context.Context, files []gemScanFile) (gemScanResult, error)

// gemTargetOutcome is the result of the search for one gem. With Reason empty
// the gem is to be taken to Version; with ReasonGemFixInOtherSeries
// OtherSeries is a version of a later series that clears the vulnerabilities.
type gemTargetOutcome struct {
	Name        string
	Version     string
	OtherSeries string
	Reason      Reason
	Detail      string
	// Checked is the number of candidate versions that were scanned.
	Checked int
}

// gemCandidateLock is the lockfile a candidate is scanned in: the one gem at
// the version, for the ruby platform. The name and version must be of the
// forms a lockfile accepts, and are not otherwise quoted.
func gemCandidateLock(name, version string) ([]byte, error) {
	if !gemNameRE.MatchString(name) {
		return nil, fmt.Errorf("%q is not a gem name", clip(name, 40))
	}
	if _, ok := parseGemVersion(version); !ok {
		return nil, fmt.Errorf("%q is not a version", clip(version, 40))
	}
	return []byte("GEM\n" +
		"  remote: " + rubygemsRemote + "\n" +
		"  specs:\n" +
		"    " + name + " (" + version + ")\n" +
		"\n" +
		"PLATFORMS\n" +
		"  ruby\n" +
		"\n" +
		"DEPENDENCIES\n" +
		"  " + name + "\n" +
		"\n" +
		"BUNDLED WITH\n" +
		"   " + gemCandidateBundler + "\n"), nil
}

// gemCandidates lists, ascending, the versions of the gem the update could
// take it to: above the installed version, not a pre-release, one per
// version, and usable: the index lists a distribution for every platform the
// lockfile has the gem for under the same written version (a distribution
// with a content address is not used), and every one of those asks no more of
// Ruby and RubyGems than the project's Ruby and the work image's RubyGems are.
// Versions that compare equal (1.1 and 1.1.0) are one candidate, written as
// the lowest of the usable spellings. same are those of the series of the
// installed version; other the ones of later series.
//
// The rows are gathered by the version as written, so the work grows with the
// number of rows, and the context is looked at as they are read.
func gemCandidates(ctx context.Context, in gemTargetInput, env gemTargetEnv) (same, other []string, err error) {
	inst, ok := parseGemVersion(in.Installed)
	if !ok {
		return nil, nil, fmt.Errorf("the installed version %q is not a version", clip(in.Installed, 40))
	}
	series, _ := gemSeries(in.Installed)
	if _, ok := parseGemVersion(env.Ruby); !ok {
		return nil, nil, fmt.Errorf("the Ruby version %q is not a version", clip(env.Ruby, 40))
	}
	if _, ok := parseGemVersion(env.RubyGems); !ok {
		return nil, nil, fmt.Errorf("the RubyGems version %q is not a version", clip(env.RubyGems, 40))
	}
	if len(in.Platforms) == 0 {
		return nil, nil, fmt.Errorf("%s has no platform in the lockfile", in.Name)
	}
	// The rows of each written version by platform, without content-addressed
	// ones.
	type entry struct {
		v    gemVersion
		text string
		rows map[string]GemIndexRow
	}
	byText := map[string]*entry{}
	var entries []*entry
	for i, r := range in.Index {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
		}
		if r.ContentAddressed {
			continue
		}
		v, ok := parseGemVersion(r.Version)
		if !ok {
			return nil, nil, fmt.Errorf("the index lists %q, which is not a version", clip(r.Version, 40))
		}
		if v.prerelease() || v.compare(inst) <= 0 {
			continue
		}
		e := byText[r.Version]
		if e == nil {
			e = &entry{v: v, text: r.Version, rows: map[string]GemIndexRow{}}
			byText[r.Version] = e
			entries = append(entries, e)
		}
		if _, dup := e.rows[r.Platform]; !dup {
			e.rows[r.Platform] = r
		}
	}
	// The usable spellings, one per value: of those that compare equal the
	// lowest written form stays.
	byValue := map[string]*entry{}
	var usables []*entry
	for i, e := range entries {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
		}
		usable := true
		for _, p := range in.Platforms {
			r, ok := e.rows[p]
			if !ok {
				usable = false
				break
			}
			if allowed, ok := gemRequirementsAllow(r.Ruby, env.Ruby); !ok || !allowed {
				usable = false
				break
			}
			if allowed, ok := gemRequirementsAllow(r.RubyGems, env.RubyGems); !ok || !allowed {
				usable = false
				break
			}
		}
		if !usable {
			continue
		}
		key := gemValueKey(e.v)
		if x := byValue[key]; x != nil {
			if e.text < x.text {
				*x = *e
			}
			continue
		}
		byValue[key] = e
		usables = append(usables, e)
	}
	sort.SliceStable(usables, func(i, j int) bool { return usables[i].v.compare(usables[j].v) < 0 })
	for _, e := range usables {
		if s, _ := gemSeries(e.text); s == series {
			same = append(same, e.text)
		} else {
			other = append(other, e.text)
		}
	}
	return same, other, nil
}

// gemValueKey is a string that is the same for versions that compare equal.
func gemValueKey(v gemVersion) string {
	var b strings.Builder
	for _, s := range v.canonical() {
		if s.isNum {
			b.WriteString("n")
		} else {
			b.WriteString("s")
		}
		b.WriteString(s.text)
		b.WriteString("\x00")
	}
	return b.String()
}

// gemSearch is the search for one gem.
type gemSearch struct {
	in          gemTargetInput
	idx         int
	same, other []string
	phase       int // 0 searching the series of the installed version, 1 later series
	pos         int // the next candidate of the phase to check
	checked     int
	// otherUnread: a candidate of a later series could not be judged.
	otherUnread bool
	done        bool
	out         gemTargetOutcome
}

func (g *gemSearch) list() []string {
	if g.phase == 0 {
		return g.same
	}
	return g.other
}

func (g *gemSearch) finish(reason Reason, detail string) {
	g.done = true
	g.out.Reason, g.out.Detail, g.out.Checked = reason, detail, g.checked
}

// notFound ends a search that checked every candidate it was to.
func (g *gemSearch) notFound() {
	if g.otherUnread {
		g.finish(ReasonGemFixSearchIncomplete, fmt.Sprintf("none of the %d versions checked of %s clears %s without bringing in a vulnerability the installed version does not have, and a version of a later series could not be judged", g.checked, g.in.Name, strings.Join(g.in.VulnIDs, ", ")))
		return
	}
	g.finish(ReasonGemFixNotFound, fmt.Sprintf("none of the %d versions checked of %s above %s clears %s without bringing in a vulnerability the installed version does not have", g.checked, g.in.Name, g.in.Installed, strings.Join(g.in.VulnIDs, ", ")))
}

// advance moves the search on to the next phase, or ends it, when the
// candidates of the current one are all checked.
func (g *gemSearch) advance() {
	if g.done {
		return
	}
	if g.phase == 0 && g.pos >= len(g.same) {
		g.phase, g.pos = 1, 0
	}
	if g.phase == 1 && g.pos >= len(g.other) {
		g.notFound()
	}
}

// exhausted ends a search that reached the limits before it was done.
func (g *gemSearch) exhausted() {
	if g.phase == 0 {
		g.finish(ReasonGemFixSearchIncomplete, fmt.Sprintf("checked %d of the %d versions of %s in the series of %s and reached the limit of the search; %d are left", g.pos, len(g.same), g.in.Name, g.in.Installed, len(g.same)-g.pos))
		return
	}
	if g.otherUnread {
		g.finish(ReasonGemFixSearchIncomplete, fmt.Sprintf("checked %d versions of %s, a version of a later series could not be judged, and the limit of the search was reached with %d left", g.checked, g.in.Name, len(g.other)-g.pos))
		return
	}
	g.finish(ReasonGemFixNotFound, fmt.Sprintf("checked %d versions of %s without finding one that clears %s without bringing in a vulnerability the installed version does not have, and reached the limit of the search with %d left", g.checked, g.in.Name, strings.Join(g.in.VulnIDs, ", "), len(g.other)-g.pos))
}

// selectGemTargets finds, for each gem, the lowest version that clears its
// vulnerabilities and shows none that the installed version does not, by
// scanning a lockfile of each candidate version.
//
// The candidates (gemCandidates) are scanned in ascending order, the
// installed versions of the gems with them in every scan: a scan in which
// the installed version of a gem does not show all its vulnerabilities, in
// which the scanner reported a version comparison problem, or in which a
// lockfile's result is not the one package asked for (see gemScanTarget),
// says nothing about the candidates of that gem. A gem's search stops at the
// first candidate it can judge, or cannot: a candidate that shows none of the
// gem's vulnerabilities and no vulnerability the scan of the installed version
// did not show is the target; one that could not be judged ends the
// search as ReasonGemFixSearchIncomplete, as the lower version it hid might
// have been the target.
//
// A gem with no passing version in its series goes on to the versions of
// later series: a passing one is reported as ReasonGemFixInOtherSeries with
// the version in OtherSeries, and none within the limits as
// ReasonGemFixNotFound. A search that reaches the limits before it has
// checked its series is ReasonGemFixSearchIncomplete, with how far it got.
func selectGemTargets(ctx context.Context, gems []gemTargetInput, env gemTargetEnv, scan gemScanFunc) ([]gemTargetOutcome, error) {
	if len(gems) > maxGemTargetGems {
		return nil, unsupported(ReasonGemFixSearchIncomplete, "%d gems are to be searched for in one lockfile; at most %d are", len(gems), maxGemTargetGems)
	}
	searches := make([]*gemSearch, len(gems))
	names := map[string]bool{}
	for i, in := range gems {
		if !gemNameRE.MatchString(in.Name) || names[in.Name] {
			return nil, fmt.Errorf("%q is not a gem name or is given twice", clip(in.Name, 40))
		}
		names[in.Name] = true
		if len(in.VulnIDs) == 0 {
			return nil, fmt.Errorf("%s has no vulnerability to clear", in.Name)
		}
		same, other, err := gemCandidates(ctx, in, env)
		if err != nil {
			return nil, err
		}
		searches[i] = &gemSearch{in: in, idx: i, same: same, other: other, out: gemTargetOutcome{Name: in.Name}}
	}
	used, runs := 0, 0
	for {
		var active []*gemSearch
		for _, g := range searches {
			g.advance()
			if !g.done {
				active = append(active, g)
			}
		}
		if len(active) == 0 {
			break
		}
		if runs >= maxGemScanRuns || used >= maxGemCandidates {
			for _, g := range active {
				g.exhausted()
			}
			break
		}
		capacity := maxGemScanFiles - len(active)
		if left := maxGemCandidates - used; left < capacity {
			capacity = left
		}
		// Share the room among the gems, each taking its next candidates
		// in order.
		assigned := make([][]string, len(active))
		quota := capacity / len(active)
		if quota < 1 {
			quota = 1
		}
		for capacity > 0 {
			progress := false
			for i, g := range active {
				avail := len(g.list()) - g.pos - len(assigned[i])
				take := quota
				if take > capacity {
					take = capacity
				}
				if take > avail {
					take = avail
				}
				if take > 0 {
					from := g.pos + len(assigned[i])
					assigned[i] = append(assigned[i], g.list()[from:from+take]...)
					capacity -= take
					progress = true
				}
			}
			if !progress {
				break
			}
		}

		type slot struct {
			g       *gemSearch
			version string
		}
		var files []gemScanFile
		dirs := map[string]slot{}
		control := map[*gemSearch]string{}
		n := 0
		add := func(g *gemSearch, version string) (string, error) {
			content, err := gemCandidateLock(g.in.Name, version)
			if err != nil {
				return "", err
			}
			dir := fmt.Sprintf("r%d", n)
			n++
			files = append(files, gemScanFile{Dir: dir, Content: content})
			dirs[dir] = slot{g, version}
			return dir, nil
		}
		type pending struct {
			dir     string
			version string
		}
		cands := make([][]pending, len(active))
		for i, g := range active {
			dir, err := add(g, g.in.Installed)
			if err != nil {
				return nil, err
			}
			control[g] = dir
			for _, v := range assigned[i] {
				d, err := add(g, v)
				if err != nil {
					return nil, err
				}
				cands[i] = append(cands[i], pending{d, v})
				used++
			}
		}
		res, err := scan(ctx, files)
		if err != nil {
			return nil, err
		}
		runs++
		byDir := map[string][]gemScanTarget{}
		for _, t := range res.Targets {
			// A result is of the directory its Target is in, whatever file
			// it names; only the generated lockfile's own Target is accepted
			// below.
			d := path.Dir(t.Target)
			byDir[d] = append(byDir[d], t)
		}
		for i, g := range active {
			// Whether this scan can be trusted for the gem.
			distrust := ""
			var installed []string
			switch {
			case res.Warned:
				distrust = "the scan reported a problem comparing versions or its log could not be read, or its package list was cut short"
			default:
				t, why := gemScanSingle(byDir[control[g]], control[g], g.in.Name, g.in.Installed)
				if why != "" {
					distrust = "the scan of the installed version " + g.in.Installed + " of " + g.in.Name + ": " + why
				} else if missing := gemMissingIDs(t.VulnIDs, g.in.VulnIDs); len(missing) > 0 {
					distrust = fmt.Sprintf("the scan of the installed version %s of %s did not show %s, so the scans of the other versions of it cannot be relied on", g.in.Installed, g.in.Name, strings.Join(missing, ", "))
				}
				installed = t.VulnIDs
			}
			for _, c := range cands[i] {
				if g.done {
					break
				}
				g.checked++
				why := distrust
				var t gemScanTarget
				if why == "" {
					var w string
					t, w = gemScanSingle(byDir[c.dir], c.dir, g.in.Name, c.version)
					if w != "" {
						why = fmt.Sprintf("the scan of %s %s: %s", g.in.Name, c.version, w)
					}
				}
				switch {
				case why != "" && (g.phase == 0 || distrust != ""):
					g.finish(ReasonGemFixSearchIncomplete, why)
				case why != "":
					g.otherUnread = true
					g.pos++
				case len(gemSharedIDs(t.VulnIDs, g.in.VulnIDs)) > 0:
					g.pos++
				case len(gemMissingIDs(installed, t.VulnIDs)) > 0:
					// The version clears the vulnerabilities but brings in one
					// the installed version does not have, which the update
					// would be refused for; a higher one may have neither.
					g.pos++
				case g.phase == 0:
					g.done = true
					g.out.Version, g.out.Checked = c.version, g.checked
				default:
					g.done = true
					g.out.Reason, g.out.OtherSeries, g.out.Checked = ReasonGemFixInOtherSeries, c.version, g.checked
					g.out.Detail = fmt.Sprintf("%s %s clears %s, but it is not in the series of %s", g.in.Name, c.version, strings.Join(g.in.VulnIDs, ", "), g.in.Installed)
				}
			}
		}
	}
	out := make([]gemTargetOutcome, len(searches))
	for i, g := range searches {
		out[i] = g.out
	}
	return out, nil
}

// gemScanSingle takes the one result a scan of a lockfile of one gem has to
// have: a single result of type bundler with the one package, the gem at the
// version as written. why says what is wrong when it is not.
func gemScanSingle(ts []gemScanTarget, dir, name, version string) (gemScanTarget, string) {
	switch {
	case len(ts) == 0:
		return gemScanTarget{}, "it has no result"
	case len(ts) > 1:
		return gemScanTarget{}, "it has more than one result"
	}
	t := ts[0]
	switch {
	case t.Target != gemScanTargetOf(dir):
		return gemScanTarget{}, fmt.Sprintf("its result is of %q, not %q", clip(t.Target, 60), gemScanTargetOf(dir))
	case t.Type != "bundler":
		return gemScanTarget{}, fmt.Sprintf("its result is of type %q, not bundler", clip(t.Type, 30))
	case len(t.Packages) != 1:
		return gemScanTarget{}, fmt.Sprintf("its result has %d packages, not one", len(t.Packages))
	case t.Packages[0].Name != name || t.Packages[0].Version != version:
		return gemScanTarget{}, fmt.Sprintf("its package is %s %s", clip(t.Packages[0].Name, 60), clip(t.Packages[0].Version, 40))
	}
	return t, ""
}

// gemMissingIDs are the wanted identifiers that the found list lacks.
func gemMissingIDs(found, want []string) []string {
	have := map[string]bool{}
	for _, id := range found {
		have[id] = true
	}
	var out []string
	for _, id := range want {
		if !have[id] {
			out = append(out, id)
		}
	}
	return out
}

// gemSharedIDs are the identifiers of want that found lists too.
func gemSharedIDs(found, want []string) []string {
	have := map[string]bool{}
	for _, id := range found {
		have[id] = true
	}
	var out []string
	for _, id := range want {
		if have[id] {
			out = append(out, id)
		}
	}
	return out
}

// gemCooldown is whether a version has to wait out a cooldown.
type gemCooldown struct {
	// Wait is true when the version is younger than the cooldown.
	Wait bool
	// RetryAt is when the cooldown ends, the time to ask again.
	RetryAt time.Time
	// Published is when the version was published.
	Published time.Time
}

// gemVersionCooldown applies a cooldown of days to a version. The version was
// published when the latest of its distributions in the index was (Bundler
// leaves a version out when any one of its distributions is too young), and
// the cooldown has run its course once days times 86,400 seconds have passed;
// a version is waited for while fewer have. days 0 is no cooldown. A version
// the index lacks, or a distribution with no readable time, is refused.
func gemVersionCooldown(rows []GemIndexRow, version string, days int, now time.Time) (gemCooldown, error) {
	v, ok := parseGemVersion(version)
	if !ok {
		return gemCooldown{}, fmt.Errorf("%q is not a version", clip(version, 40))
	}
	var latest time.Time
	found := false
	for _, r := range rows {
		rv, ok := parseGemVersion(r.Version)
		if !ok || rv.compare(v) != 0 {
			continue
		}
		found = true
		if !r.CreatedOK {
			return gemCooldown{}, unsupported(ReasonGemReleaseUnverifiable, "the index has no readable publication time for %s", gemRowName(r))
		}
		if r.CreatedAt.After(latest) {
			latest = r.CreatedAt
		}
	}
	if !found {
		return gemCooldown{}, unsupported(ReasonGemReleaseUnverifiable, "the index does not list version %s", version)
	}
	if days <= 0 {
		return gemCooldown{Published: latest}, nil
	}
	retry := latest.Add(time.Duration(days) * 24 * time.Hour)
	return gemCooldown{Wait: now.Sub(latest) < time.Duration(days)*24*time.Hour, RetryAt: retry, Published: latest}, nil
}

// gemRowName writes a row as the index names it.
func gemRowName(r GemIndexRow) string {
	if r.Platform == "" {
		return r.Version
	}
	return r.Version + "-" + r.Platform
}
