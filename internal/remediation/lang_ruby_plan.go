package remediation

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// maxGemIndexNames bounds the distinct gem names whose compact index files one
// lockfile's plan and update look up. A Gemfile.lock with more gems from
// rubygems.org than this is left to a person before anything is read of its
// Gemfile.
const maxGemIndexNames = 640

// The two places the Ruby version of a project is read from.
const (
	rubyVersionFromLock = "lock"
	rubyVersionFromFile = ".ruby-version"
)

// RubyRecord is what the plan read of a Bundler project that the later stages
// go on from.
type RubyRecord struct {
	// RubyVersion is the Ruby the project runs on, x.y.z, and RubyVersionFrom
	// where it was read: the RUBY VERSION of Gemfile.lock, or .ruby-version.
	RubyVersion     string `json:"ruby_version"`
	RubyVersionFrom string `json:"ruby_version_from"`
	// BundledWith is the Bundler that wrote Gemfile.lock.
	BundledWith string `json:"bundled_with"`
	// CooldownDays is the cooldown the Gemfile asks of the versions an update
	// takes, in days; 0 for none.
	CooldownDays int `json:"cooldown_days,omitempty"`
	// GemNames is the number of distinct gem names from rubygems.org in
	// Gemfile.lock.
	GemNames int `json:"gem_names"`
}

// hasRubyFiles reports whether a directory has a file a Bundler project has,
// under any of the names Bundler reads.
func hasRubyFiles(entries []github.Entry) bool {
	for _, n := range []string{"Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"} {
		if _, ok := byName(entries, n); ok {
			return true
		}
	}
	return false
}

// errRubyOutcome says the unit has been given its outcome, whatever the cause.
var errRubyOutcome = errors.New("the unit has its outcome")

// rubyUnit is the state of the reading of one Bundler unit's files. A method
// that returns false has given the item its outcome.
type rubyUnit struct {
	r   *run
	it  *LanguageItem
	u   *depUnit
	sha string
	// app are the groups of the application's gems, which the files are
	// matched against; an outcome of the unit lists them.
	app []*findingGroup
}

// manual gives the unit the outcome "manual" with the application's gems.
func (c *rubyUnit) manual(reason Reason, format string, args ...any) {
	unitManual(c.it, c.app, reason, fmt.Sprintf(format, args...))
}

// refuse gives the unit the outcome of a file that cannot be used.
func (c *rubyUnit) refuse(err error) {
	var ue *UnsupportedError
	if errors.As(err, &ue) {
		c.manual(ue.Reason, "%s", ue.Detail)
		return
	}
	c.manual(ReasonUnparsableSource, "%v", err)
}

// read reads the file at a repository path and records its blob. A file that
// is not there is not an error; ok is false when the unit has been given an
// outcome.
func (c *rubyUnit) read(p string) (content []byte, found, ok bool) {
	if h := c.r.stopReason(); h != nil {
		c.r.deferUnit(c.it, c.app, h.reason, h.detail)
		return nil, false, false
	}
	f, err := c.r.p.cfg.GitHub.ReadFile(c.r.ctx, c.u.repo, c.sha, p)
	switch {
	case err == nil:
	case errors.Is(err, github.ErrNotFound):
		return nil, false, true
	default:
		c.r.sourceFailure(c.it, c.app, err, true)
		return nil, false, false
	}
	c.it.Source.Files = append(c.it.Source.Files, SourceFile{Path: f.Path, BlobSHA: f.SHA})
	return f.Content, true, true
}

// recordTree notes the SHA of the git tree of a directory the plan looked for
// files in, so that a file added to it later is seen as a change of what the
// plan read (the blobs of the files read do not show it). A directory that is
// not there has no tree; the files looked for in it are recorded as not found.
func (c *rubyUnit) recordTree(dir string) bool {
	for _, t := range c.it.Source.Trees {
		if t.Path == dir {
			return true
		}
	}
	if h := c.r.stopReason(); h != nil {
		c.r.deferUnit(c.it, c.app, h.reason, h.detail)
		return false
	}
	sha, err := dirTreeSHA(c.r.ctx, c.r.p.cfg.GitHub, c.u.repo, c.sha, dir)
	switch {
	case errors.Is(err, github.ErrNotFound), errors.Is(err, github.ErrNotDirectory):
		return true
	case errors.Is(err, errNoRootTree):
		c.manual(ReasonUnsupportedSource, "the files of the repository root are looked for, and this source cannot give the tree of the root")
		return false
	case err != nil:
		c.r.sourceFailure(c.it, c.app, err, false)
		return false
	}
	c.it.Source.Trees = append(c.it.Source.Trees, SourceTree{Path: dir, SHA: sha})
	return true
}

// rubyGroups groups the verified gem findings of a unit: the application's, as
// finding groups, the packages of the gems that are Ruby's own or of a place
// that does not say (manual, with their own reasons, which the image alone
// decides), and all the groups together.
func (r *run) rubyGroups(u *depUnit) (app []*findingGroup, side []LanguagePackage, all []*findingGroup) {
	intel := r.p.cfg.Intel
	app = groupLanguageFindings(u.rubyApp, intel)
	var own, unknown []srcFinding
	for _, f := range u.rubySide {
		if f.loc == gemLocRuby {
			own = append(own, f.srcFinding)
		} else {
			unknown = append(unknown, f.srcFinding)
		}
	}
	ownGroups, unknownGroups := groupLanguageFindings(own, intel), groupLanguageFindings(unknown, intel)
	side = append(rubySidePackages(ownGroups, gemLocRuby), rubySidePackages(unknownGroups, gemLocUnknown)...)
	all = append(append(append([]*findingGroup(nil), app...), ownGroups...), unknownGroups...)
	return app, side, all
}

// rubyUnread gives the item of a unit whose files could not be looked at (the
// branch did not resolve or the directory could not be listed, or the pass was
// stopped) the outcome of that, as for the other ecosystems, and keeps the
// packages the image alone decides with their own reasons. It returns whether
// the unit has an item.
func (r *run) rubyUnread(it *LanguageItem, u *depUnit, srcErr error) bool {
	app, side, all := r.rubyGroups(u)
	if len(all) == 0 {
		return false
	}
	setPriorityOf(it, all)
	it.Manager = ManagerBundler
	it.Key = u.key + "#" + string(ManagerBundler)
	if srcErr != nil {
		r.sourceFailure(it, app, srcErr, false)
	} else if h := r.stopReason(); h != nil {
		r.deferUnit(it, app, h.reason, h.detail)
	}
	it.Packages = append(it.Packages, side...)
	return true
}

// analyseRubyUnit plans the Bundler item of a unit whose directory has the
// files of a Bundler project: it reads Gemfile.lock and the Gemfile files,
// matches the application's gems of the findings against the GEM section, and
// lists the gems of Ruby itself and of places that do not say where they came
// from as manual, whatever the files hold. Nothing is resolved or updated here,
// and no target version is chosen: the update stage looks for it in the index
// and with the scanner.
//
// Gemfile is read as text only (see scanGemfiles): what it asks for is
// recorded as far as the update depends on it (the cooldown), and everything
// else a Gemfile can say is left to the update. The absence of the files and
// directories whose appearance would change what was read is recorded.
//
// It returns whether the unit has an item.
func (r *run) analyseRubyUnit(it *LanguageItem, u *depUnit, entries []github.Entry) bool {
	app, side, groups := r.rubyGroups(u)
	if len(app) == 0 && len(side) == 0 {
		return false
	}
	setPriorityOf(it, groups)
	it.Manager = ManagerBundler
	it.Key = u.key + "#" + string(ManagerBundler)
	c := &rubyUnit{r: r, it: it, u: u, sha: it.Source.CommitSHA, app: app}

	// The gems of Ruby itself and of other places are manual whatever the
	// files say, and an outcome of the unit does not change their reasons.
	matched := false
	defer func() {
		if !matched {
			it.Packages = append(it.Packages, side...)
		}
	}()
	if len(app) == 0 {
		it.Packages = side
		matched = true
		classify(it)
		return true
	}
	matched = c.matchApp(entries, side)
	return true
}

// matchApp reads the unit's files and matches the application's gems against
// them. It sets the item's packages and category when it gets to the end, and
// the outcome of the unit when it does not (the packages of the unit's own
// gems are then added by the caller).
func (c *rubyUnit) matchApp(entries []github.Entry, side []LanguagePackage) bool {
	it, u := c.it, c.u
	dir := u.dir

	// Bundler reads gems.rb and gems.locked in place of Gemfile and
	// Gemfile.lock; their absence is part of what the update is made from.
	var other []string
	for _, n := range []string{"gems.rb", "gems.locked"} {
		if _, found := byName(entries, n); found {
			other = append(other, pathIn(dir, n))
		} else {
			it.Source.Absent = append(it.Source.Absent, pathIn(dir, n))
		}
	}
	if len(other) > 0 {
		c.manual(ReasonUnsupportedLockfile, "%s exists; gems.rb and gems.locked, the names Bundler reads in place of Gemfile and Gemfile.lock, are not handled", strings.Join(other, ", "))
		return false
	}
	for _, n := range []string{"Gemfile", "Gemfile.lock"} {
		if _, found := byName(entries, n); !found {
			c.manual(ReasonDependencyFilesNotFound, "the directory has no %s", n)
			return false
		}
	}
	var gemfiles []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name, "Gemfile") {
			continue
		}
		if e.Type != github.EntryFile {
			c.manual(ReasonDependencyFileUnusable, "%s is a %s", pathIn(dir, e.Name), e.Type)
			return false
		}
		gemfiles = append(gemfiles, e.Name)
	}

	// Gemfile.lock first: a lockfile too large for an update to look its gems
	// up is refused before anything else is read.
	lockPath := pathIn(dir, "Gemfile.lock")
	data, _, ok := c.read(lockPath)
	if !ok {
		return false
	}
	lock, err := parseBundlerLock(data)
	if err != nil {
		c.refuse(err)
		return false
	}
	names := map[string]bool{}
	for _, sp := range lock.Gem.Specs {
		names[sp.Name] = true
	}
	if len(names) > maxGemIndexNames {
		c.manual(ReasonUnsupportedLockfile, "Gemfile.lock has %d gems from rubygems.org; an update looks up at most %d", len(names), maxGemIndexNames)
		return false
	}

	failed := false
	read := func(p string) ([]byte, bool, error) {
		content, found, ok := c.read(p)
		if !ok {
			failed = true
			return nil, false, errRubyOutcome
		}
		return content, found, nil
	}
	sc, err := scanGemfiles(dir, gemfiles, read)
	if failed {
		return false
	}
	if err != nil {
		c.refuse(err)
		return false
	}
	it.Source.Absent = append(it.Source.Absent, sc.Absent...)
	if !c.recordTree(dir) {
		return false
	}
	for _, d := range sc.Dirs {
		if !c.recordTree(d) {
			return false
		}
	}
	if err := sc.checkCooldownBundler(lock); err != nil {
		c.refuse(err)
		return false
	}

	// The Ruby the project runs on: the lockfile says, else .ruby-version.
	var versionFile []byte
	present := false
	if lock.RubyVersion == "" {
		rv := pathIn(dir, ".ruby-version")
		if e, found := byName(entries, ".ruby-version"); found {
			if e.Type != github.EntryFile {
				c.manual(ReasonDependencyFileUnusable, "%s is a %s", rv, e.Type)
				return false
			}
			if versionFile, present, ok = c.read(rv); !ok {
				return false
			}
		}
		if !present {
			it.Source.Absent = append(it.Source.Absent, rv)
		}
	}
	rubyVersion, err := projectRubyVersion(lock, versionFile, present)
	if err != nil {
		c.refuse(err)
		return false
	}
	from := rubyVersionFromLock
	if lock.RubyVersion == "" {
		from = rubyVersionFromFile
	}
	it.Ruby = &RubyRecord{RubyVersion: rubyVersion, RubyVersionFrom: from, BundledWith: lock.BundledWith, CooldownDays: sc.Cooldown, GemNames: len(names)}

	direct := map[string]bool{}
	for _, d := range lock.Dependencies {
		direct[d.Name] = true
	}
	pkgs := make([]LanguagePackage, 0, len(c.app)+len(side))
	for _, g := range c.app {
		pkgs = append(pkgs, rubyMatch(lock, direct, lockPath, g))
	}
	it.Packages = append(pkgs, side...)
	classify(it)
	return true
}

// rubyMatch matches one running gem against Gemfile.lock. The gem is the one
// of rubygems.org the lock holds at the installed version (a platform row,
// such as nokogiri (1.19.7-x86_64-linux-gnu), is of its version); it is direct
// when Gemfile.lock lists it among the dependencies of the project. No target
// is chosen: the update stage finds the version.
func rubyMatch(lock *bundlerLock, direct map[string]bool, lockPath string, g *findingGroup) LanguagePackage {
	p := LanguagePackage{Name: g.Name, Ecosystem: g.Type, Installed: g.Installed, CVEs: g.cves, Origins: g.origins}
	version, listed := lock.gemVersionOf(g.Name)
	switch {
	case !listed:
		manualPackage(&p, ReasonNotFoundInSource, "Gemfile.lock does not list the gem")
		return p
	case !versionsEqual(schemeRubyGems, version, g.Installed):
		// The file has the gem at another version: that is kept, as for the
		// other managers, so that the difference is shown.
		p.Occurrences = []SourceOccurrence{{Path: lockPath, Version: version, Direct: direct[g.Name]}}
		p.Relation = relationOf(p.Occurrences)
		manualPackage(&p, ReasonNotFoundInSource, fmt.Sprintf("Gemfile.lock lists the gem at %s, not %s", version, g.Installed))
		return p
	case !lock.inGemSection(g.Name):
		manualPackage(&p, ReasonNonRegistrySource, fmt.Sprintf("Gemfile.lock lists %s %s from a git or path source, not from rubygems.org, and a finding does not say which it is of", g.Name, g.Installed))
		return p
	}
	o := SourceOccurrence{Path: lockPath, Version: version, Direct: direct[g.Name], Matched: true}
	p.Occurrences = []SourceOccurrence{o}
	p.Relation = relationOf(p.Occurrences)
	p.Action, p.Reason = ActionUpdate, ReasonUpdateCandidateInSource
	return p
}

// rubySidePackages lists the gems whose gemspecs are in a place Gemfile.lock
// does not describe as manual packages, each with the gemspec paths it was
// found at. The reason is the place's (see gemLocation.reason).
func rubySidePackages(gs []*findingGroup, loc gemLocation) []LanguagePackage {
	out := make([]LanguagePackage, 0, len(gs))
	for _, g := range gs {
		var paths []string
		for _, o := range g.origins {
			if o.PkgPath != "" && !containsString(paths, o.PkgPath) {
				paths = append(paths, o.PkgPath)
			}
		}
		sort.Strings(paths)
		where := "no path was reported"
		if len(paths) > 0 {
			shown := paths
			if len(shown) > 3 {
				shown = shown[:3]
			}
			where = strings.Join(shown, ", ")
			if len(paths) > len(shown) {
				where += fmt.Sprintf(" and %d more", len(paths)-len(shown))
			}
		}
		var detail string
		switch loc {
		case gemLocRuby:
			detail = fmt.Sprintf("the image has the gem as one Ruby itself bundles (its gemspec is at %s), which an update of Gemfile.lock does not change", where)
		default:
			detail = fmt.Sprintf("the gemspec is at %s, which does not say whether Gemfile.lock manages the gem", where)
		}
		out = append(out, unitPackages([]*findingGroup{g}, ActionManual, loc.reason(), detail)...)
	}
	return out
}
