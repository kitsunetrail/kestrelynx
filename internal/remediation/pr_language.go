package remediation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// languageNotInOpenPR reports whether the unit may go on: no open pull
// request of this tool for the same lockfile fixes something the unit does
// not fix. Such a pull request would be left open next to a new one that
// changes the same file, and the two would conflict, so the new one waits
// until it covers everything the old one does (then it replaces it). A pull
// request changed by someone else or known only by its marker is never
// replaced and does not hold the unit back. ok is false after the unit's
// status was set.
func (r *prRun) languageNotInOpenPR(c *unitCtx) bool {
	mine := map[string]bool{}
	for _, f := range c.u.lang.fixTargets {
		mine[f.key()] = true
	}
	for i := range r.file.PRs {
		old := &r.file.PRs[i]
		if old.RepoID != c.rs.info.ID || old.TargetKey != c.targetKey || old.State != PRStateOpen || old.UpdateKey == c.updateKey ||
			old.UserModified || old.MarkerOnly || len(old.FixTargets) == 0 {
			continue
		}
		missing := 0
		for _, f := range old.FixTargets {
			if !mine[f.key()] {
				missing++
			}
		}
		if missing > 0 {
			c.set(PRStatusDeferred, ReasonOpenPRNotInherited,
				fmt.Sprintf("pull request #%d for %s fixes %d finding(s) this update does not cover; a second pull request for the file would conflict with it", old.Number, c.u.path, missing))
			return false
		}
	}
	return true
}

// languageFiles returns the files the unit's commit changes, built from the
// item's artifacts, and the name of the set of input files the update was made
// from. Before it does, it checks that the artifacts are what the item
// recorded and that the base branch still holds every file the update was
// made from: when the base is not at the commit of the plan, every file the
// plan read must still have its blob, else the update is not written and the
// next cycle makes a new one. ok is false after the unit's status was set.
func (r *prRun) languageFiles(c *unitCtx, base string) (files []editedFile, inputSHA string, ok bool) {
	ld, rs := c.u.lang, c.rs
	var paths []string
	for p := range ld.artifacts {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		a := ld.artifacts[p]
		switch {
		case !github.ValidPath(p, false):
			c.set(PRStatusFailed, ReasonArtifactsUnusable, fmt.Sprintf("%q is not a path inside the repository", p))
			return nil, "", false
		case len(a.Content) == 0:
			c.set(PRStatusDeferred, ReasonArtifactContentMissing, fmt.Sprintf("the content of %s is not held; the next cycle updates again", p))
			return nil, "", false
		case int64(len(a.Content)) != a.Size || hex.EncodeToString(sum256(a.Content)) != a.SHA256:
			c.set(PRStatusFailed, ReasonArtifactsUnusable, fmt.Sprintf("the content of %s is not what the item recorded", p))
			return nil, "", false
		}
		// A file the plan looked for and did not find may be made by the update
		// (the gradle.properties a Gradle update writes a property into).
		if _, known := ld.sources[p]; !known && !containsString(ld.item.Source.Absent, p) {
			c.set(PRStatusFailed, ReasonArtifactsUnusable, fmt.Sprintf("%s is not among the files the plan read", p))
			return nil, "", false
		}
	}

	moved := ld.item.Source.CommitSHA == "" || ld.item.Source.CommitSHA != base
	var srcPaths []string
	for p := range ld.sources {
		srcPaths = append(srcPaths, p)
	}
	sort.Strings(srcPaths)
	modes := map[string]string{}
	for _, p := range srcPaths {
		src := ld.sources[p]
		art, isArtifact := ld.artifacts[p]
		if !moved && (!isArtifact || art.Mode != "") {
			continue
		}
		cur, err := r.s.cfg.Source.ReadFile(r.ctx, rs.name, base, p)
		if err != nil {
			var nr *github.NotRegularFileError
			switch {
			case errors.Is(err, github.ErrNotFound):
				c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s is gone from %s, which moved from %s to %s since the plan", p, c.u.baseBranch, ld.item.Source.CommitSHA, base))
			case errors.As(err, &nr), errors.Is(err, github.ErrLFSPointer), errors.Is(err, github.ErrTooLarge):
				c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s can no longer be used as the plan read it: %v", p, err))
			default:
				r.readFailure(c, "read "+p, err)
			}
			return nil, "", false
		}
		if cur.SHA != src.BlobSHA {
			c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s changed since the plan: %s moved from %s to %s", p, c.u.baseBranch, ld.item.Source.CommitSHA, base))
			return nil, "", false
		}
		modes[p] = cur.Mode
	}

	// A file the plan looked for and did not find (a settings file) must not
	// have appeared: it would be an input the update was not made with.
	if moved {
		for _, p := range ld.item.Source.Absent {
			_, err := r.s.cfg.Source.ReadFile(r.ctx, rs.name, base, p)
			var nr *github.NotRegularFileError
			switch {
			case errors.Is(err, github.ErrNotFound):
			case err == nil, errors.As(err, &nr), errors.Is(err, github.ErrLFSPointer), errors.Is(err, github.ErrTooLarge):
				c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s did not exist when the plan was made and is on %s now", p, c.u.baseBranch))
				return nil, "", false
			default:
				r.readFailure(c, "read "+p, err)
				return nil, "", false
			}
		}
	}

	// A directory whose listing decided which files the plan read must still
	// hold what it held: a file added to or taken out of it would have changed
	// what the plan read.
	if moved && !r.treesUnchanged(c, base) {
		return nil, "", false
	}

	for _, p := range paths {
		a := ld.artifacts[p]
		blob := gitBlobSHA(a.Content)
		if blob == ld.sources[p].BlobSHA {
			continue // unchanged: not part of the commit
		}
		// The mode is the one the base has now. One that differs from the one
		// the update was made against means the file changed since the plan
		// (a content-identical file can have become executable), and writing
		// the old mode back would undo that, so the update waits.
		mode := modes[p]
		if cur, planned := modes[p], a.Mode; cur != "" && planned != "" && cur != planned {
			c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s has mode %s on %s now, not the %s it had when the update was made", p, cur, c.u.baseBranch, planned))
			return nil, "", false
		}
		if mode == "" {
			mode = a.Mode
		}
		switch mode {
		case "":
			mode = "100644"
		case "100644", "100755":
		default:
			c.set(PRStatusFailed, ReasonArtifactsUnusable, fmt.Sprintf("%s has mode %q, which a commit of this tool does not write", p, mode))
			return nil, "", false
		}
		files = append(files, editedFile{Path: p, Mode: mode, Content: a.Content, BlobSHA: blob})
	}
	if len(files) == 0 {
		c.set(PRStatusFailed, ReasonArtifactsUnusable, "no file of the update differs from the file it replaces")
		return nil, "", false
	}
	var inputs []SourceFile
	for _, p := range srcPaths {
		inputs = append(inputs, ld.sources[p])
	}
	return files, inputSetSHA(inputs), true
}

// treesUnchanged checks that each directory the plan listed to decide what to
// read has the tree it had at the commit of the plan, on the base branch at
// base. A tree that differs, or a directory that is gone or is no longer a
// directory, defers the unit with ReasonSourceChanged. ok is false after the
// unit's status was set.
func (r *prRun) treesUnchanged(c *unitCtx, base string) bool {
	ld := c.u.lang
	trees := ld.item.Source.Trees
	if len(trees) == 0 {
		return true
	}
	lister, can := r.s.cfg.Source.(directoryLister)
	if !can {
		c.set(PRStatusFailed, ReasonGitHubError, "the source cannot list a directory, so the directories the plan listed cannot be checked")
		return false
	}
	for _, t := range trees {
		sha, err := dirTreeSHA(r.ctx, lister, c.rs.name, base, t.Path)
		switch {
		case errors.Is(err, github.ErrNotFound), errors.Is(err, github.ErrNotDirectory):
			c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s is not a directory on %s now, and the plan listed it when it moved from %s to %s", t.Path, c.u.baseBranch, ld.item.Source.CommitSHA, base))
			return false
		case errors.Is(err, errNoRootTree):
			c.set(PRStatusFailed, ReasonGitHubError, "the source cannot give the tree of the repository root, so the directories the plan listed cannot be checked")
			return false
		case err != nil:
			r.readFailure(c, "list "+t.Path, err)
			return false
		case sha != t.SHA:
			c.set(PRStatusDeferred, ReasonSourceChanged, fmt.Sprintf("%s changed since the plan: %s moved from %s to %s and the directory was listed to decide what to read", t.Path, c.u.baseBranch, ld.item.Source.CommitSHA, base))
			return false
		}
	}
	return true
}

func sum256(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// DeferLanguageUpdates leaves the dependency update candidates of the plan at
// the indexes undone with the given reason, for a cycle in which the update
// stage cannot run them. It returns how many it deferred. The packages stay as
// planned.
func DeferLanguageUpdates(plan *Plan, idx []int, reason Reason, detail string) int {
	n := 0
	for _, i := range idx {
		it := &plan.LanguageItems[i]
		if it.Category == CategoryDependencyUpdateCandidate {
			it.Category, it.Reason, it.Detail = CategoryDeferred, reason, detail
			n++
		}
	}
	return n
}

// MarkLanguageManual turns the dependency update candidates of the plan at the
// indexes into manual items with the reason, for a process in which they can
// never be updated (not for one that failed to run them), and returns how many
// it changed.
func MarkLanguageManual(plan *Plan, idx []int, reason Reason, detail string) int {
	n := 0
	for _, i := range idx {
		it := &plan.LanguageItems[i]
		if it.Category == CategoryDependencyUpdateCandidate {
			it.Category, it.Reason, it.Detail = CategoryManual, reason, detail
			n++
		}
	}
	return n
}

// SplitByWork divides the indexes of language items into those whose update
// runs in a work container or Pod and those updated by this program alone (a
// Maven reactor), each in the order given.
func SplitByWork(plan *Plan, idx []int) (work, alone []int) {
	for _, i := range idx {
		if plan.LanguageItems[i].Manager == ManagerMaven {
			alone = append(alone, i)
		} else {
			work = append(work, i)
		}
	}
	return work, alone
}

// fileProposal is the record of the pull request of the repository that
// stands for an item with the fingerprint.
func (r *prRun) fileProposal(rs *repoState, it LanguageItem, fingerprint string) *PRRecord {
	return r.file.proposalFor(it, fingerprint, rs.info.ID)
}

// languageViewOfTied is what a tied item shows of its update: the item's
// packages as they run now and the versions the pull request moves them to,
// from its record. The major flag is worked out from those two versions here,
// not taken from what was stored.
func languageViewOfTied(it LanguageItem, rec *PRRecord) *PRLanguage {
	root := it.Source.Directory
	if root == "" {
		root = "."
	}
	v := &PRLanguage{Manager: string(it.Manager), Root: root, Packages: []PRLanguagePackage{}}
	if rec.Lang != nil {
		v.ManifestEdits = rec.Lang.ManifestEdits
		v.Chain = rec.Lang.Chain
	}
	for _, p := range updatedPackages(&it) {
		to := p.SelectionLowerBound
		removed := false
		if rec.Lang != nil {
			// A package the pull request leaves out is shown as left out, with the
			// reason the record holds.
			if x, left := leftOutIn(rec.Lang, p); left {
				r := PRLanguageRemaining{
					Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
					Target: p.SelectionLowerBound, Reason: x.Reason, Planned: x.Planned, CargoHolds: x.CargoHolds, Detail: x.Detail,
				}
				if x.Reason == ReasonCargoFixHeldByDependents {
					r.Detail = cargoHeldDetail(x.CargoHolds, x.Detail)
				}
				if x.Reason == ReasonMavenBOMSeriesUnreached {
					r.MavenBOM = x.MavenBOM
				}
				v.Remaining = append(v.Remaining, r)
				continue
			}
			adopted := false
			for _, e := range rec.Lang.Packages {
				if e.Ecosystem == p.Ecosystem && e.Name == p.matchName() && e.From == cargoFrom(p) {
					to, adopted, removed = e.Adopted, true, e.Removed
					break
				}
			}
			if !adopted {
				// The record neither updates the package nor lists it as left out,
				// so the pull request does not move it; it is shown as not
				// updated and not as an update to its target.
				v.Remaining = append(v.Remaining, PRLanguageRemaining{
					Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
					Target: p.SelectionLowerBound, Reason: ReasonTargetNotUpdated,
					Detail: "the record of the pull request does not update this package",
				})
				continue
			}
		}
		v.Packages = append(v.Packages, PRLanguagePackage{
			Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed, To: to,
			Major: !removed && majorChanged(p.Installed, to), Through: throughIn(rec.Lang, p), Removed: removed,
		})
	}
	if rec.Lang != nil {
		// A crate, gem or Composer package the plan left to a person is not
		// among the updated packages; the record says which of the item's
		// manual packages those are.
		for _, p := range it.Packages {
			// A gem is the plan's own only when it matched Gemfile.lock: a copy of
			// the same name found elsewhere (Ruby's own) is not. A Composer
			// package is only when it matched composer.lock: the lock may list
			// the name at another version than the one found.
			if p.Action != ActionManual || (p.Ecosystem == typeGemspec && !bundlerPlannedGem(p)) || (p.Ecosystem == typeComposerVendor && !composerPlannedPackage(p)) {
				continue
			}
			for _, x := range rec.Lang.Remaining {
				if x.Planned && x.Ecosystem == p.Ecosystem && x.Name == p.matchName() && x.From == cargoFrom(p) {
					v.Remaining = append(v.Remaining, PRLanguageRemaining{
						Name: p.Name, Ecosystem: p.Ecosystem, Relation: string(p.Relation), From: p.Installed,
						Target: p.SelectionLowerBound, Reason: x.Reason, Detail: firstNonEmpty(x.Detail, p.Detail), Planned: true,
					})
					break
				}
			}
		}
	}
	return v
}

// throughIn is the direct dependencies the record says p was brought to its
// version through.
func throughIn(l *LangRecord, p LanguagePackage) []string {
	if l == nil {
		return nil
	}
	for _, e := range l.Packages {
		if e.Ecosystem == p.Ecosystem && e.Name == p.matchName() && e.From == cargoFrom(p) {
			return e.Through
		}
	}
	return nil
}

// leftOutIn finds the entry of a record that says the update leaves p out.
func leftOutIn(l *LangRecord, p LanguagePackage) (LangRemaining, bool) {
	for _, x := range l.Remaining {
		if x.Ecosystem == p.Ecosystem && x.Name == p.matchName() && x.From == cargoFrom(p) {
			return x, true
		}
	}
	return LangRemaining{}, false
}

// addInputFingerprint writes the fingerprint of this cycle's inputs into the
// record of the pull request the unit's update matched, when the record has
// none: a pull request made before fingerprints existed would otherwise be
// updated again by the dependency stage in every cycle. Only the record is
// changed, never the pull request's description or marker.
//
// A fingerprint a record already has is kept. It names the inputs the pull
// request was made from; when the base has moved since, so that today's
// inputs differ while the update (and so its key) is the same, the older
// fingerprint stays true of the pull request, and replacing it would make the
// record claim inputs the pull request was not made from. The unit is then
// updated again each cycle until the pull request is replaced or merged.
//
// A record rebuilt from a marker is the exception. Its fingerprint came from
// text anyone with push access can write, so it is not kept: when this
// program has run the update itself and the record has the update key it
// computed, the same target key, repository ID and manager, the record gets
// this cycle's fingerprint and the InputVerified mark. From the next cycle it
// stands for the update. MarkerOnly and Recovered keep their meaning.
//
// A Cargo record made under the previous generation of the checks is the
// other exception: when its fingerprint is the one that generation gives
// today's inputs and the update proposes the same fix targets, the update was
// checked again now and came to the same file, so the record gets this
// generation's fingerprint. Otherwise every such unit would be updated again
// in each cycle while its pull request is open.
//
// The packages the unit leaves out are written with the fingerprint, since
// the record then stands for the inputs those packages belong to.
func (r *prRun) addInputFingerprint(c *unitCtx, rec *PRRecord) {
	u := c.u
	if u.lang == nil || u.lang.record == nil || u.lang.record.InputFingerprint == "" || rec.Lang == nil {
		return
	}
	fp := u.lang.record.InputFingerprint
	untrusted := (rec.MarkerOnly || rec.Recovered) && !rec.InputVerified
	switch {
	case untrusted:
		if rec.RepoID != c.rs.info.ID || rec.TargetKey != c.targetKey || rec.UpdateKey != c.updateKey || rec.Lang.Manager != string(u.lang.manager) {
			return
		}
		// The key of a Cargo, Bundler or Composer update does not name the
		// vulnerabilities, which the fix targets the marker gave do; they must
		// be the update's.
		if (u.lang.manager == ManagerCargo || u.lang.manager == ManagerBundler || u.lang.manager == ManagerComposer) && !sameFixTargets(rec.FixTargets, u.lang.fixTargets) {
			return
		}
	case rec.Lang.InputFingerprint != "" && !cargoRecordOfLastGeneration(u.lang, rec):
		return
	}
	lang := *rec.Lang // not shared with the attempt it came from
	lang.InputFingerprint = fp
	// The update key does not name the packages left out, so a key that
	// matches does not say they are the same. The fingerprint stands for this
	// cycle's inputs, and the packages left out of them go with it.
	lang.Remaining = append([]LangRemaining(nil), u.lang.record.Remaining...)
	rec.Lang = &lang
	if untrusted {
		rec.InputVerified = true
	}
	rec.UpdatedAt = r.now()
	r.save()
}

// cargoRecordOfLastGeneration reports whether the record was made from the
// unit's inputs under the previous generation of the Cargo checks and stands
// for the same fix targets as the update made now.
func cargoRecordOfLastGeneration(ld *languageUnitData, rec *PRRecord) bool {
	if ld == nil || ld.legacyFP == "" || rec.Lang == nil || rec.Lang.InputFingerprint != ld.legacyFP {
		return false
	}
	return sameFixTargets(rec.FixTargets, ld.fixTargets)
}

// sameFixTargets reports whether two lists name the same fix targets.
func sameFixTargets(a, b []FixTarget) bool {
	if len(a) != len(b) {
		return false
	}
	have := map[string]bool{}
	for _, f := range a {
		have[f.key()] = true
	}
	for _, f := range b {
		if !have[f.key()] {
			return false
		}
	}
	return len(have) == len(a)
}

// firstNonEmpty is a if it has text, else b.
func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
