package remediation

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// prKindRemoval is the removal of OS packages from the image a build stage of
// a Dockerfile builds. Its target is the build stage; its update is the set of
// names given to apk, so two removals that add the same instructions are one
// update whatever the versions of the packages.
const (
	prKindRemoval       = "package_removal"
	removalBranchPrefix = branchPrefix + "removal/"
)

// PRItemKindRemoval is the kind of a result for an item of Plan.RemovalItems.
const PRItemKindRemoval = "package_removal"

// Reasons of the pull request stage for a removal.
const (
	// ReasonRemovalOpenPRDiffers: a pull request of this tool that removes
	// other packages from the same build stage is open, and the new removal
	// may not replace it.
	ReasonRemovalOpenPRDiffers Reason = "removal_open_pr_differs"
	// ReasonRemovalSetTooLarge: the removal names more than a pull request
	// description can record.
	ReasonRemovalSetTooLarge Reason = "removal_set_too_large"
)

// Bounds of what a removal record holds.
const (
	maxRemovalNames    = 256
	maxRemovalPackages = 2000
	maxRemovalImages   = 64
	maxRemovalText     = 256
	maxRemovalAdded    = 40000
	// maxRemovalMarker is the encoded size of the record and the findings a
	// removal may have for its marker to leave room for the description.
	maxRemovalMarker = 30000
)

// RemovalBasis is one running image a removal was confirmed on.
type RemovalBasis struct {
	// Entity names the image the way the records of a Dockerfile update do:
	// its reference and what it was resolved to.
	Entity   string `json:"entity"`
	Platform string `json:"platform,omitempty"`
	// InstalledSHA256 and WorldSHA256 are the digests of the package records
	// the removal was worked out on.
	InstalledSHA256 string `json:"installed_sha256"`
	WorldSHA256     string `json:"world_sha256"`
}

// RemovalRecord is what a removal is and what it was confirmed on. It is
// part of the marker of the pull request, so that a later cycle can check
// the same removal again from the pull request alone.
type RemovalRecord struct {
	// Remove are the names given to apk del and Keep the names given to apk
	// add first, both sorted. They alone make the update key.
	Remove []string `json:"remove"`
	Keep   []string `json:"keep,omitempty"`
	// Removed are the packages apk purges, by name and version.
	Removed []RemovalPackage `json:"removed"`
	// Added are the instructions the pull request appends to the build stage,
	// one per line: the switch to root and back when the stage ends as
	// another user, and the RUN between them.
	Added []string `json:"added"`
	// Images are the running images the removal was confirmed on.
	Images []RemovalBasis `json:"images"`
	// Runtime is the work image apk ran in and ApkVersion what it printed
	// for its version.
	Runtime    string `json:"runtime"`
	ApkVersion string `json:"apk_version"`
}

// updateKey identifies the removal of a target by the names apk is given.
func (r RemovalRecord) updateKey(targetKey string) string {
	return RemovalUpdateKey(targetKey, r.Remove, r.Keep)
}

// RemovalUpdateKey identifies one proposed removal of a build stage.
func RemovalUpdateKey(targetKey string, remove, keep []string) string {
	return hashCanonical(struct {
		TargetKey string   `json:"target_key"`
		Remove    []string `json:"remove"`
		Keep      []string `json:"keep"`
	}{targetKey, sortedCopy(remove), sortedCopy(keep)})
}

var (
	removalRuntime  = regexp.MustCompile(`^apk[0-9]$`)
	removalVersionC = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._~-]*$`)
)

func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// wellFormed checks a removal record read from a marker, which anyone who
// can edit the pull request can have written: only names apk takes, in order
// and within bounds.
func (r RemovalRecord) wellFormed() error {
	names := func(what string, list []string, needed bool) error {
		if (needed && len(list) == 0) || len(list) > maxRemovalNames {
			return fmt.Errorf("the removal names no or too many packages to %s", what)
		}
		for i, n := range list {
			if !apkremoval.ValidName(n) || (i > 0 && list[i-1] >= n) {
				return fmt.Errorf("the packages to %s are not sorted, distinct package names", what)
			}
		}
		return nil
	}
	if err := names("remove", r.Remove, true); err != nil {
		return err
	}
	if err := names("keep", r.Keep, false); err != nil {
		return err
	}
	if len(r.Removed) == 0 || len(r.Removed) > maxRemovalPackages {
		return errors.New("the removal lists no or too many purged packages")
	}
	for i, p := range r.Removed {
		if !apkremoval.ValidName(p.Name) || len(p.Version) > maxRemovalText || !removalVersionC.MatchString(p.Version) ||
			(i > 0 && r.Removed[i-1].Name >= p.Name) {
			return errors.New("the purged packages are not sorted, distinct packages with a version")
		}
	}
	if len(r.Added) != 1 && len(r.Added) != 3 {
		return errors.New("the removal does not add one instruction, or one between two that switch the user")
	}
	for _, l := range r.Added {
		if l == "" || !printable(l, maxRemovalAdded) || strings.ContainsAny(l, "\r\n") {
			return errors.New("an added instruction is not one printable line")
		}
	}
	if len(r.Images) == 0 || len(r.Images) > maxRemovalImages {
		return errors.New("the removal names no or too many images")
	}
	for i, b := range r.Images {
		if b.Entity == "" || !printable(b.Entity, 1024) || !printable(b.Platform, maxRemovalText) ||
			!sha256HexRE.MatchString(b.InstalledSHA256) || !sha256HexRE.MatchString(b.WorldSHA256) || (i > 0 && r.Images[i-1].Entity >= b.Entity) {
			return errors.New("the images of the removal are not sorted, distinct images with the digests of their package records")
		}
	}
	if !removalRuntime.MatchString(r.Runtime) || r.ApkVersion == "" || !printable(r.ApkVersion, maxRemovalText) {
		return errors.New("the removal does not say which apk confirmed it")
	}
	return nil
}

// names returns the names of the purged packages.
func (r RemovalRecord) names() map[string]bool {
	out := map[string]bool{}
	for _, p := range r.Removed {
		out[p.Name] = true
	}
	return out
}

// removalRecordOf is the record of the removal a plan item proposes.
func removalRecordOf(it *RemovalItem) RemovalRecord {
	rec := RemovalRecord{
		Remove: sortedCopy(it.Remove), Keep: sortedCopy(it.Keep), Removed: append([]RemovalPackage(nil), it.Removed...),
		Added: append([]string(nil), it.Added...), Runtime: it.Runtime, ApkVersion: it.ApkVersion,
	}
	sort.Slice(rec.Removed, func(i, j int) bool { return rec.Removed[i].Name < rec.Removed[j].Name })
	for _, img := range it.Images {
		rec.Images = append(rec.Images, RemovalBasis{
			Entity: img.Image.Ref + "|" + img.Image.Entity, Platform: img.Image.Platform,
			InstalledSHA256: img.InstalledSHA256, WorldSHA256: img.WorldSHA256,
		})
	}
	sort.Slice(rec.Images, func(i, j int) bool { return rec.Images[i].Entity < rec.Images[j].Entity })
	return rec
}

// removalUnitData is what a removal unit carries beyond a Compose unit's
// fields, taken from the plan item it was built from.
type removalUnitData struct {
	item   *RemovalItem
	record RemovalRecord
	// stage is the index of the build stage the instructions are added to.
	stage int
	// commit and files are what the plan was made from: the commit its files
	// were read at and their blobs.
	commit     string
	files      []SourceFile
	fixTargets []FixTarget
}

// RemovalUnitKey is the key (PRUnit.Key) of the update unit made for a
// removal item; ok is false for an item no unit is made for.
func RemovalUnitKey(it RemovalItem) (key string, ok bool) {
	if it.Category != CategoryPRCandidate || it.Source.Stage == nil || len(it.Images) == 0 || len(it.Remove) == 0 || len(it.Removed) == 0 {
		return "", false
	}
	loc := dockerfileStageLocation(*it.Source.Stage, it.Source.StageName)
	return strings.Join([]string{prKindRemoval, strings.ToLower(it.Source.Repository), it.Source.BaseBranch, it.Source.Path, loc}, "|"), true
}

// buildRemovalUnits turns the removal candidates of the plan into update
// units. An item is a candidate only when every running image of its build
// stage came to the same removal and apk confirmed it.
func buildRemovalUnits(plan Plan) []*composeUnit {
	var out []*composeUnit
	for i := range plan.RemovalItems {
		it := &plan.RemovalItems[i]
		key, ok := RemovalUnitKey(*it)
		if !ok {
			continue
		}
		loc := dockerfileStageLocation(*it.Source.Stage, it.Source.StageName)
		u := &composeUnit{
			key: key, repo: it.Source.Repository, baseBranch: it.Source.BaseBranch, path: it.Source.Path,
			locations: []string{loc}, workloads: append([]string(nil), it.Workloads...), order: i,
		}
		for _, w := range it.Workloads {
			u.services = append(u.services, workloadService(w))
		}
		sort.Strings(u.services)
		u.services = dedupeSorted(u.services)
		u.rm = &removalUnitData{
			item: it, record: removalRecordOf(it), stage: *it.Source.Stage, commit: it.Source.CommitSHA,
			files: append([]SourceFile(nil), it.Source.Files...), fixTargets: removalFixTargets(it, loc),
		}
		// A removal this tool could not read back from its own marker is not
		// proposed: the records of the repository could then not be rebuilt.
		if err := u.rm.record.wellFormed(); err != nil {
			u.manual, u.manualReason, u.manualDetail = true, ReasonRemovalSimulationFailed, "the removal cannot be recorded: "+err.Error()
		}
		if n := len(encodeMarker(struct {
			R RemovalRecord
			F []FixTarget
		}{u.rm.record, u.rm.fixTargets})); n > maxRemovalMarker {
			u.manual, u.manualReason = true, ReasonRemovalSetTooLarge
			u.manualDetail = fmt.Sprintf("the removal and the findings it clears take %d bytes to record, more than a pull request description holds", n)
		}
		out = append(out, u)
	}
	return out
}

// removalFixTargets are the findings the removal clears, each with the
// running images it was reported for. A vulnerability also reported for a
// package that stays is not one of them.
func removalFixTargets(it *RemovalItem, loc string) []FixTarget {
	var out []FixTarget
	seen := map[string]int{}
	for _, f := range it.Findings {
		if f.Remains {
			continue
		}
		ft := FixTarget{Location: loc, VulnID: f.VulnID, Package: f.Package, Entities: sortedCopy(f.Entities)}
		k := ft.key()
		if i, dup := seen[k]; dup {
			for _, e := range ft.Entities {
				if !containsString(out[i].Entities, e) {
					out[i].Entities = append(out[i].Entities, e)
				}
			}
			sort.Strings(out[i].Entities)
			continue
		}
		seen[k] = len(out)
		out = append(out, ft)
	}
	sortFixTargets(out)
	return out
}

// RemovalBranchName is the branch of a removal attempt:
// kestrelynx/removal/<display>-<12 hex of the attempt key>, with the display
// part built as BranchName builds it, from the services of the workloads.
func RemovalBranchName(services []string, attemptKey string) (string, error) {
	if len(attemptKey) < 12 {
		return "", fmt.Errorf("remediation: attempt key %q is too short", attemptKey)
	}
	ss := sortedCopy(services)
	display := "service"
	if len(ss) > 0 {
		display = ss[0]
		if len(ss) > 1 {
			display += fmt.Sprintf("-and-%d", len(ss)-1)
		}
	}
	if display = branchSafe(display); display == "" {
		display = "service"
	}
	suffix := "-" + attemptKey[:12]
	if room := 255 - len(removalBranchPrefix) - len(suffix); len(display) > room {
		if display = strings.TrimRight(display[:room], "-"); display == "" {
			display = "s"
		}
	}
	name := removalBranchPrefix + display + suffix
	if !github.ValidBranch(name) {
		return "", fmt.Errorf("remediation: %q is not a valid branch name", name)
	}
	return name, nil
}

// removalUnitTitle is the pull request title and commit message of a removal.
func removalUnitTitle(packages int, path string) string {
	noun := "packages"
	if packages == 1 {
		noun = "package"
	}
	t := fmt.Sprintf("Remove %d unused %s from the image of %s", packages, noun, path)
	t = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, t)
	if rs := []rune(t); len(rs) > 250 {
		t = string(rs[:250]) + "..."
	}
	return t
}

// removalBaseMoved reports whether the plan found that the base image the
// Dockerfile names is no longer the one the running images of the workloads
// were built from.
func removalBaseMoved(plan Plan, it *RemovalItem) bool {
	for _, d := range plan.DockerfileItems {
		if d.Reason != ReasonBaseLayersMismatch || !strings.EqualFold(d.Source.Repository, it.Source.Repository) ||
			d.Source.BaseBranch != it.Source.BaseBranch || d.Source.Path != it.Source.Path {
			continue
		}
		for _, w := range d.Workloads {
			if containsString(it.Workloads, w) {
				return true
			}
		}
	}
	return false
}

// editRemovalSource applies the removal of a unit to the Dockerfile as the
// base branch holds it now. The edit must be the one the plan confirmed: the
// same instructions at the same place of the same build stage. ok is false
// after the unit's status was set.
func (r *prRun) editRemovalSource(c *unitCtx, content []byte) ([]byte, prChange, bool) {
	rm := c.u.rm
	if rm.item.edit == nil {
		c.set(PRStatusDeferred, ReasonArtifactContentMissing, "the removal was read back from a stored plan; the next cycle works it out again")
		return nil, prChange{}, false
	}
	req := *rm.item.edit
	req.Content = content
	edit, prob := EditDockerfileRemoval(req)
	if prob != nil {
		c.set(PRStatusManual, prob.Reason, prob.Detail)
		return nil, prChange{}, false
	}
	if edit.Stage != rm.stage || edit.Line != rm.item.Line || strings.Join(edit.Added, "\n") != strings.Join(rm.item.Added, "\n") {
		c.set(PRStatusManual, ReasonDockerfileSourceMismatch, "the Dockerfile no longer takes the instructions the plan confirmed at the place it confirmed them")
		return nil, prChange{}, false
	}
	return edit.Content, prChange{removal: edit}, true
}

// removalMayOpen decides whether a new removal may be proposed next to the
// open pull requests of this tool for the same Dockerfile. One for the same
// build stage must be replaceable by the new removal: it is this tool's own
// and unchanged, this cycle's check found it still the removal it proposes,
// and the new removal purges everything it purges and more, and clears
// everything it clears. One for a build stage the Dockerfile no longer has at
// that place blocks a new proposal for the file: which of its stages it
// belonged to cannot be told. ok is false after the unit's status was set.
func (r *prRun) removalMayOpen(c *unitCtx) bool {
	rm := c.u.rm
	if m, waiting := r.removalAwaitingRebuild(c.plan, rm.item); waiting {
		c.set(PRStatusDeferred, ReasonRemovalAwaitingRebuild,
			fmt.Sprintf("pull request #%d changed the base image and was merged; the removal is worked out again once the images are rebuilt", m.Number))
		return false
	}
	have := map[string]bool{}
	for _, f := range rm.fixTargets {
		have[f.key()] = true
	}
	names := rm.record.names()
	for i := range r.file.PRs {
		old := &r.file.PRs[i]
		if old.RepoID != c.rs.info.ID || old.State != PRStateOpen || kindOf(old.Kind) != prKindRemoval ||
			old.BaseBranch != c.u.baseBranch || old.Path != c.u.path {
			continue
		}
		refuse := func(format string, args ...any) bool {
			c.set(PRStatusDeferred, ReasonRemovalOpenPRDiffers, fmt.Sprintf("pull request #%d is open: ", old.Number)+fmt.Sprintf(format, args...))
			return false
		}
		if old.TargetKey != c.targetKey {
			if !r.rmTargets[old.TargetKey] {
				return refuse("it removes packages from a build stage this Dockerfile no longer has at that place")
			}
			continue
		}
		switch {
		case old.UserModified || old.MarkerOnly || old.Removal == nil:
			return refuse("it was changed by someone else or is not known from this tool's records, so it is not replaced")
		case r.rmChecks[rmCheckKey{old.RepoID, old.Number}] != RemovalCheckSame:
			return refuse("it could not be confirmed this cycle as the removal it proposes, so it is not replaced")
		case !removalSupersedes(names, have, old):
			return refuse("it removes packages, or clears findings, that the removal found now does not")
		}
	}
	return true
}

// removalSupersedes reports whether a removal that purges names and clears
// have may replace old: it purges every package old purges and at least one
// more, and clears every finding old cleared.
func removalSupersedes(names, have map[string]bool, old *PRRecord) bool {
	if old.Removal == nil {
		return false
	}
	oldNames := old.Removal.names()
	for n := range oldNames {
		if !names[n] {
			return false
		}
	}
	if len(names) <= len(oldNames) {
		return false
	}
	for _, f := range old.FixTargets {
		if !have[f.key()] {
			return false
		}
	}
	return true
}

// rmCheckKey names a pull request across repositories.
type rmCheckKey struct {
	repoID int64
	number int
}

// loadRemovalChecks reads what the plan found out about the pull requests of
// removals: the outcome of each check, by pull request, and the build stages
// that have a removal item this cycle.
func (r *prRun) loadRemovalChecks(plan Plan) {
	r.rmChecks = map[rmCheckKey]RemovalCheckOutcome{}
	r.rmTargets = map[string]bool{}
	for _, it := range plan.RemovalItems {
		rs := r.byKey[strings.ToLower(it.Source.Repository)]
		if rs == nil || !rs.ok || it.Source.Stage == nil {
			continue
		}
		loc := dockerfileStageLocation(*it.Source.Stage, it.Source.StageName)
		r.rmTargets[TargetKeyOf(prKindRemoval, rs.info.ID, it.Source.BaseBranch, it.Source.Path, []string{loc})] = true
		// The outcome is the one every decision of the cycle is made on: with
		// what only the records know added.
		it := it
		for _, ch := range it.Checks {
			r.rmChecks[rmCheckKey{rs.info.ID, ch.Number}] = r.effectiveRemovalCheck(plan, &it, ch).Outcome
		}
	}
}

// entityRef is the reference of an entity named as RemovalBasis names it.
func entityRef(entity string) string {
	ref, _, _ := strings.Cut(entity, "|")
	if repo, ok := inventory.RepositoryOf(ref); ok && inventory.TagOf(ref) == "" {
		return repo
	}
	return ref
}

// removalAwaitingRebuild returns the merged base image update of the
// Dockerfile of a removal item that running images were not rebuilt since. A
// removal worked out while such an update waits is known to be of the old
// base, whichever workload of the Dockerfile the update was proposed for.
func (r *prRun) removalAwaitingRebuild(plan Plan, it *RemovalItem) (BaseUpdateMerged, bool) {
	for _, d := range plan.DockerfileItems {
		m, found := r.undeployed[d.Key]
		if found && strings.EqualFold(d.Source.Repository, it.Source.Repository) &&
			d.Source.BaseBranch == it.Source.BaseBranch && d.Source.Path == it.Source.Path {
			return m, true
		}
	}
	return BaseUpdateMerged{}, false
}

// removalNoteMarker is the marker of a comment that says what a check of a
// removal found. Fingerprint names what is said, so that it is said once.
type removalNoteMarker struct {
	V           int    `json:"v"`
	RemovalNote string `json:"removal_note"`
}

// RemovalNotePending is a comment of a check that is being sent or whose
// outcome is not known. It is saved before the comment is sent: what it said,
// the digest of its text and the login it is sent as, by which a later cycle
// finds out whether it arrived, and the operation once that is known.
type RemovalNotePending struct {
	Op          string `json:"op,omitempty"`
	Fingerprint string `json:"fingerprint"`
	BodySHA256  string `json:"body_sha256"`
	// Author is the login that posts the comment. A record without
	// AuthorVerified, written before the login was asked of GitHub, holds the
	// author of the pull request instead.
	Author string `json:"author,omitempty"`
	// AuthorVerified is set when Author is the login the comment is posted as.
	AuthorVerified bool `json:"author_verified,omitempty"`
}

// removalNoteFingerprint names what a comment about a check says: the outcome
// and what it found, not when.
func removalNoteFingerprint(updateKey string, ch RemovalCheck) string {
	return hashCanonical(struct {
		UpdateKey string   `json:"update_key"`
		Outcome   string   `json:"outcome"`
		Reason    string   `json:"reason"`
		Detail    string   `json:"detail"`
		InUse     []string `json:"in_use"`
		Added     []string `json:"added"`
		More      []string `json:"more"`
		Less      []string `json:"less"`
	}{updateKey, string(ch.Outcome), string(ch.Reason), ch.Detail, ch.InUse, ch.NowAdded, ch.NowPurged, ch.NoLongerPurged})[:32]
}

// removalNoteBody is the whole text of the comment of a check.
func removalNoteBody(l BodyLanguage, ch RemovalCheck, fingerprint string) string {
	return removalCheckComment(l, ch) + "\n\n" + encodeMarker(removalNoteMarker{V: markerV, RemovalNote: fingerprint})
}

// effectiveRemovalCheck is the plan's check of an open pull request with
// what only the records know added: a merged base image update the images
// were not rebuilt since is a reason for which the removal would not be
// proposed now, unless the check found something that goes before it.
func (r *prRun) effectiveRemovalCheck(plan Plan, it *RemovalItem, ch RemovalCheck) RemovalCheck {
	if ch.State != PRStateOpen || ch.Outcome == RemovalCheckInUse || ch.Outcome == RemovalCheckBroken {
		return ch
	}
	if m, waiting := r.removalAwaitingRebuild(plan, it); waiting {
		ch.Outcome, ch.Reason = RemovalCheckBroken, ReasonRemovalAwaitingRebuild
		ch.Detail = fmt.Sprintf("pull request #%d changed the base image and was merged; the running images were not rebuilt since", m.Number)
		ch.NowAdded, ch.NowPurged, ch.NoLongerPurged = nil, nil, nil
	}
	return ch
}

// settleRemovalNotes finds out what became of the comments of checks that
// were being sent when a cycle ended or whose outcome was unknown, each by
// the text that was sent and its author, whatever this cycle's checks say.
// Until a comment is settled nothing else is said on its pull request.
//
// A comment whose text cannot be read, or whose author is not named while the
// record knows the author it is looking for, leaves the question open: it
// could be the one that was sent, and sending it again could say it twice.
func (r *prRun) settleRemovalNotes() {
	for i := range r.file.PRs {
		rec := &r.file.PRs[i]
		pend := rec.RemovalNotePending
		if pend == nil {
			continue
		}
		rs := r.repoByID(rec.RepoID)
		if rs == nil || !rs.reconciled || !r.active() {
			continue
		}
		cs, err := r.listComments(rs, rec.Number)
		if err != nil {
			r.haltFor(err)
			continue
		}
		switch matchRemovalNote(pend, cs) {
		case noteFound:
			r.settle(pend.Op, ResultOK, "the comment exists")
			rec.RemovalNotes = appendRemovalNote(rec.RemovalNotes, pend.Fingerprint)
		case noteUndecided:
			continue
		default:
			r.settle(pend.Op, ResultFailed, "no such comment was found")
		}
		rec.RemovalNotePending, rec.UpdatedAt = nil, r.now()
		r.save()
	}
}

type noteMatch int

const (
	noteAbsent noteMatch = iota
	noteFound
	noteUndecided
)

// matchRemovalNote looks for the pending comment among all the comments of
// the pull request and answers by the first of these that applies:
//
//   - the record knows its author and a comment has the text and that author:
//     found
//   - the record does not know its author and a comment has the text: found
//   - the record knows its author and a comment has the text but names no
//     author: undecided
//   - a comment has no readable text: undecided
//   - otherwise: absent
func matchRemovalNote(pend *RemovalNotePending, cs []github.IssueComment) noteMatch {
	var textUnreadable, authorUnnamed, verifiedMatch, anyMatch bool
	for _, c := range cs {
		if c.Body == "" {
			textUnreadable = true
			continue
		}
		if sha256Hex([]byte(c.Body)) != pend.BodySHA256 {
			continue
		}
		anyMatch = true
		if c.User == pend.Author {
			verifiedMatch = true
		}
		if c.User == "" {
			authorUnnamed = true
		}
	}
	switch {
	case pend.AuthorVerified && verifiedMatch:
		return noteFound
	case !pend.AuthorVerified && anyMatch:
		return noteFound
	case pend.AuthorVerified && authorUnnamed:
		return noteUndecided
	case textUnreadable:
		return noteUndecided
	}
	return noteAbsent
}

func appendRemovalNote(notes []string, fp string) []string {
	if containsString(notes, fp) {
		return notes
	}
	notes = append(notes, fp)
	if len(notes) > maxRemovalNotes {
		notes = notes[len(notes)-maxRemovalNotes:]
	}
	return notes
}

// noteRemovalChecks acts on the plan's checks of the pull requests of
// removals. A merged removal found built into every running image is
// settled. For an open pull request of this tool's own that nobody changed, a
// package seen in use, a reason for which the removal would not be proposed
// now, or a result that differs is said in one comment, once for the same
// finding; the pull request is never closed and its description never
// rewritten. A check that only could not be made says nothing.
func (r *prRun) noteRemovalChecks(plan Plan) {
	for i := range plan.RemovalItems {
		it := &plan.RemovalItems[i]
		rs := r.byKey[strings.ToLower(it.Source.Repository)]
		if rs == nil || !rs.ok {
			continue
		}
		for _, planned := range it.Checks {
			rec := r.recordByNumber(rs.info.ID, planned.Number)
			if rec == nil || kindOf(rec.Kind) != prKindRemoval {
				continue
			}
			if rec.State == PRStateMerged {
				if planned.Outcome == RemovalMergedApplied && !rec.RemovalSettled {
					rec.RemovalSettled, rec.UpdatedAt = true, r.now()
					r.save()
				}
				continue
			}
			if rec.State != PRStateOpen || rec.UserModified || rec.MarkerOnly {
				continue
			}
			ch := r.effectiveRemovalCheck(plan, it, planned)
			switch ch.Outcome {
			case RemovalCheckInUse, RemovalCheckBroken, RemovalCheckDiffers:
			default:
				continue
			}
			if !rs.info.Private {
				ch = publicRemovalCheck(ch)
			}
			if fp := removalNoteFingerprint(rec.UpdateKey, ch); !containsString(rec.RemovalNotes, fp) {
				r.noteRemovalCheck(rs, rec, ch, fp)
			}
		}
	}
}

// noteRemovalCheck leaves the comment of one check on a pull request. What
// is about to be said is saved with the intent of the write, before the
// comment is sent, so that a cycle that ends at any point leaves a record the
// next one settles by reading. A comment someone else wrote never counts as
// this one: the comment is posted as the login the writer reports, and that
// login is saved with it.
func (r *prRun) noteRemovalCheck(rs *repoState, rec *PRRecord, ch RemovalCheck, fp string) {
	if !r.canWrite(rs) || rec.RemovalNotePending != nil {
		return
	}
	// The pull request is read again right before the comment: it must still
	// be open and as this tool created it.
	pr, err := r.s.cfg.GitHub.Pull(r.ctx, rs.name, rec.Number)
	if err != nil {
		r.haltFor(err)
		return
	}
	if st := pullState(pr); st != PRStateOpen || markModified(rec, pr) {
		rec.State, rec.UpdatedAt = st, r.now()
		r.save()
		return
	}
	// The login the comment is posted as is asked before anything is saved or
	// sent: without it a later cycle could not tell this tool's comment from
	// another's, so none is posted this cycle.
	actor, err := r.s.cfg.GitHub.Actor(r.ctx, rs.name)
	if err != nil {
		r.haltFor(err)
		return
	}
	if !r.reserve(2) {
		return
	}
	body := removalNoteBody(r.s.cfg.Language, ch, fp)
	rec.RemovalNotePending = &RemovalNotePending{Fingerprint: fp, BodySHA256: sha256Hex([]byte(body)), Author: actor, AuthorVerified: true}
	_, opID, err := r.write(OperationEvent{Kind: OpCreateComment, Repo: rs.name, AttemptKey: rec.AttemptKey, Number: rec.Number,
		Intent: fmt.Sprintf("comment on #%d that a check of the removal found: %s", rec.Number, ch.Outcome)}, func() (string, error) {
		return "", r.s.cfg.GitHub.CreateIssueComment(r.ctx, rs.name, rec.Number, body)
	})
	switch {
	case err == nil:
		rec.RemovalNotes, rec.RemovalNotePending = appendRemovalNote(rec.RemovalNotes, fp), nil
	case isUnknown(err):
		rec.RemovalNotePending.Op = opID
	default:
		// Refused, or not sent at all: no comment exists.
		rec.RemovalNotePending = nil
	}
	rec.UpdatedAt = r.now()
	r.save()
}

// finalRemovalChecks returns the checks of the pull requests of removals as
// the cycle leaves them, by removal item: with what the records add, with
// whether a comment of this tool stands on the pull request, and without the
// pull requests that are no longer open or merged. The plan looked at the
// records before this stage read GitHub; what it took for open may since
// have been closed, replaced or merged.
func (r *prRun) finalRemovalChecks(plan Plan) map[string][]RemovalCheck {
	out := map[string][]RemovalCheck{}
	for i := range plan.RemovalItems {
		it := &plan.RemovalItems[i]
		if len(it.Checks) == 0 {
			continue
		}
		checks := []RemovalCheck{}
		rs := r.byKey[strings.ToLower(it.Source.Repository)]
		for _, planned := range it.Checks {
			if rs == nil || !rs.ok {
				checks = append(checks, planned)
				continue
			}
			rec := r.recordByNumber(rs.info.ID, planned.Number)
			// A pull request someone changed, or one known only by its
			// marker, is not said to propose anything: what it holds is not
			// known to be what the check was made on.
			if rec == nil || kindOf(rec.Kind) != prKindRemoval || rec.UserModified || rec.MarkerOnly {
				continue
			}
			ch := planned
			switch rec.State {
			case PRStateOpen:
				ch = r.effectiveRemovalCheck(plan, it, planned)
				ch.Noted = len(rec.RemovalNotes) > 0
			case PRStateMerged:
				if planned.State != PRStateMerged {
					// Merged since the plan looked; the next cycle checks the
					// images against it.
					ch = RemovalCheck{Number: planned.Number, URL: planned.URL, State: PRStateMerged, Outcome: RemovalMergedUnknown,
						Removed: planned.Removed, Entities: planned.Entities}
				}
			default:
				continue
			}
			checks = append(checks, ch)
		}
		out[it.Key] = checks
	}
	return out
}

// maxRemovalNotes bounds the fingerprints a record keeps. A finding older
// than these that comes back is said again.
const maxRemovalNotes = 32

// RemovalProposals reads the pull requests of removals the records hold that
// a cycle checks again: the open ones, and the merged ones not yet found built
// into every running image. A pull request someone changed, or one known only
// by its marker, is left out: what it holds is not known to be what this tool
// proposed. A store that cannot be read gives none; the pull request stage
// reports the problem.
func RemovalProposals(store PRStorage) []RemovalProposal {
	if store == nil {
		return nil
	}
	file, found, err := store.Load()
	if err != nil || !found {
		return nil
	}
	var out []RemovalProposal
	for _, rec := range file.PRs {
		if kindOf(rec.Kind) != prKindRemoval || rec.Removal == nil || rec.UserModified || rec.MarkerOnly || len(rec.Locations) != 1 {
			continue
		}
		if rec.State != PRStateOpen && !(rec.State == PRStateMerged && !rec.RemovalSettled) {
			continue
		}
		out = append(out, RemovalProposal{
			Repository: rec.Repo, BaseBranch: rec.BaseBranch, Path: rec.Path, Location: rec.Locations[0],
			Number: rec.Number, URL: rec.URL, State: rec.State, Record: *rec.Removal,
			Findings: append([]FixTarget(nil), rec.FixTargets...),
		})
	}
	return out
}

// hasRemovalNote reports whether a comment carries the marker of the note.
// It tells what a comment is about; whether a finding was already said is
// decided by the whole text of the comment.
func hasRemovalNote(body, fingerprint string) bool {
	for _, l := range markerLines(body) {
		var m removalNoteMarker
		if strictDecode(l, &m) == nil && m.V == markerV && m.RemovalNote == fingerprint {
			return true
		}
	}
	return false
}
