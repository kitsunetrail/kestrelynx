package remediation

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// A request that went out is followed up in the cycles after it: the run
// GitHub named in its answer is read again, and the images the workloads run
// are compared with the ones the cycle that made the request saw them run
// (the request went out some time after that cycle listed them). What is
// found is a fact about the run and about the images, not about the request:
// a run that succeeded is not said to have built the image that runs now, and
// a request of which it is not known whether it started the workflow stays
// one, whatever the images show.

// RebuildFollowUpDays is how many days a request is followed up.
const RebuildFollowUpDays = 14

const rebuildFollowUpTime = RebuildFollowUpDays * 24 * time.Hour

// RebuildRunState is how far the run a request started got.
type RebuildRunState string

const (
	// RebuildRunRunning: the run has not ended.
	RebuildRunRunning RebuildRunState = "running"
	// RebuildRunSuccess: the run ended and succeeded.
	RebuildRunSuccess RebuildRunState = "success"
	// RebuildRunFailure: the run ended and failed, timed out or could not
	// start.
	RebuildRunFailure RebuildRunState = "failure"
	// RebuildRunCancelled: the run was cancelled.
	RebuildRunCancelled RebuildRunState = "cancelled"
	// RebuildRunUnknown: the run ended in another way, or GitHub no longer
	// has it.
	RebuildRunUnknown RebuildRunState = "unknown"
)

// runNotFound is the conclusion noted of a run GitHub no longer has.
const runNotFound = "not_found"

// RebuildRun is what was last read of the run a request started. Only a
// request whose answer named its run has one.
type RebuildRun struct {
	State RebuildRunState `json:"state"`
	// Conclusion is the conclusion GitHub gives a run that ended, as it
	// writes it.
	Conclusion string `json:"conclusion,omitempty"`
	// HeadBranch, HeadSHA, Path and Actor are the branch and commit the run
	// ran on, its workflow file and the account that started it, as GitHub
	// reports them. They are noted only: nothing is decided from them.
	HeadBranch string `json:"head_branch,omitempty"`
	HeadSHA    string `json:"head_sha,omitempty"`
	Path       string `json:"path,omitempty"`
	Actor      string `json:"actor,omitempty"`
	// Attempt counts the times the run was run.
	Attempt   int       `json:"attempt,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// ended is how the run ended, "" while it has not or nothing was read of it.
func (r *RebuildRun) ended() RebuildRunState {
	if r == nil || r.State == RebuildRunRunning {
		return ""
	}
	return r.State
}

func validRunState(s RebuildRunState) bool {
	switch s {
	case RebuildRunRunning, RebuildRunSuccess, RebuildRunFailure, RebuildRunCancelled, RebuildRunUnknown:
		return true
	}
	return false
}

// runOf maps what GitHub reports of a run.
func runOf(run github.WorkflowRun, now time.Time) *RebuildRun {
	out := &RebuildRun{
		State: RebuildRunRunning, HeadBranch: run.HeadBranch, HeadSHA: run.HeadSHA,
		Path: run.Path, Actor: run.Actor, Attempt: run.Attempt, CheckedAt: now,
	}
	if run.Status != "completed" {
		return out
	}
	out.Conclusion = run.Conclusion
	switch run.Conclusion {
	case "success":
		out.State = RebuildRunSuccess
	case "failure", "timed_out", "startup_failure":
		out.State = RebuildRunFailure
	case "cancelled":
		out.State = RebuildRunCancelled
	default:
		out.State = RebuildRunUnknown
	}
	return out
}

// RebuildImages says how the images a workload runs now compare with the ones
// the cycle that made the request saw it run ("then" below).
type RebuildImages string

const (
	// RebuildImagesSame: it runs none but images it ran then.
	RebuildImagesSame RebuildImages = "same"
	// RebuildImagesReplacing: it runs images it ran then next to others, or
	// it runs none of them itself while the cycle saw one of them still
	// running elsewhere.
	RebuildImagesReplacing RebuildImages = "replacing"
	// RebuildImagesReplaced: it runs none of the images it ran then, and the
	// cycle saw none of them running elsewhere.
	RebuildImagesReplaced RebuildImages = "replaced"
	// RebuildImagesAbsent: the workload was not seen running an image.
	RebuildImagesAbsent RebuildImages = "absent"
	// RebuildImagesUnscanned: one of its images was not scanned, or the scan
	// did not confirm which image it is.
	RebuildImagesUnscanned RebuildImages = "unscanned"
	// RebuildImagesUntracked: the images it ran then were not all known, so
	// nothing is compared.
	RebuildImagesUntracked RebuildImages = "untracked"
)

func validRebuildImages(s RebuildImages) bool {
	switch s {
	case RebuildImagesSame, RebuildImagesReplacing, RebuildImagesReplaced, RebuildImagesAbsent, RebuildImagesUnscanned, RebuildImagesUntracked:
		return true
	}
	return false
}

// RebuildWorkloadCheck is what one cycle found of a workload a request was
// made for. It holds nothing of the cycles before.
type RebuildWorkloadCheck struct {
	Workload string        `json:"workload"`
	Images   RebuildImages `json:"images"`
	// Entities are the entity keys of the images the workload runs now,
	// sorted; set once they are all known.
	Entities []string `json:"entities,omitempty"`
	// Gone, Remaining and Unverified are the findings by what the images that
	// replaced the earlier ones show: in none of them, in one of them, and in
	// none of them although one of them was not analysed for it. A finding is
	// also unverified while the cycle saw a Pod that may be the workload's
	// (see cycleImages) and cannot say the Pod's image is without it.
	Gone       []RebuildFinding `json:"gone,omitempty"`
	Remaining  []RebuildFinding `json:"remaining,omitempty"`
	Unverified []RebuildFinding `json:"unverified,omitempty"`
}

// RebuildClosed is why a request is no longer followed up.
type RebuildClosed string

const (
	// RebuildClosedResolved: every finding is gone from the images that
	// replaced the earlier ones of the workloads it was recorded for.
	RebuildClosedResolved RebuildClosed = "resolved"
	// RebuildClosedRemaining: every finding was judged in the images that
	// replaced the earlier ones of the workloads it was recorded for, and one
	// of them is still there.
	RebuildClosedRemaining RebuildClosed = "remaining"
	// RebuildClosedSuperseded: a later request of the same unit went out.
	RebuildClosedSuperseded RebuildClosed = "superseded"
	// RebuildClosedExpired: RebuildFollowUpDays passed since the request.
	RebuildClosedExpired RebuildClosed = "expired"
	// RebuildClosedUntracked: there are no images to compare, and no run that
	// has yet to end.
	RebuildClosedUntracked RebuildClosed = "untracked"
)

func validRebuildClosed(s RebuildClosed) bool {
	switch s {
	case "", RebuildClosedResolved, RebuildClosedRemaining, RebuildClosedSuperseded, RebuildClosedExpired, RebuildClosedUntracked:
		return true
	}
	return false
}

// RebuildFollowUp is what the last cycle found of the images a request was
// made for; once the request is closed, what the cycle that closed it found.
type RebuildFollowUp struct {
	// CheckedAt is when that cycle set about listing what the workloads run:
	// the images were seen as the check says from then on, before the check
	// itself was made.
	CheckedAt time.Time              `json:"checked_at"`
	Workloads []RebuildWorkloadCheck `json:"workloads,omitempty"`
	// Closed says why the request is no longer followed up, "" while it is.
	Closed   RebuildClosed `json:"closed,omitempty"`
	ClosedAt *time.Time    `json:"closed_at,omitempty"`
}

func (f *RebuildFollowUp) closed() bool { return f != nil && f.Closed != "" }

func (f *RebuildFollowUp) workload(key string) *RebuildWorkloadCheck {
	if f == nil {
		return nil
	}
	for i := range f.Workloads {
		if f.Workloads[i].Workload == key {
			return &f.Workloads[i]
		}
	}
	return nil
}

// RebuildPhase is how following a request up ended, for the endings a
// notification tells of.
type RebuildPhase string

const (
	RebuildPhaseResolved  RebuildPhase = "resolved"
	RebuildPhaseRemaining RebuildPhase = "remaining"
	RebuildPhaseExpired   RebuildPhase = "expired"
)

// RebuildProgress is what following a request up ended with, for a
// notification. The findings are counted once each, whatever number of
// workloads has them. It says how the images were seen in the check that began
// at At and nothing of them since: a request is not looked at again once it
// is closed, so a unit keeps saying the same of it, with that time.
type RebuildProgress struct {
	Phase RebuildPhase `json:"phase"`
	// Gone are the findings that are in none of the images that replaced the
	// earlier ones, Remaining those that are in one of them. A finding is
	// looked for in the workloads it was recorded for, so the counts are of the
	// whole request and not of any one image. They are set when every finding
	// was judged.
	Gone      int `json:"gone,omitempty"`
	Remaining int `json:"remaining,omitempty"`
	// At is when the cycle the follow-up ended in set about listing what runs.
	At time.Time `json:"at"`
}

// state writes the progress for reportState and the fingerprint of the plan.
func (p *RebuildProgress) state() string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d/%d", p.Phase, p.Gone, p.Remaining)
}

// rebuildTally counts the findings of a request by what the follow-up shows
// of them, each finding once: it remains when one workload still has it and
// is gone when every workload that judged it found it gone.
type rebuildTally struct {
	// tracked are the workloads whose images are compared, replaced those of
	// them that run none of the images they ran.
	tracked, replaced int
	gone, remaining   int
	// unjudged counts, workload by workload, the findings that are not judged
	// there. A finding one workload still has is counted as remaining above
	// whatever the others say of it; here it still counts for a workload that
	// could not judge it.
	unjudged int
}

func (r RebuildRecord) tally() rebuildTally {
	const (
		stGone = iota + 1
		stPending
		stRemaining
	)
	var t rebuildTally
	state := map[string]int{}
	note := func(fs []RebuildFinding, st int) {
		for _, f := range fs {
			if k := f.key(); st > state[k] {
				state[k] = st
			}
		}
	}
	for _, w := range r.Workloads {
		if w.EntitiesUnknown || len(w.Entities) == 0 {
			continue
		}
		t.tracked++
		c := r.FollowUp.workload(w.Workload)
		if c == nil || c.Images != RebuildImagesReplaced {
			note(w.Findings, stPending)
			t.unjudged += len(w.Findings)
			continue
		}
		t.replaced++
		note(c.Gone, stGone)
		note(c.Unverified, stPending)
		note(c.Remaining, stRemaining)
		t.unjudged += len(c.Unverified)
	}
	for _, st := range state {
		switch st {
		case stGone:
			t.gone++
		case stRemaining:
			t.remaining++
		}
	}
	return t
}

// progress is what the follow-up ended with; nil while it goes on, and when
// it ended on something a notification does not tell of.
func (r RebuildRecord) progress() *RebuildProgress {
	if !r.FollowUp.closed() {
		return nil
	}
	var p RebuildProgress
	switch r.FollowUp.Closed {
	case RebuildClosedResolved:
		p = RebuildProgress{Phase: RebuildPhaseResolved, Gone: r.tally().gone}
	case RebuildClosedRemaining:
		t := r.tally()
		p = RebuildProgress{Phase: RebuildPhaseRemaining, Gone: t.gone, Remaining: t.remaining}
	case RebuildClosedExpired:
		p = RebuildProgress{Phase: RebuildPhaseExpired}
	default:
		return nil
	}
	p.At = r.FollowUp.CheckedAt
	return &p
}

// sent reports whether the request went out, as far as is known: GitHub
// accepted it, or no answer says what became of it.
func (r RebuildRecord) sent() bool {
	return r.Request == RebuildRequestAccepted || r.Request == RebuildRequestUnknown
}

// settle says why the follow-up of the request ends with what the cycle
// found, "" when it goes on. superseded says a later request of the unit went
// out.
//
// The findings decide first, and only when this cycle saw every workload run
// none of the images it ran and judged every finding: a finding seen to
// remain does not end the follow-up while another is still to be judged. A
// later request and the passing of time end it whatever the images show.
func (r RebuildRecord) settle(now time.Time, superseded bool) RebuildClosed {
	t := r.tally()
	judged := t.tracked > 0 && t.replaced == t.tracked && t.unjudged == 0
	switch {
	case judged && t.remaining > 0:
		return RebuildClosedRemaining
	case judged && t.gone > 0:
		return RebuildClosedResolved
	case superseded:
		return RebuildClosedSuperseded
	case now.Sub(r.RequestedAt) >= rebuildFollowUpTime:
		return RebuildClosedExpired
	case t.tracked == 0 && (r.RunID == 0 || r.Run.ended() != ""):
		return RebuildClosedUntracked
	}
	return ""
}

// runningImage is one image a workload runs in this cycle.
type runningImage struct {
	in     *ImageInput
	entity string
	// known says the cycle's scan succeeded and confirmed the image.
	known bool
}

// cycleImages are the running images of one cycle.
type cycleImages struct {
	// byWorkload are the images by the workloads that run them.
	byWorkload map[string][]runningImage
	// entities are the entity keys of all the images that were scanned and
	// confirmed, whatever runs them.
	entities map[string]bool
	// strays are the images of the Kubernetes Pods the cycle found no workload
	// for, by namespace and container name (see strayKey). Such a Pod may
	// belong to a workload all the same: its owner may have been deleted
	// between the listing of the Pods and that of the owners.
	strays map[string][]runningImage
}

// strayKey is the namespace and container name of a Kubernetes workload key
// (<kind>/<namespace>/<name>/<container>) or of the key of a Pod without a
// known workload (container/<namespace>/<pod>/<container>); "" for the keys
// of other containers.
func strayKey(workload string) string {
	parts := strings.Split(workload, "/")
	if len(parts) != 4 || parts[0] == "compose" {
		return ""
	}
	return parts[1] + "/" + parts[3]
}

// imagesOfCycle sorts the images of the cycle for the follow-up.
func imagesOfCycle(in RebuildStageInput) cycleImages {
	ci := cycleImages{byWorkload: map[string][]runningImage{}, entities: map[string]bool{}, strays: map[string][]runningImage{}}
	for i := range in.Images {
		im := &in.Images[i]
		s := im.Scan
		entity := entityString(s.Subject.Key)
		ri := runningImage{
			in: im, entity: entity,
			known: s.Err == nil && s.Subject.Resolved && s.Pinned && entity != Unconfirmed,
		}
		if ri.known {
			ci.entities[entity] = true
		}
		seen := map[string]bool{}
		for _, svc := range im.Services {
			k := svc.WorkloadKey()
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			ci.byWorkload[k] = append(ci.byWorkload[k], ri)
			if sk := strayKey(k); sk != "" && strings.HasPrefix(k, inventory.ContainerKeyPrefix) {
				ci.strays[sk] = append(ci.strays[sk], ri)
			}
		}
	}
	return ci
}

// checkWorkload compares the images a workload runs now with the ones the
// cycle that made the request saw it run, and looks its findings up in them.
//
// Nothing is concluded from an image that is missing: a workload that is not
// seen, or one of whose images was not scanned and confirmed, is left for a
// later cycle. While one of the earlier images still runs, the findings are
// not looked up in the new ones: they are not gone from what runs. That holds
// for an earlier image the cycle saw running anywhere: the cycle may have
// failed to tell that it belongs to this workload.
//
// A finding is said to be gone only when no image that may be the workload's
// can have it: a Pod of the workload's namespace with its container name, for
// which the cycle found no workload, leaves the finding unverified while its
// image has the finding or was not looked at for it.
func checkWorkload(w RebuildWorkload, ci cycleImages) RebuildWorkloadCheck {
	c := RebuildWorkloadCheck{Workload: w.Workload}
	imgs := ci.byWorkload[w.Workload]
	switch {
	case w.EntitiesUnknown || len(w.Entities) == 0:
		c.Images = RebuildImagesUntracked
		return c
	case len(imgs) == 0:
		c.Images = RebuildImagesAbsent
		return c
	}
	for _, im := range imgs {
		if !im.known {
			c.Images, c.Entities = RebuildImagesUnscanned, nil
			return c
		}
		if !containsString(c.Entities, im.entity) {
			c.Entities = append(c.Entities, im.entity)
		}
	}
	sort.Strings(c.Entities)
	earlier := 0
	for _, e := range c.Entities {
		if containsString(w.Entities, e) {
			earlier++
		}
	}
	stillRuns := false
	for _, e := range w.Entities {
		stillRuns = stillRuns || ci.entities[e]
	}
	switch {
	case earlier > 0:
		c.Images = RebuildImagesSame
		if earlier < len(c.Entities) {
			c.Images = RebuildImagesReplacing
		}
	case stillRuns:
		c.Images = RebuildImagesReplacing
	default:
		c.Images = RebuildImagesReplaced
		var strays []runningImage
		if sk := strayKey(w.Workload); sk != "" {
			strays = ci.strays[sk]
		}
		for _, f := range w.Findings {
			has, covered := false, true
			for _, im := range imgs {
				has = has || scanHas(im.in.Scan, f)
				covered = covered && scanCovers(im.in.Scan, f)
			}
			for _, im := range strays {
				covered = covered && im.known && !scanHas(im.in.Scan, f) && scanCovers(im.in.Scan, f)
			}
			switch {
			case has:
				c.Remaining = append(c.Remaining, f)
			case covered:
				c.Gone = append(c.Gone, f)
			default:
				c.Unverified = append(c.Unverified, f)
			}
		}
	}
	return c
}

// findingPlace is the place of a recorded finding, as placeOf gives it for
// the findings of a scan; ok is false when the record names none.
func findingPlace(f RebuildFinding) (string, bool) {
	if f.Class == inventory.ClassOS || f.Path == "" {
		return "", false
	}
	return versionlessPath(f.Type, f.Version, f.Path), true
}

// scanHas reports whether the scan has the finding: the vulnerability in the
// package, at whatever version, and in the place the record names when it
// names one. A finding of the scan that has no place of its own counts.
func scanHas(scan scanner.ImageScan, f RebuildFinding) bool {
	want, placed := findingPlace(f)
	for _, x := range scan.Findings {
		if x.VulnID != f.VulnID || x.Package != f.Name {
			continue
		}
		if f.Runtime {
			if isRuntimeType(x.Type) {
				return true
			}
			continue
		}
		if x.Type != f.Type || x.Class != f.Class {
			continue
		}
		if !placed {
			return true
		}
		if p, ok := placeOf(x.Type, x.Class, x.Package, x.InstalledVer, x.PkgPath, x.Target); !ok || p.place == want {
			return true
		}
	}
	return false
}

// scanCovers reports whether a scan without the finding says the image does
// not have it: there is evidence that the scan looked for it. For a package
// that is a list of the packages of its kind (for an OS package, of that
// distribution in an image whose OS was identified). For a language runtime
// it is the runtime in the package lists, found and checked; a runtime that
// was not looked for, or not found, leaves no trace and so says nothing. The
// Java runtime is also covered by a read of the image's files that came to an
// end, which may have found no JDK at all.
func scanCovers(scan scanner.ImageScan, f RebuildFinding) bool {
	if !f.Runtime {
		return analysedKinds(scan, javaCoverRows)[kindKey{f.Type, f.Class}]
	}
	if containsString(scan.RuntimeUnchecked, f.Name) {
		return false
	}
	if f.Name == inventory.JavaRuntimePackage {
		switch JavaStateOf(scan) {
		case JavaStateAnalysed:
			return true
		case JavaStateNotAttempted:
		default:
			return false
		}
	}
	for _, rp := range scan.Packages {
		if !isRuntimeType(rp.Type) {
			continue
		}
		for _, p := range rp.Packages {
			if p.Name == f.Name {
				return true
			}
		}
	}
	return false
}

// follow looks at the requests that went out and are not closed: it reads
// their runs again, compares the images of their workloads and closes the
// ones that are done. It comes before the cycle's own requests, so a request
// made in this cycle is first looked at in the next.
//
// The runs are read while the time of the stage and the GitHub requests last;
// the images are compared whatever became of that, from what the cycle
// already has.
func (r *rebuildRun) follow(in RebuildStageInput) {
	now := r.now()
	// seen is when the cycle set about listing the images.
	seen := in.ObservedAt
	if seen.IsZero() {
		seen = now
	}
	// last is the last request of each unit that went out.
	last := map[string]int{}
	for i, rec := range r.f.Records {
		if rec.sent() {
			last[rec.unitKey()] = i
		}
	}
	var ci cycleImages
	sorted := false
	readRuns, changed := true, false
	for i := range r.f.Records {
		rec := &r.f.Records[i]
		if !rec.sent() || rec.FollowUp.closed() {
			continue
		}
		if !sorted {
			ci, sorted = imagesOfCycle(in), true
		}
		if readRuns && rec.Request == RebuildRequestAccepted && rec.RunID > 0 {
			readRuns = r.readRun(rec)
		}
		fu := &RebuildFollowUp{CheckedAt: seen}
		for _, w := range rec.Workloads {
			fu.Workloads = append(fu.Workloads, checkWorkload(w, ci))
		}
		rec.FollowUp = fu
		if c := rec.settle(now, last[rec.unitKey()] > i); c != "" {
			at := now
			fu.Closed, fu.ClosedAt = c, &at
			rec.addEvent(now, "closed", string(c), "")
		}
		changed = true
	}
	if changed {
		_ = r.save()
	}
}

// readRun reads the run of a request again and notes what it shows. It
// reports whether another run can be read in this cycle: not once the time or
// the GitHub requests ran out or GitHub limits the requests, which also keeps
// the cycle from making a request of its own. A read that fails for another
// reason leaves what was read before, and the next cycle reads again. What is
// noted of a run carries the time its answer came.
func (r *rebuildRun) readRun(rec *RebuildRecord) bool {
	if r.ctx.Err() != nil {
		return false
	}
	run, err := r.s.cfg.GitHub.WorkflowRun(r.ctx, rec.Repository, rec.RunID)
	now := r.now()
	var limited *github.RateLimitedError
	switch {
	case err == nil:
		next := runOf(run, now)
		if rec.Run == nil || rec.Run.State != next.State {
			rec.addEvent(now, "run", string(next.State), next.Conclusion)
		}
		rec.Run = next
	case errors.Is(err, github.ErrNotFound):
		// A run that was seen to end stays as it ended.
		if rec.Run.ended() == "" {
			rec.Run = &RebuildRun{State: RebuildRunUnknown, Conclusion: runNotFound, CheckedAt: now}
			rec.addEvent(now, "run", string(RebuildRunUnknown), runNotFound)
		}
	case errors.As(err, &limited):
		if r.stop == "" {
			r.stop = "GitHub is rate limiting the requests"
		}
		return false
	case errors.Is(err, github.ErrBudgetExhausted), r.ctx.Err() != nil:
		if r.stop == "" {
			r.stop = "the GitHub requests or the time of the rebuild stage ran out"
		}
		return false
	}
	return true
}
