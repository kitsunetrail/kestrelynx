package remediation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// maxRebuildsPerCycle is how many requests a cycle sends.
const maxRebuildsPerCycle = 5

// RebuildGitHub is the part of the GitHub write client the rebuild stage
// uses. DispatchWorkflow is its only write.
type RebuildGitHub interface {
	Ref(ctx context.Context, repo, branch string) (sha string, found bool, err error)
	WorkflowFile(ctx context.Context, repo, sha, workflow string) (content []byte, found bool, err error)
	DispatchWorkflow(ctx context.Context, repo, workflow, ref string, inputs map[string]string) (github.WorkflowDispatch, error)
	WorkflowRun(ctx context.Context, repo string, id int64) (github.WorkflowRun, error)
}

var _ RebuildGitHub = (*github.Writer)(nil)

// RebuildStageConfig holds what a RebuildStage needs.
type RebuildStageConfig struct {
	GitHub RebuildGitHub
	Store  RebuildStorage
	// Mappings are the mappings that name a workflow.
	Mappings []RebuildMapping
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// RebuildStage requests rebuilds from the workflows the mappings name. One
// stage serves one cycle.
type RebuildStage struct {
	cfg RebuildStageConfig
}

// NewRebuildStage validates cfg and returns a stage.
func NewRebuildStage(cfg RebuildStageConfig) (*RebuildStage, error) {
	if cfg.GitHub == nil || cfg.Store == nil {
		return nil, errors.New("remediation: the rebuild stage needs a GitHub client and a record store")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &RebuildStage{cfg: cfg}, nil
}

// RebuildStageInput is what one run of the stage works on.
type RebuildStageInput struct {
	// Plan is the cycle's saved plan.
	Plan Plan
	// Origins say where each running image was built (Planner.ImageOrigins).
	Origins map[string]ImageOrigin
	// Images are the cycle's scanned running images, the ones the plan was
	// made from. The earlier requests are followed up in them, and their
	// findings of OS packages are what the Dockerfiles' updates of every
	// package are expected to remove.
	Images []ImageInput
	// ObservedAt is when the cycle set about listing what runs. What the
	// follow-up finds of the running images is how they were seen from then
	// on, and never older. The zero value stands for the time of the stage.
	ObservedAt time.Time
}

// RebuildStageResult is what the stage did.
type RebuildStageResult struct {
	Units    []RebuildUnit
	Problems []RebuildProblem
}

// Attach copies the result into the plan.
func (r RebuildStageResult) Attach(p *Plan) {
	p.Rebuilds, p.RebuildProblems = r.Units, r.Problems
}

// Run follows up the earlier requests and then requests a rebuild of every
// unit of the plan that no earlier request stands for, within the deadline of
// ctx. A request is recorded before it is sent and sent once. A request no
// answer came to is not made again: whether it started the workflow is not
// found out here, and it stands for what it was made for as one that did.
func (s *RebuildStage) Run(ctx context.Context, in RebuildStageInput) RebuildStageResult {
	cands := rebuildCandidates(in.Plan, in.Origins, in.Images, s.cfg.Mappings)
	blocked := func(detail string) RebuildStageResult {
		res := RebuildStageResult{Problems: []RebuildProblem{{Reason: ReasonRebuildRecordsUnreadable, Detail: detail}}}
		for _, c := range cands {
			u := c.unit()
			u.Status, u.Reason, u.Detail = RebuildBlocked, ReasonRebuildRecordsUnreadable, detail
			res.Units = append(res.Units, u)
		}
		return res
	}
	unlock, err := s.cfg.Store.Lock()
	if err != nil {
		return blocked("the rebuild records could not be locked: " + err.Error())
	}
	defer unlock()
	f, _, err := s.cfg.Store.Load()
	if err != nil {
		// A file that is there and cannot be read is not an empty record: a
		// request it holds would be made a second time.
		return blocked("the rebuild records could not be read: " + err.Error())
	}
	r := &rebuildRun{s: s, ctx: ctx, f: f, savedCursor: f.Cursor}
	r.recover()
	r.follow(in)
	units := r.decide(cands)
	units = append(units, r.news(units)...)
	return RebuildStageResult{Units: units, Problems: r.problems}
}

// rebuildRun is the state of one run of the stage.
type rebuildRun struct {
	s   *RebuildStage
	ctx context.Context
	f   RebuildStoreFile
	// stop, when set, says why no further request is made in this run.
	stop string
	// heads are the heads of the branches read in this run, by repository
	// and branch.
	heads map[string]string
	// savedCursor is the cursor of the records as they were last saved or
	// read.
	savedCursor string
	// keep is the record that trimming must not drop: the request about to be
	// sent.
	keep     string
	problems []RebuildProblem
}

func (r *rebuildRun) now() time.Time { return r.s.cfg.Now() }

// save writes the records. A failure is reported once.
func (r *rebuildRun) save() error {
	r.f.trim(r.keep)
	err := r.s.cfg.Store.Save(r.f)
	if err == nil {
		r.savedCursor = r.f.Cursor
	}
	if err != nil {
		for _, p := range r.problems {
			if p.Reason == ReasonRebuildRecordsUnsaved {
				return err
			}
		}
		r.problems = append(r.problems, RebuildProblem{Reason: ReasonRebuildRecordsUnsaved, Detail: "the rebuild records could not be saved: " + err.Error()})
	}
	return err
}

// recover settles the requests of which only the intent is left: the answer
// was not recorded, because the process stopped or the records could not be
// saved, so the request may have gone out. When a notification carried the
// answer, the answer is taken from what was noted of that notification: a
// refusal the user was told of is a refusal, and is tried again.
func (r *rebuildRun) recover() {
	now := r.now()
	changed := false
	for i := range r.f.Records {
		rec := &r.f.Records[i]
		if rec.Request != RebuildRequestIntent {
			continue
		}
		state, reason := reportedRequest(rec.Reported)
		switch state {
		case RebuildRequestAccepted:
			rec.Request = RebuildRequestAccepted
			rec.Detail = "the answer was not recorded; the notification of the request said GitHub accepted it"
		case RebuildRequestRefused:
			rec.Request, rec.Covered = RebuildRequestRefused, false
			rec.Reason = reason
			rec.Detail = "the answer was not recorded; the notification of the request said GitHub refused it"
		default:
			rec.Request = RebuildRequestUnknown
			rec.Reason = ReasonRebuildOutcomeUnknown
			rec.Detail = "the answer to the request was not recorded"
		}
		rec.addEvent(now, "result", string(rec.Request), rec.Detail)
		changed = true
	}
	if changed {
		_ = r.save()
	}
}

// covering returns the earlier requests of the candidate's unit and commit
// that stand for one of its pairs, oldest first, and whether together the
// requests of that unit and commit stand for all of its pairs.
func (r *rebuildRun) covering(c rebuildCandidate) ([]*RebuildRecord, bool) {
	covered := map[RebuildPair]bool{}
	var standing []*RebuildRecord
	for i := range r.f.Records {
		rec := &r.f.Records[i]
		if !rec.Covered || rec.PlanCommit != c.commit || !rec.sameUnit(c.repo, c.workflow, c.branch) {
			continue
		}
		shares := false
		for _, p := range rec.Pairs {
			covered[p] = true
			for _, q := range c.pairs {
				shares = shares || p == q
			}
		}
		if shares {
			standing = append(standing, rec)
		}
	}
	for _, p := range c.pairs {
		if !covered[p] {
			return standing, false
		}
	}
	return standing, len(standing) > 0
}

// reportOf picks, among the requests that stand for a unit's pairs, the one
// the unit reports. A unit is said to be started only when every one of them
// is: the newest request no answer came to comes before the newest one.
func reportOf(standing []*RebuildRecord) *RebuildRecord {
	var pick *RebuildRecord
	for _, rec := range standing {
		if pick != nil && pick.Request != RebuildRequestAccepted && rec.Request == RebuildRequestAccepted {
			continue
		}
		pick = rec
	}
	return pick
}

// decide settles every candidate: left alone when earlier requests stand for
// it, requested otherwise, until the cycle's number of requests went out.
//
// The units are taken in the order of their keys, going on after the last
// unit that had its turn, in this cycle or an earlier one, and coming round.
// A unit has had its turn once the cycle set about it, whatever became of it,
// so the next cycle starts with the unit after the last one this cycle set
// about: neither units GitHub refuses every cycle, nor units that are passed
// over every cycle, nor a unit the cycle stops at keeps another waiting for
// good. A unit no request went out for does not count as one of the cycle's
// requests.
func (r *rebuildRun) decide(cands []rebuildCandidate) []RebuildUnit {
	units := make([]RebuildUnit, 0, len(cands))
	var pending []int
	for i, c := range cands {
		u := c.unit()
		if c.commit == "" {
			u.Status, u.Reason = RebuildSkipped, ReasonRebuildCommitsDiffer
			u.Detail = "the Dockerfile items this workflow builds were read from different commits of the branch"
		} else if standing, ok := r.covering(c); ok {
			rec := reportOf(standing)
			u.fill(*rec)
			u.describe(*rec)
		} else if c.notReady != "" {
			u.Status, u.Reason = RebuildSkipped, c.notReady
			u.Detail = "the workflow " + c.workflow + " is not prepared to be started for a rebuild"
		} else {
			pending = append(pending, i)
		}
		units = append(units, u)
	}
	// cands are in the order of their keys.
	for n, i := range pending {
		if cands[i].key > r.f.Cursor {
			pending = append(append([]int(nil), pending[n:]...), pending[:n]...)
			break
		}
	}
	sent := 0
	for _, i := range pending {
		u := &units[i]
		if r.stop == "" && sent < maxRebuildsPerCycle && r.ctx.Err() != nil {
			r.stop = "the time of the rebuild stage ran out"
		}
		switch {
		case r.stop != "":
			u.Status, u.Reason, u.Detail = RebuildDeferred, ReasonRebuildNotSent, r.stop
		case sent >= maxRebuildsPerCycle:
			u.Status, u.Reason = RebuildDeferred, ReasonRebuildCycleLimit
			u.Detail = fmt.Sprintf("a cycle requests at most %d rebuilds", maxRebuildsPerCycle)
		default:
			r.f.Cursor = cands[i].key
			if r.trigger(u, cands[i]) {
				sent++
			}
		}
	}
	if r.f.Cursor != r.savedCursor {
		_ = r.save()
	}
	return units
}

// noCache reports whether the request of the candidate is to ask the workflow
// to build without its cache: the candidate has a pair of an OS package the
// Dockerfile's update is expected to bring to its fixed version, and the
// workflow file at the plan's commit declares the input for it. A workflow
// the user named that does not declare it is started without inputs: one that
// keeps no cache builds every step anew as it is. A workflow that was found
// from what runs is started only while the file at the plan's commit declares
// the input, whatever the request carries: the declaration is what its owner
// gives it to be started by. ok is false when the unit is not to be started:
// the file could not be read, so that it is not known which request to make
// and the unit is left to the next cycle, or a found workflow does not declare
// the input.
func (r *rebuildRun) noCache(u *RebuildUnit, c rebuildCandidate) (noCache, ok bool) {
	if !c.upgrades && c.named {
		return false, true
	}
	content, found, err := r.s.cfg.GitHub.WorkflowFile(r.ctx, c.repo, c.commit, c.workflow)
	if err != nil {
		u.Status, u.Reason = RebuildSkipped, ReasonRebuildWorkflowUnread
		u.Detail = "the workflow file " + c.workflow + " could not be read: " + clipDetail(err.Error())
		var limited *github.RateLimitedError
		switch {
		case errors.As(err, &limited):
			r.stop = "GitHub is rate limiting the requests"
		case errors.Is(err, github.ErrBudgetExhausted), errors.Is(err, github.ErrByteBudgetExhausted), r.ctx.Err() != nil:
			r.stop = "the GitHub requests, the file reads or the time of the rebuild stage ran out"
		}
		return false, false
	}
	declared := found && workflowTakesNoCache(content)
	if !c.named && !declared {
		u.Status, u.Reason = RebuildSkipped, ReasonRebuildNoCacheInput
		u.Detail = "the workflow " + c.workflow + " does not declare the input at the commit that would be started"
		return false, false
	}
	return declared && c.upgrades, true
}

// trigger requests the rebuild of one unit: it reads the head of the branch
// again, looks up whether the workflow is to build without its cache, records
// the intent, sends the request once and records the answer. It reports
// whether the request went out.
func (r *rebuildRun) trigger(u *RebuildUnit, c rebuildCandidate) bool {
	// The head is read again, not taken from the plan: the request starts the
	// workflow on whatever the branch points at now. A head this run already
	// read that is not the plan's commit is not read again for another unit
	// of the same branch.
	branchKey := strings.ToLower(c.repo) + "@" + c.branch
	if other, ok := r.heads[branchKey]; ok && !strings.EqualFold(other, c.commit) {
		u.Status, u.Reason = RebuildSkipped, ReasonRebuildHeadMoved
		u.Detail = "the branch " + c.branch + " moved on from the commit the plan was made from"
		return false
	}
	head, found, err := r.s.cfg.GitHub.Ref(r.ctx, c.repo, c.branch)
	if err == nil && found {
		if r.heads == nil {
			r.heads = map[string]string{}
		}
		r.heads[branchKey] = head
	}
	switch {
	case err != nil:
		u.Status, u.Reason = RebuildSkipped, ReasonRebuildHeadUnconfirmed
		u.Detail = "the head of " + c.branch + " could not be read: " + err.Error()
		if errors.Is(err, github.ErrBudgetExhausted) || r.ctx.Err() != nil {
			r.stop = "the GitHub requests or the time of the rebuild stage ran out"
		}
		return false
	case !found:
		u.Status, u.Reason = RebuildSkipped, ReasonRebuildHeadUnconfirmed
		u.Detail = "the branch " + c.branch + " was not found"
		return false
	case !strings.EqualFold(head, c.commit):
		u.Status, u.Reason = RebuildSkipped, ReasonRebuildHeadMoved
		u.Detail = "the branch " + c.branch + " moved on from the commit the plan was made from"
		return false
	}
	noCache, ok := r.noCache(u, c)
	if !ok {
		return false
	}
	// The name and the value of the input are fixed: nothing that was read
	// from outside goes into a request but whether it carries this input.
	var inputs map[string]string
	if noCache {
		inputs = map[string]string{RebuildNoCacheInput: "true"}
	}

	// before is what the records were; a request that did not go out leaves
	// them as they were, the requests it would have pushed out included.
	before := append([]RebuildRecord(nil), r.f.Records...)
	at := r.now()
	rec := RebuildRecord{
		ID: r.f.newID(), Repository: c.repo, Workflow: c.workflow, BaseBranch: c.branch,
		PlanCommit: c.commit, Pairs: append([]RebuildPair(nil), c.pairs...),
		// The pairs count as requested from here on: if nothing more is
		// recorded, the request may have gone out.
		Covered: true, NoCache: noCache, RequestedAt: at, Request: RebuildRequestIntent,
		Workloads: c.workloads,
	}
	rec.addEvent(at, "intent", "", "")
	r.f.Records = append(r.f.Records, rec)
	r.keep = rec.ID
	defer func() { r.keep = "" }()
	err = r.save()
	i := r.f.index(rec.ID)
	if err != nil || i < 0 || !r.f.Records[i].Covered {
		// Nothing is sent that is not on disk as a request standing for its
		// pairs.
		r.f.Records = before
		r.stop = "the rebuild records could not be saved"
		u.Status, u.Reason, u.Detail = RebuildDeferred, ReasonRebuildNotSent, "the request could not be recorded, so it was not sent"
		return false
	}

	d, err := r.s.cfg.GitHub.DispatchWorkflow(r.ctx, c.repo, c.workflow, c.branch, inputs)
	p := &r.f.Records[i]
	done := r.now()
	var limited *github.RateLimitedError
	var status *github.StatusError
	switch {
	case err == nil:
		p.Request = RebuildRequestAccepted
		p.RunID, p.RunURL = d.RunID, d.URL
	case errors.Is(err, github.ErrOutcomeUnknown):
		p.Request = RebuildRequestUnknown
		p.Reason, p.Detail = ReasonRebuildOutcomeUnknown, clipDetail(err.Error())
	case errors.As(err, &limited):
		p.Request, p.Covered = RebuildRequestRefused, false
		p.Reason, p.Detail = ReasonRebuildRateLimited, clipDetail(err.Error())
		r.stop = "GitHub is rate limiting the requests"
	case errors.As(err, &status):
		p.Request, p.Covered = RebuildRequestRefused, false
		p.Reason, p.Detail = refusalReason(status), clipDetail(status.Message)
	case errors.Is(err, github.ErrBadResponse):
		// An answer that is neither a success nor an error GitHub reports as
		// one (a redirect): nothing was started.
		p.Request, p.Covered = RebuildRequestRefused, false
		p.Reason, p.Detail = ReasonRebuildRejected, clipDetail(err.Error())
	default:
		// The request did not go out.
		r.f.Records = before
		r.keep = ""
		if errors.Is(err, github.ErrBudgetExhausted) || r.ctx.Err() != nil {
			r.stop = "the GitHub requests or the time of the rebuild stage ran out"
		}
		if r.save() != nil && r.stop == "" {
			r.stop = "the rebuild records could not be saved"
		}
		u.Status, u.Reason, u.Detail = RebuildDeferred, ReasonRebuildNotSent, clipDetail(err.Error())
		return false
	}
	p.addEvent(done, "result", string(p.Request), p.Detail)
	u.fill(*p)
	// A failed save leaves the intent on disk, which the next cycle settles
	// (see recover). Nothing more is sent while the records cannot be saved.
	if r.save() != nil && r.stop == "" {
		r.stop = "the rebuild records could not be saved"
	}
	return true
}

// refusalReason names why GitHub refused a request, from the status and, for
// a 422, from what its message says.
func refusalReason(e *github.StatusError) Reason {
	switch e.Status {
	case http.StatusUnauthorized:
		return ReasonRebuildTokenRejected
	case http.StatusForbidden:
		return ReasonRebuildForbidden
	case http.StatusNotFound:
		return ReasonRebuildWorkflowNotFound
	case http.StatusUnprocessableEntity:
		m := strings.ToLower(e.Message)
		switch {
		case strings.Contains(m, "does not have 'workflow_dispatch' trigger"):
			return ReasonRebuildNoDispatchTrigger
		case strings.Contains(m, "unexpected inputs"):
			return ReasonRebuildUnexpectedInput
		case strings.Contains(m, "required input"):
			return ReasonRebuildRequiredInput
		case strings.Contains(m, "no ref found"):
			return ReasonRebuildRefNotFound
		}
	}
	return ReasonRebuildRejected
}

// news are the earlier requests whose state changed since it was last
// delivered and which no unit of this cycle reports, because the plan no
// longer has their items. They are reported from their records alone. Only
// the newest request of a unit is: an older one is history.
func (r *rebuildRun) news(units []RebuildUnit) []RebuildUnit {
	shown := map[string]bool{}
	for _, u := range units {
		shown[u.Key] = true
	}
	// The records are in the order the requests were made.
	newest := map[string]int{}
	for i, rec := range r.f.Records {
		newest[rec.unitKey()] = i
	}
	var out []RebuildUnit
	for i, rec := range r.f.Records {
		if shown[rec.unitKey()] || newest[rec.unitKey()] != i || rec.Reported == rec.reportState() {
			continue
		}
		u := RebuildUnit{
			Key: rec.unitKey(), Repository: rec.Repository, Workflow: rec.Workflow, BaseBranch: rec.BaseBranch,
			Workloads: rec.Workloads, Pairs: append([]RebuildPair(nil), rec.Pairs...), RecordOnly: true,
		}
		u.fill(rec)
		out = append(out, u)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// RebuildReported are the states of the requests the units report, by record
// ID, to hand to MarkRebuildsDelivered once a notification carried them.
func RebuildReported(units []RebuildUnit) map[string]string {
	var out map[string]string
	for _, u := range units {
		if u.RecordID == "" {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[u.RecordID] = u.reported
	}
	return out
}
