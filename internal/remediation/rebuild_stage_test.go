package remediation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// rbGitHub is the GitHub of the rebuild stage's tests. Every dispatch gets the
// same answer, unless one is set for its workflow.
type rbGitHub struct {
	heads       map[string]string // by repo@branch; a missing branch is not found
	headErr     error
	dispatchRes github.WorkflowDispatch
	dispatchErr error
	errFor      map[string]error // by workflow file
	onDispatch  func()

	// runs and runErr script what WorkflowRun answers, by run ID; a run
	// without either is one that has not ended. onRun is called before each
	// read and may fail it.
	runs   map[int64]github.WorkflowRun
	runErr map[int64]error
	onRun  func(id int64) error

	// wfContent, wfFound and wfErr script what WorkflowFile answers; onWorkflowFile
	// is called before each read.
	wfContent      []byte
	wfFound        bool
	wfErr          error
	wfErrFor       map[string]error // by workflow file; before wfErr
	onWorkflowFile func()

	dispatched []string
	inputs     []map[string]string // the inputs of each dispatch, in order
	wfReads    []string            // repo@sha:workflow of each file read
	refs       int
	runReads   []int64 // the run IDs read, in order
}

func (g *rbGitHub) Ref(_ context.Context, repo, branch string) (string, bool, error) {
	g.refs++
	if g.headErr != nil {
		return "", false, g.headErr
	}
	sha, ok := g.heads[repo+"@"+branch]
	return sha, ok, nil
}

func (g *rbGitHub) WorkflowFile(_ context.Context, repo, sha, workflow string) ([]byte, bool, error) {
	g.wfReads = append(g.wfReads, repo+"@"+sha+":"+workflow)
	if g.onWorkflowFile != nil {
		g.onWorkflowFile()
	}
	if err, ok := g.wfErrFor[workflow]; ok {
		return nil, false, err
	}
	if g.wfErr != nil {
		return nil, false, g.wfErr
	}
	return g.wfContent, g.wfFound, nil
}

func (g *rbGitHub) DispatchWorkflow(_ context.Context, repo, workflow, ref string, inputs map[string]string) (github.WorkflowDispatch, error) {
	g.dispatched = append(g.dispatched, fmt.Sprintf("%s %s %s %d", repo, workflow, ref, len(inputs)))
	g.inputs = append(g.inputs, inputs)
	if g.onDispatch != nil {
		g.onDispatch()
	}
	if err, ok := g.errFor[workflow]; ok {
		return github.WorkflowDispatch{}, err
	}
	return g.dispatchRes, g.dispatchErr
}

func (g *rbGitHub) WorkflowRun(_ context.Context, _ string, id int64) (github.WorkflowRun, error) {
	g.runReads = append(g.runReads, id)
	if g.onRun != nil {
		if err := g.onRun(id); err != nil {
			return github.WorkflowRun{}, err
		}
	}
	if err, ok := g.runErr[id]; ok {
		return github.WorkflowRun{}, err
	}
	if run, ok := g.runs[id]; ok {
		return run, nil
	}
	return github.WorkflowRun{ID: id, Status: "in_progress"}, nil
}

// rbFixture runs the stage over records kept in a directory, at a clock the
// test moves.
type rbFixture struct {
	t     *testing.T
	gh    *rbGitHub
	store RebuildStorage
	dir   RebuildStore
	now   time.Time
	ms    []RebuildMapping
	// images are the cycle's running images the stage is given.
	images []ImageInput
	// observed is when the cycle listed what runs; zero leaves it to the stage.
	observed time.Time
}

func newRBFixture(t *testing.T) *rbFixture {
	t.Helper()
	dir := RebuildStore{Dir: t.TempDir()}
	return &rbFixture{
		t: t, dir: dir, store: dir,
		gh:  &rbGitHub{heads: map[string]string{"ex/app@main": rbCommit}},
		now: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
	}
}

func (f *rbFixture) runCtx(ctx context.Context, plan Plan, origins map[string]ImageOrigin, ms []RebuildMapping) RebuildStageResult {
	f.t.Helper()
	s, err := NewRebuildStage(RebuildStageConfig{GitHub: f.gh, Store: f.store, Mappings: ms, Now: func() time.Time { return f.now }})
	if err != nil {
		f.t.Fatal(err)
	}
	return s.Run(ctx, RebuildStageInput{Plan: plan, Origins: origins, Images: f.images, ObservedAt: f.observed})
}

// run runs the stage over the standard plan.
func (f *rbFixture) run() RebuildStageResult {
	f.t.Helper()
	plan, origins, ms := rbStandard()
	return f.runCtx(context.Background(), plan, origins, ms)
}

func (f *rbFixture) records() []RebuildRecord {
	f.t.Helper()
	file, _, err := f.dir.Load()
	if err != nil {
		f.t.Fatal(err)
	}
	return file.Records
}

// seed writes records as an earlier cycle left them.
func (f *rbFixture) seed(recs ...RebuildRecord) {
	f.t.Helper()
	file := RebuildStoreFile{}
	for _, r := range recs {
		if r.ID == "" {
			r.ID = file.newID()
		}
		if r.Repository == "" {
			r.Repository, r.Workflow, r.BaseBranch = "ex/app", "build.yml", "main"
		}
		if r.PlanCommit == "" {
			r.PlanCommit = rbCommit
		}
		file.Records = append(file.Records, r)
	}
	if err := f.dir.Save(file); err != nil {
		f.t.Fatal(err)
	}
}

func rbPair(item string, base byte) RebuildPair {
	return RebuildPair{Item: item, BaseDigest: rbBaseDigest(base)}
}

// only returns the single unit of a result.
func only(t *testing.T, res RebuildStageResult) RebuildUnit {
	t.Helper()
	if len(res.Units) != 1 {
		t.Fatalf("%d units: %+v", len(res.Units), res.Units)
	}
	return res.Units[0]
}

func TestRebuildStage_RequestsOnceAndRemembers(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = github.WorkflowDispatch{RunID: 42, URL: "https://github.com/ex/app/actions/runs/42"}
	var atDispatch []RebuildRecord
	f.gh.onDispatch = func() { atDispatch = f.records() }

	res := f.run()
	u := only(t, res)
	if u.Status != RebuildTriggered || u.Reason != "" || u.RunID != 42 || u.RunURL == "" || u.RecordID != "rb-1" || !u.Covered || u.RecordOnly {
		t.Fatalf("unit %+v", u)
	}
	if u.RequestedAt == nil || !u.RequestedAt.Equal(f.now) || u.PlanCommit != rbCommit {
		t.Errorf("unit %+v", u)
	}
	if !reflect.DeepEqual(f.gh.dispatched, []string{"ex/app build.yml main 0"}) || len(res.Problems) != 0 {
		t.Fatalf("dispatched %v, problems %v", f.gh.dispatched, res.Problems)
	}
	// The request was on disk, standing for its pairs, before it was sent.
	if len(atDispatch) != 1 || atDispatch[0].Request != RebuildRequestIntent || !atDispatch[0].Covered {
		t.Fatalf("records when the request went out: %+v", atDispatch)
	}
	recs := f.records()
	if len(recs) != 1 {
		t.Fatalf("records %+v", recs)
	}
	r := recs[0]
	if r.Request != RebuildRequestAccepted || !r.Covered || r.PlanCommit != rbCommit ||
		r.RunID != 42 || len(r.Events) != 2 || r.Events[0].Kind != "intent" || r.Events[1].Outcome != "accepted" {
		t.Errorf("record %+v", r)
	}
	if !reflect.DeepEqual(r.Pairs, []RebuildPair{rbPair("df1", '1')}) || len(r.Workloads) != 1 || r.Workloads[0].Workload != "compose/p/app" {
		t.Errorf("record %+v", r)
	}

	// The same plan in a later cycle is not requested again.
	f.now = f.now.Add(24 * time.Hour)
	u = only(t, f.run())
	if u.Status != RebuildTriggered || u.RecordID != "rb-1" || u.RunID != 42 || len(f.gh.dispatched) != 1 {
		t.Fatalf("second cycle: unit %+v, dispatched %v", u, f.gh.dispatched)
	}

	// The tag of the base moved again: another pair, another request.
	plan, origins, ms := rbStandard()
	plan.DockerfileItems[0].Entities[0].CurrentBase.ManifestDigest = rbBaseDigest('2')
	u = only(t, f.runCtx(context.Background(), plan, origins, ms))
	if u.Status != RebuildTriggered || u.RecordID != "rb-2" || len(f.gh.dispatched) != 2 {
		t.Fatalf("new base: unit %+v, dispatched %v", u, f.gh.dispatched)
	}

	// Another commit of the branch: the earlier requests do not stand for it.
	plan, origins, ms = rbStandard()
	plan.DockerfileItems[0].Source.CommitSHA = rbOtherCommit
	f.gh.heads["ex/app@main"] = rbOtherCommit
	u = only(t, f.runCtx(context.Background(), plan, origins, ms))
	if u.Status != RebuildTriggered || u.RecordID != "rb-3" || len(f.gh.dispatched) != 3 {
		t.Fatalf("new commit: unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}

func TestRebuildStage_NoCandidateDoesNothing(t *testing.T) {
	f := newRBFixture(t)
	res := f.runCtx(context.Background(), Plan{}, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml")})
	if len(res.Units) != 0 || len(res.Problems) != 0 || len(f.gh.dispatched) != 0 {
		t.Errorf("%+v, dispatched %v", res, f.gh.dispatched)
	}
}

// Two earlier requests stand for a unit together, each made for another
// workload. The unit reports the newer one, and says of the plan only what
// that request was made for: the run of the request for the worker says
// nothing of the finding the request for the app was made for.
func TestRebuildStage_UnitReportingOneOfSeveralRequestsHoldsWhatThatOneWasFor(t *testing.T) {
	f := newRBFixture(t)
	at := f.now.Add(-48 * time.Hour)
	finding := func(vuln, name string) RebuildFinding {
		return RebuildFinding{VulnID: vuln, Name: name, Version: "1", Class: inventory.ClassOS, Type: "debian"}
	}
	app := RebuildWorkload{Workload: "compose/p/app", Entities: []string{rbEntityKey('a')}, Findings: []RebuildFinding{finding("CVE-A", "libc")}}
	worker := RebuildWorkload{Workload: "compose/p/worker", Entities: []string{rbEntityKey('b')}, Findings: []RebuildFinding{finding("CVE-B", "zlib")}}
	f.seed(
		RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '1')}, Covered: true, RequestedAt: at, Request: RebuildRequestAccepted, RunID: 41,
			RunURL: "https://github.com/ex/app/actions/runs/41", Workloads: []RebuildWorkload{app}},
		RebuildRecord{Pairs: []RebuildPair{rbPair("df2", '1')}, Covered: true, RequestedAt: at.Add(24 * time.Hour), Request: RebuildRequestAccepted, RunID: 42,
			RunURL: "https://github.com/ex/app/actions/runs/42", Workloads: []RebuildWorkload{worker}},
	)
	f.gh.runs = map[int64]github.WorkflowRun{
		41: {ID: 41, Status: "completed", Conclusion: "failure"},
		42: {ID: 42, Status: "completed", Conclusion: "success"},
	}
	plan := Plan{DockerfileItems: []DockerfileItem{
		rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))),
		rbItem("df2", rbEntity("ghcr.io/ex/worker:1", 'b', "worker", '1', rbGone("CVE-B", "zlib"))),
	}}
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/worker:1", 'b'): ImageFromRegistry}
	ms := []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")}

	u := only(t, f.runCtx(context.Background(), plan, origins, ms))
	if len(f.gh.dispatched) != 0 {
		t.Fatalf("dispatched %v", f.gh.dispatched)
	}
	if u.Status != RebuildTriggered || u.RunID != 42 || u.Run == nil || u.Run.State != RebuildRunSuccess {
		t.Fatalf("unit %+v", u)
	}
	if !reflect.DeepEqual(u.Items, []string{"df2"}) || !reflect.DeepEqual(u.Pairs, []RebuildPair{rbPair("df2", '1')}) {
		t.Errorf("items %v, pairs %v: want those of the request the unit reports", u.Items, u.Pairs)
	}
	if len(u.Workloads) != 1 || u.Workloads[0].Workload != "compose/p/worker" || len(u.Workloads[0].Findings) != 1 || u.Workloads[0].Findings[0].VulnID != "CVE-B" {
		t.Errorf("workloads %+v: want the worker's alone", u.Workloads)
	}
}

func TestRebuildStage_EarlierRequestsCoverPairs(t *testing.T) {
	at := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	accepted := func(pairs ...RebuildPair) RebuildRecord {
		return RebuildRecord{Pairs: pairs, Covered: true, RequestedAt: at, Request: RebuildRequestAccepted, RunID: 7}
	}
	twoBases := func() (Plan, map[string]ImageOrigin, []RebuildMapping) {
		plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1",
			rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")),
			rbEntity("ghcr.io/ex/app:1", 'b', "app", '2', rbGone("CVE-A", "libc")),
		)}}
		origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/app:1", 'b'): ImageFromRegistry}
		return plan, origins, []RebuildMapping{rbMapping("compose/p/app", "build.yml")}
	}
	for name, tc := range map[string]struct {
		seed []RebuildRecord
		want int // dispatches
	}{
		"two requests cover one pair each": {[]RebuildRecord{accepted(rbPair("df1", '1')), accepted(rbPair("df1", '2'))}, 0},
		"one request covers both":          {[]RebuildRecord{accepted(rbPair("df1", '2'), rbPair("df1", '1'), rbPair("df9", '1'))}, 0},
		"one pair is not covered":          {[]RebuildRecord{accepted(rbPair("df1", '1'))}, 1},
		"the pair of another item":         {[]RebuildRecord{accepted(rbPair("df2", '1'), rbPair("df2", '2'))}, 1},
		"a request for another commit": {[]RebuildRecord{func() RebuildRecord {
			r := accepted(rbPair("df1", '1'), rbPair("df1", '2'))
			r.PlanCommit = rbOtherCommit
			return r
		}()}, 1},
		"a request of another workflow": {[]RebuildRecord{func() RebuildRecord {
			r := accepted(rbPair("df1", '1'), rbPair("df1", '2'))
			r.Repository, r.Workflow, r.BaseBranch = "ex/app", "other.yml", "main"
			return r
		}()}, 1},
		"a request of another branch": {[]RebuildRecord{func() RebuildRecord {
			r := accepted(rbPair("df1", '1'), rbPair("df1", '2'))
			r.Repository, r.Workflow, r.BaseBranch = "ex/app", "build.yml", "develop"
			return r
		}()}, 1},
		"a refused request": {[]RebuildRecord{func() RebuildRecord {
			r := accepted(rbPair("df1", '1'), rbPair("df1", '2'))
			r.Request, r.Covered, r.Reason, r.RunID = RebuildRequestRefused, false, ReasonRebuildForbidden, 0
			return r
		}()}, 1},
		"the repository written in another case": {[]RebuildRecord{func() RebuildRecord {
			r := accepted(rbPair("df1", '1'), rbPair("df1", '2'))
			r.Repository, r.Workflow, r.BaseBranch = "Ex/App", "build.yml", "main"
			return r
		}()}, 0},
	} {
		f := newRBFixture(t)
		f.seed(tc.seed...)
		plan, origins, ms := twoBases()
		// A request of another unit is reported from its record next to the
		// unit of the plan.
		var u RebuildUnit
		for _, x := range f.runCtx(context.Background(), plan, origins, ms).Units {
			if !x.RecordOnly {
				u = x
			}
		}
		if len(f.gh.dispatched) != tc.want {
			t.Errorf("%s: %d requests, want %d (unit %+v)", name, len(f.gh.dispatched), tc.want, u)
		}
		if tc.want == 0 && (u.Status != RebuildTriggered || u.RunID != 7 || u.RecordID == "") {
			t.Errorf("%s: unit %+v", name, u)
		}
	}
}

// GitHub accepted the request without naming the run: the workflow was
// started, and nothing more is found out or sent.
func TestRebuildStage_AcceptedWithoutRunDetails(t *testing.T) {
	f := newRBFixture(t)
	for i := 0; i < 3; i++ {
		u := only(t, f.run())
		if u.Status != RebuildTriggered || u.Reason != "" || u.RunID != 0 || u.RunURL != "" || !u.Covered || len(f.gh.dispatched) != 1 {
			t.Fatalf("cycle %d: unit %+v, dispatched %v", i+1, u, f.gh.dispatched)
		}
		f.now = f.now.Add(24 * time.Hour)
	}
	if r := f.records(); len(r) != 1 || r[0].Request != RebuildRequestAccepted || r[0].RunID != 0 {
		t.Errorf("records %+v", r)
	}
}

func unknownOutcome() error {
	return fmt.Errorf("%w: POST dispatches: connection reset", github.ErrOutcomeUnknown)
}

// A request no answer came to is not sent again, however long ago it was
// made: whether it started the workflow is not found out here. It stands for
// what it was made for, and for nothing else.
func TestRebuildStage_UnknownOutcome(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchErr = unknownOutcome()
	for i, wait := range []time.Duration{0, time.Minute, 10 * time.Minute, 24 * time.Hour, 30 * 24 * time.Hour} {
		f.now = f.now.Add(wait)
		u := only(t, f.run())
		if u.Status != RebuildUnknown || u.Reason != ReasonRebuildOutcomeUnknown || !u.Covered || u.RecordID != "rb-1" || u.RunID != 0 || len(f.gh.dispatched) != 1 {
			t.Fatalf("cycle %d: unit %+v, dispatched %v", i+1, u, f.gh.dispatched)
		}
	}
	if r := f.records(); len(r) != 1 || r[0].Request != RebuildRequestUnknown || !r[0].Covered || r[0].Detail == "" {
		t.Errorf("records %+v", r)
	}

	// The tag of the base moved again: another pair, another request.
	f.gh.dispatchErr = nil
	plan, origins, ms := rbStandard()
	plan.DockerfileItems[0].Entities[0].CurrentBase.ManifestDigest = rbBaseDigest('2')
	if u := only(t, f.runCtx(context.Background(), plan, origins, ms)); u.Status != RebuildTriggered || u.RecordID != "rb-2" || len(f.gh.dispatched) != 2 {
		t.Errorf("new base: unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}

// A unit is said to be started only when every request that stands for its
// pairs is known to have started the workflow.
func TestRebuildStage_UnitReportsTheLeastCertainRequest(t *testing.T) {
	start := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	started := RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '1')}, Covered: true, RequestedAt: start.Add(-time.Hour),
		Request: RebuildRequestAccepted, RunID: 42}
	unanswered := RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '1'), rbPair("df0", '1')}, Covered: true, RequestedAt: start,
		Request: RebuildRequestUnknown, Reason: ReasonRebuildOutcomeUnknown}
	left := unanswered
	left.Request, left.Reason = RebuildRequestIntent, ""
	for name, recs := range map[string][]RebuildRecord{
		"the unanswered one is newer": {started, unanswered}, "the unanswered one is older": {unanswered, started},
		"one of which the intent is left": {left, started},
	} {
		f := newRBFixture(t)
		f.seed(recs...)
		f.now = start.Add(time.Minute)
		u := only(t, f.run())
		if u.Status != RebuildUnknown || u.Reason != ReasonRebuildOutcomeUnknown || u.RunID != 0 || !u.Covered || len(f.gh.dispatched) != 0 {
			t.Errorf("%s: unit %+v, dispatched %v", name, u, f.gh.dispatched)
		}
	}
	// With the started request alone the unit is started.
	f := newRBFixture(t)
	f.seed(started)
	if u := only(t, f.run()); u.Status != RebuildTriggered || u.RunID != 42 {
		t.Errorf("unit %+v", u)
	}
}

// A refused request started nothing: it is tried again in the next cycle.
func TestRebuildStage_Refusals(t *testing.T) {
	status := func(code int, msg string) error { return &github.StatusError{Status: code, Message: msg} }
	for name, tc := range map[string]struct {
		err    error
		reason Reason
	}{
		"token not accepted":  {status(401, "Bad credentials"), ReasonRebuildTokenRejected},
		"not allowed":         {status(403, "Resource not accessible by personal access token"), ReasonRebuildForbidden},
		"no such workflow":    {status(404, "Not Found"), ReasonRebuildWorkflowNotFound},
		"no dispatch trigger": {status(422, "Workflow does not have 'workflow_dispatch' trigger"), ReasonRebuildNoDispatchTrigger},
		"unexpected input":    {status(422, "Unexpected inputs provided: [\"x\"]"), ReasonRebuildUnexpectedInput},
		"required input":      {status(422, "Required input 'target' not provided"), ReasonRebuildRequiredInput},
		"no such branch":      {status(422, "No ref found for: main"), ReasonRebuildRefNotFound},
		"another 422":         {status(422, "Validation Failed"), ReasonRebuildRejected},
		"another refusal":     {status(409, "Conflict"), ReasonRebuildRejected},
		"wrapped":             {fmt.Errorf("masked: %w", status(403, "")), ReasonRebuildForbidden},
		"a redirect":          {fmt.Errorf("%w: write answered with a redirect (HTTP 301)", github.ErrBadResponse), ReasonRebuildRejected},
		"rate limited":        {&github.RateLimitedError{RetryAfter: time.Minute}, ReasonRebuildRateLimited},
	} {
		f := newRBFixture(t)
		f.gh.dispatchErr = tc.err
		u := only(t, f.run())
		if u.Status != RebuildRefused || u.Reason != tc.reason || u.Covered || u.RecordID != "rb-1" || u.Request != RebuildRequestRefused {
			t.Errorf("%s: unit %+v", name, u)
		}
		r := f.records()[0]
		if r.Request != RebuildRequestRefused || r.Covered || r.Reason != tc.reason {
			t.Errorf("%s: record %+v", name, r)
		}
		f.now = f.now.Add(time.Hour)
		f.gh.dispatchErr = nil
		u = only(t, f.run())
		if u.Status != RebuildTriggered || len(f.gh.dispatched) != 2 {
			t.Errorf("%s: next cycle: unit %+v, %d requests", name, u, len(f.gh.dispatched))
		}
	}
}

// A 5xx answer wraps the status in the unknown outcome; it is not a refusal.
func TestRebuildStage_ServerErrorIsNotARefusal(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchErr = fmt.Errorf("%w: %w", github.ErrOutcomeUnknown, &github.StatusError{Status: 502})
	u := only(t, f.run())
	if u.Status != RebuildUnknown || !u.Covered {
		t.Errorf("unit %+v", u)
	}
}

// rbSeven is one image with seven workflows named for its workload.
func rbSeven() (Plan, map[string]ImageOrigin, []RebuildMapping) {
	plan, origins, _ := rbStandard()
	var ms []RebuildMapping
	for i := 7; i >= 1; i-- {
		ms = append(ms, rbMapping("compose/p/app", fmt.Sprintf("wf-%d.yml", i)))
	}
	return plan, origins, ms
}

func TestRebuildStage_FiveRequestsACycle(t *testing.T) {
	f := newRBFixture(t)
	plan, origins, ms := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, ms)
	if len(res.Units) != 7 || len(f.gh.dispatched) != 5 {
		t.Fatalf("%d units, %d requests", len(res.Units), len(f.gh.dispatched))
	}
	for i, u := range res.Units {
		wantKey := fmt.Sprintf("ex/app:wf-%d.yml@main", i+1)
		switch {
		case u.Key != wantKey:
			t.Errorf("unit %d is %s, want %s", i, u.Key, wantKey)
		case i < 5 && u.Status != RebuildTriggered:
			t.Errorf("unit %d: %+v", i, u)
		case i >= 5 && (u.Status != RebuildDeferred || u.Reason != ReasonRebuildCycleLimit || u.RecordID != ""):
			t.Errorf("unit %d: %+v", i, u)
		}
	}
	if f.gh.dispatched[0] != "ex/app wf-1.yml main 0" || f.gh.dispatched[4] != "ex/app wf-5.yml main 0" {
		t.Errorf("order %v", f.gh.dispatched)
	}
	// The next cycle requests the two left.
	res = f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 7 || res.Units[5].Status != RebuildTriggered || res.Units[6].Status != RebuildTriggered {
		t.Errorf("next cycle: %d requests, units %+v", len(f.gh.dispatched), res.Units[5:])
	}
}

// Units GitHub refuses every cycle do not keep the others waiting: every
// cycle goes on after the last unit that had its turn.
func TestRebuildStage_RefusedUnitsDoNotKeepOthersWaiting(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchErr = &github.StatusError{Status: 403, Message: "Resource not accessible by personal access token"}
	plan, origins, ms := rbSeven()
	var last RebuildStageResult
	for i := 0; i < 3; i++ {
		f.now = f.now.Add(24 * time.Hour)
		last = f.runCtx(context.Background(), plan, origins, ms)
	}
	var got []string
	for _, d := range f.gh.dispatched {
		got = append(got, strings.TrimSuffix(strings.Fields(d)[1], ".yml"))
	}
	want := strings.Fields("wf-1 wf-2 wf-3 wf-4 wf-5  wf-6 wf-7 wf-1 wf-2 wf-3  wf-4 wf-5 wf-6 wf-7 wf-1")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("requested %v\nwant      %v", got, want)
	}
	// The two left for the next cycle say so, in the order of the plan.
	for i, u := range last.Units {
		if wantDeferred := i == 1 || i == 2; (u.Status == RebuildDeferred && u.Reason == ReasonRebuildCycleLimit) != wantDeferred {
			t.Errorf("unit %d: %+v", i, u)
		}
	}
}

// A cycle that runs out of time goes on, the next time, after the unit it
// stopped at, so neither that unit nor the ones before it keep the others
// waiting.
func TestRebuildStage_NextCycleGoesOnWhereTheLastOneStopped(t *testing.T) {
	f := newRBFixture(t)
	notSent := fmt.Errorf("%w: ref", github.ErrInvalidInput)
	f.gh.errFor = map[string]error{"wf-1.yml": notSent, "wf-2.yml": notSent, "wf-3.yml": notSent}
	plan, origins, ms := rbSeven()
	ctx, cancel := context.WithCancel(context.Background())
	f.gh.onDispatch = func() {
		if len(f.gh.dispatched) == 3 {
			cancel()
		}
	}
	res := f.runCtx(ctx, plan, origins, ms)
	if len(f.gh.dispatched) != 3 || len(f.records()) != 0 {
		t.Fatalf("first cycle: dispatched %v, records %+v", f.gh.dispatched, f.records())
	}
	for _, u := range res.Units {
		if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent {
			t.Errorf("first cycle: unit %+v", u)
		}
	}
	// The unit the cycle stopped at had its turn too.
	if file, _, err := f.dir.Load(); err != nil || file.Cursor != "ex/app:wf-3.yml@main" {
		t.Fatalf("the cycle got to %q, err %v", file.Cursor, err)
	}

	f.gh.onDispatch, f.gh.dispatched = nil, nil
	res = f.runCtx(context.Background(), plan, origins, ms)
	var got []string
	for _, d := range f.gh.dispatched {
		got = append(got, strings.TrimSuffix(strings.Fields(d)[1], ".yml"))
	}
	if want := strings.Fields("wf-4 wf-5 wf-6 wf-7 wf-1 wf-2 wf-3"); !reflect.DeepEqual(got, want) {
		t.Fatalf("second cycle requested %v, want %v", got, want)
	}
	for i, u := range res.Units {
		if (u.Status == RebuildTriggered) != (i >= 3) {
			t.Errorf("second cycle: unit %d: %+v", i, u)
		}
	}
}

// A unit no request went out for does not use up the cycle's requests, so
// units that are passed over every cycle do not keep the others waiting
// either.
func TestRebuildStage_UnitsWithoutARequestDoNotCount(t *testing.T) {
	f := newRBFixture(t)
	notSent := fmt.Errorf("%w: ref", github.ErrInvalidInput)
	f.gh.errFor = map[string]error{}
	for i := 1; i <= 5; i++ {
		f.gh.errFor[fmt.Sprintf("wf-%d.yml", i)] = notSent
	}
	plan, origins, ms := rbSeven()
	for cycle := 1; cycle <= 2; cycle++ {
		f.gh.dispatched = nil
		res := f.runCtx(context.Background(), plan, origins, ms)
		for i, u := range res.Units {
			switch {
			case i < 5 && (u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent || u.RecordID != ""):
				t.Errorf("cycle %d, unit %d: %+v", cycle, i, u)
			case i >= 5 && u.Status != RebuildTriggered:
				t.Errorf("cycle %d, unit %d: %+v", cycle, i, u)
			}
		}
		if want := map[int]int{1: 7, 2: 5}[cycle]; len(f.gh.dispatched) != want {
			t.Errorf("cycle %d: %d requests, want %d", cycle, len(f.gh.dispatched), want)
		}
	}
	if r := f.records(); len(r) != 2 {
		t.Errorf("records %+v", r)
	}
}

// Twenty requests of the unit are on record with times after now, as when the
// clock was set back. The new request is on disk before it is sent all the
// same, and stays there.
func TestRebuildStage_NewRequestIsKeptWhenTheClockWasSetBack(t *testing.T) {
	f := newRBFixture(t)
	var recs []RebuildRecord
	for i := 0; i < maxRebuildRecordsPerUnit; i++ {
		recs = append(recs, RebuildRecord{Pairs: []RebuildPair{rbPair(fmt.Sprintf("old%d", i), '1')}, Covered: true,
			RequestedAt: f.now.Add(time.Duration(24+i) * time.Hour),
			Request:     RebuildRequestAccepted, RunID: int64(100 + i)})
	}
	f.seed(recs...)
	var atDispatch []RebuildRecord
	f.gh.onDispatch = func() { atDispatch = f.records() }
	u := only(t, f.run())
	if u.Status != RebuildTriggered || u.RecordID != "rb-21" || len(f.gh.dispatched) != 1 {
		t.Fatalf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
	if n := len(atDispatch); n != maxRebuildRecordsPerUnit || atDispatch[n-1].ID != "rb-21" || atDispatch[n-1].Request != RebuildRequestIntent || !atDispatch[n-1].Covered {
		t.Errorf("records when the request went out: %d, the last %+v", n, atDispatch[n-1])
	}
	after := f.records()
	if n := len(after); n != maxRebuildRecordsPerUnit || after[0].ID != "rb-2" || after[n-1].ID != "rb-21" || after[n-1].Request != RebuildRequestAccepted {
		t.Errorf("records afterwards: %d, from %s to %s", n, after[0].ID, after[n-1].ID)
	}
	// The next cycle does not request it again.
	if u := only(t, f.run()); u.Status != RebuildTriggered || len(f.gh.dispatched) != 1 {
		t.Errorf("next cycle: unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}

// A request that did not go out leaves the records as they were, the oldest
// one it would have pushed out included.
func TestRebuildStage_RequestThatDidNotGoOutPushesNothingOut(t *testing.T) {
	f := newRBFixture(t)
	var recs []RebuildRecord
	for i := 0; i < maxRebuildRecordsPerUnit; i++ {
		recs = append(recs, RebuildRecord{Pairs: []RebuildPair{rbPair(fmt.Sprintf("old%d", i), '1')}, Covered: true,
			RequestedAt: f.now.Add(-time.Duration(24+i) * time.Hour), Request: RebuildRequestAccepted})
	}
	f.seed(recs...)
	f.gh.dispatchErr = errors.New("github: POST https://api.github.com/...: dial tcp: connection refused")
	u := only(t, f.run())
	if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent || len(f.gh.dispatched) != 1 {
		t.Fatalf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
	if after := f.records(); len(after) != maxRebuildRecordsPerUnit || after[0].ID != "rb-1" || after[len(after)-1].ID != "rb-20" {
		t.Errorf("records: %d, from %s to %s", len(after), after[0].ID, after[len(after)-1].ID)
	}
}

// The rate limit ends the cycle's requests.
func TestRebuildStage_RateLimitStopsTheCycle(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchErr = &github.RateLimitedError{RetryAfter: time.Minute}
	plan, origins, ms := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 1 || res.Units[0].Status != RebuildRefused || res.Units[0].Reason != ReasonRebuildRateLimited {
		t.Fatalf("%d requests, unit %+v", len(f.gh.dispatched), res.Units[0])
	}
	for _, u := range res.Units[1:5] {
		if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent {
			t.Errorf("unit %+v", u)
		}
	}
}

// The head of the branch is read again just before the request, and the
// request is made only for the commit the plan was made from.
func TestRebuildStage_HeadOfTheBranch(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(g *rbGitHub)
		reason Reason
	}{
		"moved":           {func(g *rbGitHub) { g.heads["ex/app@main"] = rbOtherCommit }, ReasonRebuildHeadMoved},
		"not found":       {func(g *rbGitHub) { delete(g.heads, "ex/app@main") }, ReasonRebuildHeadUnconfirmed},
		"cannot be read":  {func(g *rbGitHub) { g.headErr = errors.New("github: api.github.com answered HTTP 502") }, ReasonRebuildHeadUnconfirmed},
		"out of requests": {func(g *rbGitHub) { g.headErr = github.ErrBudgetExhausted }, ReasonRebuildHeadUnconfirmed},
	} {
		f := newRBFixture(t)
		tc.setup(f.gh)
		u := only(t, f.run())
		if u.Status != RebuildSkipped || u.Reason != tc.reason || u.RecordID != "" || len(f.gh.dispatched) != 0 || len(f.records()) != 0 {
			t.Errorf("%s: unit %+v, dispatched %v, records %+v", name, u, f.gh.dispatched, f.records())
		}
	}
	// The same commit written in another case is the same commit.
	f := newRBFixture(t)
	f.gh.heads["ex/app@main"] = strings.ToUpper(rbCommit)
	if u := only(t, f.run()); u.Status != RebuildTriggered {
		t.Errorf("unit %+v", u)
	}
	// A branch found to have moved is not read again for the other units of
	// the run, so many such units do not use up the requests to GitHub.
	f = newRBFixture(t)
	f.gh.heads["ex/app@main"] = rbOtherCommit
	plan, origins, ms := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, ms)
	for _, u := range res.Units {
		if u.Status != RebuildSkipped || u.Reason != ReasonRebuildHeadMoved {
			t.Errorf("unit %+v", u)
		}
	}
	if f.gh.refs != 1 || len(f.gh.dispatched) != 0 {
		t.Errorf("the head was read %d times, dispatched %v", f.gh.refs, f.gh.dispatched)
	}
	// The head is read for every request that is sent.
	f = newRBFixture(t)
	f.runCtx(context.Background(), plan, origins, ms)
	if f.gh.refs != 5 || len(f.gh.dispatched) != 5 {
		t.Errorf("the head was read %d times for %d requests", f.gh.refs, len(f.gh.dispatched))
	}
}

func TestRebuildStage_ItemsOfDifferentCommits(t *testing.T) {
	f := newRBFixture(t)
	second := rbItem("df0", rbEntity("ghcr.io/ex/worker:1", 'c', "worker", '2', rbGone("CVE-B", "openssl")))
	second.Source.Path, second.Source.CommitSHA = "worker/Dockerfile", rbOtherCommit
	plan, origins, ms := rbStandard()
	plan.DockerfileItems = append(plan.DockerfileItems, second)
	origins[rbOriginKey("ghcr.io/ex/worker:1", 'c')] = ImageFromRegistry
	worker := rbMapping("compose/p/worker", "build.yml")
	worker.Path = "worker/Dockerfile"
	u := only(t, f.runCtx(context.Background(), plan, origins, append(ms, worker)))
	if u.Status != RebuildSkipped || u.Reason != ReasonRebuildCommitsDiffer || len(f.gh.dispatched) != 0 {
		t.Errorf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}

// failingStore fails the saves from the nth on.
type failingStore struct {
	RebuildStore
	failFrom int
	saves    int
}

func (s *failingStore) Save(f RebuildStoreFile) error {
	s.saves++
	if s.saves >= s.failFrom {
		return errors.New("disk full")
	}
	return s.RebuildStore.Save(f)
}

func TestRebuildStage_RecordsThatCannotBeUsed(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, f *rbFixture){
		"corrupt": func(t *testing.T, f *rbFixture) {
			if err := os.WriteFile(filepath.Join(f.dir.Dir, "rebuilds.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"another version": func(t *testing.T, f *rbFixture) {
			if err := os.WriteFile(filepath.Join(f.dir.Dir, "rebuilds.json"), []byte(`{"version":2,"records":[]}`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a record without its unit": func(t *testing.T, f *rbFixture) {
			if err := os.WriteFile(filepath.Join(f.dir.Dir, "rebuilds.json"), []byte(`{"version":1,"records":[{"id":"rb-1"}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"locked": func(t *testing.T, f *rbFixture) {
			unlock, err := f.dir.Lock()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unlock() })
		},
	} {
		f := newRBFixture(t)
		setup(t, f)
		before, _ := os.ReadFile(filepath.Join(f.dir.Dir, "rebuilds.json"))
		res := f.run()
		u := only(t, res)
		if u.Status != RebuildBlocked || u.Reason != ReasonRebuildRecordsUnreadable || len(f.gh.dispatched) != 0 {
			t.Errorf("%s: unit %+v, dispatched %v", name, u, f.gh.dispatched)
		}
		if len(res.Problems) != 1 || res.Problems[0].Reason != ReasonRebuildRecordsUnreadable {
			t.Errorf("%s: problems %+v", name, res.Problems)
		}
		after, _ := os.ReadFile(filepath.Join(f.dir.Dir, "rebuilds.json"))
		if string(before) != string(after) {
			t.Errorf("%s: the record file was changed", name)
		}
	}
}

// A request that cannot be recorded is not sent, and neither is any after it.
func TestRebuildStage_RequestIsNotSentUnrecorded(t *testing.T) {
	f := newRBFixture(t)
	fs := &failingStore{RebuildStore: f.dir, failFrom: 1}
	f.store = fs
	plan, origins, ms := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, ms)
	// The request is not saved, and neither is which unit had its turn.
	if len(f.gh.dispatched) != 0 || fs.saves != 2 {
		t.Fatalf("dispatched %v after %d saves", f.gh.dispatched, fs.saves)
	}
	for _, u := range res.Units[:5] {
		if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent || u.RecordID != "" {
			t.Errorf("unit %+v", u)
		}
	}
	if len(res.Problems) != 1 || res.Problems[0].Reason != ReasonRebuildRecordsUnsaved {
		t.Errorf("problems %+v", res.Problems)
	}
}

// The answer could not be recorded: the intent on disk keeps the request from
// being made again, as a request no answer came to.
func TestRebuildStage_AnswerNotRecorded(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = github.WorkflowDispatch{RunID: 42, URL: "https://github.com/ex/app/actions/runs/42"}
	fs := &failingStore{RebuildStore: f.dir, failFrom: 2}
	f.store = fs
	res := f.run()
	if u := only(t, res); u.Status != RebuildTriggered || len(res.Problems) != 1 || res.Problems[0].Reason != ReasonRebuildRecordsUnsaved {
		t.Fatalf("unit %+v, problems %+v", u, res.Problems)
	}
	if r := f.records(); len(r) != 1 || r[0].Request != RebuildRequestIntent {
		t.Fatalf("records %+v", r)
	}

	f.store = f.dir
	for i := 0; i < 2; i++ {
		f.now = f.now.Add(time.Hour)
		u := only(t, f.run())
		if u.Status != RebuildUnknown || u.Reason != ReasonRebuildOutcomeUnknown || u.RunID != 0 || len(f.gh.dispatched) != 1 {
			t.Fatalf("cycle %d: unit %+v, dispatched %v", i+2, u, f.gh.dispatched)
		}
	}
}

// The answer could not be recorded and a notification carried it: the next
// cycle takes the answer from what was noted of the notification. A refusal
// the user was told of is tried again, and an accepted request stays one.
func TestRebuildStage_AnswerNotRecordedButDelivered(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		status RebuildStatus
		again  bool
	}{
		"refused":  {&github.StatusError{Status: 403, Message: "Resource not accessible by personal access token"}, RebuildRefused, true},
		"accepted": {nil, RebuildTriggered, false},
	} {
		f := newRBFixture(t)
		f.gh.dispatchErr = tc.err
		f.store = &failingStore{RebuildStore: f.dir, failFrom: 2}
		res := f.run()
		u := only(t, res)
		if u.Status != tc.status || len(res.Problems) != 1 {
			t.Fatalf("%s: unit %+v, problems %+v", name, u, res.Problems)
		}
		// The records can be written again when the notification went out.
		if err := MarkRebuildsDelivered(f.dir, RebuildReported(res.Units)); err != nil {
			t.Fatal(err)
		}
		if r := f.records(); len(r) != 1 || r[0].Request != RebuildRequestIntent || r[0].Reported == "" {
			t.Fatalf("%s: records %+v", name, r)
		}

		f.store = f.dir
		f.gh.dispatchErr = nil
		f.now = f.now.Add(24 * time.Hour)
		u = only(t, f.run())
		want := 1
		if tc.again {
			want = 2
		}
		if u.Status != RebuildTriggered || len(f.gh.dispatched) != want {
			t.Errorf("%s: next cycle: unit %+v, %d requests, want %d", name, u, len(f.gh.dispatched), want)
		}
		if r := f.records()[0]; (r.Request == RebuildRequestRefused) != tc.again || r.Covered == tc.again {
			t.Errorf("%s: the first record %+v", name, r)
		}
	}
}

// pickyStore fails to save records that hold a request of one workflow.
type pickyStore struct {
	RebuildStore
	workflow string
}

func (s pickyStore) Save(f RebuildStoreFile) error {
	for _, r := range f.Records {
		if r.Workflow == s.workflow {
			return errors.New("no space left on device")
		}
	}
	return s.RebuildStore.Save(f)
}

// The request of one unit cannot be recorded, cycle after cycle. The cycle
// stops at it, and the next one goes on with the unit after it.
func TestRebuildStage_UnitThatCannotBeRecordedDoesNotKeepOthersWaiting(t *testing.T) {
	f := newRBFixture(t)
	f.store = pickyStore{RebuildStore: f.dir, workflow: "wf-1.yml"}
	plan, origins, ms := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 0 || len(res.Problems) != 1 || res.Problems[0].Reason != ReasonRebuildRecordsUnsaved {
		t.Fatalf("first cycle: dispatched %v, problems %+v", f.gh.dispatched, res.Problems)
	}
	if file, _, err := f.dir.Load(); err != nil || file.Cursor != "ex/app:wf-1.yml@main" || len(file.Records) != 0 {
		t.Fatalf("the cycle got to %q with %d records, err %v", file.Cursor, len(file.Records), err)
	}
	res = f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 5 || res.Units[0].Status != RebuildDeferred {
		t.Fatalf("second cycle: dispatched %v, first unit %+v", f.gh.dispatched, res.Units[0])
	}
	for _, u := range res.Units[1:6] {
		if u.Status != RebuildTriggered {
			t.Errorf("second cycle: unit %+v", u)
		}
	}
}

// Nothing more is sent in a cycle once the records cannot be saved.
func TestRebuildStage_NoRequestAfterTheRecordsCouldNotBeSaved(t *testing.T) {
	f := newRBFixture(t)
	f.store = &failingStore{RebuildStore: f.dir, failFrom: 2}
	plan, origins, ms := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 1 || res.Units[0].Status != RebuildTriggered {
		t.Fatalf("dispatched %v, unit %+v", f.gh.dispatched, res.Units[0])
	}
	for _, u := range res.Units[1:] {
		if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent {
			t.Errorf("unit %+v", u)
		}
	}
}

// A request that did not go out leaves no record, does not count as one of
// the cycle's requests, and is made in the next cycle.
func TestRebuildStage_RequestThatDidNotGoOut(t *testing.T) {
	for name, tc := range map[string]struct {
		err   error
		stops bool
	}{
		"connection refused": {errors.New("github: POST https://api.github.com/...: dial tcp: connection refused"), false},
		"invalid input":      {fmt.Errorf("%w: ref", github.ErrInvalidInput), false},
		"out of requests":    {github.ErrBudgetExhausted, true},
	} {
		f := newRBFixture(t)
		f.gh.dispatchErr = tc.err
		plan, origins, ms := rbSeven()
		res := f.runCtx(context.Background(), plan, origins, ms)
		want := 7
		if tc.stops {
			want = 1
		}
		if len(f.gh.dispatched) != want || len(f.records()) != 0 {
			t.Errorf("%s: %d requests, records %+v", name, len(f.gh.dispatched), f.records())
		}
		for _, u := range res.Units {
			if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent || u.RecordID != "" || u.Covered {
				t.Errorf("%s: unit %+v", name, u)
			}
		}
		f.gh.dispatchErr = nil
		f.gh.dispatched = nil
		res = f.runCtx(context.Background(), plan, origins, ms)
		// The cycle goes on after the last unit that had its turn: the
		// first one where the cycle stopped at it, the last one otherwise.
		first := 0
		if tc.stops {
			first = 1
		}
		if len(f.gh.dispatched) != 5 || res.Units[first].Status != RebuildTriggered ||
			f.gh.dispatched[0] != fmt.Sprintf("ex/app wf-%d.yml main 0", first+1) {
			t.Errorf("%s: next cycle: requests %v, unit %+v", name, f.gh.dispatched, res.Units[first])
		}
	}
}

func TestRebuildStage_OutOfTime(t *testing.T) {
	f := newRBFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	plan, origins, ms := rbStandard()
	u := only(t, f.runCtx(ctx, plan, origins, ms))
	if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent || len(f.gh.dispatched) != 0 || len(f.records()) != 0 {
		t.Errorf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}

// Only the intent of a request is left: the process stopped while sending it.
// Whether it went out is not known, so it is not sent again.
func TestRebuildStage_IntentLeftBehind(t *testing.T) {
	f := newRBFixture(t)
	f.seed(RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '1')}, Covered: true, RequestedAt: f.now.Add(-time.Minute), Request: RebuildRequestIntent})
	u := only(t, f.run())
	if u.Status != RebuildUnknown || u.Reason != ReasonRebuildOutcomeUnknown || len(f.gh.dispatched) != 0 {
		t.Fatalf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
	if r := f.records()[0]; r.Request != RebuildRequestUnknown || !r.Covered {
		t.Errorf("record %+v", r)
	}
}

// A request whose unit is no longer in the plan is reported from its record
// when its state changed, until a notification carried it.
func TestRebuildStage_NewsOfRequestsWithoutAnItem(t *testing.T) {
	start := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	f := newRBFixture(t)
	old := RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '0')}, Covered: false, RequestedAt: start.Add(-time.Hour),
		Request: RebuildRequestRefused, Reason: ReasonRebuildForbidden}
	// The process stopped while this one was being sent.
	open := RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '1')}, Covered: true, RequestedAt: start,
		Request: RebuildRequestIntent, Workloads: []RebuildWorkload{{Workload: "compose/p/app"}}}
	f.seed(old, open)

	none := func() RebuildStageResult {
		return f.runCtx(context.Background(), Plan{}, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml")})
	}
	res := none()
	u := only(t, res)
	if !u.RecordOnly || u.Status != RebuildUnknown || u.Reason != ReasonRebuildOutcomeUnknown || u.RecordID != "rb-2" || len(u.Items) != 0 || len(u.Workloads) != 1 || u.Key != "ex/app:build.yml@main" {
		t.Fatalf("unit %+v", u)
	}
	// Not delivered: reported again.
	if u2 := only(t, none()); u2.RecordID != "rb-2" {
		t.Fatalf("unit %+v", u2)
	}
	reported := RebuildReported(res.Units)
	if len(reported) != 1 || reported["rb-2"] == "" {
		t.Fatalf("reported %v", reported)
	}
	if err := MarkRebuildsDelivered(f.dir, reported); err != nil {
		t.Fatal(err)
	}
	if res := none(); len(res.Units) != 0 {
		t.Errorf("after delivery: %+v", res.Units)
	}
	// With the unit in the plan its record is not reported a second time.
	if res := f.run(); len(res.Units) != 1 || res.Units[0].RecordOnly || len(f.gh.dispatched) != 0 {
		t.Errorf("%+v", res.Units)
	}
}

func TestRebuildReported(t *testing.T) {
	if got := RebuildReported([]RebuildUnit{{Key: "k", Status: RebuildSkipped}}); got != nil {
		t.Errorf("%v", got)
	}
	if err := MarkRebuildsDelivered(RebuildStore{Dir: t.TempDir()}, map[string]string{"rb-1": "x"}); err != nil {
		t.Errorf("no record file: %v", err)
	}
}

func TestNewRebuildStage(t *testing.T) {
	if _, err := NewRebuildStage(RebuildStageConfig{Store: RebuildStore{Dir: t.TempDir()}}); err == nil {
		t.Error("no GitHub client accepted")
	}
	if _, err := NewRebuildStage(RebuildStageConfig{GitHub: &rbGitHub{}}); err == nil {
		t.Error("no store accepted")
	}
}

func TestRebuildStageResult_Attach(t *testing.T) {
	var p Plan
	RebuildStageResult{Units: []RebuildUnit{{Key: "k"}}, Problems: []RebuildProblem{{Reason: ReasonStorageFailed}}}.Attach(&p)
	if len(p.Rebuilds) != 1 || len(p.RebuildProblems) != 1 {
		t.Errorf("%+v", p)
	}
}

func TestFingerprint_Rebuilds(t *testing.T) {
	plan, _, _ := rbStandard()
	base := Fingerprint(plan)
	with := func(us ...RebuildUnit) string {
		p := plan
		p.Rebuilds = us
		return Fingerprint(p)
	}
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	later := at.Add(time.Hour)
	refused := RebuildUnit{Key: "k", Items: []string{"df1"}, Status: RebuildRefused, Reason: ReasonRebuildForbidden, RecordID: "rb-1", RequestedAt: &at, Detail: "a"}
	again := refused
	again.RecordID, again.RequestedAt, again.Detail = "rb-2", &later, "b"
	if with(refused) == base {
		t.Error("a unit does not change the fingerprint")
	}
	if with(refused) != with(again) {
		t.Error("the same refusal of a later request is another state")
	}
	triggered := refused
	triggered.Status, triggered.Reason = RebuildTriggered, ""
	bound := triggered
	bound.RunID = 9
	if with(refused) == with(triggered) || with(triggered) == with(bound) {
		t.Error("the status and the run are not part of the fingerprint")
	}
	// The same state for another commit of the branch is another request.
	moved := triggered
	triggered.PlanCommit, moved.PlanCommit = rbCommit, rbOtherCommit
	if with(triggered) == with(moved) {
		t.Error("the commit is not part of the fingerprint")
	}
	p := plan
	p.RebuildProblems = []RebuildProblem{{Reason: ReasonRebuildRecordsUnreadable, Detail: "x"}}
	if Fingerprint(p) == base {
		t.Error("a problem does not change the fingerprint")
	}
	if Fingerprint(Plan{Rebuilds: []RebuildUnit{refused}}) == "" || Fingerprint(Plan{RebuildProblems: p.RebuildProblems}) == "" {
		t.Error("a plan with only the rebuild part has the empty fingerprint")
	}

	// A unit left to the next cycle has done nothing, and a unit reported from
	// its record alone is gone from the next plan: neither makes another plan.
	deferred := RebuildUnit{Key: "k", Items: []string{"df1"}, Status: RebuildDeferred, Reason: ReasonRebuildCycleLimit}
	news := RebuildUnit{Key: "other", Status: RebuildTriggered, RunID: 9, RecordID: "rb-9", RecordOnly: true}
	if with(deferred) != base || with(news) != base || with(refused, news) != with(refused) {
		t.Error("a deferred or a record-only unit changes the fingerprint")
	}
	if Fingerprint(Plan{Rebuilds: []RebuildUnit{deferred, news}}) != "" {
		t.Error("a plan with only such units does not have the empty fingerprint")
	}
	if RebuildNews([]RebuildUnit{refused, deferred}) || !RebuildNews([]RebuildUnit{refused, news}) || RebuildNews(nil) {
		t.Error("RebuildNews")
	}
}

// --- Requests made for the Dockerfile's update of the OS packages ---

const (
	// rbDeclaresNoCache is a workflow whose dispatch trigger takes no_cache.
	rbDeclaresNoCache = "on:\n  workflow_dispatch:\n    inputs:\n      no_cache:\n        type: boolean\n"
	// rbDeclaresNothing is a workflow whose dispatch trigger takes no input.
	rbDeclaresNothing = "on:\n  workflow_dispatch:\n"
)

// runUpgrade runs the stage over the plan in which the Dockerfile updates the
// OS packages and the running image has the finding of musl.
func (f *rbFixture) runUpgrade() RebuildStageResult {
	f.t.Helper()
	plan, origins, images, ms := rbUpgradeStandard()
	return f.cycleOf(plan, origins, ms, images...)
}

// rbUpgradeSeven is rbSeven for the plan of the update.
func rbUpgradeSeven() (Plan, map[string]ImageOrigin, []ImageInput, []RebuildMapping) {
	plan, origins, images, _ := rbUpgradeStandard()
	_, _, ms := rbSeven()
	return plan, origins, images, ms
}

func TestRebuildStage_UpgradeAsksTheWorkflowToBuildWithoutItsCache(t *testing.T) {
	f := newRBFixture(t)
	f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
	f.gh.dispatchRes = github.WorkflowDispatch{RunID: 42, URL: "https://github.com/ex/app/actions/runs/42"}
	u := only(t, f.runUpgrade())
	if u.Status != RebuildTriggered || !u.NoCache || len(f.gh.dispatched) != 1 {
		t.Fatalf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
	if want := []string{"ex/app@" + rbCommit + ":build.yml"}; !reflect.DeepEqual(f.gh.wfReads, want) {
		t.Errorf("workflow files read %v, want %v", f.gh.wfReads, want)
	}
	if want := []map[string]string{{"no_cache": "true"}}; !reflect.DeepEqual(f.gh.inputs, want) {
		t.Errorf("inputs %v, want %v", f.gh.inputs, want)
	}
	recs := f.records()
	if len(recs) != 1 || !recs[0].NoCache {
		t.Fatalf("records %+v", recs)
	}
	if want := []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}}; !reflect.DeepEqual(recs[0].Pairs, want) {
		t.Errorf("pairs %v", recs[0].Pairs)
	}

	// The unit of a later cycle carries what the request was.
	f.later(time.Hour)
	if u := only(t, f.runUpgrade()); !u.NoCache || len(f.gh.dispatched) != 1 {
		t.Errorf("later cycle: unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}

func TestRebuildStage_UpgradeWithoutTheInputIsRequestedWithoutInputs(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		found   bool
	}{
		"the workflow does not declare it":      {rbDeclaresNothing, true},
		"the declared input is of another type": {"on:\n  workflow_dispatch:\n    inputs:\n      no_cache:\n        type: choice\n        options: ['true']\n", true},
		"the file is not there":                 {rbDeclaresNoCache, false},
	} {
		f := newRBFixture(t)
		f.gh.wfContent, f.gh.wfFound = []byte(tc.content), tc.found
		u := only(t, f.runUpgrade())
		if u.Status != RebuildTriggered || u.NoCache || len(f.gh.dispatched) != 1 || len(f.gh.wfReads) != 1 {
			t.Errorf("%s: unit %+v, dispatched %v, files read %v", name, u, f.gh.dispatched, f.gh.wfReads)
		}
		if len(f.gh.inputs) != 1 || len(f.gh.inputs[0]) != 0 {
			t.Errorf("%s: inputs %v", name, f.gh.inputs)
		}
		if r := f.records(); len(r) != 1 || r[0].NoCache {
			t.Errorf("%s: records %+v", name, r)
		}
	}
}

// A workflow file that cannot be read leaves the request undecided: nothing
// is recorded or sent, and the request does not use up the cycle's requests.
func TestRebuildStage_UpgradeWorkflowFileThatCannotBeRead(t *testing.T) {
	f := newRBFixture(t)
	f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
	f.gh.wfErrFor = map[string]error{
		"wf-1.yml": errors.New("github: api.github.com answered HTTP 502"),
		"wf-2.yml": errors.New("github: api.github.com answered HTTP 502"),
	}
	plan, origins, images, ms := rbUpgradeSeven()
	f.images = images
	res := f.runCtx(context.Background(), plan, origins, ms)
	if len(res.Units) != 7 {
		t.Fatalf("%d units", len(res.Units))
	}
	for i, u := range res.Units {
		switch {
		case i < 2 && (u.Status != RebuildSkipped || u.Reason != ReasonRebuildWorkflowUnread || u.RecordID != "" || u.Detail == "" || u.Covered):
			t.Errorf("unit %d: %+v", i, u)
		case i >= 2 && (u.Status != RebuildTriggered || !u.NoCache):
			t.Errorf("unit %d: %+v", i, u)
		}
	}
	// Five requests went out although two units came before them.
	if len(f.gh.dispatched) != 5 || f.gh.dispatched[0] != "ex/app wf-3.yml main 1" || len(f.records()) != 5 {
		t.Errorf("dispatched %v, %d records", f.gh.dispatched, len(f.records()))
	}
	for _, r := range f.records() {
		if r.Workflow == "wf-1.yml" || r.Workflow == "wf-2.yml" {
			t.Errorf("record %+v", r)
		}
	}

	// The next cycle reads the files again and requests them when it can.
	f.gh.wfErrFor = nil
	f.later(time.Hour)
	f.gh.dispatched = nil
	res = f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 2 || res.Units[0].Status != RebuildTriggered || res.Units[1].Status != RebuildTriggered {
		t.Errorf("next cycle: dispatched %v, units %+v", f.gh.dispatched, res.Units[:2])
	}
}

// A file that could not be read for a limit ends the cycle's requests, as the
// same limit does when the head of the branch is read.
func TestRebuildStage_UpgradeWorkflowFileReadStoppedByALimit(t *testing.T) {
	for name, err := range map[string]error{
		"rate limited":             &github.RateLimitedError{RetryAfter: time.Minute},
		"rate limited, wrapped":    fmt.Errorf("reading the file: %w", &github.RateLimitedError{RetryAfter: time.Minute}),
		"out of requests":          github.ErrBudgetExhausted,
		"out of requests, wrapped": fmt.Errorf("reading the file: %w", github.ErrBudgetExhausted),
		"out of file reads":        fmt.Errorf("reading the file: %w", github.ErrByteBudgetExhausted),
	} {
		f := newRBFixture(t)
		f.gh.wfErr = err
		plan, origins, images, ms := rbUpgradeSeven()
		f.images = images
		res := f.runCtx(context.Background(), plan, origins, ms)
		if u := res.Units[0]; u.Status != RebuildSkipped || u.Reason != ReasonRebuildWorkflowUnread || u.RecordID != "" {
			t.Errorf("%s: unit %+v", name, u)
		}
		for i, u := range res.Units[1:] {
			if u.Status != RebuildDeferred || u.Reason != ReasonRebuildNotSent || u.RecordID != "" {
				t.Errorf("%s: unit %d: %+v", name, i+1, u)
			}
		}
		if len(f.gh.wfReads) != 1 || len(f.gh.dispatched) != 0 || len(f.records()) != 0 {
			t.Errorf("%s: files read %v, dispatched %v, records %+v", name, f.gh.wfReads, f.gh.dispatched, f.records())
		}
	}
}

// A unit that has only pairs of a base does not read the workflow file, and
// carries no input, whatever the file declares.
func TestRebuildStage_BasePairsAloneReadNoWorkflowFile(t *testing.T) {
	f := newRBFixture(t)
	f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
	u := only(t, f.run())
	if u.Status != RebuildTriggered || u.NoCache || len(f.gh.dispatched) != 1 {
		t.Fatalf("unit %+v", u)
	}
	if len(f.gh.wfReads) != 0 || len(f.gh.inputs) != 1 || len(f.gh.inputs[0]) != 0 {
		t.Errorf("files read %v, inputs %v", f.gh.wfReads, f.gh.inputs)
	}
	if r := f.records(); len(r) != 1 || r[0].NoCache {
		t.Errorf("records %+v", r)
	}
}

// The head of the branch is read before the file: a request that is not made
// for the commit of the plan does not read it.
func TestRebuildStage_UpgradeReadsNoFileWhenTheHeadMoved(t *testing.T) {
	for name, setup := range map[string]func(g *rbGitHub){
		"moved":          func(g *rbGitHub) { g.heads["ex/app@main"] = rbOtherCommit },
		"not found":      func(g *rbGitHub) { delete(g.heads, "ex/app@main") },
		"cannot be read": func(g *rbGitHub) { g.headErr = errors.New("github: api.github.com answered HTTP 502") },
	} {
		f := newRBFixture(t)
		f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
		setup(f.gh)
		u := only(t, f.runUpgrade())
		if u.Status != RebuildSkipped || u.Reason == ReasonRebuildWorkflowUnread || len(f.gh.wfReads) != 0 || len(f.gh.dispatched) != 0 {
			t.Errorf("%s: unit %+v, files read %v", name, u, f.gh.wfReads)
		}
	}
}

// A request for the same commit stands for the pairs it was made for: the same
// pairs, or fewer, are not requested again, and a fixed version that came out
// since is another pair.
func TestRebuildStage_UpgradePairsAreCoveredAcrossCycles(t *testing.T) {
	two := func(muslFixed string) []ImageInput {
		return []ImageInput{rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app",
			rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", muslFixed),
			rbUpgradeFinding("CVE-B", "busybox", "1.36.1-r0", "1.36.1-r1"))}
	}
	run := func(f *rbFixture, images []ImageInput) RebuildUnit {
		f.t.Helper()
		plan, origins, _, ms := rbUpgradeStandard()
		return only(f.t, f.cycleOf(plan, origins, ms, images...))
	}
	f := newRBFixture(t)
	f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
	if u := run(f, two("1.2.4-r1")); u.Status != RebuildTriggered || len(f.gh.dispatched) != 1 {
		t.Fatalf("first cycle: unit %+v", u)
	}

	// The same pairs.
	f.later(time.Hour)
	if u := run(f, two("1.2.4-r1")); u.Status != RebuildTriggered || !u.NoCache || len(f.gh.dispatched) != 1 {
		t.Errorf("the same pairs: unit %+v, %d requests", u, len(f.gh.dispatched))
	}
	// A subset of them.
	f.later(time.Hour)
	subset := []ImageInput{rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app", rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1"))}
	if u := run(f, subset); u.Status != RebuildTriggered || len(f.gh.dispatched) != 1 {
		t.Errorf("a subset: unit %+v, %d requests", u, len(f.gh.dispatched))
	}
	if len(f.gh.wfReads) != 1 {
		t.Errorf("the file was read %d times for one request", len(f.gh.wfReads))
	}

	// A new fixed version of musl: a new request, made for all the pairs of the cycle.
	f.later(time.Hour)
	u := run(f, two("1.2.4-r2"))
	if u.Status != RebuildTriggered || len(f.gh.dispatched) != 2 || u.RecordID != "rb-2" || len(f.gh.wfReads) != 2 {
		t.Fatalf("new fixed version: unit %+v, %d requests", u, len(f.gh.dispatched))
	}
	recs := f.records()
	if len(recs) != 2 {
		t.Fatalf("records %+v", recs)
	}
	want := []RebuildPair{{Item: "df1", Package: "busybox", Fixed: "1.36.1-r1"}, {Item: "df1", Package: "musl", Fixed: "1.2.4-r2"}}
	if !reflect.DeepEqual(recs[1].Pairs, want) {
		t.Errorf("pairs %v, want %v", recs[1].Pairs, want)
	}
}

// A request made for an upgrade finding is followed up like any other: the
// workload that runs another image without the finding closes it as resolved,
// and one that still has the finding as remaining.
func TestRebuildStage_UpgradeRequestIsFollowedUp(t *testing.T) {
	_, _, _, ms := rbUpgradeStandard()
	for name, tc := range map[string]struct {
		later  []scanner.Finding
		closed RebuildClosed
		gone   int
	}{
		"the finding is gone":  {nil, RebuildClosedResolved, 1},
		"the finding is there": {[]scanner.Finding{rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1")}, RebuildClosedRemaining, 0},
	} {
		f := newRBFixture(t)
		f.gh.dispatchRes = fwRun42
		if u := f.runUpgrade(); only(t, u).Status != RebuildTriggered {
			t.Fatalf("%s: %+v", name, u)
		}
		f.later(time.Hour)
		// The workload runs another image now (the entity c).
		res := f.cycleOf(Plan{}, nil, ms, rbUpgradeImage("ghcr.io/ex/app:1", 'c', "app", tc.later...))
		r := f.record()
		if r.FollowUp == nil || r.FollowUp.Closed != tc.closed || len(f.gh.dispatched) != 1 {
			t.Fatalf("%s: follow-up %+v, %d requests", name, r.FollowUp, len(f.gh.dispatched))
		}
		u := only(t, res)
		if u.Progress == nil || u.Progress.Gone != tc.gone {
			t.Errorf("%s: unit %+v", name, u)
		}
	}
}

// A workflow that is not prepared to be started is reported with what it
// lacks, and nothing is asked of GitHub for it.
func TestRebuildStage_WorkflowNotReadyIsNotStarted(t *testing.T) {
	for _, reason := range []Reason{ReasonRebuildNoDispatchTrigger, ReasonRebuildNoCacheInput, ReasonRebuildNoBasePull} {
		f := newRBFixture(t)
		f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
		plan, origins, ms := rbStandard()
		ms[0].Found, ms[0].NotReady = true, reason
		u := only(t, f.runCtx(context.Background(), plan, origins, ms))
		if u.Status != RebuildSkipped || u.Reason != reason || u.Covered || u.RecordID != "" || !strings.Contains(u.Detail, "build.yml") {
			t.Errorf("%s: unit %+v", reason, u)
		}
		if f.gh.refs != 0 || len(f.gh.wfReads) != 0 || len(f.gh.dispatched) != 0 || len(f.records()) != 0 {
			t.Errorf("%s: refs %d, files read %v, dispatched %v, records %+v", reason, f.gh.refs, f.gh.wfReads, f.gh.dispatched, f.records())
		}
	}
}

func TestRebuildStage_WorkflowNotReadyLeavesTheOtherUnits(t *testing.T) {
	f := newRBFixture(t)
	plan := Plan{DockerfileItems: []DockerfileItem{
		rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))),
		rbItem("df2", rbEntity("ghcr.io/ex/worker:1", 'b', "worker", '1', rbGone("CVE-B", "zlib"))),
	}}
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/worker:1", 'b'): ImageFromRegistry}
	notReady := rbMapping("compose/p/app", "build.yml")
	notReady.Found, notReady.NotReady = true, ReasonRebuildNoBasePull
	ms := []RebuildMapping{notReady, rbMapping("compose/p/worker", "worker.yml")}

	res := f.runCtx(context.Background(), plan, origins, ms)
	units := map[string]RebuildUnit{}
	for _, u := range res.Units {
		units[u.Key] = u
	}
	if u := units["ex/app:build.yml@main"]; u.Status != RebuildSkipped || u.Reason != ReasonRebuildNoBasePull {
		t.Errorf("not ready: %+v", u)
	}
	if u := units["ex/app:worker.yml@main"]; u.Status != RebuildTriggered || u.Reason != "" {
		t.Errorf("prepared: %+v", u)
	}
	if !reflect.DeepEqual(f.gh.dispatched, []string{"ex/app worker.yml main 0"}) || f.gh.refs != 1 {
		t.Errorf("dispatched %v, refs %d", f.gh.dispatched, f.gh.refs)
	}
}

// A unit with a workflow the user named is started as before, whatever a
// mapping that was found for the same workflow lacks.
func TestRebuildStage_NamedWorkflowIsStartedWhateverAFoundMappingLacks(t *testing.T) {
	found := rbMapping("compose/p/app", "build.yml")
	found.Found, found.NotReady = true, ReasonRebuildNoCacheInput
	named := rbMapping("compose/p/worker", "build.yml")
	for name, ms := range map[string][]RebuildMapping{"found first": {found, named}, "named first": {named, found}} {
		f := newRBFixture(t)
		plan := Plan{DockerfileItems: []DockerfileItem{
			rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))),
			rbItem("df2", rbEntity("ghcr.io/ex/worker:1", 'b', "worker", '1', rbGone("CVE-B", "zlib"))),
		}}
		origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/worker:1", 'b'): ImageFromRegistry}
		u := only(t, f.runCtx(context.Background(), plan, origins, ms))
		if u.Status != RebuildTriggered || u.Reason != "" || len(u.Workloads) != 2 {
			t.Errorf("%s: unit %+v", name, u)
		}
		if !reflect.DeepEqual(f.gh.dispatched, []string{"ex/app build.yml main 0"}) {
			t.Errorf("%s: dispatched %v", name, f.gh.dispatched)
		}
	}
}

// A unit of found mappings only is not started when one of them lacks
// something, whichever comes first.
func TestRebuildStage_FoundMappingsOfOneUnitAreNotStartedWhenOneLacks(t *testing.T) {
	lacks := rbMapping("compose/p/app", "build.yml")
	lacks.Found, lacks.NotReady = true, ReasonRebuildNoBasePull
	ready := rbMapping("compose/p/worker", "build.yml")
	ready.Found = true
	for name, ms := range map[string][]RebuildMapping{"lacking first": {lacks, ready}, "ready first": {ready, lacks}} {
		f := newRBFixture(t)
		f.gh.wfContent, f.gh.wfFound = []byte(rbDeclaresNoCache), true
		plan := Plan{DockerfileItems: []DockerfileItem{
			rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))),
			rbItem("df2", rbEntity("ghcr.io/ex/worker:1", 'b', "worker", '1', rbGone("CVE-B", "zlib"))),
		}}
		origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/worker:1", 'b'): ImageFromRegistry}
		u := only(t, f.runCtx(context.Background(), plan, origins, ms))
		if u.Status != RebuildSkipped || u.Reason != ReasonRebuildNoBasePull || len(f.gh.dispatched) != 0 {
			t.Errorf("%s: unit %+v, dispatched %v", name, u, f.gh.dispatched)
		}
	}
}

// A workflow that was found from what runs is started only while its file at
// the commit that is started declares the input, also when the request would
// not carry it.
func TestRebuildStage_FoundWorkflowIsReadAgainBeforeItIsStarted(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		found   bool
		status  RebuildStatus
		reason  Reason
		sent    []string
	}{
		"declares the input": {rbDeclaresNoCache, true, RebuildTriggered, "", []string{"ex/app build.yml main 0"}},
		"no longer declares": {"on:\n  workflow_dispatch:\n", true, RebuildSkipped, ReasonRebuildNoCacheInput, nil},
		"file is gone":       {"", false, RebuildSkipped, ReasonRebuildNoCacheInput, nil},
	} {
		f := newRBFixture(t)
		f.gh.wfContent, f.gh.wfFound = []byte(tc.content), tc.found
		plan, origins, ms := rbStandard()
		ms[0].Found = true
		u := only(t, f.runCtx(context.Background(), plan, origins, ms))
		if u.Status != tc.status || u.Reason != tc.reason {
			t.Errorf("%s: unit %+v", name, u)
		}
		if !reflect.DeepEqual(f.gh.dispatched, tc.sent) || len(f.gh.wfReads) != 1 || len(f.records()) != len(tc.sent) {
			t.Errorf("%s: dispatched %v, files read %v, records %+v", name, f.gh.dispatched, f.gh.wfReads, f.records())
		}
	}
}

// An earlier request that stands for the unit is what is reported, also when
// the workflow is no longer prepared.
func TestRebuildStage_EarlierRequestIsReportedOverWorkflowNotReady(t *testing.T) {
	f := newRBFixture(t)
	f.seed(RebuildRecord{Pairs: []RebuildPair{rbPair("df1", '1')}, Covered: true, RequestedAt: f.now.Add(-time.Hour), Request: RebuildRequestAccepted, RunID: 7})
	plan, origins, ms := rbStandard()
	ms[0].Found, ms[0].NotReady = true, ReasonRebuildNoCacheInput
	u := only(t, f.runCtx(context.Background(), plan, origins, ms))
	if u.Status != RebuildTriggered || u.Reason != "" || u.RunID != 7 || u.RecordID == "" || len(f.gh.dispatched) != 0 {
		t.Errorf("unit %+v, dispatched %v", u, f.gh.dispatched)
	}
}
