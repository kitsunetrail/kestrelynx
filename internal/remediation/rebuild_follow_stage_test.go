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

// The tests here run the stage over the standard plan (one workload,
// compose/p/app, running the image A, with the finding CVE-A expected to go)
// or over an empty plan, in several cycles with the images the cycle shows.

// standard runs a cycle over the standard plan with the running images.
func (f *rbFixture) standard(imgs ...ImageInput) RebuildStageResult {
	f.t.Helper()
	f.images = imgs
	return f.run()
}

// bare runs a cycle over a plan that has no item.
func (f *rbFixture) bare(imgs ...ImageInput) RebuildStageResult {
	f.t.Helper()
	f.images = imgs
	return f.runCtx(context.Background(), Plan{}, nil, []RebuildMapping{rbMapping(fwWorkload, "build.yml")})
}

func (f *rbFixture) later(d time.Duration) { f.now = f.now.Add(d) }

// record is the only record kept.
func (f *rbFixture) record() RebuildRecord {
	f.t.Helper()
	recs := f.records()
	if len(recs) != 1 {
		f.t.Fatalf("%d records: %+v", len(recs), recs)
	}
	return recs[0]
}

var fwRun42 = github.WorkflowDispatch{RunID: 42, URL: "https://github.com/ex/app/actions/runs/42"}

func fwImageA(has bool) ImageInput {
	if has {
		return fwHolding(fwImage('a'), "CVE-A")
	}
	return fwImage('a')
}

// fwAccepted is an accepted request of the workflow, made at the time, for the
// workload compose/p/app that ran the image A.
func fwAccepted(workflow string, runID int64, at time.Time) RebuildRecord {
	return RebuildRecord{
		Repository: "ex/app", Workflow: workflow, BaseBranch: "main", Pairs: []RebuildPair{rbPair("df-"+workflow, '1')},
		Covered: true, RequestedAt: at, Request: RebuildRequestAccepted, RunID: runID,
		Workloads: []RebuildWorkload{{Workload: fwWorkload, Entities: []string{fwA}, Findings: []RebuildFinding{fwFinding("CVE-A")}}},
	}
}

// A request is looked at in the cycles after the one that made it.
func TestRebuildFollow_NotInTheCycleOfTheRequest(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	u := only(t, f.standard(fwImageA(true)))
	if u.Status != RebuildTriggered || u.FollowUp != nil || u.Run != nil || u.Progress != nil || len(f.gh.runReads) != 0 {
		t.Fatalf("the cycle of the request: unit %+v, reads %v", u, f.gh.runReads)
	}
	if r := f.record(); r.FollowUp != nil || r.Run != nil {
		t.Errorf("record %+v", r)
	}

	f.later(time.Hour)
	u = only(t, f.standard(fwImageA(true)))
	if u.FollowUp == nil || u.Run == nil || !reflect.DeepEqual(f.gh.runReads, []int64{42}) {
		t.Fatalf("the next cycle: unit %+v, reads %v", u, f.gh.runReads)
	}
	r := f.record()
	if r.Run == nil || r.Run.State != RebuildRunRunning || r.FollowUp == nil || !r.FollowUp.CheckedAt.Equal(f.now) || r.FollowUp.Closed != "" {
		t.Fatalf("record %+v, run %+v, follow-up %+v", r, r.Run, r.FollowUp)
	}
	want := []RebuildWorkloadCheck{{Workload: fwWorkload, Images: RebuildImagesSame, Entities: []string{fwA}}}
	if !reflect.DeepEqual(r.FollowUp.Workloads, want) {
		t.Errorf("workloads %+v, want %+v", r.FollowUp.Workloads, want)
	}
}

// The run is read once in every cycle while the request is open, also after
// it was seen to end: a run that is run again is seen.
func TestRebuildFollow_RunIsReadEveryCycle(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	f.standard(fwImageA(true))
	f.gh.runs = map[int64]github.WorkflowRun{}
	for i, c := range []struct {
		run        github.WorkflowRun
		state      RebuildRunState
		conclusion string
	}{
		{github.WorkflowRun{ID: 42, Status: "completed", Conclusion: "failure", HeadBranch: "main", Actor: "octo", Attempt: 1}, RebuildRunFailure, "failure"},
		{github.WorkflowRun{ID: 42, Status: "in_progress", HeadBranch: "main", Actor: "octo", Attempt: 2}, RebuildRunRunning, ""},
		{github.WorkflowRun{ID: 42, Status: "completed", Conclusion: "success", HeadBranch: "main", Actor: "octo", Attempt: 2}, RebuildRunSuccess, "success"},
		{github.WorkflowRun{ID: 42, Status: "completed", Conclusion: "success", HeadBranch: "main", Actor: "octo", Attempt: 2}, RebuildRunSuccess, "success"},
	} {
		f.later(time.Hour)
		f.gh.runs[42] = c.run
		u := only(t, f.standard(fwImageA(true)))
		r := f.record()
		if len(f.gh.runReads) != i+1 {
			t.Errorf("cycle %d: %d runs read", i+2, len(f.gh.runReads))
		}
		if r.Run == nil || r.Run.State != c.state || r.Run.Conclusion != c.conclusion || r.Run.Attempt != c.run.Attempt || r.Run.HeadBranch != "main" || r.Run.Actor != "octo" || !r.Run.CheckedAt.Equal(f.now) {
			t.Errorf("cycle %d: record run %+v, want %s/%s", i+2, r.Run, c.state, c.conclusion)
		}
		if u.Run == nil || u.Run.State != c.state || u.Run.Conclusion != c.conclusion {
			t.Errorf("cycle %d: unit run %+v", i+2, u.Run)
		}
		if r.FollowUp == nil || r.FollowUp.Closed != "" {
			t.Errorf("cycle %d: follow-up %+v", i+2, r.FollowUp)
		}
	}
}

// What is noted of a run carries the time its own answer came, not the time
// the cycle started reading runs: a run that ends while another is read is
// not noted as ended before it was.
func TestRebuildFollow_RunCarriesTheTimeOfItsOwnRead(t *testing.T) {
	f := newRBFixture(t)
	f.seed(fwAccepted("wf-1.yml", 41, f.now.Add(-time.Hour)), fwAccepted("wf-2.yml", 42, f.now.Add(-time.Hour)))
	start := f.now
	f.gh.runs = map[int64]github.WorkflowRun{
		41: {ID: 41, Status: "in_progress"},
		42: {ID: 42, Status: "completed", Conclusion: "success"},
	}
	// Each read takes twelve seconds.
	f.gh.onRun = func(int64) error { f.later(12 * time.Second); return nil }
	f.images = []ImageInput{fwImageA(true)}
	f.runCtx(context.Background(), Plan{}, nil, []RebuildMapping{rbMapping(fwWorkload, "build.yml")})

	recs := f.records()
	if len(recs) != 2 || recs[0].Run == nil || recs[1].Run == nil {
		t.Fatalf("records %+v", recs)
	}
	if got, want := recs[0].Run.CheckedAt, start.Add(12*time.Second); !got.Equal(want) {
		t.Errorf("the first run was noted at %v, want %v", got, want)
	}
	if got, want := recs[1].Run.CheckedAt, start.Add(24*time.Second); recs[1].Run.State != RebuildRunSuccess || !got.Equal(want) {
		t.Errorf("the second run %+v was noted at %v, want %v", recs[1].Run, got, want)
	}
	var at time.Time
	for _, e := range recs[1].Events {
		if e.Kind == "run" {
			at = e.At
		}
	}
	if !at.Equal(start.Add(24 * time.Second)) {
		t.Errorf("the step of the second run is at %v", at)
	}
}

// A request without a run to read, and one no answer came to, are not looked
// up at GitHub; their images are compared, and whatever the images show, the
// state of the request stays what it was.
func TestRebuildFollow_RequestsWithoutARunToRead(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(g *rbGitHub)
		status RebuildStatus
		state  RebuildRequestState
	}{
		"accepted without a run": {func(g *rbGitHub) {}, RebuildTriggered, RebuildRequestAccepted},
		"unknown":                {func(g *rbGitHub) { g.dispatchErr = unknownOutcome() }, RebuildUnknown, RebuildRequestUnknown},
	} {
		f := newRBFixture(t)
		tc.setup(f.gh)
		f.standard(fwImageA(true))

		f.later(time.Hour)
		u := only(t, f.standard(fwImageA(true)))
		if u.Status != tc.status || u.Request != tc.state || u.FollowUp == nil || u.FollowUp.Closed != "" || u.Run != nil {
			t.Fatalf("%s, images the same: unit %+v", name, u)
		}
		if r := f.record(); r.FollowUp == nil || len(r.FollowUp.Workloads) != 1 || r.FollowUp.Workloads[0].Images != RebuildImagesSame || r.Run != nil {
			t.Fatalf("%s: record %+v", name, r)
		}

		// The image was replaced by one without the finding.
		f.later(time.Hour)
		u = only(t, f.bare(fwImage('c')))
		if u.Request != tc.state || u.FollowUp == nil || u.FollowUp.Closed != RebuildClosedResolved || !u.RecordOnly {
			t.Fatalf("%s, images replaced: unit %+v", name, u)
		}
		if want := (&RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: f.now}); !reflect.DeepEqual(u.Progress, want) {
			t.Errorf("%s: progress %+v", name, u.Progress)
		}
		if r := f.record(); r.Request != tc.state || !r.Covered || r.Run != nil {
			t.Errorf("%s: record %+v", name, r)
		}
		if len(f.gh.runReads) != 0 || len(f.gh.dispatched) != 1 {
			t.Errorf("%s: %d runs read, %d requests", name, len(f.gh.runReads), len(f.gh.dispatched))
		}
	}
}

// A refused request started nothing, so there is nothing to follow.
func TestRebuildFollow_RefusedRequestIsNotFollowedUp(t *testing.T) {
	f := newRBFixture(t)
	r := fwAccepted("build.yml", 0, f.now.Add(-time.Hour))
	r.Request, r.Covered, r.Reason = RebuildRequestRefused, false, ReasonRebuildForbidden
	f.seed(r)
	res := f.bare(fwImage('c'))
	if rec := f.record(); rec.FollowUp != nil || rec.Run != nil || len(f.gh.runReads) != 0 {
		t.Errorf("record %+v, reads %v", rec, f.gh.runReads)
	}
	for _, u := range res.Units {
		if u.FollowUp != nil || u.Progress != nil {
			t.Errorf("unit %+v", u)
		}
	}
}

func TestRebuildFollow_RunGitHubDoesNotHave(t *testing.T) {
	f := newRBFixture(t)
	f.seed(fwAccepted("build.yml", 42, f.now.Add(-time.Hour)))
	f.gh.runErr = map[int64]error{42: fmt.Errorf("read run: %w", github.ErrNotFound)}
	u := only(t, f.bare(fwImageA(true)))
	r := f.record()
	if r.Run == nil || r.Run.State != RebuildRunUnknown || r.Run.Conclusion != "not_found" || !r.Run.CheckedAt.Equal(f.now) {
		t.Fatalf("run %+v", r.Run)
	}
	if u.Run == nil || u.Run.Conclusion != "not_found" || u.FollowUp == nil || u.FollowUp.Closed != "" {
		t.Errorf("unit %+v", u)
	}

	// A run that was seen to end stays as it ended.
	f = newRBFixture(t)
	seen := fwAccepted("build.yml", 42, f.now.Add(-time.Hour))
	checked := f.now.Add(-30 * time.Minute)
	seen.Run = &RebuildRun{State: RebuildRunSuccess, Conclusion: "success", CheckedAt: checked}
	f.seed(seen)
	f.gh.runErr = map[int64]error{42: github.ErrNotFound}
	f.bare(fwImageA(true))
	if r := f.record(); r.Run == nil || r.Run.State != RebuildRunSuccess || r.Run.Conclusion != "success" || !r.Run.CheckedAt.Equal(checked) {
		t.Errorf("run %+v", r.Run)
	}
	if len(f.gh.runReads) != 1 {
		t.Errorf("%d runs read", len(f.gh.runReads))
	}
}

// Once the GitHub requests, the rate limit or the time ran out, no further run
// is read in the cycle; the images of every open request are compared all the
// same, and the runs keep what was read before.
func TestRebuildFollow_RunReadsThatCannotBeMade(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(g *rbGitHub, cancel func())
		reads []int64
		next  RebuildRunState // the state of the second record's run afterwards
	}{
		"requests used up": {func(g *rbGitHub, _ func()) { g.runErr = map[int64]error{1: github.ErrBudgetExhausted} }, []int64{1}, ""},
		"rate limited": {func(g *rbGitHub, _ func()) {
			g.runErr = map[int64]error{1: &github.RateLimitedError{RetryAfter: time.Minute}}
		}, []int64{1}, ""},
		"wrapped rate limit": {func(g *rbGitHub, _ func()) {
			g.runErr = map[int64]error{1: fmt.Errorf("read run: %w", &github.RateLimitedError{RetryAfter: time.Minute})}
		}, []int64{1}, ""},
		"time ran out": {func(g *rbGitHub, cancel func()) {
			g.onRun = func(int64) error { cancel(); return context.Canceled }
		}, []int64{1}, ""},
		"another error": {func(g *rbGitHub, _ func()) { g.runErr = map[int64]error{1: &github.StatusError{Status: 500}} }, []int64{1, 2, 3}, RebuildRunRunning},
	} {
		f := newRBFixture(t)
		old := RebuildRun{State: RebuildRunFailure, Conclusion: "failure", CheckedAt: f.now.Add(-2 * time.Hour)}
		first := fwAccepted("wf-1.yml", 1, f.now.Add(-time.Hour))
		first.Run = &old
		f.seed(first, fwAccepted("wf-2.yml", 2, f.now.Add(-time.Hour)), fwAccepted("wf-3.yml", 3, f.now.Add(-time.Hour)))
		ctx, cancel := context.WithCancel(context.Background())
		tc.setup(f.gh, cancel)
		f.images = []ImageInput{fwImageA(true)}
		res := f.runCtx(ctx, Plan{}, nil, []RebuildMapping{rbMapping(fwWorkload, "build.yml")})
		cancel()
		if !reflect.DeepEqual(f.gh.runReads, tc.reads) || len(f.gh.dispatched) != 0 {
			t.Errorf("%s: runs read %v, want %v", name, f.gh.runReads, tc.reads)
		}
		recs := f.records()
		if len(recs) != 3 {
			t.Fatalf("%s: %d records", name, len(recs))
		}
		for i, r := range recs {
			if r.FollowUp == nil || !r.FollowUp.CheckedAt.Equal(f.now) || len(r.FollowUp.Workloads) != 1 || r.FollowUp.Workloads[0].Images != RebuildImagesSame {
				t.Errorf("%s: record %d follow-up %+v", name, i+1, r.FollowUp)
			}
		}
		if r := recs[0].Run; r == nil || r.State != RebuildRunFailure || !r.CheckedAt.Equal(old.CheckedAt) {
			t.Errorf("%s: the run of the first record %+v", name, r)
		}
		if r := recs[1].Run; (tc.next == "") != (r == nil) || (r != nil && r.State != tc.next) {
			t.Errorf("%s: the run of the second record %+v", name, r)
		}
		if len(res.Problems) != 0 {
			t.Errorf("%s: problems %+v", name, res.Problems)
		}
	}

	// The time ran out before the stage started: no run is read at all.
	f := newRBFixture(t)
	f.seed(fwAccepted("build.yml", 42, f.now.Add(-time.Hour)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.images = []ImageInput{fwImageA(true)}
	f.runCtx(ctx, Plan{}, nil, []RebuildMapping{rbMapping(fwWorkload, "build.yml")})
	if r := f.record(); len(f.gh.runReads) != 0 || r.FollowUp == nil || r.Run != nil {
		t.Errorf("reads %v, record %+v", f.gh.runReads, r)
	}
}

// A later request of the unit that went out ends the follow-up of the earlier
// one, unless the images decided that cycle.
func TestRebuildFollow_Superseded(t *testing.T) {
	older := func(f *rbFixture) RebuildRecord { return fwAccepted("build.yml", 1, f.now.Add(-2*time.Hour)) }
	newer := func(f *rbFixture) RebuildRecord {
		r := fwAccepted("build.yml", 2, f.now.Add(-time.Hour))
		r.Pairs = []RebuildPair{rbPair("df1", '2')}
		return r
	}
	for name, tc := range map[string]struct {
		later  func(r *RebuildRecord)
		images ImageInput
		want   RebuildClosed
		newer  RebuildClosed
	}{
		"a newer request": {func(r *RebuildRecord) {}, fwImageA(true), RebuildClosedSuperseded, ""},
		"a newer request no answer came to": {func(r *RebuildRecord) {
			r.Request, r.Reason, r.RunID = RebuildRequestUnknown, ReasonRebuildOutcomeUnknown, 0
		}, fwImageA(true), RebuildClosedSuperseded, ""},
		"images that decided": {func(r *RebuildRecord) {}, fwImage('c'), RebuildClosedResolved, RebuildClosedResolved},
		"a newer request that was refused": {func(r *RebuildRecord) {
			r.Request, r.Covered, r.Reason, r.RunID = RebuildRequestRefused, false, ReasonRebuildForbidden, 0
		}, fwImageA(true), "", ""},
	} {
		f := newRBFixture(t)
		n := newer(f)
		tc.later(&n)
		f.seed(older(f), n)
		f.bare(tc.images)
		recs := f.records()
		if got := recs[0].FollowUp; got == nil || got.Closed != tc.want || (tc.want != "" && (got.ClosedAt == nil || !got.ClosedAt.Equal(f.now))) {
			t.Errorf("%s: the older request: %+v", name, got)
		}
		if tc.want == RebuildClosedSuperseded && recs[0].progress() != nil {
			t.Errorf("%s: a superseded request has progress %+v", name, recs[0].progress())
		}
		if n.Request == RebuildRequestRefused {
			if recs[1].FollowUp != nil {
				t.Errorf("%s: the refused request was followed up: %+v", name, recs[1].FollowUp)
			}
		} else if got := recs[1].FollowUp; got == nil || got.Closed != tc.newer {
			t.Errorf("%s: the newer request: %+v", name, got)
		}
	}
}

// A request is followed up for 14 days. The check of the cycle that ends it is
// kept in it, and it is not looked at again.
func TestRebuildFollow_Expiry(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	f.standard(fwImageA(true))
	made := f.now

	f.now = made.Add(14*24*time.Hour - time.Second)
	if u := only(t, f.standard(fwImageA(true))); u.FollowUp == nil || u.FollowUp.Closed != "" {
		t.Fatalf("one second before: %+v", u.FollowUp)
	}

	f.now = made.Add(14 * 24 * time.Hour)
	u := only(t, f.standard(fwImageA(true)))
	r := f.record()
	if r.FollowUp == nil || r.FollowUp.Closed != RebuildClosedExpired || r.FollowUp.ClosedAt == nil || !r.FollowUp.ClosedAt.Equal(f.now) || !r.FollowUp.CheckedAt.Equal(f.now) {
		t.Fatalf("follow-up %+v", r.FollowUp)
	}
	if len(r.FollowUp.Workloads) != 1 || r.FollowUp.Workloads[0].Images != RebuildImagesSame {
		t.Errorf("the check of the cycle is not kept: %+v", r.FollowUp.Workloads)
	}
	if want := (&RebuildProgress{Phase: RebuildPhaseExpired, At: f.now}); !reflect.DeepEqual(u.Progress, want) {
		t.Errorf("progress %+v", u.Progress)
	}
	reads, checkedAt := len(f.gh.runReads), r.FollowUp.CheckedAt

	f.later(time.Hour)
	f.bare(fwImage('c'))
	after := f.record()
	if len(f.gh.runReads) != reads || !after.FollowUp.CheckedAt.Equal(checkedAt) || after.FollowUp.Closed != RebuildClosedExpired ||
		!reflect.DeepEqual(after.FollowUp.Workloads, r.FollowUp.Workloads) {
		t.Errorf("the request was looked at again: %d runs read, follow-up %+v", len(f.gh.runReads), after.FollowUp)
	}
}

// A request that was closed is not followed up again, whatever the images do
// afterwards.
func TestRebuildFollow_ClosedRequestIsNotFollowedUpAgain(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	f.standard(fwImageA(true))
	f.later(time.Hour)
	f.bare(fwImage('c'))
	closed := f.record()
	if closed.FollowUp == nil || closed.FollowUp.Closed != RebuildClosedResolved {
		t.Fatalf("follow-up %+v", closed.FollowUp)
	}
	f.later(time.Hour)
	f.standard(fwImageA(true))
	f.later(time.Hour)
	f.standard()
	after := f.record()
	if len(f.gh.runReads) != 1 || !reflect.DeepEqual(after.FollowUp, closed.FollowUp) || !reflect.DeepEqual(after.Run, closed.Run) {
		t.Errorf("%d runs read; follow-up %+v, was %+v", len(f.gh.runReads), after.FollowUp, closed.FollowUp)
	}
}

// Following a request up does not change what it covers: the same unit,
// commit and pairs are not requested again once it is closed, for whatever
// reason.
func TestRebuildFollow_CoverageIsNotChanged(t *testing.T) {
	for name, tc := range map[string]struct {
		run    func(f *rbFixture)
		closed RebuildClosed
	}{
		"resolved":  {func(f *rbFixture) { f.later(time.Hour); f.bare(fwImage('c')) }, RebuildClosedResolved},
		"remaining": {func(f *rbFixture) { f.later(time.Hour); f.bare(fwHolding(fwImage('c'), "CVE-A")) }, RebuildClosedRemaining},
		"expired":   {func(f *rbFixture) { f.later(15 * 24 * time.Hour); f.standard(fwImageA(true)) }, RebuildClosedExpired},
	} {
		f := newRBFixture(t)
		f.gh.dispatchRes = fwRun42
		f.standard(fwImageA(true))
		tc.run(f)
		if r := f.record(); r.FollowUp.Closed != tc.closed {
			t.Errorf("%s: closed as %q", name, r.FollowUp.Closed)
		}
		for i := 0; i < 2; i++ {
			f.later(time.Hour)
			u := only(t, f.standard(fwImageA(true)))
			if u.Status != RebuildTriggered || u.RecordID != "rb-1" || !u.Covered || len(f.gh.dispatched) != 1 {
				t.Errorf("%s: cycle %d: unit %+v, %d requests", name, i+1, u, len(f.gh.dispatched))
			}
		}
		if r := f.record(); !r.Covered || r.Request != RebuildRequestAccepted {
			t.Errorf("%s: record %+v", name, r)
		}
	}

	// A request that was superseded: the pairs of both stay covered.
	f := newRBFixture(t)
	f.standard(fwImageA(true))
	plan2 := func() (Plan, map[string]ImageOrigin, []RebuildMapping) {
		plan, origins, ms := rbStandard()
		plan.DockerfileItems[0].Entities[0].CurrentBase.ManifestDigest = rbBaseDigest('2')
		return plan, origins, ms
	}
	f.later(time.Hour)
	plan, origins, ms := plan2()
	f.images = []ImageInput{fwImageA(true)}
	if u := only(t, f.runCtx(context.Background(), plan, origins, ms)); u.RecordID != "rb-2" || len(f.gh.dispatched) != 2 {
		t.Fatalf("second request: %+v", u)
	}
	f.later(time.Hour)
	f.images = []ImageInput{fwImageA(true)}
	f.runCtx(context.Background(), plan, origins, ms)
	if recs := f.records(); recs[0].FollowUp == nil || recs[0].FollowUp.Closed != RebuildClosedSuperseded {
		t.Fatalf("the first request: %+v", recs[0].FollowUp)
	}
	f.later(time.Hour)
	f.standard(fwImageA(true))
	f.images = []ImageInput{fwImageA(true)}
	f.runCtx(context.Background(), plan, origins, ms)
	if len(f.gh.dispatched) != 2 {
		t.Errorf("%d requests: a pair covered by a closed request was requested again", len(f.gh.dispatched))
	}
	for _, r := range f.records() {
		if !r.Covered {
			t.Errorf("record %s no longer covers its pairs", r.ID)
		}
	}
}

// A request whose unit is not among the cycle's candidates is reported from
// its record when the run ended or the progress changed, and not again once
// what was returned was delivered.
func TestRebuildFollow_NewsOfRecordsWithoutAnItem(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	res := f.standard(fwImageA(true))
	deliver := func(res RebuildStageResult) map[string]string {
		t.Helper()
		reported := RebuildReported(res.Units)
		if err := MarkRebuildsDelivered(f.dir, reported); err != nil {
			t.Fatal(err)
		}
		return reported
	}
	deliver(res)

	// A run that is going says nothing.
	f.later(time.Hour)
	if res := f.bare(fwImageA(true)); len(res.Units) != 0 {
		t.Fatalf("a run that is going: %+v", res.Units)
	}

	// The run ended.
	f.later(time.Hour)
	f.gh.runs = map[int64]github.WorkflowRun{42: {ID: 42, Status: "completed", Conclusion: "success"}}
	res = f.bare(fwImageA(true))
	u := only(t, res)
	if !u.RecordOnly || u.RecordID != "rb-1" || u.Run == nil || u.Run.State != RebuildRunSuccess || u.Progress != nil {
		t.Fatalf("the run ended: %+v", u)
	}
	if got := RebuildReported(res.Units)["rb-1"]; got != "accepted||success|" {
		t.Errorf("reported %q", got)
	}
	// Not delivered: reported again.
	f.later(time.Hour)
	res = f.bare(fwImageA(true))
	if u := only(t, res); u.RecordID != "rb-1" {
		t.Fatalf("not delivered: %+v", u)
	}
	deliver(res)
	f.later(time.Hour)
	if res := f.bare(fwImageA(true)); len(res.Units) != 0 {
		t.Fatalf("delivered: %+v", res.Units)
	}

	// The progress changed.
	f.later(time.Hour)
	res = f.bare(fwImage('c'))
	u = only(t, res)
	if !u.RecordOnly || u.Progress == nil || u.Progress.Phase != RebuildPhaseResolved || u.FollowUp == nil || u.FollowUp.Closed != RebuildClosedResolved {
		t.Fatalf("the progress changed: %+v", u)
	}
	if got := RebuildReported(res.Units)["rb-1"]; got != "accepted||success|resolved:1/0" {
		t.Errorf("reported %q", got)
	}
	deliver(res)
	f.later(time.Hour)
	if res := f.bare(fwImage('c')); len(res.Units) != 0 {
		t.Errorf("after the delivery of the progress: %+v", res.Units)
	}
}

// An intent whose notification carried the answer is settled from what was
// noted of it, whether that is written in the short or the long form.
func TestRebuildFollow_IntentRecoveredFromTheLongForm(t *testing.T) {
	for name, tc := range map[string]struct {
		reported string
		request  RebuildRequestState
		reason   Reason
		covered  bool
	}{
		"accepted":         {"accepted||success|resolved:3/0", RebuildRequestAccepted, "", true},
		"accepted, short":  {"accepted|", RebuildRequestAccepted, "", true},
		"refused":          {"refused|rebuild_forbidden||", RebuildRequestRefused, ReasonRebuildForbidden, false},
		"refused, long":    {"refused|rebuild_forbidden|failure|resolved:1/0", RebuildRequestRefused, ReasonRebuildForbidden, false},
		"noted as unknown": {"unknown|rebuild_outcome_unknown||", RebuildRequestUnknown, ReasonRebuildOutcomeUnknown, true},
	} {
		f := newRBFixture(t)
		r := fwAccepted("build.yml", 0, f.now.Add(-time.Hour))
		r.Request, r.Reported = RebuildRequestIntent, tc.reported
		f.seed(r)
		f.bare(fwImageA(true))
		got := f.record()
		if got.Request != tc.request || got.Reason != tc.reason || got.Covered != tc.covered || got.Detail == "" {
			t.Errorf("%s: record %+v", name, got)
		}
		if len(f.gh.dispatched) != 0 {
			t.Errorf("%s: a request was made", name)
		}
	}
}

// rbCountingStore counts the saves.
type rbCountingStore struct {
	RebuildStore
	saves int
}

func (s *rbCountingStore) Save(f RebuildStoreFile) error {
	s.saves++
	return s.RebuildStore.Save(f)
}

// The follow-up saves the records once, with the run and the follow-up in
// them; a save that fails is reported once.
func TestRebuildFollow_RecordsAreSavedOnce(t *testing.T) {
	f := newRBFixture(t)
	cs := &rbCountingStore{RebuildStore: f.dir}
	f.store = cs
	f.seed(fwAccepted("build.yml", 42, f.now.Add(-time.Hour)))
	f.bare(fwImageA(true))
	if cs.saves != 1 {
		t.Errorf("%d saves", cs.saves)
	}
	data, err := os.ReadFile(filepath.Join(f.dir.Dir, "rebuilds.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"run": {`, `"follow_up": {`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("the saved records do not hold %s:\n%s", key, data)
		}
	}

	// Nothing open to follow up: nothing is saved.
	f = newRBFixture(t)
	cs = &rbCountingStore{RebuildStore: f.dir}
	f.store = cs
	done := fwAccepted("build.yml", 42, f.now.Add(-time.Hour))
	closedAt := f.now.Add(-time.Minute)
	done.FollowUp = &RebuildFollowUp{CheckedAt: closedAt, Closed: RebuildClosedResolved, ClosedAt: &closedAt}
	f.seed(done)
	f.bare(fwImageA(true))
	if cs.saves != 0 || len(f.gh.runReads) != 0 {
		t.Errorf("a closed request: %d saves, %d runs read", cs.saves, len(f.gh.runReads))
	}

	// A failing save: reported once, however many saves are tried.
	f = newRBFixture(t)
	f.seed(fwAccepted("wf-1.yml", 42, f.now.Add(-time.Hour)))
	f.store = &failingStore{RebuildStore: f.dir, failFrom: 1}
	plan, origins, _ := rbSeven()
	res := f.runCtx(context.Background(), plan, origins, []RebuildMapping{rbMapping(fwWorkload, "wf-1.yml"), rbMapping(fwWorkload, "wf-2.yml"), rbMapping(fwWorkload, "wf-3.yml")})
	n := 0
	for _, p := range res.Problems {
		if p.Reason == ReasonRebuildRecordsUnsaved {
			n++
		}
	}
	if n != 1 || len(res.Problems) != 1 || len(f.gh.dispatched) != 0 {
		t.Errorf("problems %+v, dispatched %v", res.Problems, f.gh.dispatched)
	}
	if r := f.records()[0]; r.FollowUp != nil {
		t.Errorf("the follow-up was saved: %+v", r.FollowUp)
	}
}

// The part of a plan the fingerprint takes from the run and the progress.
func TestFingerprint_RebuildFollowUp(t *testing.T) {
	plan, _, _ := rbStandard()
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	unit := RebuildUnit{Key: "k", Items: []string{"df1"}, Status: RebuildTriggered, RunID: 9, RecordID: "rb-1", RequestedAt: &at, PlanCommit: rbCommit}
	with := func(mod func(u *RebuildUnit)) string {
		u := unit
		mod(&u)
		p := plan
		p.Rebuilds = []RebuildUnit{u}
		return Fingerprint(p)
	}
	plain := with(func(u *RebuildUnit) {})
	ending := func(phase RebuildPhase, gone, remaining int, when time.Time) *RebuildProgress {
		return &RebuildProgress{Phase: phase, Gone: gone, Remaining: remaining, At: when}
	}

	// A follow-up that is open says nothing, whatever it looked at.
	same := map[string]func(u *RebuildUnit){
		"a run that was never read": func(u *RebuildUnit) {},
		"a run that is going":       func(u *RebuildUnit) { u.Run = &RebuildRun{State: RebuildRunRunning, CheckedAt: at} },
		"another time of a read of a run that is going": func(u *RebuildUnit) {
			u.Run = &RebuildRun{State: RebuildRunRunning, CheckedAt: at.Add(time.Hour), Attempt: 3, HeadBranch: "main"}
		},
		"a follow-up that is open": func(u *RebuildUnit) {
			u.FollowUp = &RebuildFollowUp{CheckedAt: at, Workloads: []RebuildWorkloadCheck{
				{Workload: "w", Images: RebuildImagesReplaced, Gone: []RebuildFinding{{VulnID: "CVE-1", Name: "libc"}}},
			}}
		},
	}
	for name, mod := range same {
		if got := with(mod); got != plain {
			t.Errorf("%s changed the fingerprint", name)
		}
	}
	// The times of the reads change nothing.
	ended := with(func(u *RebuildUnit) { u.Run = &RebuildRun{State: RebuildRunSuccess, CheckedAt: at} })
	if got := with(func(u *RebuildUnit) { u.Run = &RebuildRun{State: RebuildRunSuccess, CheckedAt: at.Add(time.Hour)} }); got != ended {
		t.Error("the time of a read changed the fingerprint")
	}
	resolved := with(func(u *RebuildUnit) { u.Progress = ending(RebuildPhaseResolved, 2, 0, at) })
	if got := with(func(u *RebuildUnit) {
		u.Progress = ending(RebuildPhaseResolved, 2, 0, at.Add(time.Hour))
		u.FollowUp = &RebuildFollowUp{CheckedAt: at.Add(time.Hour)}
		u.Run = &RebuildRun{State: RebuildRunRunning, CheckedAt: at.Add(time.Hour)}
	}); got != resolved {
		t.Error("the time of an ending or of a check changed the fingerprint")
	}

	differs := map[string]string{
		"a run that ended":  ended,
		"a run that failed": with(func(u *RebuildUnit) { u.Run = &RebuildRun{State: RebuildRunFailure} }),
		"resolved":          resolved,
		"another count":     with(func(u *RebuildUnit) { u.Progress = ending(RebuildPhaseResolved, 3, 0, at) }),
		"remaining":         with(func(u *RebuildUnit) { u.Progress = ending(RebuildPhaseRemaining, 2, 1, at) }),
		"expired":           with(func(u *RebuildUnit) { u.Progress = ending(RebuildPhaseExpired, 0, 0, at) }),
		"a run that ended and an ending": with(func(u *RebuildUnit) {
			u.Run, u.Progress = &RebuildRun{State: RebuildRunSuccess}, ending(RebuildPhaseResolved, 2, 0, at)
		}),
	}
	seen := map[string]string{plain: "plain"}
	for name, fp := range differs {
		if other, dup := seen[fp]; dup {
			t.Errorf("%s has the fingerprint of %s", name, other)
		}
		seen[fp] = name
	}
}

// check returns the follow-up check of the workload of the only record.
func (f *rbFixture) check(workload string) RebuildWorkloadCheck {
	f.t.Helper()
	r := f.record()
	if r.FollowUp == nil {
		f.t.Fatalf("no follow-up: %+v", r)
	}
	for _, c := range r.FollowUp.Workloads {
		if c.Workload == workload {
			return c
		}
	}
	f.t.Fatalf("no check of %s in %+v", workload, r.FollowUp.Workloads)
	return RebuildWorkloadCheck{}
}

// fwNodeRuntime is the image with Node.js in the package lists of its scan.
func fwNodeRuntime(im ImageInput) ImageInput {
	im.Scan.Packages = append(im.Scan.Packages, scanner.ResultPackages{
		Class: inventory.ClassLang, Type: "node-runtime", Packages: []scanner.Package{{Name: "Node.js", Version: "22.2.0"}},
	})
	return im
}

// fwUbuntu is the image of another OS family, whose scan lists the packages of
// that family only.
func fwUbuntu(im ImageInput) ImageInput {
	im.Scan.OSFamily = "ubuntu"
	im.Scan.Packages = []scanner.ResultPackages{{Class: inventory.ClassOS, Type: "ubuntu"}}
	return im
}

// fwRuntimePlan is a plan with one workload running the image A, whose
// request is made for a finding of the Node.js runtime.
func fwRuntimePlan() (Plan, map[string]ImageOrigin, []RebuildMapping) {
	e := rbEntity("ghcr.io/ex/app:1", 'a', "app", '1')
	e.RebuildRuntimes = []RuntimeRebuild{{Package: "Node.js", Installed: "22.1.0", BaseVersion: "22.2.0", Disappearing: []string{"CVE-R"}}}
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", e)}}
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry}
	return plan, origins, []RebuildMapping{rbMapping(fwWorkload, "build.yml")}
}

func (f *rbFixture) cycleOf(plan Plan, origins map[string]ImageOrigin, ms []RebuildMapping, imgs ...ImageInput) RebuildStageResult {
	f.t.Helper()
	f.images = imgs
	return f.runCtx(context.Background(), plan, origins, ms)
}

// fwRuntimeHolding is the image A of fwRuntimePlan as the request was made on
// it: the scan lists Node.js at the version recorded and has the finding.
func fwRuntimeHolding() ImageInput {
	im := fwImage('a')
	im.Scan.Packages = append(im.Scan.Packages, scanner.ResultPackages{
		Class: inventory.ClassLang, Type: "node-runtime", Packages: []scanner.Package{{Name: "Node.js", Version: "22.1.0"}},
	})
	im.Scan.Findings = []scanner.Finding{{VulnID: "CVE-R", Package: "Node.js", InstalledVer: "22.1.0", Type: "node-runtime", Class: inventory.ClassLang}}
	return im
}

// An image that replaced the earlier one tells nothing of a runtime finding
// unless the runtime is in its package lists and was checked.
func TestRebuildFollow_RuntimeFindingNeedsTheRuntimeInTheScan(t *testing.T) {
	plan, origins, ms := fwRuntimePlan()
	for name, tc := range map[string]struct {
		image      ImageInput
		unverified bool
	}{
		"no trace of the runtime": {fwImage('c'), true},
		"the runtime is listed":   {fwNodeRuntime(fwImage('c')), false},
		"the runtime was not checked": {func() ImageInput {
			im := fwImage('c')
			im.Scan.RuntimeUnchecked = []string{"Node.js"}
			return im
		}(), true},
		"another runtime is listed": {func() ImageInput {
			im := fwImage('c')
			im.Scan.Packages = append(im.Scan.Packages, scanner.ResultPackages{
				Class: inventory.ClassLang, Type: "python-runtime", Packages: []scanner.Package{{Name: "Python", Version: "3.12.1"}}})
			return im
		}(), true},
	} {
		f := newRBFixture(t)
		f.cycleOf(plan, origins, ms, fwRuntimeHolding())
		f.later(time.Hour)
		f.cycleOf(Plan{}, nil, ms, tc.image)
		c, r := f.check(fwWorkload), f.record()
		if c.Images != RebuildImagesReplaced {
			t.Fatalf("%s: images %q", name, c.Images)
		}
		if tc.unverified {
			if len(c.Unverified) != 1 || len(c.Gone) != 0 || len(c.Remaining) != 0 || r.FollowUp.Closed != "" || r.progress() != nil {
				t.Errorf("%s: check %+v, closed %q", name, c, r.FollowUp.Closed)
			}
			continue
		}
		if len(c.Gone) != 1 || !c.Gone[0].Runtime || len(c.Unverified) != 0 || r.FollowUp.Closed != RebuildClosedResolved {
			t.Errorf("%s: check %+v, closed %q", name, c, r.FollowUp.Closed)
		}
	}

	// The runtime is listed in a later cycle: the finding is judged then.
	f := newRBFixture(t)
	f.cycleOf(plan, origins, ms, fwRuntimeHolding())
	f.later(time.Hour)
	f.cycleOf(Plan{}, nil, ms, fwImage('c'))
	f.later(time.Hour)
	f.cycleOf(Plan{}, nil, ms, fwNodeRuntime(fwImage('c')))
	if r := f.record(); r.FollowUp.Closed != RebuildClosedResolved || r.progress() == nil || r.progress().Gone != 1 {
		t.Errorf("judged later: %+v", r.FollowUp)
	}
}

// An image of another OS family lists no packages of the family the finding
// was recorded for, so it cannot show the finding gone.
func TestRebuildFollow_OtherOSFamilyDoesNotShowAFindingGone(t *testing.T) {
	for name, im := range map[string]ImageInput{
		"the same package list": fwUbuntu(fwImage('c')),
		"the same vulnerability of the new OS": func() ImageInput {
			i := fwUbuntu(fwImage('c'))
			i.Scan.Findings = []scanner.Finding{{VulnID: "CVE-A", Package: "libc", Class: inventory.ClassOS, Type: "ubuntu"}}
			return i
		}(),
		"a package list of both OS families": func() ImageInput {
			i := fwImage('c')
			i.Scan.Packages = append(i.Scan.Packages, fwUbuntu(fwImage('c')).Scan.Packages...)
			return i
		}(),
		"the family not identified, its packages": func() ImageInput { i := fwUbuntu(fwImage('c')); i.Scan.OSFamily = ""; return i }(),
	} {
		f := newRBFixture(t)
		f.standard(fwImageA(true))
		f.later(time.Hour)
		f.bare(im)
		c, r := f.check(fwWorkload), f.record()
		want := name == "a package list of both OS families" // the debian list is there too
		if want {
			if len(c.Gone) != 1 || r.FollowUp.Closed != RebuildClosedResolved {
				t.Errorf("%s: check %+v, closed %q", name, c, r.FollowUp.Closed)
			}
			continue
		}
		if len(c.Unverified) != 1 || len(c.Gone) != 0 || len(c.Remaining) != 0 || r.FollowUp.Closed != "" || r.progress() != nil {
			t.Errorf("%s: check %+v, closed %q, progress %+v", name, c, r.FollowUp.Closed, r.progress())
		}
	}
}

// fwTwoWorkloadPlan is a plan with the workloads app and worker, which run the
// images A and B, both expected to lose the finding CVE-A.
func fwTwoWorkloadPlan() (Plan, map[string]ImageOrigin, []RebuildMapping) {
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1",
		rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")),
		rbEntity("ghcr.io/ex/worker:1", 'b', "worker", '1', rbGone("CVE-A", "libc")),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/worker:1", 'b'): ImageFromRegistry,
	}
	return plan, origins, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")}
}

// A finding that remains in one workload and cannot be judged in the other
// keeps the follow-up open; it is counted once, as remaining. It closes once
// both can judge it.
func TestRebuildFollow_SharedFindingRemainingAndUnverified(t *testing.T) {
	f := newRBFixture(t)
	plan, origins, ms := fwTwoWorkloadPlan()
	first := f.cycleOf(plan, origins, ms, fwImageA(true), fwHolding(fwImage('b', "worker"), "CVE-A"))
	if err := MarkRebuildsDelivered(f.dir, RebuildReported(first.Units)); err != nil {
		t.Fatal(err)
	}

	f.later(time.Hour)
	res := f.cycleOf(Plan{}, nil, ms, fwHolding(fwImage('c'), "CVE-A"), fwUnanalysed(fwImage('d', "worker")))
	if r := f.record(); r.FollowUp.Closed != "" || r.progress() != nil || len(res.Units) != 0 || r.reportState() != "accepted|" {
		t.Fatalf("the other workload cannot judge it: closed %q, progress %+v, news %+v", r.FollowUp.Closed, r.progress(), res.Units)
	}

	f.later(time.Hour)
	u := only(t, f.cycleOf(Plan{}, nil, ms, fwHolding(fwImage('c'), "CVE-A"), fwImage('d', "worker")))
	if r := f.record(); r.FollowUp.Closed != RebuildClosedRemaining || !u.RecordOnly ||
		!reflect.DeepEqual(u.Progress, &RebuildProgress{Phase: RebuildPhaseRemaining, Remaining: 1, At: f.now}) {
		t.Errorf("both judged it: closed %q, unit %+v", r.FollowUp.Closed, u)
	}
}

// fwHoldingPkg is the image with the finding of vuln in the OS package.
func fwHoldingPkg(im ImageInput, vuln, pkg string) ImageInput {
	im.Scan.Findings = append(im.Scan.Findings, scanner.Finding{VulnID: vuln, Package: pkg, InstalledVer: "1", Class: inventory.ClassOS, Type: "debian"})
	return im
}

// A cycle that cannot judge a finding of images it judged before says nothing
// of it: the check of the cycle shows it unverified, the request stays open and
// nothing is reported, in that cycle and in the one that judges it again.
func TestRebuildFollow_ScanThatCannotRepeatAJudgement(t *testing.T) {
	f := newRBFixture(t)
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1",
		rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")),
		rbEntity("ghcr.io/ex/worker:1", 'b', "worker", '1', rbGone("CVE-W", "zlib")),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/worker:1", 'b'): ImageFromRegistry,
	}
	ms := []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")}
	worker := func(c byte) ImageInput { return fwHoldingPkg(fwImage(c, "worker"), "CVE-W", "zlib") }
	deliver := func(res RebuildStageResult) {
		t.Helper()
		if err := MarkRebuildsDelivered(f.dir, RebuildReported(res.Units)); err != nil {
			t.Fatal(err)
		}
	}
	deliver(f.cycleOf(plan, origins, ms, fwImageA(true), worker('b')))
	state := f.record().reportState()

	// The app was replaced and its finding is not in the new image; the worker
	// is as it was.
	f.later(time.Hour)
	res := f.cycleOf(Plan{}, nil, ms, fwImage('c'), worker('b'))
	app := f.check("compose/p/app")
	if app.Images != RebuildImagesReplaced || len(app.Gone) != 1 || f.record().FollowUp.Closed != "" || len(res.Units) != 0 || f.record().reportState() != state {
		t.Fatalf("cycle 2: check %+v, news %+v", app, res.Units)
	}

	// The scan of the same image lists no packages this time.
	f.later(time.Hour)
	res = f.cycleOf(Plan{}, nil, ms, fwUnanalysed(fwImage('c')), worker('b'))
	app = f.check("compose/p/app")
	if app.Images != RebuildImagesReplaced || len(app.Gone) != 0 || len(app.Remaining) != 0 || len(app.Unverified) != 1 {
		t.Fatalf("cycle 3: check %+v", app)
	}
	if r := f.record(); r.FollowUp.Closed != "" || r.reportState() != state || len(res.Units) != 0 {
		t.Errorf("cycle 3: closed %q, state %q, was %q; news %+v", r.FollowUp.Closed, r.reportState(), state, res.Units)
	}

	// Judged again.
	f.later(time.Hour)
	res = f.cycleOf(Plan{}, nil, ms, fwImage('c'), worker('b'))
	app = f.check("compose/p/app")
	if len(app.Gone) != 1 || len(app.Unverified) != 0 || f.record().FollowUp.Closed != "" || len(res.Units) != 0 || f.record().reportState() != state {
		t.Errorf("cycle 4: check %+v, news %+v", app, res.Units)
	}

	// The worker is replaced too: the request closes, and the ending is news.
	f.later(time.Hour)
	u := only(t, f.cycleOf(Plan{}, nil, ms, fwImage('c'), fwImage('d', "worker")))
	if r := f.record(); r.FollowUp.Closed != RebuildClosedResolved || !u.RecordOnly ||
		!reflect.DeepEqual(u.Progress, &RebuildProgress{Phase: RebuildPhaseResolved, Gone: 2, At: f.now}) {
		t.Errorf("cycle 5: closed %q, unit %+v", r.FollowUp.Closed, u)
	}
}

// A workload that is not seen, or one of whose images was not scanned, is
// recorded as that, with nothing judged. It does not close the request and
// nothing is reported; the next cycle that can look closes it.
func TestRebuildFollow_CycleThatCannotLook(t *testing.T) {
	for name, cannot := range map[string][]ImageInput{
		"the workload is not seen": {fwImage('a', "other")},
		"an image is not scanned": {func() ImageInput {
			im := fwImage('c')
			im.Scan.Err = errors.New("scan failed")
			return im
		}()},
	} {
		f := newRBFixture(t)
		res := f.standard(fwImageA(true))
		if err := MarkRebuildsDelivered(f.dir, RebuildReported(res.Units)); err != nil {
			t.Fatal(err)
		}
		state := f.record().reportState()

		f.later(time.Hour)
		res = f.bare(cannot...)
		c, r := f.check(fwWorkload), f.record()
		if len(c.Gone) != 0 || len(c.Remaining) != 0 || len(c.Unverified) != 0 || len(c.Entities) != 0 || r.FollowUp.Closed != "" ||
			(c.Images != RebuildImagesAbsent && c.Images != RebuildImagesUnscanned) {
			t.Fatalf("%s: check %+v, closed %q", name, c, r.FollowUp.Closed)
		}
		if r.reportState() != state || len(res.Units) != 0 {
			t.Errorf("%s: state %q, was %q; news %+v", name, r.reportState(), state, res.Units)
		}

		f.later(time.Hour)
		u := only(t, f.bare(fwImage('c')))
		if r := f.record(); r.FollowUp.Closed != RebuildClosedResolved || !u.RecordOnly || u.Progress == nil || u.Progress.Phase != RebuildPhaseResolved {
			t.Errorf("%s: the next cycle: closed %q, unit %+v", name, r.FollowUp.Closed, u)
		}
	}
}

// An image the cycle that made the request saw the workload run, which a later
// cycle sees running under another name, keeps the follow-up open: the cycle may not have told whose it
// is, so the findings are not said to be gone. Once it runs nowhere, the
// follow-up ends.
func TestRebuildFollow_EarlierImageRunningUnderAnotherName(t *testing.T) {
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	first := f.standard(fwImageA(true))
	if err := MarkRebuildsDelivered(f.dir, RebuildReported(first.Units)); err != nil {
		t.Fatal(err)
	}

	f.later(time.Hour)
	res := f.bare(fwImage('c'), fwHolding(fwImage('a', "stray"), "CVE-A"))
	r := f.record()
	want := RebuildWorkloadCheck{Workload: fwWorkload, Images: RebuildImagesReplacing, Entities: []string{fwC}}
	if got := f.check(fwWorkload); !reflect.DeepEqual(got, want) || r.FollowUp.Closed != "" || len(res.Units) != 0 {
		t.Fatalf("the earlier image runs elsewhere: check %+v, closed %q, units %+v", got, r.FollowUp.Closed, res.Units)
	}

	f.later(time.Hour)
	u := only(t, f.bare(fwImage('c')))
	if r := f.record(); r.FollowUp.Closed != RebuildClosedResolved || u.Progress == nil || u.Progress.Phase != RebuildPhaseResolved {
		t.Errorf("it runs nowhere: closed %q, unit %+v", r.FollowUp.Closed, u)
	}
}

// Once reading a run is stopped by the rate limit, the write budget or the
// time of the stage, the runs left are not read, nothing is requested and the
// unit the cycle would have started with is still the next one.
func TestRebuildFollow_StoppedRunReadKeepsTheCycleFromRequesting(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(g *rbGitHub, cancel func())
	}{
		"rate limited": {func(g *rbGitHub, _ func()) {
			g.runErr = map[int64]error{5: &github.RateLimitedError{RetryAfter: time.Minute}}
		}},
		"requests used up": {func(g *rbGitHub, _ func()) { g.runErr = map[int64]error{5: github.ErrBudgetExhausted} }},
		"time ran out": {func(g *rbGitHub, cancel func()) {
			g.onRun = func(int64) error { cancel(); return context.Canceled }
		}},
	} {
		f := newRBFixture(t)
		other := fwAccepted("other.yml", 5, f.now.Add(-time.Hour))
		f.seed(other, fwAccepted("third.yml", 6, f.now.Add(-time.Hour)))
		ctx, cancel := context.WithCancel(context.Background())
		tc.setup(f.gh, cancel)
		plan, origins, ms := rbStandard()
		f.images = []ImageInput{fwImageA(true)}
		res := f.runCtx(ctx, plan, origins, ms)
		cancel()
		var unit RebuildUnit
		for _, u := range res.Units {
			if !u.RecordOnly {
				unit = u
			}
		}
		if unit.Status != RebuildDeferred || unit.Reason != ReasonRebuildNotSent || unit.RecordID != "" {
			t.Errorf("%s: the candidate: %+v", name, unit)
		}
		if len(f.gh.dispatched) != 0 || f.gh.refs != 0 || !reflect.DeepEqual(f.gh.runReads, []int64{5}) {
			t.Errorf("%s: dispatched %v, heads read %d, runs read %v", name, f.gh.dispatched, f.gh.refs, f.gh.runReads)
		}
		file, _, err := f.dir.Load()
		if err != nil || file.Cursor != "" || len(file.Records) != 2 {
			t.Errorf("%s: cursor %q, %d records, err %v", name, file.Cursor, len(file.Records), err)
		}
		for _, r := range file.Records {
			if r.FollowUp == nil || !r.FollowUp.CheckedAt.Equal(f.now) {
				t.Errorf("%s: the images of %s were not compared: %+v", name, r.ID, r.FollowUp)
			}
		}
	}

	// The time ran out before the follow-up started.
	f := newRBFixture(t)
	f.seed(fwAccepted("other.yml", 5, f.now.Add(-time.Hour)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	plan, origins, ms := rbStandard()
	f.images = []ImageInput{fwImageA(true)}
	res := f.runCtx(ctx, plan, origins, ms)
	var unit RebuildUnit
	for _, u := range res.Units {
		if !u.RecordOnly {
			unit = u
		}
	}
	file, _, err := f.dir.Load()
	if err != nil || unit.Status != RebuildDeferred || unit.Reason != ReasonRebuildNotSent || len(f.gh.runReads) != 0 || len(f.gh.dispatched) != 0 ||
		file.Cursor != "" || len(file.Records) != 1 || file.Records[0].FollowUp == nil || !file.Records[0].FollowUp.CheckedAt.Equal(f.now) {
		t.Errorf("done context: unit %+v, runs read %v, cursor %q, records %+v, err %v", unit, f.gh.runReads, file.Cursor, file.Records, err)
	}
}

// A plan whose rebuild units have no run that ended and no progress has the
// fingerprint it had before the follow-up existed. The value was computed by
// the code as it was then.
func TestFingerprint_UnchangedWithoutRunAndProgress(t *testing.T) {
	const before = "89e30b1dab5d52abba21ef7bddec2bd09f9e61bc2d92031ee3b21e8ae733cfcc"
	plan, _, _ := rbStandard()
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	plan.Rebuilds = []RebuildUnit{
		{Key: "ex/app:build.yml@main", Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main", Items: []string{"df1"}, Status: RebuildTriggered,
			RecordID: "rb-1", RequestedAt: &at, Request: RebuildRequestAccepted, RunID: 9, RunURL: "https://github.com/ex/app/actions/runs/9", PlanCommit: rbCommit},
		{Key: "ex/app:web.yml@main", Repository: "ex/app", Workflow: "web.yml", BaseBranch: "main", Items: []string{"df1"}, Status: RebuildRefused, Reason: ReasonRebuildForbidden,
			RecordID: "rb-2", RequestedAt: &at, Request: RebuildRequestRefused, PlanCommit: rbCommit},
		{Key: "ex/app:old.yml@main", Status: RebuildTriggered, RunID: 3, RecordID: "rb-3", RecordOnly: true},
	}
	if got := Fingerprint(plan); got != before {
		t.Errorf("fingerprint %s, was %s", got, before)
	}

	// A run that has not ended and a follow-up that is open do not change it.
	plan.Rebuilds[0].Run = &RebuildRun{State: RebuildRunRunning, CheckedAt: at}
	plan.Rebuilds[0].FollowUp = &RebuildFollowUp{CheckedAt: at}
	if got := Fingerprint(plan); got != before {
		t.Errorf("with a run that is going: %s", got)
	}
	// A run that ended, or an ending, does.
	plan.Rebuilds[0].Run = &RebuildRun{State: RebuildRunFailure, CheckedAt: at}
	if got := Fingerprint(plan); got == before {
		t.Error("a run that ended does not change the fingerprint")
	}
	plan.Rebuilds[0].Run = nil
	plan.Rebuilds[0].Progress = &RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: at}
	if got := Fingerprint(plan); got == before {
		t.Error("a progress does not change the fingerprint")
	}
}

// fwPullAgainItem is the item of the image A whose floating tag points at
// content that does not have the finding CVE-A.
func fwPullAgainItem() Item {
	return Item{
		Key: "ghcr.io/ex/app:1|" + rbEntityKey('a'), Kind: TagFloating, Category: CategoryPullAgain,
		Candidate: &ImageState{Ref: "ghcr.io/ex/app:1", ManifestDigest: rbBaseDigest('2')},
		Comparison: &VerificationResult{Comparable: true, Verdicts: []VulnVerdict{{
			VulnID: "CVE-A", Package: PackageCoord{Ecosystem: inventory.EcosystemDebian, Class: inventory.ClassOS, Name: "libc"}, Outcome: OutcomeResolved,
		}}},
	}
}

// When the notification of the ending was not delivered, the ending is
// reported from the record in a later cycle that has no unit of the plan for
// the request, with the time it ended.
func TestRebuildFollow_EndingNotDelivered(t *testing.T) {
	f := newRBFixture(t)
	f.standard(fwImageA(true))
	f.later(time.Hour)
	closedAt := f.now
	res := f.bare(fwImage('c'))
	if u := only(t, res); !u.RecordOnly || u.Progress == nil || u.Progress.Phase != RebuildPhaseResolved {
		t.Fatalf("closing cycle: %+v", res.Units)
	}

	// Not delivered: the next cycle reports it again.
	f.later(time.Hour)
	u := only(t, f.bare(fwImage('c')))
	if !u.RecordOnly || !reflect.DeepEqual(u.Progress, &RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: closedAt}) || u.FollowUp.Closed != RebuildClosedResolved {
		t.Errorf("a cycle later: %+v", u)
	}

	// Delivered: it is not reported again.
	if err := MarkRebuildsDelivered(f.dir, RebuildReported([]RebuildUnit{u})); err != nil {
		t.Fatal(err)
	}
	f.later(time.Hour)
	if res := f.bare(fwImage('c')); len(res.Units) != 0 {
		t.Errorf("after delivery: %+v", res.Units)
	}
}

// The images that still run are the same whatever their tag points at: the
// follow-up does not read the items of the plan, so the same cycle with and
// without them leaves the same record, and nothing is reported.
func TestRebuildFollow_TagPointingAtFixedContent(t *testing.T) {
	var records [2]RebuildRecord
	for i, items := range [][]Item{nil, {fwPullAgainItem()}} {
		f := newRBFixture(t)
		res := f.standard(fwImageA(true))
		if err := MarkRebuildsDelivered(f.dir, RebuildReported(res.Units)); err != nil {
			t.Fatal(err)
		}
		state := f.record().reportState()

		f.later(time.Hour)
		plan, origins, ms := rbStandard()
		plan.Items = items
		f.images = []ImageInput{fwImageA(true)}
		res = f.runCtx(context.Background(), plan, origins, ms)
		// With the item of a pull the plan has no candidate for the image any
		// more, so there is no unit; without it the unit is the request's.
		var u RebuildUnit
		if len(items) == 0 {
			u = only(t, res)
		} else if len(res.Units) != 0 {
			t.Fatalf("items %d: units %+v", len(items), res.Units)
		}
		c, r := f.check(fwWorkload), f.record()
		if c.Images != RebuildImagesSame || len(c.Gone) != 0 || len(c.Remaining) != 0 || len(c.Unverified) != 0 || r.FollowUp.Closed != "" {
			t.Errorf("items %d: check %+v, closed %q", len(items), c, r.FollowUp.Closed)
		}
		if u.Progress != nil || u.RecordOnly || r.progress() != nil || r.reportState() != state {
			t.Errorf("items %d: unit %+v, state %q, was %q", len(items), u, r.reportState(), state)
		}
		for _, x := range res.Units {
			if x.RecordOnly {
				t.Errorf("items %d: news %+v", len(items), x)
			}
		}
		records[i] = r
	}
	if !reflect.DeepEqual(records[0], records[1]) {
		t.Errorf("the plan's items changed the record:\n%+v\n%+v", records[0], records[1])
	}
}

// A request whose follow-up closed is not looked at again. When the image that
// was replaced runs again, or an image with other content runs and the plan
// lists a finding for it, nothing is requested, the record stays as it closed,
// and the unit of the plan carries the ending as it was in the cycle that
// closed it, dated by the listing of that cycle.
func TestRebuildFollow_RolledBackImageAfterTheFollowUpClosed(t *testing.T) {
	otherVersion := RebuildPackage{Name: "libc", Version: "2", Class: inventory.ClassOS, Type: "debian", BaseVersion: "3", VulnIDs: []string{"CVE-A"}}
	otherImage := func(im ImageInput) ImageInput { // an image with other content is another entity
		im.Scan.Subject, im.Scan.ScannedKey = fwImage('f').Scan.Subject, fwImage('f').Scan.ScannedKey
		return im
	}
	for name, tc := range map[string]struct {
		entity byte
		pkg    RebuildPackage
		image  ImageInput
	}{
		"the same finding": {'a', rbGone("CVE-A", "libc"), fwImageA(true)},
		"the same vulnerability, another version": {'f', otherVersion, otherImage(func() ImageInput {
			im := fwImageA(false)
			im.Scan.Findings = []scanner.Finding{{VulnID: "CVE-A", Package: "libc", InstalledVer: "2", Class: inventory.ClassOS, Type: "debian"}}
			return im
		}())},
		"only another finding": {'f', rbGone("CVE-Z", "zlib"), otherImage(fwHoldingPkg(fwImageA(false), "CVE-Z", "zlib"))},
	} {
		f := newRBFixture(t)
		plan, origins, ms := rbStandard()
		origins[rbOriginKey("ghcr.io/ex/app:1", 'f')] = ImageFromRegistry
		f.cycleOf(plan, origins, ms, fwImageA(true))
		f.later(time.Hour)
		f.observed = f.now.Add(-10 * time.Minute)
		listed := f.observed
		res := f.cycleOf(Plan{}, nil, ms, fwImage('c'))
		want := &RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: listed}
		if u := only(t, res); f.record().FollowUp.Closed != RebuildClosedResolved || !u.RecordOnly || !reflect.DeepEqual(u.Progress, want) {
			t.Fatalf("%s, cycle 2: unit %+v", name, u)
		}
		if err := MarkRebuildsDelivered(f.dir, RebuildReported(res.Units)); err != nil {
			t.Fatal(err)
		}

		for cycle := 3; cycle <= 4; cycle++ {
			f.later(time.Hour)
			f.observed = f.now.Add(-10 * time.Minute)
			back := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", rbEntity("ghcr.io/ex/app:1", tc.entity, "app", '1', tc.pkg))}}
			u := only(t, f.cycleOf(back, origins, ms, tc.image))
			r := f.record()
			if len(f.gh.dispatched) != 1 || r.Request != RebuildRequestAccepted || !r.Covered || r.FollowUp == nil || r.FollowUp.Closed != RebuildClosedResolved {
				t.Errorf("%s, cycle %d: record %+v, %d requests", name, cycle, r, len(f.gh.dispatched))
			}
			if u.RecordOnly || u.RecordID != r.ID || !reflect.DeepEqual(u.Progress, want) || u.FollowUp == nil || u.FollowUp.Closed != RebuildClosedResolved {
				t.Errorf("%s, cycle %d: unit %+v", name, cycle, u)
			}
		}
	}
}

// A unit that stays in the plan carries the ending in the cycle the follow-up
// ended in and in the cycles after it, always dated by the cycle that ended it.
func TestRebuildFollow_EndingOfAUnitThatStaysInThePlan(t *testing.T) {
	f := newRBFixture(t)
	first := rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")))
	extra := rbEntity("ghcr.io/ex/extra:1", 'e', "extra", '1', rbGone("CVE-E", "zlib"))
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry, rbOriginKey("ghcr.io/ex/extra:1", 'e'): ImageFromRegistry}
	ms := []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/extra", "build.yml")}
	f.cycleOf(Plan{DockerfileItems: []DockerfileItem{first}}, origins, ms, fwImageA(true))

	// The app was replaced and its finding is gone; the plan still has an item
	// for another workload that runs an image of the same workflow.
	f.later(time.Hour)
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", extra)}}
	extraImage := fwHoldingPkg(fwImage('e', "extra"), "CVE-E", "zlib")
	u := only(t, f.cycleOf(plan, origins, ms, fwImage('c'), extraImage))
	r := f.record()
	want := &RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: f.now}
	if r.FollowUp.Closed != RebuildClosedResolved || u.RecordOnly || u.RecordID != r.ID || len(f.gh.dispatched) != 1 || !reflect.DeepEqual(u.Progress, want) {
		t.Fatalf("the closing cycle: closed %q, unit %+v, %d requests", r.FollowUp.Closed, u, len(f.gh.dispatched))
	}

	for i := 0; i < 2; i++ {
		f.later(time.Hour)
		u = only(t, f.cycleOf(plan, origins, ms, fwImage('c'), extraImage))
		if u.RecordOnly || !reflect.DeepEqual(u.Progress, want) || u.FollowUp == nil || u.FollowUp.Closed != RebuildClosedResolved || len(f.gh.dispatched) != 1 {
			t.Errorf("a later cycle: unit %+v, %d requests", u, len(f.gh.dispatched))
		}
	}
}

// What a cycle tells of an ended request does not change in the cycles after
// it: the plan with the units of the stage has the same fingerprint, the record
// has the same state to report, and nothing is news.
func TestRebuildFollow_EndingIsNotReportedAgain(t *testing.T) {
	fingerprint := func(res RebuildStageResult) string {
		plan, _, _ := rbStandard()
		res.Attach(&plan)
		return Fingerprint(plan)
	}
	deliver := func(f *rbFixture, res RebuildStageResult) {
		t.Helper()
		if err := MarkRebuildsDelivered(f.dir, RebuildReported(res.Units)); err != nil {
			t.Fatal(err)
		}
	}
	noNews := func(res RebuildStageResult) bool {
		for _, u := range res.Units {
			if u.RecordOnly {
				return false
			}
		}
		return len(res.Units) == 1
	}

	// The run failed, and the time ran out.
	f := newRBFixture(t)
	f.gh.dispatchRes = fwRun42
	deliver(f, f.standard(fwImageA(true)))
	made := f.now
	f.later(time.Hour)
	f.gh.runs = map[int64]github.WorkflowRun{42: {ID: 42, Status: "completed", Conclusion: "failure"}}
	deliver(f, f.standard(fwImageA(true)))
	for day := 1; day <= 3; day++ {
		f.later(24 * time.Hour)
		if res := f.standard(fwImageA(true)); !noNews(res) {
			t.Fatalf("day %d: %+v", day, res.Units)
		}
	}
	f.now = made.Add(14 * 24 * time.Hour)
	expiry := f.standard(fwImageA(true))
	if r := f.record(); r.FollowUp.Closed != RebuildClosedExpired || only(t, expiry).Progress == nil {
		t.Fatalf("the cycle of the expiry: %+v, unit %+v", f.record().FollowUp, expiry.Units)
	}
	deliver(f, expiry)
	state := f.record().reportState()
	f.later(time.Hour)
	next := f.standard(fwImageA(true))
	if fingerprint(next) != fingerprint(expiry) || f.record().reportState() != state || !noNews(next) ||
		!reflect.DeepEqual(only(t, next).Progress, only(t, expiry).Progress) {
		t.Errorf("expired: the cycle after differs: fingerprints %v, state %q, was %q, unit %+v, was %+v",
			fingerprint(next) == fingerprint(expiry), f.record().reportState(), state, only(t, next), only(t, expiry))
	}

	// The image was replaced and a finding is still in it; the plan lists it.
	g := newRBFixture(t)
	plan, origins, ms := rbStandard()
	deliver(g, g.cycleOf(plan, origins, ms, fwImageA(true)))
	g.later(time.Hour)
	still := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'c', "app", '1', rbGone("CVE-A", "libc")))}}
	stillOrigins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'c'): ImageFromRegistry}
	cycle := func() RebuildStageResult { return g.cycleOf(still, stillOrigins, ms, fwHolding(fwImage('c'), "CVE-A")) }
	closing := cycle()
	if r := g.record(); r.FollowUp.Closed != RebuildClosedRemaining || only(t, closing).Progress == nil {
		t.Fatalf("the cycle of the ending: %+v, unit %+v", g.record().FollowUp, closing.Units)
	}
	deliver(g, closing)
	state = g.record().reportState()
	g.later(time.Hour)
	next = cycle()
	if fingerprint(next) != fingerprint(closing) || g.record().reportState() != state || !noNews(next) ||
		!reflect.DeepEqual(only(t, next).Progress, only(t, closing).Progress) {
		t.Errorf("remaining: the cycle after differs: fingerprints %v, state %q, was %q", fingerprint(next) == fingerprint(closing), g.record().reportState(), state)
	}
}

// The time an ending carries is when the cycle listed what runs; the time the
// stage ran is when the request closed, and the days a request is followed up
// are counted with the clock of the stage.
func TestRebuildFollow_TimeOfTheListing(t *testing.T) {
	f := newRBFixture(t)
	f.standard(fwImageA(true))
	f.later(time.Hour)
	f.bare(fwImageA(true))
	if r := f.record(); !r.FollowUp.CheckedAt.Equal(f.now) {
		t.Errorf("without a listing time: checked at %v, the stage ran at %v", r.FollowUp.CheckedAt, f.now)
	}

	f.later(time.Hour)
	f.observed = f.now.Add(-30 * time.Minute)
	f.bare(fwImage('c'))
	r := f.record()
	if r.FollowUp.Closed != RebuildClosedResolved || !r.FollowUp.CheckedAt.Equal(f.observed) ||
		r.FollowUp.ClosedAt == nil || !r.FollowUp.ClosedAt.Equal(f.now) {
		t.Fatalf("follow-up %+v", r.FollowUp)
	}
	if p := r.progress(); p == nil || !p.At.Equal(f.observed) {
		t.Errorf("progress %+v, listed at %v", p, f.observed)
	}

	// Fourteen days by the clock of the stage, not by the time of the listing.
	g := newRBFixture(t)
	g.standard(fwImageA(true))
	g.now = g.now.Add(14 * 24 * time.Hour)
	g.observed = g.now.Add(-time.Hour)
	g.standard(fwImageA(true))
	if r := g.record(); r.FollowUp.Closed != RebuildClosedExpired || !r.FollowUp.CheckedAt.Equal(g.observed) {
		t.Errorf("follow-up %+v", r.FollowUp)
	}
}

// A workload that was judged in one cycle and is not seen, or not scanned, in
// the next has nothing judged in the check of the next, and the request stays
// open.
func TestRebuildFollow_JudgedWorkloadThatCannotBeLookedAtLater(t *testing.T) {
	unscanned := fwImage('c')
	unscanned.Scan.Err = errors.New("scan failed")
	for name, later := range map[string][]ImageInput{
		"not seen":    {fwHolding(fwImage('b', "worker"), "CVE-A")},
		"not scanned": {unscanned, fwHolding(fwImage('b', "worker"), "CVE-A")},
	} {
		f := newRBFixture(t)
		plan, origins, ms := fwTwoWorkloadPlan()
		f.cycleOf(plan, origins, ms, fwImageA(true), fwHolding(fwImage('b', "worker"), "CVE-A"))
		f.later(time.Hour)
		f.cycleOf(Plan{}, nil, ms, fwImage('c'), fwHolding(fwImage('b', "worker"), "CVE-A"))
		if c := f.check("compose/p/app"); len(c.Gone) != 1 {
			t.Fatalf("%s: the app was not judged: %+v", name, c)
		}
		f.later(time.Hour)
		f.cycleOf(Plan{}, nil, ms, later...)
		c := f.check("compose/p/app")
		if (c.Images != RebuildImagesAbsent && c.Images != RebuildImagesUnscanned) || len(c.Gone) != 0 || len(c.Remaining) != 0 || len(c.Unverified) != 0 || len(c.Entities) != 0 {
			t.Errorf("%s: check %+v", name, c)
		}
		if f.record().FollowUp.Closed != "" {
			t.Errorf("%s: closed as %q", name, f.record().FollowUp.Closed)
		}
	}
}
