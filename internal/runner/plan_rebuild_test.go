package runner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// stubRebuildStage records how the runner calls the rebuild stage.
type stubRebuildStage struct {
	calls    int
	in       remediation.RebuildStageInput
	ctxErr   error
	deadline time.Duration // time left when called; 0 without a deadline
	before   func()
	res      remediation.RebuildStageResult
}

func (s *stubRebuildStage) Run(ctx context.Context, in remediation.RebuildStageInput) remediation.RebuildStageResult {
	s.calls++
	s.in = in
	s.ctxErr = ctx.Err()
	if d, ok := ctx.Deadline(); ok {
		s.deadline = time.Until(d)
	}
	if s.before != nil {
		s.before()
	}
	return s.res
}

func withStubStage(h *planHarness, s *stubRebuildStage) {
	h.r.Plan.Rebuilds = &RebuildConfig{NewStage: func() (RebuildStage, error) { return s, nil }}
}

// The stage needs no pull request stage. It gets the saved plan and where
// the running images were built, and what it did goes out with the plan.
func TestPlan_RebuildStageRunsOnTheSavedPlan(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	unit := remediation.RebuildUnit{Key: "ex/app:build.yml@main", Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main", Status: remediation.RebuildTriggered}
	stage := &stubRebuildStage{res: remediation.RebuildStageResult{Units: []remediation.RebuildUnit{unit}}}
	savedBefore := -1
	stage.before = func() { savedBefore = len(h.plans.saved) }
	withStubStage(h, stage)
	h.run(t)

	if stage.calls != 1 || savedBefore != 1 {
		t.Fatalf("stage calls = %d with %d plans saved before; want one call after the save", stage.calls, savedBefore)
	}
	if len(stage.in.Plan.Items) != 1 || len(stage.in.Origins) != 1 {
		t.Fatalf("input: %d items, origins %v", len(stage.in.Plan.Items), stage.in.Origins)
	}
	for k, o := range stage.in.Origins {
		if k != stage.in.Plan.Items[0].Key || o != remediation.ImageFromRegistry {
			t.Errorf("origin of %s = %s; want the item's key and a registry image", k, o)
		}
	}
	if stage.ctxErr != nil || stage.deadline <= 0 || stage.deadline > DefaultRebuildTimeout {
		t.Errorf("stage context: err %v, %s left; want the default time", stage.ctxErr, stage.deadline)
	}
	p := h.notif.msg.Plan
	if p == nil || p.Plan == nil || len(p.Plan.Rebuilds) != 1 || p.Plan.Rebuilds[0].Key != unit.Key {
		t.Fatalf("the plan sent has no result of the stage: %+v", p)
	}
	if want := remediation.Fingerprint(*p.Plan); len(h.delivered.saves) != 1 || h.delivered.saves[0] != want {
		t.Errorf("delivered saves = %v, want the fingerprint with the stage's result", h.delivered.saves)
	}

	// The same result in the next cycle is the same plan.
	h.store.st = *h.store.saved
	h.run(t)
	if stage.calls != 2 || h.notif.msg.Plan.Changed || len(h.delivered.saves) != 1 {
		t.Errorf("second cycle: calls %d, changed %v, saves %d", stage.calls, h.notif.msg.Plan.Changed, len(h.delivered.saves))
	}
	// Another result is another plan.
	stage.res.Units[0].Status, stage.res.Units[0].Reason = remediation.RebuildRefused, remediation.ReasonRebuildForbidden
	h.run(t)
	if !h.notif.msg.Plan.Changed || len(h.delivered.saves) != 2 {
		t.Errorf("third cycle: changed %v, saves %d", h.notif.msg.Plan.Changed, len(h.delivered.saves))
	}
}

func TestPlan_RebuildStageOffWithoutConfig(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	h.run(t)
	if p := h.notif.msg.Plan.Plan; len(p.Rebuilds) != 0 || len(p.RebuildProblems) != 0 {
		t.Errorf("rebuild parts without the stage: %+v, %+v", p.Rebuilds, p.RebuildProblems)
	}
}

// A plan that could not be saved is not acted on.
func TestPlan_RebuildStageNeedsTheSavedPlan(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	h.plans.err = errors.New("disk full")
	stage := &stubRebuildStage{}
	withStubStage(h, stage)
	h.run(t)
	if stage.calls != 0 {
		t.Fatalf("the stage ran %d times on an unsaved plan", stage.calls)
	}
	p := h.notif.msg.Plan.Plan
	if len(p.RebuildProblems) != 1 || p.RebuildProblems[0].Reason != remediation.ReasonRebuildPlanUnsaved || len(p.Rebuilds) != 0 {
		t.Errorf("problems %+v, units %+v", p.RebuildProblems, p.Rebuilds)
	}
}

func TestPlan_RebuildStageSetupFailureIsAProblem(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	h.r.Plan.Rebuilds = &RebuildConfig{NewStage: func() (RebuildStage, error) { return nil, errors.New("no client") }}
	h.run(t)
	p := h.notif.msg.Plan
	if p == nil || p.Plan == nil || len(p.Plan.RebuildProblems) != 1 || p.Plan.RebuildProblems[0].Reason != remediation.ReasonRebuildNotSent {
		t.Fatalf("plan %+v", p)
	}
	if len(p.Plan.Items) != 1 {
		t.Error("the plan itself is still shown")
	}
}

// The stage's time is its own: it is not what the plan's time leaves.
func TestPlan_RebuildStageHasItsOwnTime(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	h.r.Plan.CycleTimeout = time.Nanosecond
	stage := &stubRebuildStage{}
	withStubStage(h, stage)
	h.r.Plan.Rebuilds.Timeout = time.Hour
	h.run(t)
	if stage.calls != 1 || stage.ctxErr != nil || stage.deadline < 30*time.Minute || stage.deadline > time.Hour {
		t.Errorf("calls %d, context err %v, %s left", stage.calls, stage.ctxErr, stage.deadline)
	}
}

// noRequests is a GitHub the stage must not ask anything.
type noRequests struct{ t *testing.T }

func (g noRequests) Ref(context.Context, string, string) (string, bool, error) {
	g.t.Error("the head of a branch was read")
	return "", false, nil
}

func (g noRequests) WorkflowFile(context.Context, string, string, string) ([]byte, bool, error) {
	g.t.Error("a workflow file was read")
	return nil, false, nil
}

func (g noRequests) DispatchWorkflow(context.Context, string, string, string, map[string]string) (github.WorkflowDispatch, error) {
	g.t.Error("a workflow was started")
	return github.WorkflowDispatch{}, nil
}

func (g noRequests) WorkflowRun(context.Context, string, int64) (github.WorkflowRun, error) {
	g.t.Error("a workflow run was read")
	return github.WorkflowRun{}, nil
}

// An earlier request whose state was not delivered yet, of a workflow the
// plan no longer has an item for, is sent once: it goes out although nothing
// else changed, is marked delivered with the notification, and its going away
// does not send another one.
func TestPlan_RebuildNewsIsDeliveredOnce(t *testing.T) {
	h := newPlanHarness()
	store := remediation.RebuildStore{Dir: t.TempDir()}
	rec := remediation.RebuildRecord{
		ID: "rb-1", Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main",
		PlanCommit: "0123456789abcdef0123456789abcdef01234567", Pairs: []remediation.RebuildPair{{Item: "df1", BaseDigest: "sha256:" + hex64('1')}},
		RequestedAt: clock().Add(-time.Hour), Request: remediation.RebuildRequestRefused, Reason: remediation.ReasonRebuildForbidden,
	}
	if err := store.Save(remediation.RebuildStoreFile{Records: []remediation.RebuildRecord{rec}, NextID: 1}); err != nil {
		t.Fatal(err)
	}
	h.r.Plan.Rebuilds = &RebuildConfig{
		Store: store,
		NewStage: func() (RebuildStage, error) {
			return remediation.NewRebuildStage(remediation.RebuildStageConfig{GitHub: noRequests{t}, Store: store, Now: clock})
		},
	}
	reported := func() string {
		t.Helper()
		f, _, err := store.Load()
		if err != nil || len(f.Records) != 1 {
			t.Fatalf("records %+v, err %v", f.Records, err)
		}
		return f.Records[0].Reported
	}

	// The send fails: the request stays undelivered.
	h.notif.err = errors.New("slack down")
	if err := h.r.RunOnce(context.Background()); err == nil {
		t.Fatal("expected the send error")
	}
	if !h.notif.called || reported() != "" {
		t.Fatalf("called %v, reported %q after a failed send", h.notif.called, reported())
	}

	h.notif.err, h.notif.called = nil, false
	h.run(t)
	if !h.notif.called {
		t.Fatal("the request's state was not sent")
	}
	p := h.notif.msg.Plan
	if p == nil || p.Plan == nil || len(p.Plan.Rebuilds) != 1 || !p.Plan.Rebuilds[0].RecordOnly || p.Plan.Rebuilds[0].Status != remediation.RebuildRefused {
		t.Fatalf("plan %+v", p)
	}
	if !p.SlackChanged || !p.SlackDue() {
		t.Error("the Slack message is not due for the request's state")
	}
	if reported() == "" {
		t.Fatal("the request was not marked delivered")
	}

	h.notif.called = false
	h.run(t)
	if h.notif.called {
		t.Errorf("a second notification went out: %+v", h.notif.msg.Plan.Plan.Rebuilds)
	}
}

// The stage is given the cycle's scanned images with the services that run
// them, so that earlier requests can be followed up in them.
func TestPlan_RebuildStageGetsTheCyclesImages(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	stage := &stubRebuildStage{}
	withStubStage(h, stage)
	h.run(t)

	if stage.calls != 1 || len(stage.in.Images) != 1 {
		t.Fatalf("stage calls = %d, images = %d; want one call with one image", stage.calls, len(stage.in.Images))
	}
	im := stage.in.Images[0]
	if im.Scan.Image != "web:1.25.3" || len(im.Scan.Findings) != 1 || im.Scan.Findings[0].VulnID != "CVE-1" {
		t.Errorf("scan of the image: %+v", im.Scan)
	}
	if len(im.Services) != 1 || im.Services[0].WorkloadKey() != "compose/shop/web" {
		t.Errorf("services of the image: %+v", im.Services)
	}
}

// listCounting is a lister that notes how many times the clock was read when
// it was asked for the containers.
type listCounting struct {
	inner ContainerLister
	calls *int
	at    *int
}

func (l listCounting) RunningContainers(ctx context.Context) ([]inventory.Container, error) {
	*l.at = *l.calls
	return l.inner.RunningContainers(ctx)
}

// The stage is told when the cycle set about listing what runs: the last
// time the runner read before it listed the containers, not the time the
// stage runs.
func TestPlan_RebuildStageGetsTheTimeTheContainersWereListed(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	start := clock()
	calls, atList := 0, -1
	h.r.Now = func() time.Time {
		calls++
		return start.Add(time.Duration(calls) * time.Minute)
	}
	h.r.Lister = listCounting{inner: h.r.Lister, calls: &calls, at: &atList}
	stage := &stubRebuildStage{}
	withStubStage(h, stage)
	h.run(t)

	if stage.calls != 1 || atList < 0 {
		t.Fatalf("stage calls = %d, listed after %d clock reads", stage.calls, atList)
	}
	if atList == 0 {
		t.Fatal("the clock was not read before the containers were listed")
	}
	want := start.Add(time.Duration(atList) * time.Minute)
	if !stage.in.ObservedAt.Equal(want) {
		t.Errorf("ObservedAt = %v, want %v (the read right before listing)", stage.in.ObservedAt, want)
	}
	if last := start.Add(time.Duration(calls) * time.Minute); !stage.in.ObservedAt.Before(last) {
		t.Errorf("ObservedAt = %v is not before the last time read, %v", stage.in.ObservedAt, last)
	}
}
