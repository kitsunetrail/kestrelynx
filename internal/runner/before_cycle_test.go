package runner

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// orderLister notes when the containers of a cycle are listed, and stops the
// cycle there.
type orderLister struct {
	order *[]string
}

func (l orderLister) RunningContainers(context.Context) ([]inventory.Container, error) {
	*l.order = append(*l.order, "list")
	return nil, errors.New("the cycle stops here")
}

// What must not change during a cycle is brought up to date before the cycle
// does anything else: the Runner's functions first, in order, then the one of
// the dependency update stage, which follows what they changed.
func TestRunOnceRunsBeforeCycleFirst(t *testing.T) {
	var order []string
	note := func(name string) func(context.Context) {
		return func(context.Context) { order = append(order, name) }
	}
	r := Runner{
		Lister:      orderLister{order: &order},
		Now:         clock,
		BeforeCycle: []func(context.Context){note("table"), note("second")},
		Plan:        &PlanConfig{Language: &LanguageUpdateConfig{BeforeCycle: note("stage")}},
	}
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("the cycle went on past the listing")
	}
	if !reflect.DeepEqual(order, []string{"table", "second", "stage", "list"}) {
		t.Fatalf("order = %v", order)
	}

	// The plan of the cycle is decided after the Runner's functions, and its
	// stage is the one prepared: the plan the Runner was given is not used.
	order = nil
	r = Runner{
		Lister:      orderLister{order: &order},
		Now:         clock,
		BeforeCycle: []func(context.Context){note("table")},
		Plan:        &PlanConfig{Language: &LanguageUpdateConfig{BeforeCycle: note("the stage of the start")}},
		PlanFor: func(context.Context) *PlanConfig {
			order = append(order, "plan")
			return &PlanConfig{Language: &LanguageUpdateConfig{BeforeCycle: note("the stage of the cycle")}}
		},
	}
	given := r.Plan
	_ = r.RunOnce(context.Background())
	if !reflect.DeepEqual(order, []string{"table", "plan", "the stage of the cycle", "list"}) {
		t.Fatalf("order with a plan per cycle = %v", order)
	}
	if r.Plan != given {
		t.Fatal("the cycle changed the Runner it was called on")
	}

	// A cycle whose plan is decided to be none runs without one.
	order = nil
	r.PlanFor = func(context.Context) *PlanConfig { return nil }
	_ = r.RunOnce(context.Background())
	if !reflect.DeepEqual(order, []string{"table", "list"}) {
		t.Fatalf("order of a cycle without a plan = %v", order)
	}
	if r.Plan != given {
		t.Fatal("a cycle without a plan took the plan from the Runner it was called on")
	}

	// Without the functions the cycle starts as it always did.
	order = nil
	r = Runner{Lister: orderLister{order: &order}, Now: clock}
	_ = r.RunOnce(context.Background())
	if !reflect.DeepEqual(order, []string{"list"}) {
		t.Fatalf("order without functions = %v", order)
	}
}

// What a cycle decides from what runs joins its plan before the plan is
// built: the hook is given what the cycle listed and scanned, the plan is
// built with what it returns, and an update stage it adds starts its cycle
// then. The Runner the cycle was called on keeps the plan it had.
func TestRunOnceAfterScan(t *testing.T) {
	h := newPlanHarness(osFinding("CVE-1"))
	var order []string
	var gotContainers []inventory.Container
	var gotScans []scanner.ImageScan
	first := h.r.Plan
	first.AfterScan = func(_ context.Context, containers []inventory.Container, scans []scanner.ImageScan) *PlanConfig {
		order = append(order, "after scan")
		gotContainers, gotScans = containers, scans
		next := *first
		next.Language = &LanguageUpdateConfig{BeforeCycle: func(context.Context) { order = append(order, "stage") }}
		next.Dockerfiles = []remediation.DockerfileMapping{{Workload: "compose/shop/web", Project: "shop", Service: "web", Repository: "ex/web", BaseBranch: "main", Path: "Dockerfile"}}
		next.NewGitHub = func() remediation.GitHubReader {
			order = append(order, "github")
			return nil
		}
		return &next
	}
	h.run(t)
	if !reflect.DeepEqual(order, []string{"after scan", "stage", "github"}) {
		t.Fatalf("order = %v", order)
	}
	if len(gotContainers) != 1 || gotContainers[0].Name != "shop-web-1" || len(gotScans) != 1 || gotScans[0].Image != "web:1.25.3" {
		t.Errorf("the hook was given %+v and %+v", gotContainers, gotScans)
	}
	if h.r.Plan != first || len(first.Dockerfiles) != 0 || first.Language != nil {
		t.Error("the cycle changed the plan of the Runner it was called on")
	}
	if len(h.plans.saved) != 1 {
		t.Errorf("%d plans saved, want the one of the cycle", len(h.plans.saved))
	}

	// A hook that returns nothing leaves the plan as it was, and a stage that
	// was there when the cycle started is not started a second time.
	order = nil
	first.Language = &LanguageUpdateConfig{BeforeCycle: func(context.Context) { order = append(order, "stage") }}
	first.AfterScan = func(context.Context, []inventory.Container, []scanner.ImageScan) *PlanConfig {
		order = append(order, "after scan")
		return nil
	}
	h.run(t)
	if !reflect.DeepEqual(order, []string{"stage", "after scan"}) {
		t.Fatalf("order with a hook that returns nothing = %v", order)
	}
}
