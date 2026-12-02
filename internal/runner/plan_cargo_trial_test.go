package runner

import (
	"context"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// trialUpdater is a stage that records its update passes and its trials.
type trialUpdater struct {
	recordingUpdater
	trials int
	opts   remediation.CargoTrialOptions
}

func (u *trialUpdater) TryCargoDependents(_ context.Context, plan *remediation.Plan, opts remediation.CargoTrialOptions) remediation.CargoTrialUsage {
	u.trials++
	u.opts = opts
	return remediation.CargoTrialUsage{Units: 1}
}

// trialPlan is a plan with one Cargo unit whose only crate is one to try, and
// cats more items of those categories.
func trialPlan(cats ...remediation.Category) *remediation.Plan {
	p := languagePlanWith(cats...)
	p.LanguageItems = append(p.LanguageItems, remediation.LanguageItem{
		Key: "cargo", Manager: remediation.ManagerCargo, Category: remediation.CategoryManual, Reason: remediation.ReasonCargoFixInOtherSeries,
		Cargo: &remediation.CargoRecord{},
		Packages: []remediation.LanguagePackage{{
			Name: "rustls", Ecosystem: "cargo", Installed: "0.21.12", Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixInOtherSeries,
			CVEs:        []remediation.CVERef{{VulnID: "CVE-1"}},
			Occurrences: []remediation.SourceOccurrence{{Path: "Cargo.lock", Version: "0.21.12", Matched: true}},
			FixHint:     &remediation.FixHint{Fix: &remediation.FixRelease{Version: "0.23.46"}},
		}},
	})
	return p
}

func TestRunCargoTrials(t *testing.T) {
	ctx := context.Background()
	in := LanguageUpdateInput{GitHub: fakeReader{}}

	t.Run("a plan with no crate to try builds no stage", func(t *testing.T) {
		built := 0
		cfg := &LanguageUpdateConfig{NewUpdater: func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) {
			built++
			return &trialUpdater{}, nil
		}}
		Runner{}.runCargoTrials(ctx, cfg, nil, languagePlanWith(remediation.CategoryManual), in, time.Minute)
		if built != 0 {
			t.Errorf("the stage was built %d times", built)
		}
	})

	t.Run("a unit of manual items alone gets a stage for its trials", func(t *testing.T) {
		u := &trialUpdater{}
		built := 0
		cfg := &LanguageUpdateConfig{NewUpdater: func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) {
			built++
			return u, nil
		}}
		p := trialPlan(remediation.CategoryManual)
		// The crate fixed only in other series is first tried by the update
		// stage, which sets up the stage the trials then use.
		got := (Runner{}).runLanguageUpdates(ctx, cfg, p, nil, in)
		if got != LanguageUpdater(u) || u.ran != 1 {
			t.Fatalf("the update stage returned %v after %d passes", got, u.ran)
		}
		Runner{}.runCargoTrials(ctx, cfg, got, p, in, 7*time.Minute)
		if built != 1 || u.trials != 1 {
			t.Errorf("built %d, trials %d", built, u.trials)
		}
	})

	t.Run("the stage of the update pass is used again", func(t *testing.T) {
		u := &trialUpdater{}
		built := 0
		cfg := &LanguageUpdateConfig{NewUpdater: func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) {
			built++
			return u, nil
		}}
		p := trialPlan(remediation.CategoryDependencyUpdateCandidate)
		got := Runner{}.runLanguageUpdates(ctx, cfg, p, nil, in)
		if got != LanguageUpdater(u) || u.ran != 1 {
			t.Fatalf("the update stage returned %v after %d passes", got, u.ran)
		}
		Runner{}.runCargoTrials(ctx, cfg, got, p, in, time.Minute)
		if built != 1 || u.trials != 1 {
			t.Errorf("built %d, trials %d", built, u.trials)
		}
	})

	t.Run("without a stage nothing is tried and nothing changes", func(t *testing.T) {
		cfg := &LanguageUpdateConfig{Unavailable: &LanguageUnavailable{Reason: remediation.ReasonWorkImageNotConfigured, Detail: "no work image"}}
		p := trialPlan()
		Runner{}.runCargoTrials(ctx, cfg, nil, p, in, time.Minute)
		if it := p.LanguageItems[0]; it.Category != remediation.CategoryManual || it.Packages[0].FixHint.CargoTrial != nil {
			t.Errorf("item %+v", it)
		}
	})

	t.Run("the reserve is taken off before a stage is set up", func(t *testing.T) {
		var setUp, tried time.Time
		u := &trialUpdater{}
		cfg := &LanguageUpdateConfig{NewUpdater: func(ctx context.Context, _ LanguageUpdateInput) (LanguageUpdater, error) {
			setUp, _ = ctx.Deadline()
			return u, nil
		}}
		dl := time.Now().Add(time.Hour)
		cctx, cancel := context.WithDeadline(ctx, dl)
		defer cancel()
		Runner{}.runCargoTrials(cctx, cfg, nil, trialPlan(), in, 20*time.Minute)
		tried = setUp
		if !setUp.Equal(dl.Add(-20*time.Minute)) || u.trials != 1 || u.opts.ReserveTime != 0 || !tried.Equal(setUp) {
			t.Errorf("set up with the deadline %v (cycle %v), trials %d, options %+v", setUp, dl, u.trials, u.opts)
		}
		// With less left than the reserve, no stage is set up.
		built := 0
		cfg.NewUpdater = func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) { built++; return u, nil }
		short, cancel2 := context.WithDeadline(ctx, time.Now().Add(time.Minute))
		defer cancel2()
		Runner{}.runCargoTrials(short, cfg, nil, trialPlan(), in, 20*time.Minute)
		if built != 0 {
			t.Errorf("built %d with no time left", built)
		}
	})

	t.Run("a stage that makes no trials is passed over", func(t *testing.T) {
		u := &recordingUpdater{}
		cfg := &LanguageUpdateConfig{NewUpdater: func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) { return u, nil }}
		Runner{}.runCargoTrials(ctx, cfg, nil, trialPlan(), in, time.Minute)
		if u.ran != 0 {
			t.Errorf("update passes %d", u.ran)
		}
	})
}
