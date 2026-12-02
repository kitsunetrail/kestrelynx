package runner

import (
	"context"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// savedRecords is a store that keeps what was saved.
type savedRecords struct {
	file  remediation.PRStoreFile
	saves int
}

func (s *savedRecords) Lock() (func() error, error) { return func() error { return nil }, nil }
func (s *savedRecords) Load() (remediation.PRStoreFile, bool, error) {
	return s.file, true, nil
}
func (s *savedRecords) Save(f remediation.PRStoreFile) error {
	s.file, s.saves = f, s.saves+1
	return nil
}

// A pass with no update candidate and no unit of crates fixed only in other
// series returns early, and still sees the Cargo units: the record of one that
// was in the plan has its time moved, and the one of a unit gone from it goes
// away after 30 days.
func TestRunLanguageUpdatesSeesCargoUnitsOnTheEarlyReturn(t *testing.T) {
	day := 24 * time.Hour
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rec := func(repo string, seen time.Duration) remediation.CargoTurnRecord {
		return remediation.CargoTurnRecord{Repo: repo, BaseBranch: "main", LockPath: "Cargo.lock", LastAt: now.Add(-40 * day), LastSeenAt: now.Add(-seen)}
	}
	store := &savedRecords{file: remediation.PRStoreFile{NextSeq: 1, CargoTurns: []remediation.CargoTurnRecord{
		rec("o/here", 10*day), rec("o/gone", 29*day), rec("o/long-gone", 31*day),
	}}}
	// A unit with a crate the workspace uses directly: nothing to update.
	unit := remediation.LanguageItem{
		Key: "cargo", Manager: remediation.ManagerCargo, Category: remediation.CategoryManual, Reason: remediation.ReasonCargoFixInOtherSeries,
		Cargo:  &remediation.CargoRecord{},
		Source: remediation.SourceRecord{Repository: "o/here", BaseBranch: "main", Directory: ".", Files: []remediation.SourceFile{{Path: "Cargo.lock", BlobSHA: "b"}}},
		Packages: []remediation.LanguagePackage{{
			Name: "rustls", Ecosystem: "cargo", Installed: "0.21.12", Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixInOtherSeries,
			CVEs:        []remediation.CVERef{{VulnID: "CVE-1"}},
			Occurrences: []remediation.SourceOccurrence{{Path: "Cargo.lock", Version: "0.21.12", Matched: true, Direct: true}},
		}},
	}
	plan := &remediation.Plan{LanguageItems: []remediation.LanguageItem{unit}}
	cfg := &LanguageUpdateConfig{NewUpdater: func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) {
		t.Error("the stage was built")
		return nil, nil
	}}
	if got := (Runner{Now: func() time.Time { return now }}).runLanguageUpdates(context.Background(), cfg, plan, store, LanguageUpdateInput{GitHub: fakeReader{}}); got != nil {
		t.Fatalf("returned %v", got)
	}
	seen := map[string]time.Time{}
	for _, r := range store.file.CargoTurns {
		seen[r.Repo] = r.LastSeenAt
	}
	if len(seen) != 2 || !seen["o/here"].Equal(now) || !seen["o/gone"].Equal(now.Add(-29*day)) {
		t.Errorf("records = %+v after %d saves", store.file.CargoTurns, store.saves)
	}
}

// With no Cargo unit in the plan at all, an expired turn record still goes
// away, and nothing is written when none has expired.
func TestRunLanguageUpdatesExpiresTurnsOfAnEmptyPlan(t *testing.T) {
	day := 24 * time.Hour
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rec := func(repo string, seen time.Duration) remediation.CargoTurnRecord {
		return remediation.CargoTurnRecord{Repo: repo, BaseBranch: "main", LockPath: "Cargo.lock", LastAt: now.Add(-40 * day), LastSeenAt: now.Add(-seen)}
	}
	cfg := &LanguageUpdateConfig{NewUpdater: func(context.Context, LanguageUpdateInput) (LanguageUpdater, error) {
		t.Error("the stage was built")
		return nil, nil
	}}
	run := func(store *savedRecords) {
		if got := (Runner{Now: func() time.Time { return now }}).runLanguageUpdates(context.Background(), cfg, &remediation.Plan{}, store, LanguageUpdateInput{GitHub: fakeReader{}}); got != nil {
			t.Fatalf("returned %v", got)
		}
	}
	store := &savedRecords{file: remediation.PRStoreFile{NextSeq: 1, CargoTurns: []remediation.CargoTurnRecord{rec("o/gone", 29*day), rec("o/long-gone", 31*day)}}}
	run(store)
	if len(store.file.CargoTurns) != 1 || store.file.CargoTurns[0].Repo != "o/gone" {
		t.Errorf("records = %+v", store.file.CargoTurns)
	}
	saves := store.saves
	run(store)
	if store.saves != saves {
		t.Errorf("saved %d times with nothing expired", store.saves-saves)
	}
}
