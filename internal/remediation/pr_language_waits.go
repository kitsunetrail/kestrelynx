package remediation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// langWaitRetention is how long a wait record stays when no item with its
// inputs is in the plan.
const langWaitRetention = 30 * 24 * time.Hour

// waitNotRecorded starts the detail of a package whose wait could not be
// recorded; ApplyWaitSaveFailure adds the error to it.
const waitNotRecorded = "the wait could not be recorded"

// errNoWaitStore: there is no pull request record to keep a wait in, or the
// file does not exist yet.
var errNoWaitStore = errors.New("remediation: there is no pull request record file to keep the waits of dependency updates in")

// langWaitIntent is what a pass found out about an item's waiting, for
// RecordLanguageWaits to keep. Kind is why the item is put off (the wait
// kinds of LangWaitRecord); Clear says the item's wait is over (it was run,
// or tied to a pull request); Stop says this was the third pass in a row to
// stop for the same kind, so the chain update is not tried again for the
// inputs, and StopReason is why.
type langWaitIntent struct {
	Kind       string
	RetryAfter time.Time
	Clear      bool
	Stop       bool
	StopReason Reason
}

// RecordLanguageWaits keeps what the update stage found out about the waits of
// its items in the pull request records: it marks the records of the items
// that were in the plan, clears the waits that are over, counts the passes
// that stopped for the same reason, turns the third into a stop of the chain
// update, and removes the records no item has asked for in 30 days.
//
// It takes the record lock, reads the records again and changes only the
// records of the items of this plan before it saves, as MarkPROperationsDelivered
// does, so what another writer saved in the meantime is kept. It is called on
// every way out of the update stage that follows BindProposedLanguageUpdates,
// whether or not anything was run. It returns an error when the waits that
// must be kept could not be (see ApplyWaitSaveFailure).
func RecordLanguageWaits(ctx context.Context, store PRStorage, plan *Plan, now time.Time) error {
	var items []*LanguageItem
	need := false
	for i := range plan.LanguageItems {
		it := &plan.LanguageItems[i]
		if it.inputFingerprint == "" || languageLockPath(*it) == "" {
			continue
		}
		items = append(items, it)
		if w := it.waitIntent; w != nil && (w.Kind != "" || w.Stop) {
			need = true
		}
	}
	// The turns are kept for every Cargo unit of the plan, whether or not the
	// update stage looked at it, so that the last time a unit was in a plan
	// is right.
	turns := cargoTurnItems(plan)
	for _, it := range turns {
		if it.depTurnTaken || len(it.depTried) > 0 {
			need = true
		}
	}
	if store == nil {
		if need {
			return errNoWaitStore
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !need {
		// Nothing is to be written unless the records already hold waits or
		// turns.
		if f, found, err := store.Load(); err != nil || !found || (len(f.LangWaits) == 0 && len(f.CargoTurns) == 0) {
			return nil
		}
	}
	unlock, err := store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	file, found, err := store.Load()
	if err != nil {
		return err
	}
	if !found {
		// The turns of the Cargo units are written by the pull request stage
		// with the records it rebuilds when it makes the file (see
		// recoverAll); only waits are lost here.
		for _, it := range items {
			if w := it.waitIntent; w != nil && (w.Kind != "" || w.Stop) {
				return errNoWaitStore
			}
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	waits := applyLanguageWaits(file.LangWaits, items, now)
	kept := applyCargoTurns(file.CargoTurns, turns, now)
	// A plan with nothing of these leaves the file as it is unless a record
	// has expired.
	if !need && len(items) == 0 && len(turns) == 0 && len(waits) == len(file.LangWaits) && len(kept) == len(file.CargoTurns) {
		return nil
	}
	file.LangWaits, file.CargoTurns = waits, kept
	return store.Save(file)
}

// applyCargoTurns returns the turn records after this pass. A Cargo unit
// that had a job as a unit of crates fixed only in other series gets the time
// it was given the job; each crate put in a dependents run gets that time (or
// now) too. Every unit of the plan with a record is seen now, and keeps only
// the crates it still has; a record of a unit not in a plan for the time
// records are kept goes away. Nothing is dropped for having waited long: a
// unit or a crate whose turn has not come keeps its place.
func applyCargoTurns(recs []CargoTurnRecord, items []*LanguageItem, now time.Time) []CargoTurnRecord {
	find := func(it *LanguageItem) int {
		lock := languageLockPath(*it)
		for j, t := range recs {
			if strings.EqualFold(t.Repo, it.Source.Repository) && t.BaseBranch == it.Source.BaseBranch && t.LockPath == lock {
				return j
			}
		}
		return -1
	}
	for _, it := range items {
		if it.Manager != ManagerCargo {
			continue
		}
		i := find(it)
		if i < 0 {
			if !it.depTurnTaken && len(it.depTried) == 0 {
				continue
			}
			recs = append(recs, CargoTurnRecord{Repo: it.Source.Repository, BaseBranch: it.Source.BaseBranch, LockPath: languageLockPath(*it)})
			i = len(recs) - 1
		}
		at := now
		if it.depTurnTaken {
			if !it.depTurnAt.IsZero() {
				at = it.depTurnAt
			}
			recs[i].LastAt = at
		}
		recs[i].LastSeenAt = now
		for _, k := range it.depTried {
			name, from, _ := strings.Cut(k, "@")
			found := false
			for j := range recs[i].Targets {
				if recs[i].Targets[j].Name == name && recs[i].Targets[j].From == from {
					recs[i].Targets[j].LastAt, found = at, true
				}
			}
			if !found {
				recs[i].Targets = append(recs[i].Targets, CargoTurnTarget{Name: name, From: from, LastAt: at})
			}
		}
		// The crates the unit no longer has are forgotten.
		has := map[string]bool{}
		for _, p := range it.Packages {
			has[p.Name+"@"+p.Installed] = true
		}
		kept := recs[i].Targets[:0]
		for _, x := range recs[i].Targets {
			if has[x.Name+"@"+x.From] {
				kept = append(kept, x)
			}
		}
		recs[i].Targets = kept
	}
	out := recs[:0:0]
	for _, t := range recs {
		if now.Sub(t.LastSeenAt) <= langWaitRetention {
			out = append(out, t)
		}
	}
	return out
}

// cargoTurnItems are the language items of the plan, for applyCargoTurns.
func cargoTurnItems(plan *Plan) []*LanguageItem {
	var out []*LanguageItem
	for i := range plan.LanguageItems {
		it := &plan.LanguageItems[i]
		if it.Manager == ManagerCargo && languageLockPath(*it) != "" {
			out = append(out, it)
		}
	}
	return out
}

// applyLanguageWaits returns the records after the items' intents.
func applyLanguageWaits(recs []LangWaitRecord, items []*LanguageItem, now time.Time) []LangWaitRecord {
	find := func(it *LanguageItem, stop bool) int {
		for i, w := range recs {
			if w.isStop() == stop && w.sameItem(it.Source.Repository, it.Source.BaseBranch, languageLockPath(*it), it.inputFingerprint) {
				return i
			}
		}
		return -1
	}
	remove := func(i int) { recs = append(recs[:i], recs[i+1:]...) }
	for _, it := range items {
		if i := find(it, true); i >= 0 {
			recs[i].LastSeenAt = now
		}
		ti := find(it, false)
		if ti >= 0 {
			recs[ti].LastSeenAt = now
		}
		w := it.waitIntent
		switch {
		case w == nil:
		case w.Clear:
			if ti >= 0 {
				remove(ti)
			}
		case w.Stop:
			if ti >= 0 {
				remove(ti)
			}
			if find(it, true) < 0 {
				recs = append(recs, LangWaitRecord{
					Repo: it.Source.Repository, BaseBranch: it.Source.BaseBranch, LockPath: languageLockPath(*it),
					InputFingerprint: it.inputFingerprint, Kind: chainStoppedKind, StopReason: w.StopReason, LastSeenAt: now,
				})
			}
		case w.Kind != "":
			switch {
			case ti >= 0 && recs[ti].Kind == w.Kind:
				recs[ti].Count++
				recs[ti].RetryAfter = w.RetryAfter
				recs[ti].Planned, recs[ti].PlannedComplete = composerWaitPlanned(it)
			case ti >= 0:
				recs[ti].Kind, recs[ti].Count, recs[ti].RetryAfter = w.Kind, 1, w.RetryAfter
				recs[ti].Planned, recs[ti].PlannedComplete = composerWaitPlanned(it)
			default:
				planned, complete := composerWaitPlanned(it)
				recs = append(recs, LangWaitRecord{
					Repo: it.Source.Repository, BaseBranch: it.Source.BaseBranch, LockPath: languageLockPath(*it),
					InputFingerprint: it.inputFingerprint, Kind: w.Kind, RetryAfter: w.RetryAfter, Count: 1, LastSeenAt: now,
					Planned: planned, PlannedComplete: complete,
				})
			}
		}
	}
	kept := recs[:0:0]
	for _, w := range recs {
		if !w.LastSeenAt.IsZero() && now.Sub(w.LastSeenAt) <= langWaitRetention {
			kept = append(kept, w)
		}
	}
	return kept
}

// ApplyWaitSaveFailure settles the items that were put off for a wait that
// could not be recorded. A wait that is not counted would put the item off
// again and again, so each such item is given its fallback outcome instead:
// the result that passed every check, or the packages that were held back
// handed to a person with the reason dependents_update_limit. An unchecked
// result is never adopted.
func ApplyWaitSaveFailure(plan *Plan, err error) {
	for i := range plan.LanguageItems {
		it := &plan.LanguageItems[i]
		w := it.waitIntent
		if w == nil || w.Kind == "" || it.Category != CategoryDeferred {
			continue
		}
		fb := it.waitFallback
		if fb == nil {
			continue
		}
		out := *fb
		out.Packages = append([]LanguagePackage(nil), fb.Packages...)
		why := ": " + clip(err.Error(), 200)
		if strings.HasPrefix(out.Detail, waitNotRecorded) {
			out.Detail += why
		}
		for j := range out.Packages {
			if strings.HasPrefix(out.Packages[j].Detail, waitNotRecorded) {
				out.Packages[j].Detail += why
			}
		}
		out.inputFingerprint, out.waitIntent, out.waitFallback = it.inputFingerprint, nil, nil
		*it = out
	}
}

// waitNotRecordedDetail is the detail given to what could not wait.
func waitNotRecordedDetail(kind string) string {
	return fmt.Sprintf("%s (%s)", waitNotRecorded, kind)
}

// composerWaitPlanned are the packages of a Composer item that the plan
// matched to composer.lock and that are with a person as the item is put off,
// as a wait record keeps them, and whether the list holds every such package
// (the count and the details are bounded). Nil and false for an item of
// another manager.
func composerWaitPlanned(it *LanguageItem) (out []LangWaitPlanned, complete bool) {
	if it.Manager != ManagerComposer {
		return nil, false
	}
	for _, p := range it.Packages {
		if p.Action != ActionManual || !composerPlannedPackage(p) {
			continue
		}
		if len(out) == maxWaitPlanned {
			return out, false
		}
		out = append(out, LangWaitPlanned{Ecosystem: p.Ecosystem, Name: p.matchName(), Reason: p.Reason, Detail: clipRunes(p.Detail, maxRemainingDetail)})
	}
	return out, true
}

// composerRestoreWaited gives the packages of a Composer item that is put off
// again from the record of its wait the reasons the record kept for them: they
// are with a person, and only the others wait.
func composerRestoreWaited(it *LanguageItem, w *LangWaitRecord) {
	if it.Manager != ManagerComposer || w == nil {
		return
	}
	for i := range it.Packages {
		p := &it.Packages[i]
		if p.Ecosystem != typeComposerVendor || p.Action != ActionUpdate || !composerPlannedPackage(*p) {
			continue
		}
		for _, x := range w.Planned {
			if x.Ecosystem == p.Ecosystem && x.Name == p.matchName() {
				manualPackage(p, x.Reason, x.Detail)
				break
			}
		}
	}
}

// composerWaitHolds reports whether the record of an item's wait may be
// applied again without running the update: for a Composer item only when it
// holds every package left to a person, which the pass that wrote it saved.
func composerWaitHolds(it *LanguageItem, w *LangWaitRecord) bool {
	return it.Manager != ManagerComposer || w.PlannedComplete
}
