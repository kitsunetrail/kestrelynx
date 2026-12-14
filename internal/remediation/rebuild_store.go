package remediation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// RebuildStoreVersion is the format version of the rebuild record file.
const RebuildStoreVersion = 1

// maxRebuildRecordsPerUnit is how many requests are kept of one unit.
const maxRebuildRecordsPerUnit = 20

var (
	// ErrRebuildStoreVersion means the rebuild record file has a format
	// version this build does not read.
	ErrRebuildStoreVersion = errors.New("remediation: unsupported rebuild record version")
	// ErrRebuildStoreLocked means another process holds the rebuild record
	// lock.
	ErrRebuildStoreLocked = errors.New("remediation: rebuild records are locked by another process")
)

// RebuildStoreFile is the content of the rebuild record file. It never holds
// a secret.
type RebuildStoreFile struct {
	Version int `json:"version"`
	// Records are the requests, oldest first.
	Records []RebuildRecord `json:"records"`
	// NextID numbers the next record.
	NextID int64 `json:"next_id"`
	// Cursor is the key of the unit the last cycle got to. The next cycle
	// goes on with the unit after it.
	Cursor string `json:"cursor,omitempty"`
}

// RebuildStorage keeps the rebuild records. Lock takes the single-writer
// lock; Load reports found false, with a nil error, only when there is no
// record file; Save replaces it atomically and never overwrites a file it
// cannot read.
type RebuildStorage interface {
	Lock() (unlock func() error, err error)
	Load() (RebuildStoreFile, bool, error)
	Save(RebuildStoreFile) error
}

// RebuildStore keeps the records in rebuilds.json under a directory, with the
// lock file rebuilds.lock next to it.
type RebuildStore struct {
	Dir string
}

var _ RebuildStorage = RebuildStore{}

func (s RebuildStore) path() string     { return filepath.Join(s.Dir, "rebuilds.json") }
func (s RebuildStore) lockPath() string { return filepath.Join(s.Dir, "rebuilds.lock") }

// Lock takes an exclusive, non-blocking lock on rebuilds.lock. It is
// ErrRebuildStoreLocked when the lock is taken.
func (s RebuildStore) Lock() (func() error, error) {
	if s.Dir == "" {
		return nil, errors.New("lock rebuild records: no directory")
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("create rebuild record dir: %w", err)
	}
	unlock, err := lockFile(s.lockPath())
	if errors.Is(err, ErrPRStoreLocked) {
		return nil, fmt.Errorf("%w: %s", ErrRebuildStoreLocked, s.lockPath())
	}
	return unlock, err
}

// Load reads the records. A file that is unreadable, corrupt, of another
// version or internally inconsistent is an error, never an empty record.
func (s RebuildStore) Load() (RebuildStoreFile, bool, error) {
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return RebuildStoreFile{}, false, nil
	}
	if err != nil {
		return RebuildStoreFile{}, false, fmt.Errorf("read rebuild records %s: %w", s.path(), err)
	}
	// The record list is read through a pointer: a file without it, or with
	// null in its place, is not a file with no records.
	var raw struct {
		Version int              `json:"version"`
		Records *[]RebuildRecord `json:"records"`
		NextID  int64            `json:"next_id"`
		Cursor  string           `json:"cursor"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return RebuildStoreFile{}, false, fmt.Errorf("parse rebuild records %s: %w", s.path(), err)
	}
	if raw.Version != RebuildStoreVersion {
		return RebuildStoreFile{}, false, fmt.Errorf("%w: %s has version %d, this build reads %d", ErrRebuildStoreVersion, s.path(), raw.Version, RebuildStoreVersion)
	}
	if raw.Records == nil {
		return RebuildStoreFile{}, false, fmt.Errorf("rebuild records %s: the file has no list of records", s.path())
	}
	f := RebuildStoreFile{Version: raw.Version, Records: *raw.Records, NextID: raw.NextID, Cursor: raw.Cursor}
	if err := f.validate(); err != nil {
		return RebuildStoreFile{}, false, fmt.Errorf("rebuild records %s: %w", s.path(), err)
	}
	return f, true, nil
}

// validate checks what the stage relies on: identified records of a unit and
// a commit, with the pairs they were made for, a known request state and a
// coverage that agrees with it.
func (f RebuildStoreFile) validate() error {
	seen := map[string]bool{}
	for _, r := range f.Records {
		if r.ID == "" || seen[r.ID] {
			return errors.New("a rebuild record has no ID of its own")
		}
		seen[r.ID] = true
		if r.Repository == "" || r.Workflow == "" || r.BaseBranch == "" || r.PlanCommit == "" {
			return fmt.Errorf("rebuild record %s names no repository, workflow, branch or commit", r.ID)
		}
		switch r.Request {
		case RebuildRequestIntent, RebuildRequestAccepted, RebuildRequestUnknown, RebuildRequestRefused:
		default:
			return fmt.Errorf("rebuild record %s has the unknown request state %q", r.ID, r.Request)
		}
		if r.RequestedAt.IsZero() {
			return fmt.Errorf("rebuild record %s has no request time", r.ID)
		}
		if len(r.Pairs) == 0 {
			return fmt.Errorf("rebuild record %s names nothing it was made for", r.ID)
		}
		for _, p := range r.Pairs {
			if p.Item == "" || p.BaseDigest == "" {
				return fmt.Errorf("rebuild record %s has an incomplete pair of item and base", r.ID)
			}
		}
		// A request GitHub accepted has no reason to give, and any other has
		// one once its answer is recorded.
		if r.Request == RebuildRequestAccepted && r.Reason != "" {
			return fmt.Errorf("rebuild record %s is an accepted request with a reason why it was not", r.ID)
		}
		// A request that may have started a run stands for its pairs, and a
		// refused one for none.
		if (r.Request == RebuildRequestRefused) == r.Covered {
			return fmt.Errorf("rebuild record %s says both that it stands for its pairs and that it does not", r.ID)
		}
		// Only an answer that accepts a request names a run.
		if r.RunID < 0 || (r.RunID == 0 && r.RunURL != "") || (r.RunID > 0 && r.Request != RebuildRequestAccepted) {
			return fmt.Errorf("rebuild record %s names a run it cannot have", r.ID)
		}
		// Only a run that was named is read, and only a request that went out
		// is followed up.
		if r.Run != nil && (r.RunID == 0 || !validRunState(r.Run.State)) {
			return fmt.Errorf("rebuild record %s holds the state of a run it cannot have", r.ID)
		}
		if fu := r.FollowUp; fu != nil {
			if !r.sent() || !validRebuildClosed(fu.Closed) {
				return fmt.Errorf("rebuild record %s holds a follow-up it cannot have", r.ID)
			}
			for _, w := range fu.Workloads {
				if w.Workload == "" || !validRebuildImages(w.Images) {
					return fmt.Errorf("rebuild record %s holds an incomplete follow-up of a workload", r.ID)
				}
			}
		}
	}
	if f.NextID < 0 {
		return errors.New("the next rebuild record number is negative")
	}
	return nil
}

// Save writes the records atomically. A file already there that cannot be
// loaded is never replaced.
func (s RebuildStore) Save(f RebuildStoreFile) error {
	if s.Dir == "" {
		return errors.New("save rebuild records: no directory")
	}
	if _, _, err := s.Load(); err != nil {
		return fmt.Errorf("refusing to overwrite rebuild records: %w", err)
	}
	f.Version = RebuildStoreVersion
	if f.Records == nil {
		f.Records = []RebuildRecord{}
	}
	if err := f.validate(); err != nil {
		return fmt.Errorf("save rebuild records: %w", err)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal rebuild records: %w", err)
	}
	return writeFileAtomic(s.path(), data, "rebuild records")
}

// newID issues the ID of the next record.
func (f *RebuildStoreFile) newID() string {
	for {
		f.NextID++
		if id := fmt.Sprintf("rb-%d", f.NextID); f.index(id) < 0 {
			return id
		}
	}
}

// index returns the position of the record with id, -1 when there is none.
func (f *RebuildStoreFile) index(id string) int {
	for i := range f.Records {
		if f.Records[i].ID == id {
			return i
		}
	}
	return -1
}

// trim keeps at most maxRebuildRecordsPerUnit records of each unit. Records
// that cover nothing go first, so that a request GitHub keeps refusing does
// not push out the requests that keep a build from repeating; then the
// oldest. Old and new are told by the order of the records, not by their
// times, which a clock set back would mix up. The record with the ID keep is
// never dropped.
func (f *RebuildStoreFile) trim(keep string) {
	byUnit := map[string][]int{}
	for i, r := range f.Records {
		k := r.unitKey()
		byUnit[k] = append(byUnit[k], i)
	}
	drop := map[int]bool{}
	for _, idx := range byUnit {
		excess := len(idx) - maxRebuildRecordsPerUnit
		if excess <= 0 {
			continue
		}
		var order []int
		for _, i := range idx {
			if keep == "" || f.Records[i].ID != keep {
				order = append(order, i)
			}
		}
		sort.SliceStable(order, func(a, b int) bool {
			ra, rb := f.Records[order[a]], f.Records[order[b]]
			if ra.Covered != rb.Covered {
				return !ra.Covered
			}
			return order[a] < order[b]
		})
		if excess > len(order) {
			excess = len(order)
		}
		for _, i := range order[:excess] {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return
	}
	out := f.Records[:0:0]
	for i, r := range f.Records {
		if !drop[i] {
			out = append(out, r)
		}
	}
	f.Records = out
}

// MarkRebuildsDelivered records that the given states of the records were
// delivered in a notification: reported maps a record's ID to the state the
// notification showed. It takes the record lock, so it must not be called
// while the stage runs; a missing record file is left alone.
func MarkRebuildsDelivered(store RebuildStorage, reported map[string]string) error {
	if len(reported) == 0 {
		return nil
	}
	unlock, err := store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	f, found, err := store.Load()
	if err != nil || !found {
		return err
	}
	changed := false
	for i := range f.Records {
		r := &f.Records[i]
		if st, ok := reported[r.ID]; ok && r.Reported != st {
			r.Reported = st
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return store.Save(f)
}
