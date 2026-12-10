package evidence

import (
	"context"
	"time"
)

// Provider supplies the current Snapshot the main body projects runtime
// usage from. FileProvider (below) is the only implementation today, backed
// by a Sensor's evidence file; the interface exists so a future Kubernetes
// deployment (the Sensor and this schema are already runtime-agnostic — see
// ContainerRef) can supply its own without any caller needing to change.
type Provider interface {
	// Load returns the current validated Snapshot, or an error identifying
	// why none is available. A caller that gets ErrNotReporting or
	// ErrInvalid must not treat that as a cycle failure — it means "nothing
	// trustworthy to show for runtime usage this cycle", not "the scan
	// failed".
	Load(ctx context.Context) (Snapshot, error)
}

// FileProvider reads the evidence file a Sensor writes to Dir, via the same
// Reader every caller of this package uses. It keeps the last snapshot it
// successfully validated so that Reader.Read's own torn-write fallback (see
// Read's doc comment) works across calls, the same way it would within a
// long-running Sensor reading its own prior write — not just within one
// Read call: a caller that constructs a fresh FileProvider every cycle only
// gets that fallback once a first successful read has happened.
type FileProvider struct {
	reader Reader
	// Now, when set, replaces time.Now for Load's own use (tests only); the
	// zero value uses the real clock.
	Now func() time.Time

	prev *Snapshot
}

// NewFileProvider builds a FileProvider reading dir with the production
// retry delay (NewReader).
func NewFileProvider(dir string) *FileProvider {
	return &FileProvider{reader: NewReader(dir)}
}

func (p *FileProvider) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Load reads and validates the current snapshot. ctx is accepted for
// interface symmetry with the rest of this codebase's I/O boundaries (docker.
// Client, scanner.Trivy); the read itself is a local filesystem operation
// that does not currently observe cancellation.
func (p *FileProvider) Load(_ context.Context) (Snapshot, error) {
	snap, err := p.reader.Read(p.now(), p.prev)
	if err != nil {
		return Snapshot{}, err
	}
	p.prev = &snap
	return snap, nil
}

// SourceProvider reads the evidence from a function that returns the bytes of
// the file, such as one that fetches it from a container, through the same
// Reader as FileProvider and with the same last-snapshot fallback.
type SourceProvider struct {
	source func(ctx context.Context) ([]byte, error)
	// RetryDelay is how long a read waits before its one retry on a
	// torn write; NewSourceProvider sets the production default.
	RetryDelay time.Duration
	// Now, when set, replaces time.Now (tests only).
	Now func() time.Time
	// Identity, when set, names what the source reads from (a container ID,
	// say). The last snapshot is dropped when the name differs from the one of
	// the previous Load, so a value read from one container never stands in for
	// the evidence of another.
	Identity func(ctx context.Context) string

	prev   *Snapshot
	lastID string
}

// NewSourceProvider builds a SourceProvider that reads the evidence file's
// bytes with source.
func NewSourceProvider(source func(ctx context.Context) ([]byte, error)) *SourceProvider {
	return &SourceProvider{source: source, RetryDelay: time.Second}
}

// Load reads and validates the current snapshot; ctx is handed to the source.
func (p *SourceProvider) Load(ctx context.Context) (Snapshot, error) {
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	if p.Identity != nil {
		if id := p.Identity(ctx); id != p.lastID {
			p.prev = nil
			p.lastID = id
		}
	}
	r := Reader{RetryDelay: p.RetryDelay, Source: func() ([]byte, error) { return p.source(ctx) }}
	snap, err := r.Read(now(), p.prev)
	if err != nil {
		return Snapshot{}, err
	}
	p.prev = &snap
	return snap, nil
}
