package sensor

import (
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/sensor/procfs"
	"github.com/kitsunetrail/kestrelynx/internal/sensor/rootfs"
)

// refusedReads builds the reads a test hands sampleWith: the real ones,
// except that wait only notes how long it was asked to wait, and that a test
// may put its own identity or basis in front of the real one. A refusal
// cannot be produced on demand from a real /proc, so the tests below produce
// it here.
type refusedReads struct {
	waits         []time.Duration
	identityCalls map[int]int
	basisCalls    int
	// refuseIdentity says, for the n-th read (from 1) of pid's identity, what
	// to answer in place of the real read; nil reads for real.
	refuseIdentity func(pid, n int) error
	// answerIdentity, when it answers non-nil for the n-th read (from 1) of a
	// process's identity, gives that read's whole answer.
	answerIdentity func(h *procfs.Handle, n int) *processIdentity
	// refuseBasis says whether the n-th (from 1) opening of init's basis is
	// refused.
	refuseBasis func(n int) bool
	// afterRefusedBasis runs after each refused opening.
	afterRefusedBasis func()
}

func (r *refusedReads) reads() sampleReads {
	r.identityCalls = map[int]int{}
	return sampleReads{
		wait: func(d time.Duration) { r.waits = append(r.waits, d) },
		identity: func(h *procfs.Handle) processIdentity {
			r.identityCalls[h.PID()]++
			if r.answerIdentity != nil {
				if id := r.answerIdentity(h, r.identityCalls[h.PID()]); id != nil {
					return *id
				}
			}
			if r.refuseIdentity != nil {
				if err := r.refuseIdentity(h.PID(), r.identityCalls[h.PID()]); err != nil {
					// What the kernel answers while a process is not yet
					// under the container's profile: exe and maps refused,
					// status readable.
					id := processIdentity{exeErr: err, mapsErr: err}
					id.effUID, id.capEff, id.statusErr = h.Status()
					return id
				}
			}
			return readIdentity(h)
		},
		basis: func(init InitProcess, scopePath string) (*rootfs.Reader, mountBasis, bool) {
			r.basisCalls++
			if r.refuseBasis != nil && r.refuseBasis(r.basisCalls) {
				if r.afterRefusedBasis != nil {
					r.afterRefusedBasis()
				}
				return nil, mountBasis{}, true
			}
			return openRootWithBasisRefused(init, scopePath)
		},
	}
}

func selfJob(t *testing.T) (sampleJob, int) {
	t.Helper()
	pid := os.Getpid()
	starttime := mustStarttime(t, pid)
	return sampleJob{
		genKey:    "g",
		init:      InitProcess{PID: pid, Starttime: starttime},
		processes: []InitProcess{{PID: pid, Starttime: starttime}},
		now:       time.Now(),
		// What loop asks for while the generation's record is whole.
		waitRefused: true,
	}, pid
}

func eacces() error { return fmt.Errorf("readlinkat exe: %w", syscall.EACCES) }

func reasonCodes(res sampleResult) []string {
	var codes []string
	for _, r := range res.reasons.list {
		codes = append(codes, r.code)
	}
	return codes
}

// A process that is refused and then readable is read like any other: the
// sample is whole, and it carries what the process runs.
func TestSampleWith_RefusedThenReadable(t *testing.T) {
	job, _ := selfJob(t)
	r := &refusedReads{refuseIdentity: func(_, n int) error {
		if n <= 2 {
			return eacces()
		}
		return nil
	}}

	res := sampleWith(job, r.reads())

	if res.incomplete {
		t.Errorf("incomplete = true (%v), want false: the process was readable on the third read", reasonCodes(res))
	}
	if res.attempted != 1 || res.denied != 0 || res.succeeded != 1 {
		t.Errorf("attempted, denied, succeeded = %d, %d, %d, want 1, 0, 1", res.attempted, res.denied, res.succeeded)
	}
	if len(res.executables) == 0 {
		t.Errorf("executables = none, want this process's own exe")
	}
	if want := refusedReadWaits[:2]; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits = %v, want %v", r.waits, want)
	}
}

// A process that is refused and then gone adds nothing, exactly like one
// that was gone on the first read.
func TestSampleWith_RefusedThenGone(t *testing.T) {
	job, _ := selfJob(t)
	r := &refusedReads{refuseIdentity: func(_, n int) error {
		if n == 1 {
			return eacces()
		}
		return fmt.Errorf("readlinkat exe: %w", syscall.ESRCH)
	}}

	res := sampleWith(job, r.reads())

	if res.incomplete {
		t.Errorf("incomplete = true (%v), want false: a process that ended is not a refused read", reasonCodes(res))
	}
	if res.denied != 0 || res.succeeded != 0 {
		t.Errorf("denied, succeeded = %d, %d, want 0, 0", res.denied, res.succeeded)
	}
	if len(res.executables) != 0 || len(res.candidates) != 0 {
		t.Errorf("executables %v, candidates %v, want none", res.executables, res.candidates)
	}
	if want := refusedReadWaits[:1]; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits = %v, want %v", r.waits, want)
	}
}

// A process that stays refused through every wait is recorded as refused,
// as it was before there were any waits.
func TestSampleWith_StillRefusedAfterEveryWait(t *testing.T) {
	job, pid := selfJob(t)
	r := &refusedReads{refuseIdentity: func(_, _ int) error { return eacces() }}

	res := sampleWith(job, r.reads())

	if !res.incomplete {
		t.Errorf("incomplete = false, want true: the process was never readable")
	}
	if res.attempted != 1 || res.denied != 1 || res.succeeded != 0 {
		t.Errorf("attempted, denied, succeeded = %d, %d, %d, want 1, 1, 0", res.attempted, res.denied, res.succeeded)
	}
	if codes := reasonCodes(res); !reflect.DeepEqual(codes, []string{"sample_procfs_denied"}) {
		t.Errorf("reasons = %v, want only sample_procfs_denied", codes)
	}
	if len(res.executables) != 0 || len(res.candidates) != 0 {
		t.Errorf("executables %v, candidates %v, want none", res.executables, res.candidates)
	}
	if !reflect.DeepEqual(r.waits, refusedReadWaits) {
		t.Errorf("waits = %v, want every one of %v", r.waits, refusedReadWaits)
	}
	if got, want := r.identityCalls[pid], len(refusedReadWaits)+1; got != want {
		t.Errorf("identity was read %d times, want %d", got, want)
	}
}

// Only the refused process is read again: one that was readable beside it
// is read once, and both end up in the sample.
func TestSampleWith_OnlyTheRefusedProcessIsReadAgain(t *testing.T) {
	job, pid := selfJob(t)
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()
	child := cmd.Process.Pid
	// The child is this test binary until it has replaced itself with sleep.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", child)); err == nil {
			if self, _ := os.Readlink("/proc/self/exe"); exe != self {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the child never became sleep")
		}
		time.Sleep(5 * time.Millisecond)
	}
	job.processes = append(job.processes, InitProcess{PID: child, Starttime: mustStarttime(t, child)})

	r := &refusedReads{refuseIdentity: func(p, n int) error {
		if p == child && n == 1 {
			return eacces()
		}
		return nil
	}}

	res := sampleWith(job, r.reads())

	if res.incomplete {
		t.Errorf("incomplete = true (%v), want false", reasonCodes(res))
	}
	if res.attempted != 2 || res.denied != 0 || res.succeeded != 2 {
		t.Errorf("attempted, denied, succeeded = %d, %d, %d, want 2, 0, 2", res.attempted, res.denied, res.succeeded)
	}
	if r.identityCalls[pid] != 1 || r.identityCalls[child] != 2 {
		t.Errorf("identity reads: self %d, child %d, want 1, 2", r.identityCalls[pid], r.identityCalls[child])
	}
	if len(res.executables) != 2 {
		t.Errorf("executables = %d, want one for each process", len(res.executables))
	}
}

// Init's own basis is opened again when it was refused, and the instant the
// sample reports init alive at is taken before the opening that succeeded.
func TestSampleWith_RefusedBasisIsOpenedAgain(t *testing.T) {
	job, _ := selfJob(t)
	var lastRefusedNs uint64
	r := &refusedReads{refuseBasis: func(n int) bool { return n <= 2 }}
	r.afterRefusedBasis = func() {
		ns, err := bootNsNow()
		if err != nil {
			t.Fatalf("bootNsNow: %v", err)
		}
		lastRefusedNs = ns
	}

	res := sampleWith(job, r.reads())

	if !res.basis.ok {
		t.Fatalf("basis.ok = false, want true: the third opening was not refused")
	}
	if res.incomplete {
		t.Errorf("incomplete = true (%v), want false", reasonCodes(res))
	}
	if len(res.executables) == 0 {
		t.Errorf("executables = none, want this process's own exe")
	}
	if !res.initAliveNsOK || res.initAliveNs < lastRefusedNs {
		t.Errorf("initAliveNs = %d (ok %v), want an instant no earlier than the last refused opening (%d)", res.initAliveNs, res.initAliveNsOK, lastRefusedNs)
	}
	if want := refusedReadWaits[:2]; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits = %v, want %v", r.waits, want)
	}
}

// The waits are one sample's, not one read's: a container that cannot be
// read at all costs them once, however many processes it has.
func TestSampleWith_WaitsAreSharedByTheWholeSample(t *testing.T) {
	job, pid := selfJob(t)
	job.processes = append(job.processes, job.processes[0])
	r := &refusedReads{
		refuseBasis:    func(int) bool { return true },
		refuseIdentity: func(_, _ int) error { return eacces() },
	}

	res := sampleWith(job, r.reads())

	if res.basis.ok {
		t.Errorf("basis.ok = true, want false")
	}
	if !res.incomplete || res.attempted != 2 || res.denied != 2 {
		t.Errorf("incomplete %v, attempted %d, denied %d, want true, 2, 2", res.incomplete, res.attempted, res.denied)
	}
	if !reflect.DeepEqual(r.waits, refusedReadWaits) {
		t.Errorf("waits = %v, want exactly %v", r.waits, refusedReadWaits)
	}
	if got, want := r.basisCalls, len(refusedReadWaits)+1; got != want {
		t.Errorf("basis was opened %d times, want %d", got, want)
	}
	if got := r.identityCalls[pid]; got != 2 {
		t.Errorf("identity was read %d times, want 2: once for each process, with no wait left", got)
	}
}

// A basis that cannot be resolved for another cause than a refusal is not
// waited for.
func TestSampleWith_UnresolvedBasisWithoutRefusalDoesNotWait(t *testing.T) {
	job, _ := selfJob(t)
	job.init.Starttime++
	r := &refusedReads{}

	res := sampleWith(job, r.reads())

	if res.basis.ok || !res.incomplete {
		t.Errorf("basis.ok %v, incomplete %v, want false, true", res.basis.ok, res.incomplete)
	}
	if len(r.waits) != 0 || r.basisCalls != 1 {
		t.Errorf("waits %v, basis openings %d, want none, 1", r.waits, r.basisCalls)
	}
}

// What is left of the waits after init's basis was opened is what the
// processes have.
func TestSampleWith_ProcessesWaitWithWhatTheBasisLeft(t *testing.T) {
	job, _ := selfJob(t)
	r := &refusedReads{
		refuseBasis: func(n int) bool { return n <= 2 },
		refuseIdentity: func(_, n int) error {
			if n <= 3 {
				return eacces()
			}
			return nil
		},
	}

	res := sampleWith(job, r.reads())

	if res.incomplete || res.succeeded != 1 {
		t.Errorf("incomplete %v (%v), succeeded %d, want false, 1", res.incomplete, reasonCodes(res), res.succeeded)
	}
	if want := refusedReadWaits[:5]; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits = %v, want %v", r.waits, want)
	}
}

// A sample whose job does not ask for the waits records a refusal at once,
// as every sample did before there were any.
func TestSampleWith_NoWaitUnlessTheJobAsks(t *testing.T) {
	job, pid := selfJob(t)
	job.waitRefused = false
	r := &refusedReads{
		refuseBasis:    func(int) bool { return true },
		refuseIdentity: func(_, _ int) error { return eacces() },
	}

	res := sampleWith(job, r.reads())

	if !res.incomplete || res.denied != 1 || res.basis.ok {
		t.Errorf("incomplete %v, denied %d, basis.ok %v, want true, 1, false", res.incomplete, res.denied, res.basis.ok)
	}
	if len(r.waits) != 0 || r.basisCalls != 1 || r.identityCalls[pid] != 1 {
		t.Errorf("waits %v, basis openings %d, identity reads %d, want none, 1, 1", r.waits, r.basisCalls, r.identityCalls[pid])
	}
}

// Only a refusal for want of permission, met before the exe or the maps was
// read, is waited for. Any other failed read is recorded at once: reading
// again would put what a later moment shows in the place of what this one
// did.
func TestSampleWith_OtherFailedReadsAreNotReadAgain(t *testing.T) {
	emfile := fmt.Errorf("openat status: %w", syscall.EMFILE)
	cases := []struct {
		name   string
		answer func(real processIdentity) processIdentity
	}{
		{"the maps were read and the exe refused", func(id processIdentity) processIdentity {
			id.exeErr = eacces()
			return id
		}},
		{"the exe was read and the maps refused", func(id processIdentity) processIdentity {
			id.mapsErr = eacces()
			return id
		}},
		{"both were read and the status failed another way", func(id processIdentity) processIdentity {
			id.statusErr = emfile
			return id
		}},
		{"both were refused and the status failed another way", func(id processIdentity) processIdentity {
			id.exeErr, id.mapsErr, id.statusErr = eacces(), eacces(), emfile
			return id
		}},
		{"both failed another way", func(id processIdentity) processIdentity {
			id.exeErr, id.mapsErr = emfile, emfile
			return id
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			job, pid := selfJob(t)
			r := &refusedReads{answerIdentity: func(h *procfs.Handle, n int) *processIdentity {
				if n > 1 {
					return nil
				}
				id := c.answer(readIdentity(h))
				return &id
			}}

			res := sampleWith(job, r.reads())

			if !res.incomplete || res.denied != 1 || res.succeeded != 0 {
				t.Errorf("incomplete %v, denied %d, succeeded %d, want true, 1, 0", res.incomplete, res.denied, res.succeeded)
			}
			if codes := reasonCodes(res); !reflect.DeepEqual(codes, []string{"sample_procfs_denied"}) {
				t.Errorf("reasons = %v, want only sample_procfs_denied", codes)
			}
			if len(res.executables) != 0 || len(res.candidates) != 0 {
				t.Errorf("executables %v, candidates %v, want none", res.executables, res.candidates)
			}
			if len(r.waits) != 0 || r.identityCalls[pid] != 1 {
				t.Errorf("waits %v, identity reads %d, want none, 1", r.waits, r.identityCalls[pid])
			}
		})
	}
}

// Events held for this sample are checked against the root that was opened
// after a refusal, like against one opened at once.
func TestSampleWith_PendingEventsAfterARefusedBasis(t *testing.T) {
	job, _ := selfJob(t)
	f, err := os.CreateTemp("", "kestrelynx-refused-basis-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	path := f.Name()
	f.Close()
	defer os.Remove(path)
	dev, ino := statForPendingEventTest(t, path)
	job.indexReady = true
	job.pendingEvents = []pendingEventItem{{seq: 1, path: path, dev: dev, inode: ino, kind: evidence.KindExecEvent, receivedAt: time.Now()}}
	r := &refusedReads{refuseBasis: func(n int) bool { return n == 1 }}

	res := sampleWith(job, r.reads())

	if len(res.verifiedEvents) != 1 || len(res.lostEventItems) != 0 || len(res.stillPendingEvents) != 0 {
		t.Errorf("verified %v, lost %v, still pending %v, want the one event verified", res.verifiedEvents, res.lostEventItems, res.stillPendingEvents)
	}
}

// loop asks a sample to wait for what it is refused only while the
// generation's record is whole.
func TestStartSampleWorker_WaitsOnlyWhileTheRecordIsWhole(t *testing.T) {
	jobs := make(chan sampleJob, 2)
	s := &Session{
		now: time.Now, cfg: Config{Interval: time.Hour}, sampleTimeout: time.Second,
		sampleResCh: make(chan sampleEnvelope, 4),
		sampleFn: func(job sampleJob) sampleResult {
			jobs <- job
			return sampleResult{genKey: job.genKey}
		},
	}
	whole := newGenerationState(evidence.ContainerRef{Runtime: "docker", ID: strings64('a')}, InitProcess{PID: 1}, time.Now(), evidence.CoverageNone)
	marked := newGenerationState(evidence.ContainerRef{Runtime: "docker", ID: strings64('b')}, InitProcess{PID: 2}, time.Now(), evidence.CoverageNone)
	marked.incomplete = true

	s.startSampleWorker(whole, time.Now())
	s.startSampleWorker(marked, time.Now())

	for i := 0; i < 2; i++ {
		select {
		case job := <-jobs:
			if want := job.genKey == whole.key(); job.waitRefused != want {
				t.Errorf("job of generation %q: waitRefused = %v, want %v", job.genKey, job.waitRefused, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("a sample worker was never started")
		}
	}
}

// The waits of one sample stay well inside the time loop gives a sample
// worker before it sets the sample aside.
func TestRefusedReadWaitsFitTheSampleBudget(t *testing.T) {
	var total time.Duration
	for _, d := range refusedReadWaits {
		total += d
	}
	if total > sampleWorkerBudget/2 {
		t.Errorf("refused-read waits add up to %v, want at most half of the %v sample budget", total, sampleWorkerBudget)
	}
}
