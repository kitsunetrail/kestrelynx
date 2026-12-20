package sensor

import (
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/sensor/ebpf"
)

// newWaitingSession is a Session whose samples only report that they were
// started, and whose clock the test moves.
func newWaitingSession(t *testing.T) (s *Session, clock *time.Time, started chan sampleJob) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	started = make(chan sampleJob, 8*maxConcurrentSampleWorkers)
	s = newTestSession()
	s.now = func() time.Time { return now }
	s.pathResolveCh = make(chan pathResolveResult, 4)
	s.genConfirmCh = make(chan genConfirmResult, 4)
	s.dbJobCh = make(chan dbJob, 64)
	s.sampleFn = func(job sampleJob) sampleResult {
		started <- job
		return sampleResult{genKey: job.genKey}
	}
	return s, &now, started
}

// startedJob waits for the one sample the test expects to have been started.
func startedJob(t *testing.T, started chan sampleJob) sampleJob {
	t.Helper()
	select {
	case job := <-started:
		return job
	case <-time.After(5 * time.Second):
		t.Fatal("no sample was started")
		return sampleJob{}
	}
}

func heldEvent(seq uint64, receivedAt time.Time) pendingEventItem {
	return pendingEventItem{seq: seq, path: "/usr/bin/curl", dev: "0:30", inode: 31, kind: evidence.KindExecEvent, receivedAt: receivedAt}
}

var waitingBasis = mountBasis{ok: true, mntNS: "mnt:[1]", rootDev: formatKernelDev(testRootDevRaw), rootIno: testRootIno}

// TestWaitsOnSample covers which generations are sampled ahead of their
// turn, since when the oldest event they hold has been held, and since when a
// sample could have answered what they hold.
func TestWaitsOnSample(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	tests := []struct {
		name   string
		setup  func(g *generationState)
		oldest time.Time
		since  time.Time
		ok     bool
	}{
		{name: "nothing held", setup: func(g *generationState) {}},
		{name: "held for an index that is not ready", setup: func(g *generationState) {
			g.idxState = indexBuilding
			g.pendingEvents = []pendingEventItem{heldEvent(1, t0)}
		}},
		{name: "held for an index that became ready later", setup: func(g *generationState) {
			g.idxReadyAt = t0.Add(3 * time.Second)
			g.pendingEvents = []pendingEventItem{heldEvent(1, t0), heldEvent(2, t0.Add(time.Second))}
		}, oldest: t0, since: t0.Add(3 * time.Second), ok: true},
		{name: "held for a mount view", setup: func(g *generationState) {
			g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(time.Second)}, {receivedAt: t0.Add(2 * time.Second)}}
		}, oldest: t0.Add(time.Second), since: t0.Add(time.Second), ok: true},
		{name: "both", setup: func(g *generationState) {
			g.idxReadyAt = t0.Add(9 * time.Second)
			g.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(time.Second))}
			g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(2 * time.Second)}}
		}, oldest: t0.Add(time.Second), since: t0.Add(2 * time.Second), ok: true},
		{name: "the oldest is past its limit", setup: func(g *generationState) {
			g.idxReadyAt = t0.Add(-2 * time.Minute)
			g.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(-31*time.Second)), heldEvent(2, t0.Add(5*time.Second))}
			g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(-40 * time.Second)}, {receivedAt: t0.Add(7 * time.Second)}}
		}, oldest: t0.Add(5 * time.Second), since: t0.Add(5 * time.Second), ok: true},
		{name: "everything held is past its limit", setup: func(g *generationState) {
			g.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(-31*time.Second))}
			g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(-40 * time.Second)}}
		}},
		{name: "a record that stays incomplete", setup: func(g *generationState) {
			g.incomplete = true
			g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0}}
		}},
		{name: "a record that lost candidates for good", setup: func(g *generationState) {
			g.candidatesLostPermanently = true
			g.pendingEvents = []pendingEventItem{heldEvent(1, t0)}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := newGenerationState(evidence.ContainerRef{Runtime: "docker", ID: strings64('a')}, InitProcess{PID: 1}, t0, evidence.CoverageSinceStart)
			g.idxState = indexReady
			tc.setup(g)
			w, ok := g.waitsOnSample(t0.Add(30 * time.Second))
			if ok != tc.ok || !w.oldest.Equal(tc.oldest) || !w.since.Equal(tc.since) {
				t.Errorf("waitsOnSample() = oldest %v, since %v, %v, want %v, %v, %v", w.oldest, w.since, ok, tc.oldest, tc.since, tc.ok)
			}
		})
	}
}

// TestSampleWaiting_TheEventHeldLongestGoesFirst covers two generations that
// wait for one free worker. One holds an event whose limit is about to run
// out and whose index became ready only now; the other began to wait a
// moment before that, with an event received much later. The worker goes to
// the event that runs out first, not to the one a sample could have answered
// first.
func TestSampleWaiting_TheEventHeldLongestGoesFirst(t *testing.T) {
	s, clock, started := newWaitingSession(t)
	t0 := *clock
	for i := 0; i < maxConcurrentSampleWorkers-1; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.sampleAlive, g.lastSampleStartedAt = true, t0
	}
	s.aliveSampleWorkers = maxConcurrentSampleWorkers - 1
	runsOut := newReadyGeneration(s, 200, strings64('y'))
	runsOut.lastSampleStartedAt = t0
	runsOut.pendingEvents = []pendingEventItem{heldEvent(1, t0)}
	runsOut.idxReadyAt = t0.Add(58 * time.Second)
	later := newReadyGeneration(s, 201, strings64('z'))
	later.mntNsID, later.rootDev, later.rootIno = 0, "", 0
	later.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(57 * time.Second)}}

	*clock = t0.Add(59 * time.Second)
	s.sampleWaiting(*clock)

	if !runsOut.sampleAlive || later.sampleAlive {
		t.Errorf("sampleAlive = %v for the generation whose event runs out first, %v for the other, want true and false", runsOut.sampleAlive, later.sampleAlive)
	}
	startedJob(t, started)
}

// TestDispatchWork_WaitingGenerationsLeaveWorkersToTheOthers covers a pass
// in which more generations wait on a sample than there are workers: they
// take half of the workers ahead of their turn, and the generation that has
// gone longest without a sample still gets one.
func TestDispatchWork_WaitingGenerationsLeaveWorkersToTheOthers(t *testing.T) {
	s, clock, _ := newWaitingSession(t)
	t0 := *clock
	var waiting, others []*generationState
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		// Sampled a moment ago, and that sample answered nothing of what
		// the generation holds: by its turn alone it would go last.
		g.lastSampleStartedAt = t0.Add(-time.Second)
		g.idxReadyAt = t0.Add(-time.Minute)
		g.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(time.Duration(i-20)*time.Second))}
		waiting = append(waiting, g)
	}
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		g := newReadyGeneration(s, uint64(200+i), strings64(byte('p'+i)))
		g.lastSampleStartedAt = t0.Add(-time.Hour)
		others = append(others, g)
	}

	s.dispatchWork(t0)

	count := func(gens []*generationState) (n int) {
		for _, g := range gens {
			if g.sampleAlive {
				n++
			}
		}
		return n
	}
	half := maxConcurrentSampleWorkers / 2
	if got := count(waiting); got != half {
		t.Errorf("%d generations that wait on a sample were started, want %d", got, half)
	}
	if got := count(others); got != maxConcurrentSampleWorkers-half {
		t.Errorf("%d of the other generations were started, want %d", got, maxConcurrentSampleWorkers-half)
	}
	for i, g := range waiting {
		if want := i < half; g.sampleAlive != want {
			t.Errorf("waiting generation %d (held %ds ago): sampleAlive = %v, want %v", i, 20-i, g.sampleAlive, want)
		}
	}
}

// TestSampleWaiting_AnEventPastItsLimitDoesNotGoFirst covers one free worker
// and two generations whose indexes became ready late: the events of one are
// already past their limit, those of the other are not yet. The worker goes
// to the one a sample can still save.
func TestSampleWaiting_AnEventPastItsLimitDoesNotGoFirst(t *testing.T) {
	s, clock, started := newWaitingSession(t)
	t0 := *clock
	for i := 0; i < maxConcurrentSampleWorkers-1; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.sampleAlive, g.lastSampleStartedAt = true, t0
	}
	s.aliveSampleWorkers = maxConcurrentSampleWorkers - 1
	tooLate := newReadyGeneration(s, 200, strings64('y'))
	tooLate.lastSampleStartedAt = t0
	tooLate.pendingEvents = []pendingEventItem{heldEvent(1, t0)}
	tooLate.idxReadyAt = t0.Add(61 * time.Second)
	inTime := newReadyGeneration(s, 201, strings64('z'))
	inTime.lastSampleStartedAt = t0
	inTime.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(3*time.Second))}
	inTime.idxReadyAt = t0.Add(60500 * time.Millisecond)

	*clock = t0.Add(62 * time.Second)
	s.sampleWaiting(*clock)

	if !inTime.sampleAlive || tooLate.sampleAlive {
		t.Errorf("sampleAlive = %v for the generation whose event is within its limit, %v for the one past it, want true and false", inTime.sampleAlive, tooLate.sampleAlive)
	}
	startedJob(t, started)
}

// TestDispatchWork_LimitIsJudgedWhenThePassIsApplied covers a pass whose
// discovery took long enough for a held event to run past its limit
// meanwhile: the pass carries the time its discovery began, and the event is
// not taken for one a sample can still save.
func TestDispatchWork_LimitIsJudgedWhenThePassIsApplied(t *testing.T) {
	s, clock, _ := newWaitingSession(t)
	t0 := *clock
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.lastSampleStartedAt = t0.Add(-time.Hour)
	}
	tooLate := newReadyGeneration(s, 200, strings64('y'))
	tooLate.lastSampleStartedAt = t0.Add(30 * time.Second)
	tooLate.idxReadyAt = t0.Add(20 * time.Second)
	tooLate.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(200*time.Millisecond))}

	*clock = t0.Add(61 * time.Second)
	s.dispatchWork(t0.Add(60 * time.Second)) // the discovery began a second ago

	if tooLate.sampleAlive {
		t.Error("a sample was started ahead of its turn for an event that was past its limit when the pass was applied")
	}
	if s.aliveSampleWorkers != maxConcurrentSampleWorkers {
		t.Errorf("aliveSampleWorkers = %d, want %d: the workers go to the generations whose turn it is", s.aliveSampleWorkers, maxConcurrentSampleWorkers)
	}
}

// TestSamplesAheadLeaveHalfOfTheWorkersToTheTurns covers a pass before
// which more generations wait on a sample than there are workers: the
// samples started for them between passes hold no more than half of the
// workers, the pass gives the other half to the generations whose turn it
// is, and a worker that becomes free goes to the next one that waits.
func TestSamplesAheadLeaveHalfOfTheWorkersToTheTurns(t *testing.T) {
	s, clock, _ := newWaitingSession(t)
	t0 := *clock
	var waiting, others []*generationState
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.mntNsID, g.rootDev, g.rootIno = 0, "", 0
		g.lastSampleStartedAt = t0.Add(-time.Minute)
		g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(time.Duration(i-20) * time.Second)}}
		waiting = append(waiting, g)
	}
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		g := newReadyGeneration(s, uint64(200+i), strings64(byte('p'+i)))
		g.lastSampleStartedAt = t0.Add(-time.Hour)
		others = append(others, g)
	}
	count := func(gens []*generationState) (n int) {
		for _, g := range gens {
			if g.sampleAlive {
				n++
			}
		}
		return n
	}

	s.sampleWaiting(t0)
	if got := count(waiting); got != maxSampleWorkersAhead {
		t.Fatalf("%d samples were started ahead of their turn, want %d", got, maxSampleWorkersAhead)
	}
	for i, g := range waiting {
		if want := i < maxSampleWorkersAhead; g.sampleAlive != want {
			t.Errorf("waiting generation %d: sampleAlive = %v, want %v (the ones held longest first)", i, g.sampleAlive, want)
		}
	}

	s.dispatchWork(t0)
	if got := count(waiting); got != maxSampleWorkersAhead {
		t.Errorf("after the pass %d generations that wait on a sample are being sampled, want still %d", got, maxSampleWorkersAhead)
	}
	if got := count(others); got != maxConcurrentSampleWorkers-maxSampleWorkersAhead {
		t.Errorf("the pass started %d of the generations whose turn it was, want %d", got, maxConcurrentSampleWorkers-maxSampleWorkersAhead)
	}

	*clock = t0.Add(time.Second)
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvTimeout, genKey: waiting[0].key(), ahead: true})
	if waiting[maxSampleWorkersAhead].sampleAlive {
		t.Fatal("a worker given up on, but still running, was counted as free")
	}
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvFinished, genKey: waiting[0].key(), ahead: true})
	if waiting[0].sampleAlive || !waiting[maxSampleWorkersAhead].sampleAlive {
		t.Errorf("after one of those workers became free: the next generation that waits was not started (sampleAlive = %v), or the same one was started again (%v)", waiting[maxSampleWorkersAhead].sampleAlive, waiting[0].sampleAlive)
	}
	if s.aliveSampleWorkers != maxConcurrentSampleWorkers || s.aheadSampleWorkers != maxSampleWorkersAhead {
		t.Errorf("aliveSampleWorkers = %d, aheadSampleWorkers = %d, want %d and %d", s.aliveSampleWorkers, s.aheadSampleWorkers, maxConcurrentSampleWorkers, maxSampleWorkersAhead)
	}
}

// TestSamplesAheadAreCountedByTheWorkers covers a generation whose state is
// made anew under the same key while its sample, started ahead of its turn,
// still runs (a discovery pass that could not read the container's process
// ends the generation, the next one finds it again): the worker still counts
// against the workers that may run ahead of the turns.
func TestSamplesAheadAreCountedByTheWorkers(t *testing.T) {
	s, clock, _ := newWaitingSession(t)
	t0 := *clock
	var waiting []*generationState
	for i := 0; i < maxSampleWorkersAhead+1; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.mntNsID, g.rootDev, g.rootIno = 0, "", 0
		g.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(time.Duration(i) * time.Second)}}
		waiting = append(waiting, g)
	}
	*clock = t0.Add(10 * time.Second)
	s.sampleWaiting(*clock)
	last := waiting[maxSampleWorkersAhead]
	if s.aheadSampleWorkers != maxSampleWorkersAhead || last.sampleAlive {
		t.Fatalf("aheadSampleWorkers = %d, want %d, with the generation that began to wait last not started", s.aheadSampleWorkers, maxSampleWorkersAhead)
	}

	again := newGenerationState(waiting[0].container, waiting[0].init, waiting[0].startedAt, evidence.CoveragePartial)
	s.generations[again.key()] = again

	s.sampleWaiting(*clock)
	if last.sampleAlive || s.aheadSampleWorkers != maxSampleWorkersAhead {
		t.Errorf("a sample was started ahead of its turn beyond the %d workers that may run such samples (aheadSampleWorkers = %d)", maxSampleWorkersAhead, s.aheadSampleWorkers)
	}

	// The worker of the generation made anew comes back: its place is free.
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvTimeout, genKey: again.key(), ahead: true})
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvFinished, genKey: again.key(), ahead: true})
	if !last.sampleAlive || s.aheadSampleWorkers != maxSampleWorkersAhead {
		t.Errorf("after that worker came back: sampleAlive = %v for the generation that waits, aheadSampleWorkers = %d, want true and %d", last.sampleAlive, s.aheadSampleWorkers, maxSampleWorkersAhead)
	}
}

// TestSamplesAhead_TheWorkerSaysItWasStartedAhead covers what a worker
// reports back: a sample started ahead of its generation's turn says so, and
// one started at its turn does not, which is what the count of the former
// is kept by.
func TestSamplesAhead_TheWorkerSaysItWasStartedAhead(t *testing.T) {
	s, clock, _ := newWaitingSession(t)
	t0 := *clock
	waits := newReadyGeneration(s, 90, strings64('a'))
	waits.mntNsID, waits.rootDev, waits.rootIno = 0, "", 0
	waits.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0}}
	turn := newReadyGeneration(s, 91, strings64('b'))

	s.sampleWaiting(t0.Add(time.Second))
	s.startSampleWorker(turn, t0.Add(time.Second))
	if s.aheadSampleWorkers != 1 || s.aliveSampleWorkers != 2 {
		t.Fatalf("aheadSampleWorkers = %d, aliveSampleWorkers = %d, want 1 and 2", s.aheadSampleWorkers, s.aliveSampleWorkers)
	}
	for i := 0; i < 2; i++ {
		select {
		case env := <-s.sampleResCh:
			if env.kind != sampleEnvResult {
				t.Fatalf("envelope kind = %v, want a result", env.kind)
			}
			if want := env.genKey == waits.key(); env.ahead != want {
				t.Errorf("the worker of the generation that %s reported ahead = %v", map[bool]string{true: "waits", false: "had its turn"}[want], env.ahead)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a sample worker did not report back")
		}
	}
}

// TestDispatchWork_AGenerationThatWaitsGoesFirst covers a pass with more
// generations than sample workers: the one that holds an event for a sample
// is not left out, although its last sample was started after every other's.
func TestDispatchWork_AGenerationThatWaitsGoesFirst(t *testing.T) {
	s, clock, started := newWaitingSession(t)
	t0 := *clock
	var waits *generationState
	for i := 0; i < maxConcurrentSampleWorkers+1; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.lastSampleStartedAt = t0.Add(-time.Hour)
		waits = g
	}
	waits.lastSampleStartedAt = t0.Add(-time.Second)
	waits.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(-10*time.Second))}

	s.dispatchWork(t0)

	if !waits.sampleAlive {
		t.Fatal("the generation that holds an event for a sample was left out of the pass")
	}
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		if job := startedJob(t, started); job.genKey == waits.key() && len(job.pendingEvents) != 1 {
			t.Errorf("the sample was handed %d held events, want 1", len(job.pendingEvents))
		}
	}
}

// TestHeldEventsOfANewContainerAreCheckedInTime follows a container that
// starts on a host where a generation's own turn comes later than its events
// are kept for. The events of its start are held until the first sample
// confirms the mount view, then until the index is ready; the sample that
// checks them is started when the index becomes ready, not at the
// generation's next turn, so none of them is counted as lost.
func TestHeldEventsOfANewContainerAreCheckedInTime(t *testing.T) {
	s, clock, started := newWaitingSession(t)
	t0 := *clock
	g := newReadyGeneration(s, 90, strings64('n'))
	g.mntNsID, g.rootDev, g.rootIno = 0, "", 0
	g.idxState = indexBuilding
	g.sampleAlive, g.lastSampleStartedAt = true, t0 // its first sample is under way
	s.aliveSampleWorkers = 1

	s.applyEvent(ebpf.Event{Kind: ebpf.EventFileOpen, MountNamespaceID: 1, RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 30, Ino: 31, Path: "/usr/bin/curl"})
	s.applyEvent(ebpf.Event{Kind: ebpf.EventExecSuccess, CgroupID: 90, MountNamespaceID: 1, RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 30, Ino: 31})
	if len(g.pendingMountViewEvents) != 1 {
		t.Fatalf("len(pendingMountViewEvents) = %d, want 1", len(g.pendingMountViewEvents))
	}

	// The first sample confirms the mount view. The index is still being
	// built, so the event goes on waiting for it.
	*clock = t0.Add(time.Second)
	g.sampleAlive, s.aliveSampleWorkers = false, 0
	s.applySampleResult(g, sampleResult{genKey: g.key(), basis: waitingBasis})
	if len(g.pendingEvents) != 1 {
		t.Fatalf("len(pendingEvents) = %d, want 1", len(g.pendingEvents))
	}
	if g.sampleAlive {
		t.Fatal("a sample was started while the index it would check against is not ready")
	}

	// The index becomes ready: a sample is started for what is held.
	*clock = t0.Add(4 * time.Second)
	if err := s.applyDBResult(dbResult{kind: dbJobBuild, genKey: g.key(), dbKind: evidence.DBKindDpkg, dbStatus: evidence.DBStatusOK, buildOK: true, basis: waitingBasis}); err != nil {
		t.Fatalf("applyDBResult: %v", err)
	}
	if !g.sampleAlive {
		t.Fatal("no sample was started when the index became ready")
	}
	job := startedJob(t, started)
	if !job.indexReady || len(job.pendingEvents) != 1 {
		t.Fatalf("the sample was started with indexReady=%v and %d held events, want true and 1", job.indexReady, len(job.pendingEvents))
	}

	*clock = t0.Add(5 * time.Second)
	g.sampleAlive, s.aliveSampleWorkers = false, 0
	s.applySampleResult(g, sampleResult{genKey: g.key(), basis: waitingBasis, indexReadyAtStart: true, verifiedEvents: job.pendingEvents})
	if len(g.pendingEvents) != 0 {
		t.Fatalf("len(pendingEvents) = %d after the sample checked them, want 0", len(g.pendingEvents))
	}

	// The generation's own turn comes only now, long after the events' limit.
	*clock = t0.Add(2 * time.Minute)
	g.pendingLookup = nil // the lookup of the checked event has answered
	g.sampleAlive = true  // keep this pass from sampling it
	s.dispatchWork(*clock)
	if g.incomplete || g.eventsLost != 0 {
		t.Errorf("incomplete = %v, eventsLost = %d, want false and 0", g.incomplete, g.eventsLost)
	}
}

// TestSampleWaiting_OneSampleForWhatIsHeld covers a sample that answers
// nothing of what the generation holds: no further sample is started for the
// same events between passes.
func TestSampleWaiting_OneSampleForWhatIsHeld(t *testing.T) {
	s, clock, started := newWaitingSession(t)
	t0 := *clock
	g := newReadyGeneration(s, 90, strings64('a'))
	g.idxReadyAt = t0
	g.lastSampleStartedAt = t0.Add(-time.Minute)
	g.pendingEvents = []pendingEventItem{heldEvent(1, t0.Add(-time.Second))}

	*clock = t0.Add(time.Second)
	s.sampleWaiting(*clock)
	if !g.sampleAlive {
		t.Fatal("no sample was started for the held event")
	}
	startedJob(t, started)

	// The worker comes back without having been able to check anything.
	*clock = t0.Add(2 * time.Second)
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvTimeout, genKey: g.key(), ahead: true})
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvFinished, genKey: g.key(), ahead: true})

	if g.sampleAlive || s.aliveSampleWorkers != 0 || s.aheadSampleWorkers != 0 {
		t.Errorf("sampleAlive = %v, aliveSampleWorkers = %d: another sample was started for the same held event", g.sampleAlive, s.aliveSampleWorkers)
	}
	if len(g.pendingEvents) != 1 {
		t.Errorf("len(pendingEvents) = %d, want 1", len(g.pendingEvents))
	}
}

// TestSampleWaiting_AFreedWorkerGoesToWhoWaits covers a generation that
// waits on a sample while every worker is busy: it is sampled as soon as one
// of them is free, the one that has waited longest first.
func TestSampleWaiting_AFreedWorkerGoesToWhoWaits(t *testing.T) {
	s, clock, started := newWaitingSession(t)
	t0 := *clock
	var busy []*generationState
	for i := 0; i < maxConcurrentSampleWorkers; i++ {
		g := newReadyGeneration(s, uint64(100+i), strings64(byte('a'+i)))
		g.sampleAlive, g.lastSampleStartedAt = true, t0
		busy = append(busy, g)
	}
	s.aliveSampleWorkers = maxConcurrentSampleWorkers
	later := newReadyGeneration(s, 200, strings64('y'))
	later.mntNsID, later.rootDev, later.rootIno = 0, "", 0
	later.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(2 * time.Second)}}
	longest := newReadyGeneration(s, 201, strings64('z'))
	longest.mntNsID, longest.rootDev, longest.rootIno = 0, "", 0
	longest.pendingMountViewEvents = []pendingMountViewEvent{{receivedAt: t0.Add(time.Second)}}

	*clock = t0.Add(3 * time.Second)
	s.sampleWaiting(*clock)
	if later.sampleAlive || longest.sampleAlive {
		t.Fatal("a sample was started beyond the number of sample workers")
	}

	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvTimeout, genKey: busy[0].key()})
	s.handleSampleEnvelope(sampleEnvelope{kind: sampleEnvFinished, genKey: busy[0].key()})

	if !longest.sampleAlive || later.sampleAlive {
		t.Errorf("after one worker became free: sampleAlive = %v for the generation that waited longest, %v for the other, want true and false", longest.sampleAlive, later.sampleAlive)
	}
	if job := startedJob(t, started); job.genKey != longest.key() {
		t.Errorf("the freed worker went to another generation than the one that waited longest")
	}
	if s.aliveSampleWorkers != maxConcurrentSampleWorkers {
		t.Errorf("aliveSampleWorkers = %d, want %d", s.aliveSampleWorkers, maxConcurrentSampleWorkers)
	}
}

// TestSampleWaiting_TheFirstHeldEventStartsASample covers a generation no
// sample of this session has confirmed the mount view of (one taken over
// from an earlier session, say): the first event held for it starts its
// sample, and the events after it do not start another.
func TestSampleWaiting_TheFirstHeldEventStartsASample(t *testing.T) {
	s, _, started := newWaitingSession(t)
	g := newReadyGeneration(s, 90, strings64('a'))
	g.mntNsID, g.rootDev, g.rootIno = 0, "", 0

	s.applyEvent(ebpf.Event{Kind: ebpf.EventFileOpen, MountNamespaceID: 1, RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 30, Ino: 31, Path: "/usr/bin/curl"})
	s.applyEvent(ebpf.Event{Kind: ebpf.EventExecSuccess, CgroupID: 90, MountNamespaceID: 1, RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 30, Ino: 31})
	if !g.sampleAlive || s.aliveSampleWorkers != 1 {
		t.Fatalf("sampleAlive = %v, aliveSampleWorkers = %d after the first held event, want true and 1", g.sampleAlive, s.aliveSampleWorkers)
	}
	startedJob(t, started)

	s.applyEvent(ebpf.Event{Kind: ebpf.EventFileOpen, MountNamespaceID: 1, RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 30, Ino: 32, Path: "/usr/bin/git"})
	s.applyEvent(ebpf.Event{Kind: ebpf.EventExecSuccess, CgroupID: 90, MountNamespaceID: 1, RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 30, Ino: 32})
	if len(g.pendingMountViewEvents) != 2 {
		t.Fatalf("len(pendingMountViewEvents) = %d, want 2", len(g.pendingMountViewEvents))
	}
	if s.aliveSampleWorkers != 1 {
		t.Errorf("aliveSampleWorkers = %d after a second held event, want 1", s.aliveSampleWorkers)
	}
}

// TestSampleWaiting_NotForARecordThatStaysIncomplete covers a generation
// whose record is already incomplete for good, and one whose container has no
// place yet on a Kubernetes node: neither is sampled ahead of its turn.
func TestSampleWaiting_NotForARecordThatStaysIncomplete(t *testing.T) {
	s, clock, _ := newWaitingSession(t)
	t0 := *clock
	incomplete := newReadyGeneration(s, 90, strings64('a'))
	incomplete.incomplete = true
	incomplete.pendingEvents = []pendingEventItem{heldEvent(1, t0)}

	s.sampleWaiting(t0.Add(time.Second))
	if incomplete.sampleAlive {
		t.Error("a sample was started for a record that stays incomplete")
	}

	s.cfg.Platform = PlatformKubernetes
	unplaced := newReadyGeneration(s, 91, strings64('b'))
	unplaced.pendingEvents = []pendingEventItem{heldEvent(1, t0)}
	s.sampleWaiting(t0.Add(time.Second))
	if unplaced.sampleAlive {
		t.Error("a sample was started for a container that has no place on the node yet")
	}
}
