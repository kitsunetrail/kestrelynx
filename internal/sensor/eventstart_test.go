package sensor

import (
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/sensor/ebpf"
)

// A container that came and went between two discovery passes leaves events
// no generation can take. The tests below place such a process's start at
// tick 300, between a container that was already running (first process at
// tick 100) and one started afterwards (first process at tick 500), and
// check that what the gone container left is held against the first and
// never against the second.
const (
	tickOfTheOlder   = int64(100)
	tickOfTheProcess = int64(300)
	tickOfTheNewer   = int64(500)
)

// eventOfAGoneContainer is an exec of a process that started at tick 300 in
// a cgroup and a mount namespace nothing names.
func eventOfAGoneContainer() ebpf.Event {
	return ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 999, MountNamespaceID: 7, MountNamespaceSeq: 700,
		StartBoottimeNs: ticksToNs(tickOfTheProcess) + 1,
		RootDev:         testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8,
	}
}

// generationStartedAt is a live generation whose mount view no sample has
// confirmed yet, with its first process started at tick.
func generationStartedAt(s *Session, id byte, tick int64) *generationState {
	g := newGenerationState(evidence.ContainerRef{Runtime: "containerd", ID: strings64(id)}, InitProcess{PID: int(tick), Starttime: tick}, s.now(), evidence.CoverageSinceStart)
	s.generations[g.key()] = g
	return g
}

// newKubeTestSessionForEvents is a session on a Kubernetes node that
// collects events, with a discovery pass finished just now.
func newKubeTestSessionForEvents() *Session {
	s := newTestSessionForEvents()
	s.cfg.Platform = PlatformKubernetes
	s.cgroupRoute.checkRoot = "/sys/fs/cgroup"
	s.eventsStatus = evidence.EventsOK
	s.lastCompletedDiscoveryStartedAt = s.now()
	return s
}

func TestStartedAfter(t *testing.T) {
	g := &generationState{init: InitProcess{PID: 1, Starttime: tickOfTheNewer}}
	for _, tc := range []struct {
		name  string
		start uint64
		want  bool
	}{
		{"a start that is not known", 0, false},
		{"a process started ticks before", ticksToNs(tickOfTheProcess), true},
		{"a process started in the tick before", ticksToNs(tickOfTheNewer) - 1, true},
		{"a process started in the first process's own tick", ticksToNs(tickOfTheNewer), false},
		{"a process started later", ticksToNs(tickOfTheNewer + 1), false},
	} {
		if got := g.startedAfter(tc.start); got != tc.want {
			t.Errorf("startedAfter(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestFinalizeRoutedItem_EventOfAGoneContainerIsNotHeldAgainstTheNextOne
// follows, on a Kubernetes node, an event that waited out its time without a
// generation to take it: the container that was already running when the
// event's process started is downgraded, the one started afterwards is not,
// with its mount view still to be confirmed.
func TestFinalizeRoutedItem_EventOfAGoneContainerIsNotHeldAgainstTheNextOne(t *testing.T) {
	s := newKubeTestSessionForEvents()
	older := generationStartedAt(s, 'a', tickOfTheOlder)
	newer := generationStartedAt(s, 'b', tickOfTheNewer)

	item := pendingRouteEvent{ev: eventOfAGoneContainer(), receivedAt: s.now().Add(-pendingRouteEventTTL - time.Second)}
	s.finalizeRoutedItem(nil, routePending, item, s.now())

	if !older.incomplete || older.eventsCoverage != evidence.CoveragePartial {
		t.Errorf("older = {coverage=%q incomplete=%v}, want {partial, true}: it was running when the process started", older.eventsCoverage, older.incomplete)
	}
	if newer.incomplete || newer.eventsCoverage != evidence.CoverageSinceStart {
		t.Errorf("newer = {coverage=%q incomplete=%v}, want {since_start, false}: the process started before its first one", newer.eventsCoverage, newer.incomplete)
	}
	if s.eventsUnclassified != 1 {
		t.Errorf("eventsUnclassified = %d, want 1", s.eventsUnclassified)
	}
}

// TestFinalizeRoutedItem_ContainerFoundAfterAGoneContainersEventStartsWhole:
// a container that is found only after such an event was given up starts out
// with a gap noted if it had started by the time the event's process did,
// and whole if it started later.
func TestFinalizeRoutedItem_ContainerFoundAfterAGoneContainersEventStartsWhole(t *testing.T) {
	s := newKubeTestSessionForEvents()
	item := pendingRouteEvent{ev: eventOfAGoneContainer(), receivedAt: s.now().Add(-pendingRouteEventTTL - time.Second)}
	s.finalizeRoutedItem(nil, routePending, item, s.now())

	if !s.forcedGapWatermarkSet || s.forcedGapWatermarkTicks != tickOfTheProcess {
		t.Fatalf("watermark = (%d, set=%v), want (%d, true): the tick the process started in", s.forcedGapWatermarkTicks, s.forcedGapWatermarkSet, tickOfTheProcess)
	}

	cidSameTick, cidLater := strings64('c'), strings64('d')
	s.reconcileGenerations(map[string]containerGroup{
		cidSameTick: {ContainerID: cidSameTick, ScopePath: "/kubepods/podx/" + cidSameTick, Init: InitProcess{PID: 3, Starttime: tickOfTheProcess}},
		cidLater:    {ContainerID: cidLater, ScopePath: "/kubepods/podx/" + cidLater, Init: InitProcess{PID: 4, Starttime: tickOfTheNewer}},
	}, s.now())

	sameTick, later := liveGeneration(t, s, cidSameTick), liveGeneration(t, s, cidLater)
	if sameTick == nil || later == nil {
		t.Fatalf("generations = (%v, %v), want both made", sameTick, later)
	}
	if !sameTick.incomplete || sameTick.eventsCoverage != evidence.CoveragePartial {
		t.Errorf("started in the process's tick = {coverage=%q incomplete=%v}, want {partial, true}", sameTick.eventsCoverage, sameTick.incomplete)
	}
	if later.incomplete || later.eventsCoverage != evidence.CoverageSinceStart {
		t.Errorf("started later = {coverage=%q incomplete=%v}, want {since_start, false}", later.eventsCoverage, later.incomplete)
	}
}

// TestApplyForcedGapEviction_LossOfNoSingleEventStaysHeldAgainstEveryGeneration:
// loss that is no single event's has no process start to go by, and is held
// against every generation and against any found later, as before.
func TestApplyForcedGapEviction_LossOfNoSingleEventStaysHeldAgainstEveryGeneration(t *testing.T) {
	s := newKubeTestSessionForEvents()
	older := generationStartedAt(s, 'e', tickOfTheOlder)
	newer := generationStartedAt(s, 'f', tickOfTheNewer)

	s.applyForcedGapEviction(0, 0, 0, 3, time.Time{})

	if !older.incomplete || !newer.incomplete {
		t.Errorf("incomplete = (%v, %v), want both true", older.incomplete, newer.incomplete)
	}
	now, err := bootTicksNow()
	if err != nil {
		t.Skipf("no boot-relative clock: %v", err)
	}
	if !s.forcedGapWatermarkSet || s.forcedGapWatermarkTicks <= tickOfTheNewer || s.forcedGapWatermarkTicks > now {
		t.Errorf("watermark = (%d, set=%v), want this instant (at most %d)", s.forcedGapWatermarkTicks, s.forcedGapWatermarkSet, now)
	}
}

// TestApplyForcedGapEviction_WatermarkIsNeverLowered: a mark already raised
// for loss with no process start stays where it is when a later loss names a
// process that started long before.
func TestApplyForcedGapEviction_WatermarkIsNeverLowered(t *testing.T) {
	s := newKubeTestSessionForEvents()
	s.forcedGapWatermarkSet, s.forcedGapWatermarkTicks = true, 9000

	ev := eventOfAGoneContainer()
	s.applyForcedGapEviction(uint32(ev.MountNamespaceID), ev.MountNamespaceKey(), ev.StartBoottimeNs, 1, time.Time{})

	if s.forcedGapWatermarkTicks != 9000 {
		t.Errorf("watermark = %d, want it to stay 9000", s.forcedGapWatermarkTicks)
	}
}

// TestRaiseGapWatermarkTo_TheFirstTickCountsAsAMark: tick 0 is a tick like
// any other, and a mark raised to it protects what had started in it.
func TestRaiseGapWatermarkTo_TheFirstTickCountsAsAMark(t *testing.T) {
	s := newKubeTestSessionForEvents()
	s.attachedAtBootTicks = -1

	s.raiseGapWatermarkTo(0)

	if !s.forcedGapWatermarkSet || s.forcedGapWatermarkTicks != 0 {
		t.Fatalf("watermark = (%d, set=%v), want (0, true)", s.forcedGapWatermarkTicks, s.forcedGapWatermarkSet)
	}
	if coverage, protected := s.initialEventsCoverage(0); coverage != evidence.CoveragePartial || !protected {
		t.Errorf("initialEventsCoverage(0) = (%q, %v), want (partial, true)", coverage, protected)
	}
	if coverage, protected := s.initialEventsCoverage(1); coverage != evidence.CoverageSinceStart || protected {
		t.Errorf("initialEventsCoverage(1) = (%q, %v), want (since_start, false)", coverage, protected)
	}
}

// TestQueuePendingRouteEvent_EvictedEventOfAGoneContainerIsNotHeldAgainstTheNextOne:
// the same holds for an event pushed out of a full queue before its time.
func TestQueuePendingRouteEvent_EvictedEventOfAGoneContainerIsNotHeldAgainstTheNextOne(t *testing.T) {
	s := newKubeTestSessionForEvents()
	older := generationStartedAt(s, 'g', tickOfTheOlder)
	newer := generationStartedAt(s, 'h', tickOfTheNewer)

	// Placing the evicted event again asks for a discovery pass; one was
	// asked for just now, so none is started here.
	s.lastEarlyDiscoveryRequest = s.now()

	item := pendingRouteEvent{ev: eventOfAGoneContainer(), receivedAt: s.now()}
	for i := 0; i < maxPendingRouteEvents; i++ {
		s.pendingRouteEvents = append(s.pendingRouteEvents, item)
	}
	// The event that takes the freed place is of a process started after
	// both generations: it is the evicted one's start that decides.
	added := item
	added.ev.StartBoottimeNs = ticksToNs(tickOfTheNewer + 100)
	s.queuePendingRouteEvent(added)

	if !older.incomplete {
		t.Errorf("older.incomplete = false, want true")
	}
	if newer.incomplete {
		t.Errorf("newer.incomplete = true, want false: the evicted event's process started before its first one")
	}
}

// TestClassifyUnattributedExpiry_EventOfAnOlderProcessIsNotNarrowedToALaterGeneration:
// a generation whose confirmed mount namespace carries the inode number of
// the event's is the one candidate only if the event's process could have
// been its own.
func TestClassifyUnattributedExpiry_EventOfAnOlderProcessIsNotNarrowedToALaterGeneration(t *testing.T) {
	s := newTestSessionForEvents()
	g := generationStartedAt(s, 'i', tickOfTheNewer)
	g.mntNsID = 7

	ev := eventOfAGoneContainer()
	item := pendingRouteEvent{ev: ev, receivedAt: s.now()}
	if target, tier, _ := s.classifyUnattributedExpiry(nil, routeUnresolved, item); target != nil || tier != 3 {
		t.Errorf("classifyUnattributedExpiry = (%v, tier %d), want no generation and tier 3", target, tier)
	}

	item.ev.StartBoottimeNs = ticksToNs(tickOfTheNewer + 1)
	if target, tier, _ := s.classifyUnattributedExpiry(nil, routeUnresolved, item); target != g || tier != 2 {
		t.Errorf("classifyUnattributedExpiry for a process started later = (%v, tier %d), want the generation and tier 2", target, tier)
	}
}

// TestPendingRouteEventGating_EventOfAnOlderProcessDoesNotGateALaterGeneration:
// while such an event waits, only a generation its process could have been
// of is shown as incomplete for it, whether the event's cgroup is not known
// at all or names the generation's own container.
func TestPendingRouteEventGating_EventOfAnOlderProcessDoesNotGateALaterGeneration(t *testing.T) {
	s := newTestSessionForEvents()
	older := generationStartedAt(s, 'j', tickOfTheOlder)
	newer := generationStartedAt(s, 'k', tickOfTheNewer)

	s.pendingRouteEvents = []pendingRouteEvent{{ev: eventOfAGoneContainer(), receivedAt: s.now()}}
	gating := s.pendingRouteEventGating()
	if !gating[older.container.ID] {
		t.Errorf("the generation that was running is not gated by an event of a cgroup nothing names")
	}
	if gating[newer.container.ID] {
		t.Errorf("the generation started afterwards is gated by an event of a cgroup nothing names")
	}

	// The same event in a cgroup that names the later generation's container:
	// what a generation before it, of the same container, left behind.
	s.cgroupRoute.set(999, "/docker/"+newer.container.ID, newer.container.ID)
	if s.pendingRouteEventGating()[newer.container.ID] {
		t.Errorf("the generation is gated by an event of its container from before its first process started")
	}

	s.pendingRouteEvents[0].ev.StartBoottimeNs = ticksToNs(tickOfTheNewer + 1)
	if !s.pendingRouteEventGating()[newer.container.ID] {
		t.Errorf("the generation is not gated by an unrouted event of its own container")
	}
}
