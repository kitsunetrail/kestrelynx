package sensor

import (
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/sensor/ebpf"
)

// A container started where another one just ended often gets the mount
// namespace inode number, the root device and the root inode of the one
// before (the kernel hands out the lowest free number of each). The tests
// below give both namespaces the inode number 1 and the same root, and tell
// them apart only by the sequence number the kernel never gives twice.
const (
	seqBefore = uint64(101)
	seqAfter  = uint64(102)
)

// TestUsageEvent_PathOfTheNamespaceBeforeIsNotReused: what the namespace
// before recorded for a (dev, inode) says nothing about the file the new
// namespace has there, so an exec in the new one finds no path until the new
// one has reported its own.
func TestUsageEvent_PathOfTheNamespaceBeforeIsNotReused(t *testing.T) {
	s := newTestSessionForEvents()
	g := newReadyGeneration(s, 80, strings64('a'))

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventFileOpen, MountNamespaceID: 1, MountNamespaceSeq: seqBefore,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6, Path: "/old/tool",
	})

	// TGID is left 0, so a path that is not found is counted at once instead
	// of being looked for in a process's maps.
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6,
	})
	if _, ok := g.executables["/old/tool"]; ok {
		t.Error("executables[/old/tool] recorded: the path came from the namespace that held the inode number before")
	}
	if g.eventsLost != 1 {
		t.Errorf("eventsLost = %d, want 1 (no path under the new namespace yet)", g.eventsLost)
	}

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8, Path: "/new/tool",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8,
	})
	if _, ok := g.executables["/new/tool"]; !ok {
		t.Error("executables[/new/tool] missing: the new namespace's own path was not found")
	}
	if g.eventsLost != 1 {
		t.Errorf("eventsLost = %d after the second exec, want it to stay 1", g.eventsLost)
	}
}

// TestReconcileGenerations_RemovalKeepsPathsOfTheNamespaceThatTookItsNumber
// follows a container recreated in place: the new container's processes
// have already opened files by the time a discovery pass finds the old one
// gone. Clearing what the old one recorded must leave what the new one
// reported, or the commands the new one ran while it started have no path
// once they are placed, with their processes already gone.
func TestReconcileGenerations_RemovalKeepsPathsOfTheNamespaceThatTookItsNumber(t *testing.T) {
	s := newTestSessionForEvents()
	cidBefore := strings64('b')
	cidAfter := strings64('c')
	before := newReadyGeneration(s, 100, cidBefore)

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1, MountNamespaceSeq: seqBefore,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6, Path: "/usr/bin/entry",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 100, MountNamespaceID: 1, MountNamespaceSeq: seqBefore,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6,
	})
	if before.mntNsKey != seqBefore {
		t.Fatalf("mntNsKey = %d, want %d from the first event of the generation's own mount view", before.mntNsKey, seqBefore)
	}

	// The new container starts: same inode number, same root, same file.
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6, Path: "/usr/bin/entry",
	})

	groups := map[string]containerGroup{
		cidAfter: {ContainerID: cidAfter, Init: InitProcess{PID: 3, Starttime: 3}},
	}
	s.reconcileGenerations(groups, s.now())

	if _, ok := s.pathIdx.lookup(seqBefore, testRoot, testRootIno, 5, 6); ok {
		t.Error("the removed generation's own namespace still resolves after removal")
	}
	if got, ok := s.pathIdx.lookup(seqAfter, testRoot, testRootIno, 5, 6); !ok || got != "/usr/bin/entry" {
		t.Errorf("lookup under the new namespace = (%q, %v), want (\"/usr/bin/entry\", true)", got, ok)
	}
}

// TestDispatchUsageEvent_NamespaceKeyComesFromAnEventOfTheConfirmedView: a
// generation takes the key of its mount namespace only from an event that
// agrees with the mount view a sample confirmed.
func TestDispatchUsageEvent_NamespaceKeyComesFromAnEventOfTheConfirmedView(t *testing.T) {
	s := newTestSessionForEvents()
	g := newReadyGeneration(s, 80, strings64('d'))

	// Another mount namespace in the container's cgroup (a process that
	// unshared its own): not the generation's view.
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 2, MountNamespaceSeq: 300,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6, Path: "/bin/other",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 2, MountNamespaceSeq: 300,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 5, Ino: 6,
	})
	if g.mntNsKey != 0 {
		t.Fatalf("mntNsKey = %d after an event of another mount namespace, want 0", g.mntNsKey)
	}

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8, Path: "/bin/own",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8,
	})
	if g.mntNsKey != seqAfter {
		t.Errorf("mntNsKey = %d, want %d", g.mntNsKey, seqAfter)
	}
}

// TestDispatchUsageEvent_NamespaceKeyIsTheInodeNumberWithoutASequenceNumber:
// on a kernel that shows no sequence number, paths are recorded, found and
// cleared under the inode number, as they were before there was one.
func TestDispatchUsageEvent_NamespaceKeyIsTheInodeNumberWithoutASequenceNumber(t *testing.T) {
	s := newTestSessionForEvents()
	g := newReadyGeneration(s, 80, strings64('e'))

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8, Path: "/bin/own",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 1,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8,
	})
	if _, ok := g.executables["/bin/own"]; !ok {
		t.Error("executables[/bin/own] missing")
	}
	if g.mntNsKey != 1 {
		t.Fatalf("mntNsKey = %d, want the inode number 1", g.mntNsKey)
	}

	s.reconcileGenerations(map[string]containerGroup{}, s.now())
	if _, ok := s.pathIdx.lookup(1, testRoot, testRootIno, 7, 8); ok {
		t.Error("the removed generation's own namespace still resolves after removal")
	}
	if !g.ended {
		t.Error("the generation was not ended")
	}
}

// TestDispatchUsageEvent_NamespaceThatTookTheNumberLaterIsRefused: once the
// generation knows the key of its own mount namespace, an event that carries
// the same inode number and root under another key is not used, and the
// generation is marked incomplete as for any other mount view.
func TestDispatchUsageEvent_NamespaceThatTookTheNumberLaterIsRefused(t *testing.T) {
	s := newTestSessionForEvents()
	g := newReadyGeneration(s, 80, strings64('f'))

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1, MountNamespaceSeq: seqBefore,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8, Path: "/bin/own",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 1, MountNamespaceSeq: seqBefore,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8,
	})
	if g.mntNsKey != seqBefore || g.incomplete {
		t.Fatalf("mntNsKey = %d incomplete = %v after the generation's own event, want %d and false", g.mntNsKey, g.incomplete, seqBefore)
	}

	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecOpen, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 9, Ino: 10, Path: "/bin/later",
	})
	s.applyEvent(ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 80, MountNamespaceID: 1, MountNamespaceSeq: seqAfter,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 9, Ino: 10,
	})
	if _, ok := g.executables["/bin/later"]; ok {
		t.Errorf("an exec of the namespace that took the number later was recorded")
	}
	if !g.incomplete {
		t.Errorf("incomplete = false, want true after an event of another mount namespace")
	}
	if g.mntNsKey != seqBefore {
		t.Errorf("mntNsKey = %d, want it to stay %d", g.mntNsKey, seqBefore)
	}
}

// unroutedEventOfTheNamespaceBefore is what a container that came and went
// between two discovery passes leaves behind: an event of a cgroup nothing
// names, from a namespace whose inode number the next container now holds.
func unroutedEventOfTheNamespaceBefore() ebpf.Event {
	return ebpf.Event{
		Kind: ebpf.EventExecSuccess, CgroupID: 999, MountNamespaceID: 1, MountNamespaceSeq: seqBefore,
		RootDev: testRootDevRaw, RootIno: testRootIno, Dev: 7, Ino: 8,
	}
}

// generationKnowingItsNamespace is a live generation with the mount view a
// sample confirmed (inode number 1) and the key an event of its own gave it.
func generationKnowingItsNamespace(s *Session, id byte, key uint64) *generationState {
	g := newGenerationState(evidence.ContainerRef{Runtime: "docker", ID: strings64(id)}, InitProcess{PID: 1, Starttime: 1}, s.now(), evidence.CoverageSinceStart)
	g.mntNsID = 1
	g.mntNsKey = key
	s.generations[g.key()] = g
	return g
}

// TestClassifyUnattributedExpiry_UnroutedEventOfTheNamespaceBeforeIsNotHeldAgainstTheNext:
// an unrouted event that expires is not narrowed to the generation that got
// the inode number of the event's namespace once that generation knows its
// own key; a generation that does not know its key yet still is the
// candidate, as the inode number is all there is to go by.
func TestClassifyUnattributedExpiry_UnroutedEventOfTheNamespaceBeforeIsNotHeldAgainstTheNext(t *testing.T) {
	s := newTestSessionForEvents()
	g := generationKnowingItsNamespace(s, 'g', seqAfter)
	item := pendingRouteEvent{ev: unroutedEventOfTheNamespaceBefore(), receivedAt: s.now()}

	if target, tier, _ := s.classifyUnattributedExpiry(nil, routeUnresolved, item); target != nil || tier != 3 {
		t.Errorf("classifyUnattributedExpiry = (%v, tier %d), want no generation and tier 3", target, tier)
	}

	g.mntNsKey = 0
	if target, tier, _ := s.classifyUnattributedExpiry(nil, routeUnresolved, item); target != g || tier != 2 {
		t.Errorf("classifyUnattributedExpiry before the key is known = (%v, tier %d), want the generation and tier 2", target, tier)
	}

	g.mntNsKey = seqBefore
	if target, tier, _ := s.classifyUnattributedExpiry(nil, routeUnresolved, item); target != g || tier != 2 {
		t.Errorf("classifyUnattributedExpiry for the generation's own namespace = (%v, tier %d), want the generation and tier 2", target, tier)
	}
}

// TestApplyForcedGapEviction_NamespaceBeforeIsNotHeldAgainstTheNext: loss
// that names a namespace downgrades the generation whose namespace it is,
// not the one that got the inode number afterwards.
func TestApplyForcedGapEviction_NamespaceBeforeIsNotHeldAgainstTheNext(t *testing.T) {
	s := newTestSessionForEvents()
	next := generationKnowingItsNamespace(s, 'n', seqAfter)
	ev := unroutedEventOfTheNamespaceBefore()

	s.applyForcedGapEviction(uint32(ev.MountNamespaceID), ev.MountNamespaceKey(), 0, 1, time.Time{})
	if next.eventsCoverage != evidence.CoverageSinceStart || next.incomplete {
		t.Errorf("coverage = %q incomplete = %v, want since_start and false: the loss is of the namespace before", next.eventsCoverage, next.incomplete)
	}

	s.applyForcedGapEviction(uint32(ev.MountNamespaceID), seqAfter, 0, 1, time.Time{})
	if next.eventsCoverage != evidence.CoveragePartial {
		t.Errorf("coverage = %q, want partial: the loss is of the generation's own namespace", next.eventsCoverage)
	}
}

// TestPendingRouteEventGating_UnroutedEventOfTheNamespaceBeforeDoesNotGateTheNext:
// while such an event waits to be routed, the generation that got the inode
// number is not shown as incomplete for it.
func TestPendingRouteEventGating_UnroutedEventOfTheNamespaceBeforeDoesNotGateTheNext(t *testing.T) {
	s := newTestSessionForEvents()
	next := generationKnowingItsNamespace(s, 'p', seqAfter)
	s.pendingRouteEvents = []pendingRouteEvent{{ev: unroutedEventOfTheNamespaceBefore(), receivedAt: s.now()}}

	if s.pendingRouteEventGating()[next.container.ID] {
		t.Errorf("the generation is gated by an event of the namespace before")
	}

	next.mntNsKey = seqBefore
	if !s.pendingRouteEventGating()[next.container.ID] {
		t.Errorf("the generation is not gated by an unrouted event of its own namespace")
	}
}
