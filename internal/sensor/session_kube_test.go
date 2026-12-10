package sensor

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

func newKubeTestSession() *Session {
	s := newTestSession()
	s.cfg.Platform = PlatformKubernetes
	s.cfg.NodeName, s.cfg.PodUID = "node-a", kubePod1
	return s
}

func liveGeneration(t *testing.T, s *Session, id string) *generationState {
	t.Helper()
	var found *generationState
	for _, g := range s.generations {
		if g.container.ID == id && !g.ended {
			if found != nil {
				t.Fatalf("two live generations for %s", id[:8])
			}
			found = g
		}
	}
	return found
}

const kubeScopeA = "/kubepods/pod" + kubePod1 + "/" + kubeIDA

func kubeGroup(init InitProcess, procs ...InitProcess) containerGroup {
	return containerGroup{ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Init: init, Processes: append([]InitProcess{init}, procs...)}
}

func TestReconcileKubernetes_RecordsThePodAndTheScope(t *testing.T) {
	s := newKubeTestSession()
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5})}, time.Unix(1000, 0))
	g := liveGeneration(t, s, kubeIDA)
	if g == nil || g.container.Runtime != evidence.RuntimeContainerd || g.container.PodUID != kubePod1 || g.scopePath != kubeScopeA || g.incomplete {
		t.Fatalf("generation = %+v", g)
	}
	if !s.placed(g) {
		t.Fatalf("a generation with its scope is not placed")
	}
}

// A container whose cgroup is there and none of whose processes could be
// placed is not gone: its generation goes on, with the gap noted.
func TestReconcileKubernetes_AnUnresolvedContainerKeepsItsGeneration(t *testing.T) {
	s := newKubeTestSession()
	now := time.Unix(1000, 0)
	init := InitProcess{PID: 10, Starttime: 5}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(init)}, now)
	first := liveGeneration(t, s, kubeIDA)

	unresolved := containerGroup{ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Unresolved: true, MembersUnknown: true}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: unresolved}, now.Add(30*time.Second))
	g := liveGeneration(t, s, kubeIDA)
	if g != first || !g.incomplete || len(g.pendingProcesses) != 0 {
		t.Fatalf("after an unresolved pass: same generation %v, incomplete %v, processes %v", g == first, g.incomplete, g.pendingProcesses)
	}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(init)}, now.Add(60*time.Second))
	if g := liveGeneration(t, s, kubeIDA); g != first || !g.incomplete {
		t.Fatalf("after the container was placed again: same generation %v, incomplete %v", g == first, g.incomplete)
	}
}

// A container first seen in a pass that could not place its processes gets
// no generation then; the one it gets later starts out with the gap noted.
func TestReconcileKubernetes_AGapBeforeTheFirstGenerationIsKept(t *testing.T) {
	s := newKubeTestSession()
	now := time.Unix(1000, 0)
	unresolved := containerGroup{ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Unresolved: true, MembersUnknown: true}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: unresolved}, now)
	if g := liveGeneration(t, s, kubeIDA); g != nil {
		t.Fatalf("a generation was made from an unresolved container: %+v", g)
	}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5})}, now.Add(30*time.Second))
	if g := liveGeneration(t, s, kubeIDA); g == nil || !g.incomplete {
		t.Fatalf("the generation made later does not carry the gap: %+v", g)
	}
	// Once the container is gone the note goes with it.
	s.reconcileGenerations(map[string]containerGroup{}, now.Add(60*time.Second))
	if s.membersUnknown[kubeIDA] {
		t.Fatalf("the note outlived the container")
	}
}

// With processes missing, another first process is no sign that the
// container was started again.
func TestReconcileKubernetes_AnotherFirstProcessAmongMissingOnesChangesNothing(t *testing.T) {
	s := newKubeTestSession()
	now := time.Unix(1000, 0)
	init, worker := InitProcess{PID: 10, Starttime: 5}, InitProcess{PID: 20, Starttime: 9}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(init, worker)}, now)
	first := liveGeneration(t, s, kubeIDA)

	partial := containerGroup{ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Init: worker, Processes: []InitProcess{worker}, MembersUnknown: true}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: partial}, now.Add(30*time.Second))
	g := liveGeneration(t, s, kubeIDA)
	if g != first || !g.incomplete || g.init != init || len(g.pendingProcesses) != 0 {
		t.Fatalf("after a pass that missed the first process: same %v, incomplete %v, init %+v, processes %v", g == first, g.incomplete, g.init, g.pendingProcesses)
	}
	ended := 0
	for _, x := range s.generations {
		if x.ended {
			ended++
		}
	}
	if ended != 0 {
		t.Fatalf("%d generations were ended", ended)
	}
	// With every process told, another first process is a new generation.
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: {ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Init: worker, Processes: []InitProcess{worker}}}, now.Add(60*time.Second))
	if g := liveGeneration(t, s, kubeIDA); g == first || g.init != worker || !g.incomplete {
		t.Fatalf("a new generation after the gap: same %v, init %+v, incomplete %v", g == first, g.init, g.incomplete)
	}
}

// A generation taken over from an earlier session's evidence is not read
// until a pass of this session has placed its container.
func TestKubernetesGenerationIsNotReadBeforeItIsPlaced(t *testing.T) {
	s := newKubeTestSession()
	ref := evidence.ContainerRef{Runtime: evidence.RuntimeContainerd, ID: kubeIDA, PodUID: kubePod1}
	restored := newGenerationState(ref, InitProcess{PID: 10, Starttime: 5}, time.Unix(900, 0), evidence.CoveragePartial)
	s.generations[restored.key()] = restored
	if s.placed(restored) {
		t.Fatalf("a generation without a scope counts as placed on Kubernetes")
	}
	docker := newTestSession()
	if !docker.placed(restored) {
		t.Fatalf("on a Docker host a generation needs no scope")
	}
	unresolved := containerGroup{ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Unresolved: true, MembersUnknown: true}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: unresolved}, time.Unix(1000, 0))
	if s.placed(restored) || !restored.incomplete {
		t.Fatalf("after an unresolved pass: placed %v, incomplete %v", s.placed(restored), restored.incomplete)
	}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5})}, time.Unix(1030, 0))
	if !s.placed(restored) || restored.scopePath != kubeScopeA {
		t.Fatalf("after the container was placed: placed %v, scope %q", s.placed(restored), restored.scopePath)
	}
}

// A discovery pass that did not finish leaves its mark on every container
// observed so far and on any that is found later and had started by then.
func TestKubernetesDiscoveryThatDidNotFinish(t *testing.T) {
	s := newKubeTestSession()
	s.eventsStatus = evidence.EventsOK
	now := time.Unix(1000, 0)
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5})}, now)
	g := liveGeneration(t, s, kubeIDA)
	s.discoveryGen, s.discoveryInFlight = 1, true
	if s.applyDiscoveryResult(discoveryResult{gen: 1, err: errDiscoveryIncomplete, now: now}) {
		t.Fatalf("an unfinished pass was applied")
	}
	if !g.incomplete || !s.forcedGapWatermarkSet {
		t.Fatalf("incomplete %v, watermark set %v", g.incomplete, s.forcedGapWatermarkSet)
	}
	if cov, protected := s.initialEventsCoverage(1); cov == evidence.CoverageSinceStart || !protected {
		t.Fatalf("a container that had started by then: coverage %s, protected %v", cov, protected)
	}
	// Found later, with or without events being collected, a container that
	// had started by then starts out incomplete.
	for _, status := range []evidence.EventsStatus{evidence.EventsOK, evidence.EventsUnavailable} {
		s.eventsStatus = status
		group := containerGroup{ContainerID: kubeIDB, PodUID: kubePod2, ScopePath: "/kubepods/pod" + kubePod2 + "/" + kubeIDB,
			Init: InitProcess{PID: 30, Starttime: 7}, Processes: []InitProcess{{PID: 30, Starttime: 7}}}
		s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5}), kubeIDB: group}, now.Add(time.Minute))
		if later := liveGeneration(t, s, kubeIDB); later == nil || !later.incomplete {
			t.Fatalf("events %s: a container found after the unfinished pass: %+v", status, later)
		}
		s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5})}, now.Add(2*time.Minute))
		for k, x := range s.generations {
			if x.container.ID == kubeIDB {
				delete(s.generations, k)
			}
		}
	}
}

// A container that was seen once, unresolved, and is gone before a
// generation was ever made for it leaves no note behind.
func TestReconcileKubernetes_ANoteDoesNotOutliveAContainerWithoutGeneration(t *testing.T) {
	s := newKubeTestSession()
	now := time.Unix(1000, 0)
	unresolved := containerGroup{ContainerID: kubeIDA, PodUID: kubePod1, ScopePath: kubeScopeA, Unresolved: true, MembersUnknown: true}
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: unresolved}, now)
	if !s.membersUnknown[kubeIDA] {
		t.Fatalf("the unresolved container was not noted")
	}
	s.reconcileGenerations(map[string]containerGroup{}, now.Add(30*time.Second))
	if len(s.membersUnknown) != 0 {
		t.Fatalf("notes left after the container is gone: %v", s.membersUnknown)
	}
}

// What a Kubernetes file holds is kept under the number of values its reader
// counts, by dropping what has ended first and then cutting, and marking, the
// generation that holds the most.
func TestTrimToValueBudget(t *testing.T) {
	names := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "p"
		}
		return out
	}
	ended := time.Unix(900, 0)
	gens := []evidence.Generation{
		{Container: evidence.ContainerRef{ID: "old"}, EndedAt: &ended, PackageDB: evidence.PackageDBInfo{NoFileList: names(400)}},
		{Container: evidence.ContainerRef{ID: "big"}, PackageDB: evidence.PackageDBInfo{NoFileList: names(500)},
			OSPackages: []evidence.OSPackageEvidence{{Name: "used", Version: "1"}}},
		{Container: evidence.ContainerRef{ID: "small"}, PackageDB: evidence.PackageDBInfo{NoFileList: names(10)}},
	}
	_, before := evidence.CountedValues(gens)
	if trimToValueBudget(&gens, before) {
		t.Fatalf("a snapshot within the budget was changed")
	}
	if !trimToValueBudget(&gens, 300) {
		t.Fatalf("a snapshot over the budget was not changed")
	}
	if _, total := evidence.CountedValues(gens); total > 300 {
		t.Fatalf("%d values are left, over the budget", total)
	}
	if len(gens) != 2 || gens[0].Container.ID != "big" {
		t.Fatalf("generations left: %+v", gens)
	}
	big, small := gens[0], gens[1]
	if !big.Truncated || len(big.OSPackages) != 1 || len(big.PackageDB.NoFileList) >= 500 {
		t.Fatalf("the largest generation: truncated %v, %d used, %d without file list", big.Truncated, len(big.OSPackages), len(big.PackageDB.NoFileList))
	}
	if small.Truncated || len(small.PackageDB.NoFileList) != 10 {
		t.Fatalf("a generation that was not cut was changed: %+v", small)
	}
}

// A process can hold more listening sockets than any array of a Kubernetes
// file may have elements. What is written names a bounded number of them and
// is read back; the session's own records are left as they are.
func TestCapListenersKeepsAFileReadable(t *testing.T) {
	many := make([]string, evidence.MaxArrayElements+1)
	for i := range many {
		many[i] = "tcp:0.0.0.0:1"
	}
	now := time.Now().UTC().Truncate(time.Second)
	obs := []evidence.ProcessObservation{{Exe: "/bin/a", Listeners: many, LastSeen: now}, {Exe: "/bin/b", Listeners: []string{"tcp:0.0.0.0:2"}, LastSeen: now}}
	kinds := map[evidence.EvidenceKind]evidence.KindObservation{evidence.KindExe: {FirstSeen: now, LastSeen: now, Samples: 1}}
	gen := func() evidence.Generation {
		return evidence.Generation{
			Container: evidence.ContainerRef{Runtime: evidence.RuntimeContainerd, ID: kubeIDA, PodUID: kubePod1},
			Init:      evidence.InitProcess{PID: 10, Starttime: 5}, StartedAt: now, LastVerifiedAt: now,
			State: evidence.StateObserving, PackageDB: evidence.PackageDBInfo{Status: evidence.DBStatusOK}, EventsCoverage: evidence.CoverageNone,
			OSPackages:  []evidence.OSPackageEvidence{{Name: "p", Version: "1", Kinds: kinds, Observations: obs}},
			Executables: []evidence.ExecutableEvidence{{Path: "/bin/a", Kinds: kinds, Observations: obs}},
		}
	}
	snap := evidence.Snapshot{
		Schema: evidence.SchemaKubernetes,
		Sensor: evidence.SensorInfo{
			SessionID: "s", SessionStartedAt: now, HeartbeatAt: now, IntervalSeconds: 30, Status: evidence.SensorOK,
			Events: evidence.EventsInfo{Status: evidence.EventsUnavailable},
			Node:   &evidence.NodeInfo{Name: "node-a", BootID: "de9b7de4-609c-4d15-bd68-302e1a69e083", PodUID: kubePod1, ContainerID: kubeIDB}, Seq: 1,
		},
		Generations: []evidence.Generation{gen(), {
			Container: evidence.ContainerRef{Runtime: evidence.RuntimeContainerd, ID: kubeIDB, PodUID: kubePod2},
			Init:      evidence.InitProcess{PID: 20, Starttime: 6}, StartedAt: now, LastVerifiedAt: now,
			State: evidence.StateObserving, PackageDB: evidence.PackageDBInfo{Status: evidence.DBStatusOK}, EventsCoverage: evidence.CoverageNone,
		}},
	}
	// As it is, the file is refused whole.
	raw, err := evidence.Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Decode(raw, now.Add(time.Second), evidence.SchemaKubernetes); err == nil {
		t.Fatalf("a file with an array over the reader's bound was read")
	}
	if !capListeners(snap.Generations) {
		t.Fatalf("nothing was cut")
	}
	raw, err = evidence.Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	got, err := evidence.Decode(raw, now.Add(time.Second), evidence.SchemaKubernetes)
	if err != nil {
		t.Fatalf("the file is still refused: %v", err)
	}
	g := got.Generations[0]
	if !g.Truncated || len(g.OSPackages[0].Observations[0].Listeners) != maxWrittenListeners || len(g.Executables[0].Observations[0].Listeners) != maxWrittenListeners ||
		len(g.OSPackages[0].Observations[1].Listeners) != 1 {
		t.Fatalf("the generation as read back: truncated %v, %d and %d listeners", g.Truncated, len(g.OSPackages[0].Observations[0].Listeners), len(g.Executables[0].Observations[0].Listeners))
	}
	if got.Generations[1].Truncated {
		t.Fatalf("a generation nothing was cut from is marked")
	}
	// The records the snapshot was built from still hold every socket.
	if len(obs[0].Listeners) != len(many) {
		t.Fatalf("the session's own record was cut to %d", len(obs[0].Listeners))
	}
	if capListeners([]evidence.Generation{got.Generations[1]}) {
		t.Fatalf("a generation within the bound was changed")
	}

	// The inputs a package database failed on are bounded the same way.
	failures := make([]evidence.ParseFailure, evidence.MaxArrayElements+1)
	for i := range failures {
		failures[i] = evidence.ParseFailure{Input: "list", Path: "/p", FailedAt: now, Count: 1, RetryAfter: now}
	}
	snap.Generations = []evidence.Generation{got.Generations[1]}
	snap.Generations[0].ParseFailed = failures
	if raw, err = evidence.Encode(snap); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Decode(raw, now.Add(time.Second), evidence.SchemaKubernetes); err == nil {
		t.Fatalf("a file with too many failed inputs was read")
	}
	// Through what the writer does to a snapshot: the list is cut, and a
	// generation of another container beside it is left whole.
	other := gen()
	other.Container.ID, other.Init.PID = kubeIDA, 77
	other.OSPackages[0].Observations, other.Executables[0].Observations = nil, nil
	snap.Generations = append(snap.Generations, other)
	if !fitSnapshot(&snap) {
		t.Fatalf("the failed inputs were not cut")
	}
	if raw, err = evidence.Encode(snap); err != nil {
		t.Fatal(err)
	}
	back, err := evidence.Decode(raw, now.Add(time.Second), evidence.SchemaKubernetes)
	if err != nil || len(back.Generations) != 2 || !back.Generations[0].Truncated || len(back.Generations[0].ParseFailed) != maxWrittenParseFailures {
		t.Fatalf("after the cut: %v, %+v", err, back.Generations)
	}
	if o := back.Generations[1]; o.Truncated || len(o.OSPackages) != 1 || len(o.Executables) != 1 {
		t.Fatalf("the other container's generation was changed: %+v", o)
	}
	// A Docker snapshot is cut the same way: its reader counts the same.
	dockerSnap := evidence.Snapshot{Schema: evidence.Schema, Generations: []evidence.Generation{{ParseFailed: failures[:maxWrittenParseFailures+1]}}}
	if !fitSnapshot(&dockerSnap) || len(dockerSnap.Generations[0].ParseFailed) != maxWrittenParseFailures || !dockerSnap.Generations[0].Truncated {
		t.Fatalf("a Docker snapshot was not cut")
	}
	if len(failures) != evidence.MaxArrayElements+1 {
		t.Fatalf("the session's own list was cut")
	}
}

// On a Kubernetes node a generation holds a bounded number of failed inputs,
// however many a container produces over time; one more than that is noted
// as a read that was cut short.
func TestKubernetesGenerationHoldsABoundedNumberOfParseFailures(t *testing.T) {
	s := newKubeTestSession()
	now := time.Unix(1000, 0)
	s.reconcileGenerations(map[string]containerGroup{kubeIDA: kubeGroup(InitProcess{PID: 10, Starttime: 5})}, now)
	g := liveGeneration(t, s, kubeIDA)
	for i := 0; i < maxWrittenParseFailures; i++ {
		g.recordParseFailure("list", "/var/lib/dpkg/info/"+strconv.Itoa(i), "1", uint64(i), 1, now, s.cfg.Interval)
	}
	if len(g.parseFailed) != maxWrittenParseFailures || g.truncated {
		t.Fatalf("at the bound: %d held, truncated %v", len(g.parseFailed), g.truncated)
	}
	// One that is held already is still updated.
	g.recordParseFailure("list", "/var/lib/dpkg/info/0", "1", 0, 1, now.Add(time.Minute), s.cfg.Interval)
	if g.truncated || g.parseFailed[0].Count != 2 {
		t.Fatalf("a repeat of a held failure: truncated %v, count %d", g.truncated, g.parseFailed[0].Count)
	}
	g.recordParseFailure("list", "/var/lib/dpkg/info/new", "1", 99999, 1, now, s.cfg.Interval)
	if len(g.parseFailed) != maxWrittenParseFailures || !g.truncated {
		t.Fatalf("past the bound: %d held, truncated %v", len(g.parseFailed), g.truncated)
	}

	// A Docker host keeps every failure, as before.
	d := newTestSession()
	d.reconcileGenerations(map[string]containerGroup{kubeIDA: {ContainerID: kubeIDA, Init: InitProcess{PID: 10, Starttime: 5}, Processes: []InitProcess{{PID: 10, Starttime: 5}}}}, now)
	dg := liveGeneration(t, d, kubeIDA)
	for i := 0; i <= maxWrittenParseFailures; i++ {
		dg.recordParseFailure("list", "/p/"+strconv.Itoa(i), "1", uint64(i), 1, now, d.cfg.Interval)
	}
	if len(dg.parseFailed) != maxWrittenParseFailures+1 || dg.truncated {
		t.Fatalf("on a Docker host: %d held, truncated %v", len(dg.parseFailed), dg.truncated)
	}
}

func TestKubernetesRestoreHoldsABoundedNumberOfParseFailures(t *testing.T) {
	const bootID = "de9b7de4-609c-4d15-bd68-302e1a69e083"
	now := time.Now().UTC().Truncate(time.Second)
	failures := make([]evidence.ParseFailure, maxWrittenParseFailures+1)
	for i := range failures {
		failures[i] = evidence.ParseFailure{Input: "list", Path: "/var/lib/dpkg/info/p" + strconv.Itoa(i) + ".list", FailedAt: now, Count: 3, RetryAfter: now.Add(time.Hour)}
	}
	snap := evidence.Snapshot{
		Schema: evidence.SchemaKubernetes,
		Sensor: evidence.SensorInfo{
			SessionID: "prev", SessionStartedAt: now, HeartbeatAt: now, IntervalSeconds: 30, Status: evidence.SensorOK,
			Events: evidence.EventsInfo{Status: evidence.EventsUnavailable},
			Node:   &evidence.NodeInfo{Name: "node-a", BootID: bootID, PodUID: kubePod1, ContainerID: kubeIDB}, Seq: 1,
		},
		Generations: []evidence.Generation{{
			Container: evidence.ContainerRef{Runtime: evidence.RuntimeContainerd, ID: kubeIDA, PodUID: kubePod2},
			Init:      evidence.InitProcess{PID: 10, Starttime: 5}, StartedAt: now, LastVerifiedAt: now,
			State: evidence.StateParseFailed, PackageDB: evidence.PackageDBInfo{Status: evidence.DBStatusOK}, EventsCoverage: evidence.CoverageNone,
			ParseFailed: failures,
		}},
	}
	restore := func(t *testing.T, s *Session, snap evidence.Snapshot) *generationState {
		t.Helper()
		dir := t.TempDir()
		f, err := os.OpenFile(filepath.Join(dir, evidence.FileName), os.O_RDWR|os.O_CREATE, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := evidence.WriteTo(f, snap); err != nil {
			t.Fatal(err)
		}
		s.cfg.EvidenceDir = dir
		s.now = func() time.Time { return now.Add(time.Second) }
		s.loadPreviousEvidence()
		if len(s.generations) != 1 {
			t.Fatalf("%d generations restored, want 1", len(s.generations))
		}
		for _, g := range s.generations {
			return g
		}
		return nil
	}

	s := newKubeTestSession()
	s.bootID = bootID
	g := restore(t, s, snap)
	if len(g.parseFailed) != maxWrittenParseFailures || !g.truncated {
		t.Fatalf("restored with %d failed inputs, truncated %v", len(g.parseFailed), g.truncated)
	}
	if pf := g.parseFailed[0]; pf.Count != 3 || !pf.RetryAfter.Equal(now.Add(time.Hour)) {
		t.Fatalf("a held record lost its retry schedule: %+v", pf)
	}

	// Within the bound nothing is marked.
	snap.Generations[0].ParseFailed = failures[:maxWrittenParseFailures]
	s = newKubeTestSession()
	s.bootID = bootID
	if g := restore(t, s, snap); len(g.parseFailed) != maxWrittenParseFailures || g.truncated {
		t.Fatalf("at the bound: %d failed inputs, truncated %v", len(g.parseFailed), g.truncated)
	}

	// The Docker Sensor restores every record.
	snap.Schema, snap.Sensor.Node, snap.Sensor.Seq = evidence.Schema, nil, 0
	snap.Generations[0].Container = evidence.ContainerRef{Runtime: evidence.RuntimeDocker, ID: kubeIDA}
	snap.Generations[0].ParseFailed = failures
	if g := restore(t, newTestSession(), snap); len(g.parseFailed) != len(failures) || g.truncated {
		t.Fatalf("a Docker generation restored with %d failed inputs, truncated %v", len(g.parseFailed), g.truncated)
	}
}
