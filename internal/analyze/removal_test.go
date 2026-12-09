package analyze

import (
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

const (
	removalIDA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	removalIDB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func removalSubject(t *testing.T) inventory.ImageSubject {
	t.Helper()
	return inventory.ImageSubject{Ref: "app:1", Key: inventory.EntityKey{Digest: configDigest(t, contentA)}, Resolved: true}
}

// removalGen is an observing generation of the container id whose record
// names the given packages as used.
func removalGen(id string, pid int, used ...evidence.OSPackageEvidence) evidence.Generation {
	g := baseGeneration()
	g.Container.ID = id
	g.Init.PID = pid
	g.StartedAt = runtimeNow.Add(-time.Hour)
	g.OSPackages = used
	return g
}

// A generation that does not say when its observation began cannot support
// "not observed": the container's own start does not stand in for the time.
func TestObserveOS_GenerationWithoutAStartIsNotUsable(t *testing.T) {
	g := removalGen(removalIDA, 4242, usedPkg("openssl", "3.0.7"))
	g.StartedAt = time.Time{}
	view := removalView(g).withInspect(t, removalIDA, g)
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA, Name: "app-1"}}, view, runtimeNow)
	c := o.Containers[0]
	if !c.Matched || c.Supports || !c.ObservedSince.IsZero() || c.Reason == "" {
		t.Errorf("container = %+v, want matched, not supporting and with no observation start", c)
	}
	if got := o.Usage("openssl", "3.0.7"); got != evidence.UsageInUse {
		t.Errorf("Usage(openssl) = %v, want in use", got)
	}
}

func usedPkg(name, version string) evidence.OSPackageEvidence {
	return evidence.OSPackageEvidence{Name: name, Version: version,
		Kinds: map[evidence.EvidenceKind]evidence.KindObservation{evidence.KindExe: {FirstSeen: runtimeNow, LastSeen: runtimeNow, Samples: 1}}}
}

func removalView(gens ...evidence.Generation) RuntimeView {
	snap := evidence.Snapshot{Schema: evidence.Schema, Sensor: okSensor(), Generations: gens}
	return RuntimeView{
		Info:     RuntimeInfo{Sensor: snap.Sensor},
		Snapshot: snap,
		Inspect:  GenerationInspect{ByContainer: map[string]docker.InspectResult{}, BootTime: runtimeBootTime},
	}
}

func (v RuntimeView) withInspect(t *testing.T, id string, g evidence.Generation) RuntimeView {
	v.Inspect.ByContainer[id] = matchedInspect(g, removalSubject(t))
	return v
}

func TestObserveOS_MatchedGenerationSinceStartIsUsable(t *testing.T) {
	g := removalGen(removalIDA, 4242, usedPkg("openssl", "3.0.7"), usedPkg("zlib", "1.2.13"))
	view := removalView(g).withInspect(t, removalIDA, g)
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA, Name: "app-1"}}, view, runtimeNow)
	if o.Unavailable || len(o.Containers) != 1 {
		t.Fatalf("observation = %+v, want one usable container", o)
	}
	c := o.Containers[0]
	if c.ID != removalIDA || c.Name != "app-1" {
		t.Errorf("container identity = %q/%q", c.ID, c.Name)
	}
	if !c.Matched || !c.Supports || !c.SinceStart || c.Excluded || c.Reason != "" {
		t.Errorf("container = %+v, want matched, supporting, since start", c)
	}
	want := []PackageID{{"openssl", "3.0.7"}, {"zlib", "1.2.13"}}
	if len(c.InUse) != 2 || c.InUse[0] != want[0] || c.InUse[1] != want[1] {
		t.Errorf("InUse = %v, want %v", c.InUse, want)
	}
	if got := o.Usage("openssl", "3.0.7"); got != evidence.UsageInUse {
		t.Errorf("Usage(openssl) = %v, want in_use", got)
	}
	if got := o.Usage("curl", "8.0"); got != evidence.UsageNotObserved {
		t.Errorf("Usage(curl) = %v, want not_observed", got)
	}
}

// ObservedSince is the later of the generation's first sighting and the
// container's start.
func TestObserveOS_ObservedSinceIsTheLaterOfGenerationAndContainerStart(t *testing.T) {
	g := removalGen(removalIDA, 4242)
	view := removalView(g).withInspect(t, removalIDA, g)
	containerStart := view.Inspect.ByContainer[removalIDA].StartedAt
	for _, tc := range []struct {
		name   string
		genAt  time.Time
		expect time.Time
	}{
		{"generation first seen after the container started", containerStart.Add(time.Hour), containerStart.Add(time.Hour)},
		{"generation first seen before the container started", containerStart.Add(-time.Hour), containerStart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gen := g
			gen.StartedAt = tc.genAt
			v := removalView(gen)
			v.Inspect.ByContainer[removalIDA] = view.Inspect.ByContainer[removalIDA]
			o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, v, runtimeNow)
			if got := o.Containers[0].ObservedSince; !got.Equal(tc.expect) {
				t.Errorf("ObservedSince = %v, want %v", got, tc.expect)
			}
		})
	}
}

func TestObserveOS_PartialCoverageIsNotSinceStart(t *testing.T) {
	g := removalGen(removalIDA, 4242)
	g.EventsCoverage = evidence.CoveragePartial
	view := removalView(g).withInspect(t, removalIDA, g)
	c := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, view, runtimeNow).Containers[0]
	if !c.Matched || c.SinceStart {
		t.Errorf("container = %+v, want matched but not since start", c)
	}
}

// An excluded container is listed so a caller sees it, and is left out of
// the judgement of every package.
func TestObserveOS_ExcludedContainerIsListedAndSkippedByUsage(t *testing.T) {
	g := removalGen(removalIDA, 4242)
	view := removalView(g).withInspect(t, removalIDA, g)
	// The excluded container has no record at all; were it judged the package
	// would be unavailable.
	o := ObserveOS(removalSubject(t), []inventory.Container{
		{ID: removalIDA, Name: "a"},
		{ID: removalIDB, Name: "b", RuntimeExcluded: true},
	}, view, runtimeNow)
	if len(o.Containers) != 2 || !o.Containers[1].Excluded || o.Containers[0].Excluded {
		t.Fatalf("containers = %+v, want both listed with only the second excluded", o.Containers)
	}
	if got := o.Usage("curl", "8.0"); got != evidence.UsageNotObserved {
		t.Errorf("Usage = %v, want not_observed (the excluded container is not judged)", got)
	}
}

func TestObserveOS_UnmatchedContainerMakesUsageUnavailableUnlessAnotherUsesThePackage(t *testing.T) {
	g := removalGen(removalIDA, 4242, usedPkg("openssl", "3.0.7"))
	view := removalView(g).withInspect(t, removalIDA, g)
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}, {ID: removalIDB}}, view, runtimeNow)
	if o.Unavailable {
		t.Fatal("one unmatched container must not make the whole observation unavailable")
	}
	un := o.Containers[1]
	if un.Matched || un.Supports || un.Reason != evidence.ReasonContainerNotObserved {
		t.Errorf("unmatched container = %+v, want unmatched with container_not_observed", un)
	}
	if got := o.Usage("curl", "8.0"); got != evidence.UsageUnavailable {
		t.Errorf("Usage(curl) = %v, want unavailable while a container cannot be judged", got)
	}
	if got := o.Usage("openssl", "3.0.7"); got != evidence.UsageInUse {
		t.Errorf("Usage(openssl) = %v, want in_use when a matched container names it", got)
	}
}

func TestObserveOS_SensorProblemsMakeEverythingUnavailable(t *testing.T) {
	g := removalGen(removalIDA, 4242, usedPkg("openssl", "3.0.7"))
	for _, tc := range []struct {
		name   string
		info   RuntimeInfo
		reason evidence.UnavailableReason
	}{
		{"not reporting", RuntimeInfo{NotReporting: true}, evidence.ReasonSensorNotReporting},
		{"load failed", RuntimeInfo{LoadFailed: true}, evidence.ReasonEvidenceInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := removalView(g).withInspect(t, removalIDA, g)
			view.Info = tc.info
			o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, view, runtimeNow)
			if !o.Unavailable {
				t.Fatal("Unavailable = false")
			}
			c := o.Containers[0]
			if c.Matched || c.Supports || c.Reason != tc.reason {
				t.Errorf("container = %+v, want unmatched with %s", c, tc.reason)
			}
			// Even a package the record names is not reported in use.
			if got := o.Usage("openssl", "3.0.7"); got != evidence.UsageUnavailable {
				t.Errorf("Usage = %v, want unavailable", got)
			}
		})
	}
}

// A generation the Sensor last verified long ago cannot support "not
// observed", though it still names the packages it saw in use.
func TestObserveOS_StaleGenerationDoesNotSupportNotObserved(t *testing.T) {
	g := removalGen(removalIDA, 4242, usedPkg("openssl", "3.0.7"))
	g.LastVerifiedAt = runtimeNow.Add(-24 * time.Hour)
	view := removalView(g).withInspect(t, removalIDA, g)
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, view, runtimeNow)
	c := o.Containers[0]
	if !c.Matched || c.Supports || c.Reason != evidence.ReasonSensorStale {
		t.Errorf("container = %+v, want matched, not supporting, sensor_stale", c)
	}
	if got := o.Usage("curl", "8.0"); got != evidence.UsageUnavailable {
		t.Errorf("Usage(curl) = %v, want unavailable", got)
	}
	if got := o.Usage("openssl", "3.0.7"); got != evidence.UsageInUse {
		t.Errorf("Usage(openssl) = %v, want in_use even when stale", got)
	}
}

func TestObserveOS_IneligibleGenerationDoesNotSupportNotObserved(t *testing.T) {
	g := removalGen(removalIDA, 4242)
	g.Incomplete = true
	view := removalView(g).withInspect(t, removalIDA, g)
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, view, runtimeNow)
	c := o.Containers[0]
	if !c.Matched || c.Supports || c.Reason != evidence.ReasonIncomplete {
		t.Errorf("container = %+v, want matched, not supporting, incomplete", c)
	}
	if got := o.Usage("curl", "8.0"); got != evidence.UsageUnavailable {
		t.Errorf("Usage = %v, want unavailable", got)
	}
}

func TestObserveOS_SensorWideFailureForcesUnavailable(t *testing.T) {
	g := removalGen(removalIDA, 4242)
	view := removalView(g).withInspect(t, removalIDA, g)
	view.Info.Sensor.Status = evidence.SensorPermissionDenied
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, view, runtimeNow)
	c := o.Containers[0]
	if c.Supports || c.Reason != evidence.ReasonPermissionDenied {
		t.Errorf("container = %+v, want not supporting with permission_denied", c)
	}
	if got := o.Usage("curl", "8.0"); got != evidence.UsageUnavailable {
		t.Errorf("Usage = %v, want unavailable", got)
	}
}

func TestObserveOS_CarriesWhatTheContainerWasStartedWith(t *testing.T) {
	g := removalGen(removalIDA, 4242)
	view := removalView(g).withInspect(t, removalIDA, g)
	insp := view.Inspect.ByContainer[removalIDA]
	insp.Start = docker.StartSettings{WorkingDir: "/srv", Cmd: []string{"run"}}
	view.Inspect.ByContainer[removalIDA] = insp
	o := ObserveOS(removalSubject(t), []inventory.Container{{ID: removalIDA}}, view, runtimeNow)
	if s := o.Containers[0].Start; s.WorkingDir != "/srv" || len(s.Cmd) != 1 || s.Cmd[0] != "run" {
		t.Errorf("Start = %+v", s)
	}
}

func TestObserveOS_NoContainersJudgesNothingAvailable(t *testing.T) {
	o := ObserveOS(removalSubject(t), nil, removalView(), runtimeNow)
	if got := o.Usage("curl", "8.0"); got != evidence.UsageUnavailable {
		t.Errorf("Usage = %v, want unavailable with no container to judge from", got)
	}
}
