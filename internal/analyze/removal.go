package analyze

import (
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// RuntimeView is what one cycle read of the Sensor and of the running
// containers: what AttachRuntime judged the findings against, kept so that
// packages no finding names can be judged against the same.
type RuntimeView struct {
	Info     RuntimeInfo
	Snapshot evidence.Snapshot
	Inspect  GenerationInspect
	// Nodes is set on Kubernetes, where every node has evidence of its own;
	// the three fields above are then unused.
	Nodes *KubeView
}

func (v RuntimeView) source() runtimeSource {
	if v.Nodes != nil {
		return newKubeSource(*v.Nodes)
	}
	return dockerSource{rt: v.Info, snap: v.Snapshot, insp: v.Inspect}
}

// PackageID names an installed OS package.
type PackageID struct {
	Name    string
	Version string
}

// ObservedContainer is one container that runs an image, with what the
// Sensor's record of it can be used for.
type ObservedContainer struct {
	ID   string
	Name string
	// Excluded is a container left out of runtime judgement by its label:
	// nothing is known about what it uses.
	Excluded bool
	// Matched says the Sensor holds a generation that is this container as
	// it runs now. Reason says why not, or why the generation cannot support
	// "not observed".
	Matched bool
	Reason  evidence.UnavailableReason
	// Supports says a package this container's record does not name as used
	// counts as not observed in it: the generation matched, is being
	// observed without gaps, and both it and the Sensor reported recently.
	Supports bool
	// SinceStart says the Sensor watched the container's processes from the
	// container's start on, with no event lost.
	SinceStart bool
	// ObservedSince is when the observation of the container began: the
	// later of the generation's first sighting and the container's start.
	// Zero when not matched. GenerationSince is the generation's own first
	// sighting.
	ObservedSince   time.Time
	GenerationSince time.Time
	// StartedAt is when the runtime says the container started, and InitPID
	// and InitStarttime the first process of the matched generation.
	StartedAt     time.Time
	InitPID       int
	InitStarttime uint64
	// Start is what the container was started with.
	Start docker.StartSettings
	// InUse are the OS packages the record names as used.
	InUse []PackageID

	gen evidence.Generation
	idx *osIndex
	// What held for the Sensor that observes the container when it was
	// read: whether its own state rules out "not observed", whether its
	// heartbeat was stale, and its sampling interval.
	forced      bool
	sensorStale bool
	interval    int
}

// osIndex answers for any OS package what one generation says of it, the way
// evidence.JudgeOSPackage does, without reading the generation's lists again
// for every package asked about.
type osIndex struct {
	inUse       map[PackageID]bool
	names       map[string]bool
	unavailable map[PackageID]bool
	noFileList  map[string]bool
	eligible    bool
}

func newOSIndex(gen evidence.Generation) *osIndex {
	x := &osIndex{inUse: map[PackageID]bool{}, names: map[string]bool{}, unavailable: map[PackageID]bool{}, noFileList: map[string]bool{}}
	for _, p := range gen.OSPackages {
		x.inUse[PackageID{p.Name, p.Version}] = true
		x.names[p.Name] = true
	}
	for _, u := range gen.Unavailable {
		x.unavailable[PackageID{u.Name, u.Version}] = true
	}
	for _, n := range gen.PackageDB.NoFileList {
		x.noFileList[n] = true
	}
	x.eligible, _ = evidence.GenerationEligibleForNotObserved(gen, inventory.ClassOS)
	return x
}

// usage is the generation's own verdict for one package: in use when the
// record names it at that version, unavailable when it names another version
// of it, lists it as one it cannot judge, cannot support "not observed" at
// all, or has no list of the package's files; not observed otherwise.
func (x *osIndex) usage(id PackageID) evidence.Usage {
	switch {
	case x.inUse[id]:
		return evidence.UsageInUse
	case x.names[id.Name], x.unavailable[id], !x.eligible, x.noFileList[id.Name]:
		return evidence.UsageUnavailable
	}
	return evidence.UsageNotObserved
}

// OSObservation is what the Sensor saw of every container that runs one
// image, for judging any OS package the image holds.
type OSObservation struct {
	// Unavailable is set when the cycle's evidence could not be used at all.
	Unavailable bool
	Containers  []ObservedContainer

	now time.Time
}

// ObserveOS reads the view for the containers of one image. Every container
// is listed, the excluded and the unmatched ones too: a caller that needs
// all of them to agree must see the ones that cannot.
func ObserveOS(subject inventory.ImageSubject, containers []inventory.Container, view RuntimeView, now time.Time) OSObservation {
	src := view.source()
	o := OSObservation{now: now}
	wholeReason, whole := src.unusable()
	o.Unavailable = whole
	for _, c := range containers {
		oc := ObservedContainer{ID: c.ID, Name: c.Name, Excluded: c.RuntimeExcluded}
		st := src.sight(c, subject)
		oc.Start = st.start
		if whole {
			oc.Reason = wholeReason
			o.Containers = append(o.Containers, oc)
			continue
		}
		// Each container is held to the Sensor that observes it: its
		// trouble, its heartbeat and its sampling interval.
		forcedReason, forced, stale := sensorWideStatus(st.rt, now)
		if !forced && st.distrust != "" {
			forcedReason, forced = st.distrust, true
		}
		oc.forced, oc.sensorStale, oc.interval = forced, stale, st.interval
		if !st.matched {
			oc.Reason = st.reason
			if forced {
				oc.Reason = forcedReason
			}
			o.Containers = append(o.Containers, oc)
			continue
		}
		gen := st.gen
		oc.Matched, oc.gen, oc.idx = true, gen, newOSIndex(gen)
		oc.StartedAt, oc.InitPID, oc.InitStarttime = st.startedAt, int(gen.Init.PID), uint64(gen.Init.Starttime)
		oc.SinceStart = gen.EventsCoverage == evidence.CoverageSinceStart
		// A generation that does not say when its observation began gives no
		// time to count from: the container's own start does not stand in
		// for it.
		known := !gen.StartedAt.IsZero()
		if known {
			oc.GenerationSince = gen.StartedAt
			oc.ObservedSince = gen.StartedAt
			if st.startedAt.After(oc.ObservedSince) {
				oc.ObservedSince = st.startedAt
			}
		}
		for _, p := range gen.OSPackages {
			oc.InUse = append(oc.InUse, PackageID{p.Name, p.Version})
		}
		eligible, why := evidence.GenerationEligibleForNotObserved(gen, inventory.ClassOS)
		switch {
		case forced:
			oc.Reason = forcedReason
		case !eligible:
			oc.Reason = why
		case stale || !evidence.GenerationFresh(gen, now, st.interval):
			oc.Reason = evidence.ReasonSensorStale
		case !known:
			oc.Reason = evidence.ReasonSensorStale
		default:
			oc.Supports = true
		}
		o.Containers = append(o.Containers, oc)
	}
	return o
}

// Usage judges one OS package across the containers, the way a finding's
// package is judged: in use when any container's record names it as used,
// unavailable when any container cannot be judged, not observed otherwise.
// An excluded container is not judged, as nowhere else; a caller for which
// that matters reads Excluded.
func (o OSObservation) Usage(name, version string) evidence.Usage {
	if o.Unavailable {
		return evidence.UsageUnavailable
	}
	id := PackageID{name, version}
	judged, unavailable := 0, false
	for _, c := range o.Containers {
		if c.Excluded {
			continue
		}
		judged++
		if !c.Matched {
			unavailable = true
			continue
		}
		switch u := c.idx.usage(id); {
		case u == evidence.UsageInUse:
			return evidence.UsageInUse
		case u != evidence.UsageNotObserved, !c.Supports, c.forced, c.sensorStale, !evidence.GenerationFresh(c.gen, o.now, c.interval):
			unavailable = true
		}
	}
	if judged == 0 || unavailable {
		return evidence.UsageUnavailable
	}
	return evidence.UsageNotObserved
}
