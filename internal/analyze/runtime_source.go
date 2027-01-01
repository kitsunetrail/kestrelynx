package analyze

import (
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// containerSight is what one cycle knows of one running container from the
// Sensor that observes it: that Sensor's own report, the generation of its
// record that is the container as it runs now (or why there is none), and
// what the runtime says of the container.
type containerSight struct {
	// rt and interval are the report and the sampling interval of the Sensor
	// that observes the container: the host's one Sensor on Docker, the
	// Sensor of the container's node on Kubernetes.
	rt       RuntimeInfo
	interval int
	gen      evidence.Generation
	matched  bool
	// reason says why no generation matched.
	reason evidence.UnavailableReason
	// distrust, when set, says the Sensor's evidence was not confirmed this
	// cycle: what it shows in use stands, and nothing short of that is
	// concluded from it. It is the reason every such judgement carries.
	distrust evidence.UnavailableReason
	// insp is what the runtime says of how the container is exposed, and
	// startedAt and start when and with what it was started.
	insp      docker.InspectResult
	startedAt time.Time
	start     docker.StartSettings
}

// runtimeSource gives every container of a cycle its sight.
type runtimeSource interface {
	// unusable says nothing of the cycle's evidence can be used for any
	// container, with the reason every judgement then carries.
	unusable() (evidence.UnavailableReason, bool)
	sight(c inventory.Container, subject inventory.ImageSubject) containerSight
}

// dockerSource is the evidence of a Docker host: one Sensor's snapshot for
// every container, matched by what Docker's inspect says of each.
type dockerSource struct {
	rt   RuntimeInfo
	snap evidence.Snapshot
	insp GenerationInspect
}

func (d dockerSource) unusable() (evidence.UnavailableReason, bool) {
	if d.rt.LoadFailed || d.rt.NotReporting {
		return d.rt.unavailableReason(), true
	}
	return "", false
}

func (d dockerSource) sight(c inventory.Container, subject inventory.ImageSubject) containerSight {
	insp, _ := d.insp.inspect(c.ID)
	s := containerSight{rt: d.rt, interval: d.snap.Sensor.IntervalSeconds, insp: insp, startedAt: insp.StartedAt, start: insp.Start}
	s.gen, s.reason, s.matched = matchGeneration(d.snap.Generations, c.ID, insp, subject, d.insp.BootTime)
	return s
}

// NodeView is what one cycle holds of one node's Sensor on Kubernetes.
type NodeView struct {
	Name string
	UID  string
	// Excluded says the settings leave the node out: its containers are not
	// judged from a Sensor, and its missing evidence is no failure.
	Excluded bool
	// Snapshot is the evidence held for the node, nil when none is. How old
	// it is its own heartbeat says.
	Snapshot *evidence.Snapshot
	// Current says Snapshot was fetched from the node and accepted in this
	// cycle. Evidence held from an earlier cycle, behind a fetch that failed
	// or an answer that was not taken, still shows what was seen in use; it
	// does not show that nothing else was.
	Current bool
	// Invalid says the node answered with something that was not taken as
	// its evidence, as opposed to not answering with a file at all.
	Invalid bool
	// BoundSince is when evidence was first accepted for this Node object.
	// An observation counts from no earlier: what the evidence says of a
	// time before it was tied to this object is not counted for it.
	BoundSince time.Time
	// State and Detail say how the cycle's collection for the node went, for
	// display and logs.
	State  string
	Detail string
}

// KubeView is the evidence of a Kubernetes cluster: every node's own.
type KubeView struct {
	// Nodes are keyed by the UID of the Node object.
	Nodes map[string]NodeView
	// Rechecked says the containers were listed again when the evidence was
	// collected, and Running is that listing. The containers a cycle judges
	// were listed before its scans, which take long enough for a container
	// to be replaced: one that is no longer the same container, and an image
	// that has since got a container the cycle does not know, are not judged
	// from evidence that was collected after the change. Without a second
	// listing nothing is compared.
	Rechecked bool
	Running   []inventory.Container
	// Listed are the containers the cycle judges, as listed before the scans.
	Listed []inventory.Container
}

// kubeSource judges every container against the evidence of the node it
// runs on, and against nothing else: a node that reports does not stand in
// for one that does not, and the freshness of one node's file says nothing
// of another's.
type kubeSource struct {
	view KubeView
	// running are the containers of the second listing by name, and changed
	// the images whose containers are not the same in the two listings.
	running map[string]inventory.Container
	changed map[inventory.EntityKey]bool
	// unplaced are the image references of the running containers whose
	// image could not be told, in either listing. Such a container may run
	// any image that goes by that reference, and takes part in no image's
	// judgement: an image known by the same reference was not judged whole.
	unplaced     map[string]bool
	unplacedKeys map[inventory.EntityKey]bool
}

// imageMembers are, for every image, the containers of a listing that run it
// and take part in its judgement, by name and ID. A container that is left
// out of the judgement by its label is no member: what becomes of it changes
// nothing for the image, and one whose label is put on or taken off between
// two listings shows as a member that went or came.
func imageMembers(containers []inventory.Container) map[inventory.EntityKey]map[string]string {
	out := map[inventory.EntityKey]map[string]string{}
	for _, c := range containers {
		key, ok := inventory.EntityKeyOf(c.Image)
		if !ok || c.RuntimeExcluded {
			continue
		}
		if out[key] == nil {
			out[key] = map[string]string{}
		}
		out[key][c.Name] = c.ID
	}
	return out
}

func newKubeSource(view KubeView) kubeSource {
	k := kubeSource{view: view}
	if !view.Rechecked {
		return k
	}
	k.running = make(map[string]inventory.Container, len(view.Running))
	for _, c := range view.Running {
		k.running[c.Name] = c
	}
	// An image whose containers are not exactly the same in both listings
	// (one more, one fewer, one that only now turns out to run it, one whose
	// label changed) was not judged whole by this cycle.
	k.changed = map[inventory.EntityKey]bool{}
	k.unplaced = map[string]bool{}
	for _, list := range [][]inventory.Container{view.Listed, view.Running} {
		for _, c := range list {
			// A container that is left out of the judgement by its label
			// takes part in no image's, known or not.
			if _, ok := inventory.EntityKeyOf(c.Image); !ok && c.Image.Ref != "" && !c.RuntimeExcluded {
				k.unplaced[c.Image.Ref] = true
			}
		}
	}
	// Every image a listing shows under such a reference: the same image is
	// judged under each of the references it runs by, and is held back under
	// all of them.
	k.unplacedKeys = map[inventory.EntityKey]bool{}
	for _, list := range [][]inventory.Container{view.Listed, view.Running} {
		for _, c := range list {
			if key, ok := inventory.EntityKeyOf(c.Image); ok && k.unplacedUnder(c.Image) {
				k.unplacedKeys[key] = true
			}
		}
	}
	was, is := imageMembers(view.Listed), imageMembers(view.Running)
	for key, members := range is {
		if len(members) != len(was[key]) {
			k.changed[key] = true
			continue
		}
		for name, member := range members {
			if was[key][name] != member {
				k.changed[key] = true
			}
		}
	}
	for key := range was {
		if len(was[key]) != len(is[key]) {
			k.changed[key] = true
		}
	}
	return k
}

// unplacedUnder reports whether a container whose image is not known runs
// under a name of img: the one it goes by, or the other one its runtime or
// its Pod spec gives it.
func (k kubeSource) unplacedUnder(img inventory.RunningImage) bool {
	return k.unplaced[img.Ref] || (img.OtherRef != "" && k.unplaced[img.OtherRef])
}

func (k kubeSource) unusable() (evidence.UnavailableReason, bool) { return "", false }

func (k kubeSource) sight(c inventory.Container, subject inventory.ImageSubject) containerSight {
	// A Pod's ports are not published the way Docker publishes a
	// container's: what is observed of a process is that it listens, and
	// how it is reached from outside the Pod is not read from here.
	s := containerSight{insp: docker.InspectResult{NetworkMode: "none"}}
	kc := c.Kube
	if kc == nil || kc.NodeUID == "" {
		s.reason = evidence.ReasonSensorNotReporting
		return s
	}
	s.startedAt = kc.StartedAt
	node, ok := k.view.Nodes[kc.NodeUID]
	switch {
	case !ok || node.Excluded || (node.Snapshot == nil && !node.Invalid):
		s.reason = evidence.ReasonSensorNotReporting
		return s
	case node.Snapshot == nil:
		s.reason = evidence.ReasonEvidenceInvalid
		return s
	}
	s.rt = RuntimeInfo{Sensor: node.Snapshot.Sensor}
	s.interval = node.Snapshot.Sensor.IntervalSeconds
	if !node.Current {
		s.distrust = evidence.ReasonSensorStale
		if node.Invalid {
			s.distrust = evidence.ReasonEvidenceInvalid
		}
	}
	if k.view.Rechecked {
		if !k.sameAsListed(c) {
			// The container is no longer the one the cycle listed.
			s.reason = evidence.ReasonGenerationUnverified
			return s
		}
		if !subject.Resolved || k.changed[subject.Key] || k.unplacedKeys[subject.Key] || k.unplaced[subject.Ref] || k.unplacedUnder(c.Image) {
			// The container is the same, and the set of containers of its
			// image is not, or cannot be told (a container runs under the
			// image's reference without its image being known): what this
			// one was seen to use stands, and nothing is concluded for the
			// image from what it was not.
			if s.distrust == "" {
				s.distrust = evidence.ReasonGenerationUnverified
			}
		}
	}
	s.gen, s.reason, s.matched = matchKubeGeneration(node.Snapshot.Generations, c, subject)
	if !s.matched {
		return s
	}
	// The observation of the container counts from when its evidence was
	// tied to this Node object, if the evidence says it began before.
	if !s.gen.StartedAt.IsZero() && s.gen.StartedAt.Before(node.BoundSince) {
		s.gen.StartedAt = node.BoundSince
	}
	// "Watched from the start" is taken from the generation only where
	// nothing else the evidence and the API say contradicts it: no event of
	// the generation was lost, events are being collected, and the collection
	// began no later than the container says it started. The API gives that
	// time to the second, rounded down: a container that started within the
	// second in which the collection began is not counted, since which of
	// the two came first cannot be told.
	sensor := node.Snapshot.Sensor
	if s.gen.EventsCoverage == evidence.CoverageSinceStart &&
		(s.gen.EventsLost != 0 || sensor.Events.Status != evidence.EventsOK || sensor.Events.AttachedAt.IsZero() ||
			kc.StartedAt.IsZero() || kc.StartedAt.Before(sensor.Events.AttachedAt)) {
		s.gen.EventsCoverage = evidence.CoveragePartial
	}
	return s
}

// sameAsListed says whether the second listing still shows the container as
// the cycle listed it: the same ID in the same Pod on the same node, running
// the same image.
func (k kubeSource) sameAsListed(c inventory.Container) bool {
	cur, ok := k.running[c.Name]
	if !ok || cur.ID != c.ID || cur.Kube == nil || c.Kube == nil {
		return false
	}
	if cur.Kube.NodeUID != c.Kube.NodeUID || cur.Kube.PodUID != c.Kube.PodUID || cur.Kube.Runtime != c.Kube.Runtime {
		return false
	}
	was, okWas := inventory.EntityKeyOf(c.Image)
	is, okIs := inventory.EntityKeyOf(cur.Image)
	return okWas && okIs && was == is
}

// matchKubeGeneration finds the generation of a node's evidence that is the
// container the API shows. The ID containerd gave the container decides: a
// container that is started again gets a new one, so nothing else (a name, a
// position in the Pod, a start time close to another) is used in its place.
// The generation must name the Pod the API places the container in, and the
// image the API reports for that same container must be the one that was
// scanned: an ID alone does not tie a record to the findings of an image.
// A container whose ID the evidence holds but whose Pod or image does not
// agree is unverified; one the evidence does not hold is not observed.
func matchKubeGeneration(gens []evidence.Generation, c inventory.Container, subject inventory.ImageSubject) (evidence.Generation, evidence.UnavailableReason, bool) {
	kc := c.Kube
	if c.ID == "" || kc == nil || kc.Runtime != evidence.RuntimeContainerd {
		return evidence.Generation{}, evidence.ReasonContainerNotObserved, false
	}
	var found *evidence.Generation
	for i := range gens {
		g := &gens[i]
		if g.Container.Runtime != evidence.RuntimeContainerd || g.Container.ID != c.ID {
			continue
		}
		if found != nil {
			// Two generations under one ID: the evidence does not say
			// which of them runs.
			return evidence.Generation{}, evidence.ReasonGenerationUnverified, false
		}
		found = g
	}
	if found == nil {
		return evidence.Generation{}, evidence.ReasonContainerNotObserved, false
	}
	if kc.PodUID == "" || found.Container.PodUID != kc.PodUID {
		return evidence.Generation{}, evidence.ReasonGenerationUnverified, false
	}
	if key, ok := inventory.EntityKeyOf(c.Image); !ok || !subject.Resolved || key != subject.Key {
		return evidence.Generation{}, evidence.ReasonGenerationUnverified, false
	}
	return *found, "", true
}

// NodeRuntime is one node's line of a Kubernetes report's runtime status.
type NodeRuntime struct {
	Name     string
	UID      string
	Excluded bool
	// State is how the collection went (the collector's word for it).
	State string
	// Reporting says evidence is held for the node; Sensor is then its
	// Sensor's own report. Current says that evidence is of this cycle.
	Reporting bool
	Current   bool
	Sensor    evidence.SensorInfo

	invalid bool
}

// summarize folds the nodes into the one status a report shows for its
// Sensors, and lists the nodes behind it. The one status is that of the node
// that is worst off, so that a cluster in which any node's Sensor is missing,
// refused, stale or degraded does not read as one whose Sensors are fine:
// a node without evidence comes before one whose Sensor reports trouble,
// which comes before the one whose heartbeat is oldest. Nodes the settings
// leave out do not count.
func (v KubeView) summarize(now time.Time) (RuntimeInfo, []NodeRuntime) {
	var nodes []NodeRuntime
	for _, n := range v.Nodes {
		nr := NodeRuntime{Name: n.Name, UID: n.UID, Excluded: n.Excluded, State: n.State, Current: n.Current, invalid: n.Invalid}
		if n.Snapshot != nil {
			nr.Reporting, nr.Sensor = true, n.Snapshot.Sensor
		}
		nodes = append(nodes, nr)
	}
	sortNodeRuntimes(nodes)

	worst, rank := -1, -1
	for i, n := range nodes {
		if n.Excluded {
			continue
		}
		r := 0
		switch {
		case !n.Reporting || !n.Current:
			r = 4
		case n.Sensor.Status == evidence.SensorIsolationFailed || n.Sensor.Status == evidence.SensorPermissionDenied:
			r = 3
		case evidence.IsStale(n.Sensor.HeartbeatAt, now, n.Sensor.IntervalSeconds):
			r = 2
		case n.Sensor.Status != evidence.SensorOK || n.Sensor.Events.Status != evidence.EventsOK:
			r = 1
		}
		if r > rank {
			worst, rank = i, r
		}
	}
	if worst < 0 {
		return RuntimeInfo{NotReporting: true}, nodes
	}
	w := nodes[worst]
	if !w.Reporting || !w.Current {
		// No evidence of the node was fetched and accepted this cycle: it
		// answered with something that was not taken, or it did not answer
		// with a file.
		return RuntimeInfo{Sensor: w.Sensor, LoadFailed: true, NotReporting: !w.invalid}, nodes
	}
	return RuntimeInfo{Sensor: w.Sensor}, nodes
}

// allExcluded says the view holds nodes and the settings leave every one of
// them out: no Sensor is expected to report, and none failed to.
func (v KubeView) allExcluded() bool {
	if len(v.Nodes) == 0 {
		return false
	}
	for _, n := range v.Nodes {
		if !n.Excluded {
			return false
		}
	}
	return true
}

func sortNodeRuntimes(nodes []NodeRuntime) {
	for i := 1; i < len(nodes); i++ {
		for j := i; j > 0 && (nodes[j].Name < nodes[j-1].Name || (nodes[j].Name == nodes[j-1].Name && nodes[j].UID < nodes[j-1].UID)); j-- {
			nodes[j], nodes[j-1] = nodes[j-1], nodes[j]
		}
	}
}
