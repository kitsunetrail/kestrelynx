package analyze

import (
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

const (
	kubeNodeA = "11111111-1111-1111-1111-111111111111"
	kubeNodeB = "22222222-2222-2222-2222-222222222222"
	kubePodA  = "aaaaaaaa-0000-0000-0000-000000000001"
	kubePodB  = "bbbbbbbb-0000-0000-0000-000000000002"
	kubeIDA   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	kubeIDB   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// kubeContainer is a container of the scanned image as the API shows it.
func kubeContainer(t *testing.T, name, id, node, pod string) inventory.Container {
	t.Helper()
	return inventory.Container{
		ID: id, Name: name,
		Image: inventory.RunningImage{Ref: "app:1", Config: configDigest(t, contentA)},
		Kube:  &inventory.KubeContainer{NodeName: "n-" + node[:1], NodeUID: node, PodUID: pod, Runtime: evidence.RuntimeContainerd, StartedAt: runtimeNow.Add(-2 * time.Hour)},
	}
}

// kubeGen is an observing generation of a node's evidence for a container.
func kubeGen(id, pod string, used ...evidence.OSPackageEvidence) evidence.Generation {
	g := baseGeneration()
	g.Container = evidence.ContainerRef{Runtime: evidence.RuntimeContainerd, ID: id, PodUID: pod}
	g.StartedAt = runtimeNow.Add(-time.Hour)
	g.OSPackages = used
	return g
}

func kubeNode(uid string, gens ...evidence.Generation) NodeView {
	sensor := okSensor()
	sensor.Events.Status = evidence.EventsOK
	sensor.Events.AttachedAt = runtimeNow.Add(-24 * time.Hour)
	return NodeView{Name: "n-" + uid[:1], UID: uid, State: "adopted", Current: true,
		Snapshot: &evidence.Snapshot{Schema: evidence.SchemaKubernetes, Sensor: sensor, Generations: gens}}
}

func kubeView(nodes ...NodeView) RuntimeView {
	v := KubeView{Nodes: map[string]NodeView{}}
	for _, n := range nodes {
		v.Nodes[n.UID] = n
	}
	return RuntimeView{Nodes: &v}
}

func TestMatchKubeGeneration(t *testing.T) {
	subject := removalSubject(t)
	base := kubeContainer(t, "ns/p/app", kubeIDA, kubeNodeA, kubePodA)
	gens := []evidence.Generation{kubeGen(kubeIDB, kubePodB), kubeGen(kubeIDA, kubePodA)}
	cases := []struct {
		name   string
		mod    func(c *inventory.Container, s *inventory.ImageSubject, g *[]evidence.Generation)
		ok     bool
		reason evidence.UnavailableReason
	}{
		{"the container the evidence holds", func(*inventory.Container, *inventory.ImageSubject, *[]evidence.Generation) {}, true, ""},
		{"an ID the evidence does not hold", func(c *inventory.Container, _ *inventory.ImageSubject, _ *[]evidence.Generation) {
			c.ID = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		}, false, evidence.ReasonContainerNotObserved},
		{"no ID", func(c *inventory.Container, _ *inventory.ImageSubject, _ *[]evidence.Generation) { c.ID = "" }, false, evidence.ReasonContainerNotObserved},
		{"another runtime", func(c *inventory.Container, _ *inventory.ImageSubject, _ *[]evidence.Generation) {
			k := *c.Kube
			k.Runtime = "cri-o"
			c.Kube = &k
		}, false, evidence.ReasonContainerNotObserved},
		{"another Pod under the same ID", func(c *inventory.Container, _ *inventory.ImageSubject, _ *[]evidence.Generation) {
			k := *c.Kube
			k.PodUID = kubePodB
			c.Kube = &k
		}, false, evidence.ReasonGenerationUnverified},
		{"a Pod whose UID is not known", func(c *inventory.Container, _ *inventory.ImageSubject, _ *[]evidence.Generation) {
			k := *c.Kube
			k.PodUID = ""
			c.Kube = &k
		}, false, evidence.ReasonGenerationUnverified},
		{"another image than the one scanned", func(c *inventory.Container, _ *inventory.ImageSubject, _ *[]evidence.Generation) {
			c.Image.Config = configDigest(t, contentB)
		}, false, evidence.ReasonGenerationUnverified},
		{"an image that was not resolved", func(_ *inventory.Container, s *inventory.ImageSubject, _ *[]evidence.Generation) { s.Resolved = false }, false, evidence.ReasonGenerationUnverified},
		{"a generation of the Docker format", func(_ *inventory.Container, _ *inventory.ImageSubject, g *[]evidence.Generation) {
			(*g)[1].Container.Runtime = evidence.RuntimeDocker
		}, false, evidence.ReasonContainerNotObserved},
		{"two generations under the ID", func(_ *inventory.Container, _ *inventory.ImageSubject, g *[]evidence.Generation) {
			*g = append(*g, kubeGen(kubeIDA, kubePodA))
		}, false, evidence.ReasonGenerationUnverified},
	}
	for _, tc := range cases {
		c, s := base, subject
		g := append([]evidence.Generation(nil), gens...)
		tc.mod(&c, &s, &g)
		_, reason, ok := matchKubeGeneration(g, c, s)
		if ok != tc.ok || reason != tc.reason {
			t.Errorf("%s: ok=%v reason=%q, want ok=%v reason=%q", tc.name, ok, reason, tc.ok, tc.reason)
		}
	}
}

// Each container is held to its own node's Sensor: what one node's evidence
// says, and how fresh it is, never stands in for another node's.
func TestObserveOS_EveryContainerIsJudgedAgainstItsOwnNode(t *testing.T) {
	subject := removalSubject(t)
	a := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	b := kubeContainer(t, "ns/p2/app", kubeIDB, kubeNodeB, kubePodB)
	both := []inventory.Container{a, b}

	stale := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))
	stale.Snapshot.Sensor.HeartbeatAt = runtimeNow.Add(-time.Hour)
	refused := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))
	refused.Snapshot.Sensor.Status = evidence.SensorPermissionDenied
	invalid := NodeView{Name: "n-2", UID: kubeNodeB, Invalid: true, State: "invalid"}
	heldAfterFailure := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))
	heldAfterFailure.Current, heldAfterFailure.State = false, "fetch_failed"
	heldAfterRefusal := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))
	heldAfterRefusal.Current, heldAfterRefusal.Invalid, heldAfterRefusal.State = false, true, "invalid"
	heldInUse := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB, usedPkg("zlib", "1.3")))
	heldInUse.Current, heldInUse.State = false, "fetch_failed"
	silent := NodeView{Name: "n-2", UID: kubeNodeB, State: "not_reporting"}
	excluded := NodeView{Name: "n-2", UID: kubeNodeB, Excluded: true, State: "excluded"}

	cases := []struct {
		name    string
		nodeB   *NodeView
		usage   evidence.Usage
		reasonB evidence.UnavailableReason
	}{
		{"both nodes observe and neither saw it", ptr(kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))), evidence.UsageNotObserved, ""},
		{"the other node saw it", ptr(kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB, usedPkg("zlib", "1.3")))), evidence.UsageInUse, ""},
		{"the other node's heartbeat is old", &stale, evidence.UsageUnavailable, evidence.ReasonSensorStale},
		{"the other node's Sensor is refused its reads", &refused, evidence.UsageUnavailable, evidence.ReasonPermissionDenied},
		{"the other node sent something that was not taken", &invalid, evidence.UsageUnavailable, evidence.ReasonEvidenceInvalid},
		{"the other node's evidence is held from before a failed fetch", &heldAfterFailure, evidence.UsageUnavailable, evidence.ReasonSensorStale},
		{"the other node's evidence is held from before an answer that was not taken", &heldAfterRefusal, evidence.UsageUnavailable, evidence.ReasonEvidenceInvalid},
		{"the other node's held evidence saw it in use", &heldInUse, evidence.UsageInUse, ""},
		{"the other node has no evidence", &silent, evidence.UsageUnavailable, evidence.ReasonSensorNotReporting},
		{"the other node is left out by the settings", &excluded, evidence.UsageUnavailable, evidence.ReasonSensorNotReporting},
		{"the other node is not among the nodes", nil, evidence.UsageUnavailable, evidence.ReasonSensorNotReporting},
		{"the other node does not hold the container", ptr(kubeNode(kubeNodeB)), evidence.UsageUnavailable, evidence.ReasonContainerNotObserved},
		{"the container's generation is in the first node's evidence instead", ptr(kubeNode(kubeNodeB)), evidence.UsageUnavailable, evidence.ReasonContainerNotObserved},
	}
	for i, tc := range cases {
		nodeA := kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA))
		if i == len(cases)-1 {
			// The record of container B sits in node A's file: a file counts
			// for the node it was fetched from and for no other.
			nodeA = kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA), kubeGen(kubeIDB, kubePodB))
		}
		nodes := []NodeView{nodeA}
		if tc.nodeB != nil {
			nodes = append(nodes, *tc.nodeB)
		}
		o := ObserveOS(subject, both, kubeView(nodes...), runtimeNow)
		if got := o.Usage("zlib", "1.3"); got != tc.usage {
			t.Errorf("%s: Usage = %v, want %v", tc.name, got, tc.usage)
		}
		if len(o.Containers) != 2 || !o.Containers[0].Supports {
			t.Errorf("%s: the first container = %+v, want it to support not observed on its own node's evidence", tc.name, o.Containers)
			continue
		}
		if tc.reasonB != "" && o.Containers[1].Reason != tc.reasonB {
			t.Errorf("%s: the second container's reason = %q, want %q", tc.name, o.Containers[1].Reason, tc.reasonB)
		}
		if tc.reasonB != "" && o.Containers[1].Supports {
			t.Errorf("%s: the second container supports not observed", tc.name)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestObserveOS_KubernetesObservationStart(t *testing.T) {
	subject := removalSubject(t)
	c := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	g := kubeGen(kubeIDA, kubePodA)
	g.EventsCoverage = evidence.CoverageSinceStart
	o := ObserveOS(subject, []inventory.Container{c}, kubeView(kubeNode(kubeNodeA, g)), runtimeNow)
	oc := o.Containers[0]
	// The Sensor saw the container an hour ago; the API says it started two
	// hours ago. The observation began when the Sensor saw it.
	if !oc.Matched || !oc.SinceStart || !oc.ObservedSince.Equal(runtimeNow.Add(-time.Hour)) || !oc.StartedAt.Equal(runtimeNow.Add(-2*time.Hour)) {
		t.Fatalf("container = %+v", oc)
	}
}

func TestAttachRuntimeNodes(t *testing.T) {
	r, c := osScanAndContainer(t)
	a := c
	a.Name, a.ID = "ns/p1/demo", kubeIDA
	a.Kube = &inventory.KubeContainer{NodeUID: kubeNodeA, PodUID: kubePodA, Runtime: evidence.RuntimeContainerd}
	b := c
	b.Name, b.ID = "ns/p2/demo", kubeIDB
	b.Kube = &inventory.KubeContainer{NodeUID: kubeNodeB, PodUID: kubePodB, Runtime: evidence.RuntimeContainerd}
	for _, section := range [][]ImageFindings{r.Actionable, r.Watch, r.WontFix} {
		for i := range section {
			section[i].Containers = []inventory.Container{a, b}
		}
	}
	nodeB := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB, usedPkg("openssl", "3.0.7")))
	view := KubeView{Nodes: map[string]NodeView{
		kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA)),
		kubeNodeB: nodeB,
	}}
	AttachRuntimeNodes(&r, view, runtimeNow)
	g := pkgGroup(t, r.Watch, "demo:1.0", "openssl")
	if g.Runtime.Usage != evidence.UsageInUse || len(g.Runtime.Containers) != 2 {
		t.Fatalf("Runtime = %+v, want in use from the second node with both containers listed", g.Runtime)
	}
	if g.Runtime.Containers[0].Name != "ns/p2/demo" || g.Runtime.Containers[1].Usage != evidence.UsageNotObserved {
		t.Fatalf("containers = %+v", g.Runtime.Containers)
	}
	if r.Runtime == nil || r.Runtime.LoadFailed || r.Runtime.NotReporting || len(r.RuntimeNodes) != 2 {
		t.Fatalf("report status = %+v, nodes = %+v", r.Runtime, r.RuntimeNodes)
	}

	// With the second node silent the package is not judged, whatever the
	// first node says.
	r2, _ := osScanAndContainer(t)
	for _, section := range [][]ImageFindings{r2.Actionable, r2.Watch, r2.WontFix} {
		for i := range section {
			section[i].Containers = []inventory.Container{a, b}
		}
	}
	AttachRuntimeNodes(&r2, KubeView{Nodes: map[string]NodeView{kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA))}}, runtimeNow)
	g2 := pkgGroup(t, r2.Watch, "demo:1.0", "openssl")
	if g2.Runtime.Usage != evidence.UsageUnavailable || g2.Runtime.Reason != evidence.ReasonSensorNotReporting {
		t.Fatalf("Runtime = %+v, want unavailable while a node is silent", g2.Runtime)
	}
}

func TestKubeViewSummarizeShowsTheNodeWorstOff(t *testing.T) {
	ok := kubeNode(kubeNodeA)
	stale := kubeNode(kubeNodeB)
	stale.Snapshot.Sensor.HeartbeatAt = runtimeNow.Add(-time.Hour)
	degraded := kubeNode(kubeNodeB)
	degraded.Snapshot.Sensor.Status = evidence.SensorDegraded
	failed := kubeNode(kubeNodeB)
	failed.Snapshot.Sensor.Status = evidence.SensorIsolationFailed
	silent := NodeView{Name: "n-2", UID: kubeNodeB, State: "no_relay"}
	invalid := NodeView{Name: "n-2", UID: kubeNodeB, Invalid: true, State: "invalid"}
	heldAfterFailure := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))
	heldAfterFailure.Current, heldAfterFailure.State = false, "fetch_failed"
	heldAfterRefusal := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB))
	heldAfterRefusal.Current, heldAfterRefusal.Invalid, heldAfterRefusal.State = false, true, "invalid"
	heldInUse := kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB, usedPkg("zlib", "1.3")))
	heldInUse.Current, heldInUse.State = false, "fetch_failed"
	excluded := NodeView{Name: "n-2", UID: kubeNodeB, Excluded: true, State: "excluded"}

	check := func(name string, second NodeView, want func(RuntimeInfo) bool) {
		t.Helper()
		rt, nodes := KubeView{Nodes: map[string]NodeView{kubeNodeA: ok, kubeNodeB: second}}.summarize(runtimeNow)
		if !want(rt) {
			t.Errorf("%s: summary = %+v", name, rt)
		}
		if len(nodes) != 2 || nodes[0].UID != kubeNodeA || nodes[1].UID != kubeNodeB {
			t.Errorf("%s: nodes = %+v, want both in order", name, nodes)
		}
	}
	check("two fine nodes", kubeNode(kubeNodeB), func(rt RuntimeInfo) bool {
		return !rt.LoadFailed && !rt.NotReporting && rt.Sensor.Status == evidence.SensorOK
	})
	check("a stale node", stale, func(rt RuntimeInfo) bool { return rt.Sensor.HeartbeatAt.Equal(runtimeNow.Add(-time.Hour)) })
	check("a degraded node", degraded, func(rt RuntimeInfo) bool { return rt.Sensor.Status == evidence.SensorDegraded })
	check("a node whose Sensor did not start observing", failed, func(rt RuntimeInfo) bool { return rt.Sensor.Status == evidence.SensorIsolationFailed })
	check("a silent node", silent, func(rt RuntimeInfo) bool { return rt.LoadFailed && rt.NotReporting })
	check("a node with an answer that was not taken", invalid, func(rt RuntimeInfo) bool { return rt.LoadFailed && !rt.NotReporting })
	held := kubeNode(kubeNodeB)
	held.Current, held.State = false, "fetch_failed"
	check("a node whose evidence is held from before", held, func(rt RuntimeInfo) bool { return rt.LoadFailed && rt.NotReporting })
	refused := kubeNode(kubeNodeB)
	refused.Current, refused.Invalid, refused.State = false, true, "invalid"
	check("a node whose answer was not taken, with evidence held", refused, func(rt RuntimeInfo) bool { return rt.LoadFailed && !rt.NotReporting })
	check("a node the settings leave out", excluded, func(rt RuntimeInfo) bool { return !rt.LoadFailed && rt.Sensor.Status == evidence.SensorOK })

	rt, _ := KubeView{}.summarize(runtimeNow)
	if !rt.NotReporting {
		t.Errorf("no node at all: %+v, want not reporting", rt)
	}
}

// The containers are listed again when the evidence is collected: one that
// is no longer the container the cycle listed, and an image that has got a
// container the cycle does not judge, are not judged from that evidence.
func TestObserveOS_ContainersThatChangedSinceTheyWereListed(t *testing.T) {
	subject := removalSubject(t)
	a := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	b := kubeContainer(t, "ns/p2/app", kubeIDB, kubeNodeB, kubePodB)
	listed := []inventory.Container{a, b}
	nodes := map[string]NodeView{
		kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA)),
		kubeNodeB: kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB)),
	}
	restarted := b
	restarted.ID = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	moved := b
	movedKube := *b.Kube
	movedKube.NodeUID = kubeNodeA
	moved.Kube = &movedKube
	another := kubeContainer(t, "ns/p3/app", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", kubeNodeA, kubePodA)
	otherImage := another
	otherImage.Image.Config = configDigest(t, contentB)
	labelled := b
	labelled.RuntimeExcluded = true
	excludedRestarted := another
	excludedRestarted.RuntimeExcluded = true

	cases := []struct {
		name      string
		rechecked bool
		running   []inventory.Container
		usage     evidence.Usage
	}{
		{"nothing changed", true, listed, evidence.UsageNotObserved},
		{"not listed again", false, nil, evidence.UsageNotObserved},
		{"the second listing failed", true, nil, evidence.UsageUnavailable},
		{"a container was started again", true, []inventory.Container{a, restarted}, evidence.UsageUnavailable},
		{"a container is gone", true, []inventory.Container{a}, evidence.UsageUnavailable},
		{"a container runs on another node now", true, []inventory.Container{a, moved}, evidence.UsageUnavailable},
		{"the image got a container the cycle does not judge", true, []inventory.Container{a, b, another}, evidence.UsageUnavailable},
		{"a container of the image is now left out by its label", true, []inventory.Container{a, labelled}, evidence.UsageUnavailable},
		{"a container of the image that is left out by its label was started again", true, []inventory.Container{a, b, excludedRestarted}, evidence.UsageNotObserved},
		{"another image got a container", true, []inventory.Container{a, b, otherImage}, evidence.UsageNotObserved},
	}
	for _, tc := range cases {
		view := RuntimeView{Nodes: &KubeView{Nodes: nodes, Rechecked: tc.rechecked, Running: tc.running, Listed: listed}}
		o := ObserveOS(subject, listed, view, runtimeNow)
		if got := o.Usage("zlib", "1.3"); got != tc.usage {
			t.Errorf("%s: Usage = %v, want %v", tc.name, got, tc.usage)
		}
	}
}

// "Watched from the start" is not taken from the generation alone.
func TestObserveOS_KubernetesSinceStartNeedsConsistentEvidence(t *testing.T) {
	subject := removalSubject(t)
	c := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	cases := []struct {
		name string
		mod  func(n *NodeView, c *inventory.Container)
		want bool
	}{
		{"consistent", func(*NodeView, *inventory.Container) {}, true},
		{"an event of the generation was lost", func(n *NodeView, _ *inventory.Container) { n.Snapshot.Generations[0].EventsLost = 1 }, false},
		{"events are not collected", func(n *NodeView, _ *inventory.Container) {
			n.Snapshot.Sensor.Events.Status = evidence.EventsUnavailable
		}, false},
		{"no time of attaching", func(n *NodeView, _ *inventory.Container) { n.Snapshot.Sensor.Events.AttachedAt = time.Time{} }, false},
		{"attached after the container started", func(n *NodeView, _ *inventory.Container) {
			n.Snapshot.Sensor.Events.AttachedAt = runtimeNow.Add(-time.Hour)
		}, false},
		{"attached a moment after the container says it started", func(n *NodeView, _ *inventory.Container) {
			n.Snapshot.Sensor.Events.AttachedAt = runtimeNow.Add(-2*time.Hour + 500*time.Millisecond)
		}, false},
		{"attached at the time the container says it started", func(n *NodeView, _ *inventory.Container) {
			n.Snapshot.Sensor.Events.AttachedAt = runtimeNow.Add(-2 * time.Hour)
		}, true},
		{"the API gives no start time", func(_ *NodeView, c *inventory.Container) {
			k := *c.Kube
			k.StartedAt = time.Time{}
			c.Kube = &k
		}, false},
	}
	for _, tc := range cases {
		g := kubeGen(kubeIDA, kubePodA)
		g.EventsCoverage = evidence.CoverageSinceStart
		n := kubeNode(kubeNodeA, g)
		cc := c
		tc.mod(&n, &cc)
		o := ObserveOS(subject, []inventory.Container{cc}, kubeView(n), runtimeNow)
		if got := o.Containers[0].SinceStart; got != tc.want {
			t.Errorf("%s: SinceStart = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// An observation counts from when the evidence was tied to the Node object.
func TestObserveOS_KubernetesObservationCountsFromTheBinding(t *testing.T) {
	subject := removalSubject(t)
	c := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	n := kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA))
	n.BoundSince = runtimeNow.Add(-10 * time.Minute)
	o := ObserveOS(subject, []inventory.Container{c}, kubeView(n), runtimeNow)
	if got := o.Containers[0].ObservedSince; !got.Equal(n.BoundSince) {
		t.Fatalf("ObservedSince = %v, want the time the node was bound (%v)", got, n.BoundSince)
	}
	n.BoundSince = runtimeNow.Add(-10 * time.Hour)
	o = ObserveOS(subject, []inventory.Container{c}, kubeView(n), runtimeNow)
	if got := o.Containers[0].ObservedSince; !got.Equal(runtimeNow.Add(-time.Hour)) {
		t.Fatalf("ObservedSince = %v, want the generation's own start", got)
	}
}

func TestAttachRuntimeNodes_EveryNodeLeftOut(t *testing.T) {
	r, c := osScanAndContainer(t)
	c.Kube = &inventory.KubeContainer{NodeUID: kubeNodeA, PodUID: kubePodA, Runtime: evidence.RuntimeContainerd}
	view := KubeView{Nodes: map[string]NodeView{kubeNodeA: {Name: "n-1", UID: kubeNodeA, Excluded: true, State: "excluded"}}}
	AttachRuntimeNodes(&r, view, runtimeNow)
	if r.Runtime != nil || len(r.RuntimeNodes) != 1 {
		t.Fatalf("Runtime = %+v, nodes = %+v: a cluster whose every node is left out reports like one without Sensors", r.Runtime, r.RuntimeNodes)
	}
	if g := pkgGroup(t, r.Watch, "demo:1.0", "openssl"); g.Runtime.Usage != "" {
		t.Fatalf("a package was judged: %+v", g.Runtime)
	}
}

// A container whose image only the second listing can tell takes part in the
// image's judgement from then on: the image was not judged whole.
func TestObserveOS_AContainerWhoseImageIsOnlyKnownLater(t *testing.T) {
	subject := removalSubject(t)
	a := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	b := kubeContainer(t, "ns/p2/app", kubeIDB, kubeNodeB, kubePodB)
	unknownImage := b
	unknownImage.Image.Config = inventory.Digest{}
	nodes := map[string]NodeView{
		kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA)),
		kubeNodeB: kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB)),
	}
	listed := []inventory.Container{a, unknownImage}
	view := RuntimeView{Nodes: &KubeView{Nodes: nodes, Rechecked: true, Listed: listed, Running: []inventory.Container{a, b}}}
	// Only a is a container of the image as the cycle listed it.
	o := ObserveOS(subject, []inventory.Container{a}, view, runtimeNow)
	if got := o.Usage("zlib", "1.3"); got != evidence.UsageUnavailable {
		t.Fatalf("Usage = %v, want unavailable: a second container of the image appeared", got)
	}
}

// When the containers of an image changed, what an unchanged container was
// seen to use still counts.
func TestObserveOS_AChangedImageKeepsWhatWasSeenInUse(t *testing.T) {
	subject := removalSubject(t)
	a := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	another := kubeContainer(t, "ns/p3/app", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", kubeNodeB, kubePodB)
	nodes := map[string]NodeView{kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA, usedPkg("zlib", "1.3")))}
	view := RuntimeView{Nodes: &KubeView{Nodes: nodes, Rechecked: true, Listed: []inventory.Container{a}, Running: []inventory.Container{a, another}}}
	o := ObserveOS(subject, []inventory.Container{a}, view, runtimeNow)
	if got := o.Usage("zlib", "1.3"); got != evidence.UsageInUse {
		t.Fatalf("Usage(zlib) = %v, want in use", got)
	}
	if got := o.Usage("openssl", "3.0.7"); got != evidence.UsageUnavailable {
		t.Fatalf("Usage(openssl) = %v, want unavailable", got)
	}
	if c := o.Containers[0]; !c.Matched || c.Supports || len(c.InUse) != 1 {
		t.Fatalf("container = %+v, want matched with its use and no support for not observed", c)
	}
}

// A running container whose image cannot be told may run any image that goes
// by its reference: an image known by that reference was not judged whole.
func TestObserveOS_AContainerWhoseImageCannotBeTold(t *testing.T) {
	subject := removalSubject(t)
	a := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	unplaced := kubeContainer(t, "ns/p2/app", kubeIDB, kubeNodeB, kubePodB)
	unplaced.Image.Config = inventory.Digest{}
	elsewhere := unplaced
	elsewhere.Image.Ref = "other:2"
	nodes := map[string]NodeView{kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA, usedPkg("zlib", "1.3")))}
	cases := []struct {
		name            string
		listed, running []inventory.Container
		want            evidence.Usage
	}{
		{"none", []inventory.Container{a}, []inventory.Container{a}, evidence.UsageNotObserved},
		{"one under the image's reference, from the start", []inventory.Container{a, unplaced}, []inventory.Container{a, unplaced}, evidence.UsageUnavailable},
		{"one under the image's reference, started since", []inventory.Container{a}, []inventory.Container{a, unplaced}, evidence.UsageUnavailable},
		{"one under another reference", []inventory.Container{a, elsewhere}, []inventory.Container{a, elsewhere}, evidence.UsageNotObserved},
	}
	for _, tc := range cases {
		view := RuntimeView{Nodes: &KubeView{Nodes: nodes, Rechecked: true, Listed: tc.listed, Running: tc.running}}
		o := ObserveOS(subject, []inventory.Container{a}, view, runtimeNow)
		if got := o.Usage("openssl", "3.0.7"); got != tc.want {
			t.Errorf("%s: Usage(openssl) = %v, want %v", tc.name, got, tc.want)
		}
		if got := o.Usage("zlib", "1.3"); got != evidence.UsageInUse {
			t.Errorf("%s: Usage(zlib) = %v, want in use", tc.name, got)
		}
	}
}

// An image that runs under two references is held back under both when a
// container whose image cannot be told runs under one of them; a container
// that is left out by its label holds nothing back.
func TestObserveOS_UnidentifiedContainersAndOtherReferences(t *testing.T) {
	subject := removalSubject(t)
	stable := kubeContainer(t, "ns/p1/app", kubeIDA, kubeNodeA, kubePodA)
	stable.Image.Ref = "app:stable"
	v1 := kubeContainer(t, "ns/p2/app", kubeIDB, kubeNodeB, kubePodB)
	v1.Image.Ref = "app:v1"
	unknown := kubeContainer(t, "ns/p3/app", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", kubeNodeB, kubePodB)
	unknown.Image.Ref, unknown.Image.Config = "app:v1", inventory.Digest{}
	excluded := unknown
	excluded.RuntimeExcluded = true
	nodes := map[string]NodeView{
		kubeNodeA: kubeNode(kubeNodeA, kubeGen(kubeIDA, kubePodA)),
		kubeNodeB: kubeNode(kubeNodeB, kubeGen(kubeIDB, kubePodB)),
	}
	stableSubject := subject
	stableSubject.Ref = "app:stable"
	// The same container as v1, named as its Pod spec names it: the name its
	// runtime reports, which the unidentified container runs under as well,
	// is kept as the other one.
	asSpec := v1
	asSpec.Image.Ref, asSpec.Image.OtherRef = "app:spec", "app:v1"
	// And named by its runtime where the spec's name is the one the
	// unidentified container runs under.
	asRuntime := v1
	asRuntime.Image.Ref, asRuntime.Image.OtherRef = "app:reported", "app:v1"
	cases := []struct {
		name  string
		other inventory.Container
		extra inventory.Container
		want  evidence.Usage
	}{
		{"an unidentified container under the other reference", v1, unknown, evidence.UsageUnavailable},
		{"an unidentified container that is left out by its label", v1, excluded, evidence.UsageNotObserved},
		{"an unidentified container under the name the runtime reports of a container named as its spec", asSpec, unknown, evidence.UsageUnavailable},
		{"an unidentified container under the name the spec gives a container named by its runtime", asRuntime, unknown, evidence.UsageUnavailable},
		{"the other name of a container, with the unidentified one left out by its label", asSpec, excluded, evidence.UsageNotObserved},
	}
	for _, tc := range cases {
		all := []inventory.Container{stable, tc.other, tc.extra}
		view := RuntimeView{Nodes: &KubeView{Nodes: nodes, Rechecked: true, Listed: all, Running: all}}
		// The row of the reference no unidentified container runs under.
		o := ObserveOS(stableSubject, []inventory.Container{stable}, view, runtimeNow)
		if got := o.Usage("zlib", "1.3"); got != tc.want {
			t.Errorf("%s: Usage under app:stable = %v, want %v", tc.name, got, tc.want)
		}
	}
}
