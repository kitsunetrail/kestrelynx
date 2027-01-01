package kubernetes

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// Bounds on the start settings of one container. Settings past any of them
// are not carried at all (KubeStart.Oversize) rather than cut short, so a
// consumer never works from a truncated command line.
const (
	maxStartWords    = 256
	maxStartWordSize = 8 << 10
	maxStartEnv      = 1024
	maxStartEnvSize  = 32 << 10
	maxStartExecs    = 16
	// maxStartWorkingDir bounds the working directory a Pod spec sets.
	maxStartWorkingDir = 4096
)

// Pod annotations and labels this package reads.
const (
	annotationConfigMirror = "kubernetes.io/config.mirror"
	annotationConfigHash   = "kubernetes.io/config.hash"
	labelRuntimeExclude    = "io.kestrelynx.runtime.exclude"
)

// execAction is the exec form of a probe or lifecycle handler.
type execAction struct {
	Exec *struct {
		Command []string `json:"command"`
	} `json:"exec"`
}

// envVar is one spec env entry. ValueFrom is kept raw: only its presence
// matters, and its content (secret and config map references) is never read.
type envVar struct {
	Name      string          `json:"name"`
	Value     string          `json:"value"`
	ValueFrom json.RawMessage `json:"valueFrom"`
}

// specContainer is the subset of a container spec entry this package reads.
// RestartPolicy is only ever set on an initContainers entry — it's how a
// native sidecar (an init container that keeps running alongside the main
// containers) is distinguished from an ordinary init container that runs
// once and exits.
type specContainer struct {
	Name            string `json:"name"`
	Image           string `json:"image"`
	ImagePullPolicy string `json:"imagePullPolicy"`
	RestartPolicy   string `json:"restartPolicy"`

	Command        []string          `json:"command"`
	Args           []string          `json:"args"`
	WorkingDir     string            `json:"workingDir"`
	Env            []envVar          `json:"env"`
	EnvFrom        []json.RawMessage `json:"envFrom"`
	LivenessProbe  *execAction       `json:"livenessProbe"`
	ReadinessProbe *execAction       `json:"readinessProbe"`
	StartupProbe   *execAction       `json:"startupProbe"`
	Lifecycle      *struct {
		PostStart *execAction `json:"postStart"`
		PreStop   *execAction `json:"preStop"`
	} `json:"lifecycle"`
}

// containerState is the subset of a container status's state this package
// reads: whether it's currently running. Running is non-nil exactly when
// the "running" key is present and non-null.
type containerState struct {
	Running *runningState `json:"running"`
}

// runningState is state.running: when the container started.
type runningState struct {
	StartedAt string `json:"startedAt"`
}

// containerStatus is the subset of a container status entry this package
// reads, shared by status.containerStatuses and
// status.initContainerStatuses.
type containerStatus struct {
	Name        string         `json:"name"`
	Image       string         `json:"image"`
	ImageID     string         `json:"imageID"`
	ContainerID string         `json:"containerID"`
	State       containerState `json:"state"`
}

// podMetadata is a Pod's metadata: the owner-reference shape it shares with
// replicaSetRaw/jobRaw (OwnerReferences is what resolveWorkload walks to find
// the Pod's controller owner), plus the labels and annotations only a Pod's
// own handling reads.
type podMetadata struct {
	ownedMetadata
	DeletionTimestamp *string           `json:"deletionTimestamp"`
	Labels            map[string]string `json:"labels"`
	Annotations       map[string]string `json:"annotations"`
}

// podRaw is the subset of a Pod object this package reads.
type podRaw struct {
	Metadata podMetadata `json:"metadata"`
	Spec     struct {
		NodeName       string          `json:"nodeName"`
		Containers     []specContainer `json:"containers"`
		InitContainers []specContainer `json:"initContainers"`
	} `json:"spec"`
	Status struct {
		Phase  string `json:"phase"`
		PodIP  string `json:"podIP"`
		PodIPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
		ContainerStatuses     []containerStatus `json:"containerStatuses"`
		InitContainerStatuses []containerStatus `json:"initContainerStatuses"`
	} `json:"status"`
}

// nodeRaw is the subset of a Node object this package reads.
type nodeRaw struct {
	Metadata struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"metadata"`
	Status struct {
		NodeInfo struct {
			OperatingSystem string `json:"operatingSystem"`
			Architecture    string `json:"architecture"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

// indexPlatforms builds a Node name -> Platform lookup from a Node list.
// Variant is always left empty: nodeInfo carries no variant field, so
// same-architecture builds that differ only by variant (arm/v6 vs arm/v7)
// aren't distinguished by this index.
func indexPlatforms(nodes []nodeRaw) map[string]inventory.Platform {
	m := make(map[string]inventory.Platform, len(nodes))
	for _, n := range nodes {
		if n.Metadata.Name == "" {
			continue
		}
		m[n.Metadata.Name] = inventory.Platform{
			OS:           n.Status.NodeInfo.OperatingSystem,
			Architecture: n.Status.NodeInfo.Architecture,
		}
	}
	return m
}

// indexNodeUIDs builds a Node name -> metadata.uid lookup from a Node list;
// a node without a UID is left out.
func indexNodeUIDs(nodes []nodeRaw) map[string]string {
	m := make(map[string]string, len(nodes))
	for _, n := range nodes {
		if n.Metadata.Name != "" && n.Metadata.UID != "" {
			m[n.Metadata.Name] = n.Metadata.UID
		}
	}
	return m
}

// mapContainers reduces pods to the running containers they observably
// contain, per RunningContainers' contract (main containers with
// state.running, plus native sidecars). platformByNode resolves each pod's
// Platform via its spec.nodeName; a pod on a node absent from the index (or
// with no nodeName) gets the zero Platform, not a guess. rsByKey/jobByKey are
// the relay indexes resolveWorkload walks a pod's owner-reference chain
// through; a pod's Workload is resolved once and shared by every container
// it contains, since they all belong to the same Pod.
func (c *Client) mapContainers(pods []podRaw, platformByNode map[string]inventory.Platform, nodeUIDByNode map[string]string, rsByKey map[string]replicaSetRaw, jobByKey map[string]jobRaw) []inventory.Container {
	var out []inventory.Container
	for _, pod := range pods {
		namespace, name := pod.Metadata.Namespace, pod.Metadata.Name
		platform := platformByNode[pod.Spec.NodeName]
		workload := resolveWorkload(pod, rsByKey, jobByKey)
		podUID := kubePodUID(pod)
		excluded := pod.Metadata.Labels[labelRuntimeExclude] == "true"
		nodeUID := nodeUIDByNode[pod.Spec.NodeName]
		kube := func(cs containerStatus, specs map[string]specContainer) *inventory.KubeContainer {
			return buildKube(pod.Spec.NodeName, nodeUID, podUID, cs, specs)
		}

		// Native sidecars are matched by name, not array position: spec and
		// status arrays aren't guaranteed to share index order.
		initSpecByName := make(map[string]specContainer, len(pod.Spec.InitContainers))
		for _, sc := range pod.Spec.InitContainers {
			initSpecByName[sc.Name] = sc
		}
		mainSpec := indexSpecByName(pod.Spec.Containers)
		initSpec := indexSpecByName(pod.Spec.InitContainers)

		first := len(out)
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.State.Running == nil {
				continue
			}
			ct := c.buildContainer(namespace, name, cs, platform, workload, declaredOf(mainSpec, cs.Name))
			ct.RuntimeExcluded = excluded
			ct.Kube = kube(cs, mainSpec)
			ct.ID = containerdID(cs.ContainerID)
			out = append(out, ct)
		}
		for _, cs := range pod.Status.InitContainerStatuses {
			if cs.State.Running == nil {
				continue
			}
			sc, ok := initSpecByName[cs.Name]
			if !ok || sc.RestartPolicy != "Always" {
				// An ordinary init container has already exited by the time
				// anything is observed running here; even one caught
				// mid-run (RestartPolicy unset) is not a native sidecar and
				// is excluded.
				continue
			}
			ct := c.buildContainer(namespace, name, cs, platform, workload, declaredOf(initSpec, cs.Name))
			ct.RuntimeExcluded = excluded
			ct.Kube = kube(cs, initSpec)
			ct.ID = containerdID(cs.ContainerID)
			out = append(out, ct)
		}
		if first < len(out) {
			desc := c.podDescription(pod, platform)
			for i := first; i < len(out); i++ {
				out[i].PodInit = desc
			}
		}
	}
	return out
}

// podDescription reads what the Pod spec and status say about the containers
// that do not run: every container entry of the spec, and the ordinary init
// containers with what their status entries say they ran. Spec and status are
// matched by name. A name the spec repeats has no declared reference, and a
// status entry that is repeated says nothing reliable.
func (c *Client) podDescription(pod podRaw, platform inventory.Platform) *inventory.PodInit {
	out := &inventory.PodInit{}
	for _, sc := range pod.Spec.Containers {
		out.Spec = append(out.Spec, inventory.SpecContainer{Name: sc.Name, Ref: sc.Image, Kind: inventory.SpecMain})
	}
	for _, sc := range pod.Spec.InitContainers {
		kind := inventory.SpecInit
		if sc.RestartPolicy == "Always" {
			kind = inventory.SpecSidecar
		}
		out.Spec = append(out.Spec, inventory.SpecContainer{Name: sc.Name, Ref: sc.Image, Kind: kind})
	}
	specCount := map[string]int{}
	for _, sc := range pod.Spec.InitContainers {
		specCount[sc.Name]++
	}
	statusCount := map[string]int{}
	statusOf := map[string]containerStatus{}
	for _, cs := range pod.Status.InitContainerStatuses {
		statusCount[cs.Name]++
		statusOf[cs.Name] = cs
	}
	observe := func(name string, sc *specContainer) {
		obs := inventory.InitObservation{Name: name}
		if sc != nil && specCount[name] == 1 {
			obs.Declared = inventory.Declared{Ref: sc.Image, PullPolicy: sc.ImagePullPolicy}
		}
		if statusCount[name] == 1 {
			obs.HasStatus = true
			obs.Image, _ = runningImageOf(statusOf[name], platform)
		} else if statusCount[name] > 1 {
			obs.HasStatus = true
		}
		out.Containers = append(out.Containers, obs)
	}
	seen := map[string]bool{}
	for i := range pod.Spec.InitContainers {
		sc := pod.Spec.InitContainers[i]
		if sc.RestartPolicy == "Always" || seen[sc.Name] {
			continue
		}
		seen[sc.Name] = true
		observe(sc.Name, &sc)
	}
	// A status entry the spec has no init container for.
	for _, cs := range pod.Status.InitContainerStatuses {
		if !seen[cs.Name] && specCount[cs.Name] == 0 {
			seen[cs.Name] = true
			observe(cs.Name, nil)
		}
	}
	return out
}

// indexSpecByName maps container names to their spec entries. A name that
// appears more than once has no entry: the Pod spec is malformed, and which
// of the entries describes the running container is not known.
func indexSpecByName(list []specContainer) map[string]specContainer {
	m := make(map[string]specContainer, len(list))
	dup := map[string]bool{}
	for _, sc := range list {
		if _, seen := m[sc.Name]; seen {
			dup[sc.Name] = true
		}
		m[sc.Name] = sc
	}
	for name := range dup {
		delete(m, name)
	}
	return m
}

// declaredOf reads the declared reference and pull policy of the named
// container from the spec entries of its Pod. Spec and status arrays are
// matched by name, never by position. A container without a usable spec
// entry gets an empty Ref, which later stages treat as "not available" and
// never replace with the running reference.
func declaredOf(specs map[string]specContainer, name string) *inventory.Declared {
	sc, ok := specs[name]
	if !ok {
		return &inventory.Declared{}
	}
	return &inventory.Declared{Ref: sc.Image, PullPolicy: sc.ImagePullPolicy}
}

// buildContainer converts one running container status into the common
// inventory vocabulary. The running reference is what the status reports
// (runningImageOf), the only actual observation; the spec's image travels
// separately in Declared. nameAsSpecs later gives the container the spec's
// name where the registry shows it to be a name of the image that runs.
func (c *Client) buildContainer(namespace, pod string, cs containerStatus, platform inventory.Platform, workload inventory.Workload, declared *inventory.Declared) inventory.Container {
	img, badImageID := runningImageOf(cs, platform)
	if badImageID {
		// A non-empty imageID that fails the boundary check is never
		// normalized or guessed at — the common model has no place for
		// an unresolved raw value, so it stays a log-only diagnostic.
		c.log().Warn("image id failed registry digest validation",
			"ref", cs.Image, "raw_image_id", cs.ImageID)
	}
	return inventory.Container{
		Name:     namespace + "/" + pod + "/" + cs.Name,
		Workload: workload,
		Image:    img,
		Declared: declared,
	}
}

// kubePodUID returns the UID the node's cgroups know the Pod by. A mirror Pod
// is the API's stand-in for a static Pod, which the kubelet names by the hash
// of its manifest; the mirror's own metadata.uid is unknown to the node.
func kubePodUID(pod podRaw) string {
	if _, mirror := pod.Metadata.Annotations[annotationConfigMirror]; mirror {
		return pod.Metadata.Annotations[annotationConfigHash]
	}
	return pod.Metadata.UID
}

// splitContainerID splits "<scheme>://<id>". ok is false for anything else,
// including an empty scheme or id or a scheme with characters no runtime
// uses; such a value is never normalised.
func splitContainerID(raw string) (scheme, id string, ok bool) {
	scheme, id, found := strings.Cut(raw, "://")
	if !found || scheme == "" || id == "" {
		return "", "", false
	}
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '+') {
			return "", "", false
		}
	}
	return scheme, id, true
}

// containerdID returns the 64-hex ID of a "containerd://<id>" container ID and
// "" for every other value.
func containerdID(raw string) string {
	scheme, id, ok := splitContainerID(raw)
	if !ok || scheme != "containerd" || len(id) != 64 {
		return ""
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return id
}

// buildKube reads the Kubernetes-side identity and start settings of one
// running container. The spec entry is found by name in the same list the
// status entry belongs to; without exactly one such entry the start settings
// are unknown and reported as Oversize rather than guessed.
func buildKube(nodeName, nodeUID, podUID string, cs containerStatus, specs map[string]specContainer) *inventory.KubeContainer {
	k := &inventory.KubeContainer{NodeName: nodeName, NodeUID: nodeUID, PodUID: podUID}
	k.Runtime, _, _ = splitContainerID(cs.ContainerID)
	if cs.State.Running != nil {
		if t, err := time.Parse(time.RFC3339, cs.State.Running.StartedAt); err == nil {
			k.StartedAt = t
		}
	}
	if sc, ok := specs[cs.Name]; ok {
		k.Start = startOf(sc)
	} else {
		k.Start = inventory.KubeStart{Oversize: true}
	}
	return k
}

// startOf reads the start settings of a spec entry, or returns the Oversize
// marker alone when any bound is passed.
func startOf(sc specContainer) inventory.KubeStart {
	oversize := inventory.KubeStart{Oversize: true}
	words := func(l []string) bool {
		if len(l) > maxStartWords {
			return false
		}
		for _, w := range l {
			if len(w) > maxStartWordSize {
				return false
			}
		}
		return true
	}
	if !words(sc.Command) || !words(sc.Args) || len(sc.Env) > maxStartEnv || len(sc.WorkingDir) > maxStartWorkingDir {
		return oversize
	}
	st := inventory.KubeStart{WorkingDir: sc.WorkingDir, EnvFrom: len(sc.EnvFrom) > 0}
	if len(sc.Command) > 0 {
		st.Command = append([]string(nil), sc.Command...)
	}
	if len(sc.Args) > 0 {
		st.Args = append([]string(nil), sc.Args...)
	}
	for _, e := range sc.Env {
		if len(e.Name)+len(e.Value) > maxStartEnvSize {
			return oversize
		}
		from := len(e.ValueFrom) > 0 && string(e.ValueFrom) != "null"
		ev := inventory.KubeEnv{Name: e.Name, Value: e.Value, Indirect: from}
		if from {
			ev.Value = ""
		}
		st.Env = append(st.Env, ev)
	}
	sources := []*execAction{sc.LivenessProbe, sc.ReadinessProbe, sc.StartupProbe}
	if sc.Lifecycle != nil {
		sources = append(sources, sc.Lifecycle.PostStart, sc.Lifecycle.PreStop)
	}
	for _, a := range sources {
		if a == nil || a.Exec == nil || len(a.Exec.Command) == 0 {
			continue
		}
		if !words(a.Exec.Command) || len(st.Execs) >= maxStartExecs {
			return oversize
		}
		st.Execs = append(st.Execs, append([]string(nil), a.Exec.Command...))
	}
	return st
}
