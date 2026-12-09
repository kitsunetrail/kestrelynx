package sensor

import (
	"fmt"
	"path/filepath"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/sensor/procfs"
)

// Platform says what runs the containers a Sensor observes. It decides how a
// container is told from its cgroup, where the host's cgroup hierarchy is
// read, and which format the evidence is written in.
type Platform string

const (
	// PlatformDocker is a Docker host: the Sensor shares the host's cgroup
	// namespace and reads every process's cgroup from /proc.
	PlatformDocker Platform = "docker"
	// PlatformKubernetes is a node of a Kubernetes cluster that runs its
	// Pods with containerd: the Sensor keeps a cgroup namespace of its own
	// and reads the host's hierarchy where it is mounted for it.
	PlatformKubernetes Platform = "kubernetes"
)

// DefaultHostCgroupRoot is where a Kubernetes Sensor finds the host's cgroup
// hierarchy unless told otherwise.
const DefaultHostCgroupRoot = "/host/cgroup"

func (p Platform) kubernetes() bool { return p == PlatformKubernetes }

// runtime is the name the evidence gives the runtime of the containers.
func (p Platform) runtime() string {
	if p.kubernetes() {
		return evidence.RuntimeContainerd
	}
	return evidence.RuntimeDocker
}

// schema is the format of the evidence the platform's Sensor writes.
func (p Platform) schema() int {
	if p.kubernetes() {
		return evidence.SchemaKubernetes
	}
	return evidence.Schema
}

// containerIDOf reads a path of the host's cgroup hierarchy for the
// container it lies in.
func (p Platform) containerIDOf(path string) (string, bool) {
	if p.kubernetes() {
		_, id, _, ok := procfs.KubernetesScope(path)
		return id, ok
	}
	return procfs.ContainerIDFromCgroup([]byte(path))
}

// ValidatePlatform checks the settings that say where a Sensor runs before
// anything is started. A Kubernetes Sensor is told its node and its own Pod:
// the evidence it writes is taken for that node's alone, and nothing it could
// find out by itself says which node that is.
func ValidatePlatform(p Platform, hostCgroupRoot, nodeName, podUID string) error {
	switch p {
	case PlatformDocker:
		return nil
	case PlatformKubernetes:
	default:
		return fmt.Errorf("--platform %q is neither %s nor %s", p, PlatformDocker, PlatformKubernetes)
	}
	if hostCgroupRoot != "" && (!filepath.IsAbs(hostCgroupRoot) || filepath.Clean(hostCgroupRoot) != hostCgroupRoot || hostCgroupRoot == "/sys/fs/cgroup") {
		return fmt.Errorf("--host-cgroup-root %q must be a clean absolute path other than /sys/fs/cgroup, which holds this container's own view", hostCgroupRoot)
	}
	if !evidence.ValidNodeName(nodeName) {
		return fmt.Errorf("--node-name %q is not the name of a node; hand the Pod's spec.nodeName to the Sensor", nodeName)
	}
	if !evidence.ValidPodUID(podUID) {
		return fmt.Errorf("--pod-uid %q is not the UID of a Pod; hand the Pod's metadata.uid to the Sensor", podUID)
	}
	return nil
}
