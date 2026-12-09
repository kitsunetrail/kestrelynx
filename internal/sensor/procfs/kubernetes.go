package procfs

import (
	"regexp"
	"strings"
)

// The cgroup of a Pod's container as the kubelet lays it out under the root
// of the hierarchy, for each of its two cgroup drivers. Both are anchored at
// the root: a directory that merely looks like one, made deeper down by
// whoever was given a subtree of their own (a container, a user session), is
// not a Pod's container.
//
//   - systemd: /kubepods.slice/[kubepods-<qos>.slice/]kubepods[-<qos>]-pod<uid>.slice/cri-containerd-<id>.scope,
//     the UID written with "_" for "-"
//   - cgroupfs: /kubepods/[<qos>/]pod<uid>/<id>
//
// A Guaranteed Pod has no directory for its class. The UID is the one the
// kubelet knows the Pod by: the UID of the API, or for a static Pod the hash
// of its definition.
var (
	kubeSystemdRE  = regexp.MustCompile(`^/kubepods\.slice/(?:kubepods-(burstable|besteffort)\.slice/)?kubepods-(?:(burstable|besteffort)-)?pod([0-9a-f]{8}_[0-9a-f]{4}_[0-9a-f]{4}_[0-9a-f]{4}_[0-9a-f]{12}|[0-9a-f]{32})\.slice/cri-containerd-([0-9a-f]{64})\.scope(?:/|$)`)
	kubeCgroupfsRE = regexp.MustCompile(`^/kubepods/(?:(?:burstable|besteffort)/)?pod([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{32})/([0-9a-f]{64})(?:/|$)`)
)

// KubernetesScope reads a cgroup path of the host's hierarchy (rooted, with a
// leading "/") for the Pod container it lies in: the UID of the Pod, the ID
// containerd gave the container, and the part of the path that is the
// container's own cgroup. A systemd slice that names one class and lies
// under another is no Pod's.
func KubernetesScope(path string) (podUID, containerID, scopePath string, ok bool) {
	if m := kubeSystemdRE.FindStringSubmatchIndex(path); m != nil {
		// The class in the name of the Pod's slice repeats the class
		// directory the slice lies in, or both are absent.
		group := func(i int) string {
			if m[2*i] < 0 {
				return ""
			}
			return path[m[2*i]:m[2*i+1]]
		}
		if group(1) != group(2) {
			return "", "", "", false
		}
		return strings.ReplaceAll(group(3), "_", "-"), group(4), trimMatchedScope(path, m[:2]), true
	}
	if m := kubeCgroupfsRE.FindStringSubmatchIndex(path); m != nil {
		return path[m[2]:m[3]], path[m[4]:m[5]], trimMatchedScope(path, m[:2]), true
	}
	return "", "", "", false
}

// CgroupTail returns the cgroup path /proc/<pid>/cgroup shows for a process,
// without the "/.." steps the kernel puts in front of it when the process
// lies outside the cgroup namespace of the reader. What is left is the end
// of the process's path in the host's hierarchy: every part below the point
// where it leaves the reader's own path. ok is false when data is not the
// single line of a cgroup v2 host.
func CgroupTail(data []byte) (tail string, ok bool) {
	text := strings.TrimRight(string(data), "\n")
	const prefix = "0::"
	if !strings.HasPrefix(text, prefix) || strings.ContainsRune(text, '\n') {
		return "", false
	}
	p := strings.TrimPrefix(text, prefix)
	for strings.HasPrefix(p, "/..") && (len(p) == 3 || p[3] == '/') {
		p = p[3:]
	}
	if p == "/" {
		return "", true
	}
	return strings.TrimSuffix(p, "/"), true
}

// TailOf says whether tail (from CgroupTail) is the end of the host path
// full, cut at a "/": what a process's own view of its cgroup must be of the
// path the host's hierarchy holds it at.
func TailOf(full, tail string) bool {
	if tail == "" {
		return true
	}
	return strings.HasSuffix(full, tail) && (len(full) == len(tail) || tail[0] == '/')
}

// UnderScope says whether a process's own view of its cgroup (the contents
// of /proc/<pid>/cgroup) places the process in the container whose own cgroup
// the host holds at scopePath, or below it.
//
// The kernel shows a reader the part of a process's path below the point
// where the path leaves the reader's own. For a process of the container that
// part starts with some end of scopePath that begins at a "/", the
// container's own directory at the least, and goes on with nothing or with
// the directories below the container's. The container's directory carries
// its ID, so a view that passes is of a process the kernel itself places in
// that container at the moment of the read; a directory of the same name
// somewhere under another container does not pass, since the view of a
// process there starts with that other container's directories. A view that
// shows no part at all (the process shares the reader's own cgroup, or lies
// above it) names nothing and does not pass.
func UnderScope(data []byte, scopePath string) bool {
	tail, ok := CgroupTail(data)
	if !ok || tail == "" || scopePath == "" {
		return false
	}
	for i := len(scopePath) - 1; i >= 0; i-- {
		if scopePath[i] != '/' {
			continue
		}
		head := scopePath[i:]
		if tail == head || strings.HasPrefix(tail, head+"/") {
			return true
		}
	}
	return false
}
