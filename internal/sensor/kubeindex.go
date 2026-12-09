package sensor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kitsunetrail/kestrelynx/internal/sensor/procfs"
)

// maxMemberListBytes bounds the read of one cgroup's member list. A list
// that does not fit is treated as one that could not be read.
const maxMemberListBytes = 4 << 20

// errSensorMustRestart marks a discovery failure the session cannot go on
// after: what it found means the Sensor no longer knows which processes are
// its own, or cannot see the host's processes at all.
var errSensorMustRestart = errors.New("sensor: cannot go on observing")

// hostMember is where the host's hierarchy holds one process: the container
// its cgroup lies in and the path of that cgroup.
type hostMember struct {
	containerID string
	path        string
}

// hostScope is one container's own cgroup in the host's hierarchy.
type hostScope struct {
	podUID string
	path   string
	// unknown says the walk could not tell every process of the container:
	// the member list of its cgroup, or of one below it, could not be read,
	// or a process a list held could not be confirmed to be the container's.
	unknown bool
	// conflict says the hierarchy holds a second cgroup under the same
	// container ID.
	conflict bool
}

// hostIndex is one walk of the host's cgroup hierarchy on a Kubernetes node:
// every directory with the container it belongs to, every container's own
// cgroup, and every process the member lists place inside a container.
// Nothing about a process is taken from the process's own view of its cgroup:
// a Sensor in a cgroup namespace of its own sees that only as a path relative
// to itself.
type hostIndex struct {
	seeds        []cgroupSeed
	statFailures int
	truncated    bool
	failed       bool
	members      map[int]hostMember
	// moved are processes two member lists both held: one that changed
	// cgroup while the walk ran. They are in no container's group.
	moved  map[int]bool
	scopes map[string]*hostScope
	// hidden says a member list held a process this Sensor cannot name: it
	// does not share the host's PID namespace.
	hidden bool
}

// The bounds of one walk: how many entries of a directory are read at a time,
// how many entries are read in all, and how long the walk may take. A
// container that was given a subtree of its own can fill it with as many
// directories as it likes; the walk stops at a bound and says so rather than
// follow them all.
const (
	hostIndexReadBatch  = 512
	maxHostIndexEntries = 4 * maxCgroupScanDirs
	hostIndexTimeLimit  = 30 * time.Second
)

// buildHostIndex walks the hierarchy mounted at root once. The walk visits at
// most maxCgroupScanDirs directories, reads at most maxHostIndexEntries
// directory entries and takes at most hostIndexTimeLimit; a walk that hits a
// bound is truncated.
func buildHostIndex(root string) hostIndex {
	idx := hostIndex{members: map[int]hostMember{}, moved: map[int]bool{}, scopes: map[string]*hostScope{}}
	deadline := time.Now().Add(hostIndexTimeLimit)
	visited, entriesRead := 0, 0
	var walk func(dir, relPath, inherited string)
	walk = func(dir, relPath, inherited string) {
		if idx.truncated {
			return
		}
		if visited >= maxCgroupScanDirs || time.Now().After(deadline) {
			idx.truncated = true
			return
		}
		visited++

		containerID := inherited
		if containerID == "" {
			if podUID, id, scopePath, ok := procfs.KubernetesScope(relPath); ok && scopePath == relPath {
				containerID = id
				if sc, seen := idx.scopes[id]; seen {
					sc.conflict = true
				} else {
					idx.scopes[id] = &hostScope{podUID: podUID, path: relPath}
				}
			}
		}
		if ino, err := statDirInode(dir); err == nil {
			idx.seeds = append(idx.seeds, cgroupSeed{ino: ino, path: relPath, containerID: containerID})
		} else if !os.IsNotExist(err) {
			idx.statFailures++
			idx.failed = true
		}
		if containerID != "" {
			idx.readMembers(dir, relPath, containerID)
		}

		d, err := os.Open(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				idx.failed = true
			}
			return
		}
		defer d.Close()
		for !idx.truncated {
			entries, err := d.ReadDir(hostIndexReadBatch)
			entriesRead += len(entries)
			if entriesRead > maxHostIndexEntries {
				idx.truncated = true
				return
			}
			for _, e := range entries {
				if e.IsDir() {
					walk(filepath.Join(dir, e.Name()), relPath+"/"+e.Name(), containerID)
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && !os.IsNotExist(err) && !errors.Is(err, unix.ENODEV) {
					idx.failed = true
				}
				return
			}
		}
	}
	walk(root, "", "")
	return idx
}

// readMembers adds the processes of one cgroup inside a container. A list
// that is gone is a cgroup that was removed since it was listed. A list that
// cannot be read (a cgroup of threads has none, by the kernel's rules) leaves
// the container marked: its processes are not all known. So does a process
// two containers' lists both hold: it changed container while the walk ran,
// and belongs to neither's group this pass.
func (idx *hostIndex) readMembers(dir, relPath, containerID string) {
	mark := func(id string) {
		if sc := idx.scopes[id]; sc != nil {
			sc.unknown = true
		}
	}
	data, err := readSmallFile(filepath.Join(dir, "cgroup.procs"), maxMemberListBytes)
	if err != nil {
		if !os.IsNotExist(err) && !errors.Is(err, unix.ENODEV) {
			mark(containerID)
		}
		return
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		pid, err := strconv.Atoi(string(line))
		if err != nil || pid < 0 {
			mark(containerID)
			continue
		}
		if pid == 0 {
			idx.hidden = true
			continue
		}
		if idx.moved[pid] {
			mark(containerID)
			continue
		}
		if prev, seen := idx.members[pid]; seen && prev.containerID != containerID {
			delete(idx.members, pid)
			idx.moved[pid] = true
			mark(prev.containerID)
			mark(containerID)
			continue
		}
		// A process seen twice inside one container moved between two of
		// the container's own cgroups: it is the container's either way.
		idx.members[pid] = hostMember{containerID: containerID, path: relPath}
	}
}

// readSmallFile reads a file of at most limit bytes.
func readSmallFile(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// selfIdentity is the Sensor's own place in the host's hierarchy as it was
// when the session started: the container it runs in, and the path and
// number of the cgroup that holds its processes.
type selfIdentity struct {
	containerID string
	path        string
	cgroupID    uint64
}

// locateSelf finds this process in an index of the hierarchy at root. podUID
// is the UID of the Sensor's own Pod as the kubelet handed it over: the
// container this process is found in must be that Pod's.
func locateSelf(root string, idx hostIndex, podUID string) (selfIdentity, error) {
	if idx.hidden {
		return selfIdentity{}, errors.New("sensor: the host's cgroups hold processes this Sensor cannot see; its Pod needs hostPID: true")
	}
	if idx.truncated || idx.failed {
		return selfIdentity{}, errors.New("sensor: the host's cgroup hierarchy could not be read to its end")
	}
	me, ok := idx.members[os.Getpid()]
	if !ok {
		return selfIdentity{}, fmt.Errorf("sensor: this process is in no Pod container's cgroup under %s; is the host's cgroup hierarchy mounted there, and does the Pod set hostPID: true?", root)
	}
	sc := idx.scopes[me.containerID]
	if sc == nil || sc.conflict {
		return selfIdentity{}, errors.New("sensor: the host's hierarchy holds this Sensor's container twice")
	}
	if sc.podUID != podUID {
		return selfIdentity{}, fmt.Errorf("sensor: this process was found in a container of Pod %s, not of the Sensor's own Pod %s", sc.podUID, podUID)
	}
	ino, err := statDirInode(root + me.path)
	if err != nil {
		return selfIdentity{}, fmt.Errorf("sensor: stat this process's own cgroup: %w", err)
	}
	return selfIdentity{containerID: me.containerID, path: me.path, cgroupID: ino}, nil
}

// confirmSelf checks, with one read and one stat, that this process is still
// in the cgroup locateSelf found it in and that the cgroup is still the same
// directory.
func confirmSelf(root string, self selfIdentity) error {
	data, err := readSmallFile(root+self.path+"/cgroup.procs", maxMemberListBytes)
	if err != nil {
		return fmt.Errorf("sensor: read the member list of this process's own cgroup: %w", err)
	}
	found := false
	me := strconv.Itoa(os.Getpid())
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		found = found || string(line) == me
	}
	ino, err := statDirInode(root + self.path)
	if err != nil || ino != self.cgroupID || !found {
		return errors.New("sensor: this process is no longer in the cgroup it was found in")
	}
	return nil
}

// requireHostPID checks that the first process this Sensor sees is not one
// of its own cgroup namespace: in a PID namespace of the Pod's own, process 1
// is a process of the Pod, whose cgroup this process sees as its own root.
// The host's first process lies outside every Pod.
func requireHostPID() error {
	h, err := procfs.Open(1)
	if err != nil {
		return fmt.Errorf("sensor: open the first process: %w", err)
	}
	defer h.Close()
	data, err := h.Cgroup()
	if err != nil {
		return fmt.Errorf("sensor: read the cgroup of the first process: %w", err)
	}
	text := strings.TrimRight(string(data), "\n")
	tail, ok := procfs.CgroupTail(data)
	if !ok {
		return fmt.Errorf("sensor: the cgroup of the first process is not a cgroup v2 path")
	}
	// The host's first process lies in no container. A first process that
	// shares this Pod's cgroup, or whose cgroup ends in a directory named
	// the way a container's is (a Pod's pause container, when the Pod's
	// containers share one PID namespace), is a process of some Pod.
	last := tail[strings.LastIndexByte(tail, '/')+1:]
	if text == "0::/" || containerDirRE.MatchString(last) || strings.Contains(tail, "kubepods") {
		return errors.New("sensor: the first process this Sensor sees is a container's; its Pod needs hostPID: true")
	}
	return nil
}

// containerDirRE matches the name of a container's own cgroup directory under
// either cgroup driver.
var containerDirRE = regexp.MustCompile(`^(?:cri-containerd-)?[0-9a-f]{64}(?:\.scope)?$`)

// discoveryRunning keeps two walks of the hierarchy from running at once: a
// pass that is asked for while the one before it has not finished fails.
var discoveryRunning atomic.Bool

// errDiscoveryIncomplete is a pass that could not read the hierarchy to its
// end: what it did read is not used.
var errDiscoveryIncomplete = errors.New("the host's cgroup hierarchy could not be read to its end")

// kubernetesDiscover is a discovery pass on a Kubernetes node: the containers
// that run processes, from the host's hierarchy at root, with what each
// process says of itself read from /proc. self is where the session found
// itself at its start; a pass that finds it elsewhere ends the session, since
// its events are told from everyone else's by the number of that cgroup.
//
// A container whose cgroup is there but none of whose processes could be
// placed this pass is returned as a group without processes, marked
// Unresolved: the container is not gone, and what is held of it is kept.
func kubernetesDiscover(root string, self selfIdentity, podUID string, excludeIDs []string) (map[string]containerGroup, []cgroupSeed, int, error) {
	if !discoveryRunning.CompareAndSwap(false, true) {
		return nil, nil, 0, fmt.Errorf("%w: the pass before this one is still running", errDiscoveryIncomplete)
	}
	defer discoveryRunning.Store(false)

	deadline := time.Now().Add(hostIndexTimeLimit)
	idx := buildHostIndex(root)
	if idx.truncated || idx.failed {
		return nil, nil, idx.statFailures, errDiscoveryIncomplete
	}
	now, err := locateSelf(root, idx, podUID)
	if err != nil {
		return nil, nil, idx.statFailures, fmt.Errorf("%w: %v", errSensorMustRestart, err)
	}
	if now != self {
		return nil, nil, idx.statFailures, fmt.Errorf("%w: this process's own cgroup changed (%s, was %s)", errSensorMustRestart, now.path, self.path)
	}

	procs := make(map[int]procInfo, len(idx.members))
	for pid, m := range idx.members {
		sc := idx.scopes[m.containerID]
		if sc == nil || m.containerID == self.containerID {
			continue
		}
		if time.Now().After(deadline) {
			// Reading the processes took the pass past its time: what is
			// left was not read, and the pass counts for nothing.
			return nil, nil, idx.statFailures, errDiscoveryIncomplete
		}
		info, outcome := readMemberInfo(pid, m, sc.path)
		switch outcome {
		case procfs.OutcomeOK:
			procs[pid] = info
		case procfs.OutcomeGone:
			// The process ended since its list was read.
		default:
			// A process the list holds that could not be read, or that does
			// not itself say it is the container's: the container has a
			// process this pass knows nothing of.
			sc.unknown = true
		}
	}
	groups := groupContainers(procs, self.containerID, excludeIDs)
	for id, sc := range idx.scopes {
		if id == self.containerID || matchesExcludedID(id, excludeIDs) {
			continue
		}
		if sc.conflict {
			// One ID at two places names no one container: neither is
			// observed until one is left.
			delete(groups, id)
			continue
		}
		g, found := groups[id]
		if !found {
			g = containerGroup{ContainerID: id, Unresolved: true}
		}
		g.PodUID, g.ScopePath, g.MembersUnknown = sc.podUID, sc.path, sc.unknown || !found
		groups[id] = g
	}
	return groups, idx.seeds, idx.statFailures, nil
}

// readMemberInfo reads what one member of a container's cgroup says of
// itself. The process's own view of its cgroup must place it in the
// container's own cgroup (scopePath) and be the end of the path the hierarchy
// held it at: the kernel then places that very process, the one this read holds open,
// in the container. A process whose view differs changed cgroup after its
// member list was read, or its number was taken by another process; it is
// reported as unconfirmed, apart from one that is simply gone.
func readMemberInfo(pid int, m hostMember, scopePath string) (procInfo, procfs.Outcome) {
	h, err := procfs.Open(pid)
	if err != nil {
		return procInfo{}, procfs.Classify(err)
	}
	defer h.Close()
	data, err := h.Cgroup()
	if err != nil {
		return procInfo{}, procfs.Classify(err)
	}
	tail, ok := procfs.CgroupTail(data)
	if !ok || !procfs.UnderScope(data, scopePath) || !procfs.TailOf(m.path, tail) {
		return procInfo{}, procfs.OutcomeDenied
	}
	ppid, err := h.PPID()
	if err != nil {
		return procInfo{}, procfs.Classify(err)
	}
	return procInfo{
		PID: pid, PPID: ppid, Starttime: h.Starttime(), ContainerID: m.containerID,
		CgroupPath: m.path, CgroupPathOK: true,
	}, procfs.OutcomeOK
}

// routeOfSeeds builds the table that tells an event's cgroup number to its
// container from one walk's directories, so that a session's first table and
// its first discovery read the hierarchy the same, bounded way.
func routeOfSeeds(root string, seeds []cgroupSeed, idOf func(path string) (string, bool)) cgroupRoute {
	rt := cgroupRoute{idOf: idOf, checkRoot: root}
	for _, seed := range seeds {
		rt.set(seed.ino, seed.path, seed.containerID)
	}
	return rt
}
