package sensor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/sensor/procfs"
)

const (
	kubeIDA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	kubeIDB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	kubePod1 = "11111111-1111-1111-1111-111111111111"
	kubePod2 = "22222222-2222-2222-2222-222222222222"
)

// kubeTree lays out directories the way a node's cgroup hierarchy has them,
// each with the member list given for it ("" for an empty list). A list
// given as "-" is left out, and one given as "dir" is a directory, which
// cannot be read as a list.
func kubeTree(t *testing.T, dirs map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, members := range dirs {
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		switch members {
		case "-":
		case "dir":
			if err := os.Mkdir(filepath.Join(dir, "cgroup.procs"), 0o755); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(members), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestHostIndexPlacesProcessesByTheMemberLists(t *testing.T) {
	scopeA := "kubepods/burstable/pod" + kubePod1 + "/" + kubeIDA
	scopeB := "kubepods/pod" + kubePod2 + "/" + kubeIDB
	root := kubeTree(t, map[string]string{
		"init.scope":                        "1\n",
		scopeA:                              "100\n101\n",
		scopeA + "/child":                   "102\n",
		scopeB:                              "200\n",
		"kubepods/burstable/pod" + kubePod1: "",
	})
	idx := buildHostIndex(root)
	if idx.truncated || idx.failed || idx.hidden {
		t.Fatalf("index flags: truncated=%v failed=%v hidden=%v", idx.truncated, idx.failed, idx.hidden)
	}
	want := map[int]hostMember{
		100: {kubeIDA, "/" + scopeA}, 101: {kubeIDA, "/" + scopeA}, 102: {kubeIDA, "/" + scopeA + "/child"},
		200: {kubeIDB, "/" + scopeB},
	}
	if len(idx.members) != len(want) {
		t.Fatalf("members = %v, want %v", idx.members, want)
	}
	for pid, m := range want {
		if idx.members[pid] != m {
			t.Errorf("member %d = %+v, want %+v", pid, idx.members[pid], m)
		}
	}
	if sc := idx.scopes[kubeIDA]; sc == nil || sc.podUID != kubePod1 || sc.path != "/"+scopeA || sc.unknown || sc.conflict {
		t.Errorf("scope A = %+v", sc)
	}
	if sc := idx.scopes[kubeIDB]; sc == nil || sc.podUID != kubePod2 {
		t.Errorf("scope B = %+v", sc)
	}
	// Every directory is a seed, with the container it lies in: the child
	// of a container's cgroup is the container's, a Pod's own directory and
	// a directory of the host are no container's.
	byPath := map[string]string{}
	for _, s := range idx.seeds {
		byPath[s.path] = s.containerID
		if s.ino == 0 {
			t.Errorf("seed %q has no number", s.path)
		}
	}
	for path, id := range map[string]string{
		"": "", "/init.scope": "", "/kubepods": "", "/kubepods/burstable/pod" + kubePod1: "",
		"/" + scopeA: kubeIDA, "/" + scopeA + "/child": kubeIDA, "/" + scopeB: kubeIDB,
	} {
		got, ok := byPath[path]
		if !ok || got != id {
			t.Errorf("seed %q = %q (found %v), want %q", path, got, ok, id)
		}
	}
}

func TestHostIndexDoesNotTakeALookAlikeBelowAContainerForAnother(t *testing.T) {
	scopeA := "kubepods/pod" + kubePod1 + "/" + kubeIDA
	inner := scopeA + "/kubepods/pod" + kubePod2 + "/" + kubeIDB
	root := kubeTree(t, map[string]string{scopeA: "100\n", inner: "101\n"})
	idx := buildHostIndex(root)
	if _, found := idx.scopes[kubeIDB]; found {
		t.Fatalf("a directory inside container A was taken for container B")
	}
	if m := idx.members[101]; m.containerID != kubeIDA {
		t.Fatalf("the process in the inner directory belongs to %q, want container A", m.containerID)
	}
}

func TestHostIndexMarksWhatItCannotList(t *testing.T) {
	scopeA := "kubepods/pod" + kubePod1 + "/" + kubeIDA
	scopeB := "kubepods/pod" + kubePod2 + "/" + kubeIDB
	root := kubeTree(t, map[string]string{
		scopeA:              "100\n",
		scopeA + "/threads": "dir", // a list that cannot be read
		scopeA + "/gone":    "-",   // a list that is not there: a cgroup being removed
		scopeB:              "200\nnot-a-number\n",
	})
	idx := buildHostIndex(root)
	if !idx.scopes[kubeIDA].unknown {
		t.Errorf("container A has a list that cannot be read and is not marked")
	}
	if !idx.scopes[kubeIDB].unknown {
		t.Errorf("container B has a list with a line that is no process and is not marked")
	}
	if idx.members[100].containerID != kubeIDA || idx.members[200].containerID != kubeIDB {
		t.Errorf("members = %v", idx.members)
	}
}

func TestHostIndexLeavesOutAProcessTwoContainersHold(t *testing.T) {
	scopeA := "kubepods/pod" + kubePod1 + "/" + kubeIDA
	scopeB := "kubepods/pod" + kubePod2 + "/" + kubeIDB
	root := kubeTree(t, map[string]string{scopeA: "100\n300\n", scopeB: "200\n300\n", scopeB + "/c": "300\n201\n", scopeB + "/d": "201\n"})
	idx := buildHostIndex(root)
	if _, found := idx.members[300]; found || !idx.moved[300] {
		t.Fatalf("a process two containers hold is placed: members=%v moved=%v", idx.members, idx.moved)
	}
	// Neither container knows all its processes this pass.
	if !idx.scopes[kubeIDA].unknown || !idx.scopes[kubeIDB].unknown {
		t.Fatalf("the containers a process moved between are not marked: %+v %+v", idx.scopes[kubeIDA], idx.scopes[kubeIDB])
	}
	// A process in two cgroups of one container is that container's.
	if m := idx.members[201]; m.containerID != kubeIDB {
		t.Fatalf("a process that moved inside one container is not placed in it: %+v", m)
	}
	if len(idx.members) != 3 {
		t.Fatalf("members = %v", idx.members)
	}
}

func TestHostIndexStopsAtItsBounds(t *testing.T) {
	scopeA := "kubepods/pod" + kubePod1 + "/" + kubeIDA
	dirs := map[string]string{scopeA: "100\n"}
	// More directories under one parent than one read takes: all of them
	// are still seen.
	for i := 0; i < hostIndexReadBatch+50; i++ {
		dirs[fmt.Sprintf("%s/c%04d", scopeA, i)] = ""
	}
	root := kubeTree(t, dirs)
	idx := buildHostIndex(root)
	if idx.truncated || idx.failed {
		t.Fatalf("a hierarchy within the bounds: truncated=%v failed=%v", idx.truncated, idx.failed)
	}
	if want := hostIndexReadBatch + 50 + 4; len(idx.seeds) != want {
		t.Fatalf("%d directories seen, want %d", len(idx.seeds), want)
	}
}

func TestHostIndexSeesTheSameContainerTwice(t *testing.T) {
	root := kubeTree(t, map[string]string{
		"kubepods/pod" + kubePod1 + "/" + kubeIDA:           "100\n",
		"kubepods/burstable/pod" + kubePod2 + "/" + kubeIDA: "200\n",
	})
	idx := buildHostIndex(root)
	if sc := idx.scopes[kubeIDA]; sc == nil || !sc.conflict {
		t.Fatalf("one container ID at two places is not marked: %+v", sc)
	}
}

func TestHostIndexNoticesProcessesItCannotName(t *testing.T) {
	root := kubeTree(t, map[string]string{"kubepods/pod" + kubePod1 + "/" + kubeIDA: "0\n0\n100\n"})
	idx := buildHostIndex(root)
	if !idx.hidden {
		t.Fatalf("a list that holds processes of another PID namespace is not noticed")
	}
	if _, err := locateSelf(root, idx, kubePod1); err == nil || !strings.Contains(err.Error(), "hostPID") {
		t.Fatalf("locateSelf = %v, want an error that names hostPID", err)
	}
}

func TestLocateSelf(t *testing.T) {
	me := os.Getpid()
	scopeA := "kubepods/besteffort/pod" + kubePod1 + "/" + kubeIDA
	root := kubeTree(t, map[string]string{scopeA: fmt.Sprintf("%d\n", me), "kubepods/pod" + kubePod2 + "/" + kubeIDB: "200\n"})
	self, err := locateSelf(root, buildHostIndex(root), kubePod1)
	if err != nil {
		t.Fatal(err)
	}
	ino, _ := statDirInode(filepath.Join(root, scopeA))
	if self.containerID != kubeIDA || self.path != "/"+scopeA || self.cgroupID != ino {
		t.Fatalf("self = %+v, want container A at /%s with number %d", self, scopeA, ino)
	}
	if err := confirmSelf(root, self); err != nil {
		t.Fatalf("confirmSelf right after locateSelf: %v", err)
	}

	// Found in a container of another Pod than the Sensor was told is its own.
	if _, err := locateSelf(root, buildHostIndex(root), kubePod2); err == nil {
		t.Fatalf("a process found in another Pod's container was located")
	}

	outside := kubeTree(t, map[string]string{"system.slice/x.service": fmt.Sprintf("%d\n", me), "kubepods/pod" + kubePod2 + "/" + kubeIDB: "200\n"})
	if _, err := locateSelf(outside, buildHostIndex(outside), kubePod1); err == nil {
		t.Fatalf("a process in no container's cgroup was located")
	}

	// The process is no longer in the list, or the directory is another one.
	if err := os.WriteFile(filepath.Join(root, scopeA, "cgroup.procs"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := confirmSelf(root, self); err == nil {
		t.Fatalf("confirmSelf passed for a process that left its cgroup")
	}
	os.WriteFile(filepath.Join(root, scopeA, "cgroup.procs"), []byte(fmt.Sprintf("%d\n", me)), 0o644)
	moved := self
	moved.cgroupID++
	if err := confirmSelf(root, moved); err == nil {
		t.Fatalf("confirmSelf passed for a cgroup with another number")
	}
}

func kubeIDOf(path string) (string, bool) {
	_, id, _, ok := procfs.KubernetesScope(path)
	return id, ok
}

// The kernel names a new cgroup by its path from the root of the whole
// hierarchy. Where that path starts for this node is found out from the
// first cgroup that is found, by its number, at an end of its path.
func TestMkdirPathsAreReadOnceTheirStartIsKnown(t *testing.T) {
	scopeA := "/kubepods/pod" + kubePod1 + "/" + kubeIDA
	const prefix = "/docker/" + kubeIDB
	for _, nested := range []bool{false, true} {
		root := kubeTree(t, map[string]string{strings.TrimPrefix(scopeA, "/"): "100\n", "other": ""})
		rt := routeOfSeeds(root, buildHostIndex(root).seeds, kubeIDOf)
		report := func(rel string) string {
			if nested {
				return prefix + rel
			}
			return rel
		}
		mk := func(rel string) uint64 {
			t.Helper()
			if err := os.Mkdir(filepath.Join(root, rel), 0o755); err != nil {
				t.Fatal(err)
			}
			ino, err := statDirInode(filepath.Join(root, rel))
			if err != nil {
				t.Fatal(err)
			}
			return ino
		}

		// Before any cgroup was found at its path, one that is already gone
		// stays unclassified, whatever its path looks like.
		if id, known := rt.applyCgroupMkdir(424242, report(scopeA+"/gone")); known {
			t.Fatalf("nested=%v: a cgroup that is not there was classified as %q before the start of paths was known", nested, id)
		}
		// A new cgroup inside the container is found at an end of its path.
		child := mk(scopeA + "/child")
		if id, known := rt.applyCgroupMkdir(child, report(scopeA+"/child")); !known || id != kubeIDA {
			t.Fatalf("nested=%v: a new cgroup of the container: %q %v", nested, id, known)
		}
		if !rt.prefixKnown || (nested && rt.prefix != prefix) || (!nested && rt.prefix != "") {
			t.Fatalf("nested=%v: prefix %q known=%v", nested, rt.prefix, rt.prefixKnown)
		}
		// From now on a path is read as it is: a cgroup that is gone again
		// is still the container's, one of the host's is no container's, and
		// one of another hierarchy is none of this node's.
		if id, known := rt.applyCgroupMkdir(777, report(scopeA+"/gone")); !known || id != kubeIDA {
			t.Fatalf("nested=%v: a short-lived cgroup of the container: %q %v", nested, id, known)
		}
		if id, known := rt.applyCgroupMkdir(778, report("/other/x")); !known || id != "" {
			t.Fatalf("nested=%v: a cgroup of the host: %q %v", nested, id, known)
		}
		if nested {
			if id, known := rt.applyCgroupMkdir(779, "/docker/"+kubeIDA+scopeA+"/x"); !known || id != "" {
				t.Fatalf("a cgroup of another node: %q %v", id, known)
			}
			if id, known := rt.applyCgroupMkdir(780, prefix+"x"+scopeA); !known || id != "" {
				t.Fatalf("a cgroup whose path only starts like this node's: %q %v", id, known)
			}
			if _, isContainer := rt.lookup(779); !isContainer {
				t.Fatalf("a cgroup of another node is not recorded")
			}
		}
		// The root's own entry is still there after foreign cgroups were
		// recorded.
		if id, known := rt.ancestorLookup(""); !known || id != "" {
			t.Fatalf("nested=%v: the root lost its entry", nested)
		}
	}
}

// A path that exists but is another cgroup's reveals nothing.
func TestMkdirPathOfAnotherCgroupRevealsNothing(t *testing.T) {
	scopeA := "/kubepods/pod" + kubePod1 + "/" + kubeIDA
	root := kubeTree(t, map[string]string{strings.TrimPrefix(scopeA, "/"): "100\n", "other": ""})
	rt := routeOfSeeds(root, buildHostIndex(root).seeds, kubeIDOf)
	if id, known := rt.applyCgroupMkdir(424242, "/other"); known || rt.prefixKnown {
		t.Fatalf("classified as %q, prefix known %v", id, rt.prefixKnown)
	}
	// Without the check the path alone decides, as on a Docker host.
	plain, _, _ := scanCgroupTreeOf(root, kubeIDOf, false)
	if id, known := plain.applyCgroupMkdir(424242, "/other/x"); !known || id != "" {
		t.Fatalf("unchecked: %q %v", id, known)
	}
}
