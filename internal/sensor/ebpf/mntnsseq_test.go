package ebpf

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestMountNamespaceSeqTellsSuccessiveNamespacesApart runs a command in a
// mount namespace of its own, lets that namespace go, and runs another in a
// second one: the two exec events must carry two different sequence numbers,
// and neither may be zero, whatever inode numbers the two namespaces were
// given (the kernel hands the lowest free one to each new namespace, so the
// second often gets the first's — which is logged, not required). This is
// what the Sensor's path table relies on to keep what one container recorded
// apart from the container started in its place.
//
// Each run executes its own copy of /bin/true: both run in this test's
// cgroup, so a second exec of one file from a namespace with the first's
// inode number would be held back as already reported (kl_dedup_usage).
//
// It needs the privilege to load BPF programs, like every other test here
// that loads them, and the privilege to create a mount namespace.
func TestMountNamespaceSeqTellsSuccessiveNamespacesApart(t *testing.T) {
	h, err := Load(1, 0)
	if err != nil {
		skipIfUnprivileged(t, err)
		t.Fatalf("Load: %v", err)
	}
	defer h.Close()

	events := make(chan Event, 256)
	errs := make(chan error, 1)
	go func() {
		for {
			ev, err := h.Read()
			if err != nil {
				errs <- err
				return
			}
			events <- ev
		}
	}()

	dir := t.TempDir()
	runInOwnMountNamespace := func(name string) Event {
		t.Helper()
		target := filepath.Join(dir, name)
		copyExecutableForTest(t, "/bin/true", target)
		var st unix.Stat_t
		if err := unix.Stat(target, &st); err != nil {
			t.Fatalf("stat %s: %v", target, err)
		}

		cmd := exec.Command(target)
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
		if err := cmd.Run(); err != nil {
			skipIfUnprivileged(t, err)
			t.Fatalf("run %s in a new mount namespace: %v", target, err)
		}
		ev, ok := waitForExecSuccess(t, events, errs, st.Ino, 5*time.Second)
		if !ok {
			t.Fatalf("timed out waiting for the exec event of %s", target)
		}
		return ev
	}

	first := runInOwnMountNamespace("first")
	second := runInOwnMountNamespace("second")

	if first.MountNamespaceSeq == 0 || second.MountNamespaceSeq == 0 {
		t.Fatalf("MountNamespaceSeq = %d and %d, want both nonzero: the running kernel's mount namespace number was not found",
			first.MountNamespaceSeq, second.MountNamespaceSeq)
	}
	if first.MountNamespaceSeq == second.MountNamespaceSeq {
		t.Errorf("both namespaces carry MountNamespaceSeq %d, want two different numbers", first.MountNamespaceSeq)
	}
	if first.MountNamespaceKey() != first.MountNamespaceSeq {
		t.Errorf("MountNamespaceKey() = %d, want the sequence number %d", first.MountNamespaceKey(), first.MountNamespaceSeq)
	}
	t.Logf("inode numbers %d and %d (same: %v), sequence numbers %d and %d",
		first.MountNamespaceID, second.MountNamespaceID, first.MountNamespaceID == second.MountNamespaceID,
		first.MountNamespaceSeq, second.MountNamespaceSeq)
}

// copyExecutableForTest copies src to dst and makes the copy executable.
func copyExecutableForTest(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatalf("copy %s to %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

// TestFileOpenFromTheNextNamespaceIsNotHeldBack reads one file from a mount
// namespace of its own, lets that namespace go, and reads the same file from
// a second one. The second namespace usually gets the inode number of the
// first, and its root is the same, so every part of the path key but the
// namespace is equal: the second open must be sent all the same, not held
// back as one the first namespace already reported. When the two namespaces
// did not share the inode number, the open is sent under any key and the
// test shows nothing, so it is skipped.
//
// It needs the privilege to load BPF programs, like every other test here
// that loads them, and the privilege to create a mount namespace.
func TestFileOpenFromTheNextNamespaceIsNotHeldBack(t *testing.T) {
	h, err := Load(1, 0)
	if err != nil {
		skipIfUnprivileged(t, err)
		t.Fatalf("Load: %v", err)
	}
	defer h.Close()

	events := make(chan Event, 256)
	errs := make(chan error, 1)
	go func() {
		for {
			ev, err := h.Read()
			if err != nil {
				errs <- err
				return
			}
			events <- ev
		}
	}()

	// The test's own namespace opens the file too (to write it); only the
	// opens of the two namespaces made below count.
	var own unix.Stat_t
	if err := unix.Stat("/proc/self/ns/mnt", &own); err != nil {
		t.Fatalf("stat the test's own mount namespace: %v", err)
	}
	target := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(target, []byte("data\n"), 0o644); err != nil {
		t.Fatalf("write %s: %v", target, err)
	}
	var st unix.Stat_t
	if err := unix.Stat(target, &st); err != nil {
		t.Fatalf("stat %s: %v", target, err)
	}
	// The device as the kernel numbers it. On an overlay filesystem one
	// open is reported twice, for the overlay's file and for the file under
	// it, with one inode number and two devices: stat names the first.
	dev := uint64(unix.Major(st.Dev))<<20 | uint64(unix.Minor(st.Dev))

	readInOwnMountNamespace := func(which string) Event {
		t.Helper()
		cmd := exec.Command("/bin/cat", target)
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
		if err := cmd.Run(); err != nil {
			skipIfUnprivileged(t, err)
			t.Fatalf("read %s in a new mount namespace: %v", target, err)
		}
		timeout := time.After(5 * time.Second)
		for {
			select {
			case ev := <-events:
				if ev.Kind == EventFileOpen && ev.Dev == dev && ev.Ino == st.Ino && ev.MountNamespaceID != own.Ino {
					return ev
				}
			case err := <-errs:
				t.Fatalf("Read: %v", err)
			case <-timeout:
				t.Fatalf("no open of %s arrived from the %s mount namespace", target, which)
			}
		}
	}

	first := readInOwnMountNamespace("first")
	second := readInOwnMountNamespace("second")

	sameNumbers := first.MountNamespaceID == second.MountNamespaceID &&
		first.RootDev == second.RootDev && first.RootIno == second.RootIno
	t.Logf("inode numbers %d and %d, same inode number and root: %v, sequence numbers %d and %d",
		first.MountNamespaceID, second.MountNamespaceID, sameNumbers,
		first.MountNamespaceSeq, second.MountNamespaceSeq)
	if !sameNumbers {
		t.Skipf("the second namespace did not get the inode number and root of the first: its open is sent under any key")
	}
	if first.MountNamespaceSeq == 0 || second.MountNamespaceSeq == 0 || first.MountNamespaceSeq == second.MountNamespaceSeq {
		t.Errorf("sequence numbers %d and %d, want two different nonzero numbers", first.MountNamespaceSeq, second.MountNamespaceSeq)
	}
}
