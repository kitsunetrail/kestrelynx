package sandbox

import (
	"os"
	"regexp"
	"runtime"
	"sort"
	"testing"
)

// TestBaseFilter_AssemblesOnThisHostsArchitecture checks that the program
// builds at all: every label resolves and no jump is longer than a
// classic-BPF conditional jump can express, which a list this long is the
// first filter of this package to come near.
func TestBaseFilter_AssemblesOnThisHostsArchitecture(t *testing.T) {
	filter, err := BaseFilter()
	if err != nil {
		t.Fatalf("BaseFilter: %v", err)
	}
	if len(filter) < len(BaseDenied()) {
		t.Fatalf("BaseFilter has %d instructions for %d denied calls", len(filter), len(BaseDenied()))
	}
}

// TestBaseDenied_NoDuplicateNumbers guards the list itself: a number listed
// twice is a name that was mistyped for another.
func TestBaseDenied_NoDuplicateNumbers(t *testing.T) {
	seen := map[uint32]string{}
	for _, d := range BaseDenied() {
		if prev, dup := seen[d.Nr]; dup {
			t.Errorf("%s and %s share the number %d", prev, d.Name, d.Nr)
		}
		seen[d.Nr] = d.Name
	}
}

// namesWithoutNumber are the names of the container profile's exclusion
// list that have no number on amd64 or arm64: the multiplexed calls and the
// 32-bit variants of 32-bit tables. A call made through such a table is
// refused by BaseFilter's architecture check.
var namesWithoutNumber = map[string]bool{
	"socketcall": true, "ipc": true,
	"chown32": true, "fchown32": true, "lchown32": true,
	"truncate64": true, "utimensat_time64": true,
}

// namesOfAMD64Only are the names of that list which have a number on amd64
// and none on arm64.
var namesOfAMD64Only = map[string]bool{
	"rename": true, "link": true, "symlink": true, "unlink": true,
	"mkdir": true, "rmdir": true, "mknod": true, "chmod": true,
	"chown": true, "lchown": true, "utime": true, "utimes": true,
	"futimesat": true,
}

// namesBeyondTheProfile are what BaseFilter refuses and the profile's
// exclusion list does not name. The default profile the list is taken from
// never allowed io_uring, so the generator only checks that it stays absent;
// a container runtime's own default may allow it. The message queues,
// semaphores and shared memory segments, and the calls that set another
// process's scheduling or priority, are allowed by the profile and refused
// here alone.
var namesBeyondTheProfile = map[string]bool{
	"io_uring_setup": true, "io_uring_enter": true, "io_uring_register": true,
	"mq_open": true, "mq_unlink": true, "mq_timedsend": true, "mq_timedreceive": true,
	"mq_notify": true, "mq_getsetattr": true,
	"msgget": true, "msgsnd": true, "msgrcv": true, "msgctl": true,
	"semget": true, "semop": true, "semtimedop": true, "semctl": true,
	"shmget": true, "shmat": true, "shmdt": true, "shmctl": true,
	"sched_setaffinity": true, "sched_setscheduler": true, "sched_setparam": true,
	"sched_setattr": true, "setpriority": true, "ioprio_set": true,
}

// TestBaseDenied_MatchesTheContainerProfile holds BaseFilter's list and the
// exclusion list of scripts/gen_sensor_seccomp_profile.py together: the two
// refuse the same calls, one from inside the process and one through the
// container runtime, and a name added to one has to reach the other.
func TestBaseDenied_MatchesTheContainerProfile(t *testing.T) {
	src, err := os.ReadFile("../../../scripts/gen_sensor_seccomp_profile.py")
	if err != nil {
		t.Fatalf("read the profile generator: %v", err)
	}
	block := regexp.MustCompile(`(?s)EXCLUDE_NAMES = frozenset\(\s*\[(.*?)\n    \]\s*\)`).FindSubmatch(src)
	if block == nil {
		t.Fatal("EXCLUDE_NAMES not found in the profile generator")
	}
	want := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*"([a-z0-9_]+)",`).FindAllSubmatch(block[1], -1) {
		name := string(m[1])
		if namesWithoutNumber[name] {
			continue
		}
		if namesOfAMD64Only[name] && runtime.GOARCH != "amd64" {
			continue
		}
		want[name] = true
	}
	if len(want) < 40 {
		t.Fatalf("only %d names read from the profile generator; the list was not parsed", len(want))
	}

	got := map[string]bool{}
	for _, d := range BaseDenied() {
		if !namesBeyondTheProfile[d.Name] {
			got[d.Name] = true
		}
	}
	for _, name := range sortedKeys(want) {
		if !got[name] {
			t.Errorf("%s is excluded from the container profile and not denied by BaseFilter", name)
		}
	}
	for _, name := range sortedKeys(got) {
		if !want[name] {
			t.Errorf("%s is denied by BaseFilter and not excluded from the container profile", name)
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestBaseFilter_DeniesWhatTheSensorNeverCalls runs a process under
// BaseFilter alone, the state the observer is in between the start of a
// session and its own filter: every kind of call on the list is refused,
// and what the observer still has to do in that state works.
func TestBaseFilter_DeniesWhatTheSensorNeverCalls(t *testing.T) {
	out, code := reexecSelf(t, "base-filter", "KL_SANDBOX_DIR="+t.TempDir())
	if code != 0 {
		t.Fatalf("helper exited %d, output:\n%s", code, out)
	}
	r := parseResultLines(t, out)

	if got := r["filter_active_after"]; got != "true" {
		t.Errorf("filter_active_after = %q, want true", got)
	}
	for _, name := range []string{
		"socket_unix", "socket_inet",
		"socketpair_dgram", "socketpair_stream", "sendto_on_pair",
		"open_by_handle_at",
		"unlinkat", "mkdirat", "renameat2", "fchmodat", "fchownat", "truncate", "setxattr",
		"ioctl", "io_uring_setup", "perf_event_open", "process_vm_readv",
		"socketpair_seqpacket_protocol", "msgget", "semget", "shmget", "mq_unlink",
		"fcntl_setown", "fcntl_setown_ex", "fcntl_setsig",
		"prlimit_other", "setpriority", "sched_setaffinity",
	} {
		wantDenied(t, r, name)
	}
	for _, name := range []string{
		"socketpair_seqpacket", "sendmsg_on_pair", "recvmsg_on_pair",
		"openat_rdwr_creat", "pwrite", "ftruncate", "fsync", "flock",
		"openat_rdonly", "exec_child",
		"fcntl_getfl", "prlimit_self",
	} {
		wantAllowed(t, r, name)
	}
	if runtime.GOARCH == "amd64" {
		for _, name := range []string{"raw_unlink", "raw_mkdir", "raw_rename", "raw_chmod", "x32_getpid", "x32_only_number_first", "x32_only_number_last"} {
			wantDenied(t, r, name)
		}
	}
}

// TestSelfCheckProbes_UnderBaseAndObserverFilters is the counterpart of
// TestSelfCheckProbes_WithoutContainerProfile_ReportsPossibleGaps: with
// BaseFilter installed first, the three probes ObserverFilter leaves open
// (open_by_handle_at, socket, ptrace) are refused as well, in the observer
// and in the child that runs the two unsafe probes, with no profile handed
// to a container runtime.
func TestSelfCheckProbes_UnderBaseAndObserverFilters(t *testing.T) {
	out, code := reexecSelf(t, "base-filter", "KL_SANDBOX_SELF_CHECK=1")
	if code != 0 {
		t.Fatalf("helper exited %d, output:\n%s", code, out)
	}
	r := parseResultLines(t, out)
	for _, name := range []string{
		"open_by_handle_at", "socket(AF_UNIX)", "socketpair(AF_UNIX, SOCK_DGRAM)",
		"openat(O_WRONLY)", "bpf(BPF_PROG_LOAD)", "execve", "ptrace(PTRACE_TRACEME)",
	} {
		wantDenied(t, r, name)
	}
}
