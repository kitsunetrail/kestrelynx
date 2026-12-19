package sandbox

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestParserFilter_LetsTheRuntimeStartThreads runs a helper that applies the
// parser's restrictions and then makes the Go runtime start more threads
// than existed before the filter. Before thread creation was allowed, the
// runtime crashed here in rt_sigprocmask. Every thread, new ones included,
// must still be denied a file open with EPERM, the parser filter's answer.
func TestParserFilter_LetsTheRuntimeStartThreads(t *testing.T) {
	stdout, lines, code := reexecSelfWithSocket(t, "parser-new-threads")
	if code != 0 {
		t.Fatalf("helper exited %d, stdout:\n%s\nsocket lines: %v", code, stdout, lines)
	}
	var before, distinct, opens int
	for _, l := range lines {
		if strings.HasPrefix(l, "threads_before=") {
			if _, err := fmt.Sscanf(l, "threads_before=%d distinct_tids=%d", &before, &distinct); err != nil {
				t.Fatalf("parse %q: %v", l, err)
			}
			continue
		}
		if strings.HasPrefix(l, "openat_on_thread_") {
			opens++
			if !strings.HasSuffix(l, "=EPERM") {
				t.Errorf("%s, want EPERM from the parser filter", l)
			}
		}
	}
	if before == 0 {
		t.Fatalf("no threads_before line in socket lines: %v", lines)
	}
	if want := before + 2; distinct != want || opens != want {
		t.Errorf("distinct_tids=%d openat results=%d, want %d each (threads_before=%d)", distinct, opens, want, before)
	}
}

// TestParserFilter_CloneOnlyWithGoThreadFlags evaluates the assembled filter
// against syscall inputs and checks that clone is allowed only with the
// exact flags the Go runtime uses for a thread, and that clone3 and the
// other thread-start calls get the decision this filter intends.
func TestParserFilter_CloneOnlyWithGoThreadFlags(t *testing.T) {
	const pid = 4242
	prog, err := ParserFilter(pid)
	if err != nil {
		t.Fatal(err)
	}
	// The values the Go runtime passes on each architecture, written out
	// here rather than taken from goThreadCloneFlags, so a wrong constant
	// fails this test.
	threadFlags := map[string]uint32{"amd64": 0xd0f00, "arm64": 0x50f00}[runtime.GOARCH]
	if threadFlags != goThreadCloneFlags {
		t.Fatalf("goThreadCloneFlags = %#x, want %#x on %s", goThreadCloneFlags, threadFlags, runtime.GOARCH)
	}
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
	cases := []struct {
		name string
		nr   uintptr
		arg0 uint64
		want uint32
	}{
		{"the runtime's thread flags", unix.SYS_CLONE, uint64(goThreadCloneFlags), allow},
		{"high bits set", unix.SYS_CLONE, uint64(goThreadCloneFlags) | 1<<32, deny},
		{"without CLONE_THREAD", unix.SYS_CLONE, uint64(goThreadCloneFlags &^ unix.CLONE_THREAD), deny},
		{"with an extra flag", unix.SYS_CLONE, uint64(goThreadCloneFlags | unix.CLONE_NEWNS), deny},
		{"with an exit signal", unix.SYS_CLONE, uint64(goThreadCloneFlags | uint32(unix.SIGCHLD)), deny},
		{"a fork", unix.SYS_CLONE, uint64(unix.SIGCHLD), deny},
		{"clone3", unix.SYS_CLONE3, 0, deny},
		{"gettid", unix.SYS_GETTID, 0, allow},
		{"sigaltstack", unix.SYS_SIGALTSTACK, 0, allow},
		{"rt_sigprocmask", unix.SYS_RT_SIGPROCMASK, 0, allow},
		{"rt_sigaction", unix.SYS_RT_SIGACTION, 0, deny},
		{"openat", unix.SYS_OPENAT, 0, deny},
		{"tgkill to itself", unix.SYS_TGKILL, pid, allow},
		{"tgkill to another process", unix.SYS_TGKILL, pid + 1, deny},
	}
	for _, c := range cases {
		got, err := runFilter(prog, currentAuditArch, uint32(c.nr), c.arg0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if got, err := runFilter(prog, currentAuditArch^1, uint32(unix.SYS_CLONE), uint64(goThreadCloneFlags)); err != nil || got != deny {
		t.Errorf("clone under another audit arch: got %#x (err %v), want %#x", got, err, deny)
	}
}

// runFilter evaluates a classic-BPF seccomp program against one
// seccomp_data (nr, arch, args[0]; the other fields zero). It supports the
// instructions this package's assembler emits and fails on any other.
func runFilter(prog []unix.SockFilter, arch, nr uint32, arg0 uint64) (uint32, error) {
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[seccompDataOffNr:], nr)
	binary.LittleEndian.PutUint32(data[seccompDataOffArch:], arch)
	binary.LittleEndian.PutUint64(data[seccompDataOffArgBase:], arg0)
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			if int(in.K)+4 > len(data) {
				return 0, fmt.Errorf("load out of range at %d", pc)
			}
			a = binary.LittleEndian.Uint32(data[in.K:])
		case unix.BPF_ALU | unix.BPF_AND | unix.BPF_K:
			a &= in.K
		case unix.BPF_JMP | unix.BPF_JA:
			pc += int(in.K)
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			pc += branch(a == in.K, in)
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			pc += branch(a >= in.K, in)
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			pc += branch(a&in.K != 0, in)
		case unix.BPF_RET | unix.BPF_K:
			return in.K, nil
		default:
			return 0, fmt.Errorf("unsupported instruction %#x at %d", in.Code, pc)
		}
	}
	return 0, fmt.Errorf("program ran off its end")
}

func branch(cond bool, in unix.SockFilter) int {
	if cond {
		return int(in.Jt)
	}
	return int(in.Jf)
}
