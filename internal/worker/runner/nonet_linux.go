//go:build linux

package runner

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// The pieces of a seccomp filter this file needs: where the fields of the
// data a filter is given lie, what a filter returns, and how one is installed.
const (
	seccompDataNr     = 0
	seccompDataArch   = 4
	seccompDataArg0Lo = 16
	seccompDataArg0Hi = 20

	seccompRetAllow       = 0x7fff0000
	seccompRetErrno       = 0x00050000
	seccompRetKillProcess = 0x80000000

	seccompSetModeFilter  = 1
	seccompFilterFlagSync = 1
	prSetNoNewPrivs       = 38

	// x32Bit marks a system call number of the x32 ABI, which shares the
	// architecture value of amd64 and has numbers of its own.
	x32Bit = 0x40000000
)

func bpfStmt(code uint16, k uint32) syscall.SockFilter { return syscall.SockFilter{Code: code, K: k} }
func bpfJump(code uint16, k uint32, jt, jf uint8) syscall.SockFilter {
	return syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// noNetworkFilter is a filter under which no socket other than a local one
// can be made, by the system call for it or through io_uring. A process
// under it, and every process it starts, cannot open a connection to
// anything on a network, whatever the network would let through. A call made
// through another architecture's table ends the process: its numbers are not
// the ones the filter compares.
func noNetworkFilter() []syscall.SockFilter {
	const (
		ld  = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
		jeq = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
		jge = syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K
		ret = syscall.BPF_RET | syscall.BPF_K
	)
	deny := bpfStmt(ret, seccompRetErrno|uint32(syscall.EPERM))
	return []syscall.SockFilter{
		bpfStmt(ld, seccompDataArch),
		bpfJump(jeq, nativeAuditArch, 1, 0),
		bpfStmt(ret, seccompRetKillProcess),
		bpfStmt(ld, seccompDataNr),
		bpfJump(jge, x32Bit, 0, 1),
		deny,
		bpfJump(jeq, sysIOUringSetup, 2, 0),
		bpfJump(jeq, sysIOUringEnter, 1, 0),
		bpfJump(jeq, sysIOUringRegister, 0, 1),
		deny,
		bpfJump(jeq, sysSocket, 1, 0),
		bpfStmt(ret, seccompRetAllow),
		// socket(domain, ...): only the local domain is let through.
		bpfStmt(ld, seccompDataArg0Hi),
		bpfJump(jeq, 0, 0, 2),
		bpfStmt(ld, seccompDataArg0Lo),
		bpfJump(jeq, syscall.AF_UNIX, 1, 0),
		deny,
		bpfStmt(ret, seccompRetAllow),
	}
}

// denyNetwork puts noNetworkFilter on every thread of this process, and so
// on everything the process starts from then on, and checks that it holds: a
// socket of the internet domain must be refused. It cannot be undone. An
// error means the process may still reach a network.
func denyNetwork() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); errno != 0 {
		return fmt.Errorf("set no_new_privs: %w", errno)
	}
	filter := noNetworkFilter()
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	r, _, errno := syscall.Syscall(sysSeccomp, seccompSetModeFilter, seccompFilterFlagSync, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("install the filter: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("the filter did not reach thread %d", r)
	}
	for _, domain := range []int{syscall.AF_INET, syscall.AF_INET6} {
		fd, err := syscall.Socket(domain, syscall.SOCK_STREAM, 0)
		if err == nil {
			syscall.Close(fd)
			return errors.New("a socket could still be made after the filter was installed")
		}
		if !errors.Is(err, syscall.EPERM) {
			return fmt.Errorf("making a socket failed with %v, not with the filter's refusal", err)
		}
	}
	return nil
}
