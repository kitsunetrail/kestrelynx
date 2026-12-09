package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// kernelSigevent is struct sigevent as timer_create(2) reads it on the 64-bit
// architectures this code is built for: the value, the signal, the way of
// notifying, and padding up to the 64 bytes the kernel copies.
type kernelSigevent struct {
	value  uint64
	signo  int32
	notify int32
	_      [48]byte
}

// kernelItimerspec is struct itimerspec as timer_settime(2) reads it.
type kernelItimerspec struct {
	interval unix.Timespec
	value    unix.Timespec
}

// ArmStartLimit has the kernel end this process with SIGKILL after d, unless
// the returned function is called first. It guards the steps of a start that
// reach every thread of the process (setting capabilities, no_new_privs):
// those wait for every thread to answer a signal, and where a security
// module refuses that signal they wait for ever with the Go runtime stopped,
// so that no timer of the program fires and no signal sent to it is acted
// on. A timer of the kernel is not part of the program and its SIGKILL is
// neither refused nor handled.
func ArmStartLimit(d time.Duration) (disarm func(), err error) {
	ev := kernelSigevent{signo: int32(unix.SIGKILL)} // notify 0 is SIGEV_SIGNAL
	var id int32
	if _, _, errno := unix.RawSyscall(unix.SYS_TIMER_CREATE, unix.CLOCK_MONOTONIC, uintptr(unsafe.Pointer(&ev)), uintptr(unsafe.Pointer(&id))); errno != 0 {
		return func() {}, fmt.Errorf("sandbox: create the start limit timer: %w", errno)
	}
	its := kernelItimerspec{value: unix.NsecToTimespec(d.Nanoseconds())}
	if _, _, errno := unix.RawSyscall6(unix.SYS_TIMER_SETTIME, uintptr(id), 0, uintptr(unsafe.Pointer(&its)), 0, 0, 0); errno != 0 {
		unix.RawSyscall(unix.SYS_TIMER_DELETE, uintptr(id), 0, 0)
		return func() {}, fmt.Errorf("sandbox: set the start limit timer: %w", errno)
	}
	return func() { unix.RawSyscall(unix.SYS_TIMER_DELETE, uintptr(id), 0, 0) }, nil
}

// ErrThreadSignalsRefused is CheckThreadSignals' error for a process whose
// threads may not signal each other.
var ErrThreadSignalsRefused = errors.New("sandbox: a thread of this process may not signal another")

// CheckThreadSignals asks, for every other thread of this process, whether
// the calling thread may send it a signal, without sending one. A step that
// reaches every thread depends on exactly that. A refusal names the security
// label the process runs under, which is what decides it: under AppArmor a
// profile allows signals between peers of the same label, and a container
// runtime that stacks a second label on the profile makes the threads of one
// process no longer peers of each other.
func CheckThreadSignals() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, self := unix.Getpid(), unix.Gettid()
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return fmt.Errorf("sandbox: list the threads of this process: %w", err)
	}
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil || tid == self {
			continue
		}
		switch err := unix.Tgkill(pid, tid, 0); {
		case err == nil, errors.Is(err, unix.ESRCH):
		case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
			return fmt.Errorf("%w (%v; security label %q)", ErrThreadSignalsRefused, err, securityLabel())
		default:
			return fmt.Errorf("sandbox: ask whether thread %d can be signalled: %w", tid, err)
		}
	}
	return nil
}

// securityLabel is the label the kernel's security module gives this process
// ("unconfined", "docker-default (enforce)", ...), "" when none is readable.
func securityLabel() string {
	b, err := os.ReadFile("/proc/self/attr/current")
	if err != nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(string(b)), "\x00")
}
