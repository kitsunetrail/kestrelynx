//go:build amd64

package main

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// probeLegacyOpenCreat exercises the raw open(2)/creat(2) syscalls
// directly — via unix.Syscall with the numeric SYS_OPEN/SYS_CREAT
// constants, not unix.Open/unix.Creat, both of which are implemented on
// top of openat(2) on every architecture (golang.org/x/sys/unix,
// syscall_linux.go) and so would never actually exercise these two
// syscall numbers even on amd64. Without this, ObserverFilter's
// unconditional deny of SYS_OPEN/SYS_CREAT had no test ever actually
// issuing either syscall by number.
func probeLegacyOpenCreat() {
	devNull, err := unix.BytePtrFromString("/dev/null")
	if err != nil {
		die("BytePtrFromString(/dev/null)", err)
	}
	_, _, errno := unix.Syscall(unix.SYS_OPEN, uintptr(unsafe.Pointer(devNull)), uintptr(unix.O_RDONLY), 0)
	result("raw_open_syscall", errnoAsError(errno))

	target, err := unix.BytePtrFromString("/tmp/kl-sandbox-test-should-not-be-created-by-creat")
	if err != nil {
		die("BytePtrFromString(creat target)", err)
	}
	_, _, errno = unix.Syscall(unix.SYS_CREAT, uintptr(unsafe.Pointer(target)), 0o600, 0)
	result("raw_creat_syscall", errnoAsError(errno))
}

// errnoAsError returns errno as a plain error, preserving == comparability
// against unix.EPERM (resultLine compares by value, not via errors.Is) —
// wrapping it (e.g. fmt.Errorf("%w", errno)) would defeat that.
func errnoAsError(errno unix.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}

// probeArchBaseFilter tries what BaseFilter refuses on amd64 only: the
// path-based calls that have a number of their own here, and a call made
// through the x32 table (getpid under its x32 number, which a kernel without
// x32 answers with ENOSYS and one with x32 answers with the pid).
func probeArchBaseFilter() {
	missing, err := unix.BytePtrFromString("/tmp/kl-sandbox-base-filter-no-such-entry")
	if err != nil {
		die("BytePtrFromString", err)
	}
	p := uintptr(unsafe.Pointer(missing))
	_, _, errno := unix.Syscall(unix.SYS_UNLINK, p, 0, 0)
	result("raw_unlink", errnoAsError(errno))
	_, _, errno = unix.Syscall(unix.SYS_MKDIR, p, 0o700, 0)
	result("raw_mkdir", errnoAsError(errno))
	_, _, errno = unix.Syscall(unix.SYS_RENAME, p, p, 0)
	result("raw_rename", errnoAsError(errno))
	_, _, errno = unix.Syscall(unix.SYS_CHMOD, p, 0o600, 0)
	result("raw_chmod", errnoAsError(errno))

	const x32SyscallBit = 0x40000000
	_, _, errno = unix.Syscall(x32SyscallBit|unix.SYS_GETPID, 0, 0, 0)
	result("x32_getpid", errnoAsError(errno))
	// The x32 numbers that carry no x32 bit; without the filter the kernel
	// answers ENOSYS (an ERROR line).
	_, _, errno = unix.Syscall(512, 0, 0, 0)
	result("x32_only_number_first", errnoAsError(errno))
	_, _, errno = unix.Syscall(547, 0, 0, 0)
	result("x32_only_number_last", errnoAsError(errno))
}
