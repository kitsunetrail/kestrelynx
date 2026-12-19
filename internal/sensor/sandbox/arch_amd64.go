//go:build amd64

package sandbox

import "golang.org/x/sys/unix"

// currentAuditArch is AUDIT_ARCH_X86_64 (linux/audit.h: EM_X86_64 |
// __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE = 62 | 0x80000000 | 0x40000000).
// Checking this word first in every filter this package builds is what
// rejects the classic 32-bit-syscall-table seccomp bypass on amd64 (a
// process compiled for amd64 invoking the compat int 0x80 / 32-bit syscall
// entry point, which seccomp_data.arch would report as AUDIT_ARCH_I386
// instead).
const currentAuditArch uint32 = 0xC000003E

// goThreadCloneFlags is the exact first argument the Go runtime passes to
// clone(2) when it starts an OS thread on amd64: the flags of a thread in
// the same process (runtime/os_linux.go cloneFlags), plus CLONE_SETTLS,
// which the runtime's clone in sys_linux_amd64.s adds to set the new
// thread's TLS. ParserFilter allows clone only with exactly this value.
const goThreadCloneFlags uint32 = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES |
	unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM | unix.CLONE_THREAD | unix.CLONE_SETTLS

// legacySyscallsToDeny lists the numbered syscalls ObserverFilter denies
// unconditionally in addition to openat2/execve/execveat/etc.: open(2) and
// creat(2). Both exist as their own syscall numbers on amd64's syscall
// table (golang.org/x/sys/unix.SYS_OPEN = 2, SYS_CREAT = 85) — legacy
// entries amd64 has carried since it predates the openat(2) family. See
// arch_arm64.go for why this list is empty there instead of using the same
// two numbers: they are not the same syscalls on that architecture, or
// anything at all.
func legacySyscallsToDeny() []uint32 {
	return []uint32{uint32(unix.SYS_OPEN), uint32(unix.SYS_CREAT)}
}

// x32SyscallBit is __X32_SYSCALL_BIT: a process built for amd64 can enter
// the kernel through the x32 table by setting this bit in the syscall
// number, and seccomp_data.arch then still reads AUDIT_ARCH_X86_64. A check
// by number alone would let every denied call through under its x32 number.
const x32SyscallBit uint32 = 0x40000000

// The numbers 512 to 547 belong to the x32 table as well: they are the x32
// calls whose arguments differ from the 64-bit ones. No 64-bit call has a
// number among them, and kernels before 5.4 ran them for a 64-bit caller that
// left the x32 bit out.
const (
	x32OnlyFirst uint32 = 512
	x32OnlyEnd   uint32 = 548
)

// baseNumberGuard is what BaseFilter checks about the syscall number before
// it looks for the number in its list: on amd64, that the number is not one
// of the x32 table, with the x32 bit or without it. next is the label of the
// instruction that follows.
func baseNumberGuard(next string) []insn {
	return []insn{
		jge(x32SyscallBit, "deny", "x32_only_first"),
		labeled("x32_only_first", jge(x32OnlyFirst, "x32_only_end", next)),
		labeled("x32_only_end", jge(x32OnlyEnd, next, "deny")),
	}
}

// baseDeniedArch lists the calls BaseFilter denies that have a number of
// their own on amd64 only: the path-based calls amd64 has carried since
// before the *at family existed. arm64 never had them (see arch_arm64.go).
func baseDeniedArch() []DeniedSyscall {
	return []DeniedSyscall{
		{"rename", unix.SYS_RENAME},
		{"link", unix.SYS_LINK},
		{"symlink", unix.SYS_SYMLINK},
		{"unlink", unix.SYS_UNLINK},
		{"mkdir", unix.SYS_MKDIR},
		{"rmdir", unix.SYS_RMDIR},
		{"mknod", unix.SYS_MKNOD},
		{"chmod", unix.SYS_CHMOD},
		{"chown", unix.SYS_CHOWN},
		{"lchown", unix.SYS_LCHOWN},
		{"utime", unix.SYS_UTIME},
		{"utimes", unix.SYS_UTIMES},
		{"futimesat", unix.SYS_FUTIMESAT},
	}
}
