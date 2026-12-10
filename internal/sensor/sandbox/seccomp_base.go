package sandbox

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// DeniedSyscall is one call BaseFilter denies by number, with the name the
// kernel's own table gives it.
type DeniedSyscall struct {
	Name string
	Nr   uint32
}

// baseDeniedShared lists the calls BaseFilter denies that have the same
// name on every architecture this package supports. Together with
// baseDeniedArch it is the list of calls the Sensor's two processes have no
// use for at any point of their life, start included:
//
//   - reaching into another process: ptrace, its memory, its descriptors
//   - opening a file by handle, which skips the flag checks ObserverFilter
//     puts on openat once CAP_DAC_READ_SEARCH is held
//   - every way to make or use a socket other than the one socketpair the
//     observer hands to the parser (checked by argument, below) and the
//     sendmsg/recvmsg the two talk over
//   - perf_event_open (the eBPF programs attach through bpf links only) and
//     ioctl
//   - changing the filesystem by path: rename, link, unlink, mkdir, mknod,
//     chmod, chown, truncate, the utime family, the xattr family. The
//     evidence file is opened once and from then on only written through
//     that descriptor (ftruncate, fsync and pwrite stay)
//   - io_uring, through which a process can ask the kernel to do most of the
//     above without making the call itself
//   - message queues, semaphores and shared memory segments, POSIX and
//     System V: the two processes talk over their one socketpair and have no
//     use for a second channel
//   - setting the scheduling, the CPUs or the priority of a process: the
//     kernel lets a process do that to any process of its own user, and the
//     Sensor sees every process of the host
//
// scripts/gen_sensor_seccomp_profile.py keeps the same list by name for the
// profile a container runtime can be handed; a test holds the two together.
func baseDeniedShared() []DeniedSyscall {
	return []DeniedSyscall{
		{"ptrace", unix.SYS_PTRACE},
		{"process_vm_readv", unix.SYS_PROCESS_VM_READV},
		{"process_vm_writev", unix.SYS_PROCESS_VM_WRITEV},
		{"pidfd_getfd", unix.SYS_PIDFD_GETFD},
		{"kcmp", unix.SYS_KCMP},
		{"process_madvise", unix.SYS_PROCESS_MADVISE},
		{"open_by_handle_at", unix.SYS_OPEN_BY_HANDLE_AT},
		{"name_to_handle_at", unix.SYS_NAME_TO_HANDLE_AT},
		{"socket", unix.SYS_SOCKET},
		{"connect", unix.SYS_CONNECT},
		{"bind", unix.SYS_BIND},
		{"listen", unix.SYS_LISTEN},
		{"accept", unix.SYS_ACCEPT},
		{"accept4", unix.SYS_ACCEPT4},
		{"sendto", unix.SYS_SENDTO},
		{"recvfrom", unix.SYS_RECVFROM},
		{"sendmmsg", unix.SYS_SENDMMSG},
		{"recvmmsg", unix.SYS_RECVMMSG},
		{"shutdown", unix.SYS_SHUTDOWN},
		{"getsockopt", unix.SYS_GETSOCKOPT},
		{"setsockopt", unix.SYS_SETSOCKOPT},
		{"getsockname", unix.SYS_GETSOCKNAME},
		{"getpeername", unix.SYS_GETPEERNAME},
		{"perf_event_open", unix.SYS_PERF_EVENT_OPEN},
		{"ioctl", unix.SYS_IOCTL},
		{"renameat", unix.SYS_RENAMEAT},
		{"renameat2", unix.SYS_RENAMEAT2},
		{"linkat", unix.SYS_LINKAT},
		{"symlinkat", unix.SYS_SYMLINKAT},
		{"unlinkat", unix.SYS_UNLINKAT},
		{"mkdirat", unix.SYS_MKDIRAT},
		{"mknodat", unix.SYS_MKNODAT},
		{"fchmod", unix.SYS_FCHMOD},
		{"fchmodat", unix.SYS_FCHMODAT},
		{"fchmodat2", unix.SYS_FCHMODAT2},
		{"fchown", unix.SYS_FCHOWN},
		{"fchownat", unix.SYS_FCHOWNAT},
		{"truncate", unix.SYS_TRUNCATE},
		{"utimensat", unix.SYS_UTIMENSAT},
		{"setxattr", unix.SYS_SETXATTR},
		{"setxattrat", unix.SYS_SETXATTRAT},
		{"fsetxattr", unix.SYS_FSETXATTR},
		{"lsetxattr", unix.SYS_LSETXATTR},
		{"removexattr", unix.SYS_REMOVEXATTR},
		{"removexattrat", unix.SYS_REMOVEXATTRAT},
		{"fremovexattr", unix.SYS_FREMOVEXATTR},
		{"lremovexattr", unix.SYS_LREMOVEXATTR},
		{"io_uring_setup", unix.SYS_IO_URING_SETUP},
		{"io_uring_enter", unix.SYS_IO_URING_ENTER},
		{"io_uring_register", unix.SYS_IO_URING_REGISTER},
		{"mq_open", unix.SYS_MQ_OPEN},
		{"mq_unlink", unix.SYS_MQ_UNLINK},
		{"mq_timedsend", unix.SYS_MQ_TIMEDSEND},
		{"mq_timedreceive", unix.SYS_MQ_TIMEDRECEIVE},
		{"mq_notify", unix.SYS_MQ_NOTIFY},
		{"mq_getsetattr", unix.SYS_MQ_GETSETATTR},
		{"msgget", unix.SYS_MSGGET},
		{"msgsnd", unix.SYS_MSGSND},
		{"msgrcv", unix.SYS_MSGRCV},
		{"msgctl", unix.SYS_MSGCTL},
		{"semget", unix.SYS_SEMGET},
		{"semop", unix.SYS_SEMOP},
		{"semtimedop", unix.SYS_SEMTIMEDOP},
		{"semctl", unix.SYS_SEMCTL},
		{"shmget", unix.SYS_SHMGET},
		{"shmat", unix.SYS_SHMAT},
		{"shmdt", unix.SYS_SHMDT},
		{"shmctl", unix.SYS_SHMCTL},
		{"sched_setaffinity", unix.SYS_SCHED_SETAFFINITY},
		{"sched_setscheduler", unix.SYS_SCHED_SETSCHEDULER},
		{"sched_setparam", unix.SYS_SCHED_SETPARAM},
		{"sched_setattr", unix.SYS_SCHED_SETATTR},
		{"setpriority", unix.SYS_SETPRIORITY},
		{"ioprio_set", unix.SYS_IOPRIO_SET},
	}
}

// BaseDenied is every call BaseFilter denies by number on this architecture.
func BaseDenied() []DeniedSyscall {
	return append(baseDeniedShared(), baseDeniedArch()...)
}

// socketTypeMask is SOCK_TYPE_MASK: the low four bits of socketpair's type
// argument are the socket type, the bits above them SOCK_CLOEXEC and
// SOCK_NONBLOCK.
const socketTypeMask = 0xf

// BaseFilter builds the filter both of the Sensor's processes run under from
// the first moment of their start: the (a) layer of the Sensor's
// containment. The observer installs it on itself right after NO_NEW_PRIVS,
// before it opens anything, and every process it starts afterwards (the
// parser, the child that runs the two unsafe probes) inherits it.
//
// It denies with EPERM
//
//   - a call made for any architecture but this one, and on amd64 a call
//     numbered in the x32 table
//   - every call of BaseDenied
//   - socketpair, unless it asks for AF_UNIX, SOCK_SEQPACKET and protocol 0,
//     the one pair the observer makes for the parser
//   - fcntl when it names who is signalled about a descriptor, or with which
//     signal (F_SETOWN, F_SETOWN_EX, F_SETSIG): the kernel sends that signal
//     to any process of the caller's user, which on a host whose processes
//     the Sensor shares is a way to signal another container
//   - prlimit64 on a process other than the caller, whose limits the kernel
//     lets a process of the same user and group lower
//
// and allows the rest. It is a list of what to refuse, not of what to allow:
// the list of what a container may call at all is the container runtime's
// own default seccomp profile, which stays in force underneath (a filter
// can only take away from the ones installed before it). A container
// started without that profile is reported by RuntimeFilterActive.
//
// The same calls used to be refused by a profile handed to the container
// runtime, which made that file a thing to place on every host. Refusing
// them here asks nothing of the host.
func BaseFilter() ([]unix.SockFilter, error) {
	prog := []insn{
		loadArch(),
		jeq(currentAuditArch, "check_nr", "deny"),
		labeled("check_nr", loadNr()),
	}
	prog = append(prog, baseNumberGuard("b0")...)
	denied := BaseDenied()
	for i, d := range denied {
		prog = append(prog, labeled(fmt.Sprintf("b%d", i), jeq(d.Nr, "deny", fmt.Sprintf("b%d", i+1))))
	}
	prog = append(prog,
		labeled(fmt.Sprintf("b%d", len(denied)), jeq(uint32(unix.SYS_SOCKETPAIR), "sp_domain_high", "check_fcntl")),
		labeled("check_fcntl", jeq(uint32(unix.SYS_FCNTL), "fc_cmd_high", "check_prlimit")),
		labeled("check_prlimit", jeq(uint32(unix.SYS_PRLIMIT64), "pl_pid_high", "allow")),

		// socketpair(domain, type, protocol, ...): all three are ints to the
		// kernel, which reads their low 32 bits. A value with anything in
		// the high bits is refused rather than read the way the kernel
		// would read it.
		labeled("sp_domain_high", loadArgHigh(0)),
		jeq(0, "sp_domain", "deny"),
		labeled("sp_domain", loadArgLow(0)),
		jeq(uint32(unix.AF_UNIX), "sp_type_high", "deny"),
		labeled("sp_type_high", loadArgHigh(1)),
		jeq(0, "sp_type", "deny"),
		labeled("sp_type", loadArgLow(1)),
		andK(socketTypeMask),
		jeq(uint32(unix.SOCK_SEQPACKET), "sp_proto_high", "deny"),
		labeled("sp_proto_high", loadArgHigh(2)),
		jeq(0, "sp_proto", "deny"),
		labeled("sp_proto", loadArgLow(2)),
		jeq(0, "allow", "deny"),

		// fcntl(fd, cmd, ...): the command is an int.
		labeled("fc_cmd_high", loadArgHigh(1)),
		jeq(0, "fc_cmd", "deny"),
		labeled("fc_cmd", loadArgLow(1)),
		jeq(uint32(unix.F_SETOWN), "deny", "fc_setown_ex"),
		labeled("fc_setown_ex", jeq(uint32(unix.F_SETOWN_EX), "deny", "fc_setsig")),
		labeled("fc_setsig", jeq(uint32(unix.F_SETSIG), "deny", "allow")),

		// prlimit64(pid, ...): 0 is the caller, which is how the Go runtime
		// and every program started from here ask about their own limits.
		labeled("pl_pid_high", loadArgHigh(0)),
		jeq(0, "pl_pid", "deny"),
		labeled("pl_pid", loadArgLow(0)),
		jeq(0, "allow", "deny"),

		labeled("allow", ret(unix.SECCOMP_RET_ALLOW)),
		labeled("deny", ret(unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))),
	)
	return assemble(prog)
}

// InstallBaseFilter builds BaseFilter and installs it on every thread. The
// caller has set NO_NEW_PRIVS on every thread first (SetNoNewPrivsAll).
func InstallBaseFilter() error {
	filter, err := BaseFilter()
	if err != nil {
		return err
	}
	return InstallFilter(filter)
}

// RuntimeFilterActive reports whether every thread of this process already
// runs under a seccomp filter. Asked before InstallBaseFilter, it answers
// whether the container runtime started this process with a seccomp profile
// of its own: BaseFilter refuses a list of calls and leaves the rest to that
// profile, so a container started with seccomp switched off (unconfined)
// runs with less than the Sensor counts on.
func RuntimeFilterActive() (bool, error) {
	statuses, err := ReadTaskStatuses(os.Getpid())
	if err != nil {
		return false, fmt.Errorf("sandbox: read own task statuses: %w", err)
	}
	for _, st := range statuses {
		if st.Seccomp != 2 {
			return false, nil
		}
	}
	return true, nil
}
