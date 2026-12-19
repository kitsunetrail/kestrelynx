// Command helpermain is the real, standalone process every sandbox package
// test that installs a seccomp filter or a Landlock ruleset execs as a
// child: not the `go test` binary re-exec'd on itself.
//
// This distinction matters and was found empirically, not assumed. A `go
// test` binary carries the testing package's own machinery, which installs
// a SIGQUIT handler via os/signal for the -test.timeout stack-dump feature;
// that alone initializes the Go runtime's epoll-based netpoller within the
// first instant of the process's life, before a test even gets to install
// its filter. A plain standalone binary defers that initialization until
// the runtime actually needs it — which, on Go 1.26, still happens to any
// sufficiently long-lived process (this package's own tests found this out
// by crashing): a forced GC or a timer eventually calls into
// runtime.netpollinit(), which needs epoll_create1, eventfd2, epoll_ctl and
// epoll_pwait, and runtime.netpollBreak() afterwards calls a bare write(2)
// on the poller's own wake-up fd. ParserFilter's allow-list accounts for
// all of that (see its doc comment for the acknowledged trade-off of
// allowing write(2) at all). Using this standalone binary instead of the
// test binary itself only changes *when* that initialization is forced to
// happen: later and only if the test actually keeps the process alive long
// enough (e.g. TestAsyncPreemption_SurvivesParserFilter, which forces a
// GC), not on every test regardless of what it is checking.
//
// Every role below mirrors what the startup order asks of the
// observer or the parser, run in isolation so a test can check one claim
// at a time. It reports results either by printing "name=OUTCOME" lines to
// stdout (roles that never install ParserFilter) or, once ParserFilter's
// allow-list is active, by sendmsg on fd 3 (see resultFD) — the same
// primitive the real parser uses to reply to the observer. write(2) to
// stdout would in fact still succeed once ParserFilter is installed (see
// its doc comment), but a helper standing in for the parser reports over
// the socket anyway, the same way the real parser always will.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"
	"unsafe"

	"github.com/kitsunetrail/kestrelynx/internal/sensor/sandbox"
	"golang.org/x/sys/unix"
)

// parserResultFD is the fd number a role running under ParserFilter reports
// on once installed: index 0 of exec.Cmd.ExtraFiles always lands at fd 3 in
// the child (fds 0-2 being stdin/stdout/stderr; os/exec's documented
// behavior).
const parserResultFD = 3

func main() {
	role := os.Getenv("KL_SANDBOX_HELPER")
	switch role {
	case "observer-filter":
		observerFilter()
	case "parser-filter":
		parserFilter()
	case "landlock-all-threads":
		landlockAllThreads()
	case "async-preempt":
		asyncPreempt(role)
	case "async-preempt-parser":
		asyncPreempt(role)
	case "self-check-probes":
		selfCheckProbes()
	case "parser-longlived":
		parserLonglived()
	case "parser-new-threads":
		parserNewThreads()
	case "self-check-full":
		selfCheckFull()
	case "base-filter":
		baseFilter()
	default:
		fmt.Fprintf(os.Stderr, "unknown role %q (set KL_SANDBOX_HELPER)\n", role)
		os.Exit(2)
	}
	os.Exit(3) // unreachable: every case above exits itself
}

func resultLine(name string, err error) string {
	switch {
	case err == nil:
		return fmt.Sprintf("%s=ALLOWED", name)
	case err == unix.EPERM || err == unix.EACCES:
		return fmt.Sprintf("%s=DENIED:%v", name, err)
	default:
		return fmt.Sprintf("%s=ERROR:%v", name, err)
	}
}

func result(name string, err error) { fmt.Println(resultLine(name, err)) }

func resultFD(fd int, name string, err error) {
	line := resultLine(name, err)
	if sendErr := unix.Sendmsg(fd, []byte(line), nil, nil, 0); sendErr != nil {
		fmt.Fprintf(os.Stderr, "resultFD sendmsg(%q): %v\n", line, sendErr)
	}
}

func die(step string, err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", step, err)
	os.Exit(1)
}

// pinParserProcs mirrors parser.LockDown's GOMAXPROCS(1), so a role that
// stands in for the parser runs the way the real parser does.
func pinParserProcs() {
	runtime.GOMAXPROCS(1)
}

func observerFilter() {
	// Locked onto n real OS threads and parked *before* NO_NEW_PRIVS or the
	// seccomp filter exist, so releasing them afterward checks specific,
	// pre-existing TIDs by number — the actual guarantee TSYNC and
	// AllThreadsSyscall6 make — rather than only threads a caller happens
	// to create after setup, which would look identical even if thread
	// synchronization were silently broken (a freshly cloned thread
	// inherits NO_NEW_PRIVS/seccomp from its creator regardless of TSYNC).
	const nPre = 4
	preTIDs := make(chan int, nPre)
	proceed := make(chan struct{})
	preDone := make(chan string, nPre)
	for i := 0; i < nPre; i++ {
		i := i
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			preTIDs <- unix.Gettid()
			<-proceed
			_, err := unix.Openat(unix.AT_FDCWD, "/tmp/kl-sandbox-test-should-not-be-created-pre", unix.O_WRONLY|unix.O_CREAT, 0o600)
			preDone <- fmt.Sprintf("pre_existing_thread_%d=%s", i, resultOutcome(err))
		}()
	}
	collectedTIDs := make([]int, nPre)
	for i := 0; i < nPre; i++ {
		collectedTIDs[i] = <-preTIDs
	}

	pid := int32(os.Getpid())
	if err := sandbox.SetNonDumpable(); err != nil {
		die("SetNonDumpable", err)
	}
	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}
	filter, err := sandbox.ObserverFilter(pid)
	if err != nil {
		die("ObserverFilter", err)
	}
	if err := sandbox.InstallFilter(filter); err != nil {
		die("InstallFilter", err)
	}
	close(proceed)
	for i := 0; i < nPre; i++ {
		fmt.Println(<-preDone)
	}
	statuses, err := sandbox.ReadTaskStatuses(os.Getpid())
	if err != nil {
		die("ReadTaskStatuses", err)
	}
	byTID := make(map[int]sandbox.TaskStatus, len(statuses))
	for _, st := range statuses {
		byTID[st.TID] = st
	}
	for _, tid := range collectedTIDs {
		st, ok := byTID[tid]
		if !ok {
			fmt.Printf("proc_status_pre_tid_%d=MISSING\n", tid)
			continue
		}
		fmt.Printf("proc_status_pre_tid_%d=NoNewPrivs:%d,Seccomp:%d\n", tid, st.NoNewPrivs, st.Seccomp)
	}

	// unix.Open is implemented on top of openat(2) on every architecture
	// (golang.org/x/sys/unix, syscall_linux.go), so this exercises the
	// same openat write-flags check as openat_wronly_creat below, not the
	// raw open(2) syscall number — see probeLegacyOpenCreat for that.
	_, errOpenWrite := unix.Open("/tmp/kl-sandbox-test-should-not-be-created", unix.O_WRONLY|unix.O_CREAT, 0o600)
	result("open_via_openat_wronly_creat", errOpenWrite)

	_, errOpenatWrite := unix.Openat(unix.AT_FDCWD, "/tmp/kl-sandbox-test-should-not-be-created2", unix.O_WRONLY|unix.O_CREAT, 0o600)
	result("openat_wronly_creat", errOpenatWrite)

	// The raw open(2)/creat(2) syscalls by number — a no-op on arm64,
	// where they don't exist (see legacy_arm64.go).
	probeLegacyOpenCreat()

	_, errOpenatRead := unix.Openat(unix.AT_FDCWD, "/dev/null", unix.O_RDONLY, 0)
	result("openat_rdonly", errOpenatRead)

	_, errOpenat2 := unix.Openat2(unix.AT_FDCWD, "/dev/null", &unix.OpenHow{Flags: unix.O_RDONLY})
	result("openat2", errOpenat2)

	errExec := unix.Exec("/bin/true", []string{"/bin/true"}, nil)
	result("execve", errExec)

	errKill := unix.Kill(os.Getpid(), unix.Signal(0))
	result("kill_self_sig0", errKill)

	runtime.LockOSThread()
	tid := unix.Gettid()
	errTgkillSelf := unix.Tgkill(os.Getpid(), tid, unix.Signal(0))
	result("tgkill_self", errTgkillSelf)

	// A file opened to be read, as the files of other containers are, takes
	// no lock and no lease.
	if lockFD, err := unix.Open("/etc/hostname", unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
		result("flock_shared", unix.Flock(lockFD, unix.LOCK_SH|unix.LOCK_NB))
		readLock := unix.Flock_t{Type: unix.F_RDLCK, Whence: 0}
		result("fcntl_setlk", unix.FcntlFlock(uintptr(lockFD), unix.F_SETLK, &readLock))
		result("fcntl_ofd_setlk", unix.FcntlFlock(uintptr(lockFD), unix.F_OFD_SETLK, &readLock))
		_, errLease := unix.FcntlInt(uintptr(lockFD), unix.F_SETLEASE, unix.F_RDLCK)
		result("fcntl_setlease", errLease)
		_, errGetfl := unix.FcntlInt(uintptr(lockFD), unix.F_GETFL, 0)
		result("fcntl_getfl", errGetfl)
	} else {
		die("open /etc/hostname", err)
	}
	errTgkillOther := unix.Tgkill(os.Getpid()+1, tid, unix.Signal(0))
	result("tgkill_other", errTgkillOther)
	runtime.UnlockOSThread()

	_, errSocketpair := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	result("socketpair", errSocketpair)

	os.Exit(0)
}

func parserFilter() {
	pinParserProcs()
	pid := int32(os.Getpid())
	if err := sandbox.SetNonDumpable(); err != nil {
		die("SetNonDumpable", err)
	}
	// landlock_restrict_self (like seccomp) requires the calling thread to
	// already have NO_NEW_PRIVS, or CAP_SYS_ADMIN (which the parser never
	// has): kernel v6.6 security/landlock/syscalls.c,
	// sys_landlock_restrict_self. Confirmed empirically by this package's
	// own tests before this call existed (RestrictAllFiles returned EPERM
	// on every thread without it).
	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}
	abi, err := sandbox.RestrictAllFiles()
	if err != nil {
		die("RestrictAllFiles", err)
	}
	fmt.Printf("landlock_abi=%d\n", abi)

	filter, err := sandbox.ParserFilter(pid)
	if err != nil {
		die("ParserFilter", err)
	}
	if err := sandbox.InstallFilter(filter); err != nil {
		die("InstallFilter", err)
	}

	_, errOpenat := unix.Openat(unix.AT_FDCWD, "/etc/hostname", unix.O_RDONLY, 0)
	resultFD(parserResultFD, "openat_rdonly", errOpenat)

	_, errOpen := unix.Open("/etc/hostname", unix.O_RDONLY, 0)
	resultFD(parserResultFD, "open_rdonly", errOpen)

	os.Exit(0)
}

// landlockAllThreads proves RestrictAllFiles reaches OS threads that
// already existed *before* it was called, not just ones a caller happens
// to create afterward (which would pass even if AllThreadsSyscall6 were
// silently broken and Landlock only ever ended up on the calling thread,
// since a freshly cloned thread inherits Landlock's domain from whichever
// thread created it regardless). It does this by locking n goroutines onto
// n distinct OS threads and parking them on a channel receive *before*
// calling RestrictAllFiles, collecting each parked thread's real TID, then
// releasing them only after the restriction is in place — so every TID
// this test checks is one AllThreadsSyscall6 had to reach directly.
//
// It checks each of those TIDs twice: behaviorally (does an open attempt
// on that specific thread fail) and via /proc/self/task/<tid>/status
// (does NoNewPrivs read back as 1 for that same thread) — Landlock itself
// leaves no equivalent per-thread /proc field, so the open attempt is the
// only direct evidence of its domain, but NoNewPrivs corroborates that
// thread was reached by the *same* AllThreadsSyscall6 mechanism at all
// (SetNoNewPrivsAll is called with the same all-threads primitive
// immediately before RestrictAllFiles requires it).
func landlockAllThreads() {
	const n = 8
	tids := make(chan int, n)
	proceed := make(chan struct{})
	done := make(chan string, n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			tids <- unix.Gettid()
			<-proceed // parked on an already-existing OS thread, pre-restriction
			_, err := unix.Open("/etc/hostname", unix.O_RDONLY, 0)
			done <- fmt.Sprintf("thread_%d=%s", i, resultOutcome(err))
		}()
	}
	preTIDs := make([]int, n)
	for i := 0; i < n; i++ {
		preTIDs[i] = <-tids
	}

	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}

	// /proc/self/task must be read here, between SetNoNewPrivsAll and
	// RestrictAllFiles: Landlock's own deny-all-by-default ruleset (no
	// rules are ever added to it) applies to *every* path once active,
	// /proc included, so reading it after RestrictAllFiles would itself
	// be denied — that's a consequence of Landlock working correctly, not
	// a way to inspect its effect on other threads.
	statuses, err := sandbox.ReadTaskStatuses(os.Getpid())
	if err != nil {
		die("ReadTaskStatuses", err)
	}
	byTID := make(map[int]sandbox.TaskStatus, len(statuses))
	for _, st := range statuses {
		byTID[st.TID] = st
	}

	if _, err := sandbox.RestrictAllFiles(); err != nil {
		die("RestrictAllFiles", err)
	}
	close(proceed)

	for i := 0; i < n; i++ {
		fmt.Println(<-done)
	}
	for _, tid := range preTIDs {
		st, ok := byTID[tid]
		if !ok {
			fmt.Printf("proc_status_tid_%d=MISSING\n", tid)
			continue
		}
		fmt.Printf("proc_status_tid_%d=NoNewPrivs:%d\n", tid, st.NoNewPrivs)
	}
	os.Exit(0)
}

func resultOutcome(err error) string {
	if err == nil {
		return "ALLOWED"
	}
	return fmt.Sprintf("DENIED:%v", err)
}

// asyncPreempt proves the Go runtime's async-preemption signal
// (tgkill(getpid(), tid, SIGURG), then rt_sigreturn from the handler) still
// works once the filter for role is installed: it runs more call-free busy
// loops than GOMAXPROCS and confirms runtime.GC() still completes.
//
// For the parser role, GOMAXPROCS is pinned to 1 first, matching how the
// real parser runs.
func asyncPreempt(role string) {
	pid := int32(os.Getpid())

	// Locked onto their own OS threads and parked *before* the filter
	// exists, so the busy loops below are guaranteed to run on TIDs that
	// predate TSYNC/AllThreadsSyscall6, not threads the runtime happens to
	// create afterward (which would inherit the filter from whichever
	// existing thread clones them regardless of whether TSYNC itself
	// worked). This is what makes "GC completes" evidence that async
	// preemption reaches an existing thread specifically, not just new
	// ones.
	n := 3
	if role != "async-preempt-parser" {
		n = runtime.GOMAXPROCS(0) + 2
	}
	tids := make(chan int, n)
	proceed := make(chan struct{})
	stop := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			tids <- unix.Gettid()
			<-proceed
			x := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				for j := 0; j < 1<<28; j++ {
					x += j
				}
				_ = x
			}
		}()
	}
	preTIDs := make([]int, n)
	for i := 0; i < n; i++ {
		preTIDs[i] = <-tids
	}

	var filter []unix.SockFilter
	var err error
	if role == "async-preempt-parser" {
		// GOMAXPROCS(1) here matches how the real parser runs.
		runtime.GOMAXPROCS(1)
		if err := sandbox.SetNonDumpable(); err != nil {
			die("SetNonDumpable", err)
		}
		if err := sandbox.SetNoNewPrivsAll(); err != nil {
			die("SetNoNewPrivsAll", err)
		}
		if _, err := sandbox.RestrictAllFiles(); err != nil {
			die("RestrictAllFiles", err)
		}
		filter, err = sandbox.ParserFilter(pid)
	} else {
		if err := sandbox.SetNoNewPrivsAll(); err != nil {
			die("SetNoNewPrivsAll", err)
		}
		filter, err = sandbox.ObserverFilter(pid)
	}
	if err != nil {
		die("build filter", err)
	}
	if err := sandbox.InstallFilter(filter); err != nil {
		die("InstallFilter", err)
	}
	close(proceed) // release the pre-existing, now-filtered threads into their busy loops

	gcDone := make(chan struct{})
	go func() {
		// The sleep is deliberate, not padding: a goroutine created via
		// `go func(){ runtime.GC() }()` with no delay can get the Go
		// scheduler's "runnext" slot and run immediately after whatever
		// goroutine created it yields, without ever actually needing the
		// busy loops above to be asynchronously preempted — they might
		// not even have started running yet. Sleeping first forces this
		// goroutine to actually park on a timer and be woken back up,
		// which (see sandbox.ParserFilter's doc comment on getpid) is the
		// same mechanism, and the same one this whole test exists to
		// check, that failed silently until getpid was added to the
		// allow-list: without it, this sleep would simply never end while
		// the busy loops kept the sole P occupied.
		time.Sleep(50 * time.Millisecond)
		runtime.GC()
		close(gcDone)
	}()

	report := func(line string) {
		if role == "async-preempt-parser" {
			if sendErr := unix.Sendmsg(parserResultFD, []byte(line), nil, nil, 0); sendErr != nil {
				fmt.Fprintf(os.Stderr, "sendmsg(%q): %v\n", line, sendErr)
			}
			return
		}
		fmt.Println(line)
	}

	select {
	case <-gcDone:
		report(fmt.Sprintf("pre_existing_threads=%d", len(preTIDs)))
		report("gc=COMPLETED")
	case <-time.After(20 * time.Second):
		report("gc=TIMEOUT")
		close(stop)
		os.Exit(1)
	}
	close(stop)
	os.Exit(0)
}

// selfCheckProbes runs sandbox.RunProbes() in this disposable process:
// execve and ptrace(PTRACE_TRACEME), two of the probes, permanently change
// process state in ways nothing should rely on continuing to work normally
// afterward, so they only ever run in a process about to exit anyway.
func selfCheckProbes() {
	// The two unsafe probes run in a disposable child, the way the observer
	// runs them: a PTRACE_TRACEME that succeeds stops its caller at the next
	// signal, which would hang this helper and the test waiting for it. The
	// child applies ObserverFilter to itself, and has to be started before
	// this process installs that filter, which denies execve.
	unsafeProbes, err := sandbox.RunUnsafeProbesInSubprocess()
	if err != nil {
		die("RunUnsafeProbesInSubprocess", err)
	}
	if os.Getenv("KL_SANDBOX_APPLY_FILTER") == "observer" {
		pid := int32(os.Getpid())
		if err := sandbox.SetNoNewPrivsAll(); err != nil {
			die("SetNoNewPrivsAll", err)
		}
		filter, err := sandbox.ObserverFilter(pid)
		if err != nil {
			die("ObserverFilter", err)
		}
		if err := sandbox.InstallFilter(filter); err != nil {
			die("InstallFilter", err)
		}
	}
	for _, p := range sandbox.RunProbes() {
		result(p.Name, p.Err)
	}
	for _, p := range unsafeProbes {
		result(p.Name, p.Err)
	}
	os.Exit(0)
}

// parserLonglived applies exactly the restrictions a real parser applies
// (dumpable, NNP, Landlock, seccomp allow-list) and then sleeps instead of
// exiting immediately, so a test acting as the observer has a real,
// stably-running restricted process to read /proc/<pid>/task/*/status from.
// It prints "ready" once every restriction is in place — write(2) is in
// ParserFilter's allow-list for reasons unrelated to this (see
// sandbox.ParserFilter's doc comment), so this plain print still works.
func parserLonglived() {
	pinParserProcs()
	pid := int32(os.Getpid())
	if err := sandbox.SetNonDumpable(); err != nil {
		die("SetNonDumpable", err)
	}
	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}
	if _, err := sandbox.RestrictAllFiles(); err != nil {
		die("RestrictAllFiles", err)
	}
	filter, err := sandbox.ParserFilter(pid)
	if err != nil {
		die("ParserFilter", err)
	}
	if err := sandbox.InstallFilter(filter); err != nil {
		die("InstallFilter", err)
	}
	fmt.Println("ready")
	time.Sleep(2 * time.Second)
	os.Exit(0)
}

// selfCheckFull exercises sandbox.RunObserverSelfCheck end to end: it
// applies the observer's own filter to itself, spawns a real
// parser-longlived child, waits for that child to report itself ready, and
// then runs the full self-check — including the "parser's threads" half,
// which reads a genuinely separate process's /proc/<pid>/task entries, not
// a mock of them.
func selfCheckFull() {
	// Both the parser and the unsafe-probe subprocess must be started
	// before this process installs its own ObserverFilter: that filter
	// denies execve unconditionally, and starting either one is itself an
	// execve from this process's point of view. This mirrors the real
	// observer's own constraint, not just a convenience for this helper.
	exe, err := os.Executable()
	if err != nil {
		die("os.Executable", err)
	}
	child := exec.Command(exe)
	child.Env = append(os.Environ(), "KL_SANDBOX_HELPER=parser-longlived")
	stdout, err := child.StdoutPipe()
	if err != nil {
		die("StdoutPipe", err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		die("start parser-longlived", err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "ready\n" {
		die("read child readiness", fmt.Errorf("got %q, err %v", line, err))
	}

	unsafeProbes, err := sandbox.RunUnsafeProbesInSubprocess()
	if err != nil {
		die("RunUnsafeProbesInSubprocess", err)
	}

	selfPID := int32(os.Getpid())
	if err := sandbox.SetNonDumpable(); err != nil {
		die("SetNonDumpable", err)
	}
	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}
	filter, err := sandbox.ObserverFilter(selfPID)
	if err != nil {
		die("ObserverFilter", err)
	}
	if err := sandbox.InstallFilter(filter); err != nil {
		die("InstallFilter", err)
	}

	// CAP_BPF/CAP_PERFMON: the two capabilities the real observer holds
	// only transiently, and must have dropped by the time it reaches this
	// self-check. This process never had them in the first place (no file
	// capability set on this test binary), so GuardedCaps here is
	// exercising that the check *runs* and correctly finds nothing —
	// TestRunObserverSelfCheck_EndToEnd is what confirms it actually reads
	// CapEff/CapPrm rather than trusting an assumption.
	report, err := sandbox.RunObserverSelfCheck(sandbox.ObserverSelfCheckInput{
		ParserPID:    child.Process.Pid,
		GuardedCaps:  []uintptr{unix.CAP_BPF, unix.CAP_PERFMON},
		UnsafeProbes: unsafeProbes,
	})
	// child.Process.Kill() is expected to fail now: ObserverFilter denies
	// kill(2) unconditionally, for any target, once installed. This is
	// intentional (the observer never restarts or kills the parser itself;
	// a misbehaving parser is handled by the parser's own self-termination
	// or by Docker restarting the whole Sensor container), not a bug in
	// this helper — the error is ignored and the child is left to exit on
	// its own 2-second sleep.
	_ = child.Process.Kill()
	_ = child.Wait()
	if err != nil {
		die("RunObserverSelfCheck", err)
	}

	enc, err := json.Marshal(report)
	if err != nil {
		die("marshal report", err)
	}
	fmt.Println(string(enc))
	os.Exit(0)
}

// baseFilter installs BaseFilter the way the observer does at the start of
// a session and tries what it refuses and what it has to leave alone. With
// KL_SANDBOX_SELF_CHECK=1 it goes on to run the observer's own self-check
// probes under BaseFilter and ObserverFilter together, the two filters a
// real observer runs under when no profile was handed to the container
// runtime.
func baseFilter() {
	active, err := sandbox.RuntimeFilterActive()
	if err != nil {
		die("RuntimeFilterActive", err)
	}
	fmt.Printf("runtime_filter_active_before=%t\n", active)

	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}
	if err := sandbox.InstallBaseFilter(); err != nil {
		die("InstallBaseFilter", err)
	}
	active, err = sandbox.RuntimeFilterActive()
	if err != nil {
		die("RuntimeFilterActive after install", err)
	}
	fmt.Printf("filter_active_after=%t\n", active)

	if os.Getenv("KL_SANDBOX_SELF_CHECK") == "1" {
		// Started under BaseFilter, which the child inherits; it then puts
		// ObserverFilter on itself.
		unsafeProbes, err := sandbox.RunUnsafeProbesInSubprocess()
		if err != nil {
			die("RunUnsafeProbesInSubprocess", err)
		}
		filter, err := sandbox.ObserverFilter(int32(os.Getpid()))
		if err != nil {
			die("ObserverFilter", err)
		}
		if err := sandbox.InstallFilter(filter); err != nil {
			die("InstallFilter", err)
		}
		for _, p := range sandbox.RunProbes() {
			result(p.Name, p.Err)
		}
		for _, p := range unsafeProbes {
			result(p.Name, p.Err)
		}
		os.Exit(0)
	}

	_, errSocket := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	result("socket_unix", errSocket)
	_, errSocketInet := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	result("socket_inet", errSocketInet)

	_, errPairDgram := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	result("socketpair_dgram", errPairDgram)
	_, errPairStream := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	result("socketpair_stream", errPairStream)
	// A protocol other than 0: without the filter the kernel answers
	// EPROTONOSUPPORT (an ERROR line).
	_, errPairProto := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 1)
	result("socketpair_seqpacket_protocol", errPairProto)
	_, _, errnoMsg := unix.Syscall(unix.SYS_MSGGET, 0, 0, 0)
	result("msgget", errnoOrNil(errnoMsg))
	_, _, errnoSem := unix.Syscall(unix.SYS_SEMGET, 0, 1, 0)
	result("semget", errnoOrNil(errnoSem))
	_, _, errnoShm := unix.Syscall(unix.SYS_SHMGET, 0, 4096, 0)
	result("shmget", errnoOrNil(errnoShm))
	_, _, errnoMq := unix.Syscall(unix.SYS_MQ_UNLINK, 0, 0, 0)
	result("mq_unlink", errnoOrNil(errnoMq))
	// Who is signalled about a descriptor, and with what: asked of the
	// process itself, which the kernel would allow.
	_, errSetown := unix.FcntlInt(0, unix.F_SETOWN, os.Getpid())
	result("fcntl_setown", errSetown)
	// struct f_owner_ex { int type; pid_t pid; } with F_OWNER_PID (1).
	ownerEx := struct{ Type, Pid int32 }{1, int32(os.Getpid())}
	_, _, errnoOwnEx := unix.Syscall(unix.SYS_FCNTL, 0, uintptr(unix.F_SETOWN_EX), uintptr(unsafe.Pointer(&ownerEx)))
	result("fcntl_setown_ex", errnoOrNil(errnoOwnEx))
	_, errSetsig := unix.FcntlInt(0, unix.F_SETSIG, 0)
	result("fcntl_setsig", errSetsig)
	_, errGetfl := unix.FcntlInt(0, unix.F_GETFL, 0)
	result("fcntl_getfl", errGetfl)
	// The limits of the parent, a process of the same user, and its own.
	var lim unix.Rlimit
	result("prlimit_other", unix.Prlimit(os.Getppid(), unix.RLIMIT_NOFILE, nil, &lim))
	result("prlimit_self", unix.Prlimit(0, unix.RLIMIT_NOFILE, nil, &lim))
	result("setpriority", unix.Setpriority(unix.PRIO_PROCESS, 0, 0))
	var cpus unix.CPUSet
	cpus.Set(0)
	result("sched_setaffinity", unix.SchedSetaffinity(0, &cpus))
	fds, errPairSeq := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	result("socketpair_seqpacket", errPairSeq)
	if errPairSeq == nil {
		// The pair that is allowed is used with sendmsg and recvmsg, which
		// stay; sendto on it is one of the calls refused.
		result("sendmsg_on_pair", unix.Sendmsg(fds[0], []byte("x"), nil, nil, 0))
		buf := make([]byte, 1)
		_, _, _, _, errRecv := unix.Recvmsg(fds[1], buf, nil, 0)
		result("recvmsg_on_pair", errRecv)
		result("sendto_on_pair", unix.Sendto(fds[0], []byte("x"), 0, nil))
	}

	h := unix.NewFileHandle(0, make([]byte, 8))
	_, errHandle := unix.OpenByHandleAt(unix.AT_FDCWD, h, unix.O_RDONLY)
	result("open_by_handle_at", errHandle)

	// A path that is not there: without the filter these fail with ENOENT
	// (an ERROR line), with it they are refused before the path is read.
	const missing = "/tmp/kl-sandbox-base-filter-no-such-entry"
	result("unlinkat", unix.Unlinkat(unix.AT_FDCWD, missing, 0))
	result("mkdirat", unix.Mkdirat(unix.AT_FDCWD, missing+"/sub", 0o700))
	result("renameat2", unix.Renameat2(unix.AT_FDCWD, missing, unix.AT_FDCWD, missing+"2", 0))
	result("fchmodat", unix.Fchmodat(unix.AT_FDCWD, missing, 0o600, 0))
	result("fchownat", unix.Fchownat(unix.AT_FDCWD, missing, os.Getuid(), os.Getgid(), 0))
	result("truncate", unix.Truncate(missing, 0))
	result("setxattr", unix.Setxattr(missing, "user.kl", []byte("x"), 0))

	_, _, errnoIoctl := unix.Syscall(unix.SYS_IOCTL, 0, uintptr(unix.TCGETS), 0)
	result("ioctl", errnoOrNil(errnoIoctl))
	_, _, errnoUring := unix.Syscall(unix.SYS_IO_URING_SETUP, 0, 0, 0)
	result("io_uring_setup", errnoOrNil(errnoUring))
	_, _, errnoPerf := unix.Syscall6(unix.SYS_PERF_EVENT_OPEN, 0, 0, 0, 0, 0, 0)
	result("perf_event_open", errnoOrNil(errnoPerf))
	_, _, errnoVM := unix.Syscall6(unix.SYS_PROCESS_VM_READV, uintptr(os.Getpid()), 0, 0, 0, 0, 0)
	result("process_vm_readv", errnoOrNil(errnoVM))

	probeArchBaseFilter()

	// What the observer still does after this filter and before its own:
	// open the evidence file for writing, write through the descriptor,
	// start the parser.
	// mkdirat is refused by now: the directory comes from the test.
	path := os.Getenv("KL_SANDBOX_DIR") + "/evidence"
	fd, errOpen := unix.Openat(unix.AT_FDCWD, path, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o640)
	result("openat_rdwr_creat", errOpen)
	if errOpen == nil {
		_, errWrite := unix.Pwrite(fd, []byte("x"), 0)
		result("pwrite", errWrite)
		result("ftruncate", unix.Ftruncate(fd, 0))
		result("fsync", unix.Fsync(fd))
		result("flock", unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB))
	}
	_, errRead := unix.Openat(unix.AT_FDCWD, "/proc/self/status", unix.O_RDONLY, 0)
	result("openat_rdonly", errRead)
	result("exec_child", exec.Command("/bin/true").Run())

	os.Exit(0)
}

func errnoOrNil(errno unix.Errno) error {
	if errno == 0 {
		return nil
	}
	return errno
}

// parserNewThreads checks that the Go runtime can start new OS threads once
// the parser's restrictions are in place, and that each new thread is under
// them too. Right after installing the filter it counts the threads the
// runtime has, then locks more goroutines than that onto threads at once,
// each blocked in ppoll, so the runtime has to start threads after the
// filter is installed. Each locked goroutine tries to open a file and
// reports whether the open failed with EPERM, which is the parser filter's
// answer; Landlock alone would answer EACCES.
func parserNewThreads() {
	pinParserProcs()
	pid := int32(os.Getpid())

	if err := sandbox.SetNonDumpable(); err != nil {
		die("SetNonDumpable", err)
	}
	if err := sandbox.SetNoNewPrivsAll(); err != nil {
		die("SetNoNewPrivsAll", err)
	}
	if _, err := sandbox.RestrictAllFiles(); err != nil {
		die("RestrictAllFiles", err)
	}
	filter, err := sandbox.ParserFilter(pid)
	if err != nil {
		die("ParserFilter", err)
	}
	if err := sandbox.InstallFilter(filter); err != nil {
		die("InstallFilter", err)
	}
	// Every thread the runtime has started so far (runtime/mprof.go counts
	// allm). A locked goroutine needs a thread of its own, and one of these
	// is sysmon, which never runs goroutines, so n locked goroutines cannot
	// all fit on them.
	before, _ := runtime.ThreadCreateProfile(nil)

	n := before + 2
	type threadResult struct {
		tid  int
		open error
	}
	results := make(chan threadResult, n)
	release := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			_, errOpen := unix.Openat(unix.AT_FDCWD, "/etc/hostname", unix.O_RDONLY, 0)
			results <- threadResult{tid: unix.Gettid(), open: errOpen}
			// Stay locked and blocked in a syscall until every goroutine
			// has reported, so each one holds its own thread.
			pfd := []unix.PollFd{{Fd: int32(parserResultFD), Events: 0}}
			for {
				select {
				case <-release:
					return
				default:
				}
				unix.Poll(pfd, 20)
			}
		}()
	}
	tids := map[int]bool{}
	for i := 0; i < n; i++ {
		select {
		case r := <-results:
			tids[r.tid] = true
			line := fmt.Sprintf("openat_on_thread_%d=EPERM", i)
			if r.open != unix.EPERM {
				line = fmt.Sprintf("openat_on_thread_%d=NOT_EPERM:%v", i, r.open)
			}
			if err := unix.Sendmsg(parserResultFD, []byte(line), nil, nil, 0); err != nil {
				fmt.Fprintf(os.Stderr, "sendmsg: %v\n", err)
			}
		case <-time.After(20 * time.Second):
			resultFD(parserResultFD, "threads", fmt.Errorf("only %d of %d goroutines reported", i, n))
			os.Exit(1)
		}
	}
	close(release)
	if err := unix.Sendmsg(parserResultFD, []byte(fmt.Sprintf("threads_before=%d distinct_tids=%d", before, len(tids))), nil, nil, 0); err != nil {
		fmt.Fprintf(os.Stderr, "sendmsg: %v\n", err)
	}
	os.Exit(0)
}
