//go:build unix

package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// releaseAgeMarker is the error code pnpm prints when a lockfile entry was
// published within its minimum release age.
const releaseAgeMarker = "ERR_PNPM_MINIMUM_RELEASE_AGE_VIOLATION"

// procResult is what one child process left behind.
type procResult struct {
	exitCode      int
	timedOut      bool
	stdout        string
	stderr        string
	truncated     bool
	quotaExceeded bool  // the space or entry count under /work went over its limit
	releaseAge    bool  // stderr carried the package manager's release-age error
	err           error // the program could not be started or waited for
	// head is the start of the standard output, when it was asked to be
	// kept, with invalid UTF-8 and control characters removed.
	head []byte
}

// lookPath finds name in dir, the directory of the tools, and nowhere else:
// never in the current directory and never through the program's own PATH. The
// program is started by the absolute path this returns.
func lookPath(dir, name string) (string, error) {
	if name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("program name %q is empty or has a slash", name)
	}
	if dir == "" || !filepath.IsAbs(dir) {
		return "", fmt.Errorf("the directory of the tools %q is not absolute", dir)
	}
	p := filepath.Join(dir, name)
	if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
		return p, nil
	}
	return "", fmt.Errorf("%s not found in %s", name, dir)
}

// runProc runs argv in dir in its own process group. When ctx ends, or after
// the child exits, the whole group is killed so no descendant outlives the
// step, and orphans the program adopted as the container's first process are
// collected. The child's standard input is /dev/null, its output goes to
// pipes this program reads (never to its own standard output), and no other
// descriptor is passed on.
func runProc(ctx context.Context, cfg *Config, m worker.Manager, argv []string, dir string) procResult {
	return runProcKeeping(ctx, cfg, m, argv, dir, 0)
}

// runProcKeeping is runProc that also keeps the first keep bytes of the
// child's standard output (none when keep is 0), in procResult.head.
func runProcKeeping(ctx context.Context, cfg *Config, m worker.Manager, argv []string, dir string, keep int) procResult {
	if m == worker.ManagerCargo || m == worker.ManagerBundler || m == worker.ManagerComposer {
		// A Cargo job names the cargo of the toolchain, a Bundler job the
		// ruby of the image and a Composer job the php of the image, by their
		// absolute paths; nothing of the tools directory is involved.
		if !filepath.IsAbs(argv[0]) {
			return procResult{exitCode: -1, err: fmt.Errorf("the program %q of a %s job is not an absolute path", argv[0], m)}
		}
		return runExe(ctx, cfg, m, argv[0], argv, dir, keep)
	}
	exe, err := lookPath(cfg.BinDir, argv[0])
	if err != nil {
		return procResult{exitCode: -1, err: err}
	}
	return runExe(ctx, cfg, m, exe, argv, dir, keep)
}

// runExe is runProcKeeping for a program whose absolute path is already known.
func runExe(ctx context.Context, cfg *Config, m worker.Manager, exe string, argv []string, dir string, keep int) procResult {
	stdout := newTailBuffer(worker.MaxStreamTail)
	stderr := newMarkedTailBuffer(worker.MaxStreamTail, releaseAgeMarker)
	head := &headBuffer{max: keep}
	var out io.Writer = stdout
	if keep > 0 {
		out = io.MultiWriter(stdout, head)
	}
	cmd := &exec.Cmd{
		Path:        exe,
		Args:        argv,
		Dir:         dir,
		Env:         cfg.childEnv(m),
		Stdout:      out,
		Stderr:      stderr,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
		WaitDelay:   3 * time.Second,
	}
	res := runCmd(ctx, cmd)
	res.stdout, res.stderr = stdout.String(), stderr.String()
	if keep > 0 {
		res.head = []byte(sanitize(string(head.buf)))
	}
	res.truncated = stdout.truncated || stderr.truncated
	res.releaseAge = stderr.found
	return res
}

// runCmd starts cmd, which has its own process group, and waits for it. When
// ctx ends, or after the child exits, the whole group is killed. The result has
// the exit code, whether the context ended first and the error of starting or
// waiting for the program; the output is the caller's.
func runCmd(ctx context.Context, cmd *exec.Cmd) procResult {
	res := procResult{}
	if err := cmd.Start(); err != nil {
		res.exitCode = -1
		res.err = err
		return res
	}
	pgid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		res.timedOut = true
		waitErr = <-done
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	reapOrphans()

	res.exitCode = cmd.ProcessState.ExitCode()
	var exitErr *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exitErr) && !errors.Is(waitErr, exec.ErrWaitDelay) {
		res.err = waitErr
	}
	return res
}

// reapOrphans collects exited descendants that were re-parented to this
// process. It only acts as the container's first process; anywhere else it
// could take the exit status of a child that belongs to someone else.
func reapOrphans() {
	if os.Getpid() != 1 {
		return
	}
	for {
		pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return
		}
	}
}
