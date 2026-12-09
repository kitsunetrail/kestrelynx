//go:build unix

package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// fullBuffer keeps everything written to it up to max bytes. A write that goes
// over max is dropped from there on, over is set and cancel, when set, is
// called once so that the program that writes is stopped.
type fullBuffer struct {
	max    int
	buf    []byte
	over   bool
	cancel func()
}

func (b *fullBuffer) Write(p []byte) (int, error) {
	if room := b.max - len(b.buf); len(p) <= room {
		b.buf = append(b.buf, p...)
		return len(p), nil
	} else if room > 0 {
		b.buf = append(b.buf, p[:room]...)
	}
	if !b.over {
		b.over = true
		if b.cancel != nil {
			b.cancel()
		}
	}
	return len(p), nil
}

// checkApk requires the apk of the image to be there as a regular file the job
// user cannot write.
func (c *Config) checkApk(spec worker.RuntimeSpec) error {
	if err := checkNotWritableByJobUser(worker.ApkPath, c.Environment.SelfCheck.UID); err != nil {
		return fmt.Errorf("the %s program %s: %w", spec.Label(), worker.ApkPath, err)
	}
	if c.Environment.SelfCheck.Kubernetes != nil {
		// A container of a Docker host is made without a network. A Pod
		// always has one, and a policy of its namespace keeps it from being
		// used only where the cluster enforces policies. So the job takes
		// the network from itself before apk is given anything to read: no
		// process it starts from here on can make a socket of the internet.
		if err := apkDenyNetwork(); err != nil {
			return fmt.Errorf("the job could not give up the network: %w", err)
		}
	}
	return nil
}

// apkDenyNetwork is denyNetwork, replaceable in tests.
var apkDenyNetwork = denyNetwork

// apkVersionLine runs apk --version and returns its first line, after
// requiring it to be the line of an apk-tools of the series of the job's
// runtime ("apk-tools 3.0.9-r0, compiled for x86_64.").
func (c *Config) apkVersionLine(ctx context.Context, job *worker.Job) (string, error) {
	spec, ok := worker.RuntimeFromID(job.Runtime.ID)
	if !ok || spec.Kind != worker.KindApk {
		return "", fmt.Errorf("the runtime %q is not an apk runtime", job.Runtime.ID)
	}
	pr := runExe(ctx, c, job.Manager, worker.ApkPath, []string{"apk", "--version"}, c.TmpDir, 0)
	if pr.err != nil || pr.timedOut || pr.exitCode != 0 {
		return "", fmt.Errorf("apk --version did not report its version (exit %d)", pr.exitCode)
	}
	line, _, _ := strings.Cut(strings.TrimSpace(pr.stdout), "\n")
	rest, ok := strings.CutPrefix(line, "apk-tools ")
	if !ok || !strings.HasPrefix(rest, spec.Series+".") {
		return "", fmt.Errorf("apk --version reports %q, the job asks for apk-tools %s", clipVersion(line), spec.Series)
	}
	return line, nil
}

// makeApkRoot makes the root of a step, empty, below the temporary directory,
// and puts the installed file and the world file the op reads into it where
// apk looks for them. Nothing of the step before it stays: a root that is
// there is removed first.
func (c *Config) makeApkRoot(op worker.Op) (string, error) {
	root := worker.ApkRoot(c.TmpDir, op)
	if err := os.RemoveAll(root); err != nil {
		return "", err
	}
	for _, d := range []string{"lib/apk/db", "etc/apk"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			return "", err
		}
	}
	src := filepath.Join(c.WorkDir, worker.SrcDirName)
	world := worker.ApkWorldName
	if op == worker.OpApkSimulateDel {
		world = worker.ApkWorldDelName
	}
	for _, f := range []struct {
		name, dst string
		limit     int64
	}{
		{worker.ApkInstalledName, "lib/apk/db/installed", worker.MaxApkInstalledBytes},
		{world, "etc/apk/world", worker.MaxApkWorldBytes},
	} {
		if _, _, err := copyFile(filepath.Join(src, f.name), filepath.Join(root, f.dst), f.limit); err != nil {
			return "", fmt.Errorf("put %s in place: %w", f.name, err)
		}
	}
	return root, nil
}

// executeApk runs the steps of an apk job. Each step is one apk in simulation
// mode on a root made for it, and what it printed is returned whole, in the
// files of its directory of the result: a step that printed more than the
// limits fails and returns none of it. fail ends the result with a status.
func (c *Config) executeApk(ctx context.Context, interrupted <-chan struct{}, job *worker.Job, res *worker.Result,
	files map[string][]byte, fail func(worker.Status, string, ...any) *worker.Result) *worker.Result {
	version, err := c.apkVersionLine(ctx, job)
	if err != nil {
		return fail(worker.StatusEnvironmentRejected, "%v", err)
	}
	res.ToolVersion = sanitize(version)
	defer os.RemoveAll(filepath.Join(c.TmpDir, worker.ApkRootDirName))

	budget := int64(worker.MaxOutTotalBytes)
	for _, step := range job.Steps {
		root, err := c.makeApkRoot(step.Op)
		if err != nil {
			return fail(worker.StatusStepFailed, "step %q: make the root: %v", step.ID, err)
		}
		argv, err := worker.ApkArgv(root, step)
		if err != nil {
			return fail(worker.StatusInputRejected, "step %q: %v", step.ID, err)
		}
		stepCtx, stepCancel := ctx, context.CancelFunc(func() {})
		if job.StepTimeoutSeconds > 0 {
			stepCtx, stepCancel = context.WithTimeout(ctx, time.Duration(job.StepTimeoutSeconds)*time.Second)
		}
		runCtx, runCancel := context.WithCancel(stepCtx)
		stdout := &fullBuffer{max: worker.MaxApkStdoutBytes, cancel: runCancel}
		stderr := &fullBuffer{max: worker.MaxApkStderrBytes, cancel: runCancel}
		cmd := &exec.Cmd{
			Path: worker.ApkPath, Args: argv, Dir: c.TmpDir, Env: c.childEnv(job.Manager),
			Stdout: stdout, Stderr: stderr,
			SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
			WaitDelay:   3 * time.Second,
		}
		t0 := time.Now()
		pr := runCmd(runCtx, cmd)
		overflow := stdout.over || stderr.over
		timedOut := pr.timedOut && !overflow && stepCtx.Err() != nil
		runCancel()
		stepCancel()

		sr := worker.StepResult{
			ID: step.ID, Op: step.Op, Argv: argv, ExitCode: pr.exitCode,
			DurationMS: time.Since(t0).Milliseconds(), TimedOut: timedOut,
		}
		if pr.err != nil {
			sr.Error = sanitize(pr.err.Error())
		}
		res.Steps = append(res.Steps, sr)
		last := &res.Steps[len(res.Steps)-1]
		os.RemoveAll(root)

		select {
		case <-interrupted:
			return fail(worker.StatusStepFailed, "interrupted")
		default:
		}
		if overflow || int64(len(stdout.buf)+len(stderr.buf)) > budget {
			last.OutputTruncated, last.Reason = true, worker.ReasonOutputOverLimit
			return fail(worker.StatusStepFailed, "step %q printed more than the output the result holds", step.ID)
		}
		if timedOut {
			return fail(worker.StatusTimedOut, "step %q exceeded its time limit", step.ID)
		}
		if pr.err != nil {
			return fail(worker.StatusStepFailed, "step %q failed", step.ID)
		}
		budget -= int64(len(stdout.buf) + len(stderr.buf))
		dir := worker.StepsDir + "/" + step.ID + "/"
		for _, o := range []struct {
			name string
			data []byte
		}{{worker.ApkStdoutName, stdout.buf}, {worker.ApkStderrName, stderr.buf}} {
			data := append([]byte{}, o.data...)
			sum := sha256.Sum256(data)
			files[dir+o.name] = data
			last.Outputs = append(last.Outputs, worker.OutputFile{Path: o.name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
		}
		if pr.exitCode != 0 {
			return fail(worker.StatusStepFailed, "step %q failed with exit code %s", step.ID, strconv.Itoa(pr.exitCode))
		}
	}
	res.Status = worker.StatusCompleted
	return res
}
