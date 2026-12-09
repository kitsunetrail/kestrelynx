//go:build unix

package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// apkEnv is an env whose apk is a script that prints its command line and the
// files of the root it was given; a name of "big" makes it print more than the
// limit to its standard output, "bigerr" to its standard error, and "fail" makes
// it exit with 1.
func apkEnv(t *testing.T, version string, steps ...worker.Step) (*env, *worker.Job) {
	t.Helper()
	e := newEnv(t)
	script := filepath.Join(t.TempDir(), "apk")
	e.write(script, `#!/bin/sh
if [ "$1" = "--version" ]; then echo "`+version+`"; exit 0; fi
root="$2"
echo "args: $*"
cat "$root/lib/apk/db/installed" "$root/etc/apk/world"
case "$*" in
  *big*) head -c 2000000 /dev/zero | tr '\0' 'x' ;;
esac
case "$*" in
  *bigerr*) head -c 100000 /dev/zero | tr '\0' 'y' >&2 ;;
  *fail*) echo "ERROR: unable to select" >&2; exit 1 ;;
esac
echo "done" >&2
`)
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	old := worker.ApkPath
	worker.ApkPath = script
	t.Cleanup(func() { worker.ApkPath = old })

	files := map[string]string{"installed": "P:a\nV:1\n\n", "world": "a\n", "world_del": "a\nb\n"}
	job := &worker.Job{
		Protocol: worker.ProtocolVersion, Manager: worker.ManagerApk, Runtime: testRuntime("apk3"),
		DeadlineSeconds: 30, Steps: steps,
	}
	need := map[string]bool{"installed": true}
	for _, st := range steps {
		need[map[worker.Op]string{worker.OpApkSimulateAdd: "world", worker.OpApkSimulateDel: "world_del"}[st.Op]] = true
	}
	for _, name := range []string{"installed", "world", "world_del"} {
		if !need[name] {
			continue
		}
		e.write(filepath.Join(e.cfg.WorkDir, "src", name), files[name])
		role, _ := worker.ApkInputRole(name)
		job.Inputs = append(job.Inputs, worker.Input{Path: name, Size: int64(len(files[name])), SHA256: sum(files[name]), Role: role})
	}
	return e, job
}

func apkStep(id string, op worker.Op, names ...string) worker.Step {
	s := worker.Step{ID: id, Op: op}
	for _, n := range names {
		s.Packages = append(s.Packages, worker.Package{Name: n})
	}
	return s
}

func TestApkStepsReturnTheWholeOutput(t *testing.T) {
	e, job := apkEnv(t, "apk-tools 3.0.9-r0, compiled for x86_64.",
		apkStep("add", worker.OpApkSimulateAdd, "b"), apkStep("del", worker.OpApkSimulateDel, "a", "c"))
	res, err := e.run(job)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != worker.StatusCompleted || len(res.Steps) != 2 || res.ToolVersion != "apk-tools 3.0.9-r0, compiled for x86_64." {
		t.Fatalf("%+v", res)
	}
	root := func(op worker.Op) string { return worker.ApkRoot(e.cfg.TmpDir, op) }
	wantAdd := "args: --root " + root(worker.OpApkSimulateAdd) + " --no-network --simulate add b\nP:a\nV:1\n\na\n"
	wantDel := "args: --root " + root(worker.OpApkSimulateDel) + " --no-network --simulate del a c\nP:a\nV:1\n\na\nb\n"
	if got := e.read("steps", "add", worker.ApkStdoutName); got != wantAdd {
		t.Errorf("add printed %q, want %q", got, wantAdd)
	}
	if got := e.read("steps", "del", worker.ApkStdoutName); got != wantDel {
		t.Errorf("del printed %q, want %q", got, wantDel)
	}
	if got := e.read("steps", "del", worker.ApkStderrName); got != "done\n" {
		t.Errorf("stderr %q", got)
	}
	if _, err := os.Stat(filepath.Join(e.cfg.TmpDir, worker.ApkRootDirName)); !os.IsNotExist(err) {
		t.Errorf("the roots are left behind: %v", err)
	}
	if len(res.Final) != 0 {
		t.Errorf("final %v", res.Final)
	}
	// The result reads back through the decoder of the main process, which
	// compares the command line with the one of the job in the container: the
	// program here runs with another temporary directory, so only the shape is
	// checked.
	if _, err := worker.DecodeApkResult(*job, e.stdout.Bytes()); err == nil || !strings.Contains(err.Error(), "command line") {
		t.Errorf("DecodeApkResult: %v", err)
	}
}

func TestApkFailedStepKeepsItsOutput(t *testing.T) {
	e, job := apkEnv(t, "apk-tools 3.0.9-r0, compiled for x86_64.", apkStep("del", worker.OpApkSimulateDel, "fail"))
	res, err := e.run(job)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != worker.StatusStepFailed || res.Steps[0].ExitCode != 1 || res.Steps[0].OutputTruncated {
		t.Fatalf("%+v", res)
	}
	if got := e.read("steps", "del", worker.ApkStderrName); got != "ERROR: unable to select\n" {
		t.Errorf("stderr %q", got)
	}
}

func TestApkOutputOverTheLimitFails(t *testing.T) {
	for _, name := range []string{"big", "bigerr"} {
		t.Run(name, func(t *testing.T) {
			// bigerr prints 100000 bytes to standard error, over its 64KiB; big
			// prints 2000000 to standard output, over its 1MiB.
			e, job := apkEnv(t, "apk-tools 3.0.9-r0, compiled for x86_64.", apkStep("del", worker.OpApkSimulateDel, name))
			res, err := e.run(job)
			if err != nil {
				t.Fatal(err)
			}
			s := res.Steps[0]
			if res.Status != worker.StatusStepFailed || !s.OutputTruncated || s.Reason != worker.ReasonOutputOverLimit || s.TimedOut || len(s.Outputs) != 0 {
				t.Fatalf("%+v", res)
			}
			for n := range e.files {
				if strings.HasPrefix(n, worker.StepsDir+"/") {
					t.Errorf("the result holds %s", n)
				}
			}
		})
	}
}

func TestApkOfAnotherSeriesIsRefused(t *testing.T) {
	e, job := apkEnv(t, "apk-tools 2.14.13, compiled for x86_64.", apkStep("del", worker.OpApkSimulateDel, "a"))
	res, err := e.run(job)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != worker.StatusEnvironmentRejected || len(res.Steps) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestFullBufferStopsTheWriter(t *testing.T) {
	stopped := 0
	b := &fullBuffer{max: 4, cancel: func() { stopped++ }}
	b.Write([]byte("abc"))
	b.Write([]byte("de"))
	b.Write([]byte("f"))
	if string(b.buf) != "abcd" || !b.over || stopped != 1 {
		t.Errorf("%q over %v stopped %d", b.buf, b.over, stopped)
	}
}
