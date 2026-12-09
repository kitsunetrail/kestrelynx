package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/workexec"
)

func TestValidApkNameAgreesWithApkremoval(t *testing.T) {
	cases := []string{
		"", "a", "A9", "ca-certificates-bundle", "libstdc++", "py3-foo_bar.baz", "-a", "+a", ".a", "_a", "a b", "a;b", "a/b", "a$b", "a\nb",
		"x.apk", "a.apk.b", "apk", "zlib.apkg", strings.Repeat("a", 128), strings.Repeat("a", 129), "é", "a\x00",
	}
	for _, n := range cases {
		if got, want := ValidApkName(n), apkremoval.ValidName(n); got != want {
			t.Errorf("ValidApkName(%q) = %v, apkremoval says %v", n, got, want)
		}
	}
}

func apkTestRuntime(t *testing.T) RuntimeSpec {
	t.Helper()
	spec, ok := ApkRuntime(Runtimes(), 3)
	if !ok {
		t.Fatal("no apk3 row")
	}
	return spec
}

func apkTestJob(t *testing.T, steps ...ApkStep) (Job, map[string][]byte) {
	t.Helper()
	job, files, err := NewApkJob(ApkRun{
		Runtime: apkTestRuntime(t), Steps: steps,
		Files: ApkFiles{Installed: []byte("P:a\n\n"), World: []byte("a\n"), WorldDel: []byte("a\nb\n")},
	}, 60)
	if err != nil {
		t.Fatal(err)
	}
	if err := job.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := CheckJobRuntime(job); err != nil {
		t.Fatal(err)
	}
	return job, files
}

func TestApkRuntimePicksTheRowBySeries(t *testing.T) {
	for _, c := range []struct {
		major int
		id    string
	}{{2, "apk2"}, {3, "apk3"}} {
		r, ok := ApkRuntime(Runtimes(), c.major)
		if !ok || r.ID != c.id || r.Kind != KindApk || !r.HasImage() || r.Image != "alpine" {
			t.Errorf("major %d: %+v %v", c.major, r, ok)
		}
	}
	for _, m := range []int{0, 1, 4} {
		if _, ok := ApkRuntime(Runtimes(), m); ok {
			t.Errorf("major %d found a row", m)
		}
	}
	if _, ok := ApkRuntime(nil, 3); ok {
		t.Error("an empty table has a row")
	}
}

func TestApkJobValidation(t *testing.T) {
	job, _ := apkTestJob(t, ApkStep{ID: "add", Op: OpApkSimulateAdd, Names: []string{"b"}}, ApkStep{ID: "del", Op: OpApkSimulateDel, Names: []string{"a"}})
	argv, err := Argv(job, job.Steps[1])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/sbin/apk", "--root", "/tmp/kestrelynx-apk/del", "--no-network", "--simulate", "del", "a"}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Errorf("argv %q", argv)
	}
	// A del-only job needs no world file.
	delOnly, _ := apkTestJob(t, ApkStep{ID: "del", Op: OpApkSimulateDel, Names: []string{"a"}})
	if len(delOnly.Inputs) != 2 {
		t.Errorf("inputs %+v", delOnly.Inputs)
	}
	mut := func(name string, f func(j *Job), want string) {
		t.Run(name, func(t *testing.T) {
			j, _ := apkTestJob(t, ApkStep{ID: "add", Op: OpApkSimulateAdd, Names: []string{"b"}})
			f(&j)
			err := j.Validate()
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%v, want %q", err, want)
			}
		})
	}
	mut("a name with a dash first", func(j *Job) { j.Steps[0].Packages[0].Name = "-x" }, "refused")
	mut("a .apk name", func(j *Job) { j.Steps[0].Packages[0].Name = "a.apk" }, "invalid package name")
	mut("a version", func(j *Job) { j.Steps[0].Packages[0].Version = "1" }, "without versions")
	mut("no names", func(j *Job) { j.Steps[0].Packages = nil }, "needs packages")
	mut("too many names", func(j *Job) {
		j.Steps[0].Packages = nil
		for i := 0; i <= MaxApkNames; i++ {
			j.Steps[0].Packages = append(j.Steps[0].Packages, Package{Name: "p" + strings.Repeat("a", i%5) + string(rune('a'+i/26)) + string(rune('a'+i%26))})
		}
	}, "at most")
	mut("a scratch step", func(j *Job) { j.Steps[0].Scratch = true }, "scratch")
	mut("an output", func(j *Job) { j.Outputs = []string{"installed"} }, "not collectable")
	mut("a missing world", func(j *Job) { j.Inputs = j.Inputs[:1] }, "missing")
	mut("an unused input", func(j *Job) {
		j.Inputs = append(j.Inputs, Input{Path: ApkWorldDelName, SHA256: EmptySHA256, Role: RoleApkWorldDel})
	}, "not used")
	mut("a wrong role", func(j *Job) { j.Inputs[0].Role = RoleApkWorld }, "role")
	mut("a big world", func(j *Job) { j.Inputs[1].Size = MaxApkWorldBytes + 1 }, "size")
	mut("a big installed", func(j *Job) { j.Inputs[0].Size = MaxApkInstalledBytes + 1 }, "size")
	mut("another op", func(j *Job) { j.Steps[0].Op = OpNpmRelock; j.Inputs = j.Inputs[:1] }, "does not belong")
	mut("a tool", func(j *Job) { j.Tool = &Tool{Name: ManagerApk} }, "takes no tool")
	mut("a replacement", func(j *Job) { j.Replacements = []Input{{Path: "world", SHA256: EmptySHA256}} }, "no lockfile")
	mut("another runtime", func(j *Job) { j.Runtime.ID = "node24" }, "is not one")
}

// apkResultBlock makes the block a container would print for job, with the
// outputs of each step.
func apkResultBlock(t *testing.T, job Job, out map[string][2]string, edit func(r *Result, files map[string][]byte)) []byte {
	t.Helper()
	r := Result{Protocol: ProtocolVersion, Status: StatusCompleted, Manager: ManagerApk, ToolVersion: "apk-tools 3.0.9-r0, compiled for x86_64."}
	files := map[string][]byte{}
	for _, s := range job.Steps {
		argv, err := Argv(job, s)
		if err != nil {
			t.Fatal(err)
		}
		sr := StepResult{ID: s.ID, Op: s.Op, Argv: argv}
		for i, name := range []string{ApkStdoutName, ApkStderrName} {
			data := []byte(out[s.ID][i])
			sum := sha256.Sum256(data)
			files[StepsDir+"/"+s.ID+"/"+name] = data
			sr.Outputs = append(sr.Outputs, OutputFile{Path: name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])})
		}
		r.Steps = append(r.Steps, sr)
	}
	if edit != nil {
		edit(&r, files)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	files[ResultName] = raw
	block, err := EncodeResult(files)
	if err != nil {
		t.Fatal(err)
	}
	return block
}

func TestDecodeApkResult(t *testing.T) {
	job, _ := apkTestJob(t, ApkStep{ID: "add", Op: OpApkSimulateAdd, Names: []string{"b"}}, ApkStep{ID: "del", Op: OpApkSimulateDel, Names: []string{"a"}})
	out := map[string][2]string{"add": {"(1/1) Installing b\n", ""}, "del": {"(1/1) Purging a\n", "warn\n"}}
	res, err := DecodeApkResult(job, apkResultBlock(t, job, out, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete(2) || res.ToolVersion != "apk-tools 3.0.9-r0, compiled for x86_64." ||
		string(res.Steps[0].Stdout) != out["add"][0] || string(res.Steps[1].Stdout) != out["del"][0] || string(res.Steps[1].Stderr) != "warn\n" {
		t.Errorf("%+v", res)
	}
	for name, edit := range map[string]func(r *Result, files map[string][]byte){
		"another command line": func(r *Result, _ map[string][]byte) { r.Steps[0].Argv = append(r.Steps[0].Argv, "x") },
		"a changed file":       func(_ *Result, f map[string][]byte) { f[StepsDir+"/del/"+ApkStdoutName] = []byte("other") },
		"an extra file":        func(_ *Result, f map[string][]byte) { f["final/installed"] = []byte("x") },
		"a missing step": func(r *Result, _ map[string][]byte) {
			r.Steps = r.Steps[:1]
		},
		"another step": func(r *Result, _ map[string][]byte) { r.Steps[0].ID = "x" },
		"a final file": func(r *Result, _ map[string][]byte) { r.Final = []OutputFile{{Path: "installed"}} },
	} {
		if _, err := DecodeApkResult(job, apkResultBlock(t, job, out, edit)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A step cut at the limit returns no file and says so.
	cut := func(r *Result, f map[string][]byte) {
		r.Status = StatusStepFailed
		r.Steps = r.Steps[:1]
		r.Steps[0].Outputs, r.Steps[0].OutputTruncated, r.Steps[0].Reason = nil, true, ReasonOutputOverLimit
		for n := range f {
			delete(f, n)
		}
	}
	res, err = DecodeApkResult(job, apkResultBlock(t, job, out, cut))
	if err != nil {
		t.Fatal(err)
	}
	if res.Complete(2) || !res.Steps[0].Truncated || res.Steps[0].Stdout != nil {
		t.Errorf("%+v", res)
	}
}

type fakeApkWork struct {
	spec workexec.JobSpec
	res  workexec.JobResult
	err  error
}

func (f *fakeApkWork) RunJob(_ context.Context, spec workexec.JobSpec) (workexec.JobResult, error) {
	f.spec = spec
	return f.res, f.err
}

func TestRunApk(t *testing.T) {
	run := ApkRun{
		Runtime: apkTestRuntime(t), Program: []byte("program"), JobID: "apk-1", Timeout: 2 * time.Minute,
		Files: ApkFiles{Installed: []byte("P:a\n\n"), World: []byte("a\n"), WorldDel: []byte("a\nb\n")},
		Steps: []ApkStep{{ID: "del", Op: OpApkSimulateDel, Names: []string{"a"}}},
	}
	job, _ := apkTestJob(t, run.Steps...)
	block := apkResultBlock(t, job, map[string][2]string{"del": {"x\n", ""}}, nil)
	f := &fakeApkWork{res: workexec.JobResult{Stdout: block}}
	res, err := RunApk(context.Background(), f, run)
	if err != nil || !res.Complete(1) {
		t.Fatalf("%+v %v", res, err)
	}
	paths := []string{}
	for _, in := range f.spec.Inputs {
		paths = append(paths, in.Path)
	}
	if f.spec.Runtime != "apk3" || strings.Join(paths, " ") != "job.json bin/kestrelynx-worker src/installed src/world_del" {
		t.Errorf("runtime %q inputs %v", f.spec.Runtime, paths)
	}
	var sent Job
	if err := json.Unmarshal(f.spec.Inputs[0].Content, &sent); err != nil || sent.DeadlineSeconds != 90 {
		t.Errorf("deadline %d: %v", sent.DeadlineSeconds, err)
	}
	// A result that is not the job's is invalid; an executor's error comes through.
	f.res.Stdout = []byte("garbage")
	if _, err := RunApk(context.Background(), f, run); !errors.Is(err, workexec.ErrResultInvalid) {
		t.Errorf("garbage: %v", err)
	}
	f.err = &workexec.Unavailable{Reason: "x"}
	var un *workexec.Unavailable
	if _, err := RunApk(context.Background(), f, run); !errors.As(err, &un) {
		t.Errorf("unavailable: %v", err)
	}
	f.err, f.res.ExitCode = nil, 3
	if _, err := RunApk(context.Background(), f, run); err == nil {
		t.Error("an exit code of 3 was accepted")
	}
	run.Files.WorldDel = nil
	if _, err := RunApk(context.Background(), f, run); err == nil {
		t.Error("a job without its world file was run")
	}
}
