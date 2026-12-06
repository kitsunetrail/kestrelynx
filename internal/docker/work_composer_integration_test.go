//go:build unix

package docker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"github.com/kitsunetrail/kestrelynx/internal/worker/runner"
)

// These tests run composer.update through the work program in the official
// composer image the runtime table pins, in a real Docker container with a
// read-only root, with the real index of Packagist. They run only when
// KESTRELYNX_DOCKER_IT=1.

// composerLock is the part of a composer.lock the tests read.
type composerLock struct {
	ContentHash      string `json:"content-hash"`
	PluginAPIVersion string `json:"plugin-api-version"`
	Packages         []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"packages"`
}

func (l composerLock) versions() map[string]string {
	out := map[string]string{}
	for _, p := range l.Packages {
		out[p.Name] = p.Version
	}
	return out
}

func parseComposerLock(t *testing.T, data []byte) composerLock {
	t.Helper()
	var l composerLock
	if err := json.Unmarshal(data, &l); err != nil {
		t.Fatalf("composer.lock: %v\n%s", err, data)
	}
	return l
}

func TestIntegrationComposerUpdate(t *testing.T) {
	if os.Getenv("KESTRELYNX_DOCKER_IT") != "1" {
		t.Skip("set KESTRELYNX_DOCKER_IT=1 to run against a real Docker daemon")
	}
	if testing.Short() {
		t.Skip("uses packagist.org")
	}
	sock := os.Getenv("KESTRELYNX_DOCKER_SOCK")
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	goarch := runtime.GOARCH
	program := filepath.Join(t.TempDir(), "kestrelynx-worker")
	build := exec.Command("go", "build", "-trimpath", "-tags", "kestrelynx_worker", "-o", program, "./cmd/kestrelynx-worker")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the work program: %v\n%s", err, out)
	}
	programBytes, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	instance := hex.EncodeToString(b[:])

	spec, ok := worker.LookupRuntime("composer2")
	if !ok || !spec.HasImage() || spec.Kind != worker.KindComposer {
		t.Fatal("no composer2 row with an image in the table")
	}
	var cover []string
	for _, p := range spec.CoveredPaths {
		if !slices.Contains([]string{"/tmp", "/var/tmp", "/run/lock", "/go"}, p) {
			cover = append(cover, p)
		}
	}
	wc, err := NewWork(sock, WorkConfig{
		Image: spec.ImageRef(), Platform: "linux/" + goarch,
		ExpectEnv:      map[string]string{spec.VersionEnv(): spec.Version},
		CoverPaths:     cover,
		ReadOnlyRoot:   true,
		Entrypoint:     []string{worker.ProgramPath, "run", worker.JobFile},
		Env:            []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + worker.HomeDir},
		AllowedEnvKeys: []string{"PATH", "HOME"}, InstanceID: instance,
		Limits: TransferLimits{
			MaxInputBytes: 8 << 20, MaxInputTarBytes: 128 << 20, MaxInputFiles: 8, MaxInputPathBytes: worker.MaxInputPathBytes,
			MaxToolBytes: worker.MaxToolArchiveBytes, MaxProgramBytes: 16 << 20, LogMaxBytes: 8 << 20, MaxStdoutBytes: 8 << 20,
		},
		PullTimeout: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	set := NewWorkSet()
	if err := set.Add(spec.ID, wc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := set.CleanupStale(context.Background()); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	// The container the jobs run in has a read-only root and the job user; the
	// program checks both again from inside (it rejects a job whose container
	// does not match), and RunJob checks the created container against this
	// body.
	body := wc.buildCreateBody("probe", gradleResources())
	if !body.Host.ReadonlyRootfs || body.User != "10001:10001" {
		t.Fatalf("the container is made with read-only root %v and user %q", body.Host.ReadonlyRootfs, body.User)
	}

	composerJSON, err := os.ReadFile(filepath.Join("testdata", "composer", "composer.json"))
	if err != nil {
		t.Fatal(err)
	}
	lockBefore, err := os.ReadFile(filepath.Join("testdata", "composer", "composer.lock"))
	if err != nil {
		t.Fatal(err)
	}
	before := parseComposerLock(t, lockBefore)
	if v := before.versions(); v["monolog/monolog"] != "3.0.0" || v["symfony/polyfill-mbstring"] != "v1.27.0" || v["psr/log"] == "" {
		t.Fatalf("the lock of the project holds %v", v)
	}
	if before.PluginAPIVersion != spec.ComposerPluginAPI {
		t.Fatalf("the lock has the plugin API %s, the row %s", before.PluginAPIVersion, spec.ComposerPluginAPI)
	}
	project := map[string][]byte{"composer.json": composerJSON, "composer.lock": lockBefore}

	// run sends the job and returns the files of the result and the result.
	run := func(t *testing.T, id string, pkgs []worker.Package) (map[string][]byte, worker.Result, JobResult) {
		t.Helper()
		job := worker.Job{
			Protocol: worker.ProtocolVersion, Manager: worker.ManagerComposer, Runtime: spec.JobRuntime(),
			DeadlineSeconds: 330, StepTimeoutSeconds: 300,
			Steps: []worker.Step{{ID: "update", Op: worker.OpComposerUpdate, Packages: pkgs}},
		}
		inputs := []InputFile{{Path: worker.ProgramInputPath, Content: programBytes, Kind: KindProgram, Executable: true}}
		for _, f := range []struct{ path, role string }{{"composer.lock", worker.RoleLockfile}, {"composer.json", worker.RoleManifest}} {
			data := project[f.path]
			sum := sha256.Sum256(data)
			job.Inputs = append(job.Inputs, worker.Input{Path: f.path, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Role: f.role})
			job.Outputs = append(job.Outputs, f.path)
			inputs = append(inputs, InputFile{Path: worker.SrcDirName + "/" + f.path, Content: data})
		}
		if err := job.Validate(); err != nil {
			t.Fatal(err)
		}
		if err := worker.CheckJobRuntime(job); err != nil {
			t.Fatal(err)
		}
		jobJSON, err := json.Marshal(job)
		if err != nil {
			t.Fatal(err)
		}
		res, err := set.RunJob(context.Background(), JobSpec{
			JobID: "it-composer-" + id, Runtime: spec.ID, Timeout: 6 * time.Minute,
			Inputs: append(inputs, InputFile{Path: "job.json", Content: jobJSON}), Resources: gradleResources(),
		})
		if err != nil {
			t.Fatalf("RunJob: %v", err)
		}
		files, derr := worker.DecodeResult(res.Stdout, worker.DefaultResultLimits())
		if derr != nil {
			t.Fatalf("exit %d, stdout %q: %v", res.ExitCode, clip(res.Stdout), derr)
		}
		var result worker.Result
		if err := json.Unmarshal(files[worker.ResultName], &result); err != nil {
			t.Fatal(err)
		}
		return files, result, res
	}
	flags := []string{
		"--with-dependencies", "--minimal-changes", "--no-install", "--no-scripts", "--no-plugins",
		"--no-interaction", "--no-audit", "--no-progress", "--ignore-platform-req=ext-*",
	}
	// requireOnlyTheTwoFiles requires that nothing but the two inputs came
	// back, under final/ and under the directory of the step.
	requireOnlyTheTwoFiles := func(t *testing.T, files map[string][]byte) {
		t.Helper()
		for name := range files {
			switch name {
			case worker.ResultName, "final/composer.lock", "final/composer.json", "steps/update/composer.lock", "steps/update/composer.json":
			default:
				t.Errorf("the result holds %s", name)
			}
		}
	}

	passed := false
	volumesBefore := dockerVolumes(t)
	t.Run("one package moves and its dependency stays", func(t *testing.T) {
		pkgs := []worker.Package{{Name: "monolog/monolog", Version: "3.8.0"}}
		files, result, res := run(t, "one", pkgs)
		if res.ExitCode != 0 || result.Status != worker.StatusCompleted {
			t.Fatalf("exit %d, result %+v", res.ExitCode, result)
		}
		if len(result.Steps) != 1 || result.Steps[0].ExitCode != 0 {
			t.Fatalf("steps %+v", result.Steps)
		}
		want := append([]string{worker.ComposerPHPPath, worker.ComposerPath, "update", "monolog/monolog:3.8.0"}, flags...)
		if !slices.Equal(result.Steps[0].Argv, want) {
			t.Errorf("the step ran %q, want %q", result.Steps[0].Argv, want)
		}
		for _, name := range []string{"final/composer.lock", "steps/update/composer.lock"} {
			after := parseComposerLock(t, files[name])
			v := after.versions()
			if v["monolog/monolog"] != "3.8.0" {
				t.Errorf("%s holds monolog %q", name, v["monolog/monolog"])
			}
			// Only what the update needed moved.
			if v["symfony/polyfill-mbstring"] != "v1.27.0" || v["psr/log"] != before.versions()["psr/log"] {
				t.Errorf("%s moved a package that was not named: %v", name, v)
			}
			if after.ContentHash != before.ContentHash || after.PluginAPIVersion != spec.ComposerPluginAPI {
				t.Errorf("%s: content hash %s (was %s), plugin API %s", name, after.ContentHash, before.ContentHash, after.PluginAPIVersion)
			}
		}
		// composer.json comes back byte for byte, and nothing else is returned.
		for _, name := range []string{"final/composer.json", "steps/update/composer.json"} {
			if got, ok := files[name]; !ok || string(got) != string(composerJSON) {
				t.Errorf("%s came back as %q (present: %v)", name, got, ok)
			}
		}
		requireOnlyTheTwoFiles(t, files)
		t.Logf("%dms, stderr %q", result.Steps[0].DurationMS, result.Steps[0].Stderr)
		passed = !t.Failed()
	})
	// Targets that cannot be resolved: a version outside the project's own
	// requirement, a version Packagist does not have, and a version that
	// monolog, which the lock keeps, cannot live with.
	for i, c := range []struct {
		name string
		pkg  worker.Package
	}{
		{"a version outside the requirement of the project", worker.Package{Name: "monolog/monolog", Version: "2.9.3"}},
		{"a version that does not exist", worker.Package{Name: "monolog/monolog", Version: "3.99.99"}},
		{"a version that a package of the lock cannot live with", worker.Package{Name: "psr/log", Version: "1.1.4"}},
	} {
		t.Run("a target that cannot be resolved: "+c.name, func(t *testing.T) {
			files, result, res := run(t, "fail"+strconv.Itoa(i), []worker.Package{c.pkg})
			if result.Status != worker.StatusStepFailed || len(result.Steps) != 1 || result.Steps[0].ExitCode == 0 {
				t.Fatalf("exit %d, result %+v", res.ExitCode, result)
			}
			if result.Steps[0].Stderr == "" && result.Steps[0].Stdout == "" {
				t.Error("the failed step says nothing")
			}
			// Nothing is returned for a failed step: the lock the main process
			// has is the one it sent.
			for name := range files {
				if name != worker.ResultName {
					t.Errorf("the result of a failed step holds %s", name)
				}
			}
			t.Logf("stderr %q", result.Steps[0].Stderr)
		})
	}
	t.Run("two packages in one step", func(t *testing.T) {
		pkgs := []worker.Package{{Name: "monolog/monolog", Version: "3.8.0"}, {Name: "symfony/polyfill-mbstring", Version: "v1.31.0"}}
		files, result, res := run(t, "two", pkgs)
		if res.ExitCode != 0 || result.Status != worker.StatusCompleted || len(result.Steps) != 1 || result.Steps[0].ExitCode != 0 {
			t.Fatalf("exit %d, result %+v", res.ExitCode, result)
		}
		want := append([]string{worker.ComposerPHPPath, worker.ComposerPath, "update", "monolog/monolog:3.8.0", "symfony/polyfill-mbstring:v1.31.0"}, flags...)
		if !slices.Equal(result.Steps[0].Argv, want) {
			t.Errorf("the step ran %q, want %q", result.Steps[0].Argv, want)
		}
		v := parseComposerLock(t, files["final/composer.lock"]).versions()
		if v["monolog/monolog"] != "3.8.0" || v["symfony/polyfill-mbstring"] != "v1.31.0" {
			t.Errorf("the final lock holds %v", v)
		}
		if got := files["final/composer.json"]; string(got) != string(composerJSON) {
			t.Errorf("composer.json came back as %q", got)
		}
		requireOnlyTheTwoFiles(t, files)
	})
	assertNoLeftovers(t, wc)
	// The volume of /work went with each container.
	if after := dockerVolumes(t); !slices.Equal(after, volumesBefore) {
		t.Errorf("volumes before %v, after %v", volumesBefore, after)
	}
	// The table update records the runtime that was run and passed, and no
	// other, as tested: the id is added to the file of the other tests.
	if path := os.Getenv("KESTRELYNX_IT_TESTED_RUNTIMES"); path != "" && !t.Failed() && passed {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(spec.ID + "\n"); err != nil {
			t.Fatal(err)
		}
	}
}

// TestIntegrationComposerProbeReportsTheRow runs the check script of the
// program in the composer image and requires it to print the versions the row
// records.
func TestIntegrationComposerProbeReportsTheRow(t *testing.T) {
	if os.Getenv("KESTRELYNX_DOCKER_IT") != "1" {
		t.Skip("set KESTRELYNX_DOCKER_IT=1 to run against a real Docker daemon")
	}
	spec, ok := worker.LookupRuntime("composer2")
	if !ok || !spec.HasImage() {
		t.Fatal("no composer2 row with an image in the table")
	}
	out, err := exec.Command("docker", "run", "--rm", "--network", "none", "--entrypoint", worker.ComposerPHPPath, spec.ImageRef(),
		"-r", runner.ComposerProbeScript(), worker.ComposerPath).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "php=" + spec.PHP + "\ncomposer=" + spec.Version + "\nplugin_api=" + spec.ComposerPluginAPI + "\nruntime_api=" + spec.ComposerRuntimeAPI + "\n"
	if string(out) != want {
		t.Errorf("the probe printed %q, want %q", out, want)
	}
	// The version line of the command itself.
	out, err = exec.Command("docker", "run", "--rm", "--network", "none", "--entrypoint", worker.ComposerPHPPath, spec.ImageRef(),
		worker.ComposerPath, "--version", "--no-ansi").Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "\nComposer version "+spec.Version+" ") && !strings.HasPrefix(string(out), "Composer version "+spec.Version+" ") {
		t.Errorf("composer --version printed %q", out)
	}
}
