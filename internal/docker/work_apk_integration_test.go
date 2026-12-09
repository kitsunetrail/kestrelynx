//go:build unix

package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// These tests run apk.simulate_add and apk.simulate_del through the work
// program in the official alpine images the runtime table pins, in a real
// Docker container with a read-only root and no network, on the apk databases
// of recorded cases, and compare what apk printed with the recording. They run
// only when KESTRELYNX_DOCKER_IT=1.

type apkCase struct {
	dir  string
	apk  int
	keep []string
	rem  []string
}

func loadApkCase(t *testing.T, name string) apkCase {
	t.Helper()
	dir := filepath.Join("..", "apkremoval", "testdata", "cases", name)
	var meta struct {
		APK string `json:"apk"`
	}
	var sel struct {
		Remove []string `json:"remove"`
		Keep   []string `json:"keep"`
	}
	for f, v := range map[string]any{"case.json": &meta, "selection.json": &sel} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
	}
	major := map[string]int{"2": 2, "3": 3}[meta.APK]
	if major == 0 {
		t.Fatalf("%s: apk %q", name, meta.APK)
	}
	return apkCase{dir: dir, apk: major, keep: sel.Keep, rem: sel.Remove}
}

// selection is the recorded selection of the case.
func (c apkCase) selection(t *testing.T) apkremoval.Selection {
	t.Helper()
	var sel struct {
		Remove  []string         `json:"remove"`
		Keep    []string         `json:"keep"`
		Removed []apkremoval.Ref `json:"removed"`
	}
	if err := json.Unmarshal(c.read(t, "selection.json"), &sel); err != nil {
		t.Fatal(err)
	}
	return apkremoval.Selection{Remove: sel.Remove, Keep: sel.Keep, Removed: sel.Removed}
}

func (c apkCase) read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(c.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// apkEvents are the lines of an apk output that name a package and its
// version, without the counter at their start: what is compared when the apk
// that ran is not the one of the recording.
func apkEvents(out []byte) []string {
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "(") {
			if _, rest, ok := strings.Cut(l, ") "); ok {
				l = rest
			}
		}
		lines = append(lines, l)
	}
	slices.Sort(lines)
	return lines
}

func TestIntegrationApkSimulate(t *testing.T) {
	if os.Getenv("KESTRELYNX_DOCKER_IT") != "1" {
		t.Skip("set KESTRELYNX_DOCKER_IT=1 to run against a real Docker daemon")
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

	set := NewWorkSet()
	clients := map[int]*WorkClient{}
	rows := map[int]worker.RuntimeSpec{}
	for _, major := range []int{2, 3} {
		spec, ok := worker.ApkRuntime(worker.Runtimes(), major)
		if !ok {
			t.Fatalf("no row for apk-tools %d with an image in the table", major)
		}
		var cover []string
		for _, p := range spec.CoveredPaths {
			if !slices.Contains([]string{"/tmp", "/var/tmp", "/run/lock", "/go"}, p) {
				cover = append(cover, p)
			}
		}
		wc, err := NewWork(sock, WorkConfig{
			Image: spec.ImageRef(), Platform: "linux/" + goarch,
			CoverPaths:     cover,
			ReadOnlyRoot:   true,
			NoNetwork:      true,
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
		if err := set.Add(spec.ID, wc); err != nil {
			t.Fatal(err)
		}
		clients[major], rows[major] = wc, spec
		// The container is made with no network, a read-only root and the job
		// user; RunJob checks the container the daemon made against this body
		// (the network mode among it) and fails the job when it differs.
		body := wc.buildCreateBody("probe", gradleResources())
		if body.Host.NetworkMode != "none" || !body.Host.ReadonlyRootfs || body.User != "10001:10001" {
			t.Fatalf("%s: network %q, read-only root %v, user %q", spec.ID, body.Host.NetworkMode, body.Host.ReadonlyRootfs, body.User)
		}
	}
	t.Cleanup(func() {
		if _, err := set.CleanupStale(context.Background()); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	// A client that is not asked for no network keeps the bridge.
	if plain := (&WorkClient{cfg: WorkConfig{}}).buildCreateBody("probe", gradleResources()); plain.Host.NetworkMode != "bridge" {
		t.Errorf("the default network is %q", plain.Host.NetworkMode)
	}

	passed := true
	volumesBefore := dockerVolumes(t)
	for _, name := range []string{"node24", "alpine322", "wolfi"} {
		t.Run(name, func(t *testing.T) {
			c := loadApkCase(t, name)
			spec := rows[c.apk]
			installed, world := c.read(t, "installed"), c.read(t, "world")
			steps := []worker.ApkStep{}
			if len(c.keep) > 0 {
				steps = append(steps, worker.ApkStep{ID: "add", Op: worker.OpApkSimulateAdd, Names: c.keep})
			}
			steps = append(steps, worker.ApkStep{ID: "del", Op: worker.OpApkSimulateDel, Names: c.rem})
			run := worker.ApkRun{
				Runtime: spec, Steps: steps, Program: programBytes, JobID: "it-apk-" + name, Timeout: worker.ApkJobTimeout, Resources: worker.ApkResources(),
				Files: worker.ApkFiles{Installed: installed, World: world, WorldDel: apkremoval.WorldWith(world, c.keep)},
			}
			res, err := worker.RunApk(context.Background(), set, run)
			if err != nil {
				passed = false
				t.Fatalf("RunApk: %v", err)
			}
			if res.Status != worker.StatusCompleted || !res.Complete(len(steps)) {
				passed = false
				t.Fatalf("result %+v", res)
			}
			want := strings.TrimSpace(string(c.read(t, "apk-version.out")))
			if res.ToolVersion == "" || !strings.HasPrefix(res.ToolVersion, "apk-tools "+string('0'+rune(c.apk))+".") {
				passed = false
				t.Errorf("the apk reports %q", res.ToolVersion)
			}
			sameApk := res.ToolVersion == want
			if !sameApk {
				t.Logf("the apk that ran is %q; the recording was made with %q", res.ToolVersion, want)
			}
			check := func(t *testing.T, step worker.ApkStepOutput, recorded string) {
				t.Helper()
				if step.ExitCode != 0 || len(step.Stderr) != 0 || step.Truncated || step.TimedOut {
					passed = false
					t.Errorf("exit %d, stderr %q, truncated %v", step.ExitCode, step.Stderr, step.Truncated)
				}
				rec := c.read(t, recorded)
				if sameApk {
					if !bytes.Equal(step.Stdout, rec) {
						passed = false
						t.Errorf("stdout differs from %s:\n%s\nrecorded:\n%s", recorded, step.Stdout, rec)
					}
					return
				}
				if !slices.Equal(apkEvents(step.Stdout), apkEvents(rec)) {
					passed = false
					t.Errorf("the packages and versions differ from %s:\n%s\nrecorded:\n%s", recorded, step.Stdout, rec)
				} else if !bytes.Equal(step.Stdout, rec) {
					t.Logf("%s: the same packages and versions, not the same bytes", recorded)
				}
			}
			i := 0
			if len(c.keep) > 0 {
				check(t, res.Steps[i], "apk-add.out")
				i++
			}
			check(t, res.Steps[i], "apk-del.out")
			if len(res.Steps) != len(steps) {
				t.Errorf("%d steps returned for %d", len(res.Steps), len(steps))
			}
			// What the apk of the pinned image printed must pass the check
			// every removal is put through, whatever its version: a row counts
			// as tested only when its output is of the form that check reads.
			runOf := func(st worker.ApkStepOutput) apkremoval.Run {
				return apkremoval.Run{Stdout: string(st.Stdout), Stderr: string(st.Stderr), ExitCode: st.ExitCode, Truncated: st.Truncated}
			}
			var add *apkremoval.Run
			if len(c.keep) > 0 {
				r := runOf(res.Steps[0])
				add = &r
			}
			if err := apkremoval.VerifyRuns(add, runOf(res.Steps[len(res.Steps)-1]), c.selection(t)); err != nil {
				passed = false
				t.Errorf("the output does not pass the check of a removal: %v", err)
			}
		})
	}
	for _, wc := range clients {
		assertNoLeftovers(t, wc)
	}
	if after := dockerVolumes(t); !slices.Equal(after, volumesBefore) {
		t.Errorf("volumes before %v, after %v", volumesBefore, after)
	}
	if path := os.Getenv("KESTRELYNX_IT_TESTED_RUNTIMES"); path != "" && !t.Failed() && passed {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, spec := range rows {
			if _, err := f.WriteString(spec.ID + "\n"); err != nil {
				t.Fatal(err)
			}
		}
	}
}
