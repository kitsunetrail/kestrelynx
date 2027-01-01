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

	"github.com/kitsunetrail/kestrelynx/internal/toolfetch"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"github.com/kitsunetrail/kestrelynx/internal/worker/runner"
)

// These tests run bundler.pin and bundler.relock through the work program in
// the official ruby image the runtime table pins, in a real Docker container
// with a read-only root, with the Bundler gem fetched from rubygems.org by
// toolfetch and the real index of rubygems.org. They run only when
// KESTRELYNX_DOCKER_IT=1.

// rubyProject is a small project as the main process hands it to the job: a
// Gemfile.lock whose gem of a PATH section is one of the stand-in gems, the
// Gemfile it was made from, the Gemfile with the pin of rack and the gemspec
// of the stand-in.
func rubyProject(bundledWith string) map[string]string {
	indent := "   "
	if !strings.HasPrefix(bundledWith, "2.") {
		indent = "  "
	}
	return map[string]string{
		"Gemfile":     "source 'https://rubygems.org'\ngem 'rack', '~> 3.1'\ngem 'kl_stub', path: 'kl-stubs/0'\n",
		"Gemfile.pin": "source 'https://rubygems.org'\ngem 'rack', '~> 3.1', '= 3.1.16'\ngem 'kl_stub', path: 'kl-stubs/0'\n",
		"Gemfile.lock": "PATH\n  remote: kl-stubs/0\n  specs:\n    kl_stub (1.0.0)\n      rack (>= 2)\n\n" +
			"GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.8)\n\n" +
			"PLATFORMS\n  ruby\n\nDEPENDENCIES\n  kl_stub!\n  rack (~> 3.1)\n\n" +
			"BUNDLED WITH\n" + indent + bundledWith + "\n",
		"kl-stubs/0/kl_stub.gemspec": "Gem::Specification.new do |s|\n  s.name = 'kl_stub'\n  s.version = '1.0.0'\n  s.summary = 'stand-in'\n" +
			"  s.authors = ['kestrelynx']\n  s.files = []\n  s.add_runtime_dependency 'rack', '>= 2'\nend\n",
	}
}

var rubyProjectRoles = []struct{ path, role string }{
	{"Gemfile.lock", worker.RoleLockfile}, {"Gemfile", worker.RoleGemfile}, {"Gemfile.pin", worker.RoleGemfilePin},
	{"kl-stubs/0/kl_stub.gemspec", worker.RoleStubGemspec},
}

func TestIntegrationBundlerPinAndRelock(t *testing.T) {
	if os.Getenv("KESTRELYNX_DOCKER_IT") != "1" {
		t.Skip("set KESTRELYNX_DOCKER_IT=1 to run against a real Docker daemon")
	}
	if testing.Short() {
		t.Skip("uses rubygems.org")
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

	// Bundler comes from rubygems.org through the package that fetches the
	// tools of the main process.
	tools, err := toolfetch.New(toolfetch.Config{StorageDir: t.TempDir(), MinReleaseAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	set := NewWorkSet()
	set.SetFactory(func(key string) (*WorkClient, error) {
		spec, ok := worker.LookupRuntime(key)
		if !ok || spec.Kind != worker.KindRuby || !spec.HasImage() {
			t.Fatalf("the factory is asked for %q", key)
		}
		var cover []string
		for _, p := range spec.CoveredPaths {
			if !slices.Contains([]string{"/tmp", "/var/tmp", "/run/lock", "/go"}, p) {
				cover = append(cover, p)
			}
		}
		return NewWork(sock, WorkConfig{
			Image: spec.ImageRef(), Platform: "linux/" + goarch,
			ExpectEnv:      map[string]string{spec.VersionEnv(): spec.Version},
			CoverPaths:     cover,
			ReadOnlyRoot:   true,
			Entrypoint:     []string{worker.ProgramPath, "run", worker.JobFile},
			Env:            []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + worker.HomeDir},
			AllowedEnvKeys: []string{"PATH", "HOME"}, InstanceID: instance,
			Limits: TransferLimits{
				MaxInputBytes: 8 << 20, MaxInputTarBytes: 128 << 20, MaxInputFiles: worker.MaxBundlerInputs + 4, MaxInputPathBytes: worker.MaxInputPathBytes,
				MaxToolBytes: worker.MaxToolArchiveBytes, MaxProgramBytes: 16 << 20, LogMaxBytes: 8 << 20, MaxStdoutBytes: 8 << 20,
			},
			PullTimeout: 15 * time.Minute,
		})
	})
	t.Cleanup(func() {
		if _, err := set.CleanupStale(context.Background()); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})

	cases := []struct{ name, runtime, bundler, sha256 string }{
		{"Ruby 3.4 and Bundler 2.6", "ruby3.4", "2.6.9", "a25675ffbd055ae1186766cc1e120b4cf62588e88abb59b99c57e22b1c55c9eb"},
		{"Ruby 3.3 and Bundler 2.6", "ruby3.3", "2.6.9", "a25675ffbd055ae1186766cc1e120b4cf62588e88abb59b99c57e22b1c55c9eb"},
		{"Ruby 4.0 and Bundler 4.0", "ruby4.0", "4.0.24", "16ca64e20816a0cf151a948fb141d788602996d2b4d73577b74388fe84fa98bc"},
		{"Ruby 3.4 and Bundler 4.1", "ruby3.4", "4.1.1", "7a76aebebc2e476cbc1e11314200d7fe83c7398d6930f1d048e4d3dd2d0e93e3"},
	}
	// A row that is left without an image after the end of its support runs
	// no update: its cases are left out.
	kept := cases[:0]
	for _, c := range cases {
		if spec, ok := worker.LookupRuntime(c.runtime); ok && spec.HasImage() {
			kept = append(kept, c)
		}
	}
	if len(kept) == 0 {
		t.Fatal("no Ruby row the cases name has an image")
	}
	cases = kept
	passed := map[string]bool{}
	volumesBefore := unusedVolumes(t)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec, ok := worker.LookupRuntime(c.runtime)
			if !ok || !spec.HasImage() {
				t.Fatalf("no row with an image for %s", c.runtime)
			}
			tools.NewCycle()
			art, err := tools.Provide(context.Background(), toolfetch.Request{Manager: toolfetch.ManagerBundler, Version: c.bundler, Platform: "linux/" + goarch, ExpectSHA256: c.sha256})
			if err != nil {
				t.Fatalf("fetch Bundler %s: %v", c.bundler, err)
			}
			gem, err := os.ReadFile(art.Path)
			if err != nil {
				t.Fatal(err)
			}
			tool := &worker.Tool{Name: worker.ManagerBundler, Version: c.bundler, Format: worker.FormatGem, Entry: art.Entry,
				Size: art.Size, SHA256: art.SHA256, SHA512: art.SHA512}
			tool.Path = worker.ToolPath(*tool)

			project := rubyProject(c.bundler)
			job := worker.Job{
				Protocol: worker.ProtocolVersion, Manager: worker.ManagerBundler, Runtime: spec.JobRuntime(), Tool: tool,
				DeadlineSeconds: 330, StepTimeoutSeconds: 300,
				Steps: []worker.Step{
					{ID: "pin", Op: worker.OpBundlerPin, Packages: []worker.Package{{Name: "rack", From: "3.1.8", Version: "3.1.16"}}},
					{ID: "relock", Op: worker.OpBundlerRelock},
				},
			}
			inputs := []InputFile{
				{Path: worker.ProgramInputPath, Content: programBytes, Kind: KindProgram, Executable: true},
				{Path: tool.Path, Content: gem, Kind: KindTool},
			}
			for _, f := range rubyProjectRoles {
				data := []byte(project[f.path])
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
				JobID: "it-bundler-" + strconv.Itoa(i), Runtime: spec.ID, Timeout: 6 * time.Minute,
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
			if res.ExitCode != 0 || result.Status != worker.StatusCompleted {
				t.Fatalf("exit %d, result %+v", res.ExitCode, result)
			}
			if len(result.Steps) != 2 || result.Steps[0].ExitCode != 0 || result.Steps[1].ExitCode != 0 {
				t.Fatalf("steps %+v", result.Steps)
			}
			lib, bundle := worker.BundlerDir+"/lib", worker.BundlerDir+"/exe/bundle"
			if got := strings.Join(result.Steps[0].Argv, " "); got != worker.RubyExecutable+" -I "+lib+" "+bundle+" lock --update rack --conservative" {
				t.Errorf("the pin ran %q", got)
			}
			if got := strings.Join(result.Steps[1].Argv, " "); got != worker.RubyExecutable+" -I "+lib+" "+bundle+" lock" {
				t.Errorf("the relock ran %q", got)
			}

			before := project["Gemfile.lock"]
			// The pin: rack moved and the DEPENDENCIES say what the pin said.
			pinned := files["steps/pin/Gemfile.lock"]
			wantPinned := strings.Replace(strings.Replace(before, "rack (3.1.8)", "rack (3.1.16)", 1), "  rack (~> 3.1)\n", "  rack (~> 3.1, = 3.1.16)\n", 1)
			if string(pinned) != wantPinned {
				t.Errorf("the lockfile after the pin:\n%s\nwant:\n%s", pinned, wantPinned)
			}
			// The relock puts the DEPENDENCIES back; BUNDLED WITH, the PATH
			// section and every other line are as they were.
			wantFinal := strings.Replace(before, "rack (3.1.8)", "rack (3.1.16)", 1)
			for _, name := range []string{"steps/relock/Gemfile.lock", "final/Gemfile.lock"} {
				if got := string(files[name]); got != wantFinal {
					t.Errorf("%s:\n%s\nwant:\n%s", name, got, wantFinal)
				}
			}
			// Every other input comes back as it was sent, and nothing else
			// comes back (no lockfile of the Gemfile with the pins).
			for _, f := range rubyProjectRoles[1:] {
				for _, dir := range []string{"final/", "steps/pin/", "steps/relock/"} {
					if got, ok := files[dir+f.path]; !ok || string(got) != project[f.path] {
						t.Errorf("%s%s came back as %q (present: %v)", dir, f.path, got, ok)
					}
				}
			}
			for name := range files {
				if name == worker.ResultName {
					continue
				}
				_, rel, _ := strings.Cut(name, "/")
				if strings.HasPrefix(name, "steps/") {
					_, rel, _ = strings.Cut(rel, "/")
				}
				if _, ok := project[rel]; !ok {
					t.Errorf("the result holds %s", name)
				}
			}
			t.Logf("pin %dms, relock %dms; stderr of the pin %q", result.Steps[0].DurationMS, result.Steps[1].DurationMS, result.Steps[0].Stderr)
			// A runtime passed when every case that ran in it did.
			ok = !t.Failed()
			if prev, had := passed[spec.ID]; had {
				ok = ok && prev
			}
			passed[spec.ID] = ok
		})
	}
	assertNoLeftoversInSet(t, set, instance)
	requireNoVolumeLeft(t, volumesBefore)
	// The table update records the runtimes that were run and passed, and no
	// other, as tested: the ids are added to the file of the other tests.
	if path := os.Getenv("KESTRELYNX_IT_TESTED_RUNTIMES"); path != "" && !t.Failed() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for id, ok := range passed {
			if ok {
				if _, err := f.WriteString(id + "\n"); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// assertNoLeftoversInSet requires that no work container of the instance is
// left.
func assertNoLeftoversInSet(t *testing.T, set *WorkSet, instance string) {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-a", "-q", "--filter", "label="+labelInstance+"="+instance).Output()
	if err != nil {
		t.Fatalf("docker ps: %v", err)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Errorf("work containers left behind: %s", out)
	}
}

// TestIntegrationRubyProbeSeesEveryPluginDirectory runs the check script of the
// program in each ruby image with plugins planted in the plugin directory of
// the default gems and in that of the job's gem directory, and requires both
// to be reported besides the plugins the image has.
func TestIntegrationRubyProbeSeesEveryPluginDirectory(t *testing.T) {
	if os.Getenv("KESTRELYNX_DOCKER_IT") != "1" {
		t.Skip("set KESTRELYNX_DOCKER_IT=1 to run against a real Docker daemon")
	}
	script := filepath.Join(t.TempDir(), "probe.rb")
	if err := os.WriteFile(script, []byte(runner.RubyProbeScript()), 0o644); err != nil {
		t.Fatal(err)
	}
	var rows []worker.RuntimeSpec
	for _, r := range worker.Runtimes() {
		if r.Kind == worker.KindRuby && r.HasImage() {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		t.Fatal("the table has no Ruby row with an image")
	}
	for _, spec := range rows {
		id := spec.ID
		def := worker.RubyDefaultGemDir(spec.Series)
		sh := "mkdir -p " + def + "/plugins /tmp/gh/plugins && : > " + def + "/plugins/d_plugin.rb && : > /tmp/gh/plugins/h_plugin.rb && " +
			"GEM_HOME=/tmp/gh GEM_PATH=/tmp/gh:" + def + " ruby /probe.rb"
		out, err := exec.Command("docker", "run", "--rm", "--network", "none", "-v", script+":/probe.rb:ro", "--entrypoint", "sh", spec.ImageRef(), "-c", sh).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", id, err, out)
		}
		got := string(out)
		for _, want := range []string{"plugin=" + def + "/plugins/d_plugin.rb\n", "plugin=/tmp/gh/plugins/h_plugin.rb\n", "default_dir=" + def + "\n", "gem_path=/tmp/gh\ngem_path=" + def + "\n"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the probe printed no %q:\n%s", id, want, got)
			}
		}
		if id == "ruby4.0" && !strings.Contains(got, "plugin="+def+"/gems/rdoc-") {
			t.Errorf("%s: no plugin of the default gem rdoc:\n%s", id, got)
		}
	}
}
