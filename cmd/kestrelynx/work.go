package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/toolfetch"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"github.com/kitsunetrail/kestrelynx/internal/workexec"
)

// The program the work container runs, and the environment its container gets.
// The container inherits nothing from this process. The program is not part of
// the image: it is placed into the container from this process's own files
// before the container starts.
var (
	workEntrypoint = []string{worker.ProgramPath, "run", worker.JobFile}
	workEnv        = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + worker.HomeDir}
	workEnvKeys    = []string{"PATH", "HOME"}
)

var _ remediation.WorkRunner = (*docker.WorkSet)(nil)

// maxProgramBytes bounds the work program file this process reads and places
// into a container.
const maxProgramBytes = 16 << 20

// workCleanupTimeout bounds the removal of containers an earlier run left.
const workCleanupTimeout = time.Minute

// workTransferLimits are the sizes a job may send and return. The log limit
// holds the largest result the work program can print: its tar, in base64
// with line breaks, and a margin for the block's header and end lines. The
// package manager archive and the program have limits of their own.
func workTransferLimits() docker.TransferLimits {
	tar := worker.DefaultResultLimits().MaxTarBytes
	enc := (tar + 2) / 3 * 4
	enc += enc/76 + 1
	logMax := enc + 1<<20
	return docker.TransferLimits{
		MaxInputBytes:     worker.MaxInputTotalBytes,
		MaxInputTarBytes:  worker.MaxInputTotalBytes + worker.MaxToolArchiveBytes + maxProgramBytes + 1<<20,
		MaxInputFiles:     worker.MaxCargoInputs + 4,
		MaxInputPathBytes: worker.MaxInputPathBytes,
		MaxToolBytes:      worker.MaxToolArchiveBytes,
		MaxProgramBytes:   maxProgramBytes,
		LogMaxBytes:       logMax,
		MaxStdoutBytes:    logMax,
	}
}

// toolSupply is where the package manager releases come from: the provider
// that fetches, checks and caches them, and the version of each manager to run
// when a project declares none.
type toolSupply struct {
	Provider       remediation.ToolProvider
	DefaultVersion func(m remediation.DependencyManager, runtimeID string) string
	// NewCycle renews the provider's budget of fetches; the update stage of a
	// cycle calls it once at its start.
	NewCycle func()
}

// toolSupplyFactory builds the toolSupply for a configuration: the provider
// that fetches, checks and caches the package manager releases under
// storage_dir. A test replaces it.
var toolSupplyFactory = func(cfg config.Config, log *slog.Logger) (toolSupply, error) {
	tv := cfg.Remediation.Worker.ToolVersions
	p, err := toolfetch.New(toolfetch.Config{
		StorageDir: cfg.Remediation.StorageDir, MinReleaseAge: tv.MinReleaseAge, CacheMaxSize: tv.CacheMaxSize,
	})
	if err != nil {
		return toolSupply{}, err
	}
	return toolSupply{
		Provider: remediation.NewToolProvider(p),
		DefaultVersion: func(m remediation.DependencyManager, runtimeID string) string {
			return toolfetch.DefaultVersion(toolfetch.Manager(m), runtimeID)
		},
		NewCycle: p.NewCycle,
	}, nil
}

// workImageRef is the pinned reference of a runtime's official image: the
// familiar Docker Hub form, or the mirror's host and path in place of Docker
// Hub's with the same repository below it.
func workImageRef(spec worker.RuntimeSpec, mirror string) string {
	if mirror == "" {
		return spec.ImageRef()
	}
	return mirror + "/library/" + spec.ImageRef()
}

// programLoader returns a function that reads the work program for goarch and
// checks it against the hash this build embeds. A program directory set in the
// configuration replaces the build's own files for development; the hash is
// then that of the file at start. The function is called each time a program
// is placed into a container, so the bytes sent are the bytes checked.
func programLoader(dir, goarch string) (func() ([]byte, error), error) {
	want, err := worker.ProgramSHA256(goarch)
	if err != nil {
		return nil, err
	}
	override := dir != ""
	if !override {
		dir = worker.ProgramDir
		if want == "" {
			return nil, errNoProgramHash
		}
	}
	file := filepath.Join(dir, worker.ProgramFileName(goarch))
	read := func() ([]byte, error) {
		f, err := os.Open(file)
		if err != nil {
			return nil, fmt.Errorf("open the work program: %w", err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxProgramBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read the work program: %w", err)
		}
		if len(b) == 0 || len(b) > maxProgramBytes {
			return nil, fmt.Errorf("the work program %s is empty or over %d bytes", file, maxProgramBytes)
		}
		return b, nil
	}
	check := func(b []byte) error {
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != want {
			return fmt.Errorf("the work program %s is not the one this build was released with", file)
		}
		return nil
	}
	if override {
		first, err := read()
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(first)
		want = hex.EncodeToString(sum[:])
	}
	return func() ([]byte, error) {
		b, err := read()
		if err != nil {
			return nil, err
		}
		if err := check(b); err != nil {
			return nil, err
		}
		return b, nil
	}, nil
}

// errNoProgramHash says this build carries no work program.
var errNoProgramHash = errors.New("this build carries no work program")

// buildLanguageConfig assembles the dependency update stage. The work clients
// exist only here, so with pull requests off nothing in the process can start a
// work container. A problem that stops every update (the program is missing or
// altered, the clients cannot be set up) is returned as the reason the cycle's
// update candidates are deferred with; nothing is run in this process instead.
func buildLanguageConfig(cfg config.Config, log *slog.Logger) *runner.LanguageUpdateConfig {
	rc := cfg.Remediation
	unavailable := func(reason remediation.Reason, detail string, err error) *runner.LanguageUpdateConfig {
		log.Warn("language package updates are disabled", "reason", reason, "detail", detail, "err", err)
		return &runner.LanguageUpdateConfig{Unavailable: &runner.LanguageUnavailable{Reason: reason, Detail: detail}}
	}
	goarch := runtime.GOARCH
	program, err := programLoader(rc.Worker.ProgramDir, goarch)
	switch {
	case errors.Is(err, errNoProgramHash):
		return unavailable(remediation.ReasonWorkImageNotConfigured, "this build carries no work program and remediation.worker.program_dir is not set", nil)
	case err != nil:
		return unavailable(remediation.ReasonWorkImageUnavailable, "the work program is missing or is not the one this build was released with", err)
	}
	if _, err := program(); err != nil {
		return unavailable(remediation.ReasonWorkImageUnavailable, "the work program is missing or is not the one this build was released with", err)
	}
	if toolSupplyFactory == nil {
		return unavailable(remediation.ReasonWorkImageNotConfigured, "this build has no package manager provider", nil)
	}
	tools, err := toolSupplyFactory(cfg, log)
	if err != nil {
		return unavailable(remediation.ReasonWorkImageUnavailable, "the package manager provider could not be set up", err)
	}
	id, err := docker.LoadOrCreateInstanceID(rc.StorageDir)
	if err != nil {
		return unavailable(remediation.ReasonWorkImageUnavailable, "the instance id of the work containers could not be read or created", err)
	}
	platform := "linux/" + goarch
	// A table the clients cannot be made from keeps the updates of a cycle
	// from running (NewUpdater reports it) until a later table replaces it;
	// it does not turn them off for the life of the process.
	work := newDockerWork(cfg, platform, id, log)
	_ = work.sync()
	// Containers an earlier run left are removed once, before any client runs
	// a job.
	cctx, cancel := context.WithTimeout(context.Background(), workCleanupTimeout)
	if n, err := work.cleanupStale(cctx); err != nil {
		log.Warn("work containers left by an earlier run could not all be removed", "removed", n, "err", err)
	} else if n > 0 {
		log.Info("removed work containers left by an earlier run", "removed", n)
	}
	cancel()

	l := rc.Limits
	log.Info("language package updates enabled", "runtimes", remediation.DefaultRuntimeIDs(), "platform", platform, "registry", rc.Worker.Registry,
		"dependency_jobs_per_cycle", l.DependencyJobsPerCycle, "job_timeout", l.JobTimeout)
	return &runner.LanguageUpdateConfig{
		// The runtime table may have been replaced since the last cycle; the
		// clients follow it before anything of this cycle runs.
		BeforeCycle: work.beforeCycle,
		NewUpdater: func(ctx context.Context, in runner.LanguageUpdateInput) (runner.LanguageUpdater, error) {
			if err := work.sync(); err != nil {
				return nil, err
			}
			return newLanguageUpdater(cfg, tools, work, platform, program, in)
		},
	}
}

// workRuntime is the row of the table in use that jobs for the runtime key run
// in on the platform: a row with an image, and for Gradle one an integration
// test has run on that platform. The Gradle rows are one for each pair of a
// version of Gradle and a JDK, and only the ones a test has run are trusted.
func workRuntime(key, platform string) (worker.RuntimeSpec, bool) {
	spec, ok := worker.LookupRuntime(key)
	if !ok || !spec.HasImage() {
		return worker.RuntimeSpec{}, false
	}
	if spec.Kind == worker.KindGradle && !spec.IsTestedOn(platform) {
		return worker.RuntimeSpec{}, false
	}
	return spec, true
}

// onDemandRuntime is the row of a runtime whose work client is made when a job
// asks for it: a Gradle row with an image that an integration test has run on
// the platform the jobs run on.
func onDemandRuntime(key, platform string) (worker.RuntimeSpec, error) {
	spec, ok := worker.LookupRuntime(key)
	if !ok || !spec.HasImage() || spec.Kind != worker.KindGradle {
		return worker.RuntimeSpec{}, errors.New("not a runtime that has its client made on demand")
	}
	if !spec.IsTestedOn(platform) {
		return worker.RuntimeSpec{}, errors.New("no integration test has run the image of " + key + " on " + platform)
	}
	return spec, nil
}

// newDockerWorkClient is the client of the work containers of one runtime: the
// pinned image of its row, checked for the version the row names, and for a
// Gradle image the directories the container covers with a tmpfs. With pulls,
// an image the client pulls is recorded there: reserved before the pull, which
// is refused when it cannot be recorded, and confirmed after it.
func newDockerWorkClient(cfg config.Config, spec worker.RuntimeSpec, platform, instance string, pulls *docker.ImagePruner, log *slog.Logger) (*docker.WorkClient, error) {
	expect := map[string]string{spec.VersionEnv(): spec.Version}
	if spec.Kind == worker.KindGradle {
		expect["JAVA_HOME"] = worker.GradleJavaHome
	}
	wc := docker.WorkConfig{
		Image: workImageRef(spec, cfg.Remediation.Worker.Registry), Platform: platform,
		ExpectEnv: expect, CoverPaths: dockerCoverPaths(spec),
		// The Rust and Ruby images leave their toolchain and gem directories
		// writable by everyone, which only a read-only root keeps the job from
		// changing; the Composer image is run the same way.
		ReadOnlyRoot: readOnlyRootFor(spec),
		Entrypoint:   workEntrypoint, Env: workEnv, AllowedEnvKeys: workEnvKeys,
		InstanceID: instance, Limits: workTransferLimits(), Log: log,
	}
	if pulls != nil {
		wc.BeforePull, wc.AfterPull = pulls.Reserve, pulls.Confirm
	}
	return docker.NewWork(dockerSocket, wc)
}

// readOnlyRootFor says whether the container of a row runs with a read-only
// root.
func readOnlyRootFor(spec worker.RuntimeSpec) bool {
	return spec.Kind == worker.KindRust || spec.Kind == worker.KindRuby || spec.Kind == worker.KindComposer
}

// dockerCoverPaths are the covered paths of a row that the container does not
// cover for every runtime.
func dockerCoverPaths(spec worker.RuntimeSpec) []string {
	var out []string
	for _, p := range spec.CoveredPaths {
		switch p {
		case "/tmp", "/var/tmp", "/run/lock", "/go":
		default:
			out = append(out, p)
		}
	}
	return out
}

// withMavenUpdater gives the stage the updater of the Maven items alone. A
// Maven reactor is read, edited and checked by this program, without a work
// container or Pod, so its items are updated even when the work clients are
// missing or cannot run.
func withMavenUpdater(cfg config.Config, lc *runner.LanguageUpdateConfig) *runner.LanguageUpdateConfig {
	lc.NewMavenUpdater = func(ctx context.Context, in runner.LanguageUpdateInput) (runner.LanguageUpdater, error) {
		return newLanguageUpdater(cfg, toolSupply{}, noWork{}, "linux/"+runtime.GOARCH, nil, in)
	}
	return lc
}

// noWork is the work runner of the stage for Maven items, which never run a
// job.
type noWork struct{}

func (noWork) RunJob(context.Context, workexec.JobSpec) (workexec.JobResult, error) {
	return workexec.JobResult{}, errors.New("no work container or Pod runs for this update")
}

// newLanguageUpdater builds the update stage of one cycle on top of an executor
// of jobs, Docker's or Kubernetes'.
func newLanguageUpdater(cfg config.Config, tools toolSupply, work remediation.WorkRunner, platform string,
	program func() ([]byte, error), in runner.LanguageUpdateInput) (runner.LanguageUpdater, error) {
	if tools.NewCycle != nil {
		tools.NewCycle()
	}
	l := cfg.Remediation.Limits
	return remediation.NewLangUpdater(remediation.LangUpdateConfig{
		Work:      work,
		Scanner:   scanner.Trivy{Severity: cfg.Scan.Severity, SkipDBUpdate: true, Unscored: in.Unscored},
		PyPI:      &remediation.PyPIClient{},
		Npm:       &remediation.NpmClient{},
		Go:        &remediation.GoClient{},
		Maven:     &remediation.MavenClient{},
		Cargo:     &remediation.CargoIndexClient{},
		GemIndex:  &remediation.GemIndexClient{},
		Packagist: &remediation.PackagistClient{},
		GitHub:    in.GitHub,
		Prepared:  in.Prepared,
		Images:    in.Images,
		Intel:     in.Intel,
		MaxJobs:   l.DependencyJobsPerCycle, JobTimeout: l.JobTimeout,
		Tools: tools.Provider, DefaultToolVersion: tools.DefaultVersion,
		Platform: platform, Program: program,
	})
}
