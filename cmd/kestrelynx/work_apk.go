package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// dockerJobs is what a job in a work container of Docker is run with: the work
// program, read and checked each time, and the clients of the runtime table in
// use. One serves the process, whatever stages run jobs.
type dockerJobs struct {
	program  func() ([]byte, error)
	work     *dockerWork
	platform string
}

// workProblem is why no job can run in a work container for the life of the
// process.
type workProblem struct {
	reason remediation.Reason
	detail string
	err    error
}

// dockerJobsOnce returns the function that sets the work containers up the
// first time it is called and answers the same from then on. Nothing is set up
// in a process no stage of which runs jobs.
func dockerJobsOnce(cfg config.Config, log *slog.Logger) func() (*dockerJobs, *workProblem) {
	return sync.OnceValues(func() (*dockerJobs, *workProblem) { return newDockerJobs(cfg, log) })
}

func newDockerJobs(cfg config.Config, log *slog.Logger) (*dockerJobs, *workProblem) {
	rc := cfg.Remediation
	goarch := runtime.GOARCH
	const badProgram = "the work program is missing or is not the one this build was released with"
	program, err := programLoader(rc.Worker.ProgramDir, goarch)
	switch {
	case errors.Is(err, errNoProgramHash):
		return nil, &workProblem{remediation.ReasonWorkImageNotConfigured, "this build carries no work program and remediation.worker.program_dir is not set", nil}
	case err != nil:
		return nil, &workProblem{remediation.ReasonWorkImageUnavailable, badProgram, err}
	}
	if _, err := program(); err != nil {
		return nil, &workProblem{remediation.ReasonWorkImageUnavailable, badProgram, err}
	}
	id, err := docker.LoadOrCreateInstanceID(rc.StorageDir)
	if err != nil {
		return nil, &workProblem{remediation.ReasonWorkImageUnavailable, "the instance id of the work containers could not be read or created", err}
	}
	platform := "linux/" + goarch
	// A table the clients cannot be made from keeps the jobs of a cycle from
	// running until a later table replaces it; it does not turn them off for
	// the life of the process.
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
	return &dockerJobs{program: program, work: work, platform: platform}, nil
}

// apkJobs is what runs the simulator's jobs: the work containers of a Docker
// host or the work Pods of a cluster.
type apkJobs struct {
	// program loads the work program the job runs.
	program func() ([]byte, error)
	// work runs one job in a container that has no network.
	work     worker.ApkWorkRunner
	platform string
	// ready is called before every job: it brings the runner up to date with
	// the runtime table in use and returns why jobs cannot run now, if they
	// cannot.
	ready func(ctx context.Context) error
}

// dockerApkJobs are the apk jobs of a Docker host, on the work containers
// every stage of the host shares.
func dockerApkJobs(setup func() (*dockerJobs, *workProblem)) func() (*apkJobs, *workProblem) {
	return func() (*apkJobs, *workProblem) {
		jobs, problem := setup()
		if problem != nil {
			return nil, problem
		}
		return &apkJobs{
			program: jobs.program, work: jobs.work, platform: jobs.platform,
			ready: func(context.Context) error { return jobs.work.sync() },
		}, nil
	}
}

// apkSimulator has apk work out what a removal takes along, in a job of its
// own for every question. Its jobs are set up when the first is asked for.
type apkSimulator struct {
	setup func() (*apkJobs, *workProblem)
	// run tells this process's jobs from those of another start.
	run string
	n   atomic.Uint64
}

func newApkSimulator(setup func() (*apkJobs, *workProblem)) *apkSimulator {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return &apkSimulator{setup: setup, run: hex.EncodeToString(b[:])}
}

// SimulateRemoval implements remediation.ApkSimulator.
func (s *apkSimulator) SimulateRemoval(ctx context.Context, req remediation.ApkSimulationRequest) (remediation.ApkSimulationResult, error) {
	var none remediation.ApkSimulationResult
	jobs, problem := s.setup()
	if problem != nil {
		return none, errors.New(problem.detail)
	}
	if err := jobs.ready(ctx); err != nil {
		return none, err
	}
	spec, ok := worker.ApkRuntime(worker.Runtimes(), req.Series)
	if !ok || !spec.IsTestedOn(jobs.platform) {
		return none, remediation.ErrApkSeriesUnsupported
	}
	program, err := jobs.program()
	if err != nil {
		return none, err
	}
	var steps []worker.ApkStep
	if len(req.Keep) > 0 {
		steps = append(steps, worker.ApkStep{ID: "add", Op: worker.OpApkSimulateAdd, Names: req.Keep})
	}
	steps = append(steps, worker.ApkStep{ID: "del", Op: worker.OpApkSimulateDel, Names: req.Remove})
	files := worker.ApkFiles{Installed: req.Installed, WorldDel: req.WorldDel}
	if len(req.Keep) > 0 {
		files.World = req.World
	}
	res, err := worker.RunApk(ctx, jobs.work, worker.ApkRun{
		Runtime: spec, Files: files, Steps: steps, Program: program,
		JobID:   fmt.Sprintf("apk-%s-%d", s.run, s.n.Add(1)),
		Timeout: worker.ApkJobTimeout, Resources: worker.ApkResources(),
	})
	if res == nil {
		return none, err
	}
	// A result came back; a container that could not be deleted afterwards
	// does not make it less of one, and the executor has logged it.
	return apkSimulationOf(res, steps, spec.ID)
}

// apkSimulationOf turns the result of an apk job into what apk said of the
// removal. A step apk ended with an error, or whose output was cut, is a
// result too, which the caller judges; a step that was not started because
// the one before it failed counts as failed. Only a job that did not get to
// run its steps, or ran out of time, says nothing and is an error.
func apkSimulationOf(res *worker.ApkResult, steps []worker.ApkStep, runtime string) (remediation.ApkSimulationResult, error) {
	var none remediation.ApkSimulationResult
	switch {
	case res.Status == worker.StatusCompleted && len(res.Steps) == len(steps):
	case res.Status == worker.StatusStepFailed:
	default:
		return none, fmt.Errorf("the apk job did not run to its end: %s", res.Status)
	}
	ran := map[string]worker.ApkStepOutput{}
	for i, st := range res.Steps {
		if i >= len(steps) || st.ID != steps[i].ID || st.TimedOut {
			return none, fmt.Errorf("the apk job did not run to its end: %s", res.Status)
		}
		if st.Error != "" {
			// apk was not started for the step: nothing was said of the removal.
			return none, fmt.Errorf("the apk job could not start apk: %s", st.Error)
		}
		ran[st.ID] = st
	}
	// A step is missing from a failed job for one of two reasons: apk in the
	// step before it failed, which is what apk said, or the step could not be
	// set up, which says nothing of the removal.
	if n := len(res.Steps); n < len(steps) {
		if n == 0 {
			return none, fmt.Errorf("the apk job could not run apk: %s", res.Error)
		}
		if last := res.Steps[n-1]; last.ExitCode == 0 && !last.Truncated {
			return none, fmt.Errorf("the apk job could not run its next step: %s", res.Error)
		}
	}
	runOf := func(id string) remediation.ApkRun {
		st, ok := ran[id]
		if !ok {
			return remediation.ApkRun{ExitCode: -1}
		}
		return remediation.ApkRun{Stdout: string(st.Stdout), Stderr: string(st.Stderr), ExitCode: st.ExitCode, Truncated: st.Truncated}
	}
	if res.ToolVersion == "" {
		return none, errors.New("the apk job did not say which apk it ran")
	}
	out := remediation.ApkSimulationResult{Del: runOf("del"), ApkVersion: res.ToolVersion, Runtime: runtime}
	for _, st := range steps {
		if st.ID == "add" {
			add := runOf("add")
			out.Add = &add
		}
	}
	return out, nil
}
