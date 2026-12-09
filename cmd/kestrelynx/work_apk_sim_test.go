package main

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

func simulationRequest(series int) remediation.ApkSimulationRequest {
	return remediation.ApkSimulationRequest{
		Series:    series,
		Installed: []byte("P:busybox\nV:1-r0\n\n"),
		World:     []byte("busybox\n"),
		WorldDel:  []byte("\n"),
		Remove:    []string{"curl"},
	}
}

// A work setup that failed is an error with the reason of the setup, never
// the answer that the series has no runtime.
func TestApkSimulator_SetupProblemIsAnError(t *testing.T) {
	problem := &workProblem{reason: remediation.ReasonWorkImageNotConfigured, detail: "no work program is set up"}
	sim := newApkSimulator(func() (*apkJobs, *workProblem) { return nil, problem })
	_, err := sim.SimulateRemoval(context.Background(), simulationRequest(3))
	if err == nil {
		t.Fatal("no error for a setup that failed")
	}
	if errors.Is(err, remediation.ErrApkSeriesUnsupported) {
		t.Errorf("err = %v, want a setup error and not an unsupported series", err)
	}
	if err.Error() != problem.detail {
		t.Errorf("err = %q, want the detail of the problem %q", err, problem.detail)
	}
}

// Without a work program on a build that carries none, the setup fails and
// the simulator reports it.
func TestApkSimulator_NoWorkProgramIsAnError(t *testing.T) {
	cfg := workTestConfig(t)
	cfg.Remediation.Worker.ProgramDir = t.TempDir() // an empty directory
	sim := newApkSimulator(dockerApkJobs(dockerJobsOnce(cfg, quietLog())))
	_, err := sim.SimulateRemoval(context.Background(), simulationRequest(3))
	if err == nil || errors.Is(err, remediation.ErrApkSeriesUnsupported) {
		t.Errorf("err = %v, want a setup error", err)
	}
}

func TestApkSimulator_SeriesWithoutARuntimeIsUnsupported(t *testing.T) {
	cfg := workTestConfig(t)
	withProgramDir(t, &cfg, "program")
	sim := newApkSimulator(dockerApkJobs(dockerJobsOnce(cfg, quietLog())))
	_, err := sim.SimulateRemoval(context.Background(), simulationRequest(9))
	if !errors.Is(err, remediation.ErrApkSeriesUnsupported) {
		t.Errorf("err = %v, want ErrApkSeriesUnsupported for a series the table has no row for", err)
	}
}

// A series whose row is not marked tested on this platform is unsupported;
// one that is gets as far as running the job, which fails here without a
// Docker daemon, and is no longer reported as unsupported.
func TestApkSimulator_SeriesIsSupportedOnlyWhereTheRowIsTested(t *testing.T) {
	cfg := workTestConfig(t)
	withProgramDir(t, &cfg, "program")
	sim := newApkSimulator(dockerApkJobs(dockerJobsOnce(cfg, quietLog())))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	platform := "linux/" + runtime.GOARCH
	spec, found := worker.ApkRuntime(worker.Runtimes(), 3)
	tested := found && spec.IsTestedOn(platform)

	_, err := sim.SimulateRemoval(ctx, simulationRequest(3))
	if err == nil {
		t.Fatal("no error without a Docker daemon")
	}
	if got := errors.Is(err, remediation.ErrApkSeriesUnsupported); got == tested {
		t.Errorf("series 3 tested on %s = %v, but unsupported = %v (err: %v)", platform, tested, got, err)
	}
}

// What apk said of a removal is handed on also when apk ended with an error
// or its output was cut: the caller judges it, and the removal is then not
// one apk confirms. A job that did not run its steps says nothing.
func TestApkSimulationOfHandsOnWhatApkSaid(t *testing.T) {
	steps := []worker.ApkStep{{ID: "add", Op: worker.OpApkSimulateAdd}, {ID: "del", Op: worker.OpApkSimulateDel}}
	ok := &worker.ApkResult{Status: worker.StatusCompleted, ToolVersion: "apk-tools 3.0.11-r0", Steps: []worker.ApkStepOutput{
		{ID: "add", Stdout: []byte("OK: 1 MiB in 3 packages\n")}, {ID: "del", Stdout: []byte("(1/1) Purging a (1)\nOK: 1 MiB in 2 packages\n")}}}
	got, err := apkSimulationOf(ok, steps, "apk3")
	if err != nil || got.Add == nil || got.Add.Stdout != "OK: 1 MiB in 3 packages\n" || got.Del.ExitCode != 0 || got.Runtime != "apk3" || got.ApkVersion == "" {
		t.Fatalf("completed: %+v, %v", got, err)
	}

	// The first step failed, so the second was not started.
	failed := &worker.ApkResult{Status: worker.StatusStepFailed, ToolVersion: "apk-tools 3.0.11-r0", Steps: []worker.ApkStepOutput{{ID: "add", ExitCode: 1, Stderr: []byte("ERROR")}}}
	got, err = apkSimulationOf(failed, steps, "apk3")
	if err != nil || got.Add == nil || got.Add.ExitCode != 1 || got.Del.ExitCode == 0 {
		t.Fatalf("a failed step: %+v, %v", got, err)
	}
	cut := &worker.ApkResult{Status: worker.StatusStepFailed, ToolVersion: "apk-tools 3.0.11-r0", Steps: []worker.ApkStepOutput{{ID: "add", Stdout: []byte("OK: 1 MiB in 3 packages\n")}, {ID: "del", Truncated: true}}}
	if got, err = apkSimulationOf(cut, steps, "apk3"); err != nil || !got.Del.Truncated {
		t.Fatalf("a cut output: %+v, %v", got, err)
	}

	for name, res := range map[string]*worker.ApkResult{
		"timed out": {Status: worker.StatusTimedOut},
		// A step that could not be set up says nothing of the removal.
		"no step was started":  {Status: worker.StatusStepFailed, ToolVersion: "apk-tools 3.0.11-r0"},
		"the next was not set": {Status: worker.StatusStepFailed, ToolVersion: "apk-tools 3.0.11-r0", Steps: []worker.ApkStepOutput{{ID: "add", Stdout: []byte("OK: 1 MiB in 3 packages\n")}}},
		"no apk version":       {Status: worker.StatusStepFailed, Steps: []worker.ApkStepOutput{{ID: "add", ExitCode: 1}}},
		// apk was not started for the step: nothing was said of the removal.
		"apk not started": {Status: worker.StatusStepFailed, ToolVersion: "apk-tools 3.0.11-r0", Steps: []worker.ApkStepOutput{
			{ID: "add", Stdout: []byte("OK: 1 MiB in 3 packages\n")}, {ID: "del", ExitCode: -1, Error: "fork: resource temporarily unavailable"}}},
		"a step that ran out":  {Status: worker.StatusStepFailed, Steps: []worker.ApkStepOutput{{ID: "add", TimedOut: true}}},
		"completed, one short": {Status: worker.StatusCompleted, Steps: []worker.ApkStepOutput{{ID: "add"}}},
		"steps out of order":   {Status: worker.StatusStepFailed, Steps: []worker.ApkStepOutput{{ID: "del"}}},
	} {
		if _, err := apkSimulationOf(res, steps, "apk3"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
