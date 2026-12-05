package remediation

import (
	"context"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// Whether what a step printed goes into the detail is decided by the manager of
// the job this program made, not by the result the container wrote.
func TestJobStatusFailureKeepsBundlerOutputOut(t *testing.T) {
	res := worker.Result{Status: worker.StatusStepFailed, Steps: []worker.StepResult{{ID: "update", Op: worker.OpBundlerPin, ExitCode: 6, Stderr: "SECRETTEXT from bundler"}}}
	if f := jobStatusFailure(res, worker.ManagerBundler); f == nil || strings.Contains(f.detail, "SECRETTEXT") || !strings.Contains(f.detail, "exited with 6") {
		t.Errorf("bundler: %+v", f)
	}
	res.Manager = worker.ManagerNpm
	if f := jobStatusFailure(res, worker.ManagerBundler); f == nil || strings.Contains(f.detail, "SECRETTEXT") {
		t.Errorf("a result that names another manager: %+v", f)
	}
	if f := jobStatusFailure(res, worker.ManagerNpm); f == nil || !strings.Contains(f.detail, "SECRETTEXT") {
		t.Errorf("npm keeps the text: %+v", f)
	}
}

// Only Bundler runs without a function of default versions.
func TestPrepareJobWithoutDefaultVersions(t *testing.T) {
	u := &LangUpdater{cfg: LangUpdateConfig{Tools: &fakeTools{dir: t.TempDir()}, Platform: "linux/amd64"}}
	_, fail := u.prepareJob(context.Background(), worker.ManagerNpm, ToolSpec{Runtime: "node24"})
	if fail == nil || fail.reason != ReasonUpdateInputInvalid {
		t.Errorf("npm: %+v", fail)
	}
	env, fail := u.prepareJob(context.Background(), worker.ManagerBundler, ToolSpec{Runtime: "ruby3.4", ToolVersion: "2.6.9", ToolSource: toolSourceDeclared})
	if fail != nil || env.tool == nil || env.tool.Version != "2.6.9" {
		t.Errorf("bundler: %+v", fail)
	}
}
