package remediation

import (
	"strings"
	"testing"
)

const appHint = "check that the app's installation includes this repository"

// A repository that answers 404 is explained as one the app's installation
// may not include only when its owner is sent with an app.
func TestPRStageRepositoryNotFoundHintsAtTheInstallationOnlyForAnApp(t *testing.T) {
	owner, _, _ := strings.Cut(testRepo, "/")
	for name, tc := range map[string]struct {
		usesApp func(string) bool
		want    bool
	}{
		"an owner with an app":     {func(o string) bool { return strings.EqualFold(o, owner) }, true},
		"an owner with a token":    {func(string) bool { return false }, false},
		"another owner has an app": {func(o string) bool { return o == "someone-else" }, false},
		"no function":              {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPRHarness(t)
			h.usesApp = tc.usesApp
			h.gh.failNext("Repository", failNotFound)
			res := h.run(testPlan(nginxItem("1.25.4", '1', []string{"CVE-1"}, nil)))
			p := findProblem(res, PRProblemWriteBlocked, ReasonReconcileFailed)
			if p == nil {
				t.Fatalf("no problem: %+v", res.Problems)
			}
			if has := strings.Contains(p.Detail, appHint); has != tc.want {
				t.Errorf("detail %q: has the hint = %v, want %v", p.Detail, has, tc.want)
			}
			if !strings.Contains(p.Detail, "the repository could not be read") {
				t.Errorf("the detail lost its start: %q", p.Detail)
			}
		})
	}
}

// Other failures of the read, a 404 for a file among them, get no hint.
func TestPRStageOtherFailuresGetNoInstallationHint(t *testing.T) {
	h := newPRHarness(t)
	h.usesApp = func(string) bool { return true }
	h.gh.failNext("Repository", failError)
	res := h.run(testPlan(nginxItem("1.25.4", '1', []string{"CVE-1"}, nil)))
	p := findProblem(res, PRProblemWriteBlocked, ReasonReconcileFailed)
	if p == nil || strings.Contains(p.Detail, appHint) {
		t.Errorf("problem = %+v", p)
	}
}

// The 404 of a file is not the 404 of the repository: it gets no hint.
func TestPRStageFileNotFoundGetsNoInstallationHint(t *testing.T) {
	h := newPRHarness(t)
	h.usesApp = func(string) bool { return true }
	h.gh.failNext("ReadFile", failNotFound)
	res := h.run(testPlan(nginxItem("1.25.4", '1', []string{"CVE-1"}, nil)))
	u := onlyUnit(t, res)
	wantStatus(t, u, PRStatusManual, ReasonComposeFileNotFound)
	if strings.Contains(u.Detail, appHint) {
		t.Errorf("a hint at the installation for a missing file: %q", u.Detail)
	}
}
