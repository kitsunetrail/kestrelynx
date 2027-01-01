package config

import (
	"strings"
	"testing"
)

// What is left out of remediation is told apart from what is written as
// false: a left-out switch follows the registered GitHub Apps.
func TestParse_RemediationSwitchesLeftOut(t *testing.T) {
	for name, tc := range map[string]struct {
		body                     string
		enabled, unset, pr, prUn bool
	}{
		"no section":             {"", false, true, false, true},
		"empty section":          {"remediation:\n  storage_dir: /var/lib/kestrelynx/remediation\n", false, true, false, true},
		"written false":          {"remediation:\n  enabled: false\n", false, false, false, true},
		"written true":           {"remediation:\n  enabled: true\n", true, false, false, true},
		"pull requests off":      {"remediation:\n  enabled: true\n  pull_requests:\n    enabled: false\n", true, false, false, false},
		"pull requests on":       {"remediation:\n  enabled: true\n  pull_requests:\n    enabled: true\n", true, false, true, false},
		"only pull requests":     {"remediation:\n  pull_requests:\n    enabled: true\n", true, false, true, false},
		"only pull requests off": {"remediation:\n  pull_requests:\n    enabled: false\n", false, true, false, false},
	} {
		c, err := Parse([]byte(minimal + "\n" + tc.body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		r := c.Remediation
		if r.Enabled != tc.enabled || r.EnabledUnset != tc.unset || r.PullRequests.Enabled != tc.pr || r.PullRequests.Unset != tc.prUn {
			t.Errorf("%s: enabled=%v unset=%v pull_requests=%v unset=%v, want %v %v %v %v", name,
				r.Enabled, r.EnabledUnset, r.PullRequests.Enabled, r.PullRequests.Unset, tc.enabled, tc.unset, tc.pr, tc.prUn)
		}
	}
}

// A setting that needs the plan switches it on when remediation.enabled is
// left out, and is refused when the key is written as false.
func TestParse_RemediationImpliedByWhatNeedsIt(t *testing.T) {
	removal := "runtime:\n  enabled: true\nremediation:\n%s  package_removal:\n    enabled: true\n"
	workflow := "remediation:\n%s  mappings:\n    - workload: compose/p/web\n      repository: ex/app\n      base_branch: main\n      dockerfile:\n        path: Dockerfile\n      rebuild_workflow: build.yml\n"
	rebuilds := "remediation:\n%s  rebuild:\n    enabled: true\n"
	for name, body := range map[string]string{"package removal": removal, "a rebuild workflow": workflow, "rebuilds switched on": rebuilds} {
		c, err := Parse([]byte(minimal + "\n" + strings.Replace(body, "%s", "", 1)))
		if err != nil {
			t.Errorf("%s, left out: %v", name, err)
			continue
		}
		if !c.Remediation.Enabled || c.Remediation.EnabledUnset {
			t.Errorf("%s, left out: enabled=%v unset=%v, want the plan switched on", name, c.Remediation.Enabled, c.Remediation.EnabledUnset)
		}
		if _, err := Parse([]byte(minimal + "\n" + strings.Replace(body, "%s", "  enabled: false\n", 1))); err == nil {
			t.Errorf("%s, written false: accepted", name)
		}
	}
}

// Package removal follows pull requests that are left out, and is refused
// only when they are written as false.
func TestParse_PackageRemovalWithPullRequestsLeftOut(t *testing.T) {
	c, err := Parse([]byte(minimal + "\nruntime:\n  enabled: true\nremediation:\n  package_removal:\n    enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Remediation.PackageRemoval.Enabled || !c.Remediation.PullRequests.Unset || c.Remediation.PullRequests.Enabled {
		t.Errorf("removal=%v pull_requests=%+v", c.Remediation.PackageRemoval.Enabled, c.Remediation.PullRequests)
	}
}

// remediation.rebuild.enabled is off unless it is written, and is read beside
// the mappings without changing them.
func TestParse_RebuildEnabled(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"no section":    {"", false},
		"left out":      {"remediation:\n  enabled: true\n", false},
		"empty rebuild": {"remediation:\n  enabled: true\n  rebuild: {}\n", false},
		"written false": {"remediation:\n  enabled: true\n  rebuild:\n    enabled: false\n", false},
		"written true":  {"remediation:\n  enabled: true\n  rebuild:\n    enabled: true\n", true},
		"beside a mapping": {"remediation:\n  rebuild:\n    enabled: true\n  mappings:\n" +
			"    - workload: compose/p/web\n      repository: ex/deploy\n      base_branch: main\n      compose:\n        path: compose.yml\n", true},
	} {
		c, err := Parse([]byte(minimal + "\n" + tc.body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := c.Remediation.Rebuild.Enabled; got != tc.want {
			t.Errorf("%s: rebuild.enabled = %v, want %v", name, got, tc.want)
		}
		for _, m := range c.Remediation.Mappings {
			if m.RebuildWorkflow != "" || m.RebuildNotReady != "" {
				t.Errorf("%s: the switch changed a mapping: %+v", name, m)
			}
		}
	}
}

func TestParse_RebuildEnabledNeedsThePlan(t *testing.T) {
	_, err := Parse([]byte(minimal + "\nremediation:\n  enabled: false\n  rebuild:\n    enabled: true\n"))
	if err == nil || !strings.Contains(err.Error(), "remediation.rebuild.enabled requires remediation.enabled") {
		t.Errorf("err = %v", err)
	}
	if _, err := Parse([]byte(minimal + "\nremediation:\n  enabled: false\n  rebuild:\n    enabled: false\n")); err != nil {
		t.Errorf("switched off beside a plan switched off: %v", err)
	}
}

// Every entry of remediation.mappings is a mapping, which names its workload:
// a repository, a branch and a workflow alone are an error.
func TestParse_RebuildWorkflowWithoutAWorkloadRejected(t *testing.T) {
	entry := "  mappings:\n    - repository: ex/app\n      base_branch: main\n      rebuild_workflow: build.yml\n"
	for name, head := range map[string]string{
		"the plan left out": "remediation:\n",
		"the plan on":       "remediation:\n  enabled: true\n",
		"rebuilds on":       "remediation:\n  rebuild:\n    enabled: true\n",
	} {
		_, err := Parse([]byte(minimal + "\n" + head + entry))
		if err == nil || !strings.Contains(err.Error(), "remediation.mappings[0].workload") {
			t.Errorf("%s: err = %v, want the missing workload named", name, err)
		}
	}
}

// The messages about a mapping name its place in the file, whatever stands
// before it.
func TestParse_MappingMessagesNameTheEntryOfTheFile(t *testing.T) {
	doc := minimal + "\nremediation:\n  enabled: true\n  mappings:\n" +
		"    - workload: compose/p/api\n      repository: ex/deploy\n      base_branch: main\n      compose:\n        path: compose.yml\n" +
		"    - workload: compose/p/web\n      repository: ex/deploy\n      base_branch: main\n      compose:\n        path: compose.yml\n" +
		"    - workload: compose/p/web\n      repository: ex/deploy\n      base_branch: main\n      compose:\n        path: other.yml\n"
	_, err := Parse([]byte(doc))
	if err == nil || !strings.Contains(err.Error(), "remediation.mappings[2] repeats the compose mapping") || !strings.Contains(err.Error(), "remediation.mappings[1]") {
		t.Errorf("err = %v, want entry 2 said to repeat entry 1", err)
	}
}
