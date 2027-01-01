package automap

import (
	"strings"
	"testing"
)

func TestParseWorkflowReadsHowItIsStartedByHand(t *testing.T) {
	const jobs = "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n"
	inputs := func(decl string) string {
		return "on:\n  workflow_dispatch:\n    inputs:\n      no_cache:" + decl + "\n"
	}
	for name, tc := range map[string]struct {
		on                string
		dispatch, noCache bool
	}{
		"no triggers":                 {"", false, false},
		"another scalar":              {"on: push\n", false, false},
		"the scalar":                  {"on: workflow_dispatch\n", true, false},
		"a list without it":           {"on: [push, pull_request]\n", false, false},
		"a list with it":              {"on: [push, workflow_dispatch]\n", true, false},
		"a mapping without it":        {"on:\n  push:\n    branches: [main]\n", false, false},
		"a mapping with an empty key": {"on:\n  push:\n  workflow_dispatch:\n", true, false},
		"no inputs":                   {"on:\n  workflow_dispatch: {}\n", true, false},
		"another input":               {"on:\n  workflow_dispatch:\n    inputs:\n      tag:\n        type: string\n", true, false},
		"declared with nothing":       {inputs(""), true, true},
		"declared without a type":     {inputs("\n        description: build without the cache"), true, true},
		"a boolean":                   {inputs("\n        type: boolean"), true, true},
		"a string":                    {inputs("\n        type: string"), true, true},
		"a number":                    {inputs("\n        type: number"), true, false},
		"a choice":                    {inputs("\n        type: choice\n        options: [a, b]"), true, false},
		"an environment":              {inputs("\n        type: environment"), true, false},
		"triggers that are a number":  {"on: 5\n", false, false},
		"a list of lists":             {"on: [[workflow_dispatch]]\n", false, false},
		"inputs that are a list":      {"on:\n  workflow_dispatch:\n    inputs: [no_cache]\n", true, false},
		"a trigger that is a text":    {"on:\n  workflow_dispatch: yes please\n", true, false},
	} {
		w, err := parseWorkflow([]byte(tc.on + jobs))
		if err != nil || w.Unclear {
			t.Errorf("%s: %+v, %v", name, w, err)
			continue
		}
		if w.Dispatch != tc.dispatch || w.NoCache != tc.noCache {
			t.Errorf("%s: dispatch %v, no_cache %v; want %v, %v", name, w.Dispatch, w.NoCache, tc.dispatch, tc.noCache)
		}
		if len(w.Builds) != 1 || len(w.Builds[0].Images) != 1 || w.Builds[0].Images[0] != "ghcr.io/acme/app" {
			t.Errorf("%s: the build step: %+v", name, w.Builds)
		}
	}
}

func TestParseWorkflowReadsWhetherAStepPulls(t *testing.T) {
	step := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n"
	for name, tc := range map[string]struct {
		line string
		want bool
	}{
		"left out":      {"", false},
		"true":          {"          pull: true\n", true},
		"false":         {"          pull: false\n", false},
		"False":         {"          pull: \"False\"\n", false},
		"yes":           {"          pull: yes\n", false},
		"one":           {"          pull: 1\n", false},
		"quoted true":   {"          pull: \"true\"\n", true},
		"zero":          {"          pull: 0\n", false},
		"empty":         {"          pull: \"\"\n", false},
		"nothing":       {"          pull:\n", false},
		"an expression": {"          pull: ${{ inputs.x }}\n", false},
		"a true one":    {"          pull: ${{ true }}\n", false},
	} {
		w, err := parseWorkflow([]byte(step + tc.line))
		if err != nil || w.Unclear || len(w.Builds) != 1 {
			t.Errorf("%s: %+v, %v", name, w, err)
			continue
		}
		if w.Builds[0].Pull != tc.want {
			t.Errorf("%s: pull = %v, want %v", name, w.Builds[0].Pull, tc.want)
		}
	}
}

func TestDecideHowFarTheWorkflowIsPrepared(t *testing.T) {
	const at = ".github/workflows/publish.yml"
	const last = "          labels: ${{ steps.meta.outputs.labels }}\n"
	const trigger = "  workflow_dispatch:\n"
	// A second step that builds the same image from the same source.
	second := "      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          push: true\n          tags: ghcr.io/acme/shop-frontend:2\n"
	declared := trigger + "    inputs:\n      no_cache:\n        type: boolean\n"
	pull := "          pull: true\n"
	for name, tc := range map[string]struct {
		workflow                string
		dispatch, noCache, pull bool
	}{
		"started by hand only":      {publishWorkflow, true, false, false},
		"not started by hand":       {strings.Replace(publishWorkflow, trigger, "", 1), false, false, false},
		"prepared":                  {strings.Replace(publishWorkflow, trigger, declared, 1) + pull, true, true, true},
		"both steps pull":           {publishWorkflow + pull + second + pull, true, false, true},
		"only the first one pulls":  {publishWorkflow + pull + second, true, false, false},
		"only the second one pulls": {publishWorkflow + second + pull, true, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.HasSuffix(publishWorkflow, last) || !strings.Contains(publishWorkflow, trigger) {
				t.Fatal("the workflow is no longer the one this test edits")
			}
			tr := shop()
			tr["acme/shop-frontend"][at] = tc.workflow
			got := decideOne(t, tr, Workload{Key: "container/tool", Image: "ghcr.io/acme/shop-frontend:1"})
			if got.Build == nil {
				t.Fatalf("no build source: %q", got.BuildNote)
			}
			if b := got.Build; b.Dispatch != tc.dispatch || b.NoCache != tc.noCache || b.Pull != tc.pull {
				t.Errorf("dispatch %v, no_cache %v, pull %v; want %v, %v, %v", b.Dispatch, b.NoCache, b.Pull, tc.dispatch, tc.noCache, tc.pull)
			}
		})
	}
}
