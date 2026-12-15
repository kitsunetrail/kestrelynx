package remediation

import (
	"strings"
	"testing"
)

func TestWorkflowTakesNoCache(t *testing.T) {
	dispatch := func(input string) string {
		return "name: build\non:\n  workflow_dispatch:\n    inputs:\n" + input + "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
	}
	// padded is a workflow that declares the input and is over the size read.
	padded := dispatch("      no_cache:\n        type: boolean\n") + "# " + strings.Repeat("x", maxWorkflowBytes) + "\n"
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"boolean":                     {dispatch("      no_cache:\n        description: build without cache\n        type: boolean\n        default: false\n"), true},
		"string":                      {dispatch("      no_cache:\n        type: string\n"), true},
		"no type, with a description": {dispatch("      no_cache:\n        description: build without cache\n"), true},
		"no type, null value":         {dispatch("      no_cache:\n"), true},
		"quoted on key":               {"\"on\":\n  workflow_dispatch:\n    inputs:\n      no_cache:\n        type: boolean\n", true},
		"between other inputs":        {dispatch("      target:\n        type: choice\n        options: [a, b]\n      no_cache:\n        type: boolean\n      tag:\n        type: string\n"), true},
		"inputs through an alias":     {"x-inputs: &in\n  no_cache:\n    type: boolean\non:\n  workflow_dispatch:\n    inputs: *in\n", true},
		"input through an alias":      {"x-input: &nc\n  type: boolean\non:\n  workflow_dispatch:\n    inputs:\n      no_cache: *nc\n", true},
		"type through an alias":       {"x-type: &t boolean\non:\n  workflow_dispatch:\n    inputs:\n      no_cache:\n        type: *t\n", true},
		"also a push trigger":         {"on:\n  push:\n    branches: [main]\n  workflow_dispatch:\n    inputs:\n      no_cache:\n        type: boolean\n", true},

		"no such input":                         {dispatch("      target:\n        type: string\n"), false},
		"another name":                          {dispatch("      nocache:\n        type: boolean\n"), false},
		"type choice":                           {dispatch("      no_cache:\n        type: choice\n        options: ['true', 'false']\n"), false},
		"type number":                           {dispatch("      no_cache:\n        type: number\n"), false},
		"type environment":                      {dispatch("      no_cache:\n        type: environment\n"), false},
		"type given as a list":                  {dispatch("      no_cache:\n        type: [boolean]\n"), false},
		"type given as a mapping":               {dispatch("      no_cache:\n        type: {a: boolean}\n"), false},
		"trigger as a word":                     {"on: workflow_dispatch\n", false},
		"trigger as a list":                     {"on: [push, workflow_dispatch]\n", false},
		"dispatch without a value":              {"on:\n  workflow_dispatch:\n", false},
		"dispatch without inputs":               {"on:\n  workflow_dispatch: {}\n", false},
		"inputs without a value":                {"on:\n  workflow_dispatch:\n    inputs:\n", false},
		"only under workflow_call":              {"on:\n  workflow_call:\n    inputs:\n      no_cache:\n        type: boolean\n  workflow_dispatch:\n    inputs:\n      other:\n        type: string\n", false},
		"only under workflow_call, no dispatch": {"on:\n  workflow_call:\n    inputs:\n      no_cache:\n        type: boolean\n", false},
		"only under jobs":                       {"on:\n  workflow_dispatch:\n    inputs:\n      other:\n        type: string\njobs:\n  build:\n    inputs:\n      no_cache:\n        type: boolean\n", false},
		"only at the top":                       {"inputs:\n  no_cache:\n    type: boolean\non:\n  workflow_dispatch:\n", false},
		"not YAML":                              {"on: [workflow_dispatch\n  inputs: {{", false},
		"empty":                                 {"", false},
		"only a comment":                        {"# nothing\n", false},
		"root is a list":                        {"- on:\n    workflow_dispatch:\n      inputs:\n        no_cache:\n          type: boolean\n", false},
		"root is a word":                        {"no_cache\n", false},
		"over the size":                         {padded, false},
	} {
		if got := workflowTakesNoCache([]byte(tc.content)); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
	// The same file below the size is read.
	if !workflowTakesNoCache([]byte(strings.TrimSuffix(padded, "# "+strings.Repeat("x", maxWorkflowBytes)+"\n"))) {
		t.Error("the file without its padding is not read as declaring the input")
	}
}

// An alias that leads back to itself is not followed forever.
func TestWorkflowTakesNoCache_AliasCycleEnds(t *testing.T) {
	for _, content := range []string{
		"on: &a\n  workflow_dispatch:\n    inputs: *a\n",
		"on:\n  workflow_dispatch:\n    inputs:\n      no_cache: &n\n        type: *n\n",
	} {
		// The library may reject such a file; what is asserted is that the
		// call returns, and that it does not declare the input.
		if workflowTakesNoCache([]byte(content)) {
			t.Errorf("%q counts as declaring the input", content)
		}
	}
}
