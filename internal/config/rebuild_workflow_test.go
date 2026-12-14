package config

import (
	"strings"
	"testing"
)

// rebuildSection is a remediation section with the given keys before the
// mappings, which are one Dockerfile mapping per given tail.
func rebuildSection(head string, mappings ...string) []byte {
	return []byte(minimal + "\nremediation:\n" + head + "  mappings:\n" + strings.Join(mappings, ""))
}

const (
	rebuildOn    = "  enabled: true\n  github:\n    token: ghp_default\n"
	rebuildRoute = "      dockerfile:\n        path: Dockerfile\n"
)

func TestParse_RebuildWorkflow(t *testing.T) {
	c, err := Parse(rebuildSection(rebuildOn,
		mapping("compose/p/web", "ex/app", "main", rebuildRoute+"      rebuild_workflow: build.yml\n"),
		mapping("compose/p/api", "ex/app", "main", "      dockerfile:\n        path: api/Dockerfile\n"),
		mapping("compose/p/web", "ex/deploy", "main", composeRoute),
	))
	if err != nil {
		t.Fatal(err)
	}
	ms := c.Remediation.Mappings
	if ms[0].RebuildWorkflow != "build.yml" || ms[1].RebuildWorkflow != "" || ms[2].RebuildWorkflow != "" {
		t.Errorf("workflows %q, %q, %q", ms[0].RebuildWorkflow, ms[1].RebuildWorkflow, ms[2].RebuildWorkflow)
	}
	if c.Remediation.PullRequests.Enabled {
		t.Error("naming a workflow turned pull requests on")
	}
}

func TestParse_RebuildWorkflowValid(t *testing.T) {
	wf := func(name string) string { return rebuildRoute + "      rebuild_workflow: " + name + "\n" }
	for name, doc := range map[string][]byte{
		"yaml extension":   rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("docker-publish.yaml"))),
		"quoted":           rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(`"build.yml"`))),
		"dots and dashes":  rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("build_and-push.v2.yml"))),
		"a Kubernetes key": []byte(minimal + "\nkubernetes:\n  enabled: true\nremediation:\n" + rebuildOn + "  mappings:\n" + mapping("deployment/shop/web/app", "ex/app", "main", wf("build.yml"))),
		"with the other routes in the same entry": rebuildSection(rebuildOn,
			mapping("compose/p/web", "ex/app", "main", composeRoute+depsRoute+wf("build.yml"))),
		"two workloads, one workflow": rebuildSection(rebuildOn,
			mapping("compose/p/web", "ex/app", "main", wf("build.yml")),
			mapping("compose/p/api", "ex/app", "main", "      dockerfile:\n        path: api/Dockerfile\n      rebuild_workflow: build.yml\n")),
		"with pull requests on": rebuildSection("  enabled: true\n  pull_requests:\n    enabled: true\n  github:\n    token: ghp_default\n",
			mapping("compose/p/web", "ex/app", "main", wf("build.yml"))),
		"the token of the repository's owner": rebuildSection("  enabled: true\n  github:\n    tokens:\n      - owner: EX\n        token: "+ownerTok+"\n",
			mapping("compose/p/web", "ex/app", "main", wf("build.yml"))),
	} {
		if _, err := Parse(doc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParse_RebuildWorkflowInvalid(t *testing.T) {
	wf := func(value string) string { return rebuildRoute + "      rebuild_workflow: " + value + "\n" }
	for name, tc := range map[string]struct {
		doc  []byte
		want string
	}{
		"without a dockerfile mapping": {rebuildSection(rebuildOn,
			mapping("compose/p/web", "ex/app", "main", composeRoute+"      rebuild_workflow: build.yml\n")), "requires a dockerfile mapping"},
		"the dockerfile mapping in another entry": {rebuildSection(rebuildOn,
			mapping("compose/p/web", "ex/app", "main", rebuildRoute),
			mapping("compose/p/web", "ex/app", "main", depsRoute+"      rebuild_workflow: build.yml\n")), "remediation.mappings[1].rebuild_workflow requires a dockerfile mapping"},
		"empty":              {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(`""`))), "rebuild_workflow"},
		"no value":           {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(""))), "rebuild_workflow"},
		"null":               {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("null"))), "rebuild_workflow"},
		"a list":             {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("[build.yml]"))), "rebuild_workflow"},
		"a mapping":          {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("{file: build.yml}"))), "rebuild_workflow"},
		"with its directory": {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(".github/workflows/build.yml"))), "without a directory"},
		"another extension":  {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("build.json"))), "ending in .yml or .yaml"},
		"no name":            {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(".yml"))), "rebuild_workflow"},
		"a parent directory": {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("../build.yml"))), "rebuild_workflow"},
		"a space":            {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(`"build it.yml"`))), "rebuild_workflow"},
		"a control character": {rebuildSection(rebuildOn,
			mapping("compose/p/web", "ex/app", "main", wf(`"build\n.yml"`))), "rebuild_workflow"},
		"a URL-reserved character": {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf(`"build?x.yml"`))), "rebuild_workflow"},
		"a workflow ID":            {rebuildSection(rebuildOn, mapping("compose/p/web", "ex/app", "main", wf("12345"))), "rebuild_workflow"},
		"remediation off": {rebuildSection("  github:\n    token: ghp_default\n",
			mapping("compose/p/web", "ex/app", "main", wf("build.yml"))), "rebuild_workflow requires remediation.enabled"},
		"no token": {rebuildSection("  enabled: true\n",
			mapping("compose/p/web", "ex/app", "main", wf("build.yml"))), `has no token to start rebuild_workflow with`},
		"a token of another owner only": {rebuildSection("  enabled: true\n  github:\n    tokens:\n      - owner: other\n        token: "+ownerTok+"\n",
			mapping("compose/p/api", "other/app", "main", "      dockerfile:\n        path: api/Dockerfile\n      rebuild_workflow: build.yml\n"),
			mapping("compose/p/web", "ex/app", "main", wf("build.yml"))), `remediation.mappings[1].repository "ex/app" has no token`},
	} {
		_, err := Parse(tc.doc)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "remediation.mappings[") {
			t.Errorf("%s: err = %v, want it to hold %q", name, err, tc.want)
		}
		if strings.Contains(err.Error(), "ghp_default") || strings.Contains(err.Error(), ownerTok) {
			t.Errorf("%s: the error shows a token", name)
		}
	}
}
