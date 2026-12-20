package config

import "testing"

// A repository without a token is not a configuration error: its owner may
// be sent with a registered GitHub App, and what has no credential when the
// process starts is turned off then.
func TestParse_RepositoriesWithoutATokenAreAccepted(t *testing.T) {
	for name, doc := range map[string][]byte{
		"pull requests, no token at all":          githubSection("    {}\n", "example/app"),
		"pull requests, a token of another owner": githubSection("    tokens:\n      - owner: other\n        token: "+ownerTok+"\n", "example/app"),
		"rebuild workflow, no token": rebuildSection("  enabled: true\n",
			mapping("compose/p/web", "ex/app", "main", rebuildRoute+"      rebuild_workflow: build.yml\n")),
	} {
		if _, err := Parse(doc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
