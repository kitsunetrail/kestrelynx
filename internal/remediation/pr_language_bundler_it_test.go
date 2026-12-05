package remediation

import (
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// TestIntegrationBundlerUpdateToPullRequest runs the Bundler update of
// TestIntegrationLangUpdate in each Ruby runtime that is in support and hands
// the result to the pull request stage with a fake GitHub: the update becomes
// one commit of Gemfile.lock with the description of a Bundler update, and the
// pull request stands for the inputs of the next cycle. It runs only when
// KESTRELYNX_WORKER_IT=1; the optional settings of TestIntegrationLangUpdate
// apply.
func TestIntegrationBundlerUpdateToPullRequest(t *testing.T) {
	e := itSetup(t)
	now := time.Now()
	for _, r := range worker.Runtimes() {
		if r.Kind != worker.KindRuby || !r.HasImage() || r.EndOfLife(now) {
			continue
		}
		t.Run("bundler_"+r.ID, func(t *testing.T) {
			got := itBundlerUpdate(t, e, r)
			if t.Failed() {
				return
			}
			files := map[string]string{}
			for p, c := range itBundlerFiles(r) {
				files["svc/"+p] = c
			}
			h := newPRHarness(t)
			h.addFiles(files)
			src := prTreeSource{h.gh}
			h.source = src
			it := got
			it.Source.Repository = testRepo
			it.Workloads = []string{"compose/app/web"}
			tree, err := src.files(testRepo, h.gh.branch(testRepo, "main"))
			if err != nil {
				t.Fatal(err)
			}
			// The blob and tree SHAs are those of this fake GitHub.
			it.Source.Files = append([]SourceFile(nil), it.Source.Files...)
			for i, f := range it.Source.Files {
				c, ok := files[f.Path]
				if !ok {
					t.Fatalf("the plan read %s, which the project does not have", f.Path)
				}
				it.Source.Files[i].BlobSHA = gitBlobSHA([]byte(c))
			}
			it.Source.Trees = append([]SourceTree(nil), it.Source.Trees...)
			for i := range it.Source.Trees {
				it.Source.Trees[i].SHA = dirSHA(tree, it.Source.Trees[i].Path)
			}
			// The base branch is not at the commit of the plan, so every file the
			// plan read, every file it looked for and every directory it listed is
			// checked again against the base.
			it.Source.CommitSHA = strings.Repeat("1", 40)
			plan := testPlan()
			plan.LanguageItems = []LanguageItem{it}

			u := onlyUnit(t, h.run(plan))
			wantStatus(t, u, PRStatusCreated, "")
			pulls := h.gh.pulls(testRepo)
			if len(pulls) != 1 {
				t.Fatalf("pulls = %d", len(pulls))
			}
			pr := pulls[0]
			f, err := h.gh.ReadFile(e.ctx, testRepo, pr.HeadSHA, "svc/Gemfile.lock")
			if err != nil || string(f.Content) != string(got.Artifacts[0].Content) {
				t.Errorf("Gemfile.lock in the pull request differs from the artifact (%v)", err)
			}
			if n := countCalls(h.gh, "CreateCommit"); n != 1 {
				t.Errorf("commits = %d, want 1", n)
			}
			m, err := parsePRMarker(pr.Body)
			if err != nil || m.verify(testRepoID) != nil || m.Lang == nil || m.Lang.Manager != "bundler" {
				t.Fatalf("marker %+v err %v", m, err)
			}
			for _, want := range []string{"**Bundler update**", "`rexml`", "BUNDLE_FROZEN=true", "Bundler.definition.lockfile", "git diff --exit-code -- Gemfile.lock", "rubygems.org"} {
				if !strings.Contains(pr.Body, want) {
					t.Errorf("body lacks %q", want)
				}
			}
			t.Logf("%s: %s; fixes %d targets", r.ID, pr.Title, len(u.FixTargets))

			// The next cycle's plan has the same inputs: the item is tied to the
			// pull request and no job runs.
			again := candidateOf(it)
			plan2 := &Plan{LanguageItems: []LanguageItem{again}}
			if _, bound := BindProposedLanguageUpdates(plan2, h.store); bound != 1 || plan2.LanguageItems[0].Reason != ReasonUpdateAlreadyProposed {
				t.Errorf("tied %d, item %s/%s", bound, plan2.LanguageItems[0].Category, plan2.LanguageItems[0].Reason)
			}
		})
	}
}
