package remediation

import (
	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"os"
	"strings"
	"testing"
	"time"
)

// TestIntegrationComposerUpdate runs the update of laminas/laminas-diactoros
// 2.8.0, an old release with a vulnerability rated high, in the work container of
// the Composer image of the runtime table, with the real Packagist and a real
// Trivy, and requires it to be a pull request candidate that takes the
// package to a higher version of the same major without them. The result is
// then handed to the pull request stage with a fake GitHub: it becomes one
// commit of composer.lock with the description of a Composer update, and the
// pull request stands for the inputs of the next cycle. It runs when
// KESTRELYNX_WORKER_IT is 1 (see itSetup).
func TestIntegrationComposerUpdate(t *testing.T) {
	e := itSetup(t)
	files := map[string]string{}
	for _, name := range []string{composerManifestName, composerLockName} {
		b, err := os.ReadFile("testdata/composer/it/" + name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(b)
	}
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", files)
	in := phpInputWith("8.1.30", composerFinding("CVE-2023-29530", "laminas/laminas-diactoros", "2.8.0", "2.18.1"))
	it := composerItem(t, phpPlan(t, gh, in))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("the fixture is not an update candidate: %s %s %s", it.Category, it.Reason, it.Detail)
	}
	cfg := e.config(LangUpdateConfig{GitHub: gh, Packagist: &PackagistClient{}, MaxJobs: 4, JobIDPrefix: "it"})
	// The row is run whether or not it is recorded as tested: this test is
	// what the record of a new image is made from.
	for _, rt := range worker.Runtimes() {
		if rt.Kind == worker.KindComposer && rt.HasImage() {
			cfg.composerRuntimeID = rt.ID
		}
	}
	if cfg.composerRuntimeID == "" {
		t.Fatal("the runtime table has no Composer row with an image")
	}
	up, err := NewLangUpdater(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plan := &Plan{LanguageItems: []LanguageItem{it}}
	start := time.Now()
	up.Run(e.ctx, plan)
	got := plan.LanguageItems[0]
	t.Logf("category=%s reason=%s detail=%q took=%s", got.Category, got.Reason, got.Detail, time.Since(start).Round(time.Millisecond))
	if got.Update != nil {
		t.Logf("steps=%+v notes=%v composer=%+v", got.Update.Steps, got.Update.Notes, got.Update.Composer)
	}
	if got.Category != CategoryPRCandidate {
		for _, p := range got.Packages {
			t.Logf("package %s: %s %s %s", p.Name, p.Action, p.Reason, p.Detail)
		}
		t.Fatalf("category = %s (%s: %s), want pr_candidate", got.Category, got.Reason, got.Detail)
	}
	p := got.Packages[0]
	v, ok := parseComposerVersion(p.AdoptedVersion)
	floor, _ := parseComposerVersion("2.18.1")
	if !ok || !strings.HasPrefix(p.AdoptedVersion, "2.") || v.compare(floor) < 0 {
		t.Errorf("adopted = %q, want 2.18.1 or above within 2.x", p.AdoptedVersion)
	}
	if r := got.Update.Runtime; r == nil || r.Digest == "" || r.ID != "composer2" || r.PHP == "" || r.ComposerPluginAPI == "" {
		t.Errorf("runtime = %+v", got.Update.Runtime)
	}
	if sc := got.SourceCheck; sc == nil || !sc.Passed || len(sc.Resolved) == 0 || len(sc.SourceBefore) != 1 || len(sc.SourceAfter) != 1 {
		t.Fatalf("source check = %+v", sc)
	}
	if len(got.Artifacts) != 1 || got.Artifacts[0].Path != "svc/composer.lock" {
		t.Fatalf("artifacts = %+v", got.Artifacts)
	}
	lock, err := parseComposerLock(got.Artifacts[0].Content)
	if err != nil {
		t.Fatalf("the lock of the update: %v", err)
	}
	if pk := lock.pkg("laminas/laminas-diactoros"); pk == nil || pk.Version != p.AdoptedVersion {
		t.Errorf("laminas/laminas-diactoros in the lock = %+v", pk)
	}
	if c := got.Update.Composer; c == nil || len(c.Targets) != 1 || c.Targets[0].Name != "laminas/laminas-diactoros" || c.Targets[0].From != "2.8.0" {
		t.Errorf("composer = %+v", c)
	}
	if lock.ContentHash != "42f24c04a8b7d8743a45956bf5e0516c" {
		t.Errorf("content-hash = %s", lock.ContentHash)
	}
	// The table update records the runtime that was run and passed, and no
	// other, as tested. The Docker test of the same name records it in its own
	// file; the table update marks the row only when both files name it.
	if path := os.Getenv("KESTRELYNX_IT_TESTED_RUNTIMES"); path != "" && !t.Failed() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(got.Update.Runtime.ID + "\n"); err != nil {
			t.Fatal(err)
		}
	}

	// The result goes to the pull request stage.
	h := newPRHarness(t)
	prFiles := map[string]string{}
	for p, c := range files {
		prFiles["svc/"+p] = c
	}
	h.addFiles(prFiles)
	src := prTreeSource{h.gh}
	h.source = src
	pr := got
	pr.Source.Repository = testRepo
	pr.Workloads = []string{"compose/app/web"}
	tree, err := src.files(testRepo, h.gh.branch(testRepo, "main"))
	if err != nil {
		t.Fatal(err)
	}
	// The blob and tree SHAs are those of this fake GitHub.
	pr.Source.Files = append([]SourceFile(nil), pr.Source.Files...)
	for i, f := range pr.Source.Files {
		c, ok := prFiles[f.Path]
		if !ok {
			t.Fatalf("the plan read %s, which the project does not have", f.Path)
		}
		pr.Source.Files[i].BlobSHA = gitBlobSHA([]byte(c))
	}
	pr.Source.Trees = append([]SourceTree(nil), pr.Source.Trees...)
	for i := range pr.Source.Trees {
		pr.Source.Trees[i].SHA = dirSHA(tree, pr.Source.Trees[i].Path)
	}
	// The base branch is not at the commit of the plan, so every file the plan
	// read, every file it looked for and every directory it listed is checked
	// again against the base.
	pr.Source.CommitSHA = strings.Repeat("1", 40)
	prPlan := testPlan()
	prPlan.LanguageItems = []LanguageItem{pr}
	u := onlyUnit(t, h.run(prPlan))
	wantStatus(t, u, PRStatusCreated, "")
	pulls := h.gh.pulls(testRepo)
	if len(pulls) != 1 {
		t.Fatalf("pulls = %d", len(pulls))
	}
	pull := pulls[0]
	lf, err := h.gh.ReadFile(e.ctx, testRepo, pull.HeadSHA, "svc/composer.lock")
	if err != nil || string(lf.Content) != string(got.Artifacts[0].Content) {
		t.Errorf("composer.lock in the pull request differs from the artifact (%v)", err)
	}
	if n := countCalls(h.gh, "CreateCommit"); n != 1 {
		t.Errorf("commits = %d, want 1", n)
	}
	m, err := parsePRMarker(pull.Body)
	if err != nil || m.verify(testRepoID) != nil || m.Lang == nil || m.Lang.Manager != "composer" {
		t.Fatalf("marker %+v err %v", m, err)
	}
	for _, want := range []string{"**Composer update**", "`laminas/laminas-diactoros`", "composer validate --no-check-publish", "composer check-platform-reqs", "Packagist", "The update resolved for PHP"} {
		if !strings.Contains(pull.Body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
	t.Logf("%s; fixes %d targets", pull.Title, len(u.FixTargets))

	// The next cycle's plan has the same inputs: the item is tied to the pull
	// request and no job runs.
	again := candidateOf(pr)
	plan2 := &Plan{LanguageItems: []LanguageItem{again}}
	if _, bound := BindProposedLanguageUpdates(plan2, h.store); bound != 1 || plan2.LanguageItems[0].Reason != ReasonUpdateAlreadyProposed {
		t.Errorf("tied %d, item %s/%s", bound, plan2.LanguageItems[0].Category, plan2.LanguageItems[0].Reason)
	}
}
