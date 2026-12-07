package remediation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// ReadFile of a path that is a directory is, as with GitHub, a path that is not
// a regular file, and not one that is not there.
func (s prTreeSource) ReadFile(ctx context.Context, repo, sha, p string) (github.File, error) {
	f, err := s.fakePRGitHub.ReadFile(ctx, repo, sha, p)
	if !errors.Is(err, github.ErrNotFound) {
		return f, err
	}
	s.mu.Lock()
	files, ferr := s.files(repo, sha)
	s.mu.Unlock()
	if ferr != nil {
		return f, err
	}
	for name := range files {
		if strings.HasPrefix(name, p+"/") {
			return github.File{}, &github.NotRegularFileError{Path: p, Type: string(github.EntryDir)}
		}
	}
	return f, err
}

// composerPRFixture is a Composer update of a project in svc whose
// composer.json has a merge plugin looking in svc/extra and whose lock sits
// beside it; only composer.lock changes.
func composerPRFixture() langFixture {
	return langFixture{
		manager: ManagerComposer, root: "svc",
		files: map[string]string{
			"svc/composer.json":    "{\"name\":\"acme/app\",\"require\":{\"laminas/laminas-diactoros\":\"^2.8\"}}\n",
			"svc/composer.lock":    "{\"packages\":[{\"name\":\"laminas/laminas-diactoros\",\"version\":\"2.8.0\"}]}\n",
			"svc/extra/local.json": "{}\n",
			"svc/src/index.php":    "<?php\n",
		},
		updated: map[string]string{"svc/composer.lock": "{\"packages\":[{\"name\":\"laminas/laminas-diactoros\",\"version\":\"2.18.1\"}]}\n"},
		pkgs:    []LanguagePackage{composerPRPackage("laminas/laminas-diactoros", "2.8.0", "2.18.1", "CVE-2023-29530", "svc/composer.lock")},
	}
}

// composerPRPackage is a package of an image's installed.json that the plan
// matched to composer.lock, which the update took to a version.
func composerPRPackage(name, from, to, id, pos string) LanguagePackage {
	p := npmPackage(name, from, to, id, pos)
	p.Ecosystem = typeComposerVendor
	// The target of a package is chosen when the update runs, so the plan has none.
	p.SelectionLowerBound = ""
	p.Relation = RelationDirect
	p.Origins = []FindingOrigin{{Entity: "img1", Ecosystem: typeComposerVendor, Name: name, Version: from, VulnID: id,
		Target: "var/www/vendor/composer/installed.json", Workload: "compose/app/web"}}
	return p
}

// composerPRItem is the item of the fixture as the update stage leaves it:
// what the plan read and looked for, the PHP version of the project, the
// runtime, and what the update did to composer.lock besides its target.
func composerPRItem(h *prHarness, fx langFixture, src prTreeSource) LanguageItem {
	it := h.langItem(fx)
	files, err := src.files(testRepo, it.Source.CommitSHA)
	if err != nil {
		h.t.Fatal(err)
	}
	it.Source.Absent = []string{"svc/vendor"}
	it.Source.Trees = []SourceTree{{Path: "svc", SHA: dirSHA(files, "svc")}, {Path: "svc/extra", SHA: dirSHA(files, "svc/extra")}}
	it.Composer = &ComposerRecord{PHPVersion: "8.3.12", PHPVersionFrom: phpVersionFromConfig, CooldownSeconds: 7 * 86400, Packages: 3, HasRepositories: true}
	it.Update.Diff = nil
	it.Update.Steps = []UpdateStep{{ID: stepUpdate, Op: "composer.update"}}
	it.Update.Runtime = &RuntimeRecord{ID: "composer2", Version: "2.8.4", PHP: "8.3.12", ComposerPluginAPI: "2.6.0", Image: "docker.io/library/composer@sha256:" + strings.Repeat("a", 64)}
	it.Update.Composer = &ComposerLockChange{
		Targets:       []ComposerPackageChange{{Name: "laminas/laminas-diactoros", From: "2.8.0", To: "2.18.1"}},
		Others:        []ComposerPackageChange{{Name: "psr/http-message", From: "1.0.1", To: "1.1.0"}, {Name: "new/pkg", To: "1.0.0"}, {Name: "old/pkg", From: "0.9.0"}},
		PluginAPIFrom: "2.3.0", PluginAPITo: "2.6.0",
		NewExtensions:        []string{"ext-intl", "lib-icu"},
		ComposerRequirements: []ComposerToolRequirement{{Package: "new/pkg", Version: "1.0.0", Name: "composer-plugin-api", Constraint: "^2.6"}},
	}
	sc := it.SourceCheck
	// What Trivy was given are lockfiles of names and versions only.
	sc.Before = []HashedFile{{Path: "composer.lock", SHA256: sha256Hex([]byte("{\"packages\":[{\"name\":\"laminas/laminas-diactoros\",\"version\":\"2.8.0\"}],\"packages-dev\":[]}"))}}
	sc.After = []HashedFile{{Path: "composer.lock", SHA256: sha256Hex([]byte("{\"packages\":[{\"name\":\"laminas/laminas-diactoros\",\"version\":\"2.18.1\"}],\"packages-dev\":[]}"))}}
	sc.SourceBefore = []HashedFile{{Path: "composer.lock", SHA256: sha256Hex([]byte(fx.files["svc/composer.lock"]))}}
	sc.SourceAfter = []HashedFile{{Path: "composer.lock", SHA256: sha256Hex([]byte(fx.updated["svc/composer.lock"]))}}
	return it
}

func composerHarness(t *testing.T) (*prHarness, langFixture, LanguageItem) {
	t.Helper()
	fx := composerPRFixture()
	h := langHarness(t, fx)
	h.source = prTreeSource{h.gh}
	return h, fx, composerPRItem(h, fx, prTreeSource{h.gh})
}

// A pr_candidate Composer item becomes one pull request whose commit changes
// composer.lock and nothing else, with the marker of a Composer update and the
// description of it.
func TestPRStageComposerMakesAPullRequestOfComposerLockOnly(t *testing.T) {
	h, _, it := composerHarness(t)
	base := h.gh.branch(testRepo, "main")
	u := onlyUnit(t, h.run(prLangPlan(it)))
	wantStatus(t, u, PRStatusCreated, "")
	if u.Language == nil || u.Language.Manager != "composer" || u.Path != "svc/composer.lock" || len(u.Language.Packages) != 1 {
		t.Errorf("unit = %+v", u)
	}
	if len(u.FixTargets) != 1 || u.FixTargets[0].VulnID != "CVE-2023-29530" {
		t.Errorf("fix targets = %+v", u.FixTargets)
	}
	pr := h.gh.pulls(testRepo)[0]
	if !strings.HasPrefix(pr.HeadRef, "kestrelynx/language/web-composer-") {
		t.Errorf("head ref = %q", pr.HeadRef)
	}
	if pr.Title != "Update laminas/laminas-diactoros 2.8.0 to 2.18.1 in svc/composer.lock" {
		t.Errorf("title = %q", pr.Title)
	}
	m, err := parsePRMarker(pr.Body)
	if err != nil || m.Lang == nil || m.Lang.Manager != "composer" || m.verify(testRepoID) != nil {
		t.Fatalf("marker %+v err %v", m, err)
	}
	if len(m.Changes) != 1 || m.Changes[0].Path != "svc/composer.lock" || len(m.Lang.Packages) != 1 || m.Lang.Packages[0].Ecosystem != typeComposerVendor ||
		m.Lang.Packages[0].Name != "laminas/laminas-diactoros" || m.Lang.Packages[0].Adopted != "2.18.1" || m.Lang.InputFingerprint == "" ||
		m.Lang.LockSHA256 != it.Artifacts[0].SHA256 {
		t.Errorf("marker = %+v", m)
	}

	h.gh.mu.Lock()
	rs := h.gh.repos[strings.ToLower(testRepo)]
	before, after := rs.trees[rs.commits[base].tree], rs.trees[rs.commits[pr.HeadSHA].tree]
	h.gh.mu.Unlock()
	if len(before) != len(after) {
		t.Errorf("%d files before, %d after", len(before), len(after))
	}
	for p, e := range after {
		if p != "svc/composer.lock" && before[p] != e {
			t.Errorf("%s changed", p)
		}
	}
	if !strings.Contains(string(h.readHead(pr, "svc/composer.lock")), "2.18.1") {
		t.Error("composer.lock is not the updated one")
	}
}

func TestPRBodyOfAComposerUpdate(t *testing.T) {
	h, _, it := composerHarness(t)
	// Another copy of the same version in the image.
	it.Packages[0].Origins = append(it.Packages[0].Origins, FindingOrigin{Entity: "img1", Ecosystem: typeComposerVendor, Name: "laminas/laminas-diactoros",
		Version: "2.8.0", VulnID: "CVE-2023-29530", Target: "opt/tool/vendor/composer/installed.json", Workload: "compose/app/web"})
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusCreated, "")
	body := h.gh.pulls(testRepo)[0].Body
	if p := os.Getenv("KESTRELYNX_SHOW_BODY"); p != "" {
		_ = os.WriteFile(p, []byte(body), 0o600)
	}
	for _, want := range []string{
		"proposes updating 1 package entry in `svc/composer.lock` of `" + testRepo + "` with `composer`",
		"- `laminas/laminas-diactoros`: `2.8.0` to `2.18.1` (direct dependency)",
		"**Composer update**",
		"The dependencies were updated with Composer in a work container",
		"Composer version: `2.8.4`",
		"No package was installed, and no script or plugin of the project or of a package was run",
		"The update resolved for PHP `8.3.12`, which was taken from `config.platform.php` of composer.json",
		"composer.json has a `repositories` setting",
		"The update did not carry it over; the new versions were chosen from Packagist",
		"The entries of the packages whose version did not change are kept as they were",
		"is a release Packagist lists",
		"at least 7 days old, the cooldown period composer.json sets",
		"`plugin-api-version` of composer.lock changed from `2.3.0` to `2.6.0`",
		"**Packages the update was asked to move (1)**",
		"- `laminas/laminas-diactoros`: `2.8.0` to `2.18.1`\n",
		"**Other packages whose version changed, or that were added or removed (3)**",
		"- `psr/http-message`: `1.0.1` to `1.1.0`\n",
		"- `new/pkg`: added at `1.0.0`\n",
		"- `old/pkg`: `0.9.0` removed\n",
		"**PHP extensions and libraries newly required (2)**",
		"Whether the image that runs the project has them was not checked.",
		"- `ext-intl`\n",
		"- `lib-icu`\n",
		"**What the packages added or updated ask of Composer (1)**",
		"- `new/pkg` `1.0.0`: `composer-plugin-api` `^2.6`\n",
		"**The same version in other places (1)**",
		"which copy it fixes is not known",
		"- `laminas/laminas-diactoros`: `2.8.0`\n",
		"- Files given to Trivy: a lockfile written from composer.lock that holds only the names and versions of its packages (packages at a branch or another development version are left out of it)\n  - Before: `",
		"- Full composer.lock in the repository: `composer.lock sha256:",
		"- Full composer.lock of this pull request: `composer.lock sha256:",
		"Every requirement between the packages of composer.lock that could be judged is met",
		"The update adds no requirement or conflict between the packages that could not be judged",
		"No conflict that could be judged applies",
		"Every version brought in meets the PHP version above and the Composer version that ran",
		"No package went to a lower version",
		"`CVE-2023-29530`",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q:\n%s", want, body)
		}
	}
	// The CI checks: the lock matches composer.json, the install works, and the
	// platform is checked in the image that runs the project.
	for _, want := range []string{
		"`composer validate --no-check-publish`", "`composer install`", "`composer check-platform-reqs`", "`--no-dev`", "`platform-overrides`",
		"    ```sh\n    set -e\n    cd ./svc\n    composer validate --no-check-publish\n    composer install\n    # in the image that runs the project; add --no-dev for a production image\n    composer check-platform-reqs\n    ```\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q:\n%s", want, body)
		}
	}
	if _, err := parsePRMarker(body); err != nil {
		t.Errorf("the description has no marker: %v", err)
	}
}

// What is not there is not in the description: the lines of a condition that
// does not hold are left out, and the PHP version says where it came from.
func TestPRBodyOfAComposerUpdateLeavesOutWhatIsNotThere(t *testing.T) {
	h, _, it := composerHarness(t)
	it.Composer.HasRepositories = false
	it.Composer.CooldownSeconds = 0
	it.Composer.PHPVersionFrom = phpVersionFromImage
	it.Update.Composer.PluginAPIFrom, it.Update.Composer.PluginAPITo = "2.6.0", "2.6.0"
	it.Update.Composer.NewExtensions = nil
	it.Update.Composer.ComposerRequirements = nil
	it.Update.Composer.Others = nil
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusCreated, "")
	body := h.gh.pulls(testRepo)[0].Body
	for _, not := range []string{
		"`repositories` setting", "cooldown period", "plugin-api-version", "newly required", "ask of Composer", "The same version in other places", "Other packages whose version",
	} {
		if strings.Contains(body, not) {
			t.Errorf("the description has %q:\n%s", not, body)
		}
	}
	for _, want := range []string{
		"which was taken from the `PHP_VERSION` of the running image",
		"composer.lock gets no `platform-overrides`, as before",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q", want)
		}
	}

	it.Composer.PHPVersionFrom = phpVersionFromLock
	h2, _, _ := composerHarness(t)
	wantStatus(t, onlyUnit(t, h2.run(prLangPlan(it))), PRStatusCreated, "")
	if b := h2.gh.pulls(testRepo)[0].Body; !strings.Contains(b, "taken from `platform-overrides` of composer.lock") || strings.Contains(b, "gets no `platform-overrides`") {
		t.Errorf("the description of a PHP version from the lock:\n%s", b)
	}

	root := composerCheckScript(".", "# note")
	if strings.Contains(root, "cd ") || !strings.Contains(root, "    set -e\n    composer validate --no-check-publish\n") {
		t.Errorf("script for the root:\n%s", root)
	}
	if got := composerCheckScript("my dir/it's", "# note"); !strings.Contains(got, "    cd './my dir/it'\\''s'\n") {
		t.Errorf("script for an odd directory:\n%s", got)
	}
}

// The Japanese description has the same parts.
func TestPRBodyOfAComposerUpdateInJapanese(t *testing.T) {
	_, _, it := composerHarness(t)
	it.Packages[0].Origins = append(it.Packages[0].Origins, FindingOrigin{Entity: "img1", Name: "laminas/laminas-diactoros", Version: "2.8.0",
		VulnID: "CVE-2023-29530", Target: "opt/tool/vendor/composer/installed.json", Workload: "compose/app/web"})
	body, err := buildLanguagePRBody(languageBodyInput{
		Repo: testRepo, BaseBranch: "main", BaseSHA: hex40('1'), LockPath: "svc/composer.lock", Root: "svc", Item: &it,
		Record: &LangRecord{Manager: "composer", Packages: []LangKeyEntry{{Ecosystem: typeComposerVendor, Name: "laminas/laminas-diactoros", Adopted: "2.18.1"}}},
		Files:  []FileChange{{Path: "svc/composer.lock"}}, Workloads: []string{"compose/app/web"}, Marker: encodeMarker(sampleMarker()), Language: BodyJA,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := os.Getenv("KESTRELYNX_SHOW_BODY"); p != "" {
		_ = os.WriteFile(p+".ja", []byte(body), 0o600)
	}
	for _, want := range []string{
		"**Composer の更新**", "Composer の版: `2.8.4`", "composer.json の `config.platform.php`", "Packagist", "7 日", "`2.3.0` から `2.6.0`",
		"`ext-intl`", "`composer-plugin-api` `^2.6`", "ほかの場所にある同じ版 (1)", "どの写しを直すかは分かりません", "Packagist が脆弱性の報告やマルウェアの印を付けていない", "Trivy に渡したファイル", "リポジトリの composer.lock 全体",
		"`composer check-platform-reqs`", "composer validate --no-check-publish", "リポジトリの composer.lock", "この PR の composer.lock",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q:\n%s", want, body)
		}
	}
	for _, not := range []string{"製品", "勧告"} {
		if strings.Contains(body, not) {
			t.Errorf("the description has %q", not)
		}
	}
}

// The files the plan read and looked for are checked again before the pull
// request is made when the base branch has moved: a changed composer.json or
// composer.lock, a file added to the directory the plan listed, a changed file
// of a directory searched for merge patterns, and a vendor directory that is
// there now.
func TestPRStageComposerChecksWhatThePlanReadWhenTheBaseMoved(t *testing.T) {
	type moved struct {
		name   string
		move   func(h *prHarness)
		edit   func(it *LanguageItem)
		status PRUnitStatus
		reason Reason
	}
	for _, c := range []moved{
		{name: "an unrelated file is pushed", move: func(h *prHarness) { h.addFiles(map[string]string{"README.md": "hi\n"}) },
			status: PRStatusCreated},
		{name: "composer.json changes", move: func(h *prHarness) {
			h.addFiles(map[string]string{"svc/composer.json": "{\"name\":\"acme/app\"}\n"})
		},
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "composer.lock changes", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/composer.lock": "{}\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "a file is added to the directory of the project", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/composer.local.json": "{}\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "a file is added to a directory searched for merge patterns", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/extra/more.json": "{}\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "the vendor directory appears", move: func(h *prHarness) {
			h.addFiles(map[string]string{"svc/vendor/composer/installed.json": "{}\n"})
		},
			edit:   func(it *LanguageItem) { it.Source.Trees = nil },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "a file named like the vendor directory appears", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/vendor": "x\n"}) },
			edit:   func(it *LanguageItem) { it.Source.Trees = nil },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, _, it := composerHarness(t)
			if c.edit != nil {
				c.edit(&it)
			}
			c.move(h)
			u := onlyUnit(t, h.run(prLangPlan(it)))
			wantStatus(t, u, c.status, c.reason)
			if want := c.status == PRStatusCreated; (len(h.gh.pulls(testRepo)) == 1) != want {
				t.Errorf("pulls = %d", len(h.gh.pulls(testRepo)))
			}
		})
	}
}

// An item whose files other than composer.lock changed is not written: a
// Composer update changes composer.lock only.
func TestPRStageComposerRefusesOtherChangedFiles(t *testing.T) {
	h, _, it := composerHarness(t)
	extra := []byte("{}\n")
	it.Artifacts = append(it.Artifacts, ArtifactFile{Path: "svc/composer.json", SHA256: sha256Hex(extra), Size: int64(len(extra)), Mode: "100644", Content: extra})
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusManual, ReasonArtifactsUnusable)
	if len(h.gh.pulls(testRepo)) != 0 {
		t.Error("a pull request was made")
	}
	it.Artifacts = nil
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusManual, ReasonArtifactsUnusable)
}

// The marker of a Composer update has the manager, and a package it left to a
// person is a Composer package without a version.
func TestComposerMarkerRecord(t *testing.T) {
	rec := LangRecord{Manager: "composer", Packages: []LangKeyEntry{{Ecosystem: typeComposerVendor, Name: "a/a", Adopted: "1.0.2"}},
		Remaining: []LangRemaining{{Ecosystem: typeComposerVendor, Name: "b/b", From: "1.0.0", Reason: ReasonComposerFixInOtherSeries, Planned: true, Detail: "a detail"}}}
	if err := rec.wellFormed(); err != nil {
		t.Fatal(err)
	}
	rec.Remaining[0].From = ""
	if rec.wellFormed() == nil {
		t.Error("a planned package without a version is well formed")
	}
	rec.Remaining[0].From, rec.Remaining[0].Ecosystem = "1.0.0", typeGemspec
	if rec.wellFormed() == nil {
		t.Error("a planned gem in a Composer record is well formed")
	}
	rec.Remaining[0].Ecosystem = typeComposerVendor
	rec.Packages[0].Adopted, rec.Packages[0].Removed, rec.Packages[0].From = "", true, "1.0.0"
	if err := rec.wellFormed(); err != nil {
		t.Errorf("a Composer package no longer used: %v", err)
	}
	rec.Packages[0].Ecosystem = typeGemspec
	if rec.wellFormed() == nil {
		t.Error("a gem no longer used is well formed")
	}
	rec.Packages[0].Ecosystem = typeComposerVendor
	rec.Packages[0].Adopted, rec.Packages[0].Removed, rec.Packages[0].From = "1.0.2", false, ""
	rec.Manager = "php"
	if rec.wellFormed() == nil {
		t.Error("the manager php is well formed")
	}
}

// Two passes over the same inputs make one pull request: the second ties the
// item to the first by its fingerprint, which names the package's
// vulnerabilities and not the version the update chose.
func TestComposerPullRequestStandsForItsInputs(t *testing.T) {
	h, _, done := composerHarness(t)
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(done))), PRStatusCreated, "")

	cand := candidateOf(done)
	if LanguageInputFingerprint(cand) != LanguageInputFingerprint(done) {
		t.Fatal("the fingerprint of an item changes when its update runs")
	}
	moved := cand
	moved.Packages = append([]LanguagePackage(nil), cand.Packages...)
	moved.Packages[0].SelectionLowerBound = "2.18.2"
	if LanguageInputFingerprint(moved) != LanguageInputFingerprint(cand) {
		t.Error("the fingerprint names the version the update chose")
	}
	other := cand
	other.Packages = append([]LanguagePackage(nil), cand.Packages...)
	other.Packages[0].CVEs = append(append([]CVERef(nil), cand.Packages[0].CVEs...), CVERef{VulnID: "CVE-2023-0000"})
	if LanguageInputFingerprint(other) == LanguageInputFingerprint(cand) {
		t.Error("the fingerprint ignores a vulnerability of the package")
	}
	// What the plan read and looked for is part of the inputs.
	for name, edit := range map[string]func(it *LanguageItem){
		"a file read": func(it *LanguageItem) {
			it.Source.Files = append([]SourceFile(nil), it.Source.Files...)
			it.Source.Files[0].BlobSHA = "x"
		},
		"an absence": func(it *LanguageItem) {
			it.Source.Absent = append(append([]string(nil), it.Source.Absent...), "svc/web/vendor")
		},
		"a tree": func(it *LanguageItem) {
			it.Source.Trees = append([]SourceTree(nil), it.Source.Trees...)
			it.Source.Trees[0].SHA = "y"
		},
		"the PHP":    func(it *LanguageItem) { c := *it.Composer; c.PHPVersion = "8.4.1"; it.Composer = &c },
		"its source": func(it *LanguageItem) { c := *it.Composer; c.PHPVersionFrom = phpVersionFromLock; it.Composer = &c },
	} {
		x := cand
		edit(&x)
		if LanguageInputFingerprint(x) == LanguageInputFingerprint(cand) {
			t.Errorf("the fingerprint ignores %s", name)
		}
	}

	plan := prLangPlan(cand)
	stage := &stageRun{max: 1, done: map[string]LanguageItem{done.Key: done}}
	_, bound := RunLanguageUpdates(context.Background(), stage.run, &plan, h.store)
	if bound != 1 || len(stage.saw) != 0 {
		t.Fatalf("bound %d, the stage saw %v", bound, stage.saw)
	}
	it := plan.LanguageItems[0]
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateAlreadyProposed || !strings.Contains(it.Detail, "pull request #1") {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	writes := h.gh.writeCount()
	u := onlyUnit(t, h.run(plan))
	if u.Number != 1 || h.gh.writeCount() != writes || len(h.gh.pulls(testRepo)) != 1 {
		t.Errorf("unit = %+v, writes %d to %d, pulls %d", u, writes, h.gh.writeCount(), len(h.gh.pulls(testRepo)))
	}
	if u.Language == nil || len(u.Language.Packages) != 1 || u.Language.Packages[0].Name != "laminas/laminas-diactoros" || u.Language.Packages[0].To != "2.18.1" {
		t.Errorf("language view = %+v", u.Language)
	}
}

// The update key names the checked composer.lock: the same targets with another
// file are another update.
func TestComposerUpdateKeyNamesTheCheckedLock(t *testing.T) {
	_, _, it := composerHarness(t)
	a := buildLanguageUnit(&it, 0)
	if a.manual || a.lang.record == nil || a.lang.record.LockSHA256 != it.Artifacts[0].SHA256 {
		t.Fatalf("unit = %+v", a)
	}
	other := it
	c := []byte("{\"packages\":[{\"name\":\"laminas/laminas-diactoros\",\"version\":\"2.18.1\"},{\"name\":\"psr/http-message\",\"version\":\"1.1.0\"}]}\n")
	other.Artifacts = []ArtifactFile{{Path: "svc/composer.lock", SHA256: sha256Hex(c), Size: int64(len(c)), Mode: "100644", Content: c}}
	b := buildLanguageUnit(&other, 0)
	if b.manual {
		t.Fatalf("unit = %+v", b)
	}
	target := TargetKeyOf(prKindLanguage, 1, "main", "svc/composer.lock", []string{"svc"})
	if ka, kb := a.lang.record.updateKey(target), b.lang.record.updateKey(target); ka == kb {
		t.Error("the update key does not name the file that was checked")
	}
}

// A record rebuilt from a marker whose composer.lock is not the one this cycle
// checked is not marked as made from its inputs.
func TestPRStageComposerDoesNotVerifyAMarkerRecordOfAnotherLock(t *testing.T) {
	prepare := func(t *testing.T) (*prHarness, LanguageItem) {
		h, _, done := composerHarness(t)
		h.run(prLangPlan(done))
		if err := os.Remove(h.dir + "/prs.json"); err != nil {
			t.Fatal(err)
		}
		h.run(prLangPlan(done)) // rebuilt from the marker, and verified
		f := h.load()
		f.PRs[0].InputVerified = false
		f.PRs[0].Lang.InputFingerprint = "forged-in-the-marker"
		if err := h.store.Save(f); err != nil {
			t.Fatal(err)
		}
		return h, done
	}
	t.Run("the same file is verified", func(t *testing.T) {
		h, done := prepare(t)
		h.run(prLangPlan(done))
		if rec := h.load().PRs[0]; !rec.InputVerified || rec.Lang.InputFingerprint != LanguageInputFingerprint(done) {
			t.Errorf("record = verified %v, fingerprint %q", rec.InputVerified, rec.Lang.InputFingerprint)
		}
	})
	t.Run("another file is not", func(t *testing.T) {
		h, done := prepare(t)
		other := done
		c := []byte("{\"packages\":[{\"name\":\"laminas/laminas-diactoros\",\"version\":\"2.18.1\"},{\"name\":\"x/y\",\"version\":\"1.0.0\"}]}\n")
		other.Artifacts = []ArtifactFile{{Path: "svc/composer.lock", SHA256: sha256Hex(c), Size: int64(len(c)), Mode: "100644", Content: c}}
		h.run(prLangPlan(other))
		if rec := h.load().PRs[0]; rec.InputVerified || rec.Lang.InputFingerprint == LanguageInputFingerprint(done) {
			t.Errorf("record = verified %v, fingerprint %q", rec.InputVerified, rec.Lang.InputFingerprint)
		}
	})
}

// manualComposerPackage is a package of the fixture's item that the search for
// a target left to a person.
func manualComposerPackage(name, installed string) LanguagePackage {
	p := composerPRPackage(name, installed, "", "CVE-"+strings.ToUpper(strings.ReplaceAll(name, "/", "-")), "svc/composer.lock")
	p.Occurrences[0].Matched = true
	manualPackage(&p, ReasonComposerFixInOtherSeries, "no version of x/y in the series of 3.1.0 clears its vulnerabilities")
	return p
}

// A package the search for a target left to a person stays in what the update
// was made from: the fingerprint is the one of the plan, which has both
// packages as candidates, so the next cycle ties its item to the pull request;
// the record says what became of the package, and the tied item gets it back as
// manual.
func TestPRStageComposerKeepsThePackagesLeftToAPerson(t *testing.T) {
	h, _, done := composerHarness(t)
	rack := manualComposerPackage("x/y", "3.1.0")
	// The same name at a version composer.lock does not list was never a
	// candidate, and is not the plan's.
	stray := LanguagePackage{Name: "x/y", Ecosystem: typeComposerVendor, Installed: "3.0.0", Action: ActionManual, Reason: ReasonNotFoundInSource,
		Occurrences: []SourceOccurrence{{Path: "svc/composer.lock", Version: "3.1.0"}}}
	done.Packages = append(done.Packages, rack, stray)
	planned := candidateOf(done)
	for i := range planned.Packages {
		p := &planned.Packages[i]
		if p.Name == "x/y" && p.Installed == "3.1.0" {
			p.Action, p.Reason, p.Detail = ActionUpdate, ReasonUpdateCandidateInSource, ""
		}
	}
	if LanguageInputFingerprint(planned) != LanguageInputFingerprint(done) {
		t.Fatal("the fingerprint of the update is not the one of the plan")
	}
	other := done
	other.Packages = append([]LanguagePackage(nil), done.Packages...)
	for i := range other.Packages {
		if p := &other.Packages[i]; p.Name == "x/y" && p.Installed == "3.1.0" {
			p.Occurrences = []SourceOccurrence{{Path: "svc/composer.lock", Version: "3.1.9"}}
		}
	}
	if LanguageInputFingerprint(other) == LanguageInputFingerprint(done) {
		t.Error("a package the plan matched is not in the fingerprint")
	}

	u := onlyUnit(t, h.run(prLangPlan(done)))
	wantStatus(t, u, PRStatusCreated, "")
	if len(u.FixTargets) != 1 || u.FixTargets[0].Package.Name != "laminas/laminas-diactoros" {
		t.Errorf("fix targets = %+v", u.FixTargets)
	}
	left := u.Language.Remaining
	if len(left) != 1 || left[0].From != "3.1.0" || left[0].Name != "x/y" || left[0].Reason != ReasonComposerFixInOtherSeries || !left[0].Planned {
		t.Errorf("the unit's remaining = %+v", left)
	}
	pr := h.gh.pulls(testRepo)[0]
	if !strings.Contains(pr.Body, "Packages whose vulnerabilities this pull request is not shown to clear") || !strings.Contains(pr.Body, "- `x/y` (`composer_fix_in_other_series`)") {
		t.Errorf("the description does not say what became of x/y:\n%s", pr.Body)
	}
	m, err := parsePRMarker(pr.Body)
	if err != nil || m.verify(testRepoID) != nil || len(m.Lang.Remaining) != 1 || !m.Lang.Remaining[0].Planned || m.Lang.Remaining[0].Detail == "" {
		t.Fatalf("marker %+v err %v", m, err)
	}

	// The next cycle plans both packages as candidates: it binds, runs no job,
	// and the tied item shows x/y as a person's again.
	plan := prLangPlan(planned)
	stage := &stageRun{max: 1, done: map[string]LanguageItem{done.Key: done}}
	_, bound := RunLanguageUpdates(context.Background(), stage.run, &plan, h.store)
	if bound != 1 || len(stage.saw) != 0 {
		t.Fatalf("bound %d, the stage saw %v", bound, stage.saw)
	}
	got := plan.LanguageItems[0]
	var restored, updated int
	for _, p := range got.Packages {
		switch {
		case p.Name == "x/y" && p.Action == ActionManual && p.Reason == ReasonComposerFixInOtherSeries && strings.Contains(p.Detail, "series of 3.1.0"):
			restored++
		case p.Action == ActionUpdate:
			updated++
		case p.Name == "x/y" && p.Installed == "3.0.0" && p.Reason != ReasonNotFoundInSource:
			t.Errorf("the stray copy took the reason of the plan's: %+v", p)
		}
	}
	if restored != 1 || updated != 1 {
		t.Errorf("restored %d, still to update %d: %+v", restored, updated, got.Packages)
	}
	writes := h.gh.writeCount()
	u2 := onlyUnit(t, h.run(plan))
	if u2.Number != u.Number || h.gh.writeCount() != writes || len(h.gh.pulls(testRepo)) != 1 {
		t.Errorf("unit = %+v, writes %d to %d", u2, writes, h.gh.writeCount())
	}
	if len(u2.Language.Remaining) != 1 || u2.Language.Remaining[0].Name != "x/y" || u2.Language.Remaining[0].From != "3.1.0" || u2.Language.Remaining[0].Reason != ReasonComposerFixInOtherSeries {
		t.Errorf("the tied unit's remaining = %+v", u2.Language.Remaining)
	}
}

// composerWaitItem is a dependency update candidate of a Composer project that
// has a cooldown period.
func composerWaitItem() LanguageItem {
	return LanguageItem{
		Key: "deps:o/r@main:.#composer", Manager: ManagerComposer, Category: CategoryDependencyUpdateCandidate, Reason: ReasonUpdateCandidateInSource,
		Source: SourceRecord{Repository: "o/r", BaseBranch: "main", Directory: ".", Files: []SourceFile{
			{Path: "composer.lock", BlobSHA: "b"}, {Path: "composer.json", BlobSHA: "a"},
		}, Absent: []string{"vendor"}},
		Composer: &ComposerRecord{PHPVersion: "8.3.12", PHPVersionFrom: phpVersionFromConfig, CooldownSeconds: 7 * 86400},
		Packages: []LanguagePackage{{Name: "a/a", Ecosystem: typeComposerVendor, Installed: "1.0.0", Action: ActionUpdate, CVEs: []CVERef{{VulnID: "CVE-1"}}}},
	}
}

// An item that waits for the cooldown period of composer.json is put off again
// without a job until the time the record gives, and says so with the period.
func TestComposerWaitIsKeptAcrossPasses(t *testing.T) {
	it := composerWaitItem()
	rec := LangWaitRecord{
		Repo: "o/r", BaseBranch: "main", LockPath: "composer.lock", InputFingerprint: LanguageInputFingerprint(it),
		Kind: releaseAgeWait, Count: 1, RetryAfter: waitsNow.Add(time.Hour), LastSeenAt: waitsNow.Add(-time.Hour), PlannedComplete: true,
	}
	store := waitsStore(t, rec)
	plan := &Plan{LanguageItems: []LanguageItem{it}}
	order, bound := BindProposedLanguageUpdatesAt(plan, store, waitsNow)
	got := plan.LanguageItems[0]
	if len(order) != 0 || bound != 0 {
		t.Fatalf("order = %v, bound = %d: an item that waits is not run", order, bound)
	}
	wantCategory(t, got, CategoryDeferred, ReasonReleaseTooNew)
	if got.RetryAfter == nil || !got.RetryAfter.Equal(rec.RetryAfter) || got.inputFingerprint != rec.InputFingerprint {
		t.Errorf("retry = %v, fingerprint = %q", got.RetryAfter, got.inputFingerprint)
	}
	if want := "published less than 7 days ago, the cooldown period composer.json sets; it is tried again after 2026-10-15T13:00:00Z"; !strings.Contains(got.Detail, want) || strings.Contains(got.Detail, "minimum age") {
		t.Errorf("detail = %q", got.Detail)
	}

	// An item whose PHP version is another one has another fingerprint and is
	// not held by the wait.
	php := it
	c := *it.Composer
	c.PHPVersion = "8.4.1"
	php.Composer = &c
	plan = &Plan{LanguageItems: []LanguageItem{php}}
	if order, _ := BindProposedLanguageUpdatesAt(plan, store, waitsNow); len(order) != 1 || plan.LanguageItems[0].Category != CategoryDependencyUpdateCandidate {
		t.Errorf("order = %v, item = %+v", order, plan.LanguageItems[0])
	}

	// After the time, it runs from the start.
	plan = &Plan{LanguageItems: []LanguageItem{it}}
	order, _ = BindProposedLanguageUpdatesAt(plan, store, waitsNow.Add(2*time.Hour))
	if len(order) != 1 || plan.LanguageItems[0].Category != CategoryDependencyUpdateCandidate || plan.LanguageItems[0].priorWait == nil {
		t.Errorf("order = %v, item = %+v", order, plan.LanguageItems[0])
	}
}

// A Composer item tied to a pull request clears the wait it had.
func TestComposerTiedItemClearsTheWait(t *testing.T) {
	h, _, done := composerHarness(t)
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(done))), PRStatusCreated, "")
	cand := candidateOf(done)
	rec := LangWaitRecord{
		Repo: cand.Source.Repository, BaseBranch: "main", LockPath: "svc/composer.lock", InputFingerprint: LanguageInputFingerprint(cand),
		Kind: releaseAgeWait, Count: 1, RetryAfter: time.Now().Add(-time.Hour), LastSeenAt: time.Now().Add(-time.Hour),
	}
	f := h.load()
	f.LangWaits = []LangWaitRecord{rec}
	if err := h.store.Save(f); err != nil {
		t.Fatal(err)
	}
	plan := prLangPlan(cand)
	if _, bound := BindProposedLanguageUpdates(&plan, h.store); bound != 1 {
		t.Fatalf("bound %d", bound)
	}
	if plan.LanguageItems[0].waitIntent == nil || !plan.LanguageItems[0].waitIntent.Clear {
		t.Errorf("wait intent = %+v", plan.LanguageItems[0].waitIntent)
	}
}

// Composer is not among the managers whose bodies, markers or fingerprints
// carry anything of another: the fingerprint of an item of another manager
// does not name a PHP version.
func TestComposerPHPIsNotInOtherFingerprints(t *testing.T) {
	it := waitsItem("deps:o/r@main:.#npm")
	withPHP := it
	withPHP.Composer = &ComposerRecord{PHPVersion: "8.3.12", PHPVersionFrom: phpVersionFromConfig}
	if LanguageInputFingerprint(it) != LanguageInputFingerprint(withPHP) {
		t.Error("the PHP version of a Composer record is in the fingerprint of another manager")
	}
}

// A package the search left to a person that the update took away, or took to
// another version, is part of the pull request: the record has it as updated,
// and an item tied to the pull request in a later pass has it so again.
func TestPRStageComposerKeepsPackagesTheUpdateTookAlong(t *testing.T) {
	h, _, done := composerHarness(t)
	gone := composerPRPackage("b/b", "1.2.0", "", "CVE-B", "svc/composer.lock")
	gone.Action, gone.Reason, gone.Removed = ActionUpdate, ReasonUpdateVerified, true
	moved := composerPRPackage("c/c", "1.0.0", "", "CVE-C", "svc/composer.lock")
	moved.Action, moved.Reason, moved.AdoptedVersion = ActionUpdate, ReasonUpdateVerified, "1.0.5"
	done.Packages = append(done.Packages, gone, moved)

	u := onlyUnit(t, h.run(prLangPlan(done)))
	wantStatus(t, u, PRStatusCreated, "")
	if len(u.Language.Remaining) != 0 || len(u.Language.Packages) != 3 {
		t.Fatalf("view = %+v", u.Language)
	}
	body := h.gh.pulls(testRepo)[0].Body
	for _, want := range []string{"- `b/b` `1.2.0` is no longer used", "- `c/c`: `1.0.0` to `1.0.5`"} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q", want)
		}
	}
	if strings.Contains(body, "is not shown to clear") {
		t.Errorf("the description names packages left to a person:\n%s", body)
	}

	cand := candidateOf(done)
	cand.Packages = append([]LanguagePackage(nil), cand.Packages...)
	for i := range cand.Packages {
		cand.Packages[i].Removed, cand.Packages[i].Action, cand.Packages[i].Reason = false, ActionUpdate, ReasonUpdateCandidateInSource
	}
	if LanguageInputFingerprint(cand) != LanguageInputFingerprint(done) {
		t.Fatal("the fingerprint of the update is not the one of the plan")
	}
	plan := prLangPlan(cand)
	stage := &stageRun{max: 1, done: map[string]LanguageItem{done.Key: done}}
	if _, bound := RunLanguageUpdates(context.Background(), stage.run, &plan, h.store); bound != 1 || len(stage.saw) != 0 {
		t.Fatalf("bound %d, the stage saw %v", bound, stage.saw)
	}
	for _, p := range plan.LanguageItems[0].Packages {
		switch p.Name {
		case "b/b":
			if !p.Removed || p.AdoptedVersion != "" || p.Action != ActionUpdate {
				t.Errorf("b/b = %+v", p)
			}
		case "c/c":
			if p.Removed || p.AdoptedVersion != "1.0.5" || p.Action != ActionUpdate {
				t.Errorf("c/c = %+v", p)
			}
		}
	}
	writes := h.gh.writeCount()
	u2 := onlyUnit(t, h.run(plan))
	if u2.Number != u.Number || h.gh.writeCount() != writes {
		t.Errorf("unit = %+v", u2)
	}
	var sawRemoved, sawMoved bool
	for _, p := range u2.Language.Packages {
		sawRemoved = sawRemoved || (p.Name == "b/b" && p.Removed)
		sawMoved = sawMoved || (p.Name == "c/c" && p.To == "1.0.5" && !p.Removed)
	}
	if !sawRemoved || !sawMoved || len(u2.Language.Remaining) != 0 {
		t.Errorf("the tied unit's view = %+v", u2.Language)
	}
}

// The packages the search had left to a person keep their reasons when an item
// is put off again from the record of its wait, and only the others wait.
func TestComposerWaitKeepsThePackagesLeftToAPerson(t *testing.T) {
	it := composerWaitItem()
	lib := LanguagePackage{Name: "l/lib", Ecosystem: typeComposerVendor, Installed: "2.1.0", Action: ActionUpdate, CVEs: []CVERef{{VulnID: "CVE-L"}},
		Occurrences: []SourceOccurrence{{Path: "composer.lock", Version: "2.1.0", Matched: true}}}
	it.Packages[0].Occurrences = []SourceOccurrence{{Path: "composer.lock", Version: "1.0.0", Matched: true}}
	it.Packages = append(it.Packages, lib)
	fp := LanguageInputFingerprint(it)

	// The pass that put the item off: l/lib has its reason, a/a waits.
	passed := it
	passed.Packages = append([]LanguagePackage(nil), it.Packages...)
	manualPackage(&passed.Packages[1], ReasonComposerFixNotFound, "no version of l/lib is fixed")
	retry := waitsNow.Add(time.Hour)
	passed.Category, passed.Reason, passed.RetryAfter = CategoryDeferred, ReasonReleaseTooNew, &retry
	passed.inputFingerprint = fp
	passed.waitIntent = &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}
	store := waitsStore(t)
	plan := &Plan{LanguageItems: []LanguageItem{passed}}
	if err := RecordLanguageWaits(context.Background(), store, plan, waitsNow); err != nil {
		t.Fatal(err)
	}
	w := loadWaits(t, store)
	if len(w) != 1 || len(w[0].Planned) != 1 || w[0].Planned[0].Name != "l/lib" || w[0].Planned[0].Reason != ReasonComposerFixNotFound {
		t.Fatalf("waits = %+v", w)
	}

	// The next pass: the same inputs are put off without a job.
	next := &Plan{LanguageItems: []LanguageItem{it}}
	order, _ := BindProposedLanguageUpdatesAt(next, store, waitsNow.Add(time.Minute))
	got := next.LanguageItems[0]
	if len(order) != 0 || got.Category != CategoryDeferred || got.Reason != ReasonReleaseTooNew {
		t.Fatalf("order %v item = %s %s", order, got.Category, got.Reason)
	}
	for _, p := range got.Packages {
		switch p.Name {
		case "l/lib":
			if p.Action != ActionManual || p.Reason != ReasonComposerFixNotFound || p.Detail != "no version of l/lib is fixed" {
				t.Errorf("l/lib = %+v", p)
			}
		case "a/a":
			if p.Action != ActionUpdate {
				t.Errorf("a/a = %+v", p)
			}
		}
	}
	// Recording it again keeps what the record holds.
	if err := RecordLanguageWaits(context.Background(), store, next, waitsNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if w := loadWaits(t, store); len(w) != 1 || len(w[0].Planned) != 1 {
		t.Errorf("waits after the second pass = %+v", w)
	}

	// The wait record of another manager holds nothing of the kind.
	npm := waitsItem("deps:o/r@main:.#npm")
	npm.inputFingerprint = LanguageInputFingerprint(npm)
	npm.Packages[0].Occurrences = []SourceOccurrence{{Path: "package-lock.json", Matched: true}}
	manualPackage(&npm.Packages[0], ReasonFixInOtherMajor, "x")
	npm.waitIntent = &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}
	s2 := waitsStore(t)
	if err := RecordLanguageWaits(context.Background(), s2, &Plan{LanguageItems: []LanguageItem{npm}}, waitsNow); err != nil {
		t.Fatal(err)
	}
	if w := loadWaits(t, s2); len(w) != 1 || len(w[0].Planned) != 0 {
		t.Errorf("npm waits = %+v", w)
	}
}

// A wait record of a Composer item is applied again only when it holds every
// package left to a person: with more of them than a record keeps, or in the
// form written before the list was kept, the update runs again.
func TestComposerWaitIsNotAppliedFromAnIncompleteRecord(t *testing.T) {
	build := func(manual int) LanguageItem {
		it := composerWaitItem()
		it.Packages[0].Occurrences = []SourceOccurrence{{Path: "composer.lock", Version: "1.0.0", Matched: true}}
		for i := 0; i < manual; i++ {
			it.Packages = append(it.Packages, LanguagePackage{Name: fmt.Sprintf("m/p%03d", i), Ecosystem: typeComposerVendor, Installed: "1.0.0", Action: ActionUpdate,
				CVEs: []CVERef{{VulnID: "CVE-M"}}, Occurrences: []SourceOccurrence{{Path: "composer.lock", Version: "1.0.0", Matched: true}}})
		}
		return it
	}
	retry := waitsNow.Add(time.Hour)
	record := func(manual int) (LanguageItem, LangWaitRecord) {
		it := build(manual)
		passed := it
		passed.Packages = append([]LanguagePackage(nil), it.Packages...)
		for i := 1; i < len(passed.Packages); i++ {
			manualPackage(&passed.Packages[i], ReasonComposerFixNotFound, "no fix")
		}
		passed.Category, passed.Reason, passed.RetryAfter = CategoryDeferred, ReasonReleaseTooNew, &retry
		passed.inputFingerprint = LanguageInputFingerprint(it)
		passed.waitIntent = &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}
		store := waitsStore(t)
		if err := RecordLanguageWaits(context.Background(), store, &Plan{LanguageItems: []LanguageItem{passed}}, waitsNow); err != nil {
			t.Fatal(err)
		}
		w := loadWaits(t, store)
		if len(w) != 1 {
			t.Fatalf("waits = %+v", w)
		}
		return it, w[0]
	}
	pass := func(it LanguageItem, w LangWaitRecord) (deferred bool, ran int) {
		store := waitsStore(t, w)
		plan := &Plan{LanguageItems: []LanguageItem{it}}
		order, _ := BindProposedLanguageUpdatesAt(plan, store, waitsNow.Add(time.Minute))
		return plan.LanguageItems[0].Category == CategoryDeferred, len(order)
	}

	it, w := record(maxWaitPlanned)
	if !w.PlannedComplete || len(w.Planned) != maxWaitPlanned {
		t.Fatalf("a list that fits: %d complete %v", len(w.Planned), w.PlannedComplete)
	}
	if deferred, ran := pass(it, w); !deferred || ran != 0 {
		t.Errorf("the complete record: deferred %v, ran %d", deferred, ran)
	}

	it, w = record(maxWaitPlanned + 1)
	if w.PlannedComplete || len(w.Planned) != maxWaitPlanned {
		t.Fatalf("a list that does not fit: %d complete %v", len(w.Planned), w.PlannedComplete)
	}
	if deferred, ran := pass(it, w); deferred || ran != 1 {
		t.Errorf("the record that is not complete: deferred %v, ran %d", deferred, ran)
	}

	it, w = record(1)
	w.PlannedComplete, w.Planned = false, nil // the form written before the list was kept
	if deferred, ran := pass(it, w); deferred || ran != 1 {
		t.Errorf("the old form: deferred %v, ran %d", deferred, ran)
	}

	// An item of another manager is applied from its record as it was.
	npm := waitsItem("deps:o/r@main:.#npm")
	npmRec := waitRecordFor(npm, releaseAgeWait, 1)
	npmRec.RetryAfter = retry
	if deferred, ran := pass(npm, npmRec); !deferred || ran != 0 {
		t.Errorf("npm: deferred %v, ran %d", deferred, ran)
	}
}

// The spelling of a Composer name or version in a later scan ("2.1.0" for the
// "v2.1.0" the pull request was made from) does not change which package of
// the item a record entry belongs to.
func TestPRStageComposerMatchesTheRecordWhateverTheSpelling(t *testing.T) {
	h, _, done := composerHarness(t)
	lib := composerPRPackage("l/lib", "v2.1.0", "", "CVE-L", "svc/composer.lock")
	lib.Action, lib.Reason, lib.AdoptedVersion = ActionUpdate, ReasonUpdateVerified, "2.1.4"
	gone := composerPRPackage("b/b", "v1.2.0", "", "CVE-B", "svc/composer.lock")
	gone.Action, gone.Reason, gone.Removed = ActionUpdate, ReasonUpdateVerified, true
	left := composerPRPackage("x/y", "3.1.0", "", "CVE-X", "svc/composer.lock")
	left.Occurrences[0].Matched = true
	manualPackage(&left, ReasonComposerFixInOtherSeries, "no version of x/y in the series of 3.1.0 clears its vulnerabilities")
	done.Packages = append(done.Packages, lib, gone, left)
	first := onlyUnit(t, h.run(prLangPlan(done)))
	wantStatus(t, first, PRStatusCreated, "")

	view := func(u PRUnit) string {
		var parts []string
		for _, p := range u.Language.Packages {
			parts = append(parts, fmt.Sprintf("%s %s>%s removed=%v", p.Name, p.From, p.To, p.Removed))
		}
		for _, r := range u.Language.Remaining {
			parts = append(parts, fmt.Sprintf("left %s %s %s", r.Name, r.From, r.Reason))
		}
		return strings.Join(parts, "; ")
	}
	tied := func(respell func(p *LanguagePackage)) PRUnit {
		cand := candidateOf(done)
		cand.Packages = append([]LanguagePackage(nil), cand.Packages...)
		for i := range cand.Packages {
			p := &cand.Packages[i]
			p.Removed, p.Action, p.Reason = false, ActionUpdate, ReasonUpdateCandidateInSource
			respell(p)
		}
		if LanguageInputFingerprint(cand) != LanguageInputFingerprint(done) {
			t.Fatal("the fingerprint is not the one of the pull request")
		}
		plan := prLangPlan(cand)
		stage := &stageRun{max: 1, done: map[string]LanguageItem{done.Key: done}}
		if _, bound := RunLanguageUpdates(context.Background(), stage.run, &plan, h.store); bound != 1 || len(stage.saw) != 0 {
			t.Fatalf("bound %d, the stage saw %v", bound, stage.saw)
		}
		return onlyUnit(t, h.run(plan))
	}
	same := tied(func(*LanguagePackage) {})
	if strings.Contains(view(same), "target_not_updated") || len(same.Language.Packages) != 3 {
		t.Fatalf("the view with the same spelling: %s", view(same))
	}
	other := tied(func(p *LanguagePackage) {
		p.Name = strings.ToUpper(p.Name)
		p.Installed = strings.TrimPrefix(p.Installed, "v")
	})
	// Only the version spelling differs in what the view shows (the name and
	// version of the item are shown as scanned); what the record says of each
	// package is the same.
	norm := func(s string) string {
		return strings.ToLower(strings.NewReplacer("v2.1.0", "2.1.0", "v1.2.0", "1.2.0").Replace(s))
	}
	if norm(view(other)) != norm(view(same)) || strings.Contains(view(other), "target_not_updated") {
		t.Errorf("the view with the other spelling:\n  %s\nwith the same one:\n  %s", view(other), view(same))
	}
}
