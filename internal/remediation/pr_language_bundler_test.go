package remediation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bundlerPRFixture is a Bundler update of a project whose Gemfile includes
// another file by a constant name, with a Gemfile.local beside it and a
// .ruby-version the plan used for the Ruby of the project; only Gemfile.lock
// changes.
func bundlerPRFixture() langFixture {
	return langFixture{
		manager: ManagerBundler, root: "svc",
		files: map[string]string{
			"svc/Gemfile":           "source \"https://rubygems.org\"\n\ngem \"rexml\"\neval_gemfile \"gemfiles/rails.rb\"\n",
			"svc/Gemfile.local":     "gem \"extra\"\n",
			"svc/gemfiles/rails.rb": "gem \"rake\"\n",
			"svc/.ruby-version":     "3.4.4\n",
			"svc/Gemfile.lock":      "GEM\n  remote: https://rubygems.org/\n  specs:\n    rexml (3.4.1)\n",
		},
		updated: map[string]string{"svc/Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rexml (3.4.2)\n"},
		pkgs:    []LanguagePackage{gemPackage("rexml", "3.4.1", "3.4.2", "GHSA-REXML-1", "svc/Gemfile.lock")},
	}
}

func gemPackage(name, from, to, id, pos string) LanguagePackage {
	p := npmPackage(name, from, to, id, pos)
	p.Ecosystem = typeGemspec
	// The target of a gem is chosen when the update runs, so the plan has none.
	p.SelectionLowerBound = ""
	p.Relation = RelationDirect
	return p
}

// bundlerPRItem is the item of the fixture as the update stage leaves it: what
// the plan read and looked for, the Ruby of the project, and what the update
// did to Gemfile.lock besides its target.
func bundlerPRItem(h *prHarness, fx langFixture, src prTreeSource) LanguageItem {
	it := h.langItem(fx)
	files, err := src.files(testRepo, it.Source.CommitSHA)
	if err != nil {
		h.t.Fatal(err)
	}
	it.Source.Absent = []string{"svc/gems.rb", "svc/gems.locked", "svc/gemfiles/missing.rb"}
	it.Source.Trees = []SourceTree{{Path: "svc", SHA: dirSHA(files, "svc")}, {Path: "svc/gemfiles", SHA: dirSHA(files, "svc/gemfiles")}}
	it.Ruby = &RubyRecord{RubyVersion: "3.4.4", RubyVersionFrom: rubyVersionFromFile, BundledWith: "2.6.9", CooldownDays: 7, GemNames: 3}
	it.Update.Diff = nil
	it.Update.Steps = []UpdateStep{{ID: stepBundlerPin, Op: "bundler.pin"}, {ID: stepBundlerRelock, Op: "bundler.relock"}}
	it.Update.Runtime = &RuntimeRecord{ID: "ruby3.4", Version: "3.4.4", RubyGems: "3.6.9", Image: "docker.io/library/ruby@sha256:" + strings.Repeat("a", 64)}
	it.Update.Tool = &ToolRecord{Name: "bundler", Version: "2.6.9", Source: toolSourceDeclared, Format: "gem", SHA256: strings.Repeat("b", 64)}
	it.Update.Bundler = &BundlerLockChange{
		Targets:     []BundlerGemChange{{Name: "rexml", From: "3.4.1", To: "3.4.2"}},
		Others:      []BundlerGemChange{{Name: "strscan", From: "3.1.0", To: "3.1.1"}, {Name: "newgem", To: "1.0.0"}, {Name: "oldgem", From: "0.9.0"}},
		MaxRubyGems: "3.6.2", MaxRubyGemsOp: ">",
	}
	// Ruby itself bundles another copy of the gem the update moves.
	it.Packages = append(it.Packages,
		LanguagePackage{Name: "rexml", Ecosystem: typeGemspec, Installed: "3.4.0", Action: ActionManual, Reason: ReasonRubyBundledGem,
			Detail: "the image has the gem as one Ruby itself bundles (its gemspec is at usr/local/lib/ruby/gems/3.4.0/specifications/default/rexml-3.4.0.gemspec)"},
		LanguagePackage{Name: "ffi", Ecosystem: typeGemspec, Installed: "1.0.0", Action: ActionManual, Reason: ReasonRubyBundledGem},
		LanguagePackage{Name: "rexml", Ecosystem: typeGemspec, Installed: "3.3.0", Action: ActionManual, Reason: ReasonGemLocationUnknown})
	return it
}

func bundlerHarness(t *testing.T) (*prHarness, langFixture, LanguageItem) {
	t.Helper()
	fx := bundlerPRFixture()
	h := langHarness(t, fx)
	h.source = prTreeSource{h.gh}
	return h, fx, bundlerPRItem(h, fx, prTreeSource{h.gh})
}

// A pr_candidate Bundler item becomes one pull request whose commit changes
// Gemfile.lock and nothing else, with the marker of a Bundler update and the
// description of it.
func TestPRStageBundlerMakesAPullRequestOfGemfileLockOnly(t *testing.T) {
	h, _, it := bundlerHarness(t)
	base := h.gh.branch(testRepo, "main")
	u := onlyUnit(t, h.run(prLangPlan(it)))
	wantStatus(t, u, PRStatusCreated, "")
	if u.Language == nil || u.Language.Manager != "bundler" || u.Path != "svc/Gemfile.lock" || len(u.Language.Packages) != 1 {
		t.Errorf("unit = %+v", u)
	}
	if len(u.FixTargets) != 1 || u.FixTargets[0].VulnID != "GHSA-REXML-1" {
		t.Errorf("fix targets = %+v", u.FixTargets)
	}
	pr := h.gh.pulls(testRepo)[0]
	if !strings.HasPrefix(pr.HeadRef, "kestrelynx/language/web-bundler-") {
		t.Errorf("head ref = %q", pr.HeadRef)
	}
	if pr.Title != "Update rexml 3.4.1 to 3.4.2 in svc/Gemfile.lock" {
		t.Errorf("title = %q", pr.Title)
	}
	m, err := parsePRMarker(pr.Body)
	if err != nil || m.Lang == nil || m.Lang.Manager != "bundler" || m.verify(testRepoID) != nil {
		t.Fatalf("marker %+v err %v", m, err)
	}
	if len(m.Changes) != 1 || m.Changes[0].Path != "svc/Gemfile.lock" || len(m.Lang.Packages) != 1 || m.Lang.Packages[0].Ecosystem != typeGemspec ||
		m.Lang.Packages[0].Name != "rexml" || m.Lang.Packages[0].Adopted != "3.4.2" || m.Lang.InputFingerprint == "" {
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
		if p != "svc/Gemfile.lock" && before[p] != e {
			t.Errorf("%s changed", p)
		}
	}
	if !strings.Contains(string(h.readHead(pr, "svc/Gemfile.lock")), "rexml (3.4.2)") {
		t.Error("Gemfile.lock is not the updated one")
	}
}

func TestPRBodyOfABundlerUpdate(t *testing.T) {
	h, _, it := bundlerHarness(t)
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusCreated, "")
	body := h.gh.pulls(testRepo)[0].Body
	for _, want := range []string{
		"proposes updating 1 package entry in `svc/Gemfile.lock` of `" + testRepo + "` with `bundler`",
		"- `rexml`: `3.4.1` to `3.4.2` (direct dependency)",
		"**Bundler update**",
		"The Gemfile of the project was not sent; a Gemfile written from Gemfile.lock was used",
		"is a release the rubygems.org index lists",
		"The Ruby version of the project, `3.4.4`, meets what each of those releases requires",
		"at least 7 days old, the cooldown the Gemfile sets",
		"The highest RubyGems requirement of those releases is `> 3.6.2`",
		"**Gems the update was asked to move (1)**",
		"- `rexml`: `3.4.1` to `3.4.2`\n",
		"**Other gems whose version changed, or that were added or removed (3)**",
		"- `strscan`: `3.1.0` to `3.1.1`\n",
		"- `newgem`: added at `1.0.0`\n",
		"- `oldgem`: `0.9.0` removed\n",
		"`GHSA-REXML-1`",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q:\n%s", want, body)
		}
	}
	// The copy of the gem Ruby bundles stays, and only that one is named: the
	// other bundled gem is not one the update moves, and the copy of unknown
	// origin is not Ruby's.
	for _, want := range []string{"**Gems also bundled with Ruby (1)**", "- `rexml`: `3.4.0`\n", "This pull request does not change it, so its findings stay."} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q", want)
		}
	}
	for _, not := range []string{"`ffi`", "`3.3.0`"} {
		if strings.Contains(body, not) {
			t.Errorf("the description names %s", not)
		}
	}
	// The CI check: Bundler is frozen from its first start, the lockfile it
	// uses is the one of the pull request, and the install leaves it alone.
	for _, want := range []string{
		"`BUNDLE_FROZEN=true`", "`Bundler.definition.lockfile`", "`bundle install`",
		"    ```sh\n    set -e\n    export BUNDLE_FROZEN=true\n    cd ./svc\n    bundle install\n    test \"$(bundle exec ruby -e 'puts Bundler.definition.lockfile')\" = \"$PWD/Gemfile.lock\"\n    git diff --exit-code -- Gemfile.lock\n    ```\n",
		"Every dependency Gemfile.lock lists for its platforms is met",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q:\n%s", want, body)
		}
	}
	if _, err := parsePRMarker(body); err != nil {
		t.Errorf("the description has no marker: %v", err)
	}
}

// What is not there is not in the description: no RubyGems line without a
// version that asks for one, no cooldown line without a cooldown, no section
// of gems Ruby bundles without a copy of an updated gem, and no change of
// directory for a project at the root.
func TestPRBodyOfABundlerUpdateLeavesOutWhatIsNotThere(t *testing.T) {
	h, _, it := bundlerHarness(t)
	it.Update.Bundler.MaxRubyGems = ""
	it.Ruby.CooldownDays = 0
	it.Packages = it.Packages[:1]
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusCreated, "")
	body := h.gh.pulls(testRepo)[0].Body
	for _, not := range []string{"RubyGems version", "cooldown the Gemfile sets", "bundled with Ruby"} {
		if strings.Contains(body, not) {
			t.Errorf("the description has %q:\n%s", not, body)
		}
	}
	if !strings.Contains(body, "The Ruby version of the project") {
		t.Error("the description lacks the Ruby version check")
	}

	root := bundlerCheckScript(".")
	if strings.Contains(root, "cd ") || !strings.Contains(root, "    export BUNDLE_FROZEN=true\n    bundle install\n    test ") {
		t.Errorf("script for the root:\n%s", root)
	}
	if got := bundlerCheckScript("my dir/it's"); !strings.Contains(got, "    cd './my dir/it'\\''s'\n") {
		t.Errorf("script for an odd directory:\n%s", got)
	}
}

// The Japanese description has the same parts.
func TestPRBodyOfABundlerUpdateInJapanese(t *testing.T) {
	_, _, it := bundlerHarness(t)
	body, err := buildLanguagePRBody(languageBodyInput{
		Repo: testRepo, BaseBranch: "main", BaseSHA: hex40('1'), LockPath: "svc/Gemfile.lock", Root: "svc", Item: &it,
		Record: &LangRecord{Manager: "bundler", Packages: []LangKeyEntry{{Ecosystem: typeGemspec, Name: "rexml", Adopted: "3.4.2"}}},
		Files:  []FileChange{{Path: "svc/Gemfile.lock"}}, Workloads: []string{"compose/app/web"}, Marker: encodeMarker(sampleMarker()), Language: BodyJA,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"**Bundler の更新**", "rubygems.org", "3.6.2", "`BUNDLE_FROZEN=true`", "git diff --exit-code -- Gemfile.lock", "Ruby 本体にも同梱されている gem (1)"} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q:\n%s", want, body)
		}
	}
}

// The files the plan read and looked for are checked again before the pull
// request is made when the base branch has moved: a changed Gemfile or
// included file, a Gemfile file that was added to the directory, a changed
// .ruby-version, and a file the plan did not find that is there now.
func TestPRStageBundlerChecksWhatThePlanReadWhenTheBaseMoved(t *testing.T) {
	type moved struct {
		name   string
		move   func(h *prHarness)
		status PRUnitStatus
		reason Reason
	}
	for _, c := range []moved{
		{name: "an unrelated file is pushed", move: func(h *prHarness) { h.addFiles(map[string]string{"README.md": "hi\n"}) },
			status: PRStatusCreated},
		{name: "the Gemfile changes", move: func(h *prHarness) {
			h.addFiles(map[string]string{"svc/Gemfile": "source \"https://rubygems.org\"\ngem \"rack\"\n"})
		},
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "Gemfile.lock changes", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/Gemfile.lock": "other\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "a Gemfile file is changed", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/Gemfile.local": "gem \"other\"\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "an included file is changed", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/gemfiles/rails.rb": "gem \"rails\"\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "a Gemfile file is added to the directory", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/Gemfile.test": "gem \"rspec\"\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "a file is added to the directory an include was looked for in", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/gemfiles/missing.rb": "gem \"x\"\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: ".ruby-version changes", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/.ruby-version": "3.3.6\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "gems.rb appears", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/gems.rb": "source \"https://rubygems.org\"\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
		{name: "gems.locked appears", move: func(h *prHarness) { h.addFiles(map[string]string{"svc/gems.locked": "GEM\n"}) },
			status: PRStatusDeferred, reason: ReasonSourceChanged},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, _, it := bundlerHarness(t)
			c.move(h)
			u := onlyUnit(t, h.run(prLangPlan(it)))
			wantStatus(t, u, c.status, c.reason)
			if want := c.status == PRStatusCreated; (len(h.gh.pulls(testRepo)) == 1) != want {
				t.Errorf("pulls = %d", len(h.gh.pulls(testRepo)))
			}
		})
	}
}

// An item whose files other than Gemfile.lock changed is not written: a
// Bundler update changes Gemfile.lock only.
func TestPRStageBundlerRefusesOtherChangedFiles(t *testing.T) {
	h, _, it := bundlerHarness(t)
	extra := []byte("source \"https://rubygems.org\"\n")
	it.Artifacts = append(it.Artifacts, ArtifactFile{Path: "svc/Gemfile", SHA256: sha256Hex(extra), Size: int64(len(extra)), Mode: "100644", Content: extra})
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusManual, ReasonArtifactsUnusable)
	if len(h.gh.pulls(testRepo)) != 0 {
		t.Error("a pull request was made")
	}
}

// A Bundler gem that is no longer used is not a thing a Bundler update says,
// and the marker of a Bundler update has the manager.
func TestBundlerMarkerRecord(t *testing.T) {
	rec := LangRecord{Manager: "bundler", Packages: []LangKeyEntry{{Ecosystem: typeGemspec, Name: "rexml", Adopted: "3.4.2"}}}
	if err := rec.wellFormed(); err != nil {
		t.Fatal(err)
	}
	rec.Packages[0].Adopted, rec.Packages[0].Removed, rec.Packages[0].From = "", true, "3.4.1"
	if rec.wellFormed() == nil {
		t.Error("a gem no longer used is well formed")
	}
	rec.Manager = "bundle"
	if rec.wellFormed() == nil {
		t.Error("the manager bundle is well formed")
	}
}

// Two passes over the same inputs make one pull request: the second ties the
// item to the first by its fingerprint, which names the gem's vulnerabilities
// and not the version the update chose.
func TestBundlerPullRequestStandsForItsInputs(t *testing.T) {
	h, _, done := bundlerHarness(t)
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(done))), PRStatusCreated, "")

	cand := candidateOf(done)
	if LanguageInputFingerprint(cand) != LanguageInputFingerprint(done) {
		t.Fatal("the fingerprint of an item changes when its update runs")
	}
	moved := cand
	moved.Packages = append([]LanguagePackage(nil), cand.Packages...)
	moved.Packages[0].SelectionLowerBound = "3.4.3"
	if LanguageInputFingerprint(moved) != LanguageInputFingerprint(cand) {
		t.Error("the fingerprint names the version the update chose")
	}
	other := cand
	other.Packages = append([]LanguagePackage(nil), cand.Packages...)
	other.Packages[0].CVEs = append(append([]CVERef(nil), cand.Packages[0].CVEs...), CVERef{VulnID: "GHSA-REXML-2"})
	if LanguageInputFingerprint(other) == LanguageInputFingerprint(cand) {
		t.Error("the fingerprint ignores a vulnerability of the gem")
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
	res := h.run(plan)
	u := onlyUnit(t, res)
	if u.Number != 1 || h.gh.writeCount() != writes || len(h.gh.pulls(testRepo)) != 1 {
		t.Errorf("unit = %+v, writes %d to %d, pulls %d", u, writes, h.gh.writeCount(), len(h.gh.pulls(testRepo)))
	}
	// The pull request the item is tied to says what it moves the gem to.
	if u.Language == nil || len(u.Language.Packages) != 1 || u.Language.Packages[0].Name != "rexml" || u.Language.Packages[0].To != "3.4.2" {
		t.Errorf("language view = %+v", u.Language)
	}
}

// bundlerWaitItem is a dependency update candidate of a Bundler project that
// has a cooldown.
func bundlerWaitItem() LanguageItem {
	return LanguageItem{
		Key: "deps:o/r@main:.#bundler", Manager: ManagerBundler, Category: CategoryDependencyUpdateCandidate, Reason: ReasonUpdateCandidateInSource,
		Source: SourceRecord{Repository: "o/r", BaseBranch: "main", Directory: ".", Files: []SourceFile{
			{Path: "Gemfile.lock", BlobSHA: "b"}, {Path: "Gemfile", BlobSHA: "a"},
		}, Absent: []string{"gems.rb", "gems.locked"}},
		Ruby:     &RubyRecord{RubyVersion: "3.4.4", RubyVersionFrom: rubyVersionFromLock, BundledWith: "4.0.20", CooldownDays: 7},
		Packages: []LanguagePackage{{Name: "rexml", Ecosystem: typeGemspec, Installed: "3.4.1", Action: ActionUpdate, CVEs: []CVERef{{VulnID: "GHSA-1"}}}},
	}
}

// An item that waits for the cooldown of the Gemfile is put off again without
// a job until the time the record gives, and says so in days.
func TestBundlerWaitIsKeptAcrossPasses(t *testing.T) {
	it := bundlerWaitItem()
	rec := LangWaitRecord{
		Repo: "o/r", BaseBranch: "main", LockPath: "Gemfile.lock", InputFingerprint: LanguageInputFingerprint(it),
		Kind: releaseAgeWait, Count: 1, RetryAfter: waitsNow.Add(time.Hour), LastSeenAt: waitsNow.Add(-time.Hour),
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
	if want := "published less than 7 days ago, the cooldown the Gemfile asks for; it is tried again after 2026-10-15T13:00:00Z"; !strings.Contains(got.Detail, want) || strings.Contains(got.Detail, "minimum age") {
		t.Errorf("detail = %q", got.Detail)
	}

	// An item of another manager keeps the general text.
	npm := waitsItem("deps:o/r@main:.#npm")
	npmRec := waitRecordFor(npm, releaseAgeWait, 1)
	npmRec.RetryAfter = waitsNow.Add(time.Hour)
	plan = &Plan{LanguageItems: []LanguageItem{npm}}
	BindProposedLanguageUpdatesAt(plan, waitsStore(t, npmRec), waitsNow)
	if d := plan.LanguageItems[0].Detail; !strings.Contains(d, "less than the minimum age ago") {
		t.Errorf("npm detail = %q", d)
	}

	// After the time, it runs from the start.
	plan = &Plan{LanguageItems: []LanguageItem{it}}
	order, _ = BindProposedLanguageUpdatesAt(plan, store, waitsNow.Add(2*time.Hour))
	if len(order) != 1 || plan.LanguageItems[0].Category != CategoryDependencyUpdateCandidate || plan.LanguageItems[0].priorWait == nil {
		t.Errorf("order = %v, item = %+v", order, plan.LanguageItems[0])
	}
}

// A Bundler item that was run clears its wait, and one that was put off again
// for the cooldown keeps it.
func TestBundlerRunClearsTheWait(t *testing.T) {
	it := bundlerWaitItem()
	rec := LangWaitRecord{
		Repo: "o/r", BaseBranch: "main", LockPath: "Gemfile.lock", InputFingerprint: LanguageInputFingerprint(it),
		Kind: releaseAgeWait, Count: 1, RetryAfter: waitsNow.Add(-time.Hour), LastSeenAt: waitsNow.Add(-time.Hour),
	}
	store := waitsStore(t, rec)
	plan := &Plan{LanguageItems: []LanguageItem{it}}
	order, _ := BindProposedLanguageUpdatesAt(plan, store, waitsNow)
	if len(order) != 1 {
		t.Fatalf("order = %v", order)
	}
	// The pass ended the item without a new wait.
	plan.LanguageItems[0].Category, plan.LanguageItems[0].Reason = CategoryManual, ReasonUpdateStepFailed
	clearBundlerWait(&plan.LanguageItems[0])
	if err := RecordLanguageWaits(context.Background(), store, plan, waitsNow); err != nil {
		t.Fatal(err)
	}
	if w := loadWaits(t, store); len(w) != 0 {
		t.Errorf("waits = %+v", w)
	}
}

// A Bundler update can move more than its targets, so the update key names the
// file that was checked: a record rebuilt from a marker whose Gemfile.lock is
// not the one this cycle checked is not marked as made from its inputs.
func TestPRStageBundlerDoesNotVerifyAMarkerRecordOfAnotherLockfile(t *testing.T) {
	prepare := func(t *testing.T) (*prHarness, LanguageItem) {
		h, _, done := bundlerHarness(t)
		h.run(prLangPlan(done))
		if err := os.Remove(filepath.Join(h.dir, "prs.json")); err != nil {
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
		c := []byte("GEM\n  remote: https://rubygems.org/\n  specs:\n    rexml (3.4.2)\n    strscan (3.1.1)\n")
		other.Artifacts = []ArtifactFile{{Path: "svc/Gemfile.lock", SHA256: sha256Hex(c), Size: int64(len(c)), Mode: "100644", Content: c}}
		h.run(prLangPlan(other))
		if rec := h.load().PRs[0]; rec.InputVerified || rec.Lang.InputFingerprint == LanguageInputFingerprint(done) {
			t.Errorf("record = verified %v, fingerprint %q", rec.InputVerified, rec.Lang.InputFingerprint)
		}
	})
}

// manualGem is a gem of the fixture's item that the search for a target left to
// a person.
func manualGem(name, installed string) LanguagePackage {
	p := gemPackage(name, installed, "", "GHSA-"+strings.ToUpper(name), "svc/Gemfile.lock")
	p.Occurrences[0].Matched = true
	manualPackage(&p, ReasonGemFixInOtherSeries, "no version of rack in the series of 3.1.0 clears its vulnerabilities")
	return p
}

// A gem the search for a target left to a person stays in what the update was
// made from: the fingerprint is the one of the plan, which has both gems as
// candidates, so the next cycle ties its item to the pull request; the record
// says what became of the gem, and the tied item gets it back as manual.
func TestPRStageBundlerKeepsTheGemsLeftToAPerson(t *testing.T) {
	h, _, done := bundlerHarness(t)
	rack := manualGem("rack", "3.1.0")
	// Ruby bundles another copy of the same gem, which is not the plan's.
	rubyRack := LanguagePackage{Name: "rack", Ecosystem: typeGemspec, Installed: "3.0.0", Action: ActionManual, Reason: ReasonRubyBundledGem}
	done.Packages = append(done.Packages, rack, rubyRack)
	planned := candidateOf(done)
	for i := range planned.Packages {
		p := &planned.Packages[i]
		if p.Name == "rack" && p.Installed == "3.1.0" {
			p.Action, p.Reason, p.Detail = ActionUpdate, ReasonUpdateCandidateInSource, ""
		}
	}
	if LanguageInputFingerprint(planned) != LanguageInputFingerprint(done) {
		t.Fatal("the fingerprint of the update is not the one of the plan")
	}
	// A gem the lock lists at another version was never a candidate.
	other := done
	other.Packages = append([]LanguagePackage(nil), done.Packages...)
	for i := range other.Packages {
		if p := &other.Packages[i]; p.Name == "rack" && p.Installed == "3.1.0" {
			p.Occurrences = []SourceOccurrence{{Path: "svc/Gemfile.lock", Version: "3.1.9"}}
		}
	}
	if LanguageInputFingerprint(other) == LanguageInputFingerprint(done) {
		t.Error("a gem the plan matched is not in the fingerprint")
	}

	u := onlyUnit(t, h.run(prLangPlan(done)))
	wantStatus(t, u, PRStatusCreated, "")
	if len(u.FixTargets) != 1 || u.FixTargets[0].Package.Name != "rexml" {
		t.Errorf("fix targets = %+v", u.FixTargets)
	}
	var left []PRLanguageRemaining
	for _, r := range u.Language.Remaining {
		left = append(left, r)
	}
	if len(left) != 1 || left[0].From != "3.1.0" || left[0].Name != "rack" || left[0].Reason != ReasonGemFixInOtherSeries || !left[0].Planned {
		t.Errorf("the unit's remaining = %+v", left)
	}
	pr := h.gh.pulls(testRepo)[0]
	if !strings.Contains(pr.Body, "Gems this pull request does not update") || !strings.Contains(pr.Body, "- `rack` (`gem_fix_in_other_series`)") {
		t.Errorf("the description does not say what became of rack:\n%s", pr.Body)
	}
	m, err := parsePRMarker(pr.Body)
	if err != nil || m.verify(testRepoID) != nil || len(m.Lang.Remaining) != 1 || !m.Lang.Remaining[0].Planned || m.Lang.Remaining[0].Detail == "" {
		t.Fatalf("marker %+v err %v", m, err)
	}

	// The next cycle plans both gems as candidates: it binds, runs no job, and
	// the tied item shows rack as a person's again.
	plan := prLangPlan(planned)
	stage := &stageRun{max: 1, done: map[string]LanguageItem{done.Key: done}}
	_, bound := RunLanguageUpdates(context.Background(), stage.run, &plan, h.store)
	if bound != 1 || len(stage.saw) != 0 {
		t.Fatalf("bound %d, the stage saw %v", bound, stage.saw)
	}
	got := plan.LanguageItems[0]
	var restored, updated int
	for _, p := range got.Packages {
		if p.Name == "rack" && p.Installed == "3.0.0" && p.Reason != ReasonRubyBundledGem {
			t.Errorf("the copy of Ruby's own took the reason of the application's: %+v", p)
		}
		switch {
		case p.Name == "rack" && p.Action == ActionManual && p.Reason == ReasonGemFixInOtherSeries && strings.Contains(p.Detail, "series of 3.1.0"):
			restored++
		case p.Action == ActionUpdate:
			updated++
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
	if len(u2.Language.Remaining) != 1 || u2.Language.Remaining[0].Name != "rack" || u2.Language.Remaining[0].From != "3.1.0" || u2.Language.Remaining[0].Reason != ReasonGemFixInOtherSeries {
		t.Errorf("the tied unit's remaining = %+v", u2.Language.Remaining)
	}
}

// A gem that moved along with the targets and has a copy of Ruby's own is named
// as one that stays too.
func TestPRBodyOfABundlerUpdateNamesRubySideCopiesOfMovedGems(t *testing.T) {
	h, _, it := bundlerHarness(t)
	it.Packages = append(it.Packages, LanguagePackage{Name: "strscan", Ecosystem: typeGemspec, Installed: "3.1.0", Action: ActionManual, Reason: ReasonRubyBundledGem})
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(it))), PRStatusCreated, "")
	body := h.gh.pulls(testRepo)[0].Body
	for _, want := range []string{"**Gems also bundled with Ruby (2)**", "- `strscan`: `3.1.0`\n", "- `rexml`: `3.4.0`\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("the description lacks %q", want)
		}
	}
}

// The requirement of RubyGems is given with its operator, and the one that
// leaves out more wins at the same version.
func TestGemRequirementFloorOp(t *testing.T) {
	for _, c := range []struct {
		in    []string
		v, op string
	}{
		{[]string{">= 3.6.2"}, "3.6.2", ">="},
		{[]string{">= 3.6.2", "> 3.6.2"}, "3.6.2", ">"},
		{[]string{"> 3.6.2", ">= 3.6.2"}, "3.6.2", ">"},
		{[]string{">= 3.0", "~> 3.5"}, "3.5", "~>"},
		{[]string{"< 4"}, "", ""},
	} {
		if v, op := gemRequirementFloorOp(c.in); v != c.v || op != c.op {
			t.Errorf("%v = %q %q, want %q %q", c.in, v, op, c.v, c.op)
		}
	}
}
