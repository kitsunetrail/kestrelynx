package notify

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func bundlerSource(dir string) remediation.SourceRecord {
	return remediation.SourceRecord{
		Repository: "ex/app", BaseBranch: "main", Directory: dir, CommitSHA: strings.Repeat("a", 40),
		Files: []remediation.SourceFile{
			{Path: dir + "/Gemfile", BlobSHA: strings.Repeat("b", 40)},
			{Path: dir + "/Gemfile.lock", BlobSHA: strings.Repeat("c", 40)},
		},
		Absent: []string{dir + "/gems.rb", dir + "/gems.locked"},
		Origin: remediation.OriginConfig, Confidence: remediation.ConfidenceAsserted,
	}
}

// bundlerGem is a gem of the application's side that Gemfile.lock lists, with
// a reason it needs a person.
func bundlerGem(name, installed, target string, reason remediation.Reason) remediation.LanguagePackage {
	return remediation.LanguagePackage{
		Name: name, Ecosystem: "gemspec", Installed: installed, SelectionLowerBound: target,
		Relation: remediation.RelationDirect, Action: remediation.ActionManual, Reason: reason,
		Occurrences: []remediation.SourceOccurrence{{Path: "svc/Gemfile.lock", Version: installed, Direct: true, Matched: true}},
	}
}

// A gem of Gemfile.lock that needs a person has the command that takes it to
// a newer version a step at a time on a line of its own, whether the update
// found a target version for it or not; a gem Ruby itself bundles, and one
// found where it is not known whether Gemfile.lock manages it, have the reason
// and no command, as have the packages of other managers.
func TestPlanSlack_BundlerManualItemShowsTheCommand(t *testing.T) {
	r, _, _ := planCycleFixture()
	item := func(manager remediation.DependencyManager, reason remediation.Reason) *PlanInfo {
		p := languageFixture()
		p.LanguageItems = []remediation.LanguageItem{{
			Key: "deps:ex/app@main:svc#" + string(manager), Workloads: []string{"compose/shop/api"}, Manager: manager,
			Category: remediation.CategoryManual, Reason: reason, Source: bundlerSource("svc"),
			Packages: []remediation.LanguagePackage{
				bundlerGem("rexml", "3.4.1", "", reason),
				bundlerGem("rack", "3.1.0", "3.1.9", reason),
				{Name: "json", Ecosystem: "gemspec", Installed: "2.9.1", Action: remediation.ActionManual, Reason: remediation.ReasonRubyBundledGem},
				{Name: "ffi", Ecosystem: "gemspec", Installed: "1.15.5", Action: remediation.ActionManual, Reason: remediation.ReasonGemLocationUnknown},
			},
		}}
		return &PlanInfo{Plan: &p, Changed: true}
	}
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		got := slackPlanText(r, item(remediation.ManagerBundler, remediation.ReasonGemFixInOtherSeries), lang)
		for _, want := range []string{"`bundle update --conservative rexml`", "`bundle update --conservative rack`", "json", "ffi", "Gemfile.lock"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q:\n%s", lang, want, got)
			}
		}
		for _, not := range []string{"conservative json", "conservative ffi"} {
			if strings.Contains(got, not) {
				t.Errorf("%s: has %q:\n%s", lang, not, got)
			}
		}
		if n := strings.Count(got, "bundle update"); n != 2 {
			t.Errorf("%s: %d commands:\n%s", lang, n, got)
		}
	}
	// The command is on a line of its own below the gem.
	got := slackPlanText(r, item(remediation.ManagerBundler, remediation.ReasonGemFixInOtherSeries), LanguageEN)
	if !strings.Contains(got, "rack 3.1.0 → 3.1.9") || !strings.Contains(got, "\n    `bundle update --conservative rack`") {
		t.Errorf("the command is not on a line of its own:\n%s", got)
	}
	// Another manager's package has none.
	if got := slackPlanText(r, item(remediation.ManagerNpm, remediation.ReasonGemFixInOtherSeries), LanguageEN); strings.Contains(got, "bundle update") {
		t.Errorf("npm:\n%s", got)
	}
}

// The reasons of the gems Ruby itself bundles and of those found in a place
// that does not say are on the card of a finding: updating Gemfile.lock cannot
// fix a gem Ruby bundles, and the other is only not done automatically.
func TestCardLang_RubySideGems(t *testing.T) {
	r := baseWaitReport(t)
	line := func(reason remediation.Reason) string {
		p := jsoupLangPlan(t, &PlanInfo{Plan: &remediation.Plan{}}, reason)
		p.Plan.LanguageItems[0].Manager = remediation.ManagerBundler
		return actionLineOf(t, r, p, LanguageEN)
	}
	if got, want := line(remediation.ReasonRubyBundledGem), "updating Gemfile.lock cannot fix it ("+planReasonText(LanguageEN, "ruby_bundled_gem")+")"; got != want {
		t.Errorf("bundled gem: got %q want %q", got, want)
	}
	if got, want := line(remediation.ReasonGemLocationUnknown), "it could not be fixed automatically through Gemfile.lock ("+planReasonText(LanguageEN, "gem_location_unknown")+")"; got != want {
		t.Errorf("unknown place: got %q want %q", got, want)
	}
	// A finding without a place is not shown to be one of Ruby's.
	for _, reason := range []remediation.Reason{remediation.ReasonRubyBundledGem, remediation.ReasonGemLocationUnknown} {
		if en, ja := planReasonText(LanguageEN, string(reason)), planReasonText(LanguageJA, string(reason)); en == string(reason) || ja == string(reason) || en == ja {
			t.Errorf("%s: en %q ja %q", reason, en, ja)
		}
	}
}

// An item that waits for the cooldown of the Gemfile says so with its days
// when the next pass puts it off again from the record of the wait, without
// running it (the update stage's own deferral has the same fields, and its text
// is tested with the Bundler cooldown item).
func TestPlanSlack_BundlerCooldownWaitAfterTheRecordedWait(t *testing.T) {
	r, _, _ := planCycleFixture()
	retry := time.Date(2026, 12, 11, 3, 4, 5, 0, time.UTC)
	now := retry.Add(-time.Hour)
	candidate := func() remediation.LanguageItem {
		return remediation.LanguageItem{
			Key: "deps:ex/app@main:svc#bundler", Workloads: []string{"compose/shop/api"}, Manager: remediation.ManagerBundler,
			Category: remediation.CategoryDependencyUpdateCandidate, Reason: remediation.ReasonUpdateCandidateInSource, Source: bundlerSource("svc"),
			Ruby: &remediation.RubyRecord{RubyVersion: "3.4.4", CooldownDays: 7},
			Packages: []remediation.LanguagePackage{func() remediation.LanguagePackage {
				p := bundlerGem("rexml", "3.4.1", "", "")
				p.Action, p.Reason = remediation.ActionUpdate, remediation.ReasonUpdateCandidateInSource
				return p
			}()},
		}
	}
	// The pass that found the wait recorded it.
	it := candidate()
	store := remediation.PRStore{Dir: t.TempDir()}
	if err := store.Save(remediation.PRStoreFile{NextSeq: 1, LangWaits: []remediation.LangWaitRecord{{
		Repo: "ex/app", BaseBranch: "main", LockPath: "svc/Gemfile.lock", InputFingerprint: remediation.LanguageInputFingerprint(it),
		Kind: "release_age", Count: 1, RetryAfter: retry, LastSeenAt: now.Add(-time.Hour),
	}}}); err != nil {
		t.Fatal(err)
	}
	plan := languageFixture()
	plan.LanguageItems = []remediation.LanguageItem{it}
	order, _ := remediation.BindProposedLanguageUpdatesAt(&plan, store, now)
	if got := plan.LanguageItems[0]; len(order) != 0 || got.Category != remediation.CategoryDeferred || got.Reason != remediation.ReasonReleaseTooNew || got.RetryAfter == nil {
		t.Fatalf("order %v item = %s %s", order, got.Category, got.Reason)
	}
	got := slackPlanText(r, &PlanInfo{Plan: &plan, Changed: true}, LanguageEN)
	if !strings.Contains(got, "a version the update brings in was published less than 7 days ago, the cooldown the Gemfile sets") || strings.Contains(got, "72 hours") {
		t.Errorf("en:\n%s", got)
	}
	got = slackPlanText(r, &PlanInfo{Plan: &plan, Changed: true}, LanguageJA)
	if !strings.Contains(got, "更新で入る版の公開から、Gemfile の cooldown の 7 日が経っていない") || strings.Contains(got, "72時間") {
		t.Errorf("ja:\n%s", got)
	}
}

// gemCardFinding is a finding of an installed gem whose gemspec is at path.
func gemCardFinding(name, ver, id, path string) scanner.Finding {
	f := nodeFinding(name, ver, id, path)
	f.Type = "gemspec"
	return f
}

const (
	appGemspec  = "usr/local/bundle/specifications/rexml-3.4.1.gemspec"
	rubyGemspec = "usr/local/lib/ruby/gems/3.4.0/specifications/default/rexml-3.4.1.gemspec"
)

// rexmlCardPlan is a plan whose Bundler item holds the gems with the findings
// given, and whose pull request moves rexml 3.4.1 to 3.4.2.
func rexmlCardPlan(t *testing.T, app, side []scanner.Finding) *PlanInfo {
	li := remediation.LanguageItem{Key: langItemKey, Manager: remediation.ManagerBundler, Category: remediation.CategoryPRCandidate, Reason: remediation.ReasonUpdateVerified,
		Ruby: &remediation.RubyRecord{RubyVersion: "3.4.4", CooldownDays: 7}}
	appPkg := remediation.LanguagePackage{Name: "rexml", Ecosystem: "gemspec", Installed: "3.4.1", Action: remediation.ActionUpdate, AdoptedVersion: "3.4.2"}
	if len(app) > 0 {
		appPkg = langPackage(t, "", app...)
		appPkg.AdoptedVersion = "3.4.2"
	}
	li.Packages = append(li.Packages, appPkg)
	if len(side) > 0 {
		li.Packages = append(li.Packages, langPackage(t, remediation.ReasonRubyBundledGem, side...))
	}
	u := remediation.PRUnit{Kind: "language", Key: langUnitKey, ItemKey: langItemKey, Repo: "ex/api", Path: "Gemfile.lock", Status: remediation.PRStatusCreated, Number: 12,
		URL:      "https://github.com/ex/api/pull/12",
		Language: &remediation.PRLanguage{Manager: "bundler", Root: ".", Packages: []remediation.PRLanguagePackage{{Name: "rexml", Ecosystem: "gemspec", From: "3.4.1", To: "3.4.2"}}}}
	return withPR(&PlanInfo{Plan: &remediation.Plan{LanguageItems: []remediation.LanguageItem{li}}}, langAssigned(), u)
}

// The finding of a gem is decided by where its gemspec was found. A copy Ruby
// bundles is not updated by the pull request of the application's gem of the
// same name and version; a card that has both says the application's is in the
// pull request and Ruby's stays.
func TestCardLang_RubySideCopyIsNotFixedByThePullRequest(t *testing.T) {
	appF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", appGemspec)
	rubyF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", rubyGemspec)
	link := "<https://github.com/ex/api/pull/12|#12>"
	reasonEN, reasonJA := planReasonText(LanguageEN, "ruby_bundled_gem"), planReasonText(LanguageJA, "ruby_bundled_gem")

	// Only Ruby's copy is in the image.
	r := globalReport(t, rubyF)
	p := rexmlCardPlan(t, nil, []scanner.Finding{rubyF})
	if got, want := actionLineOf(t, r, p, LanguageEN), "updating Gemfile.lock cannot fix it ("+reasonEN+")"; got != want {
		t.Errorf("only Ruby's copy (en): got %q want %q", got, want)
	}
	if got, want := actionLineOf(t, r, p, LanguageJA), "Gemfile.lock の更新では直せない（"+reasonJA+"）"; got != want {
		t.Errorf("only Ruby's copy (ja): got %q want %q", got, want)
	}

	// Only the application's copy: the pull request fixes it.
	r = globalReport(t, appF)
	p = rexmlCardPlan(t, []scanner.Finding{appF}, nil)
	if got, want := actionLineOf(t, r, p, LanguageEN), "updated to 3.4.2 in Pull Request "+link; got != want {
		t.Errorf("only the application's copy: got %q want %q", got, want)
	}

	// The other copy is in a place that does not say what it is: nothing is
	// said of Ruby's own, only that it cannot be told.
	unknownF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", "usr/share/rubygems-integration/all/specifications/rexml-3.4.1.gemspec")
	r = globalReport(t, appF, unknownF)
	p = rexmlCardPlan(t, []scanner.Finding{appF}, []scanner.Finding{unknownF})
	p.Plan.LanguageItems[0].Packages[1].Reason = remediation.ReasonGemLocationUnknown
	unknownEN := planReasonText(LanguageEN, "gem_location_unknown")
	en := actionLineOf(t, r, p, LanguageEN)
	if !strings.HasPrefix(en, "updated to 3.4.2 in Pull Request "+link) || !strings.Contains(en, "whether this pull request fixes the copy found in another place cannot be told ("+unknownEN+")") || strings.Contains(en, "Ruby itself bundles stays") {
		t.Errorf("unknown place (en): %q", en)
	}
	if ja := actionLineOf(t, r, p, LanguageJA); !strings.Contains(ja, "別の場所にある写しをこの PR が直すかは分からない") || strings.Contains(ja, "Ruby 本体に同梱の写しは残る") {
		t.Errorf("unknown place (ja): %q", ja)
	}

	// Both copies.
	r = globalReport(t, appF, rubyF)
	p = rexmlCardPlan(t, []scanner.Finding{appF}, []scanner.Finding{rubyF})
	en = actionLineOf(t, r, p, LanguageEN)
	if !strings.HasPrefix(en, "updated to 3.4.2 in Pull Request "+link) || !strings.Contains(en, "the copy Ruby itself bundles stays ("+reasonEN+")") {
		t.Errorf("both copies (en): %q", en)
	}
	ja := actionLineOf(t, r, p, LanguageJA)
	if !strings.Contains(ja, "Ruby 本体に同梱の写しは残る（"+reasonJA+"）") && !strings.Contains(ja, "Ruby 本体に同梱の写しは残る("+reasonJA+")") {
		t.Errorf("both copies (ja): %q", ja)
	}
}

// The finding card of a Bundler item that waits for the cooldown of the Gemfile
// says so in days, as the plan message does, whether the update stage put the
// item off or the next pass did from the record of the wait.
func TestCardLang_BundlerCooldownDays(t *testing.T) {
	appF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", appGemspec)
	r := globalReport(t, appF)
	retry := time.Date(2026, 12, 11, 3, 4, 5, 0, time.UTC)
	candidate := func() remediation.LanguageItem {
		li := remediation.LanguageItem{Key: langItemKey, Manager: remediation.ManagerBundler, Source: bundlerSource("svc"),
			Category: remediation.CategoryDependencyUpdateCandidate, Reason: remediation.ReasonUpdateCandidateInSource,
			Ruby: &remediation.RubyRecord{RubyVersion: "3.4.4", CooldownDays: 7}}
		p := langPackage(t, "", appF)
		p.Reason = remediation.ReasonUpdateCandidateInSource
		li.Packages = []remediation.LanguagePackage{p}
		return li
	}
	check := func(name string, li remediation.LanguageItem) {
		t.Helper()
		p := &PlanInfo{Plan: &remediation.Plan{LanguageItems: []remediation.LanguageItem{li}}}
		en := actionLineOf(t, r, p, LanguageEN)
		if !strings.Contains(en, "less than 7 days ago, the cooldown the Gemfile sets") || strings.Contains(en, "72 hours") {
			t.Errorf("%s (en): %q", name, en)
		}
		ja := actionLineOf(t, r, p, LanguageJA)
		if !strings.Contains(ja, "Gemfile の cooldown の 7 日が経っていない") || strings.Contains(ja, "72時間") {
			t.Errorf("%s (ja): %q", name, ja)
		}
	}
	first := candidate()
	first.Category, first.Reason, first.RetryAfter = remediation.CategoryDeferred, remediation.ReasonReleaseTooNew, &retry
	check("first deferral", first)

	it := candidate()
	store := remediation.PRStore{Dir: t.TempDir()}
	now := retry.Add(-time.Hour)
	if err := store.Save(remediation.PRStoreFile{NextSeq: 1, LangWaits: []remediation.LangWaitRecord{{
		Repo: "ex/app", BaseBranch: "main", LockPath: "svc/Gemfile.lock", InputFingerprint: remediation.LanguageInputFingerprint(it),
		Kind: "release_age", Count: 1, RetryAfter: retry, LastSeenAt: now.Add(-time.Hour),
	}}}); err != nil {
		t.Fatal(err)
	}
	plan := remediation.Plan{LanguageItems: []remediation.LanguageItem{it}}
	if order, _ := remediation.BindProposedLanguageUpdatesAt(&plan, store, now); len(order) != 0 || plan.LanguageItems[0].Reason != remediation.ReasonReleaseTooNew {
		t.Fatalf("order %v item %s", order, plan.LanguageItems[0].Reason)
	}
	check("the rebind", plan.LanguageItems[0])

	// Another manager keeps the general text.
	npm := first
	npm.Manager = remediation.ManagerNpm
	p := &PlanInfo{Plan: &remediation.Plan{LanguageItems: []remediation.LanguageItem{npm}}}
	if en := actionLineOf(t, r, p, LanguageEN); strings.Contains(en, "cooldown") {
		t.Errorf("npm: %q", en)
	}
}

// A gem the lock lists at another version is shown with both versions and the
// command, not as one the file does not list.
func TestPlanSlack_BundlerGemAtAnotherVersionInTheLock(t *testing.T) {
	r, _, _ := planCycleFixture()
	p := languageFixture()
	rack := bundlerGem("rack", "3.1.0", "", remediation.ReasonNotFoundInSource)
	rack.Occurrences = []remediation.SourceOccurrence{{Path: "svc/Gemfile.lock", Version: "3.1.9", Direct: true}}
	p.LanguageItems = []remediation.LanguageItem{{
		Key: "deps:ex/app@main:svc#bundler", Workloads: []string{"compose/shop/api"}, Manager: remediation.ManagerBundler,
		Category: remediation.CategoryManual, Reason: remediation.ReasonPackagesManual, Source: bundlerSource("svc"),
		Packages: []remediation.LanguagePackage{rack},
	}}
	got := slackPlanText(r, &PlanInfo{Plan: &p, Changed: true}, LanguageEN)
	for _, want := range []string{"rack: the image has 3.1.0, Gemfile.lock has 3.1.9", "`bundle update --conservative rack`"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "does not list") {
		t.Errorf("shown as not listed:\n%s", got)
	}
}

// A copy of Ruby's own and a copy in a place that does not say, of the same
// finding in one image, each give their reason, with or without a copy of the
// application's; the note on the one found elsewhere speaks of the pull
// request only when there is one.
func TestCardLang_BothKindsOfOtherCopies(t *testing.T) {
	appF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", appGemspec)
	rubyF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", rubyGemspec)
	unknownF := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", "usr/share/rubygems-integration/all/specifications/rexml-3.4.1.gemspec")
	rubyEN, unknownEN := planReasonText(LanguageEN, "ruby_bundled_gem"), planReasonText(LanguageEN, "gem_location_unknown")
	rubyJA, unknownJA := planReasonText(LanguageJA, "ruby_bundled_gem"), planReasonText(LanguageJA, "gem_location_unknown")
	build := func(app []scanner.Finding) *PlanInfo {
		p := rexmlCardPlan(t, app, []scanner.Finding{rubyF})
		u := langPackage(t, remediation.ReasonGemLocationUnknown, unknownF)
		p.Plan.LanguageItems[0].Packages = append(p.Plan.LanguageItems[0].Packages, u)
		return p
	}

	// Without the application's copy: both reasons, and no pull request in them.
	r := globalReport(t, rubyF, unknownF)
	p := build(nil)
	p.Plan.LanguageItems[0].Packages = p.Plan.LanguageItems[0].Packages[1:]
	en := actionLineOf(t, r, p, LanguageEN)
	want := "updating Gemfile.lock cannot fix it (" + rubyEN + ", whether updating Gemfile.lock also fixes the copy found in another place cannot be told (" + unknownEN + "))"
	if en != want {
		t.Errorf("no application copy (en):\n got %q\nwant %q", en, want)
	}
	ja := actionLineOf(t, r, p, LanguageJA)
	if !strings.Contains(ja, rubyJA) || !strings.Contains(ja, unknownJA) || !strings.Contains(ja, "Gemfile.lock の更新で別の場所の写しも直るかは分からない") {
		t.Errorf("no application copy (ja): %q", ja)
	}

	// With all three: the pull request fixes the application's, and both of
	// the others are named.
	r = globalReport(t, appF, rubyF, unknownF)
	p = build([]scanner.Finding{appF})
	en = actionLineOf(t, r, p, LanguageEN)
	for _, w := range []string{"updated to 3.4.2 in Pull Request", "the copy Ruby itself bundles stays (" + rubyEN + ")", "whether this pull request fixes the copy found in another place cannot be told (" + unknownEN + ")"} {
		if !strings.Contains(en, w) {
			t.Errorf("all three (en) lacks %q: %q", w, en)
		}
	}
	ja = actionLineOf(t, r, p, LanguageJA)
	if !strings.Contains(ja, rubyJA) || !strings.Contains(ja, unknownJA) {
		t.Errorf("all three (ja): %q", ja)
	}

	// An application copy that waits for the cooldown has no pull request yet.
	r = globalReport(t, appF, unknownF)
	p = rexmlCardPlan(t, []scanner.Finding{appF}, []scanner.Finding{unknownF})
	li := &p.Plan.LanguageItems[0]
	li.Packages[1].Reason = remediation.ReasonGemLocationUnknown
	li.Category, li.Reason = remediation.CategoryDeferred, remediation.ReasonReleaseTooNew
	li.Packages[0].Reason = ""
	p.Plan.PullRequests, p.Plan.PRItems = nil, nil
	en = actionLineOf(t, r, p, LanguageEN)
	if !strings.Contains(en, "whether updating Gemfile.lock also fixes the copy found in another place cannot be told") || strings.Contains(en, "this pull request") || !strings.Contains(en, "7 days") {
		t.Errorf("deferred: %q", en)
	}
	ja = actionLineOf(t, r, p, LanguageJA)
	if !strings.Contains(ja, "Gemfile の cooldown の 7 日が経っていない") || !strings.Contains(ja, "Gemfile.lock の更新で別の場所の写しも直るかは分からない") || strings.Contains(ja, "この PR") {
		t.Errorf("deferred (ja): %q", ja)
	}
}

// The card of several findings does not depend on their order: the copies of
// every finding are matched before the one that speaks is chosen.
func TestCardLang_SeveralFindingsInAnyOrder(t *testing.T) {
	unkA := gemCardFinding("rexml", "3.4.1", "CVE-2031-0021", "usr/share/rubygems-integration/all/specifications/rexml-3.4.1.gemspec")
	rubyB := gemCardFinding("rexml", "3.4.1", "CVE-2031-0022", rubyGemspec)
	// The first finding has only an unknown-place copy, the second only Ruby's.
	build := func(first, second scanner.Finding) (analyze.Report, *PlanInfo) {
		p := rexmlCardPlan(t, nil, nil)
		li := &p.Plan.LanguageItems[0]
		li.Packages = []remediation.LanguagePackage{
			langPackage(t, remediation.ReasonRubyBundledGem, rubyB),
			langPackage(t, remediation.ReasonGemLocationUnknown, unkA),
		}
		p.Plan.PullRequests, p.Plan.PRItems = nil, nil
		return globalReport(t, first, second), p
	}
	r1, p1 := build(unkA, rubyB)
	r2, p2 := build(rubyB, unkA)
	// The report sorts the vulnerabilities of a package, so the second card is
	// given them in the other order here.
	reversed := 0
	for _, sec := range [][]analyze.ImageFindings{r2.Actionable, r2.Watch, r2.WontFix, r2.EOLPackages} {
		for i := range sec {
			for j := range sec[i].Packages {
				vs := sec[i].Packages[j].Vulns
				if len(vs) > 1 {
					slices.Reverse(vs)
					reversed++
				}
			}
		}
	}
	if reversed == 0 {
		t.Fatal("no package of the report has more than one vulnerability")
	}
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		a, b := actionLineOf(t, r1, p1, lang), actionLineOf(t, r2, p2, lang)
		if a == "" || a != b {
			t.Errorf("%s: the order changes the card:\n %q\n %q", lang, a, b)
		}
		if !strings.Contains(a, planReasonText(lang, "ruby_bundled_gem")) || !strings.Contains(a, planReasonText(lang, "gem_location_unknown")) {
			t.Errorf("%s: a reason is missing: %q", lang, a)
		}
	}
}
