package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func composerSource(dir string) remediation.SourceRecord {
	return remediation.SourceRecord{
		Repository: "ex/app", BaseBranch: "main", Directory: dir, CommitSHA: strings.Repeat("a", 40),
		Files: []remediation.SourceFile{
			{Path: dir + "/composer.json", BlobSHA: strings.Repeat("b", 40)},
			{Path: dir + "/composer.lock", BlobSHA: strings.Repeat("c", 40)},
		},
		Absent: []string{dir + "/vendor"},
		Origin: remediation.OriginConfig, Confidence: remediation.ConfidenceAsserted,
	}
}

// composerPkg is a package that composer.lock lists, with a reason it needs a
// person.
func composerPkg(name, installed, target string, reason remediation.Reason) remediation.LanguagePackage {
	return remediation.LanguagePackage{
		Name: name, Ecosystem: "composer-vendor", Installed: installed, SelectionLowerBound: target,
		Relation: remediation.RelationDirect, Action: remediation.ActionManual, Reason: reason,
		Occurrences: []remediation.SourceOccurrence{{Path: "svc/composer.lock", Version: installed, Direct: true, Matched: true}},
	}
}

// A package of composer.lock that needs a person has the command that takes it
// to a newer version with what it depends on on a line of its own, whether the
// update found a target version for it or not; a package the lock does not
// list, and one whose name is not a Composer name, have the reason and no
// command, as have the packages of other managers.
func TestPlanSlack_ComposerManualItemShowsTheCommand(t *testing.T) {
	r, _, _ := planCycleFixture()
	item := func(manager remediation.DependencyManager, reason remediation.Reason) *PlanInfo {
		p := languageFixture()
		notListed := remediation.LanguagePackage{Name: "x/not-listed", Ecosystem: "composer-vendor", Installed: "1.0.0", Action: remediation.ActionManual, Reason: remediation.ReasonNotFoundInSource}
		odd := composerPkg("a/b; rm -rf /", "1.0.0", "", reason)
		dash := composerPkg("-evil/pkg", "1.0.0", "", reason)
		p.LanguageItems = []remediation.LanguageItem{{
			Key: "deps:ex/app@main:svc#" + string(manager), Workloads: []string{"compose/shop/api"}, Manager: manager,
			Category: remediation.CategoryManual, Reason: reason, Source: composerSource("svc"),
			Packages: []remediation.LanguagePackage{
				composerPkg("laminas/laminas-diactoros", "2.8.0", "", reason),
				composerPkg("symfony/http-kernel", "5.4.1", "5.4.9", reason),
				notListed, odd, dash,
			},
		}}
		return &PlanInfo{Plan: &p, Changed: true}
	}
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		got := slackPlanText(r, item(remediation.ManagerComposer, remediation.ReasonComposerFixInOtherSeries), lang)
		for _, want := range []string{"`composer update laminas/laminas-diactoros --with-dependencies`", "`composer update symfony/http-kernel --with-dependencies`", "x/not-listed", "composer.lock"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q:\n%s", lang, want, got)
			}
		}
		if n := strings.Count(got, "composer update"); n != 2 {
			t.Errorf("%s: %d commands:\n%s", lang, n, got)
		}
		if strings.Contains(got, "composer update a/b") || strings.Contains(got, "composer update -evil") {
			t.Errorf("%s: a command for an odd name:\n%s", lang, got)
		}
	}
	// The command is on a line of its own below the package.
	got := slackPlanText(r, item(remediation.ManagerComposer, remediation.ReasonComposerFixInOtherSeries), LanguageEN)
	if !strings.Contains(got, "symfony/http-kernel 5.4.1 → 5.4.9") || !strings.Contains(got, "\n    `composer update symfony/http-kernel --with-dependencies`") {
		t.Errorf("the command is not on a line of its own:\n%s", got)
	}
	// Another manager's package has none.
	if got := slackPlanText(r, item(remediation.ManagerNpm, remediation.ReasonComposerFixInOtherSeries), LanguageEN); strings.Contains(got, "composer update") {
		t.Errorf("npm:\n%s", got)
	}
	// And a Bundler gem keeps its own command.
	if got := slackPlanText(r, item(remediation.ManagerBundler, remediation.ReasonGemFixInOtherSeries), LanguageEN); strings.Contains(got, "composer update") || !strings.Contains(got, "bundle update --conservative") {
		t.Errorf("bundler:\n%s", got)
	}
}

// composerSeveralItem is an item of a Composer update whose package was found
// at one version in the installed.json files given.
func composerSeveralItem(category remediation.Category, targets ...string) remediation.LanguageItem {
	p := composerPkg("laminas/laminas-diactoros", "2.8.0", "2.18.1", "")
	p.Action, p.AdoptedVersion = remediation.ActionUpdate, "2.18.1"
	for _, tg := range targets {
		p.Origins = append(p.Origins, remediation.FindingOrigin{Entity: "img1", Name: p.Name, Version: p.Installed, VulnID: "CVE-1", Target: tg, Workload: "compose/shop/api"})
	}
	return remediation.LanguageItem{
		Key: "deps:ex/app@main:svc#composer", Workloads: []string{"compose/shop/api"}, Manager: remediation.ManagerComposer,
		Category: category, Reason: remediation.ReasonUpdateVerified, Source: composerSource("svc"),
		Packages: []remediation.LanguagePackage{p},
	}
}

// A package found at the same version in more than one installed.json of an
// image is named with a note that an update of composer.lock does not say which
// copy it fixes, in the plan message and, for a pull request, on its unit; one
// found in a single file has none.
func TestPlanSlack_ComposerPackageInSeveralInstalledJSON(t *testing.T) {
	r, _, _ := planCycleFixture()
	const a, b = "var/www/vendor/composer/installed.json", "opt/tool/vendor/composer/installed.json"
	build := func(category remediation.Category, targets ...string) *PlanInfo {
		p := languageFixture()
		p.LanguageItems = []remediation.LanguageItem{composerSeveralItem(category, targets...)}
		return &PlanInfo{Plan: &p, Changed: true}
	}
	for _, category := range []remediation.Category{remediation.CategoryPRCandidate} {
		en := slackPlanText(r, build(category, a, b), LanguageEN)
		if want := "laminas/laminas-diactoros 2.8.0: the same version is also in another installed.json of the image, so which copy updating composer.lock fixes cannot be told"; !strings.Contains(en, want) {
			t.Errorf("%s (en) lacks %q:\n%s", category, want, en)
		}
		ja := slackPlanText(r, build(category, a, b), LanguageJA)
		if want := "laminas/laminas-diactoros 2.8.0: 同じ版が別の installed.json にもあり、composer.lock の更新でどの写しが直るかは分からない"; !strings.Contains(ja, want) {
			t.Errorf("%s (ja) lacks %q:\n%s", category, want, ja)
		}
		for _, targets := range [][]string{{a}, {a, a}, nil} {
			if got := slackPlanText(r, build(category, targets...), LanguageEN); strings.Contains(got, "installed.json") {
				t.Errorf("%s with %d copies:\n%s", category, len(targets), got)
			}
		}
	}
	// Two images that each have one copy are not several copies of one image.
	p := build(remediation.CategoryPRCandidate, a)
	p.Plan.LanguageItems[0].Packages[0].Origins = append(p.Plan.LanguageItems[0].Packages[0].Origins,
		remediation.FindingOrigin{Entity: "img2", Name: "laminas/laminas-diactoros", Version: "2.8.0", VulnID: "CVE-1", Target: b, Workload: "compose/shop/web"})
	if got := slackPlanText(r, p, LanguageEN); strings.Contains(got, "installed.json") {
		t.Errorf("two images:\n%s", got)
	}
	// Another manager's package has no such note.
	other := build(remediation.CategoryPRCandidate, a, b)
	other.Plan.LanguageItems[0].Manager = remediation.ManagerNpm
	if got := slackPlanText(r, other, LanguageEN); strings.Contains(got, "installed.json") {
		t.Errorf("npm:\n%s", got)
	}

	// The unit of the pull request has it too.
	unit := build(remediation.CategoryPRCandidate, a, b)
	li := unit.Plan.LanguageItems[0]
	unit.Plan.PullRequests = []remediation.PRUnit{{
		Kind: "language", Key: "u1", ItemKey: li.Key, Repo: "ex/app", Path: "svc/composer.lock", Status: remediation.PRStatusCreated, Number: 12,
		URL:       "https://github.com/ex/app/pull/12",
		Workloads: []string{"compose/shop/api"},
		Language:  &remediation.PRLanguage{Manager: "composer", Root: "svc", Packages: []remediation.PRLanguagePackage{{Name: "laminas/laminas-diactoros", Ecosystem: "composer-vendor", From: "2.8.0", To: "2.18.1"}}},
	}}
	if got := slackPlanText(r, unit, LanguageEN); !strings.Contains(got, "the same version is also in another installed.json of the image") {
		t.Errorf("unit:\n%s", got)
	}
}

// composerCardFinding is a finding of an installed Composer package.
func composerCardFinding(name, ver, id string) scanner.Finding {
	f := nodeFinding(name, ver, id, "")
	f.Type = "composer-vendor"
	return f
}

// The card of a finding of a package that was found in more than one
// installed.json of the image says that which copy the update fixes cannot be
// told, beside what the pull request does.
func TestCardLang_ComposerPackageInSeveralInstalledJSON(t *testing.T) {
	f := composerCardFinding("laminas/laminas-diactoros", "2.8.0", "CVE-2031-0031")
	r := globalReport(t, f)
	plan := func(targets ...string) *PlanInfo {
		li := remediation.LanguageItem{Key: langItemKey, Manager: remediation.ManagerComposer, Category: remediation.CategoryPRCandidate, Reason: remediation.ReasonUpdateVerified,
			Composer: &remediation.ComposerRecord{PHPVersion: "8.3.12", PHPVersionFrom: "image"}}
		p := langPackage(t, "", f)
		p.AdoptedVersion = "2.18.1"
		base := p.Origins[0]
		p.Origins = nil
		for _, tg := range targets {
			o := base
			o.Target = tg
			p.Origins = append(p.Origins, o)
		}
		li.Packages = []remediation.LanguagePackage{p}
		u := remediation.PRUnit{Kind: "language", Key: langUnitKey, ItemKey: langItemKey, Repo: "ex/api", Path: "composer.lock", Status: remediation.PRStatusCreated, Number: 12,
			URL:      "https://github.com/ex/api/pull/12",
			Language: &remediation.PRLanguage{Manager: "composer", Root: ".", Packages: []remediation.PRLanguagePackage{{Name: "laminas/laminas-diactoros", Ecosystem: p.Ecosystem, From: "2.8.0", To: "2.18.1"}}}}
		return withPR(&PlanInfo{Plan: &remediation.Plan{LanguageItems: []remediation.LanguageItem{li}}}, langAssigned(), u)
	}
	const a, b = "var/www/vendor/composer/installed.json", "opt/tool/vendor/composer/installed.json"
	link := "<https://github.com/ex/api/pull/12|#12>"
	en := actionLineOf(t, r, plan(a, b), LanguageEN)
	if !strings.HasPrefix(en, "updated to 2.18.1 in Pull Request "+link) || !strings.Contains(en, "the same version is also in another installed.json of the image, so which copy updating composer.lock fixes cannot be told") {
		t.Errorf("several copies (en): %q", en)
	}
	ja := actionLineOf(t, r, plan(a, b), LanguageJA)
	if !strings.Contains(ja, "同じ版が別の installed.json にもあり、composer.lock の更新でどの写しが直るかは分からない") {
		t.Errorf("several copies (ja): %q", ja)
	}
	if got, want := actionLineOf(t, r, plan(a), LanguageEN), "updated to 2.18.1 in Pull Request "+link; got != want {
		t.Errorf("one copy: got %q want %q", got, want)
	}
}

// A Composer item that waits for its cooldown period says so on the card with
// the period, whether the update stage put it off or the next pass did from the
// record of the wait.
func TestCardLang_ComposerCooldownPeriod(t *testing.T) {
	f := composerCardFinding("laminas/laminas-diactoros", "2.8.0", "CVE-2031-0031")
	r := globalReport(t, f)
	li := remediation.LanguageItem{Key: langItemKey, Manager: remediation.ManagerComposer, Source: composerSource("svc"),
		Category: remediation.CategoryDeferred, Reason: remediation.ReasonReleaseTooNew,
		Composer: &remediation.ComposerRecord{PHPVersion: "8.3.12", PHPVersionFrom: "image", CooldownSeconds: 3 * 86400}}
	p := langPackage(t, "", f)
	p.Reason = remediation.ReasonUpdateCandidateInSource
	li.Packages = []remediation.LanguagePackage{p}
	plan := &PlanInfo{Plan: &remediation.Plan{LanguageItems: []remediation.LanguageItem{li}}}
	if en := actionLineOf(t, r, plan, LanguageEN); !strings.Contains(en, "less than 3 days ago, the cooldown period composer.json sets") || strings.Contains(en, "72 hours") {
		t.Errorf("en: %q", en)
	}
	if ja := actionLineOf(t, r, plan, LanguageJA); !strings.Contains(ja, "composer.json の cooldown の期間(3 日)が経っていない") || strings.Contains(ja, "72時間") {
		t.Errorf("ja: %q", ja)
	}
}
