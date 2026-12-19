package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

const (
	rmKey      = "removal:ex/app@main:Dockerfile#0"
	rmWorkload = "compose/shop/web"
	rmPRURL    = "https://github.com/ex/app/pull/7"
)

func rmPackages(names ...string) []remediation.RemovalPackage {
	var out []remediation.RemovalPackage
	for _, n := range names {
		out = append(out, remediation.RemovalPackage{Name: n, Version: "1.0-r0"})
	}
	return out
}

// rmItem is a removal candidate for one build stage: six packages purged by
// deleting apk-tools, and three findings of which one stays.
func rmItem() remediation.RemovalItem {
	return remediation.RemovalItem{
		Key: rmKey, Workloads: []string{rmWorkload},
		Category: remediation.CategoryPRCandidate,
		Source:   remediation.DockerfileSource{Repository: "ex/app", BaseBranch: "main", Path: "Dockerfile"},
		Remove:   []string{"apk-tools"},
		Removed:  rmPackages("apk-tools", "libapk", "libssl3", "zlib", "musl-utils", "scanelf"),
		Findings: []remediation.RemovalFinding{
			{VulnID: "CVE-2031-1111"}, {VulnID: "CVE-2031-2222"}, {VulnID: "CVE-2031-3333", Remains: true},
		},
	}
}

func rmItemAs(cat remediation.Category, reason remediation.Reason) remediation.RemovalItem {
	it := rmItem()
	it.Category, it.Reason = cat, reason
	return it
}

func rmUnit(status remediation.PRUnitStatus, number int) remediation.PRUnit {
	u := remediation.PRUnit{
		Kind: "package_removal", Key: "removal|ex/app|main|Dockerfile", ItemKey: rmKey,
		Repo: "ex/app", BaseBranch: "main", Path: "Dockerfile", Workloads: []string{rmWorkload},
		Status: status, Number: number,
		Removal: &remediation.RemovalRecord{Remove: []string{"apk-tools"}, Removed: rmPackages("apk-tools", "libapk", "libssl3", "zlib", "musl-utils", "scanelf")},
	}
	if number > 0 {
		u.URL = rmPRURL
		u.State = remediation.PRStateOpen
	}
	return u
}

func rmPlan(items []remediation.RemovalItem, units ...remediation.PRUnit) *PlanInfo {
	p := remediation.Plan{RemovalItems: items, PullRequests: units}
	if len(units) > 0 {
		on := true
		p.PullRequestsEnabled = &on
	}
	return &PlanInfo{Plan: &p, Changed: true}
}

// rmText is the plan message of info as one text.
func rmText(t *testing.T, info *PlanInfo, lang Language) string {
	t.Helper()
	return slackPlanText(planReport(), info, lang)
}

func rmWant(t *testing.T, got string, lang Language, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s: missing %q in\n%s", lang, w, got)
		}
	}
}

func rmNot(t *testing.T, got string, lang Language, not ...string) {
	t.Helper()
	for _, w := range not {
		if strings.Contains(got, w) {
			t.Errorf("%s: unexpected %q in\n%s", lang, w, got)
		}
	}
}

const (
	rmPR      = "<" + rmPRURL + "|#7>"
	rmFileEN  = "File to change: Dockerfile in ex/app"
	rmFileJA  = "修正するファイル: ex/app の Dockerfile"
	rmAnother = "https://github.com/ex/app/pull/8"
)

func rmCheck(o remediation.RemovalCheckOutcome) remediation.RemovalCheck {
	return remediation.RemovalCheck{Number: 7, URL: rmPRURL, State: remediation.PRStateOpen, Outcome: o}
}

func rmWithChecks(checks ...remediation.RemovalCheck) *PlanInfo {
	it := rmItem()
	it.Checks = checks
	return rmPlan([]remediation.RemovalItem{it})
}

type rmLine struct{ en, ja string }

func rmExpect(t *testing.T, info func() *PlanInfo, lines ...rmLine) {
	t.Helper()
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		got := rmText(t, info(), lang)
		for _, l := range lines {
			w := l.en
			if lang == LanguageJA {
				w = l.ja
			}
			if w == "" {
				continue
			}
			if !strings.Contains("\n"+got+"\n", "\n"+w+"\n") {
				t.Errorf("%s: no line %q in\n%s", lang, w, got)
			}
		}
	}
}

func TestRemovalPlan_CandidateWhilePullRequestsAreOff(t *testing.T) {
	rmExpect(t, func() *PlanInfo { return rmPlan([]remediation.RemovalItem{rmItem()}) },
		rmLine{rmFileEN, rmFileJA},
		rmLine{"Removal candidate: 6 unobserved package(s), apk del apk-tools (2 finding(s) expected to go)",
			"削除候補: 使用を観測していないパッケージ6個、apk del apk-tools (所見2件が消える見込み)"},
	)
}

func TestRemovalPlan_DeferredAndDecision(t *testing.T) {
	rmExpect(t, func() *PlanInfo {
		return rmPlan([]remediation.RemovalItem{rmItemAs(remediation.CategoryDeferred, remediation.ReasonRemovalObservationShort)})
	},
		rmLine{rmFileEN, rmFileJA},
		rmLine{"Deferred: the containers have not been observed for long enough yet", "保留: コンテナの観測期間がまだ足りない"},
	)
	rmExpect(t, func() *PlanInfo {
		return rmPlan([]remediation.RemovalItem{rmItemAs(remediation.CategoryManual, remediation.ReasonRemovalStartupNotObserved)})
	},
		rmLine{rmFileEN, rmFileJA},
		rmLine{"Needs a decision: a container was not observed from its start; create it again while the Sensor runs",
			"要判断: 起動時から観測できていないコンテナがある。Sensor が動いている状態でコンテナを作り直す必要がある"},
	)
}

// A build stage with no candidate has no entry, and nothing else in the
// message speaks of it either: a plan of such stages alone has nothing to
// show.
func TestRemovalPlan_NoCandidateSaysNothing(t *testing.T) {
	a := rmItemAs(remediation.CategoryNoCandidate, remediation.ReasonRemovalNotApplicable)
	b, c := a, rmItemAs(remediation.CategoryNoCandidate, remediation.ReasonRemovalContainerExcluded)
	b.Key, c.Key = "k2", "k3"
	silent := []string{"Dockerfile", "Service:", "サービス:", "package removal", "パッケージの削除",
		"apk manages", "apk で管理", "left out of runtime observation", "観測の対象から外した"}
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		rmNot(t, rmText(t, rmPlan([]remediation.RemovalItem{a, b, c}), lang), lang, silent...)
		rmNot(t, rmText(t, rmPlan([]remediation.RemovalItem{a}), lang), lang, silent...)
	}
	// Nothing to show: the fingerprint is the one of an empty plan, and the
	// weekly day sends neither message.
	info := rmPlan([]remediation.RemovalItem{a, b, c})
	if fp := info.SlackFingerprint(); fp != "" {
		t.Errorf("fingerprint = %q, want the empty one", fp)
	}
	info.Changed, info.Weekly = false, true
	if info.SlackDue() || info.EmailDue() {
		t.Errorf("the weekly day sends a plan of stages with no candidate: slack %v email %v", info.SlackDue(), info.EmailDue())
	}
	// What checking a pull request of such a stage again found is still said:
	// a person has to look at the pull request.
	checked := a
	checked.Checks = []remediation.RemovalCheck{rmCheck(remediation.RemovalCheckInUse)}
	checked.Checks[0].InUse = []string{"zlib"}
	got := rmText(t, rmPlan([]remediation.RemovalItem{checked}), LanguageEN)
	rmWant(t, got, LanguageEN, rmFileEN, "Needs another look: PR "+rmPR+": a container was seen to use zlib")
	rmNot(t, got, LanguageEN, "apk manages")
	// With a candidate beside them the entry of the candidate is the only one.
	other := rmItem()
	other.Key = "k4"
	other.Source.Path = "other/Dockerfile"
	got = rmText(t, rmPlan([]remediation.RemovalItem{a, c, other}), LanguageEN)
	rmWant(t, got, LanguageEN, "File to change: other/Dockerfile in ex/app")
	rmNot(t, got, LanguageEN, "File to change: Dockerfile in ex/app", "apk manages", "left out of runtime observation")
}

func TestRemovalPlan_PullRequestUnit(t *testing.T) {
	info := func() *PlanInfo {
		return rmPlan([]remediation.RemovalItem{rmItem()}, rmUnit(remediation.PRStatusOpen, 7))
	}
	rmExpect(t, info,
		rmLine{rmFileEN, rmFileJA},
		rmLine{"Pull request: " + rmPR + " (open)", "Pull Request: " + rmPR + " (オープン中)"},
		rmLine{"Removal: 6 unobserved package(s), apk del apk-tools (2 finding(s) expected to go)", "削除: 使用を観測していないパッケージ6個、apk del apk-tools (所見2件が消える見込み)"},
	)
	// The item adds no second entry for the same file.
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		got := rmText(t, info(), lang)
		file := rmFileEN
		if lang == LanguageJA {
			file = rmFileJA
		}
		if n := strings.Count(got, file); n != 1 {
			t.Errorf("%s: file line %d times in\n%s", lang, n, got)
		}
	}

	// A unit without a pull request names the candidate and what keeps it.
	deferred := func() *PlanInfo {
		u := rmUnit(remediation.PRStatusDeferred, 0)
		u.Reason = remediation.ReasonRemovalOpenPRDiffers
		return rmPlan([]remediation.RemovalItem{rmItem()}, u)
	}
	rmExpect(t, deferred,
		rmLine{rmFileEN, rmFileJA},
		rmLine{"Removal candidate: 6 unobserved package(s), apk del apk-tools (2 finding(s) expected to go)", "削除候補: 使用を観測していないパッケージ6個、apk del apk-tools (所見2件が消える見込み)"},
		rmLine{"Deferred: a pull request that removes other packages from the same Dockerfile is open and is not replaced",
			"保留: 同じ Dockerfile から別のパッケージを削除する Pull Request が開いていて、置き換えない"},
	)
}

func TestRemovalPlan_Checks(t *testing.T) {
	cand := rmLine{"Removal candidate: 6 unobserved package(s), apk del apk-tools (2 finding(s) expected to go)",
		"削除候補: 使用を観測していないパッケージ6個、apk del apk-tools (所見2件が消える見込み)"}
	inUse := rmCheck(remediation.RemovalCheckInUse)
	inUse.InUse = []string{"libssl3", "zlib"}
	broken := rmCheck(remediation.RemovalCheckBroken)
	broken.Reason = remediation.ReasonRemovalObservationShort
	mismatch := rmCheck(remediation.RemovalMergedMismatch)
	mismatch.Left, mismatch.LeftFindings, mismatch.Missing = rmPackages("zlib"), []string{"CVE-2031-1111"}, []string{"busybox"}
	onlyMissing := rmCheck(remediation.RemovalMergedMismatch)
	onlyMissing.Missing = []string{"busybox"}
	bare := rmCheck(remediation.RemovalMergedMismatch)
	other := rmCheck(remediation.RemovalCheckSame)
	other.Number, other.URL = 8, rmAnother
	closed := rmCheck(remediation.RemovalCheckSame)
	closed.State = remediation.PRStateClosed

	cases := []struct {
		name  string
		check remediation.RemovalCheck
		lines []rmLine
	}{
		{"in use", inUse, []rmLine{{"Needs another look: PR " + rmPR + ": a container was seen to use libssl3, zlib",
			"要確認: PR " + rmPR + ": コンテナで libssl3、zlib の使用を観測"}}},
		{"premise broken", broken, []rmLine{{"Needs another look: PR " + rmPR + ": it would not be proposed now: the containers have not been observed for long enough yet",
			"要確認: PR " + rmPR + ": 今なら提案しない: コンテナの観測期間がまだ足りない"}}},
		{"differs", rmCheck(remediation.RemovalCheckDiffers), []rmLine{{"Needs another look: PR " + rmPR + ": worked out again, the removal differs",
			"要確認: PR " + rmPR + ": 求め直した削除の内容が違う"}}},
		{"merged and waiting", rmCheck(remediation.RemovalMergedWaiting), []rmLine{{"Rebuild: PR " + rmPR + " (package removal) is merged, but the running image was not rebuilt since",
			"再ビルド: PR " + rmPR + "（パッケージの削除）はマージ済みだが、稼働中のイメージは再ビルドされていない"}}},
		{"merged and mismatched", mismatch, []rmLine{{"Needs another look: PR " + rmPR + " (package removal) is merged, but the rebuilt image does not match it (still present: zlib, CVE-2031-1111 / missing: busybox)",
			"要確認: PR " + rmPR + "（パッケージの削除）はマージ済みだが、再ビルド後のイメージと合わない (残っている: zlib、CVE-2031-1111 / ない: busybox)"}}},
		{"merged and mismatched, only missing", onlyMissing, []rmLine{{"Needs another look: PR " + rmPR + " (package removal) is merged, but the rebuilt image does not match it (missing: busybox)",
			"要確認: PR " + rmPR + "（パッケージの削除）はマージ済みだが、再ビルド後のイメージと合わない (ない: busybox)"}}},
		{"merged and mismatched, nothing named", bare, []rmLine{{"Needs another look: PR " + rmPR + " (package removal) is merged, but the rebuilt image does not match it",
			"要確認: PR " + rmPR + "（パッケージの削除）はマージ済みだが、再ビルド後のイメージと合わない"}}},
		{"open and the same, another number", other, []rmLine{{"Pull request: <" + rmAnother + "|#8> (open)", "Pull Request: <" + rmAnother + "|#8> (オープン中)"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rmExpect(t, func() *PlanInfo { return rmWithChecks(c.check) }, append([]rmLine{cand}, c.lines...)...)
		})
	}

	// A merged removal built into every image adds no line; one that could
	// not be checked is still named.
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		rmNot(t, rmText(t, rmWithChecks(rmCheck(remediation.RemovalMergedApplied)), lang), lang, "#7", "PR ")
	}
	rmExpect(t, func() *PlanInfo { return rmWithChecks(rmCheck(remediation.RemovalMergedUnknown)) }, cand,
		rmLine{"Rebuild: PR " + rmPR + " (package removal) is merged; whether the running images were rebuilt with it could not be checked",
			"再ビルド: PR " + rmPR + "（パッケージの削除）はマージ済みだが、稼働中のイメージへの反映を確認できない"})
	// An open pull request nothing is to be said about is not named when it is
	// not open any more.
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		rmNot(t, rmText(t, rmWithChecks(closed), lang), lang, "#7")
	}
	// The pull request the entry shows already gets no second line.
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		info := rmPlan([]remediation.RemovalItem{func() remediation.RemovalItem {
			it := rmItem()
			it.Checks = []remediation.RemovalCheck{rmCheck(remediation.RemovalCheckSame)}
			return it
		}()}, rmUnit(remediation.PRStatusOpen, 7))
		got := rmText(t, info, lang)
		if n := strings.Count(got, "#7"); n != 1 {
			t.Errorf("%s: #7 named %d times in\n%s", lang, n, got)
		}
	}
	// The same check of a pull request the entry does not show is named.
	info := rmPlan([]remediation.RemovalItem{func() remediation.RemovalItem {
		it := rmItem()
		it.Checks = []remediation.RemovalCheck{other}
		return it
	}()}, rmUnit(remediation.PRStatusOpen, 7))
	got := rmText(t, info, LanguageEN)
	rmWant(t, got, LanguageEN, "Pull request: "+rmPR+" (open)", "Pull request: <"+rmAnother+"|#8> (open)")
}

// The weekly list leaves out what waits for a rebuild and keeps what a person
// has to look at.
func TestRemovalPlan_WeeklyListOmitsMergedWait(t *testing.T) {
	inUse := rmCheck(remediation.RemovalCheckInUse)
	inUse.InUse = []string{"zlib"}
	waiting := rmCheck(remediation.RemovalMergedWaiting)
	waiting.Number, waiting.URL = 8, rmAnother
	build := func(changed bool) string {
		p := rmWithChecks(inUse, waiting)
		p.Changed, p.Weekly = false, true
		p.SlackChanged = changed
		return allBlocksText(BuildPlanMessages(Message{Report: planReport(), Plan: p}, LanguageEN))
	}
	weekly := build(false)
	rmWant(t, weekly, LanguageEN, "Needs another look: PR "+rmPR+": a container was seen to use zlib")
	rmNot(t, weekly, LanguageEN, "is merged, but the running image was not rebuilt since")
	changed := build(true)
	rmWant(t, changed, LanguageEN, "Rebuild: PR <"+rmAnother+"|#8> (package removal) is merged, but the running image was not rebuilt since")
}

// Package names and reasons that come from outside are shown literally.
func TestRemovalPlan_ExternalValuesAreLiteral(t *testing.T) {
	it := rmItem()
	it.Remove = []string{"a<b>", "with*star", "back`tick"}
	it.Removed = rmPackages("a<b>")
	it.Checks = []remediation.RemovalCheck{
		func() remediation.RemovalCheck {
			c := rmCheck(remediation.RemovalCheckInUse)
			c.InUse = []string{"x<y", "*bold*", "snake_case_"}
			return c
		}(),
		func() remediation.RemovalCheck {
			c := rmCheck(remediation.RemovalCheckBroken)
			c.Reason = "odd*reason_<x>`"
			return c
		}(),
		func() remediation.RemovalCheck {
			c := rmCheck(remediation.RemovalMergedMismatch)
			c.Left, c.LeftFindings, c.Missing = rmPackages("<left>"), []string{"id_*"}, []string{"`m`"}
			return c
		}(),
	}
	got := rmText(t, rmPlan([]remediation.RemovalItem{it}), LanguageEN)
	rmWant(t, got, LanguageEN,
		", apk del a&lt;b&gt;, `with*star`, `back'tick`",
		"a container was seen to use x&lt;y, `*bold*`, `snake_case_`",
		"it would not be proposed now: `odd*reason_&lt;x&gt;'`",
		"still present: &lt;left&gt;, `id_*` / missing: `'m'`",
	)
	for _, m := range BuildPlanMessages(Message{Report: planReport(), Plan: func() *PlanInfo { p := rmPlan([]remediation.RemovalItem{it}); p.SlackChanged = true; return p }()}, LanguageEN) {
		for _, b := range m.Blocks {
			if strings.Count(b.Text, "`")%2 != 0 {
				t.Errorf("odd backticks in %q", b.Text)
			}
		}
	}
	// An item that is deferred for a reason this tool does not know shows the
	// code as it is.
	d := rmItemAs(remediation.CategoryDeferred, "odd*code_")
	rmWant(t, rmText(t, rmPlan([]remediation.RemovalItem{d}), LanguageEN), LanguageEN, "Deferred: `odd*code_`")
}

func TestRemovalWebhook(t *testing.T) {
	r, changed, _ := planCycleFixture()
	without := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, planInfoFixture()))["remediation"].(map[string]any)
	for _, k := range []string{"removal_items", "removal_summary"} {
		if _, ok := without[k]; ok {
			t.Errorf("%s present without removal items", k)
		}
	}

	item := rmItem()
	item.Checks = []remediation.RemovalCheck{rmCheck(remediation.RemovalMergedWaiting)}
	deferred := rmItemAs(remediation.CategoryDeferred, remediation.ReasonRemovalObservationShort)
	deferred.Key = "k2"
	noCand := rmItemAs(remediation.CategoryNoCandidate, remediation.ReasonRemovalNotApplicable)
	noCand.Key = "k3"
	noCand2 := rmItemAs(remediation.CategoryNoCandidate, remediation.ReasonRemovalContainerExcluded)
	noCand2.Key = "k4"
	rem := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, rmPlan([]remediation.RemovalItem{item, deferred, noCand, noCand2})))["remediation"].(map[string]any)

	// The items are the one thing the payload gains; their categories are in
	// the items themselves.
	if _, ok := rem["removal_summary"]; ok {
		t.Errorf("the payload has a summary object of its own: %v", rem["removal_summary"])
	}
	items := rem["removal_items"].([]any)
	if len(items) != 4 {
		t.Fatalf("removal_items = %d", len(items))
	}
	first := items[0].(map[string]any)
	if first["key"] != rmKey || first["category"] != "pr_candidate" {
		t.Errorf("first item = %v", first)
	}
	if got := first["remove"].([]any); len(got) != 1 || got[0] != "apk-tools" {
		t.Errorf("remove = %v", got)
	}
	if got := first["removed"].([]any); len(got) != 6 || got[0].(map[string]any)["name"] != "apk-tools" || got[0].(map[string]any)["version"] != "1.0-r0" {
		t.Errorf("removed = %v", got)
	}
	if got := first["findings"].([]any); len(got) != 3 || got[2].(map[string]any)["remains"] != true {
		t.Errorf("findings = %v", got)
	}
	checks := first["checks"].([]any)
	if len(checks) != 1 || checks[0].(map[string]any)["outcome"] != "merged_awaiting_rebuild" || checks[0].(map[string]any)["number"] != float64(7) {
		t.Errorf("checks = %v", checks)
	}
	if items[1].(map[string]any)["reason"] != "removal_observation_short" {
		t.Errorf("deferred item = %v", items[1])
	}
	// A stage the messages say nothing of keeps its category and reason here.
	if last := items[3].(map[string]any); last["category"] != "no_candidate" || last["reason"] != "removal_container_excluded" {
		t.Errorf("item of an excluded container = %v", last)
	}

	// A removal pull request carries what it removes and whether it needs
	// another look.
	u := rmUnit(remediation.PRStatusOpen, 7)
	u.Recheck = true
	prs := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, rmPlan([]remediation.RemovalItem{item}, u)))["remediation"].(map[string]any)["pull_requests"].([]any)
	if len(prs) != 1 {
		t.Fatalf("pull_requests = %d", len(prs))
	}
	pr := prs[0].(map[string]any)
	if pr["kind"] != "package_removal" || pr["item_key"] != rmKey || pr["recheck"] != true {
		t.Errorf("pull request = %v", pr)
	}
	rec := pr["removal"].(map[string]any)
	if got := rec["remove"].([]any); len(got) != 1 || got[0] != "apk-tools" {
		t.Errorf("removal.remove = %v", got)
	}
	if got := rec["removed"].([]any); len(got) != 6 {
		t.Errorf("removal.removed = %v", got)
	}
	// Another kind of unit carries neither.
	plain := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, slackPlanInfo()))["remediation"].(map[string]any)["pull_requests"].([]any)
	for _, p := range plain {
		m := p.(map[string]any)
		if _, ok := m["removal"]; ok {
			t.Errorf("removal on a %v unit", m["kind"])
		}
		if _, ok := m["recheck"]; ok {
			t.Errorf("recheck on a %v unit", m["kind"])
		}
	}
}

// --- the card ---

var rmCardPkg = remediation.RemovalPackage{Name: "libssl3", Version: "3.5.9-r1"}

func rmEntity(t *testing.T, hex string) string {
	return remediation.EntityKeyString(baseWaitKeyOf(t, hex))
}

// rmCardItem is a removal of libssl3 3.5.9-r1 from the image the card is of.
func rmCardItem(t *testing.T) remediation.RemovalItem {
	it := rmItem()
	it.Removed = []remediation.RemovalPackage{rmCardPkg, {Name: "zlib", Version: "1.3-r0"}}
	it.Images = []remediation.RemovalImageState{{Image: remediation.ImageState{Ref: baseWaitImage, Entity: rmEntity(t, "a")}}}
	return it
}

func rmCardPlan(items []remediation.RemovalItem, units ...remediation.PRUnit) *PlanInfo {
	p := rmPlan(items, units...)
	p.Plan.PullRequestsEnabled = nil
	return p
}

func TestRemovalCard_Lines(t *testing.T) {
	r := upgradeReport(t, libsslFindings()...)
	entityA, entityB := rmEntity(t, "a"), rmEntity(t, "b")
	pr := rmPR
	lines := map[string]rmLine{
		"proposed": {"Action: removal proposed in Pull Request " + pr, "対応: Pull Request " + pr + " で削除を提案"},
		"recheck":  {"Action: Pull Request " + pr + ", which removes it, needs another look", "対応: 削除を提案した Pull Request " + pr + " は確かめ直しが必要"},
		"wait":     {"Action: removal merged in Pull Request " + pr + "; waiting for the image to be rebuilt", "対応: Pull Request " + pr + " で削除をマージ済み、イメージの再ビルド待ち"},
		"mismatch": {"Action: removal merged in Pull Request " + pr + ", but the rebuilt image does not match it", "対応: Pull Request " + pr + " で削除をマージ済みだが、再ビルド後のイメージと合わない"},
		// What the image still holds is named.
		"mismatchLeft": {"Action: removal merged in Pull Request " + pr + ", but the rebuilt image does not match it (still present: libssl3)",
			"対応: Pull Request " + pr + " で削除をマージ済みだが、再ビルド後のイメージと合わない（残っている: libssl3）"},
	}
	open := func(mod func(*remediation.PRUnit)) *PlanInfo {
		u := rmUnit(remediation.PRStatusOpen, 7)
		if mod != nil {
			mod(&u)
		}
		return rmCardPlan([]remediation.RemovalItem{rmCardItem(t)}, u)
	}
	withCheck := func(mod func(*remediation.RemovalItem)) func() *PlanInfo {
		return func() *PlanInfo {
			it := rmCardItem(t)
			mod(&it)
			return rmCardPlan([]remediation.RemovalItem{it})
		}
	}
	check := func(o remediation.RemovalCheckOutcome, mod func(*remediation.RemovalCheck)) func(*remediation.RemovalItem) {
		return func(it *remediation.RemovalItem) {
			c := rmCheck(o)
			c.Removed = it.Removed
			if mod != nil {
				mod(&c)
			}
			it.Checks = []remediation.RemovalCheck{c}
		}
	}
	cases := []struct {
		name string
		plan func() *PlanInfo
		want string // key of lines, "" for no line
	}{
		{"open pull request", func() *PlanInfo { return open(nil) }, "proposed"},
		{"created pull request", func() *PlanInfo {
			return open(func(u *remediation.PRUnit) { u.Status = remediation.PRStatusCreated })
		}, "proposed"},
		{"open pull request that needs another look", func() *PlanInfo {
			return open(func(u *remediation.PRUnit) { u.Recheck = true })
		}, "recheck"},
		{"in use", withCheck(check(remediation.RemovalCheckInUse, nil)), "recheck"},
		{"premise broken", withCheck(check(remediation.RemovalCheckBroken, nil)), "recheck"},
		{"differs", withCheck(check(remediation.RemovalCheckDiffers, nil)), "recheck"},
		{"same and commented", withCheck(check(remediation.RemovalCheckSame, func(c *remediation.RemovalCheck) { c.Noted = true })), "recheck"},
		{"same", withCheck(check(remediation.RemovalCheckSame, nil)), "proposed"},
		{"merged and waiting", withCheck(check(remediation.RemovalMergedWaiting, func(c *remediation.RemovalCheck) { c.Entities = []string{entityA} })), "wait"},
		{"merged and waiting for another image", withCheck(check(remediation.RemovalMergedWaiting, func(c *remediation.RemovalCheck) { c.Entities = []string{entityB} })), ""},
		{"merged and mismatched", withCheck(check(remediation.RemovalMergedMismatch, func(c *remediation.RemovalCheck) {
			c.Mismatches = []remediation.RemovalMismatch{{Entity: entityA, Left: []remediation.RemovalPackage{rmCardPkg}}}
		})), "mismatchLeft"},
		{"merged, and a kept package without its entry in the world", withCheck(check(remediation.RemovalMergedMismatch, func(c *remediation.RemovalCheck) {
			c.Mismatches = []remediation.RemovalMismatch{{Entity: entityA, NotKept: []remediation.RemovalPackage{rmCardPkg}}}
		})), "mismatch"},
		{"merged and mismatched on another package", withCheck(check(remediation.RemovalMergedMismatch, func(c *remediation.RemovalCheck) {
			c.Mismatches = []remediation.RemovalMismatch{{Entity: entityA, Left: rmPackages("zlib")}}
		})), ""},
		// The image of the card still waits for its rebuild; another one was
		// built and does not match.
		{"merged and mismatched in another image", withCheck(check(remediation.RemovalMergedMismatch, func(c *remediation.RemovalCheck) {
			c.Mismatches = []remediation.RemovalMismatch{{Entity: entityB, Left: []remediation.RemovalPackage{rmCardPkg}}}
		})), ""},
		{"merged and applied", withCheck(check(remediation.RemovalMergedApplied, nil)), ""},

		{"another version of the package", func() *PlanInfo {
			it := rmCardItem(t)
			it.Removed = []remediation.RemovalPackage{{Name: "libssl3", Version: "3.5.8-r0"}}
			return rmCardPlan([]remediation.RemovalItem{it}, rmUnit(remediation.PRStatusOpen, 7))
		}, ""},
		{"another image", func() *PlanInfo {
			it := rmCardItem(t)
			it.Images[0].Image.Entity = entityB
			return rmCardPlan([]remediation.RemovalItem{it}, rmUnit(remediation.PRStatusOpen, 7))
		}, ""},
		{"changed by a person", func() *PlanInfo { return open(func(u *remediation.PRUnit) { u.UserModified = true }) }, ""},
		{"merged unit", func() *PlanInfo {
			return open(func(u *remediation.PRUnit) { u.Status = remediation.PRStatusMerged })
		}, ""},
		{"candidate without a pull request", func() *PlanInfo { return rmCardPlan([]remediation.RemovalItem{rmCardItem(t)}) }, ""},
		{"deferred unit", func() *PlanInfo {
			return open(func(u *remediation.PRUnit) { u.Status, u.Number, u.URL = remediation.PRStatusDeferred, 0, "" })
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, lang := range []Language{LanguageEN, LanguageJA} {
				want := ""
				if l, ok := lines[c.want]; ok {
					want = l.en
					if lang == LanguageJA {
						want = l.ja
					}
				}
				label := "Action: "
				if lang == LanguageJA {
					label = "対応: "
				}
				want = strings.TrimPrefix(want, label)
				if got := actionLineOf(t, r, c.plan(), lang); got != want {
					t.Errorf("%s: line = %q, want %q", lang, got, want)
				}
			}
		})
	}
}

func TestRemovalCard_OtherCards(t *testing.T) {
	unit := rmUnit(remediation.PRStatusOpen, 7)
	plan := func() *PlanInfo { return rmCardPlan([]remediation.RemovalItem{rmCardItem(t)}, unit) }
	want := map[Language]string{
		LanguageEN: "removal proposed in Pull Request " + rmPR,
		LanguageJA: "Pull Request " + rmPR + " で削除を提案",
	}

	// A card without any fixed finding gets the line too.
	affected := upgradeReport(t,
		osFinding("alpine", "libssl3", "CVE-2031-1111", scanner.StatusAffected, ""),
		osFinding("alpine", "libssl3", "CVE-2031-2222", scanner.StatusAffected, ""))
	// A package of a language of the same name is not the OS package.
	lang := scanner.Finding{Image: baseWaitImage, Class: scanner.ClassLang, Package: "libssl3", InstalledVer: "3.5.9-r1", FixedVer: "3.5.10-r0",
		Status: scanner.StatusFixed, Severity: scanner.SeverityCritical, VulnID: "CVE-2031-4444", Type: "jar", LayerDiffID: baseLayer}
	langReport := upgradeReport(t, lang)
	for _, l := range []Language{LanguageEN, LanguageJA} {
		if got := actionLineOf(t, affected, plan(), l); got != want[l] {
			t.Errorf("%s: affected card line = %q, want %q", l, got, want[l])
		}
		if got := actionLineOf(t, langReport, plan(), l); got != "" {
			t.Errorf("%s: language package line = %q, want none", l, got)
		}
	}
}

// A line that names a fix for the card goes first; one that only says to wait
// for a newer image gives way to the removal.
func TestRemovalCard_AgainstTheOtherLines(t *testing.T) {
	fs := libsslFindings()
	r := upgradeReport(t, fs...)
	addRemoval := func(p *PlanInfo) *PlanInfo {
		p.Plan.RemovalItems = []remediation.RemovalItem{rmCardItem(t)}
		p.Plan.PullRequests = []remediation.PRUnit{rmUnit(remediation.PRStatusOpen, 7)}
		return p
	}
	removalEN, removalJA := "removal proposed in Pull Request "+rmPR, "Pull Request "+rmPR+" で削除を提案"

	// The Dockerfile runs apk upgrade: a rebuild is expected to resolve it.
	fix := addRemoval(upgradePlan(t, remediation.TagFloating, remediation.CategoryNoCandidate, remediation.ReasonBaseUnchanged, fs, apkUpgrade()))
	// A newer tag resolves every finding of the card.
	cand := func() *PlanInfo {
		ent := remediation.EntityKeyString(baseWaitKeyOf(t, "a"))
		vr := &remediation.VerificationResult{Comparable: true}
		var ts []remediation.Target
		for _, f := range fs {
			tg := baseWaitTarget(f)
			ts = append(ts, tg)
			vr.Verdicts = append(vr.Verdicts, remediation.VulnVerdict{VulnID: tg.VulnID, Package: tg.Package, Outcome: resolved()})
		}
		it := remediation.Item{
			Key: candItemKey, Kind: remediation.TagPinned, Category: remediation.CategoryPRCandidate, Reason: remediation.ReasonAdopted,
			Services:   []remediation.ServiceRef{{Project: "shop", Service: "es"}},
			Current:    remediation.ImageState{Ref: baseWaitImage, Tag: "1", Entity: ent},
			Candidate:  &remediation.ImageState{Ref: "shop-es:1.0.1", Tag: "1.0.1"},
			Targets:    ts,
			Comparison: vr,
		}
		return addRemoval(&PlanInfo{Plan: &remediation.Plan{Items: []remediation.Item{it}}})
	}()
	// Only a wait for a newer base image.
	wait := addRemoval(upgradePlan(t, remediation.TagPinned, remediation.CategoryNoCandidate, remediation.ReasonNoNewerTag, fs))

	for _, c := range []struct {
		name   string
		plan   *PlanInfo
		en, ja string
	}{
		{"apk upgrade", fix, upgradeEN, upgradeJA},
		{"newer tag resolves it", cand, "image shop-es 1 → 1.0.1 resolves it", "イメージ shop-es 1 → 1.0.1 で解消"},
		{"waiting for a newer base image", wait, removalEN, removalJA},
	} {
		if got := actionLineOf(t, r, c.plan, LanguageEN); got != c.en {
			t.Errorf("%s: EN line = %q, want %q", c.name, got, c.en)
		}
		if got := actionLineOf(t, r, c.plan, LanguageJA); got != c.ja {
			t.Errorf("%s: JA line = %q, want %q", c.name, got, c.ja)
		}
	}
}
