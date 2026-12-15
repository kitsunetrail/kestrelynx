package notify

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

const (
	ciRunURL = "https://github.com/ex/app/actions/runs/42"
	ciAPI    = "compose/shop/api"
	ciWeb    = "compose/shop/web"
)

// ciItem is a Dockerfile item whose floating base moved and whose rebuild is
// expected to remove a finding, for the workloads api and web.
func ciItem() remediation.DockerfileItem {
	it := rebuildCheckItem(&remediation.RebuildCheck{
		Status: remediation.RebuildChecked,
		Gone:   []remediation.RebuildPackage{{Name: "openssl", Version: "3.5.1", BaseVersion: "3.5.4", VulnIDs: []string{"CVE-2"}}},
	})
	it.Workloads = []string{ciAPI, ciWeb}
	return it
}

func ciUnit(it remediation.DockerfileItem, status remediation.RebuildStatus, reason remediation.Reason, workloads ...string) remediation.RebuildUnit {
	u := remediation.RebuildUnit{
		Key: "ex/app:build.yml@main", Repository: "ex/app", Workflow: "build.yml", BaseBranch: "main",
		Items: []string{it.Key}, Status: status, Reason: reason,
	}
	for _, w := range workloads {
		u.Workloads = append(u.Workloads, remediation.RebuildWorkload{Workload: w})
	}
	return u
}

func ciPlan(it remediation.DockerfileItem, units []remediation.RebuildUnit, problems ...remediation.RebuildProblem) *PlanInfo {
	p := dockerfileFixture()
	p.DockerfileItems = []remediation.DockerfileItem{it}
	p.Rebuilds, p.RebuildProblems = units, problems
	return &PlanInfo{Plan: &p, Changed: true}
}

func ciPlanText(t *testing.T, p *PlanInfo, lang Language) string {
	t.Helper()
	r, _, _ := planCycleFixture()
	return slackPlanText(r, p, lang)
}

// Each status of a unit is put in words after the label of the rebuild line.
// The guidance to rebuild by hand goes only when requests GitHub accepted
// stand for every workload of the item.
func TestPlanMessage_RebuildCIStatuses(t *testing.T) {
	it := ciItem()
	run := func(u remediation.RebuildUnit) remediation.RebuildUnit { u.RunURL = ciRunURL; return u }
	inForce := map[string]bool{"started": true, "started with its run": true}
	for _, c := range []struct {
		name   string
		unit   remediation.RebuildUnit
		ja, en string
	}{
		{"started", ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb),
			"再ビルド: CI の `build.yml` を起動済み\n", "Rebuild: started `build.yml` in CI\n"},
		{"started with its run", run(ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)),
			"再ビルド: CI の `build.yml` を起動済み（<" + ciRunURL + "|実行を見る>）", "Rebuild: started `build.yml` in CI (<" + ciRunURL + "|view run>)"},
		{"unknown", ciUnit(it, remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, ciAPI, ciWeb),
			"CI の `build.yml` を起動できたか分からない（GitHub の Actions で実行を確かめる。自動では起動し直さない）",
			"whether `build.yml` started in CI is not known (check the workflow's runs on GitHub; it is not started again automatically)"},
		{"refused", ciUnit(it, remediation.RebuildRefused, remediation.ReasonRebuildNoDispatchTrigger, ciAPI, ciWeb),
			"CI の `build.yml` を起動できなかった: workflow に `workflow_dispatch` の入口がない（次回もう一度試す）",
			"could not start `build.yml` in CI: the workflow has no `workflow_dispatch` trigger (it is tried again next time)"},
		{"skipped", ciUnit(it, remediation.RebuildSkipped, remediation.ReasonRebuildCommitsDiffer, ciAPI, ciWeb),
			"CI の `build.yml` の起動を見送った: この workflow で作る Dockerfile を読んだ時点のコミットがそろわなかった（次回あらためて判断する）",
			"did not start `build.yml` in CI: the Dockerfiles this workflow builds were read at different commits (it is decided again next time)"},
		{"blocked", ciUnit(it, remediation.RebuildBlocked, remediation.ReasonRebuildRecordsUnreadable, ciAPI, ciWeb),
			"CI の `build.yml` の起動を見送った: これまでの起動の記録を読めない\n",
			"did not start `build.yml` in CI: the records of earlier rebuild requests cannot be read\n"},
	} {
		for _, l := range []struct {
			lang Language
			want string
		}{{LanguageJA, c.ja}, {LanguageEN, c.en}} {
			got := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{c.unit}), l.lang)
			if !strings.Contains(got, l.want) {
				t.Errorf("%s (%s): missing %q in\n%s", c.name, l.lang, l.want, got)
			}
			guide := strings.Contains(got, "docker build --pull") && strings.Contains(got, "node:24-alpine")
			if guide == inForce[c.name] {
				t.Errorf("%s (%s): the guidance to rebuild by hand is shown: %v\n%s", c.name, l.lang, guide, got)
			}
			// The detail lines of the check stay.
			if !strings.Contains(got, "openssl 3.5.1 → 3.5.4") {
				t.Errorf("%s (%s): the detail line is gone:\n%s", c.name, l.lang, got)
			}
		}
	}
}

// A workload the unit is not made for keeps the guidance, after the unit's
// line; a unit left to a later cycle changes nothing.
func TestPlanMessage_RebuildCICoverage(t *testing.T) {
	it := ciItem()
	const jaGuide = "再ビルド: 稼働中のイメージのベースが、最新の node:24-alpine と一致しない。"
	const enGuide = "Rebuild: the base of the running image does not match the latest node:24-alpine;"

	partial := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildTriggered, "", ciAPI)}), LanguageJA)
	started, guide := strings.Index(partial, "再ビルド: CI の `build.yml` を起動済み"), strings.Index(partial, jaGuide)
	if started < 0 || guide < 0 || started > guide {
		t.Errorf("the unit's line comes first and the guidance stays (%d, %d):\n%s", started, guide, partial)
	}
	en := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildTriggered, "", ciAPI)}), LanguageEN)
	if !strings.Contains(en, "Rebuild: started `build.yml` in CI\n") || !strings.Contains(en, enGuide) {
		t.Errorf("english:\n%s", en)
	}

	// Two units, each for one workload, cover the item together, in plan order.
	other := ciUnit(it, remediation.RebuildTriggered, "", ciWeb)
	other.Workflow = "web.yml"
	both := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildTriggered, "", ciAPI), other}), LanguageEN)
	if strings.Contains(both, enGuide) || strings.Index(both, "started `build.yml`") > strings.Index(both, "started `web.yml`") {
		t.Errorf("two units:\n%s", both)
	}
	// A workflow that could not be started, or of which it is not known
	// whether it was, leaves its workload to be rebuilt by hand.
	for _, c := range []struct {
		status remediation.RebuildStatus
		reason remediation.Reason
		says   string
	}{
		{remediation.RebuildRefused, remediation.ReasonRebuildForbidden, "could not start `web.yml`"},
		{remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, "whether `web.yml` started in CI is not known"},
	} {
		other.Status, other.Reason = c.status, c.reason
		one := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildTriggered, "", ciAPI), other}), LanguageEN)
		if !strings.Contains(one, enGuide) || !strings.Contains(one, c.says) {
			t.Errorf("%s:\n%s", c.status, one)
		}
	}

	// Nothing to say, nothing changed: a plan without units, with a deferred
	// unit, or with the unit of another item reads the same.
	for _, lang := range []Language{LanguageJA, LanguageEN} {
		base := ciPlanText(t, ciPlan(it, nil), lang)
		deferred := ciUnit(it, remediation.RebuildDeferred, remediation.ReasonRebuildCycleLimit, ciAPI, ciWeb)
		elsewhere := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
		elsewhere.Items = []string{"another item"}
		for name, units := range map[string][]remediation.RebuildUnit{"deferred": {deferred}, "another item": {elsewhere}} {
			if got := ciPlanText(t, ciPlan(it, units), lang); got != base {
				t.Errorf("%s (%s) changed the message:\n%s\n--- from\n%s", name, lang, got, base)
			}
		}
	}
	p0, p1 := ciPlan(it, nil), ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildDeferred, remediation.ReasonRebuildCycleLimit, ciAPI, ciWeb)})
	if p0.SlackFingerprint() != p1.SlackFingerprint() {
		t.Error("a deferred unit changed the fingerprint")
	}
}

// Units that are no part of an item, and the conditions that stop the stage,
// have a section of their own.
func TestPlanMessage_RebuildCIStageSection(t *testing.T) {
	it := ciItem()
	recordOnly := ciUnit(it, remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, ciAPI)
	recordOnly.RecordOnly, recordOnly.Items = true, nil
	problem := remediation.RebuildProblem{Reason: remediation.ReasonRebuildRecordsUnreadable}
	deferredOnly := recordOnly
	deferredOnly.Status = remediation.RebuildDeferred

	for _, c := range []struct {
		lang Language
		want []string
	}{
		{LanguageJA, []string{"*CI の起動*", "ex/app (main)", "再ビルド: CI の `build.yml` を起動できたか分からない（GitHub の Actions で実行を確かめる。自動では起動し直さない）", "CI の起動を止めている: これまでの起動の記録を読めない"}},
		{LanguageEN, []string{"*CI rebuilds*", "ex/app (main)", "Rebuild: whether `build.yml` started in CI is not known (check the workflow's runs on GitHub; it is not started again automatically)", "CI rebuilds are stopped: the records of earlier rebuild requests cannot be read"}},
	} {
		got := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{recordOnly}, problem), c.lang)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in\n%s", c.lang, w, got)
			}
		}
	}

	// The section is the whole of a plan with no item, and the plan is then not empty.
	only := &PlanInfo{Plan: &remediation.Plan{Rebuilds: []remediation.RebuildUnit{recordOnly}}}
	if v := buildPlanView(only, enMessages, planOpts{openOnly: true}); v.empty() || len(v.groups) != 1 {
		t.Errorf("a record-only unit: %+v", v)
	}
	// It is shown once and gone from the next plan, so it is no part of what
	// the message is compared on: its going away does not send the message again.
	if got := only.SlackFingerprint(); got != "" {
		t.Errorf("a record-only unit has the fingerprint %q", got)
	}
	stopped := &PlanInfo{Plan: &remediation.Plan{RebuildProblems: []remediation.RebuildProblem{problem}}}
	if v := buildPlanView(stopped, enMessages, planOpts{openOnly: true}); v.empty() || len(v.groups) != 1 {
		t.Errorf("a problem: %+v", v)
	}
	if !(&PlanInfo{Plan: stopped.Plan, Weekly: true}).SlackDue() {
		t.Error("a problem is still open on the weekly day")
	}
	if got := (&PlanInfo{Plan: &remediation.Plan{Rebuilds: []remediation.RebuildUnit{deferredOnly}}}).SlackFingerprint(); got != "" {
		t.Errorf("a deferred record-only unit has the fingerprint %q", got)
	}
	// A condition that stops the stage lasts, and is part of the fingerprint.
	if stopped.SlackFingerprint() == "" {
		t.Error("a problem has the empty fingerprint")
	}
	if ciPlan(it, nil).SlackFingerprint() != ciPlan(it, []remediation.RebuildUnit{recordOnly}).SlackFingerprint() {
		t.Error("a record-only unit changed the fingerprint of a plan with items")
	}
	if ciPlan(it, nil).SlackFingerprint() == ciPlan(it, nil, problem).SlackFingerprint() {
		t.Error("a problem is not in the fingerprint of a plan with items")
	}
}

// The fingerprint follows what the message says: it changes when the run of
// the started workflow becomes known, and does not depend on the language.
func TestSlackFingerprint_RebuildCI(t *testing.T) {
	it := ciItem()
	started := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
	withRun := started
	withRun.RunURL = ciRunURL
	refused := ciUnit(it, remediation.RebuildRefused, remediation.ReasonRebuildNoDispatchTrigger, ciAPI, ciWeb)
	fps := map[string]string{}
	for name, units := range map[string][]remediation.RebuildUnit{"none": nil, "started": {started}, "with run": {withRun}, "refused": {refused}} {
		fp := ciPlan(it, units).SlackFingerprint()
		if fp == "" {
			t.Errorf("%s: empty fingerprint", name)
		}
		if other, dup := fps[fp]; dup {
			t.Errorf("%s and %s have the same fingerprint", name, other)
		}
		fps[fp] = name
	}
	if ciPlan(it, []remediation.RebuildUnit{withRun}).SlackFingerprint() != ciPlan(it, []remediation.RebuildUnit{withRun}).SlackFingerprint() {
		t.Error("the fingerprint is not stable")
	}
}

func TestWebhook_RebuildUnits(t *testing.T) {
	r, changed, _ := planCycleFixture()
	it := ciItem()
	recordOnly := ciUnit(it, remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, ciAPI)
	recordOnly.RecordOnly, recordOnly.Items = true, nil
	p := ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb), recordOnly},
		remediation.RebuildProblem{Reason: remediation.ReasonRebuildRecordsUnreadable, Detail: "locked"})
	rem := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, p))["remediation"].(map[string]any)

	units, ok := rem["rebuilds"].([]any)
	if !ok || len(units) != 2 {
		t.Fatalf("rebuilds: %v", rem["rebuilds"])
	}
	first := units[0].(map[string]any)
	if first["workflow"] != "build.yml" || first["status"] != "triggered" || first["repository"] != "ex/app" {
		t.Errorf("first unit: %v", first)
	}
	if units[1].(map[string]any)["record_only"] != true {
		t.Errorf("record-only unit: %v", units[1])
	}
	probs, ok := rem["rebuild_problems"].([]any)
	if !ok || len(probs) != 1 || probs[0].(map[string]any)["reason"] != "rebuild_records_unreadable" {
		t.Errorf("rebuild_problems: %v", rem["rebuild_problems"])
	}

	// Without them the keys are not there.
	bare := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, ciPlan(it, nil)))["remediation"].(map[string]any)
	for _, k := range []string{"rebuilds", "rebuild_problems"} {
		if _, ok := bare[k]; ok {
			t.Errorf("%s present without units", k)
		}
	}
}

// The card of a finding the unit's request is made for says what became of
// the workflow after the line about the rebuild.
func TestCardBase_RebuildCI(t *testing.T) {
	const a, b, path = "CVE-2031-1111", "CVE-2031-2222", "usr/lib/a/jsoup.jar"
	const workload = "compose/shop/es"
	finding := func(name, version, vuln string) remediation.RebuildFinding {
		return remediation.RebuildFinding{VulnID: vuln, Name: name, Version: version}
	}
	plan := func(status remediation.RebuildStatus, reason remediation.Reason, runURL string, mutate func(*remediation.RebuildUnit)) *PlanInfo {
		p := movedBase(t, &remediation.RebuildCheck{Status: remediation.RebuildChecked, Gone: []remediation.RebuildPackage{jsoupRebuild(path, a, b)}})
		it := &p.Plan.DockerfileItems[0]
		it.Entities[0].Services = []remediation.ServiceRef{{Workload: workload}}
		u := remediation.RebuildUnit{
			Repository: "ex/es", Workflow: "build.yml", BaseBranch: "main", Items: []string{it.Key}, Status: status, Reason: reason, RunURL: runURL,
			Workloads: []remediation.RebuildWorkload{{Workload: workload, Findings: []remediation.RebuildFinding{finding("org.jsoup:jsoup", "1.21.2", a)}}},
		}
		if mutate != nil {
			mutate(&u)
		}
		p.Plan.Rebuilds = []remediation.RebuildUnit{u}
		return p
	}
	const (
		jaBase = "再ビルドで解消する見込み（現在の元イメージ elasticsearch 8.19.23 では修正済み"
		enBase = "a rebuild is expected to resolve it (fixed in the current base image elasticsearch 8.19.23"
	)
	runBaseCases(t, baseWaitReport(t), []baseCase{
		{"started", plan(remediation.RebuildTriggered, "", "", nil),
			jaBase + "、CI の `build.yml` を起動済み）", enBase + ", started `build.yml` in CI)"},
		{"started with its run", plan(remediation.RebuildTriggered, "", ciRunURL, nil),
			jaBase + "、<" + ciRunURL + "|CI の build.yml を起動済み>）", enBase + ", <" + ciRunURL + "|started build.yml in CI>)"},
		{"unknown", plan(remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, "", nil),
			jaBase + "、CI の `build.yml` を起動できたか分からない）", enBase + ", whether `build.yml` started in CI is not known)"},
		{"refused", plan(remediation.RebuildRefused, remediation.ReasonRebuildForbidden, "", nil),
			jaBase + "、CI の `build.yml` を起動できなかった: token に workflow を起動する権限がない（Actions の読み書きの権限が必要））",
			enBase + ", could not start `build.yml` in CI: the token is not allowed to start workflows (it needs read and write access to Actions))"},
		{"skipped", plan(remediation.RebuildSkipped, remediation.ReasonRebuildHeadMoved, "", nil),
			jaBase + "、CI の `build.yml` の起動を見送った: 修正計画を作った後にブランチが更新された）",
			enBase + ", did not start `build.yml` in CI: the branch was updated after the fix plan was made)"},
		{"blocked", plan(remediation.RebuildBlocked, remediation.ReasonRebuildRecordsUnreadable, "", nil),
			jaBase + "、CI の `build.yml` の起動を見送った: これまでの起動の記録を読めない）",
			enBase + ", did not start `build.yml` in CI: the records of earlier rebuild requests cannot be read)"},

		// Nothing is added when no unit stands for the card's findings.
		{"deferred", plan(remediation.RebuildDeferred, remediation.ReasonRebuildCycleLimit, "", nil), jaBase + "）", enBase + ")"},
		{"record only", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) { u.RecordOnly = true }), jaBase + "）", enBase + ")"},
		{"another workload", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) { u.Workloads[0].Workload = "compose/shop/other" }), jaBase + "）", enBase + ")"},
		{"another package", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) {
			u.Workloads[0].Findings = []remediation.RebuildFinding{finding("org.other:lib", "1.21.2", a)}
		}), jaBase + "）", enBase + ")"},
		{"another version", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) {
			u.Workloads[0].Findings = []remediation.RebuildFinding{finding("org.jsoup:jsoup", "1.20.0", a)}
		}), jaBase + "）", enBase + ")"},
		{"another finding", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) {
			u.Workloads[0].Findings = []remediation.RebuildFinding{finding("org.jsoup:jsoup", "1.21.2", "CVE-2031-9999")}
		}), jaBase + "）", enBase + ")"},
		{"another item", plan(remediation.RebuildTriggered, "", "", func(u *remediation.RebuildUnit) { u.Items = []string{"another item"} }), jaBase + "）", enBase + ")"},
	})
}

// The email shares the view: the run is a plain address after its label.
func TestPlanEmail_RebuildCIRunLink(t *testing.T) {
	it := ciItem()
	u := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
	u.RunURL = ciRunURL
	r, _, _ := planCycleFixture()
	p := ciPlan(it, []remediation.RebuildUnit{u})
	p.EmailChanged = true
	got := mrkdwnToPlain(allBlocksText(buildEmailPlanMessages(Message{Report: r, Plan: p}, enMessages, emailRenderLimits)))
	if want := "started build.yml in CI (view run (" + ciRunURL + "))"; !strings.Contains(got, want) {
		t.Errorf("missing %q in\n%s", want, got)
	}
}

// ciLine is the plan text of a plan with one started unit that is changed by
// mutate, in the language.
func ciLine(t *testing.T, mutate func(*remediation.RebuildUnit), lang Language) string {
	t.Helper()
	it := ciItem()
	u := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
	mutate(&u)
	return ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{u}), lang)
}

func ciRun(state remediation.RebuildRunState) *remediation.RebuildRun {
	return &remediation.RebuildRun{State: state}
}

// How the run of a started workflow ended is put in words in place of the
// words that say it started, and the link to the run goes after them.
func TestPlanMessage_RebuildCIRun(t *testing.T) {
	const notYetEN, notYetJA = "; whether the findings are gone from the image is not confirmed yet", "。イメージで所見が消えたかはまだ確認できていない"
	for _, c := range []struct {
		name   string
		run    *remediation.RebuildRun
		ja, en string // what is said of the workflow, with %s for the link
	}{
		{"success", ciRun(remediation.RebuildRunSuccess), "CI の `build.yml` の実行は成功%s", "the run of `build.yml` in CI succeeded%s"},
		{"failure", ciRun(remediation.RebuildRunFailure), "CI の `build.yml` の実行は失敗%s", "the run of `build.yml` in CI failed%s"},
		{"cancelled", ciRun(remediation.RebuildRunCancelled), "CI の `build.yml` の実行は取り消された%s", "the run of `build.yml` in CI was cancelled%s"},
		{"unknown", ciRun(remediation.RebuildRunUnknown), "CI の `build.yml` の実行の結果を確認できなかった%s", "how the run of `build.yml` in CI ended could not be read%s"},
		{"running", ciRun(remediation.RebuildRunRunning), "CI の `build.yml` を起動済み%s", "started `build.yml` in CI%s"},
		{"never read", nil, "CI の `build.yml` を起動済み%s", "started `build.yml` in CI%s"},
	} {
		for _, withLink := range []bool{false, true} {
			linkJA, linkEN := "", ""
			if withLink {
				linkJA, linkEN = "（<"+ciRunURL+"|実行を見る>）", " (<"+ciRunURL+"|view run>)"
			}
			mutate := func(u *remediation.RebuildUnit) {
				u.Run = c.run
				if withLink {
					u.RunURL = ciRunURL
				}
			}
			ja, en := "再ビルド: "+fmt.Sprintf(c.ja, linkJA), "Rebuild: "+fmt.Sprintf(c.en, linkEN)
			if c.run != nil && c.run.State == remediation.RebuildRunSuccess {
				ja, en = ja+notYetJA, en+notYetEN
			}
			if got := ciLine(t, mutate, LanguageJA); !strings.Contains(got, ja+"\n") {
				t.Errorf("%s, link %v (ja): missing %q in\n%s", c.name, withLink, ja, got)
			}
			if got := ciLine(t, mutate, LanguageEN); !strings.Contains(got, en+"\n") {
				t.Errorf("%s, link %v (en): missing %q in\n%s", c.name, withLink, en, got)
			}
		}
	}
}

// ciAt is when the follow-up of the requests in these tests ended.
var ciAt = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

// What the running images showed is added after the sentence about the
// workflow, with the time they were looked at, and replaces the sentence that
// says it is not confirmed yet.
func TestPlanMessage_RebuildCIProgress(t *testing.T) {
	days := remediation.RebuildFollowUpDays
	for _, c := range []struct {
		name     string
		progress remediation.RebuildProgress
		ja, en   string
	}{
		{"resolved", remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 4, At: ciAt},
			"この起動の要求に含まれる全イメージで、対象の所見 4 件はどれも、それぞれの稼働中のイメージになかった（12-14 09:00 の確認）",
			"across all the images this request covers, with each finding looked for in the running images it was expected to leave: 4 gone, none remaining (checked 12-14 09:00)"},
		{"remaining", remediation.RebuildProgress{Phase: remediation.RebuildPhaseRemaining, Gone: 2, Remaining: 1, At: ciAt},
			"この起動の要求に含まれる全イメージで、対象の所見をそれぞれの稼働中のイメージで調べたところ、2 件はなく、1 件が残っていた（12-14 09:00 の確認）",
			"across all the images this request covers, with each finding looked for in the running images it was expected to leave: 2 gone, 1 remaining (checked 12-14 09:00)"},
		{"expired", remediation.RebuildProgress{Phase: remediation.RebuildPhaseExpired, At: ciAt},
			fmt.Sprintf("起動の要求から %d 日たったので確認を終了", days),
			fmt.Sprintf("checking ended %d days after the request", days)},
	} {
		progress := c.progress
		for _, run := range []struct {
			name           string
			state          *remediation.RebuildRun
			headJA, headEN string
		}{
			{"unread", nil, "CI の `build.yml` を起動済み", "started `build.yml` in CI"},
			{"success", ciRun(remediation.RebuildRunSuccess), "CI の `build.yml` の実行は成功", "the run of `build.yml` in CI succeeded"},
		} {
			mutate := func(u *remediation.RebuildUnit) { u.Run, u.Progress = run.state, &progress }
			ja, en := "再ビルド: "+run.headJA+"。"+c.ja+"\n", "Rebuild: "+run.headEN+"; "+c.en+"\n"
			if got := ciLine(t, mutate, LanguageJA); !strings.Contains(got, ja) {
				t.Errorf("%s, run %s (ja): missing %q in\n%s", c.name, run.name, ja, got)
			}
			got := ciLine(t, mutate, LanguageEN)
			if !strings.Contains(got, en) {
				t.Errorf("%s, run %s (en): missing %q in\n%s", c.name, run.name, en, got)
			}
			if strings.Contains(got, "not confirmed yet") {
				t.Errorf("%s, run %s: the sentence of what is not confirmed stays:\n%s", c.name, run.name, got)
			}
		}
	}

	// The time is written in the zone of the plan.
	it := ciItem()
	u := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
	u.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 1, At: time.Date(2026, 12, 14, 0, 30, 0, 0, time.UTC)}
	for _, c := range []struct {
		lang Language
		want string
	}{{LanguageEN, "(checked 12-14 09:30)"}, {LanguageJA, "（12-14 09:30 の確認）"}} {
		p := ciPlan(it, []remediation.RebuildUnit{u})
		p.Plan.GeneratedAt = p.Plan.GeneratedAt.In(time.FixedZone("JST", 9*3600))
		if got := ciPlanText(t, p, c.lang); !strings.Contains(got, c.want) {
			t.Errorf("%s: missing %q in\n%s", c.lang, c.want, got)
		}
	}

	// A request of which it is not known whether it started the workflow says
	// so, and then what the images showed.
	it = ciItem()
	u = ciUnit(it, remediation.RebuildUnknown, remediation.ReasonRebuildOutcomeUnknown, ciAPI, ciWeb)
	u.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 4, At: ciAt}
	got := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{u}), LanguageEN)
	want := "whether `build.yml` started in CI is not known (check the workflow's runs on GitHub; it is not started again automatically); across all the images this request covers, with each finding looked for in the running images it was expected to leave: 4 gone, none remaining (checked 12-14 09:00)\n"
	if !strings.Contains(got, want) {
		t.Errorf("unknown with progress: missing %q in\n%s", want, got)
	}
	// The progress is counted from the request, not from a start of the workflow.
	if strings.Contains(got, "since it was started") || strings.Contains(got, "since the workflow started") {
		t.Errorf("unknown with progress: claims the workflow started:\n%s", got)
	}
	got = ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{u}), LanguageJA)
	want = "CI の `build.yml` を起動できたか分からない（GitHub の Actions で実行を確かめる。自動では起動し直さない）。この起動の要求に含まれる全イメージで、対象の所見 4 件はどれも、それぞれの稼働中のイメージになかった（12-14 09:00 の確認）\n"
	if !strings.Contains(got, want) {
		t.Errorf("unknown with progress (ja): missing %q in\n%s", want, got)
	}
	if strings.Contains(got, "起動の後") || strings.Contains(got, "起動してから") {
		t.Errorf("unknown with progress (ja): claims the workflow started:\n%s", got)
	}
}

// The sentence that says the findings are not confirmed gone is added to a
// run that succeeded only while the request is still followed up.
func TestPlanMessage_RebuildCINotConfirmedYet(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*remediation.RebuildUnit)
		says   bool
	}{
		{"no follow-up yet", func(u *remediation.RebuildUnit) {}, true},
		{"followed up", func(u *remediation.RebuildUnit) { u.FollowUp = &remediation.RebuildFollowUp{} }, true},
		{"closed as untracked", func(u *remediation.RebuildUnit) {
			u.FollowUp = &remediation.RebuildFollowUp{Closed: remediation.RebuildClosedUntracked}
		}, false},
		{"closed as superseded", func(u *remediation.RebuildUnit) {
			u.FollowUp = &remediation.RebuildFollowUp{Closed: remediation.RebuildClosedSuperseded}
		}, false},
	} {
		mutate := func(u *remediation.RebuildUnit) { u.Run = ciRun(remediation.RebuildRunSuccess); c.mutate(u) }
		for lang, word := range map[Language]string{LanguageEN: "not confirmed yet", LanguageJA: "まだ確認できていない"} {
			if got := ciLine(t, mutate, lang); strings.Contains(got, word) != c.says {
				t.Errorf("%s (%s): the sentence is shown: %v\n%s", c.name, lang, !c.says, got)
			}
		}
		// The sentence about the run itself is there either way.
		if got := ciLine(t, mutate, LanguageEN); !strings.Contains(got, "the run of `build.yml` in CI succeeded") {
			t.Errorf("%s: the run is not said:\n%s", c.name, got)
		}
	}
}

// A request stands in for the guidance to rebuild by hand until its run is
// seen to have failed or been cancelled, or following it up ended with
// findings left, with the findings gone, or with the time running out.
func TestPlanMessage_RebuildCIInForce(t *testing.T) {
	closedAs := func(c remediation.RebuildClosed, p *remediation.RebuildProgress) func(*remediation.RebuildUnit) {
		return func(u *remediation.RebuildUnit) {
			u.Run, u.FollowUp, u.Progress = ciRun(remediation.RebuildRunSuccess), &remediation.RebuildFollowUp{Closed: c}, p
		}
	}
	for _, c := range []struct {
		name    string
		mutate  func(*remediation.RebuildUnit)
		inForce bool
	}{
		{"no run, no follow-up", func(u *remediation.RebuildUnit) {}, true},
		{"run succeeded", func(u *remediation.RebuildUnit) { u.Run = ciRun(remediation.RebuildRunSuccess) }, true},
		{"run going", func(u *remediation.RebuildUnit) { u.Run = ciRun(remediation.RebuildRunRunning) }, true},
		{"run ended unknown", func(u *remediation.RebuildUnit) { u.Run = ciRun(remediation.RebuildRunUnknown) }, true},
		{"run failed", func(u *remediation.RebuildUnit) { u.Run = ciRun(remediation.RebuildRunFailure) }, false},
		{"run cancelled", func(u *remediation.RebuildUnit) { u.Run = ciRun(remediation.RebuildRunCancelled) }, false},
		{"follow-up open", func(u *remediation.RebuildUnit) {
			u.Run, u.FollowUp = ciRun(remediation.RebuildRunSuccess), &remediation.RebuildFollowUp{}
		}, true},
		{"follow-up closed as superseded", closedAs(remediation.RebuildClosedSuperseded, nil), true},
		{"follow-up closed as untracked", closedAs(remediation.RebuildClosedUntracked, nil), true},
		{"resolved", closedAs(remediation.RebuildClosedResolved, &remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 2, At: ciAt}), false},
		{"remaining", closedAs(remediation.RebuildClosedRemaining, &remediation.RebuildProgress{Phase: remediation.RebuildPhaseRemaining, Gone: 1, Remaining: 1, At: ciAt}), false},
		{"expired", closedAs(remediation.RebuildClosedExpired, &remediation.RebuildProgress{Phase: remediation.RebuildPhaseExpired, At: ciAt}), false},
	} {
		for _, lang := range []Language{LanguageEN, LanguageJA} {
			got := ciLine(t, c.mutate, lang)
			guide := strings.Contains(got, "docker build --pull") && strings.Contains(got, "node:24-alpine")
			if guide == c.inForce {
				t.Errorf("%s (%s): the guidance to rebuild by hand is shown: %v\n%s", c.name, lang, guide, got)
			}
		}
	}
}

// A unit of a request whose follow-up closed with the findings gone says so
// with the time the images were looked at, and the guidance to rebuild by hand
// is shown: the findings listed for the item now are not the ones that went.
func TestPlanMessage_RebuildCIFindingBackAfterTheFollowUpClosed(t *testing.T) {
	mutate := func(u *remediation.RebuildUnit) {
		u.Run = ciRun(remediation.RebuildRunSuccess)
		u.FollowUp = &remediation.RebuildFollowUp{Closed: remediation.RebuildClosedResolved}
		u.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 2, At: ciAt}
	}
	for _, c := range []struct {
		lang Language
		want string
	}{
		{LanguageEN, "across all the images this request covers, with each finding looked for in the running images it was expected to leave: 2 gone, none remaining (checked 12-14 09:00)"},
		{LanguageJA, "この起動の要求に含まれる全イメージで、対象の所見 2 件はどれも、それぞれの稼働中のイメージになかった（12-14 09:00 の確認）"},
	} {
		got := ciLine(t, mutate, c.lang)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: missing %q in\n%s", c.lang, c.want, got)
		}
		if !strings.Contains(got, "docker build --pull") || !strings.Contains(got, "node:24-alpine") {
			t.Errorf("%s: the guidance to rebuild by hand is not shown:\n%s", c.lang, got)
		}
	}
}

// A request made for two images closes with counts over both. Under the item
// of one of them the text says the counts are of the whole request and that
// each finding was looked for where it was expected to go, so a finding that
// went from the other image is not read as gone from the one shown.
func TestPlanMessage_RebuildCIProgressOfARequestForSeveralImages(t *testing.T) {
	it := ciItem()
	it.Workloads = []string{ciAPI}
	u := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
	u.Items = []string{it.Key, "other/Dockerfile"}
	u.Run = ciRun(remediation.RebuildRunSuccess)
	u.FollowUp = &remediation.RebuildFollowUp{Closed: remediation.RebuildClosedRemaining}
	u.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseRemaining, Gone: 1, Remaining: 1, At: ciAt}
	for _, c := range []struct {
		lang Language
		want []string
		not  []string
	}{
		{LanguageJA,
			[]string{"この起動の要求に含まれる全イメージで、", "それぞれの稼働中のイメージで調べたところ、1 件はなく、1 件が残っていた（12-14 09:00 の確認）"},
			[]string{"このイメージ", "稼働中のイメージは別のものに替わっていて"}},
		{LanguageEN,
			[]string{"across all the images this request covers, ", "in the running images it was expected to leave: 1 gone, 1 remaining (checked 12-14 09:00)"},
			[]string{"this image", "no longer in them", "finding(s)"}},
	} {
		got := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{u}), c.lang)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in\n%s", c.lang, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q is said in\n%s", c.lang, w, got)
			}
		}
	}
}

// A unit reported from its record alone shows what its run and the images
// came to, under the heading of the stage, and is no part of what the message
// is compared on.
func TestPlanMessage_RebuildCIRecordOnlyProgress(t *testing.T) {
	it := ciItem()
	u := ciUnit(it, remediation.RebuildTriggered, "", ciAPI)
	u.RecordOnly, u.Items = true, nil
	u.Run = ciRun(remediation.RebuildRunSuccess)
	u.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 2, At: ciAt}
	for _, c := range []struct {
		lang Language
		want []string
	}{
		{LanguageJA, []string{"*CI の起動*", "ex/app (main)", "再ビルド: CI の `build.yml` の実行は成功。この起動の要求に含まれる全イメージで、対象の所見 2 件はどれも、それぞれの稼働中のイメージになかった（12-14 09:00 の確認）"}},
		{LanguageEN, []string{"*CI rebuilds*", "ex/app (main)", "Rebuild: the run of `build.yml` in CI succeeded; across all the images this request covers, with each finding looked for in the running images it was expected to leave: 2 gone, none remaining (checked 12-14 09:00)"}},
	} {
		got := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{u}), c.lang)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in\n%s", c.lang, w, got)
			}
		}
	}
	only := &PlanInfo{Plan: &remediation.Plan{Rebuilds: []remediation.RebuildUnit{u}}}
	if got := only.SlackFingerprint(); got != "" {
		t.Errorf("a record-only unit with progress has the fingerprint %q", got)
	}
	if ciPlan(it, nil).SlackFingerprint() != ciPlan(it, []remediation.RebuildUnit{u}).SlackFingerprint() {
		t.Error("a record-only unit with progress changed the fingerprint of a plan with items")
	}
	// The normalized view leaves the unit out altogether.
	if v := buildPlanView(only, enMessages, planOpts{normalize: true}); !v.empty() {
		t.Errorf("the normalized view holds the unit: %+v", v)
	}
}

// The card says how the run ended in place of the words that say the workflow
// started, as the label of the link when there is one.
func TestCardBase_RebuildCIRun(t *testing.T) {
	const a, b, path = "CVE-2031-1111", "CVE-2031-2222", "usr/lib/a/jsoup.jar"
	const workload = "compose/shop/es"
	plan := func(run *remediation.RebuildRun, runURL string) *PlanInfo {
		p := movedBase(t, &remediation.RebuildCheck{Status: remediation.RebuildChecked, Gone: []remediation.RebuildPackage{jsoupRebuild(path, a, b)}})
		it := &p.Plan.DockerfileItems[0]
		it.Entities[0].Services = []remediation.ServiceRef{{Workload: workload}}
		p.Plan.Rebuilds = []remediation.RebuildUnit{{
			Repository: "ex/es", Workflow: "build.yml", BaseBranch: "main", Items: []string{it.Key}, Status: remediation.RebuildTriggered,
			RunURL: runURL, Run: run,
			Workloads: []remediation.RebuildWorkload{{Workload: workload, Findings: []remediation.RebuildFinding{{VulnID: a, Name: "org.jsoup:jsoup", Version: "1.21.2"}}}},
		}}
		return p
	}
	const (
		jaBase = "再ビルドで解消する見込み（現在の元イメージ elasticsearch 8.19.23 では修正済み"
		enBase = "a rebuild is expected to resolve it (fixed in the current base image elasticsearch 8.19.23"
		link   = "<" + ciRunURL + "|"
	)
	var cases []baseCase
	for _, c := range []struct {
		name           string
		state          remediation.RebuildRunState
		ja, en         string // with %s for the file name
		linkJA, linkEN string
	}{
		{"success", remediation.RebuildRunSuccess, "、CI の `%s` の実行は成功）", ", the run of `%s` in CI succeeded)", "CI の build.yml の実行は成功", "the run of build.yml in CI succeeded"},
		{"failure", remediation.RebuildRunFailure, "、CI の `%s` の実行は失敗）", ", the run of `%s` in CI failed)", "CI の build.yml の実行は失敗", "the run of build.yml in CI failed"},
		{"cancelled", remediation.RebuildRunCancelled, "、CI の `%s` の実行は取り消された）", ", the run of `%s` in CI was cancelled)", "CI の build.yml の実行は取り消された", "the run of build.yml in CI was cancelled"},
		{"running", remediation.RebuildRunRunning, "、CI の `%s` を起動済み）", ", started `%s` in CI)", "CI の build.yml を起動済み", "started build.yml in CI"},
		{"ended in another way", remediation.RebuildRunUnknown, "、CI の `%s` を起動済み）", ", started `%s` in CI)", "CI の build.yml を起動済み", "started build.yml in CI"},
	} {
		cases = append(cases,
			baseCase{c.name, plan(ciRun(c.state), ""), jaBase + fmt.Sprintf(c.ja, "build.yml"), enBase + fmt.Sprintf(c.en, "build.yml")},
			baseCase{c.name + " with its run", plan(ciRun(c.state), ciRunURL), jaBase + "、" + link + c.linkJA + ">）", enBase + ", " + link + c.linkEN + ">)"})
	}
	runBaseCases(t, baseWaitReport(t), cases)
}

// The run, the images compared and the progress are in the webhook payload of
// a unit that has them, and left out of one that has not.
func TestWebhook_RebuildFollowUp(t *testing.T) {
	r, changed, _ := planCycleFixture()
	it := ciItem()
	at := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	plain := ciUnit(it, remediation.RebuildTriggered, "", ciAPI, ciWeb)
	checks := []remediation.RebuildWorkloadCheck{{Workload: ciAPI, Images: remediation.RebuildImagesSame}}
	open := plain
	open.Workflow = "open.yml"
	open.Run = &remediation.RebuildRun{State: remediation.RebuildRunRunning, CheckedAt: at}
	open.FollowUp = &remediation.RebuildFollowUp{CheckedAt: at, Workloads: checks}
	resolved := plain
	resolved.Workflow = "resolved.yml"
	resolved.Run = &remediation.RebuildRun{State: remediation.RebuildRunSuccess, Conclusion: "success", CheckedAt: at}
	resolved.FollowUp = &remediation.RebuildFollowUp{CheckedAt: at, Closed: remediation.RebuildClosedResolved, ClosedAt: &at, Workloads: []remediation.RebuildWorkloadCheck{
		{Workload: ciAPI, Images: remediation.RebuildImagesReplaced, Gone: []remediation.RebuildFinding{{VulnID: "CVE-1", Name: "libc"}}},
	}}
	resolved.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseResolved, Gone: 1, At: at}
	expired := plain
	expired.Workflow = "expired.yml"
	expired.Run = &remediation.RebuildRun{State: remediation.RebuildRunSuccess, Conclusion: "success", CheckedAt: at}
	expired.FollowUp = &remediation.RebuildFollowUp{CheckedAt: at, Closed: remediation.RebuildClosedExpired, ClosedAt: &at, Workloads: checks}
	expired.Progress = &remediation.RebuildProgress{Phase: remediation.RebuildPhaseExpired, At: at}

	p := ciPlan(it, []remediation.RebuildUnit{plain, open, resolved, expired})
	rem := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, p))["remediation"].(map[string]any)
	units, ok := rem["rebuilds"].([]any)
	if !ok || len(units) != 4 {
		t.Fatalf("rebuilds: %v", rem["rebuilds"])
	}
	byWorkflow := map[string]map[string]any{}
	for _, u := range units {
		m := u.(map[string]any)
		byWorkflow[m["workflow"].(string)] = m
	}
	for _, k := range []string{"run", "follow_up", "progress"} {
		if _, has := byWorkflow["build.yml"][k]; has {
			t.Errorf("%s present on a unit without it", k)
		}
	}
	// An open follow-up has no progress.
	if _, has := byWorkflow["open.yml"]["progress"]; has {
		t.Errorf("progress of an open follow-up: %v", byWorkflow["open.yml"]["progress"])
	}
	if run, _ := byWorkflow["open.yml"]["run"].(map[string]any); run["state"] != "running" {
		t.Errorf("run of the open follow-up: %v", byWorkflow["open.yml"]["run"])
	}
	for _, c := range []struct {
		workflow, closed, phase string
		gone                    any
	}{{"resolved.yml", "resolved", "resolved", float64(1)}, {"expired.yml", "expired", "expired", nil}} {
		got := byWorkflow[c.workflow]
		run, _ := got["run"].(map[string]any)
		fu, _ := got["follow_up"].(map[string]any)
		pr, _ := got["progress"].(map[string]any)
		if run["state"] != "success" || run["conclusion"] != "success" {
			t.Errorf("%s: run: %v", c.workflow, got["run"])
		}
		if ws, _ := fu["workloads"].([]any); len(ws) != 1 || fu["closed"] != c.closed {
			t.Errorf("%s: follow_up: %v", c.workflow, got["follow_up"])
		}
		if pr["phase"] != c.phase || pr["gone"] != c.gone || pr["at"] == nil {
			t.Errorf("%s: progress: %v", c.workflow, got["progress"])
		}
	}
}

// --- Workflows started for the Dockerfile's update of the OS packages ---

const (
	ciStartedJA = "再ビルド: CI の `build.yml` を起動済み"
	ciStartedEN = "Rebuild: started `build.yml` in CI"
)

// The line of a started workflow is shown for an item that is not a floating
// base the rebuild check is about, and is not shown when no unit has the item.
func TestPlanMessage_RebuildCIOfItemsWithoutARebuildCheck(t *testing.T) {
	noCandidate := remediation.DockerfileItem{
		Key: "dockerfile:ex/app@main:cron/Dockerfile#stages[0]", Workloads: []string{ciAPI},
		Category: remediation.CategoryNoCandidate, Reason: remediation.ReasonBaseUnchanged, Source: dockerfileSource(),
		BaseRef: "python:3.12-slim", BaseKind: remediation.TagFloating,
	}
	manual := remediation.DockerfileItem{
		Key: "dockerfile:ex/app@main:Dockerfile#stages[0]", Workloads: []string{ciAPI},
		Category: remediation.CategoryManual, Reason: remediation.ReasonIntroducedKEV, Source: dockerfileSource(),
		BaseRef: "node:20.1.0-slim", BaseKind: remediation.TagPinned,
		Candidate: &remediation.ImageState{Ref: "node:20.1.4-slim", Tag: "20.1.4-slim"},
	}
	for name, it := range map[string]remediation.DockerfileItem{"no candidate": noCandidate, "manual": manual} {
		for _, l := range []struct {
			lang Language
			line string
		}{{LanguageJA, ciStartedJA}, {LanguageEN, ciStartedEN}} {
			with := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{ciUnit(it, remediation.RebuildTriggered, "", ciAPI)}), l.lang)
			if n := strings.Count(with, l.line); n != 1 {
				t.Errorf("%s (%s): the line appears %d times in\n%s", name, l.lang, n, with)
			}
			// A unit of another item does not show here.
			elsewhere := ciUnit(it, remediation.RebuildTriggered, "", ciAPI)
			elsewhere.Items = []string{"another item"}
			without := ciPlanText(t, ciPlan(it, nil), l.lang)
			other := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{elsewhere}), l.lang)
			if strings.Contains(without, "build.yml") || strings.Contains(other, "build.yml") {
				t.Errorf("%s (%s): the workflow is named without a unit of the item:\n%s\n%s", name, l.lang, without, other)
			}
		}
	}

	// A unit left to a later cycle says nothing.
	u := ciUnit(noCandidate, remediation.RebuildDeferred, remediation.ReasonRebuildCycleLimit, ciAPI)
	if got := ciPlanText(t, ciPlan(noCandidate, []remediation.RebuildUnit{u}), LanguageEN); strings.Contains(got, "build.yml") {
		t.Errorf("deferred: %s", got)
	}
}

// An item that has a pull request unit shows the line in the entry of the unit.
func TestPlanMessage_RebuildCIOfAnItemWithAPullRequest(t *testing.T) {
	r, _, _ := planCycleFixture()
	adopted := dockerfilePRInfo().Plan.DockerfileItems[0]
	for _, l := range []struct {
		lang Language
		line string
	}{{LanguageJA, ciStartedJA}, {LanguageEN, ciStartedEN}} {
		p := dockerfilePRInfo()
		if got := slackPlanText(r, p, l.lang); strings.Contains(got, "build.yml") {
			t.Fatalf("%s: the workflow is named without a unit:\n%s", l.lang, got)
		}
		p.Plan.Rebuilds = []remediation.RebuildUnit{ciUnit(adopted, remediation.RebuildTriggered, "", "compose/shop/app")}
		got := slackPlanText(r, p, l.lang)
		if n := strings.Count(got, l.line); n != 1 {
			t.Fatalf("%s: the line appears %d times in\n%s", l.lang, n, got)
		}
		// It is in the entry of the pull request, before the entry of the next item.
		entry := got[strings.Index(got, "pull/7"):]
		if i, j := strings.Index(entry, l.line), strings.Index(entry, "python:3.12-slim"); i < 0 || (j >= 0 && j < i) {
			t.Errorf("%s: the line is not in the entry of the pull request:\n%s", l.lang, got)
		}
	}
}

// A floating base whose comparison shows nothing going away has no guidance
// to rebuild, and still shows the workflow that was started for it. One with
// something going away shows it once, in place of the guidance.
func TestPlanMessage_RebuildCIOfAFloatingBase(t *testing.T) {
	nothing := rebuildCheckItem(rebuildNothingGone())
	nothing.Workloads = []string{ciAPI}
	for _, l := range []struct {
		lang Language
		line string
	}{{LanguageJA, ciStartedJA}, {LanguageEN, ciStartedEN}} {
		without := ciPlanText(t, ciPlan(nothing, nil), l.lang)
		if strings.Contains(without, "build.yml") || strings.Contains(without, l.line) {
			t.Errorf("%s: without a unit:\n%s", l.lang, without)
		}
		with := ciPlanText(t, ciPlan(nothing, []remediation.RebuildUnit{ciUnit(nothing, remediation.RebuildTriggered, "", ciAPI)}), l.lang)
		if n := strings.Count(with, l.line); n != 1 {
			t.Errorf("%s: nothing gone: the line appears %d times in\n%s", l.lang, n, with)
		}
		if !strings.Contains(with, nothing.Source.Path) {
			t.Errorf("%s: nothing gone: the Dockerfile is not named:\n%s", l.lang, with)
		}

		gone := ciItem()
		got := ciPlanText(t, ciPlan(gone, []remediation.RebuildUnit{ciUnit(gone, remediation.RebuildTriggered, "", ciAPI, ciWeb)}), l.lang)
		if n := strings.Count(got, l.line); n != 1 {
			t.Errorf("%s: something gone: the line appears %d times in\n%s", l.lang, n, got)
		}
		if n := strings.Count(got, "build.yml"); n != 1 {
			t.Errorf("%s: something gone: the workflow is named %d times in\n%s", l.lang, n, got)
		}
	}
}

func TestPlanReasonText_RebuildWorkflowUnread(t *testing.T) {
	if got := planReasonText(LanguageEN, "rebuild_workflow_unread"); got != "the workflow file could not be read" {
		t.Errorf("en: %q", got)
	}
	if got := planReasonText(LanguageJA, "rebuild_workflow_unread"); got != "workflow のファイルを読めなかった" {
		t.Errorf("ja: %q", got)
	}
	it := ciItem()
	u := ciUnit(it, remediation.RebuildSkipped, remediation.ReasonRebuildWorkflowUnread, ciAPI, ciWeb)
	if got, want := ciPlanText(t, ciPlan(it, []remediation.RebuildUnit{u}), LanguageEN),
		"did not start `build.yml` in CI: the workflow file could not be read (it is decided again next time)"; !strings.Contains(got, want) {
		t.Errorf("missing %q in\n%s", want, got)
	}
}

// A unit that asked the workflow to build without its cache says so in the
// payload, with the pairs of the OS packages it was made for; any other unit
// has neither key of a package nor the input.
func TestWebhook_RebuildUnitNoCache(t *testing.T) {
	r, changed, _ := planCycleFixture()
	it := ciItem()
	asked := ciUnit(it, remediation.RebuildTriggered, "", ciAPI)
	asked.NoCache = true
	asked.Pairs = []remediation.RebuildPair{{Item: it.Key, Package: "musl", Fixed: "1.2.4-r1"}}
	plain := ciUnit(it, remediation.RebuildTriggered, "", ciWeb)
	plain.Workflow = "web.yml"
	plain.Pairs = []remediation.RebuildPair{{Item: it.Key, BaseDigest: "sha256:" + strings.Repeat("1", 64)}}
	rem := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, ciPlan(it, []remediation.RebuildUnit{asked, plain})))["remediation"].(map[string]any)
	units, ok := rem["rebuilds"].([]any)
	if !ok || len(units) != 2 {
		t.Fatalf("rebuilds: %v", rem["rebuilds"])
	}
	first, second := units[0].(map[string]any), units[1].(map[string]any)
	if first["no_cache"] != true {
		t.Errorf("the unit that asked for no cache: %v", first)
	}
	if _, has := second["no_cache"]; has {
		t.Errorf("a unit that did not ask for it carries the key: %v", second)
	}
	pair := first["pairs"].([]any)[0].(map[string]any)
	if pair["package"] != "musl" || pair["fixed"] != "1.2.4-r1" || pair["item"] != it.Key {
		t.Errorf("pair of a package: %v", pair)
	}
	if _, has := pair["base_digest"]; has {
		t.Errorf("a pair of a package carries a base digest: %v", pair)
	}
	pair = second["pairs"].([]any)[0].(map[string]any)
	if pair["base_digest"] == nil || pair["package"] != nil || pair["fixed"] != nil {
		t.Errorf("pair of a base: %v", pair)
	}
}
