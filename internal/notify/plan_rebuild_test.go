package notify

import (
	"strings"
	"testing"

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
