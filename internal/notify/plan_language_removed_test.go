package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// cargoRemovedItem is a Cargo item whose update leaves no version of
// remove_dir_all 0.5.3 and takes protobuf 3.7.1 to 3.7.2, each through a
// direct dependency the workspace uses; idna is fixed only in another series
// and was not taken.
func cargoRemovedItem() (remediation.LanguageItem, remediation.PRUnit) {
	li, u := cargoUpdated()
	li.Packages = []remediation.LanguagePackage{
		{Name: "remove_dir_all", Ecosystem: "cargo", Installed: "0.5.3", Action: remediation.ActionUpdate, Removed: true, Relation: remediation.RelationTransitive,
			Through: []string{"tempfile@3.3.0"}, CVEs: []remediation.CVERef{{VulnID: "CVE-2023-0001"}}},
		{Name: "protobuf", Ecosystem: "cargo", Installed: "3.7.1", AdoptedVersion: "3.7.2", Action: remediation.ActionUpdate, Relation: remediation.RelationTransitive,
			Through: []string{"protobuf-codegen@3.7.1"}, CVEs: []remediation.CVERef{{VulnID: "CVE-2024-0003"}}},
		{Name: "idna", Ecosystem: "cargo", Installed: "0.1.5", SelectionLowerBound: "2.0.1", Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixInOtherSeries,
			Detail: "fixed in 2.0 only", FixHint: &remediation.FixHint{Fix: &remediation.FixRelease{Version: "2.0.1"}},
			CVEs: []remediation.CVERef{{VulnID: "CVE-2024-0002"}}},
	}
	li.Update.Cargo.Others = []remediation.CargoCrateChange{
		{Name: "tempfile", From: "3.3.0", To: "3.27.0"}, {Name: "protobuf-codegen", From: "3.7.1", To: "3.7.2"}, {Name: "tempfile", From: "2.0.0", To: "2.1.0"},
	}
	u.Language = &remediation.PRLanguage{Manager: "cargo", Root: ".",
		Packages: []remediation.PRLanguagePackage{
			{Name: "protobuf", Ecosystem: "cargo", From: "3.7.1", To: "3.7.2", Through: []string{"protobuf-codegen@3.7.1"}},
			{Name: "remove_dir_all", Ecosystem: "cargo", From: "0.5.3", Removed: true, Through: []string{"tempfile@3.3.0"}},
		},
		Chain: []remediation.LangChainMove{
			{Name: "protobuf-codegen", From: "3.7.1", To: "3.7.2"}, {Name: "tempfile", From: "3.3.0", To: "3.27.0"}, {Name: "tempfile", From: "2.0.0", To: "2.1.0"},
		},
		Remaining: []remediation.PRLanguageRemaining{
			{Name: "idna", Ecosystem: "cargo", From: "0.1.5", Target: "2.0.1", Reason: remediation.ReasonCargoFixInOtherSeries, Planned: true},
		},
	}
	return li, u
}

func TestPlanSlack_CargoCrateNoLongerUsed(t *testing.T) {
	r := planReport()
	li, u := cargoRemovedItem()
	for lang, wants := range map[Language][]string{
		LanguageEN: {"remove_dir_all 0.5.3 is no longer used (with tempfile 3.3.0 → 3.27.0)", "protobuf 3.7.1 → 3.7.2 (with protobuf-codegen 3.7.1 → 3.7.2)"},
		LanguageJA: {"remove_dir_all 0.5.3 を使わなくなる（tempfile 3.3.0 → 3.27.0 も更新）", "protobuf 3.7.1 → 3.7.2（protobuf-codegen 3.7.1 → 3.7.2 も更新）"},
	} {
		// The pull request's own view.
		got := slackPlanText(r, languagePlanOf(li, u), lang)
		for _, w := range wants {
			if !strings.Contains(got, w) {
				t.Errorf("%s: unit: missing %q in\n%s", lang, w, got)
			}
		}
		if strings.Contains(got, "@3.") || strings.Contains(got, "3.3.0 3.3.0") {
			t.Errorf("%s: unit: a through name is shown with its version:\n%s", lang, got)
		}
		// A crate the plan left to a person is listed once, not also as left out.
		if n := strings.Count(got, "idna"); n != 1 {
			t.Errorf("%s: unit: idna is named %d times:\n%s", lang, n, got)
		}

		// The item without a pull request unit says the same from the update.
		got = slackPlanText(r, languagePlanOf(li), lang)
		for _, w := range wants {
			if !strings.Contains(got, w) {
				t.Errorf("%s: item: missing %q in\n%s", lang, w, got)
			}
		}
		if n := strings.Count(got, "idna"); n != 1 {
			t.Errorf("%s: item: idna is named %d times:\n%s", lang, n, got)
		}
	}
	// The crate with no direct dependency moved is the plain sentence.
	li.Packages[0].Through = nil
	if got := slackPlanText(r, languagePlanOf(li), LanguageEN); !strings.Contains(got, "remove_dir_all 0.5.3 is no longer used\n") && !strings.Contains(got, "remove_dir_all 0.5.3 is no longer used,") {
		t.Errorf("plain sentence missing in\n%s", got)
	}
	// The two series of one crate are told apart by version.
	li.Packages[1].Through = []string{"tempfile@2.0.0"}
	if got := slackPlanText(r, languagePlanOf(li), LanguageEN); !strings.Contains(got, "protobuf 3.7.1 → 3.7.2 (with tempfile 2.0.0 → 2.1.0)") {
		t.Errorf("series not told apart in\n%s", got)
	}
}

func TestWebhookPayload_CargoCrateNoLongerUsed(t *testing.T) {
	li, u := cargoRemovedItem()
	pl := languageItemPayloadOf(li, []remediation.PRUnit{u})
	if len(pl.Packages) != 3 {
		t.Fatalf("packages = %+v", pl.Packages)
	}
	removed, planned := pl.Packages[0], pl.Packages[2]
	if !removed.Removed || removed.AdoptedVersion != "" || len(removed.Through) != 1 || removed.Through[0] != "tempfile@3.3.0" {
		t.Errorf("removed = %+v", removed)
	}
	if pl.Packages[1].Removed {
		t.Errorf("an updated crate is removed: %+v", pl.Packages[1])
	}
	// The pull request lists the crate as left to a person; it is not turned
	// into one the update left out, and keeps its hint.
	if planned.LeftOut || planned.Action != string(remediation.ActionManual) || planned.Reason != string(remediation.ReasonCargoFixInOtherSeries) || planned.FixHint == nil || planned.Detail != "fixed in 2.0 only" {
		t.Errorf("planned = %+v", planned)
	}
	// A tied item holds no through names of its own: the view's give them.
	li.Packages[0].Through = nil
	pl = languageItemPayloadOf(li, []remediation.PRUnit{u})
	if got := pl.Packages[0].Through; len(got) != 1 || got[0] != "tempfile@3.3.0" {
		t.Errorf("through = %v", got)
	}
	m := webhookJSON(t, pl)
	pk := m["packages"].([]any)[0].(map[string]any)
	if pk["removed"] != true {
		t.Errorf("json = %v", pk)
	}
	if _, has := m["packages"].([]any)[1].(map[string]any)["removed"]; has {
		t.Error("an updated crate has a removed field")
	}
}

func TestCardLang_PackageNoLongerUsed(t *testing.T) {
	link := "<https://github.com/ex/api/pull/12|#12>"
	removed := func() *PlanInfo {
		p := updatedPlan(t)
		pkg := &p.Plan.LanguageItems[0].Packages[0]
		pkg.AdoptedVersion, pkg.Removed = "", true
		return p
	}
	unit := langUnit(remediation.PRStatusCreated, 12)
	unit.Language.Packages[0] = remediation.PRLanguagePackage{Name: "multer", Ecosystem: "node-pkg", From: "2.0.0", Removed: true}
	merged := unit
	merged.Status = remediation.PRStatusMerged
	manualUnit := langUnit(remediation.PRUnitStatus("manual"), 0)
	manualUnit.Reason = remediation.ReasonArtifactsUnusable
	runBaseCases(t, multerReport(t), []baseCase{
		{"no pull request yet", withPR(removed(), langAssigned(), manualUnit),
			"pnpm-lock.yaml の更新で使わなくなる（Pull Request は未作成: " + planReasonText(LanguageJA, "artifacts_unusable") + "）",
			"no longer used after the update of pnpm-lock.yaml (Pull Request not created: " + planReasonText(LanguageEN, "artifacts_unusable") + ")"},
		{"in a pull request", withPR(removed(), langAssigned(), unit),
			"pnpm-lock.yaml の更新で使わなくなる（Pull Request " + link + "）",
			"no longer used after the update of pnpm-lock.yaml (Pull Request " + link + ")"},
		{"in a merged pull request", withPR(removed(), langAssigned(), merged),
			"pnpm-lock.yaml の更新で使わなくなる（Pull Request " + link + " はマージ済み、稼働中のイメージは未更新）",
			"no longer used after the update of pnpm-lock.yaml (Pull Request " + link + " is merged; the running image has not been updated)"},
	})
}

// An item tied to a pull request made in an earlier cycle plans its crates as
// they were before: the unit's view says which crate the pull request no
// longer uses.
func TestWebhookPayload_RemovedFromTheView(t *testing.T) {
	li, u := cargoRemovedItem()
	li.Packages[0].Removed, li.Packages[0].Through = false, nil
	li.Packages[0].Reason = remediation.ReasonUpdateAlreadyProposed
	pl := languageItemPayloadOf(li, []remediation.PRUnit{u})
	if got := pl.Packages[0]; !got.Removed || len(got.Through) != 1 || got.Through[0] != "tempfile@3.3.0" {
		t.Errorf("removed = %+v", got)
	}
	// Another version of the crate is not the one the view names.
	li.Packages[0].Installed = "0.5.4"
	pl = languageItemPayloadOf(li, []remediation.PRUnit{u})
	if got := pl.Packages[0]; got.Removed || len(got.Through) != 0 {
		t.Errorf("another version = %+v", got)
	}
	// Without a unit nothing is restored.
	li.Packages[0].Installed = "0.5.3"
	if got := languageItemPayloadOf(li, nil).Packages[0]; got.Removed {
		t.Errorf("no unit = %+v", got)
	}
}

// A crate the workspace uses directly that is itself fixed in the run moves as
// one of the targets of the change, not as one of the others.
func TestPlanSlack_CargoThroughACrateThatIsATarget(t *testing.T) {
	r := planReport()
	li, u := cargoRemovedItem()
	li.Update.Cargo.Targets = append(li.Update.Cargo.Targets, remediation.CargoCrateChange{Name: "pl", From: "2.0.0", To: "2.0.1"})
	li.Update.Cargo.Others = nil
	li.Packages[1].Through = []string{"pl@2.0.0"}
	u.Language.Packages[0].Through = []string{"pl@2.0.0"}
	u.Language.Chain = []remediation.LangChainMove{{Name: "pl", From: "2.0.0", To: "2.0.1"}}
	for lang, want := range map[Language]string{
		LanguageEN: "protobuf 3.7.1 → 3.7.2 (with pl 2.0.0 → 2.0.1)",
		LanguageJA: "protobuf 3.7.1 → 3.7.2（pl 2.0.0 → 2.0.1 も更新）",
	} {
		for name, info := range map[string]*PlanInfo{"item": languagePlanOf(li), "unit": languagePlanOf(li, u)} {
			if got := slackPlanText(r, info, lang); !strings.Contains(got, want) {
				t.Errorf("%s %s: missing %q in\n%s", name, lang, want, got)
			}
		}
	}
}

func TestPlanSlack_CargoCrateHeldByDependents(t *testing.T) {
	r := planReport()
	li, u := cargoUpdated()
	holds := []remediation.CargoHold{
		{Name: "protobuf", From: "3.7.1", Parent: "protobuf-codegen", ParentVersion: "3.7.1", Req: "=3.7.1"},
		{Name: "protobuf", From: "3.7.1", Parent: "other", ParentVersion: "1.0.0", Req: "^3.7"},
	}
	li.Packages = append(li.Packages, remediation.LanguagePackage{Name: "protobuf", Ecosystem: "cargo", Installed: "3.7.1", SelectionLowerBound: "3.7.2",
		Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixHeldByDependents, LeftOut: true, CargoHolds: holds})
	u.Language.Remaining = []remediation.PRLanguageRemaining{{Name: "protobuf", Ecosystem: "cargo", From: "3.7.1", Target: "3.7.2",
		Reason: remediation.ReasonCargoFixHeldByDependents, CargoHolds: holds}}
	for lang, want := range map[Language]string{
		LanguageEN: "(protobuf-codegen 3.7.1 requires protobuf =3.7.1, other 1.0.0 requires protobuf ^3.7)",
		LanguageJA: "（protobuf-codegen 3.7.1 が protobuf =3.7.1 を要求、other 1.0.0 が protobuf ^3.7 を要求）",
	} {
		for name, info := range map[string]*PlanInfo{"item": languagePlanOf(li), "unit": languagePlanOf(li, u)} {
			if got := slackPlanText(r, info, lang); !strings.Contains(got, want) {
				t.Errorf("%s %s: missing %q in\n%s", name, lang, want, got)
			}
		}
	}
	// A package left out for another reason has no clause.
	li.Packages[1].Reason = remediation.ReasonTargetNotUpdated
	if got := slackPlanText(r, languagePlanOf(li), LanguageEN); strings.Contains(got, "requires protobuf") {
		t.Errorf("a clause for another reason:\n%s", got)
	}
	li.Packages[1].Reason = remediation.ReasonCargoFixHeldByDependents

	// The webhook lists the declarations, from the item and from the view of
	// the pull request an item tied to it was made for.
	pl := languageItemPayloadOf(li, []remediation.PRUnit{u})
	if got := pl.Packages[1].CargoHolds; len(got) != 2 || got[0].Parent != "protobuf-codegen" {
		t.Errorf("holds = %+v", got)
	}
	li.Packages[1].CargoHolds, li.Packages[1].LeftOut, li.Packages[1].Action = nil, false, remediation.ActionUpdate
	pl = languageItemPayloadOf(li, []remediation.PRUnit{u})
	if got := pl.Packages[1]; !got.LeftOut || len(got.CargoHolds) != 2 || got.Reason != string(remediation.ReasonCargoFixHeldByDependents) {
		t.Errorf("tied = %+v", got)
	}
	m := webhookJSON(t, pl)
	if _, ok := m["packages"].([]any)[1].(map[string]any)["cargo_holds"]; !ok {
		t.Error("the webhook lacks cargo_holds")
	}
}

// A crate the plan left to a person stays one in the cycle that made the pull
// request and in the cycles tied to it, each with its own input: the webhook
// keeps its hint and does not mark it as left out, Slack names it once with
// the guidance of the trials, and what the view says of the others is
// shown.
func TestCargoPlannedCrateInCreatedAndTiedCycles(t *testing.T) {
	r := planReport()
	trial := &remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Unlock: []string{"idna@0.1.5"}}
	holds := []remediation.CargoHold{{Name: "victim", From: "1.2.3", Parent: "pv", ParentVersion: "1.0.0", Req: "=1.2.3"}}
	const heldDetail = "pv 1.0.0 requires victim =1.2.3; the run with the crates on its way failed"
	withTrial := func(li *remediation.LanguageItem) {
		li.Packages[2].FixHint = &remediation.FixHint{Fix: &remediation.FixRelease{Version: "2.0.1"}, CargoTrial: trial}
	}

	// The cycle that made the pull request: the item as the update left it and
	// the unit as the stage made it.
	created, createdUnit := cargoRemovedItem()
	withTrial(&created)
	created.Packages = append(created.Packages, remediation.LanguagePackage{Name: "victim", Ecosystem: "cargo", Installed: "1.2.3", SelectionLowerBound: "1.2.5",
		Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixHeldByDependents, Detail: heldDetail, LeftOut: true, CargoHolds: holds})
	createdUnit.Language.Remaining = append(createdUnit.Language.Remaining, remediation.PRLanguageRemaining{Name: "victim", Ecosystem: "cargo", From: "1.2.3", Target: "1.2.5",
		Reason: remediation.ReasonCargoFixHeldByDependents, Detail: heldDetail, CargoHolds: holds})

	// The cycle tied to it: the item as a new plan has it, with nothing
	// updated and the held crate as an update again, and the unit as the view
	// of the saved record gives it.
	tied, tiedUnit := cargoRemovedItem()
	withTrial(&tied)
	tied.Update, tied.Reason = nil, remediation.ReasonUpdateAlreadyProposed
	tied.Packages[0].Removed, tied.Packages[0].Through = false, nil
	tied.Packages[1].AdoptedVersion, tied.Packages[1].Through = "", nil
	tied.Packages = append(tied.Packages, remediation.LanguagePackage{Name: "victim", Ecosystem: "cargo", Installed: "1.2.3", SelectionLowerBound: "1.2.5", Action: remediation.ActionUpdate})
	tiedUnit.Language.Remaining = append(tiedUnit.Language.Remaining, remediation.PRLanguageRemaining{Name: "victim", Ecosystem: "cargo", From: "1.2.3", Target: "1.2.5",
		Reason: remediation.ReasonCargoFixHeldByDependents, Detail: heldDetail, CargoHolds: holds})
	tiedUnit.Language.Remaining[0].Detail = "fixed in 2.0 only"

	for name, c := range map[string]struct {
		li remediation.LanguageItem
		u  remediation.PRUnit
	}{"created": {created, createdUnit}, "tied": {tied, tiedUnit}} {
		pl := languageItemPayloadOf(c.li, []remediation.PRUnit{c.u})
		idna, victim := pl.Packages[2], pl.Packages[3]
		if idna.LeftOut || idna.Action != string(remediation.ActionManual) || idna.FixHint == nil || idna.FixHint.CargoTrial == nil || idna.Detail != "fixed in 2.0 only" {
			t.Errorf("%s: idna = %+v", name, idna)
		}
		if !victim.LeftOut || victim.Reason != string(remediation.ReasonCargoFixHeldByDependents) || victim.Detail != heldDetail || len(victim.CargoHolds) != 1 {
			t.Errorf("%s: victim = %+v", name, victim)
		}
		if removed := pl.Packages[0]; !removed.Removed || len(removed.Through) != 1 {
			t.Errorf("%s: removed = %+v", name, removed)
		}
		for lang, wants := range map[Language][]string{
			LanguageEN: {"remove_dir_all 0.5.3 is no longer used (with tempfile 3.3.0 → 3.27.0)", "(pv 1.0.0 requires victim =1.2.3)"},
			LanguageJA: {"remove_dir_all 0.5.3 を使わなくなる（tempfile 3.3.0 → 3.27.0 も更新）", "（pv 1.0.0 が victim =1.2.3 を要求）"},
		} {
			got := slackPlanText(r, languagePlanOf(c.li, c.u), lang)
			for _, w := range wants {
				if !strings.Contains(got, w) {
					t.Errorf("%s %s: missing %q in\n%s", name, lang, w, got)
				}
			}
			fixed := "(fixed version: 2.0.1)"
			if lang == LanguageJA {
				fixed = "（修正版は 2.0.1）"
			}
			if n := strings.Count(got, fixed); n != 1 {
				t.Errorf("%s %s: the manual line of idna is shown %d times:\n%s", name, lang, n, got)
			}
			if n := strings.Count(got, "cargo update -p idna@0.1.5"); n != 1 {
				t.Errorf("%s %s: the guidance of the trial is given %d times:\n%s", name, lang, n, got)
			}
		}
	}
}

// The detail of a crate the plan left to a person comes from the pull request's
// view only when the plan of this cycle has none; the crate stays as the plan
// has it.
func TestWebhookPayload_PlannedDetailFromTheView(t *testing.T) {
	li, u := cargoRemovedItem()
	u.Language.Remaining[0].Detail = "from the record"
	li.Packages[2].Detail = ""
	idna := languageItemPayloadOf(li, []remediation.PRUnit{u}).Packages[2]
	if idna.Detail != "from the record" || idna.LeftOut || idna.FixHint == nil || idna.Action != string(remediation.ActionManual) || idna.Reason != string(remediation.ReasonCargoFixInOtherSeries) {
		t.Errorf("idna = %+v", idna)
	}
	li.Packages[2].Detail = "of this cycle"
	if got := languageItemPayloadOf(li, []remediation.PRUnit{u}).Packages[2].Detail; got != "of this cycle" {
		t.Errorf("detail = %q", got)
	}
	// Another version of the crate is not the one the view names.
	li.Packages[2].Detail, li.Packages[2].Installed = "", "0.1.6"
	if got := languageItemPayloadOf(li, []remediation.PRUnit{u}).Packages[2].Detail; got != "" {
		t.Errorf("detail = %q", got)
	}
}

// A dependent that declares the same requirement as a normal and as a build
// dependency is named once, before the list is cut.
func TestPlanSlack_HoldsAreListedOnce(t *testing.T) {
	r := planReport()
	li, _ := cargoUpdated()
	var holds []remediation.CargoHold
	for i := 0; i < 2; i++ { // normal and build declarations
		holds = append(holds, remediation.CargoHold{Name: "protobuf", From: "3.7.1", Parent: "protobuf-codegen", ParentVersion: "3.7.1", Req: "=3.7.1"})
	}
	for _, p := range []string{"b", "c"} {
		holds = append(holds, remediation.CargoHold{Name: "protobuf", From: "3.7.1", Parent: p, ParentVersion: "1.0.0", Req: "^3"})
	}
	li.Packages = append(li.Packages, remediation.LanguagePackage{Name: "protobuf", Ecosystem: "cargo", Installed: "3.7.1", SelectionLowerBound: "3.7.2",
		Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixHeldByDependents, LeftOut: true, CargoHolds: holds})
	got := slackPlanText(r, languagePlanOf(li), LanguageEN)
	if n := strings.Count(got, "protobuf-codegen 3.7.1 requires protobuf =3.7.1"); n != 1 {
		t.Errorf("the declaration is shown %d times:\n%s", n, got)
	}
	// Three distinct declarations are within the limit: none is cut.
	if strings.Contains(got, "more") || !strings.Contains(got, "c 1.0.0 requires protobuf ^3") {
		t.Errorf("the list is cut by the repeated declaration:\n%s", got)
	}
}
