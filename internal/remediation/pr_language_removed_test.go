package remediation

import (
	"fmt"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// removedCrate is a crate the update leaves no version of: it is no longer
// used after the crates on the way to it moved.
func removedCrate(name, from, cve, pos string, through ...string) LanguagePackage {
	p := cargoPackage(name, from, "", cve, pos)
	p.Removed, p.Through = true, through
	p.SelectionLowerBound = "0.8.0"
	return p
}

// otherSeriesCrate is a crate fixed only in another series that the update
// did not take: the plan left it to a person.
func otherSeriesCrate(name, from, cve, pos string) LanguagePackage {
	return LanguagePackage{
		Name: name, Ecosystem: "cargo", Installed: from, SelectionLowerBound: "2.0.1",
		Relation: RelationTransitive, Action: ActionManual, Reason: ReasonCargoFixInOtherSeries, Detail: "fixed in 2.0 only",
		FixHint:     &FixHint{Fix: &FixRelease{Version: "2.0.1"}},
		Occurrences: []SourceOccurrence{{Path: pos, Version: from, Matched: true}},
		CVEs:        []CVERef{{VulnID: cve, Severity: scanner.SeverityHigh, Priority: PriorityWatch}},
	}
}

func removedFixture(pkgs ...LanguagePackage) langFixture {
	fx := langFixtures()["cargo"]
	fx.pkgs = pkgs
	return fx
}

func removedItem(h *prHarness, fx langFixture) LanguageItem {
	it := h.langItem(fx)
	it.Update.Cargo = &CargoLockChange{
		Targets:         []CargoCrateChange{{Name: "remove_dir_all", From: "0.5.3"}},
		Others:          []CargoCrateChange{{Name: "tempfile", From: "3.3.0", To: "3.27.0"}, {Name: "fastrand", From: "1.7.0", To: "2.3.0"}},
		LockVersionFrom: 4, LockVersionTo: 4,
	}
	return it
}

func TestPRStageCargoCrateNoLongerUsedMakesAPullRequest(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock", "tempfile@3.3.0")
	other := otherSeriesCrate("idna", "0.1.5", "CVE-2024-0002", "svc/Cargo.lock")
	fx := removedFixture(removed, other)
	h := langHarness(t, fx)
	it := removedItem(h, fx)
	u := onlyUnit(t, h.run(prLangPlan(it)))
	wantStatus(t, u, PRStatusCreated, "")

	// The fix targets are the crate's name and installed version, as for any
	// package.
	if len(u.FixTargets) != 1 || u.FixTargets[0].VulnID != "CVE-2023-0001" || u.FixTargets[0].Package.Name != "remove_dir_all" || u.FixTargets[0].Version != "0.5.3" {
		t.Errorf("fix targets = %+v", u.FixTargets)
	}
	v := u.Language
	if v == nil || len(v.Packages) != 1 || !v.Packages[0].Removed || v.Packages[0].To != "" || v.Packages[0].Major || v.Packages[0].From != "0.5.3" {
		t.Fatalf("view packages = %+v", v)
	}
	// The crate fixed only in another series is shown as left to a person, and
	// is not marked as left out.
	if len(v.Remaining) != 1 || v.Remaining[0].Name != "idna" || !v.Remaining[0].Planned || v.Remaining[0].Reason != ReasonCargoFixInOtherSeries || v.Remaining[0].Detail == "" {
		t.Errorf("view remaining = %+v", v.Remaining)
	}
	// The direct dependency that moved is one move.
	if len(v.Chain) != 1 || v.Chain[0] != (LangChainMove{Name: "tempfile", From: "3.3.0", To: "3.27.0"}) {
		t.Errorf("view chain = %+v", v.Chain)
	}

	// The marker reads back, with the same keys.
	pr := h.gh.pulls(testRepo)[0]
	m, err := parsePRMarker(pr.Body)
	if err != nil || m.Lang == nil || m.verify(testRepoID) != nil {
		t.Fatalf("marker %+v err %v", m, err)
	}
	e := m.Lang.Packages[0]
	if !e.Removed || e.Adopted != "" || e.From != "0.5.3" || len(e.Through) != 1 || e.Through[0] != "tempfile@3.3.0" {
		t.Errorf("marker entry = %+v", e)
	}
	if len(m.Lang.Remaining) != 1 || !m.Lang.Remaining[0].Planned || m.Lang.Remaining[0].From != "0.1.5" {
		t.Errorf("marker remaining = %+v", m.Lang.Remaining)
	}
	for _, want := range []string{
		"- `remove_dir_all` `0.5.3` is no longer used (with `tempfile` `3.3.0` → `3.27.0`)\n", "`tempfile`: `3.3.0` to `3.27.0`", "Crates fixed only in other series that this pull request does not count among its fixes", "`idna`: `0.1.5` (`cargo_fix_in_other_series`)",
	} {
		if !strings.Contains(pr.Body, want) {
			t.Errorf("the description lacks %q:\n%s", want, pr.Body)
		}
	}
	if strings.Contains(pr.Body, "`fastrand`: `1.7.0` to `2.3.0`\n- ") && strings.Contains(pr.Body, "it required") {
		t.Errorf("the chain says what range was required:\n%s", pr.Body)
	}
	if strings.Contains(pr.Body, "major version change") {
		t.Errorf("a removed crate is marked major:\n%s", pr.Body)
	}
}

// The crates fixed only in other series are not part of the update key.
func TestPRStageCargoPlannedRemainingIsNotInTheUpdateKey(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock")
	var keys []string
	for _, pkgs := range [][]LanguagePackage{{removed}, {removed, otherSeriesCrate("idna", "0.1.5", "CVE-2024-0002", "svc/Cargo.lock")}} {
		fx := removedFixture(pkgs...)
		h := langHarness(t, fx)
		u := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
		wantStatus(t, u, PRStatusCreated, "")
		keys = append(keys, u.UpdateKey)
	}
	if keys[0] == "" || keys[0] != keys[1] {
		t.Errorf("update keys differ: %q", keys)
	}
}

func TestPRStageCargoRemovedCrateTitle(t *testing.T) {
	fx := removedFixture(removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock"))
	h := langHarness(t, fx)
	u := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
	wantStatus(t, u, PRStatusCreated, "")
	if got, want := h.gh.pulls(testRepo)[0].Title, "Stop using remove_dir_all 0.5.3 in svc/Cargo.lock"; got != want {
		t.Errorf("title = %q, want %q", got, want)
	}
	pkgs := []PRLanguagePackage{{Name: "a", From: "1.0.0", To: "1.0.1"}}
	if got := languageUnitTitle(pkgs, "Cargo.lock"); got != "Update a 1.0.0 to 1.0.1 in Cargo.lock" {
		t.Errorf("title = %q", got)
	}
	pkgs = []PRLanguagePackage{{Name: "remove_dir_all", From: "0.5.3", Removed: true}}
	if got := languageUnitTitle(pkgs, "Cargo.lock"); got != "Stop using remove_dir_all 0.5.3 in Cargo.lock" {
		t.Errorf("title = %q", got)
	}
}

func TestPRStageCargoRemovedNeedsACargoCrateWithAnInstalledVersion(t *testing.T) {
	bad := []LanguagePackage{removedCrate("a", "1.0.0", "CVE-1", "svc/Cargo.lock"), removedCrate("b", "1.0.0", "CVE-2", "svc/Cargo.lock"), removedCrate("c", "", "CVE-3", "svc/Cargo.lock")}
	bad[0].Ecosystem = "node-pkg"
	bad[1].AdoptedVersion = "1.0.1"
	for i, p := range bad {
		fx := removedFixture(p)
		h := langHarness(t, fx)
		u := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
		wantStatus(t, u, PRStatusManual, ReasonArtifactsUnusable)
		if len(h.gh.pulls(testRepo)) != 0 {
			t.Errorf("case %d: a pull request was made", i)
		}
	}
}

func TestLangRecordWellFormedRemoved(t *testing.T) {
	rec := func(e LangKeyEntry) LangRecord {
		return LangRecord{Manager: "cargo", Packages: []LangKeyEntry{e}}
	}
	if err := rec(LangKeyEntry{Ecosystem: "cargo", Name: "a", From: "1.0.0", Removed: true}).wellFormed(); err != nil {
		t.Errorf("a removed entry is malformed: %v", err)
	}
	for name, e := range map[string]LangKeyEntry{
		"no from":         {Ecosystem: "cargo", Name: "a", Removed: true},
		"a version":       {Ecosystem: "cargo", Name: "a", From: "1.0.0", Adopted: "1.0.1", Removed: true},
		"not removed":     {Ecosystem: "cargo", Name: "a", From: "1.0.0"},
		"removed, no one": {Ecosystem: "", Name: "a", From: "1.0.0", Removed: true},
	} {
		if rec(e).wellFormed() == nil {
			t.Errorf("%s: the entry is well formed", name)
		}
	}
	// A chain move needs no held package.
	r := rec(LangKeyEntry{Ecosystem: "cargo", Name: "a", From: "1.0.0", Removed: true})
	r.Chain = []LangChainMove{{Name: "tempfile", From: "3.3.0", To: "3.27.0"}}
	if err := r.wellFormed(); err != nil {
		t.Errorf("a chain move without a held package is malformed: %v", err)
	}
	// An entry without the mark keeps its key.
	a := LangUpdateKey("t", []LangKeyEntry{{Ecosystem: "cargo", Name: "a", Adopted: "1.0.1", From: "1.0.0"}}, nil)
	b := LangUpdateKey("t", []LangKeyEntry{{Ecosystem: "cargo", Name: "a", Adopted: "1.0.1", From: "1.0.0", Removed: false}}, nil)
	if a != b {
		t.Error("the key changed")
	}
}

func TestTiedLanguageViewShowsARemovedCrate(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock")
	it := LanguageItem{Manager: ManagerCargo, Packages: []LanguagePackage{removed}}
	rec := &PRRecord{Lang: &LangRecord{
		Manager:  string(ManagerCargo),
		Packages: []LangKeyEntry{{Ecosystem: "cargo", Name: "remove_dir_all", From: "0.5.3", Positions: []string{"svc/Cargo.lock"}, Removed: true, Through: []string{"tempfile@3.3.0"}}},
		Chain:    []LangChainMove{{Name: "tempfile", From: "3.3.0", To: "3.27.0"}},
	}}
	v := languageViewOfTied(it, rec)
	if len(v.Packages) != 1 || !v.Packages[0].Removed || v.Packages[0].To != "" || v.Packages[0].Major || len(v.Packages[0].Through) != 1 {
		t.Errorf("packages = %+v", v.Packages)
	}
	if len(v.Remaining) != 0 || len(v.Chain) != 1 {
		t.Errorf("remaining = %+v chain = %+v", v.Remaining, v.Chain)
	}
}

func TestCargoChainMovesAreOnePerNameAndVersions(t *testing.T) {
	c := &CargoLockChange{Others: []CargoCrateChange{
		{Name: "tempfile", From: "3.3.0", To: "3.27.0"}, {Name: "tempfile", From: "2.0.0", To: "2.1.0"}, {Name: "old", From: "0.3.2"}, {Name: "mio", To: "0.8.11"},
	}}
	entries := []LangKeyEntry{
		{Through: []string{"tempfile@3.3.0", "old@0.3.2", "gone@1.0.0"}},
		{Through: []string{"tempfile@3.3.0", "tempfile@2.0.0"}},
	}
	got := cargoChainMoves(c, entries)
	want := []LangChainMove{{Name: "tempfile", From: "2.0.0", To: "2.1.0"}, {Name: "tempfile", From: "3.3.0", To: "3.27.0"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("moves = %+v, want %+v", got, want)
	}
	if cargoChainMoves(nil, entries) != nil {
		t.Error("a chain without an update")
	}
}

func cargoBodyFixture(lang BodyLanguage) languageBodyInput {
	in := languageBodyFixture(lang, "<!-- marker -->", true)
	in.Item.Manager = ManagerCargo
	in.LockPath = "svc/Cargo.lock"
	in.Record.Manager = "cargo"
	in.Record.ManifestEdits, in.Record.Tool = nil, nil
	in.Item.Packages = []LanguagePackage{
		{Name: "remove_dir_all", Ecosystem: "cargo", Installed: "0.5.3", Relation: RelationTransitive, Action: ActionUpdate, Removed: true, Through: []string{"tempfile@3.3.0"}},
		{Name: "gone", Ecosystem: "cargo", Installed: "0.1.0", Relation: RelationTransitive, Action: ActionUpdate, Removed: true},
		{Name: "protobuf", Ecosystem: "cargo", Installed: "3.7.1", AdoptedVersion: "3.7.2", Relation: RelationTransitive, Action: ActionUpdate, Through: []string{"protobuf-codegen@3.7.1", "tempfile@3.3.0"}},
		{Name: "plain", Ecosystem: "cargo", Installed: "1.0.0", AdoptedVersion: "1.0.1", Relation: RelationDirect, Action: ActionUpdate},
		{Name: "idna", Ecosystem: "cargo", Installed: "0.1.5", Relation: RelationTransitive, Action: ActionManual, Reason: ReasonCargoFixInOtherSeries,
			Occurrences: []SourceOccurrence{{Path: "svc/Cargo.lock", Matched: true}}},
	}
	in.Record.Packages = []LangKeyEntry{{Ecosystem: "cargo", Name: "remove_dir_all", From: "0.5.3", Removed: true}}
	in.Record.Chain = []LangChainMove{
		{Name: "protobuf-codegen", From: "3.7.1", To: "3.7.2"}, {Name: "tempfile", From: "3.3.0", To: "3.27.0"},
	}
	in.Record.Remaining = []LangRemaining{{Ecosystem: "cargo", Name: "idna", From: "0.1.5", Reason: ReasonCargoFixInOtherSeries, Planned: true}, {Ecosystem: "cargo", Name: "left", From: "1.0.0", Reason: ReasonTargetNotUpdated}}
	return in
}

func TestLanguagePRBody_CargoRemovedAndChain(t *testing.T) {
	for _, lang := range []BodyLanguage{BodyEN, BodyJA} {
		body, err := buildLanguagePRBody(cargoBodyFixture(lang))
		if err != nil {
			t.Fatal(err)
		}
		var wants []string
		switch lang {
		case BodyEN:
			wants = []string{
				"- `remove_dir_all` `0.5.3` is no longer used (with `tempfile` `3.3.0` → `3.27.0`)\n",
				"- `gone` `0.1.0` is no longer used\n",
				"- `protobuf` `3.7.1` → `3.7.2` (with `protobuf-codegen` `3.7.1` → `3.7.2`, `tempfile` `3.3.0` → `3.27.0`)\n",
				"- `plain`: `1.0.0` to `1.0.1` (direct dependency)\n",
				"These crates the workspace uses directly were updated within the requirements of `Cargo.toml` so that Cargo could choose the versions above.",
				"- `tempfile`: `3.3.0` to `3.27.0`\n",
				"that this pull request does not count among its fixes (the reason is in parentheses):\n\n- `idna`: `0.1.5` (`cargo_fix_in_other_series`)\n",
			}
		default:
			wants = []string{
				"- `remove_dir_all` `0.5.3` を使わなくなる（`tempfile` `3.3.0` → `3.27.0` も更新）\n",
				"- `gone` `0.1.0` を使わなくなる\n",
				"- `protobuf` `3.7.1` → `3.7.2`（`protobuf-codegen` `3.7.1` → `3.7.2`、`tempfile` `3.3.0` → `3.27.0` も更新）\n",
				"- `plain`: `1.0.0` から `1.0.1` へ (直接依存)\n",
				"上のパッケージの版を Cargo が選べるように、ワークスペースが直接使うこれらの crate を `Cargo.toml` の要求の範囲内で更新しました。",
				"- `tempfile`: `3.3.0` から `3.27.0` へ\n",
				"この PR の修正対象には数えていない、他の系の版で直る crate です (括弧内は理由)。\n\n- `idna`: `0.1.5` (`cargo_fix_in_other_series`)\n",
			}
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the body lacks %q:\n%s", lang, want, body)
			}
		}
		for _, not := range []string{"`left`", "%!", "it required", "を要求していた", "major version", "メジャー", "stays in Cargo.lock as it is", "そのまま残ります"} {
			if strings.Contains(body, not) {
				t.Errorf("%s: the body says %q:\n%s", lang, not, body)
			}
		}
	}
}

// A crate that is both another version of an updated crate's name and one the
// plan left to a person is listed once, with the crates the plan left to a
// person.
func TestLanguagePRBody_CargoPlannedIsNotListedTwice(t *testing.T) {
	for _, lang := range []BodyLanguage{BodyEN, BodyJA} {
		in := cargoBodyFixture(lang)
		in.Item.Packages = append(in.Item.Packages, LanguagePackage{Name: "plain", Ecosystem: "cargo", Installed: "0.9.0", Relation: RelationTransitive, Action: ActionManual,
			Reason: ReasonCargoFixInOtherSeries, Occurrences: []SourceOccurrence{{Path: "svc/Cargo.lock", Matched: true}}})
		in.Record.Remaining = append(in.Record.Remaining, LangRemaining{Ecosystem: "cargo", Name: "plain", From: "0.9.0", Reason: ReasonCargoFixInOtherSeries, Planned: true})
		body, err := buildLanguagePRBody(in)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(body, "- `plain`: `0.9.0` (`cargo_fix_in_other_series`)"); n != 1 {
			t.Errorf("%s: the crate is listed %d times:\n%s", lang, n, body)
		}
		// Without the record's mark it is still listed, in the section of the
		// other versions of a name.
		in.Record.Remaining = in.Record.Remaining[:1]
		body, _ = buildLanguagePRBody(in)
		if n := strings.Count(body, "- `plain`: `0.9.0` (`cargo_fix_in_other_series`)"); n != 1 {
			t.Errorf("%s: the other version is listed %d times:\n%s", lang, n, body)
		}
	}
}

func TestLanguagePRBody_CargoChecksOfTheTargets(t *testing.T) {
	for _, lang := range []BodyLanguage{BodyEN, BodyJA} {
		mk := func(targets ...CargoCrateChange) string {
			in := cargoBodyFixture(lang)
			in.Item.Update = &LanguageUpdate{Cargo: &CargoLockChange{Targets: targets, LockVersionFrom: 4, LockVersionTo: 4}}
			body, err := buildLanguagePRBody(in)
			if err != nil {
				t.Fatal(err)
			}
			return body
		}
		moved := CargoCrateChange{Name: "a", From: "1.0.0", To: "1.0.1"}
		gone := CargoCrateChange{Name: "b", From: "0.5.3"}
		stays := CargoCrateChange{Name: "c", From: "2.0.0", To: "2.0.0"}
		var allMoved, listed, goneLine, staysLine, movedLine string
		if lang == BodyEN {
			allMoved, listed = "Every target is at its release", "Each target is listed below with what became of it"
			goneLine, staysLine, movedLine = "- `b`: `0.5.3` is no longer used\n", "- `c`: stays at `2.0.0` (not fixed)\n", "- `a`: `1.0.0` to `1.0.1`\n"
		} else {
			allMoved, listed = "対象はすべて目標の版", "対象ごとに、採用した版・使わなくなった・残った、のどれかを下に列挙"
			goneLine, staysLine, movedLine = "- `b`: `0.5.3` を使わなくなる\n", "- `c`: `2.0.0` のまま（直らなかった）\n", "- `a`: `1.0.0` から `1.0.1` へ\n"
		}
		body := mk(moved)
		if !strings.Contains(body, allMoved) || strings.Contains(body, listed) || !strings.Contains(body, movedLine) {
			t.Errorf("%s: crates that all moved:\n%s", lang, body)
		}
		body = mk(moved, gone, stays)
		if strings.Contains(body, allMoved) || !strings.Contains(body, listed) {
			t.Errorf("%s: the sentence of moved targets is used for others:\n%s", lang, body)
		}
		for _, w := range []string{movedLine, goneLine, staysLine} {
			if !strings.Contains(body, w) {
				t.Errorf("%s: the body lacks %q:\n%s", lang, w, body)
			}
		}
		for _, not := range []string{"`b`: `0.5.3` to", "`b`: `0.5.3` から", "`c`: `2.0.0` to `2.0.0`", "`c`: `2.0.0` から `2.0.0`"} {
			if strings.Contains(body, not) {
				t.Errorf("%s: a target that did not move is shown as a move (%q):\n%s", lang, not, body)
			}
		}
	}
}

func TestLangRecordWellFormedCargoOnly(t *testing.T) {
	removed := LangKeyEntry{Ecosystem: "cargo", Name: "a", From: "1.0.0", Removed: true}
	planned := LangRemaining{Ecosystem: "cargo", Name: "b", From: "1.0.0", Reason: ReasonCargoFixInOtherSeries, Planned: true}
	good := LangRecord{Manager: "cargo", Packages: []LangKeyEntry{removed}, Remaining: []LangRemaining{planned}}
	if err := good.wellFormed(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*LangRecord){
		"removed in npm": func(l *LangRecord) { l.Manager = "npm"; l.Remaining = nil },
		"removed, other ecosystem": func(l *LangRecord) {
			l.Packages = []LangKeyEntry{{Ecosystem: "node-pkg", Name: "a", From: "1.0.0", Removed: true}}
			l.Remaining = nil
		},
		"no adopted, not removed": func(l *LangRecord) { l.Packages = []LangKeyEntry{{Ecosystem: "cargo", Name: "a", From: "1.0.0"}} },
		"planned in npm": func(l *LangRecord) {
			l.Manager = "npm"
			l.Packages = []LangKeyEntry{{Ecosystem: "node-pkg", Name: "a", Adopted: "1"}}
		},
		"planned without from": func(l *LangRecord) {
			l.Remaining = []LangRemaining{{Ecosystem: "cargo", Name: "b", Reason: ReasonCargoFixInOtherSeries, Planned: true}}
		},
		"planned, other reason": func(l *LangRecord) {
			l.Remaining = []LangRemaining{{Ecosystem: "cargo", Name: "b", From: "1", Reason: ReasonTargetNotUpdated, Planned: true}}
		},
		"planned, other ecosystem": func(l *LangRecord) {
			l.Remaining = []LangRemaining{{Ecosystem: "node-pkg", Name: "b", From: "1", Reason: ReasonCargoFixInOtherSeries, Planned: true}}
		},
	}
	for name, mutate := range bad {
		l := good
		mutate(&l)
		if l.wellFormed() == nil {
			t.Errorf("%s: the record is well formed", name)
		}
	}
}

// A package that is not a Cargo crate of a Cargo item cannot be a crate no
// longer used.
func TestPRStageRemovedNeedsACargoItem(t *testing.T) {
	fx := langFixtures()["npm"]
	p := npmPackage("minimist", "1.2.5", "", "CVE-2021-44906", "node_modules/minimist")
	p.Removed = true
	fx.pkgs = []LanguagePackage{p}
	h := langHarness(t, fx)
	u := onlyUnit(t, h.run(prLangPlan(h.langItem(fx))))
	wantStatus(t, u, PRStatusManual, ReasonArtifactsUnusable)
	// A crate of another manager's item.
	c := removedCrate("a", "1.0.0", "CVE-1", "node_modules/minimist")
	fx.pkgs = []LanguagePackage{c}
	h = langHarness(t, fx)
	u = onlyUnit(t, h.run(prLangPlan(h.langItem(fx))))
	wantStatus(t, u, PRStatusManual, ReasonArtifactsUnusable)
	if len(h.gh.pulls(testRepo)) != 0 {
		t.Error("a pull request was made")
	}
}

// A crate the update is for moves as one of the targets of the change, not as
// one of the others; both make the move of the chain, once.
func TestCargoChainMovesOfTargetsAndOthers(t *testing.T) {
	c := &CargoLockChange{
		Targets: []CargoCrateChange{{Name: "pl", From: "2.0.0", To: "2.0.1"}, {Name: "gone", From: "1.0.0"}, {Name: "stays", From: "3.0.0", To: "3.0.0"}},
		Others:  []CargoCrateChange{{Name: "oth", From: "0.5.0", To: "0.5.1"}, {Name: "pl", From: "2.0.0", To: "2.0.1"}},
	}
	entries := []LangKeyEntry{
		{Through: []string{"pl@2.0.0", "oth@0.5.0", "gone@1.0.0", "stays@3.0.0"}},
		{Through: []string{"pl@2.0.0"}},
	}
	got := cargoChainMoves(c, entries)
	want := []LangChainMove{{Name: "oth", From: "0.5.0", To: "0.5.1"}, {Name: "pl", From: "2.0.0", To: "2.0.1"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("moves = %+v, want %+v", got, want)
	}
}

// A candidate held back by its dependents keeps the declarations that hold it
// when the run fails and the item keeps the reason it was left out for.
func TestKeepLeftOutReasonsKeepsTheHolds(t *testing.T) {
	p := LanguagePackage{Name: "victim", Ecosystem: "cargo", Installed: "1.2.3", Action: ActionUpdate}
	holds := []CargoHold{{Name: "victim", From: "1.2.3", Parent: "pv", ParentVersion: "1.0.0", Req: "=1.2.3"}}
	it := &LanguageItem{Manager: ManagerCargo, Packages: []LanguagePackage{p}}
	r := &updateRun{
		it: it, full: updateSet{idx: []int{0}},
		leftOut: map[string]updateFailureDetail{p.updateKey(): {ReasonCargoFixHeldByDependents, "held"}},
		depHeld: map[string][]CargoHold{p.updateKey(): holds},
	}
	r.keepLeftOutReasons(&updateFailure{category: CategoryManual, reason: ReasonUpdateStepFailed})
	got := it.Packages[0]
	if got.Reason != ReasonCargoFixHeldByDependents || len(got.CargoHolds) != 1 || got.CargoHolds[0] != holds[0] {
		t.Errorf("package = %+v", got)
	}
	// Another reason has no declarations.
	r.leftOut[p.updateKey()] = updateFailureDetail{ReasonTargetNotUpdated, "x"}
	r.keepLeftOutReasons(&updateFailure{category: CategoryManual, reason: ReasonUpdateStepFailed})
	if len(it.Packages[0].CargoHolds) != 0 {
		t.Errorf("holds = %+v", it.Packages[0].CargoHolds)
	}
}

// The declarations that hold a crate back reach the record and the view of the
// pull request, and the view of a pull request the item is tied to.
func TestPRStageCargoHoldsReachTheRecordAndTheView(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock")
	held := LanguagePackage{Name: "victim", Ecosystem: "cargo", Installed: "1.2.3", SelectionLowerBound: "1.2.5", Relation: RelationTransitive, Action: ActionManual,
		Reason: ReasonCargoFixHeldByDependents, Detail: "pv 1.0.0 requires victim =1.2.3", LeftOut: true,
		CargoHolds:  []CargoHold{{Name: "victim", From: "1.2.3", Parent: "pv", ParentVersion: "1.0.0", Req: "=1.2.3"}},
		Occurrences: []SourceOccurrence{{Path: "svc/Cargo.lock", Version: "1.2.3", Matched: true}},
		CVEs:        []CVERef{{VulnID: "CVE-2025-1"}}}
	fx := removedFixture(removed, held)
	h := langHarness(t, fx)
	u := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
	wantStatus(t, u, PRStatusCreated, "")
	if len(u.Language.Remaining) != 1 || len(u.Language.Remaining[0].CargoHolds) != 1 || u.Language.Remaining[0].CargoHolds[0].Parent != "pv" {
		t.Errorf("view remaining = %+v", u.Language.Remaining)
	}
	m, err := parsePRMarker(h.gh.pulls(testRepo)[0].Body)
	if err != nil || len(m.Lang.Remaining) != 1 || len(m.Lang.Remaining[0].CargoHolds) != 1 || m.Lang.Remaining[0].Planned {
		t.Fatalf("marker remaining = %+v (%v)", m.Lang, err)
	}
	// Tied to the pull request in a later cycle, the item plans both again and
	// the record says which one the pull request leaves out.
	later := LanguageItem{Manager: ManagerCargo, Packages: []LanguagePackage{removed, held}}
	later.Packages[1].LeftOut, later.Packages[1].Action, later.Packages[1].Reason = false, ActionUpdate, ""
	v := languageViewOfTied(later, &PRRecord{Lang: m.Lang})
	if len(v.Remaining) != 1 || v.Remaining[0].Name != "victim" || v.Remaining[0].Reason != ReasonCargoFixHeldByDependents || len(v.Remaining[0].CargoHolds) != 1 {
		t.Errorf("tied view remaining = %+v", v.Remaining)
	}
}

// A crate the plan left to a person is in the view of the pull request made
// from the record, in the cycle that made it and in the cycles tied to it.
func TestPRStageCargoPlannedRemainingInTiedCycle(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock")
	other := otherSeriesCrate("idna", "0.1.5", "CVE-2024-0002", "svc/Cargo.lock")
	fx := removedFixture(removed, other)
	h := langHarness(t, fx)
	u := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
	wantStatus(t, u, PRStatusCreated, "")
	if len(u.Language.Remaining) != 1 || !u.Language.Remaining[0].Planned {
		t.Fatalf("created view remaining = %+v", u.Language.Remaining)
	}
	m, err := parsePRMarker(h.gh.pulls(testRepo)[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	// The cycle tied to it plans the crate as manual again.
	later := LanguageItem{Manager: ManagerCargo, Packages: []LanguagePackage{removed, other}}
	v := languageViewOfTied(later, &PRRecord{Lang: m.Lang})
	if len(v.Packages) != 1 || !v.Packages[0].Removed {
		t.Errorf("tied view packages = %+v", v.Packages)
	}
	if len(v.Remaining) != 1 || v.Remaining[0].Name != "idna" || !v.Remaining[0].Planned || v.Remaining[0].Reason != ReasonCargoFixInOtherSeries || v.Remaining[0].Detail != "fixed in 2.0 only" || v.Remaining[0].Target != "2.0.1" {
		t.Errorf("tied view remaining = %+v", v.Remaining)
	}
}

// bodyOfItem is the body of the pull request an item the update stage made
// would get, with the chain its packages' Through names give.
func bodyOfItem(t *testing.T, lang BodyLanguage, it LanguageItem) string {
	t.Helper()
	in := cargoBodyFixture(lang)
	it.SourceCheck = nil
	in.Item = &it
	in.Record.Remaining = nil
	in.Record.Packages = nil
	for _, p := range updatedPackages(&it) {
		in.Record.Packages = append(in.Record.Packages, LangKeyEntry{Ecosystem: p.Ecosystem, Name: p.Name, From: p.Installed, Adopted: p.AdoptedVersion, Removed: p.Removed, Through: p.Through})
	}
	in.Record.Chain = cargoChainMoves(it.Update.Cargo, in.Record.Packages)
	body, err := buildLanguagePRBody(in)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

const (
	enAtRelease = "Every target is at its release"
	jaAtRelease = "対象はすべて目標の版"
	enListed    = "Each target is listed below with what became of it"
	jaListed    = "対象ごとに、採用した版・使わなくなった・残った、のどれかを下に列挙"
	enOthers    = "The crates that depend on the targets were moved, so the crates below them may have moved to the newest releases of their series."
	jaOthers    = "依存元を動かしたことで、その下の crate が系の最新の版まで動くことがあります。"
)

// The result of a run with the crates on the way of the dependents targets
// does not say every target is at its release; it says what became of each.
// With no direct dependency moved the note about the crates below is on the
// list of the other crates, once.
func TestLanguagePRBody_CargoDependentsRunAdopted(t *testing.T) {
	// app -> mid -> po -> oth: oth, fixed only in another series, is dropped by
	// the next release of po; the direct dependency mid stays.
	after := depW(depOpts{plain: "2.0.1", po: "1.0.1"})
	f := newDepFlow(t, depW(depOpts{plain: "2.0.0", po: "1.0.0"}), depFindings(depPlainFinding(), depOthFinding()), after)
	f.worlds(after)
	it := f.run()
	if it.Category != CategoryPRCandidate || it.Update.CargoDependents == nil || it.Update.CargoDependents.Runs[it.Update.CargoDependents.Adopted].Precise {
		t.Fatalf("got %s %s (%s), %+v", it.Category, it.Reason, it.Detail, it.Update.CargoDependents)
	}
	if len(it.Update.Cargo.Others) == 0 {
		t.Fatalf("no other crate moved: %+v", it.Update.Cargo)
	}
	for lang, c := range map[BodyLanguage][3]string{BodyEN: {enAtRelease, enListed, enOthers}, BodyJA: {jaAtRelease, jaListed, jaOthers}} {
		body := bodyOfItem(t, lang, it)
		if strings.Contains(body, c[0]) || !strings.Contains(body, c[1]) {
			t.Errorf("%s: the sentence of the checks:\n%s", lang, body)
		}
		if n := strings.Count(body, c[2]); n != 1 {
			t.Errorf("%s: the note about the crates below is said %d times:\n%s", lang, n, body)
		}
		// It is on the list of the other crates.
		if i, j := strings.Index(body, c[2]), strings.Index(body, "`po`"); i < 0 || j < 0 || strings.Contains(body, "### Packages updated along with the fix") || strings.Contains(body, "### あわせて更新したパッケージ") {
			t.Errorf("%s: the note or the crate is missing, or there is a chain section:\n%s", lang, body)
		}
	}
}

// With a section of the direct dependencies that moved, its introduction says
// the crates below may have moved and the list of the others does not say it
// again.
func TestLanguagePRBody_CargoOthersNoteIsSaidOnce(t *testing.T) {
	for _, lang := range []BodyLanguage{BodyEN, BodyJA} {
		in := cargoBodyFixture(lang)
		in.Item.Update = &LanguageUpdate{
			Cargo: &CargoLockChange{
				Targets: []CargoCrateChange{{Name: "protobuf", From: "3.7.1", To: "3.7.2"}},
				Others:  []CargoCrateChange{{Name: "tempfile", From: "3.3.0", To: "3.27.0"}, {Name: "deep", From: "1.0.0", To: "1.0.1"}}, LockVersionFrom: 4, LockVersionTo: 4,
			},
			CargoDependents: &CargoDependentsUpdate{Adopted: 0, Runs: []CargoDependentsRun{{Outcome: CargoRunAdoptable}}},
		}
		body, err := buildLanguagePRBody(in)
		if err != nil {
			t.Fatal(err)
		}
		note, intro := enOthers, "The crates they bring in may have moved to the newest releases of their series."
		if lang == BodyJA {
			note, intro = jaOthers, "その下の crate も、系の最新の版まで動くことがあります。"
		}
		if strings.Contains(body, note) || strings.Count(body, intro) != 1 {
			t.Errorf("%s: the note is said twice or not at all:\n%s", lang, body)
		}
	}
}

// A retry of the candidates with --precise took the crates it was asked to
// move to the versions asked for: its checks say the targets are at their
// release, and what it also did to the dependents targets is among the other
// crates.
func TestLanguagePRBody_CargoPreciseRetry(t *testing.T) {
	f := newQFlow(t)
	f.script(func(n int, _ worker.Job) depJob {
		if n == 0 {
			return depJob{fail: true}
		}
		return depJob{world: victimQ(true)}
	})
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	d := it.Update.CargoDependents
	if d == nil || !d.Runs[d.Adopted].Precise {
		t.Fatalf("dependents = %+v", d)
	}
	for lang, c := range map[BodyLanguage][4]string{
		BodyEN: {enAtRelease, enListed, "- `oth`: `0.5.0` removed\n", enOthers},
		BodyJA: {jaAtRelease, jaListed, "- `oth`: `0.5.0` を削除\n", jaOthers},
	} {
		body := bodyOfItem(t, lang, it)
		if !strings.Contains(body, c[0]) || strings.Contains(body, c[1]) || !strings.Contains(body, c[2]) || strings.Contains(body, c[3]) {
			t.Errorf("%s: the retry:\n%s", lang, body)
		}
	}
	// What the retry did not take to its version is told apart.
	it.Update.Cargo.Targets = append(it.Update.Cargo.Targets, CargoCrateChange{Name: "gone", From: "1.0.0"})
	for lang, want := range map[BodyLanguage]string{BodyEN: enListed, BodyJA: jaListed} {
		if body := bodyOfItem(t, lang, it); !strings.Contains(body, want) {
			t.Errorf("%s: the targets are not listed:\n%s", lang, body)
		}
	}
}

func TestLangRecordWellFormedHolds(t *testing.T) {
	hold := CargoHold{Name: "victim", From: "1.2.3", Parent: "pv", ParentVersion: "1.0.0", Req: "=1.2.3"}
	rem := func(h ...CargoHold) LangRecord {
		return LangRecord{Manager: "cargo", Packages: []LangKeyEntry{{Ecosystem: "cargo", Name: "a", Adopted: "1.0.1", From: "1.0.0"}},
			Remaining: []LangRemaining{{Ecosystem: "cargo", Name: "victim", From: "1.2.3", Reason: ReasonCargoFixHeldByDependents, CargoHolds: h}}}
	}
	if r := rem(hold); r.wellFormed() != nil {
		t.Fatalf("a record with a declaration is malformed: %v", r.wellFormed())
	}
	if r := rem(); r.wellFormed() != nil {
		t.Errorf("a record without declarations (made before they were kept) is malformed: %v", r.wellFormed())
	}
	bad := map[string]func(*LangRecord){
		"npm":             func(l *LangRecord) { l.Manager = "npm" },
		"other ecosystem": func(l *LangRecord) { l.Remaining[0].Ecosystem = "node-pkg" },
		"other reason":    func(l *LangRecord) { l.Remaining[0].Reason = ReasonTargetNotUpdated },
		"another crate": func(l *LangRecord) {
			l.Remaining[0].CargoHolds = []CargoHold{{Name: "other", From: "1.2.3", Parent: "pv", ParentVersion: "1.0.0", Req: "=1"}}
		},
		"another version": func(l *LangRecord) {
			l.Remaining[0].CargoHolds = []CargoHold{{Name: "victim", From: "1.2.4", Parent: "pv", ParentVersion: "1.0.0", Req: "=1"}}
		},
		"no parent":         func(l *LangRecord) { l.Remaining[0].CargoHolds[0].Parent = "" },
		"no parent version": func(l *LangRecord) { l.Remaining[0].CargoHolds[0].ParentVersion = "" },
		"no requirement":    func(l *LangRecord) { l.Remaining[0].CargoHolds[0].Req = "" },
	}
	for name, mutate := range bad {
		r := rem(hold)
		r.Remaining[0].CargoHolds = append([]CargoHold(nil), r.Remaining[0].CargoHolds...)
		mutate(&r)
		if r.wellFormed() == nil {
			t.Errorf("%s: the record is well formed", name)
		}
	}
}

// What the update found for a crate held back by its dependents, and for a
// crate the plan left to a person, is kept in the record cut short, and comes
// back in the view of a pull request the item is tied to. Another manager's
// record keeps nothing of the kind.
func TestPRStageCargoRemainingDetailIsKept(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock")
	other := otherSeriesCrate("idna", "0.1.5", "CVE-2024-0002", "svc/Cargo.lock")
	// Many dependents declare it: the declarations are longer than what is kept.
	var holds []CargoHold
	for i := 0; i < 30; i++ {
		holds = append(holds, CargoHold{Name: "victim", From: "1.2.3", Parent: fmt.Sprintf("parent%02d", i), ParentVersion: "1.0.0", Req: "=1.2.3"})
	}
	const result = "the run with the crates on its way failed"
	full := cargoHeldDetail(holds, result)
	if len(full) <= maxRemainingDetail {
		t.Fatalf("the detail is only %d characters", len(full))
	}
	held := LanguagePackage{Name: "victim", Ecosystem: "cargo", Installed: "1.2.3", SelectionLowerBound: "1.2.5", Relation: RelationTransitive, Action: ActionManual,
		Reason: ReasonCargoFixHeldByDependents, Detail: full, LeftOut: true, CargoHolds: holds,
		Occurrences: []SourceOccurrence{{Path: "svc/Cargo.lock", Version: "1.2.3", Matched: true}},
		CVEs:        []CVERef{{VulnID: "CVE-2025-1"}}}
	fx := removedFixture(removed, other, held)
	h := langHarness(t, fx)
	u := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
	wantStatus(t, u, PRStatusCreated, "")
	m, err := parsePRMarker(h.gh.pulls(testRepo)[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	details := map[string]string{}
	for _, x := range m.Lang.Remaining {
		details[x.Name] = x.Detail
	}
	// The record keeps what came of the update, not the declarations, which it
	// has in CargoHolds.
	if details["victim"] != result {
		t.Errorf("held detail = %q", details["victim"])
	}
	if details["idna"] != "fixed in 2.0 only" {
		t.Errorf("planned detail = %q", details["idna"])
	}
	// The cycle tied to the pull request has the same detail as the created
	// one, the declarations once.
	later := LanguageItem{Manager: ManagerCargo, Packages: []LanguagePackage{removed, other, held}}
	later.Packages[2].LeftOut, later.Packages[2].Action, later.Packages[2].Reason, later.Packages[2].Detail = false, ActionUpdate, "", ""
	later.Packages[1].Detail = ""
	v := languageViewOfTied(later, &PRRecord{Lang: m.Lang})
	got := map[string]string{}
	for _, x := range v.Remaining {
		got[x.Name] = x.Detail
	}
	if got["victim"] != full || strings.Count(got["victim"], "parent07 1.0.0 requires") != 1 || !strings.HasSuffix(got["victim"], result) || got["idna"] != "fixed in 2.0 only" {
		t.Errorf("tied view details = %+v", got)
	}
	for _, x := range u.Language.Remaining {
		if x.Name == "victim" && x.Detail != full {
			t.Errorf("created view detail = %q", x.Detail)
		}
	}

	// Another manager's record has no detail.
	nfx := langFixtures()["npm"]
	a := npmPackage("minimist", "1.2.5", "1.2.6", "CVE-2021-44906", "node_modules/minimist")
	b := npmPackage("qs", "6.11.0", "", "CVE-B", "node_modules/qs")
	b.Action, b.Reason, b.Detail, b.LeftOut = ActionManual, ReasonTargetNotUpdated, "did not reach it", true
	nfx.pkgs = []LanguagePackage{a, b}
	nh := langHarness(t, nfx)
	wantStatus(t, onlyUnit(t, nh.run(prLangPlan(nh.langItem(nfx)))), PRStatusCreated, "")
	nm, err := parsePRMarker(nh.gh.pulls(testRepo)[0].Body)
	if err != nil || len(nm.Lang.Remaining) != 1 || nm.Lang.Remaining[0].Detail != "" {
		t.Errorf("npm remaining = %+v (%v)", nm.Lang, err)
	}
}

// The unit of the cycle tied to a pull request, got by binding the saved
// record to a new plan, carries what the created unit does.
func TestPRStageCargoBoundCycleKeepsTheView(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock", "tempfile@3.3.0")
	other := otherSeriesCrate("idna", "0.1.5", "CVE-2024-0002", "svc/Cargo.lock")
	fx := removedFixture(removed, other)
	h := langHarness(t, fx)
	created := onlyUnit(t, h.run(prLangPlan(removedItem(h, fx))))
	wantStatus(t, created, PRStatusCreated, "")

	// The next cycle plans the same crates again, with no update made.
	next := candidateOf(removedItem(h, fx))
	next.Packages[0].Removed, next.Packages[0].Through = false, nil
	plan := prLangPlan(next)
	if _, bound := BindProposedLanguageUpdates(&plan, h.store); bound != 1 {
		t.Fatal("the item was not tied to the pull request")
	}
	tied := onlyUnit(t, h.run(plan))
	wantStatus(t, tied, PRStatusOpen, "")
	if len(tied.Language.Packages) != 1 || !tied.Language.Packages[0].Removed || tied.Language.Packages[0].To != "" {
		t.Errorf("tied packages = %+v", tied.Language.Packages)
	}
	if len(tied.Language.Remaining) != 1 || !tied.Language.Remaining[0].Planned || tied.Language.Remaining[0].Detail != "fixed in 2.0 only" {
		t.Errorf("tied remaining = %+v", tied.Language.Remaining)
	}
	if len(tied.Language.Chain) != 1 || tied.Language.Chain[0].Name != "tempfile" {
		t.Errorf("tied chain = %+v", tied.Language.Chain)
	}
}

func TestLangRecordWellFormedChainAndDetailOfCargo(t *testing.T) {
	good := func() LangRecord {
		return LangRecord{Manager: "cargo", Packages: []LangKeyEntry{{Ecosystem: "cargo", Name: "a", Adopted: "1.0.1", From: "1.0.0"}},
			Chain: []LangChainMove{{Name: "tempfile", From: "3.3.0", To: "3.27.0"}}}
	}
	if r := good(); r.wellFormed() != nil {
		t.Fatalf("a Cargo record is malformed: %v", r.wellFormed())
	}
	badChain := map[string]LangChainMove{
		"held":       {Name: "tempfile", From: "3.3.0", To: "3.27.0", Held: "a"},
		"held range": {Name: "tempfile", From: "3.3.0", To: "3.27.0", HeldRange: "^1"},
		"held by":    {Name: "tempfile", From: "3.3.0", To: "3.27.0", HeldBy: "b"},
		"no from":    {Name: "tempfile", To: "3.27.0"},
		"no to":      {Name: "tempfile", From: "3.3.0"},
		"same":       {Name: "tempfile", From: "3.3.0", To: "3.3.0"},
	}
	for name, m := range badChain {
		r := good()
		r.Chain = []LangChainMove{m}
		if r.wellFormed() == nil {
			t.Errorf("%s: the chain move is well formed", name)
		}
	}
	// Another manager's chain keeps its held package.
	n := LangRecord{Manager: "npm", Packages: []LangKeyEntry{{Ecosystem: "node-pkg", Name: "a", Adopted: "1"}},
		Chain: []LangChainMove{{Name: "mkdirp", From: "0.5.1", To: "0.5.6", Held: "express", HeldRange: "4.18.2", HeldBy: "x"}}}
	if n.wellFormed() != nil {
		t.Errorf("an npm chain move is malformed: %v", n.wellFormed())
	}

	rem := func(x LangRemaining) LangRecord {
		r := good()
		r.Remaining = []LangRemaining{x}
		return r
	}
	hold := CargoHold{Name: "v", From: "1.0.0", Parent: "p", ParentVersion: "1", Req: "=1"}
	for name, x := range map[string]LangRemaining{
		"held with a detail":    {Ecosystem: "cargo", Name: "v", From: "1.0.0", Reason: ReasonCargoFixHeldByDependents, Detail: "failed", CargoHolds: []CargoHold{hold}},
		"planned with a detail": {Ecosystem: "cargo", Name: "v", From: "1.0.0", Reason: ReasonCargoFixInOtherSeries, Planned: true, Detail: "d"},
		"old, no new field":     {Ecosystem: "cargo", Name: "v", Reason: ReasonTargetNotUpdated},
	} {
		if r := rem(x); r.wellFormed() != nil {
			t.Errorf("%s: %v", name, r.wellFormed())
		}
	}
	for name, x := range map[string]LangRemaining{
		"holds without a version":  {Ecosystem: "cargo", Name: "v", Reason: ReasonCargoFixHeldByDependents, CargoHolds: []CargoHold{{Name: "v", Parent: "p", ParentVersion: "1", Req: "=1"}}},
		"detail of another reason": {Ecosystem: "cargo", Name: "v", From: "1.0.0", Reason: ReasonTargetNotUpdated, Detail: "x"},
		"detail of an npm crate":   {Ecosystem: "node-pkg", Name: "v", From: "1.0.0", Reason: ReasonCargoFixHeldByDependents, Detail: "x"},
	} {
		if r := rem(x); r.wellFormed() == nil {
			t.Errorf("%s: the record is well formed", name)
		}
	}
	r := LangRecord{Manager: "npm", Packages: []LangKeyEntry{{Ecosystem: "node-pkg", Name: "a", Adopted: "1"}},
		Remaining: []LangRemaining{{Ecosystem: "node-pkg", Name: "q", Reason: ReasonTargetNotUpdated, Detail: "x"}}}
	if r.wellFormed() == nil {
		t.Error("an npm remaining package has a detail")
	}
}

// A run with the crates on the way of the dependents targets can move another
// version of a name that the update is for: that version is among the other
// crates that changed, not among the versions that stay in Cargo.lock.
func TestLanguagePRBody_CargoOtherVersionsOfAMovedName(t *testing.T) {
	for _, precise := range []bool{false, true} {
		for _, lang := range []BodyLanguage{BodyEN, BodyJA} {
			in := cargoBodyFixture(lang)
			manual := func(v string) LanguagePackage {
				return LanguagePackage{Name: "foo", Ecosystem: "cargo", Installed: v, Relation: RelationTransitive, Action: ActionManual, Reason: ReasonTargetNotUpdated,
					Occurrences: []SourceOccurrence{{Path: "svc/Cargo.lock", Version: v, Matched: true}}}
			}
			in.Item.Packages = []LanguagePackage{
				{Name: "foo", Ecosystem: "cargo", Installed: "1.0.0", AdoptedVersion: "1.0.1", Relation: RelationTransitive, Action: ActionUpdate},
				manual("2.0.0"), manual("3.0.0"),
			}
			in.Record.Remaining, in.Record.Chain = nil, nil
			in.Item.Update = &LanguageUpdate{
				Cargo: &CargoLockChange{
					Targets: []CargoCrateChange{{Name: "foo", From: "1.0.0", To: "1.0.1"}},
					Others:  []CargoCrateChange{{Name: "foo", From: "2.0.0", To: "2.0.1"}}, LockVersionFrom: 4, LockVersionTo: 4,
				},
				CargoDependents: &CargoDependentsUpdate{Adopted: 0, Runs: []CargoDependentsRun{{Outcome: CargoRunAdoptable, Precise: precise}}},
			}
			body, err := buildLanguagePRBody(in)
			if err != nil {
				t.Fatal(err)
			}
			moved := "- `foo`: `2.0.0` (`target_not_updated`)\n"
			stays := "- `foo`: `3.0.0` (`target_not_updated`)\n"
			others := "- `foo`: `2.0.0` to `2.0.1`\n"
			if lang == BodyJA {
				others = "- `foo`: `2.0.0` から `2.0.1` へ\n"
			}
			if !strings.Contains(body, stays) || !strings.Contains(body, others) {
				t.Errorf("precise %v %s: the body lacks the version that stays or the one that moved:\n%s", precise, lang, body)
			}
			// An update made with --precise keeps its way of listing the versions.
			if got := strings.Contains(body, moved); got != precise {
				t.Errorf("precise %v %s: the moved version is listed as one that stays: %v\n%s", precise, lang, got, body)
			}
		}
	}
}

func TestClipRunes(t *testing.T) {
	ascii := strings.Repeat("a", maxRemainingDetail+1)
	if got := clipRunes(strings.Repeat("a", maxRemainingDetail), maxRemainingDetail); len(got) != maxRemainingDetail || strings.HasSuffix(got, "...") {
		t.Errorf("300 characters were cut: %d", len(got))
	}
	if got := clipRunes(ascii, maxRemainingDetail); len([]rune(got)) != maxRemainingDetail || !strings.HasSuffix(got, "...") || got[:maxRemainingDetail-3] != ascii[:maxRemainingDetail-3] {
		t.Errorf("301 ASCII characters: %d runes, %q", len([]rune(got)), got[len(got)-6:])
	}
	// Japanese: 300 characters stay, 301 are cut to 300 with the ellipsis, and
	// no character is cut in the middle.
	ja := strings.Repeat("あ", maxRemainingDetail)
	if got := clipRunes(ja, maxRemainingDetail); got != ja {
		t.Errorf("300 Japanese characters were cut: %d runes", len([]rune(got)))
	}
	got := clipRunes(ja+"あ", maxRemainingDetail)
	if !utf8.ValidString(got) || len([]rune(got)) != maxRemainingDetail || !strings.HasSuffix(got, "あ...") || strings.Count(got, "あ") != maxRemainingDetail-3 {
		t.Errorf("301 Japanese characters: %d runes", len([]rune(got)))
	}
	if got := clipRunes("a\nb\x00c", 10); got != "a b c" {
		t.Errorf("control characters: %q", got)
	}
}

// The detail of a crate left out is kept to 300 characters in the record,
// counted as characters, not bytes.
func TestPRStageCargoRemainingDetailIsCutByCharacters(t *testing.T) {
	removed := removedCrate("remove_dir_all", "0.5.3", "CVE-2023-0001", "svc/Cargo.lock")
	other := otherSeriesCrate("idna", "0.1.5", "CVE-2024-0002", "svc/Cargo.lock")
	other.Detail = strings.Repeat("あ", maxRemainingDetail+1)
	fx := removedFixture(removed, other)
	h := langHarness(t, fx)
	wantStatus(t, onlyUnit(t, h.run(prLangPlan(removedItem(h, fx)))), PRStatusCreated, "")
	m, err := parsePRMarker(h.gh.pulls(testRepo)[0].Body)
	if err != nil || len(m.Lang.Remaining) != 1 {
		t.Fatalf("marker %+v (%v)", m.Lang, err)
	}
	if d := m.Lang.Remaining[0].Detail; len([]rune(d)) != maxRemainingDetail || !strings.HasSuffix(d, "...") {
		t.Errorf("detail has %d characters", len([]rune(d)))
	}
}
