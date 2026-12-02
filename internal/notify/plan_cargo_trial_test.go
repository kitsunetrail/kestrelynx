package notify

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// trialLine is a package line of a crate made manual for a fix in another
// series, with what the trials found.
func trialLine(trial *remediation.CargoTrial) pkgLine {
	return pkgLine{name: "t", from: "0.1.0", reason: remediation.ReasonCargoFixInOtherSeries, manager: remediation.ManagerCargo,
		hint: &remediation.FixHint{Fix: &remediation.FixRelease{Version: "0.2.0"}, CargoTrial: trial}}
}

func trialLinesIn(lang Language, x pkgLine) []string {
	b := &planBuilder{msg: messagesFor(lang)}
	return b.cargoTrialLines(x)
}

var trialRaises = []remediation.CargoTrialRaise{{Name: "a", From: "1.0.0", To: "1.1.3"}, {Name: "b", From: "1.0.0", To: "1.2.0"}}

// A hint that is fixed says what is raised in Cargo.toml first, then what the
// cargo update brings in, then the Rust the resolution was checked with; the
// cargo update follows on a line of its own.
func TestCargoTrialLines_FixedWithRaises(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Raised: trialRaises,
		Unlock: []string{"a@1.0.0", "b@1.0.0", "t@0.1.0"}})
	for lang, want := range map[Language][]string{
		LanguageJA: {"  • Cargo.toml で a を 1.1.3、b を 1.2.0 に上げ、次の cargo update を実行すると、修正版の t を使える（Rust 1.100.0 の cargo で依存の解決を確認）",
			"    `cargo update -p a@1.0.0 -p b@1.0.0 -p t@0.1.0`"},
		LanguageEN: {"  • with a raised to 1.1.3, b raised to 1.2.0 in Cargo.toml, the cargo update below brings in a fixed t (resolution checked with the cargo of Rust 1.100.0)",
			"    `cargo update -p a@1.0.0 -p b@1.0.0 -p t@0.1.0`"},
	} {
		if got := trialLinesIn(lang, x); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s:\n got %q\nwant %q", lang, got, want)
		}
	}
}

// A hint that raises nothing says Cargo.toml is not changed.
func TestCargoTrialLines_FixedWithoutRaises(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Unlock: []string{"t@0.1.0"}})
	for lang, want := range map[Language]string{
		LanguageJA: "  • Cargo.toml を変えずに、次の cargo update を実行すると、修正版の t を使える（Rust 1.100.0 の cargo で依存の解決を確認）",
		LanguageEN: "  • without changing Cargo.toml, the cargo update below brings in a fixed t (resolution checked with the cargo of Rust 1.100.0)",
	} {
		got := trialLinesIn(lang, x)
		if len(got) != 2 || got[0] != want || got[1] != "    `cargo update -p t@0.1.0`" {
			t.Errorf("%s: got %q", lang, got)
		}
	}
}

// A crate that is gone is said to be dropped, and one for which a package of
// the workspace has the name is said to be the one of crates.io.
func TestCargoTrialLines_Gone(t *testing.T) {
	for _, c := range []struct {
		workspace bool
		ja, en    string
	}{
		{false, "t を使わなくなる", "drops t "},
		{true, "crates.io の t を使わなくなる", "drops t of crates.io "},
	} {
		x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialGone, RustVersion: "1.100.0", Raised: trialRaises[:1],
			Unlock: []string{"a@1.0.0", "t@0.1.0"}, WorkspacePackageRemains: c.workspace})
		ja, en := trialLinesIn(LanguageJA, x), trialLinesIn(LanguageEN, x)
		if len(ja) != 2 || !strings.Contains(ja[0], "Cargo.toml で a を 1.1.3 に上げ、次の cargo update を実行すると、"+c.ja+"（Rust 1.100.0 の cargo で依存の解決を確認）") {
			t.Errorf("ja: %q", ja)
		}
		if len(en) != 2 || !strings.Contains(en[0], "with a raised to 1.1.3 in Cargo.toml, the cargo update below "+c.en+"(resolution checked with the cargo of Rust 1.100.0)") {
			t.Errorf("en: %q", en)
		}
	}
}

var trialHolders3 = []remediation.CargoTrialHolder{
	{Name: "t", Version: "0.1.0", Parent: "m", ParentVersion: "1.0.0", Via: []string{"a@1.1.0", "b@2.0.0"}},
	{Name: "t", Version: "0.1.0", Parent: "n", ParentVersion: "1.0.0"},
	{Name: "t", Version: "0.3.0", Parent: "app", ParentVersion: "0.1.0", Member: true},
}

var trialNotRaised3 = []remediation.CargoTrialNotRaised{
	{Name: "f", Version: "1.0.0", Reason: remediation.CargoNotRaisedNoReleaseFeatures},
	{Name: "n", Version: "1.0.0", Reason: remediation.CargoNotRaisedNoRelease},
	{Name: "r", Version: "1.0.0", Reason: remediation.CargoNotRaisedNotRewritable},
}

// A hint that is not fixed has no cargo update to run. After the Rust version
// come, one by one, the crates that still use a reported version (a package of
// the workspace as a member, another crate through the crates the workspace
// uses, a crate the workspace uses by itself) and the crates that were not
// raised, each with why.
func TestCargoTrialLines_NotFixed(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialNotFixed, RustVersion: "1.100.0", Raised: trialRaises[:1],
		Unlock: []string{"a@1.0.0", "t@0.1.0"}, Holders: trialHolders3, NotRaised: trialNotRaised3})
	for lang, want := range map[Language][]string{
		LanguageJA: {"  • a を 1.1.3 に上げても修正版にならない（Rust 1.100.0 の cargo で試行",
			"a 1.1.0、b 2.0.0 経由の m 1.0.0 が t 0.1.0 を使い続ける",
			"n 1.0.0 が t 0.1.0 を使い続ける",
			"member の app 0.1.0 が t 0.3.0 を直接使う",
			"f に、使っている features を持つ取り下げられていない新しい安定版がない",
			"n に取り下げられていない新しい安定版がない",
			"r の宣言を書き換えられない）"},
		LanguageEN: {"  • with a raised to 1.1.3 in Cargo.toml, a vulnerable version is still used (tried with the cargo of Rust 1.100.0",
			"m 1.0.0 through a 1.1.0, b 2.0.0 still uses t 0.1.0",
			"n 1.0.0 still uses t 0.1.0",
			"the member app 0.1.0 uses t 0.3.0 directly",
			"f has no newer stable release, not yanked, with the features in use",
			"n has no newer stable release that is not yanked",
			"the declarations of r cannot be rewritten)"},
	} {
		got := trialLinesIn(lang, x)
		if len(got) != 1 {
			t.Fatalf("%s: lines = %q", lang, got)
		}
		sep := messagesFor(lang).PlanTrialSep
		// The parts follow one another in this order, in one pair of
		// parentheses.
		rest := got[0]
		if wantLine := strings.Join(want, sep); rest != wantLine {
			t.Errorf("%s:\n got %s\nwant %s", lang, rest, wantLine)
		}
	}
}

// A sentence of raised crates in English names each as "a raised to 1.1.3"
// once, with no verb before it.
func TestCargoTrialLines_NotFixedEnglishRaiseWording(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialNotFixed, RustVersion: "1.100.0", Raised: trialRaises[:1], Unlock: []string{"a@1.0.0", "t@0.1.0"}})
	if got := trialLinesIn(LanguageEN, x); len(got) != 1 || got[0] != "  • with a raised to 1.1.3 in Cargo.toml, a vulnerable version is still used (tried with the cargo of Rust 1.100.0)" {
		t.Errorf("got %q", got)
	}
}

// With nothing raised, the hint that is not fixed says that unlocking the
// dependencies did not bring in a fixed version; the Rust is shown too.
func TestCargoTrialLines_NotFixedWithoutRaises(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialNotFixed, RustVersion: "1.100.0", Unlock: []string{"t@0.1.0"},
		Holders: trialHolders3[1:2]})
	for lang, want := range map[Language]string{
		LanguageJA: "  • 依存の固定を外しても修正版にならない（Rust 1.100.0 の cargo で試行。n 1.0.0 が t 0.1.0 を使い続ける）",
		LanguageEN: "  • after unlocking the dependencies, a vulnerable version is still used (tried with the cargo of Rust 1.100.0; n 1.0.0 still uses t 0.1.0)",
	} {
		if got := trialLinesIn(lang, x); len(got) != 1 || got[0] != want {
			t.Errorf("%s: got %q\nwant %q", lang, got, want)
		}
	}
}

// The crates the workspace uses that bring a holder in are shortened after
// three, and a holder named twice for one version is named once.
func TestCargoTrialLines_HolderViaIsShortenedAndRepeatsAreDropped(t *testing.T) {
	via := []string{"a@1.0.0", "b@1.0.0", "c@1.0.0", "d@1.0.0", "e@1.0.0"}
	h := remediation.CargoTrialHolder{Name: "t", Version: "0.1.0", Parent: "m", ParentVersion: "1.0.0", Via: via}
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialNotFixed, RustVersion: "1.100.0", Unlock: []string{"t@0.1.0"},
		Holders: []remediation.CargoTrialHolder{h, h}})
	for lang, want := range map[Language]string{
		LanguageJA: "a 1.0.0、b 1.0.0、c 1.0.0 ほか2件 経由の m 1.0.0 が t 0.1.0 を使い続ける）",
		LanguageEN: "m 1.0.0 through a 1.0.0, b 1.0.0, c 1.0.0 and 2 more still uses t 0.1.0)",
	} {
		got := trialLinesIn(lang, x)
		if len(got) != 1 || !strings.HasSuffix(got[0], messagesFor(lang).PlanTrialSep+want) {
			t.Errorf("%s: got %q", lang, got)
		}
	}
}

// A hint of a crate made manual for another reason, a hint without a trial and
// one whose outcome is not one of the three show nothing.
func TestCargoTrialLines_NothingToShow(t *testing.T) {
	ok := &remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Unlock: []string{"t@0.1.0"}}
	other := trialLine(ok)
	other.reason = remediation.ReasonTargetNotUpdated
	noHint := trialLine(ok)
	noHint.hint = nil
	noTrial := trialLine(nil)
	odd := trialLine(&remediation.CargoTrial{Outcome: "unknown", RustVersion: "1.100.0"})
	for name, x := range map[string]pkgLine{"another reason": other, "no hint": noHint, "no trial": noTrial, "unknown outcome": odd} {
		if got := trialLinesIn(LanguageEN, x); len(got) != 0 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Names that Slack would read as formatting are shown as code.
func TestCargoTrialLines_NamesAreLiteral(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0",
		Raised: []remediation.CargoTrialRaise{{Name: "_a*", From: "1.0.0", To: "1.1.0"}}, Unlock: []string{"t@0.1.0"}})
	if got := trialLinesIn(LanguageEN, x); len(got) == 0 || !strings.Contains(got[0], "`_a*` raised to 1.1.0") {
		t.Errorf("got %q", got)
	}
}

// The line about all the raises at once names every crate marked, with its
// version, and the Rust the trial ran with; it is empty when none is marked,
// and a crate that is not manual for another series is not named.
func TestCargoTogetherLine(t *testing.T) {
	marked := func(name string, together bool) pkgLine {
		x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", NotFixedTogether: together})
		x.name = name
		return x
	}
	other := marked("z", true)
	other.reason = remediation.ReasonTargetNotUpdated
	for lang, want := range map[Language]string{
		LanguageJA: "  • 上の上げ方をすべて同時に当てると、t 0.1.0、u 0.1.0 は修正版にならない（Rust 1.100.0 の cargo で試行）",
		LanguageEN: "  • with all of the raises above at once, a vulnerable version of t 0.1.0, u 0.1.0 is still used (tried with the cargo of Rust 1.100.0)",
	} {
		b := &planBuilder{msg: messagesFor(lang)}
		all := []pkgLine{marked("t", true), marked("v", false), marked("u", true), other}
		if got := b.cargoTogetherLine(all, all); got != want {
			t.Errorf("%s:\n got %q\nwant %q", lang, got, want)
		}
		none := []pkgLine{marked("t", false), other}
		if got := b.cargoTogetherLine(none, none); got != "" {
			t.Errorf("%s: %q for no crate marked", lang, got)
		}
		// A crate with a hint that is not shown took part in the trial: the
		// line would speak of a raise the message does not show.
		if got := b.cargoTogetherLine(all, all[:2]); got != "" {
			t.Errorf("%s: %q with a hinted crate cut off", lang, got)
		}
		// One that is not shown and has no hint that fixes it did not.
		if got := b.cargoTogetherLine(all, all[:3]); got == "" {
			t.Errorf("%s: no line with only a crate without a fix cut off", lang)
		}
	}
}

// The line about all the raises at once is in the message once for the unit,
// after the lines of its crates, however many crates are marked.
func TestCargoTrial_TogetherLineOncePerUnitInTheMessage(t *testing.T) {
	li, _ := cargoUpdated()
	li.Category, li.Reason = remediation.CategoryManual, remediation.ReasonCargoFixInOtherSeries
	li.Update, li.SourceCheck, li.Artifacts = nil, nil, nil
	pkg := func(name string) remediation.LanguagePackage {
		return remediation.LanguagePackage{Name: name, Ecosystem: "cargo", Installed: "0.1.0", Action: remediation.ActionManual, Reason: remediation.ReasonCargoFixInOtherSeries,
			FixHint: &remediation.FixHint{Fix: &remediation.FixRelease{Version: "0.2.0"}, CargoTrial: &remediation.CargoTrial{
				Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Raised: trialRaises[:1], Unlock: []string{"a@1.0.0", name + "@0.1.0"}, NotFixedTogether: true}}}
	}
	li.Packages = []remediation.LanguagePackage{pkg("t"), pkg("u")}
	r := planReport()
	for lang, c := range map[Language]struct{ together, update string }{
		LanguageJA: {"上の上げ方をすべて同時に当てると、t 0.1.0、u 0.1.0 は修正版にならない", "cargo update -p a@1.0.0 -p t@0.1.0"},
		LanguageEN: {"with all of the raises above at once, a vulnerable version of t 0.1.0, u 0.1.0 is still used", "cargo update -p a@1.0.0 -p t@0.1.0"},
	} {
		got := slackPlanText(r, languagePlanOf(li), lang)
		if n := strings.Count(got, c.together); n != 1 {
			t.Errorf("%s: the line is in the message %d times:\n%s", lang, n, got)
		}
		if !strings.Contains(got, c.update) || !strings.Contains(got, "Rust 1.100.0") {
			t.Errorf("%s: the lines of a crate are missing:\n%s", lang, got)
		}
		if strings.Index(got, c.together) < strings.Index(got, "cargo update -p a@1.0.0 -p u@0.1.0") {
			t.Errorf("%s: the line is before the lines of the crates:\n%s", lang, got)
		}
	}
}

// --- the cargo update lines ---

// updateSpecs are the crates a cargo update names, in the form of the hint.
func updateSpecs(n int, name func(i int) string, version string) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, name(i)+"@"+version)
	}
	return out
}

// specsOfLines reads the crates back from the lines of a cargo update, and
// checks the shape of each line: indented, in a code span, the first one
// starting the command, and a backslash after the lines that are followed by
// another.
func specsOfLines(t *testing.T, lines []string) []string {
	t.Helper()
	var specs []string
	for i, l := range lines {
		if !strings.HasPrefix(l, "    `") || !strings.HasSuffix(l, "`") {
			t.Fatalf("line %d is not an indented code span: %q", i, l)
		}
		text := strings.TrimSuffix(strings.TrimPrefix(l, "    `"), "`")
		last := i == len(lines)-1
		if strings.HasSuffix(text, ` \`) == last {
			t.Errorf("line %d (last: %v) ends %q", i, last, text[max(0, len(text)-4):])
		}
		text = strings.TrimSuffix(text, ` \`)
		words := strings.Fields(text)
		if i == 0 {
			if len(words) < 2 || words[0] != "cargo" || words[1] != "update" {
				t.Fatalf("the first line does not start the command: %q", l)
			}
			words = words[2:]
		}
		for len(words) > 0 {
			if len(words) < 2 || words[0] != "-p" {
				t.Fatalf("line %d has %q where -p and a crate are expected", i, words)
			}
			specs = append(specs, words[1])
			words = words[2:]
		}
	}
	return specs
}

// Each line of the cargo update names at most 16 crates: 16 are on one line,
// the 17th starts the next, and a line that goes on ends with a backslash.
func TestCargoUpdateLines_SixteenCrates(t *testing.T) {
	short := func(i int) string { return fmt.Sprintf("c%02d", i) }
	for n, wantLines := range map[int]int{1: 1, 15: 1, 16: 1, 17: 2, 32: 2, 33: 3} {
		specs := updateSpecs(n, short, "1.0.0")
		lines := cargoUpdateLines(specs)
		if len(lines) != wantLines {
			t.Errorf("%d crates: %d lines %q", n, len(lines), lines)
			continue
		}
		if got := specsOfLines(t, lines); strings.Join(got, " ") != strings.Join(specs, " ") {
			t.Errorf("%d crates: the crates on the lines are %v", n, got)
		}
		for i, l := range lines[:len(lines)-1] {
			if c := strings.Count(l, "-p "); c != 16 {
				t.Errorf("%d crates: line %d has %d crates", n, i, c)
			}
		}
	}
	if got := cargoUpdateLines(nil); got != nil {
		t.Errorf("no crates: %q", got)
	}
	// The 17th crate is the only one on the second line.
	lines := cargoUpdateLines(updateSpecs(17, short, "1.0.0"))
	if !strings.HasPrefix(lines[0], "    `cargo update -p c00@1.0.0 -p c01@1.0.0 ") || !strings.HasSuffix(lines[0], " -p c15@1.0.0 \\`") || lines[1] != "    `-p c16@1.0.0`" {
		t.Errorf("lines = %q", lines)
	}
}

// A line, as shown, is cut before it reaches 2000 UTF-16 units, in the crates of long
// names and of long versions, and every crate is on a line once, in order.
func TestCargoUpdateLines_LengthBound(t *testing.T) {
	long := func(i int) string { return fmt.Sprintf("%s%03d", strings.Repeat("n", 90), i) }
	astral := func(i int) string { return strings.Repeat("😀", 20) + fmt.Sprint(i) }
	for name, specs := range map[string][]string{
		"long names":    updateSpecs(60, long, "1.0.0"),
		"long versions": updateSpecs(40, func(i int) string { return fmt.Sprintf("c%02d", i) }, "1.0.0-"+strings.Repeat("v", 150)),
		"astral names":  updateSpecs(60, astral, "1.0.0"),
	} {
		lines := cargoUpdateLines(specs)
		if len(lines) < 2 {
			t.Errorf("%s: %d lines", name, len(lines))
		}
		for i, l := range lines {
			if units := len(utf16.Encode([]rune(l))); units >= 2000 {
				t.Errorf("%s: line %d has %d UTF-16 units", name, i, units)
			}
		}
		if got := specsOfLines(t, lines); strings.Join(got, " ") != strings.Join(specs, " ") {
			t.Errorf("%s: the crates on the lines are not the crates in order", name)
		}
	}
}

// Whatever the length of the crates, no line as shown reaches 2000 UTF-16 units
// and a line is not cut before the bound makes it (it takes the crates it can).
func TestCargoUpdateLines_NoLineReachesTheBound(t *testing.T) {
	for n := 60; n < 400; n += 7 {
		specs := updateSpecs(40, func(int) string { return strings.Repeat("n", n) }, "1")
		lines := cargoUpdateLines(specs)
		for i, l := range lines {
			if units := len(utf16.Encode([]rune(l))); units >= 2000 {
				t.Fatalf("crates of %d letters: line %d has %d units", n, i, units)
			}
		}
		if got := specsOfLines(t, lines); len(got) != len(specs) {
			t.Fatalf("crates of %d letters: %d crates on the lines, want %d", n, len(got), len(specs))
		}
	}
}

// A name raised at two versions is shown with the version it is raised from,
// for each of them; a name raised once is not.
func TestCargoTrialLines_RaisedFromVersionOnlyForARepeatedName(t *testing.T) {
	two := []remediation.CargoTrialRaise{{Name: "d", From: "1.4.0", To: "2.0.0"}, {Name: "d", From: "2.3.0", To: "3.1.0"}}
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Raised: two, Unlock: []string{"t@0.1.0"}})
	for lang, want := range map[Language]string{
		LanguageJA: "Cargo.toml で d 1.4.0 を 2.0.0、d 2.3.0 を 3.1.0 に上げ、",
		LanguageEN: "with d 1.4.0 raised to 2.0.0, d 2.3.0 raised to 3.1.0 in Cargo.toml, ",
	} {
		if got := trialLinesIn(lang, x); len(got) == 0 || !strings.Contains(got[0], want) {
			t.Errorf("%s: got %q", lang, got)
		}
	}
	x = trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Raised: append(two[:1:1], trialRaises[0]), Unlock: []string{"t@0.1.0"}})
	for lang, want := range map[Language]string{
		LanguageJA: "Cargo.toml で d を 2.0.0、a を 1.1.3 に上げ、",
		LanguageEN: "with d raised to 2.0.0, a raised to 1.1.3 in Cargo.toml, ",
	} {
		if got := trialLinesIn(lang, x); len(got) == 0 || !strings.Contains(got[0], want) {
			t.Errorf("%s: got %q", lang, got)
		}
	}
}

// The version Cargo chose is shown as it is, with its build metadata.
func TestCargoTrialLines_RaisedVersionKeepsMetadata(t *testing.T) {
	x := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0",
		Raised: []remediation.CargoTrialRaise{{Name: "a", From: "1.0.0", To: "1.3.0+meta"}}, Unlock: []string{"t@0.1.0"}})
	if got := trialLinesIn(LanguageEN, x); len(got) == 0 || !strings.Contains(got[0], "a raised to 1.3.0+meta") {
		t.Errorf("got %q", got)
	}
}

// A name the hint speaks of at two versions, raised, not raised or only
// unlocked, is shown with the version for each; a name at one version stays
// bare.
func TestCargoTrialLines_NameAtTwoVersionsAcrossTheHint(t *testing.T) {
	raise := []remediation.CargoTrialRaise{{Name: "d", From: "1.4.0", To: "2.0.0"}}
	fixed := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Raised: raise,
		Unlock: []string{"d@1.4.0", "d@2.3.0", "t@0.1.0"}})
	for lang, want := range map[Language]string{
		LanguageJA: "Cargo.toml で d 1.4.0 を 2.0.0 に上げ、",
		LanguageEN: "with d 1.4.0 raised to 2.0.0 in Cargo.toml, ",
	} {
		if got := trialLinesIn(lang, fixed); len(got) == 0 || !strings.Contains(got[0], want) {
			t.Errorf("%s: got %q", lang, got)
		}
	}

	notFixed := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialNotFixed, RustVersion: "1.100.0", Raised: raise,
		Unlock:    []string{"d@1.4.0", "t@0.1.0"},
		NotRaised: []remediation.CargoTrialNotRaised{{Name: "d", Version: "2.3.0", Reason: remediation.CargoNotRaisedNoRelease}}})
	for lang, want := range map[Language][]string{
		LanguageJA: {"d 1.4.0 を 2.0.0", "d 2.3.0 に取り下げられていない新しい安定版がない"},
		LanguageEN: {"d 1.4.0 raised to 2.0.0", "d 2.3.0 has no newer stable release that is not yanked"},
	} {
		got := trialLinesIn(lang, notFixed)
		if len(got) != 1 {
			t.Fatalf("%s: got %q", lang, got)
		}
		for _, w := range want {
			if !strings.Contains(got[0], w) {
				t.Errorf("%s: missing %q in %q", lang, w, got[0])
			}
		}
	}

	bare := trialLine(&remediation.CargoTrial{Outcome: remediation.CargoTrialFixed, RustVersion: "1.100.0", Raised: raise, Unlock: []string{"d@1.4.0", "t@0.1.0"}})
	for lang, want := range map[Language]string{
		LanguageJA: "Cargo.toml で d を 2.0.0 に上げ、",
		LanguageEN: "with d raised to 2.0.0 in Cargo.toml, ",
	} {
		if got := trialLinesIn(lang, bare); len(got) == 0 || !strings.Contains(got[0], want) {
			t.Errorf("%s: got %q", lang, got)
		}
	}
}
