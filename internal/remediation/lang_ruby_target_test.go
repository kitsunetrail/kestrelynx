package remediation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var testGemEnv = gemTargetEnv{Ruby: "3.4.13", RubyGems: "3.6.9"}

// idxRows makes ruby-platform rows of a gem's versions, in the given order.
func idxRows(versions ...string) []GemIndexRow {
	var rows []GemIndexRow
	for _, v := range versions {
		rows = append(rows, GemIndexRow{Version: v, CreatedOK: true, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	}
	return rows
}

func gemInput(name, installed string, vulns []string, versions ...string) gemTargetInput {
	return gemTargetInput{Name: name, Installed: installed, VulnIDs: vulns, Platforms: []string{""}, Index: idxRows(versions...)}
}

// fakeGemScan stands for the scanner: the vulnerabilities of a gem at a
// version come from vulns, and a result can be altered or a scan marked as
// warned by run number (from 0) and directory.
type fakeGemScan struct {
	t      *testing.T
	vulns  func(name, version string) []string
	warn   func(run int) bool
	tamper func(run int, dir string, t *gemScanTarget) (drop bool)
	err    error
	runs   [][]gemScanFile
	// names[run] is "name version" of each file of the run, in order.
	names [][]string
}

func (f *fakeGemScan) scan(ctx context.Context, files []gemScanFile) (gemScanResult, error) {
	if f.err != nil {
		return gemScanResult{}, f.err
	}
	run := len(f.runs)
	f.runs = append(f.runs, files)
	if len(files) > maxGemScanFiles {
		f.t.Errorf("run %d has %d files", run, len(files))
	}
	var res gemScanResult
	var names []string
	dirs := map[string]bool{}
	for _, file := range files {
		if dirs[file.Dir] {
			f.t.Errorf("run %d: directory %s twice", run, file.Dir)
		}
		dirs[file.Dir] = true
		// Every file is a lockfile the parser accepts, of one gem.
		l, err := parseBundlerLock(file.Content)
		if err != nil {
			f.t.Fatalf("run %d: %s is not a lockfile: %v", run, file.Dir, err)
		}
		if len(l.Gem.Specs) != 1 || len(l.Dependencies) != 1 || len(l.Sources) != 0 {
			f.t.Fatalf("run %d: %s has %d specs", run, file.Dir, len(l.Gem.Specs))
		}
		sp := l.Gem.Specs[0]
		names = append(names, sp.Name+" "+sp.Version)
		t := gemScanTarget{Target: gemScanTargetOf(file.Dir), Type: "bundler", Packages: []gemScanPackage{{sp.Name, sp.Version}}, VulnIDs: f.vulns(sp.Name, sp.Version)}
		if f.tamper != nil && f.tamper(run, file.Dir, &t) {
			continue
		}
		res.Targets = append(res.Targets, t)
	}
	f.names = append(f.names, names)
	res.Warned = f.warn != nil && f.warn(run)
	return res, nil
}

func (f *fakeGemScan) candidatesScanned() int {
	n := 0
	for _, names := range f.names {
		n += len(names)
	}
	return n
}

func TestGemCandidateLock(t *testing.T) {
	got, err := gemCandidateLock("activesupport", "8.0.5.2")
	if err != nil {
		t.Fatal(err)
	}
	want := "GEM\n  remote: https://rubygems.org/\n  specs:\n    activesupport (8.0.5.2)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  activesupport\n\nBUNDLED WITH\n   2.6.9\n"
	if string(got) != want {
		t.Errorf("lock = %q", got)
	}
	if n := strings.Count(string(got), "\n"); n != 13 {
		t.Errorf("%d lines", n)
	}
	l := mustParseLock(t, string(got))
	if l.BundledWith != "2.6.9" || l.Gem.Specs[0].Version != "8.0.5.2" {
		t.Errorf("parsed = %+v", l)
	}
	for _, c := range [][2]string{{"a'b", "1.0"}, {"a\nb", "1.0"}, {"", "1.0"}, {"a", "1.0'"}, {"a", "1.0\n"}, {"a", ""}, {"a", "1..0"}, {"a b", "1.0"}, {"a", "1.0-java"}} {
		if _, err := gemCandidateLock(c[0], c[1]); err == nil {
			t.Errorf("%q %q accepted", c[0], c[1])
		}
	}
}

func TestGemCandidates(t *testing.T) {
	for name, c := range map[string]struct {
		installed string
		versions  []string
		same      string
		other     string
	}{
		"major series":          {"1.2.3", []string{"1.2.3", "1.2.4", "1.3.0", "1.99.0", "2.0.0", "0.9.0", "1.2.2"}, "1.2.4 1.3.0 1.99.0", "2.0.0"},
		"above one point oh":    {"8.0.4", []string{"8.0.4", "8.0.4.1", "8.0.5", "8.1.0", "9.0.0", "10.0"}, "8.0.4.1 8.0.5 8.1.0", "9.0.0 10.0"},
		"zero minor":            {"0.5.1", []string{"0.5.2", "0.5.10", "0.6.0", "0.4.9", "1.0.0"}, "0.5.2 0.5.10", "0.6.0 1.0.0"},
		"zero zero":             {"0.0.3", []string{"0.0.4", "0.0.10", "0.1.0", "1.0.0"}, "0.0.4 0.0.10", "0.1.0 1.0.0"},
		"zero zero reaches 0.0": {"0.0", []string{"0.0.1", "0.1"}, "0.0.1", "0.1"},
		"pre-releases left out": {"1.0.0", []string{"1.0.1.rc1", "1.0.1", "1.1.0.pre", "2.0.0.beta1", "1.0.0.a"}, "1.0.1", ""},
		"sorted":                {"1.0", []string{"1.10", "1.2", "1.9", "1.2.1"}, "1.2 1.2.1 1.9 1.10", ""},
		"same value once":       {"1.0", []string{"1.1", "1.1.0", "1.2"}, "1.1 1.2", ""},
		"the installed one":     {"1.1", []string{"1.1.0", "1.1"}, "", ""},
		"nothing above":         {"3.0.0", []string{"2.0.0", "3.0.0"}, "", ""},
	} {
		same, other, err := gemCandidates(context.Background(), gemInput("x", c.installed, []string{"V"}, c.versions...), testGemEnv)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Join(same, " ") != c.same || strings.Join(other, " ") != c.other {
			t.Errorf("%s: same %q other %q, want %q and %q", name, same, other, c.same, c.other)
		}
	}
}

func TestGemCandidatesUsableRows(t *testing.T) {
	row := func(v, platform string, ruby, rubygems []string, ca bool) GemIndexRow {
		return GemIndexRow{Version: v, Platform: platform, Ruby: ruby, RubyGems: rubygems, ContentAddressed: ca}
	}
	in := gemTargetInput{Name: "nokogiri", Installed: "1.19.0", VulnIDs: []string{"V"}, Platforms: []string{"", "x86_64-linux-gnu"}, Index: []GemIndexRow{
		// 1.19.1: both platforms.
		row("1.19.1", "", nil, nil, false), row("1.19.1", "x86_64-linux-gnu", nil, nil, false),
		// 1.19.2: the platform row is missing.
		row("1.19.2", "", nil, nil, false), row("1.19.2", "arm64-darwin", nil, nil, false),
		// 1.19.3: the ruby row is missing.
		row("1.19.3", "x86_64-linux-gnu", nil, nil, false),
		// 1.19.4: a platform row that needs a newer Ruby.
		row("1.19.4", "", []string{">= 3.2"}, nil, false), row("1.19.4", "x86_64-linux-gnu", []string{">= 3.5", "< 4.1.dev"}, nil, false),
		// 1.19.5: a row that needs a newer RubyGems.
		row("1.19.5", "", nil, []string{">= 3.7"}, false), row("1.19.5", "x86_64-linux-gnu", nil, nil, false),
		// 1.19.6: only a platform that is not the lock's matters, so the rows used are fine.
		row("1.19.6", "", []string{"< 4.1.dev", ">= 3.2"}, []string{">= 3.3.22"}, false), row("1.19.6", "x86_64-linux-gnu", []string{">= 3.2"}, nil, false), row("1.19.6", "java", []string{">= 99"}, nil, false),
		// 1.19.7: content-addressed rows do not make up for a missing one.
		row("1.19.7", "", nil, nil, false), row("1.19.7", "x86_64-linux-gnu", nil, nil, true),
		// 1.19.8: a content-addressed row beside the normal ones is not used.
		row("1.19.8", "", nil, nil, false), row("1.19.8", "x86_64-linux-gnu", nil, nil, false), row("1.19.8", "x86_64-linux-gnu", []string{">= 99"}, nil, true),
		// 1.19.9: only content-addressed rows.
		row("1.19.9", "", nil, nil, true), row("1.19.9", "x86_64-linux-gnu", nil, nil, true),
	}}
	same, other, err := gemCandidates(context.Background(), in, testGemEnv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(same, " ") != "1.19.1 1.19.6 1.19.8" || other != nil {
		t.Errorf("same %q other %q", same, other)
	}
	// A newer Ruby opens the version that needed it.
	same, _, _ = gemCandidates(context.Background(), in, gemTargetEnv{Ruby: "3.5.0", RubyGems: "3.7.1"})
	if strings.Join(same, " ") != "1.19.1 1.19.4 1.19.5 1.19.6 1.19.8" {
		t.Errorf("newer Ruby: %q", same)
	}
	// Refusals of the input.
	bad := in
	bad.Platforms = nil
	if _, _, err := gemCandidates(context.Background(), bad, testGemEnv); err == nil {
		t.Error("a gem without platforms")
	}
	bad = in
	bad.Installed = "x"
	if _, _, err := gemCandidates(context.Background(), bad, testGemEnv); err == nil {
		t.Error("a bad installed version")
	}
	if _, _, err := gemCandidates(context.Background(), in, gemTargetEnv{Ruby: "", RubyGems: "3.6.9"}); err == nil {
		t.Error("no Ruby version")
	}
	if _, _, err := gemCandidates(context.Background(), in, gemTargetEnv{Ruby: "3.4.13", RubyGems: "x"}); err == nil {
		t.Error("a bad RubyGems version")
	}
	bad = in
	bad.Index = append([]GemIndexRow{{Version: "1..x"}}, in.Index...)
	if _, _, err := gemCandidates(context.Background(), bad, testGemEnv); err == nil {
		t.Error("a bad version in the index")
	}
}

// The versions of the real files read from the compact index on 2026-12-04.
func TestGemCandidatesRealIndex(t *testing.T) {
	rows, err := parseGemIndex(readIndexFixture(t, "activesupport"), "activesupport")
	if err != nil {
		t.Fatal(err)
	}
	in := gemTargetInput{Name: "activesupport", Installed: "8.0.4", VulnIDs: []string{"GHSA-8474-xrp6-wh69"}, Platforms: []string{""}, Index: rows}
	same, other, err := gemCandidates(context.Background(), in, testGemEnv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(same, " ") != "8.0.4.1 8.0.5 8.0.5.1 8.0.5.2 8.1.4 8.1.4.1" || other != nil {
		t.Errorf("same %q other %q", same, other)
	}
	rows, _ = parseGemIndex(readIndexFixture(t, "grpc"), "grpc")
	in = gemTargetInput{Name: "grpc", Installed: "1.82.0", VulnIDs: []string{"V"}, Platforms: []string{"", "x86_64-linux-gnu", "x64-mingw-ucrt"}, Index: rows}
	same, _, err = gemCandidates(context.Background(), in, testGemEnv)
	if err != nil || len(same) == 0 || same[len(same)-1] != "1.83.2" {
		t.Errorf("grpc: %q %v", same, err)
	}
	for _, v := range same {
		if strings.Contains(v, "pre") {
			t.Errorf("grpc: pre-release %s", v)
		}
	}
	// A platform the index has no distribution of leaves nothing.
	in.Platforms = []string{"", "no-such-platform"}
	if same, _, _ = gemCandidates(context.Background(), in, testGemEnv); len(same) != 0 {
		t.Errorf("a missing platform: %q", same)
	}
}

func TestSelectGemTargetsActivesupportAnd(t *testing.T) {
	// GHSA-8474-xrp6-wh69 is fixed by "~> 8.0.5, >= 8.0.5.2" (one AND) and
	// ">= 8.1.4.1": 8.0.5 is still affected, 8.0.5.2 is not.
	rows, _ := parseGemIndex(readIndexFixture(t, "activesupport"), "activesupport")
	vuln := []string{"GHSA-8474-xrp6-wh69"}
	f := &fakeGemScan{t: t, vulns: func(name, v string) []string {
		if c, _ := compareVersions(schemeRubyGems, v, "8.0.5.2"); c < 0 {
			return vuln
		}
		if c, _ := compareVersions(schemeRubyGems, v, "8.1.4.1"); c < 0 && strings.HasPrefix(v, "8.1") {
			return vuln
		}
		return nil
	}}
	out, err := selectGemTargets(context.Background(), []gemTargetInput{{Name: "activesupport", Installed: "8.0.4", VulnIDs: vuln, Platforms: []string{""}, Index: rows}}, testGemEnv, f.scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].Version != "8.0.5.2" || out[0].Reason != "" || out[0].Checked != 4 {
		t.Fatalf("outcome = %+v", out)
	}
	if len(f.runs) != 1 || strings.Join(f.names[0], ",") != "activesupport 8.0.4,activesupport 8.0.4.1,activesupport 8.0.5,activesupport 8.0.5.1,activesupport 8.0.5.2,activesupport 8.1.4,activesupport 8.1.4.1" {
		t.Errorf("scans = %q", f.names)
	}
}

func TestSelectGemTargetsRackSeries(t *testing.T) {
	rows, _ := parseGemIndex(readIndexFixture(t, "rack"), "rack")
	vulnA := []string{"CVE-2026-142592", "GHSA-58mf-c3jj-277p"}
	// Fixed in 3.2.9 and 3.1.24 and after them in their lines, and from 4.0.
	fixed := func(v string) bool {
		switch {
		case strings.HasPrefix(v, "3.2."):
			c, _ := compareVersions(schemeRubyGems, v, "3.2.9")
			return c >= 0
		case strings.HasPrefix(v, "3.1."):
			c, _ := compareVersions(schemeRubyGems, v, "3.1.24")
			return c >= 0
		case strings.HasPrefix(v, "3."), strings.HasPrefix(v, "2."), strings.HasPrefix(v, "1."), strings.HasPrefix(v, "0."):
			return false
		}
		return true
	}
	f := &fakeGemScan{t: t, vulns: func(name, v string) []string {
		if fixed(v) {
			return nil
		}
		return vulnA
	}}
	out, err := selectGemTargets(context.Background(), []gemTargetInput{{Name: "rack", Installed: "3.2.8", VulnIDs: vulnA, Platforms: []string{""}, Index: rows}}, testGemEnv, f.scan)
	if err != nil || out[0].Version != "3.2.9" || out[0].Reason != "" {
		t.Fatalf("3.2.8: %+v %v", out, err)
	}
	// From 3.1.20 the lowest fixed version is 3.1.24, in the same series (3).
	f = &fakeGemScan{t: t, vulns: f.vulns}
	out, err = selectGemTargets(context.Background(), []gemTargetInput{{Name: "rack", Installed: "3.1.20", VulnIDs: vulnA, Platforms: []string{""}, Index: rows}}, testGemEnv, f.scan)
	if err != nil || out[0].Version != "3.1.24" {
		t.Fatalf("3.1.20: %+v %v", out, err)
	}
	// From the 2 line the fixes are in series 3: another series.
	f = &fakeGemScan{t: t, vulns: f.vulns}
	out, err = selectGemTargets(context.Background(), []gemTargetInput{{Name: "rack", Installed: "2.2.25", VulnIDs: vulnA, Platforms: []string{""}, Index: rows}}, testGemEnv, f.scan)
	if err != nil || out[0].Reason != ReasonGemFixInOtherSeries || out[0].OtherSeries != "3.1.24" || out[0].Version != "" {
		t.Fatalf("2.2.25: %+v %v", out, err)
	}
}

// A version that clears the vulnerabilities of the installed one but shows
// another is passed over for a higher one that shows neither. The results are
// those the scanner gave for rexml.
func TestSelectGemTargetsSkipsVersionsThatBringInAVulnerability(t *testing.T) {
	old := []string{"CVE-2024-35176", "CVE-2024-39908", "CVE-2024-41123", "CVE-2024-41946", "CVE-2024-43398", "CVE-2024-49761"}
	byVersion := map[string][]string{
		"3.2.5": old,
		"3.2.7": old[1:],
		"3.3.2": old[2:],
		"3.3.3": {"CVE-2024-43398", "CVE-2024-49761", "CVE-2025-58767"},
		"3.3.9": {"CVE-2025-58767"},
		"3.4.1": {"CVE-2025-58767"},
		"3.4.2": nil,
	}
	f := &fakeGemScan{t: t, vulns: func(name, v string) []string { return byVersion[v] }}
	in := gemInput("rexml", "3.2.5", old, "3.2.5", "3.2.7", "3.3.2", "3.3.3", "3.3.9", "3.4.1", "3.4.2")
	out, err := selectGemTargets(context.Background(), []gemTargetInput{in}, testGemEnv, f.scan)
	if err != nil || out[0].Version != "3.4.2" || out[0].Reason != "" {
		t.Fatalf("rexml 3.2.5: %+v %v", out, err)
	}

	// A vulnerability the installed version has too, though it is not one to
	// clear, does not keep a version from being chosen.
	f = &fakeGemScan{t: t, vulns: func(name, v string) []string {
		switch v {
		case "1.0.0":
			return []string{"CVE-A", "CVE-B"}
		case "1.0.1":
			return []string{"CVE-B"}
		}
		return nil
	}}
	out, err = selectGemTargets(context.Background(), []gemTargetInput{gemInput("g", "1.0.0", []string{"CVE-A"}, "1.0.0", "1.0.1", "1.0.2")}, testGemEnv, f.scan)
	if err != nil || out[0].Version != "1.0.1" || out[0].Reason != "" {
		t.Fatalf("a vulnerability the installed version has: %+v %v", out, err)
	}

	// When every version that clears them brings in another, none is chosen.
	delete(byVersion, "3.4.2")
	f = &fakeGemScan{t: t, vulns: func(name, v string) []string { return byVersion[v] }}
	in = gemInput("rexml", "3.2.5", old, "3.2.5", "3.2.7", "3.3.2", "3.3.3", "3.3.9", "3.4.1")
	out, err = selectGemTargets(context.Background(), []gemTargetInput{in}, testGemEnv, f.scan)
	if err != nil || out[0].Version != "" || out[0].Reason != ReasonGemFixNotFound || !strings.Contains(out[0].Detail, "without bringing in") {
		t.Fatalf("no clean version: %+v %v", out, err)
	}
}

func TestSelectGemTargetsOtherSeriesAndNotFound(t *testing.T) {
	vuln := []string{"V-1"}
	run := func(f *fakeGemScan, versions ...string) gemTargetOutcome {
		t.Helper()
		out, err := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.2.0", vuln, versions...)}, testGemEnv, f.scan)
		if err != nil {
			t.Fatal(err)
		}
		return out[0]
	}
	// The fix is in version 2.
	f := &fakeGemScan{t: t, vulns: func(_, v string) []string {
		if strings.HasPrefix(v, "1.") {
			return vuln
		}
		return nil
	}}
	o := run(f, "1.2.0", "1.2.1", "1.3.0", "2.0.0", "2.1.0", "3.0.0")
	if o.Reason != ReasonGemFixInOtherSeries || o.OtherSeries != "2.0.0" || o.Version != "" || !strings.Contains(o.Detail, "2.0.0") || o.Checked != 3 {
		t.Errorf("other series: %+v", o)
	}
	// Scans after the series was searched in a later run: the candidates of
	// both lists are in order, the same series first.
	if got := strings.Join(f.names[0], ","); got != "x 1.2.0,x 1.2.1,x 1.3.0" {
		t.Errorf("first scan = %s", got)
	}
	if len(f.names) != 2 || strings.Join(f.names[1], ",") != "x 1.2.0,x 2.0.0,x 2.1.0,x 3.0.0" {
		t.Errorf("scans = %q", f.names)
	}
	// Nothing clears it.
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string { return vuln }}
	o = run(f, "1.2.1", "2.0.0")
	if o.Reason != ReasonGemFixNotFound || o.Version != "" || o.OtherSeries != "" || o.Checked != 2 || !strings.Contains(o.Detail, "V-1") {
		t.Errorf("not found: %+v", o)
	}
	// No candidate at all: no scan.
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string { return vuln }}
	o = run(f, "1.2.0", "1.1.0", "1.3.0.rc1")
	if o.Reason != ReasonGemFixNotFound || o.Checked != 0 || len(f.runs) != 0 {
		t.Errorf("no candidates: %+v, %d scans", o, len(f.runs))
	}
	// A candidate of a later series that could not be judged is skipped when a
	// later one passes, and not when none does.
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string {
		if v == "3.0.0" {
			return nil
		}
		return vuln
	}}
	f = &fakeGemScan{t: t, vulns: f.vulns, tamper: func(run int, d string, tg *gemScanTarget) bool { return run == 1 && tg.Packages[0].Version == "2.0.0" }}
	o = run(f, "1.2.1", "2.0.0", "3.0.0")
	if o.Reason != ReasonGemFixInOtherSeries || o.OtherSeries != "3.0.0" {
		t.Errorf("a skipped later series candidate: %+v", o)
	}
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string { return vuln }, tamper: func(run int, d string, tg *gemScanTarget) bool { return run == 1 && tg.Packages[0].Version == "2.0.0" }}
	o = run(f, "1.2.1", "2.0.0", "3.0.0")
	if o.Reason != ReasonGemFixSearchIncomplete || !strings.Contains(o.Detail, "later series") {
		t.Errorf("an unjudged later series candidate: %+v", o)
	}
}

func TestSelectGemTargetsUndeterminable(t *testing.T) {
	vuln := []string{"V-1", "V-2"}
	fixedAt := func(fix string) func(string, string) []string {
		return func(_, v string) []string {
			if c, _ := compareVersions(schemeRubyGems, v, fix); c >= 0 {
				return nil
			}
			return vuln
		}
	}
	versions := []string{"1.0.1", "1.0.2", "1.0.3", "1.0.4"}
	run := func(f *fakeGemScan) gemTargetOutcome {
		t.Helper()
		out, err := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, versions...)}, testGemEnv, f.scan)
		if err != nil {
			t.Fatal(err)
		}
		return out[0]
	}
	mutate := func(version string, f func(*gemScanTarget) bool) func(int, string, *gemScanTarget) bool {
		return func(_ int, _ string, t *gemScanTarget) bool {
			if t.Packages[0].Version == version && t.Packages[0].Name == "x" {
				return f(t)
			}
			return false
		}
	}
	for name, c := range map[string]struct {
		tamper func(int, string, *gemScanTarget) bool
		want   string // the version, or "" for incomplete
		detail string
	}{
		"clean":                   {nil, "1.0.3", ""},
		"missing result":          {mutate("1.0.2", func(*gemScanTarget) bool { return true }), "", "no result"},
		"other type":              {mutate("1.0.2", func(t *gemScanTarget) bool { t.Type = "gemspec"; return false }), "", "type"},
		"two packages":            {mutate("1.0.2", func(t *gemScanTarget) bool { t.Packages = append(t.Packages, gemScanPackage{"y", "1"}); return false }), "", "2 packages"},
		"no package":              {mutate("1.0.2", func(t *gemScanTarget) bool { t.Packages = nil; return false }), "", "0 packages"},
		"other name":              {mutate("1.0.2", func(t *gemScanTarget) bool { t.Packages[0].Name = "y"; return false }), "", "its package is y 1.0.2"},
		"other version":           {mutate("1.0.2", func(t *gemScanTarget) bool { t.Packages[0].Version = "1.0.2.0"; return false }), "", "1.0.2.0"},
		"version a platform more": {mutate("1.0.2", func(t *gemScanTarget) bool { t.Packages[0].Version = "1.0.2-java"; return false }), "", "1.0.2-java"},
		// A candidate above the target that cannot be judged is not looked at.
		"above the target": {mutate("1.0.4", func(*gemScanTarget) bool { return true }), "1.0.3", ""},
		// The target itself.
		"the target": {mutate("1.0.3", func(*gemScanTarget) bool { return true }), "", "no result"},
	} {
		f := &fakeGemScan{t: t, vulns: fixedAt("1.0.3"), tamper: c.tamper}
		o := run(f)
		if c.want != "" {
			if o.Version != c.want || o.Reason != "" {
				t.Errorf("%s: %+v", name, o)
			}
			continue
		}
		if o.Reason != ReasonGemFixSearchIncomplete || o.Version != "" || !strings.Contains(o.Detail, c.detail) {
			t.Errorf("%s: %+v", name, o)
		}
	}
	// Two results for one directory.
	f := &fakeGemScan{t: t, vulns: fixedAt("1.0.3")}
	dup := func(ctx context.Context, files []gemScanFile) (gemScanResult, error) {
		res, err := f.scan(ctx, files)
		res.Targets = append(res.Targets, res.Targets[2])
		return res, err
	}
	out, _ := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, versions...)}, testGemEnv, dup)
	if out[0].Reason != ReasonGemFixSearchIncomplete || !strings.Contains(out[0].Detail, "more than one") {
		t.Errorf("two results: %+v", out[0])
	}
	// A warning makes every result of the scan undeterminable.
	f = &fakeGemScan{t: t, vulns: fixedAt("1.0.3"), warn: func(int) bool { return true }}
	if o := run(f); o.Reason != ReasonGemFixSearchIncomplete || !strings.Contains(o.Detail, "comparing versions") {
		t.Errorf("a warned scan: %+v", o)
	}
	// A warning in a later scan does not take back what an earlier one
	// showed, but it does stop the search that has not found one yet.
	many := make([]string, 200)
	for i := range many {
		many[i] = fmt.Sprintf("1.%d.0", i+1)
	}
	f = &fakeGemScan{t: t, vulns: fixedAt("1.150.0"), warn: func(run int) bool { return run == 1 }}
	out, _ = selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, many...)}, testGemEnv, f.scan)
	if out[0].Reason != ReasonGemFixSearchIncomplete || len(f.runs) != 2 {
		t.Errorf("a warning in the second scan: %+v after %d scans", out[0], len(f.runs))
	}
	// A scan that fails is an error, not an outcome.
	boom := errors.New("trivy failed")
	if _, err := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, versions...)}, testGemEnv, (&fakeGemScan{t: t, err: boom}).scan); !errors.Is(err, boom) {
		t.Errorf("scan error: %v", err)
	}
}

func TestSelectGemTargetsControl(t *testing.T) {
	vuln := []string{"V-1", "V-2"}
	in := []gemTargetInput{gemInput("x", "1.0.0", vuln, "1.0.1", "1.0.2")}
	for name, c := range map[string]struct {
		vulns  func(string, string) []string
		tamper func(int, string, *gemScanTarget) bool
		detail string
	}{
		"shows only one of the ids": {func(_, v string) []string {
			if v == "1.0.0" {
				return []string{"V-1"}
			}
			return nil
		}, nil, "V-2"},
		"shows none":    {func(_, v string) []string { return nil }, nil, "V-1, V-2"},
		"other ids":     {func(_, v string) []string { return []string{"V-9"} }, nil, "V-1, V-2"},
		"no result":     {func(_, v string) []string { return vuln }, func(_ int, d string, t *gemScanTarget) bool { return d == "r0" }, "no result"},
		"wrong type":    {func(_, v string) []string { return vuln }, func(_ int, d string, t *gemScanTarget) bool { t.Type = "gemspec"; return false }, "type"},
		"wrong version": {func(_, v string) []string { return vuln }, func(_ int, d string, t *gemScanTarget) bool { t.Packages[0].Version = "1.0.0.1"; return d != "r0" }, "installed version"},
		"wrong gem":     {func(_, v string) []string { return vuln }, func(_ int, d string, t *gemScanTarget) bool { t.Packages[0].Name = "y"; return d != "r0" }, "installed version"},
	} {
		f := &fakeGemScan{t: t, vulns: c.vulns, tamper: c.tamper}
		out, err := selectGemTargets(context.Background(), in, testGemEnv, f.scan)
		if err != nil {
			t.Fatal(err)
		}
		if out[0].Reason != ReasonGemFixSearchIncomplete || out[0].Version != "" || !strings.Contains(out[0].Detail, c.detail) || !strings.Contains(out[0].Detail, "installed version 1.0.0") {
			t.Errorf("%s: %+v", name, out[0])
		}
		if len(f.runs) != 1 {
			t.Errorf("%s: %d scans", name, len(f.runs))
		}
	}
	// The control is in every scan.
	many := make([]string, 300)
	for i := range many {
		many[i] = fmt.Sprintf("1.%d.0", i+1)
	}
	f := &fakeGemScan{t: t, vulns: func(_, v string) []string { return vuln }}
	f.tamper = func(run int, d string, t *gemScanTarget) bool {
		if run == 1 && t.Packages[0].Version == "1.0.0" {
			t.VulnIDs = nil
		}
		return false
	}
	out, _ := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, many...)}, testGemEnv, f.scan)
	if out[0].Reason != ReasonGemFixSearchIncomplete || !strings.Contains(out[0].Detail, "did not show") || len(f.runs) != 2 {
		t.Errorf("control failing in the second scan: %+v after %d scans", out[0], len(f.runs))
	}
	for i, names := range f.names {
		if names[0] != "x 1.0.0" {
			t.Errorf("scan %d does not start with the control: %q", i, names[0])
		}
	}
}

func TestSelectGemTargetsBatches(t *testing.T) {
	vuln := []string{"V-1"}
	versions := make([]string, 300)
	for i := range versions {
		versions[i] = fmt.Sprintf("1.%d.0", i+1)
	}
	run := func(fixedAt string) (*fakeGemScan, gemTargetOutcome) {
		f := &fakeGemScan{t: t, vulns: func(_, v string) []string {
			if fixedAt != "" {
				if c, _ := compareVersions(schemeRubyGems, v, fixedAt); c >= 0 {
					return nil
				}
			}
			return vuln
		}}
		out, err := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, versions...)}, testGemEnv, f.scan)
		if err != nil {
			t.Fatal(err)
		}
		return f, out[0]
	}
	// The fix is the 130th candidate: found in the second scan, the third is
	// not made. Each scan has the control and 127 candidates, in order.
	f, o := run("1.130.0")
	if o.Version != "1.130.0" || o.Checked != 130 || len(f.runs) != 2 {
		t.Fatalf("%+v after %d scans", o, len(f.runs))
	}
	if len(f.runs[0]) != 128 || len(f.runs[1]) != 128 {
		t.Errorf("scan sizes %d and %d", len(f.runs[0]), len(f.runs[1]))
	}
	if f.names[0][1] != "x 1.1.0" || f.names[0][127] != "x 1.127.0" || f.names[1][1] != "x 1.128.0" {
		t.Errorf("order: %q ... %q, then %q", f.names[0][:2], f.names[0][127], f.names[1][1])
	}
	// The fix is the 127th: found in the first scan.
	if f, o = run("1.127.0"); o.Version != "1.127.0" || len(f.runs) != 1 || len(f.runs[0]) != 128 {
		t.Errorf("127th: %+v after %d scans", o, len(f.runs))
	}
	// The fix is the 128th: it needs a second scan.
	if f, o = run("1.128.0"); o.Version != "1.128.0" || len(f.runs) != 2 {
		t.Errorf("128th: %+v after %d scans", o, len(f.runs))
	}
	// Fixed by the last candidate: three scans, 127 + 127 + 46.
	f, o = run("1.300.0")
	if o.Version != "1.300.0" || len(f.runs) != 3 || len(f.runs[2]) != 47 {
		t.Errorf("last: %+v after %d scans", o, len(f.runs))
	}
	// No fix, 300 candidates: all checked, then the later series (none), so not found.
	f, o = run("")
	if o.Reason != ReasonGemFixNotFound || o.Checked != 300 || f.candidatesScanned() != 300+3 {
		t.Errorf("no fix: %+v, %d lockfiles", o, f.candidatesScanned())
	}
}

func TestSelectGemTargetsBudget(t *testing.T) {
	vuln := []string{"V-1"}
	versions := make([]string, 600)
	for i := range versions {
		versions[i] = fmt.Sprintf("1.%d.0", i+1)
	}
	// 512 candidates in the series, none clears: the limit is reached.
	f := &fakeGemScan{t: t, vulns: func(_, v string) []string { return vuln }}
	out, err := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, versions...)}, testGemEnv, f.scan)
	if err != nil {
		t.Fatal(err)
	}
	o := out[0]
	if o.Reason != ReasonGemFixSearchIncomplete || o.Version != "" || o.Checked != 512 || !strings.Contains(o.Detail, "checked 512 of the 600") || !strings.Contains(o.Detail, "88 are left") {
		t.Errorf("outcome = %+v", o)
	}
	cands := 0
	for _, names := range f.names {
		cands += len(names) - 1
	}
	if cands != 512 || len(f.runs) > maxGemScanRuns {
		t.Errorf("%d candidates in %d scans", cands, len(f.runs))
	}
	// A fix at 512 is found; at 513 it is not.
	for fix, want := range map[int]string{512: "1.512.0", 513: ""} {
		f := &fakeGemScan{t: t, vulns: func(_, v string) []string {
			if c, _ := compareVersions(schemeRubyGems, v, fmt.Sprintf("1.%d.0", fix)); c >= 0 {
				return nil
			}
			return vuln
		}}
		out, _ := selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, versions...)}, testGemEnv, f.scan)
		if out[0].Version != want {
			t.Errorf("fix at %d: %+v", fix, out[0])
		}
	}
	// Later series: the series is searched in a few, then the rest of the
	// budget goes to the later ones.
	var mixed []string
	for i := 1; i <= 10; i++ {
		mixed = append(mixed, fmt.Sprintf("1.%d.0", i))
	}
	for i := 0; i < 600; i++ {
		mixed = append(mixed, fmt.Sprintf("2.%d.0", i))
	}
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string { return vuln }}
	out, _ = selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, mixed...)}, testGemEnv, f.scan)
	if out[0].Reason != ReasonGemFixNotFound || out[0].Checked != 512 || !strings.Contains(out[0].Detail, "limit of the search") {
		t.Errorf("limit in the later series: %+v", out[0])
	}
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string {
		if v == "2.100.0" {
			return nil
		}
		return vuln
	}}
	out, _ = selectGemTargets(context.Background(), []gemTargetInput{gemInput("x", "1.0.0", vuln, mixed...)}, testGemEnv, f.scan)
	if out[0].Reason != ReasonGemFixInOtherSeries || out[0].OtherSeries != "2.100.0" {
		t.Errorf("fix in the later series: %+v", out[0])
	}
}

func TestSelectGemTargetsSeveralGems(t *testing.T) {
	vuln := func(g string) []string { return []string{"V-" + g} }
	fixes := map[string]string{"a": "1.0.2", "b": "1.0.60", "c": ""}
	f := &fakeGemScan{t: t, vulns: func(name, v string) []string {
		if fx := fixes[name]; fx != "" {
			if c, _ := compareVersions(schemeRubyGems, v, fx); c >= 0 {
				return nil
			}
		}
		return vuln(name)
	}}
	var vs []string
	for i := 1; i <= 100; i++ {
		vs = append(vs, fmt.Sprintf("1.0.%d", i))
	}
	gems := []gemTargetInput{gemInput("a", "1.0.0", vuln("a"), vs...), gemInput("b", "1.0.0", vuln("b"), vs...), gemInput("c", "1.0.0", vuln("c"), vs...)}
	out, err := selectGemTargets(context.Background(), gems, testGemEnv, f.scan)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].Name != "a" || out[0].Version != "1.0.2" || out[1].Name != "b" || out[1].Version != "1.0.60" || out[2].Name != "c" || out[2].Reason != ReasonGemFixNotFound {
		t.Fatalf("outcomes = %+v", out)
	}
	// The first scan shares the room: a control for each gem and the next
	// candidates of each, in order, each gem at most its share.
	first := f.names[0]
	if len(first) != 128 {
		t.Errorf("first scan has %d files", len(first))
	}
	count := map[string]int{}
	for _, n := range first {
		count[strings.Fields(n)[0]]++
	}
	if count["a"] < 40 || count["b"] < 40 || count["c"] < 40 {
		t.Errorf("shares of the first scan: %v", count)
	}
	// Once a gem is done it is no longer in the scans.
	for i, names := range f.names[1:] {
		for _, n := range names {
			if strings.HasPrefix(n, "a ") {
				t.Errorf("scan %d still has %s", i+1, n)
			}
		}
	}
	// The shared limits: 64 gems with many candidates each.
	var many []gemTargetInput
	for i := 0; i < maxGemTargetGems; i++ {
		many = append(many, gemInput(fmt.Sprintf("g%d", i), "1.0.0", []string{"V"}, vs...))
	}
	f = &fakeGemScan{t: t, vulns: func(_, v string) []string { return []string{"V"} }}
	out, err = selectGemTargets(context.Background(), many, testGemEnv, f.scan)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, names := range f.names {
		total += len(names) - maxGemTargetGems
	}
	if len(f.runs) != maxGemScanRuns || total != 512 {
		t.Errorf("%d scans, %d candidates", len(f.runs), total)
	}
	for i, o := range out {
		if o.Reason != ReasonGemFixSearchIncomplete || o.Checked != 8 {
			t.Errorf("gem %d: %+v", i, o)
			break
		}
	}
	// More gems than that is refused.
	many = append(many, gemInput("extra", "1.0.0", []string{"V"}, vs...))
	if _, err := selectGemTargets(context.Background(), many, testGemEnv, f.scan); unsupportedReason(err) != ReasonGemFixSearchIncomplete {
		t.Errorf("too many gems: %v", err)
	}
}

func TestSelectGemTargetsRefusesBadInput(t *testing.T) {
	f := &fakeGemScan{t: t, vulns: func(_, v string) []string { return nil }}
	ok := gemInput("x", "1.0.0", []string{"V"}, "1.0.1")
	for name, g := range map[string][]gemTargetInput{
		"bad name":       {func() gemTargetInput { g := ok; g.Name = "x'y"; return g }()},
		"no vuln":        {func() gemTargetInput { g := ok; g.VulnIDs = nil; return g }()},
		"same gem twice": {ok, ok},
		"bad version":    {func() gemTargetInput { g := ok; g.Installed = "1.0.0'"; return g }()},
		"no platforms":   {func() gemTargetInput { g := ok; g.Platforms = nil; return g }()},
	} {
		if _, err := selectGemTargets(context.Background(), g, testGemEnv, f.scan); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(f.runs) != 0 {
		t.Error("a scan was made for bad input")
	}
	if out, err := selectGemTargets(context.Background(), nil, testGemEnv, f.scan); err != nil || len(out) != 0 {
		t.Errorf("no gems: %v %v", out, err)
	}
}

func TestGemVersionCooldown(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 12, 1, h, m, s, 0, time.UTC) }
	rows := []GemIndexRow{
		{Version: "3.4.5", CreatedOK: true, CreatedAt: at(10, 0, 0)},
		{Version: "3.4.5", Platform: "x86_64-linux-gnu", CreatedOK: true, CreatedAt: at(10, 0, 40)},
		{Version: "3.4.5", Platform: "java", CreatedOK: true, CreatedAt: at(9, 59, 0)},
		{Version: "3.4.4", CreatedOK: true, CreatedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)},
	}
	published := at(10, 0, 40) // the latest row of the version
	day := 24 * time.Hour
	for name, c := range map[string]struct {
		days int
		now  time.Time
		wait bool
	}{
		"one second before": {7, published.Add(7*day - time.Second), true},
		"at the second":     {7, published.Add(7 * day), false},
		"one second after":  {7, published.Add(7*day + time.Second), false},
		"just published":    {7, published, true},
		"before it":         {7, published.Add(-time.Hour), true},
		"the earliest row":  {7, at(10, 0, 0).Add(7 * day), true}, // the young row decides
		"no cooldown":       {0, published, false},
		"one day":           {1, published.Add(day - time.Second), true},
		"365 days":          {365, published.Add(365*day - time.Second), true},
	} {
		got, err := gemVersionCooldown(rows, "3.4.5", c.days, c.now)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Wait != c.wait {
			t.Errorf("%s: wait = %v", name, got.Wait)
		}
		if c.days > 0 && !got.RetryAt.Equal(published.Add(time.Duration(c.days)*day)) {
			t.Errorf("%s: retry at %v", name, got.RetryAt)
		}
		if !got.Published.Equal(published) {
			t.Errorf("%s: published %v", name, got.Published)
		}
	}
	// The same version written another way is the same version.
	if got, err := gemVersionCooldown(rows, "3.4.5.0", 7, published); err != nil || !got.Wait {
		t.Errorf("3.4.5.0: %+v %v", got, err)
	}
	// An old version.
	if got, err := gemVersionCooldown(rows, "3.4.4", 7, at(0, 0, 0)); err != nil || got.Wait {
		t.Errorf("3.4.4: %+v %v", got, err)
	}
	// No time, or no row: refused.
	bad := append([]GemIndexRow{}, rows...)
	bad[2].CreatedOK = false
	if _, err := gemVersionCooldown(bad, "3.4.5", 7, at(0, 0, 0)); unsupportedReason(err) != ReasonGemReleaseUnverifiable {
		t.Errorf("a row without a time: %v", err)
	}
	if _, err := gemVersionCooldown(rows, "9.9.9", 7, at(0, 0, 0)); unsupportedReason(err) != ReasonGemReleaseUnverifiable {
		t.Errorf("a version not in the index: %v", err)
	}
	if _, err := gemVersionCooldown(rows, "x", 7, at(0, 0, 0)); err == nil {
		t.Error("a bad version")
	}
	// Even without a cooldown, a missing time is found out only when asked for one.
	if _, err := gemVersionCooldown(bad, "3.4.5", 0, at(0, 0, 0)); unsupportedReason(err) != ReasonGemReleaseUnverifiable {
		t.Errorf("no cooldown, a row without a time: %v", err)
	}
	// Real rows.
	real, _ := parseGemIndex(readIndexFixture(t, "activesupport"), "activesupport")
	got, err := gemVersionCooldown(real, "8.0.5.2", 7, time.Date(2026, 11, 11, 2, 33, 49, 0, time.UTC))
	if err != nil || !got.Wait || !got.RetryAt.Equal(time.Date(2026, 11, 11, 2, 33, 50, 0, time.UTC)) {
		t.Errorf("8.0.5.2: %+v %v", got, err)
	}
	if got, _ = gemVersionCooldown(real, "8.0.5.2", 7, time.Date(2026, 11, 11, 2, 33, 50, 0, time.UTC)); got.Wait {
		t.Errorf("8.0.5.2 one second later: %+v", got)
	}
}

// Rows are gathered by the version as written, and all the platforms of the
// lockfile have to be there under that same spelling: 1.1 for ruby and 1.1.0
// for the other platform do not make a distribution set. Spellings of one
// value are one candidate, written as the lowest of those that are usable.
func TestGemCandidatesGroupByWrittenVersion(t *testing.T) {
	row := func(v, platform string) GemIndexRow {
		return GemIndexRow{Version: v, Platform: platform, CreatedOK: true}
	}
	in := gemTargetInput{Name: "x", Installed: "1.0", VulnIDs: []string{"V"}, Platforms: []string{"", "x86_64-linux"}, Index: []GemIndexRow{
		row("1.1", ""), row("1.1.0", "x86_64-linux"), // split over two spellings: not usable
		row("1.2.0", ""), row("1.2.0", "x86_64-linux"), // usable
		row("1.2", ""), row("1.2", "x86_64-linux"), // the same value, a lower spelling
		row("1.3", ""), row("1.3", "x86_64-linux"),
		row("1.3.0.0", ""), row("1.3.0.0", "x86_64-linux"),
	}}
	same, _, err := gemCandidates(context.Background(), in, testGemEnv)
	if err != nil || strings.Join(same, " ") != "1.2 1.3" {
		t.Errorf("same %q %v", same, err)
	}
	// The order of the rows does not change which spelling stays.
	for i, j := 0, len(in.Index)-1; i < j; i, j = i+1, j-1 {
		in.Index[i], in.Index[j] = in.Index[j], in.Index[i]
	}
	if same, _, _ = gemCandidates(context.Background(), in, testGemEnv); strings.Join(same, " ") != "1.2 1.3" {
		t.Errorf("reversed: %q", same)
	}
}

// A large index file is read in time proportional to its size, and the work
// stops when the context does.
func TestGemCandidatesLargeIndexAndCancel(t *testing.T) {
	var rows []GemIndexRow
	for i := 0; i < 200000; i++ {
		rows = append(rows, GemIndexRow{Version: fmt.Sprintf("1.%d", i+1), CreatedOK: true})
	}
	in := gemTargetInput{Name: "x", Installed: "1.0", Platforms: []string{""}, Index: rows}
	start := time.Now()
	same, _, err := gemCandidates(context.Background(), in, testGemEnv)
	if err != nil || len(same) != 200000 {
		t.Fatalf("%d %v", len(same), err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := gemCandidates(ctx, in, testGemEnv); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}
