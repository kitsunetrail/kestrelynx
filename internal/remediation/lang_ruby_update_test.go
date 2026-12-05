package remediation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// --- fakes ---

// fakeGemIndex serves the compact index files of gems.
type fakeGemIndex struct {
	mu    sync.Mutex
	files map[string][]GemIndexRow
	err   map[string]error
	calls []string
	// yanks are the withdrawn distributions the list of versions records by
	// gem, and yankErr is returned by a read of the list.
	yanks      map[string][]GemYank
	yankErr    error
	yankReads  [][]string
	yankLimits []int64
}

func (f *fakeGemIndex) Yanks(_ context.Context, names []string, limit int64) (map[string][]GemYank, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.yankReads = append(f.yankReads, append([]string(nil), names...))
	f.yankLimits = append(f.yankLimits, limit)
	if f.yankErr != nil {
		return nil, 0, f.yankErr
	}
	out := map[string][]GemYank{}
	for _, n := range names {
		if y, ok := f.yanks[n]; ok {
			out[n] = y
		}
	}
	return out, 100, nil
}

func (f *fakeGemIndex) Info(_ context.Context, name string, limit int64) ([]GemIndexRow, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name)
	if err := f.err[name]; err != nil {
		return nil, 0, err
	}
	rows, ok := f.files[name]
	if !ok {
		return nil, 0, ErrReleaseNotFound
	}
	return rows, 100, nil
}

// gemRowsAt makes ruby-platform rows of the versions, each published at the
// time.
func gemRowsAt(at time.Time, versions ...string) []GemIndexRow {
	var rows []GemIndexRow
	for _, v := range versions {
		rows = append(rows, GemIndexRow{Version: v, CreatedOK: true, CreatedAt: at, Checksum: sha256Hex([]byte("gem " + v))})
	}
	return rows
}

// rubyNow is the time of the update stage of these tests.
var rubyNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

var rubyLongAgo = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// rubyFlow is a Bundler item, the files it was planned from and the fakes the
// update stage runs with.
type rubyFlow struct {
	t    *testing.T
	gh   *fakeGitHub
	item LanguageItem
	idx  *fakeGemIndex
	fs   *fakeFS
	work *fakeWork
	cfg  LangUpdateConfig
	// vulns are the vulnerabilities of "name version" in the scans; a lock's
	// result can be altered by tamper, and warn marks a scan as one that
	// reported a problem.
	vulns  map[string][]string
	tamper func(run int, target string, tg *gemTargetScanned) (drop bool)
	warn   func(run int) bool
	// logUnread makes the scanner say it did not read the log.
	logUnread bool
	truncated bool
	// inject may add to the report of a scan.
	inject func(run int, rep *scanner.ImageScan)
	scans  [][]string
	// The scans of whole lockfiles, which the update makes before and after
	// (the search for targets scans lockfiles of one gem): fullVulns, when set,
	// gives their vulnerabilities in place of vulns, fullInject changes their
	// report, and fullWarn, fullUnread and fullTruncated say what the scan
	// reported of itself.
	fullVulns     map[string][]string
	fullInject    func(rep *scanner.ImageScan)
	fullWarn      bool
	fullUnread    bool
	fullTruncated bool
}

// gemTargetScanned is a result the fake scanner gives for a lockfile.
type gemTargetScanned struct {
	// Target replaces the Target the result is reported under when set.
	Target string
	Type   string
	Pkgs   [][2]string
	IDs    []string
}

// rubyMiniLock is the lock of the gems of these tests.
const rubyMiniLock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    activesupport (8.0.5)\n    rack (3.2.8)\n    rexml (3.4.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  activesupport\n  rack\n\nRUBY VERSION\n   ruby 3.4.4p34\n\nBUNDLED WITH\n   2.6.9\n"

const rubyMiniGemfile = "source \"https://rubygems.org\"\n\ngem \"activesupport\"\ngem \"rack\"\n"

func newRubyFlow(t *testing.T, files map[string]string, idx *fakeGemIndex, fs ...scanner.Finding) *rubyFlow {
	t.Helper()
	f := &rubyFlow{t: t, gh: newFakeGitHub(), idx: idx, vulns: map[string][]string{}}
	rubyRepo(f.gh, "svc", files)
	f.item = rubyItem(t, rubyPlan(t, f.gh, langInput("shop", "api", fs...)))
	if f.item.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("the plan gave %s %s (%s)", f.item.Category, f.item.Reason, f.item.Detail)
	}
	// The tests of the search for targets end where the container is asked to
	// run: its first step fails.
	f.work = &fakeWork{script: func(n int, job worker.Job, src map[string][]byte) fakeOutcome {
		return fakeOutcome{failStep: stepBundlerPin}
	}}
	f.fs = &fakeFS{fn: f.scan}
	f.cfg = LangUpdateConfig{Scanner: f.fs, Work: f.work, PyPI: &fakePyPI{}, Npm: &fakeNpm{}, GemIndex: idx, GitHub: f.gh,
		Prepared: fsConds, MaxJobs: 5, Now: func() time.Time { return rubyNow }}
	f.cfg = withTestTools(t, f.cfg)
	return f
}

func miniFlow(t *testing.T, idx *fakeGemIndex, fs ...scanner.Finding) *rubyFlow {
	return newRubyFlow(t, map[string]string{"Gemfile": rubyMiniGemfile, "Gemfile.lock": rubyMiniLock}, idx, fs...)
}

// scan answers a scan of candidate lockfiles, each of one gem, as Trivy
// would: a result of type bundler per lockfile, with the vulnerabilities of
// the gem at its version.
func (f *rubyFlow) scan(n int, files map[string][]byte) (scanner.FSScan, error) {
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var packages []scanner.ResultPackages
	var findings []scanner.Finding
	var seen []string
	full := false
	for _, name := range names {
		l, err := parseBundlerLock(files[name])
		if err != nil {
			return scanner.FSScan{}, err
		}
		if len(l.Sources) > 0 || len(l.Gem.Specs) != 1 {
			// A lockfile of a whole project: a result of type bundler with every
			// gem of it, and the vulnerabilities the test gives each.
			rp := scanner.ResultPackages{Target: name, Class: inventory.ClassLang, Type: "bundler"}
			seen := map[string]bool{}
			for _, src := range append([]*bundlerSource{l.Gem}, l.Sources...) {
				for _, sp := range src.Specs {
					key := sp.Name + " " + sp.Version
					if seen[key] {
						continue
					}
					seen[key] = true
					rp.Packages = append(rp.Packages, scanner.Package{Name: sp.Name, Version: sp.Version})
					ids := f.vulns[key]
					if f.fullVulns != nil {
						ids = f.fullVulns[key]
					}
					for _, id := range ids {
						findings = append(findings, scanner.Finding{Class: inventory.ClassLang, Type: "bundler", Target: name, Package: sp.Name,
							InstalledVer: sp.Version, VulnID: id, Status: scanner.StatusFixed, Severity: scanner.SeverityHigh})
					}
				}
			}
			packages = append(packages, rp)
			full = true
			continue
		}
		sp := l.Gem.Specs[0]
		seen = append(seen, sp.Name+" "+sp.Version)
		tg := gemTargetScanned{Type: "bundler", Pkgs: [][2]string{{sp.Name, sp.Version}}, IDs: f.vulns[sp.Name+" "+sp.Version]}
		if f.tamper != nil && f.tamper(n, name, &tg) {
			continue
		}
		if tg.Target != "" {
			name = tg.Target
		}
		rp := scanner.ResultPackages{Target: name, Class: inventory.ClassLang, Type: tg.Type}
		for _, p := range tg.Pkgs {
			rp.Packages = append(rp.Packages, scanner.Package{Name: p[0], Version: p[1]})
		}
		packages = append(packages, rp)
		for _, id := range tg.IDs {
			findings = append(findings, scanner.Finding{Class: inventory.ClassLang, Type: tg.Type, Target: name, Package: sp.Name,
				InstalledVer: sp.Version, VulnID: id, Status: scanner.StatusFixed, Severity: scanner.SeverityHigh})
		}
	}
	f.scans = append(f.scans, seen)
	rep := scanner.ImageScan{Packages: packages, Findings: findings, TrivyVersion: "0.71.2", PackagesTruncated: f.truncated}
	if f.inject != nil {
		f.inject(n, &rep)
	}
	scan := scanner.FSScan{Conditions: fsConds, LogRead: !f.logUnread, Warned: f.warn != nil && f.warn(n), Report: rep}
	if full {
		if f.fullInject != nil {
			f.fullInject(&scan.Report)
		}
		scan.LogRead = scan.LogRead && !f.fullUnread
		scan.Warned = scan.Warned || f.fullWarn
		scan.Report.PackagesTruncated = scan.Report.PackagesTruncated || f.fullTruncated
	}
	return scan, nil
}

func (f *rubyFlow) run() LanguageItem {
	f.t.Helper()
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	plan := &Plan{LanguageItems: []LanguageItem{f.item}}
	up.Run(context.Background(), plan)
	return plan.LanguageItems[0]
}

func (f *rubyFlow) pkg(it LanguageItem, name string) LanguagePackage {
	f.t.Helper()
	for _, p := range it.Packages {
		if p.Name == name && p.Ecosystem == typeGemspec && (p.Action != ActionManual || p.Reason != ReasonRubyBundledGem) {
			return p
		}
	}
	f.t.Fatalf("no package %s in %+v", name, it.Packages)
	return LanguagePackage{}
}

func gemFindings() []scanner.Finding {
	return []scanner.Finding{
		gemFinding("GHSA-AS", "activesupport", "8.0.5", "8.0.5.2", appGemDir+"activesupport-8.0.5.gemspec"),
		gemFinding("CVE-RACK1", "rack", "3.2.8", "3.2.9", appGemDir+"rack-3.2.8.gemspec"),
		gemFinding("CVE-RACK2", "rack", "3.2.8", "3.2.9", appGemDir+"rack-3.2.8.gemspec"),
	}
}

func miniIndex() *fakeGemIndex {
	return &fakeGemIndex{files: map[string][]GemIndexRow{
		"activesupport": gemRowsAt(rubyLongAgo, "8.0.5", "8.0.5.1", "8.0.5.2", "8.1.0", "9.0.0"),
		"rack":          gemRowsAt(rubyLongAgo, "3.2.8", "3.2.9", "3.2.10", "3.3.0"),
		"rexml":         gemRowsAt(rubyLongAgo, "3.4.1", "3.4.2"),
		"bundler":       gemRowsAt(rubyLongAgo, "2.6.9", "4.0.20"),
	}}
}

// wantRubyStop requires the item to have ended where the tests of the search
// for targets let it end: the update is made, and its first step fails.
func wantRubyStop(t *testing.T, it LanguageItem) {
	t.Helper()
	if it.Category != CategoryManual || it.Reason != ReasonUpdateStepFailed {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

func wantRubyManual(t *testing.T, p LanguagePackage, reason Reason, detail string) {
	t.Helper()
	if p.Action != ActionManual || p.Reason != reason || !strings.Contains(p.Detail, detail) || p.SelectionLowerBound != "" {
		t.Errorf("%s = %s %s (%s) target %q, want manual %s containing %q", p.Name, p.Action, p.Reason, p.Detail, p.SelectionLowerBound, reason, detail)
	}
}

// --- the search for targets ---

// The target of each gem is the lowest version of its series whose lockfile
// shows none of its vulnerabilities, however the findings word the fixes: the
// gem that is still vulnerable at the first version the fixes name is taken
// further. The container is then asked to run the update.
func TestRubyUpdateChoosesTargets(t *testing.T) {
	f := miniFlow(t, miniIndex(), gemFindings()...)
	f.vulns = map[string][]string{
		"activesupport 8.0.5": {"GHSA-AS"}, "activesupport 8.0.5.1": {"GHSA-AS"},
		"rack 3.2.8": {"CVE-RACK1", "CVE-RACK2"}, "rack 3.2.9": {"CVE-RACK2"},
	}
	it := f.run()
	wantRubyStop(t, it)
	if p := f.pkg(it, "activesupport"); p.SelectionLowerBound != "8.0.5.2" {
		t.Errorf("activesupport target = %q", p.SelectionLowerBound)
	}
	if p := f.pkg(it, "rack"); p.SelectionLowerBound != "3.2.10" {
		t.Errorf("rack target = %q", p.SelectionLowerBound)
	}
	if f.work.calls != 1 {
		t.Errorf("work calls = %d", f.work.calls)
	}
	// The scans were of the log-reading kind, under the cycle's conditions.
	if len(f.fs.opts) == 0 {
		t.Fatal("no scan")
	}
	for _, o := range f.fs.opts {
		if !o.ReadLog {
			t.Errorf("a scan did not read the log: %+v", o)
		}
	}
	// Each scan holds the installed version of every gem, as the control.
	if got := strings.Join(f.scans[0], ","); !strings.Contains(got, "activesupport 8.0.5") || !strings.Contains(got, "rack 3.2.8") {
		t.Errorf("scan = %v", f.scans[0])
	}
}

// The reasons of the packages that have no target are their own, and the
// others go on to the stop.
func TestRubyUpdatePackageReasons(t *testing.T) {
	idx := miniIndex()
	idx.files["rack"] = gemRowsAt(rubyLongAgo, "3.2.8", "3.2.9", "4.0.0")
	f := miniFlow(t, idx, gemFindings()...)
	f.vulns = map[string][]string{
		"activesupport 8.0.5": {"GHSA-AS"},
		// Rack is fixed in the next series only.
		"rack 3.2.8": {"CVE-RACK1", "CVE-RACK2"}, "rack 3.2.9": {"CVE-RACK1"},
	}
	it := f.run()
	// The only package left with a target ends the item as the stage ends.
	wantRubyStop(t, it)
	p := f.pkg(it, "rack")
	wantRubyManual(t, p, ReasonGemFixInOtherSeries, "4.0.0")
	if p := f.pkg(it, "activesupport"); p.SelectionLowerBound != "8.0.5.1" {
		t.Errorf("activesupport = %+v", p)
	}
}

func TestRubyUpdateEveryReasonOfTheSearch(t *testing.T) {
	for name, c := range map[string]struct {
		vulns  map[string][]string
		tamper func(run int, target string, tg *gemTargetScanned) bool
		warn   func(run int) bool
		unread bool
		cut    bool
		files  map[string][]GemIndexRow
		reason Reason
		detail string
	}{
		"not found": {
			vulns:  map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "activesupport 8.0.5.1": {"GHSA-AS"}, "activesupport 8.0.5.2": {"GHSA-AS"}, "activesupport 8.1.0": {"GHSA-AS"}, "activesupport 9.0.0": {"GHSA-AS"}},
			reason: ReasonGemFixNotFound, detail: "none of the",
		},
		"the control does not show the vulnerability": {
			vulns:  map[string][]string{},
			reason: ReasonGemFixSearchIncomplete, detail: "did not show GHSA-AS",
		},
		"a scan with a warning": {
			vulns:  map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}},
			warn:   func(int) bool { return true },
			reason: ReasonGemFixSearchIncomplete, detail: "log could not be read",
		},
		"a log that was not read": {
			vulns:  map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}},
			unread: true,
			reason: ReasonGemFixSearchIncomplete, detail: "log could not be read",
		},
		"a package list cut short": {
			vulns:  map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}},
			cut:    true,
			reason: ReasonGemFixSearchIncomplete, detail: "cut short",
		},
		"a lower candidate that cannot be judged": {
			vulns: map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "activesupport 8.0.5.1": {"GHSA-AS"}},
			tamper: func(run int, target string, tg *gemTargetScanned) bool {
				if tg.Pkgs[0] == [2]string{"activesupport", "8.0.5.1"} {
					tg.Type = "gemspec"
				}
				return false
			},
			reason: ReasonGemFixSearchIncomplete, detail: "8.0.5.1",
		},
		"a package reported under another file name": {
			vulns: map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "activesupport 8.0.5.1": {"GHSA-AS"}},
			tamper: func(run int, target string, tg *gemTargetScanned) bool {
				if tg.Pkgs[0] == [2]string{"activesupport", "8.0.5.1"} {
					tg.Target = strings.TrimSuffix(target, "Gemfile.lock") + "other.lock"
				}
				return false
			},
			reason: ReasonGemFixSearchIncomplete, detail: "problem comparing versions",
		},
		"a result of a file that is not the lockfile, with the lockfile's missing": {
			vulns: map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}},
			tamper: func(run int, target string, tg *gemTargetScanned) bool {
				tg.Target = strings.TrimSuffix(target, "Gemfile.lock") + "Gemfile.lock.bak"
				return false
			},
			reason: ReasonGemFixSearchIncomplete, detail: "problem comparing versions",
		},
		"a result that is missing": {
			vulns: map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}},
			tamper: func(run int, target string, tg *gemTargetScanned) bool {
				return tg.Pkgs[0] == [2]string{"activesupport", "8.0.5.1"}
			},
			reason: ReasonGemFixSearchIncomplete, detail: "no result",
		},
		"the gem is not in the index": {
			files:  map[string][]GemIndexRow{},
			reason: ReasonGemReleaseUnverifiable, detail: "no gem named activesupport",
		},
	} {
		t.Run(name, func(t *testing.T) {
			idx := miniIndex()
			if c.files != nil {
				delete(idx.files, "activesupport")
			}
			f := newRubyFlow(t, map[string]string{"Gemfile": rubyMiniGemfile, "Gemfile.lock": rubyMiniLock}, idx, gemFindings()[0])
			f.vulns, f.tamper, f.warn, f.logUnread, f.truncated = c.vulns, c.tamper, c.warn, c.unread, c.cut
			it := f.run()
			// No package has a target: the item is manual for the reason.
			if it.Category != CategoryManual || it.Reason != c.reason || !strings.Contains(it.Detail+it.Packages[0].Detail, c.detail) {
				t.Fatalf("item = %s %s (%s) / %s", it.Category, it.Reason, it.Detail, it.Packages[0].Detail)
			}
			wantRubyManual(t, f.pkg(it, "activesupport"), c.reason, c.detail)
		})
	}
}

// A gem whose candidates are more than the search may check is left to a
// person with the reason for the limit.
func TestRubyUpdateSearchLimit(t *testing.T) {
	var versions []string
	for i := 1; i <= maxGemCandidates+20; i++ {
		versions = append(versions, fmt.Sprintf("8.0.%d", i+5))
	}
	idx := miniIndex()
	idx.files["activesupport"] = gemRowsAt(rubyLongAgo, append([]string{"8.0.5"}, versions...)...)
	f := newRubyFlow(t, map[string]string{"Gemfile": rubyMiniGemfile, "Gemfile.lock": rubyMiniLock}, idx, gemFindings()[0])
	f.vulns = map[string][]string{}
	for _, v := range append([]string{"8.0.5"}, versions...) {
		f.vulns["activesupport "+v] = []string{"GHSA-AS"}
	}
	it := f.run()
	p := f.pkg(it, "activesupport")
	wantRubyManual(t, p, ReasonGemFixSearchIncomplete, "reached the limit")
	n := 0
	for _, s := range f.scans {
		n += len(s)
	}
	if n > maxGemCandidates+maxGemScanRuns*2 || len(f.scans) > maxGemScanRuns {
		t.Errorf("%d lockfiles in %d scans", n, len(f.scans))
	}
}

// An item with no package left to update is manual with the reasons of its
// packages.
func TestRubyUpdateAllPackagesManual(t *testing.T) {
	idx := miniIndex()
	delete(idx.files, "activesupport")
	f := miniFlow(t, idx, gemFindings()[0], gemFindings()[1])
	f.vulns = map[string][]string{"rack 3.2.8": {"CVE-RACK1"}, "rack 3.2.9": {"CVE-RACK1"}, "rack 3.2.10": {"CVE-RACK1"}, "rack 3.3.0": {"CVE-RACK1"}}
	it := f.run()
	if it.Category != CategoryManual || it.Count(ActionUpdate) != 0 || it.Reason != ReasonPackagesManual {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	wantRubyManual(t, f.pkg(it, "activesupport"), ReasonGemReleaseUnverifiable, "")
	wantRubyManual(t, f.pkg(it, "rack"), ReasonGemFixNotFound, "")
}

// --- cooldown ---

func TestRubyUpdateCooldown(t *testing.T) {
	lock := strings.Replace(rubyMiniLock, "   2.6.9\n", "   4.0.20\n", 1)
	gemfile := strings.Replace(rubyMiniGemfile, `source "https://rubygems.org"`, `source "https://rubygems.org", cooldown: 7`, 1)
	files := map[string]string{"Gemfile": gemfile, "Gemfile.lock": lock}
	vulns := map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "rack 3.2.8": {"CVE-RACK1", "CVE-RACK2"}}

	t.Run("a target inside the cooldown puts the whole item off until the latest is out", func(t *testing.T) {
		idx := miniIndex()
		// activesupport 8.0.5.1 was published 2 days ago (5 days left, its
		// row for another platform 1 day ago: 6 days left) and rack 3.2.9 6
		// days ago (1 day left).
		two, one, six := rubyNow.Add(-48*time.Hour), rubyNow.Add(-24*time.Hour), rubyNow.Add(-6*24*time.Hour)
		idx.files["activesupport"] = []GemIndexRow{
			{Version: "8.0.5", CreatedOK: true, CreatedAt: rubyLongAgo},
			{Version: "8.0.5.1", CreatedOK: true, CreatedAt: two},
			{Version: "8.0.5.1", Platform: "x86_64-linux", CreatedOK: true, CreatedAt: one},
		}
		idx.files["rack"] = []GemIndexRow{{Version: "3.2.8", CreatedOK: true, CreatedAt: rubyLongAgo}, {Version: "3.2.9", CreatedOK: true, CreatedAt: six}}
		f := newRubyFlow(t, files, idx, gemFindings()...)
		f.vulns = vulns
		it := f.run()
		wantRetry := one.Add(7 * 24 * time.Hour)
		if it.Category != CategoryDeferred || it.Reason != ReasonReleaseTooNew || it.RetryAfter == nil || !it.RetryAfter.Equal(wantRetry) {
			t.Fatalf("item = %s %s (%s) retry %v, want %v", it.Category, it.Reason, it.Detail, it.RetryAfter, wantRetry)
		}
		for _, want := range []string{"activesupport 8.0.5.1", "rack 3.2.9", "7 days"} {
			if !strings.Contains(it.Detail, want) {
				t.Errorf("detail %q lacks %q", it.Detail, want)
			}
		}
		if w := it.waitIntent; w == nil || w.Kind != releaseAgeWait || !w.RetryAfter.Equal(wantRetry) {
			t.Errorf("intent = %+v", w)
		}
		// The packages are as planned.
		for _, p := range it.Packages {
			if p.Action != ActionUpdate || p.SelectionLowerBound != "" {
				t.Errorf("package = %+v", p)
			}
		}
	})
	t.Run("targets that are old enough go on", func(t *testing.T) {
		idx := miniIndex()
		old := rubyNow.Add(-7 * 24 * time.Hour) // exactly the cooldown: out of it
		idx.files["activesupport"] = []GemIndexRow{{Version: "8.0.5", CreatedOK: true, CreatedAt: rubyLongAgo}, {Version: "8.0.5.1", CreatedOK: true, CreatedAt: old}}
		f := newRubyFlow(t, files, idx, gemFindings()[0])
		f.vulns = vulns
		it := f.run()
		wantRubyStop(t, it)
		if p := f.pkg(it, "activesupport"); p.SelectionLowerBound != "8.0.5.1" {
			t.Errorf("target = %q", p.SelectionLowerBound)
		}
		if (it.waitIntent != nil && !it.waitIntent.Clear) || it.RetryAfter != nil {
			t.Errorf("wait = %+v %v", it.waitIntent, it.RetryAfter)
		}
	})
	t.Run("a target with no readable time is left to a person", func(t *testing.T) {
		idx := miniIndex()
		idx.files["activesupport"] = []GemIndexRow{{Version: "8.0.5", CreatedOK: true, CreatedAt: rubyLongAgo}, {Version: "8.0.5.1"}}
		f := newRubyFlow(t, files, idx, gemFindings()[0])
		f.vulns = vulns
		it := f.run()
		if it.Category != CategoryManual {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		wantRubyManual(t, f.pkg(it, "activesupport"), ReasonGemReleaseUnverifiable, "")
	})
	t.Run("no cooldown, no wait", func(t *testing.T) {
		idx := miniIndex()
		idx.files["activesupport"] = []GemIndexRow{{Version: "8.0.5", CreatedOK: true, CreatedAt: rubyLongAgo}, {Version: "8.0.5.1", CreatedOK: true, CreatedAt: rubyNow.Add(-time.Minute)}}
		f := miniFlow(t, idx, gemFindings()[0])
		f.vulns = vulns
		wantRubyStop(t, f.run())
	})
}

// A wait the pass recorded puts a Ruby item off, as it does the items of the
// other managers, until its time.
func TestBindDefersARubyItemWithARecordedWait(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	it := rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	rec := LangWaitRecord{
		Repo: it.Source.Repository, BaseBranch: it.Source.BaseBranch, LockPath: "svc/Gemfile.lock",
		InputFingerprint: LanguageInputFingerprint(it), Kind: releaseAgeWait, Count: 1, LastSeenAt: waitsNow.Add(-time.Hour),
		RetryAfter: waitsNow.Add(time.Hour),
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
	// The same findings seen again find the same record; others do not.
	other := rubyItem(t, rubyPlan(t, gh, langInput("shop", "api", gemFinding("CVE-OTHER", "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))))
	plan = &Plan{LanguageItems: []LanguageItem{other}}
	if order, _ = BindProposedLanguageUpdatesAt(plan, store, waitsNow); len(order) != 1 {
		t.Errorf("order = %v: the wait was for other vulnerabilities", order)
	}
	// After the time it runs.
	plan = &Plan{LanguageItems: []LanguageItem{it}}
	if order, _ = BindProposedLanguageUpdatesAt(plan, store, waitsNow.Add(2*time.Hour)); len(order) != 1 {
		t.Errorf("order = %v", order)
	}
}

// --- what the item needs ---

func TestRubyUpdateInputs(t *testing.T) {
	t.Run("the lock is not the blob the plan read", func(t *testing.T) {
		f := miniFlow(t, miniIndex(), gemFindings()[0])
		f.gh.files["ex/app/svc/Gemfile.lock"] = rubyMiniLock + "\n"
		it := f.run()
		if it.Category != CategoryFailed || it.Reason != ReasonSourceChanged || !strings.Contains(it.Detail, "svc/Gemfile.lock") {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		if len(f.idx.calls) != 0 || len(f.fs.opts) != 0 {
			t.Errorf("work was done on a changed source: %v %d", f.idx.calls, len(f.fs.opts))
		}
	})
	t.Run("the lock cannot be read", func(t *testing.T) {
		f := miniFlow(t, miniIndex(), gemFindings()[0])
		f.gh.readErr["ex/app/svc/Gemfile.lock"] = errors.New("boom")
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonSourceReadFailed {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("there is no Ruby runtime for the project", func(t *testing.T) {
		// Ruby 3.2 is past its support, and a series the table does not know has no
		// row either.
		for _, v := range []string{"3.2.5p208", "2.7.8p225", "9.9.1p1"} {
			lock := strings.Replace(rubyMiniLock, "ruby 3.4.4p34", "ruby "+v, 1)
			f := newRubyFlow(t, map[string]string{"Gemfile": rubyMiniGemfile, "Gemfile.lock": lock}, miniIndex(), gemFindings()[0])
			it := f.run()
			series := rubySeries(strings.SplitN(v, "p", 2)[0])
			if it.Category != CategoryManual || it.Reason != ReasonRubyRuntimeUnavailable || !strings.Contains(it.Detail, series) {
				t.Errorf("%s: item = %s %s (%s)", v, it.Category, it.Reason, it.Detail)
			}
			wantRubyManual(t, f.pkg(it, "activesupport"), ReasonRubyRuntimeUnavailable, series)
			if len(f.idx.calls) != 0 || f.work.calls != 0 {
				t.Errorf("%s: the index was read (%v) or a container ran (%d)", v, f.idx.calls, f.work.calls)
			}
		}
	})
	t.Run("the update runs in the row of the Ruby of the project", func(t *testing.T) {
		f := miniFlow(t, miniIndex(), gemFindings()[0])
		f.vulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}
		f.run()
		if f.work.calls != 1 {
			t.Fatalf("work calls = %d", f.work.calls)
		}
		rt := f.work.jobs[0].Runtime
		if rt.ID != "ruby3.4" || rt.RubyGems == "" || rt.Version == "" || !strings.HasPrefix(rt.Version, "3.4.") {
			t.Errorf("runtime = %+v", rt)
		}
	})
	t.Run("there is no index client", func(t *testing.T) {
		f := miniFlow(t, miniIndex(), gemFindings()[0])
		f.cfg.GemIndex = nil
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "compact index") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("the index cannot be read", func(t *testing.T) {
		idx := miniIndex()
		idx.err = map[string]error{"activesupport": errors.New("503")}
		f := miniFlow(t, idx, gemFindings()[0])
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonDistributionLookup {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("an index file over its limit", func(t *testing.T) {
		idx := miniIndex()
		idx.err = map[string]error{"activesupport": fmt.Errorf("index.rubygems.org sent more than 10 bytes: %w", errGemIndexOverLimit)}
		f := miniFlow(t, idx, gemFindings()[0])
		it := f.run()
		if it.Category != CategoryManual {
			t.Fatalf("item = %s %s", it.Category, it.Reason)
		}
		wantRubyManual(t, f.pkg(it, "activesupport"), ReasonGemFixSearchIncomplete, "limits")
	})
	t.Run("a scan that cannot be made under the conditions", func(t *testing.T) {
		f := miniFlow(t, miniIndex(), gemFindings()[0])
		f.fs.fn = func(int, map[string][]byte) (scanner.FSScan, error) {
			return scanner.FSScan{}, scanner.ErrConditionsDiffer
		}
		if it := f.run(); it.Category != CategoryNotComparable || it.Reason != ReasonConditionsDiffer {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		f = miniFlow(t, miniIndex(), gemFindings()[0])
		f.fs.fn = func(int, map[string][]byte) (scanner.FSScan, error) {
			return scanner.FSScan{}, errors.New("trivy broke")
		}
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonSourceScanFailed {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a context that is over", func(t *testing.T) {
		f := miniFlow(t, miniIndex(), gemFindings()[0])
		ctx, cancel := context.WithCancel(context.Background())
		f.idx.err = map[string]error{"activesupport": context.Canceled}
		cancel()
		up, _ := NewLangUpdater(f.cfg)
		plan := &Plan{LanguageItems: []LanguageItem{f.item}}
		up.Run(ctx, plan)
		if it := plan.LanguageItems[0]; it.Category != CategoryDeferred || it.Reason != ReasonCycleDeadline {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
}

// --- the budget of lookups ---

func TestRubyRunLooksUpEachNameOnce(t *testing.T) {
	idx := &fakeGemIndex{files: map[string][]GemIndexRow{}}
	for i := 0; i <= maxGemIndexNames+1; i++ {
		idx.files[fmt.Sprintf("gem%04d", i)] = gemRowsAt(rubyLongAgo, "1.0.0")
	}
	r := newRubyRun()
	ctx := context.Background()
	for i := 0; i < maxGemIndexNames; i++ {
		if _, err := r.info(ctx, idx, fmt.Sprintf("gem%04d", i)); err != nil {
			t.Fatalf("name %d: %v", i, err)
		}
	}
	// Names looked up before are served again without a request, and are not
	// counted again.
	n := len(idx.calls)
	if rows, err := r.info(ctx, idx, "gem0000"); err != nil || len(rows) != 1 || len(idx.calls) != n {
		t.Errorf("again: %v %v %d", rows, err, len(idx.calls)-n)
	}
	if _, err := r.info(ctx, idx, fmt.Sprintf("gem%04d", maxGemIndexNames)); !errors.Is(err, errGemIndexNames) {
		t.Errorf("the name over the budget: %v", err)
	}
	if len(idx.calls) != n {
		t.Error("the name over the budget was looked up")
	}
	// A gem the index lacks counts once and stays missing.
	r = newRubyRun()
	for i := 0; i < 2; i++ {
		if _, err := r.info(ctx, idx, "nothing"); !errors.Is(err, ErrReleaseNotFound) {
			t.Errorf("missing: %v", err)
		}
	}
	looked := 0
	for _, n := range idx.calls {
		if n == "nothing" {
			looked++
		}
	}
	if looked != 1 {
		t.Errorf("the missing gem was looked up %d times", looked)
	}
}

func TestRubyRunBytesBudget(t *testing.T) {
	r := newRubyRun()
	r.bytes = maxGemIndexTotalBytes
	if _, err := r.info(context.Background(), &fakeGemIndex{files: map[string][]GemIndexRow{"a": nil}}, "a"); !errors.Is(err, errGemIndexTotal) {
		t.Errorf("err = %v", err)
	}
}

// The index files read for the targets stay with the run, for the steps that
// come after the choice of targets.
func TestRubyUpdateKeepsIndexFiles(t *testing.T) {
	f := miniFlow(t, miniIndex(), gemFindings()...)
	f.vulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "rack 3.2.8": {"CVE-RACK1", "CVE-RACK2"}}
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	it := f.item
	run := newRubyRun()
	if fail := up.rubySelectTargets(context.Background(), &it, run); fail != nil {
		t.Fatalf("fail = %+v", fail)
	}
	if len(run.rows) != 2 || run.rows["rack"] == nil || run.rows["activesupport"] == nil {
		t.Errorf("rows = %v", run.rows)
	}
	if got := strings.Join(f.idx.calls, ","); got != "activesupport,rack" {
		t.Errorf("lookups = %s", got)
	}
}

// The branches that used to fall to a default for a manager they do not know
// say so for Bundler: its update is not made by the general path of the
// stage.
func TestBundlerIsNotUpdatedByTheGeneralPath(t *testing.T) {
	f := miniFlow(t, miniIndex(), gemFindings()[0])
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, fail := up.readUnitSources(context.Background(), &f.item); fail == nil || !strings.Contains(fail.detail, "unknown manager") {
		t.Errorf("fail = %+v", fail)
	}
	set, fail := newUpdateSet(&f.item)
	if fail == nil || set.target != nil && len(set.names) != 0 {
		t.Errorf("a set was made of packages with no target: %+v", fail)
	}
	if got := sourceScanTypes[ManagerBundler]; got != "bundler" {
		t.Errorf("scan type = %q", got)
	}
	// An update run that was not set up by the stage for a Bundler item stops
	// before anything is run.
	run := &updateRun{u: up, it: &f.item, upd: &LanguageUpdate{}}
	if fail := run.run(context.Background()); fail == nil || fail.category != CategoryFailed || !strings.Contains(fail.detail, "no record of the Bundler project") {
		t.Errorf("fail = %+v", fail)
	}
	if f.work.calls != 0 {
		t.Errorf("work calls = %d", f.work.calls)
	}
}

// A Target that is not one of the generated paths makes the whole run
// undeterminable, even when it is the only one that carries a target ID, and
// so does a finding that is not of its Target's one package.
func TestRubyUpdateScanWithAnotherTarget(t *testing.T) {
	extra := func(run int, rep *scanner.ImageScan) {
		rep.Packages = append(rep.Packages, scanner.ResultPackages{Target: "r99/Gemfile.lock", Class: inventory.ClassLang, Type: "bundler",
			Packages: []scanner.Package{{Name: "activesupport", Version: "8.0.5.1"}}})
		rep.Findings = append(rep.Findings, scanner.Finding{Class: inventory.ClassLang, Type: "bundler", Target: "r99/Gemfile.lock", Package: "activesupport",
			InstalledVer: "8.0.5.1", VulnID: "GHSA-AS", Status: scanner.StatusFixed, Severity: scanner.SeverityHigh})
	}
	for name, c := range map[string]struct {
		vulns  map[string][]string
		inject func(run int, rep *scanner.ImageScan)
	}{
		// 8.0.5.1 shows no vulnerability in its own lockfile, which would
		// make it the target; the ID is in a Target that was not asked for.
		"an extra Target with the ID": {map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}, extra},
		"a finding of another package": {map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}, func(run int, rep *scanner.ImageScan) {
			for i := range rep.Findings {
				rep.Findings[i].Package = "other"
			}
		}},
		"a finding of another version": {map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}, func(run int, rep *scanner.ImageScan) {
			for i := range rep.Findings {
				rep.Findings[i].InstalledVer = "0.0.1"
			}
		}},
		"a finding of a Target with no package": {map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}, func(run int, rep *scanner.ImageScan) {
			rep.Packages = nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRubyFlow(t, map[string]string{"Gemfile": rubyMiniGemfile, "Gemfile.lock": rubyMiniLock}, miniIndex(), gemFindings()[0])
			f.vulns, f.inject = c.vulns, c.inject
			it := f.run()
			if it.Category != CategoryManual || it.Reason != ReasonGemFixSearchIncomplete {
				t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			wantRubyManual(t, f.pkg(it, "activesupport"), ReasonGemFixSearchIncomplete, "")
		})
	}
}
