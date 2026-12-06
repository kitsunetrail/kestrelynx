package remediation

import (
	"context"
	"encoding/json"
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

// --- the origin of a lock entry ---

func TestComposerOriginOf(t *testing.T) {
	src := &composerSource{"git", "https://github.com/a/a.git", "abc"}
	dist := &composerDist{"zip", "https://api.github.com/a/a/zipball/abc", "abc", ""}
	entry := func() *composerPackage {
		s, d := *src, *dist
		return &composerPackage{Name: "a/a", Version: "1.0.0", Source: &s, Dist: &d,
			Require: []composerLink{{"php", ">=8"}, {"b/b", "^1.0"}}, Conflict: []composerLink{{"c/c", "<1"}}}
	}
	rel := func() PackagistRelease {
		s, d := *src, *dist
		return PackagistRelease{Version: "1.0.0", Source: &s, Dist: &d, Require: []composerLink{{"b/b", "^1.0"}, {"php", ">=8"}}, Conflict: []composerLink{{"c/c", "<1"}}}
	}
	meta := func(rs ...PackagistRelease) *PackagistMetadata { return &PackagistMetadata{Name: "a/a", Releases: rs} }
	for _, c := range []struct {
		name   string
		mutate func(p *composerPackage, r *PackagistRelease)
		meta   func(r PackagistRelease) *PackagistMetadata
		ver    string
		want   composerEntryOrigin
		why    string
	}{
		{"the release", func(p *composerPackage, r *PackagistRelease) {}, nil, "", composerEntryPackagist, ""},
		{"the release listed with a v", func(p *composerPackage, r *PackagistRelease) { r.Version = "v1.0.0" }, nil, "", composerEntryPackagist, ""},
		{"the lock writes a v", func(p *composerPackage, r *PackagistRelease) { p.Version = "v1.0.0" }, nil, "", composerEntryPackagist, ""},
		{"a branch", func(p *composerPackage, r *PackagistRelease) { p.Version = "dev-main" }, nil, "", composerEntryOutside, "locked at a branch"},
		{"a numeric branch", func(p *composerPackage, r *PackagistRelease) { p.Version = "1.x-dev" }, nil, "", composerEntryOutside, "locked at a branch"},
		{"no package at Packagist", func(p *composerPackage, r *PackagistRelease) {}, func(PackagistRelease) *PackagistMetadata { return nil }, "", composerEntryOutside, "no package of the name"},
		{"a version Packagist does not list", func(p *composerPackage, r *PackagistRelease) { r.Version = "1.0.1" }, nil, "", composerEntryOutside, "lists no such version"},
		{"no source in the lock", func(p *composerPackage, r *PackagistRelease) { p.Source = nil }, nil, "", composerEntryOutside, "its source is not the one"},
		{"no source at Packagist", func(p *composerPackage, r *PackagistRelease) { r.Source = nil }, nil, "", composerEntryOutside, "its source is not the one"},
		{"another source URL", func(p *composerPackage, r *PackagistRelease) { p.Source.URL = "https://git.example/a.git" }, nil, "", composerEntryOutside, "its source (https://git.example/a.git)"},
		{"another source reference", func(p *composerPackage, r *PackagistRelease) { p.Source.Reference = "def" }, nil, "", composerEntryOutside, "its source"},
		{"no dist in the lock", func(p *composerPackage, r *PackagistRelease) { p.Dist = nil }, nil, "", composerEntryOutside, "its dist is not the one"},
		{"no dist at Packagist", func(p *composerPackage, r *PackagistRelease) { r.Dist = nil }, nil, "", composerEntryOutside, "its dist is not the one"},
		{"another dist", func(p *composerPackage, r *PackagistRelease) { p.Dist.URL = "https://mirror.example/a.zip" }, nil, "", composerEntryOutside, "its dist (https://mirror.example/a.zip)"},
		{"another shasum", func(p *composerPackage, r *PackagistRelease) { p.Dist.Shasum = "00" }, nil, "", composerEntryOutside, "its dist"},
		{"a require that differs", func(p *composerPackage, r *PackagistRelease) { p.Require[1].Constraint = "^2.0" }, nil, "", composerEntryMismatch, "its require"},
		{"a require that is missing", func(p *composerPackage, r *PackagistRelease) { p.Require = p.Require[:1] }, nil, "", composerEntryMismatch, "its require"},
		{"a require the lock has more of", func(p *composerPackage, r *PackagistRelease) { p.Require = append(p.Require, composerLink{"d/d", "*"}) }, nil, "", composerEntryMismatch, "its require"},
		{"a conflict that differs", func(p *composerPackage, r *PackagistRelease) { r.Conflict = nil }, nil, "", composerEntryMismatch, "its conflict"},
		{"a replace that differs", func(p *composerPackage, r *PackagistRelease) { p.Replace = []composerLink{{"o/o", "1"}} }, nil, "", composerEntryMismatch, "its replace"},
		{"a provide that differs", func(p *composerPackage, r *PackagistRelease) { r.Provide = []composerLink{{"o/o", "1"}} }, nil, "", composerEntryMismatch, "its provide"},
		{"a replace of itself that the lock does not write", func(p *composerPackage, r *PackagistRelease) {
			r.Replace = []composerLink{{"a/a", "self.version"}}
		}, nil, "", composerEntryPackagist, ""},
		{"a provide of itself", func(p *composerPackage, r *PackagistRelease) { r.Provide = []composerLink{{"a/a", "1.0.0"}} }, nil, "", composerEntryPackagist, ""},
		{"a require of itself is not dropped", func(p *composerPackage, r *PackagistRelease) { r.Require = append(r.Require, composerLink{"a/a", "*"}) }, nil, "", composerEntryMismatch, "its require"},
		{"a replace of itself and another", func(p *composerPackage, r *PackagistRelease) {
			r.Replace = []composerLink{{"a/a", "self.version"}, {"o/o", "1"}}
			p.Replace = []composerLink{{"o/o", "1"}}
		}, nil, "", composerEntryPackagist, ""},
		{"a name twice in a list", func(p *composerPackage, r *PackagistRelease) {
			p.Require = append(p.Require, composerLink{"b/b", "^1.0"})
		}, nil, "", composerEntryMismatch, "its require"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, r := entry(), rel()
			c.mutate(p, &r)
			m := meta(r)
			if c.meta != nil {
				m = c.meta(r)
			}
			v, ok := parseComposerVersion(p.Version)
			if !ok {
				t.Fatalf("version %q", p.Version)
			}
			got, why := composerOriginOf(p, v, m)
			if got != c.want || !strings.Contains(why, c.why) || (c.want == composerEntryPackagist && why != "") {
				t.Errorf("origin = %d (%s), want %d containing %q", got, why, c.want, c.why)
			}
		})
	}
}

func TestSameComposerLinks(t *testing.T) {
	l := func(kv ...string) []composerLink { return linksOf(kv) }
	for _, c := range []struct {
		name string
		a, b []composerLink
		self string
		drop bool
		want bool
	}{
		{"both empty", nil, nil, "a/a", false, true},
		{"empty and none", l(), nil, "a/a", false, true},
		{"same", l("x/x", "1", "y/y", "2"), l("x/x", "1", "y/y", "2"), "a/a", false, true},
		{"another order", l("x/x", "1", "y/y", "2"), l("y/y", "2", "x/x", "1"), "a/a", false, true},
		{"another constraint", l("x/x", "1"), l("x/x", "2"), "a/a", false, false},
		{"another name", l("x/x", "1"), l("y/y", "1"), "a/a", false, false},
		{"a longer list", l("x/x", "1"), l("x/x", "1", "y/y", "1"), "a/a", false, false},
		{"a name twice on one side", l("x/x", "1", "x/x", "1"), l("x/x", "1"), "a/a", false, false},
		{"a name twice on both", l("x/x", "1", "x/x", "1"), l("x/x", "1", "x/x", "1"), "a/a", false, false},
		{"itself on one side, kept", l(), l("a/a", "self.version"), "a/a", false, false},
		{"itself on one side, dropped", l(), l("a/a", "self.version"), "a/a", true, true},
		{"itself on both sides, dropped", l("a/a", "1"), l("a/a", "2"), "a/a", true, true},
		{"itself twice, dropped", l("a/a", "1", "a/a", "2"), nil, "a/a", true, true},
		{"another name is not dropped", l("x/x", "1"), nil, "a/a", true, false},
	} {
		if got := sameComposerLinks(c.a, c.b, c.self, c.drop); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// --- the metadata of one item's update ---

type fakePackagist struct {
	mu          sync.Mutex
	metas       map[string]*PackagistMetadata
	errs        map[string]error
	sizes       map[string]int64
	root        PackagistRoot
	rootErr     error
	malware     PackagistMalware
	malwareErr  error
	metaCalls   []string
	limits      []int64
	rootCalls   int
	malwareCall int
}

func (f *fakePackagist) Metadata(_ context.Context, name string, limit int64) (*PackagistMetadata, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.metaCalls = append(f.metaCalls, name)
	f.limits = append(f.limits, limit)
	if err := f.errs[name]; err != nil {
		return nil, 10, err
	}
	m, ok := f.metas[name]
	if !ok {
		return nil, 0, ErrReleaseNotFound
	}
	n := int64(100)
	if s, ok := f.sizes[name]; ok {
		n = s
	}
	return m, n, nil
}

func (f *fakePackagist) Root(context.Context) (PackagistRoot, error) {
	f.rootCalls++
	return f.root, f.rootErr
}

func (f *fakePackagist) Malware(context.Context, PackagistRoot) (PackagistMalware, error) {
	f.malwareCall++
	return f.malware, f.malwareErr
}

func TestComposerRunMetadata(t *testing.T) {
	ctx := context.Background()
	idx := &fakePackagist{metas: map[string]*PackagistMetadata{"a/a": metaOf("a/a", prel("1.0.0"))}}
	run := newComposerRun()
	for i := 0; i < 3; i++ {
		if m, err := run.metadata(ctx, idx, "a/a"); err != nil || m.Name != "a/a" {
			t.Fatalf("a/a: %v", err)
		}
	}
	if len(idx.metaCalls) != 1 || run.bytes != 100 {
		t.Errorf("calls %v bytes %d", idx.metaCalls, run.bytes)
	}
	// A package Packagist lacks is asked for once, and is not found each time.
	for i := 0; i < 2; i++ {
		if _, err := run.metadata(ctx, idx, "z/z"); !errors.Is(err, ErrReleaseNotFound) {
			t.Fatalf("z/z: %v", err)
		}
	}
	if len(idx.metaCalls) != 2 {
		t.Errorf("calls = %v", idx.metaCalls)
	}
	// Any other error is not remembered.
	idx.errs = map[string]error{"e/e": errors.New("boom")}
	for i := 0; i < 2; i++ {
		if _, err := run.metadata(ctx, idx, "e/e"); err == nil || errors.Is(err, ErrReleaseNotFound) {
			t.Fatalf("e/e: %v", err)
		}
	}
	if len(idx.metaCalls) != 4 {
		t.Errorf("calls = %v", idx.metaCalls)
	}
	if idx.limits[0] != maxPackagistBytes {
		t.Errorf("limit = %d", idx.limits[0])
	}

	// The limit of a file shrinks as the item reads, and an item that has read
	// all it may reads no more.
	idx = &fakePackagist{metas: map[string]*PackagistMetadata{}, sizes: map[string]int64{}}
	run = newComposerRun()
	const size = 30 << 20
	var errs []error
	var limits []int64
	for i := 0; i < 10; i++ {
		n := fmt.Sprintf("v/p%d", i)
		idx.metas[n] = metaOf(n)
		idx.sizes[n] = size
		_, err := run.metadata(ctx, idx, n)
		errs = append(errs, err)
		if len(idx.limits) > 0 {
			limits = append(limits, idx.limits[len(idx.limits)-1])
		}
	}
	for i := 0; i < 9; i++ {
		if errs[i] != nil {
			t.Errorf("file %d: %v", i, errs[i])
		}
	}
	if !errors.Is(errs[9], errPackagistTotal) || len(idx.metaCalls) != 9 {
		t.Errorf("the tenth file: %v, %d calls", errs[9], len(idx.metaCalls))
	}
	if limits[0] != maxPackagistBytes || limits[7] != maxPackagistBytes || limits[8] != maxPackagistTotalBytes-8*size {
		t.Errorf("limits = %v", limits)
	}

	// The names an item looks up are bounded.
	idx = &fakePackagist{metas: map[string]*PackagistMetadata{}}
	run = newComposerRun()
	for i := 0; i <= maxComposerIndexNames; i++ {
		n := fmt.Sprintf("v/p%04d", i)
		idx.metas[n] = metaOf(n)
		_, err := run.metadata(ctx, idx, n)
		if (i < maxComposerIndexNames) != (err == nil) || (err != nil && !errors.Is(err, errPackagistNames)) {
			t.Fatalf("name %d: %v", i, err)
		}
	}
}

// --- composerScanResultOf ---

func TestComposerScanResultOf(t *testing.T) {
	const target = "c0/composer.lock"
	expected := map[string]bool{target: true, "c1/composer.lock": true}
	rp := func(target string, ps ...scanner.Package) scanner.ResultPackages {
		return scanner.ResultPackages{Target: target, Class: inventory.ClassLang, Type: typeComposer, Packages: ps}
	}
	finding := func(target, pkg, ver, id string) scanner.Finding {
		return scanner.Finding{Class: inventory.ClassLang, Type: typeComposer, Target: target, Package: pkg, InstalledVer: ver, VulnID: id}
	}
	good := func() scanner.FSScan {
		return scanner.FSScan{LogRead: true, Report: scanner.ImageScan{
			Packages: []scanner.ResultPackages{rp(target, scanner.Package{Name: "a/a", Version: "1.0.0"})},
			Findings: []scanner.Finding{finding(target, "a/a", "1.0.0", "V2"), finding(target, "a/a", "1.0.0", "V1"), finding(target, "a/a", "1.0.0", "V1")},
		}}
	}
	res := composerScanResultOf(good(), expected)
	if res.Warned || len(res.Targets) != 1 {
		t.Fatalf("result = %+v", res)
	}
	tg := res.Targets[0]
	if tg.Target != target || tg.Type != typeComposer || strings.Join(tg.VulnIDs, ",") != "V1,V2" || len(tg.Packages) != 1 || tg.Packages[0] != (gemScanPackage{"a/a", "1.0.0"}) {
		t.Errorf("target = %+v", tg)
	}
	for name, mutate := range map[string]func(s *scanner.FSScan){
		"a warning":                func(s *scanner.FSScan) { s.Warned = true },
		"a log that was not read":  func(s *scanner.FSScan) { s.LogRead = false },
		"a package list cut short": func(s *scanner.FSScan) { s.Report.PackagesTruncated = true },
		"a package of another target": func(s *scanner.FSScan) {
			s.Report.Packages = append(s.Report.Packages, rp("x/composer.lock", scanner.Package{Name: "b/b", Version: "1"}))
		},
		"a finding of another target": func(s *scanner.FSScan) {
			s.Report.Findings = append(s.Report.Findings, finding("x/composer.lock", "a/a", "1.0.0", "V3"))
		},
		"a finding of another package": func(s *scanner.FSScan) {
			s.Report.Findings = append(s.Report.Findings, finding(target, "b/b", "1.0.0", "V3"))
		},
		"a finding of another version": func(s *scanner.FSScan) {
			s.Report.Findings = append(s.Report.Findings, finding(target, "a/a", "1.0.1", "V3"))
		},
		"a finding of a result with two packages": func(s *scanner.FSScan) {
			s.Report.Packages[0].Packages = append(s.Report.Packages[0].Packages, scanner.Package{Name: "b/b", Version: "1"})
		},
	} {
		s := good()
		mutate(&s)
		if got := composerScanResultOf(s, expected); !got.Warned {
			t.Errorf("%s: not marked as warned", name)
		}
	}
	// A package with no finding has no IDs.
	s := good()
	s.Report.Findings = nil
	if got := composerScanResultOf(s, expected); got.Warned || len(got.Targets[0].VulnIDs) != 0 {
		t.Errorf("no findings: %+v", got)
	}
}

func TestComposerPeriodText(t *testing.T) {
	for secs, want := range map[int64]string{1: "1 seconds", 59: "59 seconds", 60: "1 minute", 90: "90 seconds", 3600: "1 hour", 4 * 3600: "4 hours", 86400: "1 day", 3 * 86400: "3 days", 36 * 3600: "36 hours", 7 * 86400: "7 days"} {
		if got := composerPeriodText(secs); got != want {
			t.Errorf("%d: %q, want %q", secs, got, want)
		}
	}
}

// --- the stage on an item ---

var phpNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// phpFlow is a Composer item, the files it was planned from and the fakes the
// update stage runs with.
type phpFlow struct {
	t    *testing.T
	gh   *fakeGitHub
	item LanguageItem
	idx  *fakePackagist
	fs   *fakeFS
	cfg  LangUpdateConfig
	// vulns are the vulnerabilities of "name version" in the scans.
	vulns map[string][]string
	runs  [][]string
}

// phpMetaOf lists the releases as the lock has them, beside the ones given.
func phpMetaFor(pkgs []*cpkg, extra map[string][]PackagistRelease) map[string]*PackagistMetadata {
	metas := map[string]*PackagistMetadata{}
	for _, p := range pkgs {
		r := prel(p.version)
		r.Require = linksOf(flatten(p.require))
		r.Conflict = linksOf(flatten(p.conflict))
		r.Replace = linksOf(flatten(p.replace))
		r.Provide = linksOf(flatten(p.provide))
		metas[p.name] = metaOf(p.name, append([]PackagistRelease{r}, extra[p.name]...)...)
	}
	return metas
}

func flatten(m map[string]string) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		out = append(out, k, m[k])
	}
	return out
}

func newPHPFlow(t *testing.T, p phpProject, extra map[string][]PackagistRelease, fs ...scanner.Finding) *phpFlow {
	t.Helper()
	f := &phpFlow{t: t, gh: newFakeGitHub(), vulns: map[string][]string{}}
	cargoRepo(f.gh, "ex/app", "svc", p.files(t))
	f.item = composerItem(t, phpPlan(t, f.gh, phpInputWith("8.3.12", fs...)))
	if f.item.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("the plan gave %s %s (%s)", f.item.Category, f.item.Reason, f.item.Detail)
	}
	f.idx = &fakePackagist{metas: phpMetaFor(p.pkgs, extra), root: PackagistRoot{NotifyBatch: "/downloads/"}, malware: PackagistMalware{}}
	f.fs = &fakeFS{fn: f.scan}
	f.cfg = LangUpdateConfig{Scanner: f.fs, Work: &fakeWork{script: func(int, worker.Job, map[string][]byte) fakeOutcome { return fakeOutcome{} }}, PyPI: &fakePyPI{}, Npm: &fakeNpm{},
		Packagist: f.idx, GitHub: f.gh, Prepared: fsConds, MaxJobs: 5, Now: func() time.Time { return phpNow }}
	f.cfg = withTestTools(t, f.cfg)
	return f
}

// scan answers a scan of candidate lockfiles, each of one package, as Trivy
// would.
func (f *phpFlow) scan(n int, files map[string][]byte) (scanner.FSScan, error) {
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var packages []scanner.ResultPackages
	var findings []scanner.Finding
	var seen []string
	for _, name := range names {
		var lock struct {
			Packages    []struct{ Name, Version string }
			PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
		}
		if err := json.Unmarshal(files[name], &lock); err != nil || len(lock.Packages)+len(lock.PackagesDev) == 0 {
			return scanner.FSScan{}, fmt.Errorf("%s is not a lockfile of packages", name)
		}
		var ps []scanner.Package
		for _, p := range append(lock.Packages, lock.PackagesDev...) {
			seen = append(seen, p.Name+" "+p.Version)
			ps = append(ps, scanner.Package{Name: p.Name, Version: p.Version})
			for _, id := range f.vulns[p.Name+" "+p.Version] {
				findings = append(findings, scanner.Finding{Class: inventory.ClassLang, Type: typeComposer, Target: name, Package: p.Name, InstalledVer: p.Version, VulnID: id, Status: scanner.StatusFixed, Severity: scanner.SeverityHigh})
			}
		}
		packages = append(packages, scanner.ResultPackages{Target: name, Class: inventory.ClassLang, Type: typeComposer, Packages: ps})
	}
	f.runs = append(f.runs, seen)
	return scanner.FSScan{Conditions: fsConds, LogRead: true, Report: scanner.ImageScan{Packages: packages, Findings: findings, TrivyVersion: "0.71.2"}}, nil
}

func (f *phpFlow) updater() *LangUpdater {
	up, err := NewLangUpdater(f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return up
}

// run is the whole stage on the item.
func (f *phpFlow) run() LanguageItem {
	f.t.Helper()
	plan := &Plan{LanguageItems: []LanguageItem{f.item}}
	f.updater().Run(context.Background(), plan)
	return plan.LanguageItems[0]
}

// selectTargets is the search for targets alone, on a copy of the item.
func (f *phpFlow) selectTargets() (LanguageItem, *updateFailure) {
	f.t.Helper()
	it := f.item
	it.Packages = append([]LanguagePackage(nil), f.item.Packages...)
	fail := f.updater().composerSelectTargets(context.Background(), &it, newComposerRun())
	return it, fail
}

func (f *phpFlow) pkg(it LanguageItem, name string) LanguagePackage {
	f.t.Helper()
	for _, p := range it.Packages {
		if strings.EqualFold(p.Name, name) {
			return p
		}
	}
	f.t.Fatalf("no package %s in %+v", name, it.Packages)
	return LanguagePackage{}
}

func wantComposerPkgManual(t *testing.T, p LanguagePackage, reason Reason, detail string) {
	t.Helper()
	if p.Action != ActionManual || p.Reason != reason || !strings.Contains(p.Detail, detail) || p.SelectionLowerBound != "" {
		t.Errorf("%s = %s %s (%s) target %q, want manual %s containing %q", p.Name, p.Action, p.Reason, p.Detail, p.SelectionLowerBound, reason, detail)
	}
}

// aProject is a project of a/a (fixed in 1.0.2 only) beside the rest of
// phpPackages.
func aProject() (phpProject, map[string][]PackagistRelease) {
	return newPHPProject(), map[string][]PackagistRelease{"a/a": {prel("1.0.1", "php", ">=8.0", "b/b", "^1.0"), prel("1.0.2", "php", ">=8.0", "b/b", "^1.0")}}
}

func newAFlow(t *testing.T, mutate func(p *phpProject, extra map[string][]PackagistRelease)) *phpFlow {
	p, extra := aProject()
	if mutate != nil {
		mutate(&p, extra)
	}
	f := newPHPFlow(t, p, extra, composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	f.vulns = map[string][]string{"a/a 1.0.0": {"CVE-A"}, "a/a 1.0.1": {"CVE-A"}}
	return f
}

// The target of a package is the lowest version that is clean, however the
// findings word the fix; it is set as the package's lower bound, and the
// update goes on to it.
func TestComposerStageChoosesTargets(t *testing.T) {
	f := newAFlow(t, nil)
	it, fail := f.selectTargets()
	if fail != nil {
		t.Fatalf("failure = %+v", fail)
	}
	if p := f.pkg(it, "a/a"); p.SelectionLowerBound != "1.0.2" || p.Action != ActionUpdate {
		t.Errorf("a/a = %+v", p)
	}
	// The root and the malware list were read once, and the metadata of the
	// package with the files.
	if f.idx.rootCalls != 1 || f.idx.malwareCall != 1 || strings.Join(f.idx.metaCalls, ",") != "a/a" {
		t.Errorf("calls: root %d malware %d metadata %v", f.idx.rootCalls, f.idx.malwareCall, f.idx.metaCalls)
	}
	if len(f.fs.opts) == 0 {
		t.Fatal("no scan")
	}
	for _, o := range f.fs.opts {
		if !o.ReadLog {
			t.Errorf("a scan did not read the log: %+v", o)
		}
	}
	// The first scan holds the installed version as the control.
	if got := strings.Join(f.runs[0], ","); !strings.HasPrefix(got, "a/a 1.0.0,a/a 1.0.1") {
		t.Errorf("scan = %v", f.runs[0])
	}

	// The whole stage goes on from the target: the container takes a/a to it
	// and the item ends as a pull request candidate.
	f.containerReturns(map[string]string{"a/a": "1.0.2"}, nil)
	it = f.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := f.pkg(it, "a/a"); p.Action != ActionUpdate || p.AdoptedVersion != "1.0.2" || p.SelectionLowerBound != "1.0.2" || len(it.Artifacts) != 1 || !it.UpdateExecuted {
		t.Errorf("a/a = %+v artifacts %d", p, len(it.Artifacts))
	}
	if got := f.work().jobs; len(got) != 1 || len(got[0].Steps) != 1 || got[0].Steps[0].Packages[0] != (worker.Package{Name: "a/a", Version: "1.0.2"}) {
		t.Errorf("jobs = %+v", got)
	}
	if it.waitIntent == nil || !it.waitIntent.Clear {
		t.Errorf("wait = %+v", it.waitIntent)
	}
}

func TestComposerStageTargetsForSeveralPackages(t *testing.T) {
	p, extra := aProject()
	extra["b/b"] = []PackagistRelease{prel("1.2.1"), prel("1.2.2")}
	f := newPHPFlow(t, p, extra, composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"), composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"), composerFinding("CVE-L", "l/lib", "2.1.0", "2.1.1"))
	f.vulns = map[string][]string{"a/a 1.0.0": {"CVE-A"}, "a/a 1.0.1": {"CVE-A"}, "b/b 1.2.0": {"CVE-B"}, "l/lib v2.1.0": {"CVE-L"}}
	it, fail := f.selectTargets()
	if fail != nil {
		t.Fatalf("failure = %+v", fail)
	}
	if got := f.pkg(it, "a/a").SelectionLowerBound; got != "1.0.2" {
		t.Errorf("a/a = %q", got)
	}
	if got := f.pkg(it, "b/b").SelectionLowerBound; got != "1.2.1" {
		t.Errorf("b/b = %q", got)
	}
	// l/lib has no release above its own: Packagist lists the installed one
	// only, so the search finds none.
	wantComposerPkgManual(t, f.pkg(it, "l/lib"), ReasonComposerFixNotFound, "none of the 0 versions")
	// Packagist was asked for each name once, in lower case.
	names := append([]string(nil), f.idx.metaCalls...)
	sort.Strings(names)
	if strings.Join(names, ",") != "a/a,b/b,l/lib" {
		t.Errorf("metadata = %v", names)
	}
}

func TestComposerStagePackagesPackagistDoesNotBack(t *testing.T) {
	// Packagist has no package of the name.
	f := newAFlow(t, nil)
	delete(f.idx.metas, "a/a")
	it, fail := f.selectTargets()
	if fail != nil {
		t.Fatalf("failure = %+v", fail)
	}
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "Packagist has no package named a/a")
	if f.idx.rootCalls != 0 || len(f.fs.opts) != 0 {
		t.Error("work went on with nothing to search for")
	}
	if got := f.run(); got.Category != CategoryManual || got.Reason != ReasonComposerPackageNotFromPackagist {
		t.Errorf("item = %s %s (%s)", got.Category, got.Reason, got.Detail)
	}

	// The lock's entry points elsewhere than Packagist does.
	f = newAFlow(t, nil)
	f.idx.metas["a/a"].Releases[0].Source = &composerSource{"git", "https://git.example/a.git", "abc"}
	it, _ = f.selectTargets()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "not the release Packagist lists: its source is not the one")

	// The lock's entry has other dependencies than the release.
	f = newAFlow(t, nil)
	f.idx.metas["a/a"].Releases[0].Require = linksOf([]string{"php", ">=8.0"})
	it, _ = f.selectTargets()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerReleaseUnverifiable, "points at the release Packagist lists")
	if p := f.pkg(it, "a/a"); !strings.Contains(p.Detail, "its require is not what Packagist lists") {
		t.Errorf("detail = %s", p.Detail)
	}

	// Packagist does not list the version the lock holds.
	f = newAFlow(t, nil)
	f.idx.metas["a/a"].Releases = f.idx.metas["a/a"].Releases[1:]
	it, _ = f.selectTargets()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "lists no such version")

	// A file that is over the limits.
	f = newAFlow(t, nil)
	f.idx.errs = map[string]error{"a/a": fmt.Errorf("too big: %w", errPackagistOverLimit)}
	it, fail = f.selectTargets()
	if fail != nil {
		t.Fatalf("failure = %+v", fail)
	}
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerFixSearchIncomplete, "within the limits")

	// Any other failure of Packagist fails the item and leaves the packages
	// still to be updated with it.
	f = newAFlow(t, nil)
	f.idx.errs = map[string]error{"a/a": errors.New("503 from the repository")}
	got := f.run()
	if got.Category != CategoryFailed || got.Reason != ReasonDistributionLookup || !strings.Contains(got.Detail, "the Packagist metadata of a/a") {
		t.Errorf("item = %s %s (%s)", got.Category, got.Reason, got.Detail)
	}
	if p := f.pkg(got, "a/a"); p.Action != ActionManual || p.Reason != ReasonDistributionLookup {
		t.Errorf("a/a = %+v", p)
	}
}

func TestComposerStageMalwareList(t *testing.T) {
	for name, c := range map[string]struct {
		err      error
		category Category
		reason   Reason
	}{
		"no list":      {fmt.Errorf("x: %w", errPackagistNoMalwareList), CategoryManual, ReasonComposerFixSearchIncomplete},
		"over limit":   {fmt.Errorf("x: %w", errPackagistOverLimit), CategoryManual, ReasonComposerFixSearchIncomplete},
		"not found":    {ErrReleaseNotFound, CategoryManual, ReasonComposerFixSearchIncomplete},
		"not readable": {fmt.Errorf("x: %w", errPackagistUnreadable), CategoryManual, ReasonComposerFixSearchIncomplete},
		"unreachable":  {errors.New("connection refused"), CategoryFailed, ReasonDistributionLookup},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAFlow(t, nil)
			f.idx.malwareErr = c.err
			it := f.run()
			if it.Category != c.category || it.Reason != c.reason || !strings.Contains(it.Detail, "malware") {
				t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			if p := f.pkg(it, "a/a"); p.Action != ActionManual || p.Reason != c.reason || p.SelectionLowerBound != "" {
				t.Errorf("a/a = %+v", p)
			}
			if len(f.fs.opts) != 0 {
				t.Error("scans were made without the list")
			}
		})
	}
	// The root file that cannot be read.
	f := newAFlow(t, nil)
	f.idx.rootErr = errors.New("connection refused")
	if it := f.run(); it.Category != CategoryFailed || !strings.Contains(it.Detail, "the root file of Packagist") {
		t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// A version flagged as malware is not taken.
	f = newAFlow(t, nil)
	f.idx.malware = PackagistMalware{"a/a": "1.0.2"}
	it, _ := f.selectTargets()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerFixNotFound, "a/a")
}

func TestComposerStageReasonsOfTheSearch(t *testing.T) {
	// Fixed only by a release outside what composer.json requires.
	f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
		p.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "~1.0.0", "l/lib", "^2.0"), req("t/test", "*"))
		extra["a/a"] = []PackagistRelease{prel("1.0.1", "php", ">=8.0", "b/b", "^1.0"), prel("1.1.0", "php", ">=8.0", "b/b", "^1.0")}
	})
	f.vulns["a/a 1.0.1"] = []string{"CVE-A"}
	it, _ := f.selectTargets()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerFixOutsideRequirement, "composer.json requires a/a ~1.0.0")
	// The PHP of the project the plan recorded is the one the search uses.
	f = newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
		extra["a/a"] = []PackagistRelease{prel("1.0.1", "php", ">=8.0", "b/b", "^1.0"), prel("1.0.2", "php", ">=8.4", "b/b", "^1.0")}
	})
	it, _ = f.selectTargets()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerFixPHPUnsatisfied, "the PHP of the project is 8.3.12 (from image)")
	// A Flex range of the plan's record reaches the search.
	f = newAFlow(t, nil)
	f.item.Composer.FlexRequire = "not a range^^"
	if got := f.run(); got.Category != CategoryFailed || got.Reason != ReasonUpdateInputInvalid || !strings.Contains(got.Detail, "extra.symfony.require") {
		t.Errorf("a Flex range that is not read: %s %s (%s)", got.Category, got.Reason, got.Detail)
	}
}

func TestComposerStageScanFailures(t *testing.T) {
	f := newAFlow(t, nil)
	f.fs.fn = func(int, map[string][]byte) (scanner.FSScan, error) {
		return scanner.FSScan{}, errors.New("trivy crashed")
	}
	it := f.run()
	if it.Category != CategoryFailed || it.Reason != ReasonSourceScanFailed || !strings.Contains(it.Detail, "trivy crashed") {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := f.pkg(it, "a/a"); p.Action != ActionManual || p.Reason != ReasonSourceScanFailed || p.SelectionLowerBound != "" {
		t.Errorf("a/a = %+v", p)
	}
	// The scan conditions differ from the cycle's.
	f = newAFlow(t, nil)
	f.fs.fn = func(int, map[string][]byte) (scanner.FSScan, error) {
		return scanner.FSScan{}, scanner.ErrConditionsDiffer
	}
	if it := f.run(); it.Category != CategoryNotComparable || it.Reason != ReasonConditionsDiffer {
		t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// A scan whose log held a warning: the versions are not relied on.
	f = newAFlow(t, nil)
	inner := f.fs.fn
	f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
		s, err := inner(n, files)
		s.Warned = true
		return s, err
	}
	it = f.run()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerFixSearchIncomplete, "problem comparing versions")
}

// --- what the item needs ---

func TestComposerStageInputs(t *testing.T) {
	t.Run("the lock is not the blob the plan read", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.gh.files["ex/app/svc/composer.lock"] += " \n"
		it := f.run()
		if it.Category != CategoryFailed || it.Reason != ReasonSourceChanged || !strings.Contains(it.Detail, "svc/composer.lock") {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		if len(f.idx.metaCalls) != 0 || len(f.fs.opts) != 0 {
			t.Errorf("work was done on a changed source: %v %d", f.idx.metaCalls, len(f.fs.opts))
		}
	})
	t.Run("composer.json is not the blob the plan read", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.gh.files["ex/app/svc/composer.json"] += "\n\n"
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonSourceChanged || !strings.Contains(it.Detail, "svc/composer.json") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a file the plan did not record", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Source.Files = f.item.Source.Files[:1]
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "records no") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("no commit recorded", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Source.CommitSHA = ""
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a file that cannot be read", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.gh.readErr["ex/app/svc/composer.lock"] = errors.New("boom")
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonSourceReadFailed {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("no Packagist client", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.cfg.Packagist = nil
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "Packagist") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("no record of the project", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Composer = nil
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a PHP that is not a version", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Composer.PHPVersion = "8.x"
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "PHP version") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a package the lock does not hold", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Packages[0].Installed = "9.9.9"
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "does not hold") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a package with no vulnerability", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Packages[0].CVEs = nil
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "no vulnerability") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a package to update twice", func(t *testing.T) {
		f := newAFlow(t, nil)
		f.item.Packages = append(f.item.Packages, f.item.Packages[0])
		f.item.Packages[len(f.item.Packages)-1].Name = "A/A"
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonUpdateInputInvalid || !strings.Contains(it.Detail, "twice") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
}

// --- cooldown ---

func TestComposerStageCooldown(t *testing.T) {
	cool := func(period string) func(p *phpProject, extra map[string][]PackagistRelease) {
		return func(p *phpProject, extra map[string][]PackagistRelease) {
			p.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), `"config":{"policy":{"cooldown":{"period":"`+period+`"}}}`)
		}
	}
	published := func(version string, at time.Time) PackagistRelease {
		r := prel(version, "php", ">=8.0", "b/b", "^1.0")
		r.Published = at
		return r
	}

	t.Run("a target inside the cooldown puts the item off until it is out", func(t *testing.T) {
		f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
			cool("3 days")(p, extra)
			extra["a/a"] = []PackagistRelease{published("1.0.1", phpNow.Add(-90*24*time.Hour)), published("1.0.2", phpNow.Add(-24*time.Hour))}
		})
		it := f.run()
		wantRetry := phpNow.Add(-24 * time.Hour).Add(3 * 24 * time.Hour)
		if it.Category != CategoryDeferred || it.Reason != ReasonReleaseTooNew || it.RetryAfter == nil || !it.RetryAfter.Equal(wantRetry) {
			t.Fatalf("item = %s %s (%s) retry %v, want %v", it.Category, it.Reason, it.Detail, it.RetryAfter, wantRetry)
		}
		for _, want := range []string{"a/a 1.0.2", "3 days", wantRetry.Format(time.RFC3339)} {
			if !strings.Contains(it.Detail, want) {
				t.Errorf("detail %q lacks %q", it.Detail, want)
			}
		}
		if w := it.waitIntent; w == nil || w.Kind != releaseAgeWait || !w.RetryAfter.Equal(wantRetry) {
			t.Errorf("intent = %+v", w)
		}
		// The package is as planned: the target chosen for the wait is not kept.
		if p := f.pkg(it, "a/a"); p.Action != ActionUpdate || p.SelectionLowerBound != "" {
			t.Errorf("a/a = %+v", p)
		}
	})
	t.Run("the latest of the targets sets the time, and the others keep their reasons", func(t *testing.T) {
		p, extra := aProject()
		extra["b/b"] = []PackagistRelease{func() PackagistRelease { r := prel("1.2.1"); r.Published = phpNow.Add(-2 * time.Hour); return r }()}
		extra["a/a"] = []PackagistRelease{published("1.0.1", phpNow.Add(-90*24*time.Hour)), published("1.0.2", phpNow.Add(-3*time.Hour))}
		p.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), `"config":{"policy":{"cooldown":{"period":"4 hours"}}}`)
		f := newPHPFlow(t, p, extra, composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"), composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"), composerFinding("CVE-L", "l/lib", "2.1.0", "2.1.1"))
		f.vulns = map[string][]string{"a/a 1.0.0": {"CVE-A"}, "a/a 1.0.1": {"CVE-A"}, "b/b 1.2.0": {"CVE-B"}, "l/lib v2.1.0": {"CVE-L"}}
		it := f.run()
		wantRetry := phpNow.Add(-2 * time.Hour).Add(4 * time.Hour)
		if it.Category != CategoryDeferred || it.RetryAfter == nil || !it.RetryAfter.Equal(wantRetry) {
			t.Fatalf("item = %s %s (%s) retry %v", it.Category, it.Reason, it.Detail, it.RetryAfter)
		}
		if !strings.Contains(it.Detail, "4 hours") || !strings.Contains(it.Detail, "a/a 1.0.2") || !strings.Contains(it.Detail, "b/b 1.2.1") {
			t.Errorf("detail = %s", it.Detail)
		}
		// l/lib has nothing above it and keeps its reason while the item waits.
		wantComposerPkgManual(t, f.pkg(it, "l/lib"), ReasonComposerFixNotFound, "")
		for _, n := range []string{"a/a", "b/b"} {
			if p := f.pkg(it, n); p.Action != ActionUpdate || p.SelectionLowerBound != "" {
				t.Errorf("%s = %+v", n, p)
			}
		}
	})
	t.Run("a target published exactly a period ago goes on", func(t *testing.T) {
		f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
			cool("3 days")(p, extra)
			extra["a/a"] = []PackagistRelease{published("1.0.1", phpNow.Add(-90*24*time.Hour)), published("1.0.2", phpNow.Add(-3*24*time.Hour))}
		})
		f.containerReturns(map[string]string{"a/a": "1.0.2"}, nil)
		it := f.run()
		if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		if it.RetryAfter != nil || (it.waitIntent != nil && !it.waitIntent.Clear) {
			t.Errorf("wait = %+v %v", it.waitIntent, it.RetryAfter)
		}
	})
	t.Run("a version with no time of publication is not taken", func(t *testing.T) {
		f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
			cool("3 days")(p, extra)
			noTime := published("1.0.1", time.Time{})
			noTime.PublishedOK = false
			extra["a/a"] = []PackagistRelease{noTime, published("1.0.2", phpNow.Add(-90*24*time.Hour))}
		})
		it := f.run()
		wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerFixSearchIncomplete, "no time of publication for a/a 1.0.1")
		if it.Category != CategoryManual {
			t.Errorf("item = %s %s", it.Category, it.Reason)
		}
	})
	t.Run("without a cooldown the time is not looked at", func(t *testing.T) {
		f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
			extra["a/a"] = []PackagistRelease{published("1.0.1", phpNow.Add(-time.Minute)), published("1.0.2", phpNow.Add(-time.Minute))}
		})
		it, fail := f.selectTargets()
		if fail != nil || f.pkg(it, "a/a").SelectionLowerBound != "1.0.2" {
			t.Errorf("failure %+v, a/a %+v", fail, f.pkg(it, "a/a"))
		}
	})
}

// --- names are compared in lower case ---

func TestComposerOriginIgnoresTheCaseOfNames(t *testing.T) {
	l := func(kv ...string) []composerLink { return linksOf(kv) }
	if !sameComposerLinks(l("X/X", "1", "y/Y", "2"), l("x/x", "1", "Y/y", "2"), "a/a", false) {
		t.Error("names of another case are not the same")
	}
	if sameComposerLinks(l("X/X", "1"), l("x/x", "2"), "a/a", false) {
		t.Error("another constraint is the same")
	}
	// The same name in two cases is a name twice.
	if sameComposerLinks(l("X/X", "1", "x/x", "1"), l("x/x", "1"), "a/a", false) {
		t.Error("a name in two cases is one")
	}
	// The package's own name is left out in whatever case it is written.
	if !sameComposerLinks(l("A/A", "self.version"), nil, "a/a", true) || !sameComposerLinks(nil, l("a/a", "1"), "A/A", true) {
		t.Error("the package itself is not left out")
	}
	if sameComposerLinks(l("A/A", "1"), nil, "a/a", false) {
		t.Error("the package itself is left out when it is not asked")
	}

	// A lock entry that writes its links in another case than Packagist does.
	s := &composerSource{"git", "u", "r"}
	p := &composerPackage{Name: "a/a", Version: "1.0.0", Source: s, Require: l("B/B", "^1"), Replace: l("O/O", "1")}
	rel := PackagistRelease{Version: "1.0.0", Source: s, Require: l("b/b", "^1"), Replace: l("o/o", "1", "a/a", "self.version")}
	got, why := composerOriginOf(p, mustVer(t, "1.0.0"), &PackagistMetadata{Name: "a/a", Releases: []PackagistRelease{rel}})
	if got != composerEntryPackagist || why != "" {
		t.Errorf("origin = %d (%s)", got, why)
	}
	rel.Replace = l("o/o", "1", "A/A", "self.version")
	if got, why = composerOriginOf(p, mustVer(t, "1.0.0"), &PackagistMetadata{Name: "a/a", Releases: []PackagistRelease{rel}}); got != composerEntryPackagist {
		t.Errorf("a replace of itself in another case: %d (%s)", got, why)
	}
}

// --- what is kept when the stage fails ---

func twoPackageFlow(t *testing.T) *phpFlow {
	p, extra := aProject()
	extra["b/b"] = []PackagistRelease{prel("1.2.1")}
	f := newPHPFlow(t, p, extra, composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"), composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"))
	f.vulns = map[string][]string{"a/a 1.0.0": {"CVE-A"}, "a/a 1.0.1": {"CVE-A"}, "b/b 1.2.0": {"CVE-B"}}
	return f
}

func TestComposerStageFailureKeepsWhatWasLeftToAPerson(t *testing.T) {
	// a/a is not at Packagist; the metadata of b/b cannot be fetched.
	f := twoPackageFlow(t)
	delete(f.idx.metas, "a/a")
	f.idx.errs = map[string]error{"b/b": errors.New("connection reset")}
	it := f.run()
	if it.Category != CategoryFailed || it.Reason != ReasonDistributionLookup || !strings.Contains(it.Detail, "the Packagist metadata of b/b") {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "Packagist has no package named a/a")
	if p := f.pkg(it, "b/b"); p.Action != ActionManual || p.Reason != ReasonDistributionLookup {
		t.Errorf("b/b = %+v", p)
	}

	// The same when the scan fails after a package was left to a person.
	f = twoPackageFlow(t)
	delete(f.idx.metas, "a/a")
	f.fs.fn = func(int, map[string][]byte) (scanner.FSScan, error) {
		return scanner.FSScan{}, errors.New("trivy crashed")
	}
	it = f.run()
	if it.Category != CategoryFailed || it.Reason != ReasonSourceScanFailed {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "Packagist has no package named a/a")
	if p := f.pkg(it, "b/b"); p.Reason != ReasonSourceScanFailed {
		t.Errorf("b/b = %+v", p)
	}

	// And when the list of malware cannot be read.
	f = twoPackageFlow(t)
	delete(f.idx.metas, "a/a")
	f.idx.malwareErr = fmt.Errorf("x: %w", errPackagistUnreadable)
	it = f.run()
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "Packagist has no package named a/a")
	wantComposerPkgManual(t, f.pkg(it, "b/b"), ReasonComposerFixSearchIncomplete, "malware")
}

func TestComposerStageMalwareListKinds(t *testing.T) {
	// The form that cannot be read is left to a person, the failure to reach
	// Packagist is a failure of the lookup.
	f := newAFlow(t, nil)
	f.idx.malwareErr = fmt.Errorf("the list of flagged versions: %w: bad", errPackagistUnreadable)
	it := f.run()
	if it.Category != CategoryManual || it.Reason != ReasonComposerFixSearchIncomplete {
		t.Errorf("unreadable: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	f = newAFlow(t, nil)
	f.idx.malwareErr = errors.New("dial tcp: i/o timeout")
	it = f.run()
	if it.Category != CategoryFailed || it.Reason != ReasonDistributionLookup || !strings.Contains(it.Detail, "malware") {
		t.Errorf("network: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := f.pkg(it, "a/a"); p.Action != ActionManual || p.Reason != ReasonDistributionLookup {
		t.Errorf("a/a = %+v", p)
	}
	// An expired deadline is a deferral, not a failure.
	f = newAFlow(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	f.idx.malwareErr = errors.New("context canceled")
	cancel()
	plan := &Plan{LanguageItems: []LanguageItem{f.item}}
	f.updater().Run(ctx, plan)
	if got := plan.LanguageItems[0]; got.Category != CategoryDeferred {
		t.Errorf("cancelled: %s %s (%s)", got.Category, got.Reason, got.Detail)
	}
}
