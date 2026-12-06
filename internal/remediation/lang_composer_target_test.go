package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// --- a fake scanner and Packagist metadata ---

// fakeComposerScan stands for the scanner: the vulnerabilities of a package
// at a version come from vulns ("name version"), and a result can be altered
// by run number and directory.
type fakeComposerScan struct {
	t      *testing.T
	vulns  map[string][]string
	warn   func(run int) bool
	tamper func(run int, dir string, t *gemScanTarget) (drop bool)
	err    error
	// names[run] is "name version" of each file of the run, in order.
	names [][]string
}

func (f *fakeComposerScan) scan(ctx context.Context, files []composerScanFile) (gemScanResult, error) {
	if f.err != nil {
		return gemScanResult{}, f.err
	}
	run := len(f.names)
	if len(files) > maxComposerScanFiles {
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
		var lock struct {
			Packages []struct{ Name, Version string }
		}
		if err := json.Unmarshal(file.Content, &lock); err != nil || len(lock.Packages) != 1 {
			f.t.Fatalf("run %d: %s is not a lockfile of one package: %v %s", run, file.Dir, err, file.Content)
		}
		p := lock.Packages[0]
		names = append(names, p.Name+" "+p.Version)
		t := gemScanTarget{Target: composerScanTargetOf(file.Dir), Type: typeComposer, Packages: []gemScanPackage{{p.Name, p.Version}}, VulnIDs: f.vulns[p.Name+" "+p.Version]}
		if f.tamper != nil && f.tamper(run, file.Dir, &t) {
			continue
		}
		res.Targets = append(res.Targets, t)
	}
	f.names = append(f.names, names)
	res.Warned = f.warn != nil && f.warn(run)
	return res, nil
}

func (f *fakeComposerScan) candidatesScanned() int {
	n := 0
	for _, names := range f.names {
		n += len(names)
	}
	return n
}

// prel is a release of a package as Packagist lists it.
func prel(version string, require ...string) PackagistRelease {
	r := PackagistRelease{Version: version, Type: "library", Published: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), PublishedOK: true}
	r.Require = linksOf(require)
	return r
}

func linksOf(kv []string) []composerLink {
	var out []composerLink
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, composerLink{kv[i], kv[i+1]})
	}
	return out
}

func (r PackagistRelease) conflicting(kv ...string) PackagistRelease {
	r.Conflict = linksOf(kv)
	return r
}
func (r PackagistRelease) replacing(kv ...string) PackagistRelease {
	r.Replace = linksOf(kv)
	return r
}
func (r PackagistRelease) providing(kv ...string) PackagistRelease {
	r.Provide = linksOf(kv)
	return r
}

func releasesOf(versions ...string) []PackagistRelease {
	var out []PackagistRelease
	for _, v := range versions {
		out = append(out, prel(v))
	}
	return out
}

func metaOf(name string, rels ...PackagistRelease) *PackagistMetadata {
	return &PackagistMetadata{Name: name, Releases: rels}
}

// targetCase is a search: a lock and composer.json, what Packagist lists, and
// what the scanner reports.
type targetCase struct {
	t        *testing.T
	manifest string
	pkgs     []*cpkg
	php      string
	flex     string
	malware  PackagistMalware
	// metas are by package name; inputs by package name too, as name and the
	// vulnerabilities of the installed version.
	metas    map[string]*PackagistMetadata
	inputs   [][]string
	scan     *fakeComposerScan
	cooldown bool
}

func newTargetCase(t *testing.T, manifest string, pkgs ...*cpkg) *targetCase {
	return &targetCase{t: t, manifest: manifest, pkgs: pkgs, php: "8.3.0", metas: map[string]*PackagistMetadata{},
		scan: &fakeComposerScan{t: t, vulns: map[string][]string{}}}
}

// target asks for the package named, whose vulnerabilities are ids (set for
// the installed version in the scan too).
func (c *targetCase) target(name string, ids []string, rels ...PackagistRelease) *targetCase {
	c.metas[name] = metaOf(name, rels...)
	c.inputs = append(c.inputs, append([]string{name}, ids...))
	for _, p := range c.pkgs {
		if p.name == name {
			c.scan.vulns[name+" "+p.version] = ids
		}
	}
	return c
}

// dirty makes the scan show the vulnerabilities at the versions.
func (c *targetCase) dirty(name string, ids []string, versions ...string) *targetCase {
	for _, v := range versions {
		c.scan.vulns[name+" "+v] = ids
	}
	return c
}

func (c *targetCase) graph() *composerGraph {
	c.t.Helper()
	return graphFrom(c.t, c.manifest, c.pkgs...)
}

func (c *targetCase) env() composerTargetEnv {
	c.t.Helper()
	env := composerTargetEnv{Graph: c.graph(), PHP: mustVer(c.t, c.php), PHPText: c.php, PHPFrom: "image", Malware: c.malware, RequirePublished: c.cooldown}
	if c.flex != "" {
		var ok bool
		env.Flex, ok = parseFlexRequire(c.flex)
		if !ok {
			c.t.Fatalf("flex %q", c.flex)
		}
		env.HasFlex, env.FlexText = true, c.flex
	}
	return env
}

func (c *targetCase) in() []composerTargetInput {
	var out []composerTargetInput
	for _, in := range c.inputs {
		name := in[0]
		var installed string
		for _, p := range c.pkgs {
			if p.name == name {
				installed = p.version
			}
		}
		out = append(out, composerTargetInput{Name: name, Installed: installed, VulnIDs: in[1:], Meta: c.metas[name]})
	}
	return out
}

func (c *targetCase) run() map[string]composerTargetOutcome {
	c.t.Helper()
	outs, err := selectComposerTargets(context.Background(), c.in(), c.env(), c.scan.scan)
	if err != nil {
		c.t.Fatalf("search: %v", err)
	}
	m := map[string]composerTargetOutcome{}
	for _, o := range outs {
		m[o.Name] = o
	}
	return m
}

func wantTarget(t *testing.T, o composerTargetOutcome, version string) {
	t.Helper()
	if o.Reason != "" || o.Version != version || o.Release.Version != version {
		t.Errorf("%s = %q (release %q), reason %s (%s); want %s", o.Name, o.Version, o.Release.Version, o.Reason, o.Detail, version)
	}
}

func wantNoTarget(t *testing.T, o composerTargetOutcome, reason Reason, detail string) {
	t.Helper()
	if o.Reason != reason || o.Version != "" || !strings.Contains(o.Detail, detail) {
		t.Errorf("%s = %q, reason %s (%s); want %s containing %q", o.Name, o.Version, o.Reason, o.Detail, reason, detail)
	}
}

var idsV1 = []string{"V1"}

// oneLock is a project of a/a at 1.0.0, required by composer.json at
// requirement, with the findings of V1 on it.
func oneLock(t *testing.T, requirement string, rels ...PackagistRelease) *targetCase {
	manifest := composerJSONText("me/app", req("a/a", requirement), nil)
	c := newTargetCase(t, manifest, cp("a/a", "1.0.0"))
	return c.target("a/a", idsV1, rels...)
}

func TestComposerCandidateLock(t *testing.T) {
	got, err := composerCandidateLock("a/a", "1.0.0")
	if err != nil || string(got) != `{"packages":[{"name":"a/a","version":"1.0.0"}]}` {
		t.Errorf("lock = %s %v", got, err)
	}
	// The lock is one the lock parser reads, with the one package and no more.
	var back struct {
		Packages []struct{ Name, Version string }
	}
	if err := json.Unmarshal(got, &back); err != nil || len(back.Packages) != 1 {
		t.Errorf("round trip: %v", err)
	}
	// A name or version is written as JSON, whatever it holds.
	got, err = composerCandidateLock(`a"b`, "1\n")
	if err != nil || !json.Valid(got) {
		t.Errorf("odd text: %s %v", got, err)
	}
}

func TestComposerTargetLowestClean(t *testing.T) {
	c := oneLock(t, "^1.0", releasesOf("1.0.0", "1.0.1", "v1.0.2", "1.0.3", "1.1.0", "2.0.0")...)
	c.dirty("a/a", idsV1, "1.0.1")
	out := c.run()
	// The lowest release the scanner shows nothing for, as Packagist writes it.
	wantTarget(t, out["a/a"], "v1.0.2")
	if out["a/a"].Checked < 2 {
		t.Errorf("checked = %d", out["a/a"].Checked)
	}
	// The scan holds the installed version as the control, then the
	// candidates of the series in order (those of another series are not
	// scanned), several to a scan.
	if len(c.scan.names) != 1 || strings.Join(c.scan.names[0], ",") != "a/a 1.0.0,a/a 1.0.1,a/a v1.0.2,a/a 1.0.3,a/a 1.1.0" {
		t.Errorf("scans = %v", c.scan.names)
	}

	// A fix of the same ID left in a version, or another one that comes in
	// with it, both leave the version out.
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2", "1.0.3")...)
	c.dirty("a/a", idsV1, "1.0.1").dirty("a/a", []string{"V9"}, "1.0.2")
	wantTarget(t, c.run()["a/a"], "1.0.3")

	// Versions at or below the installed one, pre-releases and patch releases
	// are not candidates.
	c = oneLock(t, "*", releasesOf("0.9.0", "1.0.0", "1.0.1-RC1", "1.0.1-beta2", "1.0.1-patch1", "1.0.1.1-dev", "1.0.2")...)
	wantTarget(t, c.run()["a/a"], "1.0.2")
	if strings.Join(c.scan.names[0], ",") != "a/a 1.0.0,a/a 1.0.2" {
		t.Errorf("scans = %v", c.scan.names)
	}

	// A release that is a branch name or not a version is left out.
	c = oneLock(t, "*", releasesOf("dev-main", "not a version", "1.0.1")...)
	wantTarget(t, c.run()["a/a"], "1.0.1")
}

func TestComposerTargetPackagistFlags(t *testing.T) {
	// A security advisory of Packagist leaves a version out.
	c := oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2", "1.0.3")...)
	c.metas["a/a"].Advisories = []PackagistAdvisory{{"PKSA-1", ">=1.0.1,<1.0.3"}}
	wantTarget(t, c.run()["a/a"], "1.0.3")
	if strings.Join(c.scan.names[0], ",") != "a/a 1.0.0,a/a 1.0.3" {
		t.Errorf("a version with an advisory was scanned: %v", c.scan.names)
	}

	// So does a flag of malware, by the version or for all of them.
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2", "1.0.3")...)
	c.malware = PackagistMalware{"a/a": "1.0.1|v1.0.2"}
	wantTarget(t, c.run()["a/a"], "1.0.3")
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2")...)
	c.malware = PackagistMalware{"a/a": "*"}
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixNotFound, "none of the 0 versions checked")

	// An advisory whose range is not read: whether the version can be used is
	// not known, and the search is not finished, since the version might be the
	// lowest.
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2")...)
	c.metas["a/a"].Advisories = []PackagistAdvisory{{"PKSA-2", "not a range^^"}}
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "what Packagist lists against a/a 1.0.1 could not be read")
	// A malware entry that is not read is the same.
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2")...)
	c.malware = PackagistMalware{"a/a": "1.0.9|garbage^"}
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "could not be read")
	// A version that is already left out for a flag is not unjudged because of
	// another range that is not read.
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2")...)
	c.metas["a/a"].Advisories = []PackagistAdvisory{{"PKSA-3", ">=1.0.1,<1.0.2"}, {"PKSA-4", "garbage^^"}}
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "a/a 1.0.2")
}

func TestComposerTargetReasons(t *testing.T) {
	// A fixed version outside what composer.json requires.
	c := oneLock(t, "~1.0.0", releasesOf("1.0.1", "1.1.0")...)
	c.dirty("a/a", idsV1, "1.0.1")
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixOutsideRequirement, "composer.json requires a/a ~1.0.0")
	// A conflict of composer.json is the same reason.
	c = newTargetCase(t, `{"name":"me/app","require":{"a/a":"*"},"conflict":{"a/a":">=1.1"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, releasesOf("1.0.1", "1.1.0")...).dirty("a/a", idsV1, "1.0.1")
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixOutsideRequirement, "composer.json declares a conflict with a/a >=1.1")
	// A requirement that is not compared is too.
	c = oneLock(t, "dev-main as 1.0", releasesOf("1.0.1")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixOutsideRequirement, "not compared")

	// The requirement composer.json has for a name the version stands for.
	c = newTargetCase(t, `{"name":"me/app","require":{"a/a":"*"},"conflict":{"old/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").replacing("old/a", "self.version"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixOutsideRequirement, "which a/a 1.0.1 stands for")

	// A package that stays and cannot be installed beside the fixed version.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0").req("a/a", "<1.1"))
	c.target("a/a", idsV1, releasesOf("1.0.1", "1.1.0")...).dirty("a/a", idsV1, "1.0.1")
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "x/x 1.0.0 requires a/a <1.1")
	// The fixed version requires what the lock holds at another version.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1", "x/x", "^2.0")).dirty("a/a", idsV1)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "requires x/x ^2.0, and x/x stays at 1.0.0")
	// The fixed version conflicts with it, and a package that stays conflicts
	// with the fixed version.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").conflicting("x/x", "<2"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "declares a conflict with x/x <2, and x/x stays at 1.0.0")
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0").conf("a/a", ">=1.0.1"))
	c.target("a/a", idsV1, releasesOf("1.0.1")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "x/x 1.0.0 declares a conflict with a/a >=1.0.1")
	// A package that stays holds a name the fixed version replaces.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").replacing("x/x", "self.version"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "a/a 1.0.1 replaces x/x")

	// The project's PHP.
	c = oneLock(t, "^1.0", prel("1.0.1", "php", ">=8.5"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixPHPUnsatisfied, "a/a 1.0.1 requires php >=8.5, and the PHP of the project is 8.3.0 (from image)")
	c = oneLock(t, "^1.0", prel("1.0.1").conflicting("php", "<8.4"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixPHPUnsatisfied, "conflicts with php <8.4")
	// A requirement on a build of PHP that nothing of the project asks for is
	// not known to be met.
	c = oneLock(t, "^1.0", prel("1.0.1", "php-64bit", ">=8"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixPHPUnsatisfied, "php-64bit, which nothing the project has installed requires")
	c = oneLock(t, "^1.0", prel("1.0.1", "hhvm", "*"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixPHPUnsatisfied, "hhvm")
	// When the project asks for it itself, it is met.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "php-64bit", "*"), nil), cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1", "php-64bit", ">=8"))
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// Extensions are not PHP names.
	c = oneLock(t, "^1.0", prel("1.0.1", "ext-json", "*", "php", ">=8.0"))
	wantTarget(t, c.run()["a/a"], "1.0.1")

	// A version of another series only.
	c = oneLock(t, "*", releasesOf("1.0.1", "2.0.0")...)
	c.dirty("a/a", idsV1, "1.0.1")
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixInOtherSeries, "a/a 2.0.0 clears V1, but it is not in the series of 1.0.0")

	// The range extra.symfony.require holds the symfony packages to.
	c = newTargetCase(t, composerJSONText("me/app", req("symfony/routing", "*"), nil), cp("symfony/routing", "v6.4.1"))
	c.flex = "6.4.*"
	c.target("symfony/routing", idsV1, releasesOf("v6.4.2", "v6.5.0")...).dirty("symfony/routing", idsV1, "v6.4.2")
	wantNoTarget(t, c.run()["symfony/routing"], ReasonComposerFixOutsideRequirement, "extra.symfony.require of composer.json (6.4.*)")
	// Only the symfony packages are held.
	c = newTargetCase(t, composerJSONText("me/app", req("other/routing", "*"), nil), cp("other/routing", "v6.4.1"))
	c.flex = "6.4.*"
	c.target("other/routing", idsV1, releasesOf("v6.5.0")...)
	wantTarget(t, c.run()["other/routing"], "v6.5.0")

	// Nothing is clean.
	c = oneLock(t, "^1.0", releasesOf("1.0.1", "1.0.2")...)
	c.dirty("a/a", idsV1, "1.0.1", "1.0.2")
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixNotFound, "none of the 2 versions checked of a/a above 1.0.0")
	// No release above the installed one at all.
	c = oneLock(t, "^1.0", releasesOf("0.9.0", "1.0.0")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixNotFound, "none of the 0 versions")
	if len(c.scan.names) != 0 {
		t.Errorf("a scan was made with nothing to scan: %v", c.scan.names)
	}
}

// A version that fails several conditions is reported by the first of: what
// composer.json requires, the packages that stay, the project's PHP, the
// series, the Flex range.
func TestComposerTargetReasonPriority(t *testing.T) {
	// requirement and PHP
	c := oneLock(t, "<1.0.1", prel("1.0.1", "php", ">=9"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixOutsideRequirement, "composer.json requires")
	// the packages that stay, and PHP
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0").req("a/a", "<1.0.1"))
	c.target("a/a", idsV1, prel("1.0.1", "php", ">=9"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "x/x 1.0.0 requires a/a <1.0.1")
	// PHP and the series
	c = oneLock(t, "*", prel("2.0.0", "php", ">=9"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixPHPUnsatisfied, "php >=9")
	// the series and Flex
	c = newTargetCase(t, composerJSONText("me/app", req("symfony/routing", "*"), nil), cp("symfony/routing", "v6.4.1"))
	c.flex = "6.4.*"
	c.target("symfony/routing", idsV1, releasesOf("v7.0.0")...)
	wantNoTarget(t, c.run()["symfony/routing"], ReasonComposerFixInOtherSeries, "series")
	// The lowest clean release among those that fail is the one reported.
	c = oneLock(t, "<1.1", prel("1.0.1", "php", ">=9"), prel("1.1.0"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixPHPUnsatisfied, "a/a 1.0.1 clears V1")
}

// The packages the update moves along are not held back by what they were at.
func TestComposerTargetWhatMoves(t *testing.T) {
	// d/d is a dependency of a/a that composer.json does not ask for itself:
	// the update moves it, so a requirement on it that the lock does not meet
	// is no obstacle.
	pkgs := func() []*cpkg {
		return []*cpkg{cp("a/a", "1.0.0").req("d/d", "^1.0"), cp("d/d", "1.0.0")}
	}
	rels := []PackagistRelease{prel("1.0.1", "d/d", "^2.0"), prel("1.0.2")}
	c := newTargetCase(t, composerJSONText("me/app", req("a/a", "*"), nil), pkgs()...)
	c.target("a/a", idsV1, rels...)
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// When composer.json requires it, it does not move.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "d/d", "^1.0"), nil), pkgs()...)
	c.target("a/a", idsV1, rels...)
	wantTarget(t, c.run()["a/a"], "1.0.2")
	// A dependency of the candidate itself is moved too, when composer.json
	// does not require it.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*"), nil), cp("a/a", "1.0.0"), cp("d/d", "1.0.0").req("a/a", "*"))
	c.target("a/a", idsV1, prel("1.0.1", "d/d", "^2.0"))
	if o := c.run()["a/a"]; o.Reason != "" {
		t.Errorf("a/a = %+v", o)
	}
	// A package that requires the target and is not moved holds it back; one
	// that is moved does not.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0").req("a/a", "<1.0.1"))
	c.target("a/a", idsV1, releasesOf("1.0.1")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "x/x 1.0.0 requires a/a")
	c = newTargetCase(t, composerJSONText("me/app", req("x/x", "*"), nil), cp("a/a", "1.0.0").req("x/x", "*"), cp("x/x", "1.0.0").req("a/a", "<1.0.1"))
	c.target("a/a", idsV1, releasesOf("1.0.1")...)
	// x/x is required by the root, so it stays.
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "x/x 1.0.0 requires a/a")
	// A requirement that is not compared of a package that stays is an
	// obstacle, as is a branch.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "1.0.0").req("a/a", "dev-main as 1.0"))
	c.target("a/a", idsV1, releasesOf("1.0.1")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "a requirement that is not compared")
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0"), cp("x/x", "dev-main"))
	c.target("a/a", idsV1, prel("1.0.1", "x/x", "^1.0"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "stays at the branch dev-main")
	// A name the installed version replaces and a package that stays relies on.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0").repl("o/old", "self.version"), cp("x/x", "1.0.0").req("o/old", "^1.0"))
	c.target("a/a", idsV1, releasesOf("1.0.1")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "requires o/old ^1.0, which a/a 1.0.0 stands for")
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil), cp("a/a", "1.0.0").repl("o/old", "self.version"), cp("x/x", "1.0.0").req("o/old", "^1.0"))
	c.target("a/a", idsV1, prel("1.0.1").replacing("o/old", "self.version"))
	wantTarget(t, c.run()["a/a"], "1.0.1")
}

func TestComposerTargetRootPackage(t *testing.T) {
	// The fixed version requires the root package, which composer.json gives a
	// version of.
	rels := func() []PackagistRelease { return []PackagistRelease{prel("1.0.1", "me/app", "^1.0")} }
	c := newTargetCase(t, `{"name":"me/app","version":"1.5.0","require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, rels()...)
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// The root's version is outside the range.
	c = newTargetCase(t, `{"name":"me/app","version":"2.5.0","require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, rels()...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "the root package, which stands for it, does not meet that")
	// No version for the root: it cannot be judged.
	c = newTargetCase(t, `{"name":"me/app","require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, rels()...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "composer.json states no version the root package can be compared by")
	// The name differs in case only.
	c = newTargetCase(t, `{"name":"Me/App","version":"1.5.0","require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, rels()...)
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// A name the root replaces, with self.version.
	c = newTargetCase(t, `{"name":"me/app","version":"1.5.0","replace":{"me/old":"self.version"},"require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1", "me/old", "^1.0"))
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// A conflict with the root's name.
	c = newTargetCase(t, `{"name":"me/app","version":"1.5.0","require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").conflicting("me/app", "<2"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "which the root package stands for")
	c = newTargetCase(t, `{"name":"me/app","require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").conflicting("me/app", "<2"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "states no version")
}

func TestComposerTargetCooldownNeedsATime(t *testing.T) {
	r := prel("1.0.1")
	r.PublishedOK, r.Published = false, time.Time{}
	c := oneLock(t, "*", r, prel("1.0.2"))
	// Without a cooldown the time does not matter.
	wantTarget(t, c.run()["a/a"], "1.0.1")
	c = oneLock(t, "*", r, prel("1.0.2"))
	c.cooldown = true
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "no time of publication for a/a 1.0.1")
	// A release above the one that is not known is not looked at either.
	c = oneLock(t, "*", prel("1.0.1"), r)
	c.cooldown = true
	wantTarget(t, c.run()["a/a"], "1.0.1")
}

func TestComposerTargetUnreadableDeclarations(t *testing.T) {
	// A release whose declarations are not in a form that is read cannot be
	// judged.
	bad := prel("1.0.1")
	bad.Require = []composerLink{{"x/x", "*"}, {"X/X", "^1"}}
	c := oneLock(t, "*", bad, prel("1.0.2"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "what a/a 1.0.1 declares could not be read")
	big := prel("1.0.1")
	big.Require = []composerLink{{"x/x", strings.Repeat("1", maxComposerConstraintLen+1)}}
	c = oneLock(t, "*", big)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "could not be read")
}

func TestComposerTargetScanDoubts(t *testing.T) {
	rels := func() []PackagistRelease { return releasesOf("1.0.1", "1.0.2") }
	// The scan of the installed version does not show what it has to: nothing
	// of that package is relied on.
	c := oneLock(t, "*", rels()...)
	c.scan.vulns["a/a 1.0.0"] = nil
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "did not show V1")
	// Part of the vulnerabilities is not enough.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*"), nil), cp("a/a", "1.0.0"))
	c.target("a/a", []string{"V1", "V2"}, rels()...)
	c.scan.vulns["a/a 1.0.0"] = []string{"V1"}
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "did not show V2")
	// A scan that warned.
	c = oneLock(t, "*", rels()...)
	c.scan.warn = func(int) bool { return true }
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "problem comparing versions")
	// Results of the wrong shape.
	for name, tamper := range map[string]func(run int, dir string, t *gemScanTarget) bool{
		"dropped":      func(run int, dir string, t *gemScanTarget) bool { return t.Packages[0].Version == "1.0.1" },
		"another type": func(run int, dir string, t *gemScanTarget) bool { t.Type = "npm"; return false },
		"two packages": func(run int, dir string, t *gemScanTarget) bool {
			t.Packages = append(t.Packages, gemScanPackage{"b/b", "1.0.0"})
			return false
		},
		"another name":    func(run int, dir string, t *gemScanTarget) bool { t.Packages[0].Name = "b/b"; return false },
		"another version": func(run int, dir string, t *gemScanTarget) bool { t.Packages[0].Version = "9.9.9"; return false },
		"another target":  func(run int, dir string, t *gemScanTarget) bool { t.Target = "x/composer.lock"; return false },
		"doubled": func(run int, dir string, t *gemScanTarget) bool {
			return false
		},
	} {
		c = oneLock(t, "*", rels()...)
		c.scan.tamper = tamper
		out := c.run()["a/a"]
		if name == "doubled" {
			wantTarget(t, out, "1.0.1")
			continue
		}
		if out.Reason != ReasonComposerFixSearchIncomplete || out.Version != "" {
			t.Errorf("%s: %s %q (%s)", name, out.Reason, out.Version, out.Detail)
		}
	}
	// A result of the control that is wrong spoils every version of the package.
	c = oneLock(t, "*", rels()...)
	c.scan.tamper = func(run int, dir string, t *gemScanTarget) bool { return dir == "c0" }
	if out := c.run()["a/a"]; out.Reason != ReasonComposerFixSearchIncomplete || !strings.Contains(out.Detail, "the installed version 1.0.0 of a/a") {
		t.Errorf("control dropped: %+v", out)
	}
	// A scan that cannot be made ends the search with its error.
	c = oneLock(t, "*", rels()...)
	c.scan.err = errors.New("scanner is gone")
	if _, err := selectComposerTargets(context.Background(), c.in(), c.env(), c.scan.scan); err == nil || !strings.Contains(err.Error(), "scanner is gone") {
		t.Errorf("scan error: %v", err)
	}
}

func TestComposerTargetInputs(t *testing.T) {
	c := oneLock(t, "*", releasesOf("1.0.1")...)
	env := c.env()
	run := func(in ...composerTargetInput) error {
		_, err := selectComposerTargets(context.Background(), in, env, c.scan.scan)
		return err
	}
	good := c.in()[0]
	if err := run(good); err != nil {
		t.Fatal(err)
	}
	noName, noVuln, noMeta := good, good, good
	noName.Name = "z/z"
	noVuln.VulnIDs = nil
	noMeta.Meta = nil
	for what, in := range map[string][]composerTargetInput{"a name the lock lacks": {noName}, "no vulnerability": {noVuln}, "no metadata": {noMeta}, "a name twice": {good, good}} {
		if err := run(in...); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	// More packages than are searched for together.
	var many []composerTargetInput
	for i := 0; i <= maxComposerTargets; i++ {
		many = append(many, good)
	}
	err := run(many...)
	var ue *UnsupportedError
	if !errors.As(err, &ue) || ue.Reason != ReasonComposerFixSearchIncomplete {
		t.Errorf("too many packages: %v", err)
	}
	// A cancelled context ends the search.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := selectComposerTargets(ctx, c.in(), env, c.scan.scan); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if got, err := selectComposerTargets(context.Background(), nil, env, c.scan.scan); err != nil || len(got) != 0 {
		t.Errorf("no packages: %v %v", got, err)
	}
}

// --- the targets fit each other ---

func TestComposerTargetsFitEachOther(t *testing.T) {
	manifest := composerJSONText("me/app", req("a/a", "*", "b/b", "^2.0"), nil)
	ids := []string{"V1"}
	lock := func() []*cpkg { return []*cpkg{cp("a/a", "1.0.0"), cp("b/b", "2.0.0")} }

	// a/a's fixed version requires b/b above the one chosen for it: b/b goes
	// up to the lowest clean release that fits.
	c := newTargetCase(t, manifest, lock()...)
	c.target("a/a", ids, prel("1.0.1", "b/b", "^2.1"))
	c.target("b/b", ids, releasesOf("2.0.1", "2.1.0", "2.1.1", "2.2.0")...)
	c.dirty("b/b", ids, "2.1.0")
	out := c.run()
	wantTarget(t, out["a/a"], "1.0.1")
	wantTarget(t, out["b/b"], "2.1.1")

	// b/b has no such release: a/a is left to a person, and b/b keeps its own.
	c = newTargetCase(t, manifest, lock()...)
	c.target("a/a", ids, prel("1.0.1", "b/b", "^2.5"))
	c.target("b/b", ids, releasesOf("2.0.1", "2.1.0")...)
	out = c.run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "no fixed version of b/b that the update can take fits (it is taken to 2.0.1)")
	wantTarget(t, out["b/b"], "2.0.1")

	// The release above is outside what composer.json requires of b/b.
	c = newTargetCase(t, composerJSONText("me/app", req("a/a", "*", "b/b", "~2.0.0"), nil), lock()...)
	c.target("a/a", ids, prel("1.0.1", "b/b", "^2.1"))
	c.target("b/b", ids, releasesOf("2.0.1", "2.1.0")...)
	out = c.run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "no fixed version of b/b")
	wantTarget(t, out["b/b"], "2.0.1")

	// a/a's fixed version conflicts with the release chosen for b/b.
	c = newTargetCase(t, manifest, lock()...)
	c.target("a/a", ids, prel("1.0.1").conflicting("b/b", "<2.1"))
	c.target("b/b", ids, releasesOf("2.0.1", "2.1.0")...)
	out = c.run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "declares a conflict with b/b <2.1, and b/b is taken to 2.0.1")
	wantTarget(t, out["b/b"], "2.0.1")
	// ... or with a name it stands for.
	c = newTargetCase(t, manifest, lock()...)
	c.target("a/a", ids, prel("1.0.1").conflicting("o/old", "*"))
	c.target("b/b", ids, prel("2.0.1").replacing("o/old", "self.version"))
	out = c.run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "which b/b 2.0.1 stands for")

	// A requirement that is not compared between two targets is not raised.
	c = newTargetCase(t, manifest, lock()...)
	c.target("a/a", ids, prel("1.0.1", "b/b", "dev-main as 2.1"))
	c.target("b/b", ids, releasesOf("2.0.1", "2.1.0")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "a requirement that is not compared")

	// A requirement the chosen release meets changes nothing.
	c = newTargetCase(t, manifest, lock()...)
	c.target("a/a", ids, prel("1.0.1", "b/b", "^2.0"))
	c.target("b/b", ids, releasesOf("2.0.1")...)
	out = c.run()
	wantTarget(t, out["a/a"], "1.0.1")
	wantTarget(t, out["b/b"], "2.0.1")
}

// A package that is left as it is is a package that stays for the others, and
// the choices made against it are made again.
func TestComposerTargetsAfterAPackageIsDropped(t *testing.T) {
	ids := []string{"V1"}
	manifest := composerJSONText("me/app", req("a/a", "*", "c/c", "*"), nil)
	// c/c has no clean release, so it stays at 1.0.0; a/a's lowest clean
	// release wants c/c >= 1.5, which only held while c/c was to be moved.
	c := newTargetCase(t, manifest, cp("a/a", "1.0.0"), cp("c/c", "1.0.0"))
	c.target("a/a", ids, prel("1.0.1", "c/c", ">=1.5"), prel("1.0.2"))
	c.target("c/c", ids, releasesOf("1.0.1")...)
	c.dirty("c/c", ids, "1.0.1")
	out := c.run()
	wantTarget(t, out["a/a"], "1.0.2")
	wantNoTarget(t, out["c/c"], ReasonComposerFixNotFound, "c/c")

	// Nothing is left for a/a after it either: it is left to a person with the
	// reason that it cannot sit beside c/c.
	c = newTargetCase(t, manifest, cp("a/a", "1.0.0"), cp("c/c", "1.0.0"))
	c.target("a/a", ids, prel("1.0.1", "c/c", ">=1.5"))
	c.target("c/c", ids, releasesOf("1.0.1")...)
	c.dirty("c/c", ids, "1.0.1")
	out = c.run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "requires c/c >=1.5, and c/c stays at 1.0.0")
	wantNoTarget(t, out["c/c"], ReasonComposerFixNotFound, "")

	// A package whose scans cannot be trusted any more is not updated, and the
	// ones that depended on it are judged again.
	c = newTargetCase(t, manifest, cp("a/a", "1.0.0"), cp("c/c", "1.0.0"))
	c.target("a/a", ids, prel("1.0.1", "c/c", ">=1.5"), prel("1.0.2"))
	c.target("c/c", ids, releasesOf("1.0.1", "1.5.0")...)
	// The control of c/c shows nothing, once a/a has been given its choice.
	c.scan.tamper = func(run int, dir string, tg *gemScanTarget) bool {
		if tg.Packages[0].Name == "c/c" && tg.Packages[0].Version == "1.0.0" {
			tg.VulnIDs = nil
		}
		return false
	}
	out = c.run()
	wantNoTarget(t, out["c/c"], ReasonComposerFixSearchIncomplete, "did not show V1")
	wantTarget(t, out["a/a"], "1.0.2")
}

// How much a search may do.
func TestComposerTargetLimits(t *testing.T) {
	ids := []string{"V1"}
	// More versions than the search checks, all of them still vulnerable.
	var versions []string
	for i := 1; i <= 600; i++ {
		versions = append(versions, fmt.Sprintf("1.%d.0", i))
	}
	c := oneLock(t, "*", releasesOf(versions...)...)
	for _, v := range versions {
		c.scan.vulns["a/a "+v] = ids
	}
	out := c.run()["a/a"]
	if out.Reason != ReasonComposerFixSearchIncomplete || !strings.Contains(out.Detail, "reached the limit of the search") {
		t.Errorf("outcome = %s %q (%s)", out.Reason, out.Version, out.Detail)
	}
	if n := c.scan.candidatesScanned(); n > maxComposerCandidates+len(c.scan.names) || len(c.scan.names) > maxComposerScanRuns {
		t.Errorf("%d versions in %d scans", n, len(c.scan.names))
	}
	for i, names := range c.scan.names {
		if len(names) > maxComposerScanFiles {
			t.Errorf("scan %d has %d files", i, len(names))
		}
	}
	// A version inside the limit is found after a number of scans.
	c = oneLock(t, "*", releasesOf(versions...)...)
	for _, v := range versions[:300] {
		c.scan.vulns["a/a "+v] = ids
	}
	wantTarget(t, c.run()["a/a"], "1.301.0")
	if len(c.scan.names) < 3 {
		t.Errorf("%d scans for 300 versions", len(c.scan.names))
	}

	// Many packages share the room of a scan: each scan holds the control of
	// every package beside its candidates.
	manifest := composerJSONText("me/app", nil, nil)
	var pkgs []*cpkg
	req64 := map[string]string{}
	for i := 0; i < maxComposerTargets; i++ {
		name := fmt.Sprintf("v/p%02d", i)
		pkgs = append(pkgs, cp(name, "1.0.0"))
		req64[name] = "*"
	}
	manifest = composerJSONText("me/app", req64, nil)
	c = newTargetCase(t, manifest, pkgs...)
	for _, p := range pkgs {
		c.target(p.name, ids, releasesOf("1.0.1", "1.0.2", "1.0.3")...)
		c.dirty(p.name, ids, "1.0.1", "1.0.2")
	}
	out2 := c.run()
	for _, p := range pkgs {
		wantTarget(t, out2[p.name], "1.0.3")
	}
	if len(c.scan.names) > maxComposerScanRuns {
		t.Errorf("%d scans", len(c.scan.names))
	}
	for i, names := range c.scan.names {
		if len(names) > maxComposerScanFiles {
			t.Errorf("scan %d has %d files", i, len(names))
		}
		// Each run has the control of each package it takes candidates of.
		controls := 0
		for _, n := range names {
			if strings.HasSuffix(n, " 1.0.0") {
				controls++
			}
		}
		if controls == 0 {
			t.Errorf("scan %d has no control", i)
		}
	}
}

// What the search does not do again.
func TestComposerTargetScansOnce(t *testing.T) {
	ids := []string{"V1"}
	manifest := composerJSONText("me/app", req("a/a", "*", "b/b", "^2.0"), nil)
	c := newTargetCase(t, manifest, cp("a/a", "1.0.0"), cp("b/b", "2.0.0"))
	c.target("a/a", ids, prel("1.0.1", "b/b", "^2.1"))
	c.target("b/b", ids, releasesOf("2.0.1", "2.1.0")...)
	c.run()
	seen := map[string]int{}
	for _, names := range c.scan.names {
		for _, n := range names {
			if !strings.HasSuffix(n, " 1.0.0") && !strings.HasSuffix(n, " 2.0.0") {
				seen[n]++
			}
		}
	}
	for n, k := range seen {
		if k > 1 {
			t.Errorf("%s was scanned %d times", n, k)
		}
	}
}

// --- a package that is left as it is, and what is required of it ---

// A target that has no release to be taken to stays where it is, whether or
// not composer.json requires it itself: the versions of the others are judged
// against the version it stays at, though it is among the dependencies of
// another target.
func TestComposerTargetsExcludedTransitiveDependency(t *testing.T) {
	ids := []string{"V1"}
	manifest := composerJSONText("me/app", req("a/a", "*"), nil)
	pkgs := func() []*cpkg { return []*cpkg{cp("a/a", "1.0.0").req("b/b", "^1.0"), cp("b/b", "1.0.0")} }
	setup := func(a ...PackagistRelease) *targetCase {
		c := newTargetCase(t, manifest, pkgs()...)
		c.target("a/a", ids, a...)
		c.target("b/b", ids, releasesOf("1.0.1", "1.1.0")...)
		c.dirty("b/b", ids, "1.0.1", "1.1.0")
		return c
	}
	// A higher version of A that b/b at its own version meets is taken.
	out := setup(prel("1.0.1", "b/b", ">=1.5"), prel("1.0.2", "b/b", "^1.0")).run()
	wantTarget(t, out["a/a"], "1.0.2")
	wantNoTarget(t, out["b/b"], ReasonComposerFixNotFound, "b/b")
	// None does: A is left to a person.
	out = setup(prel("1.0.1", "b/b", ">=1.5")).run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "requires b/b >=1.5, and b/b stays at 1.0.0")
	wantNoTarget(t, out["b/b"], ReasonComposerFixNotFound, "")
	// A conflict of the candidate with b/b's version is the same.
	out = setup(prel("1.0.1").conflicting("b/b", "<2")).run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "b/b stays at 1.0.0")
}

// A package whose scans stop being reliable while the targets are made to
// fit is not updated after all, and the one that needed it is judged again
// against what it stays at.
func TestComposerTargetsControlLostInTheFitting(t *testing.T) {
	ids := []string{"V1"}
	manifest := composerJSONText("me/app", req("a/a", "*", "b/b", "^2.0"), nil)
	c := newTargetCase(t, manifest, cp("a/a", "1.0.0"), cp("b/b", "2.0.0"))
	c.target("a/a", ids, prel("1.0.1", "b/b", "^2.1"), prel("1.0.2"))
	// b/b has so many releases that the one A needs is not in the first scan.
	var b []PackagistRelease
	for i := 1; i <= 300; i++ {
		b = append(b, prel(fmt.Sprintf("2.0.%d", i)))
	}
	b = append(b, prel("2.1.0"))
	c.target("b/b", ids, b...)
	c.scan.tamper = func(run int, dir string, tg *gemScanTarget) bool {
		if run >= 1 && tg.Packages[0].Name == "b/b" && tg.Packages[0].Version == "2.0.0" {
			tg.VulnIDs = nil
		}
		return false
	}
	out := c.run()
	if len(c.scan.names) < 2 {
		t.Fatalf("%d scans: the fitting needed no scan of b/b", len(c.scan.names))
	}
	wantNoTarget(t, out["b/b"], ReasonComposerFixSearchIncomplete, "did not show V1")
	wantTarget(t, out["a/a"], "1.0.2")
}

// --- names a package stands for ---

func virtualCase(t *testing.T, manifest string, pkgs []*cpkg, rels ...PackagistRelease) *targetCase {
	c := newTargetCase(t, manifest, pkgs...)
	return c.target("a/a", idsV1, rels...)
}

func TestComposerTargetVirtualNames(t *testing.T) {
	root := composerJSONText("me/app", req("a/a", "*", "c/c", "*"), nil)
	// (a) A package that stays asks for a name the installed version stands
	// for.
	pkgs := func() []*cpkg {
		return []*cpkg{cp("a/a", "1.0.0").prov("v/virt", "1.0"), cp("c/c", "1.0.0").req("v/virt", "^1.0")}
	}
	c := virtualCase(t, root, pkgs(), prel("1.0.1"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "requires v/virt ^1.0, which a/a 1.0.0 stands for")
	// ... and the release that stands for it still is taken.
	c = virtualCase(t, root, pkgs(), prel("1.0.1"), prel("1.0.2").providing("v/virt", "1.1"))
	wantTarget(t, c.run()["a/a"], "1.0.2")
	// ... but not one that stands for it at a version the package does not
	// accept.
	c = virtualCase(t, root, pkgs(), prel("1.0.1").providing("v/virt", "2.0"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "v/virt")
	// (a-1) Only the root package stands for it as well, at its own
	// version, and composer.json states no version for the root: whether it
	// fits depends on a version that is not known.
	rootProvides := composerJSONText("me/app", req("a/a", "*", "c/c", "*"), nil, `"provide":{"v/virt":"self.version"}`)
	c = virtualCase(t, rootProvides, pkgs(), prel("1.0.1"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "requires v/virt")
	// ... while a version the root package states for the name itself fits
	// whatever the root's own version is.
	rootProvides = composerJSONText("me/app", req("a/a", "*", "c/c", "*"), nil, `"provide":{"v/virt":"1.0"}`)
	c = virtualCase(t, rootProvides, pkgs(), prel("1.0.1"))
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// (a-2) Another package that stays stands for it at a version that fits.
	other := func() []*cpkg {
		return append(pkgs(), cp("d/d", "1.0.0").prov("v/virt", "1.5"))
	}
	otherRoot := composerJSONText("me/app", req("a/a", "*", "c/c", "*", "d/d", "*"), nil)
	c = virtualCase(t, otherRoot, other(), prel("1.0.1"))
	wantTarget(t, c.run()["a/a"], "1.0.1")
	// ... and not when its version does not fit.
	c = virtualCase(t, otherRoot, append(pkgs(), cp("d/d", "1.0.0").prov("v/virt", "2.5")), prel("1.0.1"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "v/virt")
	// A package that is moved along with the update does not hold it back.
	movedRoot := composerJSONText("me/app", req("a/a", "*"), nil)
	c = virtualCase(t, movedRoot, []*cpkg{cp("a/a", "1.0.0").prov("v/virt", "1.0").req("c/c", "*"), cp("c/c", "1.0.0").req("v/virt", "^1.0")}, prel("1.0.1", "c/c", "*"))
	if o := c.run()["a/a"]; o.Reason != "" {
		t.Errorf("moved dependant: %+v", o)
	}

	// (b) composer.json asks for the name itself.
	asks := composerJSONText("me/app", req("a/a", "*", "v/virt", "^1.0"), nil)
	c = virtualCase(t, asks, []*cpkg{cp("a/a", "1.0.0").prov("v/virt", "1.0")}, prel("1.0.1"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "composer.json requires v/virt ^1.0, which a/a 1.0.0 stands for")
	c = virtualCase(t, asks, []*cpkg{cp("a/a", "1.0.0").prov("v/virt", "1.0")}, prel("1.0.1"), prel("1.0.2").providing("v/virt", "1.0"))
	wantTarget(t, c.run()["a/a"], "1.0.2")

	// (c) A target requires a name that another target stands for now and
	// will not at the version it is taken to.
	two := composerJSONText("me/app", req("a/a", "*", "b/b", "*"), nil)
	c = newTargetCase(t, two, cp("a/a", "1.0.0"), cp("b/b", "1.0.0").prov("v/virt", "1.0"))
	c.target("a/a", idsV1, prel("1.0.1", "v/virt", "^1.0"))
	c.target("b/b", idsV1, prel("1.0.1"))
	out := c.run()
	wantNoTarget(t, out["a/a"], ReasonComposerFixConflictsWithPackage, "v/virt")
	wantTarget(t, out["b/b"], "1.0.1")
	// ... and it does when the other keeps standing for it.
	c = newTargetCase(t, two, cp("a/a", "1.0.0"), cp("b/b", "1.0.0").prov("v/virt", "1.0"))
	c.target("a/a", idsV1, prel("1.0.1", "v/virt", "^1.0"))
	c.target("b/b", idsV1, prel("1.0.1").providing("v/virt", "1.0"))
	out = c.run()
	wantTarget(t, out["a/a"], "1.0.1")
	wantTarget(t, out["b/b"], "1.0.1")

	// (d) A release replaces a name a package that stays replaces already.
	both := composerJSONText("me/app", req("a/a", "*", "x/x", "*"), nil)
	c = newTargetCase(t, both, cp("a/a", "1.0.0"), cp("x/x", "1.0.0").repl("v/virt", "self.version"))
	c.target("a/a", idsV1, prel("1.0.1").replacing("v/virt", "self.version"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "v/virt")
	// ... and a release that replaces a name nobody holds is fine.
	c = newTargetCase(t, both, cp("a/a", "1.0.0"), cp("x/x", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").replacing("v/virt", "self.version"))
	wantTarget(t, c.run()["a/a"], "1.0.1")

	// (e) Two targets are taken to releases that replace one name.
	c = newTargetCase(t, two, cp("a/a", "1.0.0"), cp("b/b", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").replacing("o/o", "self.version"))
	c.target("b/b", idsV1, prel("1.0.1").replacing("o/o", "self.version"))
	out = c.run()
	updated, left := 0, 0
	for _, o := range out {
		switch {
		case o.Reason == "" && o.Version == "1.0.1":
			updated++
		case o.Reason == ReasonComposerFixConflictsWithPackage && strings.Contains(o.Detail, "o/o"):
			left++
		}
	}
	if updated != 1 || left != 1 {
		t.Errorf("outcomes = %+v", out)
	}

	// (f) A release asks for a name with a requirement that cannot be read,
	// and a package that stays stands for it.
	c = newTargetCase(t, two, cp("a/a", "1.0.0"), cp("b/b", "1.0.0").prov("v/virt", "1.0"))
	c.target("a/a", idsV1, prel("1.0.1", "v/virt", "dev-main as 1.0"))
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixConflictsWithPackage, "v/virt")
}

func TestComposerTargetTagsThatAreNotReleases(t *testing.T) {
	c := oneLock(t, "*", releasesOf("1.0.1-stable", "1.0.2", "1.0.3-stable")...)
	wantTarget(t, c.run()["a/a"], "1.0.2")
	for _, n := range c.scan.names[0] {
		if strings.Contains(n, "stable") {
			t.Errorf("%s was scanned", n)
		}
	}
	// With nothing but such tags there is nothing to take.
	c = oneLock(t, "*", releasesOf("1.0.1-stable")...)
	wantNoTarget(t, c.run()["a/a"], ReasonComposerFixNotFound, "none of the 0 versions")
}

// A conflict of composer.json with a name the release stands for leaves the
// release out, whichever way it stands for it.
func TestComposerTargetRootConflictWithAStoodForName(t *testing.T) {
	manifest := `{"name":"me/app","require":{"a/a":"*"},"conflict":{"old/a":"<2"}}`
	for _, rel := range map[string]PackagistRelease{
		"replace with self.version": prel("1.0.1").replacing("old/a", "self.version"),
		"replace at a version":      prel("1.0.1").replacing("old/a", "1.5.0"),
		"provide at a version":      prel("1.0.1").providing("old/a", "1.5.0"),
	} {
		c := newTargetCase(t, manifest, cp("a/a", "1.0.0"))
		c.target("a/a", idsV1, rel)
		wantNoTarget(t, c.run()["a/a"], ReasonComposerFixOutsideRequirement, "composer.json declares a conflict with old/a <2")
	}
	// A version the conflict does not reach is taken.
	c := newTargetCase(t, manifest, cp("a/a", "1.0.0"))
	c.target("a/a", idsV1, prel("1.0.1").providing("old/a", "2.5.0"))
	wantTarget(t, c.run()["a/a"], "1.0.1")
}

// A release that names one package twice, in whatever case, cannot be judged,
// and the versions above it are not chosen in its place.
func TestComposerTargetDuplicateDeclarations(t *testing.T) {
	for _, mutate := range map[string]func(r *PackagistRelease){
		"require":  func(r *PackagistRelease) { r.Require = linksOf([]string{"x/x", "*", "X/X", "^1"}) },
		"conflict": func(r *PackagistRelease) { r.Conflict = linksOf([]string{"x/x", "<1", "X/x", "<2"}) },
		"replace":  func(r *PackagistRelease) { r.Replace = linksOf([]string{"x/x", "1", "x/X", "2"}) },
		"provide":  func(r *PackagistRelease) { r.Provide = linksOf([]string{"x/x", "1", "X/X", "1"}) },
	} {
		bad := prel("1.0.1")
		mutate(&bad)
		c := oneLock(t, "*", bad, prel("1.0.2"))
		wantNoTarget(t, c.run()["a/a"], ReasonComposerFixSearchIncomplete, "what a/a 1.0.1 declares could not be read")
		// Past the release that is clean, it does not matter.
		c = oneLock(t, "*", prel("1.0.1"), bad)
		wantTarget(t, c.run()["a/a"], "1.0.1")
	}
}

// A tag with a capital V is a version like the others.
func TestComposerTargetCapitalV(t *testing.T) {
	c := oneLock(t, "*", releasesOf("V1.0.1", "V1.0.2")...)
	c.dirty("a/a", idsV1, "V1.0.1")
	wantTarget(t, c.run()["a/a"], "V1.0.2")
}
