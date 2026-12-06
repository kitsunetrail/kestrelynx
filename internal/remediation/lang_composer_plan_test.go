package remediation

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// --- helpers ---

var composerHashRE = regexp.MustCompile(`"content-hash":"[0-9a-f]{32}"`)

// composerFinding is a fixed finding of an installed Composer package, as
// the scan of an installed.json reports it.
func composerFinding(vuln, name, installed, fixed string) scanner.Finding {
	return scanner.Finding{
		Class: inventory.ClassLang, Type: typeComposerVendor, Target: "var/www/html/vendor/composer/installed.json", Package: name,
		InstalledVer: installed, FixedVer: fixed, Status: scanner.StatusFixed, Severity: scanner.SeverityHigh, VulnID: vuln,
	}
}

// phpProject is the files of a Composer project: the composer.json as text,
// the packages of the lock, and members to add to the lock.
type phpProject struct {
	manifest string
	pkgs     []*cpkg
	// lock edits the text of the lock after the content-hash is put in.
	lock func(string) string
}

// phpManifest is a composer.json of an application that requires PHP, a
// and l/lib, and t/test for development; members are added to it.
func phpManifest(members ...string) string {
	return composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), members...)
}

func phpPackages() []*cpkg {
	return []*cpkg{
		cp("a/a", "1.0.0").req("php", ">=8.0", "b/b", "^1.0"),
		cp("b/b", "1.2.0"),
		cp("l/lib", "v2.1.0"),
		cp("t/test", "1.0.0").asDev(),
	}
}

func newPHPProject(members ...string) phpProject {
	return phpProject{manifest: phpManifest(members...), pkgs: phpPackages()}
}

// files are the two files with the lock's content-hash that of the
// composer.json.
func (p phpProject) files(t testing.TB) map[string]string {
	t.Helper()
	with, _, err := composerContentHashes([]byte(p.manifest))
	if err != nil {
		// A composer.json whose hash cannot be worked out has a lock with a
		// hash of no file.
		with = strings.Repeat("0", 32)
	}
	lock := strings.Replace(composerLockText(p.pkgs...), strings.Repeat("0", 32), with, 1)
	if p.lock != nil {
		lock = p.lock(lock)
	}
	return map[string]string{"composer.json": p.manifest, "composer.lock": lock}
}

// phpInputWith is a scanned image of a Compose service that runs the PHP
// version given ("" for an image that sets none) with the findings.
func phpInputWith(php string, fs ...scanner.Finding) ImageInput {
	in := langInput("shop", "api", fs...)
	if php != "" {
		in.Scan.ConfigEnv = []string{"PATH=/usr/bin", "PHP_VERSION=" + php}
	}
	return in
}

func phpAppInput() ImageInput {
	return phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
}

func phpPlan(t *testing.T, gh *fakeGitHub, ins ...ImageInput) []LanguageItem {
	t.Helper()
	return langPlan(t, gh, []DependencyMapping{depMapping("compose/shop/api", "ex/app", "svc")}, nil, ins...).LanguageItems
}

func composerItem(t *testing.T, items []LanguageItem) LanguageItem {
	t.Helper()
	var found []LanguageItem
	for _, it := range items {
		if it.Manager == ManagerComposer {
			found = append(found, it)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d Composer items in %+v", len(found), items)
	}
	return found[0]
}

func phpRepo(t testing.TB, gh *fakeGitHub, p phpProject) {
	t.Helper()
	cargoRepo(gh, "ex/app", "svc", p.files(t))
}

// composerPkg is the one package of the item named name at installed.
func composerPkg(t *testing.T, it LanguageItem, name, installed string) LanguagePackage {
	t.Helper()
	var found []LanguagePackage
	for _, p := range it.Packages {
		if p.Name == name && p.Installed == installed {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d packages %s %s in %+v", len(found), name, installed, it.Packages)
	}
	return found[0]
}

func wantComposerManual(t *testing.T, it LanguageItem, reason Reason, detail string) {
	t.Helper()
	if it.Category != CategoryManual || it.Reason != reason || !strings.Contains(it.Detail, detail) {
		t.Fatalf("item = %s %s (%s), want manual %s containing %q", it.Category, it.Reason, it.Detail, reason, detail)
	}
	for _, p := range it.Packages {
		if p.Action != ActionManual || p.Reason != reason || p.SelectionLowerBound != "" {
			t.Errorf("package %s = %s %s (%s)", p.Name, p.Action, p.Reason, p.Detail)
		}
	}
	if it.Composer != nil {
		t.Errorf("an item with an outcome of its own has a record: %+v", it.Composer)
	}
}

// parsed reads the two files of a project as the plan does.
func parsedProject(t testing.TB, p phpProject) (*composerLock, *composerManifest, []byte) {
	t.Helper()
	files := p.files(t)
	lock, err := parseComposerLock([]byte(files["composer.lock"]))
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	man, err := parseComposerManifest([]byte(files["composer.json"]))
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	return lock, man, []byte(files["composer.json"])
}

// --- composerProjectSupported ---

func TestComposerProjectSupported(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(p *phpProject)
		reason Reason
		detail string
	}{
		{"a project that is right", func(p *phpProject) {}, "", ""},
		{"config.lock false", func(p *phpProject) { *p = newPHPProject(`"config":{"lock":false}`) }, ReasonUnsupportedLockfile, "config.lock"},
		{"Packagist turned off", func(p *phpProject) { *p = newPHPProject(`"repositories":[{"packagist.org":false}]`) }, ReasonUnsupportedSource, "turns Packagist off"},
		{"Packagist turned off in an object", func(p *phpProject) { *p = newPHPProject(`"repositories":{"packagist":false}`) }, ReasonUnsupportedSource, "turns Packagist off"},
		{"another repository beside Packagist", func(p *phpProject) { *p = newPHPProject(`"repositories":[{"type":"vcs","url":"https://x.example/r"}]`) }, "", ""},
		{"a vendor-dir outside the repository", func(p *phpProject) { *p = newPHPProject(`"config":{"vendor-dir":"../vendor"}`) }, ReasonUnsupportedSource, "vendor-dir"},
		{"a vendor-dir that is absolute", func(p *phpProject) { *p = newPHPProject(`"config":{"vendor-dir":"/opt/vendor"}`) }, ReasonUnsupportedSource, "vendor-dir"},
		{"a lock written from another composer.json", func(p *phpProject) {
			p.lock = func(l string) string {
				return composerHashRE.ReplaceAllString(l, `"content-hash":"`+strings.Repeat("a", 32)+`"`)
			}
		}, ReasonComposerLockOutOfDate, "content-hash"},
		{"a value whose form in the hash is not known", func(p *phpProject) { *p = newPHPProject(`"extra":{"ratio":1.5}`) }, ReasonComposerLockUnverifiable, ""},
		{"aliases", func(p *phpProject) {
			p.lock = func(l string) string {
				return strings.Replace(l, `"aliases":[]`, `"aliases":[{"package":"a/a","version":"dev-main","alias":"1.0.0","alias_normalized":"1.0.0.0"}]`, 1)
			}
		}, ReasonUnsupportedLockfile, "aliases"},
		{"config.platform with an extension", func(p *phpProject) {
			*p = newPHPProject(`"config":{"platform":{"php":"8.3.0","ext-gd":"1"}}`)
		}, ReasonComposerPlatformUnsupported, "config.platform"},
		{"platform-overrides with an extension", func(p *phpProject) {
			p.lock = func(l string) string {
				return strings.Replace(l, `"plugin-api-version"`, `"platform-overrides":{"php":"8.3.0","ext-gd":"1"},"plugin-api-version"`, 1)
			}
		}, ReasonComposerPlatformUnsupported, "platform-overrides"},
		{"a policy that is not reproduced", func(p *phpProject) {
			*p = newPHPProject(`"config":{"policy":{"custom-rules":{"block":true}}}`)
		}, ReasonComposerPolicyUnsupported, "custom-rules"},
		{"a policy that is", func(p *phpProject) {
			*p = newPHPProject(`"config":{"policy":{"cooldown":{"period":"3 days"}}}`)
		}, "", ""},
		{"installer-paths that is not read", func(p *phpProject) { *p = newPHPProject(`"extra":{"installer-paths":{"web/{$name}":"type:x"}}`) }, ReasonUnsupportedSource, "installer-paths"},
		{"a version_normalized", func(p *phpProject) {
			p.lock = func(l string) string {
				return strings.Replace(l, `"name":"b/b","version":"1.2.0"`, `"name":"b/b","version":"1.2.0","version_normalized":"1.2.0.0"`, 1)
			}
		}, ReasonUnsupportedLockfile, "version_normalized for b/b"},
		{"a Flex endpoint with a range", func(p *phpProject) {
			*p = newPHPProject(`"extra":{"symfony":{"require":"6.4.*","endpoint":"https://flex.example"}}`)
		}, ReasonUnsupportedSource, "endpoint"},
		{"a Flex range that is not read", func(p *phpProject) { *p = newPHPProject(`"extra":{"symfony":{"require":"not a range^^"}}`) }, ReasonUnsupportedSource, "not a range that is read"},
		{"a Flex range that is not a string", func(p *phpProject) { *p = newPHPProject(`"extra":{"symfony":{"require":6.4}}`) }, ReasonComposerLockUnverifiable, ""},
		{"a Flex endpoint without a range", func(p *phpProject) {
			*p = newPHPProject(`"extra":{"symfony":{"endpoint":"https://flex.example"}}`)
		}, "", ""},
		{"a Flex range", func(p *phpProject) { *p = newPHPProject(`"extra":{"symfony":{"require":"6.4.*"}}`) }, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPHPProject()
			c.mutate(&p)
			lock, man, data := parsedProject(t, p)
			err := composerProjectSupported(lock, man, data)
			if c.reason == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var ue *UnsupportedError
			if !errors.As(err, &ue) || ue.Reason != c.reason || !strings.Contains(ue.Detail, c.detail) {
				t.Fatalf("error = %v, want %s containing %q", err, c.reason, c.detail)
			}
		})
	}
}

// The content-hash of a composer.json with a policy is accepted in either of
// the two forms Composer has written it in.
func TestComposerProjectSupportedHashForms(t *testing.T) {
	p := newPHPProject(`"config":{"policy":{"cooldown":{"period":"3 days"}}}`)
	with, without, err := composerContentHashes([]byte(p.manifest))
	if err != nil || with == without {
		t.Fatalf("hashes %s %s: %v", with, without, err)
	}
	for _, h := range []string{with, without} {
		lock, man, data := parsedProject(t, p)
		lock.ContentHash = h
		if err := composerProjectSupported(lock, man, data); err != nil {
			t.Errorf("hash %s: %v", h, err)
		}
	}
	lock, man, data := parsedProject(t, p)
	lock.ContentHash = strings.Repeat("c", 32)
	err = composerProjectSupported(lock, man, data)
	var ue *UnsupportedError
	if !errors.As(err, &ue) || ue.Reason != ReasonComposerLockOutOfDate || !strings.Contains(ue.Detail, with) {
		t.Errorf("another hash: %v", err)
	}
}

// --- composerPHPVersion ---

func TestComposerPHPVersion(t *testing.T) {
	platformLock := func(php string) func(string) string {
		return func(l string) string {
			return strings.Replace(l, `"plugin-api-version"`, `"platform-overrides":{"php":"`+php+`"},"plugin-api-version"`, 1)
		}
	}
	img := func(entity, version string) phpImage { return phpImage{entity: entity, version: version} }
	for _, c := range []struct {
		name     string
		project  phpProject
		images   []phpImage
		version  string
		from     string
		reason   Reason
		contains string
	}{
		{"config.platform and the lock agree", phpProject{manifest: phpManifest(`"config":{"platform":{"php":"8.2.1"}}`), pkgs: phpPackages(), lock: platformLock("8.2.1")}, []phpImage{img("x", "8.4.0")}, "8.2.1", phpVersionFromConfig, "", ""},
		{"config.platform, and the lock has no overrides", newPHPProject(`"config":{"platform":{"php":"8.2.1"}}`), nil, "", "", ReasonComposerLockOutOfDate, `records ""`},
		{"config.platform, and the lock has another", phpProject{manifest: phpManifest(`"config":{"platform":{"php":"8.2.1"}}`), pkgs: phpPackages(), lock: platformLock("8.1.0")}, nil, "", "", ReasonComposerLockOutOfDate, `records "8.1.0"`},
		{"config.platform that is not a version number", phpProject{manifest: phpManifest(`"config":{"platform":{"php":"8.3.0-RC1"}}`), pkgs: phpPackages(), lock: platformLock("8.3.0-RC1")}, nil, "", "", ReasonPHPVersionUnknown, "not a version number"},
		{"only the lock's overrides", phpProject{manifest: phpManifest(), pkgs: phpPackages(), lock: platformLock("8.1.9")}, []phpImage{img("x", "8.4.0")}, "8.1.9", phpVersionFromLock, "", ""},
		{"overrides that are not a version number", phpProject{manifest: phpManifest(), pkgs: phpPackages(), lock: platformLock("8.x")}, nil, "", "", ReasonPHPVersionUnknown, "not a version number"},
		{"config.platform of other keys only, and the lock's overrides", phpProject{manifest: phpManifest(`"config":{"platform":{"ext-gd":"1"}}`), pkgs: phpPackages(), lock: platformLock("8.1.9")}, nil, "", "", ReasonPHPVersionUnknown, "config.platform.php of composer.json is empty"},
		{"config.platform.php that is empty", phpProject{manifest: phpManifest(`"config":{"platform":{"php":""}}`), pkgs: phpPackages(), lock: platformLock("8.1.9")}, []phpImage{img("x", "8.4.0")}, "", "", ReasonPHPVersionUnknown, "is empty"},
		{"platform-overrides.php that is empty", phpProject{manifest: phpManifest(), pkgs: phpPackages(), lock: platformLock("")}, []phpImage{img("x", "8.4.0")}, "", "", ReasonPHPVersionUnknown, "platform-overrides.php of composer.lock is empty"},
		{"one image", newPHPProject(), []phpImage{img("a", "8.3.12")}, "8.3.12", phpVersionFromImage, "", ""},
		{"two images that agree", newPHPProject(), []phpImage{img("a", "8.3.12"), img("b", "8.3.12")}, "8.3.12", phpVersionFromImage, "", ""},
		{"two images that differ", newPHPProject(), []phpImage{img("a", "8.3.12"), img("b", "8.2.5")}, "", "", ReasonPHPVersionUnknown, "8.2.5, 8.3.12"},
		{"an image with no PHP_VERSION", newPHPProject(), []phpImage{img("a", "8.3.12"), img("b", "")}, "", "", ReasonPHPVersionUnknown, "image b sets no PHP_VERSION"},
		{"an environment cut short", newPHPProject(), []phpImage{{entity: "c", truncated: true}}, "", "", ReasonPHPVersionUnknown, "cut short"},
		{"an environment cut short with a version before the cut", newPHPProject(), []phpImage{{entity: "c", version: "8.3.1", truncated: true}}, "", "", ReasonPHPVersionUnknown, "cut short"},
		{"no image", newPHPProject(), nil, "", "", ReasonPHPVersionUnknown, "no running image"},
		{"an image whose PHP is not a version number", newPHPProject(), []phpImage{img("a", "8.4.0-RC1")}, "", "", ReasonPHPVersionUnknown, "not a version number"},
		{"config.platform wins over images that differ", phpProject{manifest: phpManifest(`"config":{"platform":{"php":"8.2.1"}}`), pkgs: phpPackages(), lock: platformLock("8.2.1")}, []phpImage{img("a", "8.0.1"), img("b", "8.5.0")}, "8.2.1", phpVersionFromConfig, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			lock, man, _ := parsedProject(t, c.project)
			v, from, err := composerPHPVersion(lock, man, c.images)
			if c.reason == "" {
				if err != nil || v != c.version || from != c.from {
					t.Fatalf("= %q %q %v, want %q %q", v, from, err, c.version, c.from)
				}
				return
			}
			var ue *UnsupportedError
			if !errors.As(err, &ue) || ue.Reason != c.reason || !strings.Contains(ue.Detail, c.contains) {
				t.Fatalf("error = %v, want %s containing %q", err, c.reason, c.contains)
			}
		})
	}
}

// --- the plan of a project ---

// The packages of an image found in composer.lock are updates with no target
// yet; those the lock does not have or has at another version are manual, and
// what the plan read is on record.
func TestComposerPlanMatchesTheLock(t *testing.T) {
	gh := newFakeGitHub()
	p := newPHPProject(`"config":{"policy":{"cooldown":{"period":"2 days"}}}`, `"repositories":[{"type":"vcs","url":"https://git.example/r"}]`, `"extra":{"symfony":{"require":"6.4.*"}}`)
	phpRepo(t, gh, p)
	in := phpInputWith("8.3.12",
		composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"),
		composerFinding("CVE-A2", "a/a", "1.0.0", "1.0.2"),
		composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"),
		// The lock writes the version with a v, and the name in lower case.
		composerFinding("CVE-L", "L/Lib", "2.1.0", "2.1.1"),
		// A package of the development section, which an image may have too.
		composerFinding("CVE-T", "t/test", "1.0.0", "1.0.1"),
		// The lock has no such package.
		composerFinding("CVE-Z", "z/zzz", "3.0.0", "3.0.1"),
		// The lock has it at another version.
		composerFinding("CVE-B2", "b/b", "1.1.0", "1.1.1"))
	it := composerItem(t, phpPlan(t, gh, in))
	if it.Key != "deps:ex/app@main:svc#composer" || it.Category != CategoryDependencyUpdateCandidate || it.Reason != ReasonUpdateCandidateInSource || it.Manager != ManagerComposer {
		t.Fatalf("item = %s %s %s (%s)", it.Key, it.Category, it.Reason, it.Detail)
	}
	if it.Source.Origin != OriginConfig || it.UpdateExecuted || it.Source.CommitSHA == "" {
		t.Errorf("source = %+v", it.Source)
	}
	for _, c := range []struct {
		name, ver string
		rel       Relation
	}{
		{"a/a", "1.0.0", RelationDirect}, {"b/b", "1.2.0", RelationTransitive}, {"l/lib", "2.1.0", RelationDirect}, {"t/test", "1.0.0", RelationDirect},
	} {
		var got LanguagePackage
		for _, pk := range it.Packages {
			if strings.EqualFold(pk.Name, c.name) && pk.Installed == c.ver {
				got = pk
			}
		}
		if got.Name == "" {
			t.Errorf("no package %s %s in %+v", c.name, c.ver, it.Packages)
			continue
		}
		if got.Action != ActionUpdate || got.Reason != ReasonUpdateCandidateInSource || got.SelectionLowerBound != "" || got.Ecosystem != typeComposerVendor {
			t.Errorf("%s = %s %s target %q", c.name, got.Action, got.Reason, got.SelectionLowerBound)
		}
		if len(got.Occurrences) != 1 || !got.Occurrences[0].Matched || got.Occurrences[0].Path != "svc/composer.lock" || got.Relation != c.rel {
			t.Errorf("%s: occurrences %+v relation %s", c.name, got.Occurrences, got.Relation)
		}
	}
	// The two findings of a/a with the same version are one package.
	if a := composerPkg(t, it, "a/a", "1.0.0"); len(a.CVEs) != 2 {
		t.Errorf("a/a CVEs = %+v", a.CVEs)
	}
	z := composerPkg(t, it, "z/zzz", "3.0.0")
	if z.Action != ActionManual || z.Reason != ReasonNotFoundInSource || !strings.Contains(z.Detail, "does not list") || len(z.Occurrences) != 0 {
		t.Errorf("z/zzz = %+v", z)
	}
	other := composerPkg(t, it, "b/b", "1.1.0")
	if other.Action != ActionManual || other.Reason != ReasonNotFoundInSource || !strings.Contains(other.Detail, "1.2.0, not 1.1.0") ||
		len(other.Occurrences) != 1 || other.Occurrences[0].Matched || other.Occurrences[0].Version != "1.2.0" {
		t.Errorf("b/b 1.1.0 = %+v", other)
	}

	rec := it.Composer
	if rec == nil || rec.PHPVersion != "8.3.12" || rec.PHPVersionFrom != phpVersionFromImage || rec.CooldownSeconds != 2*86400 || rec.Packages != 4 || !rec.HasRepositories || rec.FlexRequire != "6.4.*" {
		t.Errorf("record = %+v", rec)
	}
	var files []string
	for _, f := range it.Source.Files {
		files = append(files, f.Path)
	}
	if strings.Join(files, ",") != "svc/composer.lock,svc/composer.json" {
		t.Errorf("files = %v", files)
	}
	for _, f := range it.Source.Files {
		if !isSHA(f.BlobSHA) {
			t.Errorf("file %+v", f)
		}
	}
	// There is no vendor directory, which is recorded as a place looked for.
	if strings.Join(it.Source.Absent, ",") != "svc/vendor" {
		t.Errorf("absent = %v", it.Source.Absent)
	}
	// The directory of the project is listed, so its tree is recorded.
	if len(it.Source.Trees) != 1 || it.Source.Trees[0].Path != "svc" {
		t.Errorf("trees = %+v", it.Source.Trees)
	}

	// The record is not set when there is nothing to say of the cooldown and
	// the rest, and the manifest has no Flex range.
	gh = newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	it = composerItem(t, phpPlan(t, gh, phpAppInput()))
	if r := it.Composer; r == nil || r.CooldownSeconds != 0 || r.HasRepositories || r.FlexRequire != "" || r.PHPVersion != "8.3.12" {
		t.Errorf("plain record = %+v", it.Composer)
	}
}

func TestComposerPlanRecordRoundTrip(t *testing.T) {
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject(`"extra":{"symfony":{"require":"6.4.*"}}`))
	it := composerItem(t, phpPlan(t, gh, phpAppInput()))
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	var back LanguageItem
	if err := json.Unmarshal(b, &back); err != nil || back.Composer == nil || *back.Composer != *it.Composer || back.Manager != ManagerComposer {
		t.Errorf("round trip: %v %+v", err, back.Composer)
	}
	if ManagerComposer.LockfileName() != "composer.lock" || ManagerComposer.scheme() != schemeComposer {
		t.Error("the manager's lockfile or scheme")
	}
	if v, ok := parseVersion(schemeComposer, "v1.2.3"); !ok || v == nil {
		t.Error("the scheme does not parse versions")
	}
}

func TestComposerPlanPackageSections(t *testing.T) {
	// A package of packages-dev is matched whichever section it is in.
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	in := phpInputWith("8.3.12", composerFinding("CVE-T", "t/test", "1.0.0", "1.0.1"))
	it := composerItem(t, phpPlan(t, gh, in))
	if p := composerPkg(t, it, "t/test", "1.0.0"); p.Action != ActionUpdate || len(p.Occurrences) != 1 || !p.Occurrences[0].Matched {
		t.Errorf("t/test = %+v", p)
	}
}

// Packages the update does not take care of: a version Composer and the
// scanner do not order alike, and the places an installer plugin may put a
// package.
func TestComposerPlanPackagesLeftToAPerson(t *testing.T) {
	pkgs := []*cpkg{
		cp("a/a", "1.0.0").req("php", ">=8.0"),
		cp("p/patched", "1.0.0-patch1"),
		cp("w/plugin", "2.0.0").ofType("wordpress-plugin"),
		cp("n/named", "1.0.0"),
		cp("v/vend", "1.0.0"),
		cp("b/branch", "dev-main"),
		cp("c/pl", "1.0.0").ofType("composer-plugin"),
		cp("m/meta", "1.0.0").ofType("metapackage"),
		cp("t/typed", "1.0.0").ofType("drupal-module"),
	}
	manifest := composerJSONText("me/app", req("php", ">=8.1", "a/a", "*", "p/patched", "*", "w/plugin", "*", "n/named", "*", "v/vend", "*", "b/branch", "*", "c/pl", "*", "m/meta", "*", "t/typed", "*"), nil,
		`"extra":{"installer-paths":{"web/n/{$name}":["n/named"],"web/v/{$name}":["vendor:v"],"web/t/{$name}":["type:drupal-module"]}}`)
	gh := newFakeGitHub()
	phpRepo(t, gh, phpProject{manifest: manifest, pkgs: pkgs})
	in := phpInputWith("8.3.12",
		composerFinding("CVE-1", "a/a", "1.0.0", "1.0.1"),
		composerFinding("CVE-2", "p/patched", "1.0.0-patch1", "1.0.1"),
		composerFinding("CVE-3", "w/plugin", "2.0.0", "2.0.1"),
		composerFinding("CVE-4", "n/named", "1.0.0", "1.0.1"),
		composerFinding("CVE-5", "v/vend", "1.0.0", "1.0.1"),
		composerFinding("CVE-6", "b/branch", "dev-main", "dev-main2"),
		composerFinding("CVE-7", "c/pl", "1.0.0", "1.0.1"),
		composerFinding("CVE-8", "m/meta", "1.0.0", "1.0.1"),
		composerFinding("CVE-9", "t/typed", "1.0.0", "1.0.1"))
	it := composerItem(t, phpPlan(t, gh, in))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	for _, c := range []struct {
		name, ver string
		action    PackageAction
		reason    Reason
		detail    string
	}{
		{"a/a", "1.0.0", ActionUpdate, ReasonUpdateCandidateInSource, ""},
		{"p/patched", "1.0.0-patch1", ActionManual, ReasonComposerFixSearchIncomplete, "a patch suffix"},
		{"w/plugin", "2.0.0", ActionManual, ReasonComposerInstallLocationUnknown, `the type "wordpress-plugin"`},
		{"n/named", "1.0.0", ActionManual, ReasonComposerInstallLocationUnknown, `n/named`},
		{"v/vend", "1.0.0", ActionManual, ReasonComposerInstallLocationUnknown, `"vendor:v"`},
		{"b/branch", "dev-main", ActionManual, ReasonComposerPackageNotFromPackagist, "locked at the branch"},
		{"c/pl", "1.0.0", ActionUpdate, ReasonUpdateCandidateInSource, ""},
		{"m/meta", "1.0.0", ActionUpdate, ReasonUpdateCandidateInSource, ""},
		{"t/typed", "1.0.0", ActionManual, ReasonComposerInstallLocationUnknown, `the type "drupal-module"`},
	} {
		p := composerPkg(t, it, c.name, c.ver)
		if p.Action != c.action || p.Reason != c.reason || !strings.Contains(p.Detail, c.detail) || p.SelectionLowerBound != "" {
			t.Errorf("%s = %s %s (%s)", c.name, p.Action, p.Reason, p.Detail)
		}
	}
}

// What stops a whole project.
func TestComposerPlanFiles(t *testing.T) {
	type tc struct {
		name   string
		files  func(t testing.TB) map[string]string
		reason Reason
		detail string
		mutate func(gh *fakeGitHub)
		input  *ImageInput
	}
	project := func(mut func(p *phpProject)) func(t testing.TB) map[string]string {
		return func(t testing.TB) map[string]string {
			p := newPHPProject()
			if mut != nil {
				mut(&p)
			}
			return p.files(t)
		}
	}
	for _, c := range []tc{
		{name: "no lock", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			delete(f, "composer.lock")
			return f
		}, reason: ReasonDependencyFilesNotFound, detail: "no composer.lock"},
		{name: "no composer.json", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			delete(f, "composer.json")
			return f
		}, reason: ReasonDependencyFilesNotFound, detail: "no composer.json"},
		{name: "a lock that is a directory", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			delete(f, "composer.lock")
			return f
		}, reason: ReasonDependencyFileUnusable, detail: "svc/composer.lock is a dir", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("composer.lock", "dir"))
		}},
		{name: "a composer.json that is a link", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			delete(f, "composer.json")
			return f
		}, reason: ReasonDependencyFileUnusable, detail: "svc/composer.json is a symlink", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("composer.json", "symlink"))
		}},
		{name: "a lock the listing shows and the read does not find", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			delete(f, "composer.lock")
			return f
		}, reason: ReasonDependencyFileUnusable, detail: "composer.lock", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("composer.lock", "file"))
		}},
		{name: "a lock that does not parse", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			f["composer.lock"] = "{not json"
			return f
		}, reason: ReasonDependencyFileUnusable, detail: "composer.lock"},
		{name: "a lock of Composer 1", files: project(func(p *phpProject) {
			p.lock = func(l string) string { return strings.Replace(l, `,"plugin-api-version":"2.6.0"`, ``, 1) }
		}), reason: ReasonUnsupportedLockfile, detail: "plugin-api-version"},
		{name: "a composer.json that does not parse", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			f["composer.json"] = `{"require": [1]}`
			return f
		}, reason: ReasonDependencyFileUnusable, detail: "composer.json"},
		{name: "a lock of another composer.json", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			f["composer.json"] = strings.Replace(f["composer.json"], `"a/a":"^1.0"`, `"a/a":"^1.0","c/c":"*"`, 1)
			return f
		}, reason: ReasonComposerLockOutOfDate, detail: "content-hash"},
		{name: "config.lock false", files: project(func(p *phpProject) { *p = newPHPProject(`"config":{"lock":false}`) }), reason: ReasonUnsupportedLockfile, detail: "config.lock"},
		{name: "Packagist off", files: project(func(p *phpProject) { *p = newPHPProject(`"repositories":[{"packagist.org":false}]`) }), reason: ReasonUnsupportedSource, detail: "Packagist"},
		{name: "two packages by one name", files: project(func(p *phpProject) {
			p.pkgs = append(p.pkgs, cp("r/repl", "1.0.0").repl("b/b", "1.0.0"))
		}), reason: ReasonUnsupportedLockfile, detail: "go by the name b/b"},
		{name: "a lock that is not what composer.json leads to", files: project(func(p *phpProject) { p.pkgs = append(p.pkgs, cp("x/extra", "1.0.0")) }), reason: ReasonUnsupportedLockfile, detail: "x/extra"},
		{name: "packages that conflict", files: project(func(p *phpProject) {
			p.pkgs[0] = cp("a/a", "1.0.0").req("php", ">=8.0", "b/b", "^1.0").conf("b/b", "<2.0")
		}), reason: ReasonUnsupportedLockfile, detail: "a/a conflicts with b/b <2.0"},
		{name: "a PHP the packages do not fit", files: project(func(p *phpProject) { p.pkgs[1] = cp("b/b", "1.2.0").req("php", ">=8.4") }), reason: ReasonPHPVersionMismatch, detail: "b/b requires php >=8.4"},
		{name: "a PHP the root does not fit", files: func(t testing.TB) map[string]string {
			p := newPHPProject()
			p.manifest = composerJSONText("me/app", req("php", ">=8.4", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"))
			return p.files(t)
		}, reason: ReasonPHPVersionMismatch, detail: "(from image)"},
		{name: "no PHP in the images", files: project(nil), reason: ReasonPHPVersionUnknown, detail: "no config.platform.php", input: func() *ImageInput {
			in := phpInputWith("", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
			return &in
		}()},
		{name: "an environment cut short", files: project(nil), reason: ReasonPHPVersionUnknown, detail: "cut short", input: func() *ImageInput {
			in := phpInputWith("", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
			in.Scan.ConfigEnvTruncated = true
			return &in
		}()},
		{name: "vendor committed", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			f["vendor/composer/installed.json"] = `{"packages":[]}`
			return f
		}, reason: ReasonComposerVendorInRepository, detail: "svc/vendor/composer/installed.json is committed"},
		{name: "vendor-dir that is the project's directory", files: func(t testing.TB) map[string]string {
			p := newPHPProject(`"config":{"vendor-dir":"."}`)
			f := p.files(t)
			f["composer/installed.json"] = `{"packages":[]}`
			return f
		}, reason: ReasonComposerVendorInRepository, detail: "svc/composer/installed.json is committed"},
		{name: "vendor-dir of another name", files: func(t testing.TB) map[string]string {
			p := newPHPProject(`"config":{"vendor-dir":"lib/php"}`)
			f := p.files(t)
			f["lib/php/composer/installed.json"] = `{"packages":[]}`
			return f
		}, reason: ReasonComposerVendorInRepository, detail: "svc/lib/php/composer/installed.json is committed"},
		{name: "vendor that is a submodule", files: project(nil), reason: ReasonComposerVendorInRepository, detail: "svc/vendor, on the way to the vendor directory, is committed as a submodule", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("vendor", "submodule"))
		}},
		{name: "vendor that is a link", files: project(nil), reason: ReasonComposerVendorInRepository, detail: "committed as a symlink", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("vendor", "symlink"))
		}},
		{name: "vendor/composer that is a file", files: func(t testing.TB) map[string]string {
			f := newPHPProject().files(t)
			f["vendor/autoload.php"] = "<?php"
			return f
		}, reason: ReasonComposerVendorInRepository, detail: "committed as a file", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc/vendor", githubEntry("composer", "file"))
		}},
		{name: "a merge plugin that requires files", files: project(func(p *phpProject) {
			*p = newPHPProject(`"extra":{"merge-plugin":{"require":["extra/composer.json"]}}`)
		}), reason: ReasonComposerPluginChangesDependencies, detail: "requires files to merge (extra/composer.json)"},
		{name: "a merge plugin that is not in a form that is read", files: project(func(p *phpProject) {
			*p = newPHPProject(`"extra":{"merge-plugin":{"include":7}}`)
		}), reason: ReasonComposerPluginChangesDependencies, detail: "not in a form that is read"},
		{name: "a merge plugin whose include matches a file", files: func(t testing.TB) map[string]string {
			f := newPHPProject(`"extra":{"merge-plugin":{"include":["modules/*/composer.json"]}}`).files(t)
			f["modules/blog/composer.json"] = `{}`
			return f
		}, reason: ReasonComposerPluginChangesDependencies, detail: "merges svc/modules/blog/composer.json"},
		{name: "a merge plugin whose include matches a submodule on the way", files: func(t testing.TB) map[string]string {
			f := newPHPProject(`"extra":{"merge-plugin":{"include":["modules/*/composer.json"]}}`).files(t)
			f["modules/placeholder"] = "x"
			return f
		}, reason: ReasonComposerPluginChangesDependencies, detail: "merges svc/modules/mod", mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc/modules", githubEntry("mod", "submodule"))
		}},
		{name: "a merge plugin with a pattern that is not followed", files: project(func(p *phpProject) {
			*p = newPHPProject(`"extra":{"merge-plugin":{"include":["**/composer.json"]}}`)
		}), reason: ReasonComposerPluginChangesDependencies, detail: "a pattern that is not followed"},
		{name: "a merge plugin that leaves the directory", files: project(func(p *phpProject) {
			*p = newPHPProject(`"extra":{"merge-plugin":{"include":["../other/composer.json"]}}`)
		}), reason: ReasonComposerPluginChangesDependencies, detail: "a pattern that is not followed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			gh := newFakeGitHub()
			cargoRepo(gh, "ex/app", "svc", c.files(t))
			if c.mutate != nil {
				c.mutate(gh)
			}
			in := phpAppInput()
			if c.input != nil {
				in = *c.input
			}
			it := composerItem(t, phpPlan(t, gh, in))
			wantComposerManual(t, it, c.reason, c.detail)
		})
	}
}

// A merge plugin whose include pattern matches nothing leaves the project
// alone, and the directories it looked in are recorded.
func TestComposerPlanMergePluginIdle(t *testing.T) {
	gh := newFakeGitHub()
	p := newPHPProject(`"extra":{"merge-plugin":{"include":["modules/*/composer.json","extra.json"],"recurse":true}}`)
	files := p.files(t)
	files["modules/blog/readme.md"] = "x"
	files["modules/composer.json"] = "{}"
	cargoRepo(gh, "ex/app", "svc", files)
	it := composerItem(t, phpPlan(t, gh, phpAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	var trees []string
	for _, tr := range it.Source.Trees {
		trees = append(trees, tr.Path)
	}
	if strings.Join(trees, ",") != "svc,svc/modules,svc/modules/blog" {
		t.Errorf("trees = %v", trees)
	}

	// A merge plugin with no pattern at all.
	gh = newFakeGitHub()
	phpRepo(t, gh, newPHPProject(`"extra":{"merge-plugin":{"merge-dev":true}}`))
	if it = composerItem(t, phpPlan(t, gh, phpAppInput())); it.Category != CategoryDependencyUpdateCandidate {
		t.Errorf("no pattern: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// A merge plugin whose directory is not there: nothing to merge.
	gh = newFakeGitHub()
	phpRepo(t, gh, newPHPProject(`"extra":{"merge-plugin":{"include":["nowhere/*/composer.json"]}}`))
	if it = composerItem(t, phpPlan(t, gh, phpAppInput())); it.Category != CategoryDependencyUpdateCandidate {
		t.Errorf("no directory: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

// How much of the repository the plan lists, and how many patterns of a merge
// plugin it follows.
func TestComposerPlanListingBudget(t *testing.T) {
	build := func(n int) *fakeGitHub {
		var includes []string
		for i := 0; i < n; i++ {
			includes = append(includes, fmt.Sprintf("d%d/*/composer.json", i))
		}
		p := newPHPProject(`"extra":{"merge-plugin":{"include":["` + strings.Join(includes, `","`) + `"]}}`)
		files := p.files(t)
		for i := 0; i < n; i++ {
			files[fmt.Sprintf("d%d/sub/readme", i)] = "x"
		}
		gh := newFakeGitHub()
		cargoRepo(gh, "ex/app", "svc", files)
		return gh
	}
	// Each pattern lists two directories; 24 of them come to the limit.
	it := composerItem(t, phpPlan(t, build(maxComposerListings/2), phpAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Errorf("at the limit: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	it = composerItem(t, phpPlan(t, build(maxComposerListings/2+1), phpAppInput()))
	wantComposerManual(t, it, ReasonComposerPluginChangesDependencies, fmt.Sprintf("more than %d directories", maxComposerListings))
	// More patterns than are followed.
	it = composerItem(t, phpPlan(t, build(33), phpAppInput()))
	wantComposerManual(t, it, ReasonComposerPluginChangesDependencies, "at most 32")
	it = composerItem(t, phpPlan(t, build(32), phpAppInput()))
	wantComposerManual(t, it, ReasonComposerPluginChangesDependencies, "more than")
}

func TestComposerPlanNameBudget(t *testing.T) {
	for _, c := range []struct {
		n    int
		want Category
	}{{maxComposerIndexNames, CategoryDependencyUpdateCandidate}, {maxComposerIndexNames + 1, CategoryManual}} {
		var pkgs []*cpkg
		require := map[string]string{"php": ">=8.1"}
		for i := 0; i < c.n; i++ {
			name := fmt.Sprintf("v/p%04d", i)
			pkgs = append(pkgs, cp(name, "1.0.0"))
			require[name] = "*"
		}
		manifest := composerJSONText("me/app", require, nil)
		gh := newFakeGitHub()
		cargoRepo(gh, "ex/app", "svc", phpProject{manifest: manifest, pkgs: pkgs}.files(t))
		in := phpInputWith("8.3.12", composerFinding("CVE-1", "v/p0000", "1.0.0", "1.0.1"))
		it := composerItem(t, phpPlan(t, gh, in))
		if it.Category != c.want {
			t.Errorf("%d packages: %s %s (%s)", c.n, it.Category, it.Reason, it.Detail)
		}
		if c.want == CategoryManual {
			if it.Reason != ReasonUnsupportedLockfile || !strings.Contains(it.Detail, fmt.Sprint(c.n)) || !strings.Contains(it.Detail, fmt.Sprint(maxComposerIndexNames)) {
				t.Errorf("%d packages: %s (%s)", c.n, it.Reason, it.Detail)
			}
			if gh.count("read:ex/app/svc/composer.json@") != 0 {
				t.Errorf("%d packages: composer.json was read", c.n)
			}
		}
	}
}

// A package whose own directory is committed is left to a person while the
// others are updated.
func TestComposerPlanCommittedPackage(t *testing.T) {
	gh := newFakeGitHub()
	files := newPHPProject().files(t)
	// The vendor directory is there with the file Composer writes absent, and
	// the code of one package is in it.
	files["vendor/autoload.php"] = "<?php"
	files["vendor/a/a/src.php"] = "<?php"
	files["vendor/l/other/x.php"] = "<?php"
	cargoRepo(gh, "ex/app", "svc", files)
	in := phpInputWith("8.3.12",
		composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"),
		composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1"),
		composerFinding("CVE-L", "l/lib", "2.1.0", "2.1.1"))
	it := composerItem(t, phpPlan(t, gh, in))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	a := composerPkg(t, it, "a/a", "1.0.0")
	if a.Action != ActionManual || a.Reason != ReasonComposerVendorInRepository || !strings.Contains(a.Detail, "svc/vendor/a/a is committed") || a.SelectionLowerBound != "" {
		t.Errorf("a/a = %+v", a)
	}
	if p := composerPkg(t, it, "b/b", "1.2.0"); p.Action != ActionUpdate {
		t.Errorf("b/b = %+v", p)
	}
	// The vendor directory is there, so it is not recorded as absent, and the
	// directories listed have their trees.
	if len(it.Source.Absent) != 0 {
		t.Errorf("absent = %v", it.Source.Absent)
	}
	var trees []string
	for _, tr := range it.Source.Trees {
		trees = append(trees, tr.Path)
	}
	if strings.Join(trees, ",") != "svc,svc/vendor,svc/vendor/a,svc/vendor/l" {
		t.Errorf("trees = %v", trees)
	}
	// l/lib has a vendor directory of its own vendor, without a lib directory.
	if p := composerPkg(t, it, "l/lib", "2.1.0"); p.Action != ActionUpdate {
		t.Errorf("l/lib = %+v", p)
	}

	// A package directory committed as a file or a link is committed too.
	gh = newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", files)
	gh.putEntry("ex/app", "svc/vendor", githubEntry("b", "symlink"))
	it = composerItem(t, phpPlan(t, gh, in))
	if p := composerPkg(t, it, "b/b", "1.2.0"); p.Action != ActionManual || p.Reason != ReasonComposerVendorInRepository {
		t.Errorf("b/b = %+v", p)
	}
	// Vendor directory names are lower case, whatever the finding says.
	gh = newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", files)
	in2 := phpInputWith("8.3.12", composerFinding("CVE-A", "A/A", "1.0.0", "1.0.1"))
	it = composerItem(t, phpPlan(t, gh, in2))
	if p := composerPkg(t, it, "A/A", "1.0.0"); p.Action != ActionManual || p.Reason != ReasonComposerVendorInRepository {
		t.Errorf("A/A = %+v", p)
	}
}

// installed.json only matters in the vendor directory's composer directory,
// and a vendor directory without one is not committed code of the project.
func TestComposerPlanVendorWithoutInstalledJSON(t *testing.T) {
	gh := newFakeGitHub()
	files := newPHPProject().files(t)
	files["vendor/composer/autoload_real.php"] = "<?php"
	cargoRepo(gh, "ex/app", "svc", files)
	it := composerItem(t, phpPlan(t, gh, phpAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

// --- other images and directories ---

func TestComposerPlanUnverifiedScan(t *testing.T) {
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	in := phpAppInput()
	in.Scan.Pinned = false
	items := phpPlan(t, gh, in)
	if len(items) != 1 || items[0].Key != "deps:ex/app@main:svc#unverified" {
		t.Fatalf("items = %+v", items)
	}
	it := items[0]
	if it.Category != CategoryNotComparable || it.Reason != ReasonScanNotPinned || len(it.Packages) == 0 {
		t.Fatalf("item = %s %s", it.Category, it.Reason)
	}
	for _, p := range it.Packages {
		if p.Ecosystem != typeComposerVendor || p.Action != "" || p.SelectionLowerBound != "" {
			t.Errorf("package = %+v", p)
		}
	}
	// Nothing of the project was read to match them.
	if gh.count("read:") != 0 || it.Composer != nil {
		t.Errorf("files were read: %v", gh.calls)
	}

	// An image that is verified and one that is not: each in its own item.
	gh = newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	other := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	other.Scan.Pinned = false
	items = phpPlan(t, gh, phpAppInput(), other)
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	composerItem(t, items)

	// The PHP of an image that is not verified is not one the update resolves
	// for.
	gh = newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	v1 := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	v2 := phpInputWith("7.4.1", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	v2.Scan.Pinned = false
	it = composerItem(t, phpPlan(t, gh, v1, v2))
	if it.Composer == nil || it.Composer.PHPVersion != "8.3.12" {
		t.Errorf("record = %+v", it.Composer)
	}
}

func TestComposerPlanOtherDirectory(t *testing.T) {
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", map[string]string{"package.json": npmManifest, "package-lock.json": npmLockV3})
	if items := phpPlan(t, gh, phpAppInput()); len(items) != 0 {
		t.Errorf("items = %+v", items)
	}
	in := phpAppInput()
	in.Scan.Pinned = false
	if items := phpPlan(t, gh, in); len(items) != 0 {
		t.Errorf("unverified: %+v", items)
	}
	// An item of another ecosystem in the same directory is not touched.
	gh = newFakeGitHub()
	files := newPHPProject().files(t)
	files["package.json"], files["package-lock.json"] = npmManifest, npmLockV3
	cargoRepo(gh, "ex/app", "svc", files)
	both := phpInputWith("8.3.12", nodeFinding("CVE-1", "lodash", "4.17.20", "4.17.21"), composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	items := phpPlan(t, gh, both)
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	composerItem(t, items)
	// Only composer.json: the item says the lock is missing, rather than there
	// being no item.
	gh = newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", map[string]string{"composer.json": newPHPProject().manifest})
	it := composerItem(t, phpPlan(t, gh, phpAppInput()))
	wantComposerManual(t, it, ReasonDependencyFilesNotFound, "no composer.lock")
}

// A scan that is not of Composer packages makes no Composer item.
func TestComposerPlanIgnoresOtherFindings(t *testing.T) {
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	// Findings without a fix, or of a type that is not the installed.json's.
	unfixed := composerFinding("CVE-U", "a/a", "1.0.0", "")
	unfixed.Status = scanner.StatusAffected
	lockfile := composerFinding("CVE-L", "a/a", "1.0.0", "1.0.1")
	lockfile.Type = typeComposer
	if items := phpPlan(t, gh, phpInputWith("8.3.12", unfixed, lockfile)); len(items) != 0 {
		t.Errorf("items = %+v", items)
	}
}

// --- the fingerprint ---

func TestComposerFingerprint(t *testing.T) {
	plan := func(php string, ids ...string) LanguageItem {
		gh := newFakeGitHub()
		phpRepo(t, gh, newPHPProject())
		var fs []scanner.Finding
		for _, id := range ids {
			fs = append(fs, composerFinding(id, "a/a", "1.0.0", "1.0.1"))
		}
		return composerItem(t, phpPlan(t, gh, phpInputWith(php, fs...)))
	}
	a, b, ab := plan("8.3.12", "CVE-A"), plan("8.3.12", "CVE-B"), plan("8.3.12", "CVE-B", "CVE-A")
	fa, fb, fab := LanguageInputFingerprint(a), LanguageInputFingerprint(b), LanguageInputFingerprint(ab)
	if fa == fb || fa == fab || fb == fab {
		t.Errorf("fingerprints: %s %s %s", fa, fb, fab)
	}
	if LanguageInputFingerprint(plan("8.3.12", "CVE-A", "CVE-B")) != fab {
		t.Error("the order of the findings changed the fingerprint")
	}
	// The PHP the update resolves for is an input.
	if LanguageInputFingerprint(plan("8.2.5", "CVE-A")) == fa {
		t.Error("another PHP gave the same fingerprint")
	}
	// So is where it was taken from.
	from := a
	rec := *a.Composer
	rec.PHPVersionFrom = phpVersionFromConfig
	from.Composer = &rec
	if LanguageInputFingerprint(from) == fa {
		t.Error("another source of the PHP gave the same fingerprint")
	}
	// What the record holds besides the PHP is not an input beyond the files.
	cool := a
	rec2 := *a.Composer
	rec2.CooldownSeconds = 99
	cool.Composer = &rec2
	if LanguageInputFingerprint(cool) != fa {
		t.Error("the cooldown in the record changed the fingerprint")
	}
	// The target the update stage chooses is not an input of the update.
	chosen := ab
	chosen.Packages = append([]LanguagePackage(nil), ab.Packages...)
	chosen.Packages[0].SelectionLowerBound = "1.0.1"
	if LanguageInputFingerprint(chosen) != fab {
		t.Error("the target changed the fingerprint")
	}
	// A package the plan matched stays an input when the search leaves it to a
	// person, and a package that was never matched is not one.
	manual := ab
	manual.Packages = append([]LanguagePackage(nil), ab.Packages...)
	manual.Packages[0].Action = ActionManual
	manual.Packages[0].Reason = ReasonComposerFixNotFound
	if LanguageInputFingerprint(manual) != fab {
		t.Error("a package the search left to a person changed the fingerprint")
	}
	withSide := ab
	withSide.Packages = append(append([]LanguagePackage(nil), ab.Packages...), LanguagePackage{Name: "z/zzz", Ecosystem: typeComposerVendor, Installed: "1.0.0", Action: ActionManual, Reason: ReasonNotFoundInSource})
	if LanguageInputFingerprint(withSide) != fab {
		t.Error("a package of the image that the lock does not list changed the fingerprint")
	}
	// A package of another item has no PHP in its fingerprint.
	if composerPHPKey(LanguageItem{Manager: ManagerBundler}) != "" || composerPHPKey(LanguageItem{Manager: ManagerComposer}) != "" {
		t.Error("the PHP key of another item")
	}
	if got := vulnKeys(LanguagePackage{Ecosystem: typeComposerVendor, CVEs: []CVERef{{VulnID: "CVE-2"}, {VulnID: "CVE-1"}, {VulnID: "CVE-2"}}}); strings.Join(got, ",") != "CVE-1,CVE-2" {
		t.Errorf("keys = %v", got)
	}
	if !composerPlannedPackage(LanguagePackage{Ecosystem: typeComposerVendor, Action: ActionManual, Occurrences: []SourceOccurrence{{Matched: true}}}) ||
		composerPlannedPackage(LanguagePackage{Ecosystem: typeComposerVendor, Action: ActionManual, Occurrences: []SourceOccurrence{{Matched: false}}}) ||
		composerPlannedPackage(LanguagePackage{Ecosystem: typeGemspec, Action: ActionUpdate, Occurrences: []SourceOccurrence{{Matched: true}}}) {
		t.Error("composerPlannedPackage")
	}
}

func TestComposerPlanKeptWhenTheSourceCannotBeRead(t *testing.T) {
	for name, setup := range map[string]func(gh *fakeGitHub){
		"the branch does not resolve":    func(gh *fakeGitHub) { gh.branchErr["ex/app"] = errors.New("boom") },
		"the directory cannot be listed": func(gh *fakeGitHub) { gh.listErr["ex/app/svc"] = errors.New("boom") },
	} {
		t.Run(name, func(t *testing.T) {
			gh := newFakeGitHub()
			phpRepo(t, gh, newPHPProject())
			setup(gh)
			it := composerItem(t, phpPlan(t, gh, phpAppInput()))
			if it.Category != CategoryFailed || it.Reason != ReasonSourceError {
				t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
		})
	}
}

// The PHP of the update is the one of the images that have a package the lock
// lists; an image whose findings are all of packages the lock does not list
// has no say, and a plan with no package to update has no PHP.
func TestComposerPlanPHPOfMatchedImages(t *testing.T) {
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	matched := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	// Images of the same service are told apart by their configuration.
	another := func(key byte, in ImageInput) ImageInput {
		in.Scan = configScan(in.Scan.Image, key, in.Scan.Findings, nil)
		in.Scan.ConfigEnv = []string{"PHP_VERSION=7.4.1"}
		return in
	}
	stranger := another('b', phpInputWith("", composerFinding("CVE-Z", "z/zzz", "1.0.0", "1.0.1")))
	it := composerItem(t, phpPlan(t, gh, matched, stranger))
	if it.Category != CategoryDependencyUpdateCandidate || it.Composer == nil || it.Composer.PHPVersion != "8.3.12" {
		t.Fatalf("item = %s %s (%s) %+v", it.Category, it.Reason, it.Detail, it.Composer)
	}
	// An image that matched and runs another PHP is a disagreement.
	other := another('c', phpInputWith("", composerFinding("CVE-B", "b/b", "1.2.0", "1.2.1")))
	other.Scan.ConfigEnv = []string{"PHP_VERSION=8.2.5"}
	it = composerItem(t, phpPlan(t, gh, matched, other))
	if it.Category != CategoryManual || it.Reason != ReasonPHPVersionUnknown || !strings.Contains(it.Detail, "8.2.5, 8.3.12") {
		t.Errorf("two PHPs: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// Nothing to update: no PHP is decided and no record is made, even when
	// the images do not say what PHP they run.
	for _, in := range []ImageInput{stranger, phpInputWith("", composerFinding("CVE-Z", "z/zzz", "1.0.0", "1.0.1"))} {
		it = composerItem(t, phpPlan(t, gh, in))
		if it.Composer != nil || it.Category != CategoryManual || it.Reason != ReasonNotFoundInSource {
			t.Errorf("no candidate: %s %s (%s) %+v", it.Category, it.Reason, it.Detail, it.Composer)
		}
	}
	// A PHP_VERSION that is seen while the environment was cut short is not
	// relied on.
	cut := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	cut.Scan.ConfigEnvTruncated = true
	it = composerItem(t, phpPlan(t, gh, cut))
	wantComposerManual(t, it, ReasonPHPVersionUnknown, "cut short")
}

// Two findings of one lock entry under its two spellings are one package.
func TestComposerPlanOneEntryTwoSpellings(t *testing.T) {
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	in := phpInputWith("8.3.12",
		composerFinding("CVE-1", "l/lib", "2.1.0", "2.1.1"),
		composerFinding("CVE-2", "L/Lib", "v2.1.0", "2.1.2"))
	it := composerItem(t, phpPlan(t, gh, in))
	var got []LanguagePackage
	for _, p := range it.Packages {
		if strings.EqualFold(p.Name, "l/lib") {
			got = append(got, p)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d packages: %+v", len(got), it.Packages)
	}
	p := got[0]
	if p.Action != ActionUpdate || len(p.CVEs) != 2 || len(p.Origins) != 2 || len(p.Occurrences) != 1 {
		t.Errorf("package = %+v", p)
	}
	if keys := vulnKeys(p); strings.Join(keys, ",") != "CVE-1,CVE-2" {
		t.Errorf("keys = %v", keys)
	}
}

// A release the lock holds at a pre-release version is a candidate, and a
// branch is not a release of Packagist.
func TestComposerPlanPreReleaseInstalled(t *testing.T) {
	pkgs := []*cpkg{cp("a/a", "1.1.0-RC1").req("php", ">=8.0", "b/b", "^1.0"), cp("b/b", "1.2.0"), cp("l/lib", "2.1.0"), cp("t/test", "1.0.0").asDev()}
	gh := newFakeGitHub()
	phpRepo2 := phpProject{manifest: composerJSONText("me/app", req("php", ">=8.1", "a/a", "*", "l/lib", "^2.0"), req("t/test", "*")), pkgs: pkgs}
	cargoRepo(gh, "ex/app", "svc", phpRepo2.files(t))
	in := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.1.0-RC1", "1.1.0"))
	it := composerItem(t, phpPlan(t, gh, in))
	if p := composerPkg(t, it, "a/a", "1.1.0-RC1"); p.Action != ActionUpdate {
		t.Errorf("a/a = %+v", p)
	}
}

// The vendor directory is followed one element at a time from the project's
// directory.
func TestComposerPlanVendorPath(t *testing.T) {
	gh := newFakeGitHub()
	files := newPHPProject(`"config":{"vendor-dir":"lib/php/vendor"}`).files(t)
	cargoRepo(gh, "ex/app", "svc", files)
	gh.putEntry("ex/app", "svc", githubEntry("lib", "symlink"))
	it := composerItem(t, phpPlan(t, gh, phpAppInput()))
	wantComposerManual(t, it, ReasonComposerVendorInRepository, "svc/lib, on the way to the vendor directory, is committed as a symlink")
	// A path of directories that are not there is a vendor directory that is
	// not there.
	gh = newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", files)
	it = composerItem(t, phpPlan(t, gh, phpAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate || !containsString(it.Source.Absent, "svc/lib/php/vendor") {
		t.Errorf("item = %s %s absent %v", it.Category, it.Reason, it.Source.Absent)
	}
}

// --- more of the PHP of the update ---

// anotherImage is the input of an image of the same service that is another
// image, running the PHP version given.
func anotherImage(key byte, php string, fs ...scanner.Finding) ImageInput {
	in := langInput("shop", "api", fs...)
	in.Scan = configScan(in.Scan.Image, key, fs, nil)
	in.Scan.ConfigEnv = []string{"PHP_VERSION=" + php}
	return in
}

// An image whose finding the lock matched counts for the PHP of the update
// even when the package is left to a person on its own; one whose findings
// the lock does not list does not.
func TestComposerPlanPHPOfImagesWithPackagesLeftToAPerson(t *testing.T) {
	pkgs := phpPackages()
	pkgs = append(pkgs, cp("w/plugin", "2.0.0").ofType("wordpress-plugin"))
	manifest := composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "w/plugin", "*"), req("t/test", "*"))
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", phpProject{manifest: manifest, pkgs: pkgs}.files(t))
	on83 := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	on74 := anotherImage('b', "7.4.1", composerFinding("CVE-W", "w/plugin", "2.0.0", "2.0.1"))
	it := composerItem(t, phpPlan(t, gh, on83, on74))
	if it.Category != CategoryManual || it.Reason != ReasonPHPVersionUnknown || !strings.Contains(it.Detail, "7.4.1, 8.3.12") {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if it.Composer != nil {
		t.Errorf("record = %+v", it.Composer)
	}
	// An image whose only finding is of a package the lock does not list is
	// not counted.
	stranger := anotherImage('c', "7.4.1", composerFinding("CVE-Z", "z/zzz", "1.0.0", "1.0.1"))
	it = composerItem(t, phpPlan(t, gh, on83, stranger))
	if it.Category != CategoryDependencyUpdateCandidate || it.Composer == nil || it.Composer.PHPVersion != "8.3.12" {
		t.Errorf("a stranger: %s %s (%s) %+v", it.Category, it.Reason, it.Detail, it.Composer)
	}
	// Both agree: the plugin package is manual on its own, the other is not.
	agree := anotherImage('b', "8.3.12", composerFinding("CVE-W", "w/plugin", "2.0.0", "2.0.1"))
	it = composerItem(t, phpPlan(t, gh, on83, agree))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("agree: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if p := composerPkg(t, it, "w/plugin", "2.0.0"); p.Reason != ReasonComposerInstallLocationUnknown {
		t.Errorf("w/plugin = %+v", p)
	}
}

// What the findings of one lock entry became is not undone by the item's
// outcome, and the packages the matching left to a person keep their reasons.
func TestComposerPlanOutcomeKeepsTheMatchedPackages(t *testing.T) {
	for _, c := range []struct {
		name   string
		php    string
		pkgs   func() []*cpkg
		reason Reason
	}{
		{"a PHP no image states", "", phpPackages, ReasonPHPVersionUnknown},
		{"a PHP the packages do not fit", "8.3.12", func() []*cpkg {
			p := phpPackages()
			p[1] = cp("b/b", "1.2.0").req("php", ">=8.4")
			return p
		}, ReasonPHPVersionMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			gh := newFakeGitHub()
			cargoRepo(gh, "ex/app", "svc", phpProject{manifest: phpManifest(), pkgs: c.pkgs()}.files(t))
			in := phpInputWith(c.php,
				composerFinding("CVE-1", "l/lib", "2.1.0", "2.1.1"),
				composerFinding("CVE-2", "L/Lib", "v2.1.0", "2.1.2"),
				composerFinding("CVE-Z", "z/zzz", "1.0.0", "1.0.1"))
			it := composerItem(t, phpPlan(t, gh, in))
			if it.Category != CategoryManual || it.Reason != c.reason {
				t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			var libs int
			for _, p := range it.Packages {
				if strings.EqualFold(p.Name, "l/lib") {
					libs++
					if p.Action != ActionManual || p.Reason != c.reason || len(p.CVEs) != 2 {
						t.Errorf("l/lib = %+v", p)
					}
				}
			}
			if libs != 1 {
				t.Errorf("%d packages of l/lib: %+v", libs, it.Packages)
			}
			z := composerPkg(t, it, "z/zzz", "1.0.0")
			if z.Action != ActionManual || z.Reason != ReasonNotFoundInSource {
				t.Errorf("z/zzz = %+v", z)
			}
		})
	}
}

// A composer.json that is too deep to be read is one whose hash cannot be
// told, and one that is too large is a file too large.
func TestComposerPlanManifestLimits(t *testing.T) {
	deep := func(n int) string {
		return `{"name":"me/app","extra":{"x":` + strings.Repeat("[", n) + strings.Repeat("]", n) + `}}`
	}
	for _, c := range []struct {
		name     string
		manifest string
		reason   Reason
	}{
		{"too deep", deep(maxComposerManifestDepth + 5), ReasonComposerLockUnverifiable},
		{"too large", `{"name":"me/app","extra":{"x":"` + strings.Repeat("a", maxComposerManifestBytes) + `"}}`, ReasonFileTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPHPProject()
			files := p.files(t)
			files["composer.json"] = c.manifest
			gh := newFakeGitHub()
			cargoRepo(gh, "ex/app", "svc", files)
			it := composerItem(t, phpPlan(t, gh, phpAppInput()))
			if it.Category != CategoryManual || it.Reason != c.reason {
				t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			for _, pk := range it.Packages {
				if pk.Action != ActionManual || pk.Reason != c.reason {
					t.Errorf("package = %+v", pk)
				}
			}
		})
	}
}

// The way the findings write a version or a name does not change what the
// update is made from.
func TestComposerFingerprintIgnoresSpellings(t *testing.T) {
	fingerprint := func(fs ...scanner.Finding) string {
		gh := newFakeGitHub()
		phpRepo(t, gh, newPHPProject())
		return LanguageInputFingerprint(composerItem(t, phpPlan(t, gh, phpInputWith("8.3.12", fs...))))
	}
	base := fingerprint(composerFinding("CVE-1", "l/lib", "2.1.0", "2.1.1"))
	for name, fs := range map[string][]scanner.Finding{
		"a v in the version":      {composerFinding("CVE-1", "l/lib", "v2.1.0", "2.1.1")},
		"a name in capitals":      {composerFinding("CVE-1", "L/LIB", "2.1.0", "2.1.1")},
		"both":                    {composerFinding("CVE-1", "L/Lib", "v2.1.0", "2.1.1")},
		"both spellings at once":  {composerFinding("CVE-1", "l/lib", "2.1.0", "2.1.1"), composerFinding("CVE-1", "L/Lib", "v2.1.0", "2.1.1")},
		"the fixed version words": {composerFinding("CVE-1", "l/lib", "2.1.0", "2.5.0")},
	} {
		if got := fingerprint(fs...); got != base {
			t.Errorf("%s: the fingerprint changed", name)
		}
	}
	// Another vulnerability does change it.
	if fingerprint(composerFinding("CVE-2", "l/lib", "2.1.0", "2.1.1")) == base {
		t.Error("another vulnerability gave the same fingerprint")
	}
}

// An image whose finding has no fixed version counts for the PHP of the
// update when the lock lists that package at that version, and does not when
// the lock does not.
func TestComposerPlanPHPOfImagesWithUnfixedFindings(t *testing.T) {
	gh := newFakeGitHub()
	phpRepo(t, gh, newPHPProject())
	on83 := phpInputWith("8.3.12", composerFinding("CVE-A", "a/a", "1.0.0", "1.0.1"))
	unfixed := func(name, ver string, mutate func(f *scanner.Finding)) scanner.Finding {
		f := composerFinding("CVE-U", name, ver, "")
		mutate(&f)
		return f
	}
	for name, mutate := range map[string]func(f *scanner.Finding){
		"not fixed":    func(f *scanner.Finding) { f.Status = scanner.StatusAffected },
		"no fixed one": func(f *scanner.Finding) { f.Status, f.FixedVer = scanner.StatusFixed, "" },
	} {
		match := anotherImage('b', "7.4.1", unfixed("a/a", "1.0.0", mutate))
		it := composerItem(t, phpPlan(t, gh, on83, match))
		if it.Category != CategoryManual || it.Reason != ReasonPHPVersionUnknown || !strings.Contains(it.Detail, "7.4.1, 8.3.12") {
			t.Errorf("%s, matched: %s %s (%s)", name, it.Category, it.Reason, it.Detail)
		}
		// The version is not the lock's: the image is not counted.
		other := anotherImage('b', "7.4.1", unfixed("a/a", "9.9.9", mutate))
		it = composerItem(t, phpPlan(t, gh, on83, other))
		if it.Category != CategoryDependencyUpdateCandidate || it.Composer == nil || it.Composer.PHPVersion != "8.3.12" {
			t.Errorf("%s, not matched: %s %s (%s) %+v", name, it.Category, it.Reason, it.Detail, it.Composer)
		}
		// Nor is a package the lock does not list.
		stranger := anotherImage('b', "7.4.1", unfixed("z/zzz", "1.0.0", mutate))
		it = composerItem(t, phpPlan(t, gh, on83, stranger))
		if it.Category != CategoryDependencyUpdateCandidate || it.Composer == nil || it.Composer.PHPVersion != "8.3.12" {
			t.Errorf("%s, stranger: %s %s (%s)", name, it.Category, it.Reason, it.Detail)
		}
	}
}

// A path of the merge plugin that starts with "./" is the path without it.
func TestComposerPlanMergePluginDotSlash(t *testing.T) {
	plan := func(include string, withFile bool) LanguageItem {
		gh := newFakeGitHub()
		files := newPHPProject(`"extra":{"merge-plugin":{"include":["` + include + `"]}}`).files(t)
		if withFile {
			files["composer.local.json"] = `{}`
		}
		cargoRepo(gh, "ex/app", "svc", files)
		return composerItem(t, phpPlan(t, gh, phpAppInput()))
	}
	for _, include := range []string{"./composer.local.json", "composer.local.json"} {
		it := plan(include, false)
		if it.Category != CategoryDependencyUpdateCandidate {
			t.Errorf("%s, no file: %s %s (%s)", include, it.Category, it.Reason, it.Detail)
		}
		it = plan(include, true)
		wantComposerManual(t, it, ReasonComposerPluginChangesDependencies, "svc/composer.local.json")
	}
	it := plan("../x.json", false)
	wantComposerManual(t, it, ReasonComposerPluginChangesDependencies, "a pattern that is not followed")
	it = plan("./../x.json", true)
	wantComposerManual(t, it, ReasonComposerPluginChangesDependencies, "a pattern that is not followed")
}
