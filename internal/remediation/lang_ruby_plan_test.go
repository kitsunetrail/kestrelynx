package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// --- helpers ---

// rubyFixture reads a file of testdata/bundler/maybe, the Gemfile and
// Gemfile.lock of a public application, and testdata/ruby for the trimmed scan
// of its image.
func rubyFixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func maybeGemfile(t testing.TB) string { return rubyFixture(t, "testdata/bundler/maybe/Gemfile") }
func maybeGemfileLock(t testing.TB) string {
	return rubyFixture(t, "testdata/bundler/maybe/Gemfile.lock")
}

// maybeScan is the Ruby result of a scan of the image of that application.
func maybeScan(t testing.TB) scanner.ImageScan {
	t.Helper()
	s, err := scanner.ParseReport([]byte(rubyFixture(t, "testdata/ruby/maybe-scan.json")))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// gemInputOf is a scanned image of a Compose service with the findings and
// package lists of the scan.
func gemInputOf(scans ...scanner.ImageScan) ImageInput {
	in := langInput("shop", "api")
	for _, s := range scans {
		in.Scan.Findings = append(in.Scan.Findings, s.Findings...)
		in.Scan.Packages = append(in.Scan.Packages, s.Packages...)
	}
	return in
}

// gemFinding is a fixed finding of an installed gem, whose gemspec is at path.
func gemFinding(vuln, name, installed, fixed, path string) scanner.Finding {
	return scanner.Finding{
		Class: inventory.ClassLang, Type: typeGemspec, Target: "Ruby", Package: name, PkgPath: path,
		InstalledVer: installed, FixedVer: fixed, Status: scanner.StatusFixed, Severity: scanner.SeverityHigh, VulnID: vuln,
	}
}

const appGemDir = "usr/local/bundle/ruby/3.4.0/specifications/"

// githubEntry is a directory entry of the kind given.
func githubEntry(name, typ string) github.Entry {
	return github.Entry{Name: name, Type: github.EntryType(typ)}
}

// rubyRepo puts the files, by path relative to dir, into the repository.
func rubyRepo(gh *fakeGitHub, dir string, files map[string]string) {
	cargoRepo(gh, "ex/app", dir, files)
}

func rubyPlan(t *testing.T, gh *fakeGitHub, ins ...ImageInput) []LanguageItem {
	t.Helper()
	return langPlan(t, gh, []DependencyMapping{depMapping("compose/shop/api", "ex/app", "svc")}, nil, ins...).LanguageItems
}

func rubyItem(t *testing.T, items []LanguageItem) LanguageItem {
	t.Helper()
	var found []LanguageItem
	for _, it := range items {
		if it.Manager == ManagerBundler {
			found = append(found, it)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d Bundler items in %+v", len(found), items)
	}
	return found[0]
}

// gemPkgs are the packages of an item named name at version installed.
func gemPkgs(it LanguageItem, name, installed string) []LanguagePackage {
	var out []LanguagePackage
	for _, p := range it.Packages {
		if p.Name == name && p.Installed == installed {
			out = append(out, p)
		}
	}
	return out
}

// onePkg is the one package of the item with the action.
func onePkg(t *testing.T, it LanguageItem, name, installed string, action PackageAction) LanguagePackage {
	t.Helper()
	var found []LanguagePackage
	for _, p := range gemPkgs(it, name, installed) {
		if p.Action == action {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d packages %s %s with action %s in %+v", len(found), name, installed, action, it.Packages)
	}
	return found[0]
}

func maybeFiles(t testing.TB) map[string]string {
	return map[string]string{"Gemfile": maybeGemfile(t), "Gemfile.lock": maybeGemfileLock(t)}
}

// withoutRubyVersion is the lockfile with its RUBY VERSION section taken out.
func withoutRubyVersion(t testing.TB, lock string) string {
	t.Helper()
	out := strings.Replace(lock, "RUBY VERSION\n   ruby 3.4.4p34\n\n", "", 1)
	if out == lock {
		t.Fatal("the lockfile has no RUBY VERSION section to take out")
	}
	return out
}

// --- planning from real data ---

// The Ruby result of a real image is matched with the Gemfile.lock of its
// source: the gems of the application are updates with no target yet, Ruby's
// own gems and those of places that do not say are manual with their own
// reasons, and the files read and not found are recorded.
func TestLanguagePlan_RubyRealImage(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	items := rubyPlan(t, gh, gemInputOf(maybeScan(t)))
	if len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	it := rubyItem(t, items)
	if it.Key != "deps:ex/app@main:svc#bundler" || it.Category != CategoryDependencyUpdateCandidate || it.Reason != ReasonUpdateCandidateInSource {
		t.Fatalf("item = %s %s %s (%s)", it.Key, it.Category, it.Reason, it.Detail)
	}
	if it.UpdateExecuted || it.PostUpdateCheckExecuted || it.Source.Origin != OriginConfig || it.Source.Confidence != ConfidenceAsserted {
		t.Errorf("item = %+v", it)
	}

	// An application gem: an update, no target, and where the lock has it.
	as := onePkg(t, it, "activesupport", "7.2.2.1", ActionUpdate)
	if as.SelectionLowerBound != "" || as.Ecosystem != typeGemspec || as.Reason != ReasonUpdateCandidateInSource || len(as.CVEs) == 0 {
		t.Errorf("activesupport = %+v", as)
	}
	if len(as.Occurrences) != 1 || !as.Occurrences[0].Matched || as.Occurrences[0].Path != "svc/Gemfile.lock" || as.Occurrences[0].Version != "7.2.2.1" {
		t.Errorf("occurrences = %+v", as.Occurrences)
	}
	if as.Relation != RelationTransitive {
		t.Errorf("activesupport is %s", as.Relation)
	}
	if rails := onePkg(t, it, "image_processing", "1.14.0", ActionUpdate); rails.Relation != RelationDirect {
		t.Errorf("image_processing is %s", rails.Relation)
	}
	// A platform row of the lock is of its version.
	if p := onePkg(t, it, "nokogiri", "1.18.8", ActionUpdate); len(p.Origins) == 0 || !strings.HasSuffix(p.Origins[0].PkgPath, "nokogiri-1.18.8-x86_64-linux-gnu.gemspec") {
		t.Errorf("nokogiri = %+v", p)
	}

	// Ruby's own gems stay their own packages, with the gemspec path, even
	// where the application has the same name and version.
	json2 := onePkg(t, it, "json", "2.9.1", ActionManual)
	if json2.Reason != ReasonRubyBundledGem || !strings.Contains(json2.Detail, "usr/local/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec") || json2.SelectionLowerBound != "" {
		t.Errorf("json 2.9.1 = %+v", json2)
	}
	onePkg(t, it, "json", "2.12.2", ActionUpdate)
	for _, c := range [][2]string{{"net-imap", "0.5.8"}, {"uri", "1.0.3"}} {
		upd := onePkg(t, it, c[0], c[1], ActionUpdate)
		own := onePkg(t, it, c[0], c[1], ActionManual)
		if own.Reason != ReasonRubyBundledGem || !strings.Contains(own.Detail, "usr/local/lib/ruby/gems/3.4.0/specifications/") || strings.Contains(own.Detail, "bundle/ruby") {
			t.Errorf("%s ruby side = %+v", c[0], own)
		}
		if strings.Contains(upd.Origins[0].PkgPath, "lib/ruby") || len(upd.Origins) != len(upd.CVEs) {
			t.Errorf("%s application side = %+v", c[0], upd)
		}
		for _, o := range upd.Origins {
			if strings.Contains(o.PkgPath, "lib/ruby/gems") {
				t.Errorf("%s application side holds %s", c[0], o.PkgPath)
			}
		}
	}
	// A bundled gem found directly under the Ruby's gem directory, where the
	// scan lists default gems of the same install; the lock's other version of
	// the gem is the application's.
	if p := onePkg(t, it, "rexml", "3.4.0", ActionManual); p.Reason != ReasonRubyBundledGem {
		t.Errorf("rexml 3.4.0 = %+v", p)
	}
	onePkg(t, it, "rexml", "3.4.1", ActionUpdate)

	rec := it.Ruby
	if rec == nil || rec.RubyVersion != "3.4.4" || rec.RubyVersionFrom != rubyVersionFromLock || rec.BundledWith != "2.6.9" || rec.CooldownDays != 0 || rec.GemNames < 200 {
		t.Errorf("record = %+v", rec)
	}
	var files []string
	for _, f := range it.Source.Files {
		files = append(files, f.Path)
	}
	if strings.Join(files, ",") != "svc/Gemfile.lock,svc/Gemfile" {
		t.Errorf("files = %v", files)
	}
	if strings.Join(it.Source.Absent, ",") != "svc/gems.rb,svc/gems.locked" {
		t.Errorf("absent = %v", it.Source.Absent)
	}
	if len(it.Source.Trees) != 1 || it.Source.Trees[0].Path != "svc" {
		t.Errorf("trees = %+v", it.Source.Trees)
	}

	// It survives the plan's JSON.
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	var back LanguageItem
	if err := json.Unmarshal(b, &back); err != nil || back.Ruby == nil || *back.Ruby != *it.Ruby || back.Manager != ManagerBundler {
		t.Errorf("round trip: %v %+v", err, back.Ruby)
	}
}

// --- places and matching ---

func TestLanguagePlan_RubyPlacesAndMatching(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	fs := []scanner.Finding{
		// Debian's package of a gem and a gem of a place that says nothing.
		gemFinding("CVE-U1", "ffi", "1.15.5", "1.17.0", "usr/share/rubygems-integration/all/specifications/ffi-1.15.5.gemspec"),
		gemFinding("CVE-U2", "mini_magick", "4.12.0", "4.13.0", "opt/gems/mini_magick-4.12.0.gemspec"),
		// Installed with gem install: not in the lock.
		gemFinding("CVE-B1", "bundler", "2.4.0", "2.5.0", appGemDir+"bundler-2.4.0.gemspec"),
		// The lock lists the gem at another version.
		gemFinding("CVE-V1", "rack", "3.1.0", "3.1.20", appGemDir+"rack-3.1.0.gemspec"),
		// The lock has the gem from a git source.
		gemFinding("CVE-G1", "lucide-rails", "0.2.0", "0.3.0", appGemDir+"lucide-rails-0.2.0.gemspec"),
		gemFinding("CVE-G2", "lucide-rails", "0.1.0", "0.3.0", appGemDir+"lucide-rails-0.1.0.gemspec"),
	}
	it := rubyItem(t, rubyPlan(t, gh, gemInputOf(), langInput("shop", "api", fs...)))
	if it.Category != CategoryManual {
		t.Fatalf("item = %s %s", it.Category, it.Reason)
	}
	for _, c := range []struct {
		name, ver string
		reason    Reason
		detail    string
	}{
		{"ffi", "1.15.5", ReasonGemLocationUnknown, "usr/share/rubygems-integration/all/specifications/ffi-1.15.5.gemspec"},
		{"mini_magick", "4.12.0", ReasonGemLocationUnknown, "opt/gems/mini_magick-4.12.0.gemspec"},
		{"bundler", "2.4.0", ReasonNotFoundInSource, "does not list"},
		{"rack", "3.1.0", ReasonNotFoundInSource, "not 3.1.0"},
		{"lucide-rails", "0.2.0", ReasonNonRegistrySource, "git or path source"},
		{"lucide-rails", "0.1.0", ReasonNotFoundInSource, "at 0.2.0, not 0.1.0"},
	} {
		p := onePkg(t, it, c.name, c.ver, ActionManual)
		if p.Reason != c.reason || !strings.Contains(p.Detail, c.detail) || p.SelectionLowerBound != "" {
			t.Errorf("%s %s = %s (%s)", c.name, c.ver, p.Reason, p.Detail)
		}
	}
	// A gem the lock lists at another version keeps that version as a place the
	// plan did not match, so that the difference is shown.
	p := onePkg(t, it, "rack", "3.1.0", ActionManual)
	if len(p.Occurrences) != 1 || p.Occurrences[0].Matched || p.Occurrences[0].Version == "3.1.0" || p.Occurrences[0].Path != "svc/Gemfile.lock" {
		t.Errorf("rack occurrences = %+v", p.Occurrences)
	}
	if p := onePkg(t, it, "bundler", "2.4.0", ActionManual); len(p.Occurrences) != 0 {
		t.Errorf("a gem the lock does not list has places: %+v", p.Occurrences)
	}
}

// A gem of a place that does not say, or of Ruby, is not matched with the
// application's even when the lock has the same name and version, and a scan
// that lists the Ruby's default gems cut short leaves its bundled gems unknown.
func TestLanguagePlan_RubyTruncatedScanLeavesLocationUnknown(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	in := gemInputOf(maybeScan(t))
	in.Scan.PackagesTruncated = true
	it := rubyItem(t, rubyPlan(t, gh, in))
	if p := onePkg(t, it, "rexml", "3.4.0", ActionManual); p.Reason != ReasonGemLocationUnknown {
		t.Errorf("rexml 3.4.0 = %+v", p)
	}
	// A default gem is Ruby's whatever the list says.
	if p := onePkg(t, it, "json", "2.9.1", ActionManual); p.Reason != ReasonRubyBundledGem {
		t.Errorf("json 2.9.1 = %+v", p)
	}
}

// Findings of Ruby's own gems only: the item lists them, whatever the files
// hold, and reads nothing.
func TestLanguagePlan_RubyOnlyRubyGems(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	scan := maybeScan(t)
	var own []scanner.Finding
	for _, f := range scan.Findings {
		if strings.Contains(f.PkgPath, "/default/") {
			own = append(own, f)
		}
	}
	scan.Findings = own
	it := rubyItem(t, rubyPlan(t, gh, gemInputOf(scan)))
	if it.Category != CategoryManual || it.Reason != ReasonRubyBundledGem || len(it.Packages) == 0 || it.Count(ActionUpdate) != 0 {
		t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(it.Source.Files) != 0 || it.Ruby != nil {
		t.Errorf("files = %+v", it.Source.Files)
	}
}

// --- the files ---

func rubyLockWith(t testing.TB, mutate func(string) string) map[string]string {
	files := maybeFiles(t)
	files["Gemfile.lock"] = mutate(files["Gemfile.lock"])
	return files
}

func rubyAppInput() ImageInput {
	return langInput("shop", "api", gemFinding("CVE-R1", "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))
}

func TestLanguagePlan_RubyFiles(t *testing.T) {
	type tc struct {
		name   string
		files  func(t testing.TB) map[string]string
		reason Reason
		detail string
		cat    Category
		mutate func(gh *fakeGitHub)
	}
	for _, c := range []tc{
		{name: "gems.rb", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["gems.rb"] = "source 'https://rubygems.org'\n"
			return f
		}, reason: ReasonUnsupportedLockfile, detail: "svc/gems.rb exists", cat: CategoryManual},
		{name: "gems.locked", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["gems.locked"] = "x\n"
			return f
		}, reason: ReasonUnsupportedLockfile, detail: "svc/gems.locked exists", cat: CategoryManual},
		{name: "no lock", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			delete(f, "Gemfile.lock")
			return f
		}, reason: ReasonDependencyFilesNotFound, detail: "no Gemfile.lock", cat: CategoryManual},
		{name: "no Gemfile", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			delete(f, "Gemfile")
			return f
		}, reason: ReasonDependencyFilesNotFound, detail: "no Gemfile", cat: CategoryManual},
		{name: "a Gemfile that is a link", files: maybeFiles, reason: ReasonDependencyFileUnusable, detail: "svc/Gemfile.local is a symlink", cat: CategoryManual, mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("Gemfile.local", "symlink"))
		}},
		{name: "a Gemfile the listing shows and the read does not find", files: maybeFiles, reason: ReasonDependencyFileUnusable, detail: "svc/Gemfile.local is in the directory listing", cat: CategoryManual, mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("Gemfile.local", "file"))
		}},
		{name: "a cooldown in a file included with self", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["Gemfile"] += "\nself.eval_gemfile(\n  'deps.rb'\n)\n"
			f["deps.rb"] = "source 'https://rubygems.org', cooldown: 7\n"
			return f
		}, reason: ReasonUnsupportedSource, detail: "cooldown", cat: CategoryManual},
		{name: "a lock that is a directory", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			delete(f, "Gemfile.lock")
			return f
		}, reason: ReasonDependencyFileUnusable, detail: "svc/Gemfile.lock is a dir", cat: CategoryManual, mutate: func(gh *fakeGitHub) {
			gh.putEntry("ex/app", "svc", githubEntry("Gemfile.lock", "dir"))
		}},
		{name: "a lock that does not parse", files: func(t testing.TB) map[string]string {
			return rubyLockWith(t, func(l string) string { return strings.Replace(l, "BUNDLED WITH\n   2.6.9", "BUNDLED WITH\n   two", 1) })
		}, reason: ReasonDependencyFileUnusable, cat: CategoryManual},
		{name: "a lock of a form that is not handled", files: func(t testing.TB) map[string]string {
			return rubyLockWith(t, func(l string) string { return l + "\nPLUGIN SOURCE\n  remote: x\n" })
		}, reason: ReasonUnsupportedLockfile, cat: CategoryManual},
		{name: "the lock names no Ruby and there is no .ruby-version", files: func(t testing.TB) map[string]string {
			return rubyLockWith(t, func(l string) string { return withoutRubyVersion(t, l) })
		}, reason: ReasonUnsupportedLockfile, detail: "no .ruby-version", cat: CategoryManual},
		{name: "a .ruby-version that is not a version", files: func(t testing.TB) map[string]string {
			f := rubyLockWith(t, func(l string) string { return withoutRubyVersion(t, l) })
			f[".ruby-version"] = "jruby-9.4\n"
			return f
		}, reason: ReasonUnsupportedLockfile, detail: ".ruby-version is", cat: CategoryManual},
		{name: "cooldown with a Bundler that does not read it", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["Gemfile"] = strings.Replace(f["Gemfile"], `source "https://rubygems.org"`, `source "https://rubygems.org", cooldown: 7`, 1)
			return f
		}, reason: ReasonUnsupportedSource, detail: "cooldown", cat: CategoryManual},
		{name: "cooldown that is not in the first statement", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["Gemfile"] += "\nENV['X'] && source('https://rubygems.org', cooldown: 7)\n"
			return f
		}, reason: ReasonUnsupportedSource, detail: "cooldown", cat: CategoryManual},
		{name: "lockfile in the Gemfile", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["Gemfile"] += "\nlockfile 'other.lock'\n"
			return f
		}, reason: ReasonUnsupportedSource, detail: "lockfile", cat: CategoryManual},
		{name: "an include outside the repository", files: func(t testing.TB) map[string]string {
			f := maybeFiles(t)
			f["Gemfile"] += "\neval_gemfile '../../outside'\n"
			return f
		}, reason: ReasonUnsupportedSource, detail: "outside the repository", cat: CategoryManual},
	} {
		t.Run(c.name, func(t *testing.T) {
			gh := newFakeGitHub()
			rubyRepo(gh, "svc", c.files(t))
			if c.mutate != nil {
				c.mutate(gh)
			}
			it := rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
			if it.Category != c.cat || it.Reason != c.reason || !strings.Contains(it.Detail, c.detail) {
				t.Fatalf("item = %s %s (%s), want %s %s containing %q", it.Category, it.Reason, it.Detail, c.cat, c.reason, c.detail)
			}
			if len(it.Packages) != 1 || it.Packages[0].Action != ActionManual || it.Packages[0].Reason != c.reason || it.Packages[0].SelectionLowerBound != "" {
				t.Errorf("packages = %+v", it.Packages)
			}
		})
	}
}

// The Ruby of the project is read from .ruby-version when the lock names none;
// the file is recorded, and where it is not, its absence is.
func TestLanguagePlan_RubyVersionFile(t *testing.T) {
	gh := newFakeGitHub()
	files := rubyLockWith(t, func(l string) string { return withoutRubyVersion(t, l) })
	files[".ruby-version"] = "ruby-3.3.6\n"
	rubyRepo(gh, "svc", files)
	it := rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate || it.Ruby == nil || it.Ruby.RubyVersion != "3.3.6" || it.Ruby.RubyVersionFrom != rubyVersionFromFile {
		t.Fatalf("item = %s %s (%s) %+v", it.Category, it.Reason, it.Detail, it.Ruby)
	}
	var files2 []string
	for _, f := range it.Source.Files {
		files2 = append(files2, f.Path)
	}
	if strings.Join(files2, ",") != "svc/Gemfile.lock,svc/Gemfile,svc/.ruby-version" {
		t.Errorf("files = %v", files2)
	}
	for _, p := range it.Source.Absent {
		if strings.HasSuffix(p, ".ruby-version") {
			t.Errorf("absent = %v", it.Source.Absent)
		}
	}

	// The lock's Ruby wins, and the file is not read.
	gh = newFakeGitHub()
	files = maybeFiles(t)
	files[".ruby-version"] = "3.3.6\n"
	rubyRepo(gh, "svc", files)
	it = rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	if it.Ruby == nil || it.Ruby.RubyVersion != "3.4.4" || it.Ruby.RubyVersionFrom != rubyVersionFromLock || gh.count("read:ex/app/svc/.ruby-version") != 0 {
		t.Errorf("record = %+v", it.Ruby)
	}

	// With neither, the absence of the file is recorded with the others.
	gh = newFakeGitHub()
	rubyRepo(gh, "svc", rubyLockWith(t, func(l string) string { return withoutRubyVersion(t, l) }))
	it = rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	if it.Category != CategoryManual || it.Reason != ReasonUnsupportedLockfile || !containsString(it.Source.Absent, "svc/.ruby-version") {
		t.Errorf("item = %s %s absent %v", it.Category, it.Reason, it.Source.Absent)
	}
}

// The files a Gemfile includes by a constant name are read, and the
// directories they were looked for in are recorded with their trees.
func TestLanguagePlan_RubyEvalGemfile(t *testing.T) {
	gh := newFakeGitHub()
	files := maybeFiles(t)
	files["Gemfile"] += "\neval_gemfile 'gemfiles/rails.rb'\neval_gemfile 'gemfiles/missing.rb'\neval_gemfile \"#{dir}/dynamic.rb\"\n"
	files["Gemfile.local"] = "gem 'extra'\n"
	files["gemfiles/rails.rb"] = "eval_gemfile 'deep/more.rb'\ngem 'rake'\n"
	files["gemfiles/deep/more.rb"] = "gem 'rack'\n"
	rubyRepo(gh, "svc", files)
	it := rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	var got []string
	for _, f := range it.Source.Files {
		got = append(got, f.Path)
	}
	sort.Strings(got)
	want := []string{"svc/Gemfile", "svc/Gemfile.local", "svc/Gemfile.lock", "svc/gemfiles/deep/more.rb", "svc/gemfiles/rails.rb"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("files = %v", got)
	}
	if !containsString(it.Source.Absent, "svc/gemfiles/missing.rb") {
		t.Errorf("absent = %v", it.Source.Absent)
	}
	var trees []string
	for _, tr := range it.Source.Trees {
		if !isSHA(tr.SHA) {
			t.Errorf("tree %+v", tr)
		}
		trees = append(trees, tr.Path)
	}
	sort.Strings(trees)
	if strings.Join(trees, ",") != "svc,svc/gemfiles,svc/gemfiles/deep" {
		t.Errorf("trees = %v", trees)
	}
}

// A directory an include was looked for in that is not there has no tree; the
// file is recorded as absent.
func TestLanguagePlan_RubyEvalGemfileMissingDirectory(t *testing.T) {
	gh := newFakeGitHub()
	files := maybeFiles(t)
	files["Gemfile"] += "\neval_gemfile 'nowhere/Gemfile' if File.exist?('nowhere/Gemfile')\n"
	rubyRepo(gh, "svc", files)
	it := rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate || !containsString(it.Source.Absent, "svc/nowhere/Gemfile") || len(it.Source.Trees) != 1 {
		t.Errorf("item = %s %s absent %v trees %v", it.Category, it.Reason, it.Source.Absent, it.Source.Trees)
	}
}

// A cooldown in the first statement of the Gemfile is recorded, when the
// Bundler of the lock reads it.
func TestLanguagePlan_RubyCooldown(t *testing.T) {
	gh := newFakeGitHub()
	files := rubyLockWith(t, func(l string) string { return strings.Replace(l, "   2.6.9\n", "   4.0.20\n", 1) })
	files["Gemfile"] = strings.Replace(files["Gemfile"], `source "https://rubygems.org"`, `source "https://rubygems.org", cooldown: 7 # a week`, 1)
	rubyRepo(gh, "svc", files)
	it := rubyItem(t, rubyPlan(t, gh, rubyAppInput()))
	if it.Category != CategoryDependencyUpdateCandidate || it.Ruby == nil || it.Ruby.CooldownDays != 7 || it.Ruby.BundledWith != "4.0.20" {
		t.Errorf("item = %s %s (%s) %+v", it.Category, it.Reason, it.Detail, it.Ruby)
	}
}

// --- the budget of names ---

// gemNameLock is a Gemfile.lock of n gems from rubygems.org, the first of them
// the project's own dependency.
func gemNameLock(n int) string {
	var b strings.Builder
	b.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "    gem%04d (1.0.0)\n", i)
	}
	b.WriteString("\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  gem0000\n\nRUBY VERSION\n   ruby 3.4.4p34\n\nBUNDLED WITH\n   2.6.9\n")
	return b.String()
}

func TestLanguagePlan_RubyNameBudget(t *testing.T) {
	in := langInput("shop", "api", gemFinding("CVE-N1", "gem0000", "1.0.0", "1.0.1", appGemDir+"gem0000-1.0.0.gemspec"))
	for _, c := range []struct {
		n    int
		want Category
	}{{maxGemIndexNames, CategoryDependencyUpdateCandidate}, {maxGemIndexNames + 1, CategoryManual}, {maxBundlerGemNames, CategoryManual}} {
		gh := newFakeGitHub()
		rubyRepo(gh, "svc", map[string]string{"Gemfile": "source 'https://rubygems.org'\n", "Gemfile.lock": gemNameLock(c.n)})
		it := rubyItem(t, rubyPlan(t, gh, in))
		if it.Category != c.want {
			t.Errorf("%d gems: %s %s (%s)", c.n, it.Category, it.Reason, it.Detail)
		}
		if c.want == CategoryManual {
			if it.Reason != ReasonUnsupportedLockfile || !strings.Contains(it.Detail, fmt.Sprint(c.n)) || !strings.Contains(it.Detail, fmt.Sprint(maxGemIndexNames)) {
				t.Errorf("%d gems: %s (%s)", c.n, it.Reason, it.Detail)
			}
			// Nothing but the lock was read.
			if gh.count("read:ex/app/svc/Gemfile@") != 0 {
				t.Errorf("%d gems: the Gemfile was read", c.n)
			}
		}
	}
}

// --- scans that did not confirm the image ---

func TestLanguagePlan_RubyUnverifiedScan(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	in := gemInputOf(maybeScan(t))
	in.Scan.Pinned = false
	items := rubyPlan(t, gh, in)
	if len(items) != 1 || items[0].Key != "deps:ex/app@main:svc#unverified" {
		t.Fatalf("items = %+v", items)
	}
	it := items[0]
	if it.Category != CategoryNotComparable || it.Reason != ReasonScanNotPinned || len(it.Packages) == 0 {
		t.Fatalf("item = %s %s", it.Category, it.Reason)
	}
	for _, p := range it.Packages {
		if p.Ecosystem != typeGemspec || p.Action != "" || p.SelectionLowerBound != "" {
			t.Errorf("package = %+v", p)
		}
	}
	if gh.count("read:") != 0 {
		t.Errorf("files were read: %v", gh.calls)
	}

	// Both a verified and an unverified image: each in its own item.
	gh = newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	verified := langInput("shop", "api", gemFinding("CVE-R1", "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))
	other := langInput("shop", "api", gemFinding("CVE-R2", "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))
	other.Scan.Pinned = false
	items = rubyPlan(t, gh, verified, other)
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	rubyItem(t, items)
}

// A directory without the files of a Bundler project has no Ruby item: the
// gems of an image say nothing about it.
func TestLanguagePlan_RubyOtherDirectory(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", map[string]string{"package.json": npmManifest, "package-lock.json": npmLockV3})
	items := rubyPlan(t, gh, rubyAppInput())
	if len(items) != 0 {
		t.Errorf("items = %+v", items)
	}
	// Nor an unverified listing of them.
	in := rubyAppInput()
	in.Scan.Pinned = false
	if items = rubyPlan(t, gh, in); len(items) != 0 {
		t.Errorf("items = %+v", items)
	}
	// An item of another ecosystem in the same directory is not touched.
	in = langInput("shop", "api", nodeFinding("CVE-1", "lodash", "4.17.20", "4.17.21"), gemFinding("CVE-R1", "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))
	items = rubyPlan(t, gh, in)
	if len(items) != 1 || items[0].Manager != ManagerNpm {
		t.Errorf("items = %+v", items)
	}
}

// A Gemfile and an npm project in one directory are two items.
func TestLanguagePlan_RubyAndNodeInOneDirectory(t *testing.T) {
	gh := newFakeGitHub()
	files := maybeFiles(t)
	files["package.json"], files["package-lock.json"] = npmManifest, npmLockV3
	rubyRepo(gh, "svc", files)
	in := langInput("shop", "api", nodeFinding("CVE-1", "lodash", "4.17.20", "4.17.21"), gemFinding("CVE-R1", "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))
	items := rubyPlan(t, gh, in)
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	rubyItem(t, items)
}

// --- the fingerprint ---

func TestRubyFingerprintHoldsVulnerabilityIDs(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	plan := func(ids ...string) LanguageItem {
		var fs []scanner.Finding
		for _, id := range ids {
			fs = append(fs, gemFinding(id, "rexml", "3.4.1", "3.4.2", appGemDir+"rexml-3.4.1.gemspec"))
		}
		return rubyItem(t, rubyPlan(t, gh, langInput("shop", "api", fs...)))
	}
	a, b, ab := plan("CVE-A"), plan("CVE-B"), plan("CVE-B", "CVE-A")
	fa, fb, fab := LanguageInputFingerprint(a), LanguageInputFingerprint(b), LanguageInputFingerprint(ab)
	if fa == fb || fa == fab || fb == fab {
		t.Errorf("fingerprints: %s %s %s", fa, fb, fab)
	}
	// The order of the findings makes no difference.
	again := plan("CVE-A", "CVE-B")
	if LanguageInputFingerprint(again) != fab {
		t.Error("the order of the findings changed the fingerprint")
	}
	if got := rubyVulnKeys(ab.Packages[0]); strings.Join(got, ",") != "CVE-A,CVE-B" {
		t.Errorf("keys = %v", got)
	}
	// The target the update stage chooses is not an input of the update.
	chosen := ab
	chosen.Packages = append([]LanguagePackage(nil), ab.Packages...)
	chosen.Packages[0].SelectionLowerBound = "3.4.2"
	if LanguageInputFingerprint(chosen) != fab {
		t.Error("the target changed the fingerprint")
	}
	// A Ruby-side package is not part of what the update is made from.
	withSide := ab
	withSide.Packages = append(append([]LanguagePackage(nil), ab.Packages...), LanguagePackage{Name: "json", Ecosystem: typeGemspec, Installed: "2.9.1", Action: ActionManual, Reason: ReasonRubyBundledGem})
	if LanguageInputFingerprint(withSide) != fab {
		t.Error("a manual package changed the fingerprint")
	}
}

// The vulnerabilities of other managers' packages do not enter the
// fingerprint as they did not before.
func TestFingerprintOfOtherManagersHasNoVulnerabilities(t *testing.T) {
	for _, p := range []LanguagePackage{
		{Name: "lodash", Ecosystem: typeNodePkg, CVEs: []CVERef{{VulnID: "CVE-1"}}},
		{Name: "x", Ecosystem: typePythonPkg, CVEs: []CVERef{{VulnID: "CVE-1"}}},
	} {
		if got := vulnKeys(p); got != nil {
			t.Errorf("%s: %v", p.Ecosystem, got)
		}
	}
	c := LanguagePackage{Name: "tokio", Ecosystem: typeCargo, CVEs: []CVERef{{VulnID: "CVE-1", FixedVers: []string{"1.2, 1.3"}}}}
	if got := vulnKeys(c); len(got) != 1 || got[0] != "CVE-1=1.2,1.3" {
		t.Errorf("cargo: %v", got)
	}
}

// When the files cannot be looked at, the Ruby item stays, with the outcome of
// the read, and the gems the image alone decides keep their own reasons.
func TestLanguagePlan_RubyKeptWhenTheSourceCannotBeRead(t *testing.T) {
	for name, setup := range map[string]func(gh *fakeGitHub){
		"the branch does not resolve": func(gh *fakeGitHub) { gh.branchErr["ex/app"] = errors.New("boom") },
		"the directory cannot be listed": func(gh *fakeGitHub) {
			gh.listErr["ex/app/svc"] = errors.New("boom")
		},
	} {
		t.Run(name, func(t *testing.T) {
			gh := newFakeGitHub()
			rubyRepo(gh, "svc", maybeFiles(t))
			setup(gh)
			it := rubyItem(t, rubyPlan(t, gh, gemInputOf(maybeScan(t))))
			if it.Category != CategoryFailed || it.Reason != ReasonSourceError {
				t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
			}
			if p := onePkg(t, it, "json", "2.9.1", ActionManual); p.Reason != ReasonRubyBundledGem {
				t.Errorf("json 2.9.1 = %+v", p)
			}
			app := onePkg(t, it, "activesupport", "7.2.2.1", "")
			if app.Reason != "" || app.SelectionLowerBound != "" {
				t.Errorf("activesupport = %+v", app)
			}
		})
	}
}

func TestLanguagePlan_RubyDeferredWhenThePassIsOver(t *testing.T) {
	gh := newFakeGitHub()
	rubyRepo(gh, "svc", maybeFiles(t))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	plan := langPlanCtx(t, ctx, gh, []DependencyMapping{depMapping("compose/shop/api", "ex/app", "svc")}, nil, gemInputOf(maybeScan(t)))
	it := rubyItem(t, plan.LanguageItems)
	if it.Category != CategoryDeferred {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	onePkg(t, it, "json", "2.9.1", ActionManual)
}
