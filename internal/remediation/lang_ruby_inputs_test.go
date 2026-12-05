package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// rubyStubLock has a GIT and a PATH section, a gem no section lists, a
// dependency on bundler and a Ruby version.
const rubyStubLock = "GIT\n" +
	"  remote: https://github.com/example/widget.git\n" +
	"  revision: 0123456789abcdef0123456789abcdef01234567\n" +
	"  specs:\n" +
	"    widget (1.2.3)\n" +
	"      rack (~> 3.0, >= 3.0.1)\n" +
	"      zeta\n" +
	"    widget-extra (1.2.3)\n" +
	"\n" +
	"PATH\n" +
	"  remote: vendor/local\n" +
	"  specs:\n" +
	"    local-gem (0.1.0)\n" +
	"      activesupport (>= 7.0)\n" +
	"\n" +
	"GEM\n" +
	"  remote: https://rubygems.org/\n" +
	"  specs:\n" +
	"    activesupport (8.0.5)\n" +
	"    rack (3.2.8)\n" +
	"    zeta (1.0.0)\n" +
	"\n" +
	"PLATFORMS\n" +
	"  ruby\n" +
	"\n" +
	"DEPENDENCIES\n" +
	"  activesupport (~> 8.0)\n" +
	"  bundler (>= 2.5)\n" +
	"  local-gem!\n" +
	"  rack\n" +
	"  tzinfo-data\n" +
	"  widget (= 1.2.3)!\n" +
	"  widget-extra!\n" +
	"\n" +
	"RUBY VERSION\n" +
	"   ruby 3.4.4p34\n" +
	"\n" +
	"BUNDLED WITH\n" +
	"   2.6.9\n"

func TestBundlerGemfileLines(t *testing.T) {
	l := mustParseLock(t, rubyStubLock)
	got, err := bundlerGemfile(l, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "source 'https://rubygems.org'\n" +
		"ruby '3.4.4'\n" +
		"gem 'activesupport', '~> 8.0'\n" +
		"gem 'bundler', '>= 2.5'\n" +
		"gem 'local-gem', path: 'kl-stubs/1'\n" +
		"gem 'rack'\n" +
		"gem 'tzinfo-data', platforms: [:windows, :jruby]\n" +
		"gem 'widget', '= 1.2.3', path: 'kl-stubs/0'\n" +
		"gem 'widget-extra', path: 'kl-stubs/0'\n"
	if string(got) != want {
		t.Errorf("Gemfile:\n%s\nwant:\n%s", got, want)
	}
}

func TestBundlerGemfileWithoutRubyVersion(t *testing.T) {
	text := strings.Replace(rubyStubLock, "RUBY VERSION\n   ruby 3.4.4p34\n\n", "", 1)
	got, err := bundlerGemfile(mustParseLock(t, text), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "ruby '") {
		t.Errorf("a ruby line without RUBY VERSION:\n%s", got)
	}
}

func TestBundlerGemfilePin(t *testing.T) {
	l := mustParseLock(t, rubyStubLock)
	pins := []bundlerTarget{
		{Name: "rack", From: "3.2.8", To: "3.2.9"},
		{Name: "activesupport", From: "8.0.5", To: "8.0.5.2"},
		{Name: "zeta", From: "1.0.0", To: "1.0.1"},
	}
	got, err := bundlerGemfile(l, pins)
	if err != nil {
		t.Fatal(err)
	}
	want := "source 'https://rubygems.org'\n" +
		"ruby '3.4.4'\n" +
		"gem 'activesupport', '~> 8.0', '= 8.0.5.2'\n" +
		"gem 'bundler', '>= 2.5'\n" +
		"gem 'local-gem', path: 'kl-stubs/1'\n" +
		"gem 'rack', '= 3.2.9'\n" +
		"gem 'tzinfo-data', platforms: [:windows, :jruby]\n" +
		"gem 'widget', '= 1.2.3', path: 'kl-stubs/0'\n" +
		"gem 'widget-extra', path: 'kl-stubs/0'\n" +
		"gem 'zeta', '= 1.0.1'\n"
	if string(got) != want {
		t.Errorf("Gemfile.pin:\n%s\nwant:\n%s", got, want)
	}
	if _, err := bundlerGemfile(l, []bundlerTarget{pins[0], pins[0]}); err == nil {
		t.Error("a gem pinned twice was written")
	}
}

func TestBundlerInputsFiles(t *testing.T) {
	l := mustParseLock(t, rubyStubLock)
	in, err := buildBundlerInputs(l, []bundlerTarget{{Name: "rack", From: "3.2.8", To: "3.2.9"}})
	if err != nil {
		t.Fatal(err)
	}
	wantLock := strings.Replace(rubyStubLock, "GIT\n  remote: https://github.com/example/widget.git\n  revision: 0123456789abcdef0123456789abcdef01234567\n  specs:\n", "PATH\n  remote: kl-stubs/0\n  specs:\n", 1)
	wantLock = strings.Replace(wantLock, "PATH\n  remote: vendor/local\n", "PATH\n  remote: kl-stubs/1\n", 1)
	if string(in.Lock) != wantLock {
		t.Errorf("the job's lockfile:\n%s\nwant:\n%s", in.Lock, wantLock)
	}
	spec := string(in.Gemspecs["kl-stubs/0/widget.gemspec"])
	wantSpec := "Gem::Specification.new do |s|\n" +
		"  s.name = 'widget'\n" +
		"  s.version = '1.2.3'\n" +
		"  s.summary = 'stand-in'\n" +
		"  s.authors = ['stand-in']\n" +
		"  s.files = []\n" +
		"  s.add_runtime_dependency 'rack', '~> 3.0', '>= 3.0.1'\n" +
		"  s.add_runtime_dependency 'zeta'\n" +
		"end\n"
	if spec != wantSpec {
		t.Errorf("widget.gemspec:\n%s", spec)
	}
	if got := string(in.Gemspecs["kl-stubs/0/widget-extra.gemspec"]); !strings.Contains(got, "s.name = 'widget-extra'") || strings.Contains(got, "add_runtime_dependency") {
		t.Errorf("widget-extra.gemspec:\n%s", got)
	}
	if got := string(in.Gemspecs["kl-stubs/1/local-gem.gemspec"]); !strings.Contains(got, "s.add_runtime_dependency 'activesupport', '>= 7.0'") {
		t.Errorf("local-gem.gemspec:\n%s", got)
	}
	if len(in.Gemspecs) != 3 {
		t.Errorf("%d gemspecs, want 3", len(in.Gemspecs))
	}
	roles := map[string]string{}
	for _, f := range in.files() {
		roles[f.path] = f.role
	}
	for p, role := range map[string]string{
		"Gemfile.lock": worker.RoleLockfile, "Gemfile": worker.RoleGemfile, "Gemfile.pin": worker.RoleGemfilePin,
		"kl-stubs/0/widget.gemspec": worker.RoleStubGemspec, "kl-stubs/1/local-gem.gemspec": worker.RoleStubGemspec,
	} {
		if roles[p] != role {
			t.Errorf("role of %s = %q, want %q", p, roles[p], role)
		}
	}
	// The stand-in lockfile is one the lock parser reads, with the same gems.
	stub := mustParseLock(t, string(in.Lock))
	if len(stub.Sources) != 2 || stub.Sources[0].Kind != "PATH" || stub.Sources[0].Remote != "kl-stubs/0" {
		t.Errorf("the stand-in lockfile has %d sources", len(stub.Sources))
	}
}

func TestBundlerInputsRefuseUnsafeValues(t *testing.T) {
	cases := map[string]func(l *bundlerLock){
		"a name with a quote":          func(l *bundlerLock) { l.Dependencies[0].Name = "a'b" },
		"a name with a newline":        func(l *bundlerLock) { l.Dependencies[0].Name = "a\nb" },
		"a requirement with a quote":   func(l *bundlerLock) { l.Dependencies[0].Reqs = []string{"~> 1'.0"} },
		"a requirement with a comment": func(l *bundlerLock) { l.Dependencies[0].Reqs = []string{">= 1 # x"} },
		"a requirement with escapes":   func(l *bundlerLock) { l.Dependencies[0].Reqs = []string{"= 1\\"} },
		"a non-ASCII name":             func(l *bundlerLock) { l.Dependencies[0].Name = "gém" },
		"a ruby version with a quote":  func(l *bundlerLock) { l.RubyVersion = "3.4'.4" },
		"a dependency of a stand-in":   func(l *bundlerLock) { l.Sources[0].Specs[0].Deps[0].Name = "x'y" },
		"a stand-in version":           func(l *bundlerLock) { l.Sources[0].Specs[0].Version = "1.2'" },
		"a stand-in name":              func(l *bundlerLock) { l.Sources[0].Specs[0].Name = "w'" },
	}
	for name, mutate := range cases {
		l := mustParseLock(t, rubyStubLock)
		mutate(l)
		_, err := buildBundlerInputs(l, nil)
		if err == nil {
			t.Errorf("%s: the inputs were made", name)
		}
	}
	l := mustParseLock(t, rubyStubLock)
	if _, err := buildBundlerInputs(l, []bundlerTarget{{Name: "rack", From: "3.2.8", To: "3.2.9'"}}); err == nil {
		t.Error("a target version with a quote was written")
	}
	if _, err := buildBundlerInputs(l, []bundlerTarget{{Name: "ra'ck", From: "3.2.8", To: "3.2.9"}}); err == nil {
		t.Error("a target name with a quote was written")
	}
}

func bundlerRealLocks(t testing.TB) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, app := range []string{"chatwoot", "docuseal", "huginn", "loomio", "manyfold", "mastodon", "maybe", "openproject", "postal", "zammad"} {
		data, err := os.ReadFile(filepath.Join("testdata", "bundler", app, "Gemfile.lock"))
		if err != nil {
			t.Fatal(err)
		}
		out[app] = data
	}
	return out
}

// The lockfile with stand-in sections, put back as it is, is the original.
func TestBundlerInputsRoundTripOnRealLocks(t *testing.T) {
	for app, data := range bundlerRealLocks(t) {
		l, err := parseBundlerLock(data)
		if err != nil {
			t.Fatalf("%s: %v", app, err)
		}
		in, err := buildBundlerInputs(l, nil)
		if err != nil {
			t.Errorf("%s: %v", app, err)
			continue
		}
		stub, err := parseBundlerLock(in.Lock)
		if err != nil {
			t.Errorf("%s: the stand-in lockfile: %v", app, err)
			continue
		}
		if len(stub.Sources) != len(l.Sources) {
			t.Errorf("%s: %d stand-in sections for %d", app, len(stub.Sources), len(l.Sources))
		}
		got, err := in.restore(stub)
		if err != nil {
			t.Errorf("%s: restore: %v", app, err)
			continue
		}
		if got != string(data) {
			t.Errorf("%s: the restored lockfile is not the original", app)
		}
		if n := len(in.files()); n > worker.MaxBundlerInputs {
			t.Errorf("%s: %d files, over the %d a job takes", app, n, worker.MaxBundlerInputs)
		}
		// Every Gemfile line stays inside single quotes: no double quote, no
		// backslash and no line that is not a gem, ruby or source line.
		for _, f := range in.files() {
			if f.role == worker.RoleLockfile {
				continue
			}
			if strings.ContainsAny(string(f.content), "\"\\#") {
				t.Errorf("%s: %s holds a character outside what is generated", app, f.path)
			}
		}
	}
}

// openproject has 41 sections: Bundler writes the stand-ins in the order of
// their remote as text, which is not the order they were numbered in; the
// original sections still go back in the original order.
func TestBundlerRestoreWithSectionsInAnotherOrder(t *testing.T) {
	data := bundlerRealLocks(t)["openproject"]
	l, _ := parseBundlerLock(data)
	in, err := buildBundlerInputs(l, nil)
	if err != nil {
		t.Fatal(err)
	}
	stub := mustParseLock(t, string(in.Lock))
	// Sort the stand-in sections by their remote as text.
	type sec struct{ remote, raw string }
	var secs []sec
	for _, s := range stub.Sources {
		secs = append(secs, sec{s.Remote, stub.Sections[s.Section].Raw})
	}
	for i := range secs {
		for j := i + 1; j < len(secs); j++ {
			if secs[j].remote < secs[i].remote {
				secs[i], secs[j] = secs[j], secs[i]
			}
		}
	}
	if secs[1].remote != "kl-stubs/1" || secs[2].remote != "kl-stubs/10" {
		t.Fatalf("the order of the remotes as text: %s, %s", secs[1].remote, secs[2].remote)
	}
	var raws []string
	n := 0
	for i, s := range stub.Sections {
		if i < len(stub.Sections) && containsInt(sourceSections(stub), i) {
			raws = append(raws, secs[n].raw)
			n++
			continue
		}
		raws = append(raws, s.Raw)
	}
	swapped := mustParseLock(t, strings.Join(raws, "\n"))
	got, err := in.restore(swapped)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(data) {
		t.Error("the restored lockfile is not the original")
	}
}

func sourceSections(l *bundlerLock) []int {
	var out []int
	for _, s := range l.Sources {
		out = append(out, s.Section)
	}
	return out
}

func TestBundlerRestoreRefusesWrongStandIns(t *testing.T) {
	l := mustParseLock(t, rubyStubLock)
	in, err := buildBundlerInputs(l, nil)
	if err != nil {
		t.Fatal(err)
	}
	stub := string(in.Lock)
	cases := map[string]string{
		"a duplicated number":           strings.Replace(stub, "remote: kl-stubs/1", "remote: kl-stubs/0", 1),
		"a missing number":              strings.Replace(stub, "PATH\n  remote: kl-stubs/1\n  specs:\n    local-gem (0.1.0)\n      activesupport (>= 7.0)\n\n", "", 1),
		"an extra number":               strings.Replace(stub, "GEM\n", "PATH\n  remote: kl-stubs/2\n  specs:\n    other (1.0.0)\n\nGEM\n", 1),
		"another remote":                strings.Replace(stub, "remote: kl-stubs/1", "remote: vendor/local", 1),
		"a git section":                 strings.Replace(stub, "PATH\n  remote: kl-stubs/1\n  specs:", "GIT\n  remote: https://example.com/x.git\n  revision: 0123456789abcdef0123456789abcdef01234567\n  specs:", 1),
		"a changed dependency line":     strings.Replace(stub, "      activesupport (>= 7.0)\n", "      activesupport (>= 6.0)\n", 1),
		"a gem added to a stand-in":     strings.Replace(stub, "    local-gem (0.1.0)\n", "    local-gem (0.1.0)\n    extra (1.0.0)\n", 1),
		"a changed version":             strings.Replace(stub, "local-gem (0.1.0)", "local-gem (0.2.0)", 1),
		"a setting added to a stand-in": strings.Replace(stub, "remote: kl-stubs/1\n", "remote: kl-stubs/1\n  glob: *.gemspec\n", 1),
	}
	for name, text := range cases {
		res, err := parseBundlerLock([]byte(text))
		if err != nil {
			// A text the lock parser refuses is refused before the restore.
			continue
		}
		if _, err := in.restore(res); err == nil {
			t.Errorf("%s: the sections were restored", name)
		}
	}
	// The order of the gems inside a section is free.
	swapped := strings.Replace(stub, "    widget (1.2.3)\n      rack (~> 3.0, >= 3.0.1)\n      zeta\n    widget-extra (1.2.3)\n", "    widget-extra (1.2.3)\n    widget (1.2.3)\n      rack (~> 3.0, >= 3.0.1)\n      zeta\n", 1)
	if swapped == stub {
		t.Fatal("the gems were not swapped")
	}
	got, err := in.restore(mustParseLock(t, swapped))
	if err != nil {
		t.Fatalf("a swap of two gems of a section: %v", err)
	}
	if got != rubyStubLock {
		t.Error("the restored lockfile is not the original")
	}
}
