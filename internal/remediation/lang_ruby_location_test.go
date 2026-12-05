package remediation

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func gemspecResult(paths ...string) []scanner.ResultPackages {
	rp := scanner.ResultPackages{Target: "Ruby", Type: "gemspec"}
	for _, p := range paths {
		rp.Packages = append(rp.Packages, scanner.Package{Name: "x", Version: "1.0", PkgPath: p})
	}
	return []scanner.ResultPackages{rp}
}

func TestGemLocatorClassify(t *testing.T) {
	std := gemspecResult(
		"usr/local/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec",
		"usr/local/lib/ruby/gems/3.4.0/specifications/net-imap-0.5.8.gemspec",
		"usr/local/bundle/ruby/3.4.0/specifications/rack-3.2.8.gemspec",
	)
	loc := newGemLocator(std, false)
	for _, c := range []struct {
		path string
		want gemLocation
		why  string
	}{
		{"usr/local/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec", gemLocRuby, "a default gem"},
		{"opt/ruby/lib/ruby/gems/3.3.0/specifications/default/uri-1.0.3.gemspec", gemLocRuby, "a default gem under another prefix, not in the list"},
		{"specifications/default/x.gemspec", gemLocRuby, "a default gem with nothing before it"},
		{"anything/specifications/default/deeper/x.gemspec", gemLocRuby, "default/ anywhere"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/net-imap-0.5.8.gemspec", gemLocRuby, "a bundled gem of a Ruby with default gems in the list"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/other-1.0.gemspec", gemLocRuby, "another bundled gem there"},
		{"usr/local/lib/ruby/gems/3.3.0/specifications/net-imap-0.5.8.gemspec", gemLocUnknown, "the same shape for another abi"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/./net-imap.gemspec", gemLocUnknown, "a dot segment"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/../specifications/net-imap.gemspec", gemLocUnknown, "a dot dot segment"},
		{"usr/local/lib/ruby/gems/3.4.0//specifications/net-imap.gemspec", gemLocUnknown, "an empty segment"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/default/./json-2.9.1.gemspec", gemLocUnknown, "a dot segment under default"},
		{"/usr/local/bundle/ruby/3.4.0/specifications/rack-3.2.8.gemspec", gemLocUnknown, "a leading slash"},
		{"x\nusr/local/lib/ruby/gems/3.4.0/specifications/net-imap-0.5.8.gemspec", gemLocUnknown, "a newline in the prefix"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/default/json\t-2.9.1.gemspec", gemLocUnknown, "a tab"},
		{"usr/local/bundle/ruby/3.4.0/specifications/r\x00ack.gemspec", gemLocUnknown, "a NUL"},
		{"usr/local/bundle/ruby/3.4.0/specifications/r\u00e9ack.gemspec", gemLocUnknown, "non-ASCII"},
		{"usr/lib/ruby/gems/3.4.0/specifications/net-imap-0.5.8.gemspec", gemLocUnknown, "the same shape for another prefix"},
		{"lib/ruby/gems/3.4.0/specifications/x.gemspec", gemLocUnknown, "no prefix and no default gem for it"},
		{"usr/share/rubygems-integration/all/specifications/rake-13.0.6.gemspec", gemLocUnknown, "Debian, usr/share"},
		{"usr/lib/aarch64-linux-gnu/rubygems-integration/3.3.0/specifications/ffi-1.17.0.gemspec", gemLocUnknown, "Debian, usr/lib/<multiarch>"},
		{"usr/lib/x86_64-linux-gnu/rubygems-integration/3.3.0/specifications/default/json.gemspec", gemLocRuby, "default/ comes first"},
		{"rubygems-integration/all/specifications/x.gemspec", gemLocUnknown, "rubygems-integration at the start"},
		{"usr/share/gems/specifications/net-imap-0.5.8.gemspec", gemLocUnknown, "Fedora, usr/share/gems"},
		{"usr/lib64/gems/ruby/json-2.9.1/../../../share/x.gemspec", gemLocUnknown, "not canonical"},
		{"usr/lib64/gems/specifications/x.gemspec", gemLocUnknown, "Fedora, usr/lib64/gems"},
		{"usr/share/gems/specifications/default/json-2.9.1.gemspec", gemLocRuby, "Fedora default gem"},
		{"app/usr/share/gems/specifications/x.gemspec", gemLocApp, "usr/share/gems below another directory"},
		{"", gemLocUnknown, "no path"},
		{"usr/local/lib/ruby/gems/3.4.0/gems/rack-3.2.8/rack.gemspec", gemLocUnknown, "not under specifications"},
		{"app/vendor/bundle/ruby/3.4.0/gems/x-1.0/x.gemspec", gemLocUnknown, "a gemspec in a gem's own directory"},
		{"usr/local/bundle/ruby/3.4.0/specifications/rack-3.2.8.gemspec", gemLocApp, "a bundle"},
		{"usr/local/bundle/specifications/rack-3.2.8.gemspec", gemLocApp, "GEM_HOME"},
		{"gems/ruby/3.4.0/specifications/rack-3.2.8.gemspec", gemLocApp, "/gems/ruby/<abi>"},
		{"app/vendor/bundle/ruby/4.0.0/specifications/rack-3.2.8.gemspec", gemLocApp, "vendor/bundle"},
		{"usr/src/app/vendor/bundle/ruby/3.4.0/specifications/rack.gemspec", gemLocApp, "usr/src/app"},
		{"usr/local/lib/ruby/gems/3.4.0/specifications/sub/x.gemspec", gemLocApp, "a subdirectory other than default"},
		{"usr/local/lib/ruby/gems/3.4/specifications/x.gemspec", gemLocApp, "an abi of two numbers is not the Ruby shape"},
		{"srv/specifications/x.gemspec", gemLocApp, "any other specifications directory"},
	} {
		if got := loc.classify(c.path); got != c.want {
			t.Errorf("%s: classify(%q) = %d, want %d", c.why, c.path, got, c.want)
		}
	}
}

func TestGemLocatorTruncatedAndMissingDefaults(t *testing.T) {
	bundled := "usr/local/lib/ruby/gems/3.4.0/specifications/net-imap-0.5.8.gemspec"
	def := "usr/local/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec"
	// The default gem is in the list but the list was cut short.
	if got := newGemLocator(gemspecResult(def, bundled), true).classify(bundled); got != gemLocUnknown {
		t.Errorf("truncated list: %d", got)
	}
	// A default gem itself is Ruby's own whatever the list says.
	if got := newGemLocator(gemspecResult(def), true).classify(def); got != gemLocRuby {
		t.Errorf("truncated list, default gem: %d", got)
	}
	// No default gem in the complete list.
	if got := newGemLocator(gemspecResult(bundled), false).classify(bundled); got != gemLocUnknown {
		t.Errorf("no default gem: %d", got)
	}
	// An empty list.
	if got := newGemLocator(nil, false).classify(bundled); got != gemLocUnknown {
		t.Errorf("empty list: %d", got)
	}
	// Only gemspec results of a scan count.
	other := []scanner.ResultPackages{{Type: "bundler", Packages: []scanner.Package{{PkgPath: def}}}}
	if got := newGemLocator(other, false).classify(bundled); got != gemLocUnknown {
		t.Errorf("another result type: %d", got)
	}
	// Two installs in one image are told apart by prefix and abi.
	two := gemspecResult(
		"usr/local/lib/ruby/gems/3.4.0/specifications/default/a.gemspec",
		"opt/ruby-3.3/lib/ruby/gems/3.3.0/specifications/default/b.gemspec",
	)
	loc := newGemLocator(two, false)
	for p, want := range map[string]gemLocation{
		"opt/ruby-3.3/lib/ruby/gems/3.3.0/specifications/x.gemspec": gemLocRuby,
		"usr/local/lib/ruby/gems/3.4.0/specifications/x.gemspec":    gemLocRuby,
		"opt/ruby-3.3/lib/ruby/gems/3.4.0/specifications/x.gemspec": gemLocUnknown,
	} {
		if got := loc.classify(p); got != want {
			t.Errorf("%s: %d, want %d", p, got, want)
		}
	}
	// The scan's own field is used.
	scan := &scanner.ImageScan{Packages: gemspecResult(def, bundled), PackagesTruncated: true}
	if got := newGemLocatorFromScan(scan).classify(bundled); got != gemLocUnknown {
		t.Errorf("from a truncated scan: %d", got)
	}
	scan.PackagesTruncated = false
	if got := newGemLocatorFromScan(scan).classify(bundled); got != gemLocRuby {
		t.Errorf("from a scan: %d", got)
	}
}

func TestGemLocationReasons(t *testing.T) {
	if gemLocApp.reason() != "" || gemLocRuby.reason() != "ruby_bundled_gem" || gemLocUnknown.reason() != "gem_location_unknown" {
		t.Error("reasons")
	}
}

// The directories Trivy 0.76.2 found gemspecs in, in the public images of
// thirteen applications (testdata/ruby/gemspec-dirs: directory, count).
func TestGemLocatorRealImages(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "ruby", "gemspec-dirs", "*.tsv"))
	if err != nil || len(files) != 13 {
		t.Fatalf("%d files, %v", len(files), err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		type dir struct {
			path string
			n    int
		}
		var dirs []dir
		var paths []string
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			p, count, _ := strings.Cut(line, "\t")
			n, err := strconv.Atoi(count)
			if err != nil {
				t.Fatal(err)
			}
			dirs = append(dirs, dir{p, n})
			for i := 0; i < n; i++ {
				paths = append(paths, p+"/gem"+strconv.Itoa(i)+"-1.0.0.gemspec")
			}
		}
		loc := newGemLocator(gemspecResult(paths...), false)
		var ruby, app int
		for _, d := range dirs {
			got := loc.classify(d.path + "/gem0-1.0.0.gemspec")
			switch {
			case strings.HasPrefix(d.path, "usr/local/lib/ruby/gems/"):
				if got != gemLocRuby {
					t.Errorf("%s: %s is %d, want Ruby's", f, d.path, got)
				}
				ruby += d.n
			case strings.Contains(d.path, "/specifications"):
				if got != gemLocApp {
					t.Errorf("%s: %s is %d, want the application's", f, d.path, got)
				}
				app += d.n
			default:
				t.Errorf("%s: unexpected directory %s", f, d.path)
			}
		}
		if ruby == 0 || app == 0 {
			t.Errorf("%s: %d Ruby gems and %d application gems", f, ruby, app)
		}
	}
}

// A path in the package list that is not written in one way is not evidence
// of a Ruby install.
func TestGemLocatorIgnoresNonCanonicalListedPaths(t *testing.T) {
	loc := newGemLocator(gemspecResult("usr/local/lib/ruby/gems/3.4.0/specifications/default/./json-2.9.1.gemspec", "a\nusr/local/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec"), false)
	if got := loc.classify("usr/local/lib/ruby/gems/3.4.0/specifications/net-imap-0.5.8.gemspec"); got != gemLocUnknown {
		t.Errorf("got %v", got)
	}
}
