package remediation

import (
	"regexp"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// gemLocation says where in an image a gem's specification was found, which
// decides whether Gemfile.lock can have anything to do with it.
type gemLocation int

const (
	// gemLocApp: a gem installed for the application, which a Gemfile.lock
	// can describe.
	gemLocApp gemLocation = iota
	// gemLocRuby: a gem that comes with Ruby itself (a default or bundled
	// gem), which a Gemfile.lock does not change.
	gemLocRuby
	// gemLocUnknown: a place that does not say where the gem came from.
	gemLocUnknown
)

// reason is the reason a gem that is not the application's goes to a person
// with; "" for an application gem.
func (g gemLocation) reason() Reason {
	switch g {
	case gemLocRuby:
		return ReasonRubyBundledGem
	case gemLocUnknown:
		return ReasonGemLocationUnknown
	}
	return ""
}

var (
	// rubyGemDirRE is the gem directory of a Ruby install, the path of a
	// gemspec in it with its leading slash left off:
	// <prefix>/lib/ruby/gems/<abi>/specifications/<file>, where <abi> is
	// three numbers. A gemspec in the default/ directory below it is not
	// matched by this (see rubyDefaultDirRE).
	rubyGemDirRE     = regexp.MustCompile(`^(?:(.*)/)?lib/ruby/gems/([0-9]+\.[0-9]+\.[0-9]+)/specifications/[^/]+$`)
	rubyDefaultDirRE = regexp.MustCompile(`^(?:(.*)/)?lib/ruby/gems/([0-9]+\.[0-9]+\.[0-9]+)/specifications/default/[^/]+$`)
)

// gemLocator classifies the places of gem specifications found in one image
// scan. It learns from the scan's package list which Ruby installs the image
// has, by the default gems they hold.
type gemLocator struct {
	// rubies holds the Ruby installs that have a gemspec in their
	// specifications/default directory, as "<prefix>\x00<abi>".
	rubies    map[string]bool
	truncated bool
}

// newGemLocator reads the packages of an image scan. truncated says the list
// is not all of what Trivy reported, so the absence of a default gem in it
// proves nothing.
func newGemLocator(results []scanner.ResultPackages, truncated bool) *gemLocator {
	g := &gemLocator{rubies: map[string]bool{}, truncated: truncated}
	for _, r := range results {
		if r.Type != typeGemspec {
			continue
		}
		for _, p := range r.Packages {
			if !canonicalGemPath(p.PkgPath) {
				continue
			}
			if m := rubyDefaultDirRE.FindStringSubmatch(p.PkgPath); m != nil {
				g.rubies[m[1]+"\x00"+m[2]] = true
			}
		}
	}
	return g
}

// newGemLocatorFromScan is newGemLocator for the packages of a scan.
func newGemLocatorFromScan(scan *scanner.ImageScan) *gemLocator {
	return newGemLocator(scan.Packages, scan.PackagesTruncated)
}

// canonicalGemPath reports whether a path is written in one way only: only
// printable ASCII (no control character, newline and tab included), no empty
// segment (a leading, trailing or doubled slash) and no "." or ".." in it. A
// path that is not may name a place by a spelling the patterns do not see.
func canonicalGemPath(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] >= 0x7f {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// classify places the gemspec file a finding was found at (its package path,
// as the scanner keeps it: without a leading slash).
//
//   - A path with /specifications/default/ in it is Ruby's own: default gems
//     are where Ruby installs them, whatever the prefix.
//   - A path with /rubygems-integration/ in it, or one under usr/share/gems
//     or usr/lib64/gems, is a distribution's package of a gem (Debian puts
//     them under usr/share and under usr/lib/<arch>, Fedora under
//     usr/share/gems and usr/lib64/gems, Ruby's bundled gems among them),
//     which no Gemfile.lock manages; its origin is unknown.
//   - A gemspec directly in <prefix>/lib/ruby/gems/<abi>/specifications is
//     Ruby's own (a bundled gem) when the scan, complete, lists a default
//     gem of the same prefix and abi; with no such gem in the list, or a
//     list cut short, it is unknown.
//   - No path, a path that is not canonical (see canonicalGemPath), or a path
//     with no specifications directory in it, is unknown.
//   - Anything else under a specifications directory is the application's.
func (g *gemLocator) classify(pkgPath string) gemLocation {
	if pkgPath == "" || !canonicalGemPath(pkgPath) {
		return gemLocUnknown
	}
	p := "/" + pkgPath
	switch {
	case strings.Contains(p, "/specifications/default/"):
		return gemLocRuby
	case strings.Contains(p, "/rubygems-integration/"),
		strings.HasPrefix(p, "/usr/share/gems/"), strings.HasPrefix(p, "/usr/lib64/gems/"):
		return gemLocUnknown
	}
	if m := rubyGemDirRE.FindStringSubmatch(pkgPath); m != nil {
		if !g.truncated && g.rubies[m[1]+"\x00"+m[2]] {
			return gemLocRuby
		}
		return gemLocUnknown
	}
	if !strings.Contains(p, "/specifications/") {
		return gemLocUnknown
	}
	return gemLocApp
}
