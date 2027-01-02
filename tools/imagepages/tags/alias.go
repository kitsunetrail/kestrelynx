package tags

import (
	"regexp"
	"strings"
)

// alias is a tag name that starts with a version, split into its parts.
type alias struct {
	name       string
	version    string // leading \d+(\.\d+)*
	variant    string // the rest, without one leading "-"
	prerelease bool
}

var (
	versionPattern    = regexp.MustCompile(`^\d+(\.\d+)*`)
	prereleasePattern = regexp.MustCompile(`(?i)^(rc|alpha|beta|preview|dev|nightly|ea|pre)[0-9.]*$`)
)

// splitAlias reports false for a name that does not start with a digit.
func splitAlias(name string) (alias, bool) {
	version := versionPattern.FindString(name)
	if version == "" {
		return alias{}, false
	}
	rest := name[len(version):]
	a := alias{name: name, version: version, variant: strings.TrimPrefix(rest, "-")}
	// Anything glued to the version, as in "3.16.0a3", marks a prerelease.
	a.prerelease = rest != "" && rest[0] != '-'
	for _, token := range strings.Split(a.variant, "-") {
		if prereleasePattern.MatchString(token) {
			a.prerelease = true
		}
	}
	return a, true
}

// The OS release names a variant can carry. An alias naming one pins the base
// image, so it is not covered separately.
var (
	osReleaseNames = map[string]bool{
		// Debian
		"buster": true, "bullseye": true, "bookworm": true, "trixie": true, "forky": true,
		"duke": true, "sid": true, "stretch": true, "jessie": true,
		// Ubuntu
		"focal": true, "jammy": true, "noble": true, "oracular": true, "plucky": true,
		"questing": true, "resolute": true, "stonking": true, "tenacious": true,
	}
	// Names that carry a release number, and the Windows ones.
	osReleasePattern = regexp.MustCompile(
		`^(alpine[0-9][0-9.]*|ubi[0-9]+.*|ol[0-9]+.*|al20[0-9][0-9]|windowsservercore.*|nanoserver.*|ltsc20[0-9][0-9]|1809)$`)
)

// developmentChannels are the aliases of an entry that follows a branch still
// under development, such as alpine:edge or ubuntu:devel. Such an entry has
// no release to compare with.
var developmentChannels = map[string]bool{
	"edge": true, "devel": true, "rawhide": true, "testing": true, "unstable": true, "nightly": true,
}

func (a alias) namesOSRelease() bool {
	for _, token := range strings.Split(a.variant, "-") {
		if osReleaseNames[token] || osReleasePattern.MatchString(token) {
			return true
		}
	}
	return false
}

// componentCount is the number of dot-separated components of a version.
func componentCount(version string) int {
	return strings.Count(version, ".") + 1
}

// compareVersions compares two versions numerically, component by component,
// and returns -1, 0 or 1. A version that only extends the other is newer.
// Components are compared as digit strings, so their size is not limited.
func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, y := strings.TrimLeft(as[i], "0"), strings.TrimLeft(bs[i], "0")
		switch {
		case len(x) != len(y):
			return sign(len(x) - len(y))
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return sign(len(as) - len(bs))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
