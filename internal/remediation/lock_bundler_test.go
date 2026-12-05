package remediation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// miniLock has one of each kind of source and the optional sections.
const miniLock = `GIT
  remote: https://github.com/example/stuff.git
  revision: 0123456789abcdef0123456789abcdef01234567
  tag: v1.0
  specs:
    stuff (1.0.0)
      rack (>= 2.0, < 4)
      thor

PATH
  remote: vendor/local
  specs:
    local (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    mini_portile2 (2.8.9)
    nokogiri (1.19.7)
      mini_portile2 (~> 2.8.2)
      racc (~> 1.4)
    nokogiri (1.19.7-x86_64-linux-gnu)
      racc (~> 1.4)
    racc (1.8.1)
    rack (3.2.8)
    thor (1.4.0)

PLATFORMS
  ruby
  x86_64-linux-gnu

DEPENDENCIES
  bundler (>= 2.5)
  local!
  nokogiri
  rack (~> 3.2)
  stuff (>= 1.0)!
  tzinfo-data

CHECKSUMS
  local (0.1.0)
  mini_portile2 (2.8.9) sha256=0000000000000000000000000000000000000000000000000000000000000001
  nokogiri (1.19.7) sha256=0000000000000000000000000000000000000000000000000000000000000002
  nokogiri (1.19.7-x86_64-linux-gnu) sha256=0000000000000000000000000000000000000000000000000000000000000003
  stuff (1.0.0)

RUBY VERSION
  ruby 3.4.13p195

BUNDLED WITH
  2.6.9
`

func mustParseLock(t *testing.T, text string) *bundlerLock {
	t.Helper()
	l, err := parseBundlerLock([]byte(text))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return l
}

func unsupportedReason(err error) Reason {
	var u *UnsupportedError
	if errors.As(err, &u) {
		return u.Reason
	}
	return ""
}

func TestParseBundlerLockMini(t *testing.T) {
	l := mustParseLock(t, miniLock)
	if len(l.Sections) != 8 {
		t.Fatalf("sections = %d", len(l.Sections))
	}
	// Each section's range holds its bytes, in file order, without the blank
	// line between two.
	prevEnd := 0
	for _, s := range l.Sections {
		if l.Raw[s.Start:s.End] != s.Raw || !strings.HasPrefix(s.Raw, s.Title+"\n") || !strings.HasSuffix(s.Raw, "\n") || strings.HasSuffix(s.Raw, "\n\n") {
			t.Errorf("section %s: range %d-%d holds %q", s.Title, s.Start, s.End, s.Raw)
		}
		if s.Start < prevEnd {
			t.Errorf("section %s starts before the one before it ends", s.Title)
		}
		prevEnd = s.End
	}
	if len(l.Sources) != 2 || l.Sources[0].Kind != "GIT" || l.Sources[0].Ordinal != 0 || l.Sources[1].Kind != "PATH" || l.Sources[1].Ordinal != 1 {
		t.Fatalf("sources = %+v", l.Sources)
	}
	if l.Sources[0].Section != 0 || l.Sources[1].Section != 1 || l.Gem.Section != 2 || l.Gem.Ordinal != -1 {
		t.Errorf("section indexes: %d %d %d", l.Sources[0].Section, l.Sources[1].Section, l.Gem.Section)
	}
	g := l.Sources[0]
	if g.Remote != "https://github.com/example/stuff.git" || len(g.Header) != 3 || g.Header[2] != "  tag: v1.0" {
		t.Errorf("git header = %q", g.Header)
	}
	if len(g.Specs) != 1 || g.Specs[0].Name != "stuff" || len(g.Specs[0].Deps) != 2 {
		t.Fatalf("git specs = %+v", g.Specs)
	}
	if d := g.Specs[0].Deps[0]; d.Name != "rack" || strings.Join(d.Reqs, "|") != ">= 2.0|< 4" || d.Raw != "rack (>= 2.0, < 4)" {
		t.Errorf("dep = %+v", d)
	}
	if d := g.Specs[0].Deps[1]; d.Name != "thor" || d.Reqs != nil {
		t.Errorf("dep = %+v", d)
	}
	if got := l.gemPlatforms("nokogiri"); strings.Join(got, "|") != "|x86_64-linux-gnu" {
		t.Errorf("platforms of nokogiri = %q", got)
	}
	if v, ok := l.gemVersionOf("nokogiri"); !ok || v != "1.19.7" {
		t.Errorf("version = %q %v", v, ok)
	}
	if v, ok := l.gemVersionOf("stuff"); !ok || v != "1.0.0" || l.inGemSection("stuff") || !l.inGemSection("rack") {
		t.Errorf("stuff: %q %v", v, ok)
	}
	if _, ok := l.gemVersionOf("tzinfo-data"); ok {
		t.Error("tzinfo-data has a version")
	}
	if strings.Join(l.MissingFromSpecs, ",") != "tzinfo-data" {
		t.Errorf("missing = %q", l.MissingFromSpecs)
	}
	var bundler, stuff *bundlerDirectDep
	for i := range l.Dependencies {
		switch l.Dependencies[i].Name {
		case "bundler":
			bundler = &l.Dependencies[i]
		case "stuff":
			stuff = &l.Dependencies[i]
		}
	}
	if bundler == nil || bundler.Bang || stuff == nil || !stuff.Bang || stuff.Raw != "stuff (>= 1.0)!" {
		t.Errorf("dependencies = %+v", l.Dependencies)
	}
	if l.RubyVersion != "3.4.13" || l.BundledWith != "2.6.9" || len(l.Platforms) != 2 {
		t.Errorf("ruby %q bundled %q platforms %q", l.RubyVersion, l.BundledWith, l.Platforms)
	}
	if !l.HasChecksums || len(l.Checksums) != 5 || l.Checksums[0].Sha256 != "" || l.Checksums[1].Sha256 == "" || l.Checksums[3].Platform != "x86_64-linux-gnu" {
		t.Errorf("checksums = %+v", l.Checksums)
	}
	if l.HasRubyABIs {
		t.Error("RUBY ABIS appeared")
	}
	if !l.bundlerCooldownCapable() == false {
		t.Error("2.6.9 is not capable of cooldown")
	}
}

func TestParseBundlerLockOptionalSections(t *testing.T) {
	// Without RUBY VERSION and CHECKSUMS; with RUBY ABIS; values indented by 2.
	text := strings.Replace(miniLock, "RUBY VERSION\n  ruby 3.4.13p195\n\n", "RUBY ABIS\n  3.4\n  4.0\n\n", 1)
	text = text[:strings.Index(text, "CHECKSUMS")] + text[strings.Index(text, "RUBY ABIS"):]
	text = strings.Replace(text, "  2.6.9\n", "  4.0.20\n", 1)
	l := mustParseLock(t, text)
	if l.RubyVersion != "" || l.HasChecksums || !l.HasRubyABIs || strings.Join(l.RubyABIs, ",") != "3.4,4.0" || l.BundledWith != "4.0.20" {
		t.Errorf("ruby %q checksums %v abis %q bundled %q", l.RubyVersion, l.HasChecksums, l.RubyABIs, l.BundledWith)
	}
	if !l.bundlerCooldownCapable() {
		t.Error("4.0.20 is capable of cooldown")
	}
}

func TestParseBundlerLockIndentOfValues(t *testing.T) {
	for _, c := range []struct{ ruby, bundled string }{{"  ruby 3.4.13", "  2.6.9"}, {"   ruby 3.4.13p195", "   2.6.9"}, {"  ruby 4.0.0p0", "   4.1.1"}} {
		text := strings.Replace(miniLock, "  ruby 3.4.13p195", c.ruby, 1)
		text = strings.Replace(text, "  2.6.9\n", c.bundled+"\n", 1)
		if _, err := parseBundlerLock([]byte(text)); err != nil {
			t.Errorf("%q %q: %v", c.ruby, c.bundled, err)
		}
	}
	for _, c := range []struct{ old, new string }{
		{"  ruby 3.4.13p195", "    ruby 3.4.13p195"},
		{"  ruby 3.4.13p195", " ruby 3.4.13p195"},
		{"\n  2.6.9\n", "\n    2.6.9\n"},
	} {
		if _, err := parseBundlerLock([]byte(strings.Replace(miniLock, c.old, c.new, 1))); err == nil {
			t.Errorf("accepted %q", c.new)
		}
	}
}

func TestParseBundlerLockRefusals(t *testing.T) {
	sum := strings.Repeat("0", 64)
	for name, c := range map[string]struct {
		mutate func(string) string
		reason Reason
		detail string
	}{
		"CONTENT ADDRESSES": {func(s string) string {
			return strings.Replace(s, "RUBY VERSION", "CONTENT ADDRESSES\n  rubydex (0.4.4-aarch64-linux) 987027c9 abi=4.0 sha256="+sum+"\n\nRUBY VERSION", 1)
		}, ReasonUnsupportedLockfile, "CONTENT ADDRESSES"},
		"PLUGIN SOURCE": {func(s string) string {
			return strings.Replace(s, "RUBY VERSION", "PLUGIN SOURCE\n  remote: https://rubygems.org/\n  type: rubygems\n\nRUBY VERSION", 1)
		}, ReasonUnsupportedLockfile, "PLUGIN SOURCE"},
		"unknown section": {func(s string) string {
			return strings.Replace(s, "RUBY VERSION", "SOMETHING ELSE\n  x\n\nRUBY VERSION", 1)
		}, ReasonUnsupportedLockfile, "SOMETHING ELSE"},
		"second GEM section": {func(s string) string {
			return strings.Replace(s, "PLATFORMS", "GEM\n  remote: https://rubygems.org/\n  specs:\n    other (1.0)\n\nPLATFORMS", 1)
		}, ReasonUnsupportedLockfile, "more than one GEM"},
		"no GEM section": {func(s string) string {
			a, b := strings.Index(s, "GEM\n"), strings.Index(s, "PLATFORMS")
			return s[:a] + s[b:]
		}, ReasonUnsupportedLockfile, "no GEM"},
		"other remote": {func(s string) string {
			return strings.Replace(s, "remote: https://rubygems.org/", "remote: https://gems.example.com/", 1)
		}, ReasonUnsupportedSource, "gems.example.com"},
		"remote without slash": {func(s string) string {
			return strings.Replace(s, "remote: https://rubygems.org/", "remote: https://rubygems.org", 1)
		}, ReasonUnsupportedSource, "rubygems.org"},
		"two remotes": {func(s string) string {
			return strings.Replace(s, "  remote: https://rubygems.org/\n", "  remote: https://rubygems.org/\n  remote: https://rubygems.org/\n", 1)
		}, ReasonUnsupportedLockfile, "twice"},
		"platform on a git gem": {func(s string) string {
			return strings.Replace(s, "stuff (1.0.0)", "stuff (1.0.0-java)", 1)
		}, ReasonUnsupportedLockfile, "platform"},
		"platform on a path gem": {func(s string) string {
			return strings.Replace(s, "local (0.1.0)\n\nGEM", "local (0.1.0-java)\n\nGEM", 1)
		}, ReasonUnsupportedLockfile, "platform"},
		"git setting unknown": {func(s string) string { return strings.Replace(s, "  tag: v1.0", "  weird: x", 1) }, ReasonUnsupportedLockfile, "weird"},
		"path with revision": {func(s string) string {
			return strings.Replace(s, "  remote: vendor/local", "  remote: vendor/local\n  revision: abc", 1)
		}, ReasonUnsupportedLockfile, "revision"},
		"no specs line": {func(s string) string {
			return strings.Replace(s, "  remote: vendor/local\n  specs:\n    local (0.1.0)\n", "  remote: vendor/local\n", 1)
		}, ReasonDependencyFileUnusable, "specs"},
		"name in two sources": {func(s string) string {
			return strings.Replace(s, "    local (0.1.0)\n", "    local (0.1.0)\n    rack (3.2.8)\n", 1)
		}, ReasonUnsupportedLockfile, "more than one source"},
		"two versions": {func(s string) string {
			return strings.Replace(s, "    racc (1.8.1)\n", "    racc (1.8.1)\n    racc (1.8.0-java)\n", 1)
		}, ReasonUnsupportedLockfile, "more than one version"},
		"duplicate row": {func(s string) string {
			return strings.Replace(s, "    racc (1.8.1)\n", "    racc (1.8.1)\n    racc (1.8.1)\n", 1)
		}, ReasonDependencyFileUnusable, "twice"},
		"bang on a gem of GEM":  {func(s string) string { return strings.Replace(s, "  rack (~> 3.2)\n", "  rack (~> 3.2)!\n", 1) }, ReasonDependencyFileUnusable, "GEM section has it"},
		"git gem without bang":  {func(s string) string { return strings.Replace(s, "  stuff (>= 1.0)!\n", "  stuff (>= 1.0)\n", 1) }, ReasonDependencyFileUnusable, "without !"},
		"path gem without bang": {func(s string) string { return strings.Replace(s, "  local!\n", "  local\n", 1) }, ReasonDependencyFileUnusable, "without !"},
		"bang on a missing gem": {func(s string) string { return strings.Replace(s, "  tzinfo-data\n", "  tzinfo-data!\n", 1) }, ReasonDependencyFileUnusable, "no git or path"},
		"bang on bundler":       {func(s string) string { return strings.Replace(s, "  bundler (>= 2.5)\n", "  bundler!\n", 1) }, ReasonDependencyFileUnusable, "bundler with !"},
		"bundler too old for its requirement": {func(s string) string {
			return strings.Replace(s, "  bundler (>= 2.5)\n", "  bundler (>= 2.7)\n", 1)
		}, ReasonUnsupportedLockfile, "bundler"},
		"bundler in specs": {func(s string) string {
			return strings.Replace(s, "    racc (1.8.1)\n", "    bundler (2.6.9)\n    racc (1.8.1)\n", 1)
		}, ReasonUnsupportedLockfile, "bundler is listed"},
		"missing gem with a windows platform": {func(s string) string {
			return strings.Replace(s, "  x86_64-linux-gnu\n", "  x64-mingw-ucrt\n", 1)
		}, ReasonUnsupportedLockfile, "windows or java"},
		"missing gem with a cygwin platform": {func(s string) string {
			return strings.Replace(s, "  x86_64-linux-gnu\n", "  x86_64-cygwin\n", 1)
		}, ReasonUnsupportedLockfile, "windows or java"},
		"missing gem with a java platform": {func(s string) string { return strings.Replace(s, "  x86_64-linux-gnu\n", "  java\n", 1) }, ReasonUnsupportedLockfile, "windows or java"},
		"missing gem with a universal-java platform": {func(s string) string {
			return strings.Replace(s, "  x86_64-linux-gnu\n", "  universal-java-17\n", 1)
		}, ReasonUnsupportedLockfile, "windows or java"},
		"bundled with too old": {func(s string) string { return strings.Replace(s, "  2.6.9\n", "  2.4.22\n", 1) }, ReasonUnsupportedLockfile, "2.4.22"},
		"bundled with dev":     {func(s string) string { return strings.Replace(s, "  2.6.9\n", "  2.6.9.dev\n", 1) }, ReasonDependencyFileUnusable, "BUNDLED WITH"},
		"jruby": {func(s string) string {
			return strings.Replace(s, "  ruby 3.4.13p195", "  ruby 3.1.4p223 (jruby 9.4.0.0)", 1)
		}, ReasonUnsupportedLockfile, "only ruby"},
		"truffleruby": {func(s string) string {
			return strings.Replace(s, "  ruby 3.4.13p195", "  truffleruby 24.0.0", 1)
		}, ReasonUnsupportedLockfile, "only ruby"},
		"ruby version odd": {func(s string) string { return strings.Replace(s, "ruby 3.4.13p195", "ruby 3.4", 1) }, ReasonDependencyFileUnusable, "RUBY VERSION"},
		"no PLATFORMS": {func(s string) string {
			return strings.Replace(s, "PLATFORMS\n  ruby\n  x86_64-linux-gnu\n\n", "", 1)
		}, ReasonDependencyFileUnusable, "PLATFORMS"},
		"no DEPENDENCIES": {func(s string) string {
			a, b := strings.Index(s, "DEPENDENCIES"), strings.Index(s, "CHECKSUMS")
			return s[:a] + s[b:]
		}, ReasonDependencyFileUnusable, "DEPENDENCIES"},
		"no BUNDLED WITH":     {func(s string) string { return s[:strings.Index(s, "\nBUNDLED WITH")] }, ReasonDependencyFileUnusable, "BUNDLED WITH"},
		"section given twice": {func(s string) string { return s + "\nBUNDLED WITH\n  2.6.9\n" }, ReasonDependencyFileUnusable, "twice"},
		"empty platform list": {func(s string) string {
			return strings.Replace(s, "PLATFORMS\n  ruby\n  x86_64-linux-gnu\n", "PLATFORMS\n", 1)
		}, ReasonDependencyFileUnusable, "empty"},
		"platform twice":     {func(s string) string { return strings.Replace(s, "  ruby\n", "  ruby\n  ruby\n", 1) }, ReasonDependencyFileUnusable, "twice"},
		"platform uppercase": {func(s string) string { return strings.Replace(s, "  ruby\n", "  Ruby\n", 1) }, ReasonDependencyFileUnusable, "platform"},
		"dependency twice":   {func(s string) string { return strings.Replace(s, "  nokogiri\n", "  nokogiri\n  nokogiri\n", 1) }, ReasonDependencyFileUnusable, "twice"},
		"checksum twice": {func(s string) string {
			return strings.Replace(s, "CHECKSUMS\n  local (0.1.0)\n", "CHECKSUMS\n  local (0.1.0)\n  local (0.1.0)\n", 1)
		}, ReasonDependencyFileUnusable, "twice"},
		"checksum algorithm":    {func(s string) string { return strings.Replace(s, "sha256="+sum[1:]+"1", "md5="+sum+"1", 1) }, ReasonUnsupportedLockfile, "sha256"},
		"checksum short":        {func(s string) string { return strings.Replace(s, "sha256="+sum[1:]+"1", "sha256=abc", 1) }, ReasonUnsupportedLockfile, "sha256"},
		"crlf":                  {func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }, ReasonDependencyFileUnusable, "ASCII"},
		"no final newline":      {func(s string) string { return strings.TrimSuffix(s, "\n") }, ReasonDependencyFileUnusable, "newline"},
		"blank line at the end": {func(s string) string { return s + "\n" }, ReasonDependencyFileUnusable, "blank"},
		"two blank lines":       {func(s string) string { return strings.Replace(s, "\n\nPLATFORMS", "\n\n\nPLATFORMS", 1) }, ReasonDependencyFileUnusable, "blank"},
		"blank line first":      {func(s string) string { return "\n" + s }, ReasonDependencyFileUnusable, "blank"},
		"no blank line between": {func(s string) string { return strings.Replace(s, "\n\nPLATFORMS", "\nPLATFORMS", 1) }, ReasonDependencyFileUnusable, "no blank line"},
		"indented first line":   {func(s string) string { return "  x\n" + s }, ReasonDependencyFileUnusable, "outside"},
		"trailing space":        {func(s string) string { return strings.Replace(s, "  ruby\n", "  ruby \n", 1) }, ReasonDependencyFileUnusable, "ends with a space"},
		"tab":                   {func(s string) string { return strings.Replace(s, "    racc (1.8.1)", "\tracc (1.8.1)", 1) }, ReasonDependencyFileUnusable, "ASCII"},
		"non-ASCII name":        {func(s string) string { return strings.Replace(s, "    racc (1.8.1)", "    raccé (1.8.1)", 1) }, ReasonDependencyFileUnusable, "ASCII"},
		"quote in name":         {func(s string) string { return strings.Replace(s, "    racc (1.8.1)", "    ra'cc (1.8.1)", 1) }, ReasonDependencyFileUnusable, "not a gem"},
		"backslash in name":     {func(s string) string { return strings.Replace(s, "    racc (1.8.1)", "    ra\\cc (1.8.1)", 1) }, ReasonDependencyFileUnusable, "not a gem"},
		"name starts with dash": {func(s string) string { return strings.Replace(s, "    racc (1.8.1)", "    -racc (1.8.1)", 1) }, ReasonDependencyFileUnusable, "not a gem"},
		"empty version part":    {func(s string) string { return strings.Replace(s, "racc (1.8.1)", "racc (1..8)", 1) }, ReasonDependencyFileUnusable, "not a gem"},
		"version with quote":    {func(s string) string { return strings.Replace(s, "racc (1.8.1)", "racc (1.8')", 1) }, ReasonDependencyFileUnusable, "not a gem"},
		"requirement odd":       {func(s string) string { return strings.Replace(s, "racc (~> 1.4)", "racc (~>1.4)", 1) }, ReasonDependencyFileUnusable, "requirement"},
		"requirement bare":      {func(s string) string { return strings.Replace(s, "racc (~> 1.4)", "racc (1.4)", 1) }, ReasonDependencyFileUnusable, "requirement"},
		"requirement quote":     {func(s string) string { return strings.Replace(s, "racc (~> 1.4)", "racc (~> 1.4'; x)", 1) }, ReasonDependencyFileUnusable, "requirement"},
		"requirement newline":   {func(s string) string { return strings.Replace(s, "racc (~> 1.4)", "racc (~> 1.4\\n)", 1) }, ReasonDependencyFileUnusable, "requirement"},
		"dependency indent": {func(s string) string {
			return strings.Replace(s, "      racc (~> 1.4)\n    racc (1.8.1)", "     racc (~> 1.4)\n    racc (1.8.1)", 1)
		}, ReasonDependencyFileUnusable, "not a gem or a dependency"},
		"too many requirements": {func(s string) string {
			return strings.Replace(s, "racc (~> 1.4)", "racc ("+strings.TrimSuffix(strings.Repeat("> 1, ", 17), ", ")+")", 1)
		}, ReasonUnsupportedLockfile, "requirements"},
		"direct dependency odd": {func(s string) string { return strings.Replace(s, "  nokogiri\n", "  nokogiri (~>1)\n", 1) }, ReasonDependencyFileUnusable, "requirement"},
		"direct dependency one space": {func(s string) string {
			return strings.Replace(s, "\n  nokogiri\n", "\n nokogiri\n", 1)
		}, ReasonDependencyFileUnusable, "DEPENDENCIES"},
		"ABI odd": {func(s string) string {
			return strings.Replace(s, "RUBY VERSION", "RUBY ABIS\n  a b\n\nRUBY VERSION", 1)
		}, ReasonDependencyFileUnusable, "ABI"},
	} {
		_, err := parseBundlerLock([]byte(c.mutate(miniLock)))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		var u *UnsupportedError
		if !errors.As(err, &u) {
			t.Errorf("%s: error is %T, not an UnsupportedError", name, err)
			continue
		}
		if u.Reason != c.reason || !strings.Contains(u.Detail, c.detail) {
			t.Errorf("%s: %s / %q, want %s containing %q", name, u.Reason, u.Detail, c.reason, c.detail)
		}
	}
}

func TestParseBundlerLockLimits(t *testing.T) {
	// The size limit.
	big := miniLock + strings.Repeat(" ", maxBundlerLockBytes)
	if _, err := parseBundlerLock([]byte(big)); unsupportedReason(err) != ReasonUnsupportedLockfile {
		t.Errorf("a large file: %v", err)
	}
	gems := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "    gem%s%05d (1.0.0)\n", strings.Repeat("a", 1+i%7), i)
		}
		return b.String()
	}
	mk := func(n int) string {
		return "GEM\n  remote: https://rubygems.org/\n  specs:\n" + gems(n) + "\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  gemaa00000\n\nBUNDLED WITH\n  2.6.9\n"
	}
	if _, err := parseBundlerLock([]byte(mk(maxBundlerGemNames))); err != nil {
		t.Errorf("at the gem limit: %v", err)
	}
	if _, err := parseBundlerLock([]byte(mk(maxBundlerGemNames + 1))); unsupportedReason(err) != ReasonUnsupportedLockfile || !strings.Contains(err.Error(), "more than") {
		t.Errorf("over the gem limit: %v", err)
	}
	// The count of GIT and PATH sections.
	srcs := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString("PATH\n  remote: vendor/p")
			b.WriteString(strings.Repeat("x", i+1))
			b.WriteString("\n  specs:\n    p")
			b.WriteString(strings.Repeat("x", i+1))
			b.WriteString(" (0.1.0)\n\n")
		}
		return b.String()
	}
	tail := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\nBUNDLED WITH\n  2.6.9\n"
	if _, err := parseBundlerLock([]byte(srcs(maxBundlerSources) + tail)); err != nil {
		t.Errorf("at the source limit: %v", err)
	}
	if _, err := parseBundlerLock([]byte(srcs(maxBundlerSources+1) + tail)); unsupportedReason(err) != ReasonUnsupportedLockfile {
		t.Errorf("over the source limit: %v", err)
	}
	if maxBundlerGemNames < 510 || maxBundlerSources < 41 {
		t.Error("the limits are below what real lockfiles have")
	}
	// The count of lookups an update may make is what rules on a large
	// lockfile, so the parser does not turn one away first.
	if maxBundlerGemNames < maxGemIndexNames {
		t.Errorf("the parser takes %d gems but an update may look up %d names", maxBundlerGemNames, maxGemIndexNames)
	}
}

func TestParseBundlerLockWindowsPlatforms(t *testing.T) {
	for _, p := range []string{"ruby", "x86_64-linux", "arm64-darwin-24", "aarch64-linux-musl"} {
		if platformIsWindowsOrJava(p) {
			t.Errorf("%s is not windows or java", p)
		}
	}
	for _, p := range []string{"java", "universal-java-17", "x64-mingw-ucrt", "x64-mingw32", "x86-mswin32-60", "jruby", "universal-mingw32", "windows", "x86_64-cygwin", "x86-cygwin"} {
		if !platformIsWindowsOrJava(p) {
			t.Errorf("%s is windows or java", p)
		}
	}
	// A gem of DEPENDENCIES that a source lists is no problem on windows.
	text := strings.Replace(miniLock, "  tzinfo-data\n", "", 1)
	text = strings.Replace(text, "  x86_64-linux-gnu\n", "  x64-mingw-ucrt\n", 1)
	if l := mustParseLock(t, text); len(l.MissingFromSpecs) != 0 || !l.platformsWindowsOrJava() {
		t.Errorf("windows lock: %+v", l.MissingFromSpecs)
	}
}

func TestParseRubyVersionFile(t *testing.T) {
	for in, want := range map[string]string{"3.4.13\n": "3.4.13", "3.4.13": "3.4.13", "ruby-3.4.13\n": "3.4.13", "4.0.10": "4.0.10"} {
		if got, err := parseRubyVersionFile([]byte(in)); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "\n", "3.4\n", "ruby-3.4\n", "jruby-9.4.0.0\n", "3.4.13\n3.4.14\n", "3.4.13 \n", "ruby 3.4.13\n", "3.4.13\r\n", "3.4.0-preview1\n", "system\n", strings.Repeat("1", 100)} {
		if got, err := parseRubyVersionFile([]byte(in)); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		} else if unsupportedReason(err) != ReasonUnsupportedLockfile {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestProjectRubyVersion(t *testing.T) {
	withRuby := mustParseLock(t, miniLock)
	noRuby := mustParseLock(t, strings.Replace(miniLock, "RUBY VERSION\n  ruby 3.4.13p195\n\n", "", 1))
	// The lockfile wins over the file.
	if v, err := projectRubyVersion(withRuby, []byte("3.3.0\n"), true); err != nil || v != "3.4.13" {
		t.Errorf("lock: %q %v", v, err)
	}
	if v, err := projectRubyVersion(noRuby, []byte("ruby-3.3.1\n"), true); err != nil || v != "3.3.1" {
		t.Errorf("file: %q %v", v, err)
	}
	if _, err := projectRubyVersion(noRuby, nil, false); unsupportedReason(err) != ReasonUnsupportedLockfile {
		t.Errorf("neither: %v", err)
	}
	if _, err := projectRubyVersion(noRuby, []byte("x"), true); err == nil {
		t.Error("a bad file was accepted")
	}
	if rubySeries("3.4.13") != "3.4" || rubySeries("4.0.10") != "4.0" {
		t.Error("rubySeries")
	}
}

// The real lockfiles of eleven public applications (testdata/bundler).
func TestParseBundlerLockRealFiles(t *testing.T) {
	type want struct {
		refused string // part of the refusal, "" for accepted
		ruby    string
		bundled string
		sources int
		missing string
		sums    int
	}
	for app, w := range map[string]want{
		"chatwoot":    {ruby: "3.4.13", bundled: "2.5.16"},
		"docuseal":    {ruby: "4.0.10", bundled: "4.0.3"},
		"errbit":      {refused: "CONTENT ADDRESSES"},
		"huginn":      {ruby: "4.0.10", bundled: "4.0.21", sources: 1, missing: "tzinfo-data"},
		"loomio":      {ruby: "4.0.9", bundled: "4.0.14", sources: 1},
		"manyfold":    {ruby: "3.4.13", bundled: "4.0.14", sources: 5, sums: 375},
		"mastodon":    {ruby: "4.0.10", bundled: "4.1.1", sources: 1},
		"maybe":       {ruby: "3.4.4", bundled: "2.6.9", sources: 1, missing: "tzinfo-data"},
		"openproject": {ruby: "4.0.10", bundled: "4.0.24", sources: 41, sums: 551},
		"postal":      {ruby: "", bundled: "2.7.2"},
		"zammad":      {ruby: "3.4.13", bundled: "2.6.9", sources: 3},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "bundler", app, "Gemfile.lock"))
		if err != nil {
			t.Fatal(err)
		}
		l, err := parseBundlerLock(data)
		if w.refused != "" {
			if err == nil || !strings.Contains(err.Error(), w.refused) {
				t.Errorf("%s: err = %v, want a refusal about %s", app, err, w.refused)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", app, err)
			continue
		}
		if l.RubyVersion != w.ruby || l.BundledWith != w.bundled || len(l.Sources) != w.sources || strings.Join(l.MissingFromSpecs, ",") != w.missing || len(l.Checksums) != w.sums {
			t.Errorf("%s: ruby %q bundled %q sources %d missing %q checksums %d", app, l.RubyVersion, l.BundledWith, len(l.Sources), l.MissingFromSpecs, len(l.Checksums))
		}
		// The sections cover every byte but the blank lines between them.
		var rebuilt []string
		for _, s := range l.Sections {
			rebuilt = append(rebuilt, s.Raw)
		}
		if strings.Join(rebuilt, "\n") != string(data) {
			t.Errorf("%s: the sections do not make the file", app)
		}
		// Every gem a spec line names is a gem the lock has.
		if len(l.owner) > maxBundlerGemNames {
			t.Errorf("%s: %d gems", app, len(l.owner))
		}
	}
}

// Every platform and version the parser takes out of a section is held to the
// same length and form, so a long one in a gem the update does not touch
// still refuses the whole lockfile.
func TestParseBundlerLockLongPartsRefuseTheLock(t *testing.T) {
	long := strings.Repeat("x", maxGemVersionLen+1)
	base := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\n"
	if _, err := parseBundlerLock([]byte(base + "BUNDLED WITH\n   2.6.9\n")); err != nil {
		t.Fatal(err)
	}
	longVer := "1." + strings.Repeat("1.", 40) + "1"
	for name, text := range map[string]string{
		"spec platform":     strings.Replace(base, "rack (3.0.0)", "rack (3.0.0-"+long+")", 1) + "BUNDLED WITH\n   2.6.9\n",
		"checksum platform": base + "CHECKSUMS\n  rack (3.0.0-" + long + ") sha256=" + strings.Repeat("a", 64) + "\n\nBUNDLED WITH\n   2.6.9\n",
		"checksum version":  base + "CHECKSUMS\n  rack (" + longVer + ")\n\nBUNDLED WITH\n   2.6.9\n",
		"ruby version":      base + "RUBY VERSION\n   ruby " + longVer + "\n\nBUNDLED WITH\n   2.6.9\n",
		"bundled with":      base + "BUNDLED WITH\n   " + longVer + "\n",
		"git spec platform": "PATH\n  remote: p\n  specs:\n    p (1.0.0-" + long + ")\n\n" + base + "BUNDLED WITH\n   2.6.9\n",
		"spec version":      strings.Replace(base, "rack (3.0.0)", "rack ("+longVer+")", 1) + "BUNDLED WITH\n   2.6.9\n",
		"platforms section": strings.Replace(base, "  ruby\n", "  "+long+"\n", 1) + "BUNDLED WITH\n   2.6.9\n",
	} {
		if _, err := parseBundlerLock([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A spec or a checksum that writes the ruby platform out is the same
// distribution as one with no platform, so the lockfile is not read.
func TestParseBundlerLockExplicitRubyPlatform(t *testing.T) {
	base := "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n\n"
	if _, err := parseBundlerLock([]byte(base + "BUNDLED WITH\n   2.6.9\n")); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"a spec next to the same without":     strings.Replace(base, "    rack (3.0.0)\n", "    rack (3.0.0)\n    rack (3.0.0-ruby)\n", 1) + "BUNDLED WITH\n   2.6.9\n",
		"a spec with the suffix":              strings.Replace(base, "rack (3.0.0)", "rack (3.0.0-ruby)", 1) + "BUNDLED WITH\n   2.6.9\n",
		"a checksum next to the same without": base + "CHECKSUMS\n  rack (3.0.0) sha256=" + strings.Repeat("a", 64) + "\n  rack (3.0.0-ruby) sha256=" + strings.Repeat("a", 64) + "\n\nBUNDLED WITH\n   2.6.9\n",
		"a checksum with the suffix":          base + "CHECKSUMS\n  rack (3.0.0-ruby) sha256=" + strings.Repeat("a", 64) + "\n\nBUNDLED WITH\n   2.6.9\n",
		"a git spec with the suffix":          "PATH\n  remote: p\n  specs:\n    p (1.0.0-ruby)\n\n" + base + "BUNDLED WITH\n   2.6.9\n",
	} {
		_, err := parseBundlerLock([]byte(text))
		if unsupportedReason(err) != ReasonUnsupportedLockfile || !strings.Contains(err.Error(), "ruby platform") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
