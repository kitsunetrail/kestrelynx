package remediation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readComposerTestdata(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "composer", rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const miniComposerLock = `{
    "_readme": ["x"],
    "content-hash": "0123456789abcdef0123456789abcdef",
    "packages": [
        {
            "name": "a/one",
            "version": "v1.2.3",
            "source": {"type": "git", "url": "https://example.test/one.git", "reference": "r1"},
            "dist": {"type": "zip", "url": "https://example.test/one.zip", "reference": "r1", "shasum": ""},
            "require": {"php": ">=8.1", "b/two": "^2.0"},
            "conflict": [],
            "replace": {"c/old": "self.version"},
            "provide": {"psr/x-implementation": "1.0"},
            "type": "metapackage"
        },
        {"name": "b/two", "version": "2.1.0"}
    ],
    "packages-dev": [
        {"name": "d/dev-tool", "version": "dev-main", "dist": null}
    ],
    "aliases": [],
    "minimum-stability": "stable",
    "stability-flags": {},
    "prefer-stable": false,
    "prefer-lowest": false,
    "platform": {"php": ">=8.1"},
    "platform-dev": [],
    "platform-overrides": {"php": "8.2.0"},
    "plugin-api-version": "2.6.0"
}`

func TestParseComposerLockMini(t *testing.T) {
	l, err := parseComposerLock([]byte(miniComposerLock))
	if err != nil {
		t.Fatal(err)
	}
	if l.ContentHash != "0123456789abcdef0123456789abcdef" || l.PluginAPIVersion != "2.6.0" {
		t.Errorf("hash %q, plugin api %q", l.ContentHash, l.PluginAPIVersion)
	}
	if len(l.Packages) != 3 || l.Packages[0].Name != "a/one" || l.Packages[1].Name != "b/two" || l.Packages[2].Name != "d/dev-tool" {
		t.Fatalf("packages = %+v", l.Packages)
	}
	one := l.pkg("a/one")
	if one.Dev || one.Type != "metapackage" || one.Version != "v1.2.3" {
		t.Errorf("a/one = %+v", one)
	}
	if len(one.Require) != 2 || one.Require[0] != (composerLink{"php", ">=8.1"}) || one.Require[1] != (composerLink{"b/two", "^2.0"}) {
		t.Errorf("require = %+v", one.Require)
	}
	if len(one.Conflict) != 0 || len(one.Replace) != 1 || len(one.Provide) != 1 {
		t.Errorf("conflict %v replace %v provide %v", one.Conflict, one.Replace, one.Provide)
	}
	if one.Source == nil || *one.Source != (composerSource{"git", "https://example.test/one.git", "r1"}) {
		t.Errorf("source = %+v", one.Source)
	}
	if one.Dist == nil || *one.Dist != (composerDist{"zip", "https://example.test/one.zip", "r1", ""}) {
		t.Errorf("dist = %+v", one.Dist)
	}
	two := l.pkg("b/two")
	if two.Type != "library" || two.Source != nil || two.Dist != nil || two.HasVersionNormalized {
		t.Errorf("b/two = %+v", two)
	}
	if dev := l.pkg("d/dev-tool"); !dev.Dev || dev.Dist != nil {
		t.Errorf("d/dev-tool = %+v", dev)
	}
	if l.pkg("x/none") != nil {
		t.Error("pkg found a missing name")
	}
	if !l.AliasesEmpty || !l.HasPlatformOverrides || l.PlatformOverridesPHP != "8.2.0" || l.PlatformOverridesOther {
		t.Errorf("aliases %v overrides %v %q %v", l.AliasesEmpty, l.HasPlatformOverrides, l.PlatformOverridesPHP, l.PlatformOverridesOther)
	}
}

// TestParseComposerLockRealFiles reads three lockfiles of public
// applications and checks every entry against encoding/json and the byte
// range of its Raw value.
func TestParseComposerLockRealFiles(t *testing.T) {
	for _, c := range []struct {
		app             string
		packages, dev   int
		php, hash       string
		firstDev, first string
	}{
		{"nc3rd", 94, 0, "8.3.0", "792d01b903172e7759667f99e4dfaef6", "", "aws/aws-crt-php"},
		{"drupal-rp", 68, 0, "8.3.0", "9da5b648ef8f9502ce0e25c3d2e5ae9d", "", "asm89/stack-cors"},
		{"phpmyadmin", 58, 59, "7.2.5", "d6813237323ce9372fba701cec6173b5", "amphp/amp", "bacon/bacon-qr-code"},
	} {
		t.Run(c.app, func(t *testing.T) {
			data := readComposerTestdata(t, "apps/"+c.app+"/composer.lock")
			l, err := parseComposerLock(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(l.Packages) != c.packages+c.dev {
				t.Fatalf("packages = %d, want %d+%d", len(l.Packages), c.packages, c.dev)
			}
			if l.ContentHash != c.hash || !l.AliasesEmpty || !l.HasPlatformOverrides ||
				l.PlatformOverridesPHP != c.php || l.PlatformOverridesOther {
				t.Errorf("hash %q aliases %v overrides %v %q %v", l.ContentHash, l.AliasesEmpty,
					l.HasPlatformOverrides, l.PlatformOverridesPHP, l.PlatformOverridesOther)
			}
			if l.Packages[0].Name != c.first || l.Packages[0].Dev {
				t.Errorf("first = %s dev %v", l.Packages[0].Name, l.Packages[0].Dev)
			}
			if c.dev > 0 && (l.Packages[c.packages].Name != c.firstDev || !l.Packages[c.packages].Dev || l.Packages[c.packages-1].Dev) {
				t.Errorf("first dev = %s", l.Packages[c.packages].Name)
			}
			// The top-level members cut at their own ranges.
			var top map[string]json.RawMessage
			if err := json.Unmarshal(data, &top); err != nil {
				t.Fatal(err)
			}
			for _, m := range l.Raw.Obj {
				var got, want any
				if err := json.Unmarshal(data[m.Value.Start:m.Value.End], &got); err != nil {
					t.Fatalf("%s: %v", m.Key, err)
				}
				_ = json.Unmarshal(top[m.Key], &want)
				if !jsonEqual(got, want) {
					t.Errorf("%s: range holds another value", m.Key)
				}
			}
			for i, p := range l.Packages {
				var e struct {
					Name    string                           `json:"name"`
					Version string                           `json:"version"`
					Require map[string]string                `json:"require"`
					Dist    *struct{ URL, Reference string } `json:"dist"`
				}
				if err := json.Unmarshal(data[p.Raw.Start:p.Raw.End], &e); err != nil {
					t.Fatalf("entry %d: %v", i, err)
				}
				if e.Name != p.Name || e.Version != p.Version || len(e.Require) != len(p.Require) {
					t.Fatalf("entry %d: %+v does not match %+v", i, e, p)
				}
				for _, r := range p.Require {
					if e.Require[r.Name] != r.Constraint {
						t.Errorf("%s requires %s %q, file has %q", p.Name, r.Name, r.Constraint, e.Require[r.Name])
					}
				}
				if (e.Dist == nil) != (p.Dist == nil) || (p.Dist != nil && (p.Dist.URL != e.Dist.URL || p.Dist.Reference != e.Dist.Reference)) {
					t.Errorf("%s: dist %+v, file %+v", p.Name, p.Dist, e.Dist)
				}
				if l.pkg(p.Name) != p {
					t.Errorf("pkg(%s) is another entry", p.Name)
				}
				if !strings.HasPrefix(string(data[p.Raw.Start:p.Raw.End]), "{") {
					t.Errorf("%s: range does not start at {", p.Name)
				}
			}
		})
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestParseComposerLockRefuses(t *testing.T) {
	mod := func(old, new string) string {
		t.Helper()
		if !strings.Contains(miniComposerLock, old) {
			t.Fatalf("test input lacks %q", old)
		}
		return strings.Replace(miniComposerLock, old, new, 1)
	}
	unusable := ReasonDependencyFileUnusable
	unsup := ReasonUnsupportedLockfile
	cases := []struct {
		name   string
		src    string
		reason Reason
	}{
		{"not JSON", `{`, unusable},
		{"array at top", `[]`, unusable},
		{"duplicate key", mod(`"prefer-lowest": false,`, `"prefer-lowest": false, "prefer-lowest": true,`), unusable},
		{"unknown top-level key", mod(`"aliases": [],`, `"aliases": [], "extra": {},`), unsup},
		{"no content-hash", mod(`"content-hash": "0123456789abcdef0123456789abcdef",`, ``), unusable},
		{"short content-hash", mod(`0123456789abcdef0123456789abcdef`, `0123456789abcdef`), unusable},
		{"upper case content-hash", mod(`0123456789abcdef0123456789abcdef`, `0123456789ABCDEF0123456789abcdef`), unusable},
		{"content-hash not a string", mod(`"0123456789abcdef0123456789abcdef"`, `1`), unusable},
		{"no plugin-api-version", mod(`,
    "plugin-api-version": "2.6.0"`, ``), unsup},
		{"composer 1 plugin api", mod(`"2.6.0"`, `"1.1.0"`), unsup},
		{"plugin api zero major", mod(`"2.6.0"`, `"0.9.0"`), unsup},
		{"plugin api not a string", mod(`"2.6.0"`, `2`), unusable},
		{"plugin api not a version", mod(`"2.6.0"`, `"two"`), unusable},
		{"packages missing", `{"content-hash":"0123456789abcdef0123456789abcdef","plugin-api-version":"2.6.0"}`, unusable},
		{"packages an object", `{"content-hash":"0123456789abcdef0123456789abcdef","packages":{},"plugin-api-version":"2.6.0"}`, unusable},
		{"packages-dev a string", `{"content-hash":"0123456789abcdef0123456789abcdef","plugin-api-version":"2.6.0","packages":[],"packages-dev":"x"}`, unusable},
		{"entry not an object", mod(`{"name": "b/two", "version": "2.1.0"}`, `"b/two"`), unusable},
		{"no name", mod(`{"name": "b/two", "version": "2.1.0"}`, `{"version": "2.1.0"}`), unusable},
		{"name without vendor", mod(`"b/two", "version"`, `"two", "version"`), unusable},
		{"upper case name", mod(`"b/two", "version"`, `"B/two", "version"`), unusable},
		{"name with space", mod(`"b/two", "version"`, `"b/t wo", "version"`), unusable},
		{"name not a string", mod(`"b/two", "version"`, `2, "version"`), unusable},
		{"no version", mod(`{"name": "b/two", "version": "2.1.0"}`, `{"name": "b/two"}`), unusable},
		{"version not a string", mod(`"2.1.0"`, `2.1`), unusable},
		{"empty version", mod(`"2.1.0"`, `""`), unusable},
		{"duplicate within a section", mod(`"d/dev-tool"`, `"b/two"`), unusable},
		{"duplicate across sections", mod(`"name": "d/dev-tool"`, `"name": "a/one"`), unusable},
		{"require not an object", mod(`"require": {"php": ">=8.1", "b/two": "^2.0"}`, `"require": "x"`), unusable},
		{"require non-empty array", mod(`"require": {"php": ">=8.1", "b/two": "^2.0"}`, `"require": ["php"]`), unusable},
		{"require value not a string", mod(`"b/two": "^2.0"`, `"b/two": 2`), unusable},
		{"provide value null", mod(`"psr/x-implementation": "1.0"`, `"psr/x-implementation": null`), unusable},
		{"type not a string", mod(`"type": "metapackage"`, `"type": 1`), unusable},
		{"source not an object", mod(`"source": {"type": "git", "url": "https://example.test/one.git", "reference": "r1"}`, `"source": "x"`), unusable},
		{"dist url not a string", mod(`"url": "https://example.test/one.zip"`, `"url": 3`), unusable},
		{"aliases a string", mod(`"aliases": [],`, `"aliases": "x",`), unusable},
		{"platform-overrides a string", mod(`"platform-overrides": {"php": "8.2.0"}`, `"platform-overrides": "x"`), unusable},
		{"platform-overrides non-empty array", mod(`"platform-overrides": {"php": "8.2.0"}`, `"platform-overrides": ["php"]`), unusable},
		{"entry with a lone surrogate", mod(`"v1.2.3"`, `"\ud800"`), unusable},
		{"bom", "\xef\xbb\xbf" + miniComposerLock, unusable},
		{"extra data", miniComposerLock + "\n{}", unusable},
		{"too deep", mod(`"stability-flags": {}`, `"stability-flags": `+strings.Repeat("[", 70)+strings.Repeat("]", 70)), unsup},
		{"string too long", mod(`"v1.2.3"`, `"`+strings.Repeat("a", maxComposerLockString+1)+`"`), unsup},
	}
	for _, c := range cases {
		l, err := parseComposerLock([]byte(c.src))
		if err == nil {
			t.Errorf("%s: accepted, %+v", c.name, l)
			continue
		}
		if got := unsupportedReason(err); got != c.reason {
			t.Errorf("%s: reason = %q (%v), want %q", c.name, got, err, c.reason)
		}
		if !strings.Contains(err.Error(), "composer.lock") {
			t.Errorf("%s: error does not name the file: %v", c.name, err)
		}
	}
}

func TestParseComposerLockLimits(t *testing.T) {
	build := func(n int) string {
		var sb strings.Builder
		sb.WriteString(`{"content-hash":"0123456789abcdef0123456789abcdef","plugin-api-version":"2.6.0","packages":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`{"name":"v/p`)
			sb.WriteString(itoa36(i))
			sb.WriteString(`","version":"1.0.0"}`)
		}
		sb.WriteString(`]}`)
		return sb.String()
	}
	if l, err := parseComposerLock([]byte(build(maxComposerLockPackages))); err != nil || len(l.Packages) != maxComposerLockPackages {
		t.Fatalf("at the limit: %v", err)
	}
	_, err := parseComposerLock([]byte(build(maxComposerLockPackages + 1)))
	if unsupportedReason(err) != ReasonUnsupportedLockfile {
		t.Errorf("over the limit: %v", err)
	}
}

// itoa36 writes i in base 36, which is a valid name part.
func itoa36(i int) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 36 {
		b = append([]byte{digits[i%36]}, b...)
	}
	return string(b)
}

func TestParseComposerLockFlags(t *testing.T) {
	mod := func(old, new string) *composerLock {
		t.Helper()
		l, err := parseComposerLock([]byte(strings.Replace(miniComposerLock, old, new, 1)))
		if err != nil {
			t.Fatalf("%s: %v", new, err)
		}
		return l
	}
	if l := mod(`"aliases": []`, `"aliases": [{"package": "a/one", "version": "1.0.0", "alias": "1", "alias_normalized": "1.0.0.0"}]`); l.AliasesEmpty {
		t.Error("a lock with aliases has AliasesEmpty")
	}
	if l := mod(`"aliases": [],`, ``); !l.AliasesEmpty {
		t.Error("a lock without aliases has no AliasesEmpty")
	}
	if l := mod(`{"name": "b/two", "version": "2.1.0"}`, `{"name": "b/two", "version": "2.1.0", "version_normalized": "2.1.0.0"}`); !l.pkg("b/two").HasVersionNormalized || l.pkg("a/one").HasVersionNormalized {
		t.Error("version_normalized flag")
	}
	for _, c := range []struct {
		po       string
		has      bool
		php      string
		other    bool
		describe string
	}{
		{`{"php": "8.2.0"}`, true, "8.2.0", false, "php only"},
		{`{"php": "8.2.0", "ext-gd": "1.0"}`, true, "8.2.0", true, "php and an extension"},
		{`{"ext-gd": false}`, true, "", true, "an extension only"},
		{`{"php": false}`, true, "", true, "php false"},
		{`{"php": 8}`, true, "", true, "php not a string"},
		{`[]`, false, "", false, "empty array"},
		{`{}`, false, "", false, "empty object"},
		{`null`, false, "", false, "null"},
	} {
		l := mod(`{"php": "8.2.0"}`, c.po)
		if l.HasPlatformOverrides != c.has || l.PlatformOverridesPHP != c.php || l.PlatformOverridesOther != c.other {
			t.Errorf("%s: has %v php %q other %v", c.describe, l.HasPlatformOverrides, l.PlatformOverridesPHP, l.PlatformOverridesOther)
		}
	}
	if l := mod(`"packages-dev": [
        {"name": "d/dev-tool", "version": "dev-main", "dist": null}
    ]`, `"packages-dev": null`); len(l.Packages) != 2 {
		t.Errorf("packages-dev null: %d packages", len(l.Packages))
	}
	if l := mod(`"packages-dev": [
        {"name": "d/dev-tool", "version": "dev-main", "dist": null}
    ],`, ``); len(l.Packages) != 2 {
		t.Errorf("no packages-dev: %d packages", len(l.Packages))
	}
	if l := mod(`"plugin-api-version": "2.6.0"`, `"plugin-api-version": "10.0.0"`); l.PluginAPIVersion != "10.0.0" {
		t.Error("plugin api of major 10")
	}
}
