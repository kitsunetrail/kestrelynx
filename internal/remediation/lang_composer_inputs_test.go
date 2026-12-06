package remediation

import (
	"strconv"
	"strings"
	"testing"
)

// jobManifestOf writes the composer.json of a job from the text of a project's
// composer.json and reads the result back as strict JSON.
func jobManifestOf(t *testing.T, project, php string, cooldown int64) (string, *cjValue) {
	t.Helper()
	man, err := parseComposerManifest([]byte(project))
	if err != nil {
		t.Fatalf("composer.json: %v", err)
	}
	out, err := composerJobManifest(man, php, cooldown)
	if err != nil {
		t.Fatalf("composerJobManifest: %v", err)
	}
	v, err := parseStrictJSON(out, composerEntryLimits)
	if err != nil {
		t.Fatalf("the composer.json of the job is not JSON: %v\n%s", err, out)
	}
	if v.Kind != cjObject {
		t.Fatalf("the composer.json of the job is not an object: %s", out)
	}
	return string(out), v
}

func memberKeys(v *cjValue) []string {
	var keys []string
	for _, m := range v.Obj {
		keys = append(keys, m.Key)
	}
	return keys
}

// --- the composer.json of a job ---

func TestComposerJobManifestTakesTheKeysOverUnchanged(t *testing.T) {
	// Every key that is taken over, with values of each kind: a name with
	// non-ASCII letters and an escape, versions as written, an empty require
	// that Composer wrote as a list, a null, nested objects.
	project := `{
  "name": "me/appé",
  "description": "not taken over",
  "version": "1.2.3",
  "require": {"php": ">=8.1", "a/a": "^1.0 || ^2.0", "ext-json": "*"},
  "require-dev": [],
  "conflict": {"x/y": "<1.0"},
  "replace": {"me/old": "self.version"},
  "provide": {"psr/log-implementation": "1.0"},
  "minimum-stability": "dev",
  "prefer-stable": true
}`
	out, v := jobManifestOf(t, project, "8.3.12", 0)
	src, err := parseStrictJSON([]byte(project), composerEntryLimits)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"name", "version", "require", "require-dev", "conflict", "replace", "provide", "minimum-stability", "prefer-stable", "config"}
	if got := memberKeys(v); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v\n%s", got, want, out)
	}
	for _, key := range want[:len(want)-1] {
		if !cjSame(src.get(key), v.get(key), false) {
			t.Errorf("%s = %s, want the project's", key, out)
		}
	}
	if got := v.get("name").Str; got != "me/appé" {
		t.Errorf("name = %q", got)
	}
	// An empty list stays a list: Composer reads it as no requirements.
	if !strings.Contains(out, `"require-dev":[]`) {
		t.Errorf("an empty require-dev is not written as a list: %s", out)
	}
	if !strings.HasSuffix(out, "}\n") || strings.Count(out, "\n") != 1 {
		t.Errorf("the file is one line and a newline: %q", out)
	}
}

func TestComposerJobManifestKeepsEscapesAndNullAsValues(t *testing.T) {
	// The strings are written from what they decode to. A null member and
	// characters that JSON escapes survive as the same values.
	project := `{"name":"me/app","version":null,"require":{"a/a":"^1.0"},"conflict":{"c/c":"<1 \u003e 0 \"q\" \\ \u2028 \u00e9 \ud83d\ude00"},"replace":[]}`
	out, v := jobManifestOf(t, project, "8.3.12", 0)
	if got := v.get("version"); got == nil || got.Kind != cjNull || !strings.Contains(out, `"version":null`) {
		t.Errorf("version = %+v in %s", got, out)
	}
	if got := v.get("conflict").get("c/c"); got == nil || got.Str != "<1 > 0 \"q\" \\ \u2028 \u00e9 \U0001F600" {
		t.Errorf("conflict = %+v", got)
	}
	if !strings.Contains(out, `"replace":[]`) {
		t.Errorf("an empty replace is not kept: %s", out)
	}
	// Characters that are not ASCII are written as they are, those HTML
	// escapes would change are not changed, and the line separators are
	// escaped.
	for _, want := range []string{"\u00e9", "\U0001F600", `<1 > 0`, `\u2028`} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is not in %s", want, out)
		}
	}
}

func TestComposerJobManifestLeavesTheRestBehind(t *testing.T) {
	project := `{
  "name": "me/app",
  "description": "d",
  "type": "project",
  "license": "MIT",
  "require": {"php": ">=8.1", "a/a": "^1.0"},
  "repositories": [{"type": "vcs", "url": "https://git.example/a.git"}],
  "scripts": {"post-update-cmd": "echo hi"},
  "extra": {"symfony": {"require": "6.4.*"}, "x": 1},
  "autoload": {"psr-4": {"App\\": "src/"}},
  "bin": ["bin/x"],
  "config": {
    "optimize-autoloader": true,
    "vendor-dir": "lib",
    "allow-plugins": {"a/plugin": true},
    "platform": {"php": "7.4.0", "ext-gd": "1.0"},
    "policy": {"cooldown": {"period": "3 days"}, "other": true},
    "secure-http": false
  }
}`
	out, v := jobManifestOf(t, project, "8.3.12", 0)
	if got := memberKeys(v); strings.Join(got, ",") != "name,require,config" {
		t.Errorf("keys = %v\n%s", got, out)
	}
	cfg := v.get("config")
	if got := memberKeys(cfg); strings.Join(got, ",") != "platform" {
		t.Errorf("config keys = %v\n%s", got, out)
	}
	plat := cfg.get("platform")
	if got := memberKeys(plat); strings.Join(got, ",") != "php" || plat.get("php").Str != "8.3.12" {
		t.Errorf("platform = %v\n%s", got, out)
	}
	for _, left := range []string{"git.example", "echo hi", "symfony", "psr-4", "bin/x", "lib", "a/plugin", "7.4.0", "ext-gd", "3 days", "secure-http", "optimize"} {
		if strings.Contains(out, left) {
			t.Errorf("%q of the project is in the job's composer.json: %s", left, out)
		}
	}
}

func TestComposerJobManifestCooldown(t *testing.T) {
	project := `{"name":"me/app","require":{"a/a":"^1.0"},"config":{"policy":{"cooldown":{"period":"1 day"}}}}`
	// The period is the one the plan read, in whole seconds, and only when
	// there is one.
	out, v := jobManifestOf(t, project, "8.3.12", 0)
	if v.get("config").get("policy") != nil || strings.Contains(out, "cooldown") {
		t.Errorf("a cooldown without a period: %s", out)
	}
	for _, secs := range []int64{1, 3600, 3 * 86400, 7 * 86400, maxComposerCooldownSeconds} {
		out, v = jobManifestOf(t, project, "8.3.12", secs)
		got := v.get("config").get("policy").get("cooldown").get("period")
		if got == nil || got.Kind != cjNumber || got.Num != strconv.FormatInt(secs, 10) {
			t.Errorf("%d seconds: period = %+v in %s", secs, got, out)
		}
		if plat := v.get("config").get("platform").get("php"); plat == nil || plat.Str != "8.3.12" {
			t.Errorf("%d seconds: platform = %s", secs, out)
		}
		if got := memberKeys(v.get("config")); strings.Join(got, ",") != "platform,policy" {
			t.Errorf("%d seconds: config keys = %v", secs, got)
		}
	}
}

func TestComposerJobManifestRefusals(t *testing.T) {
	man, err := parseComposerManifest([]byte(`{"name":"me/app","require":{"a/a":"^1.0"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, php := range []string{"", "8.3.12-dev", "8.3.12-beta1", "8.3.12-p1", "8.3.x", "8.3.*", "dev-main", "1.x-dev", ">=8.3", "php", "abc", "8.3.0-RC1"} {
		if out, err := composerJobManifest(man, php, 0); err == nil || out != nil {
			t.Errorf("PHP %q: %s, %v", php, out, err)
		}
	}
	// A version that reads as a plain version is written as it is given.
	for _, php := range []string{"8.3.12", "8.5.13", "7.4.33", "8.3", "8.3.12+build.1", "8.3.12+ubuntu1"} {
		out, err := composerJobManifest(man, php, 0)
		if err != nil {
			t.Errorf("PHP %q: %v", php, err)
			continue
		}
		if !strings.Contains(string(out), `"platform":{"php":"`+php+`"}`) {
			t.Errorf("PHP %q: %s", php, out)
		}
	}
	for _, secs := range []int64{-1, maxComposerCooldownSeconds + 1, 1 << 40} {
		if out, err := composerJobManifest(man, "8.3.12", secs); err == nil || out != nil {
			t.Errorf("%d seconds: %s, %v", secs, out, err)
		}
	}
}

func TestComposerJobManifestIsReadAsTheSameRequirements(t *testing.T) {
	project := phpManifest(`"repositories":[{"type":"vcs","url":"https://git.example/x.git"}]`, `"conflict":{"c/c":"<1.0"}`, `"replace":{"o/o":"self.version"}`, `"provide":{"p/p":"1.0"}`, `"minimum-stability":"RC"`, `"prefer-stable":true`)
	orig, err := parseComposerManifest([]byte(project))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := jobManifestOf(t, project, "8.3.12", 86400)
	got, err := parseComposerManifest([]byte(out))
	if err != nil {
		t.Fatalf("the job's composer.json is not read: %v", err)
	}
	for _, c := range []struct {
		what      string
		was, have []composerLink
	}{{"require", orig.Require, got.Require}, {"require-dev", orig.RequireDev, got.RequireDev}, {"conflict", orig.Conflict, got.Conflict}, {"replace", orig.Replace, got.Replace}, {"provide", orig.Provide, got.Provide}} {
		if len(c.was) != len(c.have) {
			t.Errorf("%s: %v, want %v", c.what, c.have, c.was)
			continue
		}
		for i := range c.was {
			if c.was[i] != c.have[i] {
				t.Errorf("%s: %v, want %v", c.what, c.have, c.was)
			}
		}
	}
	if got.Name != orig.Name || got.MinimumStability != "RC" || !got.HasPreferStable || !got.PreferStable {
		t.Errorf("name %q stability %q prefer-stable %v", got.Name, got.MinimumStability, got.PreferStable)
	}
	if !got.HasPlatform || got.PlatformPHP != "8.3.12" || got.PlatformOther {
		t.Errorf("platform = %v %q %v", got.HasPlatform, got.PlatformPHP, got.PlatformOther)
	}
	if got.CooldownSeconds != 86400 || got.HasRepositories {
		t.Errorf("cooldown %d, repositories %v", got.CooldownSeconds, got.HasRepositories)
	}
}

// --- the lockfile that is scanned ---

func TestComposerScanLock(t *testing.T) {
	lock := composerLockText(
		cp("a/a", "1.0.0").req("php", ">=8"),
		cp("b/b", "v2.1.0"),
		cp("c/c", "dev-main"),
		cp("d/d", "1.x-dev"),
		cp("e/e", "2.0.0-beta1"),
		cp("f/f", "3.0.0-RC2"),
		cp("t/test", "1.0.0").asDev(),
		cp("t/branch", "dev-feature").asDev(),
	)
	l, err := parseComposerLock([]byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	data, listed, err := composerScanLock(l)
	if err != nil {
		t.Fatal(err)
	}
	// Only names and versions, in the two sections; what the scanner cannot
	// compare is left out.
	const want = `{"packages":[{"name":"a/a","version":"1.0.0"},{"name":"b/b","version":"v2.1.0"},{"name":"e/e","version":"2.0.0-beta1"},{"name":"f/f","version":"3.0.0-RC2"}],"packages-dev":[{"name":"t/test","version":"1.0.0"}]}`
	if string(data) != want {
		t.Errorf("lockfile = %s\nwant       %s", data, want)
	}
	var names []string
	for _, p := range listed {
		names = append(names, p.Name+" "+p.Version)
	}
	if got := strings.Join(names, ","); got != "a/a 1.0.0,b/b v2.1.0,e/e 2.0.0-beta1,f/f 3.0.0-RC2,t/test 1.0.0" {
		t.Errorf("listed = %v", names)
	}
	if v, err := parseStrictJSON(data, composerEntryLimits); err != nil || v.get("packages") == nil {
		t.Errorf("the lockfile is not JSON: %v", err)
	}
}

func TestComposerScanLockEmptySectionsAreLists(t *testing.T) {
	l, err := parseComposerLock([]byte(composerLockText(cp("c/c", "dev-main"))))
	if err != nil {
		t.Fatal(err)
	}
	data, listed, err := composerScanLock(l)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"packages":[],"packages-dev":[]}` || len(listed) != 0 {
		t.Errorf("lockfile = %s listed %v", data, listed)
	}
}

func TestComposerScanLockRefusesAVersionThatIsNotOne(t *testing.T) {
	l, err := parseComposerLock([]byte(composerLockText(cp("a/a", "1.0.0"), cp("b/b", "not a version"))))
	if err != nil {
		t.Fatal(err)
	}
	if data, listed, err := composerScanLock(l); err == nil || data != nil || listed != nil || !strings.Contains(err.Error(), "b/b") {
		t.Errorf("%s %v %v", data, listed, err)
	}
}
