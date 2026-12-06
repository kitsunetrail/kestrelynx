package remediation

import (
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// composerAppLockHashes are the content-hash values of the lockfiles of the
// public applications whose composer.json is in testdata.
var composerAppLockHashes = map[string]string{
	"bookstack":        "749f0f0029066f76b1cf318d94a43c77",
	"drupal-rp":        "9da5b648ef8f9502ce0e25c3d2e5ae9d",
	"fireflyiii":       "10f2c8e3524badac06a1a01db5188b4e",
	"invoiceninja":     "cf1e67d88f3a7735005e24971f510fd2",
	"kimai":            "4c7c8d6a837e98ffdd61ef62041a34c1",
	"leantime":         "cf54ebf895e81535973e03c1a1bce306",
	"matomo":           "1b9aac1019aa77e750d6e11c4a0b8c57",
	"mediawiki-vendor": "6a9147e91c22a9e7597ab5580ade3477",
	"monica":           "cf135499df1575ba5a5747a5fcf4289c",
	"nc3rd":            "792d01b903172e7759667f99e4dfaef6",
	"phpmyadmin":       "d6813237323ce9372fba701cec6173b5", // Composer's own hash differs from this too
	"snipeit":          "7f5fea91446a728629de369650085963",
	"wallabag":         "56cd8c7af3f403a9d6938991c3e51a38",
}

// readPHPTSV reads a tab-separated file of name and result. A PHP failure is
// recorded as "" in the second map.
func readPHPTSV(t *testing.T, rel string) (results map[string]string, failed map[string]bool) {
	t.Helper()
	results, failed = map[string]string{}, map[string]bool{}
	for _, line := range strings.Split(strings.TrimRight(string(readComposerTestdata(t, rel)), "\n"), "\n") {
		f := strings.Split(line, "\t")
		last := f[len(f)-1]
		if strings.HasPrefix(last, "EXC:") || strings.HasPrefix(last, "ERROR:") || strings.HasPrefix(last, "ENCERROR:") {
			failed[f[0]] = true
			continue
		}
		results[f[0]] = last
	}
	return results, failed
}

func TestComposerContentHashApps(t *testing.T) {
	php, failed := readPHPTSV(t, "hc/php-hash.tsv")
	if len(failed) == 0 {
		t.Fatal("php-hash.tsv has no failure rows")
	}
	for app, lockHash := range composerAppLockHashes {
		data := readComposerTestdata(t, "apps/"+app+"/composer.json")
		with, without, err := composerContentHashes(data)
		if err != nil {
			t.Errorf("%s: %v", app, err)
			continue
		}
		if with != php[app+".json"] {
			t.Errorf("%s: with policy %s, PHP %s", app, with, php[app+".json"])
		}
		if app != "phpmyadmin" && with != lockHash {
			t.Errorf("%s: %s does not match the lock's %s", app, with, lockHash)
		}
		if app == "phpmyadmin" && (with == lockHash || without == lockHash) {
			t.Errorf("phpmyadmin: lock hash unexpectedly matches")
		}
		// Only bookstack has a config.policy among the files.
		if (app == "bookstack") == (with == without) {
			t.Errorf("%s: with %s, without %s", app, with, without)
		}
	}
	// The hash without config.policy (Composer 2.10 and earlier) is the one
	// the reference computation in Python gives; no PHP of that version ran.
	for rel, want := range map[string]string{
		"apps/bookstack/composer.json": "ee8ea68a46e8278e02325152e5fabe65",
		"hc/cases/cfg_policy.json":     "cdbed50243ec588d8e887e3539ed5810",
	} {
		_, without, err := composerContentHashes(readComposerTestdata(t, rel))
		if err != nil || without != want {
			t.Errorf("%s: without policy %s, %v, want %s", rel, without, err, want)
		}
	}
	// The lockfiles in testdata carry the same values.
	for _, app := range []string{"nc3rd", "drupal-rp", "phpmyadmin"} {
		l, err := parseComposerLock(readComposerTestdata(t, "apps/"+app+"/composer.lock"))
		if err != nil || l.ContentHash != composerAppLockHashes[app] {
			t.Errorf("%s: lock hash %v, %v", app, l, err)
		}
	}
}

// composerHashRefused lists the inputs PHP hashes that the plan refuses to
// hash, and why. The numbers outside the relevant keys do not matter to the
// hash, so those inputs are hashed.
var composerHashRefused = map[string]string{
	"cfg_dup":       "repeated key",
	"dup_keys":      "repeated key",
	"dup_nested":    "repeated key",
	"numkeys_dup":   "repeated key",
	"depth_arr_510": "nesting deeper than 64",
	"depth_obj_510": "nesting deeper than 64",
	"depth_obj_511": "nesting deeper than 64",
	"extra_float":   "a fraction in extra",
	"top_array":     "top level is not an object",
	"top_list":      "top level is not an object",
}

// composerEncodeRefused lists the inputs PHP encodes that the whole-value
// encoding refuses: the ones above, and every number PHP writes as a float
// or reads from an exponent.
func composerEncodeRefused(name string) bool {
	if _, ok := composerHashRefused[name]; ok {
		return true
	}
	return strings.HasPrefix(name, "float_") || strings.HasPrefix(name, "bigint_") || name == "int_exp"
}

func composerCaseNames(t *testing.T) []string {
	t.Helper()
	fs, err := filepath.Glob(filepath.Join("testdata", "composer", "hc", "cases", "*.json"))
	if err != nil || len(fs) != 105 {
		t.Fatalf("cases: %d files, %v", len(fs), err)
	}
	var names []string
	for _, f := range fs {
		names = append(names, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	sort.Strings(names)
	return names
}

// TestComposerContentHashCases runs the 105 inputs PHP was asked about. Each
// either has the hash Composer computes, or is refused; a refusal is for one
// of the reasons in composerNotComputed or because PHP fails too.
func TestComposerContentHashCases(t *testing.T) {
	php, failed := readPHPTSV(t, "hc/php-hash.tsv")
	var computed, refused, phpFailed int
	refusedOK := map[string]bool{}
	for _, name := range composerCaseNames(t) {
		data := readComposerTestdata(t, "hc/cases/"+name+".json")
		with, _, err := composerContentHashes(data)
		key := name + ".json"
		switch {
		case failed[key]:
			phpFailed++
			if err == nil {
				t.Errorf("%s: PHP fails but a hash %s was made", name, with)
			}
		case err != nil:
			refused++
			refusedOK[name] = true
			if _, ok := composerHashRefused[name]; !ok {
				t.Errorf("%s: refused (%v) but PHP has %s", name, err, php[key])
			}
		default:
			computed++
			if with != php[key] {
				t.Errorf("%s: hash %s, PHP %s", name, with, php[key])
			}
			if _, ok := composerHashRefused[name]; ok {
				t.Errorf("%s: listed as refused, but hashed", name)
			}
		}
	}
	for name := range composerHashRefused {
		if !refusedOK[name] {
			t.Errorf("%s: listed as refused but not refused", name)
		}
	}
	t.Logf("cases: %d hashed, %d refused, %d failed in PHP", computed, refused, phpFailed)
	if computed+refused+phpFailed != 105 {
		t.Errorf("counted %d", computed+refused+phpFailed)
	}
}

// TestComposerPHPEncoding checks the encoding of a whole value against what
// PHP's json_encode(json_decode($s, true)) makes of each of the 105 inputs.
func TestComposerPHPEncoding(t *testing.T) {
	enc, failed := readPHPTSV(t, "hc/php-enc.tsv")
	for _, name := range composerCaseNames(t) {
		data := readComposerTestdata(t, "hc/cases/"+name+".json")
		v, perr := parseStrictJSON(data, cjLimits{MaxBytes: 1 << 20, MaxDepth: 64, MaxValues: 1 << 20, MaxStringBytes: 1 << 20})
		var sb strings.Builder
		var eerr error
		if perr == nil {
			eerr = phpEncodeValue(&sb, v)
		}
		err := perr
		if err == nil {
			err = eerr
		}
		key := name + ".json"
		switch {
		case failed[key]:
			if err == nil {
				t.Errorf("%s: PHP fails but %q was made", name, sb.String())
			}
		case err != nil:
			if !composerEncodeRefused(name) {
				t.Errorf("%s: refused (%v) but PHP has %s", name, err, enc[key])
			}
		default:
			if sb.String() != enc[key] {
				t.Errorf("%s: %s, PHP %s", name, sb.String(), enc[key])
			}
		}
	}
}

func TestComposerContentHashShapes(t *testing.T) {
	hash := func(s string) string {
		t.Helper()
		w, _, err := composerContentHashes([]byte(s))
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return w
	}
	// Nothing relevant: the hash of "[]".
	if got := hash(`{}`); got != "d751713988987e9331980363e24189ce" {
		t.Errorf("empty = %s", got)
	}
	// Key order of the input does not matter, the order inside a value does.
	if hash(`{"name":"a/b","require":{"x/y":"1","a/b":"2"}}`) != hash(`{"require":{"x/y":"1","a/b":"2"},"name":"a/b"}`) {
		t.Error("top-level order changes the hash")
	}
	if hash(`{"require":{"x/y":"1","a/b":"2"}}`) == hash(`{"require":{"a/b":"2","x/y":"1"}}`) {
		t.Error("order inside require does not change the hash")
	}
	// Keys outside the relevant ones, and config keys other than platform
	// and policy, are not in the hash.
	if hash(`{"name":"a/b","description":"x","config":{"sort-packages":true},"scripts":{"a":"b"}}`) != hash(`{"name":"a/b"}`) {
		t.Error("an irrelevant key changed the hash")
	}
	if hash(`{"config":{"platform":{"php":"8.2"}}}`) == hash(`{}`) || hash(`{"config":{"platform":null}}`) != hash(`{}`) {
		t.Error("config.platform handling")
	}
	// A number-like key list becomes an array; "-0" is the integer 0.
	if hash(`{"extra":{"0":"x","1":"y"}}`) != hash(`{"extra":["x","y"]}`) {
		t.Error("a list-shaped object differs from an array")
	}
	if hash(`{"extra":{"1":"x","0":"y"}}`) == hash(`{"extra":["x","y"]}`) {
		t.Error("a reversed list-shaped object is a list")
	}
	if hash(`{"extra":{"a":-0}}`) != hash(`{"extra":{"a":0}}`) {
		t.Error("-0 differs from 0")
	}
	if hash(`{"extra":{"a":{}}}`) != hash(`{"extra":{"a":[]}}`) {
		t.Error("empty object differs from empty array")
	}
	// Refused forms.
	for _, s := range []string{
		`{"extra":{"a":1.5}}`, `{"extra":{"a":1e2}}`, `{"extra":{"a":9223372036854775808}}`,
		`{"extra":{"a":-9223372036854775809}}`, `[]`, `{"a":1,"a":2}`, ``, `{"name":"\ud800"}`,
	} {
		if _, _, err := composerContentHashes([]byte(s)); err == nil {
			t.Errorf("%s: no error", s)
		} else if !strings.Contains(err.Error(), "composer.json") && !strings.Contains(err.Error(), "number") && !strings.Contains(err.Error(), "integer") {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{`{"extra":{"a":9223372036854775807}}`, `{"extra":{"a":-9223372036854775808}}`} {
		hash(s)
	}
	// A value over a bound, in a file within the size bound, leaves the hash
	// uncomputed.
	big := `{"extra":"` + strings.Repeat("a", maxComposerManifestString+1) + `"}`
	if _, _, err := composerContentHashes([]byte(big)); unsupportedReason(err) != ReasonComposerLockUnverifiable {
		t.Errorf("long string: %v", err)
	}
	// Policy is in one hash only.
	w, wo, err := composerContentHashes([]byte(`{"config":{"policy":false}}`))
	if err != nil || w == wo {
		t.Errorf("policy false: %s %s %v", w, wo, err)
	}
	if wo != hash(`{}`) {
		t.Error("without policy, a policy-only file is empty")
	}
	w, wo, _ = composerContentHashes([]byte(`{"config":{"policy":null}}`))
	if w != wo {
		t.Error("policy null changes the hash")
	}
	// Encoding of strings.
	s := hash(`{"name":"a/b\u00e9\ud83d\ude00\u0001\u007f\n\"\\"}`)
	var sb strings.Builder
	phpEncodeString(&sb, "a/b\u00e9\U0001F600\x01\x7f\n\"\\")
	if sb.String() != `"a\/b\u00e9\ud83d\ude00\u0001`+"\x7f"+`\n\"\\"` {
		t.Errorf("encoded = %s", sb.String())
	}
	_ = s
}

func mustManifest(t *testing.T, src string) *composerManifest {
	t.Helper()
	m, err := parseComposerManifest([]byte(src))
	if err != nil {
		t.Fatalf("%s: %v", src, err)
	}
	return m
}

func TestParseComposerManifestApps(t *testing.T) {
	load := func(app string) *composerManifest {
		t.Helper()
		m, err := parseComposerManifest(readComposerTestdata(t, "apps/"+app+"/composer.json"))
		if err != nil {
			t.Fatalf("%s: %v", app, err)
		}
		return m
	}
	for app := range composerAppLockHashes {
		m := load(app)
		if m.Raw == nil || m.VendorDirBad || m.LockDisabled || m.PlatformOther || len(m.Require) == 0 {
			t.Errorf("%s: %+v", app, m)
		}
	}
	bs := load("bookstack")
	if !bs.HasPolicy || bs.CooldownSeconds != 14400 || bs.PolicyUnsupported != "" || bs.PlatformPHP != "8.2.0" || !bs.HasPlatform {
		t.Errorf("bookstack: policy %v cooldown %d unsupported %q platform %q", bs.HasPolicy, bs.CooldownSeconds, bs.PolicyUnsupported, bs.PlatformPHP)
	}
	if !bs.HasPreferStable || !bs.PreferStable || bs.MinimumStability != "stable" || bs.HasRepositories || bs.PackagistDisabled {
		t.Errorf("bookstack stability/repositories: %+v", bs)
	}
	if len(bs.Require) != 32 || len(bs.RequireDev) != 8 || bs.Require[0].Name != "php" || bs.Name != "bookstackapp/bookstack" || bs.HasVersion {
		t.Errorf("bookstack requires: %d %d %v", len(bs.Require), len(bs.RequireDev), bs.Name)
	}
	ff := load("fireflyiii")
	if ff.HasPolicy || ff.CooldownSeconds != 0 || ff.PolicyUnsupported != "" || ff.PlatformPHP != "8.5" || len(ff.Replace) != 3 {
		t.Errorf("fireflyiii: %+v", ff)
	}
	nc := load("nc3rd")
	if !nc.HasVersion || nc.Version != "dev-stable35" || nc.VendorDir != "." || nc.VendorDirBad || nc.Name != "nextcloud/3rdparty" {
		t.Errorf("nc3rd: version %q vendor-dir %q", nc.Version, nc.VendorDir)
	}
	if !reflect.DeepEqual(nc.AllowPlugins, map[string]bool{"cweagans/composer-patches": true}) {
		t.Errorf("nc3rd allow-plugins = %v", nc.AllowPlugins)
	}
	dr := load("drupal-rp")
	if len(dr.InstallerPaths) != 10 || dr.InstallerPathsBad || !dr.HasRepositories || dr.PackagistDisabled {
		t.Errorf("drupal-rp: %d paths, bad %v, repos %v", len(dr.InstallerPaths), dr.InstallerPathsBad, dr.HasRepositories)
	}
	if dr.InstallerPaths[0].Path != "web/core" || !reflect.DeepEqual(dr.InstallerPaths[0].Selectors, []string{"type:drupal-core"}) ||
		dr.InstallerPaths[1].Path != "web/libraries/{$name}" || len(dr.AllowPlugins) != 9 || len(dr.Conflict) != 1 {
		t.Errorf("drupal-rp paths: %+v", dr.InstallerPaths[:2])
	}
	lt := load("leantime")
	if !lt.HasMergePlugin || lt.MergeUnreadable || !reflect.DeepEqual(lt.MergeInclude, []string{"app/Plugins/*/composer.json"}) || len(lt.MergeRequire) != 0 ||
		len(lt.InstallerPaths) != 1 || len(lt.Provide) != 2 || !lt.AllowPlugins["wikimedia/composer-merge-plugin"] {
		t.Errorf("leantime: %+v", lt)
	}
	in := load("invoiceninja")
	if !in.HasMergePlugin || in.MergeUnreadable || !reflect.DeepEqual(in.MergeInclude, []string{"Modules/*/composer.json"}) ||
		!in.HasRepositories || in.MinimumStability != "dev" {
		t.Errorf("invoiceninja: %+v", in)
	}
	km := load("kimai")
	if !km.HasFlexRequire || km.FlexRequire != "6.4.*" || km.HasFlexEndpoint || !km.HasRepositories || km.HasMergePlugin || len(km.Replace) != 18 || len(km.Conflict) != 1 {
		t.Errorf("kimai: %+v", km)
	}
	wb := load("wallabag")
	if !wb.HasFlexRequire || wb.FlexRequire != "4.4.*" || wb.PlatformPHP != "7.4.29" {
		t.Errorf("wallabag: %+v", wb)
	}
	pm := load("phpmyadmin")
	if !pm.HasRepositories || pm.PackagistDisabled || pm.HasPlatform || len(pm.Conflict) != 3 {
		t.Errorf("phpmyadmin: %+v", pm)
	}
	mw := load("mediawiki-vendor")
	if mw.Name != "" || mw.VendorDir != "." || mw.VendorDirBad || mw.HasMergePlugin || mw.HasPlatform || !mw.PreferStable {
		t.Errorf("mediawiki-vendor: %+v", mw)
	}
	mo := load("monica")
	if mo.HasPlatform || mo.HasPolicy || mo.VendorDir != "vendor" || mo.HasRepositories {
		t.Errorf("monica: %+v", mo)
	}
}

func TestParseComposerManifestPolicy(t *testing.T) {
	cases := []struct {
		name       string
		config     string
		has        bool
		cooldown   int64
		unsupBlank bool // true when PolicyUnsupported must be empty
	}{
		{"none", `{}`, false, 0, true},
		{"policy null", `{"policy":null}`, false, 0, true},
		{"policy false", `{"policy":false}`, true, 0, true},
		{"policy false hides audit", `{"policy":false,"audit":{"block-abandoned":true}}`, true, 0, true},
		{"advisories block false", `{"policy":{"advisories":{"block":false}}}`, true, 0, true},
		{"advisories false", `{"policy":{"advisories":false}}`, true, 0, true},
		{"advisories ignore forms", `{"policy":{"advisories":{"ignore":["a/b"],"ignore-id":{"CVE-1":"x"},"ignore-severity":["low"],"audit":"report"}}}`, true, 0, true},
		{"malware settings", `{"policy":{"malware":{"block":false,"block-scope":"update","ignore-source":["x"],"ignore":["a/b"]}}}`, true, 0, true},
		{"abandoned false", `{"policy":{"abandoned":false}}`, true, 0, true},
		{"abandoned block false", `{"policy":{"abandoned":{"block":false,"audit":"report","ignore":{"a/*":"x"}}}}`, true, 0, true},
		{"cooldown hours", `{"policy":{"cooldown":{"period":"4 hours"}}}`, true, 14400, true},
		{"cooldown singular", `{"policy":{"cooldown":{"period":"1 week"}}}`, true, 604800, true},
		{"cooldown seconds unit", `{"policy":{"cooldown":{"period":"30 seconds"}}}`, true, 30, true},
		{"cooldown minutes", `{"policy":{"cooldown":{"period":"30 minutes"}}}`, true, 1800, true},
		{"cooldown days", `{"policy":{"cooldown":{"period":"7 days"}}}`, true, 604800, true},
		{"cooldown integer", `{"policy":{"cooldown":{"period":3600}}}`, true, 3600, true},
		{"cooldown zero", `{"policy":{"cooldown":{"period":0}}}`, true, 0, true},
		{"cooldown null period", `{"policy":{"cooldown":{"period":null}}}`, true, 0, true},
		{"cooldown no period", `{"policy":{"cooldown":{"ignore":["a/b"]}}}`, true, 0, true},
		{"cooldown false", `{"policy":{"cooldown":false}}`, true, 0, true},
		{"cooldown null", `{"policy":{"cooldown":null}}`, true, 0, true},
		{"cooldown block false", `{"policy":{"cooldown":{"block":false,"period":"1 day"}}}`, true, 86400, true},
		{"cooldown block true", `{"policy":{"cooldown":{"block":true,"period":"1 day"}}}`, true, 86400, true},
		{"cooldown ignore dropped", `{"policy":{"cooldown":{"period":"1 day","ignore":{"a/*":"x"}}}}`, true, 86400, true},
		{"cooldown ten years", `{"policy":{"cooldown":{"period":"3650 days"}}}`, true, 315360000, true},
		{"audit ignore", `{"audit":{"ignore":{"PKSA-1":"x"},"ignore-severity":["low"],"block-insecure":false,"abandoned":"report","ignore-abandoned":["a/b"]}}`, false, 0, true},
		{"audit block-abandoned false", `{"audit":{"block-abandoned":false}}`, false, 0, true},
		{"audit block-abandoned shadowed", `{"policy":{"abandoned":false},"audit":{"block-abandoned":true}}`, true, 0, true},

		{"abandoned block", `{"policy":{"abandoned":{"block":true}}}`, true, 0, false},
		{"abandoned true", `{"policy":{"abandoned":true}}`, true, 0, false},
		{"abandoned block string", `{"policy":{"abandoned":{"block":"yes"}}}`, true, 0, false},
		{"audit block-abandoned", `{"audit":{"block-abandoned":true}}`, false, 0, false},
		{"audit block-abandoned beside other policy", `{"policy":{"advisories":false},"audit":{"block-abandoned":true}}`, true, 0, false},
		{"policy ignore-unreachable", `{"policy":{"ignore-unreachable":["audit"]}}`, true, 0, false},
		{"policy ignore-unreachable true", `{"policy":{"ignore-unreachable":true}}`, true, 0, false},
		{"audit ignore-unreachable", `{"audit":{"ignore-unreachable":true}}`, false, 0, false},
		{"custom policy", `{"policy":{"my-policy":{"block":true,"sources":[]}}}`, true, 0, false},
		{"policy true", `{"policy":true}`, true, 0, false},
		{"policy string", `{"policy":"x"}`, true, 0, false},
		{"audit not an object", `{"audit":"x"}`, false, 0, false},
		{"cooldown true", `{"policy":{"cooldown":true}}`, true, 0, false},
		{"cooldown string", `{"policy":{"cooldown":"7 days"}}`, true, 0, false},
		{"cooldown block string", `{"policy":{"cooldown":{"block":"no","period":"1 day"}}}`, true, 0, false},
		{"period upper case", `{"policy":{"cooldown":{"period":"7 Days"}}}`, true, 0, false},
		{"period phrase", `{"policy":{"cooldown":{"period":"next week"}}}`, true, 0, false},
		{"period no space", `{"policy":{"cooldown":{"period":"7days"}}}`, true, 0, false},
		{"period month", `{"policy":{"cooldown":{"period":"1 month"}}}`, true, 0, false},
		{"period negative", `{"policy":{"cooldown":{"period":-5}}}`, true, 0, false},
		{"period fraction", `{"policy":{"cooldown":{"period":1.5}}}`, true, 0, false},
		{"period exponent", `{"policy":{"cooldown":{"period":1e3}}}`, true, 0, false},
		{"period numeric string", `{"policy":{"cooldown":{"period":"3600"}}}`, true, 0, false},
		{"period bool", `{"policy":{"cooldown":{"period":true}}}`, true, 0, false},
		{"period over ten years", `{"policy":{"cooldown":{"period":"3651 days"}}}`, true, 0, false},
		{"period huge seconds", `{"policy":{"cooldown":{"period":99999999999999999999}}}`, true, 0, false},
		{"period huge weeks", `{"policy":{"cooldown":{"period":"9223372036854775807 weeks"}}}`, true, 0, false},
		{"period over int64 weeks", `{"policy":{"cooldown":{"period":"99999999999999999999 weeks"}}}`, true, 0, false},
		{"period seconds over", `{"policy":{"cooldown":{"period":315360001}}}`, true, 0, false},
	}
	for _, c := range cases {
		m := mustManifest(t, `{"config":`+c.config+`}`)
		if m.HasPolicy != c.has || m.CooldownSeconds != c.cooldown || (m.PolicyUnsupported == "") != c.unsupBlank {
			t.Errorf("%s: has %v cooldown %d unsupported %q", c.name, m.HasPolicy, m.CooldownSeconds, m.PolicyUnsupported)
		}
	}
	// A stricter setting beside a cooldown keeps the cooldown, so the caller
	// can choose to report either.
	m := mustManifest(t, `{"config":{"policy":{"cooldown":{"period":"1 day"},"abandoned":{"block":true}}}}`)
	if m.CooldownSeconds != 86400 || m.PolicyUnsupported == "" {
		t.Errorf("cooldown with a strict setting: %d %q", m.CooldownSeconds, m.PolicyUnsupported)
	}
}

func TestParseComposerManifestConfig(t *testing.T) {
	type pl struct {
		has, other bool
		php        string
	}
	for _, c := range []struct {
		platform string
		want     pl
	}{
		{`{"php":"8.2.0"}`, pl{true, false, "8.2.0"}},
		{`{"php":"8.2.0","ext-gd":"1"}`, pl{true, true, "8.2.0"}},
		{`{"ext-gd":"1"}`, pl{true, true, ""}},
		{`{"php":false}`, pl{true, true, ""}},
		{`{"php":8}`, pl{true, true, ""}},
		{`{"ext-gd":false}`, pl{true, true, ""}},
		{`"8.2"`, pl{true, true, ""}},
		{`false`, pl{true, true, ""}},
		{`{}`, pl{false, false, ""}},
		{`[]`, pl{false, false, ""}},
		{`null`, pl{false, false, ""}},
	} {
		m := mustManifest(t, `{"config":{"platform":`+c.platform+`}}`)
		if got := (pl{m.HasPlatform, m.PlatformOther, m.PlatformPHP}); got != c.want {
			t.Errorf("platform %s: %+v, want %+v", c.platform, got, c.want)
		}
	}
	for _, c := range []struct {
		vd   string
		want string
		bad  bool
	}{
		{`"vendor"`, "vendor", false},
		{`"."`, ".", false},
		{`"lib/vendor"`, "lib/vendor", false},
		{`"./vendor"`, "./vendor", false},
		{`"{$cwd}/vendor"`, "{$cwd}/vendor", true},
		{`"/opt/vendor"`, "/opt/vendor", true},
		{`"../vendor"`, "../vendor", true},
		{`"a/../vendor"`, "a/../vendor", true},
		{`"~/vendor"`, "~/vendor", true},
		{`"$HOME/vendor"`, "$HOME/vendor", true},
		{`"C:\\vendor"`, `C:\vendor`, true},
		{`"\\vendor"`, `\vendor`, true},
		{`""`, "", true},
		{`1`, "vendor", true},
		{`false`, "vendor", true},
		{`null`, "vendor", false},
	} {
		m := mustManifest(t, `{"config":{"vendor-dir":`+c.vd+`}}`)
		if m.VendorDir != c.want || m.VendorDirBad != c.bad {
			t.Errorf("vendor-dir %s: %q bad %v", c.vd, m.VendorDir, m.VendorDirBad)
		}
	}
	if !mustManifest(t, `{"config":{"lock":false}}`).LockDisabled || mustManifest(t, `{"config":{"lock":true}}`).LockDisabled || mustManifest(t, `{}`).LockDisabled {
		t.Error("config.lock")
	}
	m := mustManifest(t, `{"config":{"allow-plugins":{"a/b":true,"c/d":false,"e/*":true,"*":true,"f/g":"x"}}}`)
	if !reflect.DeepEqual(m.AllowPlugins, map[string]bool{"a/b": true, "c/d": false}) {
		t.Errorf("allow-plugins = %v", m.AllowPlugins)
	}
	if m := mustManifest(t, `{"config":{"allow-plugins":true}}`); len(m.AllowPlugins) != 0 {
		t.Errorf("allow-plugins true = %v", m.AllowPlugins)
	}
}

func TestParseComposerManifestRepositories(t *testing.T) {
	for _, c := range []struct {
		repos          string
		has, packagist bool
	}{
		{`[]`, false, false},
		{`{}`, false, false},
		{`null`, false, false},
		{`[{"packagist.org":false}]`, false, true},
		{`[{"packagist":false}]`, false, true},
		{`{"packagist.org":false}`, false, true},
		{`{"packagist":false}`, false, true},
		{`[{"packagist.org":false},{"type":"vcs","url":"https://x.test/r.git"}]`, true, true},
		{`[{"type":"vcs","url":"https://x.test/r.git"}]`, true, false},
		{`[{"type":"composer","url":"https://x.test"}]`, true, false},
		{`[{"type":"path","url":"../x"}]`, true, false},
		{`[{"type":"artifact","url":"a/"}]`, true, false},
		{`[{"type":"package","package":{"name":"a/b","version":"1"}}]`, true, false},
		{`{"mine":{"type":"vcs","url":"https://x.test/r.git"}}`, true, false},
		{`{"packagist.org":false,"mine":{"type":"vcs","url":"x"}}`, true, true},
		{`{"packagist.org":true}`, true, false},
		{`{"other":false}`, true, false},
		{`[{"packagist.org":false,"type":"vcs"}]`, true, false},
		{`[false]`, true, false},
		{`"x"`, true, false},
	} {
		m := mustManifest(t, `{"repositories":`+c.repos+`}`)
		if m.HasRepositories != c.has || m.PackagistDisabled != c.packagist {
			t.Errorf("repositories %s: has %v packagist-disabled %v", c.repos, m.HasRepositories, m.PackagistDisabled)
		}
	}
}

func TestParseComposerManifestExtra(t *testing.T) {
	type mp struct {
		has, bad     bool
		include, req []string
	}
	for _, c := range []struct {
		extra string
		want  mp
	}{
		{`{}`, mp{}},
		{`{"merge-plugin":null}`, mp{}},
		{`{"merge-plugin":{"include":["a/*.json","b.json"]}}`, mp{true, false, []string{"a/*.json", "b.json"}, nil}},
		{`{"merge-plugin":{"include":"a.json","require":"b.json"}}`, mp{true, false, []string{"a.json"}, []string{"b.json"}}},
		{`{"merge-plugin":{"require":["c.json"],"recurse":false,"replace":true,"ignore-duplicates":true,"merge-dev":false,"merge-extra":true,"merge-extra-deep":true,"merge-replace":false,"merge-scripts":true}}`, mp{true, false, nil, []string{"c.json"}}},
		{`{"merge-plugin":{}}`, mp{true, false, nil, nil}},
		{`{"merge-plugin":[]}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":[{"include":["a.json"]}]}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":"x"}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":true}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":{"include":[1]}}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":{"include":{"a":"b"}}}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":{"include":["a.json"],"include-dev":["b.json"]}}`, mp{true, true, []string{"a.json"}, nil}},
		{`{"merge-plugin":{"require-dev":["b.json"]}}`, mp{true, true, nil, nil}},
		{`{"merge-plugin":{"recurse":"yes"}}`, mp{true, true, nil, nil}},
	} {
		m := mustManifest(t, `{"extra":`+c.extra+`}`)
		got := mp{m.HasMergePlugin, m.MergeUnreadable, m.MergeInclude, m.MergeRequire}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("merge-plugin %s: %+v, want %+v", c.extra, got, c.want)
		}
	}

	for _, c := range []struct {
		extra    string
		has      bool
		req      string
		endpoint bool
	}{
		{`{}`, false, "", false},
		{`{"symfony":{}}`, false, "", false},
		{`{"symfony":{"require":"7.4.*"}}`, true, "7.4.*", false},
		{`{"symfony":{"require":"7.4"}}`, true, "7.4", false},
		{`{"symfony":{"require":7.4}}`, true, "", false},
		{`{"symfony":{"require":null}}`, false, "", false},
		{`{"symfony":{"endpoint":"https://x.test/"}}`, false, "", true},
		{`{"symfony":{"endpoint":["https://x.test/"],"require":"6.4.*"}}`, true, "6.4.*", true},
		{`{"symfony":"x"}`, false, "", false},
	} {
		m := mustManifest(t, `{"extra":`+c.extra+`}`)
		if m.HasFlexRequire != c.has || m.FlexRequire != c.req || m.HasFlexEndpoint != c.endpoint {
			t.Errorf("symfony %s: %v %q %v", c.extra, m.HasFlexRequire, m.FlexRequire, m.HasFlexEndpoint)
		}
	}

	m := mustManifest(t, `{"extra":{"installer-paths":{"web/{$name}":["type:drupal-module","vendor:acme","a/b"],"x/":[]}}}`)
	want := []composerInstallerPath{
		{"web/{$name}", []string{"type:drupal-module", "vendor:acme", "a/b"}},
		{"x/", nil},
	}
	if m.InstallerPathsBad || !reflect.DeepEqual(m.InstallerPaths, want) {
		t.Errorf("installer-paths = %+v bad %v", m.InstallerPaths, m.InstallerPathsBad)
	}
	for _, bad := range []string{`[]`, `"x"`, `{"p":"type:x"}`, `{"p":[1]}`, `{"p":{"a":"b"}}`} {
		if m := mustManifest(t, `{"extra":{"installer-paths":`+bad+`}}`); !m.InstallerPathsBad {
			t.Errorf("installer-paths %s is not bad", bad)
		}
	}
	if m := mustManifest(t, `{"extra":{"installer-paths":null}}`); m.InstallerPathsBad || len(m.InstallerPaths) != 0 {
		t.Error("installer-paths null")
	}
}

func TestParseComposerManifestBasics(t *testing.T) {
	m := mustManifest(t, `{"name":"a/b","version":"1.2.3","minimum-stability":"dev","prefer-stable":false,
		"require":{"php":"^8.1","x/y":"^1"},"require-dev":[],"conflict":{"c/d":"<1"},"replace":{"r/s":"self.version"},"provide":{"p/q":"1"}}`)
	if m.Name != "a/b" || !m.HasVersion || m.Version != "1.2.3" || m.MinimumStability != "dev" || !m.HasPreferStable || m.PreferStable {
		t.Errorf("basics: %+v", m)
	}
	if len(m.Require) != 2 || m.Require[1] != (composerLink{"x/y", "^1"}) || len(m.RequireDev) != 0 ||
		m.Conflict[0] != (composerLink{"c/d", "<1"}) || m.Replace[0].Constraint != "self.version" || m.Provide[0].Name != "p/q" {
		t.Errorf("links: %+v", m)
	}
	if m.VendorDir != "vendor" || m.AllowPlugins == nil {
		t.Errorf("defaults: %q %v", m.VendorDir, m.AllowPlugins)
	}
	if m := mustManifest(t, `{}`); m.HasVersion || m.HasPreferStable || m.Name != "" || len(m.Require) != 0 {
		t.Errorf("empty: %+v", m)
	}
	if m := mustManifest(t, `{"version":null,"config":null,"extra":"x","repositories":null}`); m.HasVersion {
		t.Errorf("nulls: %+v", m)
	}
}

func TestParseComposerManifestRefuses(t *testing.T) {
	for _, c := range []struct {
		name, src string
		reason    Reason
	}{
		{"not JSON", `{`, ReasonDependencyFileUnusable},
		{"array", `[]`, ReasonDependencyFileUnusable},
		{"duplicate key", `{"name":"a/b","name":"a/c"}`, ReasonDependencyFileUnusable},
		{"bom", "\xef\xbb\xbf{}", ReasonDependencyFileUnusable},
		{"name not a string", `{"name":1}`, ReasonDependencyFileUnusable},
		{"version not a string", `{"version":1}`, ReasonDependencyFileUnusable},
		{"minimum-stability not a string", `{"minimum-stability":true}`, ReasonDependencyFileUnusable},
		{"prefer-stable not a boolean", `{"prefer-stable":"yes"}`, ReasonDependencyFileUnusable},
		{"require not an object", `{"require":"x"}`, ReasonDependencyFileUnusable},
		{"require value not a string", `{"require":{"a/b":1}}`, ReasonDependencyFileUnusable},
		{"config not an object", `{"config":[1]}`, ReasonDependencyFileUnusable},
		{"too deep", `{"extra":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`, ReasonComposerLockUnverifiable},
	} {
		_, err := parseComposerManifest([]byte(c.src))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if unsupportedReason(err) != c.reason || !strings.Contains(err.Error(), "composer.json") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Too many bytes.
	big := `{"x":"` + strings.Repeat("a", maxComposerManifestBytes) + `"}`
	if _, err := parseComposerManifest([]byte(big)); unsupportedReason(err) != ReasonFileTooLarge {
		t.Errorf("big file: %v", err)
	}
}
