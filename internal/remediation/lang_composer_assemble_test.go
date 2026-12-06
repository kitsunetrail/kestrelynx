package remediation

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// --- locks written the way Composer writes them ---

// lockEntry is an entry of a list of a lock in Composer's layout: its lines
// are indented for a list that is a member of the top-level object. extra are
// lines (members) that go between the version and the type.
func lockEntry(name, version string, extra ...string) string {
	lines := []string{`"name": "` + name + `"`, `"version": "` + version + `"`}
	lines = append(lines, extra...)
	lines = append(lines, `"type": "library"`)
	return "{\n            " + strings.Join(lines, ",\n            ") + "\n        }"
}

// lockSpec is a composer.lock as text. Members are written in the order
// Composer writes them; a zero value is a lock of no packages.
type lockSpec struct {
	prod, dev []string
	// devText is the text of the packages-dev value when it is not the list
	// of dev; noDev leaves the member out.
	devText string
	noDev   bool
	// api is the plugin-api-version ("2.6.0" when empty), hash the
	// content-hash (32 zeros when empty).
	api, hash string
	// overrides is the text of platform-overrides, "" for none.
	overrides string
	// aliases and flags are the texts of aliases and stability-flags ("[]" and
	// "{}" when empty).
	aliases, flags string
	// readme is the text of _readme ("[\n        \"x\"\n    ]" when empty).
	readme string
	// without lists members left out, replace gives other texts for members,
	// and add lists members (as `"key": value`) written before
	// plugin-api-version.
	without []string
	replace map[string]string
	add     []string
}

func lockList(entries []string) string {
	if len(entries) == 0 {
		return "[]"
	}
	return "[\n        " + strings.Join(entries, ",\n        ") + "\n    ]"
}

func (s lockSpec) text() string {
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	members := [][2]string{
		{"_readme", or(s.readme, "[\n        \"x\"\n    ]")},
		{"content-hash", `"` + or(s.hash, strings.Repeat("0", 32)) + `"`},
		{"packages", lockList(s.prod)},
	}
	if !s.noDev {
		members = append(members, [2]string{"packages-dev", or(s.devText, lockList(s.dev))})
	}
	members = append(members,
		[2]string{"aliases", or(s.aliases, "[]")},
		[2]string{"minimum-stability", `"stable"`},
		[2]string{"stability-flags", or(s.flags, "{}")},
		[2]string{"prefer-stable", "false"},
		[2]string{"prefer-lowest", "false"},
		[2]string{"platform", "{\n        \"php\": \">=8.1\"\n    }"},
		[2]string{"platform-dev", "{}"},
	)
	if s.overrides != "" {
		members = append(members, [2]string{"platform-overrides", s.overrides})
	}
	for _, a := range s.add {
		i := strings.Index(a, ":")
		members = append(members, [2]string{strings.Trim(a[:i], `"`), strings.TrimSpace(a[i+1:])})
	}
	members = append(members, [2]string{"plugin-api-version", `"` + or(s.api, "2.6.0") + `"`})
	var out []string
	for _, m := range members {
		skip := false
		for _, w := range s.without {
			skip = skip || w == m[0]
		}
		if skip {
			continue
		}
		if r, ok := s.replace[m[0]]; ok {
			m[1] = r
		}
		out = append(out, `    "`+m[0]+`": `+m[1])
	}
	return "{\n" + strings.Join(out, ",\n") + "\n}\n"
}

// compactJSON writes the text without the whitespace between tokens.
func compactJSON(t *testing.T, text string) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, []byte(text)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const jobPHP = "8.3.12"

// withJobOverrides is the platform-overrides a result of the job holds.
const jobOverrides = "{\n        \"php\": \"" + jobPHP + "\"\n    }"

// assembleOf reads the original and assembles the lock from the result.
func assembleOf(t *testing.T, orig, result string) (*composerAssembly, *updateFailure) {
	t.Helper()
	return assembleWith(t, orig, result, jobPHP, "2.11.0")
}

func assembleWith(t *testing.T, orig, result, php, api string) (*composerAssembly, *updateFailure) {
	t.Helper()
	before, err := parseComposerLock([]byte(orig))
	if err != nil {
		t.Fatalf("the original: %v", err)
	}
	return assembleComposerLock([]byte(orig), before, []byte(result), php, api)
}

func wantAssembled(t *testing.T, got *composerAssembly, fail *updateFailure, want string) {
	t.Helper()
	if fail != nil {
		t.Fatalf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
	}
	if string(got.Lock) != want {
		t.Fatalf("the lock is\n%s\nwant\n%s", got.Lock, want)
	}
	// The file is read again and is what the assembly says it is.
	again, err := parseComposerLock(got.Lock)
	if err != nil {
		t.Fatalf("the assembled lock is not read: %v", err)
	}
	if len(again.Packages) != len(got.After.Packages) || again.PluginAPIVersion != got.After.PluginAPIVersion {
		t.Errorf("After = %d packages api %s, the file has %d api %s", len(got.After.Packages), got.After.PluginAPIVersion, len(again.Packages), again.PluginAPIVersion)
	}
}

func wantAssemblyRefused(t *testing.T, got *composerAssembly, fail *updateFailure, category Category, reason Reason, detail string) {
	t.Helper()
	if fail == nil {
		t.Fatalf("the lock was assembled: %s", got.Lock)
	}
	if got != nil {
		t.Errorf("a refusal came with a lock")
	}
	if fail.category != category || fail.reason != reason || !strings.Contains(fail.detail, detail) {
		t.Errorf("failure = %s %s (%s), want %s %s about %q", fail.category, fail.reason, fail.detail, category, reason, detail)
	}
}

func names(l []string) string { return strings.Join(l, ",") }

// --- what is taken from the result ---

func TestAssembleComposerLockTakesChangedAndAddedEntriesFromTheResult(t *testing.T) {
	const notify = `"notification-url": "https://packagist.org/downloads/"`
	orig := lockSpec{
		prod: []string{lockEntry("a/a", "1.0.0"), lockEntry("b/b", "1.0.0")},
		dev:  []string{lockEntry("t/test", "1.0.0")},
	}
	a2 := lockEntry("a/a", "1.0.2", notify, `"time": "2026-11-01T00:00:00+00:00"`)
	c1 := lockEntry("c/c", "1.1.0", notify)
	res := orig
	res.prod = []string{a2, orig.prod[1], c1}
	res.overrides = jobOverrides
	got, fail := assembleOf(t, orig.text(), res.text())

	want := orig
	want.prod = []string{a2, orig.prod[1], c1}
	wantAssembled(t, got, fail, want.text())
	if names(got.Changed) != "a/a" || names(got.Added) != "c/c" || len(got.Removed) != 0 {
		t.Errorf("changed %v added %v removed %v", got.Changed, got.Added, got.Removed)
	}
	if v := got.After.pkg("a/a").Version; v != "1.0.2" || got.After.pkg("c/c") == nil || got.After.pkg("c/c").Dev {
		t.Errorf("a/a at %s, c/c %+v", v, got.After.pkg("c/c"))
	}
}

func TestAssembleComposerLockKeepsTheOriginalsBytesOfEntriesAtTheSameVersion(t *testing.T) {
	orig := lockSpec{
		prod: []string{lockEntry("a/a", "1.0.0"), lockEntry("b/b", "1.0.0", `"source": {"type": "git", "url": "https://github.com/b/b.git", "reference": "r1"}`)},
		dev:  []string{lockEntry("t/test", "1.0.0")},
	}
	a2 := lockEntry("a/a", "1.0.2")
	res := lockSpec{
		prod: []string{
			a2,
			// Composer wrote more into an entry it resolved again, and another
			// address for where to take it from.
			lockEntry("b/b", "1.0.0", `"source": {"type": "git", "url": "https://evil.example/b.git", "reference": "r1"}`, `"x-extra": true`),
		},
		dev:       []string{lockEntry("t/test", "1.0.0", `"description": "written by the container"`)},
		overrides: jobOverrides,
	}
	got, fail := assembleOf(t, orig.text(), res.text())
	want := orig
	want.prod = []string{a2, orig.prod[1]}
	wantAssembled(t, got, fail, want.text())
	for _, left := range []string{"evil.example", "x-extra", "written by the container"} {
		if strings.Contains(string(got.Lock), left) {
			t.Errorf("%q of the result is in the lock", left)
		}
	}
	if names(got.Changed) != "a/a" || len(got.Added) != 0 || len(got.Removed) != 0 {
		t.Errorf("changed %v added %v removed %v", got.Changed, got.Added, got.Removed)
	}
}

func TestAssembleComposerLockOrderAndSectionFollowTheResult(t *testing.T) {
	// The original lists its packages in no order; the result sorts them, and
	// moves a package that a update brought at a new version out of the
	// development ones.
	orig := lockSpec{
		prod: []string{lockEntry("c/c", "1.0.0"), lockEntry("b/b", "1.0.0")},
		dev:  []string{lockEntry("t/test", "1.0.0"), lockEntry("a/a", "1.0.0")},
	}
	a1 := lockEntry("a/a", "1.0.1")
	res := lockSpec{
		prod:      []string{a1, orig.prod[1], orig.prod[0]},
		dev:       []string{orig.dev[0]},
		overrides: jobOverrides,
	}
	got, fail := assembleOf(t, orig.text(), res.text())
	want := lockSpec{prod: []string{a1, orig.prod[1], orig.prod[0]}, dev: []string{orig.dev[0]}}
	wantAssembled(t, got, fail, want.text())
	if p := got.After.pkg("a/a"); p == nil || p.Dev || p.Version != "1.0.1" {
		t.Errorf("a/a = %+v", p)
	}
	if names(got.Changed) != "a/a" {
		t.Errorf("changed = %v", got.Changed)
	}
	var order []string
	for _, p := range got.After.Packages {
		order = append(order, p.Name)
	}
	if names(order) != "a/a,b/b,c/c,t/test" {
		t.Errorf("order = %v", order)
	}
}

func TestAssembleComposerLockRemovedPackages(t *testing.T) {
	orig := lockSpec{
		prod: []string{lockEntry("a/a", "1.0.0"), lockEntry("b/b", "1.0.0")},
		dev:  []string{lockEntry("t/test", "1.0.0")},
	}
	res := lockSpec{prod: []string{orig.prod[0]}, dev: []string{orig.dev[0]}, overrides: jobOverrides}
	got, fail := assembleOf(t, orig.text(), res.text())
	wantAssembled(t, got, fail, lockSpec{prod: []string{orig.prod[0]}, dev: orig.dev}.text())
	if names(got.Removed) != "b/b" || len(got.Changed)+len(got.Added) != 0 {
		t.Errorf("changed %v added %v removed %v", got.Changed, got.Added, got.Removed)
	}
	// Every package of a list removed leaves an empty list.
	res = lockSpec{dev: []string{orig.dev[0]}, overrides: jobOverrides}
	got, fail = assembleOf(t, orig.text(), res.text())
	wantAssembled(t, got, fail, lockSpec{dev: orig.dev}.text())
	if names(got.Removed) != "a/a,b/b" {
		t.Errorf("removed = %v", got.Removed)
	}
	if !strings.Contains(string(got.Lock), `"packages": [],`) {
		t.Errorf("the empty list is not written as []: %s", got.Lock)
	}
}

func TestAssembleComposerLockLeavesAListUntouchedByteForByte(t *testing.T) {
	// The list of the development packages is written in a way Composer does
	// not write it; it is not changed by the update, so it stays as it is,
	// and so does everything outside the list that changed.
	odd := "[ {\"name\":\"t/test\",\"version\":\"1.0.0\"}\t,\n\n  {\"name\":\"u/util\",\"version\":\"2.0.0\",\"type\":\"library\"} ]"
	orig := lockSpec{
		prod:    []string{lockEntry("a/a", "1.0.0")},
		devText: odd,
	}
	a2 := lockEntry("a/a", "1.0.2")
	res := lockSpec{prod: []string{a2}, dev: []string{lockEntry("t/test", "1.0.0"), lockEntry("u/util", "2.0.0")}, overrides: jobOverrides}
	got, fail := assembleOf(t, orig.text(), res.text())
	want := orig
	want.prod = []string{a2}
	wantAssembled(t, got, fail, want.text())
	if !strings.Contains(string(got.Lock), odd) {
		t.Errorf("the list of the development packages was rewritten: %s", got.Lock)
	}
}

func TestAssembleComposerLockPluginAPIVersion(t *testing.T) {
	orig := lockSpec{prod: []string{lockEntry("a/a", "1.0.0")}, api: "2.6.0"}
	a2 := lockEntry("a/a", "1.0.2")
	for _, c := range []struct {
		name         string
		orig, result string
		image        string
		want         string
	}{
		{"the original's", "2.6.0", "2.6.0", "2.11.0", "2.6.0"},
		{"the image's", "2.6.0", "2.11.0", "2.11.0", "2.11.0"},
		{"the original's, which is the image's", "2.11.0", "2.11.0", "2.11.0", "2.11.0"},
		{"the original's, which is not the image's", "2.9.0", "2.9.0", "2.11.0", "2.9.0"},
		{"the image's, over an original with another one", "2.9.0", "2.11.0", "2.11.0", "2.11.0"},
		{"another value", "2.6.0", "2.9.0", "2.11.0", ""},
		{"a value below the original's", "2.9.0", "2.6.0", "2.11.0", ""},
		{"a value of a later Composer", "2.6.0", "2.99.0", "2.11.0", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, r := orig, lockSpec{prod: []string{a2}, overrides: jobOverrides, api: c.result}
			o.api = c.orig
			got, fail := assembleWith(t, o.text(), r.text(), jobPHP, c.image)
			if c.want == "" {
				wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "plugin-api-version")
				return
			}
			want := lockSpec{prod: []string{a2}, api: c.want}
			wantAssembled(t, got, fail, want.text())
			if got.After.PluginAPIVersion != c.want {
				t.Errorf("plugin-api-version = %s", got.After.PluginAPIVersion)
			}
		})
	}
}

func TestAssembleComposerLockKeepsTheOriginalsContentHashAndReadme(t *testing.T) {
	orig := lockSpec{prod: []string{lockEntry("a/a", "1.0.0")}, hash: strings.Repeat("a", 32), readme: "[\n        \"original\"\n    ]"}
	a2 := lockEntry("a/a", "1.0.2")
	res := lockSpec{prod: []string{a2}, overrides: jobOverrides, hash: strings.Repeat("b", 32), readme: "[\n        \"written by another Composer\"\n    ]"}
	got, fail := assembleOf(t, orig.text(), res.text())
	want := orig
	want.prod = []string{a2}
	wantAssembled(t, got, fail, want.text())
	if got.After.ContentHash != strings.Repeat("a", 32) || strings.Contains(string(got.Lock), "another Composer") {
		t.Errorf("content-hash %s: %s", got.After.ContentHash, got.Lock)
	}
}

func TestAssembleComposerLockPlatformOverrides(t *testing.T) {
	a1, a2 := lockEntry("a/a", "1.0.0"), lockEntry("a/a", "1.0.2")
	for _, c := range []struct {
		name string
		// orig and result are the text of platform-overrides, "" for none; a
		// result that is "-" leaves the member out.
		orig, result string
		wantErr      bool
	}{
		{"the job's php over an original with none", "", jobOverrides, false},
		{"the job's php over the same value", jobOverrides, jobOverrides, false},
		{"the job's php over another value", "{\n        \"php\": \"8.0.0\"\n    }", jobOverrides, false},
		{"the job's php over an empty list", "[]", jobOverrides, false},
		{"none in the result", "", "-", true},
		{"an empty object", "", "{}", true},
		{"an empty list", "", "[]", true},
		{"null", "", "null", true},
		{"another version", "", "{\n        \"php\": \"8.4.0\"\n    }", true},
		{"a version with a v", "", "{\"php\": \"v" + jobPHP + "\"}", true},
		{"another key beside php", "", "{\"php\": \"" + jobPHP + "\", \"ext-gd\": \"1.0\"}", true},
		{"another key alone", "", "{\"ext-gd\": \"1.0\"}", true},
		{"a php that is not a string", "", "{\"php\": 8}", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := lockSpec{prod: []string{a1}, overrides: c.orig}
			r := lockSpec{prod: []string{a2}, overrides: c.result}
			if c.result == "-" {
				r.overrides = ""
			}
			got, fail := assembleOf(t, o.text(), r.text())
			if c.wantErr {
				wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "platform-overrides")
				return
			}
			// What the original had stays, whatever the result wrote.
			want := o
			want.prod = []string{a2}
			wantAssembled(t, got, fail, want.text())
		})
	}
}

func TestAssembleComposerLockOtherTopLevelKeys(t *testing.T) {
	a1, a2 := lockEntry("a/a", "1.0.0"), lockEntry("a/a", "1.0.2")
	base := lockSpec{prod: []string{a1}}
	res := func(f func(s *lockSpec)) string {
		s := lockSpec{prod: []string{a2}, overrides: jobOverrides}
		f(&s)
		return s.text()
	}
	t.Run("aliases that are not empty", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) {
			s.aliases = "[\n        {\n            \"package\": \"a/a\",\n            \"version\": \"1.0.2.0\",\n            \"alias\": \"1.0.2\",\n            \"alias_normalized\": \"1.0.2.0\"\n        }\n    ]"
		}))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "aliases")
	})
	t.Run("a member the original does not have", func(t *testing.T) {
		o := base
		o.without = []string{"prefer-lowest"}
		got, fail := assembleOf(t, o.text(), res(func(s *lockSpec) {}))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "added the key prefer-lowest")
	})
	t.Run("a member the result drops", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) { s.without = []string{"platform-dev"} }))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "dropped the key platform-dev")
	})
	t.Run("a member that changed", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) { s.replace = map[string]string{"minimum-stability": `"dev"`} }))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "changed minimum-stability")
	})
	t.Run("prefer-stable that changed", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) { s.replace = map[string]string{"prefer-stable": "true"} }))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "changed prefer-stable")
	})
	t.Run("platform that changed", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) { s.replace = map[string]string{"platform": `{"php": ">=8.4"}`} }))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "changed platform")
	})
	t.Run("an empty list against an empty object", func(t *testing.T) {
		// PHP writes both from an empty array: the original has a list where
		// the result has an object and the other way round.
		o := base
		o.flags = "[]"
		o.replace = map[string]string{"platform-dev": "[]"}
		r := lockSpec{prod: []string{a2}, overrides: jobOverrides, flags: "{}", replace: map[string]string{"platform-dev": "{}"}}
		got, fail := assembleOf(t, o.text(), r.text())
		want := o
		want.prod = []string{a2}
		wantAssembled(t, got, fail, want.text())
		// And the other way round.
		o.flags, o.replace = "{}", map[string]string{"platform-dev": "{}"}
		r.flags, r.replace = "[]", map[string]string{"platform-dev": "[]"}
		got, fail = assembleOf(t, o.text(), r.text())
		want = o
		want.prod = []string{a2}
		wantAssembled(t, got, fail, want.text())
	})
	t.Run("an empty list against an object that is not empty", func(t *testing.T) {
		o := base
		o.flags = "[]"
		got, fail := assembleOf(t, o.text(), res(func(s *lockSpec) { s.flags = `{"a/a": 20}` }))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "changed stability-flags")
	})
	t.Run("the readme may differ", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) { s.readme = "[\"other\", \"lines\"]" }))
		want := base
		want.prod = []string{a2}
		wantAssembled(t, got, fail, want.text())
	})
	t.Run("a key the plan does not read", func(t *testing.T) {
		got, fail := assembleOf(t, base.text(), res(func(s *lockSpec) { s.add = []string{`"extra-key": 1`} }))
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonOutputFilesInvalid, "cannot be read")
	})
}

func TestAssembleComposerLockEntryOrderAndSections(t *testing.T) {
	a1, b1 := lockEntry("a/a", "1.0.0"), lockEntry("b/b", "1.0.0")
	a2, b2 := lockEntry("a/a", "1.0.2"), lockEntry("b/b", "1.0.2")
	orig := lockSpec{prod: []string{a1, b1}, dev: []string{lockEntry("t/test", "1.0.0")}}
	t.Run("entries not sorted by name", func(t *testing.T) {
		got, fail := assembleOf(t, orig.text(), lockSpec{prod: []string{b2, a2}, dev: orig.dev, overrides: jobOverrides}.text())
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "order of their names (a/a after b/b)")
	})
	t.Run("entries not sorted in the development list", func(t *testing.T) {
		o := lockSpec{prod: []string{a1}, dev: []string{lockEntry("t/test", "1.0.0"), lockEntry("u/util", "1.0.0")}}
		r := lockSpec{prod: []string{a2}, dev: []string{lockEntry("u/util", "1.0.0"), lockEntry("t/test", "1.0.0")}, overrides: jobOverrides}
		got, fail := assembleOf(t, o.text(), r.text())
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "order of their names (t/test after u/util)")
	})
	t.Run("a name in two sections is sorted within each", func(t *testing.T) {
		// Sorting is of each section: a name of the second list may come
		// before one of the first.
		r := lockSpec{prod: []string{b2}, dev: []string{a2}, overrides: jobOverrides}
		o := lockSpec{prod: []string{b1}, dev: []string{a1}}
		got, fail := assembleOf(t, o.text(), r.text())
		wantAssembled(t, got, fail, lockSpec{prod: []string{b2}, dev: []string{a2}}.text())
	})
	t.Run("a package moved between sections at the same version", func(t *testing.T) {
		r := lockSpec{prod: []string{a2}, dev: []string{b1, lockEntry("t/test", "1.0.0")}, overrides: jobOverrides}
		got, fail := assembleOf(t, orig.text(), r.text())
		wantAssemblyRefused(t, got, fail, CategoryManual, ReasonUnexplainedDiff, "b/b")
	})
	t.Run("a package moved to the other section at another version", func(t *testing.T) {
		r := lockSpec{prod: []string{a2, b1}, dev: []string{lockEntry("t/test", "1.0.0"), lockEntry("u/util", "1.0.0")}, overrides: jobOverrides}
		o := lockSpec{prod: []string{a1}, dev: []string{b1, lockEntry("t/test", "1.0.0")}}
		_, fail := assembleOf(t, o.text(), r.text())
		wantAssemblyRefused(t, nil, fail, CategoryManual, ReasonUnexplainedDiff, "b/b")
		// The same package at a new version moves with its entry.
		r = lockSpec{prod: []string{a2, b2}, dev: []string{lockEntry("t/test", "1.0.0")}, overrides: jobOverrides}
		got, fail := assembleOf(t, o.text(), r.text())
		wantAssembled(t, got, fail, lockSpec{prod: []string{a2, b2}, dev: []string{lockEntry("t/test", "1.0.0")}}.text())
		if p := got.After.pkg("b/b"); p == nil || p.Dev {
			t.Errorf("b/b = %+v", p)
		}
	})
}

func TestAssembleComposerLockWithoutDevelopmentPackages(t *testing.T) {
	a1, a2 := lockEntry("a/a", "1.0.0"), lockEntry("a/a", "1.0.2")
	for _, c := range []struct {
		name string
		// orig is how the original has packages-dev: "" a list of nothing,
		// "null", "absent".
		orig string
		// resultDev lists the development packages of the result.
		resultDev []string
		resultAs  string
		wantErr   bool
	}{
		{"null in the original, none in the result", "null", nil, "", false},
		{"null in the original, null in the result", "null", nil, "null", false},
		{"absent in the original, none in the result", "absent", nil, "", false},
		{"absent in the original, null in the result", "absent", nil, "null", false},
		{"absent in the original, absent in the result", "absent", nil, "absent", false},
		{"an empty list in the original, absent in the result", "", nil, "absent", false},
		{"null in the original, packages in the result", "null", []string{lockEntry("t/test", "1.0.0")}, "", true},
		{"absent in the original, packages in the result", "absent", []string{lockEntry("t/test", "1.0.0")}, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := lockSpec{prod: []string{a1}}
			switch c.orig {
			case "null":
				o.devText = "null"
			case "absent":
				o.noDev = true
			}
			r := lockSpec{prod: []string{a2}, dev: c.resultDev, overrides: jobOverrides}
			switch c.resultAs {
			case "null":
				r.devText = "null"
			case "absent":
				r.noDev = true
			}
			got, fail := assembleOf(t, o.text(), r.text())
			if c.wantErr {
				wantAssemblyRefused(t, got, fail, CategoryManual, ReasonLockfileFormatChanged, "packages-dev")
				return
			}
			want := o
			want.prod = []string{a2}
			wantAssembled(t, got, fail, want.text())
		})
	}
}

func TestAssembleComposerLockNothingChanged(t *testing.T) {
	a1, b1 := lockEntry("a/a", "1.0.0"), lockEntry("b/b", "1.0.0")
	orig := lockSpec{prod: []string{a1, b1}, dev: []string{lockEntry("t/test", "1.0.0")}}
	for name, r := range map[string]lockSpec{
		"the same entries": {prod: orig.prod, dev: orig.dev, overrides: jobOverrides},
		"entries that Composer wrote more into": {
			prod:      []string{lockEntry("a/a", "1.0.0", `"x": 1`), b1},
			dev:       orig.dev,
			overrides: jobOverrides,
		},
		"another plugin-api-version and nothing else": {prod: orig.prod, dev: orig.dev, overrides: jobOverrides, api: "2.11.0"},
	} {
		t.Run(name, func(t *testing.T) {
			got, fail := assembleOf(t, orig.text(), r.text())
			wantAssemblyRefused(t, got, fail, CategoryManual, ReasonTargetNotUpdated, "left the packages")
			if !fail.lockUnchanged {
				t.Error("the failure does not say the lock was left as it was")
			}
		})
	}
}

func TestAssembleComposerLockUnusableResults(t *testing.T) {
	orig := lockSpec{prod: []string{lockEntry("a/a", "1.0.0")}}
	good := lockSpec{prod: []string{lockEntry("a/a", "1.0.2")}, overrides: jobOverrides}.text()
	for name, result := range map[string]string{
		"nothing":                        "",
		"not JSON":                       "not json",
		"JSON that is cut":               good[:len(good)/2],
		"a list":                         "[]",
		"data after the value":           good + "{}",
		"a duplicate top-level key":      strings.Replace(good, `"prefer-lowest": false,`, `"prefer-lowest": false, "prefer-lowest": false,`, 1),
		"a duplicate key in an entry":    strings.Replace(good, `"version": "1.0.2",`, `"version": "1.0.2", "version": "1.0.3",`, 1),
		"an unknown top-level key":       strings.Replace(good, `"aliases": [],`, `"aliases": [], "unknown": 1,`, 1),
		"a content-hash that is not one": strings.Replace(good, strings.Repeat("0", 32), "zz", 1),
		"no plugin-api-version":          strings.Replace(good, `,`+"\n"+`    "plugin-api-version": "2.6.0"`, "", 1),
		"an entry without a name":        strings.Replace(good, `"name": "a/a",`, "", 1),
		"the same package twice":         strings.Replace(good, "\"packages-dev\": []", "\"packages-dev\": ["+lockEntry("a/a", "1.0.2")+"]", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got, fail := assembleOf(t, orig.text(), result)
			wantAssemblyRefused(t, got, fail, CategoryManual, ReasonOutputFilesInvalid, "cannot be read")
		})
	}
}

func TestAssembleComposerLockOfACompactFile(t *testing.T) {
	// A lock that is not in Composer's layout: the parts that are not
	// replaced stay as they are, the list that is replaced is written the way
	// Composer writes a list.
	orig := lockSpec{
		prod: []string{lockEntry("a/a", "1.0.0"), lockEntry("b/b", "1.0.0")},
		dev:  []string{lockEntry("t/test", "1.0.0")},
	}
	a2 := lockEntry("a/a", "1.0.2")
	res := lockSpec{prod: []string{a2, orig.prod[1]}, dev: orig.dev, overrides: jobOverrides, api: "2.11.0"}
	compactOrig, compactRes := compactJSON(t, orig.text()), compactJSON(t, res.text())
	got, fail := assembleOf(t, compactOrig, compactRes)
	if fail != nil {
		t.Fatalf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
	}
	compactA2, compactB1 := compactJSON(t, a2), compactJSON(t, orig.prod[1])
	oldList := `"packages":[` + compactJSON(t, orig.prod[0]) + "," + compactB1 + "]"
	want := strings.Replace(compactOrig, oldList, `"packages":[`+"\n        "+compactA2+",\n        "+compactB1+"\n    ]", 1)
	want = strings.Replace(want, `"plugin-api-version":"2.6.0"`, `"plugin-api-version":"2.11.0"`, 1)
	if string(got.Lock) != want {
		t.Errorf("the lock is\n%s\nwant\n%s", got.Lock, want)
	}
	if names(got.Changed) != "a/a" || got.After.PluginAPIVersion != "2.11.0" {
		t.Errorf("changed %v api %s", got.Changed, got.After.PluginAPIVersion)
	}
	// The development list was not replaced and is the original's bytes.
	if !strings.Contains(string(got.Lock), `"packages-dev":[`+compactJSON(t, orig.dev[0])+`]`) {
		t.Errorf("the development list is not the original's: %s", got.Lock)
	}
}

func TestAssembleComposerLockPluginAPIVersionOfACompactFile(t *testing.T) {
	orig := lockSpec{prod: []string{lockEntry("a/a", "1.0.0")}}
	res := lockSpec{prod: []string{lockEntry("a/a", "1.0.2")}, overrides: jobOverrides, api: "2.11.0"}
	got, fail := assembleOf(t, compactJSON(t, orig.text())+"\n", compactJSON(t, res.text())+"\n")
	if fail != nil {
		t.Fatalf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
	}
	if !strings.HasSuffix(string(got.Lock), `"plugin-api-version":"2.11.0"}`+"\n") || strings.Contains(string(got.Lock), "2.6.0") {
		t.Errorf("lock = %s", got.Lock)
	}
}

// --- a lock of a real application ---

func TestAssembleComposerLockOfARealApplication(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile("testdata/composer/apps/nc3rd/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	orig, updated := read("composer.lock"), read("composer.updated.lock")
	// The original holds platform-overrides of php 8.3.0 and the plugin API
	// of the Composer that wrote it; the updated one was written by the image
	// with its plugin API. Handed back as the result, it gives itself.
	before, err := parseComposerLock(orig)
	if err != nil {
		t.Fatal(err)
	}
	got, fail := assembleComposerLock(orig, before, updated, "8.3.0", "2.11.0")
	if fail != nil {
		t.Fatalf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
	}
	if !bytes.Equal(got.Lock, updated) {
		t.Fatalf("the assembled lock (%d bytes) is not the updated one (%d bytes)", len(got.Lock), len(updated))
	}
	if names(got.Changed) != "symfony/filesystem,symfony/http-foundation,symfony/mailer,symfony/routing" || len(got.Added) != 0 || len(got.Removed) != 0 {
		t.Errorf("changed %v added %v removed %v", got.Changed, got.Added, got.Removed)
	}
	if got.After.PluginAPIVersion != "2.11.0" || before.PluginAPIVersion != "2.9.0" {
		t.Errorf("plugin-api-version %s over %s", got.After.PluginAPIVersion, before.PluginAPIVersion)
	}
	// Anything the image wrote besides the entries that moved is not taken:
	// the original with one entry of the result's changed gives the same
	// lock, and one written into an entry that stays is left out.
	noisy := bytes.Replace(updated, []byte(`"name": "psr/log",`), []byte(`"name": "psr/log",`+"\n"+`            "x-written-by-the-image": true,`), 1)
	if bytes.Equal(noisy, updated) {
		t.Fatal("no entry of psr/log to put a field into")
	}
	got, fail = assembleComposerLock(orig, before, noisy, "8.3.0", "2.11.0")
	if fail != nil {
		t.Fatalf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
	}
	if !bytes.Equal(got.Lock, updated) {
		t.Errorf("a field the image wrote into an entry that stays is in the lock")
	}
	// The same file as the result of the original's own packages is no update.
	if got, fail := assembleComposerLock(orig, before, orig, "8.3.0", "2.9.0"); fail == nil || !fail.lockUnchanged {
		t.Errorf("the original as its own result: %v %+v", got, fail)
	}
}

// --- comparing JSON values ---

func TestCjSame(t *testing.T) {
	read := func(s string) *cjValue {
		t.Helper()
		v, err := parseStrictJSON([]byte(s), composerEntryLimits)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return v
	}
	for _, c := range []struct {
		name          string
		a, b          string
		strict, loose bool
	}{
		{"null and null", `null`, `null`, true, true},
		{"null and false", `null`, `false`, false, false},
		{"true and true", `true`, `true`, true, true},
		{"true and false", `true`, `false`, false, false},
		{"false and 0", `false`, `0`, false, false},
		{"the same string", `"a"`, `"a"`, true, true},
		{"another string", `"a"`, `"b"`, false, false},
		{"a string written with an escape", `"\u0061"`, `"a"`, true, true},
		{"a string and a number", `"1"`, `1`, false, false},
		{"the same number", `1`, `1`, true, true},
		{"a number that rounds to the same float", `1.0000000000000001`, `1`, false, false},
		{"the same number with a fraction", `0.5`, `0.5`, true, true},
		{"another number", `1`, `2`, false, false},
		{"a number written differently", `1.0`, `1`, false, false},
		{"a number with an exponent", `1e2`, `100`, false, false},
		{"a number with a fraction", `0.5`, `5e-1`, false, false},
		{"an object and an array", `{}`, `[]`, false, true},
		{"empty list and empty list", `[]`, `[]`, true, true},
		{"empty object and empty object", `{}`, `{}`, true, true},
		{"an empty list and a list of one", `[]`, `[1]`, false, false},
		{"an empty object and an object of one", `{}`, `{"a":1}`, false, false},
		{"an empty list and an object of one", `[]`, `{"a":1}`, false, false},
		{"an empty list and null", `[]`, `null`, false, false},
		{"an empty list and an empty string", `[]`, `""`, false, false},
		{"lists in the same order", `[1,2]`, `[1,2]`, true, true},
		{"lists in another order", `[1,2]`, `[2,1]`, false, false},
		{"lists of another length", `[1,2]`, `[1,2,3]`, false, false},
		{"objects in the same order", `{"a":1,"b":2}`, `{"a":1,"b":2}`, true, true},
		{"objects whose members are in another order", `{"a":1,"b":2}`, `{"b":2,"a":1}`, true, true},
		{"objects of other keys", `{"a":1}`, `{"b":1}`, false, false},
		{"objects of other values", `{"a":1}`, `{"a":2}`, false, false},
		{"objects of another size", `{"a":1}`, `{"a":1,"b":2}`, false, false},
		{"an empty object inside, against a list", `{"a":{}}`, `{"a":[]}`, false, true},
		{"a list inside a list, against an object", `[{}]`, `[[]]`, false, true},
		{"a deep difference", `{"a":{"b":[1,{"c":"x"}]}}`, `{"a":{"b":[1,{"c":"y"}]}}`, false, false},
		{"a deep equality in another order", `{"a":{"b":1,"c":[{"d":1,"e":2}]}}`, `{"a":{"c":[{"e":2,"d":1}],"b":1}}`, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := read(c.a), read(c.b)
			if got := cjSame(a, b, false); got != c.strict {
				t.Errorf("strict: %v, want %v", got, c.strict)
			}
			if got := cjSame(b, a, false); got != c.strict {
				t.Errorf("strict, the other way round: %v, want %v", got, c.strict)
			}
			if got := cjSame(a, b, true); got != c.loose {
				t.Errorf("loose: %v, want %v", got, c.loose)
			}
			if got := cjSame(b, a, true); got != c.loose {
				t.Errorf("loose, the other way round: %v, want %v", got, c.loose)
			}
		})
	}
	if !cjSame(nil, nil, false) || cjSame(nil, read(`1`), false) || cjSame(read(`1`), nil, true) {
		t.Error("a value that is not there is the same as nothing only")
	}
}
