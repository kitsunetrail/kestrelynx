package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func readP2Fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "composer", "p2", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pkgFile is a metadata file of the package whose releases are the given
// JSON objects, abbreviated the way Packagist writes it.
func pkgFile(name string, minified bool, releases ...string) []byte {
	m := ""
	if minified {
		m = `"minified":"composer/2.0",`
	}
	return []byte(fmt.Sprintf(`{%s"packages":{%q:[%s]}}`, m, name, strings.Join(releases, ",")))
}

func mustVer(t testing.TB, s string) composerVersion {
	t.Helper()
	v, ok := parseComposerVersion(s)
	if !ok {
		t.Fatalf("%q is not a version", s)
	}
	return v
}

func versionsOf(m *PackagistMetadata) []string {
	var out []string
	for _, r := range m.Releases {
		out = append(out, r.Version)
	}
	return out
}

// Metadata files of Packagist read on 2026-12-06: the releases after the first
// are written as what differs from the one before.
func TestParsePackagistMetadataRealFiles(t *testing.T) {
	for _, c := range []struct {
		file, name string
		releases   int
		advisories int
		first      string
	}{
		{"guzzlehttp_psr7.json", "guzzlehttp/psr7", 87, 6, "3.6.1"},
		{"phpseclib_phpseclib.json", "phpseclib/phpseclib", 155, 12, "4.0.4"},
		{"symfony_routing.json", "symfony/routing", 709, 7, "v8.2.0"},
	} {
		m, err := parsePackagistMetadata(readP2Fixture(t, c.file), c.name)
		if err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		if m.Name != c.name || len(m.Releases) != c.releases || len(m.Advisories) != c.advisories || m.Releases[0].Version != c.first {
			t.Errorf("%s: %d releases (first %s), %d advisories", c.file, len(m.Releases), m.Releases[0].Version, len(m.Advisories))
		}
		for _, r := range m.Releases {
			if r.Type == "" {
				t.Errorf("%s %s: no type", c.file, r.Version)
			}
			if !r.PublishedOK || r.Published.IsZero() {
				t.Errorf("%s %s: no published time", c.file, r.Version)
			}
			if _, ok := parseComposerVersion(r.Version); !ok {
				t.Errorf("%s: %q is not a version", c.file, r.Version)
			}
		}
	}

	// The first release is whole, and the ones after it have what the first
	// has and they do not write.
	g, err := parsePackagistMetadata(readP2Fixture(t, "guzzlehttp_psr7.json"), "guzzlehttp/psr7")
	if err != nil {
		t.Fatal(err)
	}
	r, ok := g.release("3.5.2")
	if !ok {
		t.Fatal("no 3.5.2")
	}
	if len(r.Require) == 0 || r.Source == nil || r.Dist == nil || r.Source.Type != "git" || r.Dist.Type != "zip" || r.Type != "library" {
		t.Errorf("3.5.2 = %+v", r)
	}
	if !r.Published.Equal(r.Published.UTC()) || r.Published.Year() != 2026 {
		t.Errorf("3.5.2 published %v", r.Published)
	}
	first := g.Releases[0]
	if len(first.Provide) == 0 || first.fields["provide"] == nil {
		t.Errorf("3.6.1 provide = %+v", first.Provide)
	}
	raw := string(readP2Fixture(t, "guzzlehttp_psr7.json"))
	if !strings.Contains(raw, `"__unset"`) {
		t.Fatal("the fixture has no __unset to read")
	}
	// No release keeps "__unset" as the value of a field.
	for _, rel := range g.Releases {
		for k, v := range rel.fields {
			if string(v) == `"__unset"` {
				t.Errorf("%s keeps %s as __unset", rel.Version, k)
			}
		}
	}

	// The version is as written ("v8.2.0"), and is found with or without the v.
	s, err := parsePackagistMetadata(readP2Fixture(t, "symfony_routing.json"), "symfony/routing")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"v7.4.21", "7.4.21"} {
		r, ok := s.release(v)
		if !ok || r.Version != "v7.4.21" && r.Version != "7.4.21" {
			t.Errorf("release(%q) = %q %v", v, r.Version, ok)
		}
		if ok && (len(r.Require) == 0 || r.Require[0].Name != "php" && r.Require[0].Name != "symfony/deprecation-contracts") {
			t.Errorf("release(%q) requires %+v", v, r.Require)
		}
	}
	if _, ok := s.release("v99.0.0"); ok {
		t.Error("a release that is not listed is found")
	}
	if _, ok := s.release("not a version"); ok {
		t.Error("a release by a name that is not a version is found")
	}
	// A pre-release is listed as written.
	if r, ok := s.release("8.2.0-RC1"); !ok || r.Version != "v8.2.0-RC1" {
		t.Errorf("release 8.2.0-RC1 = %q %v", r.Version, ok)
	}
	// Published is Packagist's published-time, not the "time" of the commit.
	if r, _ := s.release("8.2.0"); !r.Published.Equal(time.Date(2026, 11, 28, 12, 12, 0, 0, time.UTC)) {
		t.Errorf("v8.2.0 published %v", r.Published)
	}
}

func TestParsePackagistMetadataMinified(t *testing.T) {
	const name = "acme/lib"
	body := pkgFile(name, true,
		`{"name":"acme/lib","version":"v1.2.0","type":"library","require":{"php":">=8.0","psr/log":"^3"},"conflict":{"acme/old":"<1"},"replace":{"acme/lib-core":"self.version"},"provide":{"psr/log-implementation":"3.0"},"source":{"type":"git","url":"https://github.com/acme/lib.git","reference":"abc"},"dist":{"type":"zip","url":"https://api.github.com/x","reference":"abc","shasum":""},"published-time":"2026-01-02T03:04:05+00:00"}`,
		`{"version":"v1.1.0","require":{"php":">=7.4"},"conflict":"__unset","provide":"__unset"}`,
		`{"version":"1.0.0","type":"__unset","published-time":"__unset"}`,
		`{"version":"0.9.0","replace":[],"require":[]}`)
	m, err := parsePackagistMetadata(body, name)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(versionsOf(m), " "); got != "v1.2.0 v1.1.0 1.0.0 0.9.0" {
		t.Fatalf("versions = %s", got)
	}
	r0, r1, r2, r3 := m.Releases[0], m.Releases[1], m.Releases[2], m.Releases[3]
	if len(r0.Require) != 2 || r0.Require[0] != (composerLink{"php", ">=8.0"}) || r0.Require[1] != (composerLink{"psr/log", "^3"}) {
		t.Errorf("r0 require = %+v", r0.Require)
	}
	if len(r0.Conflict) != 1 || len(r0.Replace) != 1 || len(r0.Provide) != 1 || r0.Source == nil || r0.Dist == nil || r0.Type != "library" {
		t.Errorf("r0 = %+v", r0)
	}
	if r0.Source.Reference != "abc" || r0.Dist.URL != "https://api.github.com/x" {
		t.Errorf("r0 source %+v dist %+v", r0.Source, r0.Dist)
	}
	if !r0.PublishedOK || !r0.Published.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("r0 published %v %v", r0.Published, r0.PublishedOK)
	}
	// What the release before had stays unless the release says otherwise.
	if len(r1.Require) != 1 || r1.Require[0].Constraint != ">=7.4" || len(r1.Replace) != 1 || r1.Source == nil || !r1.PublishedOK {
		t.Errorf("r1 = %+v", r1)
	}
	// "__unset" takes a field off, and every later release is without it.
	if len(r1.Conflict) != 0 || len(r1.Provide) != 0 || len(r2.Conflict) != 0 || len(r3.Provide) != 0 {
		t.Errorf("the fields that were unset are back: %+v %+v", r1, r2)
	}
	// A field that is unset leaves its default: the type is "library", and
	// there is no published time.
	if r2.Type != "library" || r2.PublishedOK || !r2.Published.IsZero() {
		t.Errorf("r2 = %+v", r2)
	}
	// Links that are the empty array of an old file read as none.
	if len(r3.Require) != 0 || len(r3.Replace) != 0 {
		t.Errorf("r3 = %+v", r3)
	}
	// The input of one release is not changed by the next one.
	if string(r0.fields["require"]) == string(r1.fields["require"]) {
		t.Error("the release shares its fields with the one before")
	}

	// A file that is not abbreviated gives each release its own fields.
	plain := pkgFile(name, false,
		`{"version":"1.1.0","require":{"php":">=8.0"}}`,
		`{"version":"1.0.0"}`)
	m, err = parsePackagistMetadata(plain, name)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Releases[0].Require) != 1 || len(m.Releases[1].Require) != 0 {
		t.Errorf("plain = %+v", m.Releases)
	}
	// "__unset" in a file that is not abbreviated is the value, not an order.
	m, err = parsePackagistMetadata(pkgFile(name, false, `{"version":"1.0.0","type":"__unset"}`), name)
	if err != nil || m.Releases[0].Type != "__unset" {
		t.Errorf("plain unset: %v %+v", err, m)
	}
}

func TestParsePackagistMetadataRefuses(t *testing.T) {
	const name = "acme/lib"
	rel := `{"name":"acme/lib","version":"1.0.0"}`
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(`{"version":"1.%d.0"}`, i)
		}
		return out
	}
	fields := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"version":"1.0.0"`)
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, `,"f%d":1`, i)
		}
		b.WriteString("}")
		return b.String()
	}
	advs := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"packages":{"acme/lib":[]},"security-advisories":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"advisoryId":"A%d","affectedVersions":"<1"}`, i)
		}
		b.WriteString("]}")
		return b.String()
	}
	for _, c := range []struct {
		what      string
		body      []byte
		want      string
		overLimit bool
	}{
		{"not JSON", []byte("<html>"), "not readable", false},
		{"empty", nil, "not readable", false},
		{"extra data", append(pkgFile(name, true, rel), []byte(` {}`)...), "data after its value", false},
		{"two values", append(pkgFile(name, true, rel), []byte(`[]`)...), "data after its value", false},
		{"another package", pkgFile("acme/other", true, `{"version":"1.0.0"}`), "describes another package", false},
		{"two packages", []byte(`{"packages":{"acme/lib":[` + rel + `],"acme/other":[]}}`), "describes more than the one package", false},
		{"no packages", []byte(`{"packages":{}}`), "describes no package", false},
		{"no packages member", []byte(`{}`), "describes no package", false},
		{"unknown abbreviation", []byte(`{"minified":"composer/3.0","packages":{"acme/lib":[` + rel + `]}}`), "not understood", false},
		{"a release named otherwise", pkgFile(name, true, `{"name":"acme/other","version":"1.0.0"}`), "is named", false},
		{"a release not an object", pkgFile(name, true, `"1.0.0"`), "not an object", false},
		{"a release without version", pkgFile(name, true, `{"name":"acme/lib"}`), "no version", false},
		{"a version that is not a string", pkgFile(name, true, `{"version":1}`), "no version", false},
		{"a version too long", pkgFile(name, true, `{"version":"`+strings.Repeat("1", maxComposerVersionLen+1)+`"}`), "too long", false},
		{"a version listed twice", pkgFile(name, true, `{"version":"1.0.0"}`, `{"version":"1.0.0"}`), "twice", false},
		{"a version listed twice with and without v", pkgFile(name, true, `{"version":"v1.0.0"}`, `{"version":"1.0.0"}`), "twice", false},
		{"a version of another spelling listed twice", pkgFile(name, true, `{"version":"1.0"}`, `{"version":"1.0.0"}`), "twice", false},
		{"a require that is not an object", pkgFile(name, true, `{"version":"1.0.0","require":"php"}`), "not an object of strings", false},
		{"a require of numbers", pkgFile(name, true, `{"version":"1.0.0","require":{"php":8}}`), "not an object of strings", false},
		{"a require array that is not empty", pkgFile(name, true, `{"version":"1.0.0","require":["php"]}`), "not empty", false},
		{"a source that is not an object", pkgFile(name, true, `{"version":"1.0.0","source":"x"}`), "source", false},
		{"a dist of numbers", pkgFile(name, true, `{"version":"1.0.0","dist":{"url":1}}`), "dist", false},
		{"too many releases", pkgFile(name, false, many(maxPackagistReleases+1)...), "", true},
		{"too many fields", pkgFile(name, false, fields(maxPackagistFields+1)), "", true},
		{"too many advisories", []byte(advs(maxPackagistAdvs + 1)), "", true},
	} {
		m, err := parsePackagistMetadata(c.body, name)
		if err == nil {
			t.Errorf("%s: accepted (%+v)", c.what, m)
			continue
		}
		if c.overLimit != errors.Is(err, errPackagistOverLimit) {
			t.Errorf("%s: over limit = %v: %v", c.what, !c.overLimit, err)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not hold %q", c.what, err, c.want)
		}
	}

	// The limits are inclusive.
	if m, err := parsePackagistMetadata(pkgFile(name, false, many(maxPackagistReleases)...), name); err != nil || len(m.Releases) != maxPackagistReleases {
		t.Errorf("releases at the limit: %v", err)
	}
	if _, err := parsePackagistMetadata(pkgFile(name, false, fields(maxPackagistFields-1)), name); err != nil {
		t.Errorf("fields at the limit: %v", err)
	}
	if m, err := parsePackagistMetadata([]byte(advs(maxPackagistAdvs)), name); err != nil || len(m.Advisories) != maxPackagistAdvs {
		t.Errorf("advisories at the limit: %v", err)
	}
	// The fields counted are those after the abbreviation is undone.
	var rels []string
	rels = append(rels, fields(maxPackagistFields-1), `{"version":"1.1.0","extra1":1,"extra2":2}`)
	if _, err := parsePackagistMetadata(pkgFile(name, true, rels...), name); !errors.Is(err, errPackagistOverLimit) {
		t.Errorf("fields that add up: %v", err)
	}
	// "__unset" written with an escape is the same string.
	m, err := parsePackagistMetadata(pkgFile(name, true, `{"version":"1.1.0","type":"plugin"}`, `{"version":"1.0.0","type":"\u005f_unset"}`), name)
	if err != nil || m.Releases[1].Type != "library" {
		t.Errorf("escaped unset: %v %+v", err, m)
	}
	// The fields of all the releases together are bounded.
	var wide []string
	wide = append(wide, fields(maxPackagistFields-1))
	for i := 0; i < maxPackagistFieldRefs/(maxPackagistFields-1)+1; i++ {
		wide = append(wide, fmt.Sprintf(`{"version":"2.%d.0"}`, i))
	}
	if _, err := parsePackagistMetadata(pkgFile(name, true, wide...), name); !errors.Is(err, errPackagistOverLimit) || !strings.Contains(err.Error(), "together") {
		t.Errorf("fields of all the releases: %v", err)
	}
	// A package with no releases is a file all the same.
	if m, err := parsePackagistMetadata(pkgFile(name, true), name); err != nil || len(m.Releases) != 0 {
		t.Errorf("no releases: %v", err)
	}
	// The advisories are listed as written, in file order.
	m, err = parsePackagistMetadata([]byte(`{"packages":{"acme/lib":[]},"security-advisories":[{"advisoryId":"B","affectedVersions":"<2"},{"advisoryId":"A","affectedVersions":">=3"}]}`), name)
	if err != nil || len(m.Advisories) != 2 || m.Advisories[0] != (PackagistAdvisory{"B", "<2"}) {
		t.Errorf("advisories = %+v %v", m, err)
	}
}

// A release whose published-time is not readable has none, which a cooldown
// then refuses to rely on.
func TestParsePackagistMetadataPublished(t *testing.T) {
	const name = "acme/lib"
	m, err := parsePackagistMetadata(pkgFile(name, false,
		`{"version":"1.0.0","published-time":"2026-02-03T04:05:06+09:00"}`,
		`{"version":"1.1.0","published-time":"yesterday"}`,
		`{"version":"1.2.0","published-time":5}`,
		`{"version":"1.3.0"}`), name)
	if err != nil {
		t.Fatal(err)
	}
	if r := m.Releases[0]; !r.PublishedOK || !r.Published.Equal(time.Date(2026, 2, 2, 19, 5, 6, 0, time.UTC)) {
		t.Errorf("1.0.0 published %v %v", r.Published, r.PublishedOK)
	}
	for _, r := range m.Releases[1:] {
		if r.PublishedOK || !r.Published.IsZero() {
			t.Errorf("%s published %v %v", r.Version, r.Published, r.PublishedOK)
		}
	}
}

func TestPackagistAdvisoryHits(t *testing.T) {
	m, err := parsePackagistMetadata(readP2Fixture(t, "phpseclib_phpseclib.json"), "phpseclib/phpseclib")
	if err != nil {
		t.Fatal(err)
	}
	// The advisory of ">=4.0.0,<4.0.3|>=3.0.0,<3.0.58|..." and the one of
	// ">=4.0.0,<4.0.1|<3.0.57" hit 3.0.57 once (the first), and 3.0.58 never.
	ids, known := m.advisoryHits(mustVer(t, "3.0.57"))
	if !known || strings.Join(ids, ",") != "PKSA-h7cz-q7zq-mdkt" {
		t.Errorf("3.0.57: %v %v", ids, known)
	}
	if ids, known = m.advisoryHits(mustVer(t, "3.0.58")); !known || len(ids) != 0 {
		t.Errorf("3.0.58: %v %v", ids, known)
	}
	if ids, known = m.advisoryHits(mustVer(t, "3.0.56")); !known || strings.Join(ids, ",") != "PKSA-12sz-bcny-pk4m,PKSA-h7cz-q7zq-mdkt" {
		t.Errorf("3.0.56: %v %v", ids, known)
	}
	// The ids are sorted.
	ids, _ = m.advisoryHits(mustVer(t, "3.0.19"))
	if !idsAreSorted(ids) || len(ids) < 4 {
		t.Errorf("3.0.19: %v", ids)
	}
	// Another series: 4.0.2 is before 4.0.3 only in the first advisory.
	if ids, _ = m.advisoryHits(mustVer(t, "4.0.2")); strings.Join(ids, ",") != "PKSA-h7cz-q7zq-mdkt" {
		t.Errorf("4.0.2: %v", ids)
	}
	if ids, _ = m.advisoryHits(mustVer(t, "4.0.3")); len(ids) != 0 {
		t.Errorf("4.0.3: %v", ids)
	}
	// The newest releases of the two newest series are clear; "<3.0.57" is
	// every version below it, which holds the older series.
	for _, v := range []string{"4.0.4", "3.0.59"} {
		if ids, known := m.advisoryHits(mustVer(t, v)); !known || len(ids) != 0 {
			t.Errorf("%s: %v %v", v, ids, known)
		}
	}
	if ids, _ := m.advisoryHits(mustVer(t, "2.0.56")); !containsString(ids, "PKSA-12sz-bcny-pk4m") || containsString(ids, "PKSA-h7cz-q7zq-mdkt") {
		t.Errorf("2.0.56: %v", ids)
	}

	// A file with a range that cannot be read: what it says of the others is
	// kept, and the answer says it is not complete.
	m = &PackagistMetadata{Advisories: []PackagistAdvisory{{"A", "<2"}, {"B", "not a range ^^"}, {"C", ">=1"}}}
	ids, known = m.advisoryHits(mustVer(t, "1.5.0"))
	if known || strings.Join(ids, ",") != "A,C" {
		t.Errorf("unreadable: %v %v", ids, known)
	}
	if ids, known = (&PackagistMetadata{}).advisoryHits(mustVer(t, "1.0.0")); !known || len(ids) != 0 {
		t.Errorf("none: %v %v", ids, known)
	}
}

func idsAreSorted(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] > s[i] {
			return false
		}
	}
	return true
}

// A range of the form symfony's advisories have, one term for each minor
// series up to the fixed one, is read in full.
func TestPackagistAdvisoryHitsLongRange(t *testing.T) {
	m, err := parsePackagistMetadata(readP2Fixture(t, "symfony_routing.json"), "symfony/routing")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		v        string
		in, none []string
	}{
		{"5.4.56", []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r"}, nil},
		{"5.4.57", nil, []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r", "PKSA-y8c5-1b7f-r1gj"}},
		{"6.4.50", []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r"}, []string{"PKSA-y8c5-1b7f-r1gj"}},
		{"7.4.22", []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r", "PKSA-y8c5-1b7f-r1gj"}, nil},
		{"7.4.23", []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r"}, []string{"PKSA-y8c5-1b7f-r1gj"}},
		{"7.4.24", nil, []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r", "PKSA-y8c5-1b7f-r1gj"}},
		{"8.1.10", []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r", "PKSA-y8c5-1b7f-r1gj"}, nil},
		{"8.1.11", []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r"}, []string{"PKSA-y8c5-1b7f-r1gj"}},
		{"8.1.12", nil, []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r", "PKSA-y8c5-1b7f-r1gj"}},
		{"8.2.0", nil, []string{"PKSA-pbtx-4qgh-mmkh", "PKSA-2vy6-qchn-f13r", "PKSA-y8c5-1b7f-r1gj"}},
	} {
		ids, known := m.advisoryHits(mustVer(t, c.v))
		if !known {
			t.Errorf("%s: not known", c.v)
		}
		for _, id := range c.in {
			if !containsString(ids, id) {
				t.Errorf("%s: %v does not hold %s", c.v, ids, id)
			}
		}
		for _, id := range c.none {
			if containsString(ids, id) {
				t.Errorf("%s: %v holds %s", c.v, ids, id)
			}
		}
	}

	// Thirty-six terms or'd.
	var terms []string
	for i := 0; i < 36; i++ {
		terms = append(terms, fmt.Sprintf(">=%d.0.0,<%d.0.%d", i+1, i+1, i+5))
	}
	long := &PackagistMetadata{Advisories: []PackagistAdvisory{{"LONG", strings.Join(terms, "|")}}}
	for _, c := range []struct {
		v   string
		hit bool
	}{{"1.0.0", true}, {"1.0.4", true}, {"1.0.5", false}, {"18.0.7", true}, {"36.0.39", true}, {"36.0.40", false}, {"37.0.0", false}} {
		ids, known := long.advisoryHits(mustVer(t, c.v))
		if !known || (len(ids) == 1) != c.hit {
			t.Errorf("%s: %v %v, want hit %v", c.v, ids, known, c.hit)
		}
	}
}

func TestPackagistMalwareFlags(t *testing.T) {
	m := PackagistMalware{
		"acme/one":    "1.0.0|v1.0.2",
		"acme/all":    "*",
		"acme/dev":    "dev-main|1.5.0",
		"acme/odd":    "1.0.0|not a version^|2.0.0",
		"acme/branch": "dev-main",
		"acme/spaces": " 3.0.0 | 3.1.0 ",
		"acme/empty":  "",
	}
	for _, c := range []struct {
		name, ver      string
		flagged, known bool
	}{
		// A version flagged by its own number, with or without the v.
		{"acme/one", "1.0.0", true, true},
		{"acme/one", "v1.0.0", true, true},
		{"acme/one", "1.0.2", true, true},
		{"acme/one", "1.0.1", false, true},
		{"acme/one", "1.0", true, true},
		// Every version.
		{"acme/all", "9.9.9", true, true},
		// A package that is not on the list.
		{"acme/none", "1.0.0", false, true},
		// A branch among the terms: the term is a version, and says nothing of
		// the releases, but the entry is read.
		{"acme/dev", "1.5.0", true, true},
		{"acme/dev", "1.5.1", false, true},
		{"acme/branch", "1.0.0", false, true},
		// A term that is not understood leaves what is not flagged by the others
		// unknown, and a flag found anyway stands.
		{"acme/odd", "2.0.0", true, true},
		{"acme/odd", "1.0.0", true, true},
		{"acme/odd", "3.0.0", false, false},
		{"acme/spaces", "3.1.0", true, true},
		{"acme/spaces", "3.2.0", false, true},
		// An entry that says nothing flags nothing and is not unknown.
		{"acme/empty", "1.0.0", false, false},
		// A name is not looked up by another spelling.
		{"ACME/one", "1.0.0", false, true},
	} {
		flagged, known := m.flags(c.name, mustVer(t, c.ver))
		if flagged != c.flagged || known != c.known {
			t.Errorf("%s %s: flagged %v known %v, want %v %v", c.name, c.ver, flagged, known, c.flagged, c.known)
		}
	}
	// A list with nothing in it flags nothing.
	if f, k := (PackagistMalware(nil)).flags("a/b", mustVer(t, "1.0.0")); f || !k {
		t.Errorf("nil list: %v %v", f, k)
	}

	// The real list.
	raw := readP2Fixture(t, "malware-summary.json")
	real, err := parsePackagistMalware(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(real) != 165 {
		t.Errorf("%d names", len(real))
	}
	if f, k := real.flags("akrai/api", mustVer(t, "1.0.0")); !f || !k {
		t.Errorf("akrai/api 1.0.0: %v %v", f, k)
	}
	if f, k := real.flags("akrai/api", mustVer(t, "1.0.1")); f || !k {
		t.Errorf("akrai/api 1.0.1: %v %v", f, k)
	}
	// Entries with a branch among their versions are read.
	for name, entry := range real {
		for _, term := range strings.Split(entry, "|") {
			if _, ok := parseComposerVersion(term); !ok && term != "*" {
				t.Errorf("%s: %q is not a version", name, term)
			}
		}
	}
}

func TestParsePackagistMalware(t *testing.T) {
	for _, c := range []struct {
		what, body string
	}{
		{"not JSON", "x"},
		{"no filter", `{}`},
		{"no malware", `{"filter":{}}`},
		{"null malware", `{"filter":{"malware":null}}`},
		{"a version list that is not a string", `{"filter":{"malware":{"a/b":["1.0.0"]}}}`},
	} {
		if _, err := parsePackagistMalware([]byte(c.body)); !errors.Is(err, errPackagistUnreadable) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	m, err := parsePackagistMalware([]byte(`{"filter":{"malware":{}}}`))
	if err != nil || m == nil || len(m) != 0 {
		t.Errorf("an empty list: %v %v", m, err)
	}
	var b strings.Builder
	b.WriteString(`{"filter":{"malware":{`)
	for i := 0; i <= maxMalwareNames; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"v/p%d":"1.0.0"`, i)
	}
	b.WriteString(`}}}`)
	if _, err := parsePackagistMalware([]byte(b.String())); !errors.Is(err, errPackagistOverLimit) {
		t.Errorf("a list of more names than a list may have: %v", err)
	}
}

func TestParsePackagistRoot(t *testing.T) {
	const base = "https://repo.packagist.org"
	const root = `{"notify-batch":"/downloads/","filter":{"lists":{"malware":{"enabled":%s}},"summary-url":"%s"}}`
	good := base + "/filter/malware/summary.json"
	for _, c := range []struct {
		what, body string
		want       PackagistRoot
		err        string
	}{
		{"enabled", fmt.Sprintf(root, "true", good), PackagistRoot{"/downloads/", good}, ""},
		{"disabled", fmt.Sprintf(root, "false", good), PackagistRoot{NotifyBatch: "/downloads/"}, ""},
		{"no filter", `{"notify-batch":"/downloads/"}`, PackagistRoot{NotifyBatch: "/downloads/"}, ""},
		{"no malware list", `{"notify-batch":"/d/","filter":{"lists":{"other":{"enabled":true}},"summary-url":"` + good + `"}}`, PackagistRoot{NotifyBatch: "/d/"}, ""},
		{"no address", `{"filter":{"lists":{"malware":{"enabled":true}}}}`, PackagistRoot{}, ""},
		{"nothing", `{}`, PackagistRoot{}, ""},
		{"an address outside the repository", fmt.Sprintf(root, "true", "https://evil.example/filter/malware/summary.json"), PackagistRoot{}, "not under the repository"},
		{"an address that only starts alike", fmt.Sprintf(root, "true", "https://repo.packagist.org.evil.example/x"), PackagistRoot{}, "not under the repository"},
		{"a relative address", fmt.Sprintf(root, "true", "/filter/malware/summary.json"), PackagistRoot{}, "not under the repository"},
		{"the address of an enabled list is outside, the list is off", fmt.Sprintf(root, "false", "https://evil.example/x"), PackagistRoot{NotifyBatch: "/downloads/"}, ""},
		{"an address too long", fmt.Sprintf(root, "true", base+"/"+strings.Repeat("a", 2100)), PackagistRoot{}, "not under the repository"},
		{"a notify-batch too long", `{"notify-batch":"` + strings.Repeat("a", 2049) + `"}`, PackagistRoot{}, "too long"},
		{"not JSON", `[`, PackagistRoot{}, "not readable"},
		{"a notify-batch that is not a string", `{"notify-batch":1}`, PackagistRoot{}, "not readable"},
	} {
		got, err := parsePackagistRoot([]byte(c.body), base)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v", c.what, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %+v %v, want %+v", c.what, got, err, c.want)
		}
	}
	// A base with a slash at its end is the same repository.
	got, err := parsePackagistRoot([]byte(fmt.Sprintf(root, "true", good)), base+"/")
	if err != nil || got.MalwareSummaryURL != good {
		t.Errorf("base with a slash: %+v %v", got, err)
	}
}

// --- the client ---

func packagistServer(t *testing.T, routes map[string]func(w http.ResponseWriter, r *http.Request)) (*PackagistClient, *int32) {
	t.Helper()
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		if h, ok := routes[r.URL.Path]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return &PackagistClient{BaseURL: srv.URL, HTTP: srv.Client()}, &n
}

func serveBytes(b []byte) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) { w.Write(b) }
}

func TestPackagistClientMetadata(t *testing.T) {
	body := readP2Fixture(t, "guzzlehttp_psr7.json")
	var ua atomic.Value
	c, n := packagistServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/p2/guzzlehttp/psr7.json": func(w http.ResponseWriter, r *http.Request) { ua.Store(r.UserAgent()); w.Write(body) },
		"/p2/gone/pkg.json":        func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusGone) },
		"/p2/err/pkg.json":         func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"/p2/other/name.json":      serveBytes(body),
		"/p2/bad/json.json":        serveBytes([]byte("not json")),
	})
	m, read, err := c.Metadata(context.Background(), "guzzlehttp/psr7", 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "guzzlehttp/psr7" || len(m.Releases) != 87 || read != int64(len(body)) {
		t.Errorf("%d releases, %d bytes of %d", len(m.Releases), read, len(body))
	}
	if ua.Load() != "kestrelynx" {
		t.Errorf("user agent = %v", ua.Load())
	}
	// A limit that is exactly the size of the file reads it.
	if _, _, err := c.Metadata(context.Background(), "guzzlehttp/psr7", int64(len(body))); err != nil {
		t.Errorf("a limit of the size: %v", err)
	}
	// A file over the limit is not read to its end.
	_, read, err = c.Metadata(context.Background(), "guzzlehttp/psr7", 1000)
	if !errors.Is(err, errPackagistOverLimit) || read != 1001 {
		t.Errorf("over the limit: read %d, %v", read, err)
	}
	// Packagist has no such package, or took it away.
	for _, name := range []string{"nothing/here", "gone/pkg"} {
		if _, _, err := c.Metadata(context.Background(), name, 0); !errors.Is(err, ErrReleaseNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Any other answer is an error that is not "not found".
	if _, _, err := c.Metadata(context.Background(), "err/pkg", 0); err == nil || errors.Is(err, ErrReleaseNotFound) || !strings.Contains(err.Error(), "502") {
		t.Errorf("a 502: %v", err)
	}
	// A file about another package than the one asked for.
	if _, _, err := c.Metadata(context.Background(), "other/name", 0); err == nil || !strings.Contains(err.Error(), "another package") {
		t.Errorf("another package: %v", err)
	}
	if _, _, err := c.Metadata(context.Background(), "bad/json", 0); err == nil || !strings.Contains(err.Error(), "not readable") {
		t.Errorf("not json: %v", err)
	}

	// A name that is not one Composer writes is not asked for.
	before := atomic.LoadInt32(n)
	for _, name := range []string{"", "nopkg", "A/B", "a/B", "a/b/c", "a/../b", "../etc/passwd", "a/b?x=1", "a/b#x", "a b/c", "a/b.json/", "-a/b", "a/-b", "a//b", "/a/b", "a/b\n", strings.Repeat("a", 101) + "/" + strings.Repeat("b", 100)} {
		if _, _, err := c.Metadata(context.Background(), name, 0); err == nil || errors.Is(err, ErrReleaseNotFound) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if atomic.LoadInt32(n) != before {
		t.Errorf("a name that is refused was asked for: %d requests", atomic.LoadInt32(n)-before)
	}
}

func TestPackagistClientRefusesRedirects(t *testing.T) {
	var hits int32
	c, _ := packagistServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/p2/a/moved.json": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/p2/a/target.json", http.StatusMovedPermanently)
		},
		"/p2/a/target.json": func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&hits, 1)
			w.Write(pkgFile("a/target", true, `{"version":"1.0.0"}`))
		},
		"/packages.json": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/p2/a/target.json", http.StatusFound)
		},
	})
	if _, _, err := c.Metadata(context.Background(), "a/moved", 0); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("redirect: %v", err)
	}
	if _, err := c.Root(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("root redirect: %v", err)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Error("the redirect was followed")
	}
}

func TestPackagistClientRootAndMalware(t *testing.T) {
	var base string
	c, _ := packagistServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/packages.json": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"notify-batch":"/downloads/","filter":{"lists":{"malware":{"enabled":true}},"summary-url":"%s/filter/malware/summary.json"}}`, base)
		},
		"/filter/malware/summary.json": serveBytes(readP2Fixture(t, "malware-summary.json")),
	})
	base = c.BaseURL
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if root.NotifyBatch != "/downloads/" || root.MalwareSummaryURL != base+"/filter/malware/summary.json" {
		t.Fatalf("root = %+v", root)
	}
	mal, err := c.Malware(context.Background(), root)
	if err != nil || len(mal) != 165 {
		t.Fatalf("%d names, %v", len(mal), err)
	}
	// A root that names no list.
	if _, err := c.Malware(context.Background(), PackagistRoot{NotifyBatch: "/d/"}); !errors.Is(err, errPackagistNoMalwareList) {
		t.Errorf("no list: %v", err)
	}
	// An address outside the repository is not asked for, whatever the root
	// value says.
	var asked int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&asked, 1)
		w.Write([]byte(`{"filter":{"malware":{}}}`))
	}))
	defer other.Close()
	for _, u := range []string{other.URL + "/x.json", base + "x/y.json", "file:///etc/passwd", "/filter/malware/summary.json", strings.TrimSuffix(base, "/") + ".evil/x"} {
		if _, err := c.Malware(context.Background(), PackagistRoot{MalwareSummaryURL: u}); err == nil || !strings.Contains(err.Error(), "not under the repository") {
			t.Errorf("%q: %v", u, err)
		}
	}
	if atomic.LoadInt32(&asked) != 0 {
		t.Error("an address outside the repository was asked for")
	}
	// A list that is not there, or is larger than a list may be.
	if _, err := c.Malware(context.Background(), PackagistRoot{MalwareSummaryURL: base + "/missing.json"}); !errors.Is(err, ErrReleaseNotFound) {
		t.Errorf("missing list: %v", err)
	}
}

func TestPackagistClientRootErrors(t *testing.T) {
	c, _ := packagistServer(t, map[string]func(http.ResponseWriter, *http.Request){
		"/packages.json": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat(" ", maxPackagistRoot+1))) },
	})
	if _, err := c.Root(context.Background()); !errors.Is(err, errPackagistOverLimit) {
		t.Errorf("a large root: %v", err)
	}
	c2, _ := packagistServer(t, map[string]func(http.ResponseWriter, *http.Request){})
	if _, err := c2.Root(context.Background()); !errors.Is(err, ErrReleaseNotFound) {
		t.Errorf("no root: %v", err)
	}
	// A cancelled context ends the request.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := c.Metadata(ctx, "a/b", 0); err == nil || errors.Is(err, ErrReleaseNotFound) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestPackagistClientDefaults(t *testing.T) {
	c := &PackagistClient{}
	if c.base() != "https://repo.packagist.org" {
		t.Errorf("base = %s", c.base())
	}
	c = &PackagistClient{BaseURL: "http://127.0.0.1:1//"}
	if c.base() != "http://127.0.0.1:1" {
		t.Errorf("base = %s", c.base())
	}
	// A request that cannot be made is an error, whatever its cause.
	if _, _, err := c.Metadata(context.Background(), "a/b", 0); err == nil {
		t.Error("an unreachable repository answered")
	}
	// The client does not leave its http client without a timeout.
	hc := &http.Client{}
	c = &PackagistClient{HTTP: hc}
	if got := boundedClient(c.HTTP); got.Timeout <= 0 {
		t.Errorf("timeout = %v", got.Timeout)
	}
}

func TestPackagistMetadataJSONShape(t *testing.T) {
	// The fields a release keeps are what the file says, for a later reader.
	m, err := parsePackagistMetadata(pkgFile("a/b", true, `{"version":"1.0.0","extra":{"x":1}}`, `{"version":"1.1.0"}`), "a/b")
	if err != nil {
		t.Fatal(err)
	}
	var x struct{ X int }
	if err := json.Unmarshal(m.Releases[1].fields["extra"], &x); err != nil || x.X != 1 {
		t.Errorf("extra = %s", m.Releases[1].fields["extra"])
	}
}

// A release that changes the version only shares what it does not write with
// the release before it, the source and the dist included.
func TestParsePackagistMetadataSharesWhatIsNotWritten(t *testing.T) {
	const name = "acme/lib"
	m, err := parsePackagistMetadata(pkgFile(name, true,
		`{"name":"acme/lib","version":"1.2.0","source":{"type":"git","url":"u","reference":"r1"},"dist":{"type":"zip","url":"d","reference":"r1"},"require":{"php":">=8"}}`,
		`{"version":"1.1.0"}`,
		`{"version":"1.0.0","source":{"type":"git","url":"u","reference":"r0"}}`), name)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := m.Releases[0], m.Releases[1], m.Releases[2]
	if a.Source == nil || a.Dist == nil || a.Source != b.Source || a.Dist != b.Dist {
		t.Errorf("source %p %p dist %p %p", a.Source, b.Source, a.Dist, b.Dist)
	}
	// A release that writes its own source has its own, and keeps the dist of
	// the one before.
	if c.Source == b.Source || c.Source.Reference != "r0" || c.Dist != b.Dist {
		t.Errorf("c = %+v", c)
	}
	if b.Source.Reference != "r1" {
		t.Errorf("the next release changed the one before: %+v", b.Source)
	}
}

// "__unset" is the value of the field whatever way it is written in JSON.
func TestParsePackagistMetadataUnsetEscaped(t *testing.T) {
	const name = "acme/lib"
	for _, spelling := range []string{`"__unset"`, `"__unset"`, `"__unset"`, `"__unset"`, `"__unset"`} {
		m, err := parsePackagistMetadata(pkgFile(name, true,
			`{"version":"1.1.0","type":"plugin","require":{"php":">=8"},"provide":{"x/y":"1"}}`,
			`{"version":"1.0.0","type":`+spelling+`,"require":`+spelling+`}`), name)
		if err != nil {
			t.Errorf("%s: %v", spelling, err)
			continue
		}
		r := m.Releases[1]
		if r.Type != "library" || len(r.Require) != 0 || r.fields["type"] != nil || r.fields["require"] != nil || len(r.Provide) != 1 {
			t.Errorf("%s: %+v", spelling, r)
		}
	}
	// Another string, or the same text in a larger value, is a value.
	m, err := parsePackagistMetadata(pkgFile(name, true, `{"version":"1.1.0","type":"plugin"}`, `{"version":"1.0.0","type":"__unset "}`), name)
	if err != nil || m.Releases[1].Type != "__unset " {
		t.Errorf("another string: %v %+v", err, m)
	}
}
