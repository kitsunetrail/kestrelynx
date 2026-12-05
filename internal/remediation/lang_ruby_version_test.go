package remediation

import (
	"testing"
)

// The expected values of the tables in lang_ruby_version_table_test.go were
// produced by RubyGems itself (testdata/ruby/gen_version_table.rb run under
// the ruby:3.4-slim image).

func TestGemVersionCompareAgainstRubyGems(t *testing.T) {
	for _, c := range gemCompareTable {
		got, ok := compareVersions(schemeRubyGems, c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("compare(%q, %q) = %d, %v; RubyGems %s says %d", c.a, c.b, got, ok, rubyGemsVersion, c.want)
		}
	}
}

func TestGemReleaseBumpAgainstRubyGems(t *testing.T) {
	for _, c := range gemReleaseBumpTable {
		v, ok := parseGemVersion(c.v)
		if !ok {
			t.Fatalf("%q does not parse", c.v)
		}
		if got := v.release().String(); got != c.release {
			t.Errorf("release(%q) = %q, want %q", c.v, got, c.release)
		}
		if got := v.bump().String(); got != c.bump {
			t.Errorf("bump(%q) = %q, want %q", c.v, got, c.bump)
		}
		if got := v.prerelease(); got != c.pre {
			t.Errorf("prerelease(%q) = %v, want %v", c.v, got, c.pre)
		}
	}
}

func TestGemRequirementAgainstRubyGems(t *testing.T) {
	for _, c := range gemReqTable {
		got, ok := gemRequirementsAllow([]string{c.req}, c.version)
		if !ok || got != c.want {
			t.Errorf("%q satisfied by %q = %v, %v; RubyGems %s says %v", c.req, c.version, got, ok, rubyGemsVersion, c.want)
		}
	}
	for _, c := range gemReqSetTable {
		got, ok := gemRequirementsAllow(c.reqs, c.version)
		if !ok || got != c.want {
			t.Errorf("%q satisfied by %q = %v, %v; RubyGems %s says %v", c.reqs, c.version, got, ok, rubyGemsVersion, c.want)
		}
	}
}

func TestGemVersionSpecialCases(t *testing.T) {
	// The cases the plan relies on, stated outright (each also in the tables).
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.0.a", "1.a", 0},
		{"1.2", "1.2.0", 0},
		{"1.0.a", "1", -1},
		{"1.0.0.rc1", "1.0.0", -1},
		{"1.2.10", "1.2.9", 1},
		{"1.0b1", "1.0.b.1", 0},
		{"99999999999999999999.1", "99999999999999999998.1", 1},
	} {
		got, ok := compareVersions(ManagerBundler.scheme(), c.a, c.b)
		if !ok || got != c.want {
			t.Errorf("compare(%q, %q) = %d, %v, want %d", c.a, c.b, got, ok, c.want)
		}
	}
	if ManagerBundler.scheme() != schemeRubyGems || ManagerBundler.LockfileName() != "Gemfile.lock" {
		t.Errorf("manager: scheme %v, lockfile %q", ManagerBundler.scheme(), ManagerBundler.LockfileName())
	}
	// Other managers keep their schemes.
	if ManagerCargo.scheme() != schemeSemver || ManagerMaven.scheme() != schemeMaven || ManagerPip.scheme() != schemePEP440 {
		t.Error("the scheme of another manager changed")
	}
}

func TestParseGemVersionRejects(t *testing.T) {
	long := "1"
	for len(long) <= maxGemVersionLen {
		long += ".1"
	}
	for _, s := range []string{
		"", ".", "1.", "1..2", ".1", "a", "a.1", "1.2-3", "1.2.pre-3", "1.2_3", "1 .2", " 1.2", "1.2 ", "1.2\n", "1.é", "1.2+3", "v1.2", "1.2.3\x00", "１.２", long,
	} {
		if _, ok := parseGemVersion(s); ok {
			t.Errorf("%q parsed", s)
		}
	}
	for _, s := range []string{"1", "0", "1.2.3.4.5", "1.0.0.rc1", "1.0.a.1", "10.0.0.beta2", "1.A"} {
		if _, ok := parseGemVersion(s); !ok {
			t.Errorf("%q did not parse", s)
		}
	}
}

func TestGemSeries(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"1.0.0", "1.9.9", true},
		{"1.0.0", "2.0.0", false},
		{"8.0.4", "8.0.5.2", true},
		{"8.0.5", "8.1.0", true},
		{"8.0.5", "9.0.0", false},
		{"0.1.0", "0.1.9", true},
		{"0.1.9", "0.2.0", false},
		{"0.0.1", "0.0.9", true},
		{"0.0.9", "0.1.0", false},
		{"0.9", "0.9.5", true},
		{"0", "0.0.3", true},
		{"0.0", "1.0", false},
		{"1.0.0.rc1", "1.5", true},
		{"0.9", "1.0", false},
	} {
		sa, ok1 := gemSeries(c.a)
		sb, ok2 := gemSeries(c.b)
		if !ok1 || !ok2 {
			t.Fatalf("%s or %s has no series", c.a, c.b)
		}
		if (sa == sb) != c.same {
			t.Errorf("series(%s) = %q, series(%s) = %q, same = %v want %v", c.a, sa, c.b, sb, sa == sb, c.same)
		}
	}
	if _, ok := gemSeries("x"); ok {
		t.Error("a bad version has a series")
	}
}

func TestParseGemRequirement(t *testing.T) {
	for _, s := range []string{"= 1.2", "!= 1.2", "> 1", "< 1", ">= 0", "<= 1.0.a", "~> 1.2.3", "1.2"} {
		if _, ok := parseGemRequirement(s); !ok {
			t.Errorf("%q did not parse", s)
		}
	}
	for _, s := range []string{
		"", ">=1.2", ">= ", ">=  1.2", "== 1.2", "=> 1.2", "~>1", "> a", "~> 1..2", "!1.2", "> 1.2 ", " > 1.2", "1.2 1.3", ">= 1.2, < 2", "> 1\n", "~> １",
	} {
		if r, ok := parseGemRequirement(s); ok {
			t.Errorf("%q parsed as %v", s, r)
		}
	}
	if r, _ := parseGemRequirement("1.2"); r.op != "=" {
		t.Errorf("a bare version has the operator %q", r.op)
	}
	if _, ok := parseGemRequirements([]string{">= 1", "bad"}); ok {
		t.Error("a list with a bad requirement parsed")
	}
	// An empty list is the default requirement ">= 0": 0 meets it, 0.a does
	// not.
	if rs, ok := parseGemRequirements(nil); !ok || len(rs) != 1 || rs[0].op != ">=" {
		t.Error("an empty list is the default requirement")
	}
	for v, want := range map[string]bool{"0": true, "0.0.1": true, "0.a": false} {
		if got, ok := gemRequirementsAllow(nil, v); !ok || got != want {
			t.Errorf("empty requirements and %s: %v", v, got)
		}
	}
	// 1.a.0.b is 1.a.b to RubyGems 3.6.9 and 4.0.
	a, _ := parseGemVersion("1.a.0.b")
	b, _ := parseGemVersion("1.a.b")
	if a.compare(b) != 0 {
		t.Error("1.a.0.b and 1.a.b differ")
	}
	if ok, _ := gemRequirementsAllow([]string{"= 1.a.b"}, "1.a.0.b"); !ok {
		t.Error("= 1.a.b is not met by 1.a.0.b")
	}
	// RubyGems normalizes the text as written: 1.a0b has a 0 segment that
	// 1.a.b does not, so they differ.
	c, _ := parseGemVersion("1.a0b")
	if c.compare(b) != 1 || b.compare(c) != -1 {
		t.Error("1.a0b and 1.a.b are not ordered")
	}
	if ok, _ := gemRequirementsAllow([]string{"= 1.a.b"}, "1.a0b"); ok {
		t.Error("= 1.a.b is met by 1.a0b")
	}
}

func TestTildeKeepsTheDigitCount(t *testing.T) {
	two, _ := parseGemRequirement("~> 1.2")
	three, _ := parseGemRequirement("~> 1.2.0")
	v19, _ := parseGemVersion("1.9.0")
	if !two.satisfiedBy(v19) || three.satisfiedBy(v19) {
		t.Error("~> 1.2 reaches 1.9.0 and ~> 1.2.0 does not")
	}
	pre, _ := parseGemVersion("2.0.0.rc1")
	if two.satisfiedBy(pre) != true {
		// release of 2.0.0.rc1 is 2.0.0, which is not below the bump 2.
		t.Log("~> 1.2 does not reach 2.0.0.rc1")
	}
	if two.satisfiedBy(pre) {
		t.Error("~> 1.2 reached 2.0.0.rc1")
	}
}

func TestNormalizeGemRequirements(t *testing.T) {
	for _, c := range []struct {
		a, b []string
		same bool
	}{
		{[]string{"~> 1.2", ">= 1.2.3"}, []string{">= 1.2.3", "~> 1.2"}, true},
		{[]string{">= 0"}, nil, true},
		{[]string{">= 0.0"}, []string{}, true},
		{[]string{">= 0", "< 2"}, []string{"< 2"}, true},
		{[]string{">= 1.0"}, []string{">= 1"}, true},
		{[]string{"= 1.2"}, []string{"1.2.0"}, true},
		{[]string{"< 2", "< 2"}, []string{"< 2"}, true},
		{[]string{"~> 1.2"}, []string{"~> 1.2.0"}, false},
		{[]string{"~> 1.2"}, []string{">= 1.2"}, false},
		{[]string{"> 0"}, nil, false},
		{[]string{"< 2"}, []string{"<= 2"}, false},
		{[]string{"~> 1.0.0.a"}, []string{"~> 1.a"}, false},
		{[]string{">= 1.0.0.a"}, []string{">= 1.a"}, true},
		{[]string{"bad"}, []string{"bad"}, false},
	} {
		if got := sameGemRequirements(c.a, c.b); got != c.same {
			t.Errorf("same(%q, %q) = %v, want %v", c.a, c.b, got, c.same)
		}
		if got := sameGemRequirements(c.b, c.a); got != c.same {
			t.Errorf("same(%q, %q) = %v, want %v", c.b, c.a, got, c.same)
		}
	}
	if n, ok := normalizeGemRequirements([]string{"~> 1.2", ">= 0", "< 2.0"}); !ok || len(n) != 2 || n[0] != "< 2" || n[1] != "~> 1.2" {
		t.Errorf("normalized = %q, %v", n, ok)
	}
}
