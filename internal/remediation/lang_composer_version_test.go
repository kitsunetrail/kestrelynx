package remediation

import (
	"encoding/json"
	"math/rand"
	"os"
	"strings"
	"testing"
)

// The expected values of the tables in lang_composer_version_table_test.go
// were produced by composer/semver itself (testdata/composer/gen_version_table.php
// run under the composer image).

func TestComposerNormalizeAgainstSemver(t *testing.T) {
	for _, c := range composerNormalizeTable {
		v, ok := parseComposerVersion(c.in)
		if ok != c.ok {
			t.Errorf("parse(%q) ok = %v, composer/semver %s says %v", c.in, ok, composerSemverVersion, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if v.String() != c.want || v.stability() != c.stab {
			t.Errorf("parse(%q) = %q (%s), composer/semver %s says %q (%s)", c.in, v.String(), v.stability(), composerSemverVersion, c.want, c.stab)
		}
	}
}

func TestComposerCompareAgainstSemver(t *testing.T) {
	for _, c := range composerCompareTable {
		a, ok1 := parseComposerVersion(c.a)
		b, ok2 := parseComposerVersion(c.b)
		if !ok1 || !ok2 {
			t.Fatalf("%q or %q does not parse", c.a, c.b)
		}
		if got := a.compare(b); got != c.want {
			t.Errorf("compare(%q, %q) = %d, composer/semver %s says %d", c.a, c.b, got, composerSemverVersion, c.want)
		}
	}
}

func TestComposerConstraintAgainstSemver(t *testing.T) {
	for _, c := range composerConstraintTable {
		got, ok := parseComposerConstraint(c.in)
		if ok != c.ok {
			t.Errorf("parse(%q) ok = %v, composer/semver %s says %v", c.in, ok, composerSemverVersion, c.ok)
			continue
		}
		if !ok {
			continue
		}
		if got.String() != c.str {
			t.Errorf("parse(%q) = %s, composer/semver %s says %s", c.in, got.String(), composerSemverVersion, c.str)
		}
		if got.matchAll() != c.all {
			t.Errorf("matchAll(%q) = %v, composer/semver says %v", c.in, got.matchAll(), c.all)
		}
	}
}

func TestComposerMatchesAgainstSemver(t *testing.T) {
	for _, c := range composerMatchTable {
		req, ok := parseComposerConstraint(c.req)
		v, ok2 := parseComposerVersion(c.ver)
		if !ok || !ok2 {
			t.Fatalf("%q or %q does not parse", c.req, c.ver)
		}
		if got := req.matches(v); got != c.want {
			t.Errorf("%q allows %q = %v, composer/semver %s says %v", c.req, c.ver, got, composerSemverVersion, c.want)
		}
	}
}

func TestComposerIntersectsAgainstSemver(t *testing.T) {
	for _, c := range composerIntersectTable {
		a, ok1 := parseComposerConstraint(c.a)
		b, ok2 := parseComposerConstraint(c.b)
		if !ok1 || !ok2 {
			t.Fatalf("%q or %q does not parse", c.a, c.b)
		}
		if got := a.intersects(b); got != c.want {
			t.Errorf("%q intersects %q = %v, composer/semver %s says %v", c.a, c.b, got, composerSemverVersion, c.want)
		}
	}
}

func TestComposerFlexRequireAgainstSemver(t *testing.T) {
	for _, c := range composerFlexTable {
		got, ok := parseFlexRequire(c.in)
		if ok != c.ok {
			t.Errorf("flex(%q) ok = %v, want %v", c.in, ok, c.ok)
			continue
		}
		if ok && got.String() != c.str {
			t.Errorf("flex(%q) = %s, want %s", c.in, got.String(), c.str)
		}
	}
}

// The versions and requirements of the sample projects (the inputs the
// tables were thinned from) are all read, but for the forms that are declined
// on purpose.
func TestComposerRealInputsRead(t *testing.T) {
	raw, err := os.ReadFile("testdata/composer/real_inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		V, C, A []string
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	declined := map[string][]string{}
	for _, s := range in.V {
		if _, ok := parseComposerVersion(s); !ok {
			declined["version"] = append(declined["version"], s)
		}
	}
	for _, s := range in.A {
		if _, ok := parseComposerConstraint(s); !ok {
			declined["affected range"] = append(declined["affected range"], s)
		}
	}
	for _, s := range in.C {
		if _, ok := parseComposerConstraint(s); !ok {
			declined["requirement"] = append(declined["requirement"], s)
		}
	}
	if len(declined["version"]) != 0 || len(declined["affected range"]) != 0 {
		t.Errorf("not read: %q", declined)
	}
	for _, s := range declined["requirement"] {
		// A branch, an alias, a reference and Composer's own "self.version"
		// are the forms left out.
		if !strings.Contains(s, "dev-") && !strings.Contains(s, " as ") && !strings.Contains(s, "#") && s != "self.version" {
			t.Errorf("requirement %q is declined", s)
		}
	}
	t.Logf("%d versions, %d requirements, declined: %q", len(in.V), len(in.C), declined["requirement"])
}

func TestComposerVersionLimits(t *testing.T) {
	long := strings.Repeat("1", maxComposerVersionLen)
	if _, ok := parseComposerVersion(long[:5]); !ok {
		t.Error("a short version is declined")
	}
	if _, ok := parseComposerVersion("1." + strings.Repeat("0", maxComposerVersionLen)); ok {
		t.Error("a long version is read")
	}
	if _, ok := parseComposerVersion("dev-" + strings.Repeat("a", maxComposerVersionLen)); ok {
		t.Error("a long branch is read")
	}
	if v, ok := parseComposerVersion("1." + strings.Repeat("0", maxComposerVersionLen-4)); !ok || v.String() == "" {
		t.Error("a version of the limit's length is declined")
	}
	if _, ok := parseComposerConstraint(">=1.0" + strings.Repeat(" ", maxComposerConstraintLen)); ok {
		t.Error("a long requirement is read")
	}
	terms := strings.TrimSuffix(strings.Repeat("!=1.0 ", maxComposerConstraintTerms), " ")
	if _, ok := parseComposerConstraint(terms); !ok {
		t.Error("a requirement of the term limit is declined")
	}
	if _, ok := parseComposerConstraint(terms + " !=2.0"); ok {
		t.Error("a requirement over the term limit is read")
	}
	if _, ok := parseComposerConstraint("^1.2.3 || " + strings.Repeat("~1.0 || ", maxComposerConstraintTerms) + "~2.0"); ok {
		t.Error("a requirement of many alternatives is read")
	}
	if _, ok := parseComposerConstraint("^" + strings.Repeat("9", maxComposerNumberDigits+1)); ok {
		t.Error("a requirement with a huge number is read")
	}
	if _, ok := parseComposerConstraint("^" + strings.Repeat("9", maxComposerNumberDigits)); !ok {
		t.Error("a requirement with the largest number is declined")
	}
}

func TestComposerDeclinedInputs(t *testing.T) {
	for _, s := range []string{"", " ", "1.0 as 2.0", "dev-main as 1.0", "1.0@dev", "1.0.x-dev#abc", "dev-main#abc", "1.0 beta", "\xff1.0", "1.0\x00", "1.0é", "abc", "1.2.3.4.5", "x-dev", "dev"} {
		if v, ok := parseComposerVersion(s); ok {
			t.Errorf("version %q is read as %q", s, v.String())
		}
	}
	for _, s := range []string{"", " ", "|", "||", "1.0 as 2.0", "dev-main", "^1.0 || dev-main", ">=1.0.x-dev#a", "~>1.2", "foo", ">=", "1.0\t2.0", "\xff", "^1.0é", "1.0.0-foo", "^1.2.3.4.5"} {
		if c, ok := parseComposerConstraint(s); ok {
			t.Errorf("requirement %q is read as %s", s, c.String())
		}
	}
	var zero composerConstraint
	if zero.matches(composerVersion{}) || zero.intersects(zero) || zero.matchAll() || zero.String() != "" {
		t.Error("the zero requirement allows something")
	}
}

func TestComposerNeverPanics(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := []byte("0123456789.-_+*^~<>=!|, @#xvdevbetalphRCpatchas\t\n\xff\x00")
	for i := 0; i < 20000; i++ {
		n := rng.Intn(40)
		b := make([]byte, n)
		for j := range b {
			if rng.Intn(10) == 0 {
				b[j] = byte(rng.Intn(256))
			} else {
				b[j] = alphabet[rng.Intn(len(alphabet))]
			}
		}
		s := string(b)
		v, vok := parseComposerVersion(s)
		c, cok := parseComposerConstraint(s)
		f, fok := parseFlexRequire(s)
		if vok {
			_ = v.compare(v)
			_, _ = composerSeriesOf(v)
			if c2, ok := parseComposerConstraint("^1.0"); ok {
				c2.matches(v)
			}
		}
		if cok {
			c.intersects(c)
			c.matchAll()
			if v2, ok := parseComposerVersion("1.2.3"); ok {
				c.matches(v2)
			}
		}
		if fok {
			f.matchAll()
		}
	}
}

func TestComposerPredicates(t *testing.T) {
	for _, c := range []struct {
		in                      string
		plain, branch, patchSuf bool
		series                  string
		stab                    string
	}{
		{"7.4.21", true, false, false, "7", "stable"},
		{"v7.4.21.5", true, false, false, "7", "stable"},
		{"0.3.5", true, false, false, "0.3", "stable"},
		{"0.0.3", true, false, false, "0.0", "stable"},
		{"01.2.3", true, false, false, "1", "stable"},
		{"1.0.0-patch1", false, false, true, "", "stable"},
		{"1.0.0-p", false, false, true, "", "stable"},
		{"1.0.0-pl2", false, false, true, "", "stable"},
		{"1.0.0-beta1", false, false, false, "", "beta"},
		{"1.0.0-RC2", false, false, false, "", "RC"},
		{"1.0.0-alpha", false, false, false, "", "alpha"},
		{"1.0.0-dev", false, false, false, "", "dev"},
		{"1.x-dev", false, true, false, "", "dev"},
		{"1.0.x-dev", false, true, false, "", "dev"},
		{"dev-main", false, true, false, "", "dev"},
		{"master", false, true, false, "", "dev"},
		{"2010.01.02", true, false, false, "2010", "stable"},
		{"2010.01.02.03", true, false, false, "2010", "stable"},
	} {
		v, ok := parseComposerVersion(c.in)
		if !ok {
			t.Errorf("%q does not parse", c.in)
			continue
		}
		if v.plain() != c.plain || v.devBranch() != c.branch || v.hasPatchSuffix() != c.patchSuf || v.stability() != c.stab {
			t.Errorf("%q: plain %v, devBranch %v, patch %v, stability %s", c.in, v.plain(), v.devBranch(), v.hasPatchSuffix(), v.stability())
		}
		series, ok := composerSeriesOf(v)
		if ok != (c.series != "") || series != c.series {
			t.Errorf("series(%q) = %q, %v, want %q", c.in, series, ok, c.series)
		}
	}
}

func TestSameComposerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v7.4.21", "7.4.21.0", true},
		{"1.2", "1.2.0.0", true},
		{"1.0.0-RC1", "1.0.0-rc1", true},
		{"1.0.0", "1.0.1", false},
		{"dev-main", "dev-main", true},
		{"dev-main", "dev-Main", false},
		{"1.0.0", "bogus", false},
		{"bogus", "bogus", false},
	} {
		if got := sameComposerVersion(c.a, c.b); got != c.want {
			t.Errorf("same(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestComposerBranchOrder(t *testing.T) {
	a, _ := parseComposerVersion("dev-main")
	b, _ := parseComposerVersion("dev-other")
	r, _ := parseComposerVersion("1.0.0")
	if a.compare(a) != 0 || a.compare(b) == 0 || a.compare(b) != -b.compare(a) {
		t.Error("two branches are not ordered by name")
	}
	if a.compare(r) == 0 || a.compare(r) != -r.compare(a) {
		t.Error("a branch and a release are not ordered")
	}
	c, _ := parseComposerConstraint("!=1.5")
	if c.matches(a) {
		t.Error("a requirement allows a branch")
	}
}

func TestComposerReleaseOrder(t *testing.T) {
	// The order of releases the plan relies on, stated outright.
	var vs []composerVersion
	for _, s := range []string{"1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta1", "1.0.0-RC1", "1.0.0", "1.0.0-patch1", "1.0.1"} {
		v, ok := parseComposerVersion(s)
		if !ok {
			t.Fatalf("%q does not parse", s)
		}
		vs = append(vs, v)
	}
	for i := 1; i < len(vs); i++ {
		if vs[i-1].compare(vs[i]) >= 0 {
			t.Errorf("%q is not below %q", vs[i-1].String(), vs[i].String())
		}
	}
}

func TestComposerPhpVersionCompareLargeNumbers(t *testing.T) {
	// Numbers larger than a PHP integer saturate, as in version_compare.
	a, _ := parseComposerVersion("99999999999999999999.1")
	b, _ := parseComposerVersion("99999999999999999998.1")
	if a.compare(b) != 0 {
		t.Errorf("two huge majors compare %d, want 0", a.compare(b))
	}
}
