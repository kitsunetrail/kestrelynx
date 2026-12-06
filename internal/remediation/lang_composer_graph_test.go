package remediation

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// --- a small lock and composer.json made in the test ---

// cpkg is a package of a synthetic lock.
type cpkg struct {
	name, version string
	dev           bool
	typ           string
	require       map[string]string
	conflict      map[string]string
	replace       map[string]string
	provide       map[string]string
}

func cp(name, version string) *cpkg { return &cpkg{name: name, version: version} }

func (p *cpkg) req(kv ...string) *cpkg  { p.require = pairs(p.require, kv); return p }
func (p *cpkg) conf(kv ...string) *cpkg { p.conflict = pairs(p.conflict, kv); return p }
func (p *cpkg) repl(kv ...string) *cpkg { p.replace = pairs(p.replace, kv); return p }
func (p *cpkg) prov(kv ...string) *cpkg { p.provide = pairs(p.provide, kv); return p }
func (p *cpkg) asDev() *cpkg            { p.dev = true; return p }
func (p *cpkg) ofType(typ string) *cpkg { p.typ = typ; return p }
func pairs(m map[string]string, kv []string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// orderedObject writes a map as a JSON object with its keys in the order
// given (a Go map would shuffle them).
func orderedObject(m map[string]string, keys []string) string {
	var parts []string
	for _, k := range keys {
		if v, ok := m[k]; ok {
			kb, _ := json.Marshal(k)
			vb, _ := json.Marshal(v)
			parts = append(parts, string(kb)+":"+string(vb))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func composerKeysOf(m map[string]string) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (p *cpkg) json() string {
	f := []string{`"name":"` + p.name + `"`, `"version":"` + p.version + `"`}
	if p.typ != "" {
		f = append(f, `"type":"`+p.typ+`"`)
	}
	for _, l := range []struct {
		key string
		m   map[string]string
	}{{"require", p.require}, {"conflict", p.conflict}, {"replace", p.replace}, {"provide", p.provide}} {
		if l.m != nil {
			f = append(f, `"`+l.key+`":`+orderedObject(l.m, composerKeysOf(l.m)))
		}
	}
	return "{" + strings.Join(f, ",") + "}"
}

// composerLockText is a composer.lock of the packages (in the section their dev
// flag says) with a content-hash that is not any file's.
func composerLockText(pkgs ...*cpkg) string {
	var prod, dev []string
	for _, p := range pkgs {
		if p.dev {
			dev = append(dev, p.json())
		} else {
			prod = append(prod, p.json())
		}
	}
	return `{"_readme":["x"],"content-hash":"` + strings.Repeat("0", 32) + `","packages":[` + strings.Join(prod, ",") +
		`],"packages-dev":[` + strings.Join(dev, ",") + `],"aliases":[],"minimum-stability":"stable","stability-flags":[],"prefer-stable":false,"prefer-lowest":false,"platform":[],"platform-dev":[],"plugin-api-version":"2.6.0"}`
}

// composerJSONText is a composer.json with a name, requirements and the
// extra members given as the text of JSON members.
func composerJSONText(name string, require, requireDev map[string]string, members ...string) string {
	f := []string{}
	if name != "" {
		f = append(f, `"name":"`+name+`"`)
	}
	if require != nil {
		f = append(f, `"require":`+orderedObject(require, composerKeysOf(require)))
	}
	if requireDev != nil {
		f = append(f, `"require-dev":`+orderedObject(requireDev, composerKeysOf(requireDev)))
	}
	f = append(f, members...)
	return "{" + strings.Join(f, ",") + "}"
}

func graphFrom(t testing.TB, manifest string, pkgs ...*cpkg) *composerGraph {
	t.Helper()
	lock, err := parseComposerLock([]byte(composerLockText(pkgs...)))
	if err != nil {
		t.Fatalf("lock: %v", err)
	}
	man, err := parseComposerManifest([]byte(manifest))
	if err != nil {
		t.Fatalf("composer.json: %v", err)
	}
	g, err := newComposerGraph(lock, man)
	if err != nil {
		t.Fatalf("graph: %v", err)
	}
	return g
}

func req(kv ...string) map[string]string { return pairs(nil, kv) }

// supplierNames are the suppliers as "name", "name*" for a declared one and
// "name?" for one that was not judged, "root" for the root package.
func supplierNames(ss []composerSupplier) []string {
	var out []string
	for _, s := range ss {
		n := "root"
		if s.node != nil {
			n = s.node.pkg.Name
		}
		if s.declared {
			n += "*"
		}
		if !s.judged {
			n += "?"
		}
		out = append(out, n)
	}
	return out
}

func wantSuppliers(t *testing.T, g *composerGraph, name, constraint string, in func(*composerLockNode) bool, want string) {
	t.Helper()
	got := strings.Join(supplierNames(g.suppliers(composerLink{name, constraint}, in)), " ")
	if got != want {
		t.Errorf("suppliers of %s %s = %q, want %q", name, constraint, got, want)
	}
}

func TestComposerGraphSuppliers(t *testing.T) {
	g := graphFrom(t, composerJSONText("me/root", req("a/a", "^1.0"), req("d/dev", "*")),
		cp("a/a", "1.2.3").req("b/b", "^2.0"),
		cp("b/b", "2.1.0"),
		cp("r/real", "3.0.0").repl("x/old", "self.version", "y/fixed", "1.5.0"),
		cp("p/prov", "4.0.0").prov("psr/log-implementation", "3.0.0", "z/self", "self.version"),
		cp("br/branch", "dev-main"),
		cp("d/dev", "1.0.0").asDev(),
		cp("dr/devrepl", "1.0.0").repl("dd/dd", "1.0.0").asDev(),
	)
	all, prod := composerScopeAll, composerScopeProd

	// The package of the name, when its version meets the requirement.
	wantSuppliers(t, g, "a/a", "^1.0", all, "a/a")
	wantSuppliers(t, g, "a/a", "~1.2", all, "a/a")
	wantSuppliers(t, g, "a/a", "^2.0", all, "")
	wantSuppliers(t, g, "a/a", "<1.2.3", all, "")
	wantSuppliers(t, g, "a/a", "1.2.3", all, "a/a")
	wantSuppliers(t, g, "n/none", "*", all, "")
	// A requirement that cannot be read is taken as met by the package of the
	// name, without a judgement.
	wantSuppliers(t, g, "a/a", "dev-main as 1.0", all, "a/a?")
	wantSuppliers(t, g, "b/b", "not a constraint^", all, "b/b?")
	// A branch meets what it cannot be compared with, unjudged.
	wantSuppliers(t, g, "br/branch", "^1.0", all, "br/branch?")

	// A replace with self.version stands for the name at the package's version.
	wantSuppliers(t, g, "x/old", "^3.0", all, "r/real*")
	wantSuppliers(t, g, "x/old", "^1.0", all, "")
	wantSuppliers(t, g, "x/old", ">=2.0 <4.0", all, "r/real*")
	// A replace at a version of its own.
	wantSuppliers(t, g, "y/fixed", "^1.0", all, "r/real*")
	wantSuppliers(t, g, "y/fixed", "^2.0", all, "")
	// A provide too, and self.version in it.
	wantSuppliers(t, g, "psr/log-implementation", "^3.0", all, "p/prov*")
	wantSuppliers(t, g, "psr/log-implementation", "^1.0", all, "")
	wantSuppliers(t, g, "z/self", "4.0.0", all, "p/prov*")
	wantSuppliers(t, g, "z/self", "^3.0", all, "")
	// A declaration meets a requirement it shares a version with.
	wantSuppliers(t, g, "y/fixed", "*", all, "r/real*")

	// The scope: a package of packages-dev is not one of the production
	// scope, nor is what it replaces.
	wantSuppliers(t, g, "d/dev", "*", all, "d/dev")
	wantSuppliers(t, g, "d/dev", "*", prod, "")
	wantSuppliers(t, g, "dd/dd", "1.0.0", all, "dr/devrepl*")
	wantSuppliers(t, g, "dd/dd", "1.0.0", prod, "")

	// The platform is not packages.
	for _, n := range []string{"php", "PHP", "php-64bit", "ext-json", "ext-mbstring", "lib-curl", "hhvm", "composer", "composer-plugin-api", "composer-runtime-api"} {
		wantSuppliers(t, g, n, "*", all, "")
	}
	// A name that only starts like a platform name is a package name.
	if composerPlatformName("php-parser/x") || composerPlatformName("ext-") || composerPlatformName("extjson") {
		t.Error("a package name is taken for a platform name")
	}
	if !composerPlatformName("ext-json") || !composerPlatformName("lib-icu") || !composerPlatformName("php-zts") || composerPlatformName("php-7") {
		t.Error("platform names are not recognised")
	}
	if !composerPHPName("php") || !composerPHPName("php-64bit") || !composerPHPName("PHP-IPV6") || composerPHPName("hhvm") || composerPHPName("ext-json") {
		t.Error("PHP names are not recognised")
	}
}

func TestComposerGraphRootAndSelfVersion(t *testing.T) {
	// The root package supplies its own name at the version composer.json states.
	g := graphFrom(t, `{"name":"me/root","version":"2.1.0","require":{"a/a":"*"},"replace":{"me/old":"self.version"},"provide":{"me/virt":"1.0"}}`, cp("a/a", "1.0.0").req("me/root", "^2.0"))
	wantSuppliers(t, g, "me/root", "^2.0", composerScopeAll, "root")
	wantSuppliers(t, g, "me/root", "^3.0", composerScopeAll, "")
	wantSuppliers(t, g, "me/old", "^2.0", composerScopeAll, "root*")
	wantSuppliers(t, g, "me/old", "^1.0", composerScopeAll, "")
	wantSuppliers(t, g, "me/virt", "^1.0", composerScopeAll, "root*")
	if !g.rootVersionOK {
		t.Error("the root version is not read")
	}
	// A root package with no version: what it supplies cannot be judged.
	g = graphFrom(t, `{"name":"me/root","require":{"a/a":"*"},"replace":{"me/old":"self.version"}}`, cp("a/a", "1.0.0"))
	wantSuppliers(t, g, "me/root", "^2.0", composerScopeAll, "root?")
	wantSuppliers(t, g, "me/old", "^2.0", composerScopeAll, "root*?")
	// A root that is a branch.
	g = graphFrom(t, `{"name":"me/root","version":"dev-stable35","require":{"a/a":"*"},"replace":{"me/old":"self.version"}}`, cp("a/a", "1.0.0"))
	wantSuppliers(t, g, "me/root", "^2.0", composerScopeAll, "root?")
	wantSuppliers(t, g, "me/old", "^2.0", composerScopeAll, "root*?")
	// No name: nothing is the root.
	g = graphFrom(t, `{"require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	wantSuppliers(t, g, "", "*", composerScopeAll, "")
	// A package that declares self.version while it is at a branch.
	g = graphFrom(t, `{"require":{"a/a":"*"}}`, cp("a/a", "dev-main").repl("x/y", "self.version"))
	wantSuppliers(t, g, "x/y", "^1.0", composerScopeAll, "a/a*?")
	// A replace whose range cannot be read is taken as meeting, unjudged.
	g = graphFrom(t, `{"require":{"a/a":"*"}}`, cp("a/a", "1.0.0").repl("x/y", "dev-main as 1.0"))
	wantSuppliers(t, g, "x/y", "^1.0", composerScopeAll, "a/a*?")
	// A requirement that cannot be read of a name replaced.
	g = graphFrom(t, `{"require":{"a/a":"*"}}`, cp("a/a", "1.0.0").repl("x/y", "1.0.0"))
	wantSuppliers(t, g, "x/y", "bad^^", composerScopeAll, "a/a*?")
}

func TestNewComposerGraphRefuses(t *testing.T) {
	lock, err := parseComposerLock([]byte(composerLockText(cp("a/a", "not a version"))))
	if err != nil {
		t.Fatal(err)
	}
	man, _ := parseComposerManifest([]byte(`{}`))
	if _, err := newComposerGraph(lock, man); err == nil || !strings.Contains(err.Error(), "can be compared") {
		t.Errorf("a version that is not read: %v", err)
	}
	// A lock with more requirements than the checks take: the limit is the
	// requirements and conflicts of all the packages and composer.json.
	for _, c := range []struct {
		extra int
		ok    bool
	}{{0, true}, {1, false}} {
		var b strings.Builder
		b.WriteString(`{"content-hash":"` + strings.Repeat("0", 32) + `","packages":[`)
		for i := 0; i < 4000; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"name":"v/p%d","version":"1.0.0","require":{`, i)
			n := maxComposerGraphLinks / 4000
			if i == 0 {
				n += c.extra
			}
			for j := 0; j < n; j++ {
				if j > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, `"w/q%d":"*"`, j)
			}
			b.WriteString("}}")
		}
		b.WriteString(`],"plugin-api-version":"2.6.0"}`)
		big, err := parseComposerLock([]byte(b.String()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = newComposerGraph(big, man)
		if (err == nil) != c.ok || (err != nil && !strings.Contains(err.Error(), "at most")) {
			t.Errorf("%d requirements over the limit: %v", c.extra, err)
		}
	}
	g := graphFrom(t, `{}`, cp("a/a", "1.0.0"), cp("b/b", "1.0.0"))
	if len(g.order) != 2 || g.order[0].pkg.Name != "a/a" || g.nodes["b/b"] == nil {
		t.Errorf("graph = %+v", g)
	}
}

func TestComposerGraphClosureAndSections(t *testing.T) {
	root := composerJSONText("", req("a/a", "^1.0"), req("t/test", "^1.0"))
	good := []*cpkg{
		cp("a/a", "1.0.0").req("php", ">=8.0", "ext-json", "*", "b/b", "^1.0"),
		cp("b/b", "1.0.0"),
		cp("t/test", "1.0.0").req("a/a", "^1.0", "u/util", "*").asDev(),
		cp("u/util", "1.0.0").asDev(),
	}
	g := graphFrom(t, root, good...)
	if err := g.checkSections(); err != nil {
		t.Fatalf("a lock that is right: %v", err)
	}
	gaps, unreached := g.closure(g.man.Require, composerScopeProd)
	if len(gaps) != 0 || len(unreached) != 0 {
		t.Errorf("prod: %v %v", gaps, unreached)
	}
	// Seen from the production requirements alone, the packages of the
	// development section are not in scope.
	gaps, unreached = g.closure(g.man.Require, composerScopeAll)
	if len(gaps) != 0 || strings.Join(unreached, ",") != "t/test,u/util" {
		t.Errorf("all from require: %v %v", gaps, unreached)
	}

	// A production package that requires one of the development section: the
	// production sections do not close.
	bad := []*cpkg{
		cp("a/a", "1.0.0").req("b/b", "^1.0", "u/util", "*"),
		cp("b/b", "1.0.0"),
		cp("t/test", "1.0.0").req("a/a", "^1.0").asDev(),
		cp("u/util", "1.0.0").asDev(),
	}
	g = graphFrom(t, root, bad...)
	err := g.checkSections()
	if err == nil || !strings.Contains(err.Error(), "without the development ones") || !strings.Contains(err.Error(), "a/a requires u/util *") {
		t.Errorf("production does not close: %v", err)
	}
	if ue, ok := err.(*UnsupportedError); !ok || ue.Reason != ReasonUnsupportedLockfile || !strings.HasPrefix(ue.Detail, "composer.lock: ") {
		t.Errorf("the error is %#v", err)
	}

	// The development section does not close alone: a package it needs is not
	// in the lock.
	g = graphFrom(t, root,
		cp("a/a", "1.0.0"),
		cp("t/test", "1.0.0").req("m/missing", "^1.0").asDev())
	err = g.checkSections()
	if err == nil || !strings.Contains(err.Error(), "t/test requires m/missing ^1.0") || strings.Contains(err.Error(), "without the development") {
		t.Errorf("dev does not close: %v", err)
	}

	// A package that nothing leads to in production.
	g = graphFrom(t, root,
		cp("a/a", "1.0.0"),
		cp("x/extra", "1.0.0"),
		cp("t/test", "1.0.0").asDev())
	err = g.checkSections()
	if err == nil || !strings.Contains(err.Error(), "lists x/extra among the packages installed without the development ones") {
		t.Errorf("unreached in production: %v", err)
	}

	// A package that nothing leads to in the development section.
	g = graphFrom(t, root,
		cp("a/a", "1.0.0"),
		cp("t/test", "1.0.0").asDev(),
		cp("o/orphan", "1.0.0").asDev())
	err = g.checkSections()
	if err == nil || !strings.Contains(err.Error(), "lists o/orphan, but nothing composer.json requires leads to it") {
		t.Errorf("unreached in dev: %v", err)
	}

	// The gaps and the packages not reached are counted.
	g = graphFrom(t, root,
		cp("a/a", "1.0.0").req("m1/missing", "*", "m2/missing", "*"),
		cp("t/test", "1.0.0").asDev())
	if err := g.checkSections(); err == nil || !strings.Contains(err.Error(), "(and 1 more)") {
		t.Errorf("more gaps: %v", err)
	}

	// A requirement a package of the lock does not meet at its version.
	g = graphFrom(t, root,
		cp("a/a", "1.0.0").req("b/b", "^2.0"),
		cp("b/b", "1.0.0"),
		cp("t/test", "1.0.0").asDev())
	if err := g.checkSections(); err == nil || !strings.Contains(err.Error(), "a/a requires b/b ^2.0") {
		t.Errorf("a version that does not meet: %v", err)
	}

	// A requirement met by a replacing package, and one that is reached through
	// a package that provides what it asks for.
	g = graphFrom(t, composerJSONText("", req("a/a", "*", "psr/log-implementation", "^3.0"), nil),
		cp("a/a", "1.0.0").req("old/name", "*"),
		cp("n/new", "1.0.0").repl("old/name", "self.version"),
		cp("l/log", "3.0.0").prov("psr/log-implementation", "3.0.0"))
	if err := g.checkSections(); err != nil {
		t.Errorf("replace and provide: %v", err)
	}
	// Platform requirements are not checked here.
	g = graphFrom(t, composerJSONText("", req("a/a", "*", "php", "^9", "ext-nothing", "*"), nil), cp("a/a", "1.0.0").req("lib-nothing", "*"))
	if err := g.checkSections(); err != nil {
		t.Errorf("platform: %v", err)
	}
	// A lock with no development packages and a composer.json that has none.
	g = graphFrom(t, composerJSONText("", req("a/a", "*"), nil), cp("a/a", "1.0.0"))
	if err := g.checkSections(); err != nil {
		t.Errorf("no dev: %v", err)
	}
	// An empty lock for a composer.json that asks for a package.
	g = graphFrom(t, composerJSONText("", req("a/a", "*"), nil))
	if err := g.checkSections(); err == nil || !strings.Contains(err.Error(), "composer.json requires a/a *") {
		t.Errorf("empty lock: %v", err)
	}
}

func TestComposerGraphCheckNames(t *testing.T) {
	ok := func(what, manifest string, pkgs ...*cpkg) {
		t.Helper()
		if err := graphFrom(t, manifest, pkgs...).checkNames(); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	bad := func(what, manifest, want string, pkgs ...*cpkg) {
		t.Helper()
		err := graphFrom(t, manifest, pkgs...).checkNames()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
	}
	m := `{}`
	ok("no replace", m, cp("a/a", "1.0.0"), cp("b/b", "1.0.0"))
	ok("a package that replaces itself", m, cp("a/a", "1.0.0").repl("a/a", "self.version"))
	ok("a replace of a name no package has", m, cp("a/a", "1.0.0").repl("x/y", "self.version"))
	ok("provide of a name that is a package", m, cp("a/a", "1.0.0").prov("b/b", "1.0.0"), cp("b/b", "1.0.0"))
	ok("two provide of one name", m, cp("a/a", "1.0.0").prov("x/y", "1.0.0"), cp("b/b", "1.0.0").prov("x/y", "1.0.0"))
	ok("a root that replaces a name no package has", `{"replace":{"x/y":"1.0"}}`, cp("a/a", "1.0.0"))
	ok("a root provide of a package name", `{"provide":{"a/a":"1.0.0"}}`, cp("a/a", "1.0.0"))

	bad("a package replaced by another", m, "go by the name b/b: b/b and a/a", cp("a/a", "1.0.0").repl("b/b", "self.version"), cp("b/b", "1.0.0"))
	bad("two replace of one name", m, "go by the name x/y: a/a and b/b", cp("a/a", "1.0.0").repl("x/y", "1.0.0"), cp("b/b", "1.0.0").repl("x/y", "1.0.0"))
	bad("a root that replaces a package", `{"replace":{"a/a":"1.0.0"}}`, "a/a and the root package", cp("a/a", "1.0.0"))
	bad("a package that replaces the root", `{"name":"me/root"}`, "me/root", cp("a/a", "1.0.0").repl("me/root", "1.0.0"))
	bad("the root and a package replacing one name", `{"replace":{"x/y":"1.0"}}`, "go by the name x/y", cp("a/a", "1.0.0").repl("x/y", "1.0.0"))
	bad("a replace in the development section", m, "go by the name b/b", cp("a/a", "1.0.0").repl("b/b", "1.0.0").asDev(), cp("b/b", "1.0.0"))
}

func TestComposerGraphClashes(t *testing.T) {
	clash := func(g *composerGraph) string {
		first, n := g.clashes()
		if first == nil {
			if n != 0 {
				t.Errorf("no first clash, but %d", n)
			}
			return ""
		}
		return fmt.Sprintf("%s -> %s (%d)", first.From, first.With, n)
	}
	m := `{}`
	if got := clash(graphFrom(t, m, cp("a/a", "1.0.0").req("b/b", "*"), cp("b/b", "1.0.0"))); got != "" {
		t.Errorf("no conflicts: %q", got)
	}
	// A conflict with a package at a version in its range.
	g := graphFrom(t, m, cp("a/a", "1.0.0").conf("b/b", "<2.0"), cp("b/b", "1.5.0"))
	if got := clash(g); got != "a/a -> b/b 1.5.0 (1)" {
		t.Errorf("conflict: %q", got)
	}
	if first, _ := g.clashes(); first == nil || first.String() != "a/a conflicts with b/b <2.0, and the lock holds b/b 1.5.0" {
		t.Errorf("clash = %v", first)
	}
	// The count is of all of them.
	g = graphFrom(t, m, cp("a/a", "1.0.0").conf("b/b", "*", "c/c", "*"), cp("b/b", "1.0.0"), cp("c/c", "1.0.0"))
	if first, n := g.clashes(); n != 2 || first == nil || first.Link.Name != "b/b" {
		t.Errorf("count = %d, first %v", n, first)
	}
	// A conflict whose range the version is outside.
	if got := clash(graphFrom(t, m, cp("a/a", "1.0.0").conf("b/b", "<1.0"), cp("b/b", "1.5.0"))); got != "" {
		t.Errorf("outside the range: %q", got)
	}
	// A conflict with the package itself is not a clash.
	if got := clash(graphFrom(t, m, cp("a/a", "1.0.0").conf("a/a", "*"))); got != "" {
		t.Errorf("a package conflicts with its own name: %q", got)
	}
	// A conflict with a name another package replaces or provides, at a
	// version in the range.
	g = graphFrom(t, m, cp("a/a", "1.0.0").conf("x/y", "<2.0"), cp("b/b", "1.0.0").repl("x/y", "1.0.0"), cp("c/c", "1.0.0").prov("x/y", "3.0.0"))
	if got := clash(g); got != "a/a -> b/b 1.0.0 (1)" {
		t.Errorf("replaced name: %q", got)
	}
	// self.version of the package that replaces is its own version.
	g = graphFrom(t, m, cp("a/a", "1.0.0").conf("x/y", "^2.0"), cp("b/b", "2.4.0").repl("x/y", "self.version"))
	if got := clash(g); got != "a/a -> b/b 2.4.0 (1)" {
		t.Errorf("self.version: %q", got)
	}
	// A package that replaces a name it also conflicts with does not hit itself.
	g = graphFrom(t, m, cp("a/a", "1.0.0").conf("x/y", "*").repl("x/y", "1.0.0"))
	if got := clash(g); got != "" {
		t.Errorf("own replace: %q", got)
	}
	// The root's conflicts.
	g = graphFrom(t, `{"conflict":{"b/b":">=1.5"}}`, cp("b/b", "1.5.0"), cp("c/c", "1.0.0"))
	if got := clash(g); got != "composer.json -> b/b 1.5.0 (1)" {
		t.Errorf("root conflict: %q", got)
	}
	// Not judged: a platform name, a range that cannot be read, a branch.
	g = graphFrom(t, `{"conflict":{"php":"<9","ext-json":"*"}}`, cp("a/a", "1.0.0").conf("php", "*", "b/b", "dev-main as 1.0"), cp("b/b", "1.5.0"))
	if got := clash(g); got != "" {
		t.Errorf("not judged: %q", got)
	}
	if got := clash(graphFrom(t, m, cp("a/a", "1.0.0").conf("b/b", "*"), cp("b/b", "dev-main"))); got != "" {
		t.Errorf("a branch: %q", got)
	}
	// A conflict with the root package is not judged here.
	if got := clash(graphFrom(t, `{"name":"me/root","version":"1.0.0"}`, cp("a/a", "1.0.0").conf("me/root", "*"))); got != "" {
		t.Errorf("the root: %q", got)
	}
	// A replace of a range that cannot be read is not a clash.
	if got := clash(graphFrom(t, m, cp("a/a", "1.0.0").conf("x/y", "*"), cp("b/b", "1.0.0").repl("x/y", "dev-main as 1.0"))); got != "" {
		t.Errorf("replace not judged: %q", got)
	}
}

func TestComposerGraphPHPGaps(t *testing.T) {
	g := graphFrom(t, `{"require":{"php":">=8.1","a/a":"*","ext-json":"*"},"require-dev":{"php-64bit":"^8.9"},"conflict":{"php":">=8.5"}}`,
		cp("a/a", "1.0.0").req("php", "^8.2", "ext-mbstring", "*").conf("php", "<8.0"),
		cp("b/b", "1.0.0").req("php", "^7.4 || ^8.0", "php-ipv6", ">=9.1"),
		cp("c/c", "1.0.0").req("php", "bad range^^").conf("php", "dev-main as 1.0").asDev(),
		cp("d/d", "1.0.0").req("hhvm", "*"),
	)
	gaps := func(php string) string {
		var out []string
		for _, gap := range g.phpGaps(mustVer(t, php)) {
			out = append(out, gap.String())
		}
		return strings.Join(out, "; ")
	}
	// Only the name "php" is looked at: not its builds, not hhvm.
	if got := gaps("8.3.0"); strings.Contains(got, "php-") || strings.Contains(got, "hhvm") || strings.Contains(got, "a/a") || strings.Contains(got, "b/b") {
		t.Errorf("8.3.0: %q", got)
	}
	if got := gaps("8.1.0"); !strings.Contains(got, "a/a requires php ^8.2") {
		t.Errorf("8.1.0: %q", got)
	}
	got := gaps("8.0.30")
	for _, want := range []string{"composer.json requires php >=8.1", "a/a requires php ^8.2"} {
		if !strings.Contains(got, want) {
			t.Errorf("8.0.30: %q lacks %q", got, want)
		}
	}
	if got := gaps("7.4.33"); !strings.Contains(got, "a/a conflicts with php <8.0") {
		t.Errorf("7.4.33: %q", got)
	}
	if got := gaps("8.5.0"); !strings.Contains(got, "composer.json conflicts with php >=8.5") {
		t.Errorf("8.5.0: %q", got)
	}
	// A conflict is flagged as one; a requirement is not.
	for _, gap := range g.phpGaps(mustVer(t, "8.5.0")) {
		if gap.From == "composer.json" && !gap.Conflict {
			t.Errorf("gap = %+v", gap)
		}
	}
	// A range that cannot be read is a gap, unjudged, whatever the version.
	var unjudged []string
	for _, gap := range g.phpGaps(mustVer(t, "8.3.0")) {
		if gap.Unjudged {
			unjudged = append(unjudged, gap.String())
		}
	}
	if len(unjudged) != 2 || !strings.Contains(unjudged[0], "c/c requires php bad range^^") || !strings.Contains(unjudged[0], "not a range a PHP version can be compared with") || !strings.Contains(unjudged[1], "c/c conflicts with php") {
		t.Errorf("unjudged = %q", unjudged)
	}
}

func TestComposerGraphReachableAndDirect(t *testing.T) {
	g := graphFrom(t, composerJSONText("", req("a/a", "*", "x/ext", "*"), req("t/test", "*")),
		cp("a/a", "1.0.0").req("b/b", "*", "php", ">=8"),
		cp("b/b", "1.0.0").req("c/c", "*", "old/name", "*"),
		cp("c/c", "1.0.0").req("a/a", "*"),
		cp("n/new", "1.0.0").repl("old/name", "self.version").req("e/e", "*"),
		cp("e/e", "1.0.0"),
		cp("x/ext", "1.0.0"),
		cp("t/test", "1.0.0").req("u/util", "*").asDev(),
		cp("u/util", "1.0.0").asDev(),
	)
	names := func(m map[string]bool) string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		return strings.Join(composerSorted(out), ",")
	}
	if got := names(g.reachableFrom([]string{"a/a"})); got != "a/a,b/b,c/c,e/e,n/new" {
		t.Errorf("from a/a: %s", got)
	}
	if got := names(g.reachableFrom([]string{"x/ext"})); got != "x/ext" {
		t.Errorf("from x/ext: %s", got)
	}
	if got := names(g.reachableFrom([]string{"t/test", "x/ext"})); got != "t/test,u/util,x/ext" {
		t.Errorf("from t/test and x/ext: %s", got)
	}
	// A name the lock does not hold is not reached from; the root is not a name.
	if got := names(g.reachableFrom([]string{"nothing/here", "php"})); got != "" {
		t.Errorf("from nothing: %s", got)
	}
	if got := names(g.reachableFrom(nil)); got != "" {
		t.Errorf("from nobody: %s", got)
	}
	// A name given twice is reached once.
	if got := names(g.reachableFrom([]string{"u/util", "u/util"})); got != "u/util" {
		t.Errorf("twice: %s", got)
	}

	d := g.directNames()
	if len(d) != 3 || !d["a/a"] || !d["x/ext"] || !d["t/test"] || d["b/b"] {
		t.Errorf("direct = %v", d)
	}
	if got := graphFrom(t, `{}`).directNames(); len(got) != 0 {
		t.Errorf("direct of nothing = %v", got)
	}
}

// The graph of the locks of real applications.
func TestComposerGraphRealLocks(t *testing.T) {
	load := func(app string) *composerGraph {
		t.Helper()
		lock, err := parseComposerLock(readComposerTestdata(t, "apps/"+app+"/composer.lock"))
		if err != nil {
			t.Fatalf("%s lock: %v", app, err)
		}
		man, err := parseComposerManifest(readComposerTestdata(t, "apps/"+app+"/composer.json"))
		if err != nil {
			t.Fatalf("%s composer.json: %v", app, err)
		}
		g, err := newComposerGraph(lock, man)
		if err != nil {
			t.Fatalf("%s graph: %v", app, err)
		}
		return g
	}
	for _, app := range []string{"nc3rd", "drupal-rp"} {
		g := load(app)
		if err := g.checkNames(); err != nil {
			t.Errorf("%s: names: %v", app, err)
		}
		if err := g.checkSections(); err != nil {
			t.Errorf("%s: sections: %v", app, err)
		}
		if cl, n := g.clashes(); cl != nil || n != 0 {
			t.Errorf("%s: clashes: %v", app, cl)
		}
		if len(g.order) < 20 {
			t.Errorf("%s: %d packages", app, len(g.order))
		}
	}
	// nc3rd is a root package at a branch that replaces nothing and is
	// required by nothing; drupal-rp has the packages of Drupal's core.
	if g := load("nc3rd"); g.rootVersionOK && !g.rootVersion.devBranch() {
		t.Errorf("nc3rd root version = %v", g.rootVersion)
	}

	// phpmyadmin's lock lists packages composer.json's requirements do not lead
	// to (it was resolved with files merged in, or by hand).
	g := load("phpmyadmin")
	if err := g.checkSections(); err == nil {
		t.Error("phpmyadmin: the sections are accepted")
	} else if ue, ok := err.(*UnsupportedError); !ok || ue.Reason != ReasonUnsupportedLockfile {
		t.Errorf("phpmyadmin: %#v", err)
	}
}

func composerSorted(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func TestNewComposerGraphNames(t *testing.T) {
	man := func(src string) *composerManifest {
		m, err := parseComposerManifest([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Names are compared in lower case: the root's and the links'.
	g := graphFrom(t, `{"name":"Me/Root","require":{"A/A":"*"}}`, cp("a/a", "1.0.0").req("ME/ROOT", "*"))
	if g.rootName != "me/root" || len(g.rootRequire) != 1 || g.rootRequire[0].Name != "a/a" || g.nodes["a/a"].require[0].Name != "me/root" {
		t.Errorf("names = %q %+v %+v", g.rootName, g.rootRequire, g.nodes["a/a"].require)
	}
	if d := g.directNames(); !d["a/a"] || len(d) != 1 {
		t.Errorf("direct = %v", d)
	}
	if len(g.rootLinks()) != 1 {
		t.Errorf("root links = %v", g.rootLinks())
	}
	lock := func(pkgs ...*cpkg) *composerLock {
		l, err := parseComposerLock([]byte(composerLockText(pkgs...)))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// A name twice in one list, or a constraint too long or too wide to read.
	for _, c := range []struct {
		what string
		m    *composerManifest
		l    *composerLock
		want string
	}{
		{"root names a name twice", man(`{"require":{"A/A":"*","a/a":"^1"}}`), lock(), "names a/a twice"},
		{"a package names a name twice", man(`{}`), lock(cp("x/x", "1.0.0").req("B/B", "*", "b/b", "*")), "x/x require names b/b twice"},
		{"a constraint too long", man(`{"require":{"a/a":"` + strings.Repeat("1", maxComposerConstraintLen+1) + `"}}`), lock(), "too long to be read"},
		{"a constraint of too many terms", man(`{"require":{"a/a":"` + strings.Repeat("1|", maxComposerConstraintTerms) + `1"}}`), lock(), "too long to be read"},
	} {
		if _, err := newComposerGraph(c.l, c.m); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	if _, err := newComposerGraph(lock(), man(`{"require":{"a/a":"`+strings.Repeat("1", maxComposerConstraintLen)+`"}}`)); err != nil {
		t.Errorf("a constraint at the limit: %v", err)
	}
}

// The work on the graph is bounded: a name many packages stand for, asked for
// by many packages, runs the budget out, and the checks say so.
func TestComposerGraphWorkBudget(t *testing.T) {
	g := graphFrom(t, `{"require":{"a/a":"*"}}`, cp("a/a", "1.0.0"))
	if err := g.overworked(); err != nil {
		t.Fatalf("a fresh graph: %v", err)
	}
	if !g.spend(maxComposerGraphWork) || g.spend(1) {
		t.Error("the budget is not what the constant says")
	}
	err := g.overworked()
	if ue, ok := err.(*UnsupportedError); !ok || ue.Reason != ReasonUnsupportedLockfile || !strings.Contains(ue.Detail, "more work than one lock may") {
		t.Errorf("overworked = %v", err)
	}
	if err := g.checkSections(); err == nil || !strings.Contains(err.Error(), "more work") {
		t.Errorf("checkSections with the budget used up: %v", err)
	}
}

func TestComposerConstraintTooLarge(t *testing.T) {
	for _, c := range []struct {
		name string
		s    string
		want bool
	}{
		{"empty", "", false},
		{"short", "^1.0", false},
		{"at the length", strings.Repeat("1", maxComposerConstraintLen), false},
		{"over the length", strings.Repeat("1", maxComposerConstraintLen+1), true},
		{"terms at the limit", strings.Repeat("1|", maxComposerConstraintTerms-1) + "1", false},
		{"terms over the limit", strings.Repeat("1|", maxComposerConstraintTerms) + "1", true},
		{"terms by commas", strings.Repeat("1,", maxComposerConstraintTerms) + "1", true},
		{"terms by spaces", strings.Repeat("1 ", maxComposerConstraintTerms) + "1", true},
		{"terms by double bars", strings.Repeat("1||", maxComposerConstraintTerms) + "1", true},
		// Spaces that are not between terms of a short constraint do not make
		// it large.
		{"a few spaces", ">= 1.0 , < 2.0 || >= 3.0", false},
		{"many spaces under the length", strings.Repeat(" ", 400) + "1.0", false},
		{"more spaces than terms are allowed", strings.Repeat(" ", maxComposerConstraintTerms+100) + "1.0", false},
		{"spaces around a comma", "1.0" + strings.Repeat(" ", 300) + "," + strings.Repeat(" ", 300) + "2.0", false},
		{"spaces around the bars", "1.0" + strings.Repeat(" ", 300) + "||" + strings.Repeat(" ", 300) + "2.0", false},
		{"spaces to the length", "1.0" + strings.Repeat(" ", maxComposerConstraintLen-3), false},
	} {
		if got := composerConstraintTooLarge(c.s); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
