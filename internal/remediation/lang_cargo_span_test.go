package remediation

import (
	"reflect"
	"strings"
	"testing"
)

const cargoSpanDoc = `[package]
name = "app"
version = "0.1.0"

[dependencies]
a = "1.2"
b = { version = "0.3", features = ["x"] }
c = { version = "9.0.2", default-features = false, features = [
  "f1",
  "f2",
] }
e.version = "1"
f = '1.0'
g = { package = "real", version = "1" }
h = { path = "../h" }
i = { workspace = true, features = ["y"] }

[dependencies.d]
version = "2"

[target.'cfg(unix)'.dependencies]
u = "3.1"

[workspace]
members = []

[workspace.dependencies]
w = "4.5"
`

func TestParseCargoManifest_ReqSpans(t *testing.T) {
	for _, bom := range []string{"", "\xef\xbb\xbf"} {
		data := []byte(bom + cargoSpanDoc)
		m, err := parseCargoManifest("Cargo.toml", data)
		if err != nil {
			t.Fatal(err)
		}
		tok := func(d cargoDep) string {
			if d.reqSpan[0] < 0 {
				return "none"
			}
			return string(data[d.reqSpan[0]:d.reqSpan[1]])
		}
		want := map[string]string{
			"a": `"1.2"`, "b": `"0.3"`, "c": `"9.0.2"`, "d": `"2"`, "e": `"1"`, "f": `'1.0'`,
			"g": `"1"`, "h": "none", "i": "none", "u": `"3.1"`,
		}
		got := map[string]string{}
		for _, d := range m.deps {
			got[d.key] = tok(d)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("bom %q: spans = %v, want %v", bom, got, want)
		}
		if len(m.ws.deps) != 1 || tok(m.ws.deps[0]) != `"4.5"` {
			t.Errorf("bom %q: workspace dependency = %+v", bom, m.ws.deps)
		}
		for _, d := range m.deps {
			switch d.key {
			case "b":
				if !reflect.DeepEqual(d.features, []string{"x"}) || d.noDefault {
					t.Errorf("b: features %v noDefault %v", d.features, d.noDefault)
				}
			case "c":
				if !reflect.DeepEqual(d.features, []string{"f1", "f2"}) || !d.noDefault {
					t.Errorf("c: features %v noDefault %v", d.features, d.noDefault)
				}
			case "i":
				if !reflect.DeepEqual(d.features, []string{"y"}) {
					t.Errorf("i: features %v", d.features)
				}
			case "a":
				if d.features != nil || d.noDefault {
					t.Errorf("a: features %v noDefault %v", d.features, d.noDefault)
				}
			}
		}
		// The inherited dependency keeps no span of its own.
		d, ok := m.ws.inherited(cargoDep{key: "w", inherit: true, reqSpan: [2]int{-1, -1}})
		if !ok || d.reqSpan != [2]int{-1, -1} {
			t.Errorf("inherited = %+v, %v", d, ok)
		}
	}
}

func TestParseCargoManifest_OldNoDefault(t *testing.T) {
	m, err := parseCargoManifest("Cargo.toml", []byte("[package]\nname = \"a\"\n[dependencies]\nx = { version = \"1\", default_features = false }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !m.deps[0].noDefault {
		t.Error("default_features = false not recorded")
	}
}

func TestParseCargoManifest_BadFeatures(t *testing.T) {
	for _, f := range []string{`"x"`, `[1]`, `{ a = 1 }`} {
		_, err := parseCargoManifest("Cargo.toml", []byte("[package]\nname = \"a\"\n[dependencies]\nx = { version = \"1\", features = "+f+" }\n"))
		if err == nil {
			t.Errorf("features = %s accepted", f)
		}
	}
}

func TestParseTOMLSpans_SameResult(t *testing.T) {
	a, err := parseTOML([]byte(cargoSpanDoc))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := parseTOMLSpans([]byte(cargoSpanDoc))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("spans parse differs")
	}
	if _, _, err := parseTOMLSpans([]byte("a = ")); err == nil {
		t.Error("error not reported")
	}
	// Multi-line strings and a date value.
	data := []byte("k = \"\"\"\nab\"\"\"\nd = 2020-01-01\nl = '''x'''\n")
	doc, spans, err := parseTOMLSpans(data)
	if err != nil {
		t.Fatal(err)
	}
	sp := spans[tomlSpanKey{tableID(doc), "k"}]
	if got := string(data[sp[0]:sp[1]]); got != "\"\"\"\nab\"\"\"" {
		t.Errorf("multi-line span = %q", got)
	}
	sp = spans[tomlSpanKey{tableID(doc), "l"}]
	if got := string(data[sp[0]:sp[1]]); got != "'''x'''" {
		t.Errorf("multi-line literal span = %q", got)
	}
	if _, ok := spans[tomlSpanKey{tableID(doc), "d"}]; ok {
		t.Error("a date has a span")
	}
}

func TestRewriteCargoReqs(t *testing.T) {
	data := []byte(cargoSpanDoc)
	m, err := parseCargoManifest("Cargo.toml", data)
	if err != nil {
		t.Fatal(err)
	}
	var a, b cargoDep
	for _, d := range m.deps {
		switch d.key {
		case "a":
			a = d
		case "c":
			b = d
		}
	}
	out, err := rewriteCargoReqs(data, []cargoReqEdit{{b.reqSpan, "^10.0.1"}, {a.reqSpan, "1.3"}})
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(strings.Replace(cargoSpanDoc, `a = "1.2"`, `a = "1.3"`, 1), `"9.0.2"`, `"^10.0.1"`, 1)
	if string(out) != want {
		t.Errorf("rewritten = %q", out)
	}
	if !strings.HasPrefix(string(out), cargoSpanDoc[:a.reqSpan[0]]) || !strings.HasSuffix(string(out), cargoSpanDoc[b.reqSpan[1]:]) {
		t.Error("bytes outside the spans changed")
	}
	if string(data) != cargoSpanDoc {
		t.Error("input modified")
	}
	for name, edits := range map[string][]cargoReqEdit{
		"overlap":  {{[2]int{5, 10}, "1"}, {[2]int{8, 12}, "1"}},
		"range":    {{[2]int{5, len(data) + 1}, "1"}},
		"negative": {{[2]int{-1, -1}, "1"}},
		"quote":    {{a.reqSpan, `1"2`}},
		"slash":    {{a.reqSpan, `1\2`}},
		"newline":  {{a.reqSpan, "1\n2"}},
		"empty":    {{a.reqSpan, ""}},
	} {
		if _, err := rewriteCargoReqs(data, edits); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseCargoIndex_Features(t *testing.T) {
	line := `{"name":"x","vers":"1.0.0","cksum":"` + strings.Repeat("a", 64) + `","yanked":false,` +
		`"deps":[{"name":"used","req":"^1","optional":true},{"name":"y","req":"^1","optional":true},{"name":"req","req":"^1","optional":false}],` +
		`"features":{"default":["a"],"a":[]},"features2":{"b":["dep:used"]},"v":2}` + "\n"
	rs, err := parseCargoIndex([]byte(line), "x")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "b", "default", "y"}; !reflect.DeepEqual(rs[0].Features, want) {
		t.Errorf("Features = %v, want %v", rs[0].Features, want)
	}
}
