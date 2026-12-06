package remediation

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
)

var strictTestLimits = cjLimits{MaxBytes: 1 << 20, MaxDepth: 64, MaxValues: 100000, MaxStringBytes: 1 << 16}

// checkCJRanges verifies that the byte range of every value in the tree is
// the JSON of that value, and that a member's range runs from its key to the
// end of its value.
func checkCJRanges(t *testing.T, data []byte, v *cjValue) {
	t.Helper()
	text := string(data[v.Start:v.End])
	var any1 any
	if err := json.Unmarshal([]byte(text), &any1); err != nil {
		t.Fatalf("range [%d,%d) = %q is not JSON: %v", v.Start, v.End, text, err)
	}
	switch v.Kind {
	case cjObject:
		for _, m := range v.Obj {
			member := string(data[m.Start:m.End])
			if !strings.HasPrefix(member, `"`) || m.End != m.Value.End {
				t.Errorf("member %q range = %q", m.Key, member)
			}
			var key string
			dec := json.NewDecoder(strings.NewReader(member))
			if err := dec.Decode(&key); err != nil || key != m.Key {
				t.Errorf("member range %q does not start with the key %q", member, m.Key)
			}
			checkCJRanges(t, data, m.Value)
		}
	case cjArray:
		for _, e := range v.Arr {
			checkCJRanges(t, data, e)
		}
	}
}

func TestStrictJSONPositions(t *testing.T) {
	src := " {\n\t\"a\" : [1, -2.5e+3, \"x\\u00e9\\/y\",true , null],\r\n \"b\":{\"c\":{}, \"d\":[ ] },\"\\ud83d\\ude00\":false } \n"
	v, err := parseStrictJSON([]byte(src), strictTestLimits)
	if err != nil {
		t.Fatal(err)
	}
	checkCJRanges(t, []byte(src), v)
	if got := string(src[v.Start:v.End]); !strings.HasPrefix(got, "{") || !strings.HasSuffix(got, "}") {
		t.Errorf("root range = %q", got)
	}
	a := v.get("a")
	if a == nil || a.Kind != cjArray || len(a.Arr) != 5 {
		t.Fatalf("a = %+v", a)
	}
	if a.Arr[1].Num != "-2.5e+3" || a.Arr[1].Kind != cjNumber {
		t.Errorf("number = %+v", a.Arr[1])
	}
	if a.Arr[2].Str != "xé/y" {
		t.Errorf("string = %q", a.Arr[2].Str)
	}
	if !a.Arr[3].Bool || a.Arr[3].Kind != cjBool || a.Arr[4].Kind != cjNull {
		t.Errorf("literals = %+v %+v", a.Arr[3], a.Arr[4])
	}
	if got := v.get("b").get("d"); got == nil || got.Kind != cjArray || len(got.Arr) != 0 {
		t.Errorf("b.d = %+v", got)
	}
	if v.get("b").get("zzz") != nil || a.get("x") != nil {
		t.Error("get found a missing member")
	}
	// Members stay in the order written; the key with an escaped pair is one
	// astral character.
	var keys []string
	for _, m := range v.Obj {
		keys = append(keys, m.Key)
	}
	if strings.Join(keys, "|") != "a|b|\U0001F600" {
		t.Errorf("keys = %q", keys)
	}
	if got := string(src[v.Obj[1].Start:v.Obj[1].End]); got != `"b":{"c":{}, "d":[ ] }` {
		t.Errorf("member b = %q", got)
	}
}

func TestStrictJSONRejects(t *testing.T) {
	cases := map[string]string{
		"empty":                 ``,
		"only space":            ` `,
		"bom":                   "\xef\xbb\xbf{}",
		"bad utf8":              "{\"a\":\"\xff\"}",
		"overlong":              "{\"a\":\"\xc0\xaf\"}",
		"raw surrogate bytes":   "{\"a\":\"\xed\xa0\x80\"}",
		"lone high surrogate":   `{"a":"\ud800"}`,
		"lone low surrogate":    `{"a":"\udc00"}`,
		"high then non-low":     `{"a":"\ud800A"}`,
		"high then text":        `{"a":"\ud800x"}`,
		"surrogate in key":      `{"\ud800":1}`,
		"duplicate key":         `{"a":1,"a":2}`,
		"duplicate nested":      `{"x":{"a":1,"b":2,"a":3}}`,
		"duplicate after many":  `{"1":0,"2":0,"3":0,"4":0,"5":0,"6":0,"7":0,"8":0,"9":0,"3":1}`,
		"duplicate by escape":   `{"a":1,"a":2}`,
		"extra data":            `{} {}`,
		"extra literal":         `{}x`,
		"extra after number":    `1 2`,
		"trailing comma object": `{"a":1,}`,
		"trailing comma array":  `[1,]`,
		"leading comma":         `[,1]`,
		"comment":               `{"a":1}//x`,
		"block comment":         `/* x */{}`,
		"nan":                   `[NaN]`,
		"infinity":              `[Infinity]`,
		"leading zero":          `[01]`,
		"plus":                  `[+1]`,
		"hex":                   `[0x1]`,
		"dot only":              `[1.]`,
		"leading dot":           `[.5]`,
		"bare minus":            `[-]`,
		"empty exponent":        `[1e]`,
		"single quote":          `{'a':1}`,
		"unquoted key":          `{a:1}`,
		"missing colon":         `{"a" 1}`,
		"missing comma":         `[1 2]`,
		"unterminated string":   `"abc`,
		"unterminated object":   `{"a":1`,
		"unterminated array":    `[1`,
		"raw control":           "[\"a\tb\"]",
		"raw newline":           "[\"a\nb\"]",
		"bad escape":            `["\x"]`,
		"short unicode":         `["\u12"]`,
		"non hex unicode":       `["\u12g4"]`,
		"signed unicode":        `["\u+123"]`,
		"capital literal":       `[True]`,
		"nul byte":              "{}\x00",
		"object key not string": `{1:2}`,
	}
	for name, src := range cases {
		v, err := parseStrictJSON([]byte(src), strictTestLimits)
		if err == nil {
			t.Errorf("%s: accepted %q as %+v", name, src, v)
		} else if cjIsLimit(err) {
			t.Errorf("%s: reported as a limit: %v", name, err)
		}
	}
}

func TestStrictJSONAccepts(t *testing.T) {
	for _, src := range []string{
		`null`, `true`, `-0`, `0.5`, `1E+2`, `"\u0000"`, `"\"\\\/\b\f\n\r\t"`, `[]`, `{}`,
		`{"":1}`, "\n\t\r {\"a\" :\n[ ]\t}\r\n", `"😀"`, "\" é\"", `[[],[[]],{}]`,
	} {
		v, err := parseStrictJSON([]byte(src), strictTestLimits)
		if err != nil {
			t.Errorf("%q: %v", src, err)
			continue
		}
		checkCJRanges(t, []byte(src), v)
	}
	v, err := parseStrictJSON([]byte(`"\u0000\n😀"`), strictTestLimits)
	if err != nil || v.Str != "\x00\n\U0001F600" {
		t.Errorf("escapes decode to %q, %v", v.Str, err)
	}
}

func TestStrictJSONLimits(t *testing.T) {
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	deepObj := func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) }
	cases := []struct {
		name string
		src  string
		lim  cjLimits
		ok   bool
	}{
		{"bytes at limit", `[1,2]`, cjLimits{MaxBytes: 5}, true},
		{"bytes over", `[1,2]`, cjLimits{MaxBytes: 4}, false},
		{"depth at limit", deep(64), cjLimits{MaxDepth: 64}, true},
		{"depth over", deep(65), cjLimits{MaxDepth: 64}, false},
		{"object depth at limit", deepObj(64), cjLimits{MaxDepth: 64}, true},
		{"object depth over", deepObj(65), cjLimits{MaxDepth: 64}, false},
		{"values at limit", `[1,2,3]`, cjLimits{MaxValues: 4}, true},
		{"values over", `[1,2,3]`, cjLimits{MaxValues: 3}, false},
		{"string at limit", `"abcd"`, cjLimits{MaxStringBytes: 4}, true},
		{"string over", `"abcde"`, cjLimits{MaxStringBytes: 4}, false},
		{"string over by escapes", `"ééé"`, cjLimits{MaxStringBytes: 5}, false},
		{"string at limit by escapes", `"éé"`, cjLimits{MaxStringBytes: 4}, true},
		{"key over", `{"abcde":1}`, cjLimits{MaxStringBytes: 4}, false},
	}
	for _, c := range cases {
		_, err := parseStrictJSON([]byte(c.src), c.lim)
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && (err == nil || !cjIsLimit(err)) {
			t.Errorf("%s: err = %v, want a limit error", c.name, err)
		}
	}
	// Without a depth bound the parser still reads deep input; with one it
	// stops at the bound before recursing further.
	if _, err := parseStrictJSON([]byte(deep(100000)), cjLimits{MaxDepth: 64}); err == nil || !cjIsLimit(err) {
		t.Errorf("deep input: %v", err)
	}
}

// TestStrictJSONNoPanic feeds random bytes and damaged copies of valid JSON
// to the parser. Whatever it accepts has to be JSON that encoding/json
// accepts too, with the same ranges.
func TestStrictJSONNoPanic(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	seeds := []string{
		`{"a":[1,2,{"b":"cé😀"}],"d":null,"e":{"f":true,"g":-1.5e3}}`,
		`[[],{},"",0,"\n\\\/"]`,
		`{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k10":10}`,
	}
	alphabet := []byte("{}[],:\"\\u0123456789-+.eEtruefalsnl \n\xff\xc3\xa9")
	check := func(in []byte) {
		v, err := parseStrictJSON(in, strictTestLimits)
		if err != nil {
			return
		}
		if !json.Valid(in) {
			t.Fatalf("accepted %q that encoding/json rejects", in)
		}
		checkCJRanges(t, in, v)
	}
	for i := 0; i < 20000; i++ {
		var in []byte
		if i%2 == 0 {
			in = make([]byte, rng.Intn(40))
			for j := range in {
				in[j] = alphabet[rng.Intn(len(alphabet))]
			}
		} else {
			in = []byte(seeds[rng.Intn(len(seeds))])
			for k := rng.Intn(4); k >= 0; k-- {
				switch {
				case len(in) == 0:
				case rng.Intn(3) == 0:
					in = in[:rng.Intn(len(in))]
				case rng.Intn(2) == 0:
					in[rng.Intn(len(in))] = alphabet[rng.Intn(len(alphabet))]
				default:
					p := rng.Intn(len(in))
					in = append(in[:p:p], append([]byte{alphabet[rng.Intn(len(alphabet))]}, in[p:]...)...)
				}
			}
		}
		check(in)
	}
	for _, s := range seeds {
		check([]byte(s))
	}
}
