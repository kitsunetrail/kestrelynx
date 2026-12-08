package imagefs

import (
	"bytes"
	"reflect"
	"testing"
)

func TestNamesThatAreNotUTF8SurviveTheCache(t *testing.T) {
	const bad = "a\xff"
	const lookalike = "a�"
	sum, id, err := Summarize(bytes.NewReader(tarOf(t,
		file(bad, "regular"),
		sym(lookalike, "t\xfe/x"),
		hard("h\xfd", bad),
		file("plain", "p"),
	)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Entry{}
	for _, e := range sum.Entries {
		by[e.Path] = e
	}
	if len(by) != 4 || by[bad].Type != TypeFile || by[lookalike].Type != TypeSymlink || by[lookalike].Link != "t\xfe/x" {
		t.Fatalf("summary %+v", sum.Entries)
	}
	if by["h\xfd"].Link != bad {
		t.Errorf("hardlink target %q", by["h\xfd"].Link)
	}

	c := newCache(t)
	if err := c.PutLayer(id, sum); err != nil {
		t.Fatal(err)
	}
	got, ok := c.GetLayer(id)
	if !ok {
		t.Fatal("not read back")
	}
	if len(got.Entries) != len(sum.Entries) {
		t.Fatalf("entries %d, want %d", len(got.Entries), len(sum.Entries))
	}
	for i, e := range got.Entries {
		if e != sum.Entries[i] {
			t.Errorf("entry %d: %+v, was %+v", i, e, sum.Entries[i])
		}
	}

	kinds := func(s LayerSummary) map[string]PathKind {
		v, err := Overlay([]LayerRef{{DiffID: id, Summary: s}})
		if err != nil {
			t.Fatal(err)
		}
		fs := &FS{v: v}
		out := map[string]PathKind{}
		for _, p := range []string{bad, lookalike, "h\xfd", "plain"} {
			st, err := fs.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			out[p] = st.Kind
		}
		return out
	}
	before, after := kinds(sum), kinds(got)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("before the cache %v, after %v", before, after)
	}
	if before[bad] != KindFile || before[lookalike] != KindLink {
		t.Errorf("kinds %v", before)
	}
}
