package imagefs

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestSummarizeKeepsTheApkContentOncePerPathInALayer(t *testing.T) {
	var entries []fe
	last := map[string]string{}
	for i := 0; i < 60; i++ {
		for _, p := range []string{"etc/apk/world", "lib/apk/db/installed", "usr/lib/apk/db/installed"} {
			c := fmt.Sprintf("%s#%d\n", p, i)
			entries = append(entries, file(p, strings.Repeat("x", 500)+c))
			last[p] = strings.Repeat("x", 500) + c
		}
	}
	sum, _, err := Summarize(bytes.NewReader(tarOf(t, entries...)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	var want int64
	for _, c := range last {
		want += int64(len(c))
	}
	if got := apkContentBytes(sum); got != want {
		t.Errorf("content held %d, want %d (the last of each path)", got, want)
	}
	kept := 0
	for _, e := range sum.Entries {
		if e.HasContent {
			kept++
			if e.Content != last[e.Path] {
				t.Errorf("%s: an earlier content was kept", e.Path)
			}
		} else if !e.Unreadable || e.Content != "" || e.Big {
			t.Errorf("%s: an earlier entry is not marked: %+v", e.Path, e)
		}
	}
	if kept != 3 {
		t.Errorf("%d entries keep content", kept)
	}
	// The last entry is the one that counts after stacking.
	v, err := Overlay([]LayerRef{{DiffID: digestOf([]byte("l")), Summary: sum}})
	if err != nil {
		t.Fatal(err)
	}
	if r := v.fileOf("etc/apk/world"); r.Status != FileRead || string(r.Content) != last["etc/apk/world"] {
		t.Errorf("read %v", r.Status)
	}
}

// overwritingImage builds an image of a base, a JDK and n layers that each write the
// installed database with 1000 bytes of their own, behind a fake registry.
func overwritingImage(t *testing.T, n int) *imageFixture {
	t.Helper()
	layers := [][]fe{baseLayer(), temurinLayer()}
	for i := 0; i < n; i++ {
		layers = append(layers, []fe{file("lib/apk/db/installed", fmt.Sprintf("%04d", i)+strings.Repeat("d", 996))})
	}
	return buildImage(t, amd64, layers...)
}

func TestManyLayersOverwritingTheApkDatabaseDoNotFailTheJDKRead(t *testing.T) {
	defer func(n int64) { maxHeldSummaryBytes = n }(maxHeldSummaryBytes)
	// Counted with the other held summaries, the content of these layers (12
	// KB) would pass this bound; counted on its own it is far below its bound.
	maxHeldSummaryBytes = 8 << 10
	img := overwritingImage(t, 12)
	e := newEnv(t, Limits{})
	idx := e.reg.add(img)
	out := e.reader.Read(context.Background(), e.target(img, idx))
	wantComplete(t, out)

	files := e.newReader(NewBudget(e.limits)).ReadFiles(context.Background(), e.target(img, idx), []string{"lib/apk/db/installed"})
	if files.Kind != Complete {
		t.Fatalf("ReadFiles: %v %q", files.Kind, files.Reason)
	}
	g := files.Files["lib/apk/db/installed"]
	if g.Status != FileRead || !strings.HasPrefix(string(g.Content), "0011") {
		t.Errorf("the top layer's content: %v", g.Status)
	}
}

func TestApkContentOverItsOwnBudgetIsNotReadAndLeavesTheJDKRead(t *testing.T) {
	defer func(n int64) { maxApkHeldBytes = n }(maxApkHeldBytes)
	maxApkHeldBytes = 2500 // two of the layers' 1000 bytes fit, a third does not
	img := overwritingImage(t, 5)
	e := newEnv(t, Limits{})
	idx := e.reg.add(img)

	out := e.reader.Read(context.Background(), e.target(img, idx))
	wantComplete(t, out)

	files := e.newReader(NewBudget(e.limits)).ReadFiles(context.Background(), e.target(img, idx), []string{"lib/apk/db/installed"})
	if files.Kind != Complete {
		t.Fatalf("ReadFiles: %v %q", files.Kind, files.Reason)
	}
	if g := files.Files["lib/apk/db/installed"]; g.Status != FileUnreadable || g.Content != nil {
		t.Errorf("over the budget: %+v", g.Status)
	}
	// With room enough the top layer's content is read.
	maxApkHeldBytes = 1 << 20
	files = e.newReader(NewBudget(e.limits)).ReadFiles(context.Background(), e.target(img, idx), []string{"lib/apk/db/installed"})
	if g := files.Files["lib/apk/db/installed"]; g.Status != FileRead || !strings.HasPrefix(string(g.Content), "0004") {
		t.Errorf("within the budget: %v", g.Status)
	}
}

func TestOverTheApkBudgetOnlyTheLayersPastItLoseContent(t *testing.T) {
	defer func(n int64) { maxApkHeldBytes = n }(maxApkHeldBytes)
	maxApkHeldBytes = 1500 // the first layer's content fits, the second's does not
	img := buildImage(t, amd64,
		[]fe{file("etc/apk/world", strings.Repeat("a", 1000)), file("lib/apk/db/installed", "db\n")},
		[]fe{file("etc/apk/world", strings.Repeat("b", 1000))},
	)
	e := newEnv(t, Limits{})
	idx := e.reg.add(img)
	out := e.reader.ReadFiles(context.Background(), e.target(img, idx), []string{"etc/apk/world", "lib/apk/db/installed"})
	if out.Kind != Complete {
		t.Fatalf("%v %q", out.Kind, out.Reason)
	}
	if g := out.Files["etc/apk/world"]; g.Status != FileUnreadable {
		t.Errorf("world, replaced by a layer past the budget: %v", g.Status)
	}
	if g := out.Files["lib/apk/db/installed"]; g.Status != FileRead || string(g.Content) != "db\n" {
		t.Errorf("database: %+v", g)
	}
}

func TestNothingBelowAnEntryThatIsNotADirectory(t *testing.T) {
	v := overlayOf(t, []fe{
		file("x", "root"), file("f", "file"), dir("d"), file("d/y", "y"), sym("l", "d"),
	})
	fs := &FS{v: v}
	for _, p := range []string{"f/../x", "f/.", "f/", "f/..", "d/y/..", "d/y/.", "d/y/", "l/y/../y"} {
		st, err := fs.Lstat(p)
		if err != nil || st.Kind != KindMissing {
			t.Errorf("Lstat(%s) = %+v, %v", p, st, err)
		}
		res, err := fs.Resolve(p)
		if err != nil || res.Kind != KindMissing {
			t.Errorf("Resolve(%s) = %+v, %v", p, res, err)
		}
	}
	if st, err := fs.Lstat("f"); err != nil || st.Kind != KindFile {
		t.Errorf("Lstat(f) = %+v, %v", st, err)
	}
	// Through a link to a directory they resolve.
	for p, want := range map[string]struct {
		path string
		kind PathKind
	}{
		"l/../x": {"x", KindFile},
		"l/.":    {"d", KindDir},
		"l/":     {"d", KindDir},
		"l/y":    {"d/y", KindFile},
		"d/../x": {"x", KindFile},
	} {
		res, err := fs.Resolve(p)
		if err != nil || res.Path != want.path || res.Kind != want.kind {
			t.Errorf("Resolve(%s) = %+v, %v", p, res, err)
		}
	}
	// The JDK side's resolution has the same rule for what lies below a file.
	if r, err := v.ResolvePath("f/../x"); err != nil || r.Exists {
		t.Errorf("ResolvePath(f/../x) = %+v, %v", r, err)
	}
	if r, err := v.ResolvePath("d/y"); err != nil || !r.Exists || r.Path != "d/y" {
		t.Errorf("ResolvePath(d/y) = %+v, %v", r, err)
	}
	// Lstat of a link followed by a slash is the link, as before.
	if r, err := v.Lstat("l/"); err != nil || r.Type != TypeSymlink {
		t.Errorf("Lstat(l/) = %+v, %v", r, err)
	}
}

func TestFSKindOfHardlinks(t *testing.T) {
	v := overlayOf(t, []fe{
		file("t", "x"), dir("somedir"), sym("sl", "t"),
		hard("h-file", "t"), hard("h-dir", "somedir"), hard("h-link", "sl"), hard("h-none", "missing"),
		hard("c1", "h-file"), hard("c2", "c1"),
		hard("cycle-a", "cycle-b"), hard("cycle-b", "cycle-a"), hard("self", "self"),
		hard("c-bad", "h-dir"),
	})
	fs := &FS{v: v}
	for p, want := range map[string]PathKind{
		"h-file": KindFile, "c1": KindFile, "c2": KindFile,
		"h-dir": KindOther, "h-link": KindOther, "h-none": KindOther,
		"cycle-a": KindOther, "cycle-b": KindOther, "self": KindOther, "c-bad": KindOther,
		"t": KindFile,
	} {
		st, err := fs.Lstat(p)
		if err != nil || st.Kind != want {
			t.Errorf("Lstat(%s) = %+v, %v; want %s", p, st, err, want)
		}
		res, err := fs.Resolve(p)
		if err != nil || res.Kind != want {
			t.Errorf("Resolve(%s) = %+v, %v; want %s", p, res, err, want)
		}
	}
	// A long chain is fine: each link was checked against the one before it.
	chain := []fe{file("n0", "x")}
	for i := 1; i <= maxSymlinkHops+5; i++ {
		chain = append(chain, hard(fmt.Sprintf("n%d", i), fmt.Sprintf("n%d", i-1)))
	}
	fs = &FS{v: overlayOf(t, chain)}
	if st, _ := fs.Lstat(fmt.Sprintf("n%d", maxSymlinkHops+5)); st.Kind != KindFile {
		t.Errorf("a long chain is %s", st.Kind)
	}
}
