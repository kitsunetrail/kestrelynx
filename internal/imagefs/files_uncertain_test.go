package imagefs

import (
	"context"
	"errors"
	"testing"
)

// wantUncertain checks that nothing is said about any path of the view,
// related to the update that could not be applied or not.
func wantUncertain(t *testing.T, name string, v *View) {
	t.Helper()
	if !v.uncertain {
		t.Errorf("%s: the view is not marked uncertain", name)
	}
	fs := &FS{v: v}
	for _, p := range []string{"etc/apk/world", "lib/apk/db/installed", "usr/lib/apk/db/installed", "unrelated/file", "/", "keep"} {
		if r := v.fileOf(p); r.Status != FileUnreadable || r.Content != nil {
			t.Errorf("%s: fileOf(%s) = %v", name, p, r.Status)
		}
		if _, err := fs.Lstat(p); !errors.Is(err, ErrUncertain) {
			t.Errorf("%s: Lstat(%s): %v", name, p, err)
		}
		if _, err := fs.Resolve(p); !errors.Is(err, ErrUncertain) {
			t.Errorf("%s: Resolve(%s): %v", name, p, err)
		}
	}
}

func wantCertain(t *testing.T, name string, v *View) {
	t.Helper()
	if v.uncertain {
		t.Errorf("%s: the view is marked uncertain", name)
	}
	fs := &FS{v: v}
	if _, err := fs.Lstat("/"); err != nil {
		t.Errorf("%s: Lstat: %v", name, err)
	}
	if _, err := fs.Resolve("keep"); err != nil {
		t.Errorf("%s: Resolve: %v", name, err)
	}
}

func TestOneUpdateThatCannotBeAppliedPutsTheWholeImageInDoubt(t *testing.T) {
	keep := file("keep", "k")
	for name, layers := range map[string][][]fe{
		"add below a file": {
			{file("etc", "x"), keep},
			{file("etc/a", "1")},
		},
		"whiteout below a file": {
			{file("etc", "x"), keep},
			{wh("etc/apk", "world")},
		},
		"opaque on a link": {
			{sym("lib", "usr/lib"), dir("usr/lib"), keep},
			{opaque("lib")},
		},
		"opaque on a file": {
			{file("d", "x"), keep},
			{opaque("d")},
		},
		"opaque below a file": {
			{file("d", "x"), keep},
			{opaque("d/sub")},
		},
		"a link and a file below it": {
			{sym("lib", "usr/lib"), dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1), keep},
			{file("lib/apk/db/installed", apkDB2)},
		},
		"a file below a link, two links on the way": {
			{
				dir("mid"), sym("mid/apk", "/usr/lib/apk"), sym("lib", "mid"),
				dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1), keep,
			},
			{file("lib/apk/db/installed", apkDB2)},
		},
		"opaque on a link to the root": {
			{sym("alias", "/"), file("etc/apk/world", apkWorld), keep},
			{opaque("alias")},
		},
		"the link again, then an opaque marker below it": {
			{sym("lib", "usr/lib"), dir("usr/lib"), keep},
			{sym("lib", "usr/lib"), opaque("lib")},
		},
		"an opaque marker, then the link again": {
			{sym("lib", "usr/lib"), dir("usr/lib"), keep},
			{opaque("lib"), sym("lib", "usr/lib")},
		},
	} {
		wantUncertain(t, name, overlayOf(t, layers...))
	}
}

func TestUpdatesThatCanBeAppliedLeaveTheImageCertain(t *testing.T) {
	keep := file("keep", "k")
	for name, layers := range map[string][][]fe{
		"opaque on a directory of a layer below": {
			{dir("d"), file("d/x", "1"), keep},
			{opaque("d"), file("d/y", "2")},
		},
		"opaque on a directory made in the same layer": {
			{keep},
			{dir("n"), file("n/a", "1"), opaque("n")},
		},
		"opaque marker first, then the directory": {
			{keep},
			{opaque("n"), dir("n"), file("n/a", "1")},
		},
		"a link replaced by a directory, then a file below it": {
			{sym("lib", "usr/lib"), dir("usr/lib"), keep},
			{dir("lib"), file("lib/f", "x")},
		},
		"a whiteout of the link itself": {
			{sym("lib", "usr/lib"), dir("usr/lib"), file("usr/lib/f", "x"), keep},
			{wh(".", "lib")},
		},
		"a whiteout of a name that is not there": {
			{dir("d"), keep},
			{wh("d", "gone"), wh("missing/dir", "x")},
		},
	} {
		wantCertain(t, name, overlayOf(t, layers...))
	}

	// The link itself is gone after its whiteout, and what it led to stays.
	v := overlayOf(t,
		[]fe{sym("lib", "usr/lib"), dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1)},
		[]fe{wh(".", "lib")},
	)
	if r := v.fileOf("usr/lib/apk/db/installed"); r.Status != FileRead || string(r.Content) != apkDB1 {
		t.Errorf("fileOf: %v", r.Status)
	}
	if st, err := (&FS{v: v}).Lstat("lib"); err != nil || st.Kind != KindMissing {
		t.Errorf("Lstat(lib) = %+v, %v", st, err)
	}
}

func TestOpaqueIsJudgedBeforeTheLayerChangesAnything(t *testing.T) {
	// The directory is a plain one below, the layer replaces it with a link and
	// puts a marker on it; the marker is about what was below.
	v := overlayOf(t,
		[]fe{dir("d"), file("d/x", "1"), file("keep", "k")},
		[]fe{sym("d", "keep"), opaque("d")},
	)
	if v.uncertain {
		t.Error("an opaque marker on a directory of the layers below made the view uncertain")
	}
	v = overlayOf(t,
		[]fe{dir("d"), file("d/x", "1"), file("keep", "k")},
		[]fe{opaque("d"), sym("d", "keep")},
	)
	if v.uncertain {
		t.Error("the same in the other order made the view uncertain")
	}
}

func TestUncertaintySurvivesTheCache(t *testing.T) {
	c := newCache(t)
	var refs []LayerRef
	for _, l := range [][]fe{
		{sym("lib", "usr/lib"), dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1)},
		{file("lib/apk/db/installed", apkDB2)},
	} {
		ref := summarize(t, tarOf(t, l...))
		if err := c.PutLayer(ref.DiffID, ref.Summary); err != nil {
			t.Fatal(err)
		}
		got, ok := c.GetLayer(ref.DiffID)
		if !ok {
			t.Fatal("not read back")
		}
		refs = append(refs, LayerRef{DiffID: ref.DiffID, Summary: got})
	}
	v, err := Overlay(refs)
	if err != nil {
		t.Fatal(err)
	}
	wantUncertain(t, "from the cache", v)
}

func TestAnUncertainImageStillGivesItsJDKs(t *testing.T) {
	img := buildImage(t, amd64,
		baseLayer(),
		temurinLayer(),
		[]fe{file("keep", "x"), file("etc/apk/world", apkWorld)},
		[]fe{file("keep/below", "y")},
	)
	e := newEnv(t, Limits{})
	idx := e.reg.add(img)
	wantComplete(t, e.reader.Read(context.Background(), e.target(img, idx)))

	out := e.newReader(NewBudget(e.limits)).ReadFiles(context.Background(), e.target(img, idx), []string{"etc/apk/world"})
	if out.Kind != Complete {
		t.Fatalf("ReadFiles: %v %q", out.Kind, out.Reason)
	}
	if g := out.Files["etc/apk/world"]; g.Status != FileUnreadable || g.Content != nil {
		t.Errorf("world: %+v", g)
	}
	if _, err := out.FS.Lstat("etc/apk/world"); !errors.Is(err, ErrUncertain) {
		t.Errorf("Lstat: %v", err)
	}
}
