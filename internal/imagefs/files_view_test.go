package imagefs

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/docker"
)

func TestFSDotDotUsesTheDirectoryTheLinksLeadTo(t *testing.T) {
	v := overlayOf(t, []fe{
		dir("a"), dir("t/deep/dir"), file("t/deep/x", "x"), file("a/x", "wrong"), file("x", "root"),
		sym("a/link", "/t/deep/dir"), sym("a/rel", "../t/deep"),
	})
	fs := &FS{v: v}

	// The parent of the directory the link leads to, not of the link.
	st, err := fs.Lstat("a/link/../x")
	if err != nil || st.Kind != KindFile || st.Path != "t/deep/x" {
		t.Errorf("Lstat(a/link/../x) = %+v, %v", st, err)
	}
	res, err := fs.Resolve("a/link/../x")
	if err != nil || res.Kind != KindFile || res.Path != "t/deep/x" || len(res.Links) != 1 || res.Links[0] != "a/link" {
		t.Errorf("Resolve(a/link/../x) = %+v, %v", res, err)
	}
	res, err = fs.Resolve("a/rel/../deep/x")
	if err != nil || res.Path != "t/deep/x" || len(res.Links) != 1 || res.Links[0] != "a/rel" {
		t.Errorf("Resolve(a/rel/../deep/x) = %+v, %v", res, err)
	}
	// Plain parents.
	if st, err := fs.Lstat("a/../x"); err != nil || st.Path != "x" || st.Kind != KindFile {
		t.Errorf("Lstat(a/../x) = %+v, %v", st, err)
	}
	// ".." at the root stays at the root.
	for _, p := range []string{"../x", "/../../x", "a/../../x"} {
		if st, err := fs.Lstat(p); err != nil || st.Path != "x" || st.Kind != KindFile {
			t.Errorf("Lstat(%s) = %+v, %v", p, st, err)
		}
	}
	if res, err := fs.Resolve("../../a/link"); err != nil || res.Path != "t/deep/dir" || res.Kind != KindDir {
		t.Errorf("Resolve(../../a/link) = %+v, %v", res, err)
	}
	// The JDK side still refuses to leave the root.
	if _, err := v.ResolvePath("../x"); !errors.Is(err, ErrPathEscape) {
		t.Errorf("ResolvePath(../x): %v", err)
	}
}

func TestReadFilesSharesTheLayerCacheBetweenReadersOfOtherLimits(t *testing.T) {
	_, r1, c, x := filesImage(t, []fe{file("etc/apk/world", apkWorld), file("lib/apk/db/installed", apkDB1)})
	tg := DockerTarget(x.cfgID, amd64, x.diffIDs)
	paths := []string{"etc/apk/world", "lib/apk/db/installed"}
	first := r1.ReadFiles(context.Background(), tg, paths)
	if first.Kind != Complete {
		t.Fatalf("first: %+v", first)
	}
	// Another reader, with other limits, on the same cache and the same layers,
	// against a Docker that has nothing to export.
	empty := newFakeDocker(t, tarOf(t))
	r2 := &Reader{Docker: docker.New(empty.sock), Cache: c, Limits: Limits{MaxReleaseBytes: 16 << 10, MaxJSONBytes: 1 << 20}, Version: "test-1"}
	second := r2.ReadFiles(context.Background(), tg, paths)
	if second.Kind != Complete || second.Stats.LayersCached != 1 || empty.count() != 0 {
		t.Fatalf("second: %v %+v", second.Kind, second.Stats)
	}
	if !reflect.DeepEqual(first.Files, second.Files) {
		t.Errorf("%+v != %+v", first.Files, second.Files)
	}
	for _, p := range paths {
		if first.Files[p].Status != FileRead {
			t.Errorf("%s: %+v", p, first.Files[p])
		}
	}
}

func TestRegistryReadFiles(t *testing.T) {
	img := buildImage(t, amd64,
		[]fe{file("usr/lib/apk/db/installed", apkDB1), sym("lib", "usr/lib"), file("etc/apk/world", apkWorld)},
		[]fe{file("usr/lib/apk/db/installed", apkDB2)},
	)
	paths := []string{"lib/apk/db/installed", "etc/apk/world"}
	check := func(t *testing.T, out FilesOutcome) {
		t.Helper()
		if out.Kind != Complete || out.ConfigDigest != img.configDigest || out.FS == nil {
			t.Fatalf("outcome %v %q %q", out.Kind, out.Reason, out.Detail)
		}
		if g := out.Files["lib/apk/db/installed"]; g.Status != FileRead || string(g.Content) != apkDB2 || g.Path != "usr/lib/apk/db/installed" {
			t.Errorf("db: %+v", g)
		}
		if g := out.Files["etc/apk/world"]; g.Status != FileRead || string(g.Content) != apkWorld {
			t.Errorf("world: %+v", g)
		}
	}

	t.Run("first fetch", func(t *testing.T) {
		e := newEnv(t, Limits{})
		idx := e.reg.add(img)
		out := e.reader.ReadFiles(context.Background(), e.target(img, idx), paths)
		check(t, out)
		if out.Stats.LayersRead != 2 || e.reg.hits(digestOf(img.blobs[0])) != 1 || e.reg.hits(digestOf(img.blobs[1])) != 1 {
			t.Errorf("stats %+v", out.Stats)
		}
	})

	t.Run("after Read made the image result", func(t *testing.T) {
		e := newEnv(t, Limits{})
		idx := e.reg.add(img)
		rd := e.reader.Read(context.Background(), e.target(img, idx))
		if rd.Kind != Complete {
			t.Fatalf("Read: %+v", rd)
		}
		if _, ok := e.cache.GetImage(img.configDigest, img.diffIDs); !ok {
			t.Fatal("Read left no image result")
		}
		out := e.newReader(NewBudget(e.limits)).ReadFiles(context.Background(), e.target(img, img.manifestDigest), paths)
		check(t, out)
		if out.Stats.ImageCached || out.Stats.LayersCached != 2 {
			t.Errorf("stats %+v", out.Stats)
		}
		if e.reg.hits(digestOf(img.blobs[0])) != 1 || e.reg.hits(digestOf(img.blobs[1])) != 1 {
			t.Errorf("layers fetched again: %d %d", e.reg.hits(digestOf(img.blobs[0])), e.reg.hits(digestOf(img.blobs[1])))
		}
	})

	t.Run("budget used up, then read", func(t *testing.T) {
		pad := strings.Repeat("0123456789abcdef", 8192)
		img := buildImage(t, amd64,
			[]fe{file("etc/apk/world", apkWorld)},
			[]fe{file("usr/lib/apk/db/installed", apkDB2), file("opt/pad", pad)},
		)
		small0, big1 := int64(len(img.blobs[0])), int64(len(img.blobs[1]))
		l := Limits{RegistryBytesPerCycle: big1 + small0 - 1}
		e := newEnv(t, l)
		idx := e.reg.add(img)
		out := e.reader.ReadFiles(context.Background(), e.target(img, idx), []string{"etc/apk/world"})
		if out.Kind != Deferred || out.Reason != ReasonBudget || out.Files != nil || out.FS != nil {
			t.Fatalf("first call: %+v", out)
		}
		if e.reg.hits(digestOf(img.blobs[0])) != 1 || e.reg.hits(digestOf(img.blobs[1])) != 0 {
			t.Errorf("fetches after the first call: %d %d", e.reg.hits(digestOf(img.blobs[0])), e.reg.hits(digestOf(img.blobs[1])))
		}
		out = e.newReader(NewBudget(l)).ReadFiles(context.Background(), e.target(img, idx), []string{"etc/apk/world", "usr/lib/apk/db/installed"})
		if out.Kind != Complete || out.Stats.LayersCached != 1 || out.Stats.LayersRead != 1 {
			t.Fatalf("second call: %v %q %+v", out.Kind, out.Reason, out.Stats)
		}
		if g := out.Files["usr/lib/apk/db/installed"]; g.Status != FileRead || string(g.Content) != apkDB2 {
			t.Errorf("db: %+v", g)
		}
		if e.reg.hits(digestOf(img.blobs[0])) != 1 || e.reg.hits(digestOf(img.blobs[1])) != 1 {
			t.Errorf("fetches after the second call: %d %d", e.reg.hits(digestOf(img.blobs[0])), e.reg.hits(digestOf(img.blobs[1])))
		}
	})
}
