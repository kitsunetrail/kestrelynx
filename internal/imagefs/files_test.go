package imagefs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	apkDB1   = "C:Q1abc=\nP:musl\nV:1.2.5-r9\n\nC:Q1def=\nP:busybox\nV:1.37.0-r9\n\n"
	apkDB2   = "C:Q1abc=\nP:musl\nV:1.2.5-r10\n\n"
	apkWorld = "alpine-baselayout\nbusybox\n"
)

func summaryEntries(t *testing.T, limits Limits, entries ...fe) map[string]Entry {
	t.Helper()
	sum, _, err := Summarize(bytes.NewReader(tarOf(t, entries...)), limits)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Entry{}
	for _, e := range sum.Entries {
		by[e.Path] = e
	}
	return by
}

func TestSummarizeKeepsTheApkFiles(t *testing.T) {
	by := summaryEntries(t, Limits{},
		file("lib/apk/db/installed", apkDB1),
		file("usr/lib/apk/db/installed", apkDB2),
		file("etc/apk/world", apkWorld),
		file("var/lib/apk/db/installed", "not kept"),
	)
	for p, want := range map[string]string{
		"lib/apk/db/installed":     apkDB1,
		"usr/lib/apk/db/installed": apkDB2,
		"etc/apk/world":            apkWorld,
	} {
		if e := by[p]; !e.HasContent || e.Content != want || e.Big || e.Unreadable {
			t.Errorf("%s: %+v", p, e)
		}
	}
	if e := by["var/lib/apk/db/installed"]; e.HasContent || e.Big || e.Unreadable {
		t.Errorf("another path: %+v", e)
	}
}

func TestSummarizeApkLimits(t *testing.T) {
	by := summaryEntries(t, Limits{},
		file("lib/apk/db/installed", strings.Repeat("a", ApkDBMaxBytes)),
		file("usr/lib/apk/db/installed", strings.Repeat("a", ApkDBMaxBytes+1)),
		file("etc/apk/world", strings.Repeat("w", ApkWorldMaxBytes)),
	)
	if e := by["lib/apk/db/installed"]; !e.HasContent || len(e.Content) != ApkDBMaxBytes || e.Big {
		t.Errorf("exact db: %v %v", e.HasContent, e.Big)
	}
	if e := by["usr/lib/apk/db/installed"]; !e.Big || e.HasContent || e.Content != "" {
		t.Errorf("db over the limit: %v %v", e.HasContent, e.Big)
	}
	if e := by["etc/apk/world"]; !e.HasContent || len(e.Content) != ApkWorldMaxBytes || e.Big {
		t.Errorf("exact world: %+v", e.Big)
	}
	by = summaryEntries(t, Limits{}, file("etc/apk/world", strings.Repeat("w", ApkWorldMaxBytes+1)))
	if e := by["etc/apk/world"]; !e.Big || e.HasContent {
		t.Errorf("world over the limit: %+v", e.Big)
	}
}

// The content kept does not depend on the limits a layer was read under.
func TestApkSummaryIsTheSameUnderAnyLimits(t *testing.T) {
	raw := tarOf(t, file("etc/apk/world", apkWorld), file("lib/apk/db/installed", apkDB1))
	a, _, err := Summarize(bytes.NewReader(raw), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := Summarize(bytes.NewReader(raw), Limits{MaxReleaseBytes: 1, MaxJSONBytes: 1, MaxSummaryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%+v != %+v", a, b)
	}
}

func TestSummarizeApkContentThatIsNotUTF8(t *testing.T) {
	by := summaryEntries(t, Limits{},
		file("etc/apk/world", "ok\xff\xfe\n"),
		file("lib/apk/db/installed", ""),
	)
	if e := by["etc/apk/world"]; !e.Unreadable || e.HasContent || e.Content != "" || e.Big {
		t.Errorf("not UTF-8: %+v", e)
	}
	// An empty file is content too.
	if e := by["lib/apk/db/installed"]; !e.HasContent || e.Content != "" || e.Unreadable {
		t.Errorf("empty: %+v", e)
	}
}

func TestSummarizeApkHardlinksAreUnreadable(t *testing.T) {
	by := summaryEntries(t, Limits{},
		file("tmp/world", apkWorld),
		hard("etc/apk/world", "tmp/world"),
		file("tmp/db", apkDB1),
		hard("lib/apk/db/installed", "tmp/db"),
		hard("usr/lib/apk/db/installed", "lib/apk/db/installed"),
		file("lib/apk/db/real", "x"),
		hard("etc/apk/link-of-real", "lib/apk/db/real"),
	)
	for _, p := range []string{"etc/apk/world", "lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if e := by[p]; e.Type != TypeHardlink || !e.Unreadable || e.HasContent || e.Content != "" {
			t.Errorf("%s: %+v", p, e)
		}
	}
	if e := by["etc/apk/link-of-real"]; e.Unreadable || e.HasContent {
		t.Errorf("another hardlink: %+v", e)
	}
}

func TestApkContentSurvivesTheCacheByteForByte(t *testing.T) {
	// Valid UTF-8 that JSON writes with escapes, and a byte order mark.
	odd := "\ufeffP:a\u2028b\u2029c\x00d\x7f\"\\</script>&\U0001F600\n"
	sum, id, err := Summarize(bytes.NewReader(tarOf(t,
		file("lib/apk/db/installed", odd),
		file("etc/apk/world", apkWorld),
		file("usr/lib/apk/db/installed", "bad\xc3"),
	)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	c := newCache(t)
	if err := c.PutLayer(id, sum); err != nil {
		t.Fatal(err)
	}
	got, ok := c.GetLayer(id)
	if !ok {
		t.Fatal("the summary was not read back")
	}
	if len(got.Entries) != 3 {
		t.Fatalf("entries %+v", got.Entries)
	}
	for i, e := range got.Entries {
		if e != sum.Entries[i] {
			t.Errorf("entry %d changed: %+v, was %+v", i, e, sum.Entries[i])
		}
	}
	if got.Entries[0].Content != odd {
		t.Errorf("content %q, want %q", got.Entries[0].Content, odd)
	}
	// The content comes back through ReadFiles' view unchanged as well.
	v, err := Overlay([]LayerRef{{DiffID: id, Summary: got}})
	if err != nil {
		t.Fatal(err)
	}
	if r := v.fileOf("lib/apk/db/installed"); r.Status != FileRead || string(r.Content) != odd {
		t.Errorf("read %+v", r)
	}
	if r := v.fileOf("usr/lib/apk/db/installed"); r.Status != FileUnreadable {
		t.Errorf("not UTF-8: %+v", r)
	}
}

func TestSummaryLimitLeavesApkContentOut(t *testing.T) {
	layer := func(extra ...fe) []byte {
		return tarOf(t, append([]fe{
			file("etc/apk/world", strings.Repeat("w", ApkWorldMaxBytes)),
			file("lib/apk/db/installed", strings.Repeat("d", ApkDBMaxBytes)),
		}, extra...)...)
	}
	// Without the apk content the summary is the three paths and an entry
	// overhead each: 13 + 20 + 1 bytes of path and 3 * 24.
	const rest = 13 + 20 + 1 + 3*entryOverhead
	raw := layer(file("f", ""))
	if _, _, err := Summarize(bytes.NewReader(raw), Limits{MaxSummaryBytes: rest}); err != nil {
		t.Errorf("exactly at the limit: %v", err)
	}
	_, _, err := Summarize(bytes.NewReader(raw), Limits{MaxSummaryBytes: rest - 1})
	if !errors.Is(err, ErrSummaryLimit) {
		t.Errorf("one byte over: %v", err)
	}
	// Other content still counts.
	_, _, err = Summarize(bytes.NewReader(tarOf(t, file("release", "abc"))), Limits{MaxSummaryBytes: int64(len("release") + 3 + entryOverhead - 1)})
	if !errors.Is(err, ErrSummaryLimit) {
		t.Errorf("release content: %v", err)
	}
	// The held size of a summary leaves the apk content to its own budget.
	sum, _, err := Summarize(bytes.NewReader(raw), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if got := summaryCost(sum); got > 1024 {
		t.Errorf("summaryCost %d counts the apk content", got)
	}
	if got := apkContentBytes(sum); got != ApkDBMaxBytes+ApkWorldMaxBytes {
		t.Errorf("apkContentBytes %d", got)
	}
}

func TestSummaryVersionIsThreeAndOldSummariesAreNotUsed(t *testing.T) {
	if SummaryVersion != 3 {
		t.Fatalf("SummaryVersion %d", SummaryVersion)
	}
	c := newCache(t)
	id := digestOf([]byte("layer"))
	h, _ := hexOf(id)
	p := filepath.Join(c.dir, "layers", h+".json")
	for _, old := range []string{`{"restore_cost":64,"v":1,"e":[]}`, `{"restore_cost":64,"v":2,"e":[]}`} {
		if err := os.WriteFile(p, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.GetLayer(id); ok {
			t.Errorf("a summary %s was used", old)
		}
	}
	// Nor is the stacking of one allowed.
	if _, err := Overlay([]LayerRef{{DiffID: id, Summary: LayerSummary{Version: 1}}}); err == nil {
		t.Error("a summary of version 1 was stacked")
	}
	// A cached image result of version 1 is not used either.
	cfg := digestOf([]byte("config"))
	ch, _ := hexOf(cfg)
	if err := os.WriteFile(filepath.Join(c.dir, "images", ch+".json"), []byte(`{"v":1,"diff_ids":["`+id+`"],"jdks":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.GetImage(cfg, []string{id}); ok {
		t.Error("an image result of version 1 was used")
	}
}

func TestFilesAcrossLayers(t *testing.T) {
	v := overlayOf(t,
		[]fe{
			file("lib/apk/db/installed", apkDB1), file("etc/apk/world", apkWorld),
			file("usr/lib/apk/db/installed", apkDB1),
		},
		[]fe{file("lib/apk/db/installed", apkDB2), wh("usr/lib/apk/db", "installed")},
		[]fe{opaque("etc/apk"), file("etc/apk/repositories", "r")},
		[]fe{file("etc/apk/world", "busybox\n")},
	)
	if r := v.fileOf("lib/apk/db/installed"); r.Status != FileRead || string(r.Content) != apkDB2 || r.Path != "lib/apk/db/installed" {
		t.Errorf("overwritten: %+v", r)
	}
	if r := v.fileOf("usr/lib/apk/db/installed"); r.Status != FileMissing {
		t.Errorf("whiteout: %+v", r)
	}
	if r := v.fileOf("etc/apk/world"); r.Status != FileRead || string(r.Content) != "busybox\n" {
		t.Errorf("added after the opaque marker: %+v", r)
	}

	v = overlayOf(t,
		[]fe{file("etc/apk/world", apkWorld), file("lib/apk/db/installed", apkDB1)},
		[]fe{opaque("etc/apk"), file("etc/apk/repositories", "r")},
	)
	if r := v.fileOf("etc/apk/world"); r.Status != FileMissing {
		t.Errorf("opaque: %+v", r)
	}
	if r := v.fileOf("lib/apk/db/installed"); r.Status != FileRead || string(r.Content) != apkDB1 {
		t.Errorf("untouched: %+v", r)
	}
	// A directory or a file the image does not keep.
	if r := v.fileOf("etc/apk"); r.Status != FileUnreadable {
		t.Errorf("directory: %+v", r)
	}
	if r := v.fileOf("etc/apk/repositories"); r.Status != FileUnreadable {
		t.Errorf("file whose content is not kept: %+v", r)
	}
}

func TestFilesThroughASymlinkedLib(t *testing.T) {
	for _, target := range []string{"usr/lib", "/usr/lib", "../usr/lib"} {
		v := overlayOf(t,
			[]fe{dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1), sym("lib", target), file("etc/apk/world", apkWorld)},
		)
		// A ".." at the root stays at the root, so all three links lead to usr/lib.
		r := v.fileOf("lib/apk/db/installed")
		if r.Status != FileRead || string(r.Content) != apkDB1 || r.Path != "usr/lib/apk/db/installed" {
			t.Errorf("%s: %+v", target, r)
		}
	}
	// A symlink at the file itself.
	v := overlayOf(t, []fe{file("usr/lib/apk/db/installed", apkDB1), sym("etc/apk/world", "/lib/apk/db/installed"), sym("lib", "usr/lib")})
	if r := v.fileOf("etc/apk/world"); r.Status != FileRead || r.Path != "usr/lib/apk/db/installed" || string(r.Content) != apkDB1 {
		t.Errorf("world linked to the database: %+v", r)
	}
	v = overlayOf(t, []fe{file("var/world", apkWorld), sym("etc/apk/world", "/var/world")})
	if r := v.fileOf("etc/apk/world"); r.Status != FileUnreadable || r.Path != "var/world" {
		t.Errorf("link to a file that is not an apk path: %+v", r)
	}
	// A path that is none of the three is not read.
	v = overlayOf(t, []fe{file("etc/apk/world", apkWorld)})
	if r := v.fileOf("etc/apk/w2"); r.Status != FileUnreadable {
		t.Errorf("another path: %+v", r)
	}
}

func TestFilesAreLimitedByTheRequestedPath(t *testing.T) {
	// The world file is a link to the database, which holds more than the world
	// limit allows: it is too big as a world file, and fine as a database.
	content := strings.Repeat("p", ApkWorldMaxBytes+1)
	v := overlayOf(t, []fe{file("lib/apk/db/installed", content), sym("etc/apk/world", "/lib/apk/db/installed")})
	if r := v.fileOf("etc/apk/world"); r.Status != FileTooBig || r.Content != nil {
		t.Errorf("world: %+v", r.Status)
	}
	if r := v.fileOf("lib/apk/db/installed"); r.Status != FileRead || len(r.Content) != len(content) {
		t.Errorf("database: %v", r.Status)
	}
	// The same at exactly the limit.
	content = strings.Repeat("p", ApkWorldMaxBytes)
	v = overlayOf(t, []fe{file("lib/apk/db/installed", content), sym("etc/apk/world", "/lib/apk/db/installed")})
	if r := v.fileOf("etc/apk/world"); r.Status != FileRead {
		t.Errorf("world at the limit: %v", r.Status)
	}
	// A release file kept for the JDK search is never returned, directly, through
	// a link or through a hardlink.
	v = overlayOf(t, []fe{
		file("opt/jdk/release", releaseTemurin21), sym("etc/apk/world", "/opt/jdk/release"),
		file("opt/other/release", releaseZulu21), hard("opt/hl/release", "opt/other/release"),
		sym("lib/apk/db/installed", "/opt/hl/release"),
	})
	if r := v.fileOf("etc/apk/world"); r.Status != FileUnreadable || r.Content != nil {
		t.Errorf("world linked to a release: %+v", r)
	}
	if r := v.fileOf("lib/apk/db/installed"); r.Status != FileUnreadable || r.Content != nil {
		t.Errorf("database linked to a hardlinked release: %+v", r)
	}
}

func TestFilesFromACachedSummaryAreChecked(t *testing.T) {
	// A summary written by another program version can hold content that is
	// larger than the limit; the limit is applied when it is read.
	big := strings.Repeat("w", ApkWorldMaxBytes+5)
	sum := LayerSummary{Version: SummaryVersion, Entries: []Entry{
		{Path: "lib/apk/db/installed", Type: TypeFile, HasContent: true, Content: big},
		{Path: "etc/apk/world", Type: TypeSymlink, Link: "/lib/apk/db/installed"},
	}}
	c := newCache(t)
	id := digestOf([]byte("x"))
	if err := c.PutLayer(id, sum); err != nil {
		t.Fatal(err)
	}
	got, ok := c.GetLayer(id)
	if !ok {
		t.Fatal("not read back")
	}
	v, err := Overlay([]LayerRef{{DiffID: id, Summary: got}})
	if err != nil {
		t.Fatal(err)
	}
	if r := v.fileOf("etc/apk/world"); r.Status != FileTooBig {
		t.Errorf("world: %v", r.Status)
	}
}

func TestFilesBigAndHardlinked(t *testing.T) {
	sum, id, err := Summarize(bytes.NewReader(tarOf(t,
		file("lib/apk/db/installed", strings.Repeat("a", ApkDBMaxBytes+1)),
		file("etc/apk/world", "a"), file("tmp/x", "a"), hard("etc/apk/world", "tmp/x"),
	)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := Overlay([]LayerRef{{DiffID: id, Summary: sum}})
	if err != nil {
		t.Fatal(err)
	}
	if r := v.fileOf("lib/apk/db/installed"); r.Status != FileTooBig || r.Content != nil {
		t.Errorf("big: %v", r.Status)
	}
	if r := v.fileOf("etc/apk/world"); r.Status != FileUnreadable {
		t.Errorf("hardlink: %+v", r)
	}
}

func TestFSLstatAndResolve(t *testing.T) {
	v := overlayOf(t,
		[]fe{
			dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1),
			sym("lib", "usr/lib"), sym("etc/apk-link", "/lib/apk"), dir("etc"),
			sym("loop1", "loop2"), sym("loop2", "loop1"),
			fe{name: "dev/null", typ: 'c'},
		},
	)
	fs := &FS{v: v}

	st, err := fs.Lstat("lib")
	if err != nil || st != (Stat{Kind: KindLink, Path: "lib", Link: "usr/lib"}) {
		t.Errorf("Lstat(lib) = %+v, %v", st, err)
	}
	st, err = fs.Lstat("/lib/apk")
	if err != nil || st.Kind != KindDir || st.Path != "usr/lib/apk" || st.Link != "" {
		t.Errorf("Lstat(/lib/apk) = %+v, %v", st, err)
	}
	st, err = fs.Lstat("lib/apk/db/installed")
	if err != nil || st.Kind != KindFile || st.Path != "usr/lib/apk/db/installed" {
		t.Errorf("Lstat(file) = %+v, %v", st, err)
	}
	st, err = fs.Lstat("lib/apk/nothing")
	if err != nil || st.Kind != KindMissing {
		t.Errorf("Lstat(missing) = %+v, %v", st, err)
	}
	st, err = fs.Lstat("dev/null")
	if err != nil || st.Kind != KindOther {
		t.Errorf("Lstat(device) = %+v, %v", st, err)
	}
	if _, err := fs.Lstat("loop1/x"); err == nil {
		t.Error("a loop of links was resolved")
	}

	res, err := fs.Resolve("lib/apk/db/installed")
	if err != nil || res.Kind != KindFile || res.Path != "usr/lib/apk/db/installed" || len(res.Links) != 1 || res.Links[0] != "lib" {
		t.Errorf("Resolve(file) = %+v, %v", res, err)
	}
	res, err = fs.Resolve("etc/apk-link/db")
	if err != nil || res.Kind != KindDir || res.Path != "usr/lib/apk/db" ||
		len(res.Links) != 2 || res.Links[0] != "etc/apk-link" || res.Links[1] != "lib" {
		t.Errorf("Resolve(two links) = %+v, %v", res, err)
	}
	res, err = fs.Resolve("lib")
	if err != nil || res.Kind != KindDir || res.Path != "usr/lib" || len(res.Links) != 1 {
		t.Errorf("Resolve(lib) = %+v, %v", res, err)
	}
	res, err = fs.Resolve("usr/lib/apk")
	if err != nil || res.Kind != KindDir || len(res.Links) != 0 {
		t.Errorf("Resolve(dir) = %+v, %v", res, err)
	}
	res, err = fs.Resolve("lib/none/x")
	if err != nil || res.Kind != KindMissing || res.Path != "usr/lib/none/x" {
		t.Errorf("Resolve(missing) = %+v, %v", res, err)
	}
	if _, err := fs.Resolve("loop1"); err == nil {
		t.Error("a loop of links was resolved")
	}
}

// filesImage is an image of the given layers behind a fake Docker.
func filesImage(t *testing.T, layers ...[]fe) (*fakeDocker, *Reader, *Cache, *exportImage) {
	t.Helper()
	x := newExportImage(t, amd64, "", layers...)
	f, r, c := dockerEnv(t, legacyExport(t, x), Limits{})
	return f, r, c, x
}

func TestReadFilesFromAnImage(t *testing.T) {
	f, r, c, x := filesImage(t,
		[]fe{file("usr/lib/apk/db/installed", apkDB1), sym("lib", "usr/lib"), file("etc/apk/world", apkWorld)},
		[]fe{file("usr/lib/apk/db/installed", apkDB2)},
		[]fe{wh("etc/apk", "world")},
	)
	tg := DockerTarget(x.cfgID, amd64, x.diffIDs)
	paths := []string{"lib/apk/db/installed", "etc/apk/world", "usr/lib/apk/db/installed"}

	out := r.ReadFiles(context.Background(), tg, paths)
	if out.Kind != Complete || out.ConfigDigest != x.cfgID || out.FS == nil {
		t.Fatalf("outcome %+v", out)
	}
	if g := out.Files["lib/apk/db/installed"]; g.Status != FileRead || string(g.Content) != apkDB2 || g.Path != "usr/lib/apk/db/installed" {
		t.Errorf("lib: %+v", g)
	}
	if g := out.Files["usr/lib/apk/db/installed"]; g.Status != FileRead || string(g.Content) != apkDB2 {
		t.Errorf("usr/lib: %+v", g)
	}
	if g := out.Files["etc/apk/world"]; g.Status != FileMissing {
		t.Errorf("world: %+v", g)
	}
	if st, err := out.FS.Lstat("lib"); err != nil || st.Kind != KindLink || st.Link != "usr/lib" {
		t.Errorf("Lstat: %+v %v", st, err)
	}
	if res, err := out.FS.Resolve("lib/apk/db/installed"); err != nil || res.Kind != KindFile || len(res.Links) != 1 {
		t.Errorf("Resolve: %+v %v", res, err)
	}
	if out.Stats.LayersRead != 3 || f.count() != 1 {
		t.Errorf("stats %+v, exports %d", out.Stats, f.count())
	}
	// Nothing of the whole image is stored as the JDK result.
	if _, ok := c.GetImage(x.cfgID, x.diffIDs); ok {
		t.Error("an image result was stored by a read of files")
	}

	// The second read comes from the layer summaries, whatever the paths.
	out = r.ReadFiles(context.Background(), tg, []string{"etc/apk/world"})
	if out.Kind != Complete || out.Stats.ImageCached || out.Stats.LayersCached != 3 || f.count() != 1 {
		t.Errorf("second read: %+v exports %d", out.Stats, f.count())
	}
	if g := out.Files["etc/apk/world"]; g.Status != FileMissing {
		t.Errorf("world: %+v", g)
	}
}

func TestReadFilesIgnoresTheJDKImageCacheAndLeavesReadAlone(t *testing.T) {
	f, r, c, x := filesImage(t, baseLayer(), temurinLayer(), []fe{file("etc/apk/world", apkWorld)})
	tg := DockerTarget(x.cfgID, amd64, x.diffIDs)

	// Read stores the image result, and a read of files must not return it.
	rd := r.Read(context.Background(), tg)
	if rd.Kind != Complete || len(rd.JDKs) != 1 {
		t.Fatalf("Read: %+v", rd)
	}
	if _, ok := c.GetImage(x.cfgID, x.diffIDs); !ok {
		t.Fatal("Read stored no image result")
	}
	out := r.ReadFiles(context.Background(), tg, []string{"etc/apk/world"})
	if out.Kind != Complete || out.Stats.ImageCached || out.Files["etc/apk/world"].Status != FileRead {
		t.Errorf("ReadFiles: %+v", out)
	}
	if f.count() != 1 {
		t.Errorf("exports %d", f.count())
	}
	// And Read still answers from its own result.
	rd = r.Read(context.Background(), tg)
	if !rd.Stats.ImageCached || len(rd.JDKs) != 1 {
		t.Errorf("second Read: %+v", rd.Stats)
	}
}

func TestReadFilesDoesNotUseSummariesOfAnotherVersion(t *testing.T) {
	f, r, c, x := filesImage(t, []fe{file("etc/apk/world", apkWorld)})
	tg := DockerTarget(x.cfgID, amd64, x.diffIDs)
	h, _ := hexOf(x.diffIDs[0])
	old := `{"restore_cost":64,"v":1,"e":[{"p":"etc/apk/world","t":"f"}]}`
	if err := os.WriteFile(filepath.Join(c.dir, "layers", h+".json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	out := r.ReadFiles(context.Background(), tg, []string{"etc/apk/world"})
	if out.Kind != Complete || f.count() != 1 || out.Stats.LayersRead != 1 || out.Stats.LayersCached != 0 {
		t.Fatalf("outcome %v %+v exports %d", out.Kind, out.Stats, f.count())
	}
	if g := out.Files["etc/apk/world"]; g.Status != FileRead || string(g.Content) != apkWorld {
		t.Errorf("world: %+v", g)
	}
	var lf struct {
		V int `json:"v"`
	}
	b, err := os.ReadFile(filepath.Join(c.dir, "layers", h+".json"))
	if err != nil || json.Unmarshal(b, &lf) != nil || lf.V != SummaryVersion {
		t.Errorf("the stored summary was not replaced: %s %v", b, err)
	}
}

func TestReadFilesRejectsBadInput(t *testing.T) {
	_, r, _, x := filesImage(t, baseLayer())
	tg := DockerTarget(x.cfgID, amd64, x.diffIDs)
	for _, p := range []string{"", "/etc/apk/world", "etc/../etc/apk/world", "./etc/apk/world"} {
		out := r.ReadFiles(context.Background(), tg, []string{p})
		if out.Kind != Permanent || out.Reason != ReasonInvalidTarget || out.Files != nil || out.FS != nil {
			t.Errorf("%q: %+v", p, out)
		}
	}
	out := r.ReadFiles(context.Background(), DockerTarget("", amd64, nil), []string{"etc/apk/world"})
	if out.Kind != Permanent || out.Reason != ReasonInvalidTarget {
		t.Errorf("bad target: %+v", out)
	}
}

func TestReadFilesIsNotBlockedByAJDKOnlyFailure(t *testing.T) {
	// A release file that cannot be read makes the JDK search permanent for the
	// image; the files of the image can still be read.
	_, r, _, x := filesImage(t, []fe{
		file("opt/java/openjdk/lib/modules", "image"), file("opt/java/other", "x"),
		hard("opt/java/openjdk/release", "opt/java/other"),
		file("etc/apk/world", apkWorld),
	})
	tg := DockerTarget(x.cfgID, amd64, x.diffIDs)
	rd := r.Read(context.Background(), tg)
	if rd.Kind != Permanent || rd.Reason != ReasonReleaseUnreadable || !rd.Recorded {
		t.Fatalf("Read: %+v", rd)
	}
	if again := r.Read(context.Background(), tg); again.Kind != Permanent || again.Reason != ReasonReleaseUnreadable {
		t.Fatalf("second Read: %+v", again)
	}
	out := r.ReadFiles(context.Background(), tg, []string{"etc/apk/world"})
	if out.Kind != Complete || out.Files["etc/apk/world"].Status != FileRead {
		t.Errorf("ReadFiles: %+v", out)
	}
}
