package render

import (
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

// frameHTML has what the pages MkDocs builds carry and render rewrites.
func frameHTML(lang string) string {
	s := `<!doctype html>
<html lang="LANG" class="no-js">
<head>
<meta charset="utf-8">
<meta name="description" content="Shell description.">
<link rel="canonical" href="OWN">
<link rel="prev" href="../articles/previous/">
<link rel="next" href="../changelog/">
<link rel="alternate" href="https://example.test/images/" hreflang="en">
<link rel="alternate" href="https://example.test/ja/images/" hreflang="ja">
<link rel="icon" href="../assets/site/favicon.svg">
<title>Shell - KestreLynx</title>
<link rel="stylesheet" href="../assets/imagepages/imagepages.css">
<script>__md_scope=new URL("..",location),__md_hash=1</script>
<meta property="og:title" content="Shell" />
<meta property="og:description" content="Shell description." />
<meta property="og:url" content="OWN" />
<meta property="og:image" content="OWNassets/card.png" />
<meta property="og:image:alt" content="Shell" />
<meta property="twitter:title" content="Shell" />
<meta property="twitter:description" content="Shell description." />
<meta property="twitter:image:alt" content="Shell" />
</head>
<body>
<a href=".." class="kl-wordmark">KestreLynx</a>
<a href="../documentation/">Documentation</a>
<a href="./">Images</a>
<a href="https://example.test/images/" hreflang="en">English</a>
<a href="https://example.test/ja/images/" hreflang="ja">日本語</a>
<article class="md-content__inner md-typeset"><div class="kl-images"><!-- kl-images:content --></div></article>
<script id="__config" type="application/json">{"base": "..", "search": "../assets/search.js"}</script>
<script src="../assets/bundle.js"></script>
<script src="../assets/imagepages/imagepages.js" defer></script>
</body>
</html>
`
	own := "https://example.test/images/"
	if lang == "ja" {
		own = "https://example.test/ja/images/"
	}
	return strings.NewReplacer("LANG", lang, "OWN", own).Replace(s)
}

func cve(id, severity string, packages ...string) data.CVE {
	return data.CVE{ID: id, Severity: severity, Packages: packages, PackageCount: len(packages)}
}

func tag(name, series, variant string, current bool, cves ...data.CVE) data.Tag {
	t := data.Tag{
		Name: name, Version: name, Series: series, Variant: variant, Current: current,
		Digest: "sha256:0123456789abcdef0123", Created: "2026-03-04T05:06:07Z",
		OSFamily: "alpine", OSName: "3.25.1", CVEs: cves,
		Counts: data.Counts{Total: len(cves)},
	}
	return t
}

func testImage() data.Image {
	epss := 0.01234
	hostile := data.CVE{
		ID: "CVE-2026-0001", Severity: "CRITICAL", Packages: []string{`<script>`, `a"b`, "c", "d", "e"},
		PackageCount: 7, EPSS: &epss, KEV: true,
	}
	common := cve("CVE-2026-0009", "LOW", "libc")
	blocked := tag("3.0.9", "3", "", false)
	blocked.Blocked = "not allowed"
	blockedCurrent := tag("1.0.0-slim", "1", "slim", true)
	blockedCurrent.Blocked = "not allowed"
	return data.Image{
		Source:      "registry.test/library/app",
		EvaluatedAt: time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC),
		Series:      []string{"3", "2", "1"},
		Variants:    []string{"", "slim"},
		Tags: []data.Tag{
			tag("3.1.0", "3", "", true, common, cve("GHSA-aaaa-aaaa-aaaa", "HIGH", "x")),
			tag("3.0.0", "3", "", false, hostile, cve("GHSA-bbbb-bbbb-bbbb", "HIGH", "y"), cve("TEMP-1", "MEDIUM", "z"), common),
			blocked,
			tag("2.1.0", "2", "", true, common),
			tag("2.0.0", "2", "", false, hostile, common),
			tag("1.1.0", "1", "", true, common),
			tag("1.0.0", "1", "", false, hostile),
			tag("3.1.0-slim", "3", "slim", true),
			blockedCurrent,
			tag("1.0.1-slim", "1", "slim", false),
			tag("2.1.0-slim", "2", "slim", true),
		},
	}
}

type fixture struct{ state, site string }

func newFixture(t *testing.T, images map[string]data.Image, names ...string) fixture {
	t.Helper()
	f := fixture{t.TempDir(), t.TempDir()}
	index := data.Index{GeneratedAt: time.Date(2026, 5, 7, 1, 0, 0, 0, time.UTC)}
	for _, n := range names {
		index.Images = append(index.Images, data.IndexImage{Name: n, Complete: true})
	}
	if err := data.WriteIndex(filepath.Join(f.state, "data", "index.json"), index); err != nil {
		t.Fatal(err)
	}
	for n, img := range images {
		img.Name = n
		if err := data.WriteImage(filepath.Join(f.state, "data", n+".json"), img); err != nil {
			t.Fatal(err)
		}
	}
	for path, lang := range map[string]string{"images/index.html": "en", "ja/images/index.html": "ja"} {
		if err := data.WriteFileAtomic(filepath.Join(f.site, path), []byte(frameHTML(lang))); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f fixture) run(limit int) error {
	return Run(Options{State: f.state, Site: f.site, Config: config.Config{CVERows: limit}})
}

func (f fixture) files(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(f.site, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(f.site, path)
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func (f fixture) read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(f.site, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func contains(t *testing.T, name, page string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Errorf("%s: missing %q", name, w)
		}
	}
}

func lacks(t *testing.T, name, page string, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(page, u) {
			t.Errorf("%s: has %q", name, u)
		}
	}
}

// part returns the text from start up to the next end.
func part(t *testing.T, page, start, end string) string {
	t.Helper()
	_, after, ok := strings.Cut(page, start)
	if !ok {
		t.Fatalf("no %q", start)
	}
	body, _, ok := strings.Cut(after, end)
	if !ok {
		t.Fatalf("no %q after %q", end, start)
	}
	return body
}

func rendered(t *testing.T, limit int) fixture {
	t.Helper()
	f := newFixture(t, map[string]data.Image{"app": testImage()}, "app", "absent")
	if err := f.run(limit); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFiles(t *testing.T) {
	f := rendered(t, 2)
	var want []string
	for _, root := range []string{"", "ja/"} {
		for _, p := range []string{"index.html", "sitemap.xml", "sources/index.html", "app/index.html"} {
			want = append(want, root+"images/"+p)
		}
		// 3.0.9 is blocked; line 1 has no current slim tag.
		for _, name := range []string{"3.1.0", "3.0.0", "2.1.0", "2.0.0", "1.1.0", "1.0.0", "3.1.0-slim", "2.1.0-slim"} {
			want = append(want, root+"images/app/"+name+"/index.html")
		}
	}
	slices.Sort(want)
	if got := f.files(t); !slices.Equal(got, want) {
		t.Errorf("files = %v\nwant %v", got, want)
	}
	for _, p := range f.files(t) {
		page := f.read(t, p)
		lacks(t, p, page, "kl-images:content", `rel="prev"`, `rel="next"`, "3.0.9", "1.0.1-slim", "1.0.0-slim")
	}
}

func TestHead(t *testing.T) {
	f := rendered(t, 2)
	for _, c := range []struct{ path, up, sub, title string }{
		{"images/index.html", "", "", "Vulnerabilities in public Docker image tags"},
		{"images/app/index.html", "../", "app/", "Vulnerabilities in app image tags"},
		{"images/app/3.0.0/index.html", "../../", "app/3.0.0/", "Vulnerabilities in app:3.0.0 and its update targets"},
		{"images/sources/index.html", "../", "sources/", "Data sources and licenses"},
		{"ja/images/app/index.html", "../", "app/", "app のタグごとの脆弱性"},
		{"ja/images/app/3.0.0/index.html", "../../", "app/3.0.0/", "app:3.0.0 の脆弱性と更新先"},
	} {
		page := f.read(t, c.path)
		en, ja := "https://example.test/images/"+c.sub, "https://example.test/ja/images/"+c.sub
		own, card := en, "https://example.test/images/assets/card.png"
		if strings.HasPrefix(c.path, "ja/") {
			own, card = ja, "https://example.test/ja/images/assets/card.png"
		}
		contains(t, c.path, page,
			`href="`+c.up+`.." class="kl-wordmark"`,
			`href="`+c.up+`../documentation/">`,
			`href="`+c.up+`./">Images`,
			`href="`+c.up+`../assets/site/favicon.svg"`,
			`href="`+c.up+`../assets/imagepages/imagepages.css"`,
			`src="`+c.up+`../assets/bundle.js"`,
			`{"base": "`+c.up+`..", "search": "`+c.up+`../assets/search.js"}`,
			`__md_scope=new URL("`+c.up+`..",location)`,
			"<title>"+c.title+" - KestreLynx</title>",
			`<meta property="og:title" content="`+c.title+`" />`,
			`<meta property="og:image:alt" content="`+c.title+`" />`,
			`<meta property="twitter:title" content="`+c.title+`" />`,
			`<link rel="canonical" href="`+own+`">`,
			`<meta property="og:url" content="`+own+`" />`,
			`<link rel="alternate" href="`+en+`" hreflang="en">`,
			`<link rel="alternate" href="`+ja+`" hreflang="ja">`,
			`<a href="`+en+`" hreflang="en">English</a>`,
			`<a href="`+ja+`" hreflang="ja">日本語</a>`,
			`<meta property="og:image" content="`+card+`" />`,
		)
		lacks(t, c.path, page, "Shell")
	}
}

func TestContentLinks(t *testing.T) {
	f := rendered(t, 2)
	list := f.read(t, "images/index.html")
	contains(t, "list", list,
		`href="app/">app</a>`, `href="sources/"`, `href="../documentation/getting-started/"`,
		"scan 1 widely used public Docker images", "Showing 1 of 1", `data-template="Showing {n} of 1"`,
		// 3.1.0, 2.1.0, 1.1.0, 3.1.0-slim and 2.1.0-slim.
		`<td class="kl-img-n">5</td><td class="kl-img-tag">3.1.0</td>`,
	)
	img := f.read(t, "ja/images/app/index.html")
	contains(t, "image", img,
		`<a href="../">イメージ</a>`, `href="../sources/"`, `href="3.0.0/">3.0.0</a>`,
		`href="../../documentation/getting-started/"`, "Alpine 3.25.1",
		"3 系・既定の種類の最新は ", "この組み合わせで比較できる過去のタグはありません。",
	)
	// Line 1 of slim has no current tag, and lines 3 and 2 of slim no past tag.
	lacks(t, "image", img, "slim の種類の最新は")
	tagPage := f.read(t, "images/app/3.0.0/index.html")
	contains(t, "tag", tagPage,
		`<a href="../../">Images</a>`, `<a href="../">app</a>`, `href="../../sources/"`,
		`href="../../../documentation/getting-started/"`, `href="../3.1.0/">3.1.0</a>`,
		"registry.test/library/app:3.0.0", "sha256:0123456789ab…", "2026-05-06", "2026-03-04",
	)
	contains(t, "sources", f.read(t, "images/sources/index.html"), `href="https://secdb.alpinelinux.org/"`, `<a href="../">Images</a>`)
}

func TestUpgradeRows(t *testing.T) {
	c, _ := newCatalog(testImage())
	var got []string
	for _, p := range c.upgrades("") {
		got = append(got, p[0].Name+">"+p[1].Name)
	}
	if want := []string{"2.1.0>3.1.0", "1.1.0>3.1.0", "1.1.0>2.1.0"}; !slices.Equal(got, want) {
		t.Errorf("upgrades = %v, want %v", got, want)
	}
}

func TestTargets(t *testing.T) {
	c, _ := newCatalog(testImage())
	byName := map[string]data.Tag{}
	for _, tg := range c.tags {
		byName[tg.Name] = tg
	}
	for name, want := range map[string]string{
		"1.0.0":      "1.1.0:0 2.1.0:1 3.1.0:2", // same, next, newest
		"1.1.0":      "2.1.0:1 3.1.0:2",
		"2.0.0":      "2.1.0:0 3.1.0:2", // next and newest are one row
		"2.1.0":      "3.1.0:2",
		"3.0.0":      "3.1.0:0",
		"3.1.0":      "",
		"2.1.0-slim": "3.1.0-slim:2",
	} {
		var got []string
		for _, tg := range c.targets(byName[name]) {
			got = append(got, tg.tag.Name+":"+string(rune('0'+tg.kind)))
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("targets of %s = %q, want %q", name, s, want)
		}
	}
	f := rendered(t, 2)
	page := f.read(t, "images/app/1.0.0/index.html")
	contains(t, "1.0.0", page, "Latest in the same line", "Next newer line", "Newest line",
		"CVEs resolved by 1.1.0", "CVEs new in 1.1.0")
	lacks(t, "1.0.0", page, "CVEs remaining in", "CVEs in this tag")
}

func TestRowLimitAndNoTarget(t *testing.T) {
	f := rendered(t, 2)
	// 3.0.0 to 3.1.0 resolves three CVEs, keeps one and adds one.
	page := f.read(t, "images/app/3.0.0/index.html")
	resolved := part(t, page, "CVEs resolved by 3.1.0", "</section>")
	contains(t, "resolved", resolved, "CVE-2026-0001", "GHSA-bbbb-bbbb-bbbb", "1 more",
		`href="https://www.cve.org/CVERecord?id=CVE-2026-0001"`,
		`href="https://github.com/advisories/GHSA-bbbb-bbbb-bbbb"`,
		"kl-img-sev--critical", "1.2%", ">KEV<")
	lacks(t, "resolved", resolved, "TEMP-1")
	contains(t, "3.0.0", page, "CVEs remaining in 3.1.0", "CVEs new in 3.1.0")

	page = f.read(t, "ja/images/app/3.1.0/index.html")
	contains(t, "3.1.0", page, "このタグに含まれる CVE", "GHSA-aaaa-aaaa-aaaa", "CVE-2026-0009")
	lacks(t, "3.1.0", page, "更新先ごとの差", "で解消する CVE", "ほか ")

	// A tag without CVEs and without targets has no table.
	page = f.read(t, "images/app/3.1.0-slim/index.html")
	lacks(t, "3.1.0-slim", page, "CVEs in this tag", "<table")

	all := rendered(t, 3)
	page = all.read(t, "ja/images/app/3.0.0/index.html")
	contains(t, "limit 3", page, "TEMP-1", "<td class=\"kl-img-id\">TEMP-1</td>")
	lacks(t, "limit 3", page, "ほか ")
}

func TestIDLinks(t *testing.T) {
	for id, want := range map[string]string{
		"CVE-2026-12345":      "https://www.cve.org/CVERecord?id=CVE-2026-12345",
		"GHSA-2c4f-x9wq-8h7m": "https://github.com/advisories/GHSA-2c4f-x9wq-8h7m",
		"CVE-2026-1?x=/y":     "",
		"CVE-2026-1234#a":     "",
		"GHSA-aaaa/../x":      "",
		"TEMP-1":              "",
	} {
		if got := newCVERow(data.CVE{ID: id}).URL; got != want {
			t.Errorf("%s: URL = %q, want %q", id, got, want)
		}
	}
}

// The newest line of the list is the one the update targets call the newest.
func TestNewestTagOfBlockedLine(t *testing.T) {
	img := testImage()
	for i := range img.Tags {
		if img.Tags[i].Name == "3.1.0" {
			img.Tags[i].Blocked = "not allowed"
		}
	}
	c, _ := newCatalog(img)
	if row := newIndexRow(c); row.Newest != "-" {
		t.Errorf("row = %+v", row)
	}
	for _, tg := range c.tags {
		if tg.Name != "1.1.0" {
			continue
		}
		for _, to := range c.targets(tg) {
			if to.kind == newestLine {
				t.Errorf("1.1.0 has the newest line target %s", to.tag.Name)
			}
		}
	}
}

func TestEscaping(t *testing.T) {
	f := rendered(t, 10)
	page := f.read(t, "images/app/3.0.0/index.html")
	contains(t, "escaped", page, "&lt;script&gt;, a&#34;b, c &#43;4")
	lacks(t, "raw", page, "<script>, ", `a"b`)
}

func TestSitemaps(t *testing.T) {
	f := rendered(t, 2)
	for path, base := range map[string]string{
		"images/sitemap.xml":    "https://example.test/images/",
		"ja/images/sitemap.xml": "https://example.test/ja/images/",
	} {
		var m sitemap
		if err := xml.Unmarshal([]byte(f.read(t, path)), &m); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, u := range m.URLs {
			got[u.Loc] = u.LastMod
		}
		if len(got) != 11 {
			t.Errorf("%s: %d urls, want 11", path, len(got))
		}
		for loc, want := range map[string]string{
			base: "2026-05-07", base + "sources/": "2026-05-07",
			base + "app/": "2026-05-06", base + "app/3.0.0/": "2026-05-06",
		} {
			if got[loc] != want {
				t.Errorf("%s: lastmod of %s = %q, want %q", path, loc, got[loc], want)
			}
		}
	}
}

func TestErrorsWriteNothing(t *testing.T) {
	badTag := testImage()
	badTag.Tags[0].Name = "../x"
	for _, c := range []struct {
		name   string
		images map[string]data.Image
		names  []string
		frame  func(string) string // of the ja frame
		want   string
	}{
		{"no marker", nil, nil, func(s string) string { return strings.Replace(s, marker, "", 1) }, "marker"},
		{"no description", nil, nil, func(s string) string { return strings.Replace(s, `name="description"`, `name="x"`, 1) }, "description"},
		{"no config", nil, nil, func(s string) string { return strings.Replace(s, `"base"`, `"x"`, 1) }, "__config"},
		{"no scope", nil, nil, func(s string) string { return strings.Replace(s, "__md_scope", "x", 1) }, "__md_scope"},
		{"og:url", nil, nil, func(s string) string {
			return strings.Replace(s, `property="og:url" content="https://example.test/ja/images/"`, `property="og:url" content="https://example.test/ja/"`, 1)
		}, "og:url"},
		{"language link", nil, nil, func(s string) string {
			return strings.Replace(s, `<a href="https://example.test/images/" hreflang="en">`, `<a href="https://example.test/" hreflang="en">`, 1)
		}, "language links"},
		{"other translation", nil, nil, func(s string) string {
			return strings.ReplaceAll(s, `"https://example.test/images/"`, `"https://example.test/en/images/"`)
		}, "each other's translation"},
		{"single quotes", nil, nil, func(s string) string {
			return strings.Replace(s, `href="../assets/site/favicon.svg"`, `href='../assets/site/favicon.svg'`, 1)
		}, "name=\"value\""},
		{"space around the sign", nil, nil, func(s string) string {
			return strings.Replace(s, `src="../assets/bundle.js"`, `src = "../assets/bundle.js"`, 1)
		}, "name=\"value\""},
		{"upper case", nil, nil, func(s string) string {
			return strings.Replace(s, `href="../assets/site/favicon.svg"`, `HREF="../assets/site/favicon.svg"`, 1)
		}, "name=\"value\""},
		{"URL without a dot", nil, nil, func(s string) string {
			return strings.Replace(s, `href="../assets/site/favicon.svg"`, `href="assets/site/favicon.svg"`, 1)
		}, "neither absolute"},
		{"no script of its own", nil, nil, func(s string) string {
			return strings.Replace(s, `src="../assets/imagepages/imagepages.js"`, `src="../assets/other.js"`, 1)
		}, "imagepages.js"},
		{"sources", map[string]data.Image{"sources": testImage()}, []string{"sources"}, nil, "reserved"},
		{"image name", nil, []string{"../x"}, nil, "must match"},
		{"tag name", map[string]data.Image{"app": badTag}, []string{"app"}, nil, "cannot be used as a path"},
		{"no data", nil, []string{"absent"}, nil, "no image"},
		{"no images", nil, []string{}, nil, "no image"},
	} {
		images, names := c.images, c.names
		if names == nil {
			images, names = map[string]data.Image{"app": testImage()}, []string{"app"}
		}
		f := newFixture(t, images, names...)
		if c.frame != nil {
			path := filepath.Join(f.site, "ja/images/index.html")
			if err := os.WriteFile(path, []byte(c.frame(frameHTML("ja"))), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		before := f.read(t, "images/index.html")
		err := f.run(2)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
		if got := f.files(t); len(got) != 2 || f.read(t, "images/index.html") != before {
			t.Errorf("%s: site was written: %v", c.name, got)
		}
	}
}

func TestImageWithTagsWaitingIsLeftOut(t *testing.T) {
	f := newFixture(t, map[string]data.Image{"app": testImage(), "wip": testImage()}, "app", "wip")
	path := filepath.Join(f.state, "data", "index.json")
	index, err := data.ReadIndex(path)
	if err != nil {
		t.Fatal(err)
	}
	index.Images[1].Complete = false
	if err := data.WriteIndex(path, index); err != nil {
		t.Fatal(err)
	}
	if err := f.run(2); err != nil {
		t.Fatal(err)
	}
	for _, p := range f.files(t) {
		if strings.Contains(p, "/wip/") {
			t.Errorf("page of an image with tags waiting: %s", p)
		}
	}
	list := f.read(t, "images/index.html")
	contains(t, "list", list, `href="app/"`)
	lacks(t, "list", list, `href="wip/"`)

	// With no image to show the site is left as it is.
	f = newFixture(t, map[string]data.Image{"wip": testImage()}, "wip")
	index.Images = index.Images[1:]
	if err := data.WriteIndex(filepath.Join(f.state, "data", "index.json"), index); err != nil {
		t.Fatal(err)
	}
	if err := f.run(2); err == nil || !strings.Contains(err.Error(), "no image to show") || len(f.files(t)) != 2 {
		t.Errorf("err = %v, files = %v", err, f.files(t))
	}
}

func TestMissingFrameAndIndex(t *testing.T) {
	f := newFixture(t, map[string]data.Image{"app": testImage()}, "app")
	if err := os.Remove(filepath.Join(f.site, "ja/images/index.html")); err != nil {
		t.Fatal(err)
	}
	if err := f.run(2); err == nil || len(f.files(t)) != 1 {
		t.Errorf("missing frame: err = %v, files = %v", err, f.files(t))
	}
	f = newFixture(t, nil)
	if err := os.Remove(filepath.Join(f.state, "data", "index.json")); err != nil {
		t.Fatal(err)
	}
	if err := f.run(2); err == nil || !strings.Contains(err.Error(), "index") {
		t.Errorf("missing index: err = %v", err)
	}
}
