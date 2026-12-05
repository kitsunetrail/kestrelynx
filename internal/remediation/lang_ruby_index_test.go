package remediation

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func readIndexFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ruby", "info", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func indexRow(t *testing.T, rows []GemIndexRow, version, platform string) GemIndexRow {
	t.Helper()
	for _, r := range rows {
		if r.Version == version && r.Platform == platform && !r.ContentAddressed {
			return r
		}
	}
	t.Fatalf("no row %s %q", version, platform)
	return GemIndexRow{}
}

// Files of the compact index read on 2026-12-04, with the rows of the
// versions the tests use kept.
func TestParseGemIndexRealFiles(t *testing.T) {
	for name, wantRows := range map[string]int{"rack": 187, "json": 94, "activesupport": 19, "nokogiri": 99, "grpc": 99, "bundler": 25} {
		rows, err := parseGemIndex(readIndexFixture(t, name), name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(rows) != wantRows {
			t.Errorf("%s: %d rows, want %d", name, len(rows), wantRows)
		}
		for _, r := range rows {
			if r.ContentAddressed {
				t.Errorf("%s: %s is content-addressed; none was found in the real files", name, r.Version)
			}
			if r.Checksum == "" || !r.CreatedOK {
				t.Errorf("%s: %s %q has checksum %q, created %v", name, r.Version, r.Platform, r.Checksum, r.CreatedOK)
			}
		}
	}
	rows, _ := parseGemIndex(readIndexFixture(t, "activesupport"), "activesupport")
	as := indexRow(t, rows, "8.0.5", "")
	if len(as.Deps) != 12 || as.Deps[3].Name != "concurrent-ruby" || strings.Join(as.Deps[3].Reqs, "|") != ">= 1.3.1|~> 1.0" || strings.Join(as.Ruby, "|") != ">= 3.2.0" || as.RubyGems != nil {
		t.Errorf("activesupport 8.0.5 = %+v", as)
	}
	if as.Checksum != "37f213ff6a37cf3fadfa1a28c1a9678e2cb73b59bb9ebd0eeeca653cccadcb23" || !as.CreatedAt.Equal(time.Date(2026, 3, 24, 20, 20, 30, 0, time.UTC)) {
		t.Errorf("activesupport 8.0.5: checksum %s created %v", as.Checksum, as.CreatedAt)
	}
	rows, _ = parseGemIndex(readIndexFixture(t, "bundler"), "bundler")
	b := indexRow(t, rows, "2.6.9", "")
	if b.Deps != nil || strings.Join(b.Ruby, "|") != ">= 3.1.0" || strings.Join(b.RubyGems, "|") != ">= 3.3.3" {
		t.Errorf("bundler 2.6.9 = %+v", b)
	}
	rows, _ = parseGemIndex(readIndexFixture(t, "nokogiri"), "nokogiri")
	n := indexRow(t, rows, "1.19.5", "aarch64-linux-gnu")
	if strings.Join(n.Ruby, "|") != "< 4.1.dev|>= 3.2" || strings.Join(n.RubyGems, "|") != ">= 3.3.22" || len(n.Deps) != 1 || n.Deps[0].Name != "racc" {
		t.Errorf("nokogiri platform row = %+v", n)
	}
	// A row with the ruby platform next to the platform rows of one version.
	indexRow(t, rows, "1.19.5", "")
	rows, _ = parseGemIndex(readIndexFixture(t, "grpc"), "grpc")
	// The platform starts at the first "-" after the version, which may have a pre-release in it.
	indexRow(t, rows, "1.83.0.pre1", "x86_64-linux-musl")
	indexRow(t, rows, "1.83.0", "x64-mingw-ucrt")
	g := indexRow(t, rows, "1.83.0", "x86_64-linux-gnu")
	if len(g.Deps) != 2 || strings.Join(g.Deps[1].Reqs, "|") != "< 5.0|>= 3.25" {
		t.Errorf("grpc 1.83.0 = %+v", g)
	}
}

func TestParseGemIndexRefusals(t *testing.T) {
	sum := strings.Repeat("a", 64)
	good := "1.0.0 |checksum:" + sum + ",created_at:2026-11-02T03:39:38Z\n"
	for name, body := range map[string]string{
		"no header":            good,
		"header only":          "---\n",
		"wrong header":         "--\n" + good,
		"no final newline":     "---\n" + strings.TrimSuffix(good, "\n"),
		"empty line":           "---\n" + good + "\n" + good,
		"no bar":               "---\n1.0.0 checksum:" + sum + "\n",
		"no space":             "---\n1.0.0|checksum:" + sum + "\n",
		"bad version":          "---\n1..0 |checksum:" + sum + "\n",
		"version with letter":  "---\nx1.0 |checksum:" + sum + "\n",
		"version with quote":   "---\n1.0' |checksum:" + sum + "\n",
		"empty platform":       "---\n1.0.0- |checksum:" + sum + "\n",
		"uppercase platform":   "---\n1.0.0-Java |checksum:" + sum + "\n",
		"quote in platform":    "---\n1.0.0-ja'va |checksum:" + sum + "\n",
		"duplicate":            "---\n" + good + good,
		"duplicate platform":   "---\n1.0.0-java |checksum:" + sum + "\n1.0.0-java |checksum:" + sum + "\n",
		"bad checksum":         "---\n1.0.0 |checksum:xyz\n",
		"short checksum":       "---\n1.0.0 |checksum:" + sum[1:] + "\n",
		"upper checksum":       "---\n1.0.0 |checksum:" + strings.ToUpper(sum) + "\n",
		"property twice":       "---\n1.0.0 |checksum:" + sum + ",checksum:" + sum + "\n",
		"property without key": "---\n1.0.0 |:x\n",
		"property no colon":    "---\n1.0.0 |checksum\n",
		"bad ruby requirement": "---\n1.0.0 |ruby:>=3\n",
		"bad dependency name":  "---\n1.0.0 a'b:>= 1|checksum:" + sum + "\n",
		"dependency no colon":  "---\n1.0.0 rack|checksum:" + sum + "\n",
		"bad dependency req":   "---\n1.0.0 rack:~>1|checksum:" + sum + "\n",
		"non-ASCII":            "---\n1.0.0 |checksum:" + sum + ",x:\u00e9\n",
		"tab":                  "---\n1.0.0 |checksum:" + sum + ",x:\t\n",
		"bad content address":  "---\n1.0.0-a'b |checksum:" + sum + ",platform:ruby\n",
		"bad platform value":   "---\n1.0.0-abcd1234 |platform:Ruby\n",
		"unknown property":     "---\n1.0.0 |future:thing\n",
		"space before key":     "---\n1.0.0 |checksum:" + sum + ", ruby:>= 4.0\n",
		"space after value":    "---\n1.0.0 |checksum:" + sum + ",ruby:>= 4.0 \n",
		"leading space in row": "---\n1.0.0 | ruby:>= 4.0\n",
		"empty field":          "---\n1.0.0 |checksum:" + sum + ",\n",
		"empty field between":  "---\n1.0.0 |checksum:" + sum + ",,ruby:>= 3\n",
		"empty value key":      "---\n1.0.0 |checksum:" + sum + ",x\n",
		"empty ruby value":     "---\n1.0.0 |checksum:" + sum + ",ruby:\n",
		"empty rubygems value": "---\n1.0.0 |rubygems:,checksum:" + sum + "\n",
		"upper-case key":       "---\n1.0.0 |Checksum:" + sum + "\n",
	} {
		if rows, err := parseGemIndex([]byte(body), "x"); err == nil {
			t.Errorf("%s: accepted %d rows", name, len(rows))
		}
	}
	// A missing time or checksum does not refuse the file.
	rows, err := parseGemIndex([]byte("---\n1.0.0 |ruby:>= 1\n1.1.0 |checksum:"+sum+",created_at:garbage\n1.2.0 |created_at:2026-11-02T03:39:38+09:00\n"), "x")
	if err != nil || len(rows) != 3 || rows[0].Checksum != "" || rows[0].CreatedOK || rows[1].CreatedOK || rows[2].CreatedOK {
		t.Errorf("lenient file: %+v %v", rows, err)
	}
	// An empty properties part is fine.
	if _, err := parseGemIndex([]byte("---\n1.0.0 |\n"), "x"); err != nil {
		t.Errorf("no properties: %v", err)
	}
}

// Content-addressed rows are written from the description of the index: the
// name carries a content address and the platform is a property. No such row
// was found in the real files read, so the shape is an assumption.
func TestParseGemIndexContentAddressedRows(t *testing.T) {
	sum := strings.Repeat("b", 64)
	body := "---\n" +
		"0.4.4 |checksum:" + sum + "\n" +
		"0.4.4-aarch64-linux |checksum:" + sum + "\n" +
		"0.4.4-987027c9 |checksum:" + sum + ",platform:aarch64-linux\n" +
		"0.4.4-12345678 |checksum:" + sum + ",platform:aarch64-linux\n"
	rows, err := parseGemIndex([]byte(body), "rubydex")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0].ContentAddressed || rows[1].ContentAddressed || !rows[2].ContentAddressed || !rows[3].ContentAddressed {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[2].Platform != "aarch64-linux" || rows[2].Version != "0.4.4" {
		t.Errorf("row = %+v", rows[2])
	}
	// The same address twice is a repeat.
	if _, err := parseGemIndex([]byte(body+"0.4.4-12345678 |checksum:"+sum+",platform:ruby\n"), "rubydex"); err == nil {
		t.Error("a repeated content address was accepted")
	}
}

func TestGemIndexClient(t *testing.T) {
	file := readIndexFixture(t, "rack")
	var hits int32
	var gotUA, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		gotUA, gotPath = r.Header.Get("User-Agent"), r.URL.Path
		switch r.URL.Path {
		case "/info/rack":
			w.Write(file)
		case "/info/gone":
			w.WriteHeader(http.StatusGone)
		case "/info/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/info/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/info/garbage":
			w.Write([]byte("<html>\n"))
		case "/info/moved":
			http.Redirect(w, r, "/info/rack", http.StatusMovedPermanently)
		case "/info/elsewhere":
			http.Redirect(w, r, "http://other.invalid/info/rack", http.StatusFound)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c := &GemIndexClient{BaseURL: srv.URL + "/"}
	ctx := context.Background()

	rows, n, err := c.Info(ctx, "rack", 0)
	if err != nil || len(rows) != 187 || n != int64(len(file)) {
		t.Fatalf("rack: %d rows, %d bytes, %v", len(rows), n, err)
	}
	if gotUA != "kestrelynx" || gotPath != "/info/rack" {
		t.Errorf("request: %q %q", gotUA, gotPath)
	}
	for _, name := range []string{"missing", "gone"} {
		if _, _, err := c.Info(ctx, name, 0); !errors.Is(err, ErrReleaseNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := c.Info(ctx, "broken", 0); err == nil || errors.Is(err, ErrReleaseNotFound) {
		t.Errorf("a server error: %v", err)
	}
	if _, _, err := c.Info(ctx, "garbage", 0); err == nil {
		t.Error("a page that is not an index file was accepted")
	}
	// No redirect is followed, on the host or off it.
	for _, name := range []string{"moved", "elsewhere"} {
		if rows, _, err := c.Info(ctx, name, 0); err == nil || !strings.Contains(err.Error(), "refused") || len(rows) != 0 {
			t.Errorf("redirect %s: %d %v", name, len(rows), err)
		}
	}
	// The size bound.
	if _, n, err := c.Info(ctx, "rack", int64(len(file))-1); !errors.Is(err, errGemIndexOverLimit) || n != int64(len(file)) {
		t.Errorf("over the limit: %d %v", n, err)
	}
	if _, _, err := c.Info(ctx, "rack", int64(len(file))); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	// Names that are not gem names are not looked up at all.
	before := atomic.LoadInt32(&hits)
	for _, name := range []string{"", "../x", "a/b", "a b", "a?b", "-x", ".x", "a\u00e9", "a'b", "a#b", "a%2fb", strings.Repeat("a", 129), "a\nb"} {
		if _, _, err := c.Info(ctx, name, 0); err == nil {
			t.Errorf("%q was looked up", name)
		}
	}
	if atomic.LoadInt32(&hits) != before {
		t.Error("a request was made for a bad name")
	}
	// The default base is the real index.
	if (&GemIndexClient{}).base() != "https://index.rubygems.org" {
		t.Error("default base")
	}
}

func TestGemIndexClientYanks(t *testing.T) {
	list := "created_at: 2026-12-05T00:00:00+00:00\n---\n" +
		"rack 3.2.7,3.2.8,-3.2.6,3.2.9 aaaa\n" +
		"nokogiri 1.19.7,1.19.7-x86_64-linux-gnu,-1.19.6,-1.19.6_x86_64-linux-gnu,-1.19.5_java bbbb\n" +
		"other 1.0.0,-1.0.0 cccc\n" +
		"rack -3.2.5,-3.2.6 dddd\n" +
		"clean 1.0.0 eeee\n"
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		switch r.URL.Path {
		case "/versions":
			w.Write([]byte(list))
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c := &GemIndexClient{BaseURL: srv.URL}
	ctx := context.Background()
	got, n, err := c.Yanks(ctx, []string{"rack", "nokogiri", "clean", "absent"}, 0)
	if err != nil || n != int64(len(list)) {
		t.Fatalf("yanks: %d bytes, %v", n, err)
	}
	if len(got) != 2 || len(got["rack"]) != 2 || len(got["nokogiri"]) != 3 {
		t.Fatalf("yanks = %+v", got)
	}
	// A withdrawal written on two lines is one.
	if y := got["rack"]; y[0] != (GemYank{"3.2.6", ""}) || y[1] != (GemYank{"3.2.5", ""}) {
		t.Errorf("rack yanks = %+v", y)
	}
	if y := got["nokogiri"]; y[0] != (GemYank{"1.19.6", ""}) || y[1] != (GemYank{"1.19.6", "x86_64-linux-gnu"}) || y[2] != (GemYank{"1.19.5", "java"}) {
		t.Errorf("nokogiri yanks = %+v", y)
	}
	if _, has := got["other"]; has {
		t.Error("a gem that was not asked for was kept")
	}
	// The size bound.
	if _, _, err := c.Yanks(ctx, []string{"rack"}, int64(len(list))-1); !errors.Is(err, errGemIndexOverLimit) {
		t.Errorf("over the limit: %v", err)
	}
	if _, _, err := c.Yanks(ctx, []string{"rack"}, int64(len(list))); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	// Names that are not gem names are not looked up.
	before := atomic.LoadInt32(&hits)
	if _, _, err := c.Yanks(ctx, []string{"a b"}, 0); err == nil || atomic.LoadInt32(&hits) != before {
		t.Error("a bad name was looked up")
	}
}

func TestGemIndexClientYanksRefusesWhatItDoesNotRead(t *testing.T) {
	for name, list := range map[string]string{
		"no header line":           "rack 1.0.0 aaaa\n",
		"a bad version":            "---\nrack 1.0.0,-x.y aaaa\n",
		"a bad platform":           "---\nrack -1.0.0_X@ aaaa\n",
		"a platform named ruby":    "---\nrack -1.0.0_ruby aaaa\n",
		"no checksum":              "---\nrack 1.0.0\n",
		"a space in the checksum":  "---\nrack 1.0.0 aa bb\n",
		"no final newline":         "---\nrack 1.0.0 aaaa",
		"an unrelated line broken": "---\nbroken\nrack 1.0.0 aaaa\n",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(list)) }))
		_, _, err := (&GemIndexClient{BaseURL: srv.URL}).Yanks(context.Background(), []string{"rack"}, 0)
		srv.Close()
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A line of a gem that was not asked for is not read, whatever it holds.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("---\nother -x@y!\nrack -1.0.0 aaaa\n"))
	}))
	defer srv.Close()
	got, _, err := (&GemIndexClient{BaseURL: srv.URL}).Yanks(context.Background(), []string{"rack"}, 0)
	if err != nil || len(got["rack"]) != 1 {
		t.Errorf("an unrelated line: %v %+v", err, got)
	}
	// A server error and a redirect.
	for _, h := range []http.HandlerFunc{
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://other.invalid/versions", http.StatusFound)
		},
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
	} {
		srv := httptest.NewServer(h)
		_, _, err := (&GemIndexClient{BaseURL: srv.URL}).Yanks(context.Background(), []string{"rack"}, 0)
		srv.Close()
		if err == nil {
			t.Error("a bad answer was accepted")
		}
	}
}

// A line longer than the buffer is read whole when the gem is asked for and
// skipped to its end when not.
func TestGemIndexClientYanksLongLines(t *testing.T) {
	var long strings.Builder
	for i := 0; i < 200000; i++ {
		long.WriteString("1.0." + strings.Repeat("1", 2) + ",")
	}
	long.WriteString("-9.9.9")
	list := "---\nbig " + long.String() + " aaaa\nrack -1.0.0 bbbb\nbig2 " + long.String() + " cccc\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(list)) }))
	defer srv.Close()
	c := &GemIndexClient{BaseURL: srv.URL}
	got, _, err := c.Yanks(context.Background(), []string{"rack", "big2"}, 0)
	if err != nil || len(got["rack"]) != 1 || len(got["big2"]) != 1 || got["big2"][0].Version != "9.9.9" {
		t.Errorf("long lines: %v %v", err, got)
	}
	if _, _, err := c.Yanks(context.Background(), []string{"nothing"}, 0); err != nil {
		t.Errorf("skipping long lines: %v", err)
	}
}

func TestGemIndexClientYanksLineOverItsLimit(t *testing.T) {
	big := strings.Repeat("1.0.1,", maxGemVersionsLine/6+10)
	list := "---\nbig " + big + "1.0.2 aaaa\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(list)) }))
	defer srv.Close()
	_, _, err := (&GemIndexClient{BaseURL: srv.URL}).Yanks(context.Background(), []string{"big"}, 0)
	if !errors.Is(err, errGemIndexOverLimit) {
		t.Errorf("err = %v", err)
	}
}
