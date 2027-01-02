package scan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/intel"
	imagekind "github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/tags"
)

type fakeRegistry struct {
	list registry.TagList
	// limited makes every Resolve fail for the request rate.
	limited bool
	// limitAfter, when set, makes Resolve fail for the request rate after
	// that many calls.
	limitAfter int
	resolves   int
	// moved maps a tag to the hex digit its content's digest is made of now.
	moved map[string]string
}

func (f *fakeRegistry) ListTags(_ context.Context, repo string) (registry.TagList, error) {
	if strings.HasSuffix(repo, "broken") {
		return registry.TagList{}, errors.New("registry down\nsecond line")
	}
	return f.list, nil
}

func (f *fakeRegistry) Resolve(_ context.Context, _, tag string, p imagekind.Platform) (registry.Resolution, error) {
	if p.OS != "linux" || p.Architecture != "amd64" {
		return registry.Resolution{}, errors.New("wrong platform")
	}
	f.resolves++
	if f.limited || f.limitAfter > 0 && f.resolves > f.limitAfter {
		return registry.Resolution{}, &registry.RateLimitedError{}
	}
	if to, ok := f.moved[tag]; ok {
		tag = to
	}
	return registry.Resolution{ManifestDigest: "sha256:" + strings.Repeat(tag, 64)}, nil
}

type fakeTrivy struct {
	dbErr, scanErr error
	fetched, scans int
	report         string
}

func (f *fakeTrivy) DownloadDB(context.Context) error { return f.dbErr }
func (f *fakeTrivy) Version(context.Context) (string, time.Time, error) {
	return "0.71.2", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), nil
}
func (f *fakeTrivy) ImageMetadata(context.Context, string) ([]byte, error) {
	f.fetched++
	return []byte(`{"ImageConfig":{"created":"2026-01-01T00:00:00Z","os":"linux","architecture":"amd64"}}`), nil
}
func (f *fakeTrivy) ImageSBOM(context.Context, string) ([]byte, error) { return []byte(`{}`), nil }
func (f *fakeTrivy) ScanSBOM(_ context.Context, path string) ([]byte, error) {
	f.scans++
	if b, err := os.ReadFile(path); err != nil || string(b) != `{}` {
		return nil, errors.New("SBOM not extracted")
	}
	return []byte(f.report), f.scanErr
}

type fakeIntel struct {
	calls int
	stale bool
}

func (f *fakeIntel) Lookup(_ context.Context, ids []string) (map[string]intel.Enrichment, intel.Freshness, error) {
	f.calls++
	return map[string]intel.Enrichment{"CVE-1": {KEV: true}}, intel.Freshness{KEVOK: true, EPSSOK: !f.stale}, nil
}

const report = `{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.25.1"}},"Results":[{"Class":"os-pkgs","Type":"alpine","Packages":[{"Name":"a","Version":"1"}],"Vulnerabilities":[
 {"VulnerabilityID":"CVE-1","PkgName":"a","Severity":"HIGH","DataSource":{"ID":"alpine"}}]}]}`

func newRunner(t *testing.T) (*Runner, *fakeTrivy, *bytes.Buffer) {
	t.Helper()
	tr := &fakeTrivy{report: report}
	out := &bytes.Buffer{}
	return &Runner{
		Config:   config.Config{PastTags: 1, AllowedSources: []string{"alpine"}},
		State:    t.TempDir(),
		Registry: &fakeRegistry{list: registry.TagList{Tags: []string{"a", "b"}}},
		Library:  func(context.Context, string) ([]byte, error) { return nil, nil },
		Select: func([]byte, []string, int) (tags.Selection, error) {
			return tags.Selection{Series: []string{"1"}, Variants: []string{""}, Tags: []tags.Tag{
				{Name: "a", Current: true}, {Name: "b"},
			}}, nil
		},
		Trivy: tr,
		Intel: &fakeIntel{},
		Now:   func() time.Time { return time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC) },
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Out:   out,
	}, tr, out
}

var (
	good   = config.Image{Name: "good", Source: "r/good", Library: "good"}
	broken = config.Image{Name: "broken", Source: "r/broken", Library: "broken"}
	other  = config.Image{Name: "other", Source: "r/other", Library: "other"}
)

func read(t *testing.T, r *Runner) (data.Index, data.Image) {
	t.Helper()
	idx, err := data.ReadIndex(filepath.Join(r.State, "data", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := data.ReadImage(filepath.Join(r.State, "data", "good.json"))
	if err != nil {
		t.Fatal(err)
	}
	return idx, img
}

func TestRunWritesResultsAndKeepsFailedImage(t *testing.T) {
	r, _, out := newRunner(t)
	old := data.Image{Name: "broken", EvaluatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	oldPath := filepath.Join(r.State, "data", "broken.json")
	if err := data.WriteImage(oldPath, old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(oldPath)

	if err := r.Run(context.Background(), []config.Image{broken, good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(oldPath); !bytes.Equal(before, after) {
		t.Error("the failed image's file changed")
	}
	idx, img := read(t, r)
	b, g := idx.Images[0], idx.Images[1]
	if b.OK || b.Error == "" || !b.EvaluatedAt.Equal(old.EvaluatedAt) || !g.OK || g.Error != "" || g.Pending != 0 {
		t.Errorf("index = %+v", idx.Images)
	}
	if len(img.Tags) != 2 || img.Tags[0].Counts.High != 1 || !img.Tags[1].CVEs[0].KEV ||
		img.Tags[0].Created != "2026-01-01T00:00:00Z" || r.Intel.(*fakeIntel).calls != 1 {
		t.Errorf("image = %+v", img)
	}
	if want := "::warning::image broken: list tags: registry down%0Asecond line\n"; out.String() != want {
		t.Errorf("out = %q", out.String())
	}
	if tmp, _ := os.ReadDir(filepath.Join(r.State, "cache", "tmp")); len(tmp) != 0 {
		t.Errorf("temp files left: %v", tmp)
	}
}

func TestRunPendingTags(t *testing.T) {
	r, tr, _ := newRunner(t)
	if err := r.Run(context.Background(), []config.Image{good}, nil, 1); err != nil {
		t.Fatal(err)
	}
	idx, img := read(t, r)
	if idx.Images[0].Pending != 1 || len(img.Tags) != 1 || tr.fetched != 1 {
		t.Errorf("index = %+v, tags = %d, fetched = %d", idx.Images, len(img.Tags), tr.fetched)
	}
}

func TestRunMarksImageComplete(t *testing.T) {
	r, _, _ := newRunner(t)
	run := func(newDigests int) data.IndexImage {
		t.Helper()
		if err := r.Run(context.Background(), []config.Image{good}, nil, newDigests); err != nil {
			t.Fatal(err)
		}
		idx, _ := read(t, r)
		return idx.Images[0]
	}
	if e := run(1); e.Pending != 1 || e.Complete {
		t.Errorf("with a tag waiting: %+v", e)
	}
	if e := run(1); e.Pending != 0 || !e.Complete {
		t.Errorf("with every tag evaluated: %+v", e)
	}

	// A tag that appears later waits for its content; the image stays shown.
	r.Registry = &fakeRegistry{list: registry.TagList{Tags: []string{"a", "b", "c"}}}
	r.Select = func([]byte, []string, int) (tags.Selection, error) {
		return tags.Selection{Series: []string{"1"}, Variants: []string{""}, Tags: []tags.Tag{
			{Name: "a", Current: true}, {Name: "b"}, {Name: "c"},
		}}, nil
	}
	if e := run(0); e.Pending != 1 || !e.Complete {
		t.Errorf("with a new tag waiting: %+v", e)
	}

	// So does an image that a run could not evaluate.
	r.Registry = &fakeRegistry{limited: true}
	if err := r.Run(context.Background(), []config.Image{good, other}, nil, 1); err == nil {
		t.Fatal("no error from a run that evaluated nothing")
	}
	idx, _ := read(t, r)
	if g, o := idx.Images[0], idx.Images[1]; g.OK || !g.Complete || o.Complete {
		t.Errorf("after a failed run: %+v", idx.Images)
	}
}

func TestRunBlockedTag(t *testing.T) {
	r, _, out := newRunner(t)
	r.Config.AllowedSources = nil
	if err := r.Run(context.Background(), []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	_, img := read(t, r)
	tag := img.Tags[0]
	if tag.Blocked != "data sources not allowed: alpine" || tag.Counts != (data.Counts{}) || len(tag.CVEs) != 0 || tag.Digest == "" || tag.Name != "a" {
		t.Errorf("tag = %+v", tag)
	}
	if strings.Count(out.String(), "::warning::") != 2 {
		t.Errorf("out = %q", out.String())
	}
}

func TestRunFails(t *testing.T) {
	cases := map[string]func(*Runner, *fakeTrivy){
		"setup":          func(_ *Runner, tr *fakeTrivy) { tr.dbErr = errors.New("no db") },
		"evaluations":    func(_ *Runner, tr *fakeTrivy) { tr.scanErr = errors.New("scan") },
		"truncated list": func(r *Runner, _ *fakeTrivy) { r.Registry = &fakeRegistry{list: registry.TagList{Truncated: true}} },
		"stale intel":    func(r *Runner, _ *fakeTrivy) { r.Intel = &fakeIntel{stale: true} },
		"advisories": func(r *Runner, _ *fakeTrivy) {
			r.Refreshers = map[string]Refresher{"nodejs": failingRefresher{}}
		},
	}
	for name, breakIt := range cases {
		r, tr, _ := newRunner(t)
		breakIt(r, tr)
		if err := r.Run(context.Background(), []config.Image{good}, nil, 10); err == nil {
			t.Errorf("%s: want an error", name)
		}
		if _, err := os.Stat(filepath.Join(r.State, "data", "good.json")); !os.IsNotExist(err) {
			t.Errorf("%s: data file written", name)
		}
	}
}

type failingRefresher struct{}

func (failingRefresher) Refresh(context.Context) error { return errors.New("no advisories") }

func TestRunKeepsResultsWhenTheRegistryListIsShort(t *testing.T) {
	r, _, _ := newRunner(t)
	ctx := context.Background()
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.State, "data", "good.json")
	before, _ := os.ReadFile(path)
	r.Registry.(*fakeRegistry).list = registry.TagList{}
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err == nil {
		t.Error("want an error")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the results changed")
	}
	if files, _ := os.ReadDir(filepath.Join(r.State, "inventory", "good")); len(files) != 4 {
		t.Errorf("stored files = %d", len(files))
	}
}

func TestRunRefusesAListWithoutATagOfThePreviousResults(t *testing.T) {
	r, _, _ := newRunner(t)
	reg := r.Registry.(*fakeRegistry)
	ctx := context.Background()
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.State, "data", "good.json")
	before, _ := os.ReadFile(path)

	reg.list = registry.TagList{Tags: []string{"a"}}
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err == nil {
		t.Error("want an error")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the results changed")
	}
	if files, _ := os.ReadDir(filepath.Join(r.State, "inventory", "good")); len(files) != 4 {
		t.Errorf("stored files = %d", len(files))
	}
}

func TestRunKeepsResultsWhenStoredContentIsLost(t *testing.T) {
	for _, suffix := range []string{".cdx.json.gz", ".meta.json"} {
		r, _, _ := newRunner(t)
		ctx := context.Background()
		if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(r.State, "data", "good.json")
		before, _ := os.ReadFile(path)
		lost := filepath.Join(r.State, "inventory", "good", strings.Repeat("b", 64)+suffix)
		if err := os.Remove(lost); err != nil {
			t.Fatal(err)
		}
		if err := r.Run(ctx, []config.Image{good}, nil, 0); err == nil {
			t.Errorf("%s: want an error", suffix)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Errorf("%s: the results changed", suffix)
		}
		// Fetching the content again repairs the state.
		if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
			t.Errorf("%s: %v", suffix, err)
		}
	}
}

func TestRunStopsOnUnreadableState(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"good.json", "index.json"} {
		r, _, _ := newRunner(t)
		if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(r.State, "data", name)
		if err := os.WriteFile(path, []byte("{broken"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Run(ctx, []config.Image{good}, nil, 10); err == nil {
			t.Errorf("%s: want an error", name)
		}
		if b, _ := os.ReadFile(path); string(b) != "{broken" {
			t.Errorf("%s was replaced", name)
		}
		if files, _ := os.ReadDir(filepath.Join(r.State, "inventory", "good")); len(files) != 4 {
			t.Errorf("%s: stored files = %d", name, len(files))
		}
	}
}

func TestRunAsksNothingMoreOnceRateLimited(t *testing.T) {
	r, _, out := newRunner(t)
	reg := r.Registry.(*fakeRegistry)
	ctx := context.Background()
	if err := r.Run(ctx, []config.Image{good, other}, nil, 10); err != nil {
		t.Fatal(err)
	}
	reg.limited, reg.resolves = true, 0
	out.Reset()
	if err := r.Run(ctx, []config.Image{good, other}, nil, 10); err != nil {
		t.Fatal(err)
	}
	// One warning for the limit and one for the image that was not asked about.
	if reg.resolves != 1 || strings.Count(out.String(), "::warning::") != 2 {
		t.Errorf("resolves = %d, out = %q", reg.resolves, out.String())
	}
	// The stored contents stand in for the answers that did not come.
	for _, image := range []string{"good", "other"} {
		if names := tagNames(t, r, image); len(names) != 2 {
			t.Errorf("%s has tags %q", image, names)
		}
	}
}

func TestRunKeepsStoredContentOfTagsItCouldNotAskAbout(t *testing.T) {
	r, tr, _ := newRunner(t)
	if err := r.Run(context.Background(), []config.Image{good}, []string{"good"}, 10); err != nil {
		t.Fatal(err)
	}
	// The results are gone and the registry answers for the first tag only.
	if err := os.Remove(filepath.Join(r.State, "data", "good.json")); err != nil {
		t.Fatal(err)
	}
	reg := r.Registry.(*fakeRegistry)
	reg.resolves, reg.limitAfter = 0, 1
	if err := r.Run(context.Background(), []config.Image{good}, []string{"good"}, 10); err != nil {
		t.Fatal(err)
	}
	idx, img := read(t, r)
	if !idx.Images[0].OK || idx.Images[0].Pending != 1 || len(img.Tags) != 1 {
		t.Fatalf("index %+v, tags %d", idx.Images[0], len(img.Tags))
	}
	// The next run finds the content of the other tag still stored.
	reg.limitAfter = 0
	fetched := tr.fetched
	if err := r.Run(context.Background(), []config.Image{good}, []string{"good"}, 10); err != nil {
		t.Fatal(err)
	}
	if _, img := read(t, r); len(img.Tags) != 2 || tr.fetched != fetched {
		t.Fatalf("tags %d, fetched %d more", len(img.Tags), tr.fetched-fetched)
	}
}

func TestRunAsksAboutAPastTagOnceInAWhile(t *testing.T) {
	r, _, _ := newRunner(t)
	reg := r.Registry.(*fakeRegistry)
	ctx := context.Background()
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	// Every run asks about the current tag; the past tag comes up once in
	// recheckDays days.
	start := r.Now()
	reg.resolves = 0
	for d := 0; d < recheckDays; d++ {
		now := start.AddDate(0, 0, d)
		r.Now = func() time.Time { return now }
		if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
			t.Fatal(err)
		}
	}
	if reg.resolves != recheckDays+1 {
		t.Errorf("resolves = %d, want %d", reg.resolves, recheckDays+1)
	}
	if names := tagNames(t, r, "good"); len(names) != 2 {
		t.Errorf("tags = %q", names)
	}
}

func TestRunStopsFetchingWhenTheTimeIsUp(t *testing.T) {
	r, tr, _ := newRunner(t)
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { now = now.Add(time.Minute); return now }
	r.FetchTime = 90 * time.Second
	if err := r.Run(context.Background(), []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	if idx, _ := read(t, r); tr.fetched != 1 || idx.Images[0].Pending != 1 {
		t.Errorf("fetched = %d, index = %+v", tr.fetched, idx.Images)
	}
}

func tagNames(t *testing.T, r *Runner, image string) []string {
	t.Helper()
	img, err := data.ReadImage(filepath.Join(r.State, "data", image+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tag := range img.Tags {
		names = append(names, tag.Name)
	}
	return names
}

func TestRunFetchesCurrentTagsOfEveryImageFirst(t *testing.T) {
	r, tr, _ := newRunner(t)
	if err := r.Run(context.Background(), []config.Image{good, other}, nil, 2); err != nil {
		t.Fatal(err)
	}
	for _, image := range []string{"good", "other"} {
		if names := tagNames(t, r, image); len(names) != 1 || names[0] != "a" {
			t.Errorf("%s has tags %q, want the current tag only", image, names)
		}
	}
	if tr.fetched != 2 {
		t.Errorf("fetched = %d", tr.fetched)
	}
}

func TestRunKeepsStoredContentUntilTheNewOneIsStored(t *testing.T) {
	r, _, _ := newRunner(t)
	reg := r.Registry.(*fakeRegistry)
	ctx := context.Background()
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	oldDigest := "sha256:" + strings.Repeat("a", 64)
	newDigest := "sha256:" + strings.Repeat("c", 64)
	store := filepath.Join(r.State, "inventory", "good")

	// The tag moved and the run may not fetch: the old content stays in use.
	reg.moved = map[string]string{"a": "c"}
	if err := r.Run(ctx, []config.Image{good}, nil, 0); err != nil {
		t.Fatal(err)
	}
	idx, img := read(t, r)
	if idx.Images[0].Pending != 0 || len(img.Tags) != 2 || img.Tags[0].Digest != oldDigest {
		t.Errorf("index = %+v, tags = %+v", idx.Images, img.Tags)
	}

	// Once the new content is stored it is used and the old one is removed.
	if err := r.Run(ctx, []config.Image{good}, nil, 10); err != nil {
		t.Fatal(err)
	}
	_, img = read(t, r)
	if img.Tags[0].Digest != newDigest {
		t.Errorf("digest = %s", img.Tags[0].Digest)
	}
	files, _ := os.ReadDir(store)
	var names []string
	for _, f := range files {
		names = append(names, f.Name())
	}
	if len(names) != 4 || slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, strings.Repeat("a", 64)) }) {
		t.Errorf("stored files = %q", names)
	}
}

func TestRunKeepsSummaryOfImagesItDoesNotProcess(t *testing.T) {
	r, _, _ := newRunner(t)
	ctx := context.Background()
	keep := []string{"good", "other"}
	if err := r.Run(ctx, []config.Image{good, other}, keep, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.Run(ctx, []config.Image{good}, keep[:1], 10); err != nil {
		t.Fatal(err)
	}
	if idx, _ := read(t, r); len(idx.Images) != 1 {
		t.Errorf("an image that is not kept stays: %+v", idx.Images)
	}
	if err := r.Run(ctx, []config.Image{good, other}, keep, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.Run(ctx, []config.Image{good}, keep, 10); err != nil {
		t.Fatal(err)
	}
	idx, _ := read(t, r)
	if len(idx.Images) != 2 || !idx.Images[0].OK || idx.Images[1].Name != "other" || idx.Images[1].OK || idx.Images[1].EvaluatedAt.IsZero() {
		t.Errorf("index = %+v", idx.Images)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchLibrary(t *testing.T) {
	status, size := 200, 10
	fetch := FetchLibrary(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != libraryBaseURL+"nginx" {
			t.Errorf("url = %s", r.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", size)))}, nil
	})})
	if b, err := fetch(context.Background(), "nginx"); err != nil || len(b) != 10 {
		t.Errorf("got %d %v", len(b), err)
	}
	size = maxLibraryBytes + 1
	if _, err := fetch(context.Background(), "nginx"); err == nil {
		t.Error("want a size error")
	}
	status, size = 404, 0
	if _, err := fetch(context.Background(), "nginx"); err == nil {
		t.Error("want a status error")
	}
}
