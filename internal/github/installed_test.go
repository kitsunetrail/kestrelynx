package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	instDefaultToken = "inst-default-credential"
	instAcmeToken    = "inst-acme-credential"
)

func instRepoJSON(id int, owner, name string, pushed string) string {
	p := "null"
	if pushed != "" {
		p = `"` + pushed + `"`
	}
	return fmt.Sprintf(`{"id":%d,"name":%q,"full_name":"%s/%s","private":true,"owner":{"login":%q},"default_branch":"main","pushed_at":%s,"archived":false,"disabled":false}`,
		id, name, owner, name, owner, p)
}

func instBody(total int, repos ...string) string {
	return fmt.Sprintf(`{"total_count":%d,"repositories":[%s]}`, total, strings.Join(repos, ","))
}

func TestInstallationRepositoriesUsesTheOwnersCredentials(t *testing.T) {
	var mu sync.Mutex
	var auths, queries, paths []string
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		queries = append(queries, r.URL.RawQuery)
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		jsonResp(w, 200, instBody(1, instRepoJSON(7, "Acme", "app", "2026-12-01T00:00:00Z")))
	}), Options{Token: Token(instDefaultToken), OwnerTokens: []OwnerToken{{Owner: "acme", Token: Token(instAcmeToken)}}})
	repos, total, err := c.InstallationRepositories(context.Background(), "acme", 1)
	if err != nil || total != 1 {
		t.Fatalf("err = %v, total = %d", err, total)
	}
	want := []InstalledRepository{{ID: 7, Owner: "Acme", Name: "app", Private: true, DefaultBranch: "main", PushedAt: "2026-12-01T00:00:00Z"}}
	if len(repos) != 1 || repos[0] != want[0] {
		t.Errorf("repos = %+v", repos)
	}
	if len(auths) != 1 || auths[0] != "Bearer "+instAcmeToken {
		t.Errorf("Authorization = %q, want the owner's credential", auths)
	}
	if paths[0] != "/installation/repositories" || queries[0] != "per_page=100&page=1" {
		t.Errorf("request = %s?%s", paths[0], queries[0])
	}
	// Another owner is sent with the default credential, never acme's.
	auths = nil
	if _, _, err := c.InstallationRepositories(context.Background(), "other", 1); err == nil {
		t.Fatal("a response of another owner was accepted")
	}
	if len(auths) != 1 || auths[0] != "Bearer "+instDefaultToken {
		t.Errorf("Authorization for other = %q", auths)
	}
}

// The second result is the total_count GitHub gives, whatever the page holds;
// it is the caller that decides when the listing is read to its end.
func TestInstallationRepositoriesReturnsTheTotalOfTheListing(t *testing.T) {
	var gotPage string
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPage = r.URL.Query().Get("page")
		jsonResp(w, 200, instBody(250, instRepoJSON(1, "acme", "a", "")))
	}), Options{})
	for page := 1; page <= 3; page++ {
		repos, total, err := c.InstallationRepositories(context.Background(), "acme", page)
		if err != nil || total != 250 {
			t.Errorf("page %d: total = %d, err = %v", page, total, err)
		}
		if gotPage != fmt.Sprint(page) {
			t.Errorf("page requested = %s, want %d", gotPage, page)
		}
		if len(repos) != 1 || repos[0].PushedAt != "" {
			t.Errorf("null pushed_at: repos = %+v", repos)
		}
	}
	if InstalledPerPage != 100 {
		t.Errorf("InstalledPerPage = %d", InstalledPerPage)
	}
	if _, _, err := c.InstallationRepositories(context.Background(), "acme", 0); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("page 0: %v", err)
	}
	if _, _, err := c.InstallationRepositories(context.Background(), "bad owner", 1); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("owner: %v", err)
	}
}

func TestInstallationRepositoriesTotalOfAnEmptyListing(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, instBody(0))
	}), Options{})
	repos, total, err := c.InstallationRepositories(context.Background(), "acme", 1)
	if err != nil || total != 0 || len(repos) != 0 {
		t.Errorf("repos = %v, total = %d, err = %v", repos, total, err)
	}
}

func TestInstallationRepositoriesRejectsBadResponses(t *testing.T) {
	for name, body := range map[string]string{
		"not json":       `nope`,
		"other owner":    instBody(2, instRepoJSON(1, "acme", "a", ""), instRepoJSON(2, "evil", "b", "")),
		"duplicate id":   instBody(2, instRepoJSON(1, "acme", "a", ""), instRepoJSON(1, "acme", "b", "")),
		"zero id":        instBody(1, instRepoJSON(0, "acme", "a", "")),
		"empty name":     instBody(1, instRepoJSON(1, "acme", "", "")),
		"bad name":       instBody(1, instRepoJSON(1, "acme", "a b", "")),
		"git suffix":     instBody(1, instRepoJSON(1, "acme", "a.git", "")),
		"negative total": `{"total_count":-1,"repositories":[]}`,
	} {
		c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { jsonResp(w, 200, body) }), Options{})
		repos, _, err := c.InstallationRepositories(context.Background(), "acme", 1)
		if !errors.Is(err, ErrBadResponse) || repos != nil {
			t.Errorf("%s: repos = %v, err = %v", name, repos, err)
		}
	}
}

func TestInstallationRepositoriesOwnerMatchIgnoresCase(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, instBody(1, instRepoJSON(1, "ACME", "a", "")))
	}), Options{})
	if _, _, err := c.InstallationRepositories(context.Background(), "acme", 1); err != nil {
		t.Fatal(err)
	}
}

func TestInstallationRepositoriesCostsOneRequestAndHonoursTheBudget(t *testing.T) {
	b := NewBudget(1)
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, instBody(0))
	}), Options{Budget: b})
	if _, _, err := c.InstallationRepositories(context.Background(), "acme", 1); err != nil {
		t.Fatal(err)
	}
	if b.Used() != 1 {
		t.Errorf("used = %d, want 1", b.Used())
	}
	if _, _, err := c.InstallationRepositories(context.Background(), "acme", 1); !errors.Is(err, ErrBudgetExhausted) {
		t.Errorf("second request: %v", err)
	}
}

func TestInstallationRepositoriesCapsTheResponse(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, instBody(1, instRepoJSON(1, "acme", "a", "")))
	}), Options{MaxTreeBytes: 50})
	if _, _, err := c.InstallationRepositories(context.Background(), "acme", 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}

func TestInstallationRepositoriesHidesTheTokenInErrors(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 401, `{"message":"Bad credentials `+instDefaultToken+`"}`)
	}), Options{Token: Token(instDefaultToken)})
	_, _, err := c.InstallationRepositories(context.Background(), "acme", 1)
	if !errors.Is(err, ErrAuthRequired) || strings.Contains(err.Error(), instDefaultToken) {
		t.Errorf("err = %v", err)
	}
}

func treeJSON(sha string, truncated bool, entries ...string) string {
	return fmt.Sprintf(`{"sha":%q,"truncated":%v,"tree":[%s]}`, sha, truncated, strings.Join(entries, ","))
}

func treeEntryJSON(path, mode, typ, sha string, size int) string {
	if typ == "tree" || typ == "commit" {
		return fmt.Sprintf(`{"path":%q,"mode":%q,"type":%q,"sha":%q}`, path, mode, typ, sha)
	}
	return fmt.Sprintf(`{"path":%q,"mode":%q,"type":%q,"sha":%q,"size":%d}`, path, mode, typ, sha, size)
}

func TestRecursiveTreeReturnsFilesAndLinks(t *testing.T) {
	var gotPath, gotQuery string
	other := strings.Repeat("a", 40)
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
		jsonResp(w, 200, treeJSON(sha40, false,
			treeEntryJSON(".github", "040000", "tree", other, 0),
			treeEntryJSON(".github/workflows/ci.yml", "100644", "blob", sha40, 118),
			treeEntryJSON("run.sh", "100755", "blob", other, 9),
			treeEntryJSON("link", "120000", "blob", other, 4),
			treeEntryJSON("vendor/mod", "160000", "commit", other, 0),
		))
	}), Options{})
	files, truncated, err := c.RecursiveTree(context.Background(), "example/app", sha40)
	if err != nil || truncated {
		t.Fatalf("err = %v, truncated = %v", err, truncated)
	}
	want := []TreeFile{{Path: ".github/workflows/ci.yml", Size: 118, SHA: sha40}, {Path: "run.sh", Size: 9, SHA: other}, {Path: "link", Size: 4, SHA: other, Link: true}}
	if !slices.Equal(files, want) {
		t.Errorf("files = %+v", files)
	}
	if gotPath != "/repos/example/app/git/trees/"+sha40 || gotQuery != "recursive=1" {
		t.Errorf("request = %s?%s", gotPath, gotQuery)
	}
}

// A file whose path this client does not ask for is left out; the rest of
// the tree is still listed.
func TestRecursiveTreeLeavesOutPathsItDoesNotUse(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, treeJSON(sha40, false,
			treeEntryJSON(`notes\draft.txt`, "100644", "blob", sha40, 1),
			treeEntryJSON("tab\there", "100644", "blob", sha40, 1),
			treeEntryJSON("Dockerfile", "100644", "blob", sha40, 7),
		))
	}), Options{})
	files, truncated, err := c.RecursiveTree(context.Background(), "example/app", sha40)
	if err != nil || truncated || len(files) != 1 || files[0].Path != "Dockerfile" {
		t.Errorf("files = %+v, truncated = %v, err = %v", files, truncated, err)
	}
}

// A YAML file under such a path is not left out: the tree is not given at
// all, as it would not hold every YAML file of the repository.
func TestRecursiveTreeRefusesAYAMLFileItCannotList(t *testing.T) {
	for _, p := range []string{`k8s\web.yaml`, "deploy/a\tb.yml", strings.Repeat("d/", 600) + "compose.YAML", `over\lay/Kustomization`} {
		c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			jsonResp(w, 200, treeJSON(sha40, false,
				treeEntryJSON("Dockerfile", "100644", "blob", sha40, 7),
				treeEntryJSON(p, "100644", "blob", sha40, 1),
			))
		}), Options{})
		files, _, err := c.RecursiveTree(context.Background(), "example/app", sha40)
		if !errors.Is(err, ErrTreePathUnusable) || files != nil {
			t.Errorf("%q: files = %+v, err = %v", p, files, err)
		}
	}
}

func TestRecursiveTreeTruncated(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, treeJSON(sha40, true, treeEntryJSON("a", "100644", "blob", sha40, 1)))
	}), Options{})
	files, truncated, err := c.RecursiveTree(context.Background(), "example/app", sha40)
	if err != nil || !truncated || files != nil {
		t.Errorf("files = %v, truncated = %v, err = %v", files, truncated, err)
	}
}

func TestRecursiveTreeDoesNotUseTheDirectoryCache(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, treeJSON(sha40, false, treeEntryJSON("a", "100644", "blob", sha40, 1)))
	}), Options{})
	if _, _, err := c.RecursiveTree(context.Background(), "example/app", sha40); err != nil {
		t.Fatal(err)
	}
	if len(c.trees) != 0 {
		t.Errorf("tree cache holds %d entries", len(c.trees))
	}
}

func TestRecursiveTreeRejectsBadResponses(t *testing.T) {
	other := strings.Repeat("b", 40)
	for name, body := range map[string]string{
		"not json":        `nope`,
		"other tree":      treeJSON(other, false),
		"duplicate path":  treeJSON(sha40, false, treeEntryJSON("a", "100644", "blob", sha40, 1), treeEntryJSON("a", "100644", "blob", other, 1)),
		"dir as file":     treeJSON(sha40, false, treeEntryJSON("a", "040000", "tree", sha40, 0), treeEntryJSON("a", "100644", "blob", other, 1)),
		"dotdot":          treeJSON(sha40, false, treeEntryJSON("a/../b", "100644", "blob", sha40, 1)),
		"absolute":        treeJSON(sha40, false, treeEntryJSON("/a", "100644", "blob", sha40, 1)),
		"empty path":      treeJSON(sha40, false, treeEntryJSON("", "100644", "blob", sha40, 1)),
		"short sha":       treeJSON(sha40, false, treeEntryJSON("a", "100644", "blob", "abc", 1)),
		"negative size":   treeJSON(sha40, false, treeEntryJSON("a", "100644", "blob", sha40, -1)),
		"unknown mode":    treeJSON(sha40, false, treeEntryJSON("a", "100664", "blob", sha40, 1)),
		"mode/type clash": treeJSON(sha40, false, treeEntryJSON("a", "100644", "tree", sha40, 1)),
	} {
		c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { jsonResp(w, 200, body) }), Options{})
		files, truncated, err := c.RecursiveTree(context.Background(), "example/app", sha40)
		if !errors.Is(err, ErrBadResponse) || files != nil || truncated {
			t.Errorf("%s: files = %v, truncated = %v, err = %v", name, files, truncated, err)
		}
	}
}

func TestRecursiveTreeCapsTheResponseAndChecksInput(t *testing.T) {
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, treeJSON(sha40, false, treeEntryJSON("a", "100644", "blob", sha40, 1)))
	}), Options{MaxTreeBytes: 40})
	if _, _, err := c.RecursiveTree(context.Background(), "example/app", sha40); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
	if _, _, err := c.RecursiveTree(context.Background(), "example/app", "main"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("tree: %v", err)
	}
	if _, _, err := c.RecursiveTree(context.Background(), "noslash", sha40); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("repo: %v", err)
	}
}

// blobServer serves one blob at /repos/example/app/git/blobs/<sha>.
func blobServer(t *testing.T, sha string, content []byte) (*Client, func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		if r.URL.Path != "/repos/example/app/git/blobs/"+sha {
			http.NotFound(w, r)
			return
		}
		w.Write(content)
	}), Options{MaxFileBytes: 100, MaxTotalBytes: 150})
	return c, func() int { mu.Lock(); defer mu.Unlock(); return n }
}

func TestReadBlob(t *testing.T) {
	content := []byte("name: ci\n")
	sha := gitBlobSHA(content)
	c, count := blobServer(t, sha, content)
	got, err := c.ReadBlob(context.Background(), "example/app", sha, int64(len(content)))
	if err != nil || string(got) != string(content) {
		t.Fatalf("ReadBlob = %q, %v", got, err)
	}
	if count() != 1 || c.BytesRead() != int64(len(content)) {
		t.Errorf("requests = %d, bytes = %d", count(), c.BytesRead())
	}
}

func TestReadBlobChecksSizeAndHash(t *testing.T) {
	content := []byte("name: ci\n")
	sha := gitBlobSHA(content)
	c, _ := blobServer(t, sha, content)
	if _, err := c.ReadBlob(context.Background(), "example/app", sha, int64(len(content))+1); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("larger declared size: %v", err)
	}
	if _, err := c.ReadBlob(context.Background(), "example/app", sha, int64(len(content))-1); !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrHashMismatch) {
		t.Errorf("smaller declared size: %v", err)
	}
	wrong := gitBlobSHA([]byte("other"))
	c2, _ := blobServer(t, wrong, content)
	if _, err := c2.ReadBlob(context.Background(), "example/app", wrong, int64(len(content))); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("content of another blob: %v", err)
	}
}

func TestReadBlobCaps(t *testing.T) {
	big := []byte(strings.Repeat("x", 101))
	sha := gitBlobSHA(big)
	c, count := blobServer(t, sha, big)
	if _, err := c.ReadBlob(context.Background(), "example/app", sha, 101); !errors.Is(err, ErrTooLarge) {
		t.Errorf("per-file cap: %v", err)
	}
	if count() != 0 {
		t.Error("an over-cap blob was requested")
	}
	mid := []byte(strings.Repeat("y", 90))
	msha := gitBlobSHA(mid)
	c2, _ := blobServer(t, msha, mid)
	if _, err := c2.ReadBlob(context.Background(), "example/app", msha, 90); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.ReadBlob(context.Background(), "example/app", msha, 90); !errors.Is(err, ErrByteBudgetExhausted) {
		t.Errorf("cycle cap: %v", err)
	}
	if _, err := c2.ReadBlob(context.Background(), "example/app", "abc", 1); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("sha: %v", err)
	}
	if _, err := c2.ReadBlob(context.Background(), "example/app", msha, -1); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("size: %v", err)
	}
}

func TestReadBlobRefusesLFSPointer(t *testing.T) {
	content := []byte(lfsPointerPrefix + "oid sha256:abc\nsize 10\n")
	sha := gitBlobSHA(content)
	c, _ := blobServer(t, sha, content)
	if _, err := c.ReadBlob(context.Background(), "example/app", sha, int64(len(content))); !errors.Is(err, ErrLFSPointer) {
		t.Errorf("err = %v, want ErrLFSPointer", err)
	}
}
