package repoindex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// fakeSrc is a Source over repositories held in memory. Every call is one
// request of the budget.
type fakeSrc struct {
	mu sync.Mutex

	repos      map[string][]github.InstalledRepository   // by owner
	listErr    map[string]error                          // by owner
	listErrAt  map[string]int                            // page at which listErr applies
	endless    bool                                      // every page is full and the total is far beyond what can be read
	listPages  map[string][][]github.InstalledRepository // by owner: the pages as given, with the total of listTotal
	listTotal  map[string]int64                          // by owner: the total_count of listPages
	laterTotal map[string]int64                          // by owner: the total_count of listPages after the first page, when set

	commits  map[string]string // repo -> commit; a repo that is absent has no branch
	files    map[string][]github.TreeFile
	truncate map[string]bool
	treeErr  map[string]error // repo -> error of RecursiveTree
	branchEr map[string]error // repo -> error of ResolveBranch
	blobs    map[string][]byte

	budget  int // requests left; negative is unlimited
	calls   []string
	blobsRd int
}

func newFake() *fakeSrc {
	return &fakeSrc{
		repos: map[string][]github.InstalledRepository{}, listErr: map[string]error{}, listErrAt: map[string]int{},
		listPages: map[string][][]github.InstalledRepository{}, listTotal: map[string]int64{}, laterTotal: map[string]int64{},
		commits: map[string]string{}, files: map[string][]github.TreeFile{}, truncate: map[string]bool{},
		treeErr: map[string]error{}, branchEr: map[string]error{}, blobs: map[string][]byte{}, budget: -1,
	}
}

func (f *fakeSrc) take(call string) error {
	f.calls = append(f.calls, call)
	if f.budget == 0 {
		return github.ErrBudgetExhausted
	}
	if f.budget > 0 {
		f.budget--
	}
	return nil
}

func (f *fakeSrc) callsOf(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeSrc) reset(budget int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.budget = nil, budget
}

func (f *fakeSrc) InstallationRepositories(_ context.Context, owner string, page int) ([]github.InstalledRepository, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.take(fmt.Sprintf("list:%s:%d", owner, page)); err != nil {
		return nil, 0, err
	}
	if err := f.listErr[owner]; err != nil && (f.listErrAt[owner] == 0 || f.listErrAt[owner] == page) {
		return nil, 0, err
	}
	if f.endless {
		var got []github.InstalledRepository
		for i := 0; i < 100; i++ {
			id := int64((page-1)*100 + i + 1)
			got = append(got, github.InstalledRepository{ID: id, Owner: owner, Name: fmt.Sprintf("e%d", id), DefaultBranch: "main"})
		}
		return got, 1 << 40, nil
	}
	if pages, ok := f.listPages[owner]; ok {
		var got []github.InstalledRepository
		if page <= len(pages) {
			got = pages[page-1]
		}
		if later, ok := f.laterTotal[owner]; ok && page > 1 {
			return got, later, nil
		}
		return got, f.listTotal[owner], nil
	}
	all := f.repos[owner]
	lo, hi := (page-1)*100, page*100
	if lo > len(all) {
		lo = len(all)
	}
	if hi > len(all) {
		hi = len(all)
	}
	return all[lo:hi], int64(len(all)), nil
}

func (f *fakeSrc) ResolveBranch(_ context.Context, repo, branch string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.take("branch:" + repo); err != nil {
		return "", err
	}
	if err := f.branchEr[repo]; err != nil {
		return "", err
	}
	c, ok := f.commits[repo]
	if !ok {
		return "", github.ErrNotFound
	}
	return c, nil
}

func (f *fakeSrc) RootTree(_ context.Context, repo, sha string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.take("root:" + repo); err != nil {
		return "", err
	}
	return "t-" + sha, nil
}

func (f *fakeSrc) RecursiveTree(_ context.Context, repo, treeSHA string) ([]github.TreeFile, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.take("tree:" + repo); err != nil {
		return nil, false, err
	}
	if err := f.treeErr[repo]; err != nil {
		return nil, false, err
	}
	if f.truncate[repo] {
		return nil, true, nil
	}
	return append([]github.TreeFile(nil), f.files[repo]...), false, nil
}

func (f *fakeSrc) ReadBlob(_ context.Context, repo, sha string, size int64) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.take("blob:" + sha); err != nil {
		return nil, err
	}
	f.blobsRd++
	b, ok := f.blobs[sha]
	if !ok {
		return nil, github.ErrNotFound
	}
	return b, nil
}

// add makes a repository of owner with the given files, at the commit "c1".
func (f *fakeSrc) add(id int64, owner, name, pushed string, files ...string) {
	full := owner + "/" + name
	f.repos[strings.ToLower(owner)] = append(f.repos[strings.ToLower(owner)], github.InstalledRepository{
		ID: id, Owner: owner, Name: name, DefaultBranch: "main", PushedAt: pushed,
	})
	f.commits[full] = "c1"
	var tf []github.TreeFile
	for _, p := range files {
		tf = append(tf, github.TreeFile{Path: p, Size: 3, SHA: sha(p)})
	}
	f.files[full] = tf
}

func (f *fakeSrc) setPushed(id int64, pushed string) {
	for o, rs := range f.repos {
		for i := range rs {
			if rs[i].ID == id {
				f.repos[o][i].PushedAt = pushed
			}
		}
	}
}

func (f *fakeSrc) mutate(id int64, fn func(r *github.InstalledRepository)) {
	for o, rs := range f.repos {
		for i := range rs {
			if rs[i].ID == id {
				fn(&f.repos[o][i])
			}
		}
	}
}

func (f *fakeSrc) drop(id int64) {
	for o, rs := range f.repos {
		var keep []github.InstalledRepository
		for _, r := range rs {
			if r.ID != id {
				keep = append(keep, r)
			}
		}
		f.repos[o] = keep
	}
}

func sha(s string) string {
	return fmt.Sprintf("%040x", []byte(s))[:40]
}

var ctx = context.Background()

func byName(ix *Index) map[string]Repository {
	out := map[string]Repository{}
	for _, r := range ix.Repositories() {
		out[r.FullName()] = r
	}
	return out
}

func TestRefreshReadsNewRepositories(t *testing.T) {
	src := newFake()
	src.add(2, "Acme", "web", "2026-12-01T00:00:00Z", "b.yml", "a.yml", "dir/c.yml")
	src.add(1, "acme", "api", "2026-12-02T00:00:00Z")
	ix := New(t.TempDir())
	if ix.Complete() {
		t.Error("Complete before the first Refresh")
	}
	res := ix.Refresh(ctx, src, []string{"ACME", "acme"})
	if !res.Complete || res.Repositories != 2 || res.TreesRead != 2 || res.Pending != 0 || len(res.Problems) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if !ix.Complete() {
		t.Error("Complete() = false")
	}
	repos := ix.Repositories()
	if len(repos) != 2 || repos[0].FullName() != "acme/api" || repos[1].FullName() != "Acme/web" {
		t.Fatalf("repositories = %+v", repos)
	}
	web := repos[1]
	if web.State != StateReady || web.Commit != "c1" || len(web.Files) != 3 || web.Files[0].Path != "a.yml" || web.Files[2].Path != "dir/c.yml" {
		t.Errorf("web = %+v", web)
	}
	if got := src.callsOf("list:acme:"); got != 1 {
		t.Errorf("owners were not normalized: %v", src.calls)
	}
	if repos[0].Files == nil || len(repos[0].Files) != 0 {
		t.Errorf("a repository without files has Files = %#v", repos[0].Files)
	}
}

func TestRefreshWithoutChangeReadsOnlyTheListing(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "y.yml")
	ix := New(t.TempDir())
	ix.Refresh(ctx, src, []string{"acme"})
	src.reset(-1)
	res := ix.Refresh(ctx, src, []string{"acme"})
	if !res.Complete || res.TreesRead != 0 {
		t.Errorf("result = %+v", res)
	}
	if len(src.calls) != 1 || src.calls[0] != "list:acme:1" {
		t.Errorf("calls = %v", src.calls)
	}
}

func TestRefreshReadsAgainWhenPushedAtOrBranchChange(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "y.yml")
	ix := New(t.TempDir())
	ix.Refresh(ctx, src, []string{"acme"})

	src.setPushed(1, "p2")
	src.files["acme/a"] = append(src.files["acme/a"], github.TreeFile{Path: "z.yml", Size: 1, SHA: sha("z")})
	src.commits["acme/a"] = "c2"
	src.reset(-1)
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.TreesRead != 1 || src.callsOf("tree:acme/a") != 1 || src.callsOf("tree:acme/b") != 0 {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
	a := byName(ix)["acme/a"]
	if a.Commit != "c2" || len(a.Files) != 2 || a.PushedAt != "p2" {
		t.Errorf("a = %+v", a)
	}

	src.mutate(2, func(r *github.InstalledRepository) { r.DefaultBranch = "develop" })
	src.reset(-1)
	res = ix.Refresh(ctx, src, []string{"acme"})
	if res.TreesRead != 1 || src.callsOf("tree:acme/b") != 1 || byName(ix)["acme/b"].DefaultBranch != "develop" {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
}

func TestRefreshUsesTheListedNamePrivateAndArchived(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "old", "p1", "x.yml")
	ix := New(t.TempDir())
	ix.Refresh(ctx, src, []string{"acme"})
	src.mutate(1, func(r *github.InstalledRepository) { r.Name, r.Private = "new", true })
	src.commits["acme/new"] = "c1"
	src.files["acme/new"] = src.files["acme/old"]
	src.reset(-1)
	ix.Refresh(ctx, src, []string{"acme"})
	r := ix.Repositories()[0]
	if r.Name != "new" || !r.Private || r.State != StateReady || len(r.Files) != 1 {
		t.Errorf("repository = %+v", r)
	}
	if src.callsOf("tree:") != 0 {
		t.Errorf("a rename caused a read: %v", src.calls)
	}
}

func TestRefreshDropsRepositoriesThatLeaveTheListingOrTheOwners(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.add(2, "acme", "b", "p", "x.yml")
	src.add(3, "other", "c", "p", "x.yml")
	ix := New(t.TempDir())
	ix.Refresh(ctx, src, []string{"acme", "other"})
	if len(ix.Repositories()) != 3 {
		t.Fatal("setup")
	}
	src.drop(2)
	ix.Refresh(ctx, src, []string{"acme", "other"})
	if _, ok := byName(ix)["acme/b"]; ok || len(ix.Repositories()) != 2 {
		t.Errorf("repositories = %+v", ix.Repositories())
	}
	ix.Refresh(ctx, src, []string{"acme"})
	repos := ix.Repositories()
	if len(repos) != 1 || repos[0].FullName() != "acme/a" {
		t.Errorf("repositories = %+v", repos)
	}
	ix.Refresh(ctx, src, nil)
	if len(ix.Repositories()) != 0 || !ix.Complete() {
		t.Error("an index without owners keeps repositories")
	}
}

func TestRefreshNeverReadsArchivedRepositories(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "arch", "p", "x.yml")
	src.add(2, "acme", "dis", "p", "x.yml")
	src.mutate(1, func(r *github.InstalledRepository) { r.Archived = true })
	src.mutate(2, func(r *github.InstalledRepository) { r.Disabled = true })
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if !res.Complete || src.callsOf("branch:") != 0 {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
	for _, r := range ix.Repositories() {
		if !r.Archived || r.State != StateReady || r.Files != nil || r.Commit != "" {
			t.Errorf("%s = %+v", r.Name, r)
		}
	}
	// Unarchived: read from then on.
	src.mutate(1, func(r *github.InstalledRepository) { r.Archived = false })
	src.reset(-1)
	ix.Refresh(ctx, src, []string{"acme"})
	if r := byName(ix)["acme/arch"]; r.Archived || r.State != StateReady || len(r.Files) != 1 {
		t.Errorf("unarchived = %+v", r)
	}
	// Archived again: what was read is dropped.
	src.mutate(1, func(r *github.InstalledRepository) { r.Archived = true })
	ix.Refresh(ctx, src, []string{"acme"})
	if r := byName(ix)["acme/arch"]; !r.Archived || r.Files != nil || r.Commit != "" {
		t.Errorf("archived again = %+v", r)
	}
}

func TestRefreshRepositoryWithoutCommits(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "empty", "")
	// GitHub answers 409 for the reference of a repository without commits.
	src.branchEr["acme/empty"] = &github.StatusError{Status: 409}
	src.add(2, "acme", "nobranch", "")
	src.mutate(2, func(r *github.InstalledRepository) { r.DefaultBranch = "" })
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if !res.Complete {
		t.Errorf("result = %+v", res)
	}
	for _, r := range ix.Repositories() {
		if r.State != StateReady || r.Commit != "" || r.Files != nil {
			t.Errorf("%s = %+v", r.Name, r)
		}
	}
	if src.callsOf("branch:acme/nobranch") != 0 {
		t.Error("a repository without a default branch was asked for its branch")
	}
	src.reset(-1)
	ix.Refresh(ctx, src, []string{"acme"})
	if src.callsOf("branch:") != 0 {
		t.Errorf("repositories without commits were read again: %v", src.calls)
	}
}

// A branch GitHub does not find is not a repository without commits: the
// repository may have files that were not seen, so it is read again.
func TestRefreshBranchNotFoundIsUnreadable(t *testing.T) {
	for name, err := range map[string]error{
		"sentinel":     github.ErrNotFound,
		"status 404":   &github.StatusError{Status: 404},
		"other status": &github.StatusError{Status: 422},
		"wrapped 404":  fmt.Errorf("wrapped: %w", github.ErrNotFound),
	} {
		t.Run(name, func(t *testing.T) {
			src := newFake()
			src.add(1, "acme", "a", "p1", "x.yml")
			src.branchEr["acme/a"] = err
			ix := New(t.TempDir())
			res := ix.Refresh(ctx, src, []string{"acme"})
			r := byName(ix)["acme/a"]
			if res.Complete || r.State != StateUnreadable || r.Commit != "" || r.Files != nil {
				t.Fatalf("result = %+v, repository = %+v", res, r)
			}
			if name != "other status" && r.Detail != "GitHub did not find the branch or the tree" {
				t.Errorf("detail = %q", r.Detail)
			}
			if len(res.Problems) != 1 || res.Problems[0].Kind != ProblemUnreadable {
				t.Errorf("problems = %+v", res.Problems)
			}
			// The next cycle reads it again, and reads it once it has a commit.
			delete(src.branchEr, "acme/a")
			src.reset(-1)
			res = ix.Refresh(ctx, src, []string{"acme"})
			if src.callsOf("branch:acme/a") != 1 || !res.Complete || len(byName(ix)["acme/a"].Files) != 1 {
				t.Errorf("result = %+v, calls = %v", res, src.calls)
			}
		})
	}
}

// A 409 that is wrapped is still the answer for a repository without commits.
func TestRefreshWrappedConflictIsARepositoryWithoutCommits(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.branchEr["acme/a"] = fmt.Errorf("wrapped: %w", &github.StatusError{Status: 409})
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if r := byName(ix)["acme/a"]; !res.Complete || r.State != StateReady || r.Commit != "" || r.Files != nil {
		t.Errorf("result = %+v, repository = %+v", res, r)
	}
}

func TestRefreshTruncatedIsNotReadAgainUntilItChanges(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "big", "p1", "x.yml")
	src.add(2, "acme", "huge", "p1", "x.yml")
	src.truncate["acme/big"] = true
	src.treeErr["acme/huge"] = fmt.Errorf("%w: body", github.ErrTooLarge)
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 2 || res.Problems[0].Kind != "truncated" || res.Problems[0].Repository != "acme/big" || res.Problems[0].Owner != "acme" {
		t.Fatalf("result = %+v", res)
	}
	if r := byName(ix)["acme/huge"]; r.State != StateTruncated || r.Detail == "" || r.Files != nil {
		t.Errorf("huge = %+v", r)
	}
	src.reset(-1)
	res = ix.Refresh(ctx, src, []string{"acme"})
	if src.callsOf("branch:") != 0 || len(res.Problems) != 2 {
		t.Errorf("calls = %v, problems = %+v", src.calls, res.Problems)
	}
	// A change makes it be read again.
	src.truncate["acme/big"] = false
	src.setPushed(1, "p2")
	src.reset(-1)
	res = ix.Refresh(ctx, src, []string{"acme"})
	if r := byName(ix)["acme/big"]; r.State != StateReady || len(r.Files) != 1 {
		t.Errorf("big = %+v", r)
	}
	if len(res.Problems) != 1 || res.Problems[0].Repository != "acme/huge" {
		t.Errorf("problems = %+v", res.Problems)
	}
}

func TestRefreshUnreadableIsReadAgainNextTime(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "x.yml")
	src.branchEr["acme/a"] = errors.New("secret-token-in-body https://x?token=abc")
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != "unreadable" || res.Problems[0].Repository != "acme/a" {
		t.Fatalf("result = %+v", res)
	}
	if d := res.Problems[0].Detail; d == "" || strings.Contains(d, "secret") || strings.Contains(d, "token") {
		t.Errorf("detail = %q", d)
	}
	if byName(ix)["acme/b"].State != StateReady {
		t.Error("the next repository was not read after a failure")
	}
	delete(src.branchEr, "acme/a")
	src.reset(-1)
	res = ix.Refresh(ctx, src, []string{"acme"})
	if !res.Complete || byName(ix)["acme/a"].State != StateReady || src.callsOf("branch:acme/b") != 0 {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
}

// A rate limit ends the reading: the repository it hit stays to be read, and
// the ones after it are not asked for.
func TestRefreshStopsAtARateLimit(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "x.yml")
	src.add(3, "acme", "c", "p1", "x.yml")
	src.branchEr["acme/b"] = fmt.Errorf("wrapped: %w", github.ErrRateLimited)
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 0 || res.Pending != 2 || res.TreesRead != 1 {
		t.Fatalf("result = %+v", res)
	}
	got := byName(ix)
	if got["acme/a"].State != StateReady || got["acme/b"].State != StatePending || got["acme/c"].State != StatePending || src.callsOf("branch:acme/c") != 0 {
		t.Errorf("states = %s %s %s, calls = %v", got["acme/a"].State, got["acme/b"].State, got["acme/c"].State, src.calls)
	}
	delete(src.branchEr, "acme/b")
	src.reset(-1)
	if res := ix.Refresh(ctx, src, []string{"acme"}); !res.Complete || src.callsOf("branch:acme/a") != 0 {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
}

func TestRefreshKeepsTheStoredRepositoriesWhenAListingFails(t *testing.T) {
	src := newFake()
	for i := 1; i <= 120; i++ {
		src.add(int64(i), "acme", fmt.Sprintf("r%03d", i), "p", "x.yml")
	}
	src.add(500, "other", "o", "p", "x.yml")
	ix := New(t.TempDir())
	if res := ix.Refresh(ctx, src, []string{"acme", "other"}); !res.Complete {
		t.Fatalf("setup: %+v", res)
	}
	// The listing of acme fails at its second page; the repositories beyond
	// the first page must not be dropped, and other is still refreshed.
	src.listErr["acme"], src.listErrAt["acme"] = fmt.Errorf("%w: body", github.ErrBadResponse), 2
	src.drop(500)
	src.reset(-1)
	res := ix.Refresh(ctx, src, []string{"acme", "other"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != "listing" || res.Problems[0].Owner != "acme" || res.Problems[0].Repository != "" {
		t.Fatalf("result = %+v", res)
	}
	if len(ix.Repositories()) != 120 || res.Repositories != 120 {
		t.Errorf("%d repositories kept, want the 120 of acme and none of other", len(ix.Repositories()))
	}
	if ix.Complete() {
		t.Error("Complete() = true")
	}
}

func TestRefreshListingProblems(t *testing.T) {
	src := newFake()
	src.endless = true
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != "listing" {
		t.Fatalf("result = %+v", res)
	}
	if got := src.callsOf("list:"); got != 100 {
		t.Errorf("%d pages read, want 100", got)
	}
	src2 := newFake()
	src2.listErr["acme"] = github.ErrAuthRequired
	res = New(t.TempDir()).Refresh(ctx, src2, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != "listing" {
		t.Fatalf("result = %+v", res)
	}
	if got := res.Problems[0].Detail; got != "GitHub did not accept the credentials" {
		t.Errorf("detail of a refused request = %q", got)
	}
}

// A credential that could not be obtained is not an answer of GitHub: no
// request was sent, and the cause may be the network of the host.
func TestRefreshListingWithoutACredentialSaysWhy(t *testing.T) {
	src := newFake()
	src.listErr["acme"] = fmt.Errorf("list: %w", &github.CredentialError{Owner: "acme", Reason: "no installation access token could be obtained from GitHub"})
	res := New(t.TempDir()).Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != "listing" {
		t.Fatalf("result = %+v", res)
	}
	want := "no credential could be obtained: no installation access token could be obtained from GitHub"
	if got := res.Problems[0].Detail; got != want {
		t.Errorf("detail = %q, want %q", got, want)
	}

	// The same holds for the files of a repository.
	src2 := newFake()
	src2.add(1, "acme", "infra", "p1", "x.yml")
	src2.treeErr["acme/infra"] = &github.CredentialError{Owner: "acme", Reason: "the installation access token is no longer held"}
	res = New(t.TempDir()).Refresh(ctx, src2, []string{"acme"})
	if len(res.Problems) != 1 || res.Problems[0].Detail != "no credential could be obtained: the installation access token is no longer held" {
		t.Errorf("result = %+v", res)
	}
}

// A listing ends at the page that reaches total_count, or at an empty page.
func TestRefreshListingEndsAtTheTotal(t *testing.T) {
	src := newFake()
	for i := 1; i <= 250; i++ {
		src.add(int64(i), "acme", fmt.Sprintf("r%03d", i), "p")
	}
	for i := 1; i <= 100; i++ {
		src.add(int64(1000+i), "full", fmt.Sprintf("f%03d", i), "p")
	}
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if !res.Complete || res.Repositories != 250 || src.callsOf("list:acme:") != 3 {
		t.Errorf("result = %+v, calls = %d", res, src.callsOf("list:acme:"))
	}
	// A listing of exactly one page is not followed by a request for another.
	res = ix.Refresh(ctx, src, []string{"full"})
	if !res.Complete || res.Repositories != 100 || src.callsOf("list:full:") != 1 {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
}

func TestRefreshListingThatChangedWhileReadIsNotUsed(t *testing.T) {
	repo := func(id int64, name string) github.InstalledRepository {
		return github.InstalledRepository{ID: id, Owner: "acme", Name: name, DefaultBranch: "main", PushedAt: "p"}
	}
	const changed = "the list of the repositories changed while it was read"
	for name, c := range map[string]struct {
		pages [][]github.InstalledRepository
		total int64
	}{
		"same id on two pages":  {[][]github.InstalledRepository{{repo(1, "a"), repo(2, "b")}, {repo(2, "b")}}, 150},
		"fewer than the total":  {[][]github.InstalledRepository{{repo(1, "a")}}, 3},
		"more than the total":   {[][]github.InstalledRepository{{repo(1, "a"), repo(2, "b")}}, 1},
		"empty page, total set": {[][]github.InstalledRepository{{}}, 5},
		"empty page after some": {[][]github.InstalledRepository{{repo(1, "a")}, {}}, 150},
	} {
		t.Run(name, func(t *testing.T) {
			src := newFake()
			src.add(1, "acme", "a", "p", "x.yml")
			src.add(2, "acme", "b", "p", "x.yml")
			src.add(3, "other", "c", "p", "x.yml")
			ix := New(t.TempDir())
			if res := ix.Refresh(ctx, src, []string{"acme", "other"}); !res.Complete {
				t.Fatalf("setup: %+v", res)
			}
			src.listPages["acme"], src.listTotal["acme"] = c.pages, c.total
			src.reset(-1)
			res := ix.Refresh(ctx, src, []string{"acme", "other"})
			if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != ProblemListing || res.Problems[0].Owner != "acme" || res.Problems[0].Detail != changed {
				t.Fatalf("result = %+v", res)
			}
			// What was stored stays, as it was; the other owner is still listed.
			got := byName(ix)
			if len(got) != 3 || got["acme/a"].State != StateReady || len(got["acme/a"].Files) != 1 || got["acme/b"].State != StateReady {
				t.Errorf("repositories = %+v", got)
			}
			if src.callsOf("list:other:") != 1 {
				t.Errorf("calls = %v", src.calls)
			}
		})
	}
}

// When GitHub limits the requests, or they run out, or the context ends, the
// listing of the owners after it is not asked for, and neither is the tree of
// a repository that is still pending.
func TestRefreshStopsWhenAListingFailsForWantOfRequests(t *testing.T) {
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for name, c := range map[string]struct {
		ctx context.Context
		err error
	}{
		"budget":              {ctx, github.ErrBudgetExhausted},
		"rate limited":        {ctx, github.ErrRateLimited},
		"wrapped rate limit":  {ctx, fmt.Errorf("wrapped: %w", &github.RateLimitedError{RetryAfter: time.Minute})},
		"rate limited struct": {ctx, &github.RateLimitedError{Reset: time.Now().Add(time.Hour)}},
		"context ended":       {cancelled, errors.New("connection reset")},
	} {
		t.Run(name, func(t *testing.T) {
			src := newFake()
			src.add(1, "acme", "a", "p", "x.yml")
			src.add(2, "acme", "b", "p", "x.yml")
			src.add(3, "other", "c", "p", "x.yml")
			ix := New(t.TempDir())
			// Both listings succeed; the requests run out before any tree.
			src.reset(2)
			if res := ix.Refresh(ctx, src, []string{"acme", "other"}); res.Pending != 3 || res.TreesRead != 0 {
				t.Fatalf("setup: %+v", res)
			}
			src.listErr["acme"] = c.err
			src.reset(-1)
			res := ix.Refresh(c.ctx, src, []string{"acme", "other"})
			if len(src.calls) != 1 || src.calls[0] != "list:acme:1" {
				t.Errorf("calls = %v, want the one listing that failed", src.calls)
			}
			if res.Complete || res.TreesRead != 0 || res.Pending != 3 || len(res.Problems) != 1 || res.Problems[0].Kind != ProblemListing || res.Problems[0].Owner != "acme" {
				t.Errorf("result = %+v", res)
			}
			if len(ix.Repositories()) != 3 {
				t.Errorf("repositories = %+v", ix.Repositories())
			}
		})
	}
}

// A listing that fails for another reason does not keep the other owners and
// the pending repositories from being read.
func TestRefreshGoesOnWhenAListingFailsForAnotherReason(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.add(2, "other", "b", "p", "x.yml")
	src.listErr["acme"] = github.ErrForbidden
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme", "other"})
	if res.Complete || res.TreesRead != 1 || src.callsOf("list:other:") != 1 || byName(ix)["other/b"].State != StateReady {
		t.Errorf("result = %+v, calls = %v", res, src.calls)
	}
}

func TestRefreshContinuesAfterTheBudgetRanOut(t *testing.T) {
	src := newFake()
	for i := int64(1); i <= 4; i++ {
		src.add(i, "acme", fmt.Sprintf("r%d", i), "p", "x.yml")
	}
	ix := New(t.TempDir())
	// 1 listing request + 3 requests for a repository, and 1 request over:
	// the second repository is left in the middle.
	src.reset(5)
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || res.TreesRead != 1 || res.Pending != 3 {
		t.Fatalf("first: %+v", res)
	}
	if byName(ix)["acme/r1"].State != StateReady || byName(ix)["acme/r2"].State != StatePending {
		t.Errorf("repositories = %+v", ix.Repositories())
	}
	if len(res.Problems) != 0 {
		t.Errorf("a pending repository is a problem: %+v", res.Problems)
	}
	// Each cycle has the same budget; the repository the budget ran out in is
	// tried last, so no cycle is spent on it again and again. r4 is the one
	// the budget ran out in during the second cycle, so it comes after r2.
	var order []string
	for i := 0; i < 5 && !ix.Complete(); i++ {
		src.reset(4)
		ix.Refresh(ctx, src, []string{"acme"})
		for _, r := range ix.Repositories() {
			if r.State == StateReady && !contains(order, r.Name) {
				order = append(order, r.Name)
			}
		}
	}
	if !ix.Complete() {
		t.Fatalf("not complete after the cycles: %+v", ix.Repositories())
	}
	if !reflect.DeepEqual(order, []string{"r1", "r3", "r2", "r4"}) {
		t.Errorf("order of completion = %v", order)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestRefreshStopsWhenTheContextEnds(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.add(2, "acme", "b", "p", "x.yml")
	ix := New(t.TempDir())
	c, cancel := context.WithCancel(ctx)
	cancel()
	res := ix.Refresh(c, src, []string{"acme"})
	if res.Complete || res.Pending != 2 {
		t.Errorf("result = %+v", res)
	}
	for _, r := range ix.Repositories() {
		if r.State == StateUnreadable {
			t.Errorf("%s was marked unreadable by a cancelled context", r.Name)
		}
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "github-index")
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml", "y.yml")
	src.add(2, "acme", "b", "p1")
	src.add(3, "acme", "c", "p1")
	src.add(4, "acme", "d", "p1")
	src.mutate(4, func(r *github.InstalledRepository) { r.Archived = true })
	src.truncate["acme/c"] = true
	src.add(5, "acme", "e", "p1")
	src.branchEr["acme/e"] = github.ErrForbidden
	src.add(6, "acme", "f", "p1")
	ix := New(dir)
	// The requests run out in f, which stays pending.
	src.reset(11)
	ix.Refresh(ctx, src, []string{"acme"})
	if byName(ix)["acme/f"].State != StatePending {
		t.Fatalf("setup: %+v", ix.Repositories())
	}
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ix.Repositories(), loaded.Repositories()) {
		t.Errorf("loaded\n%+v\nwant\n%+v", loaded.Repositories(), ix.Repositories())
	}
	if loaded.Complete() {
		t.Error("a loaded index claims to be complete")
	}
	if loaded.lastRead != ix.lastRead {
		t.Errorf("lastRead = %d, want %d", loaded.lastRead, ix.lastRead)
	}
	byN := byName(loaded)
	if byN["acme/a"].State != StateReady || len(byN["acme/a"].Files) != 2 || byN["acme/c"].State != StateTruncated || byN["acme/e"].State != StateUnreadable || !byN["acme/d"].Archived {
		t.Errorf("loaded = %+v", byN)
	}
}

func TestLinksAreKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "idx")
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.files["acme/a"] = append(src.files["acme/a"], github.TreeFile{Path: "y.yml", Size: 5, SHA: sha("y"), Link: true})
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if files := loaded.Repositories()[0].Files; len(files) != 2 || files[0].Link || !files[1].Link {
		t.Errorf("files = %+v", files)
	}
}

func TestSaveModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "github-index")
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	ix.Extract(ctx, src, ix.Repositories()[0], ix.Repositories()[0].Files[0], "k/1", func([]byte) (json.RawMessage, error) { return json.RawMessage(`1`), nil })
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	// An existing directory with another mode is set to 0700.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", p, fi.Mode().Perm(), want)
		}
		if strings.HasPrefix(fi.Name(), tmpPrefix) {
			t.Errorf("temporary file %s left behind", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadErrors(t *testing.T) {
	// A directory that does not exist is an empty index.
	ix, err := Load(filepath.Join(t.TempDir(), "none"))
	if err != nil || len(ix.Repositories()) != 0 {
		t.Fatalf("missing dir: %v", err)
	}
	build := func() string {
		dir := filepath.Join(t.TempDir(), "idx")
		src := newFake()
		src.add(1, "acme", "a", "p", "x.yml")
		ix := New(dir)
		ix.Refresh(ctx, src, []string{"acme"})
		r := ix.Repositories()[0]
		ix.Extract(ctx, src, r, r.Files[0], "k/1", func([]byte) (json.RawMessage, error) { return json.RawMessage(`1`), nil })
		src.blobs[r.Files[0].SHA] = []byte("abc")
		if err := ix.Save(); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for name, file := range map[string]string{"index": "index.json", "repo": "repos/1.json", "blobs": "blobs.json"} {
		for what, content := range map[string]string{
			"other version": `{"holds":"` + indexMark + `","version":1}`,
			"not json":      `nope`,
			"cut short":     `{"holds":"` + indexMark + `","version":`,
		} {
			dir := build()
			if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir); err == nil {
				t.Errorf("%s with %s was loaded", name, what)
			}
		}
	}
	dir := build()
	if err := os.WriteFile(filepath.Join(dir, "index.json"), fmt.Appendf(nil, `{"holds":"`+indexMark+`","version":%d,"repositories":[{"id":1,"owner":"acme","name":"a","state":"weird"}]}`, formatVersion), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("an unknown state was loaded")
	}
}

func TestLoadReadsAgainARepositoryWhoseFilesAreMissingOrOfAnotherCommit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "idx")
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.add(2, "acme", "b", "p", "x.yml")
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "repos", "1.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "repos", "2.json"), fmt.Appendf(nil, `{"holds":"`+indexMark+`","version":%d,"commit":"other","files":[]}`, formatVersion), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range loaded.Repositories() {
		if r.State != StatePending || r.Files != nil {
			t.Errorf("%s = %+v", r.Name, r)
		}
	}
}

func TestSaveWritesOnlyWhatChanged(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "idx")
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "y.yml")
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	files := []string{"index.json", "blobs.json", "repos/1.json", "repos/2.json"}
	for _, f := range files {
		if err := os.Chtimes(filepath.Join(dir, f), old, old); err != nil {
			t.Fatal(err)
		}
	}
	mtimes := func() map[string]bool {
		out := map[string]bool{}
		for _, f := range files {
			fi, err := os.Stat(filepath.Join(dir, f))
			if err != nil {
				t.Fatal(err)
			}
			out[f] = fi.ModTime().Equal(old)
		}
		return out
	}
	src.reset(-1)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	for f, same := range mtimes() {
		if !same {
			t.Errorf("%s was written without a change", f)
		}
	}
	src.setPushed(2, "p2")
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	got := mtimes()
	if !got["repos/1.json"] || !got["blobs.json"] || got["repos/2.json"] || got["index.json"] {
		t.Errorf("unchanged (true) or written (false): %v", got)
	}
	// A loaded index writes nothing either.
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.Chtimes(filepath.Join(dir, f), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := loaded.Save(); err != nil {
		t.Fatal(err)
	}
	for f, same := range mtimes() {
		if !same {
			t.Errorf("%s was written after Load", f)
		}
	}
}

func TestSaveRemovesTheFilesOfRepositoriesThatAreGone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "idx")
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.add(2, "acme", "b", "p", "x.yml")
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	src.drop(2)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "repos", "2.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the files of a removed repository remain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "repos", "1.json")); err != nil {
		t.Error(err)
	}
	// A repository that is archived has no file either.
	src.mutate(1, func(r *github.InstalledRepository) { r.Archived = true })
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "repos", "1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the files of an archived repository remain: %v", err)
	}
}

func parseOK(b []byte) (json.RawMessage, error) {
	return json.Marshal(map[string]int{"len": len(b)})
}

func extractSetup(t *testing.T) (*Index, *fakeSrc, Repository) {
	t.Helper()
	src := newFake()
	src.add(1, "acme", "a", "p", "a.yml", "b.yml", "c.yml")
	for _, p := range []string{"a.yml", "b.yml", "c.yml"} {
		src.blobs[sha(p)] = []byte("content of " + p)
	}
	ix := New(filepath.Join(t.TempDir(), "idx"))
	ix.Refresh(ctx, src, []string{"acme"})
	return ix, src, ix.Repositories()[0]
}

func TestExtractReadsABlobOnce(t *testing.T) {
	ix, src, repo := extractSetup(t)
	f := repo.Files[0]
	parses := 0
	parse := func(b []byte) (json.RawMessage, error) { parses++; return parseOK(b) }
	r1, err := ix.Extract(ctx, src, repo, f, "workflow/1", parse)
	if err != nil || string(r1) != `{"len":16}` {
		t.Fatalf("Extract = %s, %v", r1, err)
	}
	r2, err := ix.Extract(ctx, src, repo, f, "workflow/1", parse)
	if err != nil || string(r2) != string(r1) || src.blobsRd != 1 || parses != 1 {
		t.Errorf("second: %s, %v, blobs read = %d, parses = %d", r2, err, src.blobsRd, parses)
	}
	// Another kind is another entry.
	if _, err := ix.Extract(ctx, src, repo, f, "workflow/2", parse); err != nil || src.blobsRd != 2 {
		t.Errorf("another kind: %v, blobs read = %d", err, src.blobsRd)
	}
	// The result handed out is a copy.
	r1[0] = 'X'
	if r3, _ := ix.Extract(ctx, src, repo, f, "workflow/1", parse); r3[0] != '{' {
		t.Error("the cached result was changed through the returned slice")
	}
}

func TestExtractCachesAFailedParse(t *testing.T) {
	ix, src, repo := extractSetup(t)
	f := repo.Files[0]
	parses := 0
	bad := func([]byte) (json.RawMessage, error) { parses++; return nil, errors.New("not yaml: secret") }
	for i := 0; i < 2; i++ {
		if _, err := ix.Extract(ctx, src, repo, f, "workflow/1", bad); !errors.Is(err, ErrUnusable) || strings.Contains(err.Error(), "secret") {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	if src.blobsRd != 1 || parses != 1 {
		t.Errorf("blobs read = %d, parses = %d", src.blobsRd, parses)
	}
	// A result that is not JSON is a failed parse as well.
	if _, err := ix.Extract(ctx, src, repo, repo.Files[1], "workflow/1", func([]byte) (json.RawMessage, error) { return json.RawMessage(`{`), nil }); !errors.Is(err, ErrUnusable) {
		t.Errorf("invalid JSON result: %v", err)
	}
}

// A blob over the size limit or a Git LFS pointer cannot be had, however many
// times it is asked for: ErrUnread, remembered by the blob and the kind.
func TestExtractBlobsThatCannotBeRead(t *testing.T) {
	for name, rerr := range map[string]error{"too large": github.ErrTooLarge, "lfs": github.ErrLFSPointer} {
		t.Run(name, func(t *testing.T) {
			ix, _, repo := extractSetup(t)
			src := &errBlobSrc{fakeSrc: newFake(), err: fmt.Errorf("%w: x", rerr)}
			for i := 0; i < 2; i++ {
				if _, err := ix.Extract(ctx, src, repo, repo.Files[0], "k/1", parseOK); !errors.Is(err, ErrUnread) || errors.Is(err, ErrUnusable) {
					t.Fatalf("round %d: %v", i, err)
				}
			}
			if src.reads != 1 {
				t.Errorf("blob read %d times", src.reads)
			}
			// Another kind is asked for again.
			if _, err := ix.Extract(ctx, src, repo, repo.Files[0], "k/2", parseOK); !errors.Is(err, ErrUnread) || src.reads != 2 {
				t.Errorf("another kind: %v, reads = %d", err, src.reads)
			}
		})
	}
}

// A repository leaves the installation between two pages: every later
// repository moves up, one is on no page that is read, and the pages still
// add up to the total GitHub gives with the last of them.
func TestRefreshListingWhoseTotalChangesBetweenPagesIsNotUsed(t *testing.T) {
	var first, second []github.InstalledRepository
	for id := int64(1); id <= 100; id++ {
		first = append(first, github.InstalledRepository{ID: id, Owner: "acme", Name: fmt.Sprintf("r%d", id), DefaultBranch: "main", PushedAt: "p"})
	}
	second = append(second, github.InstalledRepository{ID: 102, Owner: "acme", Name: "r102", DefaultBranch: "main", PushedAt: "p"})
	src := newFake()
	src.listPages["acme"], src.listTotal["acme"], src.laterTotal["acme"] = [][]github.InstalledRepository{first, second}, 102, 101
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != ProblemListing || res.Problems[0].Detail != "the list of the repositories changed while it was read" {
		t.Fatalf("result = %+v", res)
	}
	if len(ix.Repositories()) != 0 {
		t.Errorf("repositories of a listing that is not used: %d", len(ix.Repositories()))
	}
}

// A repository with a YAML file the tree cannot list is not read: its files
// would not be all its YAML files.
func TestRefreshRepositoryWithAYAMLPathThatCannotBeListed(t *testing.T) {
	src := newFake()
	src.add(1, "acme", "a", "p", "x.yml")
	src.treeErr["acme/a"] = github.ErrTreePathUnusable
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != ProblemUnreadable || !strings.Contains(res.Problems[0].Detail, "a YAML file under a path that cannot be used") {
		t.Fatalf("result = %+v", res)
	}
}

// What is kept of a file is bounded by the file: a parser that makes more of
// it leaves the file unread, and that is remembered like any other result.
func TestExtractKeepsNoMoreThanAFileIsWorth(t *testing.T) {
	for name, tc := range map[string]struct {
		content, result int
		unread          bool
	}{
		"as much as the factor and the slack allow": {content: 100, result: resultFactor*100 + resultSlack, unread: false},
		"a byte more":                    {content: 100, result: resultFactor*100 + resultSlack + 1, unread: true},
		"the most of any file":           {content: maxResultBytes, result: maxResultBytes, unread: false},
		"more than the most of any file": {content: maxResultBytes, result: maxResultBytes + 1, unread: true},
	} {
		t.Run(name, func(t *testing.T) {
			ix, src, repo := extractSetup(t)
			src.blobs[repo.Files[0].SHA] = bytes.Repeat([]byte("a"), tc.content)
			parses := 0
			parse := func([]byte) (json.RawMessage, error) {
				parses++
				return json.RawMessage(`"` + strings.Repeat("r", tc.result-2) + `"`), nil
			}
			for i := 0; i < 2; i++ {
				got, err := ix.Extract(ctx, src, repo, repo.Files[0], "k/1", parse)
				if errors.Is(err, ErrUnread) != tc.unread || (!tc.unread && (err != nil || len(got) != tc.result)) {
					t.Fatalf("round %d: %d bytes, %v", i, len(got), err)
				}
			}
			if parses != 1 {
				t.Errorf("parsed %d times", parses)
			}
		})
	}
}

// The results of all files are bounded together. A file that would take them
// over the bound is not kept and not called unread: nothing is decided from
// files of which some could not be looked at.
func TestExtractStopsWhenTheResultsAreFull(t *testing.T) {
	old := maxCacheBytes
	maxCacheBytes = 2*(entryOverhead+int64(len(`{"len":16}`))) + entryOverhead/2
	defer func() { maxCacheBytes = old }()
	ix, src, repo := extractSetup(t)
	for i := 0; i < 2; i++ {
		if _, err := ix.Extract(ctx, src, repo, repo.Files[i], "k/1", parseOK); err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := ix.Extract(ctx, src, repo, repo.Files[2], "k/1", parseOK); !errors.Is(err, ErrFull) || errors.Is(err, ErrUnread) || errors.Is(err, ErrUnusable) {
			t.Fatalf("the file over the bound, round %d: %v", i, err)
		}
	}
	// What is kept is still given, and a file that cannot be had is not
	// remembered either.
	if got, err := ix.Extract(ctx, src, repo, repo.Files[0], "k/1", parseOK); err != nil || string(got) != `{"len":16}` {
		t.Errorf("a kept file: %s, %v", got, err)
	}
	bad := &errBlobSrc{fakeSrc: src, err: github.ErrTooLarge}
	if _, err := ix.Extract(ctx, bad, repo, repo.Files[2], "k/2", parseOK); !errors.Is(err, ErrFull) {
		t.Errorf("a file that cannot be had, over the bound: %v", err)
	}
	// Results that are over the bound when they are loaded are not used.
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	maxCacheBytes = entryOverhead
	if _, err := Load(ix.dir); err == nil {
		t.Error("results over the bound were loaded")
	}
}

// A blob whose content did not match its hash may be read right the next
// time: the error is returned as it is and nothing is remembered.
func TestExtractDoesNotRememberAHashMismatch(t *testing.T) {
	ix, _, repo := extractSetup(t)
	src := &errBlobSrc{fakeSrc: newFake(), err: fmt.Errorf("%w: x", github.ErrHashMismatch)}
	for i := 0; i < 2; i++ {
		_, err := ix.Extract(ctx, src, repo, repo.Files[0], "k/1", parseOK)
		if !errors.Is(err, github.ErrHashMismatch) || errors.Is(err, ErrUnusable) || errors.Is(err, ErrUnread) {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	if src.reads != 2 {
		t.Errorf("blob read %d times, want 2", src.reads)
	}
}

func TestExtractUnreadSurvivesSaveAndLoad(t *testing.T) {
	ix, src, repo := extractSetup(t)
	bad := &errBlobSrc{fakeSrc: src, err: github.ErrTooLarge}
	if _, err := ix.Extract(ctx, bad, repo, repo.Files[0], "k/1", parseOK); !errors.Is(err, ErrUnread) {
		t.Fatal(err)
	}
	if _, err := ix.Extract(ctx, src, repo, repo.Files[1], "k/1", parseOK); err != nil {
		t.Fatal(err)
	}
	ix.mu.Lock()
	ix.complete = false
	ix.mu.Unlock()
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(ix.dir, "blobs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"unread":true`); n != 1 {
		t.Errorf("blobs.json holds %d unread entries: %s", n, raw)
	}
	loaded, err := Load(ix.dir)
	if err != nil {
		t.Fatal(err)
	}
	again := &errBlobSrc{fakeSrc: newFake(), err: errors.New("must not be read")}
	if _, err := loaded.Extract(ctx, again, repo, repo.Files[0], "k/1", parseOK); !errors.Is(err, ErrUnread) || errors.Is(err, ErrUnusable) || again.reads != 0 {
		t.Errorf("after Load: %v, reads = %d", err, again.reads)
	}
	// An entry that is both ok and unread is not one this index wrote.
	bad2 := strings.Replace(string(raw), `"ok":true`, `"ok":true,"unread":true`, 1)
	if err := os.WriteFile(filepath.Join(ix.dir, "blobs.json"), []byte(bad2), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(ix.dir); err == nil {
		t.Error("an entry that is ok and unread was loaded")
	}
}

type errBlobSrc struct {
	*fakeSrc
	err   error
	reads int
}

func (s *errBlobSrc) ReadBlob(context.Context, string, string, int64) ([]byte, error) {
	s.reads++
	return nil, s.err
}

func TestExtractDoesNotStoreWhatReadingAgainMayChange(t *testing.T) {
	for name, rerr := range map[string]error{
		"budget": github.ErrBudgetExhausted, "bytes": github.ErrByteBudgetExhausted,
		"auth": github.ErrAuthRequired, "network": errors.New("connection reset"),
	} {
		t.Run(name, func(t *testing.T) {
			ix, src, repo := extractSetup(t)
			bad := &errBlobSrc{fakeSrc: src, err: rerr}
			if _, err := ix.Extract(ctx, bad, repo, repo.Files[0], "k/1", parseOK); !errors.Is(err, rerr) || errors.Is(err, ErrUnusable) {
				t.Fatalf("err = %v", err)
			}
			if got, err := ix.Extract(ctx, src, repo, repo.Files[0], "k/1", parseOK); err != nil || len(got) == 0 {
				t.Errorf("the next cycle: %s, %v", got, err)
			}
		})
	}
}

func TestExtractSurvivesSaveAndLoadAndIsPruned(t *testing.T) {
	ix, src, repo := extractSetup(t)
	for _, f := range repo.Files {
		if _, err := ix.Extract(ctx, src, repo, f, "workflow/1", parseOK); err != nil {
			t.Fatal(err)
		}
	}
	// A blob no file holds, kept by an index that is not complete, survives.
	stray := File{Path: "gone.yml", Size: 3, SHA: sha("gone")}
	src.blobs[stray.SHA] = []byte("stray")
	if _, err := ix.Extract(ctx, src, repo, stray, "workflow/1", parseOK); err != nil {
		t.Fatal(err)
	}
	// And one whose parse failed.
	src.blobs[sha("bad")] = []byte("bad")
	if _, err := ix.Extract(ctx, src, repo, File{Path: "bad", Size: 3, SHA: sha("bad")}, "workflow/1", func([]byte) (json.RawMessage, error) { return nil, errors.New("x") }); err == nil {
		t.Fatal("setup")
	}
	ix.mu.Lock()
	ix.complete = false
	ix.mu.Unlock()
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(ix.dir)
	if err != nil {
		t.Fatal(err)
	}
	src.blobsRd = 0
	for _, f := range repo.Files {
		if _, err := loaded.Extract(ctx, src, repo, f, "workflow/1", parseOK); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loaded.Extract(ctx, src, repo, stray, "workflow/1", parseOK); err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Extract(ctx, src, repo, File{Path: "bad", Size: 3, SHA: sha("bad")}, "workflow/1", parseOK); !errors.Is(err, ErrUnusable) {
		t.Errorf("a failed parse was forgotten: %v", err)
	}
	if src.blobsRd != 0 {
		t.Errorf("%d blobs read after Load", src.blobsRd)
	}
	// The content itself is never written.
	raw, err := os.ReadFile(filepath.Join(ix.dir, "blobs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "content of") {
		t.Error("file content in blobs.json")
	}

	// A complete Refresh makes Save drop what no file holds.
	src.reset(-1)
	loaded.Refresh(ctx, src, []string{"acme"})
	if !loaded.Complete() {
		t.Fatal("not complete")
	}
	if err := loaded.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := Load(ix.dir)
	if err != nil {
		t.Fatal(err)
	}
	src.blobsRd = 0
	for _, f := range repo.Files {
		if _, err := again.Extract(ctx, src, repo, f, "workflow/1", parseOK); err != nil {
			t.Fatal(err)
		}
	}
	if src.blobsRd != 0 {
		t.Error("a blob that a file holds was pruned")
	}
	if _, err := again.Extract(ctx, src, repo, stray, "workflow/1", parseOK); err != nil || src.blobsRd != 1 {
		t.Errorf("a blob no file holds was kept: %v, blobs read = %d", err, src.blobsRd)
	}
	if _, err := again.Extract(ctx, src, repo, File{Path: "bad", Size: 3, SHA: sha("bad")}, "workflow/1", parseOK); errors.Is(err, ErrUnusable) {
		t.Error("a failed parse of a blob no file holds was kept")
	}
}

// The file lists of all repositories together are bounded: a repository that
// would take them over the bound is not listed and is tried again, and it is
// listed once there is room.
func TestRefreshBoundsTheFileListsTogether(t *testing.T) {
	old := maxListedBytes
	maxListedBytes = 2*(fileOverhead+int64(len("x.yml"))) + fileOverhead/2
	defer func() { maxListedBytes = old }()

	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "x.yml")
	src.add(3, "acme", "c", "p1", "x.yml")
	ix := New(t.TempDir())
	res := ix.Refresh(ctx, src, []string{"acme"})
	repos := byName(ix)
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != ProblemUnreadable || res.Problems[0].Repository != "acme/c" ||
		!strings.Contains(res.Problems[0].Detail, "more files together than are listed") {
		t.Fatalf("result = %+v", res)
	}
	if repos["acme/a"].State != StateReady || repos["acme/b"].State != StateReady || repos["acme/c"].Files != nil {
		t.Errorf("repositories = %+v", repos)
	}
	// It stays so while nothing changes, and is not asked about again: not
	// after a restart either.
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(ix.dir)
	if err != nil {
		t.Fatal(err)
	}
	ix = loaded
	if res = ix.Refresh(ctx, src, []string{"acme"}); res.TreesRead != 0 {
		t.Errorf("%d trees were read again", res.TreesRead)
	}
	if res = ix.Refresh(ctx, src, []string{"acme"}); res.Complete || byName(ix)["acme/c"].State != StateUnreadable {
		t.Errorf("the second call: %+v", res)
	}
	// A repository leaves the installation: there is room for the third, also
	// when another one changed in the same cycle.
	src.drop(1)
	for i := range src.repos["acme"] {
		if src.repos["acme"][i].Name == "b" {
			src.repos["acme"][i].PushedAt = "p2"
		}
	}
	if res = ix.Refresh(ctx, src, []string{"acme"}); !res.Complete || byName(ix)["acme/c"].State != StateReady {
		t.Errorf("after a repository left: %+v, %+v", res, byName(ix)["acme/c"])
	}
}

// An index that was saved with more files than are listed together is not
// restored whole: the repositories past the bound are read again.
func TestLoadBoundsTheFileListsTogether(t *testing.T) {
	dir := t.TempDir()
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	src.add(2, "acme", "b", "p1", "x.yml")
	src.add(3, "acme", "c", "p1", "x.yml")
	ix := New(dir)
	if res := ix.Refresh(ctx, src, []string{"acme"}); !res.Complete {
		t.Fatalf("result = %+v", res)
	}
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}

	old := maxListedBytes
	maxListedBytes = 2*(fileOverhead+int64(len("x.yml"))) + fileOverhead/2
	defer func() { maxListedBytes = old }()
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	held, pending := 0, 0
	for _, r := range byName(loaded) {
		held += len(r.Files)
		if r.State == StatePending {
			pending++
		}
	}
	if held != 2 || pending != 1 {
		t.Errorf("%d files are held and %d repositories pending, want 2 and 1", held, pending)
	}
	// The one left out is read again, and found to be over the bound.
	res := loaded.Refresh(ctx, src, []string{"acme"})
	if res.Complete || len(res.Problems) != 1 || res.Problems[0].Kind != ProblemUnreadable {
		t.Errorf("after a refresh: %+v", res)
	}
}

// What is kept of one file is bounded when it is read back, too.
func TestLoadRefusesAParseResultOverItsBound(t *testing.T) {
	dir := t.TempDir()
	if err := New(dir).Save(); err != nil {
		t.Fatal(err)
	}
	big := `"` + strings.Repeat("a", maxResultBytes) + `"`
	blobs := fmt.Sprintf(`{"holds":"`+indexMark+`","version":%d,"entries":[{"kind":"k","sha":"s","ok":true,"result":%s}]}`, formatVersion, big)
	if err := os.WriteFile(filepath.Join(dir, blobsName), []byte(blobs), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "unusable entry") {
		t.Errorf("Load: %v", err)
	}
}

// The results of a kind the caller does not ask about are not restored, and
// are not written again.
func TestLoadLeavesBehindTheResultsOfOtherKinds(t *testing.T) {
	dir := t.TempDir()
	if err := New(dir).Save(); err != nil {
		t.Fatal(err)
	}
	blobs := fmt.Sprintf(`{"holds":"`+indexMark+`","version":%d,"entries":[{"kind":"compose/1","sha":"s","ok":true,"result":{"image":"left-behind"}},{"kind":"compose/2","sha":"s","ok":true,"result":{"image":"kept"}}]}`, formatVersion)
	if err := os.WriteFile(filepath.Join(dir, blobsName), []byte(blobs), 0o600); err != nil {
		t.Fatal(err)
	}
	ix, err := Load(dir, "compose/2", "workflow/2")
	if err != nil {
		t.Fatal(err)
	}
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, blobsName))
	if err != nil || strings.Contains(string(raw), "left-behind") || !strings.Contains(string(raw), "kept") {
		t.Errorf("saved %s, %v", raw, err)
	}
	// Without a kind named, every result is restored.
	if err := os.WriteFile(filepath.Join(dir, blobsName), []byte(blobs), 0o600); err != nil {
		t.Fatal(err)
	}
	if ix, err = Load(dir); err != nil {
		t.Fatal(err)
	}
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, blobsName)); err != nil || !strings.Contains(string(raw), "left-behind") {
		t.Errorf("saved %s, %v", raw, err)
	}
}

// Remove deletes what Save wrote, and nothing that is not of the index.
func TestRemove(t *testing.T) {
	save := func(t *testing.T) string {
		dir := filepath.Join(t.TempDir(), "github-index")
		src := newFake()
		src.add(1, "acme", "a", "p", "x.yml")
		ix := New(dir)
		ix.Refresh(ctx, src, []string{"acme"})
		if err := ix.Save(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tmpPrefix+"1"), []byte(`{"holds":"`+indexMark+`","ver`), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := save(t)
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory remains: %v", err)
	}
	if err := Remove(dir); err != nil {
		t.Errorf("no index: %v", err)
	}

	dir = save(t)
	others := []string{filepath.Join(dir, "state.json"), filepath.Join(dir, tmpPrefix+"state.json"), filepath.Join(dir, reposDir, "notes.json")}
	for _, f := range others {
		if err := os.WriteFile(f, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range others {
		if b, err := os.ReadFile(f); err != nil || string(b) != "kept" {
			t.Errorf("%s: %q, %v", f, b, err)
		}
	}
	removedFiles(t, dir)

	// A directory that is no index, whatever its files are named.
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, indexName), fmt.Appendf(nil, `{"version":%d}`, formatVersion), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, blobsName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 2 {
		t.Errorf("what is no index was removed: %v, %v", ents, err)
	}
}

// A directory that holds other files is not made an index of, and one a Save
// was cut short in is used again.
func TestSaveLeavesADirectoryThatIsNoIndex(t *testing.T) {
	for what, files := range map[string]map[string]string{
		"named as the files of an index": {filepath.Join(reposDir, "42.json"): "kept", blobsName: "kept"},
		"other files":                    {"notes.txt": "kept"},
		"another index.json":             {indexName: `{"version":1}`, blobsName: "kept"},
		"one of the same names":          {indexName: `{"version":1,"last_read":1,"repositories":[{"id":42}]}`, filepath.Join(reposDir, "42.json"): "kept"},
		"an index.json that is no JSON":  {indexName: "kept"},
	} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if err := New(dir).Save(); err == nil {
				t.Errorf("%s: saved", what)
			}
		}
		if err := Remove(dir); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		for name, data := range files {
			if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != data {
				t.Errorf("%s: %s is %q, %v", what, name, b, err)
			}
		}
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: the directory is %v, %v", what, fi.Mode(), err)
		}
	}

	dir := filepath.Join(t.TempDir(), "github-index")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, tmpPrefix+"7"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(dir).claim(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, blobsName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := New(dir).Save(); err != nil {
		t.Errorf("behind a Save that was cut short: %v", err)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory remains: %v", err)
	}
}

// What Save wrote is gone after Remove, one by one, when other files are there.
func removedFiles(t *testing.T, dir string) {
	t.Helper()
	for _, f := range []string{indexName, blobsName, tmpPrefix + "1", filepath.Join(reposDir, "1.json")} {
		if _, err := os.Stat(filepath.Join(dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remains: %v", f, err)
		}
	}
}

// Behind a link in the place of the repositories' directory are the files of
// somebody else, although the index is one of this program.
func TestAnIndexWithALinkForItsRepositoriesIsLeft(t *testing.T) {
	dir, other := filepath.Join(t.TempDir(), "github-index"), t.TempDir()
	if err := New(dir).Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(other, 0o755); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(other, "42.json")
	if err := os.WriteFile(kept, []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, reposDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(dir, reposDir)); err != nil {
		t.Skip(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("loaded")
	}
	if err := New(dir).Save(); err == nil {
		t.Error("saved")
	}
	if err := Remove(dir); err == nil {
		t.Error("removed")
	}
	if b, err := os.ReadFile(kept); err != nil || string(b) != "kept" {
		t.Errorf("the file behind the link is %q, %v", b, err)
	}
	if fi, err := os.Stat(other); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the directory behind the link is %v, %v", fi.Mode(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, indexName)); err != nil {
		t.Errorf("the index: %v", err)
	}
}

// An index.json that is a link to that of another index does not make the
// directory it is in one.
func TestADirectoryWithALinkToAnIndexIsLeft(t *testing.T) {
	old, dir := filepath.Join(t.TempDir(), "old"), t.TempDir()
	if err := New(old).Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, reposDir), 0o755); err != nil {
		t.Fatal(err)
	}
	kept := []string{filepath.Join(dir, blobsName), filepath.Join(dir, reposDir, "42.json")}
	for _, p := range kept {
		if err := os.WriteFile(p, []byte("kept"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(old, indexName), filepath.Join(dir, indexName)); err != nil {
		t.Skip(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("loaded")
	}
	if err := New(dir).Save(); err == nil {
		t.Error("saved")
	}
	if err := Remove(dir); err != nil {
		t.Error(err)
	}
	for _, p := range append(kept, filepath.Join(old, indexName)) {
		if b, err := os.ReadFile(p); err != nil || len(b) == 0 || p != filepath.Join(old, indexName) && string(b) != "kept" {
			t.Errorf("%s is %q, %v", filepath.Base(p), b, err)
		}
	}
}

// A file of another program under a name the index would use is neither
// removed nor written over.
func TestFilesOfOthersUnderTheNamesOfTheIndexAreLeft(t *testing.T) {
	dir := t.TempDir()
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err != nil {
		t.Fatal(err)
	}
	const content = `{"version":1,"findings":{}}`
	states := []string{filepath.Join(dir, reposDir, "42.json"), filepath.Join(dir, tmpPrefix+"1"), filepath.Join(dir, reposDir, tmpPrefix+"1")}
	for _, p := range states {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string) {
		t.Helper()
		for _, p := range states {
			if b, err := os.ReadFile(p); err != nil || string(b) != content {
				t.Errorf("%s: %s is %q, %v", when, filepath.Base(p), b, err)
			}
		}
	}
	if err := ix.Save(); err != nil {
		t.Error(err)
	}
	check("after a Save")
	src.add(42, "acme", "b", "p1", "x.yml")
	ix.Refresh(ctx, src, []string{"acme"})
	if err := ix.Save(); err == nil {
		t.Error("saved over it")
	}
	check("after a Save of the repository of that number")
	if err := Remove(dir); err != nil {
		t.Error(err)
	}
	check("after Remove")
	if _, err := os.Stat(filepath.Join(dir, reposDir, "1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file of the index remains: %v", err)
	}
}

// A link in the place of the directory, to where the index is to be kept, stays
// when the index is removed.
func TestRemoveLeavesTheLinkToTheDirectory(t *testing.T) {
	dir, target := filepath.Join(t.TempDir(), "github-index"), t.TempDir()
	if err := os.Symlink(target, dir); err != nil {
		t.Skip(err)
	}
	if err := New(dir).Save(); err != nil {
		t.Fatal(err)
	}
	if err := Remove(dir); err != nil {
		t.Fatal(err)
	}
	if to, err := os.Readlink(dir); err != nil || to != target {
		t.Errorf("the link leads to %q, %v", to, err)
	}
	if ents, err := os.ReadDir(target); err != nil || len(ents) != 0 {
		t.Errorf("behind it are %v, %v", ents, err)
	}
	if err := New(dir).Save(); err != nil {
		t.Errorf("used again: %v", err)
	}
}

// A file under the name of the index that is not one of this program is not
// read: it may be of any size.
func TestAFileThatIsNoIndexIsNotRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, indexName)
	if err := os.WriteFile(p, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	const size = 1 << 40
	if err := os.Truncate(p, size); err != nil {
		t.Skip(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("loaded")
	}
	if err := New(dir).Save(); err == nil {
		t.Error("saved")
	}
	if err := Remove(dir); err != nil {
		t.Error(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Size() != size {
		t.Errorf("the file is %v, %v", fi, err)
	}
}

// The index is written whole to a directory that was emptied behind it.
func TestSaveWritesTheIndexToAnEmptiedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "github-index")
	src := newFake()
	src.add(1, "acme", "a", "p1", "x.yml")
	ix := New(dir)
	ix.Refresh(ctx, src, []string{"acme"})
	for range 2 {
		if err := ix.Save(); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if r := byName(loaded)["acme/a"]; r.State != StateReady || len(r.Files) != 1 {
			t.Errorf("read back: %+v", r)
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
}
