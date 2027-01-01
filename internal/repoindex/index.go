// Package repoindex keeps an index of the repositories an app installation
// reaches: which repositories there are and which files each one holds at the
// head of its default branch. The index is brought up to date a few requests
// at a time, kept on disk between cycles, and holds the results of parsing
// the files it was asked about so that a blob is read once.
package repoindex

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// maxListingPages bounds the pages read for one owner (100 repositories a
// page).
const maxListingPages = 100

// Source is what the index reads GitHub with (implemented by *github.Client).
type Source interface {
	InstallationRepositories(ctx context.Context, owner string, page int) (repos []github.InstalledRepository, total int64, err error)
	ResolveBranch(ctx context.Context, repo, branch string) (string, error)
	RootTree(ctx context.Context, repo, sha string) (string, error)
	RecursiveTree(ctx context.Context, repo, treeSHA string) ([]github.TreeFile, bool, error)
	ReadBlob(ctx context.Context, repo, sha string, size int64) ([]byte, error)
}

// State is how far the index has a repository.
type State string

const (
	StatePending    State = "pending"    // its files are still to be read
	StateReady      State = "ready"      // Files are those of Commit
	StateTruncated  State = "truncated"  // GitHub cannot list its files in one answer, or the answer is over the size limit
	StateUnreadable State = "unreadable" // its branch or tree could not be read; tried again in the next cycle
)

// File is a regular file or a symbolic link of a repository.
type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	SHA  string `json:"sha"`
	// Link is set for a symbolic link; its content is the path it leads to.
	Link bool `json:"link,omitempty"`
}

// Repository is what the index knows of one repository.
type Repository struct {
	ID            int64
	Owner, Name   string
	Private       bool
	Archived      bool // archived or disabled: never read, never a candidate
	DefaultBranch string
	PushedAt      string
	State         State
	Commit        string // head of DefaultBranch the files are of; "" for a repository without commits
	Files         []File // sorted by Path; nil unless State is ready
	Detail        string // for truncated and unreadable: what happened, without any response text
}

// FullName returns the repository as owner/name.
func (r Repository) FullName() string { return r.Owner + "/" + r.Name }

// Result is what a call of Refresh found.
type Result struct {
	Complete     bool      // every owner was listed and every repository is ready (or archived)
	Repositories int       // repositories the installations reach
	TreesRead    int       // trees read by this call
	Pending      int       // repositories still to be read
	Problems     []Problem // sorted by owner, then repository
}

// Problem is something a call of Refresh could not do.
type Problem struct {
	Owner      string
	Repository string // owner/name, "" for a problem of the owner's listing
	Kind       string // "listing", "truncated", "unreadable"
	Detail     string
}

// Kinds of Problem.
const (
	ProblemListing    = "listing"
	ProblemTruncated  = "truncated"
	ProblemUnreadable = "unreadable"
)

// ErrUnusable is returned by Extract for a blob whose parse failed: the file
// is not what the parser reads.
var ErrUnusable = errors.New("repoindex: the file cannot be used")

// ErrUnread is returned by Extract for a blob whose content cannot be had,
// for a reason that asking again does not change (over the size limit, a Git
// LFS pointer), and for one that parses into more than is kept of a file.
// What the file says is not known.
var ErrUnread = errors.New("repoindex: the content of the file cannot be read")

// ErrFull is returned by Extract when the results that are kept have reached
// their bound: the repositories hold more files to parse than the index
// keeps the results of.
var ErrFull = errors.New("repoindex: the parse results are over their bound")

const (
	// maxResultBytes bounds what is kept of one file, and what is kept may
	// not be more than resultFactor times the file and resultSlack bytes: a
	// file is not made into more than it is.
	maxResultBytes = 256 << 10
	resultFactor   = 2
	resultSlack    = 1024
	// entryOverhead is what a file that is kept counts for besides its
	// result.
	entryOverhead = 128
)

// maxCacheBytes bounds what is kept of all files.
var maxCacheBytes int64 = 64 << 20

// maxListedBytes bounds the file lists of all repositories together: the
// paths, and fileOverhead for each file.
var maxListedBytes int64 = 64 << 20

const fileOverhead = 96

// listed is what the file list of a repository counts for.
func listed(files []File) int64 {
	n := int64(len(files)) * fileOverhead
	for _, f := range files {
		n += int64(len(f.Path))
	}
	return n
}

// entry is a repository of the index with what Save has still to write.
type entry struct {
	Repository
	filesDirty bool // Files or Commit changed since they were last written
	// needs is what the files count for when they are left out because the
	// repositories hold more than are listed together, else 0. They are not
	// read again before there is room for them.
	needs int64
}

// Index is the state of the index. Refresh and Save may not run at the same
// time as each other; Extract may run at any time.
type Index struct {
	dir string

	mu       sync.Mutex // repos, lastRead, complete
	repos    map[int64]*entry
	lastRead int64 // ID of the repository whose files Refresh last tried to read
	complete bool

	cmu        sync.Mutex // cache, cacheBytes
	cache      map[cacheKey]cacheValue
	cacheBytes int64 // what the entries of cache count for

	lastMeta  []byte // what Save last found on disk or wrote
	lastBlobs []byte
}

type cacheKey struct{ kind, sha string }

type cacheValue struct {
	ok     bool
	unread bool // the content could not be had; ok is false
	result json.RawMessage
}

// New returns an empty index kept in dir.
func New(dir string) *Index {
	return &Index{
		dir:   dir,
		repos: map[int64]*entry{},
		cache: map[cacheKey]cacheValue{},
	}
}

// Complete reports what the last Refresh found; false before the first.
func (ix *Index) Complete() bool {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	return ix.complete
}

// Repositories returns the repositories of the index, sorted by owner and
// name (case-insensitively), whatever their state.
func (ix *Index) Repositories() []Repository {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	out := make([]Repository, 0, len(ix.repos))
	for _, e := range ix.repos {
		out = append(out, e.Repository)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Owner), strings.ToLower(out[j].Owner)
		if a != b {
			return a < b
		}
		an, bn := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if an != bn {
			return an < bn
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Refresh brings the index up to date with the installations of owners, as
// far as the requests src has left go. It never returns an error: what could
// not be done is in the result and is tried again by the next call.
func (ix *Index) Refresh(ctx context.Context, src Source, owners []string) Result {
	ix.mu.Lock()
	defer ix.mu.Unlock()

	names := normalizeOwners(owners)
	wanted := make(map[string]bool, len(names))
	for _, n := range names {
		wanted[n] = true
	}
	for id, e := range ix.repos {
		if !wanted[strings.ToLower(e.Owner)] {
			delete(ix.repos, id)
		}
	}

	allListed, stopped := true, false
	var problems []Problem
	for _, owner := range names {
		repos, detail, stop := listOwner(ctx, src, owner)
		if detail != "" {
			allListed = false
			problems = append(problems, Problem{Owner: owner, Kind: ProblemListing, Detail: detail})
			if stop {
				// Nothing more is asked of GitHub in this call.
				stopped = true
				break
			}
			continue
		}
		ix.applyListing(owner, repos)
	}

	trees := 0
	if !stopped {
		trees = ix.readPending(ctx, src)
		if ix.makeRoom() {
			trees += ix.readPending(ctx, src)
		}
	}

	res := Result{Repositories: len(ix.repos), TreesRead: trees}
	allReady := true
	for _, e := range ix.repos {
		switch e.State {
		case StateReady:
		case StatePending:
			allReady = false
			res.Pending++
		case StateTruncated:
			allReady = false
			problems = append(problems, Problem{Owner: e.Owner, Repository: e.FullName(), Kind: ProblemTruncated, Detail: e.Detail})
		case StateUnreadable:
			allReady = false
			problems = append(problems, Problem{Owner: e.Owner, Repository: e.FullName(), Kind: ProblemUnreadable, Detail: e.Detail})
		}
	}
	sort.Slice(problems, func(i, j int) bool {
		a, b := problems[i], problems[j]
		if x, y := strings.ToLower(a.Owner), strings.ToLower(b.Owner); x != y {
			return x < y
		}
		if x, y := strings.ToLower(a.Repository), strings.ToLower(b.Repository); x != y {
			return x < y
		}
		return a.Kind < b.Kind
	})
	res.Problems = problems
	res.Complete = allListed && allReady
	ix.complete = res.Complete
	return res
}

// normalizeOwners lowers the owners, drops empty ones and duplicates, and
// sorts them.
func normalizeOwners(owners []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, o := range owners {
		o = strings.ToLower(strings.TrimSpace(o))
		if o == "" || seen[o] {
			continue
		}
		seen[o] = true
		out = append(out, o)
	}
	sort.Strings(out)
	return out
}

// listOwner reads every page of the installation of owner. A non-empty detail
// says why the listing could not be read to its end; stop is set when no
// further request should be made now (the requests ran out, GitHub limits
// them, or ctx ended). A listing whose pages do not add up to the number of
// repositories GitHub gives for it changed while it was read, and is not used.
func listOwner(ctx context.Context, src Source, owner string) (repos []github.InstalledRepository, detail string, stop bool) {
	seen := map[int64]bool{}
	var first int64
	for page := 1; ; page++ {
		if page > maxListingPages {
			return nil, "the installation reaches more than 10000 repositories", false
		}
		got, total, err := src.InstallationRepositories(ctx, owner, page)
		if err != nil {
			stop := errors.Is(err, github.ErrBudgetExhausted) || errors.Is(err, github.ErrRateLimited) || ctx.Err() != nil
			return nil, errorDetail(err), stop
		}
		if page == 1 {
			first = total
		}
		if total != first {
			return nil, "the list of the repositories changed while it was read", false
		}
		for _, r := range got {
			if seen[r.ID] {
				return nil, "the list of the repositories changed while it was read", false
			}
			seen[r.ID] = true
			repos = append(repos, r)
		}
		if int64(page)*github.InstalledPerPage >= total || len(got) == 0 {
			if int64(len(repos)) != total {
				return nil, "the list of the repositories changed while it was read", false
			}
			return repos, "", false
		}
	}
}

// applyListing makes the repositories of owner those of a complete listing.
func (ix *Index) applyListing(owner string, listed []github.InstalledRepository) {
	inListing := make(map[int64]bool, len(listed))
	for _, r := range listed {
		inListing[r.ID] = true
	}
	for id, e := range ix.repos {
		if strings.ToLower(e.Owner) == owner && !inListing[id] {
			delete(ix.repos, id)
		}
	}
	for _, r := range listed {
		archived := r.Archived || r.Disabled
		e, ok := ix.repos[r.ID]
		if !ok {
			e = &entry{Repository: Repository{ID: r.ID, State: StatePending}}
			ix.repos[r.ID] = e
		}
		changed := !ok || e.Archived != archived || e.PushedAt != r.PushedAt || e.DefaultBranch != r.DefaultBranch
		e.Owner, e.Name, e.Private, e.Archived = r.Owner, r.Name, r.Private, archived
		e.PushedAt, e.DefaultBranch = r.PushedAt, r.DefaultBranch
		switch {
		case archived:
			e.reset(StateReady)
		case changed || e.State == StateUnreadable && e.needs == 0:
			e.reset(StatePending)
		}
	}
}

// reset puts the repository in state with nothing read.
func (e *entry) reset(state State) {
	if e.Commit != "" || e.Files != nil {
		e.filesDirty = true
	}
	e.State, e.Commit, e.Files, e.Detail, e.needs = state, "", nil, "", 0
}

// makeRoom has the repositories read again that were left out for want of room
// and that there is room for by now, and reports whether there are any. It
// waits until no other is to be read: those may take the room.
func (ix *Index) makeRoom() (any bool) {
	var total int64
	var waiting []*entry
	for _, e := range ix.repos {
		if e.State == StatePending {
			return false
		}
		if total += listed(e.Files); e.needs > 0 {
			waiting = append(waiting, e)
		}
	}
	sort.Slice(waiting, func(i, j int) bool { return waiting[i].ID < waiting[j].ID })
	for _, e := range waiting {
		if total+e.needs <= maxListedBytes {
			total += e.needs
			e.reset(StatePending)
			any = true
		}
	}
	return any
}

// readPending reads the files of the pending repositories, in the order of
// their IDs starting after the repository tried last, and returns the number
// of trees read.
func (ix *Index) readPending(ctx context.Context, src Source) int {
	var ids []int64
	for id, e := range ix.repos {
		if e.State == StatePending {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	start := sort.Search(len(ids), func(i int) bool { return ids[i] > ix.lastRead })
	order := append(append([]int64(nil), ids[start:]...), ids[:start]...)

	var total int64
	for _, e := range ix.repos {
		total += listed(e.Files)
	}
	trees := 0
	for _, id := range order {
		if ctx.Err() != nil {
			break
		}
		e := ix.repos[id]
		ix.lastRead = id
		read, stop := e.read(ctx, src)
		if read {
			trees++
		}
		if total += listed(e.Files); total > maxListedBytes {
			// The repositories hold more files than are listed. The one read
			// last is left out until there is room for it.
			e.needs = listed(e.Files)
			total -= e.needs
			e.State, e.Commit, e.Files, e.Detail = StateUnreadable, "", nil, "the installed repositories hold more files together than are listed"
			e.filesDirty = true
		}
		if stop {
			break
		}
	}
	return trees
}

// read reads the files of the repository. treeRead reports that a tree was
// read; stop that the requests ran out, or ctx ended, and nothing more should
// be read.
func (e *entry) read(ctx context.Context, src Source) (treeRead, stop bool) {
	full := e.FullName()
	if e.DefaultBranch == "" {
		e.markReady("", nil)
		return false, false
	}
	commit, err := src.ResolveBranch(ctx, full, e.DefaultBranch)
	// GitHub answers 409 for a reference of a repository without commits. A
	// branch it does not find is another matter: the repository may have
	// files that were not seen.
	var status *github.StatusError
	if errors.As(err, &status) && status.Status == http.StatusConflict {
		e.markReady("", nil)
		return false, false
	}
	if err != nil {
		return false, e.fail(ctx, err)
	}
	tree, err := src.RootTree(ctx, full, commit)
	if err != nil {
		return false, e.fail(ctx, err)
	}
	files, truncated, err := src.RecursiveTree(ctx, full, tree)
	switch {
	case errors.Is(err, github.ErrTooLarge):
		e.markTruncated("the file listing is over the size limit")
		return false, false
	case err != nil:
		return false, e.fail(ctx, err)
	case truncated:
		e.markTruncated("GitHub cannot list all the files of the repository in one answer")
		return true, false
	}
	list := make([]File, 0, len(files))
	for _, f := range files {
		list = append(list, File{Path: f.Path, Size: f.Size, SHA: f.SHA, Link: f.Link})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	e.markReady(commit, list)
	return true, false
}

func (e *entry) markReady(commit string, files []File) {
	e.State, e.Commit, e.Files, e.Detail = StateReady, commit, files, ""
	e.filesDirty = true
}

func (e *entry) markTruncated(detail string) {
	e.State, e.Commit, e.Files, e.Detail = StateTruncated, "", nil, detail
	e.filesDirty = true
}

// fail records why the repository could not be read. It reports stop when the
// repository stays pending because no more can be read now.
func (e *entry) fail(ctx context.Context, err error) (stop bool) {
	// A rate limit is not a fault of the repository: asking for the next one
	// would only be refused as well.
	if errors.Is(err, github.ErrBudgetExhausted) || errors.Is(err, github.ErrRateLimited) || ctx.Err() != nil {
		return true
	}
	e.State, e.Commit, e.Files, e.Detail = StateUnreadable, "", nil, errorDetail(err)
	e.filesDirty = true
	return false
}

// errorDetail names the kind of an error in a fixed sentence: the text of the
// error itself may hold what a response said.
func errorDetail(err error) string {
	// No request was sent when no credential could be obtained, so this is
	// not an answer of GitHub to one: the reason says what failed, which may
	// be the network of this host.
	var ce *github.CredentialError
	if errors.As(err, &ce) {
		return "no credential could be obtained: " + ce.Reason
	}
	switch {
	case errors.Is(err, github.ErrBudgetExhausted):
		return "the request budget ran out"
	case errors.Is(err, github.ErrNotFound):
		return "GitHub did not find the branch or the tree"
	case errors.Is(err, github.ErrAuthRequired):
		return "GitHub did not accept the credentials"
	case errors.Is(err, github.ErrForbidden):
		return "GitHub refused access"
	case errors.Is(err, github.ErrRateLimited):
		return "GitHub rate limited the requests"
	case errors.Is(err, github.ErrTooLarge):
		return "a response from GitHub was over the size limit"
	case errors.Is(err, github.ErrTreePathUnusable):
		return "the repository holds a YAML file under a path that cannot be used (a backslash, a control character or more than 1024 bytes), so not every file of it can be looked at"
	case errors.Is(err, github.ErrBadResponse):
		return "GitHub answered with a response that could not be used"
	case errors.Is(err, github.ErrInvalidInput):
		return "the name of the repository, its branch or its owner cannot be used"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "the request was cancelled or timed out"
	}
	return "the request to GitHub failed"
}

// Extract returns what parse made of the file, from the cache when the same
// blob was parsed before with the same kind. A blob that is not cached is
// read with src and parsed; the result is cached whether parse succeeded or
// not, and so is that the content cannot be had, so a blob is read once. kind
// names the parser and its version, like "workflow/1". Only the result of
// parse is kept, never the content.
func (ix *Index) Extract(ctx context.Context, src Source, repo Repository, f File, kind string, parse func(content []byte) (json.RawMessage, error)) (json.RawMessage, error) {
	key := cacheKey{kind: kind, sha: f.SHA}
	ix.cmu.Lock()
	v, ok := ix.cache[key]
	ix.cmu.Unlock()
	if ok {
		return v.get()
	}
	content, err := src.ReadBlob(ctx, repo.FullName(), f.SHA, f.Size)
	switch {
	case errors.Is(err, github.ErrTooLarge), errors.Is(err, github.ErrLFSPointer):
		if !ix.put(key, cacheValue{unread: true}) {
			return nil, ErrFull
		}
		return nil, ErrUnread
	case err != nil:
		return nil, err
	}
	res, perr := parse(content)
	switch {
	case perr != nil || !json.Valid(res):
		v = cacheValue{}
	case len(res) > maxResultBytes || len(res) > resultFactor*len(content)+resultSlack:
		v = cacheValue{unread: true}
	default:
		v = cacheValue{ok: true, result: append(json.RawMessage(nil), res...)}
	}
	if !ix.put(key, v) {
		return nil, ErrFull
	}
	return v.get()
}

// cost is what an entry of the cache counts for.
func (v cacheValue) cost() int64 { return int64(len(v.result)) + entryOverhead }

// put keeps a result. It reports false, and keeps nothing, when the results
// would then be over their bound.
func (ix *Index) put(key cacheKey, v cacheValue) bool {
	ix.cmu.Lock()
	defer ix.cmu.Unlock()
	if old, has := ix.cache[key]; has {
		ix.cacheBytes -= old.cost()
		delete(ix.cache, key)
	}
	if ix.cacheBytes+v.cost() > maxCacheBytes {
		return false
	}
	ix.cache[key] = v
	ix.cacheBytes += v.cost()
	return true
}

// get returns a copy of the result of a cached parse, or why there is none.
func (v cacheValue) get() (json.RawMessage, error) {
	if v.unread {
		return nil, ErrUnread
	}
	if !v.ok {
		return nil, ErrUnusable
	}
	return append(json.RawMessage(nil), v.result...), nil
}
