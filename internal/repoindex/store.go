package repoindex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// The index is kept in three kinds of files, so that the files of one
// repository are rewritten without the rest:
//
//	index.json       the repositories without their files, and where reading stopped
//	repos/<id>.json  the commit and the files of one ready repository
//	blobs.json       what parsing the files that were asked about made of them
const (
	formatVersion = 6

	indexName = "index.json"
	blobsName = "blobs.json"
	reposDir  = "repos"
	tmpPrefix = ".kestrelynx-tmp-"

	// indexMark is what the files are told from those of another program by.
	indexMark = "kestrelynx-github-repositories"
)

type indexFile struct {
	Holds        string     `json:"holds"`
	Version      int        `json:"version"`
	LastRead     int64      `json:"last_read"`
	Repositories []repoMeta `json:"repositories"`
}

type repoMeta struct {
	ID            int64  `json:"id"`
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	DefaultBranch string `json:"default_branch"`
	PushedAt      string `json:"pushed_at"`
	State         State  `json:"state"`
	Commit        string `json:"commit"`
	Detail        string `json:"detail"`
	Needs         int64  `json:"needs,omitempty"`
}

// The mark comes first in each of the files: isOurs looks for it there.

type repoFile struct {
	Holds   string `json:"holds"`
	Version int    `json:"version"`
	Commit  string `json:"commit"`
	Files   []File `json:"files"`
}

type blobsFile struct {
	Holds   string      `json:"holds"`
	Version int         `json:"version"`
	Entries []blobEntry `json:"entries"`
}

type blobEntry struct {
	Kind   string          `json:"kind"`
	SHA    string          `json:"sha"`
	OK     bool            `json:"ok"`
	Unread bool            `json:"unread,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

// hasFile reports whether the repository's files are kept in a file of their
// own.
func (e *entry) hasFile() bool { return e.State == StateReady && e.Commit != "" }

// Load reads the index kept in dir. A directory that does not exist yet is an
// empty index. A file that cannot be read, or one of another format version,
// is an error; the caller then starts from New(dir). A repository whose files
// are missing, are not those of its commit (a Save that was cut short), or do
// not fit in what is listed of all repositories together, is read again.
//
// kinds are the kinds of parse results the caller asks about. With any given,
// the results of every other kind are left behind and the next Save writes
// the file without them: a parser that changed what it keeps takes a new
// kind, and what the one before it kept is not held on to.
func Load(dir string, kinds ...string) (*Index, error) {
	ix := New(dir)
	raw, err := readFile(filepath.Join(dir, indexName))
	if errors.Is(err, fs.ErrNotExist) {
		return ix, nil
	}
	if err != nil {
		return nil, fmt.Errorf("repoindex: read the index: %w", err)
	}
	if err := ownRepos(dir); err != nil {
		return nil, err
	}
	var f indexFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, errors.New("repoindex: the index is not valid JSON")
	}
	if f.Version != formatVersion {
		return nil, fmt.Errorf("repoindex: the index has format version %d, not %d", f.Version, formatVersion)
	}
	ix.lastRead = f.LastRead
	var total int64
	for _, m := range f.Repositories {
		e, err := m.entry()
		if err != nil {
			return nil, err
		}
		if _, dup := ix.repos[e.ID]; dup {
			return nil, errors.New("repoindex: the index lists a repository twice")
		}
		ix.repos[e.ID] = e
		if !e.hasFile() {
			continue
		}
		files, ok, err := readRepoFile(dir, e.ID, e.Commit)
		if err != nil {
			return nil, err
		}
		if total += listed(files); !ok || total > maxListedBytes {
			// The files are missing, or more than are listed together: the
			// repository is read again, which bounds them.
			total -= listed(files)
			e.reset(StatePending)
			continue
		}
		e.Files = files
	}
	ix.lastMeta = raw
	if err := ix.loadBlobs(kinds); err != nil {
		return nil, err
	}
	return ix, nil
}

func (m repoMeta) entry() (*entry, error) {
	switch m.State {
	case StatePending, StateReady, StateTruncated, StateUnreadable:
	default:
		return nil, fmt.Errorf("repoindex: the index holds a repository in the state %q", m.State)
	}
	if _, err := github.ParseRepo(m.Owner + "/" + m.Name); err != nil || m.ID <= 0 {
		return nil, errors.New("repoindex: the index holds a repository with an unusable name")
	}
	return &entry{Repository: Repository{
		ID: m.ID, Owner: m.Owner, Name: m.Name, Private: m.Private, Archived: m.Archived,
		DefaultBranch: m.DefaultBranch, PushedAt: m.PushedAt, State: m.State, Commit: m.Commit, Detail: m.Detail,
	}, needs: m.Needs}, nil
}

// readRepoFile reads the files of a repository of the given commit. ok is
// false when the file is missing or is of another commit.
func readRepoFile(dir string, id int64, commit string) (files []File, ok bool, err error) {
	raw, err := readFile(repoPath(dir, id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("repoindex: read the files of repository %d: %w", id, err)
	}
	var f repoFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, false, fmt.Errorf("repoindex: the files of repository %d are not valid JSON", id)
	}
	if f.Version != formatVersion {
		return nil, false, fmt.Errorf("repoindex: the files of repository %d have format version %d, not %d", id, f.Version, formatVersion)
	}
	if f.Commit != commit {
		return nil, false, nil
	}
	if f.Files == nil {
		f.Files = []File{}
	}
	sort.Slice(f.Files, func(i, j int) bool { return f.Files[i].Path < f.Files[j].Path })
	return f.Files, true, nil
}

func repoPath(dir string, id int64) string {
	return filepath.Join(dir, reposDir, strconv.FormatInt(id, 10)+".json")
}

func (ix *Index) loadBlobs(kinds []string) error {
	raw, err := readFile(filepath.Join(ix.dir, blobsName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("repoindex: read the parse results: %w", err)
	}
	var f blobsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return errors.New("repoindex: the parse results are not valid JSON")
	}
	if f.Version != formatVersion {
		return fmt.Errorf("repoindex: the parse results have format version %d, not %d", f.Version, formatVersion)
	}
	asked := map[string]bool{}
	for _, k := range kinds {
		asked[k] = true
	}
	for _, b := range f.Entries {
		if len(asked) > 0 && !asked[b.Kind] {
			continue
		}
		if b.Kind == "" || b.SHA == "" || len(b.Result) > maxResultBytes || (b.OK && (b.Unread || !json.Valid(b.Result))) {
			return errors.New("repoindex: the parse results hold an unusable entry")
		}
		if !ix.put(cacheKey{kind: b.Kind, sha: b.SHA}, cacheValue{ok: b.OK, unread: b.Unread, result: b.Result}) {
			return errors.New("repoindex: the parse results are over their bound")
		}
	}
	ix.lastBlobs = raw
	return nil
}

// Save writes the index to its directory. Only what changed since the last
// Save, or since Load, is written. The parse results of blobs that no
// repository holds any more are dropped, but only when the last Refresh was
// complete: an index that is still being read may yet need them.
//
// A directory that holds files and no index is somebody else's: nothing of it
// is changed, and Save returns an error. So it does when the directory of the
// repositories' files, or index.json, is a link.
func (ix *Index) Save() error {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.cmu.Lock()
	defer ix.cmu.Unlock()

	if err := ix.claim(); err != nil {
		return err
	}
	if err := ownRepos(ix.dir); err != nil {
		return err
	}
	if err := ensureDir(ix.dir); err != nil {
		return err
	}
	if err := ensureDir(filepath.Join(ix.dir, reposDir)); err != nil {
		return err
	}

	keep := map[string]bool{}
	var written []*entry
	for id, e := range ix.repos {
		if !e.hasFile() {
			continue
		}
		name := strconv.FormatInt(id, 10) + ".json"
		keep[name] = true
		if _, err := os.Stat(repoPath(ix.dir, id)); !e.filesDirty && err == nil {
			continue
		}
		data, err := json.Marshal(repoFile{Holds: indexMark, Version: formatVersion, Commit: e.Commit, Files: e.Files})
		if err != nil {
			return errors.New("repoindex: encode the files of a repository")
		}
		if err := writeAtomic(filepath.Join(ix.dir, reposDir), name, data); err != nil {
			return err
		}
		written = append(written, e)
	}
	for _, e := range written {
		e.filesDirty = false
	}
	if err := sweep(filepath.Join(ix.dir, reposDir), repoFileName, keep); err != nil {
		return err
	}
	if err := sweep(ix.dir, nil, nil); err != nil {
		return err
	}

	if ix.complete {
		ix.pruneCache()
	}
	blobs, err := ix.encodeBlobs()
	if err != nil {
		return err
	}
	if err := writeIfChanged(ix.dir, blobsName, blobs, &ix.lastBlobs); err != nil {
		return err
	}
	meta, err := ix.encodeIndex()
	if err != nil {
		return err
	}
	return writeIfChanged(ix.dir, indexName, meta, &ix.lastMeta)
}

// claim makes the directory one of an index, unless it is one already: its
// index.json is the first file written to it, so that what follows is found
// to belong to an index even when a Save is cut short.
func (ix *Index) claim() error {
	index, err := hasMark(filepath.Join(ix.dir, indexName))
	if err == nil && index {
		return nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("repoindex: read the index: %w", err)
	}
	others, err := holdsOthers(ix.dir)
	if err != nil {
		return fmt.Errorf("repoindex: list %s: %w", filepath.Base(ix.dir), err)
	}
	if others {
		return fmt.Errorf("repoindex: %s holds files that are no index, and is left as it is", ix.dir)
	}
	if err := ensureDir(ix.dir); err != nil {
		return err
	}
	data, err := json.Marshal(indexFile{Holds: indexMark, Version: formatVersion, Repositories: []repoMeta{}})
	if err != nil {
		return errors.New("repoindex: encode the index")
	}
	if err := writeAtomic(ix.dir, indexName, data); err != nil {
		return err
	}
	// What was written before is not there any more.
	ix.lastMeta = data
	return nil
}

// readFile reads a file of the index. One that Save did not write is an error,
// and is not read: it may be of any size, and what a link leads to says nothing
// of the directory the link is in.
func readFile(p string) ([]byte, error) {
	if ours, err := hasMark(p); err != nil {
		return nil, err
	} else if !ours {
		return nil, fmt.Errorf("%s: %w", filepath.Base(p), errNotOurs)
	}
	return os.ReadFile(p)
}

var errNotOurs = errors.New("not a file of the index")

// isOurs reports whether the file at p, which may not exist, is one Save
// wrote, or began to: an empty one counts. The name says it of no file: the
// state of the scans, or a file of somebody else, may have been given the same
// one.
func isOurs(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) || err == nil && fi.Mode().IsRegular() && fi.Size() == 0 {
		return true, nil
	}
	ours, err := hasMark(p)
	if err != nil {
		return false, fmt.Errorf("repoindex: read %s: %w", filepath.Base(p), err)
	}
	return ours, nil
}

// hasMark reports whether p is a regular file that starts as those Save
// writes, of whatever format version.
func hasMark(p string) (bool, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, nil
	}
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	mark := []byte(`{"holds":"` + indexMark + `"`)
	head := make([]byte, len(mark))
	if _, err := io.ReadFull(f, head); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return bytes.Equal(head, mark), nil
}

// holdsOthers reports whether dir, which may not exist, holds anything but the
// temporary file of a Save that was cut short. It is read only up to there: a
// directory of somebody else may be of any size.
func holdsOthers(dir string) (bool, error) {
	d, err := os.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer d.Close()
	for {
		ents, err := d.ReadDir(64)
		if slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return e.IsDir() || !tmpFileName(e.Name()) }) {
			return true, nil
		}
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// ownRepos returns an error when what dir holds under the name of the directory
// of the repositories' files is no directory of its own: behind a link are the
// files of somebody else, whatever their names.
func ownRepos(dir string) error {
	fi, err := os.Lstat(filepath.Join(dir, reposDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("repoindex: inspect %s: %w", reposDir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("repoindex: %s is a link or a file, not a directory, and is left as it is", filepath.Join(dir, reposDir))
	}
	return nil
}

// pruneCache drops the parse results of blobs no repository holds.
func (ix *Index) pruneCache() {
	held := map[string]bool{}
	for _, e := range ix.repos {
		for _, f := range e.Files {
			held[f.SHA] = true
		}
	}
	for k, v := range ix.cache {
		if !held[k.sha] {
			ix.cacheBytes -= v.cost()
			delete(ix.cache, k)
		}
	}
}

func (ix *Index) encodeIndex() ([]byte, error) {
	f := indexFile{Holds: indexMark, Version: formatVersion, LastRead: ix.lastRead, Repositories: []repoMeta{}}
	for _, e := range ix.repos {
		f.Repositories = append(f.Repositories, repoMeta{
			ID: e.ID, Owner: e.Owner, Name: e.Name, Private: e.Private, Archived: e.Archived,
			DefaultBranch: e.DefaultBranch, PushedAt: e.PushedAt, State: e.State, Commit: e.Commit, Detail: e.Detail, Needs: e.needs,
		})
	}
	sort.Slice(f.Repositories, func(i, j int) bool { return f.Repositories[i].ID < f.Repositories[j].ID })
	data, err := json.Marshal(f)
	if err != nil {
		return nil, errors.New("repoindex: encode the index")
	}
	return data, nil
}

func (ix *Index) encodeBlobs() ([]byte, error) {
	f := blobsFile{Holds: indexMark, Version: formatVersion, Entries: []blobEntry{}}
	for k, v := range ix.cache {
		b := blobEntry{Kind: k.kind, SHA: k.sha, OK: v.ok, Unread: v.unread}
		if v.ok {
			b.Result = v.result
		}
		f.Entries = append(f.Entries, b)
	}
	sort.Slice(f.Entries, func(i, j int) bool {
		a, b := f.Entries[i], f.Entries[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.SHA < b.SHA
	})
	data, err := json.Marshal(f)
	if err != nil {
		return nil, errors.New("repoindex: encode the parse results")
	}
	return data, nil
}

// writeIfChanged writes name unless it holds data already, as last says.
func writeIfChanged(dir, name string, data []byte, last *[]byte) error {
	if _, err := os.Stat(filepath.Join(dir, name)); err == nil && bytes.Equal(*last, data) {
		return nil
	}
	if err := writeAtomic(dir, name, data); err != nil {
		return err
	}
	*last = data
	return nil
}

// ensureDir creates dir with mode 0700, or sets that mode on an existing one.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("repoindex: create %s: %w", filepath.Base(dir), err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("repoindex: set the mode of %s: %w", filepath.Base(dir), err)
	}
	return nil
}

// writeAtomic writes name in dir with mode 0600, through a temporary file of
// the same directory that is renamed over it. A file of the name that Save did
// not write is left, which is an error.
func writeAtomic(dir, name string, data []byte) (err error) {
	if ours, err := isOurs(filepath.Join(dir, name)); err != nil {
		return err
	} else if !ours {
		return fmt.Errorf("repoindex: %s is no file of the index, and is left as it is", filepath.Join(dir, name))
	}
	f, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return fmt.Errorf("repoindex: write %s: %w", name, err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("repoindex: write %s: %w", name, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("repoindex: write %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("repoindex: write %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("repoindex: write %s: %w", name, err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("repoindex: write %s: %w", name, err)
	}
	if d, derr := os.Open(dir); derr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Remove deletes the index kept in dir: the files Save writes, and the
// directories when nothing else is in them. A directory whose index.json is
// missing or is not one Save wrote holds no index, and nothing is removed. Nor
// is anything when the directory of the repositories' files is a link, which is
// an error.
func Remove(dir string) error {
	index, err := hasMark(filepath.Join(dir, indexName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("repoindex: read the index: %w", err)
	}
	if !index {
		return nil
	}
	if err := ownRepos(dir); err != nil {
		return err
	}
	repos := filepath.Join(dir, reposDir)
	if err := sweep(repos, repoFileName, nil); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// index.json goes last: what a removal that failed left is found by it.
	for _, name := range []string{blobsName, indexName} {
		if err := sweep(dir, func(n string) bool { return n == name }, nil); err != nil {
			return err
		}
	}
	for _, d := range []string{repos, dir} {
		ents, err := os.ReadDir(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("repoindex: list %s: %w", filepath.Base(d), err)
		}
		if len(ents) > 0 {
			break
		}
		if fi, err := os.Lstat(d); err != nil {
			return fmt.Errorf("repoindex: inspect %s: %w", filepath.Base(d), err)
		} else if !fi.IsDir() {
			// A link to where the index is to be kept is of the one who made
			// it, and is used again.
			break
		}
		if err := os.Remove(d); err != nil {
			return fmt.Errorf("repoindex: remove %s: %w", filepath.Base(d), err)
		}
	}
	return nil
}

// tmpFileName reports whether name is one of the temporary files Save writes.
func tmpFileName(name string) bool {
	n, ok := strings.CutPrefix(name, tmpPrefix)
	return ok && n != "" && strings.Trim(n, "0123456789") == ""
}

// repoFileName reports whether name is one Save gives the files of a
// repository.
func repoFileName(name string) bool {
	id, ok := strings.CutSuffix(name, ".json")
	n, err := strconv.ParseInt(id, 10, 64)
	return ok && err == nil && n > 0 && strconv.FormatInt(n, 10) == id
}

// sweep removes the files of dir that Save wrote and that are not in keep: the
// temporary ones, and those own tells by their name, as far as they have the
// mark. Anything else in the directory is left alone.
func sweep(dir string, own func(name string) bool, keep map[string]bool) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("repoindex: list %s: %w", filepath.Base(dir), err)
	}
	for _, ent := range ents {
		name := ent.Name()
		if ent.IsDir() || keep[name] || !(tmpFileName(name) || own != nil && own(name)) {
			continue
		}
		if ours, err := isOurs(filepath.Join(dir, name)); err != nil {
			return err
		} else if !ours {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("repoindex: remove %s: %w", name, err)
		}
	}
	return nil
}
