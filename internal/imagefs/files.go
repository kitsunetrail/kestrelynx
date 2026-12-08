package imagefs

import (
	"context"
	"errors"
	"fmt"
)

// ErrUncertain: a layer of the image had an update that could not be applied
// (an entry below a parent that is not a directory, a whiteout below one, or an
// opaque marker on something that is not a directory), so the filesystem may
// differ from what the layers describe, at paths that are not tracked. Nothing
// is said about any path of such an image.
var ErrUncertain = errors.New("imagefs: the filesystem is uncertain at this path")

// FileStatus is what a read of one file of an image found.
type FileStatus int

const (
	// FileRead: the file exists and FileResult.Content is its content.
	FileRead FileStatus = iota
	// FileMissing: no such file in the image.
	FileMissing
	// FileTooBig: the file is larger than the limit for its path; its content
	// is not kept.
	FileTooBig
	// FileUnreadable: the file may exist but its content cannot be given: it
	// is not a regular file, its content was not kept (a hardlink, bytes that
	// are not valid UTF-8), the path cannot be resolved, or the filesystem of
	// the image is uncertain (see ErrUncertain).
	FileUnreadable
)

func (s FileStatus) String() string {
	switch s {
	case FileRead:
		return "read"
	case FileMissing:
		return "missing"
	case FileTooBig:
		return "too_big"
	case FileUnreadable:
		return "unreadable"
	}
	return "unknown"
}

// FileResult is the result for one requested path.
type FileResult struct {
	Status FileStatus
	// Content is the content of the file, only for FileRead.
	Content []byte
	// Path is the real path the request resolved to, with its symbolic links
	// followed, without a leading "/". It is set for FileRead, FileTooBig and
	// FileUnreadable when the path could be resolved, and for FileMissing it is
	// the path as far as it could be followed with the rest appended.
	Path string
}

// FilesOutcome is the result of Reader.ReadFiles.
type FilesOutcome struct {
	// Kind is how the read ended, as for Reader.Read. Files and FS are set only
	// for Complete.
	Kind Kind
	// Files has one result per requested path, keyed by the path as given.
	Files map[string]FileResult
	// FS lets the caller look at the final filesystem of the image.
	FS *FS
	// ConfigDigest is the image config that was read, when known.
	ConfigDigest string
	// Reason, Detail, Err, Recorded and Stats are as in Outcome.
	Reason   Reason
	Detail   string
	Err      error
	Recorded bool
	Stats    Stats
}

// PathKind is the kind of what a path names in the image.
type PathKind string

const (
	KindFile    PathKind = "file" // regular file, a hardlink to one included
	KindDir     PathKind = "dir"
	KindLink    PathKind = "link" // symbolic link
	KindOther   PathKind = "other"
	KindMissing PathKind = "missing"
)

// kindOf is the kind of what r names. A hardlink is a regular file only when
// the entry it names was one (or a hardlink that led to one) at the time the
// link was applied; a link to anything else, to a name not there yet, or in a
// cycle is KindOther. What a later layer puts at the name does not change it.
func (v *View) kindOf(r Resolved) PathKind {
	if !r.Exists {
		return KindMissing
	}
	switch r.Type {
	case TypeFile:
		return KindFile
	case TypeHardlink:
		if r.node.hlFile {
			return KindFile
		}
		return KindOther
	case TypeDir:
		return KindDir
	case TypeSymlink:
		return KindLink
	}
	return KindOther
}

// Stat is the result of FS.Lstat.
type Stat struct {
	Kind PathKind
	// Path is the real path of the entry: the symbolic links of the directories
	// above it are followed, the entry itself is not.
	Path string
	// Link is the target of a symbolic link as written, only for KindLink.
	Link string
}

// Resolution is the result of FS.Resolve.
type Resolution struct {
	// Links are the real paths of the symbolic links met on the way, in the
	// order they were followed, each without a leading "/".
	Links []string
	// Path and Kind are the end of the resolution: the real path (as far as it
	// could be followed with the rest appended when Kind is KindMissing) and
	// what is there.
	Path string
	Kind PathKind
}

// FS is the filesystem of an image after all its layers are applied. It is
// read-only and safe for concurrent use.
type FS struct{ v *View }

// Lstat describes the entry at p, which is a path of the image with or without
// a leading "/". A symbolic link at the end of p is not followed. A ".." goes
// to the parent of the directory resolved so far, links followed, and stays at
// the root there. An error means the path cannot be resolved (a loop, too many
// links) or, as ErrUncertain, that the filesystem cannot be trusted (see
// ErrUncertain).
func (f *FS) Lstat(p string) (Stat, error) {
	r, _, err := f.v.lookupPath(p, false)
	if err != nil {
		return Stat{}, err
	}
	st := Stat{Kind: f.v.kindOf(r), Path: r.Path}
	if r.Exists && r.Type == TypeSymlink {
		st.Link = r.node.link
	}
	return st, nil
}

// Resolve follows every symbolic link of p, the last element too, and says
// which links it passed and what the end of the path is. Errors are those of
// Lstat.
func (f *FS) Resolve(p string) (Resolution, error) {
	r, tr, err := f.v.lookupPath(p, true)
	if err != nil {
		return Resolution{}, err
	}
	return Resolution{Links: tr.links, Path: r.Path, Kind: f.v.kindOf(r)}, nil
}

// ReadFiles reads files of one image: for each path of paths, a normalized
// path without a leading "/" (NormalizePath gives one), the content of the
// file it names in the final filesystem. The layers are stacked under the OCI
// rules and the path is resolved through symbolic links, so "lib/apk/db/installed"
// is found where "lib" is a link to "usr/lib". Only the files whose content a
// layer summary keeps can be read: the requested path must be ApkDBPath,
// ApkUsrDBPath or ApkWorldPath, it must resolve to one of those three paths,
// and the content must fit the limit of the requested one (ApkDBMaxBytes or
// ApkWorldMaxBytes); anything else is FileUnreadable or FileTooBig.
//
// The target, the limits, the budget and the cache are those of Read, and so
// are Deferred and Permanent. A path that is empty or not normalized makes the
// target invalid. The result of an image is not cached as a whole; the layer
// summaries are shared with Read.
func (r *Reader) ReadFiles(ctx context.Context, t Target, paths []string) FilesOutcome {
	for _, p := range paths {
		if p == "" || p != NormalizePath(p) {
			o := permanent(ReasonInvalidTarget, fmt.Errorf("the path %q is empty or not normalized", p), false)
			return filesFailure(o)
		}
	}
	out := r.read(ctx, t, &fileRead{paths: paths})
	if out.Kind != Complete {
		return filesFailure(out)
	}
	return FilesOutcome{
		Kind: Complete, Files: out.files, FS: out.fs, ConfigDigest: out.ConfigDigest,
		Recorded: out.Recorded, Stats: out.Stats,
	}
}

func filesFailure(o Outcome) FilesOutcome {
	return FilesOutcome{
		Kind: o.Kind, ConfigDigest: o.ConfigDigest, Reason: o.Reason, Detail: o.Detail,
		Err: o.Err, Recorded: o.Recorded, Stats: o.Stats,
	}
}

// fileRead is the request of a ReadFiles: the paths wanted.
type fileRead struct{ paths []string }

// filesOf answers the request from the final filesystem.
func (v *View) filesOf(paths []string) map[string]FileResult {
	res := make(map[string]FileResult, len(paths))
	for _, p := range paths {
		res[p] = v.fileOf(p)
	}
	return res
}

// lookupPath resolves p (see FS.Lstat) unless the filesystem is uncertain.
func (v *View) lookupPath(p string, followLast bool) (Resolved, trace, error) {
	if v.uncertain {
		return Resolved{}, trace{}, ErrUncertain
	}
	return v.resolveTrace(p, followLast, resolveOpts{clamp: true, trace: true})
}

func (v *View) fileOf(p string) FileResult {
	limit, ok := apkLimit(p)
	if !ok {
		return FileResult{Status: FileUnreadable}
	}
	r, _, err := v.lookupPath(p, true)
	switch {
	case errors.Is(err, ErrUncertain):
		return FileResult{Status: FileUnreadable, Path: r.Path}
	case err != nil:
		return FileResult{Status: FileUnreadable}
	case !r.Exists:
		return FileResult{Status: FileMissing, Path: r.Path}
	}
	n := r.node
	if _, apk := apkLimit(r.Path); !apk || n.typ != TypeFile {
		return FileResult{Status: FileUnreadable, Path: r.Path}
	}
	switch {
	case n.big:
		return FileResult{Status: FileTooBig, Path: r.Path}
	case n.hasContent && !n.unreadable && int64(len(n.content)) > limit:
		return FileResult{Status: FileTooBig, Path: r.Path}
	case n.hasContent && !n.unreadable:
		return FileResult{Status: FileRead, Content: []byte(n.content), Path: r.Path}
	}
	return FileResult{Status: FileUnreadable, Path: r.Path}
}
