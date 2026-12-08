package imagefs

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"
)

// SummaryVersion is the format version of LayerSummary. A cached summary of
// another version is not used.
const SummaryVersion = 3

// Entry types in a layer summary.
const (
	TypeFile     = "f" // regular file
	TypeDir      = "d"
	TypeSymlink  = "l"
	TypeHardlink = "h"
	TypeOther    = "o" // device, FIFO and the like
	TypeWhiteout = "w" // the path named is deleted from the layers below
	TypeOpaque   = "q" // the directory named loses everything from the layers below
)

// Entry is one item of a layer, with its path normalized (no leading "./" or
// "/", no "." or ".." elements).
type Entry struct {
	Path string `json:"p"`
	Type string `json:"t"`
	// Link is the target of a symlink as written, or the normalized path of
	// the target of a hardlink.
	Link string `json:"l,omitempty"`
	// HasContent is true when Content holds the file's content: a regular
	// file named "release" of at most MaxReleaseBytes, or a hardlink to one;
	// or a regular file at one of the apk paths (ApkDBPath, ApkUsrDBPath,
	// ApkWorldPath) within its limit and valid UTF-8, so the content survives
	// a JSON round trip byte for byte.
	HasContent bool   `json:"hc,omitempty"`
	Content    string `json:"c,omitempty"`
	// Big marks a file named "release" larger than MaxReleaseBytes, or a file
	// at an apk path larger than its limit: its content is not kept. A big
	// release replaces any release below it, and it is not a JDK release.
	Big bool `json:"b,omitempty"`
	// Unreadable marks a hardlink named "release" whose content cannot be
	// read from this layer, and a file at an apk path whose content cannot be
	// kept (a hardlink, or content that is not valid UTF-8).
	Unreadable bool `json:"u,omitempty"`
}

// entryFields has the fields of an Entry as JSON, without its methods.
type entryFields Entry

// entryJSON is the stored form of an Entry. A path or a link that is not valid
// UTF-8 is kept as bytes in PathRaw or LinkRaw, with the string empty, because
// JSON text would turn the bad bytes into U+FFFD and make another name of it.
type entryJSON struct {
	entryFields
	PathRaw []byte `json:"pb,omitempty"`
	LinkRaw []byte `json:"lb,omitempty"`
}

// MarshalJSON stores an Entry, names that are not valid UTF-8 as bytes.
func (e Entry) MarshalJSON() ([]byte, error) {
	w := entryJSON{entryFields: entryFields(e)}
	if !utf8.ValidString(e.Path) {
		w.entryFields.Path, w.PathRaw = "", []byte(e.Path)
	}
	if !utf8.ValidString(e.Link) {
		w.entryFields.Link, w.LinkRaw = "", []byte(e.Link)
	}
	return json.Marshal(w)
}

// UnmarshalJSON is the inverse of MarshalJSON.
func (e *Entry) UnmarshalJSON(b []byte) error {
	var w entryJSON
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*e = Entry(w.entryFields)
	if w.PathRaw != nil {
		e.Path = string(w.PathRaw)
	}
	if w.LinkRaw != nil {
		e.Link = string(w.LinkRaw)
	}
	return nil
}

// LayerSummary is what is kept of one layer, entries in tar order.
type LayerSummary struct {
	Version int     `json:"v"`
	Entries []Entry `json:"e"`
}

// Errors of Summarize. All of them are permanent for the layer: reading it
// again gives the same answer.
var (
	// ErrUnsupportedCompression: the layer is not gzip or an uncompressed tar.
	ErrUnsupportedCompression = errors.New("imagefs: unsupported layer compression")
	// ErrCorruptLayer: the layer is not a readable tar (or gzip) stream.
	ErrCorruptLayer = errors.New("imagefs: corrupt layer")
	// ErrSummaryLimit: the summary would pass the entry or size limit.
	ErrSummaryLimit = errors.New("imagefs: layer summary over the limit")
	// ErrLayerTooLarge: the decompressed layer passes the size limit.
	ErrLayerTooLarge = errors.New("imagefs: decompressed layer over the limit")
)

// Paths whose content a layer summary keeps besides the release files: the
// installed-package database of apk (also under usr/, where lib may be a link)
// and the list of packages apk was asked to install.
const (
	ApkDBPath    = "lib/apk/db/installed"
	ApkUsrDBPath = "usr/lib/apk/db/installed"
	ApkWorldPath = "etc/apk/world"
)

// The largest apk package database and world file whose content is kept. They
// are fixed, not part of Limits, so that a summary of one format version has
// the same content whatever limits it was made under and a cached summary can
// be shared between readers.
const (
	ApkDBMaxBytes    = 8 << 20
	ApkWorldMaxBytes = 64 << 10
)

// apkLimit returns the largest content kept for p, and whether p is one of
// the apk paths.
func apkLimit(p string) (int64, bool) {
	switch p {
	case ApkDBPath, ApkUsrDBPath:
		return ApkDBMaxBytes, true
	case ApkWorldPath:
		return ApkWorldMaxBytes, true
	}
	return 0, false
}

const whiteoutPrefix = ".wh."
const opaqueMarker = ".wh..wh..opq"

// entryOverhead is what an entry costs in the summary size beyond its strings.
const entryOverhead = 24

// capReader fails with ErrLayerTooLarge once more than max bytes were read.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, ErrLayerTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, ErrLayerTooLarge
	}
	return n, err
}

// classify turns the failures that say the data itself is bad into
// ErrCorruptLayer. Anything else (a read error of the source, an early end of
// the stream) is returned as it is: reading again may succeed.
func classify(err error) error {
	var corrupt flate.CorruptInputError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrLayerTooLarge), errors.Is(err, ErrSummaryLimit), errors.Is(err, ErrUnsupportedCompression):
		return err
	case errors.Is(err, tar.ErrHeader), errors.Is(err, gzip.ErrHeader), errors.Is(err, gzip.ErrChecksum), errors.As(err, &corrupt):
		return fmt.Errorf("%w: %v", ErrCorruptLayer, err)
	}
	return err
}

// NormalizePath strips a leading "./" and "/" and resolves "." and ".."
// lexically against the root, so no path leaves it. The root itself is "".
func NormalizePath(p string) string {
	p = path.Clean("/" + p)
	return strings.TrimPrefix(p, "/")
}

// Summarize reads one layer, gzip-compressed or an uncompressed tar, to its
// end and returns its summary and the sha256 of the decompressed stream (the
// layer's diffID, "sha256:<hex>"). Zstd and every other compression is
// ErrUnsupportedCompression. A layer that decompresses to more than
// limits.MaxLayerBytes is ErrLayerTooLarge; one with more than
// limits.MaxEntries entries or a summary over limits.MaxSummaryBytes is
// ErrSummaryLimit. Errors that come from r itself are returned unchanged.
func Summarize(r io.Reader, limits Limits) (LayerSummary, string, error) {
	limits = limits.withDefaults()
	br := bufio.NewReaderSize(r, 64<<10)
	magic, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return LayerSummary{}, "", err
	}
	var plain io.Reader = br
	switch {
	case len(magic) >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return LayerSummary{}, "", classify(err)
		}
		defer gz.Close()
		plain = gz
	case bytes.HasPrefix(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return LayerSummary{}, "", fmt.Errorf("%w: zstd", ErrUnsupportedCompression)
	case bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return LayerSummary{}, "", fmt.Errorf("%w: xz", ErrUnsupportedCompression)
	case bytes.HasPrefix(magic, []byte("BZh")):
		return LayerSummary{}, "", fmt.Errorf("%w: bzip2", ErrUnsupportedCompression)
	case bytes.HasPrefix(magic, []byte{0x04, 0x22, 0x4d, 0x18}):
		return LayerSummary{}, "", fmt.Errorf("%w: lz4", ErrUnsupportedCompression)
	}
	h := sha256.New()
	tee := io.TeeReader(&capReader{r: plain, left: limits.MaxLayerBytes}, h)
	sum, err := summarizeTar(tar.NewReader(tee), limits)
	if err != nil {
		return LayerSummary{}, "", classify(err)
	}
	// The tar reader stops at its end marker; the diffID covers the rest too.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return LayerSummary{}, "", classify(err)
	}
	return sum, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

type releaseInfo struct {
	content string
	has     bool
}

func summarizeTar(tr *tar.Reader, limits Limits) (LayerSummary, error) {
	sum := LayerSummary{Version: SummaryVersion}
	releases := map[string]releaseInfo{}
	// lastApk is the index of the latest entry at each apk path of this layer.
	// A later entry at the same path replaces it, so its content is dropped
	// before the new one is read: a layer holds the content of each apk path
	// once, however many times a tar repeats it.
	lastApk := map[string]int{}
	var size int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return sum, nil
		}
		if err != nil {
			return LayerSummary{}, err
		}
		p := NormalizePath(hdr.Name)
		if p == "" {
			continue
		}
		dir, base := path.Split(p)
		dir = strings.TrimSuffix(dir, "/")
		var e Entry
		switch {
		case hdr.Typeflag == tar.TypeXGlobalHeader:
			continue
		case base == opaqueMarker:
			e = Entry{Path: dir, Type: TypeOpaque}
		case strings.HasPrefix(base, whiteoutPrefix+".wh."):
			continue // other file-system bookkeeping of the aufs family
		case strings.HasPrefix(base, whiteoutPrefix) && len(base) > len(whiteoutPrefix):
			e = Entry{Path: path.Join(dir, base[len(whiteoutPrefix):]), Type: TypeWhiteout}
		default:
			e = Entry{Path: p}
			if _, ok := apkLimit(p); ok {
				if i, seen := lastApk[p]; seen {
					prev := &sum.Entries[i]
					prev.HasContent, prev.Content, prev.Big = false, "", false
					if prev.Type == TypeFile {
						prev.Unreadable = true
					}
				}
			}
			switch hdr.Typeflag {
			case tar.TypeReg, tar.TypeRegA:
				e.Type = TypeFile
				if base == "release" {
					if hdr.Size > limits.MaxReleaseBytes {
						e.Big = true
					} else {
						b, err := io.ReadAll(io.LimitReader(tr, limits.MaxReleaseBytes+1))
						if err != nil {
							return LayerSummary{}, err
						}
						e.HasContent, e.Content = true, string(b)
					}
					releases[detach(p)] = releaseInfo{content: e.Content, has: e.HasContent}
				} else if max, ok := apkLimit(p); ok {
					if hdr.Size > max {
						e.Big = true
					} else {
						b, err := io.ReadAll(io.LimitReader(tr, max+1))
						if err != nil {
							return LayerSummary{}, err
						}
						switch {
						case int64(len(b)) > max:
							e.Big = true
						case utf8.Valid(b):
							e.HasContent, e.Content = true, string(b)
						default:
							e.Unreadable = true
						}
					}
				}
			case tar.TypeDir:
				e.Type = TypeDir
			case tar.TypeSymlink:
				e.Type, e.Link = TypeSymlink, hdr.Linkname
			case tar.TypeLink:
				e.Type, e.Link = TypeHardlink, NormalizePath(hdr.Linkname)
				if _, ok := apkLimit(p); ok {
					// Unlike a release, the content is not carried over from the
					// link's target: it may lie in another layer or under a name
					// this summary does not follow.
					e.Unreadable = true
				} else if base == "release" {
					if info, ok := releases[e.Link]; ok && info.has && path.Base(e.Link) == "release" {
						e.HasContent, e.Content = true, info.content
						releases[detach(p)] = info
					} else {
						e.Unreadable = true
					}
				}
			default:
				e.Type = TypeOther
			}
		}
		if len(sum.Entries) >= limits.MaxEntries {
			return LayerSummary{}, fmt.Errorf("%w: more than %d entries", ErrSummaryLimit, limits.MaxEntries)
		}
		// The content of the apk files has its own bound; what MaxSummaryBytes
		// limits is the rest of the summary.
		content := len(e.Content)
		if _, ok := apkLimit(e.Path); ok {
			content = 0
		}
		size += int64(len(e.Path)+len(e.Link)+content) + entryOverhead
		if size > limits.MaxSummaryBytes {
			return LayerSummary{}, fmt.Errorf("%w: more than %d bytes", ErrSummaryLimit, limits.MaxSummaryBytes)
		}
		// A string cut out of a larger one keeps all of it alive; what the
		// summary keeps is its own copy, of the length that was counted.
		if beforeDetach != nil {
			beforeDetach(&e)
		}
		e.Path, e.Link = detach(e.Path), detach(e.Link)
		sum.Entries = append(sum.Entries, e)
		if e.Type != TypeWhiteout && e.Type != TypeOpaque {
			if _, ok := apkLimit(e.Path); ok {
				lastApk[e.Path] = len(sum.Entries) - 1
			}
		}
	}
}

// beforeDetach, when set by a test, sees each entry just before its strings
// are copied.
var beforeDetach func(*Entry)

// detach returns a copy of s that shares memory with nothing else.
func detach(s string) string { return strings.Clone(s) }

// apkContentBytes is the length of the apk file content a summary holds.
func apkContentBytes(sum LayerSummary) int64 {
	var n int64
	for _, e := range sum.Entries {
		if _, ok := apkLimit(e.Path); ok && e.Type != TypeWhiteout && e.Type != TypeOpaque {
			n += int64(len(e.Content))
		}
	}
	return n
}

// withoutApkContent returns the summary with the content of its apk files
// replaced by the mark of content that cannot be read. The entries are
// copied; the summary given is left as it is.
func withoutApkContent(sum LayerSummary) LayerSummary {
	entries := make([]Entry, len(sum.Entries))
	copy(entries, sum.Entries)
	for i := range entries {
		e := &entries[i]
		if _, ok := apkLimit(e.Path); ok && e.Type == TypeFile && (e.HasContent || e.Content != "") {
			e.HasContent, e.Content, e.Unreadable = false, "", true
		}
	}
	sum.Entries = entries
	return sum
}
