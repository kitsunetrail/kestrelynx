// Package inventory stores the content of each image once, as an SBOM and the
// metadata of its scan report.
package inventory

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

// Fetcher reads an image from its registry.
type Fetcher interface {
	// ImageMetadata returns the Metadata object of the image's scan report.
	ImageMetadata(ctx context.Context, ref string) ([]byte, error)
	// ImageSBOM returns the image's CycloneDX SBOM.
	ImageSBOM(ctx context.Context, ref string) ([]byte, error)
}

// Store keeps files under Dir/<image>/<digest-hex>.{cdx.json.gz,meta.json}.
type Store struct{ Dir string }

// Budget is the number of image contents that may still be fetched for the
// first time. A failed attempt counts too.
type Budget struct{ Remaining int }

// maxSBOMBytes bounds the size of a decompressed SBOM.
const maxSBOMBytes = 512 << 20

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (s Store) paths(image, digest string) (sbom, meta string, err error) {
	if !digestRE.MatchString(digest) {
		return "", "", fmt.Errorf("unusable digest %q", digest)
	}
	base := filepath.Join(s.Dir, image, strings.TrimPrefix(digest, "sha256:"))
	return base + ".cdx.json.gz", base + ".meta.json", nil
}

// Has reports whether both files of the image content are stored. It returns
// an error when that cannot be told.
func (s Store) Has(image, digest string) (bool, error) {
	sbom, meta, err := s.paths(image, digest)
	if err != nil {
		return false, err
	}
	for _, p := range []string{sbom, meta} {
		fi, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if !fi.Mode().IsRegular() {
			return false, fmt.Errorf("%s is not a regular file", p)
		}
	}
	return true, nil
}

// Meta returns the stored Metadata object.
func (s Store) Meta(image, digest string) ([]byte, error) {
	_, meta, err := s.paths(image, digest)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(meta)
}

// Extract writes the stored SBOM, decompressed, to w.
func (s Store) Extract(image, digest string, w io.Writer) error {
	sbom, _, err := s.paths(image, digest)
	if err != nil {
		return err
	}
	f, err := os.Open(sbom)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("read %s: %w", sbom, err)
	}
	n, err := io.Copy(w, io.LimitReader(gz, maxSBOMBytes+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", sbom, err)
	}
	if n > maxSBOMBytes {
		return fmt.Errorf("%s is larger than %d bytes", sbom, maxSBOMBytes)
	}
	return nil
}

// Save stores both files of an image content.
func (s Store) Save(image, digest string, meta, sbom []byte) error {
	sbomPath, metaPath, err := s.paths(image, digest)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(sbom); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := data.WriteFileAtomic(metaPath, meta); err != nil {
		return err
	}
	return data.WriteFileAtomic(sbomPath, buf.Bytes())
}

// Ensure fetches and stores the content source@digest unless it is stored
// already or the budget is spent. stored reports whether it is stored on
// return; an exhausted budget is not an error.
func (s Store) Ensure(ctx context.Context, f Fetcher, b *Budget, image, source, digest string) (stored bool, err error) {
	if has, err := s.Has(image, digest); has || err != nil {
		return has, err
	}
	if b.Remaining <= 0 {
		return false, nil
	}
	b.Remaining--
	ref := source + "@" + digest
	meta, err := f.ImageMetadata(ctx, ref)
	if err != nil {
		return false, fmt.Errorf("scan %s: %w", ref, err)
	}
	sbom, err := f.ImageSBOM(ctx, ref)
	if err != nil {
		return false, fmt.Errorf("make SBOM of %s: %w", ref, err)
	}
	if err := s.Save(image, digest, meta, sbom); err != nil {
		return false, fmt.Errorf("store %s: %w", ref, err)
	}
	return true, nil
}

// Prune removes the stored contents of image other than those of keep.
func (s Store) Prune(image string, keep []string) error {
	kept := map[string]bool{}
	for _, digest := range keep {
		kept[strings.TrimPrefix(digest, "sha256:")] = true
	}
	dir := filepath.Join(s.Dir, image)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		name := e.Name()
		hex, _, _ := strings.Cut(name, ".")
		if !digestRE.MatchString("sha256:"+hex) || kept[hex] {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}
