// Package data defines the result files of the image comparison pages and
// reads and writes them.
package data

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Index is the summary of one run.
type Index struct {
	GeneratedAt  time.Time    `json:"generated_at"` // end of the run, UTC
	TrivyVersion string       `json:"trivy_version"`
	DBUpdatedAt  time.Time    `json:"db_updated_at"`
	Images       []IndexImage `json:"images"`
}

// IndexImage is the state of one image after a run.
type IndexImage struct {
	Name        string    `json:"name"`
	EvaluatedAt time.Time `json:"evaluated_at"` // of the data file now in place (zero when there is none)
	OK          bool      `json:"ok"`           // this run evaluated the image
	Error       string    `json:"error,omitempty"`
	Pending     int       `json:"pending"` // selected tags still waiting for their SBOM
	// Complete says that some run ended with none of the selected tags
	// waiting. It stays set from then on. Until it is set the comparisons of
	// the image have gaps, and the image is not shown.
	Complete bool `json:"complete"`
}

// Image is the result of the last successful evaluation of one image.
type Image struct {
	Name        string    `json:"name"`
	Source      string    `json:"source"`
	EvaluatedAt time.Time `json:"evaluated_at"`
	Series      []string  `json:"series"`   // newest first
	Variants    []string  `json:"variants"` // "" is the default variant
	Tags        []Tag     `json:"tags"`     // selection order; tags without a stored SBOM are left out
}

// Tag is the evaluation of one tag.
type Tag struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Series   string   `json:"series"`
	Variant  string   `json:"variant"`
	Current  bool     `json:"current"`
	Digest   string   `json:"digest"`  // "sha256:…"
	Created  string   `json:"created"` // image creation time (RFC 3339), "" if unknown
	OSFamily string   `json:"os_family"`
	OSName   string   `json:"os_name"`
	OSEOSL   bool     `json:"os_eosl"`
	Sources  []string `json:"sources"` // sorted data source ids
	// Blocked says why the tag's results are withheld. When set, Counts is
	// zero and CVEs is empty.
	Blocked string `json:"blocked,omitempty"`
	Counts  Counts `json:"counts"`
	CVEs    []CVE  `json:"cves"` // severity (highest first), then EPSS (highest first, missing last), then ID
}

// Counts are the numbers of distinct vulnerability ids of a tag.
type Counts struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	Fixable  int `json:"fixable"`
}

// CVE is one vulnerability id of a tag, whatever the number of packages.
type CVE struct {
	ID           string   `json:"id"`
	Severity     string   `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
	Packages     []string `json:"packages"` // at most 5
	PackageCount int      `json:"package_count"`
	Fixed        bool     `json:"fixed"`
	EPSS         *float64 `json:"epss,omitempty"`
	KEV          bool     `json:"kev"`
}

// ReadImage reads an image result file.
func ReadImage(path string) (Image, error) {
	var v Image
	err := readJSON(path, &v)
	return v, err
}

// WriteImage writes an image result file atomically.
func WriteImage(path string, v Image) error { return writeJSON(path, v) }

// ReadIndex reads the run summary.
func ReadIndex(path string) (Index, error) {
	var v Index
	err := readJSON(path, &v)
	return v, err
}

// WriteIndex writes the run summary atomically.
func WriteIndex(path string, v Index) error { return writeJSON(path, v) }

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return WriteFileAtomic(path, append(b, '\n'))
}

// WriteFileAtomic replaces path with content through a temporary file in the
// same directory, creating the directory when needed.
func WriteFileAtomic(path string, content []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(content); err != nil {
		return err
	}
	if err = f.Chmod(0o644); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
