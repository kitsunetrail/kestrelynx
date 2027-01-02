package data

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	epss := 0.5
	img := Image{
		Name: "nginx", Source: "example.com/nginx", EvaluatedAt: at,
		Series: []string{"1.29"}, Variants: []string{""},
		Tags: []Tag{{
			Name: "1.29.0", Version: "1.29.0", Series: "1.29", Current: true,
			Digest: "sha256:aa", Sources: []string{"debian"},
			Counts: Counts{Total: 1, High: 1},
			CVEs:   []CVE{{ID: "CVE-1", Severity: "HIGH", Packages: []string{"a"}, PackageCount: 1, EPSS: &epss, KEV: true}},
		}},
	}
	idx := Index{GeneratedAt: at, TrivyVersion: "0.71.2", DBUpdatedAt: at,
		Images: []IndexImage{{Name: "nginx", EvaluatedAt: at, OK: true, Pending: 2}}}

	ip := filepath.Join(dir, "data", "nginx.json")
	xp := filepath.Join(dir, "data", "index.json")
	for i := 0; i < 2; i++ { // the second write replaces the file
		if err := WriteImage(ip, img); err != nil {
			t.Fatal(err)
		}
		if err := WriteIndex(xp, idx); err != nil {
			t.Fatal(err)
		}
	}
	gotImg, err := ReadImage(ip)
	if err != nil || !reflect.DeepEqual(gotImg, img) {
		t.Errorf("image = %+v, %v", gotImg, err)
	}
	gotIdx, err := ReadIndex(xp)
	if err != nil || !reflect.DeepEqual(gotIdx, idx) {
		t.Errorf("index = %+v, %v", gotIdx, err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "data"))
	if err != nil || len(entries) != 2 {
		t.Errorf("entries = %v, %v; want only the two files", entries, err)
	}
}

func TestFailedWriteLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.json")
	if err := os.Mkdir(path, 0o755); err != nil { // rename onto a directory fails
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("x")); err == nil {
		t.Fatal("want an error")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("entries = %v", entries)
	}
}
