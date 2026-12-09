package sensor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

func nodeDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "evidence")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOpenNodeEvidence(t *testing.T) {
	old := unix.Umask(0o022)
	defer unix.Umask(old)

	dir := nodeDir(t)
	fd, lock, err := openNodeEvidence(dir)
	if err != nil {
		t.Fatalf("a prepared directory: %v", err)
	}
	for name, mode := range map[string]os.FileMode{evidence.FileName: 0o640, lockFileName: 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, mode %v, want %v", name, err, fi.Mode().Perm(), mode)
		}
	}
	// A second Sensor does not get the lock while the first holds it.
	if _, _, err := openNodeEvidence(dir); err == nil || !strings.Contains(err.Error(), "another Sensor") {
		t.Fatalf("a second open while the lock is held: %v", err)
	}
	unix.Close(fd)
	unix.Close(lock)
	// With the first gone the files are taken over as they are.
	fd, lock, err = openNodeEvidence(dir)
	if err != nil {
		t.Fatalf("after the first holder is gone: %v", err)
	}
	unix.Close(fd)
	unix.Close(lock)
}

func TestOpenNodeEvidenceRefusesWhatIsNotPrepared(t *testing.T) {
	old := unix.Umask(0o022)
	defer unix.Umask(old)

	cases := map[string]func(t *testing.T, dir string){
		"a directory others may write":       func(t *testing.T, dir string) { os.Chmod(dir, 0o777) },
		"a directory the group cannot enter": func(t *testing.T, dir string) { os.Chmod(dir, 0o700) },
		"an evidence file only the owner reads": func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, evidence.FileName), nil, 0o600)
		},
		"an evidence file anyone writes": func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, evidence.FileName), nil, 0o640)
			os.Chmod(filepath.Join(dir, evidence.FileName), 0o666)
		},
		"an evidence file with a second name": func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, evidence.FileName), nil, 0o640)
			os.Link(filepath.Join(dir, evidence.FileName), filepath.Join(dir, "other"))
		},
		"a symlink in place of the evidence file": func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, "target"), nil, 0o640)
			os.Symlink("target", filepath.Join(dir, evidence.FileName))
		},
		"a directory in place of the lock file": func(t *testing.T, dir string) { os.Mkdir(filepath.Join(dir, lockFileName), 0o700) },
		"a lock file the group reads":           func(t *testing.T, dir string) { os.WriteFile(filepath.Join(dir, lockFileName), nil, 0o640) },
	}
	for name, prepare := range cases {
		dir := nodeDir(t)
		prepare(t, dir)
		if fd, lock, err := openNodeEvidence(dir); err == nil {
			unix.Close(fd)
			unix.Close(lock)
			t.Errorf("%s: opened", name)
		}
	}
	if _, _, err := openNodeEvidence(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Errorf("a directory that is not there: opened")
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(nodeDir(t), link)
	if _, _, err := openNodeEvidence(link); err == nil {
		t.Errorf("a symlink to the directory: opened")
	}
}
