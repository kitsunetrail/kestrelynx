package evidencedir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestPrepareChangesMode(t *testing.T) {
	d := filepath.Join(t.TempDir(), "ev")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(d, "keep")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	msg, err := Prepare(d, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "mode") {
		t.Errorf("message %q does not mention the mode", msg)
	}
	if got := mode(t, d); got != 0o750 {
		t.Errorf("mode = %#o, want 0750", got)
	}
	if got := mode(t, f); got != 0o600 {
		t.Errorf("a file inside was changed: mode %#o", got)
	}
}

func TestPrepareAlreadyRightChangesNothing(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o750); err != nil {
		t.Fatal(err)
	}
	msg, err := Prepare(d, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "already") {
		t.Errorf("message = %q, want it to say nothing was changed", msg)
	}
	if got := mode(t, d); got != 0o750 {
		t.Errorf("mode = %#o", got)
	}
}

func TestPrepareRefusesSymlinkFileAndMissing(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"symlink": link, "file": file, "missing": filepath.Join(base, "none"), "empty": ""} {
		if _, err := Prepare(p, os.Getuid(), os.Getgid()); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if got := mode(t, real); got != 0o700 {
		t.Errorf("the target of the symlink was changed: %#o", got)
	}
}
