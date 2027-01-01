package releasecheck

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// publish runs scripts/publish-release-info.sh in r with an oras that knows
// the images of the given versions and writes down what it is told to push,
// and returns the annotations it was given. An image "X.Y.Z!" is one the
// registry gives another error for.
func publish(t *testing.T, r *repo, images ...string) (map[string]string, error) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "publish-release-info.sh"))
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	args := filepath.Join(bin, "args")
	fake := `#!/bin/sh
if [ "$1" = resolve ]; then
  for v in ` + strings.Join(images, " ") + `; do
    [ "$2" = "registry.example.com/image:$v" ] && echo sha256:1 && exit 0
    [ "$2!" = "registry.example.com/image:$v" ] && echo "Error: failed to resolve digest: denied" >&2 && exit 1
  done
  echo "Error: failed to resolve digest: $2: not found" >&2
  exit 1
fi
printf '%s\n' "$@" > '` + args + `'
echo sha256:0
`
	if err := os.WriteFile(filepath.Join(bin, "oras"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script, "registry.example.com/image", "registry.example.com/release:1", "https://example.com/source")
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GITHUB_OUTPUT=")
	if out, err := cmd.CombinedOutput(); err != nil {
		if _, serr := os.Stat(args); serr == nil {
			t.Errorf("the script pushed something before it failed: %s", out)
		}
		return nil, &exec.Error{Name: string(out), Err: err}
	}
	body, err := os.ReadFile(args)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) < 2 || lines[0] != "push" || lines[1] != "registry.example.com/release:1" {
		t.Fatalf("oras was run with %q", lines)
	}
	got := map[string]string{}
	for i, l := range lines[:len(lines)-1] {
		if l == "--annotation" {
			k, v, _ := strings.Cut(lines[i+1], "=")
			got[k] = v
		}
	}
	return got, nil
}

// What the script publishes is the highest release by number that has an
// image, whatever is checked out, and the checker reads it.
func TestPublishScript_NewestRelease(t *testing.T) {
	t.Setenv("GIT_COMMITTER_DATE", "2026-12-20T18:45:04+09:00")
	r := newRepo(t)
	commitAndTag := func(tags ...string) string {
		r.git("commit", "-q", "--allow-empty", "-m", "c")
		for _, tag := range tags {
			r.git("tag", tag)
		}
		return strings.TrimSpace(r.run("git", "rev-parse", "HEAD"))
	}
	commitAndTag("v0.9.0")
	want := commitAndTag("v0.10.0")
	commitAndTag("v0.9.1", "v0.11.0-rc.1", "v0.11", "v0.12.0+build.1", "v01.0.0", "edge")
	commitAndTag("v0.10.1") // its image is not out yet
	images := []string{"0.9.0", "0.9.1", "0.10.0", "0.11.0-rc.1"}

	got, err := publish(t, r, images...)
	if err != nil {
		t.Fatal(err)
	}
	if got[versionAnnotation] != "0.10.0" || got[revisionAnnotation] != want {
		t.Fatalf("published %v, want 0.10.0 at %s", got, want)
	}
	// The time of the commit, so the same release is the same manifest again.
	if created := got["org.opencontainers.image.created"]; created != "2026-12-20T09:45:04Z" {
		t.Fatalf("created = %q, want the time of the commit in UTC", created)
	}

	c, _ := New(&fakeRegistry{annotations: got}, "v0.9.1", "", t.TempDir(), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if n := c.Check(context.Background()); n == nil || n.Latest != "0.10.0" {
		t.Fatalf("the checker read %+v, want 0.10.0", n)
	}
}

func TestPublishScript_NoRelease(t *testing.T) {
	r := newRepo(t)
	r.git("commit", "-q", "--allow-empty", "-m", "c")
	r.git("tag", "v0.1.0-rc.1")
	if got, err := publish(t, r, "0.1.0-rc.1"); err == nil {
		t.Fatalf("published %v without a release", got)
	}
	r.git("tag", "v0.1.0")
	if got, err := publish(t, r); err == nil {
		t.Fatalf("published %v without an image", got)
	}
	// Not knowing whether the newest image is out is not taken for "it is not".
	r.git("tag", "v0.2.0")
	if got, err := publish(t, r, "0.1.0", "0.2.0!"); err == nil {
		t.Fatalf("published %v although the registry gave an error", got)
	}
}
