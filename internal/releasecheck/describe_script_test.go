package releasecheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repo is a throwaway git repository the publishing script is run in.
type repo struct {
	t      *testing.T
	dir    string
	script string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "describe-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	r := &repo{t: t, dir: t.TempDir(), script: script}
	r.git("init", "-q", ".")
	return r
}

func (r *repo) run(name string, args ...string) string {
	r.t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return strings.TrimSuffix(string(out), "\n")
}

func (r *repo) git(args ...string) string { r.t.Helper(); return r.run("git", args...) }

func (r *repo) commit() { r.t.Helper(); r.git("commit", "-q", "--allow-empty", "-m", "c") }

func (r *repo) describe() string { r.t.Helper(); return r.run(r.script) }

// The script of the publishing workflow and the program agree on what a
// release is: whatever the script prints for a build, the program reads, and
// it names the release the build was made from. A tag that is not exactly
// vX.Y.Z is passed over for the release before it, so a build past such a tag
// keeps looking newer releases up.
func TestDescribeScriptPrintsWhatTheProgramReads(t *testing.T) {
	r := newRepo(t)
	check := func(step, wantBase string, wantPast bool) {
		t.Helper()
		out := r.describe()
		base, running, ok := parseBuild(out)
		if !ok {
			t.Fatalf("%s: the program does not read %q", step, out)
		}
		if base.String() != wantBase {
			t.Fatalf("%s: %q names release %s, want %s", step, out, base, wantBase)
		}
		if past := running != base.String(); past != wantPast {
			t.Fatalf("%s: %q shown as %q, want past the release = %v", step, out, running, wantPast)
		}
	}

	r.commit()
	if out := r.describe(); out != "" {
		t.Fatalf("without a release tag the script printed %q, want nothing", out)
	}
	if _, ok := New(&fakeRegistry{}, r.describe(), commit, t.TempDir(), nil); ok {
		t.Fatal("a build without a release got a checker")
	}

	r.git("tag", "v0.3.0")
	check("on v0.3.0", "0.3.0", false)
	r.commit()
	check("one commit past v0.3.0", "0.3.0", true)

	// None of these is a release: the build goes on naming v0.3.0.
	for _, tag := range []string{"v0.4.0-rc.1", "v0.4.0+build.1", "v0.4", "v0.4.0.1", "v01.0.0", "v0.4.1234567", "v0.4.x", "edge", "sha-9423492", "0.4.0"} {
		r.git("tag", tag)
		check("on "+tag, "0.3.0", true)
		r.commit()
		check("past "+tag, "0.3.0", true)
	}

	r.git("tag", "-a", "v0.4.0", "-m", "release")
	check("on annotated v0.4.0", "0.4.0", false)
	r.commit()
	check("past v0.4.0", "0.4.0", true)

	r.git("tag", "v10.20.30")
	check("on v10.20.30", "10.20.30", false)
}
