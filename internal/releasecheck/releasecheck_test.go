package releasecheck

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

const commit = "9423492aa0c1d6c1b1f0f0c6a6f3a8f6f3b1c2d4"

type fakeRegistry struct {
	annotations map[string]string
	err         error
	calls       []string
	wait        bool
}

func (f *fakeRegistry) Annotations(ctx context.Context, repo, tag string) (registry.Annotated, error) {
	f.calls = append(f.calls, repo+":"+tag)
	if f.wait {
		<-ctx.Done()
		return registry.Annotated{}, ctx.Err()
	}
	return registry.Annotated{Digest: "sha256:" + strings.Repeat("a", 64), Annotations: f.annotations}, f.err
}

func latest(version, revision string) map[string]string {
	return map[string]string{versionAnnotation: version, revisionAnnotation: revision}
}

func TestCheck(t *testing.T) {
	other := strings.Repeat("b", 40)
	for name, tc := range map[string]struct {
		build, revision string
		annotations     map[string]string
		wantLatest      string // "" means no newer release
		wantRunning     string
	}{
		"release, newer patch":              {"v0.3.0", commit, latest("0.3.1", other), "0.3.1", "0.3.0"},
		"release, newer minor":              {"v0.3.9", commit, latest("0.4.0", other), "0.4.0", "0.3.9"},
		"release, newer major":              {"v0.9.9", commit, latest("1.0.0", other), "1.0.0", "0.9.9"},
		"numbers compare as numbers":        {"v0.9.0", commit, latest("0.10.0", other), "0.10.0", "0.9.0"},
		"release, the newest one":           {"v0.3.1", commit, latest("0.3.1", commit), "", ""},
		"release, same number other commit": {"v0.3.1", commit, latest("0.3.1", other), "", ""},
		"release newer than latest":         {"v0.4.0", commit, latest("0.3.1", other), "", ""},
		"past the newest release":           {"v0.3.1-4-g9423492", commit, latest("0.3.1", other), "", ""},
		"past an older release":             {"v0.3.0-4-g9423492", commit, latest("0.3.1", other), "0.3.1", "0.3.0-4-g9423492"},
		// The build of the release commit made before the tag existed.
		"the commit of the newest release": {"v0.3.0-4-g9423492", commit, latest("0.3.1", commit), "", ""},
		"latest with a leading v":          {"v0.3.0", commit, latest("v0.3.1", other), "0.3.1", "0.3.0"},
		"latest without a revision":        {"v0.3.0", commit, map[string]string{versionAnnotation: "0.3.1"}, "0.3.1", "0.3.0"},
		"build without a revision":         {"v0.3.0", "", map[string]string{versionAnnotation: "0.3.1"}, "0.3.1", "0.3.0"},
		"latest without a version":         {"v0.3.0", commit, map[string]string{revisionAnnotation: other}, "", ""},
		"latest without annotations":       {"v0.3.0", commit, nil, "", ""},
		"latest is not a release":          {"v0.3.0", commit, latest("edge", other), "", ""},
		"latest is a pre-release":          {"v0.3.0", commit, latest("0.4.0-rc.1", other), "", ""},
		"latest is not a version":          {"v0.3.0", commit, latest("0.4.0 <https://example.test|x>", other), "", ""},
		"latest number too long":           {"v0.3.0", commit, latest("0.4.1234567", other), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			reg := &fakeRegistry{annotations: tc.annotations}
			c, ok := New(reg, tc.build, tc.revision, t.TempDir(), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
			if !ok {
				t.Fatalf("New(%q) refused the build", tc.build)
			}
			got := c.Check(context.Background())
			if len(reg.calls) != 1 || reg.calls[0] != "ghcr.io/kitsunetrail/kestrelynx-release:1" {
				t.Fatalf("lookups = %v, want one of the release information", reg.calls)
			}
			if tc.wantLatest == "" {
				if got != nil {
					t.Fatalf("got %+v, want no newer release", *got)
				}
				return
			}
			if got == nil {
				t.Fatal("got no newer release")
			}
			if got.Latest != tc.wantLatest || got.Running != tc.wantRunning {
				t.Fatalf("got %+v, want latest %q running %q", *got, tc.wantLatest, tc.wantRunning)
			}
			if want := "https://github.com/kitsunetrail/kestrelynx/releases/tag/v" + tc.wantLatest; got.URL != want {
				t.Fatalf("URL = %q, want %q", got.URL, want)
			}
		})
	}
}

func TestNew_BuildsThatNameNoRelease(t *testing.T) {
	for _, build := range []string{"", "dev", commit, "9423492", "v0.3", "v0.3.0-rc.1", "v0.3.0-dirty", "v0.3.0-4", "0.3.0-4-gXYZ1234", "v01.3.0", " v0.3.0"} {
		reg := &fakeRegistry{}
		if c, ok := New(reg, build, commit, t.TempDir(), nil); ok || c != nil {
			t.Errorf("New(%q) = %v, %v; want no checker", build, c, ok)
		}
	}
	if c, ok := New(nil, "v0.3.0", commit, t.TempDir(), nil); ok || c != nil {
		t.Error("New without a registry returned a checker")
	}
}

func TestCheck_LookupFailureIsNoNotice(t *testing.T) {
	var buf bytes.Buffer
	reg := &fakeRegistry{err: errors.New("registry: not found")}
	c, _ := New(reg, "v0.3.0", commit, t.TempDir(), slog.New(slog.NewTextHandler(&buf, nil)))
	if got := c.Check(context.Background()); got != nil {
		t.Fatalf("got %+v, want nil", *got)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), "could not be looked up") {
		t.Fatalf("log = %q, want a warning that the lookup failed", buf.String())
	}
}

func TestCheck_StopsAtItsTimeout(t *testing.T) {
	reg := &fakeRegistry{wait: true}
	c, _ := New(reg, "v0.3.0", commit, t.TempDir(), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	c.timeout = 20 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		if got := c.Check(context.Background()); got != nil {
			t.Errorf("got %+v, want nil", *got)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Check did not return after its timeout")
	}
}
