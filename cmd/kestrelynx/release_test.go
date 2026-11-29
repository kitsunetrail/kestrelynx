package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/config"
)

func releaseCheckConfig(enabled bool) config.Config {
	return config.Config{ReleaseCheck: config.ReleaseCheckConfig{Enabled: enabled}}
}

// The lookup is wired only for a build that names a release, and only while
// release_check.enabled is true. The runner field must stay a nil interface
// otherwise, never a nil pointer inside one.
func TestBuildReleaseCheck(t *testing.T) {
	old := release
	t.Cleanup(func() { release = old })
	for name, tc := range map[string]struct {
		release string
		enabled bool
		want    bool
	}{
		"release build":           {"v0.3.0", true, true},
		"build past a release":    {"v0.3.0-5-g9423492", true, true},
		"switched off":            {"v0.3.0", false, false},
		"build without a release": {"", true, false},
		"local build":             {"dev", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			release = tc.release
			var buf bytes.Buffer
			got := buildReleaseCheck(releaseCheckConfig(tc.enabled), slog.New(slog.NewTextHandler(&buf, nil)))
			if (got != nil) != tc.want {
				t.Fatalf("checker = %v, want present = %v", got, tc.want)
			}
			noted := strings.Contains(buf.String(), "names no release")
			if wantNote := tc.enabled && !tc.want; noted != wantNote {
				t.Fatalf("log = %q, want the note = %v", buf.String(), wantNote)
			}
		})
	}
}
