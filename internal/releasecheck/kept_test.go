package releasecheck

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// at returns a checker of a new process: only the directory outlives it.
func at(t *testing.T, reg Registry, dir, build string, now time.Time) (*Checker, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	c, ok := New(reg, build, commit, dir, slog.New(slog.NewTextHandler(&buf, nil)))
	if !ok {
		t.Fatalf("New(%q) refused the build", build)
	}
	c.now = func() time.Time { return now }
	return c, &buf
}

func wantLatest(t *testing.T, c *Checker, want string) {
	t.Helper()
	got := c.Check(context.Background())
	if want == "" {
		if got != nil {
			t.Fatalf("got %+v, want no newer release", *got)
		}
		return
	}
	if got == nil || got.Latest != want {
		t.Fatalf("got %+v, want latest %q", got, want)
	}
}

func TestCheck_KeptAnswerIsUsedUntilItIsOld(t *testing.T) {
	other := strings.Repeat("b", 40)
	for name, tc := range map[string]struct {
		after       time.Duration
		wantLookups int
		want        string
	}{
		"a restart a minute later": {time.Minute, 1, "0.3.1"},
		"just before it is old":    {20*time.Hour - time.Second, 1, "0.3.1"},
		"when it is old":           {20 * time.Hour, 2, "0.4.0"},
		"the scan of the next day": {24 * time.Hour, 2, "0.4.0"},
		"the clock was set back":   {-time.Hour, 2, "0.4.0"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "release-check") // made by the first save
			reg := &fakeRegistry{annotations: latest("0.3.1", other)}
			c, _ := at(t, reg, dir, "v0.3.0", start)
			wantLatest(t, c, "0.3.1")

			reg.annotations = latest("0.4.0", other)
			c, _ = at(t, reg, dir, "v0.3.0", start.Add(tc.after))
			wantLatest(t, c, tc.want)
			if len(reg.calls) != tc.wantLookups {
				t.Fatalf("lookups = %d, want %d", len(reg.calls), tc.wantLookups)
			}
		})
	}
}

// Each restart uses the time of the lookup, not of the last use: an instance
// that restarts all day still looks the release up the next day.
func TestCheck_UsingTheKeptAnswerDoesNotRenewIt(t *testing.T) {
	dir := t.TempDir()
	reg := &fakeRegistry{annotations: latest("0.3.1", "")}
	for i := 0; i <= 24; i++ {
		c, _ := at(t, reg, dir, "v0.3.0", start.Add(time.Duration(i)*time.Hour))
		wantLatest(t, c, "0.3.1")
	}
	if len(reg.calls) != 2 {
		t.Fatalf("lookups in 24 hours of restarts = %d, want 2", len(reg.calls))
	}
}

// The kept answer is compared with the build that reads it, by version and by
// commit, not with the one that kept it.
func TestCheck_KeptAnswerAfterAnUpdate(t *testing.T) {
	dir := t.TempDir()
	reg := &fakeRegistry{annotations: latest("0.3.1", commit)}
	c, _ := at(t, reg, dir, "v0.3.0", start)
	c.revision = "" // another commit than the release
	wantLatest(t, c, "0.3.1")

	c, _ = at(t, reg, dir, "v0.3.1", start.Add(time.Minute))
	wantLatest(t, c, "")
	c, _ = at(t, reg, dir, "v0.3.0-4-g9423492", start.Add(time.Minute))
	wantLatest(t, c, "")
	if len(reg.calls) != 1 {
		t.Fatalf("lookups = %d, want 1", len(reg.calls))
	}
}

func TestCheck_FailedLookupLeavesTheKeptAnswer(t *testing.T) {
	for name, fail := range map[string]func(*fakeRegistry){
		"no answer":     func(f *fakeRegistry) { f.err = errors.New("registry: not found") },
		"no version":    func(f *fakeRegistry) { f.annotations = nil },
		"not a release": func(f *fakeRegistry) { f.annotations = latest("edge", "") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c, _ := at(t, &fakeRegistry{annotations: latest("0.3.1", "")}, dir, "v0.3.0", start)
			wantLatest(t, c, "0.3.1")
			before, err := os.ReadFile(filepath.Join(dir, SavedName))
			if err != nil {
				t.Fatal(err)
			}

			reg := &fakeRegistry{}
			fail(reg)
			c, log := at(t, reg, dir, "v0.3.0", start.Add(30*24*time.Hour))
			wantLatest(t, c, "0.3.1")
			if len(reg.calls) != 1 || !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "earlier_answer_used=true") {
				t.Fatalf("lookups = %d, log = %q; want one lookup and a warning", len(reg.calls), log.String())
			}
			// Its age is still that of the lookup that worked.
			after, err := os.ReadFile(filepath.Join(dir, SavedName))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("the kept answer changed to %q (err %v)", after, err)
			}
		})
	}
}

func TestCheck_UnreadableKeptAnswerIsReplaced(t *testing.T) {
	for name, body := range map[string]string{
		"empty":         "",
		"cut short":     `{"schema":1,"checked_at":"2026-12-21T09:`,
		"other schema":  `{"schema":2,"checked_at":"2026-12-21T09:00:00Z","version":"0.9.0"}`,
		"not a release": `{"schema":1,"checked_at":"2026-12-21T09:00:00Z","version":"<b>9.9.9</b>"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, SavedName), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			reg := &fakeRegistry{annotations: latest("0.3.1", "")}
			c, log := at(t, reg, dir, "v0.3.0", start)
			wantLatest(t, c, "0.3.1")
			if !strings.Contains(log.String(), "cannot be read") {
				t.Fatalf("log = %q, want a note about the kept answer", log.String())
			}
			c, _ = at(t, reg, dir, "v0.3.0", start.Add(time.Minute))
			wantLatest(t, c, "0.3.1")
			if len(reg.calls) != 1 {
				t.Fatalf("lookups = %d, want 1", len(reg.calls))
			}
		})
	}
}

// A state directory that cannot be written costs a lookup per scan, not the notice.
func TestCheck_AnswerThatCannotBeKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	reg := &fakeRegistry{annotations: latest("0.3.1", "")}
	c, log := at(t, reg, filepath.Join(file, "release-check"), "v0.3.0", start)
	wantLatest(t, c, "0.3.1")
	if !strings.Contains(log.String(), "could not be kept") {
		t.Fatalf("log = %q, want a warning", log.String())
	}
}
