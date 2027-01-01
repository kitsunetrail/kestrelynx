package remediation

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/toolfetch"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// Tests that judge dates or the order of series against the table as it was
// when they were written call useSnapshotTable: Node.js up to 26 and Python up
// to 3.15. A row the table update adds later (a newer series) is left out of
// them, so that adding it does not change what they expect, and a series
// whose row has been left without an image since, after the end of its
// support, runs updates as it did. No other test, the integration tests in
// particular, is given anything but the real table.
const (
	snapshotNodeMax   = 26
	snapshotPythonMax = 15
)

// snapshotDay is a day of the snapshot: every series of snapshotSeries is in
// support on it. A test that calls useSnapshotTable and does not set its own
// day judges the end of support on this one.
var snapshotDay = time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC)

// snapshotSeries are the series updates ran in when the snapshot was taken,
// with the version, the start of long-term support, the end of support and
// the state each had.
var snapshotSeries = map[string]struct{ version, ltsFrom, eol, support string }{
	"node22":     {"22.24.0", "2024-10-29", "2027-04-30", "maintenance"},
	"node24":     {"24.24.0", "2025-10-28", "2028-04-30", "maintenance"},
	"node26":     {"26.15.1", "2026-10-28", "2029-04-30", "lts"},
	"python3.11": {"3.11.18", "", "2027-10-31", "security"},
	"python3.12": {"3.12.16", "", "2028-10-31", "security"},
	"python3.13": {"3.13.18", "", "2029-10-31", "security"},
	"python3.14": {"3.14.11", "", "2030-10-31", "bugfix"},
	"python3.15": {"3.15.3", "", "2031-10-31", "bugfix"},
}

func useSnapshotTable(t *testing.T) {
	t.Helper()
	rows := worker.Runtimes()
	var keep []worker.RuntimeSpec
	for _, r := range rows {
		n, err := strconv.Atoi(strings.TrimPrefix(r.Series, "3."))
		if err == nil && ((r.Kind == worker.KindNode && n > snapshotNodeMax) || (r.Kind == worker.KindPython && n > snapshotPythonMax)) {
			continue
		}
		if s, ok := snapshotSeries[r.ID]; ok && !r.HasImage() {
			// The image is the one of a series that still has one: the tests
			// read the version and the dates of a row, not what its image holds.
			var with worker.RuntimeSpec
			for _, o := range rows {
				if o.Kind == r.Kind && o.HasImage() {
					with = o
				}
			}
			if with.ID == "" {
				t.Fatalf("no %s row of the table has an image", r.Kind)
			}
			id, series := r.ID, r.Series
			r = with
			r.Tag = strings.Replace(with.Tag, with.Series, series, 1)
			r.ExactTag = strings.Replace(with.ExactTag, with.Version, s.version, 1)
			r.ID, r.Series, r.Version = id, series, s.version
			r.LTSFrom, r.EOL, r.Support = s.ltsFrom, s.eol, s.support
		}
		keep = append(keep, r)
	}
	t.Cleanup(worker.OverrideRuntimesForTest(keep))
}

// nextNodeSeries and nextPythonSeries name a series the table does not have:
// the one after its newest.
func nextNodeSeries() string {
	top := 0
	for _, r := range worker.Runtimes() {
		if n, err := strconv.Atoi(r.Series); err == nil && r.Kind == worker.KindNode && n > top {
			top = n
		}
	}
	return strconv.Itoa(top + 1)
}

func nextPythonSeries() string {
	top := 0
	for _, r := range worker.Runtimes() {
		if n, err := strconv.Atoi(strings.TrimPrefix(r.Series, "3.")); err == nil && r.Kind == worker.KindPython && n > top {
			top = n
		}
	}
	return "3." + strconv.Itoa(top+1)
}

// checkDefaultManagers reports a runtime of the table with an image that has no
// default release of the managers that run on it.
func checkDefaultManagers(t *testing.T) {
	t.Helper()
	for _, r := range worker.Runtimes() {
		if !r.HasImage() {
			continue
		}
		var managers []toolfetch.Manager
		switch r.Kind {
		case worker.KindNode:
			managers = []toolfetch.Manager{toolfetch.ManagerNpm, toolfetch.ManagerPnpm}
		case worker.KindPython:
			managers = []toolfetch.Manager{toolfetch.ManagerUv}
		case worker.KindGolang, worker.KindGradle, worker.KindRust, worker.KindComposer:
			// The go command, gradle, cargo and Composer come with the image.
		case worker.KindRuby:
			// Bundler is the release that wrote Gemfile.lock, so it has no default.
		case worker.KindApk:
			// The image is run for its apk alone.
		default:
			t.Errorf("%s is of the kind %q, which has no managers listed here", r.ID, r.Kind)
		}
		for _, m := range managers {
			if toolfetch.DefaultVersion(m, r.ID) == "" {
				t.Errorf("%s has no default %s", r.ID, m)
			}
		}
	}
}

// Every runtime of the table that updates run in has a default release of the
// managers that run on it, whatever rows the table gains.
func TestEveryRuntimeWithAnImageHasDefaultManagerVersions(t *testing.T) {
	checkDefaultManagers(t)
	// The defaults of the series the table has now run on their Node.js. A
	// series added later is judged by the pair check when it is chosen.
	for _, id := range []string{"node22", "node24", "node26"} {
		r, _ := worker.LookupRuntime(id)
		if !r.HasImage() {
			// The row has been left without an image since: no update runs
			// in it.
			continue
		}
		for _, m := range []toolfetch.Manager{toolfetch.ManagerNpm, toolfetch.ManagerPnpm} {
			v := toolfetch.DefaultVersion(m, id)
			text, known := toolfetch.NodeEngines(m, v)
			exact, ok := fullVersion(r.Version)
			set, readable := rangeSet(text)
			if !known || !ok || !readable || !set.contains(exact) {
				t.Errorf("%s %s needs Node.js %q, which %s (%s) is outside of", m, v, text, id, r.Version)
			}
		}
	}
}

// A table that has gained a newer series (what the table update adds) still
// selects it and runs with default managers.
func TestANewerSeriesInTheTableIsSelectable(t *testing.T) {
	useSnapshotTable(t)
	day := func(s string) time.Time { v, _ := time.Parse("2006-01-02", s); return v }
	rows := worker.Runtimes()
	n26, _ := worker.LookupRuntime("node26")
	p315, _ := worker.LookupRuntime("python3.15")
	n27, p316 := n26, p315
	n27.ID, n27.Series, n27.Version, n27.ExactTag, n27.Tag = "node27", "27", "27.0.0", "27.0.0-trixie-slim", "27-trixie-slim"
	n27.EOL, n27.LTSFrom, n27.Support = "2030-04-30", "2027-10-26", "current"
	p316.ID, p316.Series, p316.Version, p316.ExactTag, p316.Tag = "python3.16", "3.16", "3.16.0", "3.16.0-slim-trixie", "3.16-slim-trixie"
	p316.EOL, p316.Support = "2032-10-31", "bugfix"
	t.Cleanup(worker.OverrideRuntimesForTest(append(rows, n27, p316)))

	checkDefaultManagers(t)
	ids := DefaultRuntimeIDs()
	if !strings.Contains(strings.Join(ids, " "), "node27") || !strings.Contains(strings.Join(ids, " "), "python3.16") {
		t.Errorf("runtime ids = %v", ids)
	}
	// Chosen by a declaration.
	spec, uerr := ResolveToolSpec(ToolSpecInput{Manager: ManagerPnpm, Manifest: []byte(pnpmManifest), Files: fileBytes(map[string]string{".nvmrc": "27"}), Now: day("2026-11-01")})
	if uerr != nil || spec.Runtime != "node27" || spec.ToolVersion != toolfetch.DefaultVersion(toolfetch.ManagerPnpm, "node27") || spec.ToolVersion == "" {
		t.Errorf("node27: %+v %v", spec, uerr)
	}
	spec, uerr = pySpec(t, ">=3.12", map[string]string{".python-version": "3.16\n"}, "")
	if uerr != nil || spec.Runtime != "python3.16" || spec.ToolVersion != "0.13.0" {
		t.Errorf("python3.16: %+v %v", spec, uerr)
	}
	// The default follows long-term support: 26 until 27 enters it.
	for now, want := range map[string]string{"2027-10-25": "node26", "2027-10-26": "node27"} {
		got, uerr := ResolveToolSpec(ToolSpecInput{Manager: ManagerNpm, Manifest: []byte(npmManifest), Now: day(now)})
		if uerr != nil || got.Runtime != want {
			t.Errorf("default on %s = %s (%v), want %s", now, got.Runtime, uerr, want)
		}
	}
	// The series after them is still not in the table.
	if _, uerr := ResolveToolSpec(ToolSpecInput{Manager: ManagerNpm, Manifest: []byte(npmManifest), Files: fileBytes(map[string]string{".nvmrc": "28"}), Now: day("2026-11-01")}); uerr == nil || uerr.Reason != ReasonNodeSpecUnsupported {
		t.Errorf("node 28: %v", uerr)
	}
	if got, uerr := RequestedRuntimes(ToolSpecInput{Manager: ManagerNpm, Manifest: []byte(npmManifest)}); uerr != nil || got[len(got)-1] != "node27" {
		t.Errorf("requested = %v %v", got, uerr)
	}
}

// The Gradle rows are one for each pair of a version and a JDK, too many for a
// client each at the start: the runtimes the clients are set up for are the
// rows of the other kinds, and a Gradle row is looked up when a job names it.
func TestDefaultRuntimeIDsLeaveOutTheGradleRows(t *testing.T) {
	gradle := 0
	for _, r := range worker.Runtimes() {
		if r.Kind == worker.KindGradle {
			gradle++
		}
	}
	if gradle == 0 {
		t.Fatal("the table has no Gradle row")
	}
	ids := DefaultRuntimeIDs()
	for _, id := range ids {
		if r, ok := worker.LookupRuntime(id); !ok || !r.HasImage() || r.Kind == worker.KindGradle || r.Kind == worker.KindApk {
			t.Errorf("%s is among the runtimes with a client", id)
		}
	}
	// The alpine rows run apk alone; no update runs in them.
	withImage, apk := 0, 0
	for _, r := range worker.Runtimes() {
		if r.HasImage() {
			withImage++
			if r.Kind == worker.KindApk {
				apk++
			}
		}
	}
	if apk == 0 {
		t.Fatal("the table has no alpine row")
	}
	if len(ids) != withImage-gradle-apk {
		t.Errorf("%d ids, want %d", len(ids), withImage-gradle-apk)
	}
}
