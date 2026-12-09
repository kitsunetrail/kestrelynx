package remediation

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// rmPRItem is a candidate removal of the node image the planner works out,
// moved to the repository of the pull request harness. Its commit is cleared
// so that the stage does not compare blobs with the planner's own fake.
func rmPRItem(t *testing.T) RemovalItem {
	t.Helper()
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, nodeInput(t, "web", 'a')))
	if it.Category != CategoryPRCandidate || it.edit == nil {
		t.Fatalf("the planner made no candidate: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	it.Source.Repository, it.Source.CommitSHA = testRepo, ""
	return it
}

// rmPRHarness has the Dockerfile of the node image in the test repository.
func rmPRHarness(t *testing.T) *prHarness {
	t.Helper()
	h := newPRHarness(t)
	h.gh.commitFiles(testRepo, "main", map[string]string{"Dockerfile": nodeDockerfile})
	h.gh.humanMoved = map[string]bool{}
	return h
}

func rmPRPlan(items ...RemovalItem) Plan {
	p := testPlan()
	p.RemovalItems = items
	return p
}

// rmWiderItem is it with one more package purged and one more finding
// cleared, as a removal worked out later for the same build stage would be.
// The edit and the item agree: the instructions are made again from the
// request.
func rmWiderItem(t *testing.T, it RemovalItem) RemovalItem {
	t.Helper()
	w := it
	req := *it.edit
	req.Remove = sortedCopy(append(append([]string(nil), it.Remove...), "busybox-extras"))
	w.edit = &req
	edit, prob := EditDockerfileRemoval(req)
	if prob != nil {
		t.Fatalf("the wider removal has no edit: %+v", prob)
	}
	w.Remove = req.Remove
	w.Removed = append(append([]RemovalPackage(nil), it.Removed...), RemovalPackage{Name: "busybox-extras", Version: "1.37.0-r1"})
	w.Added, w.Line = edit.Added, edit.Line
	w.Findings = append(append([]RemovalFinding(nil), it.Findings...), RemovalFinding{VulnID: "CVE-extras", Package: pkgCoord("busybox-extras"), Version: "1.37.0-r1", Severity: "HIGH", Entities: []string{"e1"}})
	return w
}

func rmDockerfileAt(t *testing.T, h *prHarness, ref string) string {
	t.Helper()
	f, err := h.gh.ReadFile(context.Background(), testRepo, ref, "Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	return string(f.Content)
}

func rmFindPR(t *testing.T, h *prHarness, number int) PRRecord {
	t.Helper()
	for _, r := range h.load().PRs {
		if r.Number == number {
			return r
		}
	}
	t.Fatalf("no record for #%d", number)
	return PRRecord{}
}

// rmOpened is a harness with the pull request of the candidate removal open.
func rmOpened(t *testing.T) (*prHarness, RemovalItem) {
	t.Helper()
	h := rmPRHarness(t)
	it := rmPRItem(t)
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(it))), PRStatusCreated, "")
	return h, it
}

func TestPRStageRemovalCreate(t *testing.T) {
	h := rmPRHarness(t)
	it := rmPRItem(t)
	res := h.run(rmPRPlan(it))
	u := onlyUnit(t, res)
	wantStatus(t, u, PRStatusCreated, "")
	if u.Kind != "package_removal" || u.ItemKey != it.Key || u.Removal == nil || u.Path != "Dockerfile" || u.Number != 1 ||
		len(u.Locations) != 1 || u.Locations[0] != "stages[0]" || len(u.Workloads) != 1 || u.Workloads[0] != "compose/p/web" {
		t.Errorf("unit = %+v", u)
	}
	pulls := h.gh.pulls(testRepo)
	if len(pulls) != 1 {
		t.Fatalf("pulls = %d", len(pulls))
	}
	pr := pulls[0]
	if pr.Title != "Remove 6 unused packages from the image of Dockerfile" || !strings.HasPrefix(pr.HeadRef, "kestrelynx/removal/web-") {
		t.Errorf("title %q head %q", pr.Title, pr.HeadRef)
	}
	if got, want := rmDockerfileAt(t, h, pr.HeadSHA), nodeDockerfile+strings.Join(it.Added, "\n")+"\n"; got != want {
		t.Errorf("the Dockerfile at the head is\n%s\nwant\n%s", got, want)
	}

	m, err := parsePRMarker(pr.Body)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != "package_removal" || m.Removal == nil || m.CurrentRef != "" || m.CandidateTag != "" || m.CandidateDigest != "" ||
		m.verify(testRepoID) != nil || !m.branchMatches(pr.HeadRef) || m.HeadSHA != pr.HeadSHA || m.UpdateKey != u.UpdateKey {
		t.Fatalf("marker %+v", m)
	}
	rm := m.Removal
	if !reflect.DeepEqual(rm.Remove, it.Remove) || !reflect.DeepEqual(rm.Keep, it.Keep) || !reflect.DeepEqual(rm.Removed, it.Removed) ||
		!reflect.DeepEqual(rm.Added, it.Added) || rm.Runtime != it.Runtime || rm.ApkVersion != it.ApkVersion || len(rm.Images) != len(it.Images) {
		t.Errorf("removal record %+v does not match the item", rm)
	}
	if rm.Images[0].InstalledSHA256 != it.Images[0].InstalledSHA256 || rm.Images[0].WorldSHA256 != it.Images[0].WorldSHA256 ||
		rm.Images[0].Entity != it.Images[0].Image.Ref+"|"+it.Images[0].Image.Entity {
		t.Errorf("image of the record %+v, of the item %+v", rm.Images[0], it.Images[0])
	}
	if !reflect.DeepEqual(*u.Removal, *rm) {
		t.Errorf("the unit's record differs from the marker's")
	}

	lines := strings.Split(strings.TrimRight(pr.Body, "\n"), "\n")
	if !strings.HasPrefix(lines[len(lines)-1], markerPrefix) {
		t.Errorf("the marker is not the last line: %q", lines[len(lines)-1])
	}
	for _, want := range []string{
		"## Not verified", "That the changed Dockerfile builds, and that the image built from it starts and works",
		"The image built from the changed Dockerfile was not built or scanned.", "## Before merging",
		"`remediation.package_removal.keep`", "Given to `apk del`: `apk-tools`", "Given to `apk add` first, so that they stay: `ca-certificates-bundle`",
		"Removes 6 apk packages", "```dockerfile\nUSER 0\n",
	} {
		if !strings.Contains(pr.Body, want) {
			t.Errorf("the body lacks %q", want)
		}
	}

	rec := h.load()
	if len(rec.PRs) != 1 || rec.PRs[0].Kind != "package_removal" || rec.PRs[0].Removal == nil || len(rec.PRs[0].FixTargets) != 3 || rec.Attempts[0].Kind != "package_removal" {
		t.Fatalf("records = %+v / %+v", rec.PRs, rec.Attempts)
	}
	for _, f := range rec.PRs[0].FixTargets {
		if len(f.Entities) == 0 || f.Location != "stages[0]" {
			t.Errorf("fix target %+v has no entities", f)
		}
	}

	var got *PRItemResult
	for i := range res.Items {
		if res.Items[i].Kind == PRItemKindRemoval {
			got = &res.Items[i]
		}
	}
	if got == nil || got.ItemKey != it.Key || got.Status != PRItemAssigned || !reflect.DeepEqual(got.UnitKeys, []string{u.Key}) {
		t.Errorf("item results = %+v", res.Items)
	}
}

func TestPRStageRemovalSecondRunIsOpen(t *testing.T) {
	h, it := rmOpened(t)
	writes := h.gh.writeCount()
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(it))), PRStatusOpen, "")
	if n := len(h.gh.pulls(testRepo)); n != 1 || h.gh.writeCount() != writes {
		t.Errorf("pulls = %d, writes %d", n, h.gh.writeCount()-writes)
	}
}

func TestPRStageRemovalClosedAndMerged(t *testing.T) {
	for _, merged := range []bool{false, true} {
		h, it := rmOpened(t)
		h.gh.editPull(testRepo, 1, func(p *github.PullRequest) { p.State, p.Merged = "closed", merged })
		u := onlyUnit(t, h.run(rmPRPlan(it)))
		if merged {
			wantStatus(t, u, PRStatusMerged, "")
		} else {
			wantStatus(t, u, PRStatusSuppressed, "")
		}
		h.gh.commitFiles(testRepo, "main", map[string]string{"README": "y"})
		h.run(rmPRPlan(it))
		if n := len(h.gh.pulls(testRepo)); n != 1 {
			t.Errorf("merged=%v: pulls = %d", merged, n)
		}
	}
}

func TestPRStageRemovalRecordsRebuiltFromTheMarker(t *testing.T) {
	h, it := rmOpened(t)
	if err := os.RemoveAll(h.dir); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(it))), PRStatusOpen, "")
	rec := h.load()
	if len(rec.PRs) != 1 || !rec.PRs[0].MarkerOnly || !rec.PRs[0].Recovered || rec.PRs[0].Kind != "package_removal" || rec.PRs[0].Removal == nil {
		t.Fatalf("recovered records = %+v", rec.PRs)
	}
	if n := len(h.gh.pulls(testRepo)); n != 1 {
		t.Errorf("pulls = %d", n)
	}
}

func rmMarkerOf(t *testing.T) PRMarker {
	t.Helper()
	h, _ := rmOpened(t)
	m, err := parsePRMarker(h.gh.pulls(testRepo)[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// copyMarker copies the slices of the removal record so that a test may edit
// them.
func copyMarker(m PRMarker) PRMarker {
	rm := *m.Removal
	rm.Remove = append([]string(nil), rm.Remove...)
	rm.Keep = append([]string(nil), rm.Keep...)
	rm.Removed = append([]RemovalPackage(nil), rm.Removed...)
	rm.Added = append([]string(nil), rm.Added...)
	rm.Images = append([]RemovalBasis(nil), rm.Images...)
	m.Removal = &rm
	return m
}

func TestRemovalMarkerValidation(t *testing.T) {
	base := rmMarkerOf(t)
	if err := base.wellFormed(); err != nil {
		t.Fatal(err)
	}
	if err := base.verify(testRepoID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mut  func(*PRMarker)
	}{
		{"a removal without its record", func(m *PRMarker) { m.Removal = nil }},
		{"a record on another kind", func(m *PRMarker) { m.Kind = "dockerfile" }},
		{"a record on a Compose update", func(m *PRMarker) { m.Kind = "" }},
		{"a candidate tag", func(m *PRMarker) { m.CandidateTag = "1.2" }},
		{"a reference", func(m *PRMarker) { m.CurrentRef = "node:24" }},
		{"names that are not sorted", func(m *PRMarker) { m.Removal.Remove = []string{"zlib", "apk-tools"} }},
		{"a name that is repeated", func(m *PRMarker) { m.Removal.Remove = []string{"apk-tools", "apk-tools"} }},
		{"a name apk does not take", func(m *PRMarker) { m.Removal.Remove = []string{"apk tools; rm"} }},
		{"no names to remove", func(m *PRMarker) { m.Removal.Remove = nil }},
		{"a kept name that is not valid", func(m *PRMarker) { m.Removal.Keep = []string{"-x"} }},
		{"a purged package with a version that is not valid", func(m *PRMarker) { m.Removal.Removed[0].Version = "1 2" }},
		{"a purged package with no version", func(m *PRMarker) { m.Removal.Removed[0].Version = "" }},
		{"purged packages out of order", func(m *PRMarker) {
			m.Removal.Removed[0], m.Removal.Removed[1] = m.Removal.Removed[1], m.Removal.Removed[0]
		}},
		{"two added lines", func(m *PRMarker) { m.Removal.Added = m.Removal.Added[:2] }},
		{"an added line with a line break", func(m *PRMarker) { m.Removal.Added = []string{"RUN a\nRUN b"} }},
		{"an empty added line", func(m *PRMarker) { m.Removal.Added = []string{""} }},
		{"a bad installed digest", func(m *PRMarker) { m.Removal.Images[0].InstalledSHA256 = "xyz" }},
		{"a bad world digest", func(m *PRMarker) { m.Removal.Images[0].WorldSHA256 = strings.ToUpper(m.Removal.Images[0].WorldSHA256) }},
		{"no images", func(m *PRMarker) { m.Removal.Images = nil }},
		{"no work image", func(m *PRMarker) { m.Removal.Runtime = "" }},
		{"no apk version", func(m *PRMarker) { m.Removal.ApkVersion = "" }},
	} {
		m := copyMarker(base)
		c.mut(&m)
		if err := m.wellFormed(); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}

	// A removal that names other packages but keeps the update key does not
	// recompute.
	m := copyMarker(base)
	m.Removal.Remove = []string{"apk-tools", "busybox-extras"}
	if err := m.wellFormed(); err != nil {
		t.Fatalf("the edited record is well formed: %v", err)
	}
	if err := m.verify(testRepoID); err != errMarkerMismatch {
		t.Errorf("a changed Remove: %v", err)
	}
	m = copyMarker(base)
	m.Removal.Keep = nil
	if err := m.verify(testRepoID); err != errMarkerMismatch {
		t.Errorf("a changed Keep: %v", err)
	}
	// The packages and instructions are not part of the keys the marker
	// recomputes, only the names given to apk are.
	if err := base.verify(testRepoID + 1); err == nil {
		t.Error("another repository accepted")
	}
}

func TestPRStageRemovalReplacesAnOpenOneThatItSupersedes(t *testing.T) {
	h, it := rmOpened(t)
	wide := rmWiderItem(t, it)
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(wide))), PRStatusDeferred, ReasonRemovalOpenPRDiffers)
	if n := len(h.gh.pulls(testRepo)); n != 1 {
		t.Fatalf("a removal opened without a check: pulls = %d", n)
	}

	wide.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	res := h.run(rmPRPlan(wide))
	u := onlyUnit(t, res)
	wantStatus(t, u, PRStatusCreated, "")
	if n := len(h.gh.pulls(testRepo)); n != 2 {
		t.Fatalf("pulls = %d", n)
	}
	if len(u.Replaced) != 1 || u.Replaced[0] != 1 {
		t.Errorf("replaced = %v (%+v)", u.Replaced, u.Replacing)
	}
	old := h.gh.pulls(testRepo)[0]
	if old.State != "closed" {
		t.Errorf("the old pull request is %s", old.State)
	}
	cs := h.gh.comments(testRepo, 1)
	if len(cs) != 1 || !strings.Contains(cs[0].Body, "Superseded by #2") || !hasSupersedeMarker(cs[0].Body, 2, u.UpdateKey) {
		t.Errorf("comments on the old pull request: %+v", cs)
	}
	if r := rmFindPR(t, h, 1); r.State != PRStateReplaced || r.ReplacedBy != 2 {
		t.Errorf("old record: state %s replaced by %d", r.State, r.ReplacedBy)
	}
	if got := rmDockerfileAt(t, h, h.gh.pulls(testRepo)[1].HeadSHA); !strings.Contains(got, "apk-tools busybox-extras") {
		t.Errorf("the new head holds %q", got)
	}
}

func TestPRStageRemovalIsNotReplacedWhenItClearsLess(t *testing.T) {
	h, it := rmOpened(t)
	wide := rmWiderItem(t, it)
	// It purges a superset of the packages but no longer clears the first
	// finding the old pull request cleared.
	wide.Findings = append([]RemovalFinding(nil), wide.Findings[1:]...)
	wide.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(wide))), PRStatusDeferred, ReasonRemovalOpenPRDiffers)
	if n := len(h.gh.pulls(testRepo)); n != 1 || h.gh.pulls(testRepo)[0].State != "open" {
		t.Errorf("pulls = %+v", h.gh.pulls(testRepo))
	}
}

func TestPRStageRemovalIsNotReplacedWhenItPurgesNoMore(t *testing.T) {
	h, it := rmOpened(t)
	// The same packages under other names given to apk are no superset.
	other := rmWiderItem(t, it)
	other.Removed = it.Removed
	other.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(other))), PRStatusDeferred, ReasonRemovalOpenPRDiffers)
}

func TestPRStageRemovalIsNotReplacedWhenTheCheckDiffers(t *testing.T) {
	for _, o := range []RemovalCheckOutcome{RemovalCheckDiffers, RemovalCheckUnknown, RemovalCheckInUse, RemovalCheckBroken} {
		h, it := rmOpened(t)
		wide := rmWiderItem(t, it)
		wide.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: o}}
		wantStatus(t, onlyUnit(t, h.run(rmPRPlan(wide))), PRStatusDeferred, ReasonRemovalOpenPRDiffers)
		if h.gh.pulls(testRepo)[0].State != "open" {
			t.Errorf("%s: the old pull request was closed", o)
		}
	}
}

func TestPRStageRemovalIsNotReplacedWhenSomeoneChangedTheOldOne(t *testing.T) {
	h, it := rmOpened(t)
	h.gh.pushToPull(testRepo, 1)
	wide := rmWiderItem(t, it)
	wide.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(wide))), PRStatusDeferred, ReasonRemovalOpenPRDiffers)
	if n := len(h.gh.pulls(testRepo)); n != 1 || h.gh.pulls(testRepo)[0].State != "open" {
		t.Errorf("pulls = %+v", h.gh.pulls(testRepo))
	}
}

func TestPRStageRemovalWaitsForAnOpenOneOfAStageThatIsGone(t *testing.T) {
	h, it := rmOpened(t)
	// The Dockerfile now has a removal item for another build stage only.
	other := it
	one := 1
	st := one
	other.Source.Stage = &st
	other.Source.StageName = ""
	other.Key = "removal:" + testRepo + "@main:Dockerfile#stages[1]"
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(other))), PRStatusDeferred, ReasonRemovalOpenPRDiffers)
	if n := len(h.gh.pulls(testRepo)); n != 1 {
		t.Errorf("pulls = %d", n)
	}
}

func TestRemovalAwaitingRebuild(t *testing.T) {
	it := rmPRItem(t)
	df := func(key, path string, workloads ...string) DockerfileItem {
		return DockerfileItem{Key: key, Workloads: workloads, Source: DockerfileSource{Repository: strings.ToUpper(testRepo), BaseBranch: "main", Path: path}}
	}
	merged := BaseUpdateMerged{Number: 7}
	r := &prRun{undeployed: map[string]BaseUpdateMerged{"d1": merged, "d2": merged, "d3": merged}}
	for _, c := range []struct {
		name string
		plan Plan
		want bool
	}{
		{"the same file with a shared workload", Plan{DockerfileItems: []DockerfileItem{df("d1", "Dockerfile", "compose/p/web", "compose/p/other")}}, true},
		{"another file", Plan{DockerfileItems: []DockerfileItem{df("d2", "other/Dockerfile", "compose/p/web")}}, false},
		{"the same file, another workload", Plan{DockerfileItems: []DockerfileItem{df("d3", "Dockerfile", "compose/p/other")}}, true},
		{"an item not merged and not rebuilt", Plan{DockerfileItems: []DockerfileItem{df("d4", "Dockerfile", "compose/p/web")}}, false},
		{"no Dockerfile item", Plan{}, false},
	} {
		got, waiting := r.removalAwaitingRebuild(c.plan, &it)
		if waiting != c.want || (waiting && got.Number != 7) {
			t.Errorf("%s: waiting = %v (%+v)", c.name, waiting, got)
		}
	}
}

func TestPRStageRemovalCommentsOnWhatAChecksFinds(t *testing.T) {
	h, it := rmOpened(t)
	inUse := RemovalCheck{Number: 1, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: []string{"libssl3", "zlib"}}
	it.Checks = []RemovalCheck{inUse}
	res := h.run(rmPRPlan(it))
	u := onlyUnit(t, res)
	wantStatus(t, u, PRStatusOpen, "")
	cs := h.gh.comments(testRepo, 1)
	if len(cs) != 1 {
		t.Fatalf("comments = %+v", cs)
	}
	body := cs[0].Body
	fp := removalNoteFingerprint(u.UpdateKey, inUse)
	if !hasRemovalNote(body, fp) || !strings.Contains(body, "`libssl3`, `zlib`") || !strings.Contains(body, "Merging it may break the workload.") {
		t.Errorf("comment body:\n%s", body)
	}
	if _, err := parsePRMarker(body); err == nil {
		t.Error("the note reads as a pull request marker")
	}
	if got := res.RemovalChecks[it.Key]; len(got) != 1 || !got[0].Noted || got[0].Outcome != RemovalCheckInUse {
		t.Errorf("checks = %+v", res.RemovalChecks)
	}
	if !u.Recheck {
		t.Error("the unit does not say it was checked again")
	}
	p := testPlan()
	p.RemovalItems = []RemovalItem{it}
	res.Attach(&p)
	if len(p.RemovalItems[0].Checks) != 1 || !p.RemovalItems[0].Checks[0].Noted {
		t.Errorf("attached checks = %+v", p.RemovalItems[0].Checks)
	}
	if rec := rmFindPR(t, h, 1); len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("record notes = %v", rec.RemovalNotes)
	}

	// The same finding is said once.
	res = h.run(rmPRPlan(it))
	if n := len(h.gh.comments(testRepo, 1)); n != 1 {
		t.Errorf("the same check was said again: %d comments", n)
	}
	if got := res.RemovalChecks[it.Key]; len(got) != 1 || !got[0].Noted {
		t.Errorf("checks = %+v", got)
	}

	// A different finding is a new comment.
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckBroken, Reason: ReasonRemovalKeptByConfig, Detail: "the settings name zlib"}}
	h.run(rmPRPlan(it))
	cs = h.gh.comments(testRepo, 1)
	if len(cs) != 2 || !strings.Contains(cs[1].Body, "`removal_kept_by_config`") || !strings.Contains(cs[1].Body, "`the settings name zlib`") {
		t.Fatalf("comments = %+v", cs)
	}
	if rec := rmFindPR(t, h, 1); len(rec.RemovalNotes) != 2 {
		t.Errorf("record notes = %v", rec.RemovalNotes)
	}

	// A check that differs is said with what it would add and purge.
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckDiffers, NowAdded: []string{"RUN x"}, NowPurged: []string{"extra"}, NoLongerPurged: []string{"zlib"}}}
	h.run(rmPRPlan(it))
	cs = h.gh.comments(testRepo, 1)
	if len(cs) != 3 || !strings.Contains(cs[2].Body, "RUN x") || !strings.Contains(cs[2].Body, "`extra`") || !strings.Contains(cs[2].Body, "`zlib`") {
		t.Fatalf("comments = %+v", cs)
	}
}

func TestPRStageRemovalSaysNothingOfAChecksThatFoundNothing(t *testing.T) {
	for _, o := range []RemovalCheckOutcome{RemovalCheckUnknown, RemovalCheckSame} {
		h, it := rmOpened(t)
		it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: o}}
		res := h.run(rmPRPlan(it))
		if n := len(h.gh.comments(testRepo, 1)); n != 0 {
			t.Errorf("%s: %d comments", o, n)
		}
		if got := res.RemovalChecks[it.Key]; len(got) != 1 || got[0].Noted || got[0].Outcome != o {
			t.Errorf("%s: checks = %+v", o, got)
		}
		if onlyUnit(t, res).Recheck {
			t.Errorf("%s: the unit says it was checked again", o)
		}
	}
}

func TestPRStageRemovalSaysNothingOnAPullRequestSomeoneChanged(t *testing.T) {
	h, it := rmOpened(t)
	h.gh.pushToPull(testRepo, 1)
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: []string{"zlib"}}}
	h.run(rmPRPlan(it))
	if n := len(h.gh.comments(testRepo, 1)); n != 0 {
		t.Errorf("%d comments on a pull request someone changed", n)
	}
}

func TestPRStageRemovalSaysNothingOnAPullRequestKnownOnlyByItsMarker(t *testing.T) {
	h, it := rmOpened(t)
	if err := os.RemoveAll(h.dir); err != nil {
		t.Fatal(err)
	}
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: []string{"zlib"}}}
	h.run(rmPRPlan(it))
	if rec := rmFindPR(t, h, 1); !rec.MarkerOnly {
		t.Fatalf("the record is not marker-only: %+v", rec)
	}
	if n := len(h.gh.comments(testRepo, 1)); n != 0 {
		t.Errorf("%d comments on a pull request known by its marker only", n)
	}
}

func TestPRStageRemovalSettlesAMergedOneBuiltIntoEveryImage(t *testing.T) {
	h, it := rmOpened(t)
	h.gh.editPull(testRepo, 1, func(p *github.PullRequest) { p.State, p.Merged = "closed", true })
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(it))), PRStatusMerged, "")
	if got := RemovalProposals(h.store); len(got) != 1 || got[0].State != PRStateMerged || got[0].Number != 1 {
		t.Fatalf("proposals before = %+v", got)
	}

	// Only an applied merge settles it.
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateMerged, Outcome: RemovalMergedWaiting}}
	h.run(rmPRPlan(it))
	if rec := rmFindPR(t, h, 1); rec.RemovalSettled {
		t.Fatal("settled while an image is still the old build")
	}
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateMerged, Outcome: RemovalMergedApplied}}
	h.run(rmPRPlan(it))
	if rec := rmFindPR(t, h, 1); !rec.RemovalSettled {
		t.Fatal("not settled")
	}
	if got := RemovalProposals(h.store); len(got) != 0 {
		t.Errorf("proposals after = %+v", got)
	}
	if n := len(h.gh.comments(testRepo, 1)); n != 0 {
		t.Errorf("%d comments on a merged pull request", n)
	}
}

func TestRemovalProposals(t *testing.T) {
	if RemovalProposals(nil) != nil {
		t.Error("a nil store gives proposals")
	}
	dir := t.TempDir()
	if got := RemovalProposals(PRStore{Dir: dir}); got != nil {
		t.Errorf("a missing file gives %+v", got)
	}

	rec := rmMarkerOf(t).Removal
	mk := func(n int, mut func(*PRRecord)) PRRecord {
		r := PRRecord{
			Kind: prKindRemoval, Repo: testRepo, RepoID: testRepoID, BaseBranch: "main", Path: "Dockerfile", Locations: []string{"stages[0]"},
			Number: n, UpdateKey: fmt.Sprintf("update-%d", n), URL: fmt.Sprintf("https://github.com/example/app/pull/%d", n), State: PRStateOpen, Removal: rec,
			FixTargets: []FixTarget{{Location: "stages[0]", VulnID: "CVE-1", Package: pkgCoord("zlib")}},
		}
		if mut != nil {
			mut(&r)
		}
		return r
	}
	file := PRStoreFile{Version: PRStoreVersion, NextSeq: 1, PRs: []PRRecord{
		mk(1, nil),
		mk(2, func(r *PRRecord) { r.State = PRStateMerged }),
		mk(3, func(r *PRRecord) { r.State = PRStateMerged; r.RemovalSettled = true }),
		mk(4, func(r *PRRecord) { r.State = PRStateClosed }),
		mk(5, func(r *PRRecord) { r.State = PRStateReplaced }),
		mk(6, func(r *PRRecord) { r.UserModified = true }),
		mk(7, func(r *PRRecord) { r.MarkerOnly = true }),
		mk(8, func(r *PRRecord) { r.Kind, r.Removal = "dockerfile", nil }),
		mk(9, func(r *PRRecord) { r.Removal = nil }),
		mk(1, func(r *PRRecord) { r.Number = 10; r.Locations = []string{"stages[0]", "stages[1]"} }),
	}}
	store := PRStore{Dir: dir}
	if err := store.Save(file); err != nil {
		t.Fatal(err)
	}
	got := RemovalProposals(store)
	if len(got) != 2 || got[0].Number != 1 || got[1].Number != 2 || got[0].State != PRStateOpen || got[1].State != PRStateMerged {
		t.Fatalf("proposals = %+v", got)
	}
	p := got[0]
	if p.Repository != testRepo || p.BaseBranch != "main" || p.Path != "Dockerfile" || p.Location != "stages[0]" || p.URL == "" ||
		!reflect.DeepEqual(p.Record, *rec) || len(p.Findings) != 1 || p.Findings[0].VulnID != "CVE-1" {
		t.Errorf("proposal = %+v", p)
	}
}

func rmBodyInput(t *testing.T, lang BodyLanguage) removalBodyInput {
	t.Helper()
	it := rmPRItem(t)
	edit, prob := EditDockerfileRemoval(*it.edit)
	if prob != nil {
		t.Fatal(prob)
	}
	return removalBodyInput{
		Repo: testRepo, BaseBranch: "main", BaseSHA: fakeSHA("base"), Path: "Dockerfile", Workloads: it.Workloads,
		Item: &it, Change: edit, CheckedAt: rmNow, Language: lang, Marker: encodeMarker(supersedeMarker{V: markerV, SupersededBy: 1, UpdateKey: "u"}),
	}
}

func TestRemovalBodyInJapanese(t *testing.T) {
	in := rmBodyInput(t, BodyJA)
	body, err := buildRemovalPRBody(in)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	if lines[len(lines)-1] != in.Marker {
		t.Errorf("the marker is not the last line: %q", lines[len(lines)-1])
	}
	for _, want := range []string{
		"## 確認していないこと", "変更後の Dockerfile がビルドできること", "## マージ前の確認", "## パッケージを残す設定", "`remediation.package_removal.keep`",
		"apk パッケージを 6 個削除する", "`apk del` に渡す名前: `apk-tools`", "残すために先に `apk add` に渡す名前: `ca-certificates-bundle`",
		"変更後の Dockerfile から作ったイメージは、ビルドもスキャンもしていない。",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the body lacks %q", want)
		}
	}
	if strings.Contains(body, "Not verified") {
		t.Error("English text in the Japanese body")
	}
	en, err := buildRemovalPRBody(rmBodyInput(t, BodyEN))
	if err != nil || !strings.Contains(en, "## Not verified") || strings.Contains(en, "確認していないこと") {
		t.Errorf("English body: %v", err)
	}
}

func TestRemovalCheckComments(t *testing.T) {
	for _, c := range []struct {
		name  string
		check RemovalCheck
		en    []string
		ja    []string
	}{
		{"in use", RemovalCheck{Outcome: RemovalCheckInUse, InUse: []string{"libssl3", "zlib"}},
			[]string{"`libssl3`, `zlib`", "Merging it may break the workload."}, []string{"`libssl3`", "`zlib`", "マージするとワークロードが動かなくなるおそれがある。"}},
		{"premise broken", RemovalCheck{Outcome: RemovalCheckBroken, Reason: ReasonRemovalWorldChanged, Detail: "the world file no longer holds apk-tools"},
			[]string{"`removal_world_changed`", "`the world file no longer holds apk-tools`"}, []string{"`removal_world_changed`", "`the world file no longer holds apk-tools`"}},
		{"differs", RemovalCheck{Outcome: RemovalCheckDiffers, NowAdded: []string{"USER 0", "RUN apk del x"}, NowPurged: []string{"extra"}, NoLongerPurged: []string{"zlib"}},
			[]string{"```dockerfile\nUSER 0\nRUN apk del x\n```", "Also purged now: `extra`", "No longer purged: `zlib`"},
			[]string{"```dockerfile\nUSER 0\nRUN apk del x\n```", "今は追加で削除されるパッケージ: `extra`", "今は削除されないパッケージ: `zlib`"}},
	} {
		for lang, wants := range map[BodyLanguage][]string{BodyEN: c.en, BodyJA: c.ja} {
			out := removalCheckComment(lang, c.check)
			for _, want := range wants {
				if !strings.Contains(out, want) {
					t.Errorf("%s (%s): the comment lacks %q:\n%s", c.name, lang, want, out)
				}
			}
			if !strings.Contains(out, removalTextFor(lang).NoteHead) || !strings.HasSuffix(out, removalTextFor(lang).NoteFoot) {
				t.Errorf("%s (%s): head or foot missing", c.name, lang)
			}
			if len(markerLines(out)) != 0 {
				t.Errorf("%s (%s): the comment carries a marker", c.name, lang)
			}
			if _, err := parsePRMarker(out); err == nil {
				t.Errorf("%s (%s): the comment reads as a pull request marker", c.name, lang)
			}
		}
	}
}
