package remediation

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// addCommentBy adds a comment written by the given login.
func addCommentBy(gh *fakePRGitHub, repo string, number int, user, body string) {
	gh.mu.Lock()
	defer gh.mu.Unlock()
	p := gh.pull(gh.repos[strings.ToLower(repo)], number)
	gh.counter++
	p.comments = append(p.comments, github.IssueComment{ID: int64(gh.counter), Body: body, User: user})
}

// rmSetPending writes the records with a pending note on the first pull
// request, as a cycle that ended between the save and the answer leaves them.
func rmSetPending(t *testing.T, h *prHarness, p RemovalNotePending) {
	t.Helper()
	f := h.load()
	f.PRs[0].RemovalNotePending = &p
	if err := h.store.Save(f); err != nil {
		t.Fatal(err)
	}
}

func rmInUseNote(t *testing.T, h *prHarness) (RemovalCheck, string, string) {
	t.Helper()
	ch := rmInUseCheck("zlib")
	fp := removalNoteFingerprint(rmFindPR(t, h, 1).UpdateKey, ch)
	return ch, fp, removalNoteBody(BodyEN, ch, fp)
}

func TestPRStageRemovalNoteIsSavedBeforeTheCommentIsSent(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, body := rmInUseNote(t, h)
	var seen *RemovalNotePending
	var comments int
	h.gh.afterWrite["CreateIssueComment"] = func() {
		// The comment exists on GitHub and the answer has not come back yet.
		comments = len(h.gh.comments(testRepo, 1))
		seen = h.load().PRs[0].RemovalNotePending
	}
	it.Checks = []RemovalCheck{ch}
	h.run(rmPRPlan(it))
	if comments != 1 {
		t.Fatalf("the hook saw %d comments", comments)
	}
	if seen == nil {
		t.Fatal("no pending note was in the records when the comment was sent")
	}
	if seen.Fingerprint != fp || seen.BodySHA256 != sha256Hex([]byte(body)) || seen.Author != "bot" {
		t.Errorf("pending = %+v", *seen)
	}
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("after the answer: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
}

func TestPRStageRemovalNotePendingWithTheCommentFromTheAuthorIsSettled(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, body := rmInUseNote(t, h)
	rmSetPending(t, h, RemovalNotePending{Fingerprint: fp, BodySHA256: sha256Hex([]byte(body)), Author: "bot", AuthorVerified: true})
	addCommentBy(h.gh, testRepo, 1, "bot", body)
	it.Checks = []RemovalCheck{ch}
	h.run(rmPRPlan(it))
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
	if n := len(h.gh.comments(testRepo, 1)); n != 1 {
		t.Errorf("%d comments, want the one that was there", n)
	}
}

// A pending note whose comment is not there is cleared at the start of the
// next run, and the same finding is said again in that same run.
func TestPRStageRemovalNotePendingWithoutTheCommentIsClearedAndSaidAgain(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, body := rmInUseNote(t, h)
	rmSetPending(t, h, RemovalNotePending{Fingerprint: fp, BodySHA256: sha256Hex([]byte(body)), Author: "bot", AuthorVerified: true})
	it.Checks = []RemovalCheck{ch}
	h.run(rmPRPlan(it))
	cs := h.gh.comments(testRepo, 1)
	if len(cs) != 1 || cs[0].Body != body || cs[0].User != "bot" {
		t.Fatalf("comments = %+v", cs)
	}
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}

	// When this run's check finds nothing, the pending note is cleared and
	// nothing is said.
	h2, it2 := rmOpened(t)
	_, fp2, body2 := rmInUseNote(t, h2)
	rmSetPending(t, h2, RemovalNotePending{Fingerprint: fp2, BodySHA256: sha256Hex([]byte(body2)), Author: "bot", AuthorVerified: true})
	it2.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	h2.run(rmPRPlan(it2))
	rec = rmFindPR(t, h2, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 0 || len(h2.gh.comments(testRepo, 1)) != 0 {
		t.Errorf("record: pending %+v notes %v, %d comments", rec.RemovalNotePending, rec.RemovalNotes, len(h2.gh.comments(testRepo, 1)))
	}
}

func TestPRStageRemovalNotePendingIgnoresTheSameTextByAnotherAuthor(t *testing.T) {
	h, it := rmOpened(t)
	_, fp, body := rmInUseNote(t, h)
	rmSetPending(t, h, RemovalNotePending{Fingerprint: fp, BodySHA256: sha256Hex([]byte(body)), Author: "bot", AuthorVerified: true})
	addCommentBy(h.gh, testRepo, 1, "someone", body)
	it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	h.run(rmPRPlan(it))
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 0 {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
	if n := len(h.gh.comments(testRepo, 1)); n != 1 {
		t.Errorf("%d comments", n)
	}
}

func TestPRStageRemovalRefusedNoteLeavesNoPendingRecord(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, _ := rmInUseNote(t, h)
	h.gh.failNext("CreateIssueComment", failRefused)
	it.Checks = []RemovalCheck{ch}
	h.run(rmPRPlan(it))
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 0 {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
	if n := len(h.gh.comments(testRepo, 1)); n != 0 {
		t.Errorf("%d comments", n)
	}
	// The finding is said when it is found again.
	h.run(rmPRPlan(it))
	if rec := rmFindPR(t, h, 1); len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("notes after another run = %v", rec.RemovalNotes)
	}
}

func TestUnsettledAttemptKeysIncludeAPendingRemovalNote(t *testing.T) {
	f := PRStoreFile{PRs: []PRRecord{
		{AttemptKey: "with-note", RemovalNotePending: &RemovalNotePending{Fingerprint: "f"}},
		{AttemptKey: "without"},
	}}
	got := f.unsettledAttemptKeys()
	if !got["with-note"] || got["without"] {
		t.Errorf("keys = %v", got)
	}
}

// rmHalfwayReplacement leaves a new pull request (#2) whose replacement of #1
// was not started: the comment on #1 was lost before it was sent.
func rmHalfwayReplacement(t *testing.T) (*prHarness, RemovalItem) {
	t.Helper()
	h, it := rmOpened(t)
	wide := rmWiderItem(t, it)
	wide.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
	h.gh.failNext("CreateIssueComment", failLostNotApplied)
	wantStatus(t, onlyUnit(t, h.run(rmPRPlan(wide))), PRStatusCreated, "")
	if rp := h.load().PRs[1].Replacing; len(rp) != 1 || rp[0].State != ReplacementPending {
		t.Fatalf("replacing = %+v", rp)
	}
	return h, wide
}

// rmRunFor is a run on the records of the harness, for calling steps of the
// stage by hand.
func rmRunFor(t *testing.T, h *prHarness) *prRun {
	t.Helper()
	stage, err := NewPRStage(PRStageConfig{GitHub: h.gh, Source: h.gh, Resolver: h.gh, Store: h.store, Limits: h.limits,
		Now: func() time.Time { return h.clock }})
	if err != nil {
		t.Fatal(err)
	}
	rs := &repoState{name: testRepo, info: github.RepoInfo{ID: testRepoID, FullName: testRepo, DefaultBranch: "main"}, ok: true, reconciled: true}
	return &prRun{s: stage, ctx: context.Background(), file: h.load(), repos: []*repoState{rs}, byKey: map[string]*repoState{strings.ToLower(testRepo): rs},
		rmChecks: map[rmCheckKey]RemovalCheckOutcome{{testRepoID, 1}: RemovalCheckSame}}
}

func TestReplaceLeavesTheOldPullRequestWhileItHasAPendingNote(t *testing.T) {
	h, _ := rmHalfwayReplacement(t)
	r := rmRunFor(t, h)
	rec, old := r.recordByNumber(testRepoID, 2), r.recordByNumber(testRepoID, 1)
	writes := h.gh.writeCount()

	old.RemovalNotePending = &RemovalNotePending{Fingerprint: "f", BodySHA256: strings.Repeat("a", 64), Author: "bot"}
	r.replace(r.repos[0], rec, &rec.Replacing[0])
	if n := h.gh.writeCount() - writes; n != 0 {
		t.Errorf("%d writes while a note is pending", n)
	}
	if rec.Replacing[0].State != ReplacementPending || old.State != PRStateOpen || h.gh.pulls(testRepo)[0].State != "open" {
		t.Errorf("replacement %+v, old %s", rec.Replacing[0], old.State)
	}

	// Without the pending note the same call goes on.
	old.RemovalNotePending = nil
	r.replace(r.repos[0], rec, &rec.Replacing[0])
	if old.State != PRStateReplaced || h.gh.pulls(testRepo)[0].State != "closed" {
		t.Errorf("without a pending note: replacement %+v, old %s", rec.Replacing[0], old.State)
	}
}

// A merged base image update that the running images were not rebuilt since
// makes the check of an open pull request one that is broken, and the stage
// decides on that outcome.
func TestLoadRemovalChecksStoresTheEffectiveOutcome(t *testing.T) {
	it := rmPRItem(t)
	zero := 0
	plan := rmPRPlan(it)
	plan.RemovalItems[0].Checks = []RemovalCheck{
		{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame},
		{Number: 2, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: []string{"zlib"}},
		{Number: 3, State: PRStateMerged, Outcome: RemovalMergedApplied},
		{Number: 4, State: PRStateOpen, Outcome: RemovalCheckDiffers},
	}
	plan.DockerfileItems = []DockerfileItem{{Key: "d1", Source: DockerfileSource{Repository: testRepo, BaseBranch: "main", Path: "Dockerfile", Stage: &zero}}}
	rs := &repoState{name: testRepo, info: github.RepoInfo{ID: testRepoID}, ok: true}
	r := &prRun{byKey: map[string]*repoState{strings.ToLower(testRepo): rs}, undeployed: map[string]BaseUpdateMerged{"d1": {Number: 7}}}
	r.loadRemovalChecks(plan)
	for n, want := range map[int]RemovalCheckOutcome{1: RemovalCheckBroken, 2: RemovalCheckInUse, 3: RemovalMergedApplied, 4: RemovalCheckBroken} {
		if got := r.rmChecks[rmCheckKey{testRepoID, n}]; got != want {
			t.Errorf("#%d: outcome %q, want %q", n, got, want)
		}
	}
	if len(r.rmTargets) != 1 {
		t.Errorf("targets = %v", r.rmTargets)
	}

	// Nothing waits for a rebuild: the outcomes are the plan's.
	r = &prRun{byKey: r.byKey, undeployed: map[string]BaseUpdateMerged{}}
	r.loadRemovalChecks(plan)
	if got := r.rmChecks[rmCheckKey{testRepoID, 1}]; got != RemovalCheckSame {
		t.Errorf("outcome %q, want the plan's", got)
	}
}

// The old pull request of a replacement is not closed in a cycle in which a
// merged base image update waits for a rebuild, though the plan's check of it
// is the same removal.
func TestPRStageRemovalReplacementWaitsForARebuild(t *testing.T) {
	h, wide := rmHalfwayReplacement(t)
	f := h.load()
	f.PRs = append(f.PRs, PRRecord{
		Repo: testRepo, RepoID: testRepoID, Kind: prKindDockerfile, Number: 99, UpdateKey: "merged-base-update", URL: "https://github.com/example/app/pull/99",
		BaseBranch: "main", Path: "Dockerfile", Locations: []string{"stages[0]"}, State: PRStateMerged,
		CurrentRef: "node:22.1", CandidateTag: "22.2",
		Evidence: &VerificationSummary{Items: []ItemEvidence{{Current: ImageState{Entity: "config:sha256:aa"}}}},
	})
	if err := h.store.Save(f); err != nil {
		t.Fatal(err)
	}
	zero := 0
	plan := rmPRPlan(wide)
	plan.DockerfileItems = []DockerfileItem{{
		Key: "d1", Category: CategoryNotComparable, Reason: ReasonBaseLayersMismatch, BaseRef: "node:22.2", BaseKind: TagPinned,
		Source:   DockerfileSource{Repository: testRepo, BaseBranch: "main", Path: "Dockerfile", Stage: &zero},
		Entities: []DockerfileEntity{{Running: ImageState{Ref: "app", Entity: "config:sha256:aa"}}},
	}}
	res := h.run(plan)
	if _, ok := res.Undeployed["d1"]; !ok {
		t.Fatalf("no merged base update is waiting: %+v", res.Undeployed)
	}
	if h.gh.pulls(testRepo)[0].State != "open" {
		t.Error("the old pull request was closed")
	}
	for _, c := range h.gh.comments(testRepo, 1) {
		if strings.Contains(c.Body, "Superseded by") {
			t.Errorf("the old pull request was said superseded: %s", c.Body)
		}
	}
	if rp := h.load().PRs[1].Replacing; len(rp) != 1 || rp[0].State != ReplacementPending {
		t.Errorf("replacing = %+v", rp)
	}
	got := res.RemovalChecks[wide.Key]
	if len(got) != 1 || got[0].Outcome != RemovalCheckBroken || got[0].Reason != ReasonRemovalAwaitingRebuild {
		t.Errorf("checks = %+v", got)
	}
}

// A pull request found closed or merged when it is read again right before a
// comment is not reported as an open one.
func TestPRStageRemovalUnitOfAPullRequestFoundClosedBeforeTheComment(t *testing.T) {
	for _, merged := range []bool{false, true} {
		h := rmPRHarness(t)
		it := rmPRItem(t)
		// The pull request is closed right after it is created, before the
		// check of this cycle is said on it.
		h.gh.afterWrite["CreatePull"] = func() {
			h.gh.editPull(testRepo, 1, func(p *github.PullRequest) { p.State, p.Merged = "closed", merged })
		}
		it.Checks = []RemovalCheck{rmInUseCheck("zlib")}
		res := h.run(rmPRPlan(it))
		u := onlyUnit(t, res)
		if merged {
			wantStatus(t, u, PRStatusMerged, "")
		} else {
			wantStatus(t, u, PRStatusSuppressed, "")
		}
		if n := len(h.gh.comments(testRepo, 1)); n != 0 {
			t.Errorf("merged=%v: %d comments on a pull request that is not open", merged, n)
		}
	}
}

func TestPRStageRemovalFinalChecksLeaveOutAPullRequestSomeoneChanged(t *testing.T) {
	t.Run("pushed to", func(t *testing.T) {
		h, it := rmOpened(t)
		h.gh.pushToPull(testRepo, 1)
		it.Checks = []RemovalCheck{rmInUseCheck("zlib")}
		res := h.run(rmPRPlan(it))
		if got, ok := res.RemovalChecks[it.Key]; !ok || len(got) != 0 {
			t.Errorf("checks = %+v (%v)", got, ok)
		}
	})
	t.Run("known only by its marker", func(t *testing.T) {
		h, it := rmOpened(t)
		if err := os.RemoveAll(h.dir); err != nil {
			t.Fatal(err)
		}
		it.Checks = []RemovalCheck{rmInUseCheck("zlib")}
		res := h.run(rmPRPlan(it))
		if got := res.RemovalChecks[it.Key]; len(got) != 0 {
			t.Errorf("checks = %+v", got)
		}
	})
}

// The replacements of the other kinds go on before a note is written: a note
// whose outcome is unknown ends the writes of the run.
func TestPRStageOtherReplacementsAdvanceBeforeARemovalNoteIsWritten(t *testing.T) {
	h := rmPRHarness(t)
	it := rmPRItem(t)
	plan1 := testPlan(nginxItem("1.25.4", '1', []string{"CVE-1"}, nil))
	plan1.RemovalItems = []RemovalItem{it}
	h.run(plan1)
	var removal PRRecord
	for _, r := range h.load().PRs {
		if r.Kind == prKindRemoval {
			removal = r
		}
	}
	if removal.Number == 0 || len(h.load().PRs) != 2 {
		t.Fatalf("records = %+v", h.load().PRs)
	}

	it.Checks = []RemovalCheck{{Number: removal.Number, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: []string{"zlib"}}}
	plan2 := testPlan(nginxItem("1.25.5", '2', []string{"CVE-1"}, nil))
	plan2.RemovalItems = []RemovalItem{it}
	// The first comment (the one that supersedes the older update) is sent;
	// the second (the note) has an unknown outcome.
	h.gh.failNext("CreateIssueComment", 0, failLost)
	h.run(plan2)

	f := h.load()
	var compose, note *PRRecord
	for i := range f.PRs {
		switch {
		case f.PRs[i].Number == 1:
			compose = &f.PRs[i]
		case f.PRs[i].Number == removal.Number:
			note = &f.PRs[i]
		}
	}
	if compose == nil || compose.State != PRStateReplaced {
		t.Errorf("the older update was not replaced in the same run: %+v", compose)
	}
	if note == nil || note.RemovalNotePending == nil || note.RemovalNotePending.Op == "" {
		t.Errorf("the note has no pending record with an operation: %+v", note)
	}
}
