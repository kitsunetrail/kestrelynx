package remediation

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// addForeignComment adds a comment written by someone else.
func addForeignComment(gh *fakePRGitHub, repo string, number int, body string) {
	gh.mu.Lock()
	defer gh.mu.Unlock()
	p := gh.pull(gh.repos[strings.ToLower(repo)], number)
	gh.counter++
	p.comments = append(p.comments, github.IssueComment{ID: int64(gh.counter), Body: body, User: "someone"})
}

func rmInUseCheck(inUse ...string) RemovalCheck {
	return RemovalCheck{Number: 1, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: inUse}
}

func countBodies(cs []github.IssueComment, body string) int {
	n := 0
	for _, c := range cs {
		if c.Body == body {
			n++
		}
	}
	return n
}

// A comment of someone else never stands for the note, whether it holds only
// the marker of the note or its whole text: the finding is still said, once,
// by this tool.
func TestPRStageRemovalNoteIsNotKeptBySomeoneElsesComment(t *testing.T) {
	t.Run("a marker alone", func(t *testing.T) {
		h, it := rmOpened(t)
		ch := rmInUseCheck("zlib")
		fp := removalNoteFingerprint(rmFindPR(t, h, 1).UpdateKey, ch)
		addForeignComment(h.gh, testRepo, 1, encodeMarker(removalNoteMarker{V: markerV, RemovalNote: fp}))
		it.Checks = []RemovalCheck{ch}
		h.run(rmPRPlan(it))
		cs := h.gh.comments(testRepo, 1)
		if len(cs) != 2 || cs[1].User != "bot" || cs[1].Body != removalNoteBody(BodyEN, ch, fp) {
			t.Fatalf("comments = %+v", cs)
		}
		if rec := rmFindPR(t, h, 1); len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
			t.Errorf("notes = %v", rec.RemovalNotes)
		}
	})
	t.Run("the whole text", func(t *testing.T) {
		h, it := rmOpened(t)
		ch := rmInUseCheck("zlib")
		fp := removalNoteFingerprint(rmFindPR(t, h, 1).UpdateKey, ch)
		addForeignComment(h.gh, testRepo, 1, removalNoteBody(BodyEN, ch, fp))
		it.Checks = []RemovalCheck{ch}
		res := h.run(rmPRPlan(it))
		if cs := h.gh.comments(testRepo, 1); len(cs) != 2 || cs[1].User != "bot" {
			t.Fatalf("comments = %+v, want the one that was there and this tool's own", cs)
		}
		// The same finding is not said a second time.
		h.run(rmPRPlan(it))
		if n := len(h.gh.comments(testRepo, 1)); n != 2 {
			t.Fatalf("%d comments after another run", n)
		}
		if rec := rmFindPR(t, h, 1); len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
			t.Errorf("notes = %v", rec.RemovalNotes)
		}
		if got := res.RemovalChecks[it.Key]; len(got) != 1 || !got[0].Noted {
			t.Errorf("checks = %+v", got)
		}
	})
}

// A comment whose outcome is unknown is found out in the next run, by its
// text, before anything else is said on the pull request.
func TestPRStageRemovalNoteWhoseOutcomeIsUnknown(t *testing.T) {
	inUse := rmInUseCheck("zlib")
	broken := RemovalCheck{Number: 1, State: PRStateOpen, Outcome: RemovalCheckBroken, Reason: ReasonRemovalKeptByConfig, Detail: "the settings name zlib"}

	t.Run("the comment arrived", func(t *testing.T) {
		h, it := rmOpened(t)
		h.gh.failNext("CreateIssueComment", failLost)
		it.Checks = []RemovalCheck{inUse}
		h.run(rmPRPlan(it))
		rec := rmFindPR(t, h, 1)
		if rec.RemovalNotePending == nil || len(rec.RemovalNotes) != 0 {
			t.Fatalf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
		}
		fp := removalNoteFingerprint(rec.UpdateKey, inUse)
		if rec.RemovalNotePending.Fingerprint != fp || rec.RemovalNotePending.BodySHA256 != sha256Hex([]byte(removalNoteBody(BodyEN, inUse, fp))) {
			t.Errorf("pending = %+v", rec.RemovalNotePending)
		}
		if n := len(h.gh.comments(testRepo, 1)); n != 1 {
			t.Fatalf("%d comments", n)
		}

		it.Checks = []RemovalCheck{broken}
		h.run(rmPRPlan(it))
		rec = rmFindPR(t, h, 1)
		fpB := removalNoteFingerprint(rec.UpdateKey, broken)
		if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 2 || rec.RemovalNotes[0] != fp || rec.RemovalNotes[1] != fpB {
			t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
		}
		cs := h.gh.comments(testRepo, 1)
		if len(cs) != 2 || cs[0].Body != removalNoteBody(BodyEN, inUse, fp) || cs[1].Body != removalNoteBody(BodyEN, broken, fpB) {
			t.Errorf("comments = %+v", cs)
		}
	})

	t.Run("the comment did not arrive", func(t *testing.T) {
		h, it := rmOpened(t)
		h.gh.failNext("CreateIssueComment", failLostNotApplied)
		it.Checks = []RemovalCheck{inUse}
		h.run(rmPRPlan(it))
		if rec := rmFindPR(t, h, 1); rec.RemovalNotePending == nil {
			t.Fatal("no pending comment recorded")
		}
		if n := len(h.gh.comments(testRepo, 1)); n != 0 {
			t.Fatalf("%d comments", n)
		}

		it.Checks = []RemovalCheck{broken}
		h.run(rmPRPlan(it))
		rec := rmFindPR(t, h, 1)
		fpB := removalNoteFingerprint(rec.UpdateKey, broken)
		if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fpB {
			t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
		}

		// The finding that was not said is said when it is found again.
		it.Checks = []RemovalCheck{inUse}
		h.run(rmPRPlan(it))
		cs := h.gh.comments(testRepo, 1)
		fp := removalNoteFingerprint(rec.UpdateKey, inUse)
		if len(cs) != 2 || cs[1].Body != removalNoteBody(BodyEN, inUse, fp) {
			t.Errorf("comments = %+v", cs)
		}
	})

	t.Run("nothing else is said while one is pending", func(t *testing.T) {
		h, it := rmOpened(t)
		h.gh.failNext("CreateIssueComment", failLost)
		it.Checks = []RemovalCheck{inUse, broken}
		h.run(rmPRPlan(it))
		cs := h.gh.comments(testRepo, 1)
		rec := rmFindPR(t, h, 1)
		if len(cs) != 1 || rec.RemovalNotePending == nil || rec.RemovalNotePending.Fingerprint != removalNoteFingerprint(rec.UpdateKey, inUse) {
			t.Errorf("comments = %+v, pending %+v", cs, rec.RemovalNotePending)
		}
	})
}

// A check that breaks for the same reason with another detail is another
// finding.
func TestPRStageRemovalNoteIsSaidAgainForAnotherDetail(t *testing.T) {
	h, it := rmOpened(t)
	mk := func(detail string) RemovalCheck {
		return RemovalCheck{Number: 1, State: PRStateOpen, Outcome: RemovalCheckBroken, Reason: ReasonRemovalWorldChanged, Detail: detail}
	}
	it.Checks = []RemovalCheck{mk("the world file of an image no longer holds a")}
	h.run(rmPRPlan(it))
	h.run(rmPRPlan(it))
	if n := len(h.gh.comments(testRepo, 1)); n != 1 {
		t.Fatalf("%d comments for one finding", n)
	}
	it.Checks = []RemovalCheck{mk("the world file of an image no longer holds b")}
	h.run(rmPRPlan(it))
	cs := h.gh.comments(testRepo, 1)
	if len(cs) != 2 || !strings.Contains(cs[1].Body, "holds b") {
		t.Fatalf("comments = %+v", cs)
	}
}

// A replacement that stopped between the new pull request and the close of the
// old one is taken up again only in a cycle whose check found the old one
// still the removal it proposes.
func TestPRStageRemovalReplacementStoppedHalfway(t *testing.T) {
	h, it := rmOpened(t)
	wide := rmWiderItem(t, it)
	same := RemovalCheck{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}

	// The comment on the old pull request is lost before it is sent.
	h.gh.failNext("CreateIssueComment", failLostNotApplied)
	wide.Checks = []RemovalCheck{same}
	u := onlyUnit(t, h.run(rmPRPlan(wide)))
	wantStatus(t, u, PRStatusCreated, "")
	if n := len(h.gh.pulls(testRepo)); n != 2 {
		t.Fatalf("pulls = %d", n)
	}
	if h.gh.pulls(testRepo)[0].State != "open" {
		t.Fatal("the old pull request was closed")
	}
	if r := rmFindPR(t, h, 1); r.State != PRStateOpen {
		t.Fatalf("old record %s", r.State)
	}

	// The next check finds a package of the old pull request in use.
	wide.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckInUse, InUse: []string{"zlib"}}}
	h.run(rmPRPlan(wide))
	if h.gh.pulls(testRepo)[0].State != "open" {
		t.Fatal("the old pull request was closed though a package was found in use")
	}
	cs := h.gh.comments(testRepo, 1)
	if len(cs) != 1 || !strings.Contains(cs[0].Body, "`zlib`") {
		t.Fatalf("comments on the old pull request = %+v", cs)
	}
	for _, c := range cs {
		if strings.Contains(c.Body, "Superseded by") {
			t.Errorf("the old pull request was said superseded: %s", c.Body)
		}
	}

	// A cycle whose check is the same closes it.
	wide.Checks = []RemovalCheck{same}
	h.run(rmPRPlan(wide))
	if h.gh.pulls(testRepo)[0].State != "closed" {
		t.Errorf("the old pull request is %s, want closed", h.gh.pulls(testRepo)[0].State)
	}
	if r := rmFindPR(t, h, 1); r.State != PRStateReplaced || r.ReplacedBy != 2 {
		t.Errorf("old record: %s replaced by %d", r.State, r.ReplacedBy)
	}
}

// A branch made for a pull request that was not created is used again when the
// plan names other versions or images: the pull request and the records say
// what the plan of this cycle says.
func TestPRStageRemovalResumeTakesTheCurrentPlan(t *testing.T) {
	h := rmPRHarness(t)
	it := rmPRItem(t)
	h.gh.failNext("CreatePull", failRefused)
	u := onlyUnit(t, h.run(rmPRPlan(it)))
	if u.Status == PRStatusCreated || len(h.gh.pulls(testRepo)) != 0 {
		t.Fatalf("the pull request was created: %s", u.Status)
	}

	later := it
	later.Removed = append([]RemovalPackage(nil), it.Removed...)
	later.Removed[0].Version = "9.9.9-r9"
	later.Images = append([]RemovalImageState(nil), it.Images...)
	later.Images[0].InstalledSHA256 = strings.Repeat("a", 64)
	later.Images[0].WorldSHA256 = strings.Repeat("b", 64)
	later.Images[0].Image.Entity = it.Images[0].Image.Entity + "-moved"
	u = onlyUnit(t, h.run(rmPRPlan(later)))
	wantStatus(t, u, PRStatusCreated, "")
	if n := countCalls(h.gh, "CreateRef"); n != 1 {
		t.Errorf("%d branches were made, want the first one used again", n)
	}

	pr := h.gh.pulls(testRepo)[0]
	m, err := parsePRMarker(pr.Body)
	if err != nil {
		t.Fatal(err)
	}
	wantRec := removalRecordOf(&later)
	if m.Removal == nil || m.Removal.Removed[0].Version != "9.9.9-r9" || m.Removal.Images[0].InstalledSHA256 != later.Images[0].InstalledSHA256 ||
		m.Removal.Images[0].Entity != wantRec.Images[0].Entity {
		t.Errorf("marker record %+v", m.Removal)
	}
	rec := rmFindPR(t, h, 1)
	if rec.Removal == nil || rec.Removal.Removed[0].Version != "9.9.9-r9" || rec.Removal.Images[0].Entity != wantRec.Images[0].Entity {
		t.Errorf("stored record %+v", rec.Removal)
	}
	if u.Removal == nil || u.Removal.Removed[0].Version != "9.9.9-r9" {
		t.Errorf("unit record %+v", u.Removal)
	}
	for _, p := range m.Removal.Removed {
		if !strings.Contains(pr.Body, p.Name) {
			t.Errorf("the body does not list %s", p.Name)
		}
	}
}

// A pull request that a person closed or merged after the plan looked is not
// reported as the open one the plan saw.
func TestPRStageRemovalChecksOfAPullRequestThatChangedAfterThePlan(t *testing.T) {
	check := RemovalCheck{Number: 1, URL: "u", State: PRStateOpen, Outcome: RemovalCheckSame}
	t.Run("closed", func(t *testing.T) {
		h, it := rmOpened(t)
		h.gh.editPull(testRepo, 1, func(p *github.PullRequest) { p.State = "closed" })
		it.Checks = []RemovalCheck{check}
		res := h.run(rmPRPlan(it))
		if got := res.RemovalChecks[it.Key]; len(got) != 0 {
			t.Errorf("checks = %+v", got)
		}
	})
	t.Run("merged", func(t *testing.T) {
		h, it := rmOpened(t)
		h.gh.editPull(testRepo, 1, func(p *github.PullRequest) { p.State, p.Merged = "closed", true })
		it.Checks = []RemovalCheck{check}
		res := h.run(rmPRPlan(it))
		got := res.RemovalChecks[it.Key]
		if len(got) != 1 || got[0].State != PRStateMerged || got[0].Outcome != RemovalMergedUnknown || got[0].Number != 1 {
			t.Errorf("checks = %+v", got)
		}
	})
}

// A comment of an earlier cycle still stands: the check says so whatever this
// cycle found.
func TestPRStageRemovalNotedHoldsWhenTheCheckLaterFindsNothing(t *testing.T) {
	for _, o := range []RemovalCheckOutcome{RemovalCheckSame, RemovalCheckUnknown} {
		h, it := rmOpened(t)
		it.Checks = []RemovalCheck{rmInUseCheck("zlib")}
		h.run(rmPRPlan(it))
		it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: o}}
		res := h.run(rmPRPlan(it))
		got := res.RemovalChecks[it.Key]
		if len(got) != 1 || !got[0].Noted || got[0].Outcome != o {
			t.Errorf("%s: checks = %+v", o, got)
		}
		if !onlyUnit(t, res).Recheck {
			t.Errorf("%s: the unit does not say it was checked again", o)
		}
		if n := len(h.gh.comments(testRepo, 1)); n != 1 {
			t.Errorf("%s: %d comments", o, n)
		}
	}
}

// A removal whose record would not read back from its own marker is not
// proposed, and nothing is written.
func TestPRStageRemovalOfARecordThatIsNotWellFormedIsNotProposed(t *testing.T) {
	h := rmPRHarness(t)
	it := rmPRItem(t)
	it.ApkVersion = ""
	before := h.gh.writeCount()
	u := onlyUnit(t, h.run(rmPRPlan(it)))
	wantStatus(t, u, PRStatusManual, ReasonRemovalSimulationFailed)
	if !strings.Contains(u.Detail, "cannot be recorded") {
		t.Errorf("detail %q", u.Detail)
	}
	if n := h.gh.writeCount() - before; n != 0 || len(h.gh.pulls(testRepo)) != 0 {
		t.Errorf("%d writes, %d pulls", n, len(h.gh.pulls(testRepo)))
	}
	if f := h.load(); len(f.PRs) != 0 || len(f.Attempts) != 0 {
		t.Errorf("records: %+v %+v", f.PRs, f.Attempts)
	}
}
