package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// The pending note of a table row is settled, left open or cleared by the
// comments the pull request has.
func TestPRStageRemovalNotePendingIsSettledByTheFirstRowThatApplies(t *testing.T) {
	type comment struct{ user, body string } // body "same" is the text of the note
	const same = "same"
	tests := []struct {
		name     string
		verified bool
		author   string
		comments []comment
		want     string // "settled", "open" or "cleared"
	}{
		{"verified: the text from the author", true, "app[bot]", []comment{{"app[bot]", same}}, "settled"},
		{"verified: the text from another author", true, "app[bot]", []comment{{"someone", same}}, "cleared"},
		{"verified: the text with no author named", true, "app[bot]", []comment{{"", same}}, "open"},
		{"verified: the text from the author and one with no author", true, "app[bot]", []comment{{"", same}, {"app[bot]", same}}, "settled"},
		{"not verified: the text from any author", false, "bot", []comment{{"someone", same}}, "settled"},
		{"not verified: the text with no author named", false, "bot", []comment{{"", same}}, "settled"},
		{"not verified: no such text", false, "bot", []comment{{"bot", "other"}}, "cleared"},
		{"verified: a comment whose text is unreadable", true, "app[bot]", []comment{{"someone", ""}}, "open"},
		{"not verified: a comment whose text is unreadable", false, "bot", []comment{{"someone", ""}}, "open"},
		{"unreadable comment and the text from the author", true, "app[bot]", []comment{{"someone", ""}, {"app[bot]", same}}, "settled"},
		{"unreadable comment and the text from another author", true, "app[bot]", []comment{{"someone", ""}, {"other", same}}, "open"},
		{"no comments", true, "app[bot]", nil, "cleared"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, it := rmOpened(t)
			_, fp, body := rmInUseNote(t, h)
			rmSetPending(t, h, RemovalNotePending{Op: "op-pending", Fingerprint: fp, BodySHA256: sha256Hex([]byte(body)), Author: tc.author, AuthorVerified: tc.verified})
			for _, c := range tc.comments {
				text := c.body
				if text == same {
					text = body
				}
				addCommentBy(h.gh, testRepo, 1, c.user, text)
			}
			before := h.load()
			it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckSame}}
			h.run(rmPRPlan(it))
			after := h.load()
			rec := rmFindPR(t, h, 1)
			if n := len(h.gh.comments(testRepo, 1)); n != len(tc.comments) {
				t.Errorf("%d comments, want the %d that were there", n, len(tc.comments))
			}
			switch tc.want {
			case "settled":
				if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
					t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
				}
			case "cleared":
				if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 0 {
					t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
				}
			case "open":
				if !reflect.DeepEqual(rec.RemovalNotePending, before.PRs[0].RemovalNotePending) || len(rec.RemovalNotes) != 0 {
					t.Errorf("record: pending %+v (was %+v) notes %v", rec.RemovalNotePending, before.PRs[0].RemovalNotePending, rec.RemovalNotes)
				}
				if len(after.Operations) != len(before.Operations) {
					t.Errorf("%d operation events, was %d: the note was settled", len(after.Operations), len(before.Operations))
				}
			}
		})
	}
}

// A pull request opened with one login and commented on with another (an
// app's pull request, a note written with the token of the configuration) is
// found again by the login the note was sent as.
func TestPRStageRemovalNoteOfAnotherLoginThanTheAuthorIsSettledNextCycle(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, body := rmInUseNote(t, h)
	if got := rmFindPR(t, h, 1); got.Number != 1 {
		t.Fatalf("record = %+v", got)
	}
	h.gh.actor = "configured-user"
	var seen *RemovalNotePending
	h.gh.afterWrite["CreateIssueComment"] = func() { seen = h.load().PRs[0].RemovalNotePending }
	h.gh.failNext("CreateIssueComment", failLost)
	it.Checks = []RemovalCheck{ch}
	h.run(rmPRPlan(it))
	if seen == nil || seen.Author != "configured-user" || !seen.AuthorVerified || seen.BodySHA256 != sha256Hex([]byte(body)) {
		t.Fatalf("pending = %+v", seen)
	}
	raw, err := json.Marshal(seen)
	if err != nil || !strings.Contains(string(raw), `"author_verified":true`) {
		t.Errorf("json = %s, %v", raw, err)
	}
	if pr := h.gh.pulls(testRepo)[0]; pr.User == "configured-user" {
		t.Fatalf("the pull request was opened by %s, the test needs another login", pr.User)
	}
	if rec := rmFindPR(t, h, 1); rec.RemovalNotePending == nil || rec.RemovalNotePending.Op == "" {
		t.Fatalf("the lost comment left no pending note: %+v", rec.RemovalNotePending)
	}

	h.run(rmPRPlan(it))
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
	if n := countBodies(h.gh.comments(testRepo, 1), body); n != 1 {
		t.Errorf("the note was said %d times", n)
	}
}

// Without the login the comment is posted as, nothing is posted and no
// pending note is made; the cycle after that, with the login, posts it.
func TestPRStageRemovalNoteWaitsForTheLoginItIsPostedAs(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, body := rmInUseNote(t, h)
	it.Checks = []RemovalCheck{ch}

	h.gh.actorErr = errors.New("no login")
	res := h.run(rmPRPlan(it))
	if n := len(h.gh.comments(testRepo, 1)); n != 0 {
		t.Fatalf("%d comments were posted without a login", n)
	}
	if rec := rmFindPR(t, h, 1); rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 0 {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
	if h.gh.actorCalls == 0 {
		t.Error("the login was never asked")
	}
	if len(res.Units) == 0 {
		t.Error("the stage reported nothing")
	}

	h.gh.actorErr = nil
	h.run(rmPRPlan(it))
	if n := countBodies(h.gh.comments(testRepo, 1), body); n != 1 {
		t.Fatalf("the note was posted %d times", n)
	}
	if rec := rmFindPR(t, h, 1); rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
}

// A record written before the login was asked of GitHub has no
// author_verified, and is matched by the text alone.
func TestRemovalNotePendingOfAnOlderRecordIsRead(t *testing.T) {
	var p RemovalNotePending
	if err := json.Unmarshal([]byte(`{"op":"o","fingerprint":"f","body_sha256":"`+sha256Hex([]byte("text"))+`","author":"bot"}`), &p); err != nil {
		t.Fatal(err)
	}
	if p.AuthorVerified || p.Author != "bot" {
		t.Fatalf("pending = %+v", p)
	}
	if got := matchRemovalNote(&p, []github.IssueComment{{ID: 1, Body: "text", User: "someone"}}); got != noteFound {
		t.Errorf("match = %v, want found", got)
	}
	raw, err := json.Marshal(RemovalNotePending{Fingerprint: "f", Author: "bot"})
	if err != nil || strings.Contains(string(raw), "author_verified") {
		t.Errorf("json = %s, %v", raw, err)
	}
}

// A pending note whose comment cannot be told from the one that was sent (an
// author or a text that cannot be read) stays pending, and the finding that is
// still there is not said a second time.
func TestPRStageRemovalNoteIsNotSaidAgainWhileThePendingOneIsUndecided(t *testing.T) {
	for name, c := range map[string]struct{ user, body string }{
		"author not named": {"", "same"},
		"text not read":    {"someone", ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, it := rmOpened(t)
			ch, fp, body := rmInUseNote(t, h)
			text := c.body
			if text == "same" {
				text = body
			}
			rmSetPending(t, h, RemovalNotePending{Op: "op-pending", Fingerprint: fp, BodySHA256: sha256Hex([]byte(body)), Author: "bot", AuthorVerified: true})
			addCommentBy(h.gh, testRepo, 1, c.user, text)
			it.Checks = []RemovalCheck{ch}
			for i := 0; i < 3; i++ {
				h.run(rmPRPlan(it))
				if n := len(h.gh.comments(testRepo, 1)); n != 1 {
					t.Fatalf("run %d: %d comments, want the one that was there", i+1, n)
				}
				if rec := rmFindPR(t, h, 1); rec.RemovalNotePending == nil || rec.RemovalNotePending.Author != "bot" {
					t.Fatalf("run %d: pending = %+v", i+1, rec.RemovalNotePending)
				}
			}
		})
	}
}

// What the writer posts as can differ between the cycle the comment was sent
// in and the one that looks for it; the login saved with the note is the one
// that is looked for.
func TestPRStageRemovalNoteIsFoundByTheSavedLoginAfterTheActorChanged(t *testing.T) {
	h, it := rmOpened(t)
	ch, fp, body := rmInUseNote(t, h)
	h.gh.actor = "first-login"
	h.gh.failNext("CreateIssueComment", failLost)
	it.Checks = []RemovalCheck{ch}
	h.run(rmPRPlan(it))
	if rec := rmFindPR(t, h, 1); rec.RemovalNotePending == nil || rec.RemovalNotePending.Author != "first-login" {
		t.Fatalf("pending = %+v", rec.RemovalNotePending)
	}
	h.gh.actor = "second-login"
	h.run(rmPRPlan(it))
	rec := rmFindPR(t, h, 1)
	if rec.RemovalNotePending != nil || len(rec.RemovalNotes) != 1 || rec.RemovalNotes[0] != fp {
		t.Errorf("record: pending %+v notes %v", rec.RemovalNotePending, rec.RemovalNotes)
	}
	if n := countBodies(h.gh.comments(testRepo, 1), body); n != 1 {
		t.Errorf("the note was said %d times", n)
	}
}

// A failure of Actor that is about the cycle (rate limiting, a deadline) ends
// the reads and writes that follow; any other failure leaves them going.
func TestPRStageRemovalActorFailureStopsTheRunOnlyWhenItIsAboutTheCycle(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		reason Reason
	}{
		"rate limited":      {&github.RateLimitedError{}, ReasonGitHubRateLimited},
		"deadline exceeded": {context.DeadlineExceeded, ReasonCycleDeadline},
		"another failure":   {errors.New("no login"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := rmOpened(t)
			ch, fp, _ := rmInUseNote(t, h)
			r := rmRunFor(t, h)
			rec := r.recordByNumber(testRepoID, 1)
			h.gh.actorErr = tc.err
			r.noteRemovalCheck(r.repos[0], rec, ch, fp)
			if tc.reason == "" {
				if r.halt != nil || !r.active() {
					t.Errorf("the run was halted: %+v", r.halt)
				}
			} else if r.halt == nil || r.halt.reason != tc.reason || r.active() || r.canWrite(r.repos[0]) {
				t.Errorf("halt = %+v, active %v, want it halted for %s", r.halt, r.active(), tc.reason)
			}
			if rec.RemovalNotePending != nil || len(h.gh.comments(testRepo, 1)) != 0 {
				t.Errorf("pending %+v, %d comments", rec.RemovalNotePending, len(h.gh.comments(testRepo, 1)))
			}
		})
	}
}
