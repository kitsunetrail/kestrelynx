package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// A pull request an earlier check left a comment on needs another look,
// whatever this cycle's check could tell.
func TestRemovalPlan_NotedPullRequestNeedsAnotherLook(t *testing.T) {
	line := rmLine{"Needs another look: PR " + rmPR + ": an earlier check left a comment on it",
		"要確認: PR " + rmPR + ": 以前の確かめ直しでコメントを付けた"}
	for _, o := range []remediation.RemovalCheckOutcome{remediation.RemovalCheckSame, remediation.RemovalCheckUnknown} {
		t.Run(string(o), func(t *testing.T) {
			noted := rmCheck(o)
			noted.Noted = true
			rmExpect(t, func() *PlanInfo { return rmWithChecks(noted) }, line)
		})
	}
	// Without the comment, or when the pull request is not open any more, the
	// line is not there.
	plain := rmCheck(remediation.RemovalCheckSame)
	closed := rmCheck(remediation.RemovalCheckSame)
	closed.Noted, closed.State = true, remediation.PRStateClosed
	for _, ch := range []remediation.RemovalCheck{plain, closed} {
		for _, lang := range []Language{LanguageEN, LanguageJA} {
			rmNot(t, rmText(t, rmWithChecks(ch), lang), lang, "an earlier check left a comment", "以前の確かめ直しでコメントを付けた")
		}
	}
}

// The weekly list shows what a person has to look at: an item whose pull
// request was closed or merged is no candidate again.
func TestRemovalPlan_WeeklyListLeavesOutAnItemWhoseUnitIsGone(t *testing.T) {
	for _, status := range []remediation.PRUnitStatus{remediation.PRStatusSuppressed, remediation.PRStatusMerged} {
		t.Run(string(status), func(t *testing.T) {
			gone := rmItem()
			look := rmItemAs(remediation.CategoryDeferred, remediation.ReasonRemovalObservationShort)
			look.Key, look.Source.Path = "k2", "other/Dockerfile"
			inUse := rmCheck(remediation.RemovalCheckInUse)
			inUse.InUse = []string{"zlib"}
			inUse.Number, inUse.URL = 8, rmAnother
			look.Checks = []remediation.RemovalCheck{inUse}
			unit := rmUnit(status, 7)
			unit.State = remediation.PRStateClosed

			weekly := rmPlan([]remediation.RemovalItem{gone, look}, unit)
			weekly.Changed, weekly.Weekly, weekly.SlackChanged = false, true, false
			got := allBlocksText(BuildPlanMessages(Message{Report: planReport(), Plan: weekly}, LanguageEN))
			rmWant(t, got, LanguageEN, "Needs another look: PR <"+rmAnother+"|#8>: a container was seen to use zlib")
			rmNot(t, got, LanguageEN, "Removal candidate", "File to change: Dockerfile in ex/app")

			// Shown whole, the unit's own entry stands for the item.
			whole := rmPlan([]remediation.RemovalItem{gone}, unit)
			if n := strings.Count(rmText(t, whole, LanguageEN), "Removal candidate"); n != 0 {
				t.Errorf("a candidate line for an item that has a unit: %d", n)
			}
		})
	}
}

// What a merged removal found against an image is said on the card of that
// image alone, and for the packages the mismatch names.
func TestRemovalCard_MismatchIsPerImage(t *testing.T) {
	r := upgradeReport(t, libsslFindings()...)
	entityA, entityB := rmEntity(t, "a"), rmEntity(t, "b")
	plan := func(mm ...remediation.RemovalMismatch) *PlanInfo {
		it := rmCardItem(t)
		c := rmCheck(remediation.RemovalMergedMismatch)
		c.Removed, c.Mismatches = it.Removed, mm
		it.Checks = []remediation.RemovalCheck{c}
		return rmCardPlan([]remediation.RemovalItem{it})
	}
	left := []remediation.RemovalPackage{rmCardPkg}
	want := map[Language]string{
		LanguageEN: "removal merged in Pull Request " + rmPR + ", but the rebuilt image does not match it",
		LanguageJA: "Pull Request " + rmPR + " で削除をマージ済みだが、再ビルド後のイメージと合わない",
	}
	// What the image still holds is named after the line.
	wantLeft := map[Language]string{
		LanguageEN: want[LanguageEN] + " (still present: libssl3)",
		LanguageJA: want[LanguageJA] + "（残っている: libssl3）",
	}
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		for name, c := range map[string]struct {
			mm   []remediation.RemovalMismatch
			line string
		}{
			"the image of the card holds a purged package":   {[]remediation.RemovalMismatch{{Entity: entityA, Left: left}}, wantLeft[lang]},
			"the image of the card holds a kept one unkept":  {[]remediation.RemovalMismatch{{Entity: entityA, NotKept: left}}, want[lang]},
			"only another image holds it":                    {[]remediation.RemovalMismatch{{Entity: entityB, Left: left}}, ""},
			"another image does not keep it":                 {[]remediation.RemovalMismatch{{Entity: entityB, NotKept: left}}, ""},
			"both images, the card's with another package":   {[]remediation.RemovalMismatch{{Entity: entityB, Left: left}, {Entity: entityA, Left: rmPackages("zlib")}}, ""},
			"both images, the card's with the package named": {[]remediation.RemovalMismatch{{Entity: entityB, Left: rmPackages("zlib")}, {Entity: entityA, Left: left}}, wantLeft[lang]},
		} {
			if got := actionLineOf(t, r, plan(c.mm...), lang); got != c.line {
				t.Errorf("%s: %s: line = %q, want %q", lang, name, got, c.line)
			}
		}
	}
}

// A newer series of the base image that resolves the findings of the card is a
// way to fix them, and the line of it is the one shown.
func TestRemovalCard_BaseNewerSeriesWinsOverTheRemoval(t *testing.T) {
	fs := libsslFindings()
	r := upgradeReport(t, fs...)
	ts := []remediation.Target{baseWaitTarget(fs[0]), baseWaitTarget(fs[1])}
	cand := newerCand("9.1.0", remediation.SeriesChangeMajor, remediation.NewerSeriesResolves, ts, resolved(), resolved())
	itemCand := cand
	itemCand.Comparison = nil
	p := upgradePlan(t, remediation.TagPinned, remediation.CategoryNoCandidate, remediation.ReasonNoNewerTag, fs)
	p.Plan.DockerfileItems[0].NewerSeries = newerOf(remediation.NewerSeriesResolves, "9.1.0", itemCand)
	p.Plan.DockerfileItems[0].Entities[0].NewerSeries = newerOf(remediation.NewerSeriesResolves, "9.1.0", cand)

	// Without the removal the card says the base image resolves it.
	for lang, resolves := range map[Language]string{LanguageEN: "resolves it", LanguageJA: "解消"} {
		if got := actionLineOf(t, r, p, lang); !strings.Contains(got, resolves) || !strings.Contains(got, "9.1.0") {
			t.Fatalf("%s: line without the removal = %q", lang, got)
		}
	}
	p.Plan.RemovalItems = []remediation.RemovalItem{rmCardItem(t)}
	p.Plan.PullRequests = []remediation.PRUnit{rmUnit(remediation.PRStatusOpen, 7)}
	for lang, removal := range map[Language]string{LanguageEN: "removal proposed", LanguageJA: "削除を提案"} {
		got := actionLineOf(t, r, p, lang)
		if strings.Contains(got, removal) || !strings.Contains(got, "9.1.0") {
			t.Errorf("%s: line = %q, want the one of the base image", lang, got)
		}
	}
}

// The removal items are in the webhook payload and nowhere is there a summary
// object of their own.
func TestRemovalWebhook_HasNoSummaryKey(t *testing.T) {
	r, changed, _ := planCycleFixture()
	deferred := rmItemAs(remediation.CategoryDeferred, remediation.ReasonRemovalObservationShort)
	deferred.Key = "k2"
	rem := webhookJSON(t, BuildWebhookPayloadWithPlan(r, &changed, rmPlan([]remediation.RemovalItem{rmItem(), deferred})))["remediation"].(map[string]any)
	if _, ok := rem["removal_summary"]; ok {
		t.Errorf("removal_summary is in the payload: %v", rem["removal_summary"])
	}
	if items, ok := rem["removal_items"].([]any); !ok || len(items) != 2 {
		t.Errorf("removal_items = %v", rem["removal_items"])
	}
}
