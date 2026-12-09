package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// A merged removal whose rebuild could not be checked is named in the plan
// message as something to rebuild, and left out of the weekly list.
func TestRemovalPlan_MergedNotCheckedIsARebuildLineButNotInTheWeeklyList(t *testing.T) {
	line := rmLine{"Rebuild: PR " + rmPR + " (package removal) is merged; whether the running images were rebuilt with it could not be checked",
		"再ビルド: PR " + rmPR + "（パッケージの削除）はマージ済みだが、稼働中のイメージへの反映を確認できない"}
	rmExpect(t, func() *PlanInfo { return rmWithChecks(rmCheck(remediation.RemovalMergedUnknown)) }, line)

	for _, lang := range []Language{LanguageEN, LanguageJA} {
		p := rmWithChecks(rmCheck(remediation.RemovalMergedUnknown))
		p.Changed, p.Weekly, p.SlackChanged = false, true, false
		got := allBlocksText(BuildPlanMessages(Message{Report: planReport(), Plan: p}, lang))
		rmNot(t, got, lang, "PR "+rmPR, "(package removal)", "（パッケージの削除）", "Rebuild:", "再ビルド:")
	}
}

// The weekly list leaves out an item whose own pull request was closed or
// merged, but still shows what the checks of its other open pull requests
// found, in one entry with the file.
func TestRemovalPlan_WeeklyListShowsTheChecksOfAnotherPullRequestOfTheItem(t *testing.T) {
	for _, status := range []remediation.PRUnitStatus{remediation.PRStatusSuppressed, remediation.PRStatusMerged} {
		t.Run(string(status), func(t *testing.T) {
			it := rmItem()
			own := rmCheck(remediation.RemovalCheckSame)
			own.State = remediation.PRStateClosed
			inUse := rmCheck(remediation.RemovalCheckInUse)
			inUse.InUse = []string{"zlib"}
			inUse.Number, inUse.URL = 8, rmAnother
			it.Checks = []remediation.RemovalCheck{own, inUse}
			unit := rmUnit(status, 7)
			unit.State = remediation.PRStateClosed

			weekly := rmPlan([]remediation.RemovalItem{it}, unit)
			weekly.Changed, weekly.Weekly, weekly.SlackChanged = false, true, false
			for lang, want := range map[Language][]string{
				LanguageEN: {"File to change: Dockerfile in ex/app", "Needs another look: PR <" + rmAnother + "|#8>: a container was seen to use zlib"},
				LanguageJA: {"修正するファイル: ex/app の Dockerfile", "要確認: PR <" + rmAnother + "|#8>: コンテナで zlib の使用を観測"},
			} {
				got := allBlocksText(BuildPlanMessages(Message{Report: planReport(), Plan: weekly}, lang))
				rmWant(t, got, lang, want...)
				rmNot(t, got, lang, "Removal candidate", "削除候補", "#7")
				if n := strings.Count(got, want[0]); n != 1 {
					t.Errorf("%s: %d entries with the file line in\n%s", lang, n, got)
				}
				// The two lines belong to one entry: nothing but lines of the
				// entry lies between them.
				i, j := strings.Index(got, want[0]), strings.Index(got, want[1])
				if i < 0 || j < i || strings.Contains(got[i:j], "\n\n") {
					t.Errorf("%s: the file line and the check are not one entry in\n%s", lang, got)
				}
			}
		})
	}
}

// A mismatch names what the rebuilt image still holds and what it lacks, both,
// after the line; a package named only by a finding the removal was to clear
// gets the line too.
func TestRemovalCard_MismatchNamesWhatIsLeftAndWhatIsMissing(t *testing.T) {
	r := upgradeReport(t, libsslFindings()...)
	entityA := rmEntity(t, "a")
	plan := func(mm remediation.RemovalMismatch) *PlanInfo {
		it := rmCardItem(t)
		c := rmCheck(remediation.RemovalMergedMismatch)
		c.Removed, c.Mismatches = it.Removed, []remediation.RemovalMismatch{mm}
		it.Checks = []remediation.RemovalCheck{c}
		return rmCardPlan([]remediation.RemovalItem{it})
	}
	base := map[Language]string{
		LanguageEN: "removal merged in Pull Request " + rmPR + ", but the rebuilt image does not match it",
		LanguageJA: "Pull Request " + rmPR + " で削除をマージ済みだが、再ビルド後のイメージと合わない",
	}
	wrap := map[Language][2]string{LanguageEN: {" (", ")"}, LanguageJA: {"（", "）"}}
	for _, lang := range []Language{LanguageEN, LanguageJA} {
		w := wrap[lang]
		left, missing := "still present: libssl3", "missing: busybox"
		if lang == LanguageJA {
			left, missing = "残っている: libssl3", "ない: busybox"
		}
		for name, c := range map[string]struct {
			mm   remediation.RemovalMismatch
			want string
		}{
			"what is left and what is missing": {
				remediation.RemovalMismatch{Entity: entityA, Left: []remediation.RemovalPackage{rmCardPkg}, Missing: []string{"busybox"}},
				base[lang] + w[0] + left + " / " + missing + w[1],
			},
			"a package named only by a finding": {
				remediation.RemovalMismatch{Entity: entityA, Findings: []remediation.RemovalPackage{rmCardPkg}},
				base[lang] + w[0] + left + w[1],
			},
			"a finding and what is missing": {
				remediation.RemovalMismatch{Entity: entityA, Findings: []remediation.RemovalPackage{rmCardPkg}, Missing: []string{"busybox"}},
				base[lang] + w[0] + left + " / " + missing + w[1],
			},
		} {
			if got := actionLineOf(t, r, plan(c.mm), lang); got != c.want {
				t.Errorf("%s: %s: line = %q, want %q", lang, name, got, c.want)
			}
		}
	}
}
