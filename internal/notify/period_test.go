package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

func TestPeriodText(t *testing.T) {
	for _, c := range []struct {
		seconds int64
		en, ja  string
	}{
		{1, "1 second", "1 秒"},
		{2, "2 seconds", "2 秒"},
		{59, "59 seconds", "59 秒"},
		{60, "1 minute", "1 分"},
		{90, "90 seconds", "90 秒"},
		{120, "2 minutes", "2 分"},
		{3600, "1 hour", "1 時間"},
		{4 * 3600, "4 hours", "4 時間"},
		{5400, "90 minutes", "90 分"},
		{86400, "1 day", "1 日"},
		{36 * 3600, "36 hours", "36 時間"},
		{3 * 86400, "3 days", "3 日"},
		{7 * 86400, "7 days", "7 日"},
	} {
		if got := periodText(messagesFor(LanguageEN), c.seconds); got != c.en {
			t.Errorf("en %d: %q, want %q", c.seconds, got, c.en)
		}
		if got := periodText(messagesFor(LanguageJA), c.seconds); got != c.ja {
			t.Errorf("ja %d: %q, want %q", c.seconds, got, c.ja)
		}
	}
}

// A Composer item that waits for the cooldown period of composer.json says
// so with that period.
func TestPlanSlack_ComposerItemWaitsForTheCooldownPeriod(t *testing.T) {
	r, _, _ := planCycleFixture()
	retry := time.Date(2026, 12, 11, 3, 4, 5, 0, time.UTC)
	build := func(manager remediation.DependencyManager, seconds int64) *PlanInfo {
		p := languageFixture()
		li := &p.LanguageItems[0]
		li.Manager = manager
		li.Category, li.Reason, li.RetryAfter = remediation.CategoryDeferred, remediation.ReasonReleaseTooNew, &retry
		if manager == remediation.ManagerComposer {
			li.Composer = &remediation.ComposerRecord{PHPVersion: "8.3.0", PHPVersionFrom: "image", CooldownSeconds: seconds}
		}
		return &PlanInfo{Plan: &p, Changed: true}
	}
	got := slackPlanText(r, build(remediation.ManagerComposer, 3*86400), LanguageEN)
	if !strings.Contains(got, "a version the update brings in was published less than 3 days ago, the cooldown period composer.json sets") || strings.Contains(got, "72 hours") {
		t.Errorf("en:\n%s", got)
	}
	got = slackPlanText(r, build(remediation.ManagerComposer, 4*3600), LanguageJA)
	if !strings.Contains(got, "更新で入る版の公開から、composer.json の cooldown の期間(4 時間)が経っていない") || strings.Contains(got, "72時間") {
		t.Errorf("ja:\n%s", got)
	}
	// A single unit is written in the singular.
	got = slackPlanText(r, build(remediation.ManagerComposer, 86400), LanguageEN)
	if !strings.Contains(got, "published less than 1 day ago, the cooldown period composer.json sets") {
		t.Errorf("one day:\n%s", got)
	}
	// Another manager keeps its text, and so does a Composer item with no
	// cooldown on record.
	got = slackPlanText(r, build(remediation.ManagerNpm, 0), LanguageEN)
	if !strings.Contains(got, "published less than 72 hours ago") || strings.Contains(got, "composer.json") {
		t.Errorf("npm:\n%s", got)
	}
	got = slackPlanText(r, build(remediation.ManagerComposer, 0), LanguageEN)
	if !strings.Contains(got, "published less than 72 hours ago") {
		t.Errorf("no cooldown:\n%s", got)
	}
}
