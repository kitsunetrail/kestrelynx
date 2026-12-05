package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// A Bundler item that waits for the cooldown of the Gemfile says so with the
// days of the Gemfile; the 72 hours are those of the chain update of another
// manager.
func TestPlanSlack_BundlerItemWaitsForTheGemfileCooldown(t *testing.T) {
	r, _, _ := planCycleFixture()
	retry := time.Date(2026, 12, 11, 3, 4, 5, 0, time.UTC)
	build := func(manager remediation.DependencyManager, days int) *PlanInfo {
		p := languageFixture()
		li := &p.LanguageItems[0]
		li.Manager = manager
		li.Category, li.Reason, li.RetryAfter = remediation.CategoryDeferred, remediation.ReasonReleaseTooNew, &retry
		if manager == remediation.ManagerBundler {
			li.Ruby = &remediation.RubyRecord{RubyVersion: "3.4.4", CooldownDays: days}
		}
		return &PlanInfo{Plan: &p, Changed: true}
	}
	got := slackPlanText(r, build(remediation.ManagerBundler, 7), LanguageEN)
	if !strings.Contains(got, "a version the update brings in was published less than 7 days ago, the cooldown the Gemfile sets") || strings.Contains(got, "72 hours") {
		t.Errorf("en:\n%s", got)
	}
	got = slackPlanText(r, build(remediation.ManagerBundler, 14), LanguageJA)
	if !strings.Contains(got, "更新で入る版の公開から、Gemfile の cooldown の 14 日が経っていない") || strings.Contains(got, "72時間") {
		t.Errorf("ja:\n%s", got)
	}
	// Another manager keeps its text.
	got = slackPlanText(r, build(remediation.ManagerNpm, 0), LanguageEN)
	if !strings.Contains(got, "published less than 72 hours ago") || strings.Contains(got, "cooldown") {
		t.Errorf("npm:\n%s", got)
	}
	// A Bundler item with no cooldown on record keeps the general text.
	got = slackPlanText(r, build(remediation.ManagerBundler, 0), LanguageEN)
	if !strings.Contains(got, "published less than 72 hours ago") {
		t.Errorf("no cooldown:\n%s", got)
	}
}

func TestPlanReasonText_RubyRequirementUnmet(t *testing.T) {
	en := planReasonText(LanguageEN, "gem_ruby_requirement_unmet")
	ja := planReasonText(LanguageJA, "gem_ruby_requirement_unmet")
	if en == "gem_ruby_requirement_unmet" || ja == "gem_ruby_requirement_unmet" || ja == en {
		t.Errorf("en = %q ja = %q", en, ja)
	}
}
