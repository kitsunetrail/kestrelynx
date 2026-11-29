package notify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
)

const releaseURL = "https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.3.1"

func withNewRelease(r analyze.Report) analyze.Report {
	r.NewRelease = &analyze.NewRelease{Running: "0.3.0", Latest: "0.3.1", URL: releaseURL}
	return r
}

// The line follows the header section in the full view and in the diff view,
// in both languages, and the release links to its page.
func TestChannel_NewReleaseLineFollowsTheHeader(t *testing.T) {
	en := "⬆️ KestreLynx <" + releaseURL + "|0.3.1> is available (running 0.3.0)"
	ja := "⬆️ 新しいリリース <" + releaseURL + "|0.3.1> があります（現在 0.3.0）"

	full := BuildChannelMessages(Message{Report: withNewRelease(sampleReport())}, ChannelFooter{}, LanguageEN)
	if got := full[0].Blocks[1].Text; got != en {
		t.Errorf("full view, block after the header = %q, want %q", got, en)
	}

	r, d := diffFixture()
	diff := BuildChannelMessages(Message{Report: withNewRelease(r), Diff: &d}, ChannelFooter{}, LanguageJA)
	if got := diff[0].Blocks[1].Text; got != ja {
		t.Errorf("diff view, block after the header = %q, want %q", got, ja)
	}
	if !strings.HasPrefix(diff[0].Blocks[0].Text, "🛡️ *KestreLynx*") {
		t.Errorf("the header is no longer the first block: %q", diff[0].Blocks[0].Text)
	}
}

// The Sensor warning keeps its place right after the header; the release
// line comes after it.
func TestChannel_NewReleaseLineComesAfterTheSensorWarning(t *testing.T) {
	r := withNewRelease(sampleReport())
	r.Runtime = &analyze.RuntimeInfo{NotReporting: true, LoadFailed: true}
	msgs := BuildChannelMessages(Message{Report: r}, ChannelFooter{}, LanguageEN)
	if got := msgs[0].Blocks[1].Text; !strings.HasPrefix(got, "⚠️ Runtime evidence unavailable") {
		t.Fatalf("block after the header = %q, want the Sensor warning", got)
	}
	if got := msgs[0].Blocks[2].Text; !strings.HasPrefix(got, "⬆️ KestreLynx ") {
		t.Fatalf("block after the Sensor warning = %q, want the release line", got)
	}
}

// Without a newer release nothing of the line is rendered anywhere.
func TestNewReleaseLine_AbsentWithoutANewerRelease(t *testing.T) {
	if got := newReleaseLine(analyze.Report{}, enMessages); got != "" {
		t.Errorf("newReleaseLine without a release = %q", got)
	}
	if got := newReleaseLine(analyze.Report{NewRelease: &analyze.NewRelease{Running: "0.3.0"}}, enMessages); got != "" {
		t.Errorf("newReleaseLine without a latest release = %q", got)
	}
	r, d := diffFixture()
	for name, out := range map[string]string{
		"full": renderFull(sampleReport()),
		"diff": renderDiff(r, d, false, false),
	} {
		if strings.Contains(out, "⬆️") || strings.Contains(out, "is available") {
			t.Errorf("%s view shows a release line without a newer release:\n%s", name, out)
		}
	}
}

// The thread report and the fix plan message never carry the line: it is
// shown once, in the channel message.
func TestNewReleaseLine_OnlyInTheChannelMessage(t *testing.T) {
	r := withNewRelease(sampleReport())
	if out := renderThread(r, Ages{}); strings.Contains(out, "⬆️") {
		t.Errorf("the thread report carries the release line:\n%s", out)
	}
	if n := strings.Count(renderFull(r), "⬆️"); n != 1 {
		t.Errorf("the channel message carries the release line %d times, want once", n)
	}
}

// The fix plan is a message of its own, in Slack and in the email: it is
// rendered, and it never carries the line.
func TestNewReleaseLine_NotInTheFixPlan(t *testing.T) {
	info := slackPlanInfo()
	info.SlackChanged, info.EmailChanged = true, true
	m := Message{Report: withNewRelease(planReport()), Plan: info}

	slack := allBlocksText(BuildPlanMessages(m, LanguageEN))
	if !strings.Contains(slack, trimNL(enMessages.PlanHeading)) {
		t.Fatalf("the Slack fix plan was not rendered:\n%s", slack)
	}
	email := allBlocksText(buildEmailPlanMessages(m, enMessages, emailRenderLimits))
	if !strings.Contains(email, trimNL(enMessages.PlanHeading)) {
		t.Fatalf("the email fix plan was not rendered:\n%s", email)
	}
	for name, out := range map[string]string{"Slack": slack, "email": email} {
		if strings.Contains(out, releaseURL) || strings.Contains(out, "⬆️") {
			t.Errorf("the %s fix plan carries the release line:\n%s", name, out)
		}
	}

	// The whole email has it once, in the part that is the channel message.
	body := emailBody(buildEmailMessages(m, LanguageEN))
	if n := strings.Count(body, releaseURL); n != 1 {
		t.Errorf("the email carries the release %d times, want once:\n%s", n, body)
	}
}

// A long channel message is split; the line stays in the first message only.
func TestChannel_NewReleaseLineOnlyInTheFirstOfSplitMessages(t *testing.T) {
	r := withNewRelease(sampleReport())
	lim := defaultRenderLimits
	lim.MaxBlocks = 6
	msgs := buildChannelMessages(Message{Report: r}, ChannelFooter{}, enMessages, lim)
	if len(msgs) < 2 {
		t.Fatalf("the sample report fits one message at %+v; the split is not exercised", lim)
	}
	for i, m := range msgs {
		n := strings.Count(allBlocksText([]SlackMessage{m}), "⬆️")
		if (i == 0 && n != 1) || (i > 0 && n != 0) {
			t.Errorf("message %d carries the release line %d times", i+1, n)
		}
	}
}

// The email is made of the same messages: the line is in its body as plain
// text, the link written out.
func TestEmail_NewReleaseLine(t *testing.T) {
	body := emailBody(buildEmailMessages(Message{Report: withNewRelease(sampleReport())}, LanguageEN))
	want := "⬆️ KestreLynx 0.3.1 (" + releaseURL + ") is available (running 0.3.0)"
	if !strings.Contains(body, want) {
		t.Errorf("email body lacks %q:\n%s", want, body)
	}
}

// What is shown comes from outside the program, so it is escaped like every
// other value, and a URL that cannot be a link is shown as text.
func TestNewReleaseLine_EscapesItsValues(t *testing.T) {
	r := analyze.Report{NewRelease: &analyze.NewRelease{Running: "<!here> & *x*", Latest: "0.3.1", URL: "javascript:alert(1)"}}
	got := newReleaseLine(r, enMessages)
	if strings.Contains(got, "<!here>") || strings.Contains(got, "<javascript:") {
		t.Errorf("unescaped value in %q", got)
	}
	if !strings.Contains(got, "&lt;!here&gt; &amp; ") {
		t.Errorf("running build not escaped in %q", got)
	}
}

func TestWebhookPayload_NewRelease(t *testing.T) {
	decode := func(r analyze.Report) map[string]any {
		t.Helper()
		raw, err := json.Marshal(BuildWebhookPayload(r, nil))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	got, ok := decode(withNewRelease(sampleReport()))["new_release"].(map[string]any)
	if !ok {
		t.Fatal("payload has no new_release object")
	}
	if got["running"] != "0.3.0" || got["latest"] != "0.3.1" || got["url"] != releaseURL || len(got) != 3 {
		t.Errorf("new_release = %v", got)
	}
	if _, ok := decode(sampleReport())["new_release"]; ok {
		t.Error("payload has new_release without a newer release")
	}
}
