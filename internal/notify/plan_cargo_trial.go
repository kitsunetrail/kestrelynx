package notify

import (
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// The cargo update of a trial hint is shown on lines of its own, each within
// a bound of crates and of length, so that one line never needs to be cut.
const (
	trialSpecsPerLine = 16
	trialLineUnits    = 2000
)

// cargoTrialLines are the lines of what the trials found for a crate, below
// the line about the crate: a sentence and, when the crate can be fixed, the
// cargo update to run.
func (b *planBuilder) cargoTrialLines(x pkgLine) []string {
	if x.hint == nil || x.hint.CargoTrial == nil || x.reason != remediation.ReasonCargoFixInOtherSeries {
		return nil
	}
	t := x.hint.CargoTrial
	name := litMrkdwn(x.name)
	rust := litMrkdwn(t.RustVersion)
	// A name the hint speaks of at two versions (raised, not raised or
	// unlocked) is told apart by the version it has.
	versions := map[string]map[string]bool{}
	note := func(name, version string) {
		if versions[name] == nil {
			versions[name] = map[string]bool{}
		}
		versions[name][version] = true
	}
	for _, r := range t.Raised {
		note(r.Name, r.From)
	}
	for _, n := range t.NotRaised {
		note(n.Name, n.Version)
	}
	for _, u := range t.Unlock {
		if name, version, ok := strings.Cut(u, "@"); ok {
			note(name, version)
		}
	}
	crateOf := func(name, version string) string {
		if len(versions[name]) > 1 {
			return litMrkdwn(name) + " " + litMrkdwn(version)
		}
		return litMrkdwn(name)
	}
	raised := make([]string, len(t.Raised))
	for i, r := range t.Raised {
		raised[i] = fmt.Sprintf(b.msg.PlanTrialRaiseItem, crateOf(r.Name, r.From), litMrkdwn(r.To))
	}
	switch t.Outcome {
	case remediation.CargoTrialFixed, remediation.CargoTrialGone:
		first := b.msg.PlanTrialKeep
		if len(raised) > 0 {
			first = fmt.Sprintf(b.msg.PlanTrialRaise, strings.Join(raised, b.msg.PlanListSep))
		}
		second := fmt.Sprintf(b.msg.PlanTrialUses, name)
		if t.Outcome == remediation.CargoTrialGone {
			second = fmt.Sprintf(b.msg.PlanTrialGone, name)
			if t.WorkspacePackageRemains {
				second = fmt.Sprintf(b.msg.PlanTrialGoneCratesIO, name)
			}
		}
		out := []string{fmt.Sprintf(b.msg.PlanHintBullet, fmt.Sprintf(b.msg.PlanTrialRun, first, second, rust))}
		return append(out, cargoUpdateLines(t.Unlock)...)
	case remediation.CargoTrialNotFixed:
		var parts []string
		for _, h := range trialHolders(t.Holders) {
			parent, pv, crate, v := litMrkdwn(h.Parent), litMrkdwn(h.ParentVersion), litMrkdwn(h.Name), litMrkdwn(h.Version)
			switch {
			case h.Member:
				parts = append(parts, fmt.Sprintf(b.msg.PlanTrialHolderMember, parent, pv, crate, v))
			case len(h.Via) > 0:
				via := make([]string, len(h.Via))
				for i, s := range h.Via {
					via[i] = litMrkdwn(strings.Replace(s, "@", " ", 1))
				}
				parts = append(parts, fmt.Sprintf(b.msg.PlanTrialHolderVia, b.cut(via), parent, pv, crate, v))
			default:
				parts = append(parts, fmt.Sprintf(b.msg.PlanTrialHolder, parent, pv, crate, v))
			}
		}
		for _, n := range t.NotRaised {
			format := b.msg.PlanTrialNotRewritable
			switch n.Reason {
			case remediation.CargoNotRaisedNoRelease:
				format = b.msg.PlanTrialNoRelease
			case remediation.CargoNotRaisedNoReleaseFeatures:
				format = b.msg.PlanTrialNoReleaseFeatures
			}
			parts = append(parts, fmt.Sprintf(format, crateOf(n.Name, n.Version)))
		}
		rest := ""
		for _, p := range parts {
			rest += b.msg.PlanTrialSep + p
		}
		if len(raised) == 0 {
			return []string{fmt.Sprintf(b.msg.PlanHintBullet, fmt.Sprintf(b.msg.PlanTrialNotFixedUnlock, rust, rest))}
		}
		return []string{fmt.Sprintf(b.msg.PlanHintBullet, fmt.Sprintf(b.msg.PlanTrialNotFixedRaised, strings.Join(raised, b.msg.PlanListSep), rust, rest))}
	}
	return nil
}

// trialHolders are the holders of a hint with the same parent named once
// for each version of the crate it holds.
func trialHolders(hs []remediation.CargoTrialHolder) []remediation.CargoTrialHolder {
	type key struct{ parent, pv, v string }
	seen := map[key]bool{}
	var out []remediation.CargoTrialHolder
	for _, h := range hs {
		k := key{h.Parent, h.ParentVersion, h.Version}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, h)
	}
	return out
}

// cargoUpdateLines are the lines of the cargo update of a hint: every crate
// it names, in the order given, at most trialSpecsPerLine to a line and each
// line, as shown with its indent, code marks and backslash, shorter than
// trialLineUnits; a line that goes on ends in a backslash.
func cargoUpdateLines(specs []string) []string {
	if len(specs) == 0 {
		return nil
	}
	var lines [][]string
	cur := []string{"cargo", "update"}
	n := 0
	units := func(parts []string) int { return len(utf16.Encode([]rune(strings.Join(parts, " ")))) }
	for _, s := range specs {
		next := append(append([]string(nil), cur...), "-p", s)
		// The indent, the two code marks and " \" go with the text.
		if n > 0 && (n >= trialSpecsPerLine || units(next)+8 >= trialLineUnits) {
			lines = append(lines, cur)
			cur, n = []string{"-p", s}, 1
			continue
		}
		cur, n = next, n+1
	}
	lines = append(lines, cur)
	out := make([]string, len(lines))
	for i, l := range lines {
		text := strings.Join(l, " ")
		if i < len(lines)-1 {
			text += ` \`
		}
		out[i] = "    " + codeSpan(text)
	}
	return out
}

// cargoTogetherLine is the line, after the lines of a unit, about the crates
// that a trial of every raise at once left without a fix. The trial took the
// raises of every crate of the unit; when one of them is not among the lines
// shown, the line would speak of raises the message does not show, and is
// left out.
func (b *planBuilder) cargoTogetherLine(items, shown []pkgLine) string {
	for _, x := range items[len(shown):] {
		if x.hint != nil && x.hint.CargoTrial != nil && x.reason == remediation.ReasonCargoFixInOtherSeries &&
			(x.hint.CargoTrial.Outcome == remediation.CargoTrialFixed || x.hint.CargoTrial.Outcome == remediation.CargoTrialGone) {
			return ""
		}
	}
	var names []string
	rust := ""
	for _, x := range shown {
		if x.hint == nil || x.hint.CargoTrial == nil || !x.hint.CargoTrial.NotFixedTogether || x.reason != remediation.ReasonCargoFixInOtherSeries {
			continue
		}
		names = append(names, litMrkdwn(x.name)+" "+litMrkdwn(x.from))
		rust = x.hint.CargoTrial.RustVersion
	}
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf(b.msg.PlanHintBullet, fmt.Sprintf(b.msg.PlanTrialTogether, b.cut(names), litMrkdwn(rust)))
}
