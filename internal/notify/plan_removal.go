package notify

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// The removal of packages no container was seen to use, in the plan message:
// the pull request of a build stage, or the candidate and what keeps it from
// having one, and for every pull request of a removal what checking it again
// found.

// removalUnitOf finds the pull request unit of a removal item, if any.
func removalUnitOf(it remediation.RemovalItem, units []remediation.PRUnit) *remediation.PRUnit {
	for i, u := range units {
		if u.Kind == "package_removal" && u.ItemKey == it.Key {
			return &units[i]
		}
	}
	return nil
}

// removalItemOf finds the removal item a pull request unit was made for.
func (b *planBuilder) removalItemOf(u remediation.PRUnit) *remediation.RemovalItem {
	for i := range b.plan.RemovalItems {
		if b.plan.RemovalItems[i].Key == u.ItemKey {
			return &b.plan.RemovalItems[i]
		}
	}
	return nil
}

// removalUnitShown reports whether the item's unit stands for it in the
// message. A unit the weekly list leaves out (its pull request was merged or
// closed) stands for the item too, so that the item is not a candidate
// again; what the checks of the other pull requests of its build stage found
// is then said in an entry of its own.
func (b *planBuilder) removalUnitShown(it remediation.RemovalItem) bool {
	u := removalUnitOf(it, b.plan.PullRequests)
	if u == nil {
		return false
	}
	if b.opts.openOnly && (u.Status == remediation.PRStatusMerged || u.Status == remediation.PRStatusSuppressed) {
		e := planEntry{}
		b.imagesOf(&e, it.Workloads)
		var lines planEntry
		b.removalChecks(&lines, it, u.Number)
		if len(lines.lines) > 0 {
			e.plain(kv(b.msg.PlanLblFile, b.fileValue(it.Source.Repository, it.Source.Path)))
			e.lines, e.tags = append(e.lines, lines.lines...), lines.tags
			b.add(e)
		}
	}
	return true
}

// removalValue names a removal: how many packages go and what apk is given.
func (b *planBuilder) removalValue(remove []string, removed int) string {
	names := make([]string, len(remove))
	for i, n := range remove {
		names[i] = litMrkdwn(n)
	}
	return fmt.Sprintf(b.msg.PlanRemovalValue, removed, b.cut(names))
}

func (b *planBuilder) prLink(number int, url string) string {
	label := fmt.Sprintf("#%d", number)
	if url == "" {
		return label
	}
	return mrkdwnLink(url, label)
}

// removalChecks adds what checking the pull requests of a build stage again
// found. A pull request the entry already names (shown) gets a line only when
// a person has to look at it again.
func (b *planBuilder) removalChecks(e *planEntry, it remediation.RemovalItem, shown int) {
	msg := b.msg
	names := func(list []string) string {
		out := make([]string, len(list))
		for i, n := range list {
			out[i] = litMrkdwn(n)
		}
		return b.joined(out)
	}
	for _, ch := range it.Checks {
		link := b.prLink(ch.Number, ch.URL)
		switch ch.Outcome {
		case remediation.RemovalCheckInUse:
			e.line(tagDecide, kv(msg.PlanLblRecheck, fmt.Sprintf(msg.PlanRemovalRecheck, link, fmt.Sprintf(msg.PlanRemovalInUse, names(ch.InUse)))))
		case remediation.RemovalCheckBroken:
			e.line(tagDecide, kv(msg.PlanLblRecheck, fmt.Sprintf(msg.PlanRemovalRecheck, link, fmt.Sprintf(msg.PlanRemovalBroken, b.reason(ch.Reason)))))
		case remediation.RemovalCheckDiffers:
			e.line(tagDecide, kv(msg.PlanLblRecheck, fmt.Sprintf(msg.PlanRemovalRecheck, link, msg.PlanRemovalDiffers)))
		case remediation.RemovalMergedWaiting:
			if !b.opts.openOnly {
				e.line(tagRebuild, kv(msg.PlanLblRebuild, fmt.Sprintf(msg.PlanRemovalMergedWait, link)))
			}
		case remediation.RemovalMergedUnknown:
			if !b.opts.openOnly {
				e.line(tagRebuild, kv(msg.PlanLblRebuild, fmt.Sprintf(msg.PlanRemovalMergedUnknown, link)))
			}
		case remediation.RemovalMergedMismatch:
			var parts []string
			left := make([]string, 0, len(ch.Left)+len(ch.LeftFindings))
			for _, p := range ch.Left {
				left = append(left, p.Name)
			}
			left = append(left, ch.LeftFindings...)
			if len(left) > 0 {
				parts = append(parts, fmt.Sprintf(msg.PlanRemovalLeft, names(left)))
			}
			if len(ch.Missing) > 0 {
				parts = append(parts, fmt.Sprintf(msg.PlanRemovalMissing, names(ch.Missing)))
			}
			line := fmt.Sprintf(msg.PlanRemovalMismatch, link)
			if len(parts) > 0 {
				// The lists hold commas of their own; the two are set apart
				// by another sign.
				line += fmt.Sprintf(msg.PlanClauseWrap, strings.Join(parts, " / "))
			}
			e.line(tagDecide, kv(msg.PlanLblRecheck, line))
		case remediation.RemovalCheckSame, remediation.RemovalCheckUnknown:
			// A pull request an earlier check left a comment on needs another
			// look, whatever this cycle's check could tell.
			if ch.State == remediation.PRStateOpen && ch.Noted {
				e.line(tagDecide, kv(msg.PlanLblRecheck, fmt.Sprintf(msg.PlanRemovalRecheck, link, msg.PlanRemovalNoted)))
				continue
			}
			// An open pull request nothing is to be said about is named once,
			// unless the entry names it already.
			if ch.State == remediation.PRStateOpen && ch.Number != shown {
				e.line(tagRemoval, kv(msg.PlanLblPR, fmt.Sprintf(msg.PlanPRValue, link, msg.PlanPRStatusOpen)))
			}
		}
	}
}

// removalUnit is the entry of a removal that has a pull request unit.
func (b *planBuilder) removalUnit(u remediation.PRUnit) planEntry {
	e := planEntry{}
	b.imagesOf(&e, u.Workloads)
	e.plain(kv(b.msg.PlanLblFile, b.fileValue(u.Repo, u.Path)))
	it := b.removalItemOf(u)
	update := ""
	if u.Removal != nil {
		update = b.removalValue(u.Removal.Remove, len(u.Removal.Removed))
		if it != nil {
			if n := removalFindings(*it); n > 0 {
				update += b.wrap(fmt.Sprintf(b.msg.PlanRemovalFindings, n))
			}
		}
	}
	if u.Number > 0 {
		e.line(tagRemoval, b.prLine(u))
		if update != "" {
			e.line(tagRemoval, kv(b.msg.PlanLblRemoval, update))
		}
	} else {
		tag, label := tagRemoval, ""
		switch u.Status {
		case remediation.PRStatusManual:
			tag, label = tagDecide, b.msg.PlanLblDecide
		case remediation.PRStatusFailed, remediation.PRStatusWriteBlocked:
			tag, label = tagFailed, b.msg.PlanLblFailed
		case remediation.PRStatusDeferred:
			tag, label = tagDeferred, b.msg.PlanLblDeferred
		}
		if update != "" {
			e.line(tag, kv(b.msg.PlanLblRemovalCandidate, update))
		}
		if label != "" {
			why := b.reason(u.Reason)
			if u.Reason == "" {
				why = litMrkdwn(string(u.Status))
			}
			e.line(tag, kv(label, why))
		}
	}
	if it != nil {
		b.removalChecks(&e, *it, u.Number)
	}
	if line := b.managedBy(remediation.ManagementOf(b.plan, u.Workloads)); line != "" {
		e.plain(line)
	}
	return e
}

// removalFindings counts the findings a removal is expected to clear.
func removalFindings(it remediation.RemovalItem) int {
	n := 0
	for _, f := range it.Findings {
		if !f.Remains {
			n++
		}
	}
	return n
}

// removalItem is the entry of a removal item that has no pull request unit: a
// candidate while pull requests are off, what a person has to do or wait for,
// and the checks of the pull requests of its build stage. An item that is no
// candidate for a reason nobody acts on adds no line of its own; such reasons
// are counted in a note.
func (b *planBuilder) removalItem(it remediation.RemovalItem) planEntry {
	e := planEntry{}
	b.imagesOf(&e, it.Workloads)
	file := kv(b.msg.PlanLblFile, b.fileValue(it.Source.Repository, it.Source.Path))
	var lines planEntry
	switch {
	case it.Category == remediation.CategoryPRCandidate:
		value := b.removalValue(it.Remove, len(it.Removed))
		if n := removalFindings(it); n > 0 {
			value += b.wrap(fmt.Sprintf(b.msg.PlanRemovalFindings, n))
		}
		lines.line(tagRemoval, kv(b.msg.PlanLblRemovalCandidate, value))
	default:
		if label, tag, ok := b.outcome(it.Category); ok {
			lines.line(tag, kv(label, b.reason(it.Reason)))
		}
	}
	b.removalChecks(&lines, it, 0)
	if len(lines.lines) == 0 {
		return e
	}
	e.plain(file)
	e.lines = append(e.lines, lines.lines...)
	e.tags = lines.tags
	return e
}

// removalNotProposed is the note that counts, by reason, the build stages a
// removal was looked at for and not proposed, when nobody has anything to do
// about it.
func (b *planBuilder) removalNotProposed() string {
	counts := map[remediation.Reason]int{}
	for _, it := range b.plan.RemovalItems {
		if it.Category == remediation.CategoryNoCandidate && it.Reason != "" {
			counts[it.Reason]++
		}
	}
	if len(counts) == 0 {
		return ""
	}
	reasons := make([]string, 0, len(counts))
	for r := range counts {
		reasons = append(reasons, string(r))
	}
	sort.Strings(reasons)
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = fmt.Sprintf(b.msg.PlanRemovalReasonCount, b.reason(remediation.Reason(r)), counts[remediation.Reason(r)])
	}
	// A reason's own text holds commas; the reasons are set apart by another
	// sign.
	return fmt.Sprintf(b.msg.PlanRemovalNotProposed, strings.Join(parts, " · "))
}
