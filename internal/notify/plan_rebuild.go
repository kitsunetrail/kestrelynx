package notify

import (
	"fmt"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// The result of starting a workflow of the user's repository to rebuild an
// image, as the fix plan message and the finding cards show it.

// workflowInCode is a workflow file name for a format string that already puts
// it in backticks: escaped, on one line, a backtick shown as an apostrophe.
func workflowInCode(workflow string) string {
	return strings.Trim(codeSpan(workflow), "`")
}

// rebuildUnitText is what the plan message says of what became of a unit's
// request: the text of the rebuild line and the bullet lines that go under it.
// The head is "" for a unit that has nothing to say: one left to a later
// cycle for a limit, or one whose status is not known.
//
// A request that went out is followed by how its run ended, in the head, and
// by what looking at the running images ended with, in the notes. Both are
// said as what was seen after the request, not as what the request did.
func (b *planBuilder) rebuildUnitText(u remediation.RebuildUnit) (head string, notes []string) {
	msg := b.msg
	wf := workflowInCode(u.Workflow)
	switch u.Status {
	case remediation.RebuildTriggered:
		format, run := msg.PlanRebuildCIStarted, rebuildRunEnded(u)
		switch run {
		case remediation.RebuildRunSuccess:
			format = msg.PlanRebuildCIRunSuccess
		case remediation.RebuildRunFailure:
			format = msg.PlanRebuildCIRunFailure
		case remediation.RebuildRunCancelled:
			format = msg.PlanRebuildCIRunCancelled
		case remediation.RebuildRunUnknown:
			format = msg.PlanRebuildCIRunUnknown
		}
		head = fmt.Sprintf(format, wf)
		if u.RunURL != "" {
			head = fmt.Sprintf(msg.PlanRebuildCIWithRun, head, mrkdwnLink(u.RunURL, msg.PlanRebuildCIRunLink))
		}
		seen := b.rebuildProgressText(u.Progress)
		// A run that succeeded says nothing of the images. While they are still
		// being looked at, that is said; once the request is no longer followed
		// up, nothing more will be seen.
		if seen == "" && run == remediation.RebuildRunSuccess && (u.FollowUp == nil || u.FollowUp.Closed == "") {
			seen = msg.PlanRebuildCINotSeenYet
		}
		if seen != "" {
			notes = append(notes, seen)
		}
		return head, notes
	case remediation.RebuildUnknown:
		notes = append(notes, msg.PlanRebuildCIUnknownNote)
		if seen := b.rebuildProgressText(u.Progress); seen != "" {
			notes = append(notes, seen)
		}
		return fmt.Sprintf(msg.PlanRebuildCIUnknown, wf), notes
	case remediation.RebuildRefused:
		return fmt.Sprintf(msg.PlanRebuildCIRefused, wf, b.reason(u.Reason)), nil
	case remediation.RebuildSkipped:
		return fmt.Sprintf(msg.PlanRebuildCISkipped, wf, b.reason(u.Reason)), nil
	case remediation.RebuildBlocked:
		return fmt.Sprintf(msg.PlanRebuildCIBlocked, wf, b.reason(u.Reason)), nil
	}
	return "", nil
}

// rebuildRunEnded is how the run of a unit's request ended, "" while it has
// not or the request named no run.
func rebuildRunEnded(u remediation.RebuildUnit) remediation.RebuildRunState {
	if u.Run == nil || u.Run.State == remediation.RebuildRunRunning {
		return ""
	}
	return u.Run.State
}

// rebuildProgressText is what following the request up ended with, "" when
// there is nothing of it to say. It is a bullet line for under the rebuild
// line of the unit; the counts are of the whole request.
func (b *planBuilder) rebuildProgressText(p *remediation.RebuildProgress) string {
	if p == nil {
		return ""
	}
	msg := b.msg
	switch p.Phase {
	case remediation.RebuildPhaseResolved:
		return fmt.Sprintf(msg.PlanRebuildCIResolved, p.Gone)
	case remediation.RebuildPhaseRemaining:
		return fmt.Sprintf(msg.PlanRebuildCIRemaining, p.Gone+p.Remaining, p.Gone, p.Remaining)
	case remediation.RebuildPhaseExpired:
		return fmt.Sprintf(msg.PlanRebuildCIExpired, remediation.RebuildFollowUpDays)
	}
	return ""
}

// rebuildInForce reports whether a unit's request stands in for what the
// guidance to rebuild by hand asks for: GitHub accepted it, its run is not
// seen to have failed or been cancelled, and following it up did not end on
// what the images showed or with the time running out. A request whose
// follow-up ended so is done with: an item of the plan it is still about has
// findings the request did not remove, or has them again. A request that was
// refused or left out does not stand in either, and neither does one of which
// it is not known whether it started the workflow.
func rebuildInForce(u remediation.RebuildUnit) bool {
	if u.Status != remediation.RebuildTriggered {
		return false
	}
	if run := rebuildRunEnded(u); run == remediation.RebuildRunFailure || run == remediation.RebuildRunCancelled {
		return false
	}
	if u.FollowUp != nil {
		switch u.FollowUp.Closed {
		case remediation.RebuildClosedResolved, remediation.RebuildClosedRemaining, remediation.RebuildClosedExpired:
			return false
		}
	}
	return true
}

// rebuildTextOf is the head and the notes of a unit of the plan.
type rebuildTextOf struct {
	head  string
	notes []string
}

// rebuildTexts are the texts of the units of the plan that are about the
// Dockerfile item it, in plan order, and whether the requests in force
// together cover every workload of the item.
func (b *planBuilder) rebuildTexts(it remediation.DockerfileItem) (texts []rebuildTextOf, covered bool) {
	in := map[string]bool{}
	for _, u := range b.plan.Rebuilds {
		if u.RecordOnly || !u.HasItem(it.Key) {
			continue
		}
		head, notes := b.rebuildUnitText(u)
		if head == "" {
			continue
		}
		texts = append(texts, rebuildTextOf{head, notes})
		if !rebuildInForce(u) {
			continue
		}
		for _, w := range u.Workloads {
			in[w.Workload] = true
		}
	}
	if len(texts) == 0 || len(it.Workloads) == 0 {
		return texts, false
	}
	for _, w := range it.Workloads {
		if !in[w] {
			return texts, false
		}
	}
	return texts, true
}

// buildRebuildStage collects the entry of the plan message that shows what the
// rebuild stage did and no Dockerfile item shows: the units of an earlier
// request whose state changed after their items left the plan, and the
// conditions that stopped the stage.
//
// Such a unit is shown once and is gone from the next plan. It is left out of
// what the message is compared on (normalize), so that its going away does
// not send the message a second time; the runner sends the message for it.
func (b *planBuilder) buildRebuildStage() {
	e := &b.stage
	for _, u := range b.plan.Rebuilds {
		if !u.RecordOnly || b.opts.normalize {
			continue
		}
		head, notes := b.rebuildUnitText(u)
		if head == "" {
			continue
		}
		e.plain(fmt.Sprintf(b.msg.PlanRebuildCIUnit, litMrkdwn(u.Repository), litMrkdwn(u.BaseBranch)))
		e.line(tagRebuild, kv(b.msg.PlanLblRebuild, head))
		for _, n := range notes {
			e.plain(n)
		}
	}
	for _, p := range b.plan.RebuildProblems {
		e.plain(fmt.Sprintf(b.msg.PlanRebuildCIProblem, b.reason(p.Reason)))
	}
}
