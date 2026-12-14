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
// request. It is "" for a unit that has nothing to say: one left to a later
// cycle for a limit, or one whose status is not known.
func (b *planBuilder) rebuildUnitText(u remediation.RebuildUnit) string {
	msg := b.msg
	wf := workflowInCode(u.Workflow)
	switch u.Status {
	case remediation.RebuildTriggered:
		if u.RunURL != "" {
			return fmt.Sprintf(msg.PlanRebuildCIStartedRun, wf, mrkdwnLink(u.RunURL, msg.PlanRebuildCIRunLink))
		}
		return fmt.Sprintf(msg.PlanRebuildCIStarted, wf)
	case remediation.RebuildUnknown:
		return fmt.Sprintf(msg.PlanRebuildCIUnknown, wf)
	case remediation.RebuildRefused:
		return fmt.Sprintf(msg.PlanRebuildCIRefused, wf, b.reason(u.Reason))
	case remediation.RebuildSkipped:
		return fmt.Sprintf(msg.PlanRebuildCISkipped, wf, b.reason(u.Reason))
	case remediation.RebuildBlocked:
		return fmt.Sprintf(msg.PlanRebuildCIBlocked, wf, b.reason(u.Reason))
	}
	return ""
}

// rebuildInForce reports whether a unit's request stands in for what the
// guidance to rebuild by hand asks for: GitHub accepted it. A request that
// was refused or left out does not, and neither does one of which it is not
// known whether it started the workflow.
func rebuildInForce(u remediation.RebuildUnit) bool {
	return u.Status == remediation.RebuildTriggered
}

// rebuildTexts are the texts of the units of the plan that are about the
// Dockerfile item it, in plan order, and whether the requests in force
// together cover every workload of the item.
func (b *planBuilder) rebuildTexts(it remediation.DockerfileItem) (texts []string, covered bool) {
	in := map[string]bool{}
	for _, u := range b.plan.Rebuilds {
		if u.RecordOnly || !u.HasItem(it.Key) {
			continue
		}
		text := b.rebuildUnitText(u)
		if text == "" {
			continue
		}
		texts = append(texts, text)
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
		text := b.rebuildUnitText(u)
		if text == "" {
			continue
		}
		e.plain(fmt.Sprintf(b.msg.PlanRebuildCIUnit, litMrkdwn(u.Repository), litMrkdwn(u.BaseBranch)))
		e.line(tagRebuild, kv(b.msg.PlanLblRebuild, text))
	}
	for _, p := range b.plan.RebuildProblems {
		e.plain(fmt.Sprintf(b.msg.PlanRebuildCIProblem, b.reason(p.Reason)))
	}
}
