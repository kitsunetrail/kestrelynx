package notify

import (
	"fmt"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// removalKey names one OS package of one running image.
type removalKey struct {
	entity  string
	name    string
	version string
}

// removalRank orders what a pull request of a removal says about a package,
// for a package more than one of them names: what a person has to look at
// comes first.
func removalRank(k cardActionKind) int {
	switch k {
	case actRemovalRecheck:
		return 4
	case actRemovalMismatch:
		return 3
	case actRemovalMergedWait:
		return 2
	case actRemovalPR:
		return 1
	}
	return 0
}

// indexRemovals indexes what the pull requests of removals say about the
// packages of the running images: an open one that purges the package, one
// a check left a comment on, a merged one the image was not rebuilt since,
// and a merged one a rebuilt image still holds the package of. A candidate
// without a pull request says nothing on a card.
func (x *cardActionIndex) indexRemovals() {
	x.removals = map[removalKey]*cardAction{}
	var left, missing []string
	set := func(entities []string, pkgs []remediation.RemovalPackage, kind cardActionKind, ref prRef) {
		for _, e := range entities {
			if e == "" || e == remediation.Unconfirmed {
				continue
			}
			for _, p := range pkgs {
				k := removalKey{e, p.Name, p.Version}
				if have := x.removals[k]; have != nil && removalRank(have.Kind) >= removalRank(kind) {
					continue
				}
				a := &cardAction{Kind: kind, PR: prClause{Kind: prExists, PRs: []prRef{ref}}}
				if kind == actRemovalMismatch {
					a.Left, a.Missing = left, missing
				}
				x.removals[k] = a
			}
		}
	}
	for i := range x.plan.RemovalItems {
		it := &x.plan.RemovalItems[i]
		var running []string
		for _, img := range it.Images {
			running = append(running, img.Image.Entity)
		}
		if u := removalUnitOf(*it, x.plan.PullRequests); u != nil && u.Number > 0 && !u.UserModified &&
			(u.Status == remediation.PRStatusCreated || u.Status == remediation.PRStatusOpen) {
			kind := actRemovalPR
			if u.Recheck {
				kind = actRemovalRecheck
			}
			set(running, it.Removed, kind, prRef{Number: u.Number, URL: u.URL})
		}
		for _, ch := range it.Checks {
			ref := prRef{Number: ch.Number, URL: ch.URL}
			switch ch.Outcome {
			case remediation.RemovalCheckInUse, remediation.RemovalCheckBroken, remediation.RemovalCheckDiffers:
				set(running, ch.Removed, actRemovalRecheck, ref)
			case remediation.RemovalCheckSame, remediation.RemovalCheckUnknown:
				kind := actRemovalPR
				if ch.Noted {
					kind = actRemovalRecheck
				}
				set(running, ch.Removed, kind, ref)
			case remediation.RemovalMergedWaiting:
				set(ch.Entities, ch.Removed, actRemovalMergedWait, ref)
			case remediation.RemovalMergedMismatch:
				// Image by image: only an image built since the merge that
				// still holds the package, or holds a kept one without its
				// entry in the world, is said not to match.
				// The line names what the image still holds and what it
				// lacks, both.
				for _, mm := range ch.Mismatches {
					left, missing = nil, append([]string(nil), mm.Missing...)
					for _, p := range append(append([]remediation.RemovalPackage(nil), mm.Left...), mm.Findings...) {
						left = appendOnce(left, p.Name)
					}
					set([]string{mm.Entity}, mm.Left, actRemovalMismatch, ref)
					set([]string{mm.Entity}, mm.NotKept, actRemovalMismatch, ref)
					set([]string{mm.Entity}, mm.Findings, actRemovalMismatch, ref)
				}
				left, missing = nil, nil
			}
		}
	}
}

// removal is the action of group g from the pull requests of removals: the
// group is an OS package one of them purges from the running image.
func (x *cardActionIndex) removal(entity string, g analyze.PackageGroup) *cardAction {
	if g.Class != scanner.ClassOS {
		return nil
	}
	return x.removals[removalKey{entity, g.Package, g.InstalledVer}]
}

// namesFix reports whether the line names a way to fix findings of the card:
// an update that was checked, one a person decides on, or a rebuild that
// installs fixed versions. A line that only says there is nothing to update
// to does not.
func namesFix(w *baseWait, a *cardAction) bool {
	if statesFix(w, a) {
		return true
	}
	// A newer series of the base image that resolves findings of the card is
	// a way to fix them too.
	if w != nil && (w.Verdict == waitResolved || w.Verdict == waitPartial) {
		return true
	}
	if a == nil {
		return false
	}
	switch a.Kind {
	case actRebuildUpgrade, actRebuildPartial, actImageDecision, actPullDecision, actBaseDecision:
		return true
	}
	return false
}

// removalLine puts the line of a pull request of a removal into words.
func (rd renderer) removalLine(a *cardAction) (string, bool) {
	msg := rd.msg
	prs := rd.prNumbers(a.PR)
	switch a.Kind {
	case actRemovalPR:
		return fmt.Sprintf(msg.CardRemovalPR, prs), true
	case actRemovalRecheck:
		return fmt.Sprintf(msg.CardRemovalRecheck, prs), true
	case actRemovalMergedWait:
		return fmt.Sprintf(msg.CardRemovalMergedWait, prs), true
	case actRemovalMismatch:
		line := fmt.Sprintf(msg.CardRemovalMismatch, prs)
		names := func(list []string) string {
			out := make([]string, len(list))
			for i, n := range list {
				out[i] = litMrkdwn(n)
			}
			return strings.Join(out, msg.PlanListSep)
		}
		var parts []string
		if len(a.Left) > 0 {
			parts = append(parts, fmt.Sprintf(msg.PlanRemovalLeft, names(a.Left)))
		}
		if len(a.Missing) > 0 {
			parts = append(parts, fmt.Sprintf(msg.PlanRemovalMissing, names(a.Missing)))
		}
		if len(parts) > 0 {
			line += fmt.Sprintf(msg.CardClauseWrap, strings.Join(parts, " / "))
		}
		return line, true
	}
	return "", false
}
