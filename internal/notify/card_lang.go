package notify

import (
	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// The dependency files that install a language package are the first source
// of a card's action line: when the plan matched the card's findings against
// them, what became of the package's update says most about how the findings
// get fixed. A package they cannot reach at all (langOutOfReach) is not
// theirs: the base image and the image's own tag are asked first, and what
// the files say of it comes last.

// langEntry is a language item and the package of it one finding came from.
type langEntry struct {
	item *remediation.LanguageItem
	pkg  *remediation.LanguagePackage
}

// langOutOfReach are the reasons of a package no change of the dependency
// files reaches: the files do not hold it at the version that runs, or what
// fixes it is elsewhere. Each is given to one package by what the files and
// the image show of that package; a reason that also stands for files that
// could not be compared with the image is not among them.
var langOutOfReach = map[remediation.Reason]bool{
	remediation.ReasonNotFoundInSource: true,
	remediation.ReasonJarBundled:       true,
	remediation.ReasonGoStdlib:         true,
	// A gem Ruby itself bundles is found by its gemspec's place, which every
	// such finding has; Gemfile.lock does not hold that copy.
	remediation.ReasonRubyBundledGem: true,
}

// outOfReach reports whether no change of the dependency files reaches the
// package. A copy bundled in another archive is known to be one only where
// the finding names the archive it was reported in: a finding without a
// place is not shown to be out of reach.
func outOfReach(p *remediation.LanguagePackage) bool {
	if p.Action != remediation.ActionManual || p.LeftOut || !langOutOfReach[p.Reason] {
		return false
	}
	if p.Reason == remediation.ReasonJarBundled {
		for _, o := range p.Origins {
			if o.PkgPath == "" {
				return false
			}
		}
	}
	return true
}

// lang is the action of a group all of whose fixed findings came from one
// package of one language item; nil when they did not, or the item says
// nothing the line can state. last says the action is of a package the
// dependency files cannot reach, to be used when no other source has one.
func (x *cardActionIndex) lang(entity string, g analyze.PackageGroup) (a *cardAction, last bool) {
	vulns := fixedVulns(g)
	// sideBy holds, for each reason, the one gem found where Gemfile.lock does
	// not manage it. The same name and version can be the application's, one of
	// Ruby's own and one of a place that does not say, all in one image, told
	// apart by where their gemspecs were found. Every finding of the group is
	// matched first; what speaks for the card is chosen from all of them, so
	// that the order of the findings does not matter.
	sideBy := map[remediation.Reason]langEntry{}
	var apps []langEntry
	everyApp := true
	for _, id := range vulns {
		es := x.langs[actionKey{entity: entity, ecosystem: string(g.Ecosystem), class: string(g.Class), name: g.Package, version: g.InstalledVer, vuln: id}]
		if len(es) == 0 {
			return nil, false
		}
		var app []langEntry
		for _, e := range es {
			if !rubySideGem(e.item, e.pkg) {
				app = append(app, e)
				continue
			}
			if have, ok := sideBy[e.pkg.Reason]; ok && have != e {
				return nil, false
			}
			sideBy[e.pkg.Reason] = e
		}
		switch {
		case len(app) > 1:
			return nil, false
		case len(app) == 1:
			if len(apps) > 0 && apps[0] != app[0] {
				return nil, false
			}
			apps = append(apps[:0], app[0])
		default:
			everyApp = false
		}
	}
	var hit *langEntry
	switch {
	case len(apps) == 1 && everyApp:
		hit = &apps[0]
	case len(apps) == 0:
		// Nothing of the application's: the copy of Ruby's own speaks first.
		for _, r := range []remediation.Reason{remediation.ReasonRubyBundledGem, remediation.ReasonGemLocationUnknown} {
			if e, ok := sideBy[r]; ok {
				hit = &e
				break
			}
		}
	}
	if hit == nil {
		return nil, false
	}
	li, p := hit.item, hit.pkg
	a = &cardAction{File: li.Manager.LockfileName()}
	if li.Manager == remediation.ManagerBundler && li.Ruby != nil {
		a.Days = li.Ruby.CooldownDays
	}
	if li.Manager == remediation.ManagerComposer && li.Composer != nil {
		a.Seconds = li.Composer.CooldownSeconds
	}
	a.Several = li.Manager == remediation.ManagerComposer && p.Action == remediation.ActionUpdate && p.SeveralCopies(entity)
	// The other copies are named after what is said of the one that speaks.
	for _, r := range []remediation.Reason{remediation.ReasonRubyBundledGem, remediation.ReasonGemLocationUnknown} {
		if e, ok := sideBy[r]; ok && e.pkg != p {
			a.Sides = append(a.Sides, r)
		}
	}
	// The pull request of the item's update, when it has one, says what the
	// update does to the package. It does not speak of a copy of the gem that
	// is Ruby's own, which it does not change.
	if u := languageUnitOf(*li, x.plan.PullRequests); u != nil && u.Number > 0 && pullRequestsOn(x.plan) && !rubySideGem(li, p) {
		if done := langInPullRequest(a, u, p); done {
			return a, false
		}
	}
	switch p.Action {
	case remediation.ActionUpdate:
		switch li.Category {
		case remediation.CategoryPRCandidate:
			if p.AdoptedVersion == "" && !p.Removed {
				return nil, false
			}
			pr, ok := prClauseOfItem(x.plan, remediation.PRItemKindLanguage, li.Key)
			// A pull request that exists is stated with what it holds, above:
			// here it could not be read for the package.
			if !ok || len(pr.PRs) > 0 {
				return nil, false
			}
			if p.Removed {
				a.Kind, a.PR = actLangRemoved, pr
			} else {
				a.Kind, a.To, a.PR = actLangCandidate, p.AdoptedVersion, pr
			}
		case remediation.CategoryDependencyUpdateCandidate:
			if p.SelectionLowerBound == "" {
				return nil, false
			}
			a.Kind, a.To = actLangCandidateAtLeast, p.SelectionLowerBound
			if pullRequestsOn(x.plan) {
				a.PR = prClause{Kind: prNotCreated, Reason: remediation.ReasonDependencyUpdateNotVerified}
			}
		case remediation.CategoryDeferred:
			if li.Reason == "" {
				return nil, false
			}
			a.Kind, a.Why = actLangItemLater, li.Reason
		case remediation.CategoryManual, remediation.CategoryNotComparable, remediation.CategoryFailed:
			if li.Reason == "" {
				return nil, false
			}
			a.Kind, a.Why = actLangItemFailed, li.Reason
		default:
			return nil, false
		}
	case remediation.ActionRebuildExpected:
		if p.SelectionLowerBound == "" {
			return nil, false
		}
		a.Kind, a.To = actLangRebuild, p.SelectionLowerBound
	case remediation.ActionManual:
		if p.Reason == "" {
			return nil, false
		}
		a.Why = p.Reason
		switch {
		case outOfReach(p):
			a.Kind = actLangOutOfReach
			return a, true
		case langOutOfReach[p.Reason] && !p.LeftOut:
			// The reason says the files cannot reach the package, and the
			// findings do not show it: nothing is stated.
			return nil, false
		case !p.LeftOut && p.Reason == li.Reason && itemStopped(li):
			// The package has the reason the whole item stopped for.
			a.Kind = actLangItemFailed
		default:
			a.Kind = actLangNotAutomatic
		}
	case "":
		// The files were not matched for the package: the item's outcome is
		// all there is.
		if li.Reason == "" {
			return nil, false
		}
		a.Why = li.Reason
		switch {
		case li.Category == remediation.CategoryDeferred:
			a.Kind = actLangItemLater
		case itemStopped(li):
			a.Kind = actLangItemFailed
		default:
			return nil, false
		}
	default:
		return nil, false
	}
	return a, false
}

// rubySideGem reports whether a package of a Bundler item is a gem found where
// Gemfile.lock does not manage it: one Ruby itself bundles, or one in a place
// that does not say.
func rubySideGem(li *remediation.LanguageItem, p *remediation.LanguagePackage) bool {
	return li.Manager == remediation.ManagerBundler && p.Action == remediation.ActionManual &&
		(p.Reason == remediation.ReasonRubyBundledGem || p.Reason == remediation.ReasonGemLocationUnknown)
}

// itemStopped reports whether the item as a whole could not be updated.
func itemStopped(li *remediation.LanguageItem) bool {
	switch li.Category {
	case remediation.CategoryManual, remediation.CategoryNotComparable, remediation.CategoryFailed:
		return true
	}
	return false
}

// pullRequestsOn reports whether this cycle's plan had pull requests on.
func pullRequestsOn(plan *remediation.Plan) bool {
	return plan.PullRequestsEnabled != nil && *plan.PullRequestsEnabled
}

// langInPullRequest fills a with what the pull request of unit u does to
// package p, and reports whether it says anything of it: the version it
// updates the package to, why it leaves the package out, or that what it
// holds is not known.
func langInPullRequest(a *cardAction, u *remediation.PRUnit, p *remediation.LanguagePackage) bool {
	pr := prClause{Kind: prExists, PRs: []prRef{{Number: u.Number, URL: u.URL}}}
	if u.Language == nil || u.UserModified {
		// What the pull request holds is not known: it has no record of its
		// packages, or a person changed it.
		if p.Action != remediation.ActionUpdate {
			return false
		}
		a.Kind, a.Why = actLangUnconfirmed, u.Reason
		if u.UserModified {
			a.Why = remediation.ReasonPullNotAsCreated
		}
		return true
	}
	for _, r := range u.Language.Remaining {
		if r.Name == p.Name && r.Ecosystem == p.Ecosystem && r.From == p.Installed {
			if r.Reason == "" {
				return false
			}
			a.Kind, a.Why = actLangNotAutomatic, r.Reason
			return true
		}
	}
	for _, up := range u.Language.Packages {
		if up.Name != p.Name || up.Ecosystem != p.Ecosystem || up.From != p.Installed {
			continue
		}
		switch {
		case up.Removed:
			a.Kind, a.PR = actLangRemoved, pr
		case up.To == "":
			return false
		default:
			a.Kind, a.To, a.PR = actLangInPR, up.To, pr
		}
		switch u.Status {
		case remediation.PRStatusMerged:
			a.PR.Kind = prMergedRunning
		case remediation.PRStatusSuppressed:
			a.PR.Kind = prClosed
			if u.ReplacedBy > 0 {
				a.PR.Kind, a.PR.Replaced = prReplaced, prRef{Number: u.ReplacedBy}
			}
		}
		return true
	}
	return false
}
