package runner

import (
	"sort"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/state"
)

// severityCounts are the vulnerabilities of some package groups by severity.
type severityCounts struct {
	critical, high, medium, low, unknown int
}

func (c *severityCounts) add(g analyze.PackageGroup) {
	c.critical += g.Critical
	c.high += g.High
	c.medium += g.Medium
	c.low += g.Low
	c.unknown += g.Unknown
}

// attrs are the counts as log attributes. The levels below HIGH appear only
// when there is something to count, as they do only when scan.severity
// selects them.
func (c severityCounts) attrs() []any {
	out := []any{"critical", c.critical, "high", c.high}
	for _, x := range []struct {
		key string
		n   int
	}{{"medium", c.medium}, {"low", c.low}, {"unknown", c.unknown}} {
		if x.n > 0 {
			out = append(out, x.key, x.n)
		}
	}
	return out
}

// imageResult is what the log says about one image reference.
type imageResult struct {
	image string
	// packages are its package groups with findings, and fixable those among
	// them a fixed version exists for. muted are the groups left out of
	// both, and of counts.
	packages, fixable, muted int
	counts                   severityCounts
	// eosl says its base OS is past its end of life.
	eosl bool
}

// imageResults sums the report by image reference, sorted by reference, and
// over all of them. A muted package group is left out of the sums, as it is
// from the counts of a notification, and counted as muted: an image whose
// groups are all muted is still one of the affected images, and has its line.
func imageResults(report analyze.Report) ([]imageResult, severityCounts) {
	byImage := map[string]*imageResult{}
	get := func(ref string) *imageResult {
		if byImage[ref] == nil {
			byImage[ref] = &imageResult{image: ref}
		}
		return byImage[ref]
	}
	var total severityCounts
	for _, section := range [][]analyze.ImageFindings{report.Actionable, report.Watch, report.WontFix, report.EOLPackages} {
		for _, img := range section {
			for _, g := range img.Packages {
				res := get(img.Image)
				if g.Muted {
					res.muted++
					continue
				}
				res.packages++
				if g.Status == scanner.StatusFixed {
					res.fixable++
				}
				res.counts.add(g)
				total.add(g)
			}
		}
	}
	for _, ref := range report.EOSLImages {
		get(ref).eosl = true
	}
	out := make([]imageResult, 0, len(byImage))
	for _, res := range byImage {
		out = append(out, *res)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].image < out[j].image })
	return out, total
}

// logResults writes the results of a cycle to the log, in place of the
// notification, for an installation without a notify target: that nothing is
// sent, the totals, one line for every image with findings, and what the fix
// plan, each of its entries, its pull requests and the workflows started to
// rebuild images came to when they are on. diff is nil in full mode, which keeps no record to compare
// with.
func (r Runner) logResults(report analyze.Report, diff *state.Diff, plan planOutcome) {
	log := r.log()
	log.Warn("no notify target is configured: the results of this scan are written to this log only")

	images, total := imageResults(report)
	attrs := []any{"images", report.ImagesTotal, "affected", report.AffectedImageCount()}
	if diff != nil {
		attrs = append(attrs, "new", len(diff.Changes), "resolved", len(diff.Resolved))
	}
	attrs = append(attrs, total.attrs()...)
	attrs = append(attrs, "eosl", len(report.EOSLImages), "scan_errors", len(report.ScanErrors))
	log.Info("scan results", attrs...)

	for _, im := range images {
		attrs := []any{"image", im.image, "packages", im.packages, "fixable", im.fixable}
		attrs = append(attrs, im.counts.attrs()...)
		if im.muted > 0 {
			attrs = append(attrs, "muted", im.muted)
		}
		if im.eosl {
			attrs = append(attrs, "eosl", true)
		}
		log.Info("image results", attrs...)
	}

	if plan.info == nil {
		return
	}
	if plan.info.Unavailable != "" {
		log.Warn("fix plan unavailable this cycle", "reason", string(plan.info.Unavailable))
	}
	if plan.info.NotSaved {
		log.Warn("fix plan could not be saved")
	}
	p := plan.info.Plan
	if p == nil {
		return
	}
	log.Info("fix plan", "items", len(p.Items), "pull_request_units", len(p.PullRequests))
	logPlanItems(r, p)
	for _, u := range p.PullRequests {
		logPRUnit(r, u)
	}
	for _, ev := range p.PROperations {
		attrs := []any{"kind", string(ev.Kind), "phase", string(ev.Phase), "repo", ev.Repo}
		if ev.Number > 0 {
			attrs = append(attrs, "number", ev.Number)
		}
		if ev.Result != "" {
			attrs = append(attrs, "result", string(ev.Result))
		}
		if ev.Error != "" {
			log.Warn("pull request operation", append(attrs, "error", ev.Error)...)
			continue
		}
		log.Info("pull request operation", attrs...)
	}
	for _, pr := range p.PRProblems {
		attrs := []any{"code", string(pr.Code)}
		if pr.Repo != "" {
			attrs = append(attrs, "repo", pr.Repo)
		}
		if pr.Target != "" {
			attrs = append(attrs, "target", pr.Target)
		}
		if pr.Reason != "" {
			attrs = append(attrs, "reason", string(pr.Reason))
		}
		if pr.Detail != "" {
			attrs = append(attrs, "detail", pr.Detail)
		}
		log.Warn("pull request problem", attrs...)
	}
	for _, u := range p.Rebuilds {
		logRebuildUnit(r, u)
	}
	for _, rp := range p.RebuildProblems {
		log.Warn("rebuild problem", "reason", string(rp.Reason), "detail", rp.Detail)
	}
}

// logPlanItems writes one line for every entry of the fix plan: what it is
// about, what the plan came to for it, and why.
func logPlanItems(r Runner, p *remediation.Plan) {
	log := r.log()
	outcome := func(attrs []any, category remediation.Category, reason remediation.Reason, candidate *remediation.ImageState, detail string) []any {
		attrs = append(attrs, "category", string(category))
		if reason != "" {
			attrs = append(attrs, "reason", string(reason))
		}
		if candidate != nil && candidate.Ref != "" {
			attrs = append(attrs, "candidate", candidate.Ref)
		}
		if detail != "" {
			attrs = append(attrs, "detail", detail)
		}
		return attrs
	}
	for _, it := range p.Items {
		image := it.Current.Ref
		if image == "" {
			image = it.Key
		}
		log.Info("fix plan item", outcome([]any{"image", image}, it.Category, it.Reason, it.Candidate, it.Detail)...)
	}
	for _, it := range p.DockerfileItems {
		attrs := []any{"repo", it.Source.Repository, "path", it.Source.Path}
		if it.BaseRef != "" {
			attrs = append(attrs, "base", it.BaseRef)
		}
		log.Info("fix plan dockerfile item", outcome(attrs, it.Category, it.Reason, it.Candidate, it.Detail)...)
	}
	for _, it := range p.LanguageItems {
		attrs := []any{"repo", it.Source.Repository, "directory", it.Source.Directory}
		if it.Manager != "" {
			attrs = append(attrs, "manager", string(it.Manager))
		}
		log.Info("fix plan dependency item", outcome(attrs, it.Category, it.Reason, nil, it.Detail)...)
	}
	for _, it := range p.RemovalItems {
		attrs := []any{"repo", it.Source.Repository, "path", it.Source.Path}
		if it.Target != "" {
			attrs = append(attrs, "stage", it.Target)
		}
		log.Info("fix plan removal item", outcome(attrs, it.Category, it.Reason, nil, it.Detail)...)
	}
}

// logRebuildUnit writes one workflow the rebuild stage is about: where it is,
// what became of its request, the run when GitHub named one, and what looking
// at the running images ended with.
func logRebuildUnit(r Runner, u remediation.RebuildUnit) {
	attrs := []any{"status", string(u.Status), "repo", u.Repository, "workflow", u.Workflow, "branch", u.BaseBranch}
	if u.NoCache {
		attrs = append(attrs, "no_cache", true)
	}
	if u.RunURL != "" {
		attrs = append(attrs, "run", u.RunURL)
	}
	if u.Run != nil {
		attrs = append(attrs, "run_state", string(u.Run.State))
	}
	if p := u.Progress; p != nil {
		attrs = append(attrs, "images", string(p.Phase), "gone", p.Gone, "remaining", p.Remaining)
	}
	if u.Reason != "" {
		attrs = append(attrs, "reason", string(u.Reason))
	}
	if u.Detail != "" {
		attrs = append(attrs, "detail", u.Detail)
	}
	r.log().Info("rebuild request", attrs...)
}

// logPRUnit writes one update unit of the pull request stage: where it is,
// what became of it, and the pull request when there is one.
func logPRUnit(r Runner, u remediation.PRUnit) {
	attrs := []any{"status", string(u.Status), "repo", u.Repo, "path", u.Path}
	if u.Number > 0 {
		attrs = append(attrs, "number", u.Number)
	}
	if u.URL != "" {
		attrs = append(attrs, "url", u.URL)
	}
	if u.Reason != "" {
		attrs = append(attrs, "reason", string(u.Reason))
	}
	if u.Detail != "" {
		attrs = append(attrs, "detail", u.Detail)
	}
	r.log().Info("pull request unit", attrs...)
}
