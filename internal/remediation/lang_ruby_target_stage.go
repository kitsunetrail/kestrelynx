package remediation

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// maxGemIndexTotalBytes bounds the compact index files one item's update
// reads, together.
const maxGemIndexTotalBytes = 128 << 20

var (
	// errGemIndexNames: the item would look up more gem names than one
	// lockfile's update may.
	errGemIndexNames = errors.New("the item looks up more gem names than one update may")
	// errGemIndexTotal: the index files of the item come to more than one
	// update may read.
	errGemIndexTotal = errors.New("the index files of the item come to more than one update may read")
	// errGemScanStopped: a scan of the target search failed; the failure is
	// kept for the item.
	errGemScanStopped = errors.New("the scan of the target search failed")
)

// rubyRun is what the update of one Bundler item has read from the compact
// index: the files by gem name, kept so that a later step of the same item
// does not read them again, and the number of names and bytes that spent.
type rubyRun struct {
	rows  map[string][]GemIndexRow
	bytes int64
}

func newRubyRun() *rubyRun { return &rubyRun{rows: map[string][]GemIndexRow{}} }

// info is the index file of a gem. A gem looked up before is not looked up
// again, a gem the index lacks is ErrReleaseNotFound each time.
func (r *rubyRun) info(ctx context.Context, idx GemIndex, name string) ([]GemIndexRow, error) {
	if rows, ok := r.rows[name]; ok {
		if rows == nil {
			return nil, ErrReleaseNotFound
		}
		return rows, nil
	}
	if len(r.rows) >= maxGemIndexNames {
		return nil, errGemIndexNames
	}
	limit := int64(maxGemIndexBytes)
	if left := maxGemIndexTotalBytes - r.bytes; left < limit {
		limit = left
	}
	if limit <= 0 {
		return nil, errGemIndexTotal
	}
	rows, n, err := idx.Info(ctx, name, limit)
	r.bytes += n
	switch {
	case errors.Is(err, ErrReleaseNotFound):
		r.rows[name] = nil
		return nil, err
	case err != nil:
		return nil, err
	}
	if rows == nil {
		rows = []GemIndexRow{}
	}
	r.rows[name] = rows
	return rows, nil
}

// runBundler is the update of a Bundler item. It chooses the version each
// gem is to be taken to (see rubySelectTargets) and then updates Gemfile.lock to
// them (see runBundlerUpdate).
func (u *LangUpdater) runBundler(ctx context.Context, it *LanguageItem, n int) {
	run := newRubyRun()
	var upd []int
	for i, p := range it.Packages {
		if p.Action == ActionUpdate {
			upd = append(upd, i)
		}
	}
	if fail := u.rubySelectTargets(ctx, it, run); fail != nil {
		fail.apply(it, upd)
		applyBundlerWait(it, fail)
		return
	}
	if it.Count(ActionUpdate) == 0 {
		// Every package ended up with a reason of its own.
		classify(it)
		clearBundlerWait(it)
		return
	}
	set, fail := newUpdateSet(it)
	if fail != nil {
		fail.apply(it, set.idx)
		return
	}
	res := &updateRun{u: u, it: it, n: n, set: set, full: set, upd: &LanguageUpdate{}, ruby: run}
	if fail := res.run(ctx); fail != nil {
		it.Update = res.upd
		it.SourceCheck = res.check
		fail.apply(it, set.idx)
		applyBundlerWait(it, fail)
		return
	}
	res.succeed()
	clearBundlerWait(it)
}

// applyBundlerWait records a wait the failure carries: the item is put off
// until its youngest version is old enough, and the wait is kept with the
// pass's other waits.
func applyBundlerWait(it *LanguageItem, fail *updateFailure) {
	if w := fail.wait; w != nil {
		retry := w.RetryAfter
		it.RetryAfter = &retry
		it.waitIntent = &langWaitIntent{Kind: w.Kind, RetryAfter: w.RetryAfter}
		return
	}
	if fail.category != CategoryDeferred {
		clearBundlerWait(it)
	}
}

// clearBundlerWait says the item's wait is over, when the pass did not put it
// off again: the item was run, whatever came of it.
func clearBundlerWait(it *LanguageItem) {
	if it.waitIntent == nil {
		it.waitIntent = &langWaitIntent{Clear: true}
	}
}

// rubySelectTargets chooses, for each gem of the item that is to be updated,
// the version it is taken to, and sets it as the package's SelectionLowerBound.
//
// Gemfile.lock is read again from the commit the plan used and has to be the
// blob it recorded. The target of each gem is the lowest version of its series
// that clears its vulnerabilities by the scanner's judgement (selectGemTargets),
// not one read from the fixes the findings report. A gem for which none is
// found, or whose index file cannot be used, is manual with its own reason; the
// item is manual when no gem is left to update.
//
// A target that the Gemfile's cooldown has not let go by yet puts the whole
// item off until the latest of them has: a pull request made for the gems that
// are ready would take the item's inputs, and the others would not be tried
// again. The item's packages are left as planned then.
func (u *LangUpdater) rubySelectTargets(ctx context.Context, it *LanguageItem, run *rubyRun) *updateFailure {
	cfg := u.cfg
	if cfg.GemIndex == nil {
		return failedFailure(ReasonUpdateInputInvalid, "no compact index client is configured")
	}
	if it.Ruby == nil {
		return failedFailure(ReasonUpdateInputInvalid, "the plan has no record of the Bundler project")
	}
	lockPath := pathIn(it.Source.Directory, "Gemfile.lock")
	data, fail := u.rereadRecorded(ctx, it, lockPath)
	if fail != nil {
		return fail
	}
	lock, err := parseBundlerLock(data)
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return manualFailure(ue.Reason, "%s", ue.Detail)
		}
		return manualFailure(ReasonUnparsableSource, "%v", err)
	}
	rt, ok := rubyRuntimeFor(it.Ruby.RubyVersion)
	if !ok {
		return manualFailure(ReasonRubyRuntimeUnavailable, "the runtime table has no Ruby runtime for %s, the series of Ruby %s", rubySeries(it.Ruby.RubyVersion), it.Ruby.RubyVersion)
	}
	rubygems := rt.RubyGems

	pkgs := append([]LanguagePackage(nil), it.Packages...)
	var inputs []gemTargetInput
	at := map[string]int{}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Action != ActionUpdate {
			continue
		}
		version, listed := lock.gemVersionOf(p.Name)
		if !listed || !lock.inGemSection(p.Name) || !versionsEqual(schemeRubyGems, version, p.Installed) {
			return failedFailure(ReasonUpdateInputInvalid, "Gemfile.lock does not hold %s %s from rubygems.org, which the plan updates", p.Name, p.Installed)
		}
		if _, dup := at[p.Name]; dup {
			return failedFailure(ReasonUpdateInputInvalid, "%s is to be updated twice", p.Name)
		}
		ids := rubyVulnKeys(*p)
		if len(ids) == 0 {
			return failedFailure(ReasonUpdateInputInvalid, "%s has no vulnerability to clear in the plan", p.Name)
		}
		rows, err := run.info(ctx, cfg.GemIndex, p.Name)
		switch {
		case err == nil:
		case errors.Is(err, ErrReleaseNotFound):
			manualPackage(p, ReasonGemReleaseUnverifiable, fmt.Sprintf("the compact index of rubygems.org has no gem named %s", p.Name))
			continue
		case errors.Is(err, errGemIndexOverLimit), errors.Is(err, errGemIndexNames), errors.Is(err, errGemIndexTotal):
			manualPackage(p, ReasonGemFixSearchIncomplete, fmt.Sprintf("the index file of %s could not be read within the limits: %v", p.Name, clip(err.Error(), 200)))
			continue
		default:
			return lookupFailure(ctx, err, "the compact index file of "+p.Name)
		}
		at[p.Name] = i
		inputs = append(inputs, gemTargetInput{Name: p.Name, Installed: p.Installed, VulnIDs: ids, Platforms: lock.gemPlatforms(p.Name), Index: rows})
	}

	if len(inputs) > 0 {
		var scanFail *updateFailure
		outcomes, err := selectGemTargets(ctx, inputs, gemTargetEnv{Ruby: it.Ruby.RubyVersion, RubyGems: rubygems}, u.gemScanner(&scanFail))
		switch {
		case scanFail != nil:
			return scanFail
		case err != nil:
			var ue *UnsupportedError
			if errors.As(err, &ue) {
				return manualFailure(ue.Reason, "%s", ue.Detail)
			}
			if ctx.Err() != nil {
				return &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: ctx.Err().Error()}
			}
			return failedFailure(ReasonUpdateInputInvalid, "the search for target versions: %v", clip(err.Error(), 200))
		}
		for _, o := range outcomes {
			i, ok := at[o.Name]
			if !ok {
				return failedFailure(ReasonUpdateInputInvalid, "the search for target versions answered for %s, which it was not asked about", clip(o.Name, 60))
			}
			switch {
			case o.Reason != "":
				detail := o.Detail
				if detail == "" {
					detail = "no version that clears the vulnerabilities was chosen"
				}
				manualPackage(&pkgs[i], o.Reason, detail)
			case o.Version == "":
				return failedFailure(ReasonUpdateInputInvalid, "the search for target versions chose no version for %s", o.Name)
			default:
				pkgs[i].SelectionLowerBound = o.Version
			}
		}
	}

	if days := it.Ruby.CooldownDays; days > 0 {
		now := u.now()
		var young []string
		var retry time.Time
		for i := range pkgs {
			p := &pkgs[i]
			if p.Action != ActionUpdate || p.SelectionLowerBound == "" {
				continue
			}
			cd, err := gemVersionCooldown(run.rows[p.Name], p.SelectionLowerBound, days, now)
			var ue *UnsupportedError
			switch {
			case errors.As(err, &ue):
				p.SelectionLowerBound = ""
				manualPackage(p, ue.Reason, ue.Detail)
			case err != nil:
				return failedFailure(ReasonUpdateInputInvalid, "the cooldown of %s %s: %v", p.Name, p.SelectionLowerBound, clip(err.Error(), 200))
			case cd.Wait:
				young = append(young, p.Name+" "+p.SelectionLowerBound)
				if cd.RetryAt.After(retry) {
					retry = cd.RetryAt
				}
			}
		}
		if len(young) > 0 {
			sort.Strings(young)
			return &updateFailure{category: CategoryDeferred, reason: ReasonReleaseTooNew,
				detail: fmt.Sprintf("%s was published less than %d days ago, the cooldown the Gemfile asks for; it is tried again after %s", strings.Join(young, ", "), days, retry.UTC().Format(time.RFC3339)),
				wait:   &langWaitIntent{Kind: releaseAgeWait, RetryAfter: retry}}
		}
	}
	it.Packages = pkgs
	return nil
}

// rereadRecorded reads a file the plan recorded again at the commit it was
// read at, and requires it to be the blob the plan recorded.
func (u *LangUpdater) rereadRecorded(ctx context.Context, it *LanguageItem, p string) ([]byte, *updateFailure) {
	src := it.Source
	if src.CommitSHA == "" {
		return nil, failedFailure(ReasonUpdateInputInvalid, "the plan recorded no commit")
	}
	var rec *SourceFile
	for i, f := range src.Files {
		if f.Path == p && f.Repository == "" {
			rec = &src.Files[i]
		}
	}
	if rec == nil {
		return nil, failedFailure(ReasonUpdateInputInvalid, "the plan records no %s", p)
	}
	got, err := u.cfg.GitHub.ReadFile(ctx, src.Repository, src.CommitSHA, p)
	if err != nil {
		return nil, readFailure(err, p)
	}
	if got.SHA != rec.BlobSHA || got.Path != p {
		return nil, failedFailure(ReasonSourceChanged, "%s is not the blob the plan was made from (%s, now %s)", p, rec.BlobSHA, got.SHA)
	}
	return got.Content, nil
}

// gemScanner is the scan of the target search: the lockfiles are scanned as
// files, as Gemfile.lock under their directories, with the scanner's log read
// so that a comparison problem it reports is known. A scan that cannot be made
// gives the item its failure, in *fail.
func (u *LangUpdater) gemScanner(fail **updateFailure) gemScanFunc {
	return func(ctx context.Context, files []gemScanFile) (gemScanResult, error) {
		in := make(map[string][]byte, len(files))
		for _, f := range files {
			in[gemScanTargetOf(f.Dir)] = f.Content
		}
		res, err := u.cfg.Scanner.ScanFSWith(ctx, in, u.cfg.Prepared, scanner.FSOptions{ReadLog: true})
		if err != nil {
			*fail = scanFailure(ctx, err)
			return gemScanResult{}, errGemScanStopped
		}
		return gemScanResultOf(res, files), nil
	}
}

// gemScanResultOf reads what a scan reported of the generated lockfiles. The
// scan is not relied on (Warned) when its log held a warning or could not be
// read, when its package list was cut short, when a package or a finding is of
// a Target that is not one of the generated paths, or when a finding is not
// of the one package that its Target's result has, by name and version.
func gemScanResultOf(res scanner.FSScan, files []gemScanFile) gemScanResult {
	out := gemScanResult{Warned: res.Warned || !res.LogRead || res.Report.PackagesTruncated}
	expected := make(map[string]bool, len(files))
	for _, f := range files {
		expected[gemScanTargetOf(f.Dir)] = true
	}
	type key struct{ target, typ string }
	packages := map[string][]gemScanPackage{}
	for _, rp := range res.Report.Packages {
		if !expected[rp.Target] {
			out.Warned = true
		}
		for _, p := range rp.Packages {
			packages[rp.Target] = append(packages[rp.Target], gemScanPackage{Name: p.Name, Version: p.Version})
		}
	}
	ids := map[key][]string{}
	for _, f := range res.Report.Findings {
		if !expected[f.Target] {
			out.Warned = true
			continue
		}
		if ps := packages[f.Target]; len(ps) != 1 || ps[0].Name != f.Package || ps[0].Version != f.InstalledVer {
			out.Warned = true
		}
		k := key{f.Target, f.Type}
		if !containsString(ids[k], f.VulnID) {
			ids[k] = append(ids[k], f.VulnID)
		}
	}
	for _, rp := range res.Report.Packages {
		t := gemScanTarget{Target: rp.Target, Type: rp.Type, VulnIDs: ids[key{rp.Target, rp.Type}]}
		sort.Strings(t.VulnIDs)
		for _, p := range rp.Packages {
			t.Packages = append(t.Packages, gemScanPackage{Name: p.Name, Version: p.Version})
		}
		out.Targets = append(out.Targets, t)
	}
	return out
}

// scanFailure is the outcome of a filesystem scan that could not be made.
func scanFailure(ctx context.Context, err error) *updateFailure {
	switch {
	case errors.Is(err, scanner.ErrConditionsUnknown):
		return &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsUnknown, detail: "the scan conditions of the cycle are not known"}
	case errors.Is(err, scanner.ErrConditionsDiffer):
		return &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsDiffer, detail: clip(err.Error(), 300)}
	case ctx.Err() != nil:
		return &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: ctx.Err().Error()}
	}
	return failedFailure(ReasonSourceScanFailed, "%v", clip(err.Error(), 300))
}
