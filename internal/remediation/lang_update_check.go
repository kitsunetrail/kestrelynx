package remediation

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// sourceScanTypes is the scanner result type of each manager's lockfile.
var sourceScanTypes = map[DependencyManager]string{
	ManagerNpm: "npm", ManagerPnpm: "pnpm", ManagerUv: "uv", ManagerPip: "pip", ManagerGo: typeGoModule, ManagerMaven: "pom", ManagerGradle: "gradle",
	ManagerCargo: typeCargo, ManagerBundler: "bundler", ManagerComposer: typeComposer,
}

// sourceCheck scans the dependency files before and after the update under
// the cycle's conditions and records the outcome on the item. The files are
// exactly the ones given, so nothing of the repository (a Trivy
// configuration, an ignore file, a VEX document) can change the result.
func (r *updateRun) sourceCheck(ctx context.Context, before, after map[string][]byte) *updateFailure {
	cfg := r.u.cfg
	sc := &SourceCheck{CommitSHA: r.it.Source.CommitSHA, Before: hashedFiles(before), After: hashedFiles(after)}
	r.check = sc

	scan := func(files map[string][]byte) (scanner.FSScan, *updateFailure) {
		var res scanner.FSScan
		var err error
		if r.it.Manager == ManagerBundler || r.it.Manager == ManagerComposer {
			// Trivy compares gem versions as RubyGems does (and Composer
			// versions by rules of their own) and, when it cannot read a
			// requirement or a version, says so in its log and reports no
			// finding. The log is read, and a scan it warns in is not one to
			// compare.
			res, err = cfg.Scanner.ScanFSWith(ctx, files, cfg.Prepared, scanner.FSOptions{ReadLog: true})
			if err == nil && (!res.LogRead || res.Warned) {
				return res, &updateFailure{category: CategoryNotComparable, reason: ReasonSourceScanIncomplete, detail: "the log of the scan could not be read, or it reported a problem with comparing versions"}
			}
		} else {
			res, err = cfg.Scanner.ScanFS(ctx, files, cfg.Prepared)
		}
		switch {
		case err == nil:
			return res, nil
		case errors.Is(err, scanner.ErrConditionsUnknown):
			return res, &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsUnknown, detail: "the scan conditions of the cycle are not known"}
		case errors.Is(err, scanner.ErrConditionsDiffer):
			return res, &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsDiffer, detail: clip(err.Error(), 300)}
		case ctx.Err() != nil:
			return res, &updateFailure{category: CategoryDeferred, reason: ReasonCycleDeadline, detail: ctx.Err().Error()}
		}
		return res, failedFailure(ReasonSourceScanFailed, "%v", clip(err.Error(), 300))
	}
	b, fail := scan(before)
	if fail != nil {
		return fail
	}
	a, fail := scan(after)
	if fail != nil {
		return fail
	}
	sc.Conditions = a.Conditions
	if !b.Conditions.Equal(a.Conditions) {
		return &updateFailure{category: CategoryNotComparable, reason: ReasonConditionsDiffer, detail: "the scan conditions changed between the scan before the update and the scan after it"}
	}
	fail = r.evaluateSourceCheck(sc, b.Report, a.Report)
	if r.chain == nil {
		return fail
	}
	if fail != nil {
		if fail.reason != ReasonSourceScanIncomplete {
			// The scans could be compared, so the chain's comparison is made too, for
			// what it records about the update. It changes neither the failure nor
			// the verdict.
			_ = r.chainSourceCheck(ctx, sc, b.Report, a.Report, before[r.src.lockName], after[r.src.lockName])
			sc.Passed = false
		}
		return fail
	}
	return r.chainSourceCheck(ctx, sc, b.Report, a.Report, before[r.src.lockName], after[r.src.lockName])
}

func hashedFiles(files map[string][]byte) []HashedFile {
	var out []HashedFile
	for name, c := range files {
		out = append(out, HashedFile{Path: name, SHA256: sha256Hex(c)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// srcPair identifies a vulnerability of a package apart from its version: the
// same pair before and after the update is a vulnerability that remains.
type srcPair struct{ pkg, vuln string }

// evaluateSourceCheck judges the two reports of the dependency files.
//
//   - Before: every updated package is among the analysed packages at the
//     version the image runs, and every vulnerability the update is for is
//     reported for it.
//   - After: every updated package is analysed at the versions the updated
//     file holds, and none of the vulnerabilities the update is for is
//     reported for it at any of its occurrences.
//   - The vulnerabilities of all packages are compared: those only after are
//     new ones, those in both remain.
func (r *updateRun) evaluateSourceCheck(sc *SourceCheck, before, after scanner.ImageScan) *updateFailure {
	if before.PackagesTruncated || after.PackagesTruncated {
		return &updateFailure{category: CategoryNotComparable, reason: ReasonSourceScanIncomplete, detail: "a scan listed more packages than are kept"}
	}
	m := r.it.Manager
	typ := sourceScanTypes[m]
	if m == ManagerGradle {
		// Trivy reads a lockfile line by line and can stop part way without
		// saying so; every entry this program read must be in its result.
		for i, s := range []scanner.ImageScan{before, after} {
			if why := gradleScanGap(r.gradleLocks[i], s, typ); why != "" {
				return &updateFailure{category: CategoryNotComparable, reason: ReasonSourceScanIncomplete,
					detail: fmt.Sprintf("the scan of the %s files does not list %s", [2]string{"original", "updated"}[i], why)}
			}
		}
	}
	if m == ManagerCargo {
		// Trivy reads a lockfile without saying when it leaves a crate out; every
		// crate of crates.io this program read must be in its result.
		for i, s := range []scanner.ImageScan{before, after} {
			if why := cargoScanGap(r.cargoLocks[i], s, typ); why != "" {
				return &updateFailure{category: CategoryNotComparable, reason: ReasonSourceScanIncomplete,
					detail: fmt.Sprintf("the scan of the %s files does not list %s", [2]string{"original", "updated"}[i], why)}
			}
		}
	}
	if m == ManagerBundler {
		// Trivy reads a lockfile without saying when it leaves a gem out; every
		// gem this program read must be in its result.
		for i, s := range []scanner.ImageScan{before, after} {
			if why := bundlerScanGap(r.bundlerLocks[i], s, typ); why != "" {
				return &updateFailure{category: CategoryNotComparable, reason: ReasonSourceScanIncomplete,
					detail: fmt.Sprintf("the scan of the %s files does not list %s", [2]string{"original", "updated"}[i], why)}
			}
		}
	}
	if m == ManagerComposer {
		// Every package of the lockfiles this program wrote for the scans must
		// be in the result of each.
		for i, s := range []scanner.ImageScan{before, after} {
			if why := composerScanGap(r.composerScans[i], s, typ); why != "" {
				return &updateFailure{category: CategoryNotComparable, reason: ReasonSourceScanIncomplete,
					detail: fmt.Sprintf("the scan of the %s files does not list %s", [2]string{"original", "updated"}[i], why)}
			}
		}
	}
	key := func(n string) string {
		if m.scheme() == schemePEP440 {
			return normalizePyName(n)
		}
		return n
	}
	analysed := func(s scanner.ImageScan) map[string]map[string]bool {
		out := map[string]map[string]bool{}
		for _, rp := range s.Packages {
			if rp.Type != typ {
				continue
			}
			for _, p := range rp.Packages {
				k := key(p.Name)
				if out[k] == nil {
					out[k] = map[string]bool{}
				}
				out[k][p.Version] = true
			}
		}
		return out
	}
	findings := func(s scanner.ImageScan) map[srcPair]scanner.Finding {
		out := map[srcPair]scanner.Finding{}
		for _, f := range s.Findings {
			if f.Type != typ {
				continue
			}
			p := srcPair{key(f.Package), f.VulnID}
			if old, ok := out[p]; !ok || f.InstalledVer < old.InstalledVer {
				out[p] = f
			}
		}
		return out
	}
	pkgsBefore, pkgsAfter := analysed(before), analysed(after)
	var depExcluded map[cargoFindingKey]bool
	var depFail *updateFailure
	fb, fa := findings(before), findings(after)

	vuln := func(p srcPair, f scanner.Finding) SourceVuln {
		v := SourceVuln{Package: f.Package, Version: f.InstalledVer, VulnID: p.vuln, Severity: f.Severity, FixedVer: f.FixedVer}
		if in, ok := r.u.cfg.Intel.lookup(p.vuln); ok {
			v.KEV = in.KEV
		}
		return v
	}
	sorted := func(vs []SourceVuln) []SourceVuln {
		sort.Slice(vs, func(i, j int) bool {
			if vs[i].Package != vs[j].Package {
				return vs[i].Package < vs[j].Package
			}
			if vs[i].VulnID != vs[j].VulnID {
				return vs[i].VulnID < vs[j].VulnID
			}
			return vs[i].Version < vs[j].Version
		})
		return vs
	}
	if m == ManagerBundler || m == ManagerComposer {
		// A finding of a gem (or of a Composer package) is told apart by the
		// package, its version and the vulnerability: one moved to a version
		// that has the same vulnerability is a new finding, as for Cargo.
		was, now := cargoFindings(before, typ), cargoFindings(after, typ)
		for k, f := range was {
			if _, still := now[k]; still {
				sc.Remaining = append(sc.Remaining, vuln(srcPair{f.Package, f.VulnID}, now[k]))
			} else {
				sc.Resolved = append(sc.Resolved, vuln(srcPair{f.Package, f.VulnID}, f))
			}
		}
		for k, f := range now {
			if _, ok := was[k]; !ok {
				sc.Introduced = append(sc.Introduced, vuln(srcPair{f.Package, f.VulnID}, f))
			}
		}
	} else if m == ManagerCargo {
		// Cargo.lock may hold a crate at several versions, one in each series,
		// and the same vulnerability may be reported for more than one of
		// them; a finding is told apart by its crate, version and
		// vulnerability (see cargoSourceVerdict).
		was, now := cargoFindings(before, typ), cargoFindings(after, typ)
		// A dependents run judges its crates first: the findings it puts down
		// to them are not new findings of the run.
		if r.depRun != nil {
			depExcluded, depFail = r.cargoRunVerdict(was, now, pkgsBefore)
		}
		for k, f := range was {
			if _, still := now[k]; still {
				sc.Remaining = append(sc.Remaining, vuln(srcPair{f.Package, f.VulnID}, now[k]))
			} else {
				sc.Resolved = append(sc.Resolved, vuln(srcPair{f.Package, f.VulnID}, f))
			}
		}
		for k, f := range now {
			if _, ok := was[k]; !ok && !depExcluded[k] {
				sc.Introduced = append(sc.Introduced, vuln(srcPair{f.Package, f.VulnID}, f))
			}
		}
	} else {
		for p, f := range fb {
			if _, still := fa[p]; still {
				sc.Remaining = append(sc.Remaining, vuln(p, fa[p]))
			} else {
				sc.Resolved = append(sc.Resolved, vuln(p, f))
			}
		}
		for p, f := range fa {
			if _, was := fb[p]; !was {
				sc.Introduced = append(sc.Introduced, vuln(p, f))
			}
		}
	}
	sorted(sc.Resolved)
	sorted(sc.Remaining)
	sorted(sc.Introduced)
	sc.Counts = [3]int{len(sc.Resolved), len(sc.Remaining), len(sc.Introduced)}
	// Whether the update introduces a finding, and whether one of them is
	// KEV-listed, is told from the whole list, not from the part kept.
	kev := 0
	var firstNew SourceVuln
	for i, v := range sc.Introduced {
		if i == 0 {
			firstNew = v
		}
		if v.KEV {
			kev++
		}
	}
	for _, l := range []*[]SourceVuln{&sc.Resolved, &sc.Remaining, &sc.Introduced} {
		if len(*l) > maxSourceVulns {
			*l, sc.Truncated = (*l)[:maxSourceVulns], true
		}
	}

	if m == ManagerCargo && r.depRun != nil {
		if depFail != nil {
			return depFail
		}
	} else if m == ManagerCargo {
		if fail := r.cargoSourceVerdict(cargoFindings(before, typ), cargoFindings(after, typ), pkgsBefore, pkgsAfter); fail != nil {
			return fail
		}
	} else if m == ManagerComposer {
		if fail := r.composerSourceVerdict(cargoFindings(before, typ), cargoFindings(after, typ)); fail != nil {
			return fail
		}
	} else {
		for _, i := range r.set.idx {
			p := r.it.Packages[i]
			n := p.matchName()
			if !pkgsBefore[n][p.Installed] {
				return manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not list %s at %s", p.Name, p.Installed)
			}
			for _, c := range p.CVEs {
				if _, ok := fb[srcPair{n, c.VulnID}]; !ok {
					return manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not report %s for %s", c.VulnID, p.Name)
				}
			}
		}
		for _, n := range r.set.names {
			have := pkgsAfter[n]
			if len(have) == 0 {
				return manualFailure(ReasonSourceTargetNotAnalysedAfter, "the scan of the updated files does not list %s", n)
			}
			for _, v := range r.afterVersions[n] {
				if !have[v] {
					return manualFailure(ReasonSourceTargetNotAnalysedAfter, "the scan of the updated files does not list %s at %s, the version the file holds", n, v)
				}
			}
		}
		for _, i := range r.set.idx {
			p := r.it.Packages[i]
			for _, c := range p.CVEs {
				if f, ok := fa[srcPair{p.matchName(), c.VulnID}]; ok {
					return manualFailure(ReasonSourceTargetStillDetected, "the scan of the updated files still reports %s for %s %s", c.VulnID, p.Name, f.InstalledVer)
				}
			}
		}
	}
	if sc.Counts[2] > 0 {
		first := firstNew
		if kev > 0 {
			return manualFailure(ReasonSourceIntroducedKEV, "the update introduces %d findings, %d of them KEV-listed, such as %s for %s %s", sc.Counts[2], kev, first.VulnID, first.Package, first.Version)
		}
		return manualFailure(ReasonSourceIntroduced, "the update introduces %d findings, such as %s for %s %s", sc.Counts[2], first.VulnID, first.Package, first.Version)
	}
	sc.Passed = true
	return nil
}

// maxSourceVulns bounds each list of findings kept in a SourceCheck.
const maxSourceVulns = 500

// gradleScanGap names a package of the lockfile the scan does not list at its
// version, "" when it lists them all.
func gradleScanGap(l *gradleLock, s scanner.ImageScan, typ string) string {
	if l == nil {
		return ""
	}
	have := map[string]bool{}
	for _, rp := range s.Packages {
		if rp.Type == typ {
			for _, p := range rp.Packages {
				have[p.Name+"@"+p.Version] = true
			}
		}
	}
	for _, e := range l.entries {
		if !have[e.name+"@"+e.version] {
			return e.name + " at " + e.version
		}
	}
	return ""
}

// cargoFindingKey identifies a finding of a Cargo.lock by the crate, its
// version and the vulnerability.
type cargoFindingKey struct{ pkg, version, vuln string }

// cargoFindings are the findings of the scan's Cargo.lock result.
func cargoFindings(s scanner.ImageScan, typ string) map[cargoFindingKey]scanner.Finding {
	out := map[cargoFindingKey]scanner.Finding{}
	for _, f := range s.Findings {
		if f.Type == typ {
			out[cargoFindingKey{f.Package, f.InstalledVer, f.VulnID}] = f
		}
	}
	return out
}

// cargoSourceVerdict judges the scans of a Cargo update by crate version.
// Before, each target is listed at its installed version with each of its
// vulnerabilities reported for that version. After, each target is listed at
// the version the update took it to, and none of its vulnerabilities is
// reported for that version. Another version of the same name keeps what is
// reported for it: the update leaves that crate as it was (see
// cargoCheckRun.checkSameName), and its findings are among the remaining ones.
func (r *updateRun) cargoSourceVerdict(was, now map[cargoFindingKey]scanner.Finding, pkgsBefore, pkgsAfter map[string]map[string]bool) *updateFailure {
	for _, i := range r.set.idx {
		p := r.it.Packages[i]
		if !pkgsBefore[p.Name][p.Installed] {
			return manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not list %s at %s", p.Name, p.Installed)
		}
		for _, c := range p.CVEs {
			if _, ok := was[cargoFindingKey{p.Name, p.Installed, c.VulnID}]; !ok {
				return manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not report %s for %s %s", c.VulnID, p.Name, p.Installed)
			}
		}
		k := p.updateKey()
		if len(r.afterVersions[k]) == 0 {
			return failedFailure(ReasonUpdateInputInvalid, "the update records no version for %s %s", p.Name, p.Installed)
		}
		for _, v := range r.afterVersions[k] {
			if !pkgsAfter[p.Name][v] {
				return manualFailure(ReasonSourceTargetNotAnalysedAfter, "the scan of the updated files does not list %s at %s, the version the file holds", p.Name, v)
			}
			for _, c := range p.CVEs {
				if _, ok := now[cargoFindingKey{p.Name, v, c.VulnID}]; ok {
					return manualFailure(ReasonSourceTargetStillDetected, "the scan of the updated files still reports %s for %s %s", c.VulnID, p.Name, v)
				}
			}
		}
	}
	return nil
}

// cargoScanGap names a crate of crates.io in the lockfile the scan does not
// list at its version, "" when it lists them all.
func cargoScanGap(l *cargoLock, s scanner.ImageScan, typ string) string {
	if l == nil {
		return ""
	}
	have := map[string]bool{}
	for _, rp := range s.Packages {
		if rp.Type == typ {
			for _, p := range rp.Packages {
				have[p.Name+"@"+p.Version] = true
			}
		}
	}
	for _, c := range l.crates {
		if c.registry() && !have[c.name+"@"+c.version] {
			return c.name + " at " + c.version
		}
	}
	return ""
}

// bundlerScanGap names a gem of the lockfile (of any of its sources) the scan
// does not list at its version in the result of Gemfile.lock, "" when it lists
// them all.
func bundlerScanGap(l *bundlerLock, s scanner.ImageScan, typ string) string {
	if l == nil {
		return ""
	}
	have := map[string]bool{}
	for _, rp := range s.Packages {
		if rp.Type == typ && rp.Target == bundlerLockName {
			for _, p := range rp.Packages {
				have[p.Name+"@"+p.Version] = true
			}
		}
	}
	for _, src := range append([]*bundlerSource{l.Gem}, l.Sources...) {
		for _, sp := range src.Specs {
			if !have[sp.Name+"@"+sp.Version] {
				return sp.Name + " at " + sp.Version
			}
		}
	}
	return ""
}

// composerScanGap names a package of a lockfile written for a scan that the
// scan does not list at its version in the result of composer.lock, "" when
// it lists them all.
func composerScanGap(listed []composerScanned, s scanner.ImageScan, typ string) string {
	have := map[composerScanned]bool{}
	for _, rp := range s.Packages {
		if rp.Type == typ && rp.Target == composerLockName {
			for _, p := range rp.Packages {
				have[composerScanned{p.Name, p.Version}] = true
			}
		}
	}
	for _, p := range listed {
		if !have[p] {
			return p.Name + " at " + p.Version
		}
	}
	return ""
}

// composerSourceVerdict judges the scans of a Composer update by package
// version, with the names and versions as composer.lock writes them (the
// image may write the same version another way). Before, each of the
// vulnerabilities of each target is reported for the version it had. After,
// none of them is reported for the version the update took it to. That both
// versions were scanned is told by composerScanGap.
func (r *updateRun) composerSourceVerdict(was, now map[cargoFindingKey]scanner.Finding) *updateFailure {
	for _, t := range r.composerTargets {
		after := r.adopted[t.Key]
		if after == "" {
			return failedFailure(ReasonUpdateInputInvalid, "the update records no version for %s", t.Name)
		}
		for _, i := range r.set.byName[t.Key] {
			for _, c := range r.it.Packages[i].CVEs {
				if _, ok := was[cargoFindingKey{t.Name, t.From, c.VulnID}]; !ok {
					return manualFailure(ReasonSourceTargetNotDetectedBefore, "the scan of the original files does not report %s for %s %s", c.VulnID, t.Name, t.From)
				}
				if _, ok := now[cargoFindingKey{t.Name, after, c.VulnID}]; ok {
					return manualFailure(ReasonSourceTargetStillDetected, "the scan of the updated files still reports %s for %s %s", c.VulnID, t.Name, after)
				}
			}
		}
	}
	return nil
}
