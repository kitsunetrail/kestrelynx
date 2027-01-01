package remediation

import (
	"sort"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// rebuildCandidate is one unit the plan gives a reason to request a rebuild
// of, before the earlier requests are looked at.
type rebuildCandidate struct {
	key      string
	repo     string
	workflow string
	branch   string
	// items are the keys of the Dockerfile items the unit covers, sorted.
	items []string
	// commit is the commit all the items were read from, "" when they were
	// not read from one commit.
	commit    string
	commits   map[string]bool
	pairs     []RebuildPair
	workloads []RebuildWorkload
	// upgrades says one of the pairs is of an OS package the Dockerfile's
	// update of every package is expected to bring to its fixed version: a
	// build that takes that update from a cache changes nothing.
	upgrades bool
	// notReady is what the workflow lacks to be started, "" when nothing or
	// when one of the unit's mappings names the workflow in the configuration
	// file.
	notReady Reason
	// named says one of the unit's mappings names the workflow in the
	// configuration file.
	named bool
}

// unit starts the unit a candidate is reported as.
func (c rebuildCandidate) unit() RebuildUnit {
	return RebuildUnit{
		Key: c.key, Repository: c.repo, Workflow: c.workflow, BaseBranch: c.branch,
		Items: append([]string(nil), c.items...), Workloads: c.workloads,
		PlanCommit: c.commit, Pairs: append([]RebuildPair(nil), c.pairs...),
	}
}

// itemGone are the findings a Dockerfile item expects a rebuild to remove:
// those the current base no longer has in any running image that has them,
// and those of the language runtimes the base carries at a newer version.
func itemGone(it DockerfileItem) map[string]RebuildFinding {
	out := map[string]RebuildFinding{}
	for _, p := range it.RebuildCheck.Gone {
		for _, f := range packageFindings(p) {
			out[f.key()] = f
		}
	}
	for _, rr := range it.RebuildRuntimes {
		for _, f := range runtimeFindings(rr) {
			out[f.key()] = f
		}
	}
	return out
}

func packageFindings(p RebuildPackage) []RebuildFinding {
	var out []RebuildFinding
	for _, v := range p.VulnIDs {
		out = append(out, RebuildFinding{VulnID: v, Name: p.Name, Version: p.Version, Class: p.Class, Type: p.Type, Path: p.Path})
	}
	return out
}

func runtimeFindings(rr RuntimeRebuild) []RebuildFinding {
	var out []RebuildFinding
	for _, v := range rr.Disappearing {
		out = append(out, RebuildFinding{VulnID: v, Name: rr.Package, Version: rr.Installed, Runtime: true})
	}
	return out
}

// entityGone are the findings of one running image among those the item
// expects a rebuild to remove.
func entityGone(e DockerfileEntity, item map[string]RebuildFinding) []RebuildFinding {
	var out []RebuildFinding
	add := func(fs []RebuildFinding) {
		for _, f := range fs {
			if _, ok := item[f.key()]; ok {
				out = append(out, f)
			}
		}
	}
	if e.RebuildCheck != nil {
		for _, p := range e.RebuildCheck.Gone {
			add(packageFindings(p))
		}
	}
	for _, rr := range e.RebuildRuntimes {
		add(runtimeFindings(rr))
	}
	return out
}

// cycleFindings are the findings of the cycle's scans of the running images,
// keyed as the items of the plan are: the reference, "|" and the entity. An
// image whose scan failed has none.
func cycleFindings(images []ImageInput) map[string][]scanner.Finding {
	out := map[string][]scanner.Finding{}
	for _, in := range images {
		if in.Scan.Err != nil {
			continue
		}
		ref := in.Scan.Subject.Ref
		if ref == "" {
			ref = in.Scan.Image
		}
		k := ref + "|" + entityString(in.Scan.Subject.Key)
		out[k] = append(out[k], in.Scan.Findings...)
	}
	return out
}

// upgradeFindings are, among the findings of one running image of the item,
// those the Dockerfile's update of every OS package is expected to remove
// when the image is built again: the findings of an OS package a fixed version
// exists of, of a distribution one of the updates is of, which the Dockerfile
// does not install at a version it names.
func upgradeFindings(it DockerfileItem, findings []scanner.Finding) []scanner.Finding {
	var out []scanner.Finding
	for _, f := range findings {
		if f.Class != inventory.ClassOS || f.Status != scanner.StatusFixed || f.FixedVer == "" {
			continue
		}
		eco := inventory.ParseEcosystem(f.Type)
		for _, u := range it.PackageUpgrades {
			if u.Reaches(eco) && !containsString(u.Pinned, f.Package) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// rebuildCandidates picks, from the plan, the units a rebuild is to be
// requested for. origins say where each running image was built (see
// Planner.ImageOrigins); an image missing from it counts as unknown. images
// are the cycle's scans of the running images.
//
// A Dockerfile item gives a reason in two ways. The floating tag of its base
// moved away from the base of every running image, the comparison with the
// base the tag points at now covered every finding, and it shows a finding
// gone. Or the Dockerfile updates every OS package when it is built, and a
// running image has a finding of an OS package that update is expected to
// bring to its fixed version.
//
// Of the item's workloads those stay whose images all come from a registry,
// are not already rebuilt (a floating tag of their own that points at other
// content than what runs) and have a finding of their own among the ones
// expected to go. A mapping that names a workflow gives a unit when its
// workload stays.
func rebuildCandidates(plan Plan, origins map[string]ImageOrigin, images []ImageInput, mappings []RebuildMapping) []rebuildCandidate {
	deployed := map[string]*Item{}
	for i := range plan.Items {
		if it := &plan.Items[i]; deployed[it.Key] == nil {
			deployed[it.Key] = it
		}
	}
	var scans map[string][]scanner.Finding
	units := map[string]*rebuildCandidate{}
	for _, it := range plan.DockerfileItems {
		if it.Source.CommitSHA == "" {
			continue
		}
		var gone map[string]RebuildFinding
		if it.Reason == ReasonFloatingBaseUnconfirmed && allFloating(it) && it.RebuildCheck != nil && it.RebuildCheck.Status == RebuildChecked {
			gone = itemGone(it)
		}
		if len(gone) == 0 && len(it.PackageUpgrades) == 0 {
			continue
		}
		if scans == nil && len(it.PackageUpgrades) > 0 {
			scans = cycleFindings(images)
		}
		for _, m := range mappings {
			if m.Workflow == "" || !containsString(it.Workloads, m.Workload) || !sameRepoName(m.Repository, it.Source.Repository) ||
				m.BaseBranch != it.Source.BaseBranch || m.Path != it.Source.Path || !containsString(it.Source.Targets, m.Target) {
				continue
			}
			wl, pairs, ok := rebuildWorkload(it, m.Workload, gone, scans, origins, deployed)
			if !ok {
				continue
			}
			key := RebuildUnitKey(m.Repository, m.Workflow, m.BaseBranch)
			u := units[key]
			if u == nil {
				u = &rebuildCandidate{key: key, repo: m.Repository, workflow: m.Workflow, branch: m.BaseBranch, commits: map[string]bool{}}
				units[key] = u
			}
			if !containsString(u.items, it.Key) {
				u.items = append(u.items, it.Key)
			}
			if u.notReady == "" {
				u.notReady = m.NotReady
			}
			u.named = u.named || !m.Found
			u.commits[it.Source.CommitSHA] = true
			u.addWorkload(wl)
			for _, p := range pairs {
				u.addPair(p)
				u.upgrades = u.upgrades || p.upgrade()
			}
		}
	}
	out := make([]rebuildCandidate, 0, len(units))
	for _, u := range units {
		if u.named {
			u.notReady = ""
		}
		sort.Strings(u.items)
		sortPairs(u.pairs)
		sort.Slice(u.workloads, func(i, j int) bool { return u.workloads[i].Workload < u.workloads[j].Workload })
		if len(u.commits) == 1 {
			for c := range u.commits {
				u.commit = c
			}
		}
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

// rebuildWorkload decides whether a workload of an item stays, and gives what
// a request is made for it with: its images, its findings among the ones
// expected to go and the pairs they give.
//
// gone are the findings the item's comparison with the current base shows
// gone, empty when the item has no such comparison; they count for the
// workload when the current base of every one of its images is known. scans
// are the cycle's findings by image; the findings the Dockerfile's update of
// the OS packages is expected to remove count for the workload unless one of
// its images runs under another reference than the workload declares, which
// is then not known to be what the Dockerfile builds.
func rebuildWorkload(it DockerfileItem, workload string, gone map[string]RebuildFinding, scans map[string][]scanner.Finding, origins map[string]ImageOrigin, deployed map[string]*Item) (RebuildWorkload, []RebuildPair, bool) {
	wl := RebuildWorkload{Workload: workload}
	baseOK, upgradeOK := len(gone) > 0, len(it.PackageUpgrades) > 0
	var basePairs, upgradePairs []RebuildPair
	baseFound, upgradeFound := map[string]RebuildFinding{}, map[string]RebuildFinding{}
	images := 0
	for _, e := range it.Entities {
		runs := false
		for _, s := range e.Services {
			runs = runs || s.WorkloadKey() == workload
		}
		if !runs {
			continue
		}
		images++
		key := e.Running.Ref + "|" + e.Running.Entity
		if origins[key] != ImageFromRegistry {
			// Built on the host, or not known not to be.
			return wl, nil, false
		}
		if d := deployed[key]; d != nil && d.Kind == TagFloating && d.Candidate != nil {
			// The tag the workload runs already points at other content: the
			// image was built again, and pulling it is what is left.
			return wl, nil, false
		}
		if e.Running.Entity == "" || e.Running.Entity == Unconfirmed {
			wl.EntitiesUnknown = true
		} else if !containsString(wl.Entities, e.Running.Entity) {
			wl.Entities = append(wl.Entities, e.Running.Entity)
		}
		if e.CurrentBase == nil || e.CurrentBase.ManifestDigest == "" {
			baseOK = false
		}
		if baseOK {
			basePairs = append(basePairs, RebuildPair{Item: it.Key, BaseDigest: e.CurrentBase.ManifestDigest})
			for _, f := range entityGone(e, gone) {
				baseFound[f.key()] = f
			}
		}
		if e.Reason == ReasonDeclaredRefMismatch || e.Reason == ReasonDeclaredRefUnavailable {
			upgradeOK = false
		}
		if upgradeOK {
			for _, f := range upgradeFindings(it, scans[key]) {
				upgradePairs = append(upgradePairs, RebuildPair{Item: it.Key, Package: f.Package, Fixed: f.FixedVer})
				rf := RebuildFinding{VulnID: f.VulnID, Name: f.Package, Version: f.InstalledVer, Class: f.Class, Type: f.Type}
				upgradeFound[rf.key()] = rf
			}
		}
	}
	found := map[string]RebuildFinding{}
	var pairs []RebuildPair
	if baseOK && len(baseFound) > 0 {
		pairs = append(pairs, basePairs...)
		for k, f := range baseFound {
			found[k] = f
		}
	}
	if upgradeOK && len(upgradeFound) > 0 {
		pairs = append(pairs, upgradePairs...)
		for k, f := range upgradeFound {
			found[k] = f
		}
	}
	if images == 0 || len(found) == 0 {
		return wl, nil, false
	}
	sort.Strings(wl.Entities)
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		wl.Findings = append(wl.Findings, found[k])
	}
	return wl, pairs, true
}

func (c *rebuildCandidate) addPair(p RebuildPair) {
	for _, x := range c.pairs {
		if x == p {
			return
		}
	}
	c.pairs = append(c.pairs, p)
}

// addWorkload adds a workload, joining it with an entry of the same workload
// from another item.
func (c *rebuildCandidate) addWorkload(w RebuildWorkload) {
	for i := range c.workloads {
		x := &c.workloads[i]
		if x.Workload != w.Workload {
			continue
		}
		x.EntitiesUnknown = x.EntitiesUnknown || w.EntitiesUnknown
		for _, e := range w.Entities {
			if !containsString(x.Entities, e) {
				x.Entities = append(x.Entities, e)
			}
		}
		sort.Strings(x.Entities)
		seen := map[string]bool{}
		for _, f := range x.Findings {
			seen[f.key()] = true
		}
		for _, f := range w.Findings {
			if !seen[f.key()] {
				x.Findings = append(x.Findings, f)
			}
		}
		sort.Slice(x.Findings, func(a, b int) bool { return x.Findings[a].key() < x.Findings[b].key() })
		return
	}
	c.workloads = append(c.workloads, w)
}
