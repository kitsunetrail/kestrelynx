package remediation

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// composerRuntime is the row of the runtime table a Composer update runs in:
// the Composer image that has been run by an integration test on the
// platform of the jobs. A row nobody ran there is not trusted.
func (u *LangUpdater) composerRuntime() (worker.RuntimeSpec, bool) {
	if id := u.cfg.composerRuntimeID; id != "" {
		rt, ok := worker.LookupRuntime(id)
		return rt, ok && rt.Kind == worker.KindComposer && rt.HasImage()
	}
	for _, rt := range worker.Runtimes() {
		if rt.Kind == worker.KindComposer && rt.HasImage() && rt.IsTestedOn(u.cfg.Platform) {
			return rt, true
		}
	}
	return worker.RuntimeSpec{}, false
}

// composerJobInputs checks the two files of a Composer job against the limits
// of the job format before the job is made, and returns the contents by path.
func composerJobInputs(files []cargoFile, steps []worker.Step) (map[string][]byte, *updateFailure) {
	inputs := make(map[string][]byte, len(files))
	var total int64
	for _, f := range files {
		role, err := worker.ComposerInputRole(f.path)
		if err != nil || role != f.role {
			return nil, failedFailure(ReasonUpdateInputInvalid, "the job cannot carry %s", clip(f.path, 80))
		}
		if _, dup := inputs[f.path]; dup {
			return nil, failedFailure(ReasonUpdateInputInvalid, "the job would carry %s twice", f.path)
		}
		if int64(len(f.content)) > worker.MaxInputFileBytes {
			return nil, manualFailure(ReasonUpdateInputLimit, "%s is %d bytes, more than the %d one job takes", f.path, len(f.content), worker.MaxInputFileBytes)
		}
		total += int64(len(f.content))
		inputs[f.path] = f.content
	}
	// The result holds a copy of every file for each step and for the final
	// tree.
	if copies := int64(len(steps) + 1); total > worker.MaxInputTotalBytes || total*copies > worker.MaxOutTotalBytes {
		return nil, manualFailure(ReasonUpdateInputLimit, "the files are %d bytes together, more than one job takes and returns", total)
	}
	return inputs, nil
}

// composerTargetsOf are the packages of the update, each from the version
// the lock has to the one chosen for it, in the order of their names.
func (r *updateRun) composerTargetsOf(g *composerGraph) ([]composerUpdateTarget, *updateFailure) {
	var targets []composerUpdateTarget
	seen := map[string]bool{}
	for _, k := range r.set.names {
		p := r.it.Packages[r.set.byName[k][0]]
		name := strings.ToLower(p.Name)
		n := g.nodes[name]
		to := r.set.target[k]
		switch {
		case n == nil || !sameComposerVersion(n.pkg.Version, p.Installed):
			return nil, failedFailure(ReasonUpdateInputInvalid, "composer.lock does not hold %s %s, which the plan updates", p.Name, p.Installed)
		case seen[name]:
			return nil, failedFailure(ReasonUpdateInputInvalid, "%s is to be updated twice", name)
		case !worker.ValidComposerName(name) || !worker.ValidComposerVersion(to):
			return nil, failedFailure(ReasonUpdateInputInvalid, "%s %s is not a name and a version a job takes", clip(name, 80), clip(to, 40))
		case sameComposerVersion(n.pkg.Version, to):
			return nil, failedFailure(ReasonUpdateInputInvalid, "the target of %s is the version it is at", name)
		}
		seen[name] = true
		targets = append(targets, composerUpdateTarget{Name: name, From: n.pkg.Version, To: to, Key: k})
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	return targets, nil
}

func composerTargetsText(targets []composerUpdateTarget) string {
	parts := make([]string, len(targets))
	for i, t := range targets {
		parts[i] = t.Name + " " + t.From + " to " + t.To
	}
	return strings.Join(parts, ", ")
}

// runComposerUpdate is the update of a Composer item, after its targets were
// chosen: a work container takes the packages to their target versions in
// one run of Composer, with a composer.json this program wrote from the
// project's and the composer.lock the plan read. What it returns is not put
// into a pull request as it is: the lock of the pull request is assembled
// here from the original and the result, checked, and scanned before and
// after. Only composer.lock may change.
func (r *updateRun) runComposerUpdate(ctx context.Context) *updateFailure {
	u, it := r.u, r.it
	if u.cfg.Packagist == nil {
		return failedFailure(ReasonUpdateInputInvalid, "no Packagist client is configured")
	}
	if it.Composer == nil || r.composer == nil || r.composer.st == nil {
		return failedFailure(ReasonUpdateInputInvalid, "the plan has no record of the Composer project")
	}
	r.noPartial = true
	st, rec := r.composer.st, it.Composer
	if len(r.set.names) > worker.MaxComposerUpdate {
		return &updateFailure{category: CategoryDeferred, reason: ReasonUpdatePackageLimit,
			detail: fmt.Sprintf("the update names %d packages, more than the %d one job takes", len(r.set.names), worker.MaxComposerUpdate)}
	}
	targets, fail := r.composerTargetsOf(st.graph)
	if fail != nil {
		return fail
	}
	rt, ok := u.composerRuntime()
	if !ok {
		return manualFailure(ReasonComposerRuntimeUnavailable, "the runtime table has no Composer image that was tested on %s", u.cfg.Platform)
	}
	r.toolSpec = ToolSpec{Manager: ManagerComposer, Runtime: rt.ID}

	// Every entry of the lock is told to be a release of Packagist or not
	// before a container is started: only what is shown to come from
	// Packagist may be changed by an update that reads Packagist alone.
	origins, fail := composerOrigins(ctx, u.cfg.Packagist, r.composer, st.graph)
	if fail != nil {
		return fail
	}
	for _, t := range targets {
		if origins[t.Name] != composerEntryPackagist {
			return pkgFailure(t.Key, ReasonComposerPackageNotFromPackagist, "the entry of %s %s in composer.lock is not the release Packagist lists", t.Name, t.From)
		}
	}

	// A lock that already holds a package a declared conflict applies to is
	// not updated: the check of the result refuses every such conflict.
	if k, hit := st.graph.judgedConflict(); hit {
		return manualFailure(ReasonUnsupportedLockfile, "composer.lock holds packages that conflict: %s", k)
	}
	if err := st.graph.overworked(); err != nil {
		return manualFailure(ReasonUnsupportedLockfile, "%v", err)
	}

	manifest, err := composerJobManifest(st.man, rec.PHPVersion, rec.CooldownSeconds)
	if err != nil {
		return failedFailure(ReasonUpdateInputInvalid, "the composer.json of the job could not be written: %v", err)
	}
	files := []cargoFile{
		{path: composerManifestName, role: worker.RoleManifest, content: manifest},
		{path: composerLockName, role: worker.RoleLockfile, content: st.lockData},
	}
	pkgs := make([]worker.Package, len(targets))
	for i, t := range targets {
		pkgs[i] = worker.Package{Name: t.Name, Version: t.To}
	}
	steps := []worker.Step{{ID: stepUpdate, Op: worker.OpComposerUpdate, Packages: pkgs}}
	inputs, fail := composerJobInputs(files, steps)
	if fail != nil {
		return fail
	}
	r.cargoRoles = map[string]string{}
	for _, f := range files {
		r.cargoRoles[f.path] = f.role
	}

	out, fail := r.exec(ctx, worker.ManagerComposer, inputs, steps, "update")
	if fail != nil {
		if fail.reason == ReasonUpdateStepFailed {
			// What Composer printed is not kept: it comes from the container.
			// One package that cannot be resolved stops the whole run.
			fail.detail += "; the update was taking " + composerTargetsText(targets)
		}
		return fail
	}
	it.PostUpdateCheckExecuted = true
	if fail := bundlerKeptInputs(files, "step "+stepUpdate, func(p string) ([]byte, bool) { return out.stepFile(stepUpdate, p) }); fail != nil {
		return fail
	}
	if fail := bundlerKeptInputs(files, "the final tree", out.finalFile); fail != nil {
		return fail
	}
	result, _ := out.finalFile(composerLockName)

	asm, fail := assembleComposerLock(st.lockData, st.lock, result, rec.PHPVersion, rt.ComposerPluginAPI)
	if fail != nil {
		return fail
	}
	change, fail := checkComposerUpdate(ctx, u.cfg.Packagist, r.composer, composerCheckInput{
		Before: st.graph, Origins: origins, PluginAPIBefore: st.lock.PluginAPIVersion, Man: st.man, Assembly: asm, Targets: targets,
		PHP: st.env.PHP, PHPText: st.env.PHPText, PHPFrom: st.env.PHPFrom,
		Flex: st.env.Flex, HasFlex: st.env.HasFlex, FlexText: st.env.FlexText,
		Malware: st.env.Malware, NotifyBatch: st.root.NotifyBatch,
		CooldownSeconds: rec.CooldownSeconds, Now: u.now(),
		ComposerVersion: rt.Version, PluginAPI: rt.ComposerPluginAPI, RuntimeAPI: rt.ComposerRuntimeAPI,
		HasRepositories: st.man.HasRepositories,
	})
	if fail != nil {
		return fail
	}
	r.upd.Composer = change
	r.adopted, r.afterVersions = map[string]string{}, map[string][]string{}
	r.composerTargets = targets
	for _, t := range targets {
		v := asm.After.pkg(t.Name).Version
		r.adopted[t.Key], r.afterVersions[t.Key] = v, []string{v}
	}

	// The scans are of lockfiles written here that hold the names and
	// versions of the two locks and nothing else of them.
	var scanned [2][]byte
	for i, l := range []*composerLock{st.lock, asm.After} {
		if scanned[i], r.composerScans[i], err = composerScanLock(l); err != nil {
			return failedFailure(ReasonUpdateInputInvalid, "the lockfile to scan could not be written: %v", err)
		}
	}
	fail = r.sourceCheck(ctx, map[string][]byte{composerLockName: scanned[0]}, map[string][]byte{composerLockName: scanned[1]})
	if r.check != nil {
		// The record names the files of the repository too: the scanned ones
		// are made from them.
		r.check.SourceBefore = hashedFiles(map[string][]byte{composerLockName: st.lockData})
		r.check.SourceAfter = hashedFiles(map[string][]byte{composerLockName: asm.Lock})
	}
	if fail != nil {
		return fail
	}
	mode := st.lockMode
	if mode == "" {
		mode = "100644"
	}
	lockPath := pathIn(it.Source.Directory, composerLockName)
	r.composerArtifacts = []ArtifactFile{{Path: lockPath, SHA256: sha256Hex(asm.Lock), Size: int64(len(asm.Lock)), Mode: mode, Content: asm.Lock}}
	return nil
}
