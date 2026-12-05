package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// Step ids of a Bundler job. Both are steps of the update itself.
const (
	stepBundlerPin    = stepUpdate
	stepBundlerRelock = stepUpdate + "-2"
)

// rubyRuntimeFor is the row of the runtime table in use that an update of a
// project that runs the Ruby version (x.y.z) is made in: the row of the series
// of that Ruby that has an image and says which RubyGems it carries.
func rubyRuntimeFor(version string) (worker.RuntimeSpec, bool) {
	series := rubySeries(version)
	for _, rt := range worker.Runtimes() {
		if rt.Kind == worker.KindRuby && rt.Series == series && rt.HasImage() && rt.RubyGems != "" {
			return rt, true
		}
	}
	return worker.RuntimeSpec{}, false
}

// bundlerToolSpec is what a Bundler update runs with: the runtime row, and the
// Bundler release that wrote the lockfile, which is the one the lockfile is
// updated with so that its format is kept.
func bundlerToolSpec(runtime worker.RuntimeSpec, l *bundlerLock) ToolSpec {
	return ToolSpec{Manager: ManagerBundler, Runtime: runtime.ID, ToolVersion: l.BundledWith, ToolSource: toolSourceDeclared}
}

// bundlerRelease requires the Bundler release of the lockfile to be one the
// image can run: the index lists it for the ruby platform, and the Ruby and the
// RubyGems of the image (the Bundler runs on them, not on the project's Ruby)
// meet what it asks of them.
func (r *updateRun) bundlerRelease(ctx context.Context, l *bundlerLock, rt worker.RuntimeSpec) (string, *updateFailure) {
	rows, err := r.ruby.info(ctx, r.u.cfg.GemIndex, "bundler")
	switch {
	case err == nil:
	case errors.Is(err, ErrReleaseNotFound):
		return "", manualFailure(ReasonToolVersionNotFound, "the compact index of rubygems.org has no gem named bundler")
	case errors.Is(err, errGemIndexOverLimit), errors.Is(err, errGemIndexNames), errors.Is(err, errGemIndexTotal):
		return "", manualFailure(ReasonRegistryCheckLimit, "the index file of bundler could not be read within the limits: %v", clip(err.Error(), 200))
	default:
		return "", lookupFailure(ctx, err, "the compact index file of bundler")
	}
	row, ok := findIndexRow(rows, l.BundledWith, "")
	if !ok {
		return "", manualFailure(ReasonToolVersionNotFound, "the compact index of rubygems.org does not list bundler %s, the version that wrote Gemfile.lock", l.BundledWith)
	}
	for _, c := range []struct {
		what, have string
		reqs       []string
	}{{"Ruby", rt.Version, row.Ruby}, {"RubyGems", rt.RubyGems, row.RubyGems}} {
		if len(c.reqs) == 0 {
			continue
		}
		if ok, valid := gemRequirementsAllow(c.reqs, c.have); !valid || !ok {
			return "", manualFailure(ReasonToolVersionUnsupported, "bundler %s, the version that wrote Gemfile.lock, asks for %s %s, which %s does not meet", l.BundledWith, c.what, strings.Join(c.reqs, ", "), c.have)
		}
	}
	if row.Checksum == "" {
		return "", manualFailure(ReasonToolHashUnsupported, "the compact index lists no checksum for bundler %s", l.BundledWith)
	}
	return row.Checksum, nil
}

// bundlerJobInputs checks the files of a Bundler job against the limits of the
// job format before the job is made, so that a project that cannot go in one
// job is not started: how many files, the length of their paths, their sizes,
// the entries the result would hold and the copies of the files it would carry.
// It returns the contents by path.
func bundlerJobInputs(files []cargoFile, steps []worker.Step) (map[string][]byte, *updateFailure) {
	if len(files) > worker.MaxBundlerInputs {
		return nil, manualFailure(ReasonUpdateInputLimit, "the job would carry %d files, more than the %d one job takes", len(files), worker.MaxBundlerInputs)
	}
	inputs := make(map[string][]byte, len(files))
	var total int64
	for _, f := range files {
		role, err := worker.BundlerInputRole(f.path)
		if err != nil || role != f.role {
			return nil, manualFailure(ReasonUpdateInputInvalid, "the job cannot carry %s", clip(f.path, 80))
		}
		if _, dup := inputs[f.path]; dup {
			return nil, manualFailure(ReasonUpdateInputInvalid, "the job would carry %s twice", f.path)
		}
		if len(worker.SrcDirName)+1+len(f.path) > worker.MaxInputPathBytes {
			return nil, manualFailure(ReasonUpdateInputLimit, "the path %s is too long for the job to carry", f.path)
		}
		if int64(len(f.content)) > worker.MaxInputFileBytes {
			return nil, manualFailure(ReasonUpdateInputLimit, "%s is %d bytes, more than the %d one job takes", f.path, len(f.content), worker.MaxInputFileBytes)
		}
		total += int64(len(f.content))
		inputs[f.path] = f.content
	}
	if total > worker.MaxInputTotalBytes {
		return nil, manualFailure(ReasonUpdateInputLimit, "the files are %d bytes together, more than the %d one job takes", total, worker.MaxInputTotalBytes)
	}
	// The result holds a copy of every file for each step and for the final
	// tree, and the entries (files and directories) of all of them.
	copies := int64(len(steps) + 1)
	prefixes := []string{worker.FinalDir}
	dirs := map[string]bool{worker.StepsDir: true, worker.FinalDir: true}
	for _, s := range steps {
		prefixes = append(prefixes, worker.StepsDir+"/"+s.ID)
		dirs[worker.StepsDir+"/"+s.ID] = true
	}
	entries := 1 // result.json
	for _, f := range files {
		for _, pre := range prefixes {
			full := pre + "/" + f.path
			if len(full) > 255 {
				return nil, manualFailure(ReasonUpdateInputLimit, "the path of %s in the result would be %d bytes, over 255", f.path, len(full))
			}
			entries++
			for d := path.Dir(full); d != "."; d = path.Dir(d) {
				dirs[d] = true
			}
		}
	}
	if n := entries + len(dirs); n > worker.MaxResultEntries {
		return nil, manualFailure(ReasonUpdateInputLimit, "the result would hold %d entries, more than the %d one result may", n, worker.MaxResultEntries)
	}
	if total*copies > worker.MaxOutTotalBytes {
		return nil, manualFailure(ReasonUpdateInputLimit, "the copies of the files would be %d bytes, more than the %d one result may hold", total*copies, int64(worker.MaxOutTotalBytes))
	}
	return inputs, nil
}

// bundlerKeptInputs requires a tree the job returned to hold every file it was
// given, and every one but Gemfile.lock as it was sent.
func bundlerKeptInputs(files []cargoFile, where string, get func(string) ([]byte, bool)) *updateFailure {
	for _, f := range files {
		got, ok := get(f.path)
		switch {
		case !ok:
			return manualFailure(ReasonOutputFilesInvalid, "%s lacks %s", where, f.path)
		case f.role != worker.RoleLockfile && !bytes.Equal(got, f.content):
			return manualFailure(ReasonManifestChanged, "the update changed %s (in %s)", f.path, where)
		}
	}
	return nil
}

// rereadRecordedFile reads a file the plan recorded again at the commit it was
// read at, and requires it to be the blob the plan recorded.
func (u *LangUpdater) rereadRecordedFile(ctx context.Context, it *LanguageItem, p string) (github.File, *updateFailure) {
	src := it.Source
	if src.CommitSHA == "" {
		return github.File{}, failedFailure(ReasonUpdateInputInvalid, "the plan recorded no commit")
	}
	var rec *SourceFile
	for i, f := range src.Files {
		if f.Path == p && f.Repository == "" {
			rec = &src.Files[i]
		}
	}
	if rec == nil {
		return github.File{}, failedFailure(ReasonUpdateInputInvalid, "the plan records no %s", p)
	}
	got, err := u.cfg.GitHub.ReadFile(ctx, src.Repository, src.CommitSHA, p)
	if err != nil {
		return github.File{}, readFailure(err, p)
	}
	if got.SHA != rec.BlobSHA || got.Path != p {
		return github.File{}, failedFailure(ReasonSourceChanged, "%s is not the blob the plan was made from (%s, now %s)", p, rec.BlobSHA, got.SHA)
	}
	return got, nil
}

// bundlerTargetsOf are the gems of the update, each from the version the
// lockfile has to the one chosen for it.
func (r *updateRun) bundlerTargetsOf(lock *bundlerLock) ([]bundlerTarget, *updateFailure) {
	var targets []bundlerTarget
	for _, k := range r.set.names {
		p := r.it.Packages[r.set.byName[k][0]]
		to := r.set.target[k]
		if v, listed := lock.gemVersionOf(p.Name); !listed || !lock.inGemSection(p.Name) || !sameGemVersion(v, p.Installed) {
			return nil, failedFailure(ReasonUpdateInputInvalid, "Gemfile.lock does not hold %s %s from rubygems.org, which the plan updates", p.Name, p.Installed)
		}
		if sameGemVersion(p.Installed, to) {
			return nil, failedFailure(ReasonUpdateInputInvalid, "the target of %s is the version it is at", p.Name)
		}
		targets = append(targets, bundlerTarget{Name: p.Name, From: p.Installed, To: to})
	}
	return targets, nil
}

func bundlerTargetsText(targets []bundlerTarget) string {
	parts := make([]string, len(targets))
	for i, t := range targets {
		parts[i] = t.Name + " " + t.From + " to " + t.To
	}
	return strings.Join(parts, ", ")
}

// runBundlerUpdate is the update of a Bundler item: the Gemfile.lock the plan
// read is read again, a work container takes the gems to their target versions
// with a Gemfile this program wrote from it, and the Gemfile.lock it returns is
// checked here and scanned before and after. Only Gemfile.lock may change.
func (r *updateRun) runBundlerUpdate(ctx context.Context) *updateFailure {
	u, it := r.u, r.it
	if u.cfg.GemIndex == nil {
		return failedFailure(ReasonUpdateInputInvalid, "no compact index client is configured")
	}
	if it.Ruby == nil || r.ruby == nil {
		return failedFailure(ReasonUpdateInputInvalid, "the plan has no record of the Bundler project")
	}
	r.noPartial = true
	if len(r.set.names) > worker.MaxBundlerPin {
		return &updateFailure{category: CategoryDeferred, reason: ReasonUpdatePackageLimit,
			detail: fmt.Sprintf("the update names %d gems, more than the %d one job takes", len(r.set.names), worker.MaxBundlerPin)}
	}
	lockPath := pathIn(it.Source.Directory, bundlerLockName)
	file, fail := u.rereadRecordedFile(ctx, it, lockPath)
	if fail != nil {
		return fail
	}
	origLock := file.Content
	lock, err := parseBundlerLock(origLock)
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return manualFailure(ue.Reason, "%s", ue.Detail)
		}
		return manualFailure(ReasonUnparsableSource, "%v", err)
	}
	targets, fail := r.bundlerTargetsOf(lock)
	if fail != nil {
		return fail
	}
	rt, ok := rubyRuntimeFor(it.Ruby.RubyVersion)
	if !ok {
		return manualFailure(ReasonRubyRuntimeUnavailable, "the runtime table has no Ruby runtime for %s, the series of Ruby %s", rubySeries(it.Ruby.RubyVersion), it.Ruby.RubyVersion)
	}
	sum, fail := r.bundlerRelease(ctx, lock, rt)
	if fail != nil {
		return fail
	}
	r.toolSpec = bundlerToolSpec(rt, lock)
	r.toolSpec.ExpectSHA256 = sum

	made, err := buildBundlerInputs(lock, targets)
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return manualFailure(ue.Reason, "%s", ue.Detail)
		}
		return manualFailure(ReasonDependencyFileUnusable, "%v", err)
	}
	files := made.files()
	pins := make([]worker.Package, len(targets))
	for i, t := range targets {
		pins[i] = worker.Package{Name: t.Name, From: t.From, Version: t.To}
	}
	steps := []worker.Step{
		{ID: stepBundlerPin, Op: worker.OpBundlerPin, Packages: pins},
		{ID: stepBundlerRelock, Op: worker.OpBundlerRelock},
	}
	inputs, fail := bundlerJobInputs(files, steps)
	if fail != nil {
		return fail
	}
	r.cargoRoles = map[string]string{}
	for _, f := range files {
		r.cargoRoles[f.path] = f.role
	}

	out, fail := r.exec(ctx, worker.ManagerBundler, inputs, steps, "update")
	if fail != nil {
		if fail.reason == ReasonUpdateStepFailed {
			// What Bundler printed is not kept: it comes from the container.
			fail.detail += "; the update was taking " + bundlerTargetsText(targets)
		}
		return fail
	}
	it.PostUpdateCheckExecuted = true
	for _, st := range steps {
		if fail := bundlerKeptInputs(files, "step "+st.ID, func(p string) ([]byte, bool) { return out.stepFile(st.ID, p) }); fail != nil {
			return fail
		}
	}
	if fail := bundlerKeptInputs(files, "the final tree", out.finalFile); fail != nil {
		return fail
	}
	newLock, _ := out.finalFile(bundlerLockName)

	chk := &bundlerChecker{index: u.cfg.GemIndex, run: r.ruby}
	checked, fail := chk.check(ctx, bundlerCheckInput{
		Before: lock, Inputs: made, Result: newLock, Targets: targets,
		Ruby: it.Ruby.RubyVersion, RubyGems: rt.RubyGems, CooldownDays: it.Ruby.CooldownDays, Now: u.now(),
	})
	if fail != nil {
		return fail
	}
	r.upd.Bundler = checked.Change
	r.bundlerLocks = [2]*bundlerLock{lock, checked.After}
	r.adopted, r.afterVersions = map[string]string{}, map[string][]string{}
	for _, k := range r.set.names {
		v := checked.After.gemVersion(k)
		r.adopted[k], r.afterVersions[k] = v, []string{v}
	}
	if fail := r.sourceCheck(ctx, map[string][]byte{bundlerLockName: origLock}, map[string][]byte{bundlerLockName: checked.Restored}); fail != nil {
		return fail
	}
	mode := file.Mode
	if mode == "" {
		mode = "100644"
	}
	r.bundlerArtifacts = []ArtifactFile{{Path: lockPath, SHA256: sha256Hex(checked.Restored), Size: int64(len(checked.Restored)), Mode: mode, Content: checked.Restored}}
	return nil
}

// gemVersion is the version of a gem the lockfile holds, "" when it holds none.
func (l *bundlerLock) gemVersion(name string) string {
	v, _ := l.gemVersionOf(name)
	return v
}
