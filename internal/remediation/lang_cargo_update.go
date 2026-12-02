package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// ReasonCargoRuntimeUnavailable: no Rust runtime of the runtime table has been
// run by an integration test on the platform the update jobs run on.
const ReasonCargoRuntimeUnavailable Reason = "cargo_runtime_unavailable"

// spendCargoLookup counts one request to the crates.io index against the
// registry lookups an update may make.
func (r *updateRun) spendCargoLookup() error {
	if r.lookups >= maxRegistryChecks {
		return errRegistryBudget
	}
	r.lookups++
	return nil
}

// cargoReplay serves the files of a unit that were read again and checked
// against the blobs the plan recorded, so that the workspace is read from
// exactly those bytes; a directory is listed on GitHub.
type cargoReplay struct {
	gh    GitHubReader
	files map[string][]byte
	blobs map[string]string
	modes map[string]string
}

func (c cargoReplay) ResolveBranch(ctx context.Context, repo, branch string) (string, error) {
	return c.gh.ResolveBranch(ctx, repo, branch)
}

func (c cargoReplay) ListDirectory(ctx context.Context, repo, sha, dir string) ([]github.Entry, error) {
	return c.gh.ListDirectory(ctx, repo, sha, dir)
}

// RootTree gives the tree of a commit's root when the reader under it can.
func (c cargoReplay) RootTree(ctx context.Context, repo, sha string) (string, error) {
	if rt, ok := c.gh.(rootTreeReader); ok {
		return rt.RootTree(ctx, repo, sha)
	}
	return "", errNoRootTree
}

func (c cargoReplay) ReadFile(_ context.Context, _, _, p string) (github.File, error) {
	content, ok := c.files[p]
	if !ok {
		return github.File{}, github.ErrNotFound
	}
	return github.File{Path: p, SHA: c.blobs[p], Content: content, Mode: c.modes[p]}, nil
}

// cargoWorkspace reads the workspace of the unit again, with the same code the
// plan used, from the files that were read again, and requires its packages to
// be the ones the plan recorded.
func (r *updateRun) cargoWorkspace(ctx context.Context, content map[string][]byte, mode map[string]string) (*cargoWorkspaceInfo, *updateFailure) {
	src := r.it.Source
	root := pathIn(src.Directory, "Cargo.toml")
	data, ok := content[root]
	if !ok {
		return nil, failedFailure(ReasonUpdateInputInvalid, "the plan does not record %s", root)
	}
	blobs := map[string]string{}
	for _, f := range src.Files {
		blobs[f.Path] = f.BlobSHA
	}
	// The configuration files the plan read are checked again: the same blob
	// is not enough, since what is accepted may differ between versions.
	var configPaths []string
	for p := range content {
		if cargoConfigFile(p) {
			configPaths = append(configPaths, p)
		}
	}
	sort.Strings(configPaths)
	var configs cargoConfigs
	for _, p := range configPaths {
		if err := configs.add(p, content[p]); err != nil {
			var ue *UnsupportedError
			if errors.As(err, &ue) {
				return nil, manualFailure(ue.Reason, "%s", ue.Detail)
			}
			return nil, manualFailure(ReasonUnparsableSource, "%v", err)
		}
	}
	replay := cargoReplay{gh: r.u.cfg.GitHub, files: content, blobs: blobs, modes: mode}
	// The unit reads into an item of its own, whose outcome, when it stops, is
	// the failure of this update.
	scratch := &LanguageItem{Source: SourceRecord{Repository: src.Repository, CommitSHA: src.CommitSHA, Directory: src.Directory}}
	rr := &run{p: &Planner{cfg: Config{GitHub: replay}}, ctx: ctx}
	cu := &cargoUnit{r: rr, it: scratch, u: &depUnit{repo: src.Repository, dir: src.Directory}, sha: src.CommitSHA}
	ws, ok := cu.loadWorkspace(data)
	if !ok {
		if scratch.Category == "" {
			return nil, failedFailure(ReasonUpdateInputInvalid, "the workspace of %s cannot be read", root)
		}
		return nil, &updateFailure{category: scratch.Category, reason: scratch.Reason, detail: scratch.Detail}
	}
	// The directories the members were found in are the ones the plan listed,
	// with the trees it saw.
	if !sameTrees(scratch.Source.Trees, src.Trees) {
		return nil, manualFailure(ReasonSourceChanged, "the directories the workspace members were found in are not the ones the plan was made from (%s, now %s)", cargoTreeList(src.Trees), cargoTreeList(scratch.Source.Trees))
	}
	rec := r.it.Cargo
	var now []CargoMember
	for _, m := range ws.members {
		now = append(now, CargoMember{Path: m.dir, Name: m.name, Version: m.version})
	}
	sort.Slice(now, func(i, j int) bool { return now[i].Path < now[j].Path })
	if !sameCargoMembers(now, rec.Members) {
		return nil, manualFailure(ReasonSourceChanged, "the packages of the workspace are not the ones the plan was made from (%s, now %s)", cargoMemberList(rec.Members), cargoMemberList(now))
	}
	return ws, nil
}

func cargoTreeList(ts []SourceTree) string {
	var s []string
	for _, t := range ts {
		s = append(s, t.Path+" "+t.SHA)
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}

func sameCargoMembers(a, b []CargoMember) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func cargoMemberList(ms []CargoMember) string {
	var s []string
	for _, m := range ms {
		s = append(s, m.Name+" "+m.Version+" in "+m.Path)
	}
	return strings.Join(s, ", ")
}

// cargoTree lists the directories of the commit the build targets are found
// in, each once.
type cargoTree struct {
	r       *updateRun
	ctx     context.Context
	listed  map[string][]github.Entry
	listing int
}

// ls lists a directory of the commit; one that is not there is empty.
func (t *cargoTree) ls(dir string) ([]github.Entry, *updateFailure) {
	if es, ok := t.listed[dir]; ok {
		return es, nil
	}
	if t.listing >= maxCargoFiles {
		return nil, manualFailure(ReasonWorkspaceUnsupported, "finding the build targets of the workspace needs more than %d directories to be listed", maxCargoFiles)
	}
	t.listing++
	src := t.r.it.Source
	es, err := t.r.u.cfg.GitHub.ListDirectory(t.ctx, src.Repository, src.CommitSHA, dir)
	switch {
	case errors.Is(err, github.ErrNotFound):
		es = nil
	case err != nil:
		return nil, readFailure(err, dir)
	}
	t.listed[dir] = es
	return es, nil
}

// cargoRegular reports whether the directory has a plain file of the name. An
// entry of that name that is not a plain file fails the update; one that is not
// there is not a failure.
func cargoRegular(dir string, es []github.Entry, name string) (bool, *updateFailure) {
	e, ok := byName(es, name)
	switch {
	case !ok:
		return false, nil
	case e.Type != github.EntryFile:
		return false, manualFailure(ReasonDependencyFileUnusable, "%s is a %s, and a file of the build is expected there", pathIn(dir, name), e.Type)
	}
	return true, nil
}

// discover adds the files of dir that Cargo takes for build targets: a *.rs
// file and the main.rs of a directory.
func (t *cargoTree) discover(dir string, into map[string]bool) *updateFailure {
	es, fail := t.ls(dir)
	if fail != nil {
		return fail
	}
	for _, e := range es {
		switch {
		case strings.HasSuffix(e.Name, ".rs"):
			if e.Type != github.EntryFile {
				return manualFailure(ReasonDependencyFileUnusable, "%s is a %s, and a file of the build is expected there", pathIn(dir, e.Name), e.Type)
			}
			into[pathIn(dir, e.Name)] = true
		case e.Type == github.EntryDir:
			sub := pathIn(dir, e.Name)
			ses, fail := t.ls(sub)
			if fail != nil {
				return fail
			}
			ok, fail := cargoRegular(sub, ses, "main.rs")
			if fail != nil {
				return fail
			}
			if ok {
				into[pathIn(sub, "main.rs")] = true
			}
		case e.Type == github.EntrySymlink || e.Type == github.EntrySubmodule:
			// What a link or a submodule holds is not known, so whether it is a
			// target is not either.
			return manualFailure(ReasonDependencyFileUnusable, "%s is a %s, and what is in it is not read", pathIn(dir, e.Name), e.Type)
		}
	}
	return nil
}

// packageTargets collects the paths in the tree of one package of the workspace
// that Cargo may build: the ones it finds by their place, and the ones the
// Cargo.toml names.
func (t *cargoTree) packageTargets(m *cargoManifest, data []byte, rootDir string, into map[string]bool) *updateFailure {
	paths, legacy, err := cargoNamedPaths(m.file, data)
	if err != nil {
		var ue *UnsupportedError
		if errors.As(err, &ue) {
			return manualFailure(ue.Reason, "%s", ue.Detail)
		}
		return manualFailure(ReasonCargoManifestUnsupported, "%v", err)
	}
	es, fail := t.ls(m.dir)
	if fail != nil {
		return fail
	}
	if ok, fail := cargoRegular(m.dir, es, "build.rs"); fail != nil {
		return fail
	} else if ok {
		into[pathIn(m.dir, "build.rs")] = true
	}
	for _, sub := range []string{"src", "examples", "tests", "benches"} {
		e, present := byName(es, sub)
		if !present {
			continue
		}
		if e.Type != github.EntryDir {
			return manualFailure(ReasonDependencyFileUnusable, "%s is a %s, and a directory of the build is expected there", pathIn(m.dir, sub), e.Type)
		}
		dir := pathIn(m.dir, sub)
		if sub != "src" {
			if fail := t.discover(dir, into); fail != nil {
				return fail
			}
			continue
		}
		ses, fail := t.ls(dir)
		if fail != nil {
			return fail
		}
		for _, name := range []string{"lib.rs", "main.rs"} {
			if ok, fail := cargoRegular(dir, ses, name); fail != nil {
				return fail
			} else if ok {
				into[pathIn(dir, name)] = true
			}
		}
		be, present := byName(ses, "bin")
		if !present {
			continue
		}
		if be.Type != github.EntryDir {
			return manualFailure(ReasonDependencyFileUnusable, "%s is a %s, and a directory of the build is expected there", pathIn(dir, "bin"), be.Type)
		}
		if fail := t.discover(pathIn(dir, "bin"), into); fail != nil {
			return fail
		}
	}
	if fail := t.legacyTargets(m, legacy, rootDir, into); fail != nil {
		return fail
	}

	for _, p := range paths {
		base, rest, ok := cargoTargetPath(m.dir, p)
		full := path.Join(base, rest)
		if !ok || !cargoPathInside(rootDir, base) || !cargoPathInside(rootDir, full) {
			return manualFailure(ReasonWorkspaceUnsupported, "%s names the build target %q, which is not a path inside the workspace in a form this version reads", m.file, p)
		}
		// Each directory on the way is listed and must be a directory, so
		// that no link or submodule stands between the package and the file.
		dir := base
		elems := strings.Split(rest, "/")
		for _, e := range elems[:len(elems)-1] {
			des, fail := t.ls(dir)
			if fail != nil {
				return fail
			}
			de, present := byName(des, e)
			switch {
			case !present:
				return manualFailure(ReasonDependencyFilesNotFound, "%s names the build target %s, and the commit has no such file", m.file, full)
			case de.Type != github.EntryDir:
				return manualFailure(ReasonDependencyFileUnusable, "%s is a %s, and a directory of the build is expected there", pathIn(dir, e), de.Type)
			}
			dir = pathIn(dir, e)
		}
		pes, fail := t.ls(path.Dir(full))
		if fail != nil {
			return fail
		}
		if _, present := byName(pes, path.Base(full)); !present {
			return manualFailure(ReasonDependencyFilesNotFound, "%s names the build target %s, and the commit has no such file", m.file, full)
		}
		if _, fail := cargoRegular(path.Dir(full), pes, path.Base(full)); fail != nil {
			return fail
		}
		into[full] = true
	}
	return nil
}

// cargoLegacy is a file in src where a target named without a path is looked
// for when the package is of the 2015 edition, and the files (relative to the
// package) any of which makes Cargo not look there: the target at its usual
// place, or, for a binary, a library.
type cargoLegacy struct {
	file   string
	unless []string
}

// legacyTargets adds the files at old places that a target of the package may
// be at: one that none of its unless files keeps Cargo from looking at, and
// that is a plain file with a path a job carries. Any other is left out and
// the update goes on; Cargo looks there only for some packages, and when it
// cannot find a target it needs, the update fails in the container.
func (t *cargoTree) legacyTargets(m *cargoManifest, legacy []cargoLegacy, rootDir string, into map[string]bool) *updateFailure {
	if len(legacy) == 0 {
		return nil
	}
	es, fail := t.ls(m.dir)
	if fail != nil {
		return fail
	}
	if e, present := byName(es, "src"); !present || e.Type != github.EntryDir {
		return nil
	}
	dir := pathIn(m.dir, "src")
	ses, fail := t.ls(dir)
	if fail != nil {
		return fail
	}
	for _, l := range legacy {
		skip := false
		for _, u := range l.unless {
			skip = skip || into[pathIn(m.dir, u)]
		}
		full := pathIn(dir, l.file)
		if e, present := byName(ses, l.file); !skip && present && e.Type == github.EntryFile && worker.ValidCargoInputPath(cargoRel(rootDir, full)) == nil {
			into[full] = true
		}
	}
	return nil
}

// cargoTargetPath splits the path a Cargo.toml in the directory dir gives a
// build target into the directory it starts from and the rest: a leading
// "./" is dropped and leading ".." elements climb from dir, and the rest must
// be plain names (no "", "." or ".."). ok is false for an absolute path, one
// with a backslash, one that climbs above the repository, or one of another
// form.
func cargoTargetPath(dir, p string) (base, rest string, ok bool) {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return "", "", false
	}
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	base = dir
	elems := strings.Split(p, "/")
	for len(elems) > 0 && elems[0] == ".." {
		if base == "." || base == "" {
			return "", "", false
		}
		base = path.Dir(base)
		elems = elems[1:]
	}
	if len(elems) == 0 {
		return "", "", false
	}
	for _, e := range elems {
		if e == "" || e == "." || e == ".." {
			return "", "", false
		}
	}
	return base, strings.Join(elems, "/"), true
}

// cargoAutoKeys are the keys of [package] that turn Cargo's finding of build
// targets by their place off. A package that sets them to false is handled
// with the same files as any other: Cargo still looks in those places for a
// target the manifest names without a path, and takes no other file there as
// a target, so an empty one changes nothing.
var cargoAutoKeys = []string{"autolib", "autobins", "autoexamples", "autotests", "autobenches"}

// cargoNamedPaths reads the paths a Cargo.toml gives its build targets: the
// path of [lib] and of each [[bin]], [[example]], [[test]] and [[bench]], and
// package.build when it is a path. legacy are the files in src that a target
// without a path is looked for in when the package is of the 2015 edition and
// the usual places do not hold it: <name>.rs for the library (named as the
// package, with "-" made "_", unless [lib] gives a name) and for each binary
// (looked for there only when the package has no library), and bench.rs for a
// [[bench]] named "bench". There are none when the package names an edition
// other than 2015; an edition it takes from the workspace is not read. A table
// that is not in a form Cargo reads is an error, and so is a key of
// cargoAutoKeys that is not a boolean.
func cargoNamedPaths(file string, data []byte) (paths []string, legacy []cargoLegacy, err error) {
	doc, err := parseTOML(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", file, err)
	}
	bad := func(what string) error {
		return unsupported(ReasonCargoManifestUnsupported, "%s has %s in a form that is not read by this version", file, what)
	}
	// one reads a target table, and gives the name it has when it has no
	// path.
	one := func(v any, what string) (string, error) {
		t, ok := v.(map[string]any)
		if !ok {
			return "", bad(what)
		}
		p, has := t["path"]
		if !has {
			name, _ := t["name"].(string)
			return name, nil
		}
		s, ok := p.(string)
		if !ok || s == "" {
			return "", bad(what + " with a path")
		}
		paths = append(paths, s)
		return "", nil
	}
	pkg, _ := doc["package"].(map[string]any)
	v, libTable := doc["lib"]
	if libTable {
		name, err := one(v, "[lib]")
		if err != nil {
			return nil, nil, err
		}
		if _, named := v.(map[string]any)["path"]; !named {
			if name == "" {
				name, _ = pkg["name"].(string)
				name = strings.ReplaceAll(name, "-", "_")
			}
			if name != "" {
				legacy = append(legacy, cargoLegacy{file: name + ".rs", unless: []string{"src/lib.rs"}})
			}
		}
	}
	for _, k := range []string{"bin", "example", "test", "bench"} {
		v, ok := doc[k]
		if !ok {
			continue
		}
		list, ok := v.([]any)
		if !ok {
			return nil, nil, bad("[[" + k + "]]")
		}
		for _, e := range list {
			name, err := one(e, "[["+k+"]]")
			if err != nil {
				return nil, nil, err
			}
			switch {
			case k == "bin" && name != "" && !libTable:
				// With a library, Cargo does not look at the old place of a
				// binary.
				unless := []string{"src/bin/" + name + ".rs", "src/bin/" + name + "/main.rs"}
				if pkgName, _ := pkg["name"].(string); name == pkgName {
					unless = append(unless, "src/main.rs")
				}
				if pkg["autolib"] != false {
					unless = append(unless, "src/lib.rs")
				}
				legacy = append(legacy, cargoLegacy{file: name + ".rs", unless: unless})
			case k == "bench" && name == "bench":
				legacy = append(legacy, cargoLegacy{file: "bench.rs", unless: []string{"benches/bench.rs", "benches/bench/main.rs"}})
			}
		}
	}
	if pkg != nil {
		for _, k := range cargoAutoKeys {
			switch pkg[k].(type) {
			case nil, bool:
			default:
				return nil, nil, bad("package." + k)
			}
		}
		switch b := pkg["build"].(type) {
		case nil, bool:
			// No build script, or the one build.rs names.
		case string:
			if b == "" {
				return nil, nil, bad("package.build")
			}
			paths = append(paths, b)
		default:
			return nil, nil, bad("package.build")
		}
	}
	if ed, ok := pkg["edition"].(string); ok && ed != "2015" {
		// The old places are of the 2015 edition only. An edition the
		// workspace gives is not read, and the files are given as above.
		legacy = nil
	}
	return paths, legacy, nil
}

// cargoBuildFiles collects the repository paths of the build targets of every
// package of the workspace, which the job is given as empty files.
func (r *updateRun) cargoBuildFiles(ctx context.Context, ws *cargoWorkspaceInfo, content map[string][]byte) (map[string]bool, *updateFailure) {
	t := &cargoTree{r: r, ctx: ctx, listed: map[string][]github.Entry{}}
	into := map[string]bool{}
	for _, m := range ws.members {
		data, ok := content[m.file]
		if !ok {
			return nil, failedFailure(ReasonUpdateInputInvalid, "the plan does not record %s", m.file)
		}
		if fail := t.packageTargets(m, data, r.it.Source.Directory, into); fail != nil {
			return nil, fail
		}
	}
	return into, nil
}

// cargoRel is a repository path relative to the directory of the unit.
func cargoRel(dir, p string) string {
	if dir == "." || dir == "" {
		return p
	}
	return strings.TrimPrefix(p, dir+"/")
}

// cargoTargets settles what each target is updated from and to: the crate of
// crates.io Cargo.lock holds at the target's installed version (other versions
// of the name, each of another series, are other crates), and the release the
// crates.io index lists for it (see selectCargoRelease). The index is read
// once for a name however many of its versions are targets.
func (r *updateRun) cargoTargets(ctx context.Context, lock *cargoLock) ([]worker.Package, []cargoCheckTarget, *updateFailure) {
	var pkgs []worker.Package
	var targets []cargoCheckTarget
	read := map[string][]CargoRelease{}
	r.cargoRels = read
	for _, k := range r.set.names {
		n := r.set.display[k]
		installed := r.it.Packages[r.set.byName[k][0]].Installed
		if lock.find(n, installed, cratesIOSource) < 0 {
			return nil, nil, failedFailure(ReasonUpdateInputInvalid, "Cargo.lock does not hold %s %s from crates.io, which the plan updates", n, installed)
		}
		rels, ok := read[n]
		if !ok {
			if err := r.spendCargoLookup(); err != nil {
				return nil, nil, lookupFailure(ctx, err, "the crates.io index entry of "+n)
			}
			var err error
			if rels, err = r.cargoIndex.versions(ctx, r.u.cfg.Cargo, n); err != nil {
				return nil, nil, lookupFailure(ctx, err, "the crates.io index entry of "+n)
			}
			read[n] = rels
		}
		rel, reason, detail := selectCargoRelease(rels, installed, r.set.target[k])
		if reason != "" {
			return nil, nil, pkgFailure(k, reason, "%s", detail)
		}
		if rel.Version == installed {
			return nil, nil, pkgFailure(k, ReasonCargoReleaseNotFound, "the release chosen for %s %s is the version it is at", n, installed)
		}
		pkgs = append(pkgs, worker.Package{Name: n, From: installed, Version: rel.Version})
		targets = append(targets, cargoCheckTarget{name: n, from: installed, to: rel.Version})
	}
	return pkgs, targets, nil
}

// cargoKeptInputs requires a tree the job returned to hold every file it was
// given, with each Cargo.toml as it was sent and each empty file still empty.
func cargoKeptInputs(files []cargoFile, where string, get func(string) ([]byte, bool)) *updateFailure {
	for _, f := range files {
		got, ok := get(f.path)
		switch {
		case !ok:
			return manualFailure(ReasonOutputFilesInvalid, "%s lacks %s", where, f.path)
		case f.role == worker.RoleManifest && !bytes.Equal(got, f.content):
			return manualFailure(ReasonManifestChanged, "the update changed %s (in %s)", f.path, where)
		case f.role == worker.RoleEmpty && len(got) != 0:
			return manualFailure(ReasonOutputFilesInvalid, "the update wrote to %s, a file it was given with no content (in %s)", f.path, where)
		}
	}
	return nil
}

// runCargo is the update of a Cargo workspace: the files the plan read are read
// again, a work container runs one cargo update of each target to an exact
// release the crates.io index lists, and the Cargo.lock it returns is checked
// here and scanned before and after. Only Cargo.lock may change.
func (r *updateRun) runCargo(ctx context.Context) *updateFailure {
	if r.u.cfg.Cargo == nil {
		return failedFailure(ReasonUpdateInputInvalid, "no crates.io index client is configured")
	}
	if r.it.Cargo == nil {
		return failedFailure(ReasonUpdateInputInvalid, "the plan has no record of the Cargo workspace")
	}
	r.noPartial = true
	if len(r.set.names) > worker.MaxPackages {
		return &updateFailure{category: CategoryDeferred, reason: ReasonUpdatePackageLimit,
			detail: fmt.Sprintf("the update names %d packages, more than the %d one job takes", len(r.set.names), worker.MaxPackages)}
	}
	content, mode, fail := r.readRecordedSources(ctx)
	if fail != nil {
		return fail
	}
	dir := r.it.Source.Directory
	lockPath := pathIn(dir, "Cargo.lock")
	origLock, ok := content[lockPath]
	if !ok {
		return failedFailure(ReasonUpdateInputInvalid, "the plan does not record %s", lockPath)
	}
	ws, fail := r.cargoWorkspace(ctx, content, mode)
	if fail != nil {
		return fail
	}
	lock, err := parseCargoLock(origLock)
	if err != nil {
		return manualFailure(ReasonDependencyFileUnusable, "%v", err)
	}
	if why := cargoLockMismatch(lock, ws); why != "" {
		return manualFailure(ReasonDependencyFileUnusable, "%s", why)
	}
	pkgs, targets, fail := r.cargoTargets(ctx, lock)
	if fail != nil {
		return fail
	}

	spec, ok := r.u.cargoRuntime()
	if !ok {
		return manualFailure(ReasonCargoRuntimeUnavailable, "no Rust runtime of the runtime table has been run on %s", r.u.cfg.Platform)
	}
	r.toolSpec = ToolSpec{Manager: ManagerCargo, Runtime: spec.ID}

	empties, fail := r.cargoBuildFiles(ctx, ws, content)
	if fail != nil {
		return fail
	}
	files := []cargoFile{{path: "Cargo.lock", role: worker.RoleLockfile, content: origLock}}
	seen := map[string]bool{}
	for _, m := range ws.members {
		rel := cargoRel(dir, m.file)
		seen[rel] = true
		files = append(files, cargoFile{path: rel, role: worker.RoleManifest, content: content[m.file]})
	}
	if rootRel := "Cargo.toml"; !seen[rootRel] {
		files = append(files, cargoFile{path: rootRel, role: worker.RoleManifest, content: content[pathIn(dir, "Cargo.toml")]})
	}
	for p := range empties {
		files = append(files, cargoFile{path: cargoRel(dir, p), role: worker.RoleEmpty})
	}
	inputs, fail := cargoInputs(files)
	if fail != nil {
		return fail
	}
	r.cargoRoles = map[string]string{}
	for _, f := range files {
		r.cargoRoles[f.path] = f.role
	}

	job := &cargoJob{files: files, inputs: inputs, origLock: origLock, lock: lock, ws: ws, lockPath: lockPath, mode: mode[lockPath]}
	// A candidate whose version has build metadata cannot be named to cargo
	// update in any way; it is left out, and the others go on.
	// A held candidate whose version has build metadata is left out by the
	// dependents run, with what holds it back (its way includes itself).
	deps, fail := r.cargoDependentsOf(ctx, job, targets, r.set.names)
	if fail != nil {
		return fail
	}
	unnamed := map[string]updateFailureDetail{}
	for i, t := range targets {
		if _, held := deps.heldKey(r.set.names[i]); held {
			continue
		}
		if strings.Contains(t.from, "+") {
			unnamed[r.set.names[i]] = updateFailureDetail{ReasonUpdateInputInvalid, fmt.Sprintf("%s %s has build metadata, which cargo update cannot be given", t.name, t.from)}
		}
	}
	if deps == nil {
		return r.cargoPreciseOnly(ctx, job, pkgs, targets, unnamed, "update")
	}
	fail = r.cargoDependents(ctx, job, pkgs, targets, deps, unnamed)
	r.upd.CargoDependents = r.depRec
	return fail
}

// cargoJob is what every job of a Cargo update starts from: the files it
// carries (as the repository has them), the original Cargo.lock as read and
// parsed, the workspace, and where Cargo.lock is.
type cargoJob struct {
	files    []cargoFile
	inputs   map[string][]byte
	origLock []byte
	lock     *cargoLock
	ws       *cargoWorkspaceInfo
	lockPath string
	mode     string
}

// cargoPrecise is the update in which each target is taken by its own cargo
// update to the exact release chosen for it.
func (r *updateRun) cargoPrecise(ctx context.Context, job *cargoJob, pkgs []worker.Package, targets []cargoCheckTarget, role string) *updateFailure {
	for i, p := range pkgs {
		if strings.Contains(p.Version, "+") {
			return pkgFailure(r.set.names[i], ReasonCargoReleaseNotFound, "the release %s of %s has build metadata, which an update to an exact version does not name", p.Version, p.Name)
		}
	}
	files, inputs, origLock, lock, ws, lockPath := job.files, job.inputs, job.origLock, job.lock, job.ws, job.lockPath
	mode := map[string]string{lockPath: job.mode}
	steps := make([]worker.Step, len(pkgs))
	for i, p := range pkgs {
		id := stepUpdate
		if i > 0 {
			id = fmt.Sprintf("%s-%d", stepUpdate, i+1)
		}
		steps[i] = worker.Step{ID: id, Op: worker.OpCargoUpdate, Packages: []worker.Package{p}}
	}
	out, fail := r.exec(ctx, worker.ManagerCargo, inputs, steps, role)
	if fail != nil {
		return fail
	}
	r.it.PostUpdateCheckExecuted = true

	// The copies each step collected are checked as well as the final tree:
	// what the container says of a step is not trusted, and a Cargo.toml it
	// changed and then put back is still a change the update made.
	for _, st := range steps {
		if fail := cargoKeptInputs(files, "step "+st.ID, func(p string) ([]byte, bool) { return out.stepFile(st.ID, p) }); fail != nil {
			return fail
		}
	}
	if fail := cargoKeptInputs(files, "the final tree", out.finalFile); fail != nil {
		return fail
	}
	newLock, _ := out.finalFile("Cargo.lock")
	if bytes.Equal(newLock, origLock) {
		f := manualFailure(ReasonTargetNotUpdated, "the update left Cargo.lock unchanged")
		f.lockUnchanged = true
		return f
	}
	chk := &cargoChecker{index: r.u.cfg.Cargo, bytes: &r.cargoIndex, known: r.cargoRels, spend: func() *updateFailure {
		if err := r.spendCargoLookup(); err != nil {
			return lookupFailure(ctx, err, "the crates.io index")
		}
		return nil
	}}
	ch, fail := chk.check(ctx, cargoCheckInput{before: origLock, after: newLock, members: ws.members, targets: targets, record: *r.it.Cargo})
	if fail != nil {
		return fail
	}
	after, err := parseCargoLock(newLock)
	if err != nil {
		return manualFailure(ReasonOutputFilesInvalid, "the updated Cargo.lock cannot be read: %v", err)
	}
	r.upd.Cargo = ch
	r.cargoLocks = [2]*cargoLock{lock, after}
	// The check made each target the one crate of its series at its target
	// version; that is the version the update adopted for it.
	r.adopted, r.afterVersions = map[string]string{}, map[string][]string{}
	for i, k := range r.set.names {
		t := targets[i]
		if after.find(t.name, t.to, cratesIOSource) < 0 {
			return manualFailure(ReasonTargetRemoved, "the updated Cargo.lock does not hold %s %s", t.name, t.to)
		}
		r.adopted[k], r.afterVersions[k] = t.to, []string{t.to}
	}
	if !r.depSkipScan {
		if fail := r.sourceCheck(ctx, map[string][]byte{"Cargo.lock": origLock}, map[string][]byte{"Cargo.lock": newLock}); fail != nil {
			return fail
		}
	}
	m := mode[lockPath]
	if m == "" {
		m = "100644"
	}
	r.cargoArtifacts = []ArtifactFile{{Path: lockPath, SHA256: sha256Hex(newLock), Size: int64(len(newLock)), Mode: m, Content: newLock}}
	return nil
}
