package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// --- a fake work container that returns a lock ---

// work is the fake work container of the flow.
func (f *phpFlow) work() *fakeWork { return f.cfg.Work.(*fakeWork) }

const (
	flowLockPath = "ex/app/svc/composer.lock"
	flowJSONPath = "ex/app/svc/composer.json"
)

// fillFields gives every release of the fake Packagist the fields a real
// metadata file has, so that the entries of a lock can be written from them.
func (f *phpFlow) fillFields() {
	f.t.Helper()
	for _, m := range f.idx.metas {
		for i := range m.Releases {
			r := &m.Releases[i]
			if r.fields != nil {
				continue
			}
			v, _ := parseComposerVersion(r.Version)
			put := func(k string, val any) {
				b, err := json.Marshal(val)
				if err != nil {
					f.t.Fatal(err)
				}
				r.fields[k] = b
			}
			r.fields = map[string]json.RawMessage{}
			put("name", m.Name)
			put("version", r.Version)
			put("version_normalized", v.String())
			put("type", r.Type)
			for k, links := range map[string][]composerLink{"require": r.Require, "conflict": r.Conflict, "replace": r.Replace, "provide": r.Provide} {
				if len(links) == 0 {
					continue
				}
				o := map[string]string{}
				for _, l := range links {
					o[l.Name] = l.Constraint
				}
				put(k, o)
			}
			if r.PublishedOK {
				put("published-time", r.Published.Format(time.RFC3339))
			}
		}
	}
}

// entryText is the entry of the lock for a release of the fake Packagist, as
// Composer writes it.
func (f *phpFlow) entryText(name, version string) string {
	f.t.Helper()
	f.fillFields()
	rel, ok := f.idx.metas[name].release(version)
	if !ok {
		f.t.Fatalf("Packagist lists no %s %s", name, version)
	}
	b, err := json.Marshal(lockFieldsOf(f.t, rel, f.idx.root.NotifyBatch))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(b)
}

// updatedLock is the original lock with the entries of the packages given
// replaced by those of the versions, and the platform-overrides the job
// gives the container to write.
func (f *phpFlow) updatedLock(moves map[string]string) string {
	f.t.Helper()
	orig := f.gh.files[flowLockPath]
	lock, err := parseComposerLock([]byte(orig))
	if err != nil {
		f.t.Fatal(err)
	}
	type cut struct {
		start, end int
		text       string
	}
	var cuts []cut
	for name, version := range moves {
		p := lock.pkg(name)
		if p == nil {
			f.t.Fatalf("the lock has no %s", name)
		}
		cuts = append(cuts, cut{p.Raw.Start, p.Raw.End, f.entryText(name, version)})
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].start > cuts[j].start })
	for _, c := range cuts {
		orig = orig[:c.start] + c.text + orig[c.end:]
	}
	return strings.Replace(orig, `"plugin-api-version"`, `"platform-overrides":{"php":"`+f.item.Composer.PHPVersion+`"},"plugin-api-version"`, 1)
}

// containerReturns makes the fake container return the lock with the
// packages at the versions; outcome changes what else it does.
func (f *phpFlow) containerReturns(moves map[string]string, outcome func(o *fakeOutcome)) {
	f.t.Helper()
	lock := f.updatedLock(moves)
	f.work().script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		o := fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {composerLockName: []byte(lock)}}}
		if outcome != nil {
			outcome(&o)
		}
		return o
	}
}

// newComposerUpdateFlow is the project of a/a (fixed in 1.0.2) with a
// container that returns it updated.
func newComposerUpdateFlow(t *testing.T, mutate func(p *phpProject, extra map[string][]PackagistRelease)) *phpFlow {
	t.Helper()
	f := newAFlow(t, mutate)
	f.containerReturns(map[string]string{"a/a": "1.0.2"}, nil)
	return f
}

func (f *phpFlow) wantManual(it LanguageItem, reason Reason, detail string) {
	f.t.Helper()
	if it.Category != CategoryManual || it.Reason != reason || !strings.Contains(it.Detail, detail) {
		f.t.Fatalf("item = %s %s (%s), want manual %s about %q", it.Category, it.Reason, it.Detail, reason, detail)
	}
	if len(it.Artifacts) != 0 {
		f.t.Errorf("a refused update kept %d files", len(it.Artifacts))
	}
	if p := f.pkg(it, "a/a"); p.Action != ActionManual || p.AdoptedVersion != "" {
		f.t.Errorf("a/a = %s adopted %q", p.Action, p.AdoptedVersion)
	}
}

// --- the update that is right ---

func TestComposerUpdateSucceeds(t *testing.T) {
	f := newComposerUpdateFlow(t, nil)
	it := f.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	work := f.work()
	if work.calls != 1 {
		t.Fatalf("%d containers ran", work.calls)
	}

	// The file of the pull request is the original with the entry of a/a
	// taken from Packagist's release, at the path of the plan's lock.
	if len(it.Artifacts) != 1 {
		t.Fatalf("artifacts = %+v", it.Artifacts)
	}
	a := it.Artifacts[0]
	if a.Path != "svc/composer.lock" || a.Mode != "100644" || a.SHA256 != sha256Hex(a.Content) || a.Size != int64(len(a.Content)) {
		t.Errorf("artifact = %s %s %s %d", a.Path, a.Mode, a.SHA256, a.Size)
	}
	orig := f.gh.files[flowLockPath]
	got, err := parseComposerLock(a.Content)
	if err != nil {
		t.Fatalf("the artifact is not a lock: %v", err)
	}
	was, _ := parseComposerLock([]byte(orig))
	if got.pkg("a/a").Version != "1.0.2" || got.pkg("b/b").Version != "1.2.0" || len(got.Packages) != len(was.Packages) {
		t.Errorf("a/a at %s", got.pkg("a/a").Version)
	}
	if string(a.Content[got.pkg("a/a").Raw.Start:got.pkg("a/a").Raw.End]) != f.entryText("a/a", "1.0.2") {
		t.Errorf("the entry of a/a is not Packagist's: %s", a.Content[got.pkg("a/a").Raw.Start:got.pkg("a/a").Raw.End])
	}
	for _, name := range []string{"b/b", "l/lib", "t/test"} {
		w, g := was.pkg(name), got.pkg(name)
		if orig[w.Raw.Start:w.Raw.End] != string(a.Content[g.Raw.Start:g.Raw.End]) {
			t.Errorf("the entry of %s is not the original's", name)
		}
	}
	if strings.Contains(string(a.Content), "platform-overrides") || strings.Contains(string(a.Content), "version_normalized") {
		t.Errorf("what the container wrote beyond the entry is in the lock: %s", a.Content)
	}
	if got.ContentHash != was.ContentHash {
		t.Errorf("content-hash = %s", got.ContentHash)
	}

	p := f.pkg(it, "a/a")
	if p.Action != ActionUpdate || p.AdoptedVersion != "1.0.2" || p.Reason != ReasonUpdateVerified {
		t.Errorf("a/a = %+v", p)
	}

	// What the update records.
	u := it.Update
	if u == nil || u.Composer == nil || len(u.Composer.Targets) != 1 || u.Composer.Targets[0] != (ComposerPackageChange{"a/a", "1.0.0", "1.0.2"}) || len(u.Composer.Others) != 0 {
		t.Fatalf("update = %+v", u)
	}
	if u.Runtime == nil || u.Runtime.ID != "composer2" || u.Runtime.PHP == "" || u.Runtime.ComposerPluginAPI == "" || u.Runtime.Digest == "" || u.Runtime.Platform != "linux/amd64" {
		t.Errorf("runtime = %+v", u.Runtime)
	}
	if u.Tool != nil {
		t.Errorf("tool = %+v", u.Tool)
	}
	if len(u.Steps) != 1 || u.Steps[0].ID != stepUpdate || u.Steps[0].Op != string(worker.OpComposerUpdate) {
		t.Errorf("steps = %+v", u.Steps)
	}
	if !it.UpdateExecuted || !it.PostUpdateCheckExecuted {
		t.Errorf("executed = %v %v", it.UpdateExecuted, it.PostUpdateCheckExecuted)
	}

	// The scans were of lockfiles of names and versions, and the record holds
	// both the hashes of those and of the files of the repository.
	sc := it.SourceCheck
	if sc == nil || !sc.Passed || sc.Counts != [3]int{1, 0, 0} {
		t.Fatalf("source check = %+v", sc)
	}
	if len(sc.Before) != 1 || sc.Before[0].Path != composerLockName || len(sc.After) != 1 || sc.After[0].Path != composerLockName || sc.Before[0].SHA256 == sc.After[0].SHA256 {
		t.Errorf("scanned = %+v %+v", sc.Before, sc.After)
	}
	if len(sc.SourceBefore) != 1 || sc.SourceBefore[0] != (HashedFile{composerLockName, sha256Hex([]byte(orig))}) {
		t.Errorf("source before = %+v", sc.SourceBefore)
	}
	if len(sc.SourceAfter) != 1 || sc.SourceAfter[0] != (HashedFile{composerLockName, sha256Hex(a.Content)}) {
		t.Errorf("source after = %+v", sc.SourceAfter)
	}
	if sc.CommitSHA != f.item.Source.CommitSHA {
		t.Errorf("commit = %s", sc.CommitSHA)
	}
	// The last two scans are the lockfiles of names and versions of the two
	// locks, with every package of them and nothing else.
	n := len(f.runs)
	if got := strings.Join(f.runs[n-2], ","); got != "a/a 1.0.0,b/b 1.2.0,l/lib v2.1.0,t/test 1.0.0" {
		t.Errorf("scan before = %s", got)
	}
	if got := strings.Join(f.runs[n-1], ","); got != "a/a 1.0.2,b/b 1.2.0,l/lib v2.1.0,t/test 1.0.0" {
		t.Errorf("scan after = %s", got)
	}
	for _, o := range f.fs.opts[len(f.fs.opts)-2:] {
		if !o.ReadLog {
			t.Errorf("a scan did not read the log: %+v", o)
		}
	}
}

func TestComposerUpdateJob(t *testing.T) {
	f := newComposerUpdateFlow(t, nil)
	if it := f.run(); it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	work := f.work()
	job, src := work.jobs[0], work.srcs[0]
	if job.Manager != worker.ManagerComposer || job.Runtime.ID != "composer2" || job.Tool != nil {
		t.Errorf("job = %+v", job)
	}
	if len(job.Steps) != 1 || job.Steps[0].ID != stepUpdate || job.Steps[0].Op != worker.OpComposerUpdate || len(job.Steps[0].Packages) != 1 ||
		job.Steps[0].Packages[0] != (worker.Package{Name: "a/a", Version: "1.0.2"}) {
		t.Errorf("steps = %+v", job.Steps)
	}
	// The two files, each with its role and the hash of the bytes.
	if len(job.Inputs) != 2 || job.Inputs[0].Path != composerManifestName || job.Inputs[0].Role != worker.RoleManifest || job.Inputs[1].Path != composerLockName || job.Inputs[1].Role != worker.RoleLockfile {
		t.Fatalf("inputs = %+v", job.Inputs)
	}
	for _, in := range job.Inputs {
		if c := src[in.Path]; in.SHA256 != sha256Hex(c) || in.Size != int64(len(c)) {
			t.Errorf("input %s = %+v", in.Path, in)
		}
	}
	if len(job.Outputs) != 2 || job.Outputs[0] != composerManifestName || job.Outputs[1] != composerLockName {
		t.Errorf("outputs = %v", job.Outputs)
	}
	// The lock is the original's bytes; composer.json is the one this program
	// writes, not the project's.
	if string(src[composerLockName]) != f.gh.files[flowLockPath] {
		t.Errorf("the lock the container was given is not the original")
	}
	man, err := parseComposerManifest([]byte(f.gh.files[flowJSONPath]))
	if err != nil {
		t.Fatal(err)
	}
	want, err := composerJobManifest(man, "8.3.12", 0)
	if err != nil {
		t.Fatal(err)
	}
	if string(src[composerManifestName]) != string(want) || string(src[composerManifestName]) == f.gh.files[flowJSONPath] {
		t.Errorf("composer.json = %s", src[composerManifestName])
	}
	if len(src) != 2 {
		t.Errorf("the container was given %d files", len(src))
	}
}

func TestComposerUpdateWithADependencyThatMoves(t *testing.T) {
	f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
		extra["b/b"] = []PackagistRelease{prel("1.2.1")}
	})
	f.containerReturns(map[string]string{"a/a": "1.0.2", "b/b": "1.2.1"}, nil)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	u := it.Update.Composer
	if len(u.Targets) != 1 || len(u.Others) != 1 || u.Others[0] != (ComposerPackageChange{"b/b", "1.2.0", "1.2.1"}) {
		t.Errorf("composer = %+v", u)
	}
	// The packages that moved are scanned at their new versions.
	if got := strings.Join(f.runs[len(f.runs)-1], ","); !strings.Contains(got, "b/b 1.2.1") {
		t.Errorf("scan after = %s", got)
	}
}

// A Composer update that passed its checks is a unit of the pull request
// stage: it changes composer.lock only, and its record names the lock that was
// checked.
func TestComposerUpdateCandidateIsMadeIntoAPullRequestUnit(t *testing.T) {
	f := newComposerUpdateFlow(t, nil)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	u := buildLanguageUnit(&it, 0)
	if u.manual || u.path != it.Artifacts[0].Path || u.lang == nil || u.lang.record == nil {
		t.Fatalf("unit = manual %v %s (%s), path %q", u.manual, u.manualReason, u.manualDetail, u.path)
	}
	if rec := u.lang.record; rec.Manager != "composer" || rec.LockSHA256 != it.Artifacts[0].SHA256 || len(rec.Packages) != 1 || rec.Packages[0].Name != "a/a" || rec.Packages[0].Adopted != "1.0.2" {
		t.Errorf("record = %+v", rec)
	}
}

// --- what the container does wrong ---

func TestComposerUpdateStepFailed(t *testing.T) {
	f := newComposerUpdateFlow(t, nil)
	f.work().script = func(int, worker.Job, map[string][]byte) fakeOutcome {
		return fakeOutcome{failStep: stepUpdate, stderr: map[string]string{stepUpdate: "Your requirements could not be resolved: SECRET-FROM-THE-CONTAINER"}}
	}
	it := f.run()
	f.wantManual(it, ReasonUpdateStepFailed, "the update was taking a/a 1.0.0 to 1.0.2")
	if !strings.Contains(it.Detail, "exited with") {
		t.Errorf("detail = %s", it.Detail)
	}
	// What the container printed is not kept.
	if all := it.Detail + " " + f.pkg(it, "a/a").Detail; strings.Contains(all, "SECRET-FROM-THE-CONTAINER") || strings.Contains(all, "could not be resolved") {
		t.Errorf("text of the container is in %q", all)
	}
	if it.PostUpdateCheckExecuted {
		t.Error("the check ran after a failed step")
	}
}

func TestComposerUpdateFilesTheContainerChanged(t *testing.T) {
	t.Run("composer.json changed", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		lock := f.updatedLock(map[string]string{"a/a": "1.0.2"})
		f.work().script = func(_ int, _ worker.Job, src map[string][]byte) fakeOutcome {
			return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {composerLockName: []byte(lock), composerManifestName: append(append([]byte(nil), src[composerManifestName]...), ' ')}}}
		}
		it := f.run()
		if it.Category == CategoryPRCandidate || len(it.Artifacts) != 0 {
			t.Fatalf("item = %s %s (%s) with %d files", it.Category, it.Reason, it.Detail, len(it.Artifacts))
		}
		if !strings.Contains(it.Detail, composerManifestName) {
			t.Errorf("detail = %s", it.Detail)
		}
	})
	t.Run("a file is missing from the result", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		f.containerReturns(map[string]string{"a/a": "1.0.2"}, func(o *fakeOutcome) {
			o.mangle = func(files map[string][]byte) { delete(files, worker.FinalDir+"/"+composerLockName) }
		})
		it := f.run()
		if it.Category == CategoryPRCandidate || len(it.Artifacts) != 0 {
			t.Fatalf("item = %s %s (%s) with %d files", it.Category, it.Reason, it.Detail, len(it.Artifacts))
		}
	})
	t.Run("a lock that is not JSON", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		f.work().script = func(int, worker.Job, map[string][]byte) fakeOutcome {
			return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {composerLockName: []byte("not json")}}}
		}
		it := f.run()
		f.wantManual(it, ReasonOutputFilesInvalid, "cannot be read")
	})
	t.Run("a lock that is not changed", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		f.containerReturns(map[string]string{"a/a": "1.0.0"}, nil)
		it := f.run()
		f.wantManual(it, ReasonTargetNotUpdated, "left the packages")
	})
	t.Run("a package that is not at its target", func(t *testing.T) {
		f := newComposerUpdateFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {})
		f.containerReturns(map[string]string{"a/a": "1.0.1"}, nil)
		it := f.run()
		f.wantManual(it, ReasonTargetNotUpdated, "a/a is at 1.0.1")
	})
	t.Run("an entry that is not Packagist's", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		lock := strings.Replace(f.updatedLock(map[string]string{"a/a": "1.0.2"}), `"notification-url":"/downloads/"`, `"notification-url":"https://evil.example/"`, 1)
		f.work().script = func(int, worker.Job, map[string][]byte) fakeOutcome {
			return fakeOutcome{edit: map[string]map[string][]byte{stepUpdate: {composerLockName: []byte(lock)}}}
		}
		it := f.run()
		f.wantManual(it, ReasonDistributionMismatch, "not the one Packagist leads to")
	})
}

func TestComposerUpdateNeedsARuntimeTestedOnThePlatform(t *testing.T) {
	f := newComposerUpdateFlow(t, nil)
	f.cfg.Platform = "linux/s390x"
	it := f.run()
	f.wantManual(it, ReasonComposerRuntimeUnavailable, "no Composer image")
	if f.work().calls != 0 {
		t.Errorf("%d containers ran", f.work().calls)
	}
}

func TestComposerUpdateOfMoreThanOneJobTakes(t *testing.T) {
	f := newAFlow(t, nil)
	up := f.updater()
	set := &updateSet{}
	for i := 0; i <= worker.MaxComposerUpdate; i++ {
		set.names = append(set.names, "v/p"+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	it := f.item
	r := &updateRun{u: up, it: &it, set: *set, upd: &LanguageUpdate{}, composer: &composerRun{st: &composerState{}}}
	fail := r.runComposerUpdate(context.Background())
	if fail == nil || fail.category != CategoryDeferred || fail.reason != ReasonUpdatePackageLimit || !strings.Contains(fail.detail, "65 packages") {
		t.Errorf("failure = %+v", fail)
	}
	if f.work().calls != 0 {
		t.Errorf("%d containers ran", f.work().calls)
	}
}

func TestComposerUpdateOfATargetWhoseEntryIsNotPackagists(t *testing.T) {
	// The lock's entry of the target points elsewhere than Packagist: the item
	// is left to a person before a container is started.
	f := newComposerUpdateFlow(t, nil)
	f.idx.metas["a/a"].Releases[0].Source = &composerSource{"git", "https://git.example/a.git", "abc"}
	it := f.run()
	if it.Category != CategoryManual || it.Reason != ReasonComposerPackageNotFromPackagist || len(it.Artifacts) != 0 {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	wantComposerPkgManual(t, f.pkg(it, "a/a"), ReasonComposerPackageNotFromPackagist, "not the release Packagist lists")
	if f.work().calls != 0 {
		t.Errorf("%d containers ran", f.work().calls)
	}
}

func TestComposerUpdateWithoutAPackagistClientOrRecord(t *testing.T) {
	f := newComposerUpdateFlow(t, nil)
	up := f.updater()
	it := f.item
	r := &updateRun{u: up, it: &it, set: updateSet{}, upd: &LanguageUpdate{}, composer: &composerRun{}}
	if fail := r.runComposerUpdate(context.Background()); fail == nil || fail.reason != ReasonUpdateInputInvalid || !strings.Contains(fail.detail, "no record of the Composer project") {
		t.Errorf("failure = %+v", fail)
	}
	it.Composer = nil
	if fail := r.runComposerUpdate(context.Background()); fail == nil || fail.reason != ReasonUpdateInputInvalid {
		t.Errorf("failure = %+v", fail)
	}
}

// --- the scans ---

func TestComposerUpdateScans(t *testing.T) {
	t.Run("a package missing from a scan", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		inner := f.fs.fn
		f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
			s, err := inner(n, files)
			// The scans of the update are the ones of composer.lock itself.
			if _, ok := files[composerLockName]; ok {
				for i := range s.Report.Packages {
					s.Report.Packages[i].Packages = s.Report.Packages[i].Packages[1:]
				}
			}
			return s, err
		}
		it := f.run()
		if it.Category != CategoryNotComparable || it.Reason != ReasonSourceScanIncomplete || !strings.Contains(it.Detail, "does not list a/a at 1.0.0") {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		if len(it.Artifacts) != 0 {
			t.Error("a file was kept")
		}
	})
	t.Run("a warning in the log", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		inner := f.fs.fn
		f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
			s, err := inner(n, files)
			if _, ok := files[composerLockName]; ok {
				s.Warned = true
			}
			return s, err
		}
		it := f.run()
		if it.Category != CategoryNotComparable || it.Reason != ReasonSourceScanIncomplete {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a log that was not read", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		inner := f.fs.fn
		f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
			s, err := inner(n, files)
			if _, ok := files[composerLockName]; ok {
				s.LogRead = false
			}
			return s, err
		}
		if it := f.run(); it.Category != CategoryNotComparable || it.Reason != ReasonSourceScanIncomplete {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	// The scans of the search for a target are of one package each; the ones
	// of the update are of composer.lock, which these change.
	updateScan := func(f *phpFlow, change func(s *scanner.FSScan)) {
		inner := f.fs.fn
		f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
			s, err := inner(n, files)
			if _, ok := files[composerLockName]; ok {
				change(&s)
			}
			return s, err
		}
	}
	t.Run("a vulnerability of a target still reported", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		updateScan(f, func(s *scanner.FSScan) {
			for _, rp := range s.Report.Packages {
				for _, p := range rp.Packages {
					if p.Name == "a/a" && p.Version == "1.0.2" {
						s.Report.Findings = append(s.Report.Findings, scanner.Finding{Class: inventory.ClassLang, Type: typeComposer, Target: rp.Target, Package: "a/a", InstalledVer: "1.0.2", VulnID: "CVE-A", Status: scanner.StatusFixed, Severity: scanner.SeverityHigh})
					}
				}
			}
		})
		it := f.run()
		f.wantManual(it, ReasonSourceTargetStillDetected, "still reports CVE-A for a/a 1.0.2")
		if it.SourceCheck == nil {
			t.Error("no record of the check")
		}
	})
	t.Run("a vulnerability of a target not reported before", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		updateScan(f, func(s *scanner.FSScan) { s.Report.Findings = nil })
		it := f.run()
		f.wantManual(it, ReasonSourceTargetNotDetectedBefore, "does not report CVE-A for a/a 1.0.0")
	})
	t.Run("a new finding for a package that moved", func(t *testing.T) {
		f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
			extra["b/b"] = []PackagistRelease{prel("1.2.1")}
		})
		f.vulns["b/b 1.2.1"] = []string{"CVE-NEW"}
		f.containerReturns(map[string]string{"a/a": "1.0.2", "b/b": "1.2.1"}, nil)
		it := f.run()
		if it.Category == CategoryPRCandidate || len(it.Artifacts) != 0 {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		if it.SourceCheck == nil || len(it.SourceCheck.Introduced) == 0 {
			t.Errorf("source check = %+v", it.SourceCheck)
		}
	})
	t.Run("a scan that fails", func(t *testing.T) {
		f := newComposerUpdateFlow(t, nil)
		inner := f.fs.fn
		f.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
			if _, ok := files[composerLockName]; ok {
				return scanner.FSScan{}, errors.New("trivy crashed")
			}
			return inner(n, files)
		}
		if it := f.run(); it.Category != CategoryFailed || it.Reason != ReasonSourceScanFailed {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("versions at a branch are not scanned", func(t *testing.T) {
		f := newComposerUpdateFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
			p.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0", "z/z", "dev-main"), req("t/test", "*"))
			p.pkgs = append(p.pkgs, cp("z/z", "dev-main"))
		})
		it := f.run()
		if it.Category != CategoryPRCandidate {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		for _, run := range f.runs[len(f.runs)-2:] {
			if strings.Contains(strings.Join(run, ","), "z/z") {
				t.Errorf("the branch was scanned: %v", run)
			}
		}
	})
}

// --- the cooldown period ---

func TestComposerUpdateCooldownFromTheCheck(t *testing.T) {
	// a/a 1.0.2 is old enough; the container also moves b/b to a release that
	// is too young for the project's cooldown period.
	f := newAFlow(t, func(p *phpProject, extra map[string][]PackagistRelease) {
		p.manifest = composerJSONText("me/app", req("php", ">=8.1", "a/a", "^1.0", "l/lib", "^2.0"), req("t/test", "*"), `"config":{"policy":{"cooldown":{"period":"3 days"}}}`)
		old := func(v string) PackagistRelease {
			r := prel(v, "php", ">=8.0", "b/b", "^1.0")
			r.Published = phpNow.Add(-90 * 24 * time.Hour)
			return r
		}
		extra["a/a"] = []PackagistRelease{old("1.0.1"), old("1.0.2")}
		young := prel("1.2.1")
		young.Published = phpNow.Add(-24 * time.Hour)
		extra["b/b"] = []PackagistRelease{young}
	})
	f.containerReturns(map[string]string{"a/a": "1.0.2", "b/b": "1.2.1"}, nil)
	it := f.run()
	retry := phpNow.Add(-24 * time.Hour).Add(3 * 24 * time.Hour)
	if it.Category != CategoryDeferred || it.Reason != ReasonReleaseTooNew || it.RetryAfter == nil || !it.RetryAfter.Equal(retry) {
		t.Fatalf("item = %s %s (%s) retry %v, want %v", it.Category, it.Reason, it.Detail, it.RetryAfter, retry)
	}
	if !strings.Contains(it.Detail, "b/b 1.2.1") || len(it.Artifacts) != 0 {
		t.Errorf("detail = %s, %d files", it.Detail, len(it.Artifacts))
	}
	if w := it.waitIntent; w == nil || w.Kind != releaseAgeWait || !w.RetryAfter.Equal(retry) {
		t.Errorf("intent = %+v", w)
	}
	// The job carried the cooldown period of the project in seconds.
	var man struct {
		Config struct {
			Policy struct{ Cooldown struct{ Period int64 } }
		}
	}
	if err := json.Unmarshal(f.work().srcs[0][composerManifestName], &man); err != nil || man.Config.Policy.Cooldown.Period != 3*86400 {
		t.Errorf("composer.json = %s (%v)", f.work().srcs[0][composerManifestName], err)
	}
}

// --- versions of PHP written with more than numbers ---

func TestComposerUpdateWithAPHPVersionWithABuildSuffix(t *testing.T) {
	// A PHP version that reads as a plain version is given to the container as
	// it is written; the lock it returns holds the same one.
	f := newComposerUpdateFlow(t, nil)
	f.item.Composer.PHPVersion = "8.3.12+build.1"
	f.containerReturns(map[string]string{"a/a": "1.0.2"}, nil)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if !strings.Contains(string(f.work().srcs[0][composerManifestName]), `"php":"8.3.12+build.1"`) {
		t.Errorf("composer.json = %s", f.work().srcs[0][composerManifestName])
	}
}
