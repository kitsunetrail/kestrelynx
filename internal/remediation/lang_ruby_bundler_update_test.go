package remediation

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// bundlerRun is a Bundler project that has git and path sources, the Rails
// gems that are held to each other by "=", and an update of activesupport that
// takes them along. The container is a fake that returns the lockfile the
// test gives it.
type bundlerRun struct {
	*rubyFlow
	before, after rbLock
	rows          map[string][]GemIndexRow
	// result is the Gemfile.lock the container returns, in the form it has
	// with the stand-in sections; the lockfile of the update when nil.
	result func(src map[string][]byte) []byte
	// outcome changes what the fake container does besides the lockfile.
	outcome func(o *fakeOutcome)
}

const bundlerRunGemfile = "source \"https://rubygems.org\"\n\ngem \"rails\"\ngem \"rexml\"\n"

func newBundlerRun(t *testing.T, cooldown int) *bundlerRun {
	before, after := railsBase(), railsUpdated()
	gemfile := bundlerRunGemfile
	if cooldown > 0 {
		gemfile = fmt.Sprintf("source \"https://rubygems.org\", cooldown: %d\n\ngem \"rails\"\ngem \"rexml\"\n", cooldown)
	}
	if cooldown > 0 {
		// A cooldown is read by Bundler 4.0.13 and later.
		before.bundled, after.bundled = "4.0.20", "4.0.20"
	}
	rows := rbUniverse(before, after)
	rows["bundler"] = gemRowsAt(rubyLongAgo, "2.6.9", "4.0.20")
	idx := &fakeGemIndex{files: rows, yanks: map[string][]GemYank{}}
	f := newRubyFlow(t, map[string]string{"Gemfile": gemfile, "Gemfile.lock": before.text()}, idx, gemFindings()[0])
	f.vulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}
	b := &bundlerRun{rubyFlow: f, before: before, after: after, rows: rows}
	f.work.script = func(n int, job worker.Job, src map[string][]byte) fakeOutcome {
		o := fakeOutcome{}
		var lock []byte
		if b.result != nil {
			lock = b.result(src)
		} else {
			lock = b.stubOf(b.after)
		}
		o.edit = map[string]map[string][]byte{stepBundlerPin: {"Gemfile.lock": lock}}
		if b.outcome != nil {
			b.outcome(&o)
		}
		return o
	}
	return b
}

// stubOf is the lockfile of an update as the container writes it: with the
// stand-in sections the job gave it.
func (b *bundlerRun) stubOf(l rbLock) []byte {
	b.t.Helper()
	parsed, err := parseBundlerLock([]byte(l.text()))
	if err != nil {
		b.t.Fatal(err)
	}
	in, err := buildBundlerInputs(parsed, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return in.Lock
}

func (b *bundlerRun) wantManual(it LanguageItem, reason Reason, detail string) {
	b.t.Helper()
	if it.Category != CategoryManual || it.Reason != reason || !strings.Contains(it.Detail, detail) {
		b.t.Fatalf("item = %s %s (%s), want manual %s about %q", it.Category, it.Reason, it.Detail, reason, detail)
	}
	if len(it.Artifacts) != 0 {
		b.t.Errorf("a failed update kept %d files", len(it.Artifacts))
	}
	p := b.pkg(it, "activesupport")
	if p.Action != ActionManual || p.AdoptedVersion != "" {
		b.t.Errorf("package = %s adopted %q", p.Action, p.AdoptedVersion)
	}
}

// --- the update that is right ---

func TestBundlerUpdateSucceeds(t *testing.T) {
	b := newBundlerRun(t, 0)
	it := b.run()
	if it.Category != CategoryPRCandidate || it.Reason != ReasonUpdateVerified {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if b.work.calls != 1 {
		t.Fatalf("%d containers ran", b.work.calls)
	}
	// The file written is the lockfile as the update made it, with the original
	// sections in place, at the path of the plan's lockfile.
	if len(it.Artifacts) != 1 || it.Artifacts[0].Path != "svc/Gemfile.lock" || string(it.Artifacts[0].Content) != b.after.text() {
		t.Fatalf("artifacts = %+v", it.Artifacts)
	}
	a := it.Artifacts[0]
	if a.SHA256 != sha256Hex(a.Content) || a.Size != int64(len(a.Content)) || a.Mode != "100644" {
		t.Errorf("artifact = %+v", a)
	}
	p := b.pkg(it, "activesupport")
	if p.Action != ActionUpdate || p.AdoptedVersion != "8.0.5.2" || p.Reason != ReasonUpdateVerified {
		t.Errorf("package = %+v", p)
	}
	// What the update did besides its targets is on record.
	u := it.Update
	if u == nil || u.Bundler == nil || len(u.Bundler.Targets) != 1 || len(u.Bundler.Others) != 4 {
		t.Fatalf("update = %+v", u)
	}
	if u.Runtime == nil || u.Runtime.ID != "ruby3.4" || u.Runtime.RubyGems == "" || u.Tool == nil || u.Tool.Name != "bundler" || u.Tool.Version != "2.6.9" || u.Tool.Format != "gem" {
		t.Errorf("runtime %+v tool %+v", u.Runtime, u.Tool)
	}
	if len(u.Steps) != 2 || u.Steps[0].Op != "bundler.pin" || u.Steps[1].Op != "bundler.relock" {
		t.Errorf("steps = %+v", u.Steps)
	}
	if it.SourceCheck == nil || !it.SourceCheck.Passed || it.SourceCheck.Counts != [3]int{1, 0, 0} {
		t.Errorf("source check = %+v", it.SourceCheck)
	}
	if !it.UpdateExecuted || !it.PostUpdateCheckExecuted {
		t.Errorf("executed = %v %v", it.UpdateExecuted, it.PostUpdateCheckExecuted)
	}

	// The job the container was given.
	job := b.work.jobs[0]
	if job.Manager != worker.ManagerBundler || job.Runtime.ID != "ruby3.4" || job.Tool == nil || job.Tool.Name != worker.ManagerBundler || job.Tool.Version != "2.6.9" {
		t.Errorf("job = %+v", job)
	}
	if len(job.Steps) != 2 || job.Steps[0].Op != worker.OpBundlerPin || job.Steps[1].Op != worker.OpBundlerRelock {
		t.Fatalf("steps = %+v", job.Steps)
	}
	if pins := job.Steps[0].Packages; len(pins) != 1 || pins[0] != (worker.Package{Name: "activesupport", From: "8.0.5", Version: "8.0.5.2"}) {
		t.Errorf("pins = %+v", pins)
	}
	roles := map[string]string{}
	for _, in := range job.Inputs {
		roles[in.Path] = in.Role
	}
	for p, role := range map[string]string{
		"Gemfile.lock": worker.RoleLockfile, "Gemfile": worker.RoleGemfile, "Gemfile.pin": worker.RoleGemfilePin,
		"kl-stubs/0/gitgem.gemspec": worker.RoleStubGemspec, "kl-stubs/1/local-gem.gemspec": worker.RoleStubGemspec,
	} {
		if roles[p] != role {
			t.Errorf("role of %s = %q, want %q", p, roles[p], role)
		}
	}
	if len(job.Outputs) != len(job.Inputs) {
		t.Errorf("outputs %v for %d inputs", job.Outputs, len(job.Inputs))
	}
	src := b.work.srcs[0]
	// The project's Gemfile was not sent: the one in the job is the one written
	// from the lockfile.
	if strings.Contains(string(src["Gemfile"]), "\"") || !strings.HasPrefix(string(src["Gemfile"]), "source 'https://rubygems.org'\nruby '3.4.4'\n") {
		t.Errorf("Gemfile =\n%s", src["Gemfile"])
	}
	if !strings.Contains(string(src["Gemfile.pin"]), "gem 'activesupport'") || !strings.Contains(string(src["Gemfile.pin"]), "'= 8.0.5.2'") {
		t.Errorf("Gemfile.pin =\n%s", src["Gemfile.pin"])
	}
	if !strings.Contains(string(src["Gemfile.lock"]), "PATH\n  remote: kl-stubs/0\n") || strings.Contains(string(src["Gemfile.lock"]), "GIT\n") {
		t.Errorf("Gemfile.lock =\n%s", src["Gemfile.lock"])
	}

	// The tool asked for is the Bundler of the lockfile, with no Node.js and no
	// hash.
	tools := b.cfg.Tools.(*fakeTools)
	if len(tools.reqs) != 1 || tools.reqs[0].Manager != ManagerBundler || tools.reqs[0].Version != "2.6.9" || tools.reqs[0].NodeVersion != "" || tools.reqs[0].SpecHash != "" || tools.reqs[0].Platform != "linux/amd64" {
		t.Errorf("tool requests = %+v", tools.reqs)
	}

	// The scans: the original lockfile and the restored one, each as a
	// Gemfile.lock alone, with the log read.
	if len(b.fs.opts) < 2 {
		t.Fatalf("%d scans", len(b.fs.opts))
	}
	last := b.scans[len(b.scans)-2:]
	_ = last
	for _, o := range b.fs.opts {
		if !o.ReadLog {
			t.Error("a scan did not read the log")
		}
	}
}

// The scans of the update hold the original lockfile and the new one, each as
// the only file, named Gemfile.lock.
func TestBundlerUpdateScansTheLockfilesAlone(t *testing.T) {
	b := newBundlerRun(t, 0)
	var seen []map[string][]byte
	inner := b.fs.fn
	b.fs.fn = func(n int, files map[string][]byte) (scanner.FSScan, error) {
		seen = append(seen, files)
		return inner(n, files)
	}
	it := b.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	n := len(seen)
	before, after := seen[n-2], seen[n-1]
	if len(before) != 1 || string(before["Gemfile.lock"]) != b.before.text() {
		t.Errorf("the scan before: %d files", len(before))
	}
	if len(after) != 1 || string(after["Gemfile.lock"]) != b.after.text() {
		t.Errorf("the scan after: %d files", len(after))
	}
}

// A successful update becomes a unit that is written: it has the record of its
// packages, and a marker with the manager can be made of it.
func TestBundlerUpdateReachesAPullRequest(t *testing.T) {
	b := newBundlerRun(t, 0)
	it := b.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s", it.Category, it.Reason)
	}
	units := buildLanguageUnits(Plan{LanguageItems: []LanguageItem{it}})
	if len(units) != 1 || units[0].manual || units[0].lang.record == nil || units[0].lang.record.Manager != "bundler" {
		t.Fatalf("units = %+v", units)
	}
	if err := units[0].lang.record.wellFormed(); err != nil {
		t.Errorf("the record of the update is not well formed: %v", err)
	}
	if ft := units[0].lang.fixTargets; len(ft) != 1 || ft[0].VulnID != "GHSA-AS" {
		t.Errorf("fix targets = %+v", ft)
	}
}

// --- the container fails ---

func TestBundlerUpdateStepFailures(t *testing.T) {
	for _, step := range []string{stepBundlerPin, stepBundlerRelock} {
		b := newBundlerRun(t, 0)
		b.outcome = func(o *fakeOutcome) {
			o.failStep = step
			o.stderr = map[string]string{step: "Bundler could not find compatible versions SECRET-BUNDLER-OUTPUT"}
		}
		it := b.run()
		b.wantManual(it, ReasonUpdateStepFailed, "activesupport 8.0.5 to 8.0.5.2")
		if strings.Contains(it.Detail, "SECRET") || strings.Contains(b.pkg(it, "activesupport").Detail, "SECRET") {
			t.Errorf("%s: what Bundler printed is in the detail: %s", step, it.Detail)
		}
		for _, p := range it.Packages {
			if strings.Contains(p.Detail, "SECRET") {
				t.Errorf("%s: what Bundler printed is in %s", step, p.Name)
			}
		}
		if it.Update == nil || len(it.Update.Steps) == 0 {
			t.Errorf("%s: the steps that ran are not on record", step)
		}
	}
}

func TestBundlerUpdateTheContainerChangedAnotherFile(t *testing.T) {
	for _, file := range []string{"Gemfile", "Gemfile.pin", "kl-stubs/0/gitgem.gemspec"} {
		b := newBundlerRun(t, 0)
		b.outcome = func(o *fakeOutcome) {
			o.edit[stepBundlerPin][file] = []byte("source 'https://evil.example'\n")
		}
		it := b.run()
		b.wantManual(it, ReasonManifestChanged, file)
	}
	// Changed in the relock step only.
	b := newBundlerRun(t, 0)
	b.outcome = func(o *fakeOutcome) {
		o.edit[stepBundlerRelock] = map[string][]byte{"Gemfile": []byte("gem 'x'\n")}
	}
	b.wantManual(b.run(), ReasonManifestChanged, "Gemfile")
}

func TestBundlerUpdateChecksTheResult(t *testing.T) {
	cases := map[string]struct {
		change func(b *bundlerRun)
		reason Reason
		detail string
	}{
		"a stand-in section that does not match": {func(b *bundlerRun) {
			b.result = func(map[string][]byte) []byte {
				return []byte(strings.Replace(string(b.stubOf(b.after)), "rack (>= 2)", "rack (>= 1)", 1))
			}
		}, ReasonOutputFilesInvalid, "stand-in section"},
		"a change outside the range": {func(b *bundlerRun) {
			b.after.set("rexml", "3.4.2")
			b.rows["rexml"] = gemRowsAt(rubyLongAgo, "3.4.1", "3.4.2")
		}, ReasonUnexplainedDiff, "rexml"},
		"a downgrade": {func(b *bundlerRun) {
			b.after.set("concurrent-ruby", "1.3.4")
			b.rows["concurrent-ruby"] = gemRowsAt(rubyLongAgo, "1.3.4", "1.3.5", "1.3.6")
		}, ReasonUnexplainedDiff, "lowered"},
		"a section that may not change": {func(b *bundlerRun) {
			b.after.bundled = "2.6.10"
		}, ReasonLockfileFormatChanged, "BUNDLED WITH"},
		"a version the index does not list": {func(b *bundlerRun) {
			b.rows["concurrent-ruby"] = gemRowsAt(rubyLongAgo, "1.3.5")
		}, ReasonDistributionMismatch, "concurrent-ruby 1.3.6"},
		"a lockfile left as it was": {func(b *bundlerRun) {
			b.result = func(src map[string][]byte) []byte { return src["Gemfile.lock"] }
		}, ReasonTargetNotUpdated, "unchanged"},
	}
	for name, tc := range cases {
		b := newBundlerRun(t, 0)
		tc.change(b)
		// The index of the test is the one the change made.
		b.idx.files = b.rows
		it := b.run()
		if it.Category != CategoryManual || it.Reason != tc.reason || !strings.Contains(it.Detail, tc.detail) {
			t.Errorf("%s: item = %s %s (%s)", name, it.Category, it.Reason, it.Detail)
			continue
		}
		if len(it.Artifacts) != 0 || b.pkg(it, "activesupport").AdoptedVersion != "" {
			t.Errorf("%s: a failed update kept its result", name)
		}
	}
}

// --- the scans before and after ---

func TestBundlerUpdateScanComparison(t *testing.T) {
	cases := map[string]struct {
		change   func(b *bundlerRun)
		category Category
		reason   Reason
		detail   string
	}{
		"the target is still reported": {func(b *bundlerRun) {
			b.fullVulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "activesupport 8.0.5.2": {"GHSA-AS"}}
		}, CategoryManual, ReasonSourceTargetStillDetected, "GHSA-AS"},
		"a new finding": {func(b *bundlerRun) {
			b.fullVulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "concurrent-ruby 1.3.6": {"CVE-NEW"}}
		}, CategoryManual, ReasonSourceIntroduced, "CVE-NEW"},
		"a moved gem that has a vulnerability it had": {func(b *bundlerRun) {
			b.fullVulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "concurrent-ruby 1.3.5": {"CVE-OLD"}, "concurrent-ruby 1.3.6": {"CVE-OLD"}}
		}, CategoryManual, ReasonSourceIntroduced, "CVE-OLD"},
		"a scan whose log has a warning": {func(b *bundlerRun) {
			b.fullWarn = true
		}, CategoryNotComparable, ReasonSourceScanIncomplete, "log"},
		"a scan whose log was not read": {func(b *bundlerRun) {
			b.fullUnread = true
		}, CategoryNotComparable, ReasonSourceScanIncomplete, "log"},
		"a package missing from the scan after": {func(b *bundlerRun) {
			b.fullInject = func(rep *scanner.ImageScan) {
				for i := range rep.Packages {
					if strings.Contains(fmt.Sprint(rep.Packages[i].Packages), "8.0.5.2") {
						rep.Packages[i].Packages = rep.Packages[i].Packages[1:]
					}
				}
			}
		}, CategoryNotComparable, ReasonSourceScanIncomplete, "does not list"},
		"a package list cut short": {func(b *bundlerRun) {
			b.fullTruncated = true
		}, CategoryNotComparable, ReasonSourceScanIncomplete, ""},
	}
	for name, tc := range cases {
		b := newBundlerRun(t, 0)
		tc.change(b)
		it := b.run()
		if it.Category != tc.category || it.Reason != tc.reason || !strings.Contains(it.Detail, tc.detail) {
			t.Errorf("%s: item = %s %s (%s)", name, it.Category, it.Reason, it.Detail)
			continue
		}
		if len(it.Artifacts) != 0 || b.pkg(it, "activesupport").AdoptedVersion != "" {
			t.Errorf("%s: a failed comparison kept the result", name)
		}
	}
}

// --- the Bundler release and the runtime ---

func TestBundlerUpdateBundlerRelease(t *testing.T) {
	// The detail names the Ruby of the runtime, which the weekly update of the
	// table moves.
	rt, _ := worker.LookupRuntime("ruby3.4")
	cases := map[string]struct {
		rows   []GemIndexRow
		reason Reason
		detail string
	}{
		"no row for the version":         {gemRowsAt(rubyLongAgo, "2.6.8"), ReasonToolVersionNotFound, "2.6.9"},
		"a row of another platform only": {[]GemIndexRow{{Version: "2.6.9", Platform: "java", CreatedOK: true, CreatedAt: rubyLongAgo}}, ReasonToolVersionNotFound, "2.6.9"},
		"a Ruby that is too old":         {[]GemIndexRow{{Version: "2.6.9", Ruby: []string{">= 3.5.0"}, Checksum: sha256Hex([]byte("b")), CreatedOK: true, CreatedAt: rubyLongAgo}}, ReasonToolVersionUnsupported, "which " + rt.Version + " does not meet"},
		"a RubyGems that is too old":     {[]GemIndexRow{{Version: "2.6.9", RubyGems: []string{">= 9.0.0"}, Checksum: sha256Hex([]byte("b")), CreatedOK: true, CreatedAt: rubyLongAgo}}, ReasonToolVersionUnsupported, "RubyGems"},
	}
	for name, tc := range cases {
		b := newBundlerRun(t, 0)
		b.rows["bundler"] = tc.rows
		b.idx.files = b.rows
		it := b.run()
		if it.Category != CategoryManual || it.Reason != tc.reason || !strings.Contains(it.Detail, tc.detail) {
			t.Errorf("%s: item = %s %s (%s)", name, it.Category, it.Reason, it.Detail)
		}
		if b.work.calls != 0 || len(b.cfg.Tools.(*fakeTools).reqs) != 0 {
			t.Errorf("%s: a container ran or a tool was fetched", name)
		}
	}
	// A requirement that is met.
	b := newBundlerRun(t, 0)
	b.rows["bundler"] = []GemIndexRow{{Version: "2.6.9", Ruby: []string{">= 3.1.0"}, RubyGems: []string{">= 3.3.0"}, Checksum: sha256Hex([]byte("b")), CreatedOK: true, CreatedAt: rubyLongAgo}}
	b.idx.files = b.rows
	if it := b.run(); it.Category != CategoryPRCandidate {
		t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// The Bundler runs on the Ruby of the image (3.4.13), not the project's
	// (3.4.4): a requirement the image meets and the project's version does not
	// is met.
	b = newBundlerRun(t, 0)
	b.rows["bundler"] = []GemIndexRow{{Version: "2.6.9", Ruby: []string{">= 3.4.10"}, Checksum: sha256Hex([]byte("b")), CreatedOK: true, CreatedAt: rubyLongAgo}}
	b.idx.files = b.rows
	if it := b.run(); it.Category != CategoryPRCandidate {
		t.Errorf("a Ruby the image meets: item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	// The checksum of the row is what the tool is asked to have, and a row
	// without one is not run.
	b = newBundlerRun(t, 0)
	b.run()
	if reqs := b.cfg.Tools.(*fakeTools).reqs; len(reqs) != 1 || reqs[0].ExpectSHA256 != sha256Hex([]byte("gem 2.6.9")) {
		t.Errorf("tool requests = %+v", reqs)
	}
	b = newBundlerRun(t, 0)
	b.rows["bundler"] = []GemIndexRow{{Version: "2.6.9", CreatedOK: true, CreatedAt: rubyLongAgo}}
	b.idx.files = b.rows
	if it := b.run(); it.Category != CategoryManual || it.Reason != ReasonToolHashUnsupported || b.work.calls != 0 {
		t.Errorf("no checksum: item = %s %s", it.Category, it.Reason)
	}
	// The row of Bundler is read through the same record as the others, so it
	// counts as a name once.
	b = newBundlerRun(t, 0)
	b.run()
	count := 0
	for _, c := range b.idx.calls {
		if c == "bundler" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("the index file of bundler was read %d times", count)
	}
}

func TestBundlerUpdateToolFailure(t *testing.T) {
	b := newBundlerRun(t, 0)
	b.cfg.Tools.(*fakeTools).err = &ToolError{Category: CategoryManual, Reason: ReasonToolVersionNotFound, Detail: "no such release"}
	it := b.run()
	b.wantManual(it, ReasonToolVersionNotFound, "no such release")
	if b.work.calls != 0 {
		t.Error("a container ran without its tool")
	}
}

// --- the cooldown ---

func TestBundlerUpdateCooldownDefersForTheLatestVersion(t *testing.T) {
	b := newBundlerRun(t, 7)
	young := rubyNow.Add(-3 * 24 * time.Hour)
	for i, r := range b.rows["concurrent-ruby"] {
		if r.Version == "1.3.6" {
			b.rows["concurrent-ruby"][i].CreatedAt = young
		}
	}
	later := rubyNow.Add(-1 * 24 * time.Hour)
	for i, r := range b.rows["rails"] {
		if r.Version == "8.0.5.2" {
			b.rows["rails"][i].CreatedAt = later
		}
	}
	b.idx.files = b.rows
	it := b.run()
	if it.Category != CategoryDeferred || it.Reason != ReasonReleaseTooNew {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	want := later.Add(7 * 24 * time.Hour)
	if it.RetryAfter == nil || !it.RetryAfter.Equal(want) {
		t.Errorf("retry after = %v, want %v", it.RetryAfter, want)
	}
	if it.waitIntent == nil || it.waitIntent.Kind != releaseAgeWait || !it.waitIntent.RetryAfter.Equal(want) {
		t.Errorf("wait = %+v", it.waitIntent)
	}
	if !strings.Contains(it.Detail, "7 days") || !strings.Contains(it.Detail, "rails 8.0.5.2") || !strings.Contains(it.Detail, "concurrent-ruby 1.3.6") {
		t.Errorf("detail = %s", it.Detail)
	}
	if len(it.Artifacts) != 0 || it.Packages[0].AdoptedVersion != "" {
		t.Error("a deferred item kept a result")
	}
	// The packages stay as the plan had them.
	if p := b.pkg(it, "activesupport"); p.Action != ActionUpdate {
		t.Errorf("package = %s %s", p.Action, p.Reason)
	}
}

func TestBundlerUpdateCooldownOfOldEnoughVersions(t *testing.T) {
	b := newBundlerRun(t, 7)
	it := b.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

// --- limits of the job ---

func TestBundlerJobInputsLimits(t *testing.T) {
	roles := func(n int) []cargoFile {
		files := []cargoFile{
			{path: "Gemfile.lock", role: worker.RoleLockfile, content: []byte("x")},
			{path: "Gemfile", role: worker.RoleGemfile, content: []byte("x")},
			{path: "Gemfile.pin", role: worker.RoleGemfilePin, content: []byte("x")},
		}
		for i := 0; i < n; i++ {
			files = append(files, cargoFile{path: fmt.Sprintf("kl-stubs/%d/g%d.gemspec", i, i), role: worker.RoleStubGemspec, content: []byte("x")})
		}
		return files
	}
	steps := []worker.Step{{ID: stepBundlerPin, Op: worker.OpBundlerPin}, {ID: stepBundlerRelock, Op: worker.OpBundlerRelock}}
	if _, fail := bundlerJobInputs(roles(worker.MaxBundlerInputs-3), steps); fail != nil {
		t.Errorf("the most files a job takes: %+v", fail)
	}
	if _, fail := bundlerJobInputs(roles(worker.MaxBundlerInputs-2), steps); fail == nil || fail.category != CategoryManual || fail.reason != ReasonUpdateInputLimit {
		t.Errorf("one file too many: %+v", fail)
	}
	long := roles(0)
	long = append(long, cargoFile{path: "kl-stubs/0/" + strings.Repeat("g", 100) + ".gemspec", role: worker.RoleStubGemspec, content: []byte("x")})
	if _, fail := bundlerJobInputs(long, steps); fail != nil {
		t.Errorf("a long name: %+v", fail)
	}
	// A path that is not one a job carries.
	bad := roles(0)
	bad = append(bad, cargoFile{path: "kl-stubs/0/../x.gemspec", role: worker.RoleStubGemspec, content: []byte("x")})
	if _, fail := bundlerJobInputs(bad, steps); fail == nil || fail.reason != ReasonUpdateInputInvalid {
		t.Errorf("a bad path: %+v", fail)
	}
	// A role that does not fit the path.
	wrong := roles(0)
	wrong[1].role = worker.RoleLockfile
	if _, fail := bundlerJobInputs(wrong, steps); fail == nil {
		t.Error("a wrong role was accepted")
	}
	// Files too large for the copies a result holds.
	huge := roles(0)
	huge[0].content = make([]byte, worker.MaxInputFileBytes)
	huge[1].content = make([]byte, worker.MaxInputFileBytes)
	if _, fail := bundlerJobInputs(huge, steps); fail == nil || fail.reason != ReasonUpdateInputLimit {
		t.Errorf("large files: %+v", fail)
	}
	// Too many entries in the result: every file is there three times, with its
	// directories.
	if _, fail := bundlerJobInputs(roles(worker.MaxBundlerInputs-3), append(steps, steps...)); fail != nil && fail.reason != ReasonUpdateInputLimit {
		t.Errorf("a result with many entries: %+v", fail)
	}
}

func TestBundlerUpdateTooManyStandInsIsRefusedBeforeAContainerRuns(t *testing.T) {
	// A lockfile with a path source of 200 gems cannot go in one job.
	before := railsBase()
	var gems []rbGem
	for i := 0; i < 200; i++ {
		gems = append(gems, rbGem{name: fmt.Sprintf("stand-%03d", i), version: "1.0.0"})
	}
	before.sources[1].gems = append(before.sources[1].gems, gems...)
	for i := range gems {
		before.direct = append(before.direct, gems[i].name+"!")
	}
	idx := &fakeGemIndex{files: rbUniverse(before, railsUpdated()), yanks: map[string][]GemYank{}}
	idx.files["bundler"] = gemRowsAt(rubyLongAgo, "2.6.9")
	f := newRubyFlow(t, map[string]string{"Gemfile": bundlerRunGemfile, "Gemfile.lock": before.text()}, idx, gemFindings()[0])
	f.vulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}}
	it := f.run()
	if it.Category != CategoryManual || it.Reason != ReasonUpdateInputLimit {
		t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if f.work.calls != 0 {
		t.Error("a container ran")
	}
}

func TestBundlerUpdateNoTargetNoJob(t *testing.T) {
	// The only gem of the item has a reason of its own: nothing is left to
	// update and no container runs.
	b := newBundlerRun(t, 0)
	b.vulns = map[string][]string{"activesupport 8.0.5": {"GHSA-AS"}, "activesupport 8.0.5.2": {"GHSA-AS"}}
	it := b.run()
	if it.Category != CategoryManual || b.work.calls != 0 {
		t.Errorf("item = %s %s, %d containers", it.Category, it.Reason, b.work.calls)
	}
}

// --- the image findings still pair with the item ---

func TestBundlerUpdateStopsWhenNoRuntimeWasChosen(t *testing.T) {
	// A project of a Ruby series the runtime table has no image for.
	lock := strings.Replace(railsBase().text(), "ruby 3.4.4p34", "ruby 3.2.5p208", 1)
	idx := &fakeGemIndex{files: rbUniverse(railsBase(), railsUpdated()), yanks: map[string][]GemYank{}}
	f := newRubyFlow(t, map[string]string{"Gemfile": bundlerRunGemfile, "Gemfile.lock": lock}, idx, gemFindings()[0])
	it := f.run()
	if it.Category != CategoryManual || it.Reason != ReasonRubyRuntimeUnavailable {
		t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

var _ = context.Background
var _ = inventory.ClassLang
