package remediation

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

const fwWorkload = "compose/p/app"

// The entity keys the tests call A, B, C and D.
var fwA, fwB, fwC, fwD = rbEntityKey('a'), rbEntityKey('b'), rbEntityKey('c'), rbEntityKey('d')

var fwT0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func fwFinding(vuln string) RebuildFinding {
	return RebuildFinding{VulnID: vuln, Name: "libc", Version: "1", Class: inventory.ClassOS, Type: "debian"}
}

// fwImage is a running image of the workload compose/p/app (or of the one
// service given) that was scanned and pinned; its scan lists OS packages and
// has no finding.
func fwImage(c byte, svc ...string) ImageInput {
	name := "app"
	if len(svc) > 0 {
		name = svc[0]
	}
	ref := "ghcr.io/ex/app:1"
	return ImageInput{
		Scan: scanner.ImageScan{
			Image: ref, OSFamily: "debian", Pinned: true,
			Subject:  inventory.ImageSubject{Ref: ref, Key: configKey(c), Resolved: true},
			Packages: []scanner.ResultPackages{{Class: inventory.ClassOS, Type: "debian"}},
		},
		Services: []ServiceRef{{Project: "p", Service: name}},
	}
}

// fwHolding is the image with the finding of vuln.
func fwHolding(im ImageInput, vuln string) ImageInput {
	im.Scan.Findings = append(im.Scan.Findings, scanner.Finding{VulnID: vuln, Package: "libc", Class: inventory.ClassOS, Type: "debian"})
	return im
}

// fwUnanalysed is the image whose scan listed no package.
func fwUnanalysed(im ImageInput) ImageInput {
	im.Scan.Packages = nil
	return im
}

// fwRequested is the workload as a request was made for it: it ran the images
// with the entity keys, and the finding CVE-1 was expected to go.
func fwRequested(entities ...string) RebuildWorkload {
	return RebuildWorkload{Workload: fwWorkload, Entities: entities, Findings: []RebuildFinding{fwFinding("CVE-1")}}
}

func fwCheck(w RebuildWorkload, imgs ...ImageInput) RebuildWorkloadCheck {
	return checkWorkload(w, imagesOfCycle(RebuildStageInput{Images: imgs}))
}

func TestRunOf(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		status, conclusion string
		state              RebuildRunState
		kept               string
	}{
		{"queued", "", RebuildRunRunning, ""},
		{"in_progress", "", RebuildRunRunning, ""},
		{"waiting", "", RebuildRunRunning, ""},
		{"in_progress", "success", RebuildRunRunning, ""},
		{"completed", "success", RebuildRunSuccess, "success"},
		{"completed", "failure", RebuildRunFailure, "failure"},
		{"completed", "timed_out", RebuildRunFailure, "timed_out"},
		{"completed", "startup_failure", RebuildRunFailure, "startup_failure"},
		{"completed", "cancelled", RebuildRunCancelled, "cancelled"},
		{"completed", "neutral", RebuildRunUnknown, "neutral"},
		{"completed", "skipped", RebuildRunUnknown, "skipped"},
		{"completed", "action_required", RebuildRunUnknown, "action_required"},
		{"completed", "stale", RebuildRunUnknown, "stale"},
		{"completed", "", RebuildRunUnknown, ""},
	} {
		got := runOf(github.WorkflowRun{ID: 5, Status: c.status, Conclusion: c.conclusion}, now)
		if got.State != c.state || got.Conclusion != c.kept {
			t.Errorf("%s/%s: state %q conclusion %q, want %q %q", c.status, c.conclusion, got.State, got.Conclusion, c.state, c.kept)
		}
	}
	// What GitHub reports of the run is noted as it is, with the time it was read.
	got := runOf(github.WorkflowRun{ID: 5, Status: "completed", Conclusion: "success", HeadBranch: "main", HeadSHA: strings.Repeat("a", 40),
		Path: ".github/workflows/build.yml", Actor: "octo", Attempt: 2}, now)
	want := &RebuildRun{State: RebuildRunSuccess, Conclusion: "success", HeadBranch: "main", HeadSHA: strings.Repeat("a", 40),
		Path: ".github/workflows/build.yml", Actor: "octo", Attempt: 2, CheckedAt: now}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("run %+v, want %+v", got, want)
	}
}

func TestRebuildRun_Ended(t *testing.T) {
	var none *RebuildRun
	if none.ended() != "" || (&RebuildRun{State: RebuildRunRunning}).ended() != "" {
		t.Error("a run that has not ended is said to have")
	}
	for _, s := range []RebuildRunState{RebuildRunSuccess, RebuildRunFailure, RebuildRunCancelled, RebuildRunUnknown} {
		if got := (&RebuildRun{State: s}).ended(); got != s {
			t.Errorf("ended of %s = %q", s, got)
		}
	}
}

func TestCheckWorkload(t *testing.T) {
	has := func(im ImageInput) ImageInput { return fwHolding(im, "CVE-1") }
	unpinned := fwImage('c')
	unpinned.Scan.Pinned = false
	unresolved := fwImage('c')
	unresolved.Scan.Subject.Resolved = false
	badKey := fwImage('c')
	badKey.Scan.Subject.Key = inventory.EntityKey{}
	failed := fwImage('d')
	failed.Scan.Err = errors.New("scan failed")
	f := fwFinding("CVE-1")

	for _, c := range []struct {
		name      string
		requested RebuildWorkload
		images    []ImageInput
		state     RebuildImages
		entities  []string
		gone      []RebuildFinding
		remaining []RebuildFinding
		unchecked []RebuildFinding // Unverified
	}{
		{name: "an earlier image next to a new one", requested: fwRequested(fwA), images: []ImageInput{fwImage('a'), fwImage('c')},
			state: RebuildImagesReplacing, entities: []string{fwA, fwC}},
		{name: "an earlier image of two next to a new one", requested: fwRequested(fwA, fwB), images: []ImageInput{fwImage('b'), fwImage('c')},
			state: RebuildImagesReplacing, entities: []string{fwB, fwC}},
		{name: "none of two earlier images, none has the finding", requested: fwRequested(fwA, fwB), images: []ImageInput{fwImage('c'), fwImage('d')},
			state: RebuildImagesReplaced, entities: []string{fwC, fwD}, gone: []RebuildFinding{f}},
		{name: "none of two earlier images, one has the finding", requested: fwRequested(fwA, fwB), images: []ImageInput{fwImage('c'), has(fwImage('d'))},
			state: RebuildImagesReplaced, entities: []string{fwC, fwD}, remaining: []RebuildFinding{f}},
		// An earlier image the cycle saw running under another name may be this
		// workload's: the cycle did not tell whose it is. The findings are not
		// said to be gone while it runs.
		{name: "an earlier image runs elsewhere, with the finding", requested: fwRequested(fwA), images: []ImageInput{fwImage('c'), has(fwImage('a', "other"))},
			state: RebuildImagesReplacing, entities: []string{fwC}},
		{name: "an earlier image of two runs elsewhere", requested: fwRequested(fwA, fwB), images: []ImageInput{fwImage('c'), fwImage('b', "other")},
			state: RebuildImagesReplacing, entities: []string{fwC}},
		{name: "another image runs elsewhere", requested: fwRequested(fwA), images: []ImageInput{fwImage('c'), has(fwImage('d', "other"))},
			state: RebuildImagesReplaced, entities: []string{fwC}, gone: []RebuildFinding{f}},
		{name: "the workload is not in the cycle", requested: fwRequested(fwA), images: []ImageInput{fwImage('a', "other")}, state: RebuildImagesAbsent},
		{name: "no image at all", requested: fwRequested(fwA), state: RebuildImagesAbsent},
		{name: "an image whose scan failed", requested: fwRequested(fwA), images: []ImageInput{fwImage('c'), failed}, state: RebuildImagesUnscanned},
		{name: "an image that is not pinned", requested: fwRequested(fwA), images: []ImageInput{unpinned}, state: RebuildImagesUnscanned},
		{name: "an image whose identity is not resolved", requested: fwRequested(fwA), images: []ImageInput{unresolved}, state: RebuildImagesUnscanned},
		{name: "an image with an invalid entity key", requested: fwRequested(fwA), images: []ImageInput{badKey}, state: RebuildImagesUnscanned},
		{name: "the kind of package was not analysed", requested: fwRequested(fwA), images: []ImageInput{fwUnanalysed(fwImage('c')), fwImage('d')},
			state: RebuildImagesReplaced, entities: []string{fwC, fwD}, unchecked: []RebuildFinding{f}},
		{name: "the same image", requested: fwRequested(fwA), images: []ImageInput{has(fwImage('a'))}, state: RebuildImagesSame, entities: []string{fwA}},
		{name: "the entities were not known", requested: RebuildWorkload{Workload: fwWorkload, EntitiesUnknown: true, Findings: []RebuildFinding{f}},
			images: []ImageInput{fwImage('c')}, state: RebuildImagesUntracked},
		{name: "the entities were partly known", requested: RebuildWorkload{Workload: fwWorkload, Entities: []string{fwA}, EntitiesUnknown: true, Findings: []RebuildFinding{f}},
			images: []ImageInput{fwImage('a')}, state: RebuildImagesUntracked},
		{name: "no entity was recorded", requested: RebuildWorkload{Workload: fwWorkload, Findings: []RebuildFinding{f}},
			images: []ImageInput{fwImage('a')}, state: RebuildImagesUntracked},
		{name: "replicas of one image", requested: fwRequested(fwA), images: []ImageInput{fwImage('c'), fwImage('c'), fwImage('c')},
			state: RebuildImagesReplaced, entities: []string{fwC}, gone: []RebuildFinding{f}},
	} {
		got := fwCheck(c.requested, c.images...)
		want := RebuildWorkloadCheck{Workload: fwWorkload, Images: c.state, Entities: c.entities, Gone: c.gone, Remaining: c.remaining, Unverified: c.unchecked}
		if c.state == RebuildImagesAbsent || c.state == RebuildImagesUnscanned || c.state == RebuildImagesUntracked {
			want.Entities = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, want)
		}
	}
}

func fwScanOf(fs ...scanner.Finding) scanner.ImageScan { return scanner.ImageScan{Findings: fs} }

func TestScanHas(t *testing.T) {
	os := RebuildFinding{VulnID: "CVE-1", Name: "libc", Version: "1", Class: inventory.ClassOS, Type: "debian"}
	osFinding := func(mod func(*scanner.Finding)) scanner.Finding {
		x := scanner.Finding{VulnID: "CVE-1", Package: "libc", InstalledVer: "1", Class: inventory.ClassOS, Type: "debian", Target: "app (debian 12)"}
		if mod != nil {
			mod(&x)
		}
		return x
	}
	const py10, py11 = "usr/lib/python3/site-packages/pkg-1.0.dist-info/METADATA", "usr/lib/python3/site-packages/pkg-1.1.dist-info/METADATA"
	pyRec := RebuildFinding{VulnID: "CVE-1", Name: "pkg", Version: "1.0", Class: inventory.ClassLang, Type: "python-pkg", Path: py10}
	pyScan := func(ver, path string) scanner.Finding {
		return scanner.Finding{VulnID: "CVE-1", Package: "pkg", InstalledVer: ver, Class: inventory.ClassLang, Type: "python-pkg", Target: "Python", PkgPath: path}
	}
	jarRec := RebuildFinding{VulnID: "CVE-1", Name: "x", Version: "1.0", Class: inventory.ClassLang, Type: "jar", Path: "app/lib/x-1.0.jar"}
	jarScan := func(ver, path string) scanner.Finding {
		return scanner.Finding{VulnID: "CVE-1", Package: "x", InstalledVer: ver, Class: inventory.ClassLang, Type: "jar", Target: "Java", PkgPath: path}
	}
	rt := RebuildFinding{VulnID: "CVE-1", Name: "Node.js", Version: "22.1.0", Runtime: true}
	for _, c := range []struct {
		name string
		scan scanner.ImageScan
		f    RebuildFinding
		want bool
	}{
		{"the same", fwScanOf(osFinding(nil)), os, true},
		{"the package at another version", fwScanOf(osFinding(func(x *scanner.Finding) { x.InstalledVer = "2" })), os, true},
		{"another vulnerability", fwScanOf(osFinding(func(x *scanner.Finding) { x.VulnID = "CVE-2" })), os, false},
		{"another package", fwScanOf(osFinding(func(x *scanner.Finding) { x.Package = "zlib" })), os, false},
		{"another type", fwScanOf(osFinding(func(x *scanner.Finding) { x.Type = "ubuntu" })), os, false},
		{"another class", fwScanOf(osFinding(func(x *scanner.Finding) { x.Class = inventory.ClassLang })), os, false},
		{"an OS package ignores the path", fwScanOf(osFinding(func(x *scanner.Finding) { x.PkgPath = "somewhere/else" })),
			RebuildFinding{VulnID: "CVE-1", Name: "libc", Version: "1", Class: inventory.ClassOS, Type: "debian", Path: "elsewhere"}, true},
		{"no finding", fwScanOf(), os, false},
		{"a python package at the version it had", fwScanOf(pyScan("1.0", py10)), pyRec, true},
		{"a python package at another version in the same place", fwScanOf(pyScan("1.1", py11)), pyRec, true},
		{"a python package in another directory", fwScanOf(pyScan("1.1", "opt/venv/lib/python3/site-packages/pkg-1.1.dist-info/METADATA")), pyRec, false},
		{"a jar at another version in the same place", fwScanOf(jarScan("1.1", "app/lib/x-1.1.jar")), jarRec, true},
		{"a jar in another directory", fwScanOf(jarScan("1.1", "opt/lib/x-1.1.jar")), jarRec, false},
		{"a package without a place", fwScanOf(pyScan("1.1", "")), pyRec, true},
		{"a package whose target is only a label", fwScanOf(jarScan("1.1", "")), jarRec, true},
		{"a package with another vulnerability in the place", func() scanner.ImageScan {
			x := pyScan("1.1", py11)
			x.VulnID = "CVE-9"
			return fwScanOf(x)
		}(), pyRec, false},
		{"a runtime", fwScanOf(scanner.Finding{VulnID: "CVE-1", Package: "Node.js", InstalledVer: "22.2.0", Type: "node-runtime", Class: inventory.ClassLang}), rt, true},
		{"a runtime of another kind", fwScanOf(scanner.Finding{VulnID: "CVE-1", Package: "Node.js", Type: "python-runtime", Class: inventory.ClassLang}), rt, true},
		{"a package that is not a runtime", fwScanOf(scanner.Finding{VulnID: "CVE-1", Package: "Node.js", Type: "node-pkg", Class: inventory.ClassLang}), rt, false},
		{"another runtime vulnerability", fwScanOf(scanner.Finding{VulnID: "CVE-2", Package: "Node.js", Type: "node-runtime", Class: inventory.ClassLang}), rt, false},
		{"another runtime name", fwScanOf(scanner.Finding{VulnID: "CVE-1", Package: "Python", Type: "python-runtime", Class: inventory.ClassLang}), rt, false},
	} {
		if got := scanHas(c.scan, c.f); got != c.want {
			t.Errorf("%s: scanHas = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestScanCovers(t *testing.T) {
	pkgs := func(os string, kinds ...scanner.ResultPackages) scanner.ImageScan {
		return scanner.ImageScan{OSFamily: os, Packages: kinds}
	}
	osList := scanner.ResultPackages{Class: inventory.ClassOS, Type: "debian"}
	ubuntuList := scanner.ResultPackages{Class: inventory.ClassOS, Type: "ubuntu"}
	pyList := scanner.ResultPackages{Class: inventory.ClassLang, Type: "python-pkg"}
	nodeList := scanner.ResultPackages{Class: inventory.ClassLang, Type: "node-pkg"}
	runtimeList := func(typ, name string) scanner.ResultPackages {
		return scanner.ResultPackages{Class: inventory.ClassLang, Type: typ, Packages: []scanner.Package{{Name: name, Version: "1"}}}
	}
	py := RebuildFinding{VulnID: "CVE-1", Name: "pkg", Class: inventory.ClassLang, Type: "python-pkg"}
	os := fwFinding("CVE-1")
	node := RebuildFinding{VulnID: "CVE-1", Name: "Node.js", Runtime: true}
	java := RebuildFinding{VulnID: "CVE-1", Name: inventory.JavaRuntimePackage, Runtime: true}
	javaScan := func(java scanner.JavaImageState, list []scanner.ResultPackages, unchecked ...string) scanner.ImageScan {
		return scanner.ImageScan{JavaImage: java, Packages: list, RuntimeUnchecked: unchecked}
	}
	javaList := []scanner.ResultPackages{runtimeList("java-runtime", inventory.JavaRuntimePackage)}
	for _, c := range []struct {
		name string
		scan scanner.ImageScan
		f    RebuildFinding
		want bool
	}{
		{"a language package listed", pkgs("debian", osList, pyList), py, true},
		{"a language package of another type listed", pkgs("debian", osList, nodeList), py, false},
		{"no list at all", pkgs("debian"), py, false},
		{"a language list of the OS class only", pkgs("debian", scanner.ResultPackages{Class: inventory.ClassOS, Type: "python-pkg"}), py, false},
		{"an OS package, the OS identified", pkgs("debian", osList), os, true},
		{"an OS package of another distribution's list", pkgs("ubuntu", ubuntuList), os, false},
		{"an OS package, both distributions listed", pkgs("debian", ubuntuList, osList), os, true},
		{"an OS package, the OS not identified", pkgs("", osList), os, false},
		{"an OS package, only a language list", pkgs("debian", pyList), os, false},
		{"a runtime that is listed", pkgs("debian", runtimeList("node-runtime", "Node.js")), node, true},
		{"a runtime that is not in any list", pkgs("debian", osList), node, false},
		{"another runtime in the list", pkgs("debian", runtimeList("python-runtime", "Python")), node, false},
		{"a package of that name that is not a runtime's", pkgs("debian", runtimeList("node-pkg", "Node.js")), node, false},
		{"a runtime that was not checked", scanner.ImageScan{RuntimeUnchecked: []string{"Node.js"}}, node, false},
		{"a runtime listed, another one not checked", scanner.ImageScan{Packages: []scanner.ResultPackages{runtimeList("node-runtime", "Node.js")}, RuntimeUnchecked: []string{"Python"}}, node, true},
		{"java, not attempted, listed", javaScan(scanner.JavaImageState{}, javaList), java, true},
		{"java, not attempted, not listed", javaScan(scanner.JavaImageState{}, nil), java, false},
		{"java, analysed, listed", javaScan(scanner.JavaImageState{Kind: scanner.JavaImageComplete}, javaList), java, true},
		{"java, analysed, not listed", javaScan(scanner.JavaImageState{Kind: scanner.JavaImageComplete}, nil), java, true},
		{"java, analysed with a vendor that is not checked", javaScan(scanner.JavaImageState{Kind: scanner.JavaImageComplete, HasExcluded: true}, javaList), java, false},
		{"java, analysed with a finding left out", javaScan(scanner.JavaImageState{Kind: scanner.JavaImageComplete, Suppressed: true}, javaList), java, false},
		{"java, deferred", javaScan(scanner.JavaImageState{Kind: scanner.JavaImageDeferred}, javaList), java, false},
		{"java, permanently unreadable", javaScan(scanner.JavaImageState{Kind: scanner.JavaImagePermanent}, javaList), java, false},
		{"java, read from the environment", javaScan(scanner.JavaImageState{Kind: scanner.JavaImagePermanent, UsedEnvFallback: true}, javaList), java, false},
		{"java, listed as not checked", javaScan(scanner.JavaImageState{Kind: scanner.JavaImageComplete}, javaList, inventory.JavaRuntimePackage), java, false},
	} {
		if got := scanCovers(c.scan, c.f); got != c.want {
			t.Errorf("%s: scanCovers = %v, want %v", c.name, got, c.want)
		}
	}
}

// fwDone is a check of a workload whose images were all replaced.
func fwDone(w string, gone ...RebuildFinding) RebuildWorkloadCheck {
	return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesReplaced, Gone: gone}
}

// fwTracked is a workload a request was made for, with the findings.
func fwTracked(name string, fs ...RebuildFinding) RebuildWorkload {
	return RebuildWorkload{Workload: name, Entities: []string{fwA}, Findings: fs}
}

// fwRecord is an accepted request with a run, made at fwT0, whose follow-up
// looked at the workloads as the checks say.
func fwRecord(ws []RebuildWorkload, checks ...RebuildWorkloadCheck) RebuildRecord {
	r := RebuildRecord{Request: RebuildRequestAccepted, RunID: 7, RequestedAt: fwT0, Workloads: ws}
	if checks != nil {
		r.FollowUp = &RebuildFollowUp{CheckedAt: fwT0.Add(time.Hour), Workloads: checks}
	}
	return r
}

func TestRebuildRecord_Tally(t *testing.T) {
	f1, f2, f3 := fwFinding("CVE-1"), fwFinding("CVE-2"), fwFinding("CVE-3")
	same := func(w string) RebuildWorkloadCheck {
		return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesSame}
	}
	for _, c := range []struct {
		name string
		rec  RebuildRecord
		want rebuildTally
	}{
		{"no follow-up: everything is pending", fwRecord([]RebuildWorkload{fwTracked("w1", f1, f2)}), rebuildTally{tracked: 1, unjudged: 2}},
		{"a finding shared by two workloads counts once",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)}, fwDone("w1", f1), fwDone("w2", f1)),
			rebuildTally{tracked: 2, replaced: 2, gone: 1}},
		{"remaining in one workload, gone in the other",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)},
				fwDone("w1", f1), RebuildWorkloadCheck{Workload: "w2", Images: RebuildImagesReplaced, Remaining: []RebuildFinding{f1}}),
			rebuildTally{tracked: 2, replaced: 2, remaining: 1}},
		{"gone in one workload, not judged in the other",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)}, fwDone("w1", f1), same("w2")),
			rebuildTally{tracked: 2, replaced: 1, unjudged: 1}},
		{"gone in one workload, unverified in the other",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)},
				fwDone("w1", f1), RebuildWorkloadCheck{Workload: "w2", Images: RebuildImagesReplaced, Unverified: []RebuildFinding{f1}}),
			rebuildTally{tracked: 2, replaced: 2, unjudged: 1}},
		{"remaining wins over pending",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)},
				RebuildWorkloadCheck{Workload: "w1", Images: RebuildImagesReplaced, Remaining: []RebuildFinding{f1}}, same("w2")),
			rebuildTally{tracked: 2, replaced: 1, remaining: 1, unjudged: 1}},
		{"remaining in one workload, unverified in the other: counted once, as remaining, and not judged there",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)},
				RebuildWorkloadCheck{Workload: "w1", Images: RebuildImagesReplaced, Remaining: []RebuildFinding{f1}},
				RebuildWorkloadCheck{Workload: "w2", Images: RebuildImagesReplaced, Unverified: []RebuildFinding{f1}}),
			rebuildTally{tracked: 2, replaced: 2, remaining: 1, unjudged: 1}},
		{"findings of different workloads",
			fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f2, f3)}, fwDone("w1", f1), same("w2")),
			rebuildTally{tracked: 2, replaced: 1, gone: 1, unjudged: 2}},
		{"workloads whose images are not known are not tracked",
			fwRecord([]RebuildWorkload{{Workload: "w1", EntitiesUnknown: true, Entities: []string{fwA}, Findings: []RebuildFinding{f1}},
				{Workload: "w2", Findings: []RebuildFinding{f1}}}),
			rebuildTally{}},
	} {
		if got := c.rec.tally(); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestRebuildRecord_Settle(t *testing.T) {
	f1, f2 := fwFinding("CVE-1"), fwFinding("CVE-2")
	w1, w2 := fwTracked("w1", f1), fwTracked("w2", f2)
	remaining := func(w string, f RebuildFinding) RebuildWorkloadCheck {
		return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesReplaced, Remaining: []RebuildFinding{f}}
	}
	unverified := func(w string, f RebuildFinding) RebuildWorkloadCheck {
		return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesReplaced, Unverified: []RebuildFinding{f}}
	}
	same := func(w string) RebuildWorkloadCheck {
		return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesSame}
	}
	withRun := func(r RebuildRecord, run *RebuildRun, id int64) RebuildRecord { r.Run, r.RunID = run, id; return r }
	untracked := func(id int64, run *RebuildRun) RebuildRecord {
		return withRun(fwRecord([]RebuildWorkload{{Workload: "w1", EntitiesUnknown: true}}), run, id)
	}
	soon := fwT0.Add(time.Hour)
	for _, c := range []struct {
		name       string
		rec        RebuildRecord
		now        time.Time
		superseded bool
		want       RebuildClosed
	}{
		{"every workload replaced and every finding gone", fwRecord([]RebuildWorkload{w1, w2}, fwDone("w1", f1), fwDone("w2", f2)), soon, false, RebuildClosedResolved},
		{"every workload replaced, one finding remains", fwRecord([]RebuildWorkload{w1, w2}, fwDone("w1", f1), remaining("w2", f2)), soon, false, RebuildClosedRemaining},
		{"a finding remains while another is unverified", fwRecord([]RebuildWorkload{w1, w2}, remaining("w1", f1), unverified("w2", f2)), soon, false, ""},
		{"a finding remains in one workload and is unverified in the other", fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)}, remaining("w1", f1), unverified("w2", f1)), soon, false, ""},
		{"a finding remains while a workload is not replaced", fwRecord([]RebuildWorkload{w1, w2}, remaining("w1", f1), same("w2")), soon, false, ""},
		{"gone in one workload, the other not replaced", fwRecord([]RebuildWorkload{w1, w2}, fwDone("w1", f1), same("w2")), soon, false, ""},
		{"nothing looked at yet", fwRecord([]RebuildWorkload{w1}), soon, false, ""},
		{"superseded, the findings did not decide", fwRecord([]RebuildWorkload{w1, w2}, fwDone("w1", f1), same("w2")), soon, true, RebuildClosedSuperseded},
		{"superseded, the findings decided: resolved", fwRecord([]RebuildWorkload{w1}, fwDone("w1", f1)), soon, true, RebuildClosedResolved},
		{"superseded, the findings decided: remaining", fwRecord([]RebuildWorkload{w1}, remaining("w1", f1)), soon, true, RebuildClosedRemaining},
		{"exactly 14 days", fwRecord([]RebuildWorkload{w1}, same("w1")), fwT0.Add(14 * 24 * time.Hour), false, RebuildClosedExpired},
		{"one second less than 14 days", fwRecord([]RebuildWorkload{w1}, same("w1")), fwT0.Add(14*24*time.Hour - time.Second), false, ""},
		{"after 14 days with everything gone", fwRecord([]RebuildWorkload{w1}, fwDone("w1", f1)), fwT0.Add(20 * 24 * time.Hour), false, RebuildClosedResolved},
		{"after 14 days with a finding remaining", fwRecord([]RebuildWorkload{w1}, remaining("w1", f1)), fwT0.Add(20 * 24 * time.Hour), false, RebuildClosedRemaining},
		{"superseded and expired", fwRecord([]RebuildWorkload{w1}, same("w1")), fwT0.Add(20 * 24 * time.Hour), true, RebuildClosedSuperseded},
		{"a clock set back", fwRecord([]RebuildWorkload{w1}, same("w1")), fwT0.Add(-48 * time.Hour), false, ""},
		{"nothing tracked and no run", untracked(0, nil), soon, false, RebuildClosedUntracked},
		{"nothing tracked, a run never read", untracked(7, nil), soon, false, ""},
		{"nothing tracked, a run going", untracked(7, &RebuildRun{State: RebuildRunRunning}), soon, false, ""},
		{"nothing tracked, a run that succeeded", untracked(7, &RebuildRun{State: RebuildRunSuccess}), soon, false, RebuildClosedUntracked},
		{"nothing tracked, a run that failed", untracked(7, &RebuildRun{State: RebuildRunFailure}), soon, false, RebuildClosedUntracked},
		{"nothing tracked, a run that ended in another way", untracked(7, &RebuildRun{State: RebuildRunUnknown}), soon, false, RebuildClosedUntracked},
		{"nothing tracked and superseded", untracked(0, nil), soon, true, RebuildClosedSuperseded},
		{"nothing tracked and expired", untracked(7, nil), fwT0.Add(15 * 24 * time.Hour), false, RebuildClosedExpired},
	} {
		if got := c.rec.settle(c.now, c.superseded); got != c.want {
			t.Errorf("%s: settle = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRebuildRecord_Progress(t *testing.T) {
	f1, f2, f3 := fwFinding("CVE-1"), fwFinding("CVE-2"), fwFinding("CVE-3")
	w1, w2 := fwTracked("w1", f1, f3), fwTracked("w2", f2)
	same := func(w string) RebuildWorkloadCheck {
		return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesSame}
	}
	replaced := func(w string, gone, remaining []RebuildFinding) RebuildWorkloadCheck {
		return RebuildWorkloadCheck{Workload: w, Images: RebuildImagesReplaced, Gone: gone, Remaining: remaining}
	}
	closed := func(r RebuildRecord, c RebuildClosed) RebuildRecord {
		at := fwT0.Add(2 * time.Hour)
		r.FollowUp.Closed, r.FollowUp.ClosedAt = c, &at
		return r
	}
	// The ending is dated by when the images were looked at, not by when it was closed.
	at := fwT0.Add(time.Hour)
	var none *RebuildProgress

	for _, c := range []struct {
		name string
		rec  RebuildRecord
		want *RebuildProgress
	}{
		{"no follow-up", fwRecord([]RebuildWorkload{w1}), none},
		{"a follow-up that is open", fwRecord([]RebuildWorkload{w1, w2}, replaced("w1", []RebuildFinding{f1, f3}, nil), same("w2")), none},
		{"resolved", closed(fwRecord([]RebuildWorkload{w1, w2}, replaced("w1", []RebuildFinding{f1, f3}, nil), replaced("w2", []RebuildFinding{f2}, nil)), RebuildClosedResolved),
			&RebuildProgress{Phase: RebuildPhaseResolved, Gone: 3, At: at}},
		{"remaining", closed(fwRecord([]RebuildWorkload{w1, w2}, replaced("w1", []RebuildFinding{f1}, []RebuildFinding{f3}), replaced("w2", []RebuildFinding{f2}, nil)), RebuildClosedRemaining),
			&RebuildProgress{Phase: RebuildPhaseRemaining, Gone: 2, Remaining: 1, At: at}},
		{"a finding of two workloads is counted once", closed(fwRecord([]RebuildWorkload{fwTracked("w1", f1), fwTracked("w2", f1)}, fwDone("w1", f1), fwDone("w2", f1)), RebuildClosedResolved),
			&RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: at}},
		{"expired carries no counts", closed(fwRecord([]RebuildWorkload{w1, w2}, replaced("w1", []RebuildFinding{f1}, []RebuildFinding{f3}), same("w2")), RebuildClosedExpired),
			&RebuildProgress{Phase: RebuildPhaseExpired, At: at}},
		{"superseded", closed(fwRecord([]RebuildWorkload{w1, w2}, replaced("w1", []RebuildFinding{f1, f3}, nil), same("w2")), RebuildClosedSuperseded), none},
		{"untracked", closed(fwRecord([]RebuildWorkload{w1}, same("w1")), RebuildClosedUntracked), none},
	} {
		got := c.rec.progress()
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, c.want)
		}
	}
}

func TestRebuildProgress_State(t *testing.T) {
	var none *RebuildProgress
	if none.state() != "" {
		t.Error("no progress has a state")
	}
	if got := (&RebuildProgress{Phase: RebuildPhaseRemaining, Gone: 1, Remaining: 2, At: fwT0}).state(); got != "remaining:1/2" {
		t.Errorf("state %q", got)
	}
	// When it ended is no part of the state.
	if (&RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: fwT0}).state() != (&RebuildProgress{Phase: RebuildPhaseResolved, Gone: 1, At: fwT0.Add(time.Hour)}).state() {
		t.Error("the time changes the state")
	}
}

func TestRebuildRecord_ReportState(t *testing.T) {
	f1 := fwFinding("CVE-1")
	at := fwT0.Add(2 * time.Hour)
	done := fwRecord([]RebuildWorkload{fwTracked("w1", f1)}, fwDone("w1", f1))
	done.FollowUp.Closed, done.FollowUp.ClosedAt = RebuildClosedResolved, &at
	open := fwRecord([]RebuildWorkload{fwTracked("w1", f1)}, RebuildWorkloadCheck{Workload: "w1", Images: RebuildImagesSame})
	for _, c := range []struct {
		name string
		rec  RebuildRecord
		mod  func(*RebuildRecord)
		want string
	}{
		{"accepted", open, func(r *RebuildRecord) { r.FollowUp = nil }, "accepted|"},
		{"unknown", open, func(r *RebuildRecord) {
			r.FollowUp, r.Request, r.Reason, r.RunID = nil, RebuildRequestUnknown, ReasonRebuildOutcomeUnknown, 0
		}, "unknown|rebuild_outcome_unknown"},
		{"refused", open, func(r *RebuildRecord) {
			r.FollowUp, r.Request, r.Reason, r.RunID, r.Covered = nil, RebuildRequestRefused, ReasonRebuildForbidden, 0, false
		}, "refused|rebuild_forbidden"},
		{"a run that is going says nothing", open, func(r *RebuildRecord) { r.Run = &RebuildRun{State: RebuildRunRunning} }, "accepted|"},
		{"a follow-up that is open says nothing", open, func(r *RebuildRecord) {}, "accepted|"},
		{"a run that succeeded", open, func(r *RebuildRecord) { r.Run = &RebuildRun{State: RebuildRunSuccess} }, "accepted||success|"},
		{"a run that failed", open, func(r *RebuildRecord) { r.Run = &RebuildRun{State: RebuildRunFailure} }, "accepted||failure|"},
		{"an ending alone", done, func(r *RebuildRecord) {}, "accepted|||resolved:1/0"},
		{"a run that is going and an ending", done, func(r *RebuildRecord) { r.Run = &RebuildRun{State: RebuildRunRunning} }, "accepted|||resolved:1/0"},
		{"a run that ended and an ending", done, func(r *RebuildRecord) { r.Run = &RebuildRun{State: RebuildRunSuccess} }, "accepted||success|resolved:1/0"},
		{"a run that only changed its time", done, func(r *RebuildRecord) {
			r.Run = &RebuildRun{State: RebuildRunSuccess, CheckedAt: fwT0.Add(time.Hour)}
		}, "accepted||success|resolved:1/0"},
		{"an ending nobody is told of", done, func(r *RebuildRecord) { r.FollowUp.Closed = RebuildClosedSuperseded }, "accepted|"},
	} {
		r := c.rec
		if r.FollowUp != nil {
			fu := *r.FollowUp
			r.FollowUp = &fu
		}
		c.mod(&r)
		if got := r.reportState(); got != c.want {
			t.Errorf("%s: reportState = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestReportedRequest(t *testing.T) {
	for _, c := range []struct {
		reported string
		state    RebuildRequestState
		reason   Reason
	}{
		{"accepted|", RebuildRequestAccepted, ""},
		{"accepted||success|resolved:3/0", RebuildRequestAccepted, ""},
		{"unknown|rebuild_outcome_unknown", RebuildRequestUnknown, ReasonRebuildOutcomeUnknown},
		{"unknown|rebuild_outcome_unknown||resolved:1/0", RebuildRequestUnknown, ReasonRebuildOutcomeUnknown},
		{"refused|rebuild_forbidden", RebuildRequestRefused, ReasonRebuildForbidden},
		{"refused|rebuild_forbidden|failure|", RebuildRequestRefused, ReasonRebuildForbidden},
		{"intent", RebuildRequestIntent, ""},
		{"", "", ""},
	} {
		state, reason := reportedRequest(c.reported)
		if state != c.state || reason != c.reason {
			t.Errorf("%q: %q, %q; want %q, %q", c.reported, state, reason, c.state, c.reason)
		}
	}
}

// A Kubernetes Pod the cycle found no workload for may belong to the workload
// all the same (its owner may have been deleted while the cycle listed). A
// finding is not said to be gone while the image of such a Pod, in the
// workload's namespace and with its container name, has it or was not looked
// at for it.
func TestCheckWorkload_PodWithoutAKnownWorkload(t *testing.T) {
	const workload = "cronjob/prod/batch/app"
	on := func(im ImageInput, key string) ImageInput {
		im.Services = []ServiceRef{{Workload: key}}
		return im
	}
	f := fwFinding("CVE-1")
	requested := RebuildWorkload{Workload: workload, Entities: []string{fwA}, Findings: []RebuildFinding{f}}
	has := func(im ImageInput) ImageInput { return fwHolding(im, "CVE-1") }
	failed := fwImage('c')
	failed.Scan.Err = errors.New("scan failed")
	const stray = "container/prod/batch-28-abcde/app"

	for _, c := range []struct {
		name       string
		other      ImageInput
		state      RebuildImages
		gone, open []RebuildFinding
	}{
		{name: "its image has the finding", other: on(has(fwImage('c')), stray), state: RebuildImagesReplaced, open: []RebuildFinding{f}},
		{name: "its image is without the finding", other: on(fwImage('c'), stray), state: RebuildImagesReplaced, gone: []RebuildFinding{f}},
		{name: "its image was not scanned", other: on(failed, stray), state: RebuildImagesReplaced, open: []RebuildFinding{f}},
		{name: "its image was not analysed for the finding", other: on(fwUnanalysed(fwImage('c')), stray), state: RebuildImagesReplaced, open: []RebuildFinding{f}},
		{name: "it runs an earlier image", other: on(has(fwImage('a')), stray), state: RebuildImagesReplacing},
		{name: "a Pod of another namespace", other: on(has(fwImage('c')), "container/dev/batch-28-abcde/app"), state: RebuildImagesReplaced, gone: []RebuildFinding{f}},
		{name: "another container of a Pod", other: on(has(fwImage('c')), "container/prod/batch-28-abcde/sidecar"), state: RebuildImagesReplaced, gone: []RebuildFinding{f}},
		{name: "a container of another workload", other: on(has(fwImage('c')), "deployment/prod/web/app"), state: RebuildImagesReplaced, gone: []RebuildFinding{f}},
	} {
		got := fwCheck(requested, on(fwImage('b'), workload), c.other)
		want := RebuildWorkloadCheck{Workload: workload, Images: c.state, Entities: []string{fwB}, Gone: c.gone, Unverified: c.open}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, want)
		}
	}

	// A finding the workload's own image has remains, whatever such a Pod shows.
	got := fwCheck(requested, on(has(fwImage('b')), workload), on(fwUnanalysed(fwImage('c')), stray))
	want := RebuildWorkloadCheck{Workload: workload, Images: RebuildImagesReplaced, Entities: []string{fwB}, Remaining: []RebuildFinding{f}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the workload's image has the finding:\n got %+v\nwant %+v", got, want)
	}
	// Every such Pod has to show the finding gone: one that cannot keeps it open.
	const second = "container/prod/batch-29-fghij/app"
	got = fwCheck(requested, on(fwImage('b'), workload), on(fwImage('c'), stray), on(fwUnanalysed(fwImage('d')), second))
	want = RebuildWorkloadCheck{Workload: workload, Images: RebuildImagesReplaced, Entities: []string{fwB}, Unverified: []RebuildFinding{f}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("one of two Pods was not analysed:\n got %+v\nwant %+v", got, want)
	}
	got = fwCheck(requested, on(fwImage('b'), workload), on(fwImage('c'), stray), on(fwImage('d'), second))
	want = RebuildWorkloadCheck{Workload: workload, Images: RebuildImagesReplaced, Entities: []string{fwB}, Gone: []RebuildFinding{f}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("two Pods without the finding:\n got %+v\nwant %+v", got, want)
	}
}
