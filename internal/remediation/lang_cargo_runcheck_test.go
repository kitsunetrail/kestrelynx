package remediation

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// trun is one check of a dependents run: the worlds before and after, what the
// run is for and the crates it named. members, when set, replaces the
// packages of the workspace read from the worlds.
type trun struct {
	before, after []tcr
	targets       []cargoRunTarget
	unlock        []string
	members       []*cargoManifest
	idx           *fakeCargoIndex
}

func (rc trun) input() (cargoCheckInput, *fakeCargoIndex) {
	idx := rc.idx
	if idx == nil {
		idx = tindex(rc.before, rc.after)
	}
	members := rc.members
	if members == nil {
		members = tmembers(rc.before)
	}
	return cargoCheckInput{
		before:  tlock(4, rc.before),
		after:   tlock(4, rc.after),
		members: members,
		record:  CargoRecord{LockVersion: 4},
		run:     &cargoRunInput{targets: rc.targets, unlock: rc.unlock},
	}, idx
}

func (rc trun) check(t *testing.T) (*CargoLockChange, *cargoRunResult, *updateFailure) {
	t.Helper()
	in, idx := rc.input()
	c := &cargoChecker{index: idx, spend: func() *updateFailure { return nil }}
	return c.checkRun(context.Background(), in)
}

func (rc trun) wantOK(t *testing.T) (*CargoLockChange, *cargoRunResult) {
	t.Helper()
	ch, res, f := rc.check(t)
	if f != nil {
		t.Fatalf("want the check to pass, got %s %s: %s", f.category, f.reason, f.detail)
	}
	return ch, res
}

func (rc trun) wantFail(t *testing.T, category Category, reason Reason, detail string) *updateFailure {
	t.Helper()
	ch, _, f := rc.check(t)
	if f == nil {
		t.Fatalf("want %s %s, the check passed: %+v", category, reason, ch)
	}
	if f.category != category || f.reason != reason {
		t.Fatalf("want %s %s, got %s %s: %s", category, reason, f.category, f.reason, f.detail)
	}
	if !strings.Contains(f.detail, detail) {
		t.Fatalf("detail %q lacks %q", f.detail, detail)
	}
	return f
}

// runner makes the state of a check as it is once the targets of the run have
// been found, for calling the steps that follow one by one.
func (rc trun) runner(t *testing.T) *cargoCheckRun {
	t.Helper()
	in, idx := rc.input()
	c := &cargoChecker{index: idx, spend: func() *updateFailure { return nil }}
	r := &cargoCheckRun{ctx: context.Background(), c: c, in: in, rels: map[string]map[string]CargoRelease{}, bytes: &cargoIndexBudget{}}
	var err error
	if r.before, err = parseCargoLock(in.before); err != nil {
		t.Fatal(err)
	}
	if r.after, err = parseCargoLock(in.after); err != nil {
		t.Fatal(err)
	}
	r.manifests = map[string]*cargoManifest{}
	for _, m := range in.members {
		r.manifests[cargoMemberKey(m.name, m.version)] = m
	}
	r.idxB, r.idxA = map[string]int{}, map[string]int{}
	for i, c := range r.before.crates {
		r.idxB[cargoKey(c)] = i
	}
	for i, c := range r.after.crates {
		r.idxA[cargoKey(c)] = i
	}
	if f := r.checkRunTargets(); f != nil {
		t.Fatalf("%s: %s", f.reason, f.detail)
	}
	return r
}

func rbound(name, from, bound string) cargoRunTarget {
	return cargoRunTarget{name: name, from: from, bound: bound}
}

func rdeps(name, from string) cargoRunTarget {
	return cargoRunTarget{name: name, from: from, dependents: true}
}

// worldT is an application that depends on tempfile, which depends on
// fastrand and remove_dir_all; the new tempfile takes a newer fastrand and
// drops remove_dir_all.
func worldT() (before, after []tcr) {
	before = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tempfile 3.3.0"}, decl: []string{"tempfile=^3"}},
		{name: "fastrand", ver: "1.9.0"},
		{name: "remove_dir_all", ver: "0.5.3"},
		{name: "tempfile", ver: "3.3.0", deps: []string{"fastrand 1.9.0", "remove_dir_all 0.5.3"}, decl: []string{"fastrand=^1", "remove_dir_all=^0.5"}},
	}
	after = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tempfile 3.27.0"}, decl: []string{"tempfile=^3"}},
		{name: "fastrand", ver: "2.5.0"},
		{name: "tempfile", ver: "3.27.0", deps: []string{"fastrand 2.5.0"}, decl: []string{"fastrand=^2"}},
	}
	return
}

func caseT() trun {
	b, a := worldT()
	return trun{before: b, after: a, unlock: []string{"tempfile@3.3.0"}, targets: []cargoRunTarget{rdeps("remove_dir_all", "0.5.3")}}
}

func TestCargoRunTempfileShape(t *testing.T) {
	ch, res := caseT().wantOK(t)
	if !res.cut["remove_dir_all@0.5.3"] || res.remains["remove_dir_all@0.5.3"] {
		t.Fatalf("result %+v", res)
	}
	if _, ok := res.successor["remove_dir_all@0.5.3"]; ok {
		t.Fatalf("successor %+v", res.successor)
	}
	if ch.LockVersionFrom != 4 || ch.LockVersionTo != 4 || len(ch.Moved) != 2 {
		t.Fatalf("change %+v", ch)
	}
}

func TestCargoRunEntryPoint(t *testing.T) {
	rc := caseT()
	in, idx := rc.input()
	c := &cargoChecker{index: idx, spend: func() *updateFailure { return nil }}

	noRun := in
	noRun.run = nil
	if _, _, f := c.checkRun(context.Background(), noRun); f == nil || f.category != CategoryFailed || f.reason != ReasonUpdateInputInvalid {
		t.Fatalf("got %+v", f)
	}
	both := in
	both.targets = []cargoCheckTarget{tgt("tempfile", "3.3.0", "3.27.0")}
	if _, _, f := c.checkRun(context.Background(), both); f == nil || f.category != CategoryFailed || f.reason != ReasonUpdateInputInvalid {
		t.Fatalf("got %+v", f)
	}
	if _, _, f := (&cargoChecker{}).checkRun(context.Background(), in); f == nil || f.category != CategoryFailed {
		t.Fatalf("got %+v", f)
	}
}

func TestCargoRunInputRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		mod    func(*trun)
		detail string
	}{
		"no target": {func(rc *trun) { rc.targets = nil }, "names no crate"},
		"no unlock": {func(rc *trun) { rc.unlock = nil }, "names no crate"},
		"target twice": {func(rc *trun) {
			rc.targets = append(rc.targets, rdeps("Remove-Dir-All", "0.5.3"))
		}, "given twice"},
		"target not in the lock": {func(rc *trun) {
			rc.targets = []cargoRunTarget{rdeps("remove_dir_all", "0.5.4")}
		}, "has no remove_dir_all 0.5.4"},
		"target of another name": {func(rc *trun) {
			rc.targets = []cargoRunTarget{rdeps("nothing", "1.0.0")}
		}, "has no nothing 1.0.0"},
		"unlock not in the lock": {func(rc *trun) {
			rc.unlock = []string{"tempfile@3.9.9"}
		}, "tempfile@3.9.9"},
		"unlock of another name": {func(rc *trun) {
			rc.unlock = []string{"tempfile@3.3.0", "nothing@1.0.0"}
		}, "nothing@1.0.0"},
		"unlock without a version": {func(rc *trun) {
			rc.unlock = []string{"tempfile"}
		}, "tempfile"},
		"bound and dependents": {func(rc *trun) {
			rc.targets = []cargoRunTarget{{name: "remove_dir_all", from: "0.5.3", bound: "0.5.4", dependents: true}}
		}, "both or neither"},
		"neither": {func(rc *trun) {
			rc.targets = []cargoRunTarget{{name: "remove_dir_all", from: "0.5.3"}}
		}, "both or neither"},
		"bound not a version": {func(rc *trun) {
			rc.targets = []cargoRunTarget{rbound("remove_dir_all", "0.5.3", "latest")}
		}, "not a version"},
	} {
		rc := caseT()
		c.mod(&rc)
		_, _, f := rc.check(t)
		if f == nil || f.category != CategoryFailed || f.reason != ReasonUpdateInputInvalid {
			t.Fatalf("%s: got %+v", name, f)
		}
		if !strings.Contains(f.detail, c.detail) {
			t.Fatalf("%s: detail %q lacks %q", name, f.detail, c.detail)
		}
	}
}

// worldU is an application that depends on serde alone.
func worldU() (before, after []tcr) {
	before = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"serde 1.0.100"}, decl: []string{"serde=^1"}},
		{name: "serde", ver: "1.0.100"},
	}
	after = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"serde 1.0.150"}, decl: []string{"serde=^1"}},
		{name: "serde", ver: "1.0.150"},
	}
	return
}

func caseU(bound string) trun {
	b, a := worldU()
	return trun{before: b, after: a, unlock: []string{"serde@1.0.100"}, targets: []cargoRunTarget{rbound("serde", "1.0.100", bound)}}
}

func TestCargoRunUpdateCandidateBound(t *testing.T) {
	// At or above the bound.
	_, res := caseU("1.0.120").wantOK(t)
	if res.successor["serde@1.0.100"] != "1.0.150" || res.remains["serde@1.0.100"] {
		t.Fatalf("result %+v", res)
	}
	caseU("1.0.150").wantOK(t)

	// Below the bound.
	f := caseU("1.0.151").wantFail(t, CategoryManual, ReasonTargetNotUpdated, "below 1.0.151")
	if f.pkgs["serde@1.0.100"].reason != ReasonTargetNotUpdated {
		t.Fatalf("the failure is not of serde: %+v", f)
	}

	// The file is returned as it was, with the original version in place.
	rc := caseU("1.0.120")
	rc.after = rc.before
	rc.wantFail(t, CategoryManual, ReasonTargetNotUpdated, "does not take serde 1.0.100")

	// Another series took its place, which is no successor.
	rc = caseU("1.0.120")
	tpick(rc.after, "serde").ver = "2.0.0"
	tpick(rc.after, "app").deps = []string{"serde 2.0.0"}
	rc.wantFail(t, CategoryManual, ReasonTargetNotUpdated, "does not take serde 1.0.100")
}

// worldRunSame is an application that depends on old, which depends on serde 1, and
// on serde 0.9; the new old depends on serde 2.
func worldRunSame() (before, after []tcr) {
	before = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.0.0", "serde 0.9.0"}, decl: []string{"old=^1", "serde=^0.9"}},
		{name: "old", ver: "1.0.0", deps: []string{"serde 1.0.0"}, decl: []string{"serde=^1"}},
		{name: "serde", ver: "0.9.0"},
		{name: "serde", ver: "1.0.0"},
	}
	after = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"old 1.1.0", "serde 0.9.8"}, decl: []string{"old=^1", "serde=^0.9"}},
		{name: "old", ver: "1.1.0", deps: []string{"serde 2.0.0"}, decl: []string{"serde=^2"}},
		{name: "serde", ver: "0.9.8"},
		{name: "serde", ver: "2.0.0"},
	}
	return
}

func TestCargoRunSameName(t *testing.T) {
	b, a := worldRunSame()
	candidate := rbound("serde", "0.9.0", "0.9.5")
	rc := trun{before: b, after: a, unlock: []string{"old@1.0.0", "serde@0.9.0"}, targets: []cargoRunTarget{candidate}}

	// A name of an update candidate gains a version that is no one's
	// successor.
	rc.wantFail(t, CategoryManual, ReasonMultipleVersions, "serde at 2.0.0")

	// A dependents target of the name lets the crates that used it move to
	// another series of it.
	rc.targets = []cargoRunTarget{candidate, rdeps("serde", "1.0.0")}
	_, res := rc.wantOK(t)
	if res.successor["serde@0.9.0"] != "0.9.8" || !res.cut["serde@1.0.0"] {
		t.Fatalf("result %+v", res)
	}
	if _, ok := res.successor["serde@1.0.0"]; ok {
		t.Fatalf("successor %+v", res.successor)
	}

	// A new version that is the successor of a crate of the run is fine.
	rc = caseU("1.0.120")
	rc.wantOK(t)
}

func TestCargoRunScope(t *testing.T) {
	// What the unlocked crate reaches moves, and a crate added under its new
	// version is in scope too.
	rc := caseT()
	tpick(rc.after, "tempfile").deps = []string{"fastrand 2.5.0", "once_cell 1.0.0"}
	tpick(rc.after, "tempfile").decl = []string{"fastrand=^2", "once_cell=^1"}
	rc.after = append(rc.after, tcr{name: "once_cell", ver: "1.0.0"})
	ch, res := rc.wantOK(t)
	var others []string
	for _, o := range ch.Others {
		others = append(others, fmt.Sprintf("%s %s>%s", o.Name, o.From, o.To))
	}
	want := "fastrand >2.5.0,fastrand 1.9.0>,once_cell >1.0.0,tempfile 3.3.0>3.27.0"
	if strings.Join(others, ",") != want {
		t.Fatalf("others %v, want %s", others, want)
	}
	changed := map[string]bool{}
	for i := range res.changed {
		changed[res.after.crates[i].name] = true
	}
	// tempfile is unlocked but not a crate the run is for: the package of the
	// workspace that moved to its new version stands for no change itself;
	// the new version it depends on does.
	if !changed["once_cell"] || !changed["tempfile"] || !changed["fastrand"] || changed["app"] {
		t.Fatalf("changed %v", changed)
	}

	// A crate outside everything the run names changes version.
	rc = caseT()
	tpick(rc.before, "app").deps = []string{"rand 0.8.0", "tempfile 3.3.0"}
	tpick(rc.before, "app").decl = []string{"rand=^0.8", "tempfile=^3"}
	tpick(rc.after, "app").deps = []string{"rand 0.8.1", "tempfile 3.27.0"}
	tpick(rc.after, "app").decl = []string{"rand=^0.8", "tempfile=^3"}
	rc.before = append(rc.before, tcr{name: "rand", ver: "0.8.0"})
	rc.after = append(rc.after, tcr{name: "rand", ver: "0.8.1"})
	rc.wantFail(t, CategoryManual, ReasonUnexplainedDiff, "rand")

	// Neither is a crate outside it that is added.
	rc = caseT()
	rc.after = append(rc.after, tcr{name: "extra", ver: "1.0.0"})
	tpick(rc.after, "app").deps = []string{"extra 1.0.0", "tempfile 3.27.0"}
	rc.wantFail(t, CategoryManual, ReasonUnexplainedDiff, "extra")
}

// worldM is an application that depends on dep, which the run moves.
func worldM() (before, after []tcr) {
	before = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"dep 3.3.0"}, decl: []string{"dep=3"}},
		{name: "dep", ver: "3.3.0"},
	}
	after = []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"dep 3.27.0"}, decl: []string{"dep=3"}},
		{name: "dep", ver: "3.27.0"},
	}
	return
}

func TestCargoRunMovedMemberDeps(t *testing.T) {
	b, a := worldM()
	rc := trun{before: b, after: a, unlock: []string{"dep@3.3.0"}, targets: []cargoRunTarget{rbound("dep", "3.3.0", "3.20.0")}}

	// The package declares the crate twice, and both resolved to the one
	// version of its series.
	m := tmembers(b)[0]
	m.deps = append(m.deps, cargoDep{table: "build-dependencies", key: "dep", pkg: "dep", req: "=3.3.0"})
	rc.members = []*cargoManifest{m}
	rc.wantFail(t, CategoryManual, ReasonRangeExcludesFix, `"=3.3.0"`)

	m = tmembers(b)[0]
	m.deps = append(m.deps, cargoDep{table: "build-dependencies", key: "dep", pkg: "dep", req: "3"})
	rc.members = []*cargoManifest{m}
	rc.wantOK(t)

	// One declaration that excludes the new version.
	rc.members = nil
	tpick(rc.before, "app").decl = []string{"dep==3.3.0"}
	rc.wantFail(t, CategoryManual, ReasonRangeExcludesFix, `"=3.3.0"`)
}

func TestCargoRunMemberDepToAnotherSeries(t *testing.T) {
	b, a := worldM()
	tpick(a, "dep").ver = "4.0.0"
	tpick(a, "app").deps = []string{"dep 4.0.0"}
	rc := trun{before: b, after: a, unlock: []string{"dep@3.3.0"}, targets: []cargoRunTarget{rdeps("dep", "3.3.0")}}
	rc.wantFail(t, CategoryManual, ReasonUnexplainedDiff, "now depends on dep 4.0.0")
}

// cutWorld is a package that depends on parent, which depends on tgt, the
// crate the run is for; parent is what the run raises.
func cutWorld(afterParent tcr, extra ...tcr) trun {
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"parent 1.0.0"}, decl: []string{"parent=^1"}},
		{name: "parent", ver: "1.0.0", deps: []string{"tgt 1.2.0"}, decl: []string{"tgt=^1"}},
		{name: "tgt", ver: "1.2.0"},
	}
	after := append([]tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"parent 1.1.0"}, decl: []string{"parent=^1"}},
		afterParent,
	}, extra...)
	return trun{before: before, after: after, unlock: []string{"parent@1.0.0"}, targets: []cargoRunTarget{rdeps("tgt", "1.2.0")}}
}

func wantCut(t *testing.T, rc trun, want bool) {
	t.Helper()
	_, res := rc.wantOK(t)
	if res.cut["tgt@1.2.0"] != want {
		t.Fatalf("cut %v, want %v", res.cut["tgt@1.2.0"], want)
	}
}

func TestCargoCutBackedByDeclarations(t *testing.T) {
	// The new parent does not declare the crate at all.
	wantCut(t, cutWorld(tcr{name: "parent", ver: "1.1.0"}), true)

	// It declares it as optional, with a requirement that takes its series.
	wantCut(t, cutWorld(tcr{name: "parent", ver: "1.1.0", decl: []string{"tgt?=^1"}}), false)

	// It declares it as optional, with one that does not.
	wantCut(t, cutWorld(tcr{name: "parent", ver: "1.1.0", decl: []string{"tgt?=^2"}}), true)

	// It declares it, not as optional, with a requirement that takes series 1
	// and 2, and has the one edge, to a 2.x crate it allows.
	wantCut(t, cutWorld(
		tcr{name: "parent", ver: "1.1.0", deps: []string{"tgt 2.0.0"}, decl: []string{"tgt=>=1, <3"}},
		tcr{name: "tgt", ver: "2.0.0"}), true)

	// A requirement that takes the series from a version above the target's
	// (the target is at 1.2.0, the series is 1).
	wantCut(t, cutWorld(tcr{name: "parent", ver: "1.1.0", decl: []string{"tgt?=>=1.3, <2"}}), false)

	// A requirement that is not read.
	wantCut(t, cutWorld(tcr{name: "parent", ver: "1.1.0", decl: []string{"tgt?=^1.0.0-alpha"}}), false)
}

func TestCargoCutBackedTwoEdges(t *testing.T) {
	// The declaration takes series 1 and above, and the new parent has an edge
	// to two versions of the name: the check of the declarations refuses such a
	// file, so cutBacked is asked directly.
	rc := cutWorld(
		tcr{name: "parent", ver: "1.1.0", deps: []string{"tgt 2.0.0", "tgt 3.0.0"}, decl: []string{"tgt=>=1"}},
		tcr{name: "tgt", ver: "2.0.0"}, tcr{name: "tgt", ver: "3.0.0"})
	if ok, f := rc.runner(t).cutBacked(rdeps("tgt", "1.2.0")); f != nil || ok {
		t.Fatalf("two edges: %v %+v", ok, f)
	}
	// With the one edge it is backed.
	rc = cutWorld(
		tcr{name: "parent", ver: "1.1.0", deps: []string{"tgt 2.0.0"}, decl: []string{"tgt=>=1"}},
		tcr{name: "tgt", ver: "2.0.0"})
	if ok, f := rc.runner(t).cutBacked(rdeps("tgt", "1.2.0")); f != nil || !ok {
		t.Fatalf("one edge: %v %+v", ok, f)
	}
	// One edge, to a crate the requirement does not allow.
	rc = cutWorld(
		tcr{name: "parent", ver: "1.1.0", deps: []string{"tgt 3.0.0"}, decl: []string{"tgt=>=1, <3"}},
		tcr{name: "tgt", ver: "3.0.0"})
	if ok, f := rc.runner(t).cutBacked(rdeps("tgt", "1.2.0")); f != nil || ok {
		t.Fatalf("edge outside the requirement: %v %+v", ok, f)
	}
}

func TestCargoCutBackedThroughIntermediateParent(t *testing.T) {
	world := func(afterParent tcr) trun {
		before := []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"parent 1.0.0"}, decl: []string{"parent=^1"}},
			{name: "mid", ver: "1.0.0", deps: []string{"tgt 1.2.0"}, decl: []string{"tgt=^1"}},
			{name: "parent", ver: "1.0.0", deps: []string{"mid 1.0.0"}, decl: []string{"mid=^1"}},
			{name: "tgt", ver: "1.2.0"},
		}
		after := []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"parent 1.1.0"}, decl: []string{"parent=^1"}},
			afterParent,
		}
		return trun{before: before, after: after, unlock: []string{"parent@1.0.0"}, targets: []cargoRunTarget{rdeps("tgt", "1.2.0")}}
	}
	// mid goes away with parent's new version, which does not declare it.
	wantCut(t, world(tcr{name: "parent", ver: "1.1.0"}), true)

	// The new parent declares mid, which could still bring the crate back.
	wantCut(t, world(tcr{name: "parent", ver: "1.1.0", decl: []string{"mid?=^1"}}), false)
}

func TestCargoCutBackedDirect(t *testing.T) {
	// A package of the workspace depended on the crate.
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"tgt 1.2.0"}, decl: []string{"tgt=^1"}},
		{name: "tgt", ver: "1.2.0"},
	}
	after := []tcr{{name: "app", ver: "0.1.0", member: true}, {name: "tgt", ver: "1.2.0"}}
	rc := trun{before: before, after: after, unlock: []string{"tgt@1.2.0"}, targets: []cargoRunTarget{rdeps("tgt", "1.2.0")}}
	r := rc.runner(t)
	if ok, f := r.cutBacked(rdeps("tgt", "1.2.0")); f != nil || ok {
		t.Fatalf("package of the workspace: %v %+v", ok, f)
	}

	// A parent kept at the same version, with its declarations as they were,
	// whose edge is gone.
	rc = cutWorld(tcr{name: "parent", ver: "1.0.0", decl: []string{"tgt=^1"}})
	tpick(rc.after, "app").deps = []string{"parent 1.0.0"}
	r = rc.runner(t)
	if ok, f := r.cutBacked(rdeps("tgt", "1.2.0")); f != nil || ok {
		t.Fatalf("parent kept: %v %+v", ok, f)
	}

	// The same parent kept, but its declaration at that version is not for
	// the crate.
	rc = cutWorld(tcr{name: "parent", ver: "1.0.0"})
	tpick(rc.after, "app").deps = []string{"parent 1.0.0"}
	r = rc.runner(t)
	if ok, f := r.cutBacked(rdeps("tgt", "1.2.0")); f != nil || !ok {
		t.Fatalf("parent kept without the declaration: %v %+v", ok, f)
	}
}

func TestCargoRunChanged(t *testing.T) {
	world := func() trun {
		before := []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"other 1.0.0", "tempfile 3.3.0"}, decl: []string{"other=^1", "tempfile=^3"}},
			{name: "fastrand", ver: "1.9.0"},
			{name: "libc", ver: "0.2.0"},
			{name: "other", ver: "1.0.0", deps: []string{"libc 0.2.0", "tempfile 3.3.0"}, decl: []string{"libc=^0.2", "tempfile=^3"}},
			{name: "tempfile", ver: "3.3.0", deps: []string{"fastrand 1.9.0"}, decl: []string{"fastrand=^1"}},
		}
		after := []tcr{
			{name: "app", ver: "0.1.0", member: true, deps: []string{"other 1.0.0", "tempfile 3.27.0"}, decl: []string{"other=^1", "tempfile=^3"}},
			{name: "fastrand", ver: "1.9.0"},
			{name: "libc", ver: "0.2.0"},
			{name: "other", ver: "1.0.0", deps: []string{"libc 0.2.0", "tempfile 3.27.0"}, decl: []string{"libc=^0.2", "tempfile=^3"}},
			{name: "tempfile", ver: "3.27.0", deps: []string{"fastrand 1.9.0"}, decl: []string{"fastrand=^1"}},
		}
		return trun{before: before, after: after, unlock: []string{"tempfile@3.3.0"}, targets: []cargoRunTarget{rbound("tempfile", "3.3.0", "3.20.0")}}
	}
	changed := func(rc trun) []string {
		t.Helper()
		r := rc.runner(t)
		var out []string
		for i := range r.runChanged() {
			c := r.after.crates[i]
			out = append(out, c.name+" "+c.version)
		}
		sort.Strings(out)
		return out
	}
	join := func(s []string) string { return strings.Join(s, ",") }

	// Dependencies that only moved to the successor are no change; the new
	// version itself is an added crate.
	if got := join(changed(world())); got != "tempfile 3.27.0" {
		t.Fatalf("changed %s", got)
	}

	// A kept crate that loses another dependency.
	rc := world()
	tpick(rc.after, "other").deps = []string{"tempfile 3.27.0"}
	if got := join(changed(rc)); got != "other 1.0.0,tempfile 3.27.0" {
		t.Fatalf("changed %s", got)
	}

	// A kept crate that gains one.
	rc = world()
	tpick(rc.after, "fastrand").deps = []string{"libc 0.2.0"}
	if got := join(changed(rc)); got != "fastrand 1.9.0,tempfile 3.27.0" {
		t.Fatalf("changed %s", got)
	}

	// A package of the workspace that gains a dependency stands for none
	// itself: the crate it now depends on does.
	rc = world()
	tpick(rc.after, "app").deps = []string{"libc 0.2.0", "other 1.0.0", "tempfile 3.27.0"}
	if got := join(changed(rc)); got != "libc 0.2.0,tempfile 3.27.0" {
		t.Fatalf("changed %s", got)
	}
}

func TestCargoRunDescribe(t *testing.T) {
	// The successor, and none.
	b, a := worldT()
	rc := trun{before: b, after: a, unlock: []string{"tempfile@3.3.0"}, targets: []cargoRunTarget{rbound("tempfile", "3.3.0", "3.20.0"), rdeps("remove_dir_all", "0.5.3")}}
	ch, _ := rc.wantOK(t)
	wantTargets := []CargoCrateChange{{"tempfile", "3.3.0", "3.27.0"}, {"remove_dir_all", "0.5.3", ""}}
	if fmt.Sprint(ch.Targets) != fmt.Sprint(wantTargets) {
		t.Fatalf("targets %+v", ch.Targets)
	}
	// The two series of fastrand are two slots, and remove_dir_all is a
	// crate of the run.
	wantOthers := []CargoCrateChange{{"fastrand", "", "2.5.0"}, {"fastrand", "1.9.0", ""}}
	if fmt.Sprint(ch.Others) != fmt.Sprint(wantOthers) {
		t.Fatalf("others %+v", ch.Others)
	}
	var moved []string
	for _, m := range ch.Moved {
		moved = append(moved, m.Name+" "+m.Version)
	}
	if strings.Join(moved, ",") != "fastrand 2.5.0,tempfile 3.27.0" {
		t.Fatalf("moved %v", moved)
	}

	// The original version remains, held by a crate outside the run, while
	// the crates that used it go to another series.
	before := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"other 1.0.0", "tempfile 3.3.0"}, decl: []string{"other=^1", "tempfile=^3"}},
		{name: "fastrand", ver: "1.9.0"},
		{name: "other", ver: "1.0.0", deps: []string{"fastrand 1.9.0"}, decl: []string{"fastrand=^1"}},
		{name: "remove_dir_all", ver: "0.5.3"},
		{name: "tempfile", ver: "3.3.0", deps: []string{"fastrand 1.9.0", "remove_dir_all 0.5.3"}, decl: []string{"fastrand=^1", "remove_dir_all=^0.5"}},
	}
	after := []tcr{
		{name: "app", ver: "0.1.0", member: true, deps: []string{"other 1.0.0", "tempfile 3.27.0"}, decl: []string{"other=^1", "tempfile=^3"}},
		{name: "fastrand", ver: "1.9.0"},
		{name: "fastrand", ver: "2.5.0"},
		{name: "other", ver: "1.0.0", deps: []string{"fastrand 1.9.0"}, decl: []string{"fastrand=^1"}},
		{name: "tempfile", ver: "3.27.0", deps: []string{"fastrand 2.5.0"}, decl: []string{"fastrand=^2"}},
	}
	rc = trun{before: before, after: after, unlock: []string{"tempfile@3.3.0"}, targets: []cargoRunTarget{rdeps("fastrand", "1.9.0"), rdeps("remove_dir_all", "0.5.3")}}
	ch, res := rc.wantOK(t)
	if !res.remains["fastrand@1.9.0"] {
		t.Fatalf("result %+v", res)
	}
	wantTargets = []CargoCrateChange{{"fastrand", "1.9.0", "1.9.0"}, {"remove_dir_all", "0.5.3", ""}}
	if fmt.Sprint(ch.Targets) != fmt.Sprint(wantTargets) {
		t.Fatalf("targets %+v", ch.Targets)
	}
	wantOthers = []CargoCrateChange{{"fastrand", "", "2.5.0"}, {"tempfile", "3.3.0", "3.27.0"}}
	if fmt.Sprint(ch.Others) != fmt.Sprint(wantOthers) {
		t.Fatalf("others %+v", ch.Others)
	}
}

func TestCargoReqOverlapsSeries(t *testing.T) {
	type want struct{ overlap, evaluable bool }
	for _, c := range []struct {
		req, series string // series is given as a version of it
		want        want
	}{
		// Caret, tilde and exact.
		{"^1.2", "1.5.0", want{true, true}},
		{"1", "1.5.0", want{true, true}},
		{"^2", "1.5.0", want{false, true}},
		{"~1.2", "1.5.0", want{true, true}},
		{"~1.2.3", "1.0.0", want{true, true}},
		{"^0.3.1", "0.3.0", want{true, true}},
		{"^0.3.1", "1.0.0", want{false, true}},
		{"^0.4", "0.3.0", want{false, true}},
		{"^0.3", "0.3.9", want{true, true}},
		{"=1.2.3", "1.0.0", want{true, true}},
		{"=1.2.3", "0.3.0", want{false, true}},
		{"=2.0.0", "1.0.0", want{false, true}},
		// Ranges and exclusive bounds.
		{">1.9.9, <2", "1.0.0", want{true, true}},
		{">=2", "1.0.0", want{false, true}},
		{"<1", "1.0.0", want{false, true}},
		{"<=1.0.0", "1.4.0", want{true, true}},
		{"<=0.9.9", "1.0.0", want{false, true}},
		{">1.9.9, <1.9.10", "1.0.0", want{false, true}},
		{">=1.3, <2", "1.2.0", want{true, true}},
		{">=1, <3", "1.0.0", want{true, true}},
		{">=1, <3", "2.0.0", want{true, true}},
		{">=1, <3", "3.0.0", want{false, true}},
		// Wildcards.
		{"*", "1.0.0", want{true, true}},
		{"*", "0.3.0", want{true, true}},
		{"1.*", "1.0.0", want{true, true}},
		{"1.*", "0.3.0", want{false, true}},
		{"1.2.*", "1.0.0", want{true, true}},
		{"0.*", "1.0.0", want{false, true}},
		{"0.*", "0.3.0", want{true, true}},
		// The series 0.3.
		{"^0.3.0", "0.3.0", want{true, true}},
		{"~0.3", "0.3.0", want{true, true}},
		{">=0.3.5", "0.3.0", want{true, true}},
		{">=0.4", "0.3.0", want{false, true}},
		{"<0.3", "0.3.0", want{false, true}},
		{"1", "0.3.0", want{false, true}},
		// The series 0.0.5.
		{"^0.0.5", "0.0.5", want{true, true}},
		{"^0.0.6", "0.0.5", want{false, true}},
		{"^0.0.4", "0.0.5", want{false, true}},
		{"=0.0.5", "0.0.5", want{true, true}},
		{"=0.0.4", "0.0.5", want{false, true}},
		{"^0.0", "0.0.5", want{true, true}},
		{">=0.0.5", "0.0.5", want{true, true}},
		{">0.0.5", "0.0.5", want{false, true}},
		{"<0.0.5", "0.0.5", want{false, true}},
		{"<=0.0.5", "0.0.5", want{true, true}},
		// Requirements that are not read.
		{"^1.0.0-alpha", "1.0.0", want{false, false}},
		{"", "1.0.0", want{false, false}},
		{"~>1", "1.0.0", want{false, false}},
		{">=1, *", "1.0.0", want{false, false}},
	} {
		v, ok := parseCargoVersion(c.series)
		if !ok {
			t.Fatalf("%s is not a version", c.series)
		}
		overlap, evaluable := cargoReqOverlapsSeries(c.req, v)
		if overlap != c.want.overlap || evaluable != c.want.evaluable {
			t.Errorf("%q against the series of %s: got (%v, %v), want (%v, %v)", c.req, c.series, overlap, evaluable, c.want.overlap, c.want.evaluable)
		}
	}
}
