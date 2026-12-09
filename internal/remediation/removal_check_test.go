package remediation

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// removalPlanWith plans as removalPlan does, with the pull requests of
// removals the records hold.
func (e *dfEnv) removalPlanWith(t *testing.T, sim ApkSimulator, keep []string, proposals []RemovalProposal, dockerfiles []DockerfileMapping, inputs ...ImageInput) Plan {
	t.Helper()
	p, err := NewPlanner(Config{
		Registry: e.reg, Scanner: e.scn, Prepared: prepared,
		GitHub: e.gh, Dockerfiles: dockerfiles,
		Removal: &RemovalConfig{ObservationDays: 7, Keep: keep, Simulator: sim, Proposals: proposals},
		Now:     func() time.Time { return rmNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return p.Plan(context.Background(), inputs)
}

// proposalOf is the pull request of the removal an item proposes, as the
// records hold it.
func proposalOf(it RemovalItem, state PRState) RemovalProposal {
	p := RemovalProposal{
		Repository: it.Source.Repository, BaseBranch: it.Source.BaseBranch, Path: it.Source.Path,
		Location: "stages[0]", Number: 1, URL: "https://github.com/ex/app/pull/1", State: state, Record: removalRecordOf(&it),
	}
	for _, f := range it.Findings {
		if !f.Remains {
			p.Findings = append(p.Findings, FixTarget{Location: "stages[0]", VulnID: f.VulnID, Package: f.Package})
		}
	}
	return p
}

// firstRemoval is the removal the node image comes to with no pull request.
func firstRemoval(t *testing.T) RemovalItem {
	t.Helper()
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, nodeInput(t, "web", 'a')))
	if it.Category != CategoryPRCandidate {
		t.Fatalf("%s %s: %s", it.Category, it.Reason, it.Detail)
	}
	return it
}

// checkedWith plans again with the proposal and returns the only check the
// item of the build stage carries.
func checkedWith(t *testing.T, prop RemovalProposal, keep []string, sim ApkSimulator, inputs ...ImageInput) RemovalCheck {
	t.Helper()
	e, _, maps := nodeEnv(t, nodeDockerfile)
	if len(inputs) == 0 {
		inputs = []ImageInput{nodeInput(t, "web", 'a')}
	}
	it := onlyRemoval(t, e.removalPlanWith(t, sim, keep, []RemovalProposal{prop}, maps, inputs...))
	if len(it.Checks) != 1 || it.Checks[0].Number != prop.Number || it.Checks[0].State != prop.State {
		t.Fatalf("checks = %+v", it.Checks)
	}
	return it.Checks[0]
}

func wantOutcome(t *testing.T, ch RemovalCheck, o RemovalCheckOutcome, reason Reason) {
	t.Helper()
	if ch.Outcome != o || ch.Reason != reason {
		t.Fatalf("check %s/%s (%s), want %s/%s", ch.Outcome, ch.Reason, ch.Detail, o, reason)
	}
}

func TestRemovalCheckOfAnOpenPullRequestThatStillHolds(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	sim := &rmSim{t: t, name: "node24"}
	ch := checkedWith(t, prop, nil, sim)
	wantOutcome(t, ch, RemovalCheckSame, "")
	if len(ch.NowAdded)+len(ch.NowPurged)+len(ch.NoLongerPurged)+len(ch.InUse) != 0 || ch.URL != prop.URL {
		t.Errorf("check = %+v", ch)
	}
	// apk is run once for the removal proposed now and once more on the names
	// the pull request gives it.
	if len(sim.calls) != 2 || !reflect.DeepEqual(sim.calls[1].Remove, prop.Record.Remove) || !reflect.DeepEqual(sim.calls[1].Keep, prop.Record.Keep) {
		t.Errorf("%d simulations", len(sim.calls))
	}
}

func TestRemovalCheckFindsTheRemovalDiffers(t *testing.T) {
	first := firstRemoval(t)
	t.Run("other instructions", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		prop.Record.Added = append([]string(nil), prop.Record.Added...)
		prop.Record.Added[1] = "RUN /sbin/apk del --no-network apk-tools"
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"})
		wantOutcome(t, ch, RemovalCheckDiffers, "")
		if !reflect.DeepEqual(ch.NowAdded, first.Added) || len(ch.NowPurged)+len(ch.NoLongerPurged) != 0 {
			t.Errorf("check = %+v", ch)
		}
	})
	t.Run("a package that was listed and no longer goes", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		prop.Record.Removed = append(append([]RemovalPackage(nil), prop.Record.Removed...), RemovalPackage{Name: "zzz-gone", Version: "1-r0"})
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"})
		wantOutcome(t, ch, RemovalCheckDiffers, "")
		if !reflect.DeepEqual(ch.NoLongerPurged, []string{"zzz-gone"}) || len(ch.NowPurged) != 0 {
			t.Errorf("check = %+v", ch)
		}
	})
	t.Run("a package that goes now and was not listed", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		var removed []RemovalPackage
		for _, p := range prop.Record.Removed {
			if p.Name != "zlib" {
				removed = append(removed, p)
			}
		}
		prop.Record.Removed = removed
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"})
		wantOutcome(t, ch, RemovalCheckDiffers, "")
		if !reflect.DeepEqual(ch.NowPurged, []string{"zlib"}) || len(ch.NoLongerPurged) != 0 {
			t.Errorf("check = %+v", ch)
		}
	})
}

func TestRemovalCheckFindsAPackageInUse(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	zlib := apkremoval.Ref{Name: "zlib", Version: "1.4-r0"}
	in := nodeInput(t, "web", 'a')
	in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, zlib)
	ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in)
	wantOutcome(t, ch, RemovalCheckInUse, "")
	if !reflect.DeepEqual(ch.InUse, []string{"zlib"}) {
		t.Errorf("in use = %v", ch.InUse)
	}

	// What a container was seen to use counts although the records of
	// another image of the build stage cannot be read.
	e, _, maps := nodeEnv(t, nodeDockerfile)
	maps = append(maps, dfMapping("compose/p/web2", "Dockerfile", ""))
	bad := nodeInput(t, "web2", 'c')
	bad.Removal.Containers[0].InUse = append(bad.Removal.Containers[0].InUse, zlib)
	bad.Removal.Read = func(context.Context) RemovalRecords {
		return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "gone"}
	}
	it := onlyRemoval(t, e.removalPlanWith(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, nodeInput(t, "web", 'a'), bad))
	if len(it.Checks) != 1 {
		t.Fatalf("checks = %+v", it.Checks)
	}
	wantOutcome(t, it.Checks[0], RemovalCheckInUse, "")
	if !reflect.DeepEqual(it.Checks[0].InUse, []string{"zlib"}) {
		t.Errorf("in use = %v", it.Checks[0].InUse)
	}
}

func TestRemovalCheckFindsAReasonNotToPropose(t *testing.T) {
	first := firstRemoval(t)
	// The settings now keep a name the pull request deletes.
	ch := checkedWith(t, proposalOf(first, PRStateOpen), []string{"apk-tools"}, &rmSim{t: t, name: "node24"})
	wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalKeptByConfig)
	// They keep a package the deletion takes along: worked out again, the
	// removal would purge a package that must stay.
	ch = checkedWith(t, proposalOf(first, PRStateOpen), []string{"zlib"}, &rmSim{t: t, name: "node24"})
	wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalWouldRemoveKept)

	// The world file no longer holds a name the removal deletes.
	prop := proposalOf(first, PRStateOpen)
	prop.Record.Remove = []string{"apk-tools", "no-such-entry"}
	ch = checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"})
	wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalWorldChanged)

	// A package the removal keeps is gone from the image.
	prop = proposalOf(first, PRStateOpen)
	prop.Record.Keep = []string{"no-such-package"}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}), RemovalCheckBroken, ReasonRemovalWorldChanged)

	// A package the world holds already is not one to add.
	prop = proposalOf(first, PRStateOpen)
	prop.Record.Keep = []string{"busybox"}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}), RemovalCheckBroken, ReasonRemovalWorldChanged)

	// Without keeping the data package the removal would purge it too.
	prop = proposalOf(first, PRStateOpen)
	prop.Record.Keep = nil
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}), RemovalCheckBroken, ReasonRemovalDataOnly)

	// A package the removal purges is seen in use by a container, which ranks
	// before a reason of the settings.
	in := nodeInput(t, "web", 'a')
	in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "zlib", Version: "1.4-r0"})
	wantOutcome(t, checkedWith(t, proposalOf(first, PRStateOpen), []string{"zlib"}, &rmSim{t: t, name: "node24"}, in), RemovalCheckInUse, "")
}

func TestRemovalCheckThatCouldNotBeMade(t *testing.T) {
	first := firstRemoval(t)
	prop := proposalOf(first, PRStateOpen)
	for name, sim := range map[string]ApkSimulator{
		"apk could not be run": &rmSim{t: t, name: "node24", err: errors.New("no container")},
		"no work container":    nil,
	} {
		if name == "no work container" {
			e, _, maps := nodeEnv(t, nodeDockerfile)
			it := onlyRemoval(t, e.removalPlanWith(t, nil, nil, []RemovalProposal{prop}, maps, nodeInput(t, "web", 'a')))
			if len(it.Checks) != 1 {
				t.Fatalf("%s: checks = %+v", name, it.Checks)
			}
			wantOutcome(t, it.Checks[0], RemovalCheckUnknown, "")
			continue
		}
		wantOutcome(t, checkedWith(t, prop, nil, sim), RemovalCheckUnknown, "")
	}
	// apk ran and does not confirm what the removal purges: the removal would
	// not be proposed now.
	disagrees := &rmSim{t: t, name: "node24", tweak: func(r *ApkSimulationResult) { r.Del.Stderr = "WARNING: x\n" }}
	wantOutcome(t, checkedWith(t, prop, nil, disagrees), RemovalCheckBroken, ReasonRemovalSimulationMismatch)

	// A purged code package whose use cannot be judged.
	in := nodeInput(t, "web", 'a')
	use := in.Removal.Usage
	in.Removal.Usage = func(r apkremoval.Ref) apkremoval.Usage {
		if r.Name == "libcrypto3" {
			return apkremoval.UsageUnavailable
		}
		return use(r)
	}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in), RemovalCheckUnknown, "")

	// Records that cannot be read.
	in = nodeInput(t, "web", 'a')
	in.Removal.Read = func(context.Context) RemovalRecords {
		return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "gone"}
	}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in), RemovalCheckUnknown, "")
}

func TestRemovalCheckKeepsTheItemOfABuildStageWithNothingToPropose(t *testing.T) {
	first := firstRemoval(t)
	noFindings := func() ImageInput {
		in := nodeInput(t, "web", 'a')
		in.Scan.Findings = nil
		return in
	}
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	if p := e.removalPlanWith(t, sim, nil, nil, maps, noFindings()); len(p.RemovalItems) != 0 {
		t.Fatalf("an item without a proposal: %+v", p.RemovalItems)
	}
	// A proposal of a build stage the Dockerfile does not have at that place
	// does not keep this one. It is still checked for the one thing that
	// needs no stage: whether a container was seen to use what it removes.
	other := proposalOf(first, PRStateOpen)
	other.Location = "stages[3]"
	lost := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{other}, maps, noFindings()))
	if lost.Category != CategoryNoCandidate || lost.Reason != ReasonRemovalStageUnknown || lost.Key == first.Key || len(lost.Checks) != 1 {
		t.Fatalf("the item of a stage that was not found: %+v", lost)
	}
	wantOutcome(t, lost.Checks[0], RemovalCheckUnknown, "")
	used := noFindings()
	used.Removal.Containers[0].InUse = append(used.Removal.Containers[0].InUse, apkremoval.Ref{Name: first.Removed[0].Name, Version: first.Removed[0].Version})
	lost = onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{other}, maps, used))
	wantOutcome(t, lost.Checks[0], RemovalCheckInUse, "")

	// With no finding left on what it purges, the removal would not be
	// proposed now.
	it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{proposalOf(first, PRStateOpen)}, maps, noFindings()))
	if it.Category != CategoryNoCandidate || it.Reason != ReasonRemovalNothingRemovable || len(it.Added) != 0 {
		t.Errorf("the item proposes: %s %s", it.Category, it.Reason)
	}
	if len(it.Checks) != 1 {
		t.Fatalf("checks = %+v", it.Checks)
	}
	wantOutcome(t, it.Checks[0], RemovalCheckBroken, ReasonRemovalNothingRemovable)
	if it.Key != first.Key {
		t.Errorf("key %q, want %q", it.Key, first.Key)
	}
}

// A merged proposal is checked against what runs now. The images the pull
// request was made from are the ones of the first plan.
func TestRemovalCheckOfAMergedPullRequest(t *testing.T) {
	first := firstRemoval(t)

	t.Run("the image it was made from still runs", func(t *testing.T) {
		ch := checkedWith(t, proposalOf(first, PRStateMerged), nil, &rmSim{t: t, name: "node24"})
		wantOutcome(t, ch, RemovalMergedWaiting, "")
	})

	t.Run("a newer image that still holds what was removed", func(t *testing.T) {
		prop := proposalOf(first, PRStateMerged)
		prop.Record.Keep, prop.Findings = nil, nil
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'b'))
		wantOutcome(t, ch, RemovalMergedMismatch, "")
		var names []string
		for _, p := range ch.Left {
			names = append(names, p.Name)
		}
		if !reflect.DeepEqual(names, []string{"apk-tools", "libapk", "libcrypto3", "libssl3", "ssl_client", "zlib"}) || ch.Left[0].Version != "3.0.11-r0" {
			t.Errorf("left = %+v", ch.Left)
		}
		if len(ch.LeftFindings)+len(ch.Missing) != 0 {
			t.Errorf("check = %+v", ch)
		}
	})

	// The recorded image holds none of these names: a newer image built from
	// the changed Dockerfile is as the records of the node image are with
	// the removal's packages left out of the proposal.
	absent := func() RemovalProposal {
		prop := proposalOf(first, PRStateMerged)
		prop.Record.Remove = []string{"gone-a"}
		prop.Record.Keep = nil
		prop.Record.Removed = []RemovalPackage{{Name: "gone-a", Version: "1-r0"}, {Name: "gone-b", Version: "1-r0"}}
		prop.Findings = nil
		return prop
	}

	t.Run("a newer image without what was removed", func(t *testing.T) {
		wantOutcome(t, checkedWith(t, absent(), nil, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'b')), RemovalMergedApplied, "")
	})

	t.Run("a newer image that still has the findings", func(t *testing.T) {
		prop := absent()
		prop.Findings = []FixTarget{{Location: "stages[0]", VulnID: "CVE-libssl3", Package: pkgCoord("libssl3")}, {Location: "stages[0]", VulnID: "CVE-other", Package: pkgCoord("other")}}
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'b'))
		wantOutcome(t, ch, RemovalMergedMismatch, "")
		if !reflect.DeepEqual(ch.LeftFindings, []string{"CVE-libssl3 (libssl3)"}) || len(ch.Left)+len(ch.Missing) != 0 {
			t.Errorf("check = %+v", ch)
		}
	})

	t.Run("a newer image without a package the pull request keeps", func(t *testing.T) {
		// The data package is installed in the records but not in their world
		// file, as when the added line was dropped from the build.
		prop := absent()
		prop.Record.Keep = []string{"ca-certificates-bundle"}
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'b'))
		wantOutcome(t, ch, RemovalMergedMismatch, "")
		if !reflect.DeepEqual(ch.Missing, []string{"ca-certificates-bundle"}) || len(ch.Left)+len(ch.LeftFindings) != 0 {
			t.Errorf("check = %+v", ch)
		}
		prop.Record.Keep = []string{"not-installed"}
		ch = checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'b'))
		if ch.Outcome != RemovalMergedMismatch || !reflect.DeepEqual(ch.Missing, []string{"not-installed"}) {
			t.Errorf("check = %+v", ch)
		}
	})

	t.Run("an image that could not be checked", func(t *testing.T) {
		in := nodeInput(t, "web", 'b')
		in.Removal.Read = func(context.Context) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "gone"}
		}
		wantOutcome(t, checkedWith(t, absent(), nil, &rmSim{t: t, name: "node24"}, in), RemovalMergedUnknown, "")
		in = nodeInput(t, "web", 'b')
		in.Scan.Err = errors.New("scan failed")
		wantOutcome(t, checkedWith(t, absent(), nil, &rmSim{t: t, name: "node24"}, in), RemovalMergedUnknown, "")
	})

	t.Run("one image rebuilt and one not", func(t *testing.T) {
		e, _, maps := nodeEnv(t, nodeDockerfile)
		maps = append(maps, dfMapping("compose/p/web2", "Dockerfile", ""))
		prop := absent()
		it := onlyRemoval(t, e.removalPlanWith(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, nodeInput(t, "web", 'a'), nodeInput(t, "web2", 'b')))
		if len(it.Checks) != 1 {
			t.Fatalf("checks = %+v", it.Checks)
		}
		// 'a' is the image the pull request was made from, so only the
		// newer one is judged and the merge has not reached the other.
		wantOutcome(t, it.Checks[0], RemovalMergedWaiting, "")
	})
}
