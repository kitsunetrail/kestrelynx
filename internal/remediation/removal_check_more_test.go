package remediation

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// checkedOn is checkedWith on a Dockerfile of the test's own.
func checkedOn(t *testing.T, dockerfile string, prop RemovalProposal, keep []string, sim ApkSimulator, inputs ...ImageInput) RemovalCheck {
	t.Helper()
	e, _, maps := nodeEnv(t, dockerfile)
	it := onlyRemoval(t, e.removalPlanWith(t, sim, keep, []RemovalProposal{prop}, maps, inputs...))
	if len(it.Checks) != 1 {
		t.Fatalf("checks = %+v", it.Checks)
	}
	return it.Checks[0]
}

// A pull request is not said to hold while its containers have been observed
// for less than the days asked.
func TestRemovalCheckOfAnOpenPullRequestWaitsForTheObservation(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	in := nodeInput(t, "web", 'a')
	in.Removal.Containers[0].ObservedSince = rmNow.Add(-3 * 24 * time.Hour)
	ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in)
	wantOutcome(t, ch, RemovalCheckUnknown, "")
	if ch.Detail == "" {
		t.Errorf("check = %+v", ch)
	}
}

// What the Dockerfile shows against the removal is found before what cannot be
// judged, so a SHELL instruction is the reason even when the use of a purged
// package is unavailable.
func TestRemovalCheckFindsTheDockerfileBeforeWhatCannotBeJudged(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	withShell := "FROM node:24-alpine\nSHELL [\"/bin/bash\", \"-c\"]\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"main.js\"]\n"
	in := nodeInput(t, "web", 'a')
	use := in.Removal.Usage
	in.Removal.Usage = func(r apkremoval.Ref) apkremoval.Usage {
		if r.Name == "libcrypto3" {
			return apkremoval.UsageUnavailable
		}
		return use(r)
	}
	ch := checkedOn(t, withShell, prop, nil, &rmSim{t: t, name: "node24"}, in)
	wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalDockerfileShell)
}

// A pull request whose purged packages have no finding any more would not be
// proposed now.
func TestRemovalCheckFindsNothingLeftToRemove(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	in := nodeInput(t, "web", 'a')
	in.Scan.Findings = nil
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in), RemovalCheckBroken, ReasonRemovalNothingRemovable)
}

// A name to remove that leads to no package with a finding, or a package to
// keep that would stay anyway, means the removal would be chosen differently.
func TestRemovalCheckFindsTheSelectionWouldChange(t *testing.T) {
	first := firstRemoval(t)
	t.Run("a name that purges only packages without a finding", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		prop.Record.Remove = []string{"apk-tools", "musl-utils"}
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"})
		wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalSelectionChanged)
	})
	t.Run("a package to keep that stays anyway", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		prop.Record.Keep = []string{"ca-certificates-bundle", "musl"}
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"})
		wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalSelectionChanged)
	})
}

func TestRemovalCheckOfAMergedPullRequestMore(t *testing.T) {
	first := firstRemoval(t)

	t.Run("the image it was made from runs under another reference", func(t *testing.T) {
		in := nodeInput(t, "web", 'a')
		in.Scan.Subject.Ref = "registry.example/renamed:2"
		ch := checkedWith(t, proposalOf(first, PRStateMerged), nil, &rmSim{t: t, name: "node24"}, in)
		wantOutcome(t, ch, RemovalMergedWaiting, "")
	})

	t.Run("an image it was made from whose records cannot be read", func(t *testing.T) {
		in := nodeInput(t, "web", 'a')
		in.Removal.Read = func(context.Context) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "gone"}
		}
		wantOutcome(t, checkedWith(t, proposalOf(first, PRStateMerged), nil, &rmSim{t: t, name: "node24"}, in), RemovalMergedUnknown, "")
	})

	t.Run("a mismatch names the image with what it holds and does not keep", func(t *testing.T) {
		prop := proposalOf(first, PRStateMerged)
		prop.Findings = nil
		in := nodeInput(t, "web", 'b')
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in)
		wantOutcome(t, ch, RemovalMergedMismatch, "")
		if len(ch.Mismatches) != 1 {
			t.Fatalf("mismatches %+v", ch.Mismatches)
		}
		mm := ch.Mismatches[0]
		if want := runningState(in).Entity; mm.Entity != want {
			t.Errorf("entity %q, want %q", mm.Entity, want)
		}
		var left []string
		for _, p := range mm.Left {
			left = append(left, p.Name)
		}
		if !reflect.DeepEqual(left, []string{"apk-tools", "libapk", "libcrypto3", "libssl3", "ssl_client", "zlib"}) {
			t.Errorf("left %v", left)
		}
		if len(mm.NotKept) != 1 || mm.NotKept[0].Name != "ca-certificates-bundle" {
			t.Errorf("not kept %+v", mm.NotKept)
		}
	})
}

// A container that uses a package the image's database does not hold is
// found from the database alone, also when the rest of the records could not
// be read: the removal would not be proposed now.
func TestRemovalCheckFindsAContainerThatDiffersWhenOnlyTheDatabaseWasRead(t *testing.T) {
	first := firstRemoval(t)
	in := nodeInput(t, "web", 'a')
	read := in.Removal.Read
	in.Removal.Read = func(ctx context.Context) RemovalRecords {
		rec := read(ctx)
		return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "the world file could not be read", Installed: rec.Installed, InstalledPath: rec.InstalledPath, InstalledAsked: "lib/apk/db/installed"}
	}
	// Without such a container the check could not be made.
	wantOutcome(t, checkedWith(t, proposalOf(first, PRStateOpen), nil, &rmSim{t: t, name: "node24"}, in), RemovalCheckUnknown, "")
	in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "agent", Version: "1-r0"})
	wantOutcome(t, checkedWith(t, proposalOf(first, PRStateOpen), nil, &rmSim{t: t, name: "node24"}, in), RemovalCheckBroken, ReasonRemovalContainerDBDiffers)
}
