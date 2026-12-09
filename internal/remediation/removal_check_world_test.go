package remediation

import (
	"bytes"
	"testing"
)

// A check that reads the world file without the database reads its entries
// as the planning does: several on a line are several entries, and an entry
// with a tag or a range is not one the removal can delete.
func TestRemovalCheckReadsTheWorldFileByEntries(t *testing.T) {
	first := firstRemoval(t)
	oneLine := func(s *evScenario) {
		s.editRecords(func(rec RemovalRecords) RemovalRecords {
			rec.World = bytes.ReplaceAll(rec.World, []byte("\n"), []byte(" "))
			return rec
		})
	}

	t.Run("an open pull request is not refuted by entries on one line", func(t *testing.T) {
		s := newEvScenario(t, first, PRStateOpen, 'a')
		evLosses[1].apply(s)
		oneLine(s)
		wantOutcome(t, s.check(t), RemovalCheckUnknown, "")
	})

	t.Run("an open pull request is refuted by a tag on the entry it deletes", func(t *testing.T) {
		s := newEvScenario(t, first, PRStateOpen, 'a')
		evLosses[1].apply(s)
		s.editRecords(func(rec RemovalRecords) RemovalRecords {
			rec.World = bytes.Replace(rec.World, []byte("apk-tools"), []byte("apk-tools@edge"), 1)
			return rec
		})
		wantOutcome(t, s.check(t), RemovalCheckBroken, ReasonRemovalWorldChanged)
	})

	merged := func(t *testing.T, change func(*evScenario)) RemovalCheck {
		t.Helper()
		s := newEvScenario(t, first, PRStateMerged, 'b')
		s.prop = rmAbsentMerged(t)
		// A package the image holds and its world file names.
		s.prop.Record.Keep = []string{"apk-tools"}
		if change != nil {
			change(s)
		}
		return s.check(t)
	}

	t.Run("a merged pull request finds the kept package among entries on one line", func(t *testing.T) {
		wantOutcome(t, merged(t, nil), RemovalMergedApplied, "")
		wantOutcome(t, merged(t, oneLine), RemovalMergedApplied, "")
	})

	t.Run("a merged pull request is not confirmed on a world file with an incomplete entry", func(t *testing.T) {
		ch := merged(t, func(s *evScenario) {
			s.editRecords(func(rec RemovalRecords) RemovalRecords {
				rec.World = bytes.Replace(rec.World, []byte("apk-tools"), []byte("apk-tools="), 1)
				return rec
			})
		})
		wantOutcome(t, ch, RemovalMergedUnknown, "")
	})
}

// A workload whose build stage is not found says nothing against the pull
// request of a stage that another workload places the same image in, and
// still stops a new proposal there.
func TestRemovalCheckIsNotRefutedByAWorkloadWithoutAStageOnTheSameImage(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	e, _, maps := nodeEnv(t, nodeDockerfile)
	maps = append(maps, dfMapping("compose/p/ghost", "Dockerfile", rmGhostStage))
	both := nodeInput(t, "web", 'a')
	both.Services = append(both.Services, ServiceRef{Project: "p", Service: "ghost"})

	it := onlyRemoval(t, e.removalPlanWith(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, both))
	if len(it.Checks) != 1 {
		t.Fatalf("checks = %+v", it.Checks)
	}
	wantOutcome(t, it.Checks[0], RemovalCheckSame, "")
	if it.Category == CategoryPRCandidate {
		t.Errorf("a new proposal is made: %+v", it)
	}
}
