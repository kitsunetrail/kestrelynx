package remediation

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

const (
	rmGhostStage  = "no-such-stage"
	rmUnconfirmed = "the build stage of a workload mapped to the same source could not be confirmed"
)

// rmGhostInput is an image of a workload mapped to the same Dockerfile whose
// build stage is not found in it.
func rmGhostInput(t *testing.T) ImageInput {
	t.Helper()
	return nodeInput(t, "ghost", 'c')
}

// rmCheckWithGhost plans the node image with a second workload mapped to the
// same Dockerfile under a stage the file does not have, and returns the only
// check of the item of the build stage.
func rmCheckWithGhost(t *testing.T, prop RemovalProposal, ghost ImageInput, inputs ...ImageInput) RemovalCheck {
	t.Helper()
	e, _, maps := nodeEnv(t, nodeDockerfile)
	maps = append(maps, dfMapping("compose/p/ghost", "Dockerfile", rmGhostStage))
	inputs = append(inputs, ghost)
	it := onlyRemoval(t, e.removalPlanWith(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, inputs...))
	if len(it.Checks) != 1 {
		t.Fatalf("checks = %+v", it.Checks)
	}
	return it.Checks[0]
}

// rmAbsentMerged is a merged pull request that purged names a newer image of
// the node case does not hold.
func rmAbsentMerged(t *testing.T) RemovalProposal {
	t.Helper()
	prop := proposalOf(firstRemoval(t), PRStateMerged)
	prop.Record.Remove = []string{"gone-a"}
	prop.Record.Keep = nil
	prop.Record.Removed = []RemovalPackage{{Name: "gone-a", Version: "1-r0"}, {Name: "gone-b", Version: "1-r0"}}
	prop.Findings = nil
	return prop
}

func TestRemovalCheckIsNotMadeWhileAnotherWorkloadsStageIsNotFound(t *testing.T) {
	first := firstRemoval(t)

	t.Run("an open pull request that would be the same is not checked", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}), RemovalCheckSame, "")
		ch := rmCheckWithGhost(t, prop, rmGhostInput(t), nodeInput(t, "web", 'a'))
		wantOutcome(t, ch, RemovalCheckUnknown, "")
		if ch.Detail != rmUnconfirmed || len(ch.NowAdded)+len(ch.NowPurged)+len(ch.NoLongerPurged) != 0 {
			t.Errorf("check = %+v", ch)
		}
	})

	t.Run("a merged pull request that would be applied is not checked", func(t *testing.T) {
		prop := rmAbsentMerged(t)
		wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'b')), RemovalMergedApplied, "")
		ch := rmCheckWithGhost(t, prop, rmGhostInput(t), nodeInput(t, "web", 'b'))
		wantOutcome(t, ch, RemovalMergedUnknown, "")
		if ch.Detail != rmUnconfirmed {
			t.Errorf("detail %q", ch.Detail)
		}
	})

	t.Run("a package the pull request purges that a container of that workload uses is in use", func(t *testing.T) {
		ghost := rmGhostInput(t)
		ghost.Removal.Containers[0].InUse = append(ghost.Removal.Containers[0].InUse, apkremoval.Ref{Name: "zlib", Version: "1.4-r0"})
		ch := rmCheckWithGhost(t, proposalOf(first, PRStateOpen), ghost, nodeInput(t, "web", 'a'))
		wantOutcome(t, ch, RemovalCheckInUse, "")
		if !reflect.DeepEqual(ch.InUse, []string{"zlib"}) {
			t.Errorf("in use = %v", ch.InUse)
		}
	})

	t.Run("a package the pull request does not purge that it uses changes nothing", func(t *testing.T) {
		ghost := rmGhostInput(t)
		ghost.Removal.Containers[0].InUse = append(ghost.Removal.Containers[0].InUse, apkremoval.Ref{Name: "not-purged", Version: "1-r0"})
		wantOutcome(t, rmCheckWithGhost(t, proposalOf(first, PRStateOpen), ghost, nodeInput(t, "web", 'a')), RemovalCheckUnknown, "")
	})
}

// The Dockerfile alone shows a SHELL instruction, so the reason is found
// although no image of the build stage can be read.
func TestRemovalCheckFindsTheShellInstructionWhenNoRecordCanBeRead(t *testing.T) {
	withShell := "FROM node:24-alpine\nSHELL [\"/bin/bash\", \"-c\"]\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"main.js\"]\n"
	in := nodeInput(t, "web", 'a')
	in.Removal.Read = func(context.Context) RemovalRecords {
		return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "gone"}
	}
	ch := checkedOn(t, withShell, proposalOf(firstRemoval(t), PRStateOpen), nil, &rmSim{t: t, name: "node24"}, in)
	wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalDockerfileShell)
}

// A package the removal would purge now that the pull request does not list
// is a different finding from one it lists: the removal would be chosen
// differently, and the package is not reported as in use by the pull request.
func TestRemovalCheckSplitsPackagesInUseIntoListedAndNewlyPurged(t *testing.T) {
	first := firstRemoval(t)
	inUseZlib := func() ImageInput {
		in := nodeInput(t, "web", 'a')
		use := in.Removal.Usage
		in.Removal.Usage = func(r apkremoval.Ref) apkremoval.Usage {
			if r.Name == "zlib" {
				return apkremoval.UsageInUse
			}
			return use(r)
		}
		in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "zlib", Version: "1.4-r0"})
		return in
	}

	t.Run("a package the record does not list", func(t *testing.T) {
		prop := proposalOf(first, PRStateOpen)
		var removed []RemovalPackage
		for _, p := range prop.Record.Removed {
			if p.Name != "zlib" {
				removed = append(removed, p)
			}
		}
		prop.Record.Removed = removed
		ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, inUseZlib())
		wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalSelectionChanged)
		if len(ch.InUse) != 0 {
			t.Errorf("in use = %v", ch.InUse)
		}
	})

	t.Run("a package the record lists", func(t *testing.T) {
		ch := checkedWith(t, proposalOf(first, PRStateOpen), nil, &rmSim{t: t, name: "node24"}, inUseZlib())
		wantOutcome(t, ch, RemovalCheckInUse, "")
		if !reflect.DeepEqual(ch.InUse, []string{"zlib"}) {
			t.Errorf("in use = %v", ch.InUse)
		}
	})
}

// A merged pull request whose newer image still has what it removed names, per
// image, the packages left, the packages with a finding left, and what it
// keeps that is missing.
func TestRemovalCheckOfAMergedPullRequestNamesFindingsAndMissingPackages(t *testing.T) {
	prop := rmAbsentMerged(t)
	prop.Record.Keep = []string{"ca-certificates-bundle", "not-installed"}
	prop.Findings = []FixTarget{{Location: "stages[0]", VulnID: "CVE-libssl3", Package: pkgCoord("libssl3")}}
	in := nodeInput(t, "web", 'b')
	ch := checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in)
	wantOutcome(t, ch, RemovalMergedMismatch, "")
	if len(ch.Mismatches) != 1 {
		t.Fatalf("mismatches = %+v", ch.Mismatches)
	}
	mm := ch.Mismatches[0]
	if want := runningState(in).Entity; mm.Entity != want {
		t.Errorf("entity %q, want %q", mm.Entity, want)
	}
	if len(mm.Left) != 0 {
		t.Errorf("left = %+v", mm.Left)
	}
	if len(mm.Findings) != 1 || mm.Findings[0].Name != "libssl3" || mm.Findings[0].Version == "" {
		t.Errorf("findings = %+v", mm.Findings)
	}
	if !reflect.DeepEqual(mm.Missing, []string{"ca-certificates-bundle", "not-installed"}) {
		t.Errorf("missing = %v", mm.Missing)
	}
	if len(mm.NotKept) != 1 || mm.NotKept[0].Name != "ca-certificates-bundle" {
		t.Errorf("not kept = %+v", mm.NotKept)
	}
	if !reflect.DeepEqual(ch.Missing, mm.Missing) || !reflect.DeepEqual(ch.LeftFindings, []string{"CVE-libssl3 (libssl3)"}) {
		t.Errorf("check = %+v", ch)
	}
}

// The item of a pull request whose build stage is not found carries the images
// of the workloads mapped to its Dockerfile.
func TestRemovalOrphanItemCarriesTheImages(t *testing.T) {
	first := firstRemoval(t)
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	maps = append(maps, dfMapping("compose/p/web2", "Dockerfile", ""))
	quiet := func(svc string, h byte) ImageInput {
		in := nodeInput(t, svc, h)
		in.Scan.Findings = nil
		return in
	}
	web, web2 := quiet("web", 'a'), quiet("web2", 'b')
	prop := proposalOf(first, PRStateOpen)
	prop.Location = "stages[3]"
	it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{prop}, maps, web, web2))
	if it.Reason != ReasonRemovalStageUnknown {
		t.Fatalf("%s %s", it.Category, it.Reason)
	}
	var got []string
	for _, img := range it.Images {
		got = append(got, img.Image.Entity)
		if len(img.Containers) != 1 {
			t.Errorf("image %s has %d containers", img.Image.Entity, len(img.Containers))
		}
	}
	if want := []string{runningState(web).Entity, runningState(web2).Entity}; !reflect.DeepEqual(got, want) {
		t.Errorf("images %v, want %v", got, want)
	}
}

// A workload one mapping places in a stage while its Compose file names
// another stage of the same Dockerfile leaves both stages unsure, though its
// image is counted in the first: a merged removal of either is not found
// built into every image, and a merged removal of another Dockerfile is not
// touched by it.
func TestRemovalCheckOfAStageAWorkloadMayOrMayNotBelongTo(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
	e.gh.put("ex/app", ".", "other/Dockerfile", nodeDockerfile)
	// The explicit mapping of web names the stage web; its Compose file names batch.
	e.gh.put("ex/app", ".", "compose.yml", "services:\n  web:\n    image: app:web\n    build:\n      context: .\n      target: batch\n")
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/api", "other/Dockerfile", "")}
	merged := func(path, location string) RemovalProposal {
		// A removal of packages the images do not hold, so that an image
		// built since the merge shows it applied.
		return RemovalProposal{
			Repository: "ex/app", BaseBranch: "main", Path: path, Location: location, Number: 5, State: PRStateMerged,
			Record: RemovalRecord{Remove: []string{"gone-a"}, Removed: []RemovalPackage{{Name: "gone-a", Version: "1-r0"}},
				Added: []string{"RUN /sbin/apk del --no-network gone-a"}, Images: []RemovalBasis{{Entity: "app:old|config:sha256:" + strings.Repeat("0", 64)}},
				Runtime: "apk3", ApkVersion: "apk-tools 3.0.11-r0"},
		}
	}
	check := func(p RemovalProposal) RemovalCheck {
		t.Helper()
		plan := e.planWithComposes(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{p}, maps, []ComposeMapping{composeMappingOf("web")},
			nodeInput(t, "web", 'a'), nodeInput(t, "api", 'b'))
		for _, it := range plan.RemovalItems {
			for _, ch := range it.Checks {
				if ch.Number == p.Number {
					return ch
				}
			}
		}
		t.Fatalf("no check of #%d in %+v", p.Number, plan.RemovalItems)
		return RemovalCheck{}
	}
	if ch := check(merged("Dockerfile", "stages[1]:web")); ch.Outcome != RemovalMergedUnknown {
		t.Errorf("the stage the workload may not belong to: %s (%s)", ch.Outcome, ch.Detail)
	}
	if ch := check(merged("other/Dockerfile", "stages[0]")); ch.Outcome != RemovalMergedApplied {
		t.Errorf("a stage of another Dockerfile: %s (%s)", ch.Outcome, ch.Detail)
	}
}
