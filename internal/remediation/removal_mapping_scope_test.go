package remediation

import (
	"context"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// A workload whose explicit mapping names a Dockerfile of one repository
// while its Compose file, in another repository, names a Dockerfile there may
// be built from either: no removal is proposed for the stages of the one or
// the other, and what its containers use counts against the pull requests of
// both, whether or not the Dockerfile of the explicit mapping can be read.
func TestRemovalAWorkloadMappedToTwoRepositoriesStopsBoth(t *testing.T) {
	first := firstRemoval(t)
	const composeFile = "services:\n  web:\n    image: app:web\n    build:\n      context: .\n"
	compose := ComposeMapping{Workload: "compose/p/web", Project: "p", Service: "web", Repository: "ex/deploy", BaseBranch: "main", Path: "compose.yml", ComposeService: "web"}
	other := DockerfileMapping{Workload: "compose/p/other", Project: "p", Service: "other", Repository: "ex/deploy", BaseBranch: "main", Path: "Dockerfile"}
	// A pull request of the Dockerfile the Compose file names.
	prop := proposalOf(first, PRStateOpen)
	prop.Repository, prop.URL = "ex/deploy", "https://github.com/ex/deploy/pull/1"

	cases := []struct {
		name     string
		explicit DockerfileMapping
	}{
		{"both Dockerfiles are read", dfMapping("compose/p/web", "Dockerfile", "")},
		{"the Dockerfile of the explicit mapping is gone", dfMapping("compose/p/web", "old/Dockerfile", "")},
		{"the stage of the explicit mapping is gone", dfMapping("compose/p/web", "Dockerfile", "nowhere")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newDFEnv()
			e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
			e.gh.put("ex/deploy", ".", "Dockerfile", nodeDockerfile)
			e.gh.put("ex/deploy", ".", "compose.yml", composeFile)
			sim := &rmSim{t: t, name: "node24"}
			// web uses a package the pull request removes; other does not.
			web := nodeInput(t, "web", 'a')
			web.Removal.Containers[0].InUse = append(web.Removal.Containers[0].InUse, apkremoval.Ref{Name: first.Removed[0].Name, Version: first.Removed[0].Version})
			plan := e.planWithComposes(t, sim, nil, []RemovalProposal{prop}, []DockerfileMapping{c.explicit, other}, []ComposeMapping{compose}, web, nodeInput(t, "other", 'b'))
			checked := false
			for _, it := range plan.RemovalItems {
				if it.Category == CategoryPRCandidate {
					t.Errorf("%s is a candidate though web may be built from either Dockerfile (%s)", it.Key, it.Detail)
				}
				for _, ch := range it.Checks {
					checked = true
					wantOutcome(t, ch, RemovalCheckInUse, "")
				}
			}
			if !checked {
				t.Errorf("the pull request was not checked: %+v", plan.RemovalItems)
			}
		})
	}
}

// A workload placed in another stage only for now, because its two mappings
// name different stages, is no sign that two stages build the image another
// workload places in this one without doubt.
func TestRemovalCheckIsNotRefutedByAWorkloadPlacedInDoubtOnTheSameImage(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", "services:\n  b:\n    image: app:b\n    build:\n      context: .\n      target: web\n")
	// a is placed in web; b is placed in batch by its mapping while its
	// Compose file names web.
	maps := []DockerfileMapping{dfMapping("compose/p/a", "Dockerfile", "web"), dfMapping("compose/p/b", "Dockerfile", "batch")}
	prop := rmAbsentMerged(t)
	prop.State, prop.Path, prop.Location = PRStateOpen, "Dockerfile", "stages[1]:web"
	both := nodeInput(t, "a", 'b')
	both.Services = append(both.Services, ServiceRef{Project: "p", Service: "b"})
	plan := e.planWithComposes(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, []ComposeMapping{composeMappingOf("b")}, both)
	for _, it := range plan.RemovalItems {
		for _, ch := range it.Checks {
			if ch.Reason == ReasonRemovalImageShared {
				t.Errorf("check %s/%s (%s)", ch.Outcome, ch.Reason, ch.Detail)
			}
			return
		}
	}
	t.Fatalf("no check in %+v", plan.RemovalItems)
}

// Scans without a finding say, with nothing else read, that there is nothing
// to remove only when they are the scans of every image that may be the
// stage's.
func TestRemovalCheckDoesNotTakeScansWithoutFindingsForEveryImage(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	// An image without findings whose records cannot be read.
	clean := func() ImageInput {
		in := nodeInput(t, "web", 'a')
		in.Scan.Findings = nil
		in.Removal.Read = func(context.Context) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: evUnreadable}
		}
		return in
	}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, clean()), RemovalCheckBroken, ReasonRemovalNothingRemovable)
	// The image of a workload whose stage is not found may be this stage's,
	// and has findings.
	wantOutcome(t, rmCheckWithGhost(t, prop, rmGhostInput(t), clean()), RemovalCheckUnknown, "")
}

// A finding of an OS package that does not say which version it was found in
// is still a finding: the scans do not say there is nothing to remove.
func TestRemovalCheckCountsAFindingWithoutAVersion(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	in := nodeInput(t, "web", 'a')
	f := in.Scan.Findings[0]
	f.InstalledVer = ""
	in.Scan.Findings = []scanner.Finding{f}
	in.Removal.Read = func(context.Context) RemovalRecords {
		return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: evUnreadable}
	}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, in), RemovalCheckUnknown, "")
}

// The configuration of an image that was not read to its end says nothing
// against the edit, whatever else keeps the image from being worked on.
func TestRemovalCheckDoesNotJudgeAConfigurationThatWasNotRead(t *testing.T) {
	prop := proposalOf(firstRemoval(t), PRStateOpen)
	image := func(oversize bool) ImageInput {
		in := nodeInput(t, "web", 'a')
		in.Removal.User = ""
		in.Removal.Reason, in.Removal.Detail = ReasonRemovalNotApplicable, "the packages of the image are not managed by apk"
		in.Scan.ConfigOversize = oversize
		return in
	}
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, image(false)), RemovalCheckBroken, ReasonRemovalUserUnresolved)
	wantOutcome(t, checkedWith(t, prop, nil, &rmSim{t: t, name: "node24"}, image(true)), RemovalCheckUnknown, "")
}

// A Compose file that holds the instructions of the build itself still names
// a Dockerfile when those instructions come out empty, which is not told
// here: the service stays in doubt for every Dockerfile of the repository. No
// removal is proposed there, and what its containers use counts against the
// pull requests there.
func TestRemovalAComposeFileWithInlineInstructionsLeavesTheServiceInDoubt(t *testing.T) {
	first := firstRemoval(t)
	const composeFile = "services:\n  worker:\n    image: app:worker\n    build:\n      context: ./b\n      dockerfile: Dockerfile\n      dockerfile_inline: \"\"\n"
	prop := proposalOf(first, PRStateOpen)
	prop.Path = "b/Dockerfile"

	e := newDFEnv()
	e.gh.put("ex/app", "b", "Dockerfile", nodeDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", composeFile)
	worker := nodeInput(t, "worker", 'a')
	worker.Removal.Containers[0].InUse = append(worker.Removal.Containers[0].InUse, apkremoval.Ref{Name: first.Removed[0].Name, Version: first.Removed[0].Version})
	plan := e.planWithComposes(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop},
		[]DockerfileMapping{dfMapping("compose/p/other", "b/Dockerfile", "")}, []ComposeMapping{composeMappingOf("worker")}, worker, nodeInput(t, "other", 'b'))
	checked := false
	for _, it := range plan.RemovalItems {
		if it.Category == CategoryPRCandidate {
			t.Errorf("%s is a candidate though worker may be built from it (%s)", it.Key, it.Detail)
		}
		for _, ch := range it.Checks {
			checked = true
			wantOutcome(t, ch, RemovalCheckInUse, "")
		}
	}
	if !checked {
		t.Errorf("the pull request was not checked: %+v", plan.RemovalItems)
	}
}

// A Compose file whose services this reader does not follow (the mapping is
// an alias) may name another Dockerfile for the workload than its explicit
// mapping does: the workload is not known to be built from the mapped one,
// and no removal is proposed for the Dockerfiles of the repository.
func TestRemovalAComposeFileWhoseServicesAreNotFollowedLeavesTheWorkloadInDoubt(t *testing.T) {
	const composeFile = "x-workloads: &workloads\n  worker:\n    image: app:worker\n    build: ./b\nservices: *workloads\n"
	e := newDFEnv()
	e.gh.put("ex/app", "a", "Dockerfile", nodeDockerfile)
	e.gh.put("ex/app", "b", "Dockerfile", nodeDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", composeFile)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/worker", "a/Dockerfile", ""), dfMapping("compose/p/other", "b/Dockerfile", "")}
	plan := e.planWithComposes(t, sim, nil, nil, maps, []ComposeMapping{composeMappingOf("worker")}, nodeInput(t, "worker", 'a'), nodeInput(t, "other", 'b'))
	if len(plan.RemovalItems) == 0 {
		t.Fatal("no removal items")
	}
	for _, it := range plan.RemovalItems {
		if it.Category == CategoryPRCandidate {
			t.Errorf("%s is a candidate though the Dockerfile of worker is not known (%s)", it.Key, it.Detail)
		}
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}

// A Compose file that writes the build key of the service as an alias builds
// it from the Dockerfile that key names, which is not followed here: the
// workload is not known to be built from the Dockerfile of its explicit
// mapping, and no removal is proposed for the Dockerfiles of the repository.
func TestRemovalAComposeFileWithAnAliasForTheBuildKeyLeavesTheWorkloadInDoubt(t *testing.T) {
	const composeFile = "x-field: &field build\nservices:\n  worker:\n    image: app:worker\n    *field : ./b\n"
	e := newDFEnv()
	e.gh.put("ex/app", "a", "Dockerfile", nodeDockerfile)
	e.gh.put("ex/app", "b", "Dockerfile", nodeDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", composeFile)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/worker", "a/Dockerfile", ""), dfMapping("compose/p/other", "b/Dockerfile", "")}
	plan := e.planWithComposes(t, sim, nil, nil, maps, []ComposeMapping{composeMappingOf("worker")}, nodeInput(t, "worker", 'a'), nodeInput(t, "other", 'b'))
	if len(plan.RemovalItems) == 0 {
		t.Fatal("no removal items")
	}
	for _, it := range plan.RemovalItems {
		if it.Category == CategoryPRCandidate {
			t.Errorf("%s is a candidate though the Dockerfile of worker is not known (%s)", it.Key, it.Detail)
		}
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}
