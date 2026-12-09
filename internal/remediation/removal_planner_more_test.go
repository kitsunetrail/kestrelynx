package remediation

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

const twoStageDockerfile = "FROM node:24-alpine AS base\nRUN true\n\nFROM base AS web\nUSER node\nCMD [\"node\", \"main.js\"]\n\nFROM base AS batch\nUSER node\nCMD [\"node\", \"batch.js\"]\n"

// planWithComposes plans the removal part with Dockerfile and Compose
// mappings, and with the pull requests the records hold.
func (e *dfEnv) planWithComposes(t *testing.T, sim ApkSimulator, keep []string, proposals []RemovalProposal, dockerfiles []DockerfileMapping, composes []ComposeMapping, inputs ...ImageInput) Plan {
	t.Helper()
	p, err := NewPlanner(Config{
		Registry: e.reg, Scanner: e.scn, Prepared: prepared,
		GitHub: e.gh, Dockerfiles: dockerfiles, Composes: composes,
		Removal: &RemovalConfig{ObservationDays: 7, Keep: keep, Simulator: sim, Proposals: proposals},
		Now:     func() time.Time { return rmNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return p.Plan(context.Background(), inputs)
}

func composeMappingOf(service string) ComposeMapping {
	return ComposeMapping{Workload: "compose/p/" + service, Project: "p", Service: service, Repository: "ex/app", BaseBranch: "main", Path: "compose.yml", ComposeService: service}
}

// When no vulnerable package of a running image can be judged and none is
// known to be unused, the stage says so and the image is not read.
func TestRemovalUsageUnavailableForTheVulnerablePackagesIsNotReadFurther(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	in := nodeInput(t, "web", 'a')
	vulnerable := map[string]bool{"libssl3": true, "libcrypto3": true, "zlib": true}
	in.Removal.Usage = func(r apkremoval.Ref) apkremoval.Usage {
		if vulnerable[r.Name] {
			return apkremoval.UsageUnavailable
		}
		return apkremoval.UsageNotObserved
	}
	reads := 0
	read := in.Removal.Read
	in.Removal.Read = func(ctx context.Context) RemovalRecords {
		reads++
		return read(ctx)
	}
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, in))
	if it.Category != CategoryNoCandidate || it.Reason != ReasonRemovalUsageUnavailable {
		t.Errorf("%s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if reads != 0 || len(sim.calls) != 0 {
		t.Errorf("%d reads and %d simulations", reads, len(sim.calls))
	}
}

// A stage whose vulnerable packages are all in use has no item when no pull
// request is held for it, though the image holds other packages nobody used.
func TestRemovalHasNoItemWhenEveryVulnerablePackageIsInUse(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	in := nodeInput(t, "web", 'a')
	vulnerable := map[string]bool{"libssl3": true, "libcrypto3": true, "zlib": true}
	in.Removal.Usage = func(r apkremoval.Ref) apkremoval.Usage {
		if vulnerable[r.Name] {
			return apkremoval.UsageInUse
		}
		return apkremoval.UsageNotObserved
	}
	if p := e.removalPlan(t, sim, nil, maps, in); len(p.RemovalItems) != 0 {
		t.Fatalf("items: %+v", p.RemovalItems)
	}
}

// The item of a stage with two images names both whatever stops it.
func TestRemovalItemNamesBothImagesWhenItStopsEarly(t *testing.T) {
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", ""), dfMapping("compose/p/api", "Dockerfile", "")}
	run := func(t *testing.T, mut func(web, api *ImageInput)) RemovalItem {
		e := newDFEnv()
		e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
		web, api := nodeInput(t, "web", 'a'), nodeInput(t, "api", 'b')
		mut(&web, &api)
		return onlyRemoval(t, e.removalPlan(t, &rmSim{t: t, name: "node24"}, nil, maps, web, api))
	}
	t.Run("one image that was not scanned", func(t *testing.T) {
		it := run(t, func(_, api *ImageInput) {
			api.Removal = &RemovalImage{Reason: ReasonRemovalNotApplicable, Detail: "the image was not scanned"}
		})
		if it.Reason != ReasonRemovalNotApplicable {
			t.Fatalf("%s %s", it.Category, it.Reason)
		}
		if len(it.Images) != 2 {
			t.Errorf("%d images, want both", len(it.Images))
		}
	})
	t.Run("one image observed for too short", func(t *testing.T) {
		it := run(t, func(_, api *ImageInput) {
			api.Removal.Containers[0].ObservedSince = rmNow.Add(-time.Hour)
		})
		if it.Category != CategoryDeferred || it.Reason != ReasonRemovalObservationShort {
			t.Fatalf("%s %s", it.Category, it.Reason)
		}
		if len(it.Images) != 2 {
			t.Fatalf("%d images, want both", len(it.Images))
		}
	})
}

// Skipped holds what each image of the stage leaves in it, each package once.
func TestRemovalSkippedHoldsWhatEachImageLeavesOnce(t *testing.T) {
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", ""), dfMapping("compose/p/api", "Dockerfile", "")}
	extra := func(t *testing.T, in *ImageInput, name string) {
		t.Helper()
		installed, _, _ := rmCase(t, "node24")
		db, _ := apkremoval.ParseInstalled(installed, apkremoval.DefaultLimits())
		p, ok := db.Lookup(name)
		if !ok {
			t.Fatalf("%s is not in the records", name)
		}
		f := finding("CVE-"+name, name, p.Version, p.Version+".1", scanner.SeverityHigh)
		f.Class = scanner.ClassOS
		in.Scan.Findings = append(in.Scan.Findings, f)
	}
	count := func(it RemovalItem, name string) int {
		n := 0
		for _, s := range it.Skipped {
			if s.Name == name {
				n++
			}
		}
		return n
	}
	run := func(t *testing.T, both bool) RemovalItem {
		e := newDFEnv()
		e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
		web, api := nodeInput(t, "web", 'a'), nodeInput(t, "api", 'b')
		extra(t, &api, "musl-utils")
		if both {
			extra(t, &web, "musl-utils")
		}
		// The settings protect musl-utils, so both images agree on the removal.
		return onlyRemoval(t, e.removalPlan(t, &rmSim{t: t, name: "node24"}, []string{"musl-utils"}, maps, web, api))
	}
	t.Run("a package only the second image holds", func(t *testing.T) {
		it := run(t, false)
		if it.Category != CategoryPRCandidate {
			t.Fatalf("%s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		if n := count(it, "musl-utils"); n != 1 {
			t.Fatalf("musl-utils listed %d times: %+v", n, it.Skipped)
		}
	})
	t.Run("a package both images hold", func(t *testing.T) {
		it := run(t, true)
		if n := count(it, "musl-utils"); n != 1 {
			t.Fatalf("musl-utils listed %d times: %+v", n, it.Skipped)
		}
	})
}

// The containers of an image are carried into the item with their ID and the
// time the Sensor's record of them began.
func TestRemovalItemCarriesContainerIDAndGeneration(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	in := nodeInput(t, "web", 'a')
	gen := rmNow.Add(-9 * 24 * time.Hour)
	in.Removal.Containers[0].ID, in.Removal.Containers[0].GenerationSince = "c0ffee", gen
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, in))
	if it.Category != CategoryPRCandidate {
		t.Fatalf("%s %s", it.Category, it.Reason)
	}
	cs := it.Images[0].Containers
	if len(cs) != 1 || cs[0].ID != "c0ffee" || !cs[0].GenerationSince.Equal(gen) || !cs[0].SinceStart {
		t.Fatalf("containers %+v", cs)
	}
}

// A mapping whose Compose file names another build stage than the mapping
// does stops every build stage of the Dockerfile, also the one another
// workload is mapped to.
func TestRemovalAMappingThatDisagreesWithComposeStopsEveryStage(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", "services:\n  batch:\n    image: app:batch\n    build:\n      context: .\n      target: web\n  web:\n    image: app:web\n")
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/batch", "Dockerfile", "batch")}
	p := e.planWithComposes(t, sim, nil, nil, maps, []ComposeMapping{composeMappingOf("batch")}, nodeInput(t, "web", 'a'), nodeInput(t, "batch", 'b'))
	if len(p.RemovalItems) != 2 {
		t.Fatalf("%d items: %+v", len(p.RemovalItems), p.RemovalItems)
	}
	for _, it := range p.RemovalItems {
		if it.Category == CategoryPRCandidate || it.Reason != ReasonDockerfileMappingDiffers {
			t.Errorf("%s: %s %s (%s)", it.Key, it.Category, it.Reason, it.Detail)
		}
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}

// A Compose service that only names an image is not a builder: it running the
// image of a mapped workload does not stop that workload's stage.
func TestRemovalComposeServiceWithoutBuildDoesNotShareTheImage(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", "services:\n  web:\n    image: app:web\n  cache:\n    image: app:web\n")
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "")}
	// The same image content runs under both services.
	p := e.planWithComposes(t, sim, nil, nil, maps, []ComposeMapping{composeMappingOf("cache")}, nodeInput(t, "web", 'a'), nodeInput(t, "cache", 'a'))
	it := onlyRemoval(t, p)
	if it.Category != CategoryPRCandidate {
		t.Fatalf("%s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

// A workload whose build stage cannot be found in its Dockerfile stops the
// other stages of the same file: which stage builds its image is not known.
func TestRemovalAWorkloadWhoseStageIsNotFoundStopsTheOthers(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/ghost", "Dockerfile", "no-such-stage")}
	p := e.removalPlan(t, sim, nil, maps, nodeInput(t, "web", 'a'), nodeInput(t, "ghost", 'c'))
	it := onlyRemoval(t, p)
	if it.Category == CategoryPRCandidate || it.Reason != ReasonRemovalMappingUnconfirmed {
		t.Fatalf("%s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}

// A pull request whose build stage is not in the Dockerfile as it is now has
// an item of its own.
func TestRemovalOrphanProposals(t *testing.T) {
	first := firstRemoval(t)
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	noFindings := func() ImageInput {
		in := nodeInput(t, "web", 'a')
		in.Scan.Findings = nil
		return in
	}
	orphan := func(number int, state PRState) RemovalProposal {
		p := proposalOf(first, state)
		p.Location, p.Number = "stages[3]", number
		return p
	}
	t.Run("an open one that is not checked", func(t *testing.T) {
		it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{orphan(5, PRStateOpen)}, maps, noFindings()))
		if it.Category != CategoryNoCandidate || it.Reason != ReasonRemovalStageUnknown || len(it.Checks) != 1 {
			t.Fatalf("%+v", it)
		}
		wantOutcome(t, it.Checks[0], RemovalCheckUnknown, "")
	})
	t.Run("an open one whose package is in use", func(t *testing.T) {
		in := noFindings()
		in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: first.Removed[0].Name, Version: first.Removed[0].Version})
		it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{orphan(5, PRStateOpen)}, maps, in))
		if it.Reason != ReasonRemovalStageUnknown || len(it.Checks) != 1 {
			t.Fatalf("%+v", it)
		}
		wantOutcome(t, it.Checks[0], RemovalCheckInUse, "")
		if len(it.Checks[0].InUse) == 0 {
			t.Errorf("check = %+v", it.Checks[0])
		}
	})
	t.Run("a merged one", func(t *testing.T) {
		it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{orphan(5, PRStateMerged)}, maps, noFindings()))
		if it.Reason != ReasonRemovalStageUnknown || len(it.Checks) != 1 {
			t.Fatalf("%+v", it)
		}
		wantOutcome(t, it.Checks[0], RemovalMergedUnknown, "")
	})
	t.Run("two of one build stage share an item", func(t *testing.T) {
		it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{orphan(5, PRStateOpen), orphan(6, PRStateMerged)}, maps, noFindings()))
		if len(it.Checks) != 2 || it.Checks[0].Number != 5 || it.Checks[1].Number != 6 {
			t.Fatalf("checks %+v", it.Checks)
		}
	})
	t.Run("one for a Dockerfile no workload is mapped to", func(t *testing.T) {
		p := orphan(5, PRStateOpen)
		p.Path = "other/Dockerfile"
		if plan := e.removalPlanWith(t, sim, nil, []RemovalProposal{p}, maps, noFindings()); len(plan.RemovalItems) != 0 {
			t.Fatalf("items: %+v", plan.RemovalItems)
		}
	})
	t.Run("the item of the image's own stage stays beside it", func(t *testing.T) {
		own := proposalOf(first, PRStateOpen)
		items := e.removalPlanWith(t, sim, nil, []RemovalProposal{own, orphan(5, PRStateOpen)}, maps, nodeInput(t, "web", 'a')).RemovalItems
		if len(items) != 2 || !reflect.DeepEqual([]Reason{items[1].Reason}, []Reason{ReasonRemovalStageUnknown}) {
			t.Fatalf("items: %+v", items)
		}
	})
}

// A workload whose explicit mapping cannot be followed (its Dockerfile is
// gone) while its Compose file names the Dockerfile another workload is built
// from stops that other workload's stage too: either mapping may be what
// builds its image.
func TestRemovalAWorkloadThatCannotBePlacedStopsTheStagesItsComposeFileNames(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
	e.gh.put("ex/app", ".", "compose.yml", "services:\n  batch:\n    image: app:batch\n    build:\n      context: .\n      target: web\n")
	sim := &rmSim{t: t, name: "node24"}
	// The explicit mapping of batch names a Dockerfile the repository no
	// longer has.
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/batch", "old/Dockerfile", "")}
	p := e.planWithComposes(t, sim, nil, nil, maps, []ComposeMapping{composeMappingOf("batch")}, nodeInput(t, "web", 'a'), nodeInput(t, "batch", 'b'))
	// The stage of web is still reported, stopped for what could not be
	// confirmed about batch.
	stopped := false
	for _, it := range p.RemovalItems {
		if it.Category == CategoryPRCandidate {
			t.Errorf("%s is a candidate though the stage of batch is not known (%s)", it.Key, it.Detail)
		}
		if containsString(it.Workloads, "compose/p/web") && it.Category == CategoryManual &&
			(it.Reason == ReasonRemovalMappingUnconfirmed || it.Reason == ReasonDockerfileMappingDiffers) {
			stopped = true
		}
	}
	if !stopped {
		t.Errorf("no item says the stage of web was stopped: %+v", p.RemovalItems)
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}
