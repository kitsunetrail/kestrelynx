package remediation

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// What the check of a pull request concludes rests on the least evidence that
// decides it: an input the conclusion does not need can go missing without
// changing it. The tables here build the smallest change that establishes a
// conclusion and run it twice, with every input present and with one input
// the conclusion does not need taken away.

// evScenario is one run of the check of a pull request: the Dockerfile, the
// settings, the pull request, the one running image and the simulator.
type evScenario struct {
	dockerfile string
	keep       []string
	prop       RemovalProposal
	in         ImageInput
	sim        *rmSim
}

func newEvScenario(t *testing.T, first RemovalItem, state PRState, hash byte) *evScenario {
	t.Helper()
	return &evScenario{dockerfile: nodeDockerfile, prop: proposalOf(first, state), in: nodeInput(t, "web", hash), sim: &rmSim{t: t, name: "node24"}}
}

func (s *evScenario) check(t *testing.T) RemovalCheck {
	t.Helper()
	return checkedOn(t, s.dockerfile, s.prop, s.keep, s.sim, s.in)
}

// editRecords changes what the image's records read as.
func (s *evScenario) editRecords(f func(RemovalRecords) RemovalRecords) {
	read := s.in.Removal.Read
	s.in.Removal.Read = func(ctx context.Context) RemovalRecords { return f(read(ctx)) }
}

// evUnreadable is a record that was not read.
const evUnreadable = "the record could not be read"

// evLoss takes one input away.
type evLoss struct {
	name  string
	apply func(*evScenario)
}

const (
	lossWorld     = "the world file"
	lossDatabase  = "the database"
	lossBoth      = "both records"
	lossUsage     = "usage"
	lossSimulator = "the simulator"
)

var evLosses = []evLoss{
	{lossWorld, func(s *evScenario) {
		// The database was read and the world file was not.
		s.editRecords(func(rec RemovalRecords) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: evUnreadable, Installed: rec.Installed, InstalledPath: rec.InstalledPath, InstalledAsked: "lib/apk/db/installed"}
		})
	}},
	{lossDatabase, func(s *evScenario) {
		// The world file was read and the database was not.
		s.editRecords(func(rec RemovalRecords) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: evUnreadable, World: rec.World, WorldPath: rec.WorldPath, WorldRead: true}
		})
	}},
	{lossBoth, func(s *evScenario) {
		s.editRecords(func(RemovalRecords) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: evUnreadable}
		})
	}},
	{lossUsage, func(s *evScenario) {
		s.in.Removal.Usage = func(apkremoval.Ref) apkremoval.Usage { return apkremoval.UsageUnavailable }
	}},
	{lossSimulator, func(s *evScenario) { s.sim.err = errors.New("no work container") }},
}

// evRow is a conclusion, the change that establishes it, and what it needs.
type evRow struct {
	name   string
	want   RemovalCheckOutcome
	reason Reason
	change func(*evScenario)
	// needsDatabase and needsWorld say the conclusion rests on that record:
	// it is not taken away, and no loss of both records is tried.
	needsDatabase, needsWorld bool
	// bug maps a loss to why the pair does not hold, where it does not.
	bug map[string]string
}

func (r evRow) spares(l evLoss) bool {
	switch l.name {
	case lossDatabase:
		return !r.needsDatabase
	case lossWorld:
		return !r.needsWorld
	case lossBoth:
		return !r.needsDatabase && !r.needsWorld
	}
	return true
}

func runEvRows(t *testing.T, first RemovalItem, rows []evRow) {
	t.Helper()
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Run("without the change the removal still holds", func(t *testing.T) {
				wantOutcome(t, newEvScenario(t, first, PRStateOpen, 'a').check(t), RemovalCheckSame, "")
			})
			t.Run("with every input present it comes to the conclusion", func(t *testing.T) {
				s := newEvScenario(t, first, PRStateOpen, 'a')
				row.change(s)
				wantOutcome(t, s.check(t), row.want, row.reason)
			})
			for _, loss := range evLosses {
				if !row.spares(loss) {
					continue
				}
				t.Run("without "+loss.name+" it comes to the same conclusion", func(t *testing.T) {
					if why := row.bug[loss.name]; why != "" {
						t.Skip("BUG: " + why)
					}
					s := newEvScenario(t, first, PRStateOpen, 'a')
					row.change(s)
					loss.apply(s)
					wantOutcome(t, s.check(t), row.want, row.reason)
				})
			}
		})
	}
}

func TestRemovalCheckOfAnOpenPullRequestRestsOnTheLeastEvidence(t *testing.T) {
	first := firstRemoval(t)
	zlib := apkremoval.Ref{Name: "zlib", Version: "1.4-r0"}
	runEvRows(t, first, []evRow{
		{name: "a container uses a package the pull request lists", want: RemovalCheckInUse, change: func(s *evScenario) {
			s.in.Removal.Containers[0].InUse = append(s.in.Removal.Containers[0].InUse, zlib)
		}},
		{name: "the settings keep a name the pull request deletes", want: RemovalCheckBroken, reason: ReasonRemovalKeptByConfig, change: func(s *evScenario) {
			s.keep = []string{"apk-tools"}
		}},
		{name: "the Dockerfile gained a SHELL instruction", want: RemovalCheckBroken, reason: ReasonRemovalDockerfileShell, change: func(s *evScenario) {
			s.dockerfile = "FROM node:24-alpine\nSHELL [\"/bin/bash\",\"-c\"]\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"main.js\"]\n"
		}},
		{name: "the stage now ends with a user that is not resolved", want: RemovalCheckBroken, reason: ReasonRemovalUserUnresolved, change: func(s *evScenario) {
			s.dockerfile = "FROM node:24-alpine\nWORKDIR /app\nCOPY . .\nUSER $APP_USER\nCMD [\"node\", \"main.js\"]\n"
		}},
		{name: "the image's configuration sets a shell", want: RemovalCheckBroken, reason: ReasonRemovalDockerfileShell, change: func(s *evScenario) {
			s.in.Removal.Shell = []string{"/bin/bash", "-c"}
		}},
		{name: "the image's configuration has a volume over the apk records", want: RemovalCheckBroken, reason: ReasonRemovalDockerfileVolume, change: func(s *evScenario) {
			s.in.Removal.Volumes = []string{"/etc/apk"}
		}},
		{name: "every scan succeeded and reports no OS finding", want: RemovalCheckBroken, reason: ReasonRemovalNothingRemovable, change: func(s *evScenario) {
			s.in.Scan.Findings = nil
		}},
		{name: "a container uses a package the database does not hold", want: RemovalCheckBroken, reason: ReasonRemovalContainerDBDiffers, needsDatabase: true, change: func(s *evScenario) {
			s.in.Removal.Containers[0].InUse = append(s.in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "agent", Version: "1-r0"})
		}},
		{name: "a name the pull request keeps is no longer installed", want: RemovalCheckBroken, reason: ReasonRemovalWorldChanged, needsDatabase: true, change: func(s *evScenario) {
			s.prop.Record.Keep = []string{"no-such-package"}
		}},
		{name: "a name the pull request deletes is no longer installed", want: RemovalCheckBroken, reason: ReasonRemovalWorldChanged, needsDatabase: true, change: func(s *evScenario) {
			s.prop.Record.Remove = []string{"apk-tools", "no-such-entry"}
		}},
		{name: "a name the pull request deletes is not in the world file", want: RemovalCheckBroken, reason: ReasonRemovalWorldChanged, needsWorld: true, change: func(s *evScenario) {
			// libssl3 is installed, as a dependency, and has no entry of its own.
			s.prop.Record.Remove = []string{"apk-tools", "libssl3"}
		}},
		{name: "a name the pull request keeps is already in the world file", want: RemovalCheckBroken, reason: ReasonRemovalWorldChanged, needsWorld: true, change: func(s *evScenario) {
			s.prop.Record.Keep = []string{"busybox"}
		}},
		{name: "the world file holds an exclusion line", want: RemovalCheckBroken, reason: ReasonRemovalWorldUnsupported, needsWorld: true, change: func(s *evScenario) {
			s.editRecords(func(rec RemovalRecords) RemovalRecords {
				rec.World = append(append([]byte(nil), rec.World...), "!foo\n"...)
				return rec
			})
		}},
	})
}

func TestRemovalCheckThatCannotBeMadeOrIsRefutedBySimulation(t *testing.T) {
	first := firstRemoval(t)
	for _, c := range []struct {
		name   string
		change func(*evScenario)
		want   RemovalCheckOutcome
		reason Reason
	}{
		{"records that cannot be read and nothing else wrong", func(s *evScenario) { evLosses[2].apply(s) }, RemovalCheckUnknown, ""},
		{"use of a purged package that cannot be judged", func(s *evScenario) {
			use := s.in.Removal.Usage
			s.in.Removal.Usage = func(r apkremoval.Ref) apkremoval.Usage {
				if r.Name == "libcrypto3" {
					return apkremoval.UsageUnavailable
				}
				return use(r)
			}
		}, RemovalCheckUnknown, ""},
		{"apk that could not be run", func(s *evScenario) { s.sim.err = errors.New("no work container") }, RemovalCheckUnknown, ""},
		{"an apk series no work image runs", func(s *evScenario) { s.sim.err = ErrApkSeriesUnsupported }, RemovalCheckBroken, ReasonRemovalApkSeriesUnsupported},
		{"apk output that does not match what the removal purges", func(s *evScenario) {
			s.sim.tweak = func(r *ApkSimulationResult) { r.Del.Stderr = "WARNING: x\n" }
		}, RemovalCheckBroken, ReasonRemovalSimulationMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newEvScenario(t, first, PRStateOpen, 'a')
			c.change(s)
			wantOutcome(t, s.check(t), c.want, c.reason)
		})
	}
}

// versionSim answers as rmSim does, with the version of zlib printed as the
// other build where the installed records it was given hold that build.
type versionSim struct {
	*rmSim
	from, to string
}

func (s versionSim) SimulateRemoval(ctx context.Context, req ApkSimulationRequest) (ApkSimulationResult, error) {
	res, err := s.rmSim.SimulateRemoval(ctx, req)
	if err == nil && strings.Contains(string(req.Installed), "V:1.4-r1\n") {
		res.Del.Stdout = strings.ReplaceAll(res.Del.Stdout, s.from, s.to)
		if res.Add != nil {
			res.Add.Stdout = strings.ReplaceAll(res.Add.Stdout, s.from, s.to)
		}
	}
	return res, err
}

// A build stage run by two workloads is checked on both images.
func TestRemovalCheckOfAStageWithTwoImages(t *testing.T) {
	first := firstRemoval(t)
	zlib := apkremoval.Ref{Name: "zlib", Version: "1.4-r0"}
	check := func(t *testing.T, sim ApkSimulator, web, web2 ImageInput) RemovalCheck {
		t.Helper()
		e, _, maps := nodeEnv(t, nodeDockerfile)
		maps = append(maps, dfMapping("compose/p/web2", "Dockerfile", ""))
		it := onlyRemoval(t, e.removalPlanWith(t, sim, nil, []RemovalProposal{proposalOf(first, PRStateOpen)}, maps, web, web2))
		if len(it.Checks) != 1 {
			t.Fatalf("checks = %+v", it.Checks)
		}
		return it.Checks[0]
	}

	t.Run("two images that come to the removal of the pull request", func(t *testing.T) {
		wantOutcome(t, check(t, &rmSim{t: t, name: "node24"}, nodeInput(t, "web", 'a'), nodeInput(t, "web2", 'c')), RemovalCheckSame, "")
	})

	t.Run("two images that purge the same names at other versions", func(t *testing.T) {
		// The second image holds another build of zlib, which its finding
		// names; each image alone purges the names the pull request lists.
		web2 := nodeInput(t, "web2", 'c')
		read := web2.Removal.Read
		web2.Removal.Read = func(ctx context.Context) RemovalRecords {
			rec := read(ctx)
			rec.Installed = []byte(strings.Replace(string(rec.Installed), "P:zlib\nV:1.4-r0\n", "P:zlib\nV:1.4-r1\n", 1))
			return rec
		}
		for i := range web2.Scan.Findings {
			if web2.Scan.Findings[i].Package == "zlib" {
				web2.Scan.Findings[i].InstalledVer = "1.4-r1"
			}
		}
		sim := versionSim{&rmSim{t: t, name: "node24"}, "zlib (1.4-r0)", "zlib (1.4-r1)"}
		ch := check(t, sim, nodeInput(t, "web", 'a'), web2)
		wantOutcome(t, ch, RemovalCheckBroken, ReasonRemovalImagesDiffer)
	})

	t.Run("an image that cannot be read and another with a package in use", func(t *testing.T) {
		web := nodeInput(t, "web", 'a')
		web.Removal.Containers[0].InUse = append(web.Removal.Containers[0].InUse, zlib)
		web2 := nodeInput(t, "web2", 'c')
		web2.Removal.Read = func(context.Context) RemovalRecords {
			return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: evUnreadable}
		}
		ch := check(t, &rmSim{t: t, name: "node24"}, web, web2)
		wantOutcome(t, ch, RemovalCheckInUse, "")
		if !reflect.DeepEqual(ch.InUse, []string{"zlib"}) {
			t.Errorf("in use = %v", ch.InUse)
		}
	})
}

// evMerged is a merged pull request and the image built since it was merged.
type evMerged struct {
	name string
	// change turns the removal of packages the image does not hold, which
	// is applied, into the case.
	change func(first RemovalItem, p *RemovalProposal)
	check  func(*testing.T, RemovalCheck)
}

func TestRemovalCheckOfAMergedPullRequestRestsOnTheLeastEvidence(t *testing.T) {
	first := firstRemoval(t)
	run := func(t *testing.T, row evMerged, loss func(*evScenario)) RemovalCheck {
		t.Helper()
		s := newEvScenario(t, first, PRStateMerged, 'b')
		s.prop = rmAbsentMerged(t)
		if row.change != nil {
			row.change(first, &s.prop)
		}
		if loss != nil {
			loss(s)
		}
		return s.check(t)
	}
	unsupportedLine := func(s *evScenario) {
		s.editRecords(func(rec RemovalRecords) RemovalRecords {
			rec.World = append(append([]byte(nil), rec.World...), "!foo\n"...)
			return rec
		})
	}
	losses := []struct {
		name  string
		apply func(*evScenario)
	}{
		{"usage", evLosses[3].apply},
		{"the simulator", evLosses[4].apply},
		{"a world file with an exclusion line", unsupportedLine},
	}
	rows := []evMerged{
		{"a purged package is left in the image", func(first RemovalItem, p *RemovalProposal) {
			p.Record = proposalOf(first, PRStateMerged).Record
			p.Record.Keep, p.Findings = nil, nil
		}, func(t *testing.T, ch RemovalCheck) {
			if len(ch.Left) == 0 || ch.Left[0].Name != "apk-tools" {
				t.Errorf("left = %+v", ch.Left)
			}
		}},
		{"a name the pull request keeps is not installed", func(_ RemovalItem, p *RemovalProposal) {
			p.Record.Keep = []string{"not-installed"}
		}, func(t *testing.T, ch RemovalCheck) {
			if !reflect.DeepEqual(ch.Missing, []string{"not-installed"}) {
				t.Errorf("missing = %v", ch.Missing)
			}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			t.Run("without the change the removal is applied", func(t *testing.T) {
				wantOutcome(t, run(t, evMerged{}, nil), RemovalMergedApplied, "")
			})
			t.Run("with every input present it is a mismatch", func(t *testing.T) {
				ch := run(t, row, nil)
				wantOutcome(t, ch, RemovalMergedMismatch, "")
				row.check(t, ch)
			})
			for _, loss := range losses {
				t.Run("without "+loss.name+" it is the same mismatch", func(t *testing.T) {
					ch := run(t, row, loss.apply)
					wantOutcome(t, ch, RemovalMergedMismatch, "")
					row.check(t, ch)
				})
			}
			// The database alone shows the mismatch: it is found also when
			// the world file could not be read.
			t.Run("without the world file it is the same mismatch", func(t *testing.T) {
				wantOutcome(t, run(t, row, evLosses[0].apply), RemovalMergedMismatch, "")
			})
		})
	}

	t.Run("a package the pull request keeps is installed and not in the world file", func(t *testing.T) {
		change := func(_ RemovalItem, p *RemovalProposal) { p.Record.Keep = []string{"ca-certificates-bundle"} }
		for _, loss := range append([]struct {
			name  string
			apply func(*evScenario)
		}{{"every input present", nil}}, losses...) {
			ch := run(t, evMerged{change: change}, loss.apply)
			if ch.Outcome != RemovalMergedMismatch || !reflect.DeepEqual(ch.Missing, []string{"ca-certificates-bundle"}) {
				t.Errorf("%s: %s %v (%s)", loss.name, ch.Outcome, ch.Missing, ch.Detail)
			}
		}
	})

	t.Run("an image two build stages claim is not checked", func(t *testing.T) {
		e := newDFEnv()
		e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
		maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/batch", "Dockerfile", "batch")}
		prop := rmAbsentMerged(t)
		prop.Location = "stages[1]:web"
		prop.Path = "Dockerfile"
		prop.Record.Remove = []string{"apk-tools"}
		prop.Record.Removed = proposalOf(first, PRStateMerged).Record.Removed
		prop.Record.Keep = nil
		// The same image, whose records still hold the packages, run by
		// the workloads of both stages.
		checkOf := func(web, batch ImageInput) RemovalCheck {
			plan := e.removalPlanWith(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, web, batch)
			var got []RemovalCheck
			for _, it := range plan.RemovalItems {
				got = append(got, it.Checks...)
			}
			if len(got) != 1 {
				t.Fatalf("checks = %+v", got)
			}
			return got[0]
		}
		wantOutcome(t, checkOf(nodeInput(t, "web", 'b'), nodeInput(t, "batch", 'b')), RemovalMergedUnknown, "")
		// Two images, one for each stage, leave the check to the stage.
		wantOutcome(t, checkOf(nodeInput(t, "web", 'b'), nodeInput(t, "batch", 'd')), RemovalMergedMismatch, "")
	})
}

// A workload whose build stage is not certain stops the check of a stage that
// another workload is certain to belong to only as far as its image is not
// the other workload's.
func TestRemovalCheckOfAStageWithAWorkloadInDoubt(t *testing.T) {
	first := firstRemoval(t)
	const composeFile = "services:\n  b:\n    image: app:b\n    build:\n      context: .\n      target: batch\n"
	// a is placed in the stage web by its mapping alone; b is placed there by
	// its mapping while its Compose file names the stage batch.
	maps := []DockerfileMapping{dfMapping("compose/p/a", "Dockerfile", "web"), dfMapping("compose/p/b", "Dockerfile", "web")}
	merged := func(leftover bool) RemovalProposal {
		prop := rmAbsentMerged(t)
		if leftover {
			prop = proposalOf(first, PRStateMerged)
			prop.Record.Keep, prop.Findings = nil, nil
		}
		prop.Path, prop.Location = "Dockerfile", "stages[1]:web"
		return prop
	}
	check := func(t *testing.T, prop RemovalProposal, inputs ...ImageInput) RemovalCheck {
		t.Helper()
		e := newDFEnv()
		e.gh.put("ex/app", ".", "Dockerfile", twoStageDockerfile)
		e.gh.put("ex/app", ".", "compose.yml", composeFile)
		plan := e.planWithComposes(t, &rmSim{t: t, name: "node24"}, nil, []RemovalProposal{prop}, maps, []ComposeMapping{composeMappingOf("b")}, inputs...)
		for _, it := range plan.RemovalItems {
			for _, ch := range it.Checks {
				if ch.Number == prop.Number {
					return ch
				}
			}
		}
		t.Fatalf("no check of #%d in %+v", prop.Number, plan.RemovalItems)
		return RemovalCheck{}
	}

	t.Run("two images", func(t *testing.T) {
		a, b := nodeInput(t, "a", 'b'), nodeInput(t, "b", 'c')
		wantOutcome(t, check(t, merged(false), a, b), RemovalMergedUnknown, "")
		wantOutcome(t, check(t, merged(true), a, b), RemovalMergedMismatch, "")
	})

	t.Run("one image run by both", func(t *testing.T) {
		both := nodeInput(t, "a", 'b')
		both.Services = append(both.Services, ServiceRef{Project: "p", Service: "b"})
		// The image is the stage's, so what is left in it shows.
		wantOutcome(t, check(t, merged(true), both), RemovalMergedMismatch, "")
		// The image holds none of what was removed. That b may be built
		// elsewhere takes no image from the stage: a places this one in it.
		wantOutcome(t, check(t, merged(false), both), RemovalMergedApplied, "")
	})
}

// An open pull request whose build stage is no longer at its place is
// checked on what the settings keep and on what containers use.
func TestRemovalCheckOfAPullRequestWhoseStageIsNotFound(t *testing.T) {
	first := firstRemoval(t)
	check := func(t *testing.T, keep []string, use bool) RemovalCheck {
		t.Helper()
		e, sim, maps := nodeEnv(t, nodeDockerfile)
		in := nodeInput(t, "web", 'a')
		in.Scan.Findings = nil
		if use {
			in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "zlib", Version: "1.4-r0"})
		}
		prop := proposalOf(first, PRStateOpen)
		prop.Location = "stages[3]"
		it := onlyRemoval(t, e.removalPlanWith(t, sim, keep, []RemovalProposal{prop}, maps, in))
		if it.Reason != ReasonRemovalStageUnknown || len(it.Checks) != 1 {
			t.Fatalf("%s %s: %+v", it.Category, it.Reason, it.Checks)
		}
		return it.Checks[0]
	}
	t.Run("nothing known against it", func(t *testing.T) {
		wantOutcome(t, check(t, nil, false), RemovalCheckUnknown, "")
	})
	t.Run("a listed package is kept by the settings", func(t *testing.T) {
		wantOutcome(t, check(t, []string{"zlib"}, false), RemovalCheckBroken, ReasonRemovalKeptByConfig)
	})
	t.Run("a container uses a listed package", func(t *testing.T) {
		wantOutcome(t, check(t, nil, true), RemovalCheckInUse, "")
	})
	t.Run("a container uses a listed package that the settings keep", func(t *testing.T) {
		wantOutcome(t, check(t, []string{"zlib"}, true), RemovalCheckInUse, "")
	})
}
