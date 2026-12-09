package remediation

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// proposalsOf returns the pull requests of removals the records hold for a
// build stage.
func (r *run) proposalsOf(u *rmUnit) []RemovalProposal {
	loc := dockerfileStageLocation(u.stage, u.stageName)
	var out []RemovalProposal
	for _, p := range r.p.cfg.Removal.Proposals {
		if strings.EqualFold(p.Repository, u.repo) && p.BaseBranch == u.branch && p.Path == u.path && p.Location == loc {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out
}

// checkRemovalProposals checks every pull request of a removal of the build
// stage again on what runs now: an open one for whether it is still the
// removal that would be proposed, a merged one for whether the images that
// run now were built with it.
//
// others are the images of the workloads whose build stage is not known and
// that may be built by this stage: those mapped to its Dockerfile, and those
// whose Dockerfile is not known either. What their containers were seen to
// use counts. A workload that is known to be built from another Dockerfile
// changes nothing here, whatever it stops there.
//
// doubt are the images of the stage itself whose workload may be built by
// another stage or Dockerfile: what their containers use counts, and nothing
// else of them is taken for a fact about this stage.
func (r *run) checkRemovalProposals(u *rmUnit, inputs []ImageInput, claims map[int]int, others []int, doubt map[int]bool) []RemovalCheck {
	var out []RemovalCheck
	// The check rests on knowing every image of the stage only while no
	// image may or may not be the stage's: one that may be built by it
	// without being counted in it, or one counted in it that may be built
	// elsewhere. A workload in doubt whose image the stage holds through
	// another workload anyway changes nothing.
	partial := len(others) > 0 || len(doubt) > 0
	for _, p := range r.proposalsOf(u) {
		var ch RemovalCheck
		switch p.State {
		case PRStateOpen:
			ch = r.checkOpenRemoval(u, inputs, claims, others, doubt, p)
			if partial && (ch.Outcome == RemovalCheckSame || ch.Outcome == RemovalCheckDiffers) {
				ch.Outcome, ch.Detail = RemovalCheckUnknown, "the build stage of a workload mapped to the same source could not be confirmed"
				ch.NowAdded, ch.NowPurged, ch.NoLongerPurged = nil, nil, nil
			}
		case PRStateMerged:
			ch = r.checkMergedRemoval(u, inputs, claims, doubt, p)
			if partial && (ch.Outcome == RemovalMergedApplied || ch.Outcome == RemovalMergedWaiting) {
				ch.Outcome, ch.Detail = RemovalMergedUnknown, "the build stage of a workload mapped to the same source could not be confirmed"
			}
		default:
			continue
		}
		out = append(out, ch)
	}
	return out
}

// proposalCheck starts the check of a pull request with what its record
// says it removes and was confirmed on.
func proposalCheck(p RemovalProposal) RemovalCheck {
	ch := RemovalCheck{Number: p.Number, URL: p.URL, State: p.State, Removed: append([]RemovalPackage(nil), p.Record.Removed...)}
	for _, b := range p.Record.Images {
		if _, entity, ok := strings.Cut(b.Entity, "|"); ok {
			ch.Entities = append(ch.Entities, entity)
		}
	}
	return ch
}

func refNames(refs []apkremoval.Ref) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

// checkOpenRemoval works the removal of an open pull request out again, with
// the names it gives apk held fixed, on every running image of the build
// stage. What is found is ranked: a package seen in use first, then a reason
// for which the removal would not be proposed now, then anything that could
// not be checked, and only then whether the result is the pull request's.
// Nothing is chosen anew here; that is the candidate's part.
func (r *run) checkOpenRemoval(u *rmUnit, inputs []ImageInput, claims map[int]int, others []int, doubt map[int]bool, p RemovalProposal) RemovalCheck {
	cfg := r.p.cfg.Removal
	now := r.p.cfg.Now()
	ch := proposalCheck(p)
	names := p.Record.names()

	inUse := map[string]bool{}
	var broken *planOutcome
	unknown := ""
	breakWith := func(reason Reason, format string, args ...any) {
		if broken == nil {
			broken = &planOutcome{CategoryManual, reason, fmt.Sprintf(format, args...)}
		}
	}
	notChecked := func(format string, args ...any) {
		if unknown == "" {
			unknown = fmt.Sprintf(format, args...)
		}
	}

	// What a container was seen to use counts whatever else can be checked,
	// also a container of a workload that may be built by this stage.
	for _, idx := range append(append([]int(nil), u.members...), others...) {
		if rm := inputs[idx].Removal; rm != nil {
			for _, c := range rm.Containers {
				for _, ref := range c.InUse {
					if names[ref.Name] {
						inUse[ref.Name] = true
					}
				}
			}
		}
	}
	keep := map[string]bool{}
	for _, n := range cfg.Keep {
		keep[n] = true
	}
	// A name the pull request deletes that the settings now keep is against
	// it whatever the images hold. A package it only takes along is judged
	// with what the deletion purges now.
	var keptNames []string
	for _, n := range p.Record.Remove {
		if keep[n] {
			keptNames = append(keptNames, n)
		}
	}
	if sort.Strings(keptNames); len(keptNames) > 0 {
		breakWith(ReasonRemovalKeptByConfig, "the settings name %s as packages to keep", strings.Join(keptNames, ", "))
	}
	// Scans that all succeeded and report no finding for any OS package
	// leave nothing a removal would be proposed for, whatever else is read.
	// An image that may be the stage's without being counted in it may hold
	// a finding: the scans then do not say it of every image.
	scanned, findings := 0, 0
	for _, idx := range u.members {
		// Only the scan of an image known by what it is says what runs.
		if !doubt[idx] && inputs[idx].Scan.Err == nil && inputs[idx].Scan.Pinned {
			scanned++
			// Every finding of an OS package counts, also one that does
			// not say which version it was found in.
			for _, f := range inputs[idx].Scan.Findings {
				if f.Class == scanner.ClassOS {
					findings++
				}
			}
		}
	}
	if scanned > 0 && scanned == len(u.members) && len(others) == 0 && findings == 0 {
		breakWith(ReasonRemovalNothingRemovable, "no OS package of the images has a finding now")
	}

	// What the Dockerfile alone shows against the edit is found whether or
	// not an image can be read: the names are the pull request's, and what
	// the image would add to the request does not change these reasons.
	if _, prob := EditDockerfileRemoval(DockerfileRemovalRequest{
		Content: u.content, Target: u.target, Remove: p.Record.Remove, Keep: p.Record.Keep, ApkPath: apkPaths[0],
		// The world file is at one path in every image of apk: a volume over
		// it is against the edit whatever else the image holds. Where the
		// database is depends on the image and is judged with it.
		Paths: []string{"/etc/apk/world"},
	}); prob != nil && prob.Reason != ReasonRemovalUserUnresolved {
		// Asked without what the image holds, the edit is refused only for
		// what the Dockerfile shows; the user the stage ends with is the one
		// thing that needs the image's configuration, and is judged with it.
		breakWith(prob.Reason, "%s", prob.Detail)
	}

	// recordsAgainst finds what the package records alone show against the
	// removal: an entry to delete that the world no longer holds, a package
	// to keep that is gone or that the world holds already.
	// It reads the two records as they are and nothing else of them, so
	// that what else is wrong with the installation does not hide it.
	recordsAgainst := func(db *apkremoval.DB, world []apkremoval.WorldEntry) {
		held := map[string]apkremoval.WorldKind{}
		inWorld := map[string]bool{}
		for _, e := range world {
			held[e.Name], inWorld[e.Name] = e.Kind, true
		}
		var off []string
		for _, n := range p.Record.Remove {
			if kind, ok := held[n]; !ok || kind != apkremoval.WorldRemovable {
				off = append(off, n)
			}
		}
		for _, n := range p.Record.Keep {
			if _, installed := db.Lookup(n); !installed || inWorld[n] {
				off = append(off, n)
			}
		}
		if len(off) > 0 {
			breakWith(ReasonRemovalWorldChanged, "the package records of an image no longer fit the removal (%s)", strings.Join(off, ", "))
		}
	}

	// keptAgainst finds what the database alone shows against the removal: a
	// package it keeps that the image no longer holds.
	keptAgainst := func(db *apkremoval.DB) {
		var gone []string
		for _, n := range append(append([]string(nil), p.Record.Keep...), p.Record.Remove...) {
			if _, installed := db.Lookup(n); !installed {
				gone = append(gone, n)
			}
		}
		if len(gone) > 0 {
			breakWith(ReasonRemovalWorldChanged, "an image no longer holds %s, which the removal deletes or keeps", strings.Join(gone, ", "))
		}
	}

	// worldAgainst finds what the entries of the world file alone show
	// against the removal: a name to delete that it does not hold as a plain
	// entry, a name to keep that it holds already.
	worldAgainst := func(held map[string]bool) {
		var off []string
		for _, n := range p.Record.Remove {
			if plain, ok := held[n]; !ok || !plain {
				off = append(off, n)
			}
		}
		for _, n := range p.Record.Keep {
			if _, ok := held[n]; ok {
				off = append(off, n)
			}
		}
		if len(off) > 0 {
			breakWith(ReasonRemovalWorldChanged, "the world file of an image no longer fits the removal (%s)", strings.Join(off, ", "))
		}
	}
	// partialRecords checks records of which only one could be read.
	partialRecords := func(rm *RemovalImage, rec RemovalRecords) {
		if rec.InstalledAsked != "" {
			if db, err := apkremoval.ParseInstalled(rec.Installed, apkremoval.DefaultLimits()); err == nil {
				// A container that uses a package the image does not hold
				// changed its packages after it started; the database alone
				// shows it.
				if c, ref, differs := containerDBDiffers(db, rm.Containers); differs {
					breakWith(ReasonRemovalContainerDBDiffers, "container %s uses %s %s, which the image does not hold", c, ref.Name, ref.Version)
				}
				keptAgainst(db)
			}
		}
		if rec.WorldRead {
			held, excludes, ok := apkremoval.WorldNames(rec.World)
			// An entry that excludes a package is one no removal is worked
			// out with; the world file alone shows it.
			if excludes {
				breakWith(ReasonRemovalWorldUnsupported, "the world file of an image holds a line that excludes a package")
			}
			if ok {
				worldAgainst(held)
			}
		}
	}

	type result struct {
		added  []string
		purged map[string]bool
		// versions are the purged packages by name and version.
		versions string
	}
	var results []result
	if out := r.dfStopped(); out != nil {
		notChecked("%s", out.detail)
	}
	for _, idx := range u.members {
		if unknown != "" && r.dfStopped() != nil {
			break
		}
		in := inputs[idx]
		rm := in.Removal
		switch {
		case doubt[idx]:
			notChecked("an image may be built by another build stage")
			continue
		case claims[idx] > 1:
			breakWith(ReasonRemovalImageShared, "an image is run by workloads of more than one build stage")
			continue
		}
		// What the image's own configuration shows against the edit (its
		// shell, the user it ends with) needs none of its records.
		if rm != nil && in.Scan.Err == nil && in.Scan.Pinned && !in.Scan.ConfigOversize {
			if _, prob := EditDockerfileRemoval(DockerfileRemovalRequest{
				Content: u.content, Target: u.target, Remove: p.Record.Remove, Keep: p.Record.Keep, ApkPath: apkPaths[0],
				ImageUser: rm.User, ImageShell: rm.Shell, ImageVolumes: rm.Volumes, Paths: []string{"/etc/apk/world"},
			}); prob != nil {
				breakWith(prob.Reason, "%s", prob.Detail)
			}
		}
		switch {
		case rm == nil || rm.Read == nil:
			notChecked("an image of the build stage cannot be worked on")
			continue
		case rm.Reason != "":
			// The image cannot be worked on, but its records may be read:
			// what each alone shows against the removal is found.
			rec := rm.Read(r.ctx)
			partialRecords(rm, rec)
			if rec.Reason == "" {
				if db, err := apkremoval.ParseInstalled(rec.Installed, apkremoval.DefaultLimits()); err == nil {
					if world, err := apkremoval.ParseWorld(rec.World, db); err == nil {
						recordsAgainst(db, world)
					}
				}
			}
			notChecked("%s", rm.Detail)
			continue
		}
		prep, out := r.prepareRemovalImage(rm)
		if out != nil {
			// Records that were read and parsed are checked whatever kept
			// the image from being worked on further.
			if prep != nil && prep.parsed {
				recordsAgainst(prep.db, prep.world)
			} else {
				// One of the records may have been read though the other, or
				// the rest, was not.
				partialRecords(rm, rm.Read(r.ctx))
			}
			// A reason that was found by reading the image is a reason for
			// which the removal would not be proposed; one that says the
			// image could not be read, or its start settings followed, is
			// not: start settings that could not be fetched look the same as
			// ones that cannot be followed, and say nothing against a pull
			// request.
			switch out.reason {
			case ReasonRemovalContainerDBDiffers, ReasonRemovalApkPath, ReasonRemovalWorldUnsupported:
				breakWith(out.reason, "%s", out.detail)
			default:
				notChecked("%s", out.detail)
			}
			continue
		}
		recordsAgainst(prep.db, prep.world)
		fx := apkremoval.Recheck(apkremoval.Input{
			DB: prep.db, World: prep.world, Files: prep.rec.Files, Usage: rm.Usage, Vulnerable: vulnerablePackages(in.Scan), Kept: prep.kept,
		}, p.Record.Remove, p.Record.Keep)
		switch {
		case fx.Reason == apkremoval.ReasonTooCostly:
			notChecked("the package records of an image cannot be judged (%s)", fx.Reason)
			continue
		case fx.Reason != "":
			// The records were read and do not allow a removal to be chosen.
			breakWith(Reason(fx.Reason), "the package records of an image do not allow a removal to be chosen")
			continue
		case len(fx.NotInWorld) > 0:
			breakWith(ReasonRemovalWorldChanged, "the world file of an image no longer holds %s", strings.Join(fx.NotInWorld, ", "))
			continue
		case len(fx.NotInstalled) > 0:
			breakWith(ReasonRemovalWorldChanged, "an image no longer holds %s, which the removal keeps", strings.Join(fx.NotInstalled, ", "))
			continue
		case len(fx.AlreadyInWorld) > 0:
			breakWith(ReasonRemovalWorldChanged, "the world file of an image already holds %s, which the removal adds to it", strings.Join(fx.AlreadyInWorld, ", "))
			continue
		}
		// A package the pull request lists that is in use is the first
		// finding. One it does not list, which the removal would now purge
		// too, is another: the removal would be chosen differently now.
		var more []string
		for _, ref := range fx.InUse {
			if names[ref.Name] {
				inUse[ref.Name] = true
			} else {
				more = append(more, ref.Name)
			}
		}
		if len(more) > 0 {
			breakWith(ReasonRemovalSelectionChanged, "the removal would now also purge %s, which a container was seen to use", strings.Join(more, ", "))
		}
		// What the records, the settings and the source show against the
		// removal is found whether or not the observation can be used; only
		// then does what cannot be judged leave the rest unchecked.
		sel := apkremoval.Selection{Remove: p.Record.Remove, Keep: p.Record.Keep, Removed: fx.Removed}
		edit, prob := EditDockerfileRemoval(DockerfileRemovalRequest{
			Content: u.content, Target: u.target, Remove: sel.Remove, Keep: sel.Keep, ApkPath: prep.apkPath,
			ImageUser: rm.User, ImageShell: rm.Shell, ImageVolumes: rm.Volumes, Paths: changedPaths(prep.rec, prep.db, sel),
			ResolveVolume: volumeResolver(prep.rec.Files),
		})
		switch {
		case len(fx.InUse) > 0:
			continue
		case len(fx.Kept) > 0:
			breakWith(ReasonRemovalWouldRemoveKept, "the removal would purge %s, which must stay", strings.Join(refNames(fx.Kept), ", "))
			continue
		case len(fx.Data) > 0:
			breakWith(ReasonRemovalDataOnly, "the removal would purge %s, which hold data only and are kept by a removal proposed now", strings.Join(refNames(fx.Data), ", "))
			continue
		case prob != nil:
			breakWith(prob.Reason, "%s", prob.Detail)
			continue
		case len(fx.Targets) == 0:
			breakWith(ReasonRemovalNothingRemovable, "no package the removal purges has a finding now")
			continue
		case len(fx.Idle) > 0:
			breakWith(ReasonRemovalSelectionChanged, "deleting %s removes no package that has a finding now", strings.Join(fx.Idle, ", "))
			continue
		case len(fx.Unneeded) > 0:
			breakWith(ReasonRemovalSelectionChanged, "%s would stay without being added to the world", strings.Join(fx.Unneeded, ", "))
			continue
		}
		if out := observationOutcome(rm.Containers, cfg.ObservationDays, now); out != nil {
			notChecked("%s", out.detail)
			continue
		}
		if len(fx.Unavailable) > 0 {
			notChecked("whether %s are used cannot be judged", strings.Join(refNames(fx.Unavailable), ", "))
			continue
		}
		if cfg.Simulator == nil {
			notChecked("no work container is set up to run apk")
			continue
		}
		sim, err := cfg.Simulator.SimulateRemoval(r.ctx, ApkSimulationRequest{
			Series: prep.series, Installed: prep.rec.Installed, World: prep.rec.World, WorldDel: apkremoval.WorldWith(prep.rec.World, sel.Keep), Keep: sel.Keep, Remove: sel.Remove,
		})
		if errors.Is(err, ErrApkSeriesUnsupported) {
			breakWith(ReasonRemovalApkSeriesUnsupported, "no work image runs apk %d", prep.series)
			continue
		}
		if err != nil {
			notChecked("apk could not be run: %v", err)
			continue
		}
		if err := VerifyApkSimulation(sim, sel); err != nil {
			// apk ran and does not purge what was worked out: a removal
			// proposed now would not be made on this.
			breakWith(ReasonRemovalSimulationMismatch, "apk does not confirm what the removal purges now: %v", err)
			continue
		}
		res := result{added: edit.Added, purged: map[string]bool{}}
		for _, ref := range fx.Removed {
			res.purged[ref.Name] = true
			res.versions += ref.Name + " " + ref.Version + "\n"
		}
		results = append(results, res)
	}

	switch {
	case len(inUse) > 0:
		ch.Outcome, ch.InUse = RemovalCheckInUse, sortedSet(inUse)
		ch.Detail = "a container was seen to use " + strings.Join(ch.InUse, ", ")
	case broken != nil:
		ch.Outcome, ch.Reason, ch.Detail = RemovalCheckBroken, broken.reason, broken.detail
	case unknown == "" && imagesDiffer(len(results), func(i int) string { return strings.Join(results[i].added, "\n") + "\x00" + results[i].versions }):
		// Every image was worked out and they do not come to one removal: a
		// removal is proposed only when they do.
		ch.Outcome, ch.Reason = RemovalCheckBroken, ReasonRemovalImagesDiffer
		ch.Detail = "the running images of the build stage do not come to the same removal"
	case unknown != "" || len(results) == 0:
		ch.Outcome, ch.Detail = RemovalCheckUnknown, unknown
	default:
		ch.Outcome = RemovalCheckSame
		for _, res := range results {
			var more, less []string
			for n := range res.purged {
				if !names[n] {
					more = append(more, n)
				}
			}
			for n := range names {
				if !res.purged[n] {
					less = append(less, n)
				}
			}
			if strings.Join(res.added, "\n") == strings.Join(p.Record.Added, "\n") && len(more) == 0 && len(less) == 0 {
				continue
			}
			sort.Strings(more)
			sort.Strings(less)
			ch.Outcome, ch.NowAdded, ch.NowPurged, ch.NoLongerPurged = RemovalCheckDiffers, res.added, more, less
			ch.Detail = "worked out again, the removal is not the one the pull request proposes"
			break
		}
	}
	return ch
}

// checkMergedRemoval says how far a merged removal has reached the images
// that run now. An image the pull request was made from is still the old
// build; a newer one must hold none of the packages and findings the pull
// request removes and all the packages it keeps. Only that is checked: that
// a rebuild purged more than was predicted is not.
func (r *run) checkMergedRemoval(u *rmUnit, inputs []ImageInput, claims map[int]int, doubt map[int]bool, p RemovalProposal) RemovalCheck {
	ch := proposalCheck(p)
	basis := map[string]bool{}
	for _, b := range p.Record.Images {
		if _, entity, ok := strings.Cut(b.Entity, "|"); ok {
			basis[entity] = true
		}
	}
	names := p.Record.names()
	findings := map[string]bool{}
	for _, f := range p.Findings {
		findings[f.VulnID+"\x00"+f.Package.Name] = true
	}
	var unknown, waiting, applied int
	left := map[RemovalPackage]bool{}
	leftFindings := map[string]bool{}
	missing := map[string]bool{}
	var mismatches []RemovalMismatch
	for _, idx := range u.members {
		in := inputs[idx]
		st := runningState(in)
		rm := in.Removal
		// An image that cannot be told apart or read is not checked, whether
		// it is one the pull request was made from or not.
		// An image that cannot be told apart or read, or that is not known
		// to be built by this stage (the workloads of two stages run it), is
		// not checked.
		if doubt[idx] || claims[idx] > 1 || st.Entity == "" || st.Entity == Unconfirmed || in.Scan.Err != nil || rm == nil || rm.Read == nil {
			unknown++
			continue
		}
		// The database decides most of this, and is used when it was read
		// whatever became of the world file.
		// Records that come without a reason were both read.
		rec := rm.Read(r.ctx)
		if rec.Reason != "" && rec.InstalledAsked == "" {
			unknown++
			continue
		}
		db, err := apkremoval.ParseInstalled(rec.Installed, apkremoval.DefaultLimits())
		if err != nil {
			unknown++
			continue
		}
		// The image counts by what it is, under whatever reference it runs.
		if basis[st.Entity] {
			waiting++
			continue
		}
		// Whether the world holds a name is read from its entries as they
		// are: a world file no removal can be worked out from still says
		// that. One that was not read, or that holds an incomplete entry,
		// says nothing: the image is then found not to match by what its
		// database shows, and is not found to match.
		inWorld, _, entries := apkremoval.WorldNames(rec.World)
		worldKnown := (rec.Reason == "" || rec.WorldRead) && entries
		clean := true
		mm := RemovalMismatch{Entity: st.Entity}
		for n := range names {
			if pkg, ok := db.Lookup(n); ok {
				left[RemovalPackage{pkg.Name, pkg.Version}] = true
				mm.Left = append(mm.Left, RemovalPackage{pkg.Name, pkg.Version})
				clean = false
			}
		}
		for _, f := range in.Scan.Findings {
			if f.Class == scanner.ClassOS && findings[f.VulnID+"\x00"+f.Package] {
				leftFindings[f.VulnID+" ("+f.Package+")"] = true
				if pkg := (RemovalPackage{f.Package, f.InstalledVer}); !containsRemovalPackage(mm.Findings, pkg) {
					mm.Findings = append(mm.Findings, pkg)
				}
				clean = false
			}
		}
		for _, n := range p.Record.Keep {
			pkg, ok := db.Lookup(n)
			if _, held := inWorld[n]; ok && (held || !worldKnown) {
				continue
			}
			missing[n] = true
			clean = false
			mm.Missing = append(mm.Missing, n)
			if ok {
				mm.NotKept = append(mm.NotKept, RemovalPackage{pkg.Name, pkg.Version})
			}
		}
		switch {
		case !clean:
			sort.Slice(mm.Left, func(i, j int) bool { return mm.Left[i].Name < mm.Left[j].Name })
			mismatches = append(mismatches, mm)
		case !worldKnown && len(p.Record.Keep) > 0:
			// Whether the kept packages have their entry in the world is not
			// known.
			unknown++
		default:
			applied++
		}
	}
	switch {
	case len(left) > 0 || len(leftFindings) > 0 || len(missing) > 0:
		ch.Outcome = RemovalMergedMismatch
		for pkg := range left {
			ch.Left = append(ch.Left, pkg)
		}
		sort.Slice(ch.Left, func(i, j int) bool { return ch.Left[i].Name < ch.Left[j].Name })
		ch.LeftFindings, ch.Missing, ch.Mismatches = sortedSet(leftFindings), sortedSet(missing), mismatches
		ch.Detail = "an image built since the merge does not hold what the pull request leaves"
	case unknown > 0 || waiting+applied == 0:
		ch.Outcome, ch.Detail = RemovalMergedUnknown, "an image of the build stage could not be checked"
	case waiting > 0:
		ch.Outcome, ch.Detail = RemovalMergedWaiting, "merged; an image the pull request was made from still runs"
	default:
		ch.Outcome = RemovalMergedApplied
	}
	return ch
}

func containsRemovalPackage(list []RemovalPackage, p RemovalPackage) bool {
	for _, have := range list {
		if have == p {
			return true
		}
	}
	return false
}

// imagesDiffer reports whether n results, each summed up by a string, are
// not all the same.
func imagesDiffer(n int, of func(int) string) bool {
	for i := 1; i < n; i++ {
		if of(i) != of(0) {
			return true
		}
	}
	return false
}
