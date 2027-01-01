package remediation

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// rmUnit is one build stage of a Dockerfile with the workloads that run the
// image it builds.
type rmUnit struct {
	key       string
	repo      string
	branch    string
	sha       string
	path      string
	target    string
	stage     int
	stageName string
	origin    DockerfileOrigin
	// mapped and written are those of a Dockerfile unit.
	mapped    bool
	written   bool
	compose   string
	files     []SourceFile
	content   []byte
	workloads []string
	members   []int
	out       *planOutcome
}

// rmJudged is what one running image of a unit comes to.
type rmJudged struct {
	state RemovalImageState
	out   *planOutcome
	sel   *apkremoval.Selection
	res   apkremoval.Result
	edit  DockerfileRemovalEdit
	req   DockerfileRemovalRequest
	sim   ApkSimulationResult
}

// rmSource names a Dockerfile of a repository at a branch; the empty path
// stands for every Dockerfile of the repository at the branch.
type rmSource struct{ repo, branch, path string }

// removalStageKey names a build stage of a Dockerfile.
func removalStageKey(repo, branch, path string, stage int, name string) string {
	return "removal:" + strings.ToLower(repo) + "@" + branch + ":" + path + "#" + dockerfileStageLocation(stage, name)
}

// removalPart builds the removal items: for each build stage of a mapped
// Dockerfile whose image holds vulnerable packages no container was seen to
// use, it works out which world entries can be deleted without taking along
// anything that was used, has apk confirm what the deletion purges, and
// prepares the instructions to append. It runs after the Dockerfile part and
// shares its files and its deadline; nothing is written.
func (r *run) removalPart(inputs []ImageInput) {
	cfg := r.p.cfg
	if cfg.Removal == nil || cfg.GitHub == nil || (len(cfg.Dockerfiles) == 0 && len(cfg.Composes) == 0) {
		return
	}
	r.initDF()

	explicit := map[string]*DockerfileMapping{}
	for i := range cfg.Dockerfiles {
		m := &cfg.Dockerfiles[i]
		if explicit[m.Workload] == nil {
			explicit[m.Workload] = m
		}
	}
	composes := map[string]*ComposeMapping{}
	for i := range cfg.Composes {
		m := &cfg.Composes[i]
		if composes[m.Workload] == nil {
			composes[m.Workload] = m
		}
	}
	byKey := map[string]*dfWorkload{}
	var workloads []*dfWorkload
	for idx, in := range inputs {
		for _, s := range in.Services {
			k := workloadKey(s)
			if k == "" || (explicit[k] == nil && composes[k] == nil) {
				continue
			}
			w := byKey[k]
			if w == nil {
				w = &dfWorkload{key: k, explicit: explicit[k], compose: composes[k], rank: idx}
				byKey[k] = w
				workloads = append(workloads, w)
			}
			if !containsInt(w.members, idx) {
				w.members = append(w.members, idx)
			}
			if in.Removal != nil && in.Removal.Reason == "" {
				w.active = true
			}
		}
	}

	units := map[string]*rmUnit{}
	var order []*rmUnit
	// A workload whose build stage is not known may be built by any stage it
	// could name: it stops the build stages of the Dockerfile it is mapped
	// to, or of its repository when not even the Dockerfile is known, and its
	// images count as built by a stage of their own. Why the stage is not
	// known is the Dockerfile part's to report. A Compose service that is
	// known to be built from no Dockerfile of the repository is neither.
	type blocker struct {
		repo, branch, path string
		out                *planOutcome
	}
	var blockers []blocker
	var unplaced []int
	// sources are the Dockerfiles the mapped workloads name, whether or not
	// their build stage was found, with the images of those workloads.
	sources := map[rmSource][]int{}
	var sourceWorkloads = map[rmSource][]string{}
	note := func(w *dfWorkload, repo, branch, path string) {
		k := rmSource{strings.ToLower(repo), branch, path}
		sources[k] = append(sources[k], w.members...)
		sourceWorkloads[k] = append(sourceWorkloads[k], w.key)
	}
	// lost are the images of the workloads whose build stage is not known, by
	// the Dockerfile they are mapped to, or by their repository alone (the
	// empty path) when not even that is known.
	lost := map[rmSource][]int{}
	lostWorkloads := map[rmSource][]string{}
	// sure are the images a build stage holds through a workload whose
	// mappings leave no doubt about it, by the key of the stage.
	sure := map[string]map[int]bool{}
	// A workload whose stage is not known stops the build stages it may be
	// built by. One that only an explicit mapping names is built from the
	// Dockerfile of that mapping, whatever its stage: it stops the stages of
	// that file. One that a Compose mapping names too, or alone, may be built
	// from any Dockerfile of the repositories and branches its mappings name:
	// it stops them all.
	//
	// file is the Dockerfile the workload was found to be built from when
	// only its stage is not known ("" otherwise): it then stops the stages of
	// that file alone, whichever mapping named it.
	unknown := func(w *dfWorkload, file *rmSource) {
		unplaced = append(unplaced, w.members...)
		out := &planOutcome{CategoryManual, ReasonRemovalMappingUnconfirmed,
			fmt.Sprintf("the build stage of %s, which is mapped to the same source, could not be confirmed", w.key)}
		at := func(repo, branch, path string) {
			lk := rmSource{strings.ToLower(repo), branch, path}
			lost[lk] = append(lost[lk], w.members...)
			lostWorkloads[lk] = append(lostWorkloads[lk], w.key)
			blockers = append(blockers, blocker{repo, branch, path, out})
		}
		switch {
		case file != nil:
			at(file.repo, file.branch, file.path)
		case w.explicit != nil && w.compose == nil:
			at(w.explicit.Repository, w.explicit.BaseBranch, w.explicit.Path)
		default:
			// Each mapping names the Dockerfiles it may mean: the explicit
			// one its own, the Compose one the file its build section names
			// when that can be read, every Dockerfile of its repository and
			// branch when it cannot.
			if w.explicit != nil {
				at(w.explicit.Repository, w.explicit.BaseBranch, w.explicit.Path)
			}
			// A Compose file that was read and names no Dockerfile for the
			// service names none of its repository.
			if w.compose != nil && !r.rmNoDockerfile(w.compose) {
				if f := r.rmComposeFile(w.compose); f != nil {
					at(w.compose.Repository, f.branch, f.path)
				} else {
					at(w.compose.Repository, w.compose.BaseBranch, "")
				}
			}
		}
	}
	for _, w := range workloads {
		l, ok := r.dfLocate(w)
		if !ok || l.out != nil {
			switch {
			case w.explicit != nil:
				note(w, w.explicit.Repository, w.explicit.BaseBranch, w.explicit.Path)
				unknown(w, nil)
			case w.compose != nil && r.rmNoDockerfile(w.compose):
			case w.compose != nil:
				// The Compose file may still say which Dockerfile the
				// service is built from, when only its stage cannot be read.
				unknown(w, r.rmComposeFile(w.compose))
			}
			continue
		}
		note(w, l.repo, l.branch, l.loc.Path)
		// What could not be confirmed about one workload's mapping (two
		// sources that name different Dockerfiles or stages, for one) stops
		// every build stage of the repositories its mappings name, whether or
		// not the Dockerfile it names can be read: which Dockerfile and stage
		// builds its image is not known.
		if l.poison != nil {
			// The new proposals of the whole repository stop; what its
			// containers use counts against the pull requests of the one
			// Dockerfile both mappings name, when they agree on the file and
			// only the stage is in doubt, and of every Dockerfile otherwise.
			scopes := []rmSource{{strings.ToLower(l.repo), l.branch, ""}}
			if w.compose != nil {
				switch f := r.rmComposeFile(w.compose); {
				case f != nil && f.repo == strings.ToLower(l.repo) && f.branch == l.branch && f.path == l.loc.Path:
					scopes[0].path = l.loc.Path
				case f != nil:
					// The two mappings name two Dockerfiles: one of the two
					// builds the image, and no third.
					scopes[0].path = l.loc.Path
					scopes = append(scopes, *f)
				default:
					// The explicit mapping names its own Dockerfile whatever
					// the Compose file, which cannot be read, names.
					if w.explicit != nil {
						scopes[0].path = l.loc.Path
					}
					scopes = append(scopes, rmSource{strings.ToLower(w.compose.Repository), w.compose.BaseBranch, ""})
				}
			}
			for _, lk := range scopes {
				lost[lk] = append(lost[lk], w.members...)
				lostWorkloads[lk] = append(lostWorkloads[lk], w.key)
			}
			blockers = append(blockers, blocker{l.repo, l.branch, "", l.poison})
			if w.compose != nil {
				blockers = append(blockers, blocker{w.compose.Repository, w.compose.BaseBranch, "", l.poison})
			}
		}
		// A Compose mapping in another repository or branch than the explicit
		// one is not compared with it: the explicit mapping places the
		// workload, and the Dockerfile the Compose file names may build its
		// image all the same. Both sides stay in doubt, whether or not the
		// Dockerfile of the explicit mapping can be read.
		//
		// A Compose file in which the service was not found is no better: its
		// services may be written in a way this reader does not follow, and
		// name a Dockerfile all the same.
		elsewhere := l.poison == nil && w.explicit != nil && w.compose != nil && !r.rmNoDockerfile(w.compose) &&
			(!sameRepoName(w.compose.Repository, l.repo) || w.compose.BaseBranch != l.branch || r.rmServiceNotFound(w.compose))
		if elsewhere {
			scopes := []rmSource{{strings.ToLower(l.repo), l.branch, l.loc.Path}}
			if f := r.rmComposeFile(w.compose); f != nil {
				scopes = append(scopes, *f)
			} else {
				scopes = append(scopes, rmSource{strings.ToLower(w.compose.Repository), w.compose.BaseBranch, ""})
			}
			for _, lk := range scopes {
				lost[lk] = append(lost[lk], w.members...)
				lostWorkloads[lk] = append(lostWorkloads[lk], w.key)
			}
			// Either Dockerfile may build the image: no removal is proposed
			// for the stages of the one or the other.
			out := &planOutcome{CategoryManual, ReasonRemovalMappingUnconfirmed,
				fmt.Sprintf("the build stage of %s, which is mapped to the same source, could not be confirmed", w.key)}
			other := scopes[1]
			blockers = append(blockers, blocker{l.repo, l.branch, l.loc.Path, out}, blocker{w.compose.Repository, other.branch, other.path, out})
		}
		fe := r.dfRead(l.repo, l.sha, l.loc.Path)
		if fe.out == nil && !fe.done {
			fe.parsed, fe.prob = ParseDockerfile(fe.file.Content)
			fe.done = true
		}
		if fe.out != nil || fe.prob != nil {
			unknown(w, &rmSource{l.repo, l.branch, l.loc.Path})
			continue
		}
		base, prob := fe.parsed.ResolveBase(l.loc.Target)
		if prob != nil {
			unknown(w, &rmSource{l.repo, l.branch, l.loc.Path})
			continue
		}
		stage := base.Chain[0]
		name := fe.parsed.Stages[stage].Name
		key := removalStageKey(l.repo, l.branch, l.loc.Path, stage, name)
		u := units[key]
		if u == nil {
			u = &rmUnit{key: key, repo: l.repo, branch: l.branch, sha: l.sha, path: l.loc.Path, target: l.loc.Target, stage: stage, stageName: name,
				origin: l.origin, compose: l.composePath, content: fe.file.Content}
			units[key] = u
			order = append(order, u)
		}
		for _, f := range append(append([]SourceFile(nil), l.files...), SourceFile{Path: fe.file.Path, BlobSHA: fe.file.SHA}) {
			if !hasSourceFile(u.files, f) {
				u.files = append(u.files, f)
			}
		}
		if em := w.explicit; em != nil {
			u.mapped, u.written = true, u.written || !em.Automatic
		}
		if cm := w.compose; cm != nil {
			u.mapped, u.written = true, u.written || !cm.Automatic
		}
		u.workloads = append(u.workloads, w.key)
		for _, idx := range w.members {
			if !containsInt(u.members, idx) {
				u.members = append(u.members, idx)
			}
		}
		if l.poison == nil && !elsewhere {
			if sure[key] == nil {
				sure[key] = map[int]bool{}
			}
			for _, idx := range w.members {
				sure[key][idx] = true
			}
		}
	}
	for _, u := range order {
		for _, bl := range blockers {
			if !sameRepoName(bl.repo, u.repo) || bl.branch != u.branch || (bl.path != "" && bl.path != u.path) {
				continue
			}
			if u.out == nil || string(bl.out.reason)+bl.out.detail < string(u.out.reason)+u.out.detail {
				u.out = bl.out
			}
		}
	}

	// An image the workloads of two build stages run is not known to be built
	// by either. The image counts by what it is, not by the reference it runs
	// under: two tags of one image are one image.
	entityOf := func(idx int) string {
		st := runningState(inputs[idx])
		if st.Entity == "" || st.Entity == Unconfirmed {
			return "ref\x00" + st.Ref
		}
		return st.Entity
	}
	claimants := map[string]map[string]bool{}
	claim := func(idx int, who string) {
		e := entityOf(idx)
		if claimants[e] == nil {
			claimants[e] = map[string]bool{}
		}
		claimants[e][who] = true
	}
	for _, u := range order {
		for _, idx := range u.members {
			claim(idx, u.key)
		}
	}
	for _, idx := range unplaced {
		claim(idx, "")
	}
	// claims count every claimant of an image and stop a new proposal.
	// stageClaims count the build stages that are known to hold the image:
	// through a workload whose mappings leave no doubt, and for an image
	// known by what it is. A workload whose stage is not known or in doubt,
	// and a reference two workloads share while what runs under it is not
	// known, are no sign that two stages build one image, and say nothing
	// against a pull request that exists.
	known := map[string]map[string]bool{}
	for key, idxs := range sure {
		for idx := range idxs {
			if st := runningState(inputs[idx]); st.Entity != "" && st.Entity != Unconfirmed {
				if known[st.Entity] == nil {
					known[st.Entity] = map[string]bool{}
				}
				known[st.Entity][key] = true
			}
		}
	}
	claims, stageClaims := map[int]int{}, map[int]int{}
	for _, u := range order {
		for _, idx := range u.members {
			claims[idx] = len(claimants[entityOf(idx)])
			stageClaims[idx] = len(known[entityOf(idx)])
		}
	}
	now := r.p.cfg.Now()
	for _, u := range order {
		active := false
		for _, idx := range u.members {
			rm := inputs[idx].Removal
			active = active || (rm != nil && rm.Reason == "" && hasUnusedVulnerable(inputs[idx], rm))
		}
		// A build stage with a pull request of a removal, open or merged, is
		// worked on whether or not it has anything to propose now: the pull
		// request is checked again.
		checked := len(r.proposalsOf(u)) > 0
		if !active && !checked {
			continue
		}
		sort.Strings(u.workloads)
		sort.Ints(u.members)
		it := r.removalItem(u, inputs, claims, now)
		if checked {
			// The images of workloads mapped to the same Dockerfile whose
			// build stage is not known may be built by this stage.
			var others []int
			for _, k := range []rmSource{{strings.ToLower(u.repo), u.branch, u.path}, {strings.ToLower(u.repo), u.branch, ""}} {
				for _, idx := range lost[k] {
					if !containsInt(u.members, idx) && !containsInt(others, idx) {
						others = append(others, idx)
					}
				}
			}
			doubt := map[int]bool{}
			for _, k := range []rmSource{{strings.ToLower(u.repo), u.branch, u.path}, {strings.ToLower(u.repo), u.branch, ""}} {
				for _, idx := range lost[k] {
					// An image another workload places in this stage without
					// doubt is this stage's, whoever else runs it.
					if containsInt(u.members, idx) && !sure[u.key][idx] {
						doubt[idx] = true
					}
				}
			}
			it.Checks = r.checkRemovalProposals(u, inputs, stageClaims, others, doubt)
		}
		r.plan.RemovalItems = append(r.plan.RemovalItems, it)
	}

	// A pull request whose build stage was not found in the Dockerfile as it
	// is now is still checked for the one thing that needs no stage: whether
	// a container of the workloads mapped to the Dockerfile was seen to use a
	// package it removes.
	placed := map[string]bool{}
	for _, u := range order {
		for _, p := range r.proposalsOf(u) {
			placed[fmt.Sprintf("%s\x00%d", strings.ToLower(p.Repository), p.Number)] = true
		}
	}
	orphans := map[string]*RemovalItem{}
	var orphanOrder []string
	for _, p := range cfg.Removal.Proposals {
		if placed[fmt.Sprintf("%s\x00%d", strings.ToLower(p.Repository), p.Number)] {
			continue
		}
		k := rmSource{strings.ToLower(p.Repository), p.BaseBranch, p.Path}
		// The images that may be built from the Dockerfile of the pull
		// request: those of the workloads mapped to it, and those of the
		// workloads whose Dockerfile is not known at all.
		members := append([]int(nil), sources[k]...)
		workloadsOf := append([]string(nil), sourceWorkloads[k]...)
		for _, lk := range []rmSource{k, {k.repo, k.branch, ""}} {
			for _, idx := range lost[lk] {
				if !containsInt(members, idx) {
					members = append(members, idx)
				}
			}
			workloadsOf = append(workloadsOf, lostWorkloads[lk]...)
		}
		if len(members) == 0 {
			continue
		}
		key := "removal:" + k.repo + "@" + k.branch + ":" + k.path + "#" + p.Location
		it := orphans[key]
		if it == nil {
			it = &RemovalItem{
				Key: key, Workloads: dedupeSorted(sortedCopy(workloadsOf)), Category: CategoryNoCandidate, Reason: ReasonRemovalStageUnknown,
				Detail: "the build stage of a pull request was not found in the Dockerfile as it is now",
				Source: DockerfileSource{Repository: p.Repository, BaseBranch: p.BaseBranch, Path: p.Path}, ObservationDays: cfg.Removal.ObservationDays,
			}
			// The images the check looked at are named: they are where a
			// package found in use runs.
			seen := map[int]bool{}
			for _, idx := range members {
				if !seen[idx] {
					seen[idx] = true
					it.Images = append(it.Images, removalImageState(inputs[idx]))
				}
			}
			orphans[key] = it
			orphanOrder = append(orphanOrder, key)
		}
		ch := proposalCheck(p)
		ch.Outcome = RemovalMergedUnknown
		if p.State == PRStateOpen {
			ch.Outcome = RemovalCheckUnknown
			names, inUse := p.Record.names(), map[string]bool{}
			for _, idx := range members {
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
			// What the deletion purges now cannot be worked out without the
			// stage, so the packages the pull request lists stand for it.
			var kept []string
			for n := range names {
				if containsString(cfg.Removal.Keep, n) {
					kept = append(kept, n)
				}
			}
			sort.Strings(kept)
			switch {
			case len(inUse) > 0:
				ch.Outcome, ch.InUse = RemovalCheckInUse, sortedSet(inUse)
				ch.Detail = "a container was seen to use " + strings.Join(ch.InUse, ", ")
			case len(kept) > 0:
				// The settings alone show it, whatever became of the stage.
				ch.Outcome, ch.Reason = RemovalCheckBroken, ReasonRemovalKeptByConfig
				ch.Detail = "the settings name " + strings.Join(kept, ", ") + " as packages to keep"
			}
		}
		it.Checks = append(it.Checks, ch)
	}
	for _, key := range orphanOrder {
		r.plan.RemovalItems = append(r.plan.RemovalItems, *orphans[key])
	}
}

// rmComposeFile returns the Dockerfile the Compose file says the service of
// a mapping is built from, whether or not it could say which stage; nil when
// the Dockerfile is not known.
func (r *run) rmComposeFile(cm *ComposeMapping) *rmSource {
	sha, out := r.dfBranch(cm.Repository, cm.BaseBranch)
	if out != nil {
		return nil
	}
	loc, _, _, read := r.dfDerive(cm, sha)
	if read != nil || loc.Path == "" {
		return nil
	}
	return &rmSource{strings.ToLower(cm.Repository), cm.BaseBranch, loc.Path}
}

// rmNoDockerfile reports whether the Compose file says the service of a
// mapping is built from no Dockerfile of the repository: it has no build
// section. A build written in the Compose file itself is not taken for that:
// Compose falls back to the Dockerfile the section names when the inline
// instructions come out empty, which this reader cannot tell.
func (r *run) rmNoDockerfile(cm *ComposeMapping) bool {
	sha, out := r.dfBranch(cm.Repository, cm.BaseBranch)
	if out != nil {
		return false
	}
	_, _, prob, read := r.dfDerive(cm, sha)
	return read == nil && prob != nil && prob.Reason == ReasonComposeNoBuild
}

// rmServiceNotFound reports whether the Compose file of a mapping was read
// and the service was not found in it.
func (r *run) rmServiceNotFound(cm *ComposeMapping) bool {
	sha, out := r.dfBranch(cm.Repository, cm.BaseBranch)
	if out != nil {
		return false
	}
	_, _, prob, read := r.dfDerive(cm, sha)
	return read == nil && prob != nil && prob.Reason == ReasonComposeServiceMissing
}

// vulnerablePackages are the OS packages of a scan a finding names, by name
// and version.
func vulnerablePackages(s scanner.ImageScan) map[apkremoval.Ref]bool {
	out := map[apkremoval.Ref]bool{}
	for _, f := range s.Findings {
		if f.Class == scanner.ClassOS && f.Package != "" && f.InstalledVer != "" {
			out[apkremoval.Ref{Name: f.Package, Version: f.InstalledVer}] = true
		}
	}
	return out
}

// hasUnusedVulnerable reports whether an image holds a vulnerable OS package
// that was not seen in use: what makes its unit worth working on. One whose
// use cannot be judged counts too, so that the reason it cannot is reported.
func hasUnusedVulnerable(in ImageInput, rm *RemovalImage) bool {
	if rm.Usage == nil {
		return false
	}
	for ref := range vulnerablePackages(in.Scan) {
		if rm.Usage(ref) != apkremoval.UsageInUse {
			return true
		}
	}
	return false
}

func (r *run) removalItem(u *rmUnit, inputs []ImageInput, claims map[int]int, now time.Time) RemovalItem {
	cfg := r.p.cfg.Removal
	stage := u.stage
	it := RemovalItem{
		Key: u.key, Workloads: u.workloads, Target: u.target, ObservationDays: cfg.ObservationDays,
		Source: DockerfileSource{Repository: u.repo, BaseBranch: u.branch, CommitSHA: u.sha, Path: u.path, Origin: u.origin, Automatic: u.mapped && !u.written,
			ComposePath: u.compose, Files: u.files, Stage: &stage, StageName: u.stageName},
	}
	set := func(o *planOutcome) RemovalItem {
		it.Category, it.Reason, it.Detail = o.cat, o.reason, o.detail
		return it
	}
	// The images the judgement is about are named whatever it comes to.
	for _, idx := range u.members {
		it.Images = append(it.Images, removalImageState(inputs[idx]))
	}
	if out := r.dfStopped(); out != nil {
		return set(out)
	}
	if u.out != nil {
		return set(u.out)
	}
	// Every image of the build stage has to be one the removal can work on
	// before any of them is read.
	for _, idx := range u.members {
		switch rm := inputs[idx].Removal; {
		case claims[idx] > 1:
			return set(&planOutcome{CategoryManual, ReasonRemovalImageShared, "an image is run by workloads of more than one build stage"})
		case rm == nil:
			return set(&planOutcome{CategoryNoCandidate, ReasonRemovalNotApplicable, "an image of the build stage was not prepared for the removal of packages"})
		case rm.Reason != "":
			return set(&planOutcome{CategoryNoCandidate, rm.Reason, rm.Detail})
		}
	}
	for _, idx := range u.members {
		if out := observationOutcome(inputs[idx].Removal.Containers, cfg.ObservationDays, now); out != nil {
			return set(out)
		}
	}
	// No image is read for a build stage none of whose vulnerable packages is
	// known to be unused.
	unused, unjudged := false, false
	for _, idx := range u.members {
		for ref := range vulnerablePackages(inputs[idx].Scan) {
			switch inputs[idx].Removal.Usage(ref) {
			case apkremoval.UsageNotObserved:
				unused = true
			case apkremoval.UsageUnavailable:
				unjudged = true
			}
		}
	}
	switch {
	case unused:
	case unjudged:
		return set(&planOutcome{CategoryNoCandidate, ReasonRemovalUsageUnavailable, "whether the vulnerable packages of the image are used cannot be judged"})
	default:
		return set(&planOutcome{CategoryNoCandidate, ReasonRemovalNothingRemovable, "no vulnerable package of the image is unused"})
	}

	var judged []rmJudged
	for i, idx := range u.members {
		j := r.judgeRemoval(u, inputs[idx], now)
		it.Images[i] = j.state
		judged = append(judged, j)
	}
	// What stays in the images though it is vulnerable and unused is listed
	// for all of them, each package once.
	for _, j := range judged {
		for _, sk := range skippedOf(j.res) {
			dup := false
			for k := range it.Skipped {
				have := &it.Skipped[k]
				if have.Name == sk.Name && have.Version == sk.Version && have.Reason == sk.Reason {
					dup = true
					for _, by := range sk.By {
						if !containsString(have.By, by) {
							have.By = append(have.By, by)
						}
					}
					sort.Strings(have.By)
				}
			}
			if !dup {
				it.Skipped = append(it.Skipped, sk)
			}
		}
		it.SkippedMore = it.SkippedMore || j.res.SkippedMore
	}
	// The outcome that stops the unit is the first by the order of the
	// images; every image has to come to a selection.
	for _, j := range judged {
		if j.out != nil {
			return set(j.out)
		}
	}
	first := judged[0]
	for _, j := range judged[1:] {
		if !sameSelection(*first.sel, *j.sel) || strings.Join(first.edit.Added, "\n") != strings.Join(j.edit.Added, "\n") || first.edit.Line != j.edit.Line {
			return set(&planOutcome{CategoryManual, ReasonRemovalImagesDiffer, "the running images of the build stage do not come to the same removal"})
		}
	}
	sel := first.sel
	it.Category = CategoryPRCandidate
	it.Remove, it.Keep = sel.Remove, sel.Keep
	for _, p := range sel.Removed {
		it.Removed = append(it.Removed, RemovalPackage{p.Name, p.Version})
	}
	// A purged package counts as a target when any image has a finding for it.
	for _, j := range judged {
		for _, p := range j.sel.Targets {
			dup := false
			for _, have := range it.Targets {
				dup = dup || have == (RemovalPackage{p.Name, p.Version})
			}
			if !dup {
				it.Targets = append(it.Targets, RemovalPackage{p.Name, p.Version})
			}
		}
	}
	sort.Slice(it.Targets, func(i, j int) bool { return it.Targets[i].Name < it.Targets[j].Name })
	var scans []ImageInput
	for _, idx := range u.members {
		scans = append(scans, inputs[idx])
	}
	it.Findings = removalFindings(scans, sel.Removed)
	it.Added, it.Line = first.edit.Added, first.edit.Line
	it.ApkVersion, it.Runtime = first.sim.ApkVersion, first.sim.Runtime
	req := first.req
	it.edit = &req
	return it
}

// removalFindings lists the vulnerabilities the scans of the images report
// for the purged packages, each with the images it was reported for. One that
// is also reported for a package that stays is marked: the removal does not
// clear it.
func removalFindings(images []ImageInput, removed []apkremoval.Ref) []RemovalFinding {
	gone := map[apkremoval.Ref]bool{}
	for _, r := range removed {
		gone[r] = true
	}
	type key struct {
		vuln string
		pkg  PackageCoord
		ver  string
	}
	idx := map[key]*RemovalFinding{}
	var order []key
	for _, in := range images {
		entity := runningState(in)
		id := entity.Ref + "|" + entity.Entity
		stays := map[string]bool{}
		for _, f := range in.Scan.Findings {
			if f.Class != scanner.ClassOS || !gone[apkremoval.Ref{Name: f.Package, Version: f.InstalledVer}] {
				stays[f.VulnID] = true
			}
		}
		for _, f := range in.Scan.Findings {
			if f.Class != scanner.ClassOS || !gone[apkremoval.Ref{Name: f.Package, Version: f.InstalledVer}] {
				continue
			}
			k := key{f.VulnID, coordOf(f), f.InstalledVer}
			have := idx[k]
			if have == nil {
				have = &RemovalFinding{VulnID: f.VulnID, Package: k.pkg, Version: f.InstalledVer, Severity: string(f.Severity)}
				idx[k] = have
				order = append(order, k)
			}
			have.Remains = have.Remains || stays[f.VulnID]
			if !containsString(have.Entities, id) {
				have.Entities = append(have.Entities, id)
			}
		}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.pkg.Name != b.pkg.Name {
			return a.pkg.Name < b.pkg.Name
		}
		if a.vuln != b.vuln {
			return a.vuln < b.vuln
		}
		return a.ver < b.ver
	})
	out := make([]RemovalFinding, 0, len(order))
	for _, k := range order {
		f := *idx[k]
		sort.Strings(f.Entities)
		out = append(out, f)
	}
	return out
}

func skippedOf(res apkremoval.Result) []RemovalSkipped {
	var out []RemovalSkipped
	for _, s := range res.Skipped {
		out = append(out, RemovalSkipped{Name: s.Package.Name, Version: s.Package.Version, Reason: Reason(s.Reason), By: s.By})
	}
	return out
}

func sameSelection(a, b apkremoval.Selection) bool {
	eq := func(x, y []string) bool { return strings.Join(x, "\x00") == strings.Join(y, "\x00") }
	if !eq(a.Remove, b.Remove) || !eq(a.Keep, b.Keep) || len(a.Removed) != len(b.Removed) {
		return false
	}
	for i := range a.Removed {
		if a.Removed[i] != b.Removed[i] {
			return false
		}
	}
	return true
}

// observationOutcome judges the containers of an image: every one of them
// has to have been watched from its start, without a gap, for the days asked.
func observationOutcome(cs []RemovalContainer, days int, now time.Time) *planOutcome {
	if len(cs) == 0 {
		return &planOutcome{CategoryNoCandidate, ReasonRemovalUsageUnavailable, "no container of the image was found"}
	}
	// A container left out of observation is somebody's own choice, and the
	// Sensor's own container is always left out: nobody is asked to act.
	for _, c := range cs {
		if c.Excluded {
			return &planOutcome{CategoryNoCandidate, ReasonRemovalContainerExcluded, fmt.Sprintf("container %s is left out of runtime observation", c.Name)}
		}
	}
	for _, c := range cs {
		if !c.Supports || c.ObservedSince.IsZero() || c.ObservedSince.After(now) {
			detail := fmt.Sprintf("what container %s uses cannot be judged", c.Name)
			if c.Reason != "" {
				detail += " (" + c.Reason + ")"
			}
			return &planOutcome{CategoryNoCandidate, ReasonRemovalUsageUnavailable, detail}
		}
	}
	for _, c := range cs {
		if !c.SinceStart {
			return &planOutcome{CategoryManual, ReasonRemovalStartupNotObserved, fmt.Sprintf("container %s was not observed from its start; it has to be created again while the Sensor runs", c.Name)}
		}
	}
	need := time.Duration(days) * 24 * time.Hour
	for _, c := range cs {
		if seen := now.Sub(c.ObservedSince); seen < need {
			left := int((need-seen)/(24*time.Hour)) + 1
			return &planOutcome{CategoryDeferred, ReasonRemovalObservationShort, fmt.Sprintf("container %s has been observed for less than %d days; about %d more to go", c.Name, days, left)}
		}
	}
	return nil
}

// apkSeriesOf returns the major version of the apk an image holds.
func apkSeriesOf(db *apkremoval.DB) int {
	p, ok := db.Lookup("apk-tools")
	switch {
	case ok && strings.HasPrefix(p.Version, "2."):
		return 2
	case ok && strings.HasPrefix(p.Version, "3."):
		return 3
	}
	return 0
}

// apkPathOf picks the path apk is run by: the one known path that names an
// executable file of the apk-tools package in the image. Paths that arrive at
// the same file count as one, and the first of them is written.
func apkPathOf(db *apkremoval.DB, files RemovalFiles) (string, bool) {
	p, ok := db.Lookup("apk-tools")
	if !ok {
		return "", false
	}
	own := map[string]uint32{}
	for _, f := range p.Files {
		own[f.Path] = f.Mode
	}
	chosen, target := "", ""
	for _, cand := range apkPaths {
		final, _, kind, ok := files.Resolve(strings.TrimPrefix(cand, "/"))
		if !ok || kind != apkremoval.FileRegular {
			continue
		}
		if mode, has := own[final]; !has || mode&0o111 == 0 {
			continue
		}
		switch {
		case chosen == "":
			chosen, target = cand, final
		case final != target:
			return "", false
		}
	}
	return chosen, chosen != ""
}

// hasShell reports whether the image holds the shell RUN uses: a package
// that provides the command sh is installed and /bin/sh is a file.
func hasShell(db *apkremoval.DB, files RemovalFiles) bool {
	provided := false
	for _, p := range db.Packages {
		provided = provided || apkremoval.ProvidesShell(p)
	}
	_, _, kind, ok := files.Resolve("bin/sh")
	return provided && ok && kind == apkremoval.FileRegular
}

// changedPaths lists every path a volume must not cover: the package records
// and the files of the purged packages, each under the name the database
// writes, the name it resolves to, and the links on the way.
func changedPaths(rm RemovalRecords, db *apkremoval.DB, sel apkremoval.Selection) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p = "/" + strings.TrimPrefix(p, "/"); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	follow := func(p string) {
		add(p)
		if final, links, _, ok := rm.Files.Resolve(strings.TrimPrefix(p, "/")); ok {
			add(final)
			for _, l := range links {
				add(l)
			}
		}
	}
	// The records count where the image holds them: the database at the one
	// of its two paths it was read by, not at the other.
	// Each under the path it was read by, the path that arrives at, and the
	// links between the two.
	asked := rm.InstalledAsked
	if asked == "" {
		asked = "lib/apk/db/installed"
	}
	for _, p := range []string{asked, rm.InstalledPath, "etc/apk/world", rm.WorldPath} {
		if p != "" {
			follow(p)
		}
	}
	for _, ref := range sel.Removed {
		if pkg, ok := db.Lookup(ref.Name); ok {
			for _, f := range pkg.Files {
				follow(f.Path)
			}
		}
	}
	sort.Strings(out)
	return out
}

// rmPrepared is one running image read and checked as far as any removal
// from it needs: its records, the apk it holds and the packages that must
// stay whatever was observed.
type rmPrepared struct {
	rec RemovalRecords
	db  *apkremoval.DB
	// world is the parsed world file, which may hold no entry; parsed says
	// both records were read and parsed.
	world   []apkremoval.WorldEntry
	parsed  bool
	series  int
	apkPath string
	kept    map[string]bool
}

// prepareRemovalImage reads the records of a running image and checks what
// holds for any removal from it. prep is set once the records were read, also
// when out says why the image cannot be worked on.
func (r *run) prepareRemovalImage(rm *RemovalImage) (prep *rmPrepared, out *planOutcome) {
	cfg := r.p.cfg.Removal
	stop := func(cat Category, reason Reason, format string, args ...any) (*rmPrepared, *planOutcome) {
		return prep, &planOutcome{cat, reason, fmt.Sprintf(format, args...)}
	}
	rec := rm.Read(r.ctx)
	if rec.Reason != "" && rec.InstalledAsked != "" {
		// The database was read though the rest was not: a container that
		// uses a package it does not hold is found from it alone.
		if db, err := apkremoval.ParseInstalled(rec.Installed, apkremoval.DefaultLimits()); err == nil {
			if c, ref, differs := containerDBDiffers(db, rm.Containers); differs {
				return stop(CategoryNoCandidate, ReasonRemovalContainerDBDiffers, "container %s uses %s %s, which the image does not hold", c, ref.Name, ref.Version)
			}
		}
	}
	switch {
	case rec.Reason != "" && rec.Deferred:
		return stop(CategoryDeferred, rec.Reason, "%s", rec.Detail)
	case rec.Reason != "":
		return stop(CategoryNoCandidate, rec.Reason, "%s", rec.Detail)
	case rec.Files == nil:
		return stop(CategoryNoCandidate, ReasonRemovalDBUnreadable, "the image's file system was not read")
	}
	prep = &rmPrepared{rec: rec}

	db, err := apkremoval.ParseInstalled(rec.Installed, apkremoval.DefaultLimits())
	if err != nil {
		return stop(CategoryNoCandidate, ReasonRemovalDBUnreadable, "%v", err)
	}
	// This needs the database alone, and is found before anything else of
	// the image is read.
	//
	// A container that uses a package the image does not hold, or another
	// version of one it does, changed its packages after it started: what it
	// was seen to use is then not what the image holds.
	if c, ref, differs := containerDBDiffers(db, rm.Containers); differs {
		return stop(CategoryNoCandidate, ReasonRemovalContainerDBDiffers, "container %s uses %s %s, which the image does not hold", c, ref.Name, ref.Version)
	}
	world, err := apkremoval.ParseWorld(rec.World, db)
	switch {
	case errors.Is(err, apkremoval.ErrWorldUnsupported):
		return stop(CategoryNoCandidate, ReasonRemovalWorldUnsupported, "%v", err)
	case err != nil:
		return stop(CategoryNoCandidate, ReasonRemovalDBUnreadable, "%v", err)
	}
	prep.db, prep.world, prep.parsed = db, world, true
	series := apkSeriesOf(db)
	apkPath, apkOK := apkPathOf(db, rec.Files)
	switch {
	case series == 0 || !apkOK:
		return stop(CategoryNoCandidate, ReasonRemovalApkPath, "the image holds no apk at a known path")
	case !hasShell(db, rec.Files):
		return stop(CategoryNoCandidate, ReasonRemovalApkPath, "the image holds no shell for RUN")
	}
	prep.series, prep.apkPath = series, apkPath
	kept, ok := startupOwners(db, rec.Files, rm.Containers)
	if !ok {
		return stop(CategoryNoCandidate, ReasonRemovalStartupUnresolved, "what a container starts with cannot be followed to the files it names")
	}
	for _, n := range cfg.Keep {
		kept[n] = true
	}
	prep.kept = kept
	return prep, nil
}

// volumeResolver follows the path of a volume to where it arrives in the
// image; a path the image does not hold arrives nowhere.
func volumeResolver(files RemovalFiles) func(string) (string, bool) {
	return func(p string) (string, bool) {
		final, _, kind, ok := files.Resolve(strings.TrimPrefix(p, "/"))
		if !ok || kind == apkremoval.FileMissing || kind == apkremoval.FileUnknown {
			return "", false
		}
		return "/" + final, true
	}
}

// removalImageState names a running image and the containers the judgement
// of it rests on.
func removalImageState(in ImageInput) RemovalImageState {
	st := RemovalImageState{Image: runningState(in)}
	if in.Removal != nil {
		for _, c := range in.Removal.Containers {
			if !c.Excluded {
				st.Containers = append(st.Containers, RemovalObserved{ID: c.ID, Name: c.Name, ObservedSince: c.ObservedSince, GenerationSince: c.GenerationSince,
					StartedAt: c.StartedAt, InitPID: c.InitPID, InitStarttime: c.InitStarttime, SinceStart: c.SinceStart})
			}
		}
	}
	return st
}

// containerDBDiffers finds a container that uses a package the database of
// its image does not hold, or holds at another version.
func containerDBDiffers(db *apkremoval.DB, containers []RemovalContainer) (container string, ref apkremoval.Ref, differs bool) {
	for _, c := range containers {
		for _, ref := range c.InUse {
			if p, ok := db.Lookup(ref.Name); !ok || p.Version != ref.Version {
				return c.Name, ref, true
			}
		}
	}
	return "", apkremoval.Ref{}, false
}

// judgeRemoval works one running image of a unit through to the edit.
func (r *run) judgeRemoval(u *rmUnit, in ImageInput, now time.Time) rmJudged {
	cfg := r.p.cfg.Removal
	j := rmJudged{state: RemovalImageState{Image: runningState(in)}}
	stop := func(cat Category, reason Reason, format string, args ...any) rmJudged {
		j.out = &planOutcome{cat, reason, fmt.Sprintf(format, args...)}
		return j
	}
	rm := in.Removal
	switch {
	case rm == nil:
		return stop(CategoryNoCandidate, ReasonRemovalNotApplicable, "the image was not prepared for the removal of packages")
	case rm.Reason != "":
		return stop(CategoryNoCandidate, rm.Reason, "%s", rm.Detail)
	case rm.Read == nil:
		return stop(CategoryNoCandidate, ReasonRemovalNotApplicable, "the image was not prepared for the removal of packages")
	}
	j.state = removalImageState(in)
	if out := observationOutcome(rm.Containers, cfg.ObservationDays, now); out != nil {
		j.out = out
		return j
	}
	prep, out := r.prepareRemovalImage(rm)
	if prep != nil {
		j.state.InstalledSHA256, j.state.WorldSHA256 = sha256Hex(prep.rec.Installed), sha256Hex(prep.rec.World)
	}
	if out != nil {
		j.out = out
		return j
	}
	rec, db, world, series, apkPath, kept := prep.rec, prep.db, prep.world, prep.series, prep.apkPath, prep.kept
	j.res = apkremoval.Select(apkremoval.Input{DB: db, World: world, Files: rec.Files, Usage: rm.Usage, Vulnerable: vulnerablePackages(in.Scan), Kept: kept})
	if j.res.Selection == nil {
		return stop(CategoryNoCandidate, Reason(j.res.Reason), "no vulnerable package can be removed without taking along one that stays")
	}
	sel := *j.res.Selection

	j.req = DockerfileRemovalRequest{
		Content: u.content, Target: u.target, Remove: sel.Remove, Keep: sel.Keep, ApkPath: apkPath,
		ImageUser: rm.User, ImageShell: rm.Shell, ImageVolumes: rm.Volumes, Paths: changedPaths(rec, db, sel),
		ResolveVolume: volumeResolver(rec.Files),
	}
	edit, prob := EditDockerfileRemoval(j.req)
	if prob != nil {
		j.out = &planOutcome{CategoryManual, prob.Reason, prob.Detail}
		return j
	}
	if edit.Stage != u.stage {
		return stop(CategoryFailed, ReasonDockerfileInvalid, "the edit landed in another stage than the one judged")
	}

	if cfg.Simulator == nil {
		return stop(CategoryFailed, ReasonRemovalSimulationFailed, "no work container is set up to run apk")
	}
	sim, err := cfg.Simulator.SimulateRemoval(r.ctx, ApkSimulationRequest{
		Series: series, Installed: rec.Installed, World: rec.World, WorldDel: apkremoval.WorldWith(rec.World, sel.Keep), Keep: sel.Keep, Remove: sel.Remove,
	})
	switch {
	case errors.Is(err, ErrApkSeriesUnsupported):
		return stop(CategoryNoCandidate, ReasonRemovalApkSeriesUnsupported, "no work image runs apk %d", series)
	case err != nil:
		return stop(CategoryDeferred, ReasonRemovalSimulationFailed, "%v", err)
	}
	if err := VerifyApkSimulation(sim, sel); err != nil {
		return stop(CategoryNoCandidate, ReasonRemovalSimulationMismatch, "%v", err)
	}
	j.sel, j.edit, j.sim = &sel, edit, sim
	return j
}
