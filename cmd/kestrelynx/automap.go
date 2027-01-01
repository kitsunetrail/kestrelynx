package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/automap"
	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// What a cycle may spend on the repositories the registered apps are
// installed on: the requests and the file content of one cycle, and the time
// reading them may take before the cycle goes on without them. The first
// cycle after a registration reads every repository and every file the
// decision looks at, and a cycle comes once a day: the bounds are wide enough
// for that cycle to finish on an installation of a few dozen repositories,
// and a fraction of what GitHub allows an installation in an hour. The
// cycles after it read only what changed.
const (
	indexDirName          = "github-index"
	indexRequestsPerCycle = 1000
	indexFileBytes        = 4 << 20
	indexTotalBytes       = 32 << 20
	indexTimeout          = 5 * time.Minute
)

// autoMapper decides where the workloads that the configuration maps nowhere
// are built and deployed from, out of the repositories the registered GitHub
// Apps are installed on. A mapping is made only where the repositories leave
// one answer, and only once every one of them has been read: a part of them
// cannot tell that an answer is the only one. What is decided holds for the
// cycle that decided it and is never written to the configuration.
type autoMapper struct {
	cfg config.Config
	log *slog.Logger
	// newSource returns what one cycle reads GitHub with.
	newSource func() repoindex.Source

	index *repoindex.Index

	// What the log last said, so that a state that lasts is said once.
	saidIndex  string
	said       map[string]string
	filesShort bool // the files could not all be read in the previous cycle
	filesFull  bool // the previous cycle held more to look at than is kept
	saveFailed bool // the list could not be saved the last time
}

func newAutoMapper(cfg config.Config, log *slog.Logger, creds github.Credentials) *autoMapper {
	return &autoMapper{
		cfg: cfg, log: log,
		newSource: func() repoindex.Source {
			return github.New(github.Options{
				Credentials: creds, Budget: github.NewBudget(indexRequestsPerCycle),
				MaxFileBytes: indexFileBytes, MaxTotalBytes: indexTotalBytes,
			})
		},
	}
}

// indexFiles reads the files of the index with the source of one cycle.
type indexFiles struct {
	ix  *repoindex.Index
	src repoindex.Source
}

func (f indexFiles) Extract(ctx context.Context, r repoindex.Repository, file repoindex.File, kind string, parse func([]byte) (json.RawMessage, error)) (json.RawMessage, error) {
	return f.ix.Extract(ctx, f.src, r, file, kind, parse)
}

// mappings returns the mappings of the cycle: those the cycle started with
// and the ones decided for what runs. rc is the configuration as the cycle
// has it, with what the cycle switched off left off. ok is false when nothing
// was decided in this cycle, and the cycle then runs with the mappings it
// started with.
func (a *autoMapper) mappings(ctx context.Context, rc config.RemediationConfig, owners []string, containers []inventory.Container, scans []scanner.ImageScan) (all []config.RemediationMapping, ok bool) {
	if len(owners) == 0 {
		return nil, false
	}
	if a.index == nil {
		dir := filepath.Join(a.cfg.Remediation.StorageDir, indexDirName)
		ix, err := repoindex.Load(dir, automap.Kinds()...)
		if err != nil {
			a.log.Warn("the saved list of the repositories of the GitHub Apps cannot be used and is read anew", "err", err)
			ix = repoindex.New(dir)
		}
		a.index = ix
	}
	ctx, cancel := context.WithTimeout(ctx, indexTimeout)
	defer cancel()
	src := a.newSource()
	res := a.index.Refresh(ctx, src, owners)
	a.sayIndex(res, len(owners))
	if !res.Complete {
		a.save()
		return nil, false
	}
	workloads, shared := a.workloads(rc, containers, scans)
	decisions, err := automap.Decide(ctx, indexFiles{a.index, src}, a.index.Repositories(), workloads)
	a.save()
	if err != nil {
		full := errors.Is(err, repoindex.ErrFull)
		switch {
		case full && !a.filesFull:
			a.log.Warn("automatic fix targets: the repositories of the GitHub Apps hold more files to look at than are kept, so nothing is decided; install the apps on fewer repositories, or write the mappings in remediation.mappings")
		case full, a.filesShort:
		default:
			a.log.Info("automatic fix targets: not every file of the repositories could be read in this cycle, the next cycle goes on; nothing is decided until then")
		}
		a.filesShort, a.filesFull = true, full
		return nil, false
	}
	recovered := a.filesShort
	a.filesShort, a.filesFull = false, false
	auto, results := automaticMappings(rc, decisions)
	for _, key := range shared {
		results[key] = autoResult{buildNote: noteShared}
	}
	cfg := a.cfg
	cfg.Remediation = rc
	all, refused := cfg.WithAutomaticMappings(auto)
	for _, r := range refused {
		res := results[r.Mapping.Workload]
		res.refused = append(res.refused, r.Reason)
		res.buildRefused = res.buildRefused || r.Mapping.Dockerfile != nil
		res.deployRefused = res.deployRefused || r.Mapping.Compose != nil || r.Mapping.Manifest != nil
		results[r.Mapping.Workload] = res
	}
	a.sayResults(results, len(all)-len(rc.Mappings), recovered)
	return all, true
}

// dropIndex removes what is kept of the repositories the apps were installed
// on. It is called once the last registration of the host is gone.
func dropIndex(rc config.RemediationConfig) error {
	if rc.StorageDir == "" {
		return nil
	}
	return repoindex.Remove(filepath.Join(rc.StorageDir, indexDirName))
}

func (a *autoMapper) save() {
	err := a.index.Save()
	if err != nil && !a.saveFailed {
		a.log.Warn("the list of the repositories of the GitHub Apps could not be saved; it is read again after a restart", "err", err)
	}
	a.saveFailed = err != nil
}

// sayIndex writes how far the repositories are read, when that differs from
// what was last written.
func (a *autoMapper) sayIndex(res repoindex.Result, owners int) {
	var problems []string
	for _, p := range res.Problems {
		at := p.Repository
		if at == "" {
			at = p.Owner
		}
		problems = append(problems, at+": "+p.Detail)
	}
	state := fmt.Sprint(res.Complete, owners, res.Repositories, res.Pending, problems)
	if state == a.saidIndex {
		return
	}
	a.saidIndex = state
	switch {
	case res.Complete:
		a.log.Info("automatic fix targets: the repositories of the GitHub Apps are read", "owners", owners, "repositories", res.Repositories)
	case len(problems) > 0:
		a.log.Warn("automatic fix targets: nothing is decided while a repository of the GitHub Apps cannot be read; take it out of the installation, or map the workloads in remediation.mappings",
			"owners", owners, "repositories", res.Repositories, "still_to_read", res.Pending, "problems", strings.Join(problems, "; "))
	default:
		a.log.Info("automatic fix targets: the repositories of the GitHub Apps are being read, the next cycle goes on; nothing is decided until then",
			"owners", owners, "repositories", res.Repositories, "still_to_read", res.Pending)
	}
}

// imageKey tells one running image from another of the same reference, as
// the scans of a cycle do. resolved is false for an image whose entity is
// not known: every such image of one reference has the same key.
type imageKey struct {
	ref string
	key inventory.EntityKey
}

func imageKeyOf(img inventory.RunningImage) (k imageKey, resolved bool) {
	key, ok := inventory.EntityKeyOf(img)
	return imageKey{img.Ref, key}, ok
}

// madeBy returns what tells who made the image of a Compose container, by the
// labels the scans of the cycle read from the images.
func madeBy(scans []scanner.ImageScan) func(inventory.Container) automap.Made {
	read := map[inventory.EntityKey]automap.Made{}
	for _, s := range scans {
		switch {
		case s.Err != nil || !s.Pinned:
		case s.ComposeBuilt:
			read[s.ScannedKey] = automap.Made{By: automap.MadeByCompose, Project: s.ComposeProject, Service: s.ComposeService}
		default:
			read[s.ScannedKey] = automap.Made{By: automap.MadeElsewhere}
		}
	}
	return func(c inventory.Container) automap.Made {
		key, ok := inventory.EntityKeyOf(c.Image)
		if !ok {
			return automap.Made{}
		}
		m := read[key]
		if m.By == automap.MadeElsewhere && (c.Compose == nil || !c.Compose.LabelsBuilds) {
			return automap.Made{}
		}
		return m
	}
}

// noteShared is why a workload that runs an image of a workload the
// configuration maps gets no automatic fix target: what is found for one
// image is found for every workload that runs it, so a target decided here
// would change what the written mapping gives.
const noteShared = "it runs an image that a workload with a mapping in remediation.mappings runs too, and such a workload gets a fix target only from remediation.mappings"

// workloads returns what runs and has no mapping in the configuration, as
// the decision reads it. shared are the keys of the workloads that are left
// out because they run an image of a workload the configuration maps.
func (a *autoMapper) workloads(rc config.RemediationConfig, containers []inventory.Container, scans []scanner.ImageScan) (out []automap.Workload, shared []string) {
	made := madeBy(scans)
	written := map[string]bool{}
	for _, m := range rc.Mappings {
		written[m.Workload] = true
	}
	taken := map[imageKey]bool{}
	for _, c := range containers {
		if written[c.WorkloadKey()] {
			k, _ := imageKeyOf(c.Image)
			taken[k] = true
		}
	}
	leftOut := map[string]bool{}
	for _, c := range containers {
		key := c.WorkloadKey()
		if k, _ := imageKeyOf(c.Image); key != "" && !written[key] && taken[k] && !leftOut[key] {
			leftOut[key] = true
			shared = append(shared, key)
		}
	}
	// The namespaces each kind and name of Kubernetes workload runs in, of
	// all that runs: a manifest that names no namespace can only be told to
	// be the one of a workload that is alone of its kind and name.
	type kindName struct{ kind, name string }
	spaces := map[kindName]map[string]bool{}
	for _, c := range containers {
		if c.Workload.Kind == inventory.WorkloadCompose || !c.Workload.Known() {
			continue
		}
		if kw, err := inventory.ParseKubernetesWorkloadKey(c.WorkloadKey()); err == nil {
			kn := kindName{config.ManifestObjectKind(c.Workload.Kind), kw.Name}
			if spaces[kn] == nil {
				spaces[kn] = map[string]bool{}
			}
			spaces[kn][kw.Namespace] = true
		}
	}
	everyNamespace := len(a.cfg.Kubernetes.Namespaces) == 0
	for _, c := range containers {
		key := c.WorkloadKey()
		if key == "" || written[key] || leftOut[key] {
			continue
		}
		w := automap.Workload{Key: key, Image: c.Image.Ref}
		switch {
		case c.Workload.Kind == inventory.WorkloadCompose:
			ref := &automap.ComposeRef{Project: c.Workload.Group, Service: c.Workload.Name}
			w.Made = made(c)
			if c.Compose != nil {
				ref.ConfigFiles, ref.WorkingDir = c.Compose.ConfigFiles, c.Compose.WorkingDir
			}
			w.Compose = ref
		case c.Workload.Known():
			kw, err := inventory.ParseKubernetesWorkloadKey(key)
			kind := config.ManifestObjectKind(c.Workload.Kind)
			if err != nil || kind == "" {
				continue
			}
			// The definition of the workload is what a manifest is matched
			// with; the image that runs may be named by another reference.
			if c.Declared != nil && c.Declared.Ref != "" {
				w.Image = c.Declared.Ref
			}
			w.Kube = &automap.KubeRef{
				Kind: kind, Namespace: kw.Namespace, Name: kw.Name, Container: kw.Container,
				Elsewhere: !everyNamespace || len(spaces[kindName{kind, kw.Name}]) > 1,
			}
		}
		out = append(out, w)
	}
	return out, shared
}

// autoResult is what was decided for one workload, as the log says it.
type autoResult struct {
	build, deploy         string // what was decided, "" for nothing
	buildNote, deployNote string // why nothing was
	// composeBuild is where the image is built from when the build of the
	// deploying Compose file says so, "" otherwise. It is part of the
	// mapping of that file, and used as that is.
	composeBuild string
	// refused is why the configuration does not take what was decided, and
	// the two after it which of it.
	refused                     []string
	buildRefused, deployRefused bool
}

func (r autoResult) String() string {
	return strings.Join(append([]string{r.build, r.deploy, r.composeBuild, r.buildNote, r.deployNote, fmt.Sprint(r.buildRefused, r.deployRefused)}, r.refused...), "\x00")
}

// rebuildLacks names what the workflow that builds an image lacks to be
// started for a rebuild: the reason the rebuild part reports for the first of
// them, and all of them as the log says them; "" and nothing for a workflow
// that is prepared. Starting a workflow may deploy what it builds, so one is
// started only when its file says it is meant to be: it can be started by
// hand, it declares the input that turns its build cache off, and its build
// step pulls the base image anew.
func rebuildLacks(b *automap.BuildSource) (remediation.Reason, []string) {
	var first remediation.Reason
	var all []string
	lack := func(missing bool, reason remediation.Reason, text string) {
		if !missing {
			return
		}
		if first == "" {
			first = reason
		}
		all = append(all, text)
	}
	lack(!b.Dispatch, remediation.ReasonRebuildNoDispatchTrigger, "it has no workflow_dispatch trigger")
	lack(!b.NoCache, remediation.ReasonRebuildNoCacheInput, "its workflow_dispatch declares no "+remediation.RebuildNoCacheInput+" input")
	lack(!b.Pull, remediation.ReasonRebuildNoBasePull, "its build step has no pull: true")
	return first, all
}

// automaticMappings turns the decisions into mappings: one entry for a
// workload whose build source and deploying file share a repository and a
// branch, two otherwise. With remediation.rebuild.enabled the workflow that
// was found to build the image is set as the one to rebuild it with, marked
// with what it lacks when it is not prepared to be started.
func automaticMappings(rc config.RemediationConfig, decisions []automap.Decision) ([]config.RemediationMapping, map[string]autoResult) {
	var out []config.RemediationMapping
	results := map[string]autoResult{}
	for _, d := range decisions {
		res := autoResult{buildNote: d.BuildNote, deployNote: d.DeployNote}
		var entries []config.RemediationMapping
		if b := d.Build; b != nil {
			m := config.RemediationMapping{
				Workload: d.Workload, Repository: b.Repository, BaseBranch: b.Branch,
				Dockerfile: &config.RemediationDockerfileSource{Path: b.Dockerfile, Target: b.Target},
			}
			var lacks []string
			if rc.Rebuild.Enabled && github.ValidWorkflowFile(b.Workflow) {
				var reason remediation.Reason
				reason, lacks = rebuildLacks(b)
				m.RebuildWorkflow, m.RebuildNotReady = b.Workflow, string(reason)
			}
			res.build = fmt.Sprintf("%s@%s Dockerfile %s", b.Repository, b.Branch, b.Dockerfile)
			if b.Target != "" {
				res.build += " (stage " + b.Target + ")"
			}
			if b.Dependencies != "" {
				m.Dependencies = &config.RemediationDependenciesSource{Directory: b.Dependencies, Ecosystems: b.Ecosystems}
				res.build += ", dependencies in " + b.Dependencies + " (" + strings.Join(b.Ecosystems, ", ") + ")"
				if b.DependenciesNote != "" {
					res.build += ", others not decided: " + b.DependenciesNote
				}
			} else if b.DependenciesNote != "" {
				res.build += ", dependencies not decided: " + b.DependenciesNote
			}
			switch {
			case m.RebuildWorkflow == "":
			case len(lacks) > 0:
				res.build += ", not rebuilt by " + m.RebuildWorkflow + ": " + strings.Join(lacks, ", ")
			default:
				res.build += ", rebuilt by " + m.RebuildWorkflow
			}
			entries = append(entries, m)
		}
		if dp := d.Deploy; dp != nil {
			m := config.RemediationMapping{Workload: d.Workload, Repository: dp.Repository, BaseBranch: dp.Branch}
			if len(entries) == 1 && strings.EqualFold(entries[0].Repository, dp.Repository) && entries[0].BaseBranch == dp.Branch {
				m, entries = entries[0], nil
			}
			if dp.Compose != "" {
				m.Compose = &config.RemediationComposeSource{Path: dp.Compose, Service: dp.Service}
				res.deploy = fmt.Sprintf("%s@%s Compose file %s, service %s", dp.Repository, dp.Branch, dp.Compose, dp.Service)
				if dp.Builds {
					res.composeBuild = fmt.Sprintf("the build of service %s in Compose file %s of %s@%s", dp.Service, dp.Compose, dp.Repository, dp.Branch)
					if dp.BuildDockerfile != "" {
						res.composeBuild = fmt.Sprintf("%s@%s Dockerfile %s, named by the build of service %s in Compose file %s", dp.Repository, dp.Branch, dp.BuildDockerfile, dp.Service, dp.Compose)
					}
				}
			} else {
				m.Manifest = &config.RemediationManifestSource{Path: dp.Manifest}
				res.deploy = fmt.Sprintf("%s@%s manifest %s", dp.Repository, dp.Branch, dp.Manifest)
			}
			entries = append(entries, m)
		}
		out = append(out, entries...)
		results[d.Workload] = res
	}
	return out, results
}

// sayResults writes what was decided for each workload when it differs from
// what was last written for it, and the number of mappings of the cycle when
// anything changed, or when again is set: the cycles before could decide
// nothing and said so.
func (a *autoMapper) sayResults(results map[string]autoResult, mappings int, again bool) {
	keys := make([]string, 0, len(results))
	for k := range results {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	said := map[string]string{}
	changed := again || len(results) != len(a.said)
	for _, key := range keys {
		r := results[key]
		said[key] = r.String()
		if prev, ok := a.said[key]; ok && prev == said[key] {
			continue
		}
		changed = true
		args := []any{"workload", key}
		// What the configuration does not take is not written out as a fix
		// target.
		used := false
		if r.build != "" && !r.buildRefused {
			args, used = append(args, "built_from", r.build), true
		}
		// The build of the Compose file says where the image is built from
		// when that file is used: that no workflow builds the image is then
		// no reason to give.
		fromCompose := r.composeBuild != "" && !r.deployRefused
		if fromCompose {
			args = append(args, "built_from", r.composeBuild)
		}
		if r.deploy != "" && !r.deployRefused {
			args, used = append(args, "deployed_from", r.deploy), true
		}
		if r.buildNote != "" && !fromCompose {
			args = append(args, "no_build_source", r.buildNote)
		}
		if r.deployNote != "" {
			args = append(args, "no_deploying_file", r.deployNote)
		}
		if len(r.refused) > 0 {
			args = append(args, "not_used", strings.Join(r.refused, "; "))
		}
		if used {
			a.log.Info("automatic fix target", args...)
		} else {
			a.log.Info("automatic fix target: not decided, write a mapping for the workload in remediation.mappings to set one", args...)
		}
	}
	a.said = said
	if changed {
		a.log.Info("automatic fix targets", "workloads", len(results), "mappings", mappings)
	}
}
