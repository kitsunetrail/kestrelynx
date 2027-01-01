// Package automap decides, for the workloads that run, which files of the
// repositories a GitHub App is installed on they are built from and deployed
// by. It decides only what the files and the workload agree on and what no
// other file contests: a workload with several candidates gets none, and the
// reason is kept for the log.
//
// The decision reads four kinds of files. A workflow that pushes an image
// under the name the workload runs names the Dockerfile and the build context
// of that image. A Compose file at the place the labels of a Compose
// container name, with the service of the container, deploys it. A manifest
// that is the only one to define the Kubernetes workload, with its container
// and the name of its image, deploys that. The Dockerfile that was found says
// which dependency files the image is built with.
//
// Only what a file writes plainly is read. A file that could not be read
// whole may hold a candidate that is not seen, and what such a file could
// have a say on is not decided: a workflow keeps every build source open, a
// Compose file the workloads whose containers name its place, a YAML file
// every Kubernetes workload. What changes a file on its way to where it runs
// (a kustomization, a chart, a template) is not read at all: a workload whose
// definition is only made by one has no file here.
package automap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
)

// The kinds the parsed files are cached under. A change of what a parser
// keeps takes a new number.
const (
	kindWorkflow   = "workflow/53"
	kindCompose    = "compose/25"
	kindManifest   = "manifest/25"
	kindDockerfile = "dockerfile/5"
	kindLink       = "link/2"
	kindPOM        = "pom/2"
)

// Kinds returns the kinds the parsed files are asked about.
func Kinds() []string {
	return []string{kindWorkflow, kindCompose, kindManifest, kindDockerfile, kindLink, kindPOM}
}

const (
	// maxBuildSteps bounds the build steps of all the workflows that are
	// compared with an image name, and maxKubeObjects the workloads of all
	// the manifests.
	maxBuildSteps  = 10000
	maxBuildNames  = 20000
	maxKubeObjects = 100000
)

// Files gives what a parser makes of a file of a repository, reading the file
// when it was not parsed before (implemented over repoindex.Index). A file
// the parser refuses is repoindex.ErrUnusable and one whose content cannot be
// had is repoindex.ErrUnread; any other error means the file could not be
// read this time.
type Files interface {
	Extract(ctx context.Context, repo repoindex.Repository, f repoindex.File, kind string, parse func(content []byte) (json.RawMessage, error)) (json.RawMessage, error)
}

// Workload is one running container as the decision sees it. Several may
// share a key (the replicas of a service); they are decided together and
// have to agree.
type Workload struct {
	// Key is the workload key the mappings name.
	Key string
	// Image is the reference of the image: the one the container runs, or
	// for Kubernetes the one the workload's definition names.
	Image string
	// Made is what is known of who made the image that runs.
	Made Made
	// Compose is set for a container of a Compose project.
	Compose *ComposeRef
	// Kube is set for a container of a Kubernetes workload.
	Kube *KubeRef
}

// Made says who made an image, by the labels Docker Compose puts on every
// image it builds.
type Made struct {
	By MadeBy
	// Project and Service are what the labels of an image Compose made name,
	// "" when they name none.
	Project, Service string
}

// MadeBy is whether Docker Compose made an image.
type MadeBy int

const (
	// MadeUnknown is an image whose labels were not read, or one without the
	// labels in a project of a Compose that puts none on what it builds.
	MadeUnknown MadeBy = iota
	// MadeElsewhere is an image Compose did not make.
	MadeElsewhere
	// MadeByCompose is an image Compose made.
	MadeByCompose
)

// noteMade is why nothing is decided for a Compose service with MadeUnknown.
const noteMade = "whether Docker Compose built its image on the host is not known: the image was not scanned in this cycle, or its project was not started with Docker Compose 2.12 or later"

// ComposeRef is what the labels of a Compose container say of its project.
type ComposeRef struct {
	Project, Service string
	// ConfigFiles are the Compose files of the project and WorkingDir its
	// directory, as paths of the host. They are compared with the paths of
	// the repositories and never opened.
	ConfigFiles []string
	WorkingDir  string
}

// KubeRef names the Kubernetes workload of a container. Kind is the Kind of
// the object in a manifest ("Deployment").
type KubeRef struct {
	Kind, Namespace, Name, Container string
	// Elsewhere is set unless the workload is known to be the only one of its
	// kind and name in the cluster: one of them runs in another namespace, or
	// not every namespace is looked at.
	Elsewhere bool
}

// Decision is what was decided for one workload key.
type Decision struct {
	Workload string
	// Build is where the image is built from, nil when that was not decided;
	// BuildNote then says why.
	Build     *BuildSource
	BuildNote string
	// Deploy is the file that deploys the workload, nil when that was not
	// decided; DeployNote then says why. A container that no Compose project
	// and no Kubernetes workload runs has neither.
	Deploy     *DeploySource
	DeployNote string
}

// BuildSource is the Dockerfile an image is built from.
type BuildSource struct {
	Repository string // owner/name
	Branch     string
	Dockerfile string
	Target     string
	// Context is the directory the image is built from.
	Context string
	// Dependencies is the directory whose lockfiles resolve the image's
	// language packages, "" when none was found.
	Dependencies string
	// Ecosystems are the kinds of packages those files resolve, of
	// remediation.Ecosystem. The directory may hold files of others, which
	// the image is not built with.
	Ecosystems []string
	// DependenciesNote says why files that were found are not taken.
	DependenciesNote string
	// Workflow is the file name of the workflow that builds the image.
	Workflow string
	// Dispatch, NoCache and Pull say how far that workflow is prepared to be
	// started for a rebuild: it can be started by hand, it declares the input
	// that turns its build cache off, and its build step pulls the base image
	// anew.
	Dispatch, NoCache, Pull bool
	// Private is whether the repository is private.
	Private bool
}

// DeploySource is the file that deploys a workload: a Compose file with the
// service, or a Kubernetes manifest.
type DeploySource struct {
	Repository string
	Branch     string
	Compose    string // path of the Compose file, "" for a manifest
	Service    string
	Manifest   string // path of the manifest, "" for a Compose file
	Private    bool
	// Builds is set when Docker Compose made the image that runs from the
	// build the Compose file writes for the service, and no workflow builds
	// it: what reads the mapping takes the Dockerfile from that build.
	// BuildDockerfile is then the Dockerfile the build names, "" when the
	// file does not write a path of the repository for it.
	Builds          bool
	BuildDockerfile string
}

// errShort is returned when a file the decision needs could not be read this
// time. No decision is made then: with a file missing, a candidate that
// would contest another may be missing too.
type errShort struct{ err error }

func (e errShort) Error() string {
	return "a file of an installed repository could not be read: " + e.err.Error()
}
func (e errShort) Unwrap() error { return e.err }

// Decide decides the build source and the deploying file of every workload,
// one decision for each key, by key. repos are the repositories of the
// installations; only those whose files are known are looked at. An error
// means nothing was decided.
func Decide(ctx context.Context, files Files, repos []repoindex.Repository, workloads []Workload) ([]Decision, error) {
	d := &decider{ctx: ctx, files: files}
	for _, r := range repos {
		if r.State == repoindex.StateReady && !r.Archived && r.DefaultBranch != "" && len(r.Files) > 0 {
			d.repos = append(d.repos, newRepo(r))
		}
	}
	byKey := map[string][]Workload{}
	var keys []string
	for _, w := range workloads {
		if w.Key == "" {
			continue
		}
		if _, seen := byKey[w.Key]; !seen {
			keys = append(keys, w.Key)
		}
		byKey[w.Key] = append(byKey[w.Key], w)
	}
	sort.Strings(keys)
	out := make([]Decision, 0, len(keys))
	for _, key := range keys {
		dec, err := d.decide(key, byKey[key])
		if err != nil {
			return nil, err
		}
		out = append(out, dec)
	}
	return out, nil
}

// repo is a repository with its files by path. Files and byPath are the
// regular files, linkList and links the symbolic links.
type repo struct {
	repoindex.Repository
	byPath   map[string]repoindex.File
	linkList []repoindex.File
	links    map[string]repoindex.File

	// dirs are the directories of the files and links, nil until they are
	// asked for.
	dirs map[string]bool
	// matched tells for a pattern whether a file or a directory matches it.
	matched map[string]bool
	// projects are the directories that are a project of an ecosystem.
	projects map[remediation.Ecosystem]map[string]bool
	// kept are the files of the projects, by ecosystem and directory: the
	// names of filesOf that are there, as a file or a link.
	kept map[remediation.Ecosystem]map[string][]string
}

func newRepo(r repoindex.Repository) *repo {
	out := &repo{Repository: r, byPath: make(map[string]repoindex.File, len(r.Files)), links: map[string]repoindex.File{},
		matched: map[string]bool{}, projects: map[remediation.Ecosystem]map[string]bool{},
		kept: map[remediation.Ecosystem]map[string][]string{}}
	out.Files = make([]repoindex.File, 0, len(r.Files))
	for _, f := range r.Files {
		if f.Link {
			out.linkList = append(out.linkList, f)
			out.links[f.Path] = f
			continue
		}
		out.Files = append(out.Files, f)
		out.byPath[f.Path] = f
	}
	return out
}

func (r *repo) has(p string) bool {
	_, ok := r.byPath[p]
	return ok
}

// fileOf is a file of a repository.
type fileOf struct {
	repo *repo
	file repoindex.File
}

type decider struct {
	ctx   context.Context
	files Files
	repos []*repo

	// parsed is what the files were read as, by kind and blob: a blob that
	// many paths hold is decoded once.
	parsed map[parsedKey]parsedFile

	// steps counts the files, objects and build steps that are looked at.
	steps int
	// byBase are the files of the repositories by the last part of their
	// paths, nil until they are asked for.
	byBase map[string][]fileOf
	// linksByBase are their symbolic links in the same way.
	linksByBase map[string][]fileOf

	builds    []buildStep // every build step of every workflow, once read
	buildsSet bool
	// buildsBlind names a workflow file that could not be read whole, "" when
	// all could.
	buildsBlind string
	kube        *kubeFiles // the manifests of the repositories, once read
	// deps are the directories of the dependency files and the notes that were
	// decided, by the repository, the build context and the Dockerfile.
	deps map[[3]string]dependencies
}

type parsedKey struct{ kind, sha string }

type parsedFile struct {
	v     any
	state fileState
}

// fileState is what became of reading a file.
type fileState int

const (
	// fileRead: the file is of the kind it was read as.
	fileRead fileState = iota
	// fileOther: the file is not of that kind (the parser refused it).
	fileOther
	// fileBlind: the content of the file could not be had, so what it says
	// is not known.
	fileBlind
)

// extract reads a file as the kind a parser makes of it. An error is a file
// that could not be read this time.
func extract[T any](d *decider, r *repo, f repoindex.File, kind string, parse func([]byte) (json.RawMessage, error)) (*T, fileState, error) {
	key := parsedKey{kind, f.SHA}
	if got, ok := d.parsed[key]; ok {
		v, _ := got.v.(*T)
		return v, got.state, nil
	}
	if d.parsed == nil {
		d.parsed = map[parsedKey]parsedFile{}
	}
	raw, err := d.files.Extract(d.ctx, r.Repository, f, kind, parse)
	var out parsedFile
	switch {
	case errors.Is(err, repoindex.ErrUnread):
		out.state = fileBlind
	case errors.Is(err, repoindex.ErrUnusable):
		out.state = fileOther
	case err != nil:
		return nil, fileBlind, errShort{err}
	default:
		v := new(T)
		if json.Unmarshal(raw, v) != nil {
			// What was kept of the file is not what this parser keeps.
			out.state = fileBlind
		} else {
			out.v = v
		}
	}
	d.parsed[key] = out
	v, _ := out.v.(*T)
	return v, out.state, nil
}

// tick is called for each thing a decision looks at. The work is bounded by
// the time the decision is given: it grows with the number of workloads times
// what the repositories hold. The first call looks at the time too.
func (d *decider) tick() error {
	if d.steps++; d.steps%256 != 1 {
		return nil
	}
	if err := d.ctx.Err(); err != nil {
		return errShort{err}
	}
	return nil
}

// named returns the files of the repositories whose path ends with the name
// base.
func (d *decider) named(base string) ([]fileOf, error) {
	if d.byBase == nil {
		byBase := map[string][]fileOf{}
		for _, r := range d.repos {
			for _, f := range r.Files {
				if err := d.tick(); err != nil {
					return nil, err
				}
				b := path.Base(f.Path)
				byBase[b] = append(byBase[b], fileOf{r, f})
			}
		}
		d.byBase = byBase
	}
	return d.byBase[base], nil
}

// endsWith reports whether p is rel, or a path that ends with it.
func endsWith(p, rel string) bool {
	return p == rel || len(p) > len(rel) && p[len(p)-len(rel)-1] == '/' && strings.HasSuffix(p, rel)
}

// at names a file of a repository for a note, by the path the repository
// lists it under. Such a path is held to what a path of a mapping written in
// the configuration is; the paths that files write are held to more, since
// what is written there may be no path at all.
func at(r *repo, p string) string { return p + " of " + r.FullName() }

func (d *decider) decide(key string, instances []Workload) (Decision, error) {
	dec := Decision{Workload: key}
	name, ok := commonImage(instances)
	// contested is set when a workflow may push the image and the build
	// source was not decided from it: what else says where the image is
	// built from is then not taken either.
	contested := !ok
	if !ok {
		dec.BuildNote = "its containers run images of different names, or a name that cannot be read"
	} else {
		var err error
		if dec.Build, dec.BuildNote, contested, err = d.buildSource(name); err != nil {
			return Decision{}, err
		}
	}
	first := instances[0]
	// agreed is set when a Compose file says the same of where the image is
	// built from.
	agreed := false
	made := madeBy(instances)
	switch {
	case first.Compose != nil:
		deploy, build, note, err := d.composeSource(name, ok, instances, made)
		if err != nil {
			return Decision{}, err
		}
		dec.Deploy, dec.DeployNote = deploy, note
		agreed = build != nil && dec.Build != nil && build.says(dec.Build)
		switch {
		case made.By == MadeUnknown:
			dec.Build, dec.BuildNote = nil, noteMade
		case build == nil || agreed:
		case dec.Build != nil:
			// The Compose file and the workflow each say where the image is
			// built from, and they do not say the same.
			dec.Deploy, dec.DeployNote = nil, "the build of its Compose service and the workflow that pushes its image name disagree on where the image is built from"
		case contested:
			dec.Deploy, dec.DeployNote = nil, "its Compose service is built from the files of the repository, and whether a workflow builds its image from elsewhere could not be told: "+dec.BuildNote
		case made.By == MadeElsewhere:
			// What reads the mapping of a Compose file takes the image to be
			// built as the file writes.
			dec.Deploy, dec.DeployNote = nil, "its Compose service writes a build, and Docker Compose did not build the image that runs"
		}
		if dec.Deploy != nil && dec.Build == nil && build != nil && build.build != nil && made.By == MadeByCompose {
			dec.Deploy.Builds = true
			dec.Deploy.BuildDockerfile, _ = build.build.dockerfileOf(build.path)
		}
	case first.Kube != nil:
		var err error
		if dec.Deploy, dec.DeployNote, err = d.kubeSource(name, ok, instances); err != nil {
			return Decision{}, err
		}
	}
	if dec.Build != nil && made.By == MadeByCompose && !agreed {
		dec.Build, dec.BuildNote = nil, "Docker Compose built its image, not the workflow that pushes its image name"
	}
	if dec.Build != nil && !agreed {
		if other, err := d.otherTag(name, instances); err != nil {
			return Decision{}, err
		} else if other {
			dec.Build, dec.BuildNote = nil, "the workflow "+dec.Build.Workflow+" of "+dec.Build.Repository+" pushes its image name, but not under the tag that runs"
		}
	}
	if err := d.addDependencies(dec.Build); err != nil {
		return Decision{}, err
	}
	return dec, nil
}

// addDependencies decides the directory of the dependency files of a build
// source.
func (d *decider) addDependencies(b *BuildSource) error {
	if b == nil {
		return nil
	}
	for _, r := range d.repos {
		if r.FullName() != b.Repository {
			continue
		}
		// Many workloads may run the images of one Dockerfile.
		at := [3]string{b.Repository, b.Context, b.Dockerfile}
		got, known := d.deps[at]
		if !known {
			var err error
			if got, err = d.dependenciesOf(r, b.Context, b.Dockerfile); err != nil {
				return err
			}
			// The path is the one the repository lists its files under, and
			// is held to what a path that a file writes is.
			if got.dir != "" && !pathShape(got.dir) {
				got = dependencies{note: notePath}
			}
			if d.deps == nil {
				d.deps = map[[3]string]dependencies{}
			}
			d.deps[at] = got
		}
		b.Dependencies, b.Ecosystems, b.DependenciesNote = got.dir, got.ecosystems, got.note
		break
	}
	return nil
}

// commonImage returns the name the images of the instances share, as the key
// image names are compared by.
func commonImage(instances []Workload) (string, bool) {
	name := ""
	for _, w := range instances {
		k, ok := inventory.RepositoryKey(w.Image)
		if !ok {
			return "", false
		}
		k = strings.ToLower(k)
		if name != "" && k != name {
			return "", false
		}
		name = k
	}
	return name, name != ""
}

// buildStep is a build step of a workflow of a repository, with the names it
// pushes under filled in for that repository.
type buildStep struct {
	repo     *repo
	workflow string // path of the workflow file
	// dispatch and noCache are those of the workflow file.
	dispatch, noCache bool
	Build
	names map[string]bool
	// tagged are the names with a tag it pushes under, and loose the names it
	// pushes under a tag that is not known.
	tagged, loose map[string]bool
	// tails are the ends of the names that are not known whole, filled in.
	tails []string
}

// mayPush reports whether the step may push the name under a name of its own
// that is not known whole.
func (s buildStep) mayPush(name string) bool {
	if s.Any || s.Unsure {
		return true
	}
	for _, t := range s.tails {
		if strings.HasSuffix(name, t) {
			return true
		}
	}
	return false
}

// otherTag reports whether a container of the instances runs the image name
// under a tag that no step pushes it under: what is known to build the name is
// then not what built the image that runs. A name that some step pushes under
// a tag that is not known may be pushed under any.
func (d *decider) otherTag(name string, instances []Workload) (bool, error) {
	open := map[string]bool{}
	for _, w := range instances {
		tag := inventory.TagOf(w.Image)
		if tag == "" && inventory.DigestOf(w.Image) != "" {
			continue
		}
		if tag == "" {
			tag = "latest"
		}
		open[name+":"+tag] = true
	}
	for _, s := range d.builds {
		if err := d.tick(); err != nil {
			return false, err
		}
		if s.loose[name] {
			return false, nil
		}
		for ref := range open {
			if s.tagged[ref] {
				delete(open, ref)
			}
		}
	}
	return len(open) > 0, nil
}

const workflowDir = ".github/workflows"

func (d *decider) buildSteps() ([]buildStep, error) {
	if d.buildsSet {
		return d.builds, nil
	}
	blind := func(r *repo, p string) {
		if d.buildsBlind == "" {
			d.buildsBlind = at(r, p)
		}
	}
	names := 0
	for _, r := range d.repos {
		for _, dir := range []string{path.Dir(workflowDir), workflowDir} {
			if _, ok := r.links[dir]; ok {
				blind(r, dir)
			}
		}
		for _, l := range r.linkList {
			if err := d.tick(); err != nil {
				return nil, err
			}
			if path.Dir(l.Path) != workflowDir || !isYAML(l.Path) {
				continue
			}
			if builds, err := d.linkedWorkflow(r, l.Path); err != nil {
				return nil, err
			} else if builds {
				blind(r, l.Path)
			}
		}
		for _, f := range r.Files {
			if path.Dir(f.Path) != workflowDir || !isYAML(f.Path) {
				continue
			}
			if err := d.ctx.Err(); err != nil {
				return nil, errShort{err}
			}
			w, state, err := extract[Workflow](d, r, f, kindWorkflow, ParseWorkflow)
			if err != nil {
				return nil, err
			}
			if state == fileBlind || (state == fileRead && w.Unclear) {
				blind(r, f.Path)
			}
			if state != fileRead {
				continue
			}
			for _, b := range w.Builds {
				if names += len(b.Images) + len(b.Tagged) + len(b.Tails); len(d.builds) >= maxBuildSteps || names > maxBuildNames {
					blind(r, f.Path)
					break
				}
				step := buildStep{repo: r, workflow: f.Path, dispatch: w.Dispatch, noCache: w.NoCache, Build: b, names: map[string]bool{}, tagged: map[string]bool{}, loose: map[string]bool{}}
				// A name that is longer than one is kept once it is filled in
				// is the name of no image, and neither does one end with it.
				for _, img := range b.Images {
					if filledLen(img, r.Owner, r.Name) > maxPathBytes {
						continue
					}
					if k, ok := inventory.RepositoryKey(fill(img, r.Owner, r.Name)); ok {
						step.names[strings.ToLower(k)] = true
					}
				}
				for _, l := range b.Loose {
					if filledLen(l, r.Owner, r.Name) <= maxPathBytes {
						if k, ok := inventory.RepositoryKey(fill(l, r.Owner, r.Name)); ok {
							step.loose[strings.ToLower(k)] = true
						}
					}
				}
				for _, t := range b.Tagged {
					i := strings.LastIndexByte(t, ':')
					if i >= 0 && filledLen(t[:i], r.Owner, r.Name) <= maxPathBytes {
						if k, ok := inventory.RepositoryKey(fill(t[:i], r.Owner, r.Name)); ok {
							step.tagged[strings.ToLower(k)+t[i:]] = true
						}
					}
				}
				for _, t := range b.Tails {
					if filledLen(t, r.Owner, r.Name) > maxPathBytes {
						continue
					}
					step.tails = append(step.tails, fill(t, r.Owner, r.Name))
				}
				d.builds = append(d.builds, step)
			}
		}
	}
	d.buildsSet = true
	return d.builds, nil
}

func isYAML(p string) bool {
	p = strings.ToLower(p)
	return strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")
}

// buildSource finds the one build step that pushes the image name. contested
// is set when a workflow pushes the name, or may, and no build source was
// decided.
func (d *decider) buildSource(name string) (src *BuildSource, note string, contested bool, err error) {
	steps, err := d.buildSteps()
	if err != nil {
		return nil, "", false, err
	}
	if d.buildsBlind != "" {
		return nil, "the workflow file " + d.buildsBlind + " could not be read whole, and it may push the image name", true, nil
	}
	var match []buildStep
	repos := map[*repo]bool{}
	for _, s := range steps {
		if err := d.tick(); err != nil {
			return nil, "", false, err
		}
		switch {
		case s.names[name]:
			match = append(match, s)
			repos[s.repo] = true
		case s.mayPush(name):
			// What the step pushes under is not known, so which of the steps
			// builds the image is not either.
			if s.Unsure {
				return nil, fmt.Sprintf("a build step in %s may push its image name: a step before it may change the name it pushes under", at(s.repo, s.workflow)), true, nil
			}
			return nil, fmt.Sprintf("a build step in %s may push its image name: the name it pushes under cannot be read as written", at(s.repo, s.workflow)), true, nil
		}
	}
	if len(match) == 0 {
		return nil, "no workflow of an installed repository pushes its image name with docker/build-push-action", false, nil
	}
	if len(repos) > 1 {
		// Nothing that is read says which of them built the image that runs.
		return nil, "workflows of several installed repositories push its image name", true, nil
	}
	type source struct{ workflow, dockerfile, context, target string }
	seen := map[source]bool{}
	var one source
	r := match[0].repo
	// Every step that builds the image has to pull its base anew.
	pull := true
	for _, s := range match {
		pull = pull && s.Pull
		if s.Unresolved == "checkout" {
			return nil, fmt.Sprintf("the job of the build step in %s checks out another repository, checks out into a directory, may check out only some of the files, or builds from a directory before it checks the repository out, so the files it builds from are not known", at(r, s.workflow)), true, nil
		}
		for _, ref := range s.Refs {
			if ref != r.DefaultBranch && ref != "refs/heads/"+r.DefaultBranch {
				return nil, fmt.Sprintf("the job of the build step in %s checks out something else than the default branch", at(r, s.workflow)), true, nil
			}
		}
		if s.Unresolved != "" {
			return nil, fmt.Sprintf("the %s of the build step in %s cannot be read as written", s.Unresolved, at(r, s.workflow)), true, nil
		}
		df := s.File
		if df == "" {
			df = path.Join(s.Context, "Dockerfile")
		}
		if !pathShape(df) {
			return nil, fmt.Sprintf("the context of the build step in %s cannot be read as written", at(r, s.workflow)), true, nil
		}
		if !r.has(df) {
			return nil, fmt.Sprintf("the Dockerfile %s that %s of %s builds from is not a file of the repository", df, s.workflow, r.FullName()), true, nil
		}
		one = source{s.workflow, df, s.Context, s.Target}
		seen[one] = true
	}
	if len(seen) > 1 {
		return nil, "several build steps of " + r.FullName() + " push its image name from different sources", true, nil
	}
	return &BuildSource{
		Repository: r.FullName(),
		Branch:     r.DefaultBranch,
		Dockerfile: one.dockerfile,
		Target:     one.target,
		Context:    path.Clean(one.context),
		Workflow:   path.Base(one.workflow),
		Dispatch:   match[0].dispatch,
		NoCache:    match[0].noCache,
		Pull:       pull,
		Private:    r.Private,
	}, "", false, nil
}

// composeBuildAt is the build a Compose file writes for a service, nil when it
// cannot be read as written.
type composeBuildAt struct {
	repo  *repo
	path  string
	build *ComposeBuild
}

// says reports whether the build is the one of a build source.
func (c *composeBuildAt) says(b *BuildSource) bool {
	if c.build == nil {
		return false
	}
	df, ok := c.build.dockerfileOf(c.path)
	return ok && strings.EqualFold(c.repo.FullName(), b.Repository) && df == b.Dockerfile &&
		c.build.Target == b.Target && c.build.contextOf(c.path) == b.Context
}

// madeBy returns what is known of who made the image of the instances. They
// have to agree.
func madeBy(instances []Workload) Made {
	made := instances[0].Made
	for _, w := range instances[1:] {
		if w.Made != made {
			return Made{}
		}
	}
	return made
}

// composeSource finds the one Compose file that deploys the service of the
// instances. build is the build that file writes for the service, nil when it
// writes none.
//
// A file is decided only when it is the only one of the installed
// repositories that has the name of a file of the project and writes the
// service with the image that runs, wherever in its repository it lies. One of
// such a name that cannot be read may be another, and decides that none is.
// When Compose made the image, that file also has to write the build, no other
// of its repository with such a name may write one, and every other file of the
// project has to lie beside it and write neither an image nor a build of the
// service.
func (d *decider) composeSource(name string, named bool, instances []Workload, made Made) (deploy *DeploySource, build *composeBuildAt, note string, err error) {
	ref := instances[0].Compose
	for _, w := range instances[1:] {
		if w.Compose == nil || w.Compose.Project != ref.Project || w.Compose.Service != ref.Service ||
			w.Compose.WorkingDir != ref.WorkingDir || strings.Join(w.Compose.ConfigFiles, "\n") != strings.Join(ref.ConfigFiles, "\n") {
			return nil, nil, "its containers were started from different Compose files", nil
		}
	}
	if len(ref.ConfigFiles) == 0 || ref.WorkingDir == "" {
		return nil, nil, "its containers do not say which Compose files started them", nil
	}
	if made.By == MadeUnknown {
		return nil, nil, noteMade, nil
	}
	var rels, bases []string
	for _, cf := range ref.ConfigFiles {
		rel, ok := relativeTo(ref.WorkingDir, cf)
		if !ok {
			return nil, nil, "a Compose file of its project is outside the project's directory", nil
		}
		rels, bases = appendNew(rels, rel), appendNew(bases, path.Base(rel))
	}
	// runs reports whether a file that writes the service so runs it with the
	// image that runs. A service that is built and names no image runs one
	// named after the project and the service. The project has the name it was
	// started under, whatever name the file gives it.
	runs := func(svc ComposeService) bool {
		if svc.Image == "" {
			for _, sep := range []string{"-", "_"} {
				if name == "docker.io/library/"+strings.ToLower(ref.Project+sep+ref.Service) {
					return true
				}
			}
			return false
		}
		k, ok := inventory.RepositoryKey(svc.Image)
		return ok && strings.ToLower(k) == name
	}
	// one is the first file that writes the service with the image that runs.
	type found struct {
		repo *repo
		path string
		svc  ComposeService
	}
	var one *found
	several := ""
	// builds are the files that build the service and run it with another image.
	var builds []found
	for _, base := range bases {
		files, err := d.named(base)
		if err != nil {
			return nil, nil, "", err
		}
		for _, of := range files {
			if err := d.tick(); err != nil {
				return nil, nil, "", err
			}
			r, f := of.repo, of.file
			file, state, err := extract[ComposeFile](d, r, f, kindCompose, ParseCompose)
			if err != nil {
				return nil, nil, "", err
			}
			if state == fileBlind || state == fileRead && file.Unclear {
				return nil, nil, "the file " + at(r, f.Path) + ", which has the name of a file its containers name, could not be read whole", nil
			}
			if state != fileRead {
				continue
			}
			svc, has := file.service(ref.Service)
			switch {
			case has && svc.Unclear:
				return nil, nil, "the service in " + at(r, f.Path) + ", which has the name of a file its containers name, cannot be read as written", nil
			case !has || !svc.Sourced:
				// A file that adds settings to the service without an image or
				// a build is not where its image is written.
				continue
			case !named:
				return nil, nil, "the image of the service in " + at(r, f.Path) + ", which has the name of a file its containers name, cannot be compared with the one that runs", nil
			case !runs(svc):
				if svc.Build != nil || svc.BuildUnread {
					builds = append(builds, found{r, f.Path, svc})
				}
			case one == nil:
				one = &found{r, f.Path, svc}
			default:
				several = "several Compose files of the installed repositories write the service with its image: " + at(one.repo, one.path) + " and " + at(r, f.Path)
			}
		}
	}
	if note, err := d.composeLinks(rels, func(file ComposeFile) bool {
		svc, has := file.service(ref.Service)
		builds := made.By == MadeByCompose && (svc.Build != nil || svc.BuildUnread)
		return has && (svc.Unclear || svc.Sourced && (!named || builds || runs(svc)))
	}); note != "" || err != nil {
		return nil, nil, note, err
	}
	if several != "" {
		return nil, nil, several, nil
	}
	// A file may be at several places of the project, as a/compose.yaml is
	// for one that names both that path and compose.yaml. So may one whose
	// checkout lies below the directory of the project, which alone does not
	// tell that it is there.
	place, places := "", 0
	if one != nil {
		for _, rel := range rels {
			if endsWith(one.path, rel) {
				place = rel
			}
			if atPlace(one.path, rel) {
				places++
			}
		}
	}
	if place != "" && places > 1 {
		return nil, nil, "which Compose file of its project " + at(one.repo, one.path) + " is cannot be told", nil
	}
	if place == "" {
		return nil, nil, "no Compose file of an installed repository is at the place its containers name and defines the service with its image", nil
	}
	if one.svc.Build != nil || one.svc.BuildUnread {
		build = &composeBuildAt{one.repo, one.path, one.svc.Build}
	}
	if made.By == MadeByCompose {
		for _, b := range builds {
			if b.repo == one.repo {
				return nil, nil, "Docker Compose built its image, and another file with the name of one its containers name builds the service too: " + at(b.repo, b.path), nil
			}
		}
		if note, err := d.composeMade(one.repo, one.path, place, rels, ref, one.svc, made); note != "" || err != nil {
			return nil, nil, note, err
		}
	}
	return &DeploySource{
		Repository: one.repo.FullName(), Branch: one.repo.DefaultBranch,
		Compose: one.path, Service: ref.Service, Private: one.repo.Private,
	}, build, "", nil
}

// composeMade returns why a file of a repository is not known to be the one
// Compose made the image of the service from, "" when it is. place is where
// the file is in the project, whose files are rels.
func (d *decider) composeMade(r *repo, file, place string, rels []string, ref *ComposeRef, svc ComposeService, made Made) (string, error) {
	where := at(r, file)
	if made.Project != "" && made.Project != ref.Project || made.Service != "" && made.Service != ref.Service {
		return "Docker Compose built its image for another project or service", nil
	}
	if svc.Build == nil {
		return "Docker Compose built its image, and " + where + " writes no build of the service that can be read", nil
	}
	// The paths of a build are written from the directory of the project.
	// What reads the build of a mapping takes them from the directory of the
	// Compose file, so the file has to lie in the directory of the project,
	// and has to run from a directory the repository has it in: one that was
	// copied elsewhere builds from what is there.
	if strings.Contains(place, "/") || !endsWith(path.Join(ref.WorkingDir, place), file) {
		return "Docker Compose built its image, and " + where + " does not run from its directory in the repository", nil
	}
	// A directory with the name of the repository may be the checkout itself,
	// with the file copied to it.
	for _, dir := range strings.Split(path.Dir(file), "/") {
		if strings.EqualFold(dir, path.Base(r.FullName())) {
			return "Docker Compose built its image, and whether " + where + " runs from its directory or from the top of the repository cannot be told", nil
		}
	}
	if df, ok := svc.Build.dockerfileOf(file); !ok || !r.has(df) {
		return "the build of the service in " + where + " names no Dockerfile of the repository", nil
	}
	// Compose merges what the files of a project write, which is not worked
	// out here.
	for _, rel := range rels {
		if rel == place {
			continue
		}
		if err := d.tick(); err != nil {
			return "", err
		}
		f, held := r.byPath[strings.TrimSuffix(file, place)+rel]
		if held {
			c, state, err := extract[ComposeFile](d, r, f, kindCompose, ParseCompose)
			if err != nil {
				return "", err
			}
			// A file of another kind has no services.
			held = state != fileBlind
			if state == fileRead {
				other, _ := c.service(ref.Service)
				held = !c.Unclear && !other.Sourced && !other.Unclear
			}
		}
		if !held {
			return "Docker Compose built its image, and what " + rel + ", another Compose file of its project, writes of the build of the service is not known", nil
		}
	}
	return "", nil
}

// atPlace reports whether p of a repository may be rel of a Compose project:
// the project is in a checkout, or the checkout is below the directory the
// project was given.
func atPlace(p, rel string) bool { return endsWith(p, rel) || endsWith(rel, p) }

// relativeTo returns file as a path from dir, both paths of the host with
// forward slashes; false when file is not under dir.
func relativeTo(dir, file string) (string, bool) {
	if !strings.HasPrefix(dir, "/") || !strings.HasPrefix(file, "/") {
		return "", false
	}
	dir, file = path.Clean(dir), path.Clean(file)
	rel, ok := strings.CutPrefix(file, strings.TrimSuffix(dir, "/")+"/")
	if !ok || rel == "" {
		return "", false
	}
	return rel, true
}

// kubeFiles are the manifests of the repositories.
type kubeFiles struct {
	// objects are the workloads they define, by kind and name.
	objects map[kindName][]kubeObject
	// blind names a YAML file that could not be read whole, "" when all
	// could.
	blind string
}

type kindName struct{ kind, name string }

// kubeObject is an object of a manifest file. What the file was read as is
// shared by every path that holds the same.
type kubeObject struct {
	repo *repo
	path string
	*KubeObject
}

// readKube reads every manifest of the repositories. A file under a chart is
// not one.
func (d *decider) readKube() (*kubeFiles, error) {
	if d.kube != nil {
		return d.kube, nil
	}
	k := &kubeFiles{objects: map[kindName][]kubeObject{}}
	blind := func(r *repo, p string) {
		if k.blind == "" {
			k.blind = at(r, p)
		}
	}
	objects := 0
	for _, r := range d.repos {
		charts := map[string]bool{}
		for _, f := range r.Files {
			if path.Base(f.Path) == "Chart.yaml" {
				charts[path.Dir(f.Path)] = true
			}
		}
		inChart := func(p string) bool {
			for dir := path.Dir(p); ; dir = path.Dir(dir) {
				if charts[dir] {
					return true
				}
				if dir == "." || dir == "/" {
					return false
				}
			}
		}
		// A file named Kustomization is YAML without the extension.
		manifest := func(p string) bool {
			return (isYAML(p) || path.Base(p) == "Kustomization") && !inChart(p)
		}
		for _, l := range r.linkList {
			if err := d.tick(); err != nil {
				return nil, err
			}
			if !manifest(l.Path) {
				continue
			}
			if defines, err := d.linkedManifest(r, l.Path, manifest); err != nil {
				return nil, err
			} else if defines {
				blind(r, l.Path)
			}
		}
		for _, f := range r.Files {
			if err := d.tick(); err != nil {
				return nil, err
			}
			if !manifest(f.Path) {
				continue
			}
			m, state, err := extract[ManifestFile](d, r, f, kindManifest, ParseManifest)
			if err != nil {
				return nil, err
			}
			if state != fileRead || m.Unclear {
				blind(r, f.Path)
				continue
			}
			if m.Templated || len(m.Objects) == 0 {
				continue
			}
			if objects += len(m.Objects); objects > maxKubeObjects {
				blind(r, f.Path)
				continue
			}
			for i := range m.Objects {
				o := &m.Objects[i]
				kn := kindName{o.Kind, o.Name}
				k.objects[kn] = append(k.objects[kn], kubeObject{r, f.Path, o})
			}
		}
	}
	d.kube = k
	return k, nil
}

// kubeSource finds the manifest that defines the workload of the instances.
// It is decided when one object of the installed repositories, and no other,
// may be the workload: it has the kind, the name and the container, and
// either names the namespace of the workload or names none while no other
// workload of the kind and name runs. That object has to write the name of
// the image that runs.
func (d *decider) kubeSource(name string, named bool, instances []Workload) (*DeploySource, string, error) {
	ref := *instances[0].Kube
	for _, w := range instances[1:] {
		if w.Kube == nil || *w.Kube != ref {
			return nil, "its containers belong to different workloads", nil
		}
	}
	if !named {
		return nil, "the name of its image cannot be read", nil
	}
	k, err := d.readKube()
	if err != nil {
		return nil, "", err
	}
	if k.blind != "" {
		return nil, "the file " + k.blind + " could not be read whole, and it may define the workload", nil
	}
	var defs []kubeObject
	for _, o := range k.objects[kindName{ref.Kind, ref.Name}] {
		if err := d.tick(); err != nil {
			return nil, "", err
		}
		if o.Namespace != "" && o.Namespace != ref.Namespace {
			continue
		}
		if _, has := containerImage(o.KubeObject, ref.Container); has {
			if defs = append(defs, o); len(defs) > 1 {
				break
			}
		}
	}
	switch len(defs) {
	case 0:
		return nil, "no manifest of an installed repository defines the workload with its container", nil
	case 1:
	default:
		return nil, "several manifests of the installed repositories define the workload", nil
	}
	o := defs[0]
	image, _ := containerImage(o.KubeObject, ref.Container)
	switch key, ok := inventory.RepositoryKey(image); {
	case o.Namespace == "" && ref.Elsewhere:
		return nil, fmt.Sprintf("the manifest %s defines a workload of its kind and name without a namespace, and it is not known to be the only one of them that runs", at(o.repo, o.path)), nil
	case image == "":
		return nil, fmt.Sprintf("the manifest %s defines the workload, and the image of its container cannot be read as written", at(o.repo, o.path)), nil
	case !ok || strings.ToLower(key) != name:
		return nil, fmt.Sprintf("the manifest %s defines the workload with another image than the one that runs, and what sets the image on its way to the cluster is not read", at(o.repo, o.path)), nil
	}
	return &DeploySource{Repository: o.repo.FullName(), Branch: o.repo.DefaultBranch, Manifest: o.path, Private: o.repo.Private}, "", nil
}

// containerImage returns the image of the container of the object; has is
// false when the object has no such container, or several of the name.
func containerImage(o *KubeObject, container string) (image string, has bool) {
	n := 0
	for _, c := range o.Containers {
		if c.Name == container {
			image = c.Image
			n++
		}
	}
	return image, n == 1
}
