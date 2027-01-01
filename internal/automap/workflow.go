package automap

import (
	"encoding/json"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// Workflow is what is kept of a GitHub Actions workflow file: the steps that
// build an image and push it. Nothing else of the file is kept, and no value
// of its env but the ones an image name is made of.
type Workflow struct {
	Builds []Build `json:"builds,omitempty"`
	// Unclear is set when what the file pushes cannot all be told: it is not
	// YAML to its end, holds more than is kept of one, or a place that may
	// name a step or an image cannot be read as written. Nothing else is kept
	// of it then.
	Unclear bool `json:"unclear,omitempty"`
	// Dispatch is set when the file can be started by hand: its triggers hold
	// workflow_dispatch. NoCache is set when that trigger declares the input
	// no_cache as one that takes "true".
	Dispatch bool `json:"dispatch,omitempty"`
	NoCache  bool `json:"no_cache,omitempty"`
}

// Build is one docker/build-push-action step that pushes, or may.
type Build struct {
	// Images are the names the step pushes under, without tag, in lower
	// case. A name may hold the placeholders of a repository (see fill).
	Images []string `json:"images,omitempty"`
	// Tagged are the references of Images whose tag is written out. Loose are
	// the names of Images that are pushed under a tag that is not, too: under
	// one an expression makes, or one that is given somewhere else.
	Tagged []string `json:"tagged,omitempty"`
	Loose  []string `json:"loose,omitempty"`
	// Tails are the ends of the names the step pushes under that are not
	// known whole, because an expression that is not evaluated makes their
	// start: the step may push any name that ends so. Any is set when it may
	// push a name of which no end is known.
	Tails []string `json:"tails,omitempty"`
	Any   bool     `json:"any,omitempty"`
	// Unsure is set when Images come from variables that a step before may
	// have changed: the step then may push any name, and these are the ones
	// it pushes if none was.
	Unsure bool `json:"unsure,omitempty"`
	// Context is the build context, a directory of the repository; "." is
	// its root.
	Context string `json:"context,omitempty"`
	// File is the Dockerfile as the step names it, a path from the root of
	// the repository; "" means the Dockerfile of the context.
	File string `json:"file,omitempty"`
	// Target is the stage the step builds; "" means the last one.
	Target string `json:"target,omitempty"`
	// Unresolved names what keeps the files the step builds from unknown: an
	// input that cannot be read as written (it holds an expression, or points
	// outside the repository), or the checkout of another repository; "" when
	// they are known. Such a step says what it pushes and not what it builds
	// from.
	Unresolved string `json:"unresolved,omitempty"`
	// Refs are the branches, tags or commits the job checks out, as far as the
	// file writes them out, with otherRef for what is not written as a branch
	// commonly is: that may be an address with a password in it. The files the
	// step builds from are those of the default branch only when it is the only
	// one of them.
	Refs []string `json:"refs,omitempty"`
	// Pull is set when the step is written to pull the images it builds from
	// anew: its input pull is written as true. An expression does not count.
	Pull bool `json:"pull,omitempty"`
}

// dispatchTrigger is the trigger that lets a workflow be started by hand, and
// noCacheInput the input of it that asks for a build without the cache.
const (
	dispatchTrigger = "workflow_dispatch"
	noCacheInput    = "no_cache"
)

// dispatch reads from the triggers of a workflow whether it can be started by
// hand, and whether it then takes the input no_cache: the input is declared
// without a type, or as a boolean or a string. Only a declaration that is
// written out where it stands counts.
func dispatch(on *yaml.Node) (trigger, noCache bool) {
	if v, st := text(on); st == plain {
		return v == dispatchTrigger, false
	}
	if items, st := list(on); st == plain {
		for _, it := range items {
			if v, st := text(it); st == plain && v == dispatchTrigger {
				return true, false
			}
		}
		return false, false
	}
	events, st := object(on)
	if st != plain {
		return false, false
	}
	by, has := events[dispatchTrigger]
	if !has {
		return false, false
	}
	of, _ := object(by)
	inputs, _ := object(of["inputs"])
	in, has := inputs[noCacheInput]
	if !has {
		return true, false
	}
	decl, st := object(in)
	if st == hidden {
		return true, false
	}
	typ, has := decl["type"]
	if !has {
		return true, true
	}
	v, st := text(typ)
	return true, st == plain && (v == "boolean" || v == "string")
}

// The placeholders of an image name, filled in with the repository the
// workflow is in. A workflow file is parsed once for every repository that
// holds the same content, so what depends on the repository stays open until
// the name is used. They are characters no value read from a file is taken
// with, so a file cannot write one.
const (
	holdRepository = "\x01" // owner/name
	holdOwner      = "\x02"
	holdName       = "\x03"
)

// opaque stands for an expression that is not evaluated.
const opaque = "\x00"

// doubtful stands before what an expression was replaced with when a step before
// may have changed it.
const doubtful = "\x04"

// reserved are the characters this package gives a meaning of its own.
const reserved = opaque + holdRepository + holdOwner + holdName + doubtful

// markDoubtful marks what follows the first entry of a value that is a list.
var markDoubtful = strings.NewReplacer("\n", "\n"+doubtful, ",", ","+doubtful)

// otherRef stands for what a job checks out that is not kept as it is written.
const otherRef = "?"

const (
	// maxWorkflowBytes bounds a workflow file that is parsed.
	maxWorkflowBytes = 1 << 20
	// maxBuilds bounds the build steps kept of one workflow and maxImages the
	// names, whole or not, kept of one step.
	maxBuilds = 64
	maxImages = 32
	// maxTagged bounds the references with a tag kept of one step.
	maxTagged = 64
	// maxRefs bounds the ones kept of what a job checks out. A branch is
	// written in two ways, so of three one is not the default branch.
	maxRefs = 3
	// maxPathBytes bounds a path or a name that is kept.
	maxPathBytes = 512
)

var (
	// openTagRE is a tag an expression that is not evaluated is part of: what
	// is written of it is of the characters of a tag, and where the tag
	// starts with what is written, with a character a tag starts with.
	openTagRE  = regexp.MustCompile(`^[A-Za-z0-9_\x00][A-Za-z0-9_.\x00-]*$`)
	stepTagsRE = regexp.MustCompile(`^steps\.([A-Za-z0-9_-]+)\.outputs\.tags$`)
	refRE      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]*$`)
	envKeyRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// sample puts the names of a repository into the placeholders of an image
// name, so that the name is checked as one that is written out.
var sample = strings.NewReplacer(holdRepository, "a/a", holdOwner, "a", holdName, "a")

// nameShape reports whether name, in lower case and with what follows it, a
// tag and a digest, is a reference the rest of the program reads, and name
// the whole of its repository.
func nameShape(name, end string) bool {
	if strings.Contains(name, opaque) {
		return false
	}
	written := sample.Replace(name)
	repo, ok := inventory.RepositoryOf(written + end)
	return ok && repo == written
}

// stageName reports whether v is the name of a build stage as the mappings of
// the configuration take one: a letter, then letters, digits, '_', '.', '-'.
func stageName(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// ParseWorkflow reads the build steps of a workflow file.
func ParseWorkflow(content []byte) (json.RawMessage, error) {
	w, err := parseWorkflow(content)
	if err != nil {
		return nil, err
	}
	return json.Marshal(w)
}

// vars are the variables of an env mapping, by name as it is written.
type vars struct {
	values map[string]string
	// folded holds, for a name without its case, the one name that is written
	// so, or "" when several are.
	folded map[string]string
}

func newVars(size int) *vars {
	return &vars{values: make(map[string]string, size), folded: make(map[string]string, size)}
}

func (v *vars) set(name, value string) {
	v.values[name] = value
	f := foldName(name)
	if one, has := v.folded[f]; has && one != name {
		name = ""
	}
	v.folded[f] = name
}

// with returns v and the names it lacks, their values not known. v stays as it
// is for the steps that were given it, and is returned itself when it has
// every name.
func (v *vars) with(names []string) *vars {
	out := v
	for _, name := range names {
		if _, has := out.values[name]; has {
			continue
		}
		if out == v {
			out = &vars{values: maps.Clone(v.values), folded: maps.Clone(v.folded)}
		}
		out.set(name, opaque)
	}
	return out
}

// foldName is the same for two names that differ by case alone.
func foldName(name string) string { return strings.ToLower(strings.ToUpper(name)) }

// env reads an env mapping. A value that is not written as a text (a date, an
// alias) leaves that one variable unknown, and matters only where it is used.
func env(r *reader, n *yaml.Node) *vars {
	m := r.object(n)
	out := newVars(len(m))
	for k, v := range m {
		val, st := text(v)
		if st == hidden {
			val = opaque
		}
		out.set(k, val)
	}
	return out
}

// outer is what a step is given of the variables around it.
type outer struct {
	// envs are the variables that steps before it set, whose values are not
	// known, and the env of the job and of the file.
	envs []*vars
	// doubt are the names, without their case, that a step before may have
	// set too, although it was not read so. all is set when that is any.
	doubt map[string]bool
	all   bool
}

// after returns what the steps behind a run are given. names are the ones the
// run was read to set, and ok is false when that could not be told. What was
// read is not relied on alone: a run that names the file of the variables, and
// a variable as if it gave it a value, may have done so.
func (o outer) after(run string, names []string, ok bool) outer {
	if namesEnvFile(run) {
		var doubt []string
		for _, e := range o.envs[1:] {
			doubt = mentioned(doubt, run, e, ok)
		}
		doubt = slices.DeleteFunc(doubt, func(name string) bool { return ok && o.doubt[foldName(name)] })
		if ok && len(o.doubt)+len(doubt) > maxEnvWrites {
			o.all = true
		} else if ok && len(doubt) > 0 {
			next := make(map[string]bool, len(o.doubt)+len(doubt))
			for name := range o.doubt {
				next[name] = true
			}
			for _, name := range doubt {
				next[foldName(name)] = true
			}
			o.doubt = next
		} else if !ok {
			names, o.all = doubt, true
		}
	}
	if len(o.envs[0].values)+len(names) > maxEnvWrites {
		return outer{}
	}
	o.envs = append([]*vars{o.envs[0].with(names)}, o.envs[1:]...)
	return o
}

// mentioned adds the variables of e that a run names other than to read them.
// valued limits them to the ones it writes a value behind.
func mentioned(names []string, run string, e *vars, valued bool) []string {
	if len(e.values) == 0 {
		return names
	}
	for i := 0; i < len(run); {
		if !nameByte(run[i]) {
			i++
			continue
		}
		from := i
		for i < len(run) && nameByte(run[i]) {
			i++
		}
		before, word, behind := run[:from], run[from:i], run[i:]
		if strings.HasSuffix(before, "$") || strings.HasSuffix(before, "${") ||
			len(before) >= 4 && (strings.EqualFold(before[len(before)-4:], "env.") || strings.EqualFold(before[len(before)-4:], "env:")) ||
			strings.HasSuffix(before, "%") && strings.HasPrefix(behind, "%") {
			continue
		}
		if valued && !strings.HasPrefix(behind, "=") && !strings.HasPrefix(behind, "<<") {
			continue
		}
		words := []string{word}
		if strings.HasSuffix(before, "\\") || strings.HasSuffix(before, "`") {
			// The first letter may be the mark of a line break.
			words = append(words, word[1:])
		}
		for _, w := range words {
			if name := e.folded[foldName(w)]; name != "" {
				names = appendNew(names, name)
			}
		}
		if len(names) > maxEnvWrites {
			return names
		}
	}
	return names
}

func nameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// inputs reads the with mapping of a step by the name of the input in lower
// case: an action is given its inputs whatever the case their names are
// written in.
func inputs(r *reader, n *yaml.Node) fields {
	m := r.object(n)
	out := make(fields, len(m))
	for k, v := range m {
		key := strings.ToLower(k)
		if _, twice := out[key]; twice {
			r.unclear = true
		}
		out[key] = v
	}
	return out
}

// pushed are the names a step pushes under: the ones that are known whole,
// the ends of the ones that are not, and whether there is one of which
// nothing is known.
type pushed struct {
	names, tails []string
	// tagged and loose are the ones of names of which the tag is known, with
	// it, and is not.
	tagged, loose []string
	any           bool
	// unsure is set when a name is made of a variable that a step before may
	// have changed. The name it makes as the file gives it may be none.
	unsure bool
	// over is set when there are more names than are kept.
	over bool
	// seen are the references that were added, as they were given.
	seen map[string]bool
}

func (p *pushed) none() bool { return len(p.names) == 0 && len(p.tails) == 0 && !p.any && !p.unsure }

// add takes one reference of a list, with its expressions replaced. An entry
// may be written in quotes, and one that starts with # is a comment. Nothing
// more is taken once there are more names than are kept.
func (p *pushed) add(ref string) {
	if p.over || p.seen[ref] || strings.HasPrefix(ref, "#") {
		return
	}
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	p.seen[ref] = true
	if len(ref) > 1 && ref[0] == '"' && ref[len(ref)-1] == '"' {
		ref = strings.TrimSpace(ref[1 : len(ref)-1])
	}
	name, tail, kind, written := "", "", nameNone, ref
	if i := strings.Index(ref, doubtful); i >= 0 && endsName(ref[:i]) {
		// What may have changed is part of the tag or the digest.
		if strings.HasSuffix(ref[:i], "@sha256:") {
			ref = ref[:i+len(doubtful)]
		}
		name, tail, kind = nameOf(strings.ReplaceAll(ref, doubtful, opaque))
	}
	if kind == nameNone {
		p.unsure = p.unsure || strings.Contains(ref, doubtful)
		name, tail, kind = nameOf(strings.ReplaceAll(ref, doubtful, ""))
	}
	switch kind {
	case nameWhole:
		p.names = appendNew(p.names, name)
		p.addTag(name, writtenTag(written))
	case nameEnd:
		p.tails = appendNew(p.tails, tail)
	case nameUnknown:
		p.any = true
	case nameNone:
		// An entry that is not read as a reference may be written in a way
		// that is not known here.
		p.any = p.any || strings.Trim(ref, doubtful) != ""
	}
	p.over = p.over || len(p.names)+len(p.tails) > maxImages
}

// addTag notes that name is pushed under tag; "" is one that is not known. A
// name with more tags than are kept counts as one pushed under any.
func (p *pushed) addTag(name, tag string) {
	if ref := name + ":" + tag; tag != "" && (len(p.tagged) < maxTagged || slices.Contains(p.tagged, ref)) {
		p.tagged = appendNew(p.tagged, ref)
		return
	}
	p.loose = appendNew(p.loose, name)
}

func (p *pushed) merge(o pushed) {
	if p.over {
		return
	}
	for _, n := range o.names {
		p.names = appendNew(p.names, n)
	}
	for _, t := range o.tails {
		p.tails = appendNew(p.tails, t)
	}
	for _, t := range o.tagged {
		i := strings.LastIndexByte(t, ':')
		p.addTag(t[:i], t[i+1:])
	}
	for _, l := range o.loose {
		p.loose = appendNew(p.loose, l)
	}
	p.any, p.unsure = p.any || o.any, p.unsure || o.unsure
	p.over = p.over || o.over || len(p.names)+len(p.tails) > maxImages
}

// writtenTag returns the tag of a reference that is written out, "" when it
// has none, or is one that is not known whole or names a digest.
func writtenTag(ref string) string {
	if strings.ContainsAny(ref, opaque+doubtful+"@") {
		return ""
	}
	i := strings.LastIndexByte(ref, ':')
	if i < 0 || strings.Contains(ref[i:], "/") || strings.ContainsAny(ref[i:], reserved) {
		return ""
	}
	return ref[i+1:]
}

// defaultShell returns the shell of the runs that name none in a job or a file,
// or the one of what it stands in.
func defaultShell(r *reader, of fields, outer string) string {
	if of["defaults"] == nil {
		return outer
	}
	if in, ok := r.text(r.object(r.object(of["defaults"])["run"])["shell"]); ok && in != "" {
		return in
	}
	return outer
}

func parseWorkflow(content []byte) (Workflow, error) {
	if len(content) > maxWorkflowBytes {
		return Workflow{Unclear: true}, nil
	}
	doc, more, err := single(content)
	if err != nil {
		return Workflow{Unclear: true}, nil
	}
	if doc == nil {
		return Workflow{}, errors.New("the workflow file is empty")
	}
	r := &reader{unclear: more}
	root := r.object(doc)
	var out Workflow
	out.Dispatch, out.NoCache = dispatch(root["on"])
	grown := 0 // what the inputs of the steps became together
	fileEnv := env(r, root["env"])
	fileShell := defaultShell(r, root, "")
	jobs := r.object(root["jobs"])
	for _, name := range sortedKeys(jobs) {
		if r.unclear {
			break
		}
		job := r.object(jobs[name])
		jobEnv := env(r, job["env"])
		shell := defaultShell(r, job, fileShell)

		// outer is the env of the job and of the file as a step is given it.
		type step struct {
			with  fields
			env   *vars
			outer outer
			// bare is set when no step before it checked the repository out.
			bare bool
		}
		var builds []step
		// A job that checks out another repository builds that repository's
		// files, which the paths of its steps then name, and one that checks
		// out into a directory names its own files from there.
		foreign := false
		// checked is set once a step has checked the whole repository out,
		// in every run of the job that goes on: a step with a condition may
		// be left out, one that may fail and let the job go on may bring
		// nothing, and one with an input that is not known to leave the files
		// as they are may bring only some of them. Before that the directory the job
		// runs in holds what other steps put there, and a build step given a
		// directory builds from that. partial is set by a checkout that may
		// bring only some of the files, wherever in the job it stands: after
		// it the directory may lack what a step before it brought.
		checked, partial := false, false
		var refs []string
		type meta struct {
			images string
			env    *vars
			outer  outer
		}
		var metas []meta
		ids := map[string]int{}
		// A step that runs commands may set a variable for the steps after
		// it, which then is not what the env of the job or the file gives
		// them.
		given := outer{envs: []*vars{newVars(0), jobEnv, fileEnv}}
		for _, sn := range r.list(job["steps"]) {
			f := r.object(sn)
			if f == nil {
				// A step that is no mapping, or null.
				r.unclear = true
				continue
			}
			if n, has := f["run"]; has && given.envs != nil {
				v, st := text(n)
				in, has := r.text(f["shell"])
				if !has {
					in = shell
				}
				names, ok := envWrites(v, in)
				of, named := &reader{}, false
				for _, val := range env(of, f["env"]).values {
					named = named || namesEnvFile(val)
				}
				if named || of.unclear {
					// The run has the path under another name, or may.
					v, names, ok = v+"\n$GITHUB_ENV", nil, false
				}
				if st != plain {
					given = outer{}
				} else {
					given = given.after(v, names, ok)
				}
			}
			uses, _ := r.text(f["uses"])
			switch action(uses) {
			case "actions/checkout":
				sure := true
				for k := range f {
					sure = sure && plainStep[k]
				}
				with := inputs(r, f["with"])
				whole := true
				for k := range with {
					whole = whole && wholeCheckout[k]
				}
				checked, partial = checked || whole && sure, partial || !whole
				if _, has := with["repository"]; has {
					foreign = true
				}
				if v, st := text(with["ref"]); st == hidden {
					refs = appendNew(refs, otherRef)
				} else if v != "" {
					// What an expression stands for is taken to be what the
					// run was started for, unless the file gives it a value.
					x := &expander{env: env(r, f["env"]), outer: given}
					v = strings.TrimSpace(strings.ReplaceAll(x.expand(v), doubtful, ""))
					grown += x.grown
					r.unclear = r.unclear || grown > maxGrown
					if v != "" && len(refs) < maxRefs && !strings.ContainsAny(v, reserved) {
						if len(v) > maxPathBytes || !refRE.MatchString(v) {
							v = otherRef
						}
						refs = appendNew(refs, v)
					}
				}
				if n, has := with["path"]; has {
					if v, st := text(n); st == hidden || path.Clean(v) != "." {
						foreign = true
					}
				}
			case "docker/metadata-action":
				with, stepEnv := inputs(r, f["with"]), env(r, f["env"])
				id, has := r.text(f["id"])
				if !has {
					// What it puts out cannot be named by another step.
					continue
				}
				if _, twice := ids[id]; twice || len(metas) >= maxBuilds {
					r.unclear = true
					continue
				}
				images, _ := r.text(with["images"])
				ids[id] = len(metas)
				metas = append(metas, meta{images, stepEnv, given})
			case "docker/build-push-action":
				builds = append(builds, step{inputs(r, f["with"]), env(r, f["env"]), given, !checked})
			}
		}
		metadata := map[string]pushed{}
		for id, i := range ids {
			x := &expander{env: metas[i].env, outer: metas[i].outer}
			metadata[id] = metadataImages(metas[i].images, x)
			grown += x.grown
			r.unclear = r.unclear || x.over || metadata[id].over || grown > maxGrown
		}
		for _, s := range builds {
			x := &expander{env: s.env, outer: s.outer}
			// A step is left out only when it is written in a way that is known
			// to push nothing. One left out for another reason would leave the
			// image to a step that does not build it.
			var names pushed
			push, _ := r.text(s.with["push"])
			_, open := segments(push)
			r.unclear = r.unclear || open
			may, given := !isFalse(push), false
			if outputs, has := r.text(s.with["outputs"]); has {
				pushes, open := outputImages(outputs, may, x, &names)
				r.unclear = r.unclear || open
				may, given = may || pushes, pushes
			}
			if !may {
				continue
			}
			tags, _ := r.text(s.with["tags"])
			names.merge(tagImages(tags, x, metadata))
			if given && names.none() {
				// An output pushes, and what gives it a name was not seen.
				names.any = true
			}
			grown += x.grown
			if grown > maxGrown {
				r.unclear = true
				break
			}
			r.unclear = r.unclear || x.over || names.over
			if names.none() {
				continue
			}
			if len(out.Builds) >= maxBuilds {
				r.unclear = true
				break
			}
			b := Build{Images: names.names, Tagged: names.tagged, Loose: names.loose, Tails: names.tails, Any: names.any, Unsure: names.unsure}
			b.Context, b.File, b.Target, b.Unresolved = buildPaths(s.with)
			b.Refs = refs
			// Only a written true counts: an expression may turn out false in
			// the run that is started.
			pull, _ := text(s.with["pull"])
			b.Pull = strings.EqualFold(strings.TrimSpace(pull), "true")
			// Without a context the action builds from the repository as the
			// run was started for it, whatever the directory of the job holds.
			if _, dir := s.with["context"]; b.Unresolved == "" && (foreign || (s.bare || partial) && dir) {
				b.Context, b.File, b.Target, b.Unresolved = "", "", "", "checkout"
			}
			out.Builds = append(out.Builds, b)
		}
	}
	if r.unclear {
		return Workflow{Unclear: true}, nil
	}
	return out, nil
}

// wholeCheckout are the inputs of actions/checkout with which it still brings
// every file of the repository to the directory of the job. The repository
// and the path are read where the step is, and any other input (one that
// picks some of the files, or one this does not know) may leave files out.
var wholeCheckout = map[string]bool{
	"ref": true, "repository": true, "path": true,
	"token": true, "ssh-key": true, "ssh-known-hosts": true, "ssh-strict": true, "ssh-user": true,
	"persist-credentials": true, "clean": true, "filter": true, "fetch-depth": true, "fetch-tags": true,
	"show-progress": true, "lfs": true, "submodules": true, "set-safe-directory": true,
}

// plainStep are the keys of a step with which it runs in every run of the job
// that reaches it, and stops the job when it fails. A step with any other key
// (a condition, leave to fail, or one this does not know) may leave the job
// going on without what it was to do.
var plainStep = map[string]bool{"uses": true, "with": true, "name": true, "id": true, "timeout-minutes": true}

// isFalse reports whether an input or an attribute that switches something on
// is not given or is written as switched off.
func isFalse(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "false", "f", "0":
		return true
	}
	return false
}

// action returns the action a uses value names, in lower case and without
// the version; "" for anything else (a local action, a container image).
func action(uses string) string {
	uses = strings.TrimSpace(uses)
	if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return ""
	}
	name, _, _ := strings.Cut(uses, "@")
	return strings.ToLower(name)
}

// buildPaths reads the context, file and target of a build step. Each is
// taken only as it is written in the step; unresolved names the one that
// cannot be.
func buildPaths(with fields) (context, file, target, unresolved string) {
	context = "."
	if n, has := with["context"]; has {
		v, st := text(n)
		p, ok := repoPath(v)
		if !ok || st == hidden {
			return "", "", "", "context"
		}
		context = p
	}
	if n, has := with["file"]; has {
		v, st := text(n)
		p, ok := repoPath(v)
		if !ok || p == "." || st == hidden {
			return "", "", "", "file"
		}
		file = p
	}
	if n, has := with["target"]; has {
		v, st := text(n)
		if !stageName(v) || st == hidden {
			return "", "", "", "target"
		}
		target = v
	}
	return context, file, target, ""
}

// repoPath cleans a path written from the root of a repository. It refuses
// what is not such a path: an expression, a template of the action, an
// address of a repository, an absolute path, and one that leaves the
// repository.
func repoPath(v string) (string, bool) {
	p, ok := repoPathAllowingParent(v)
	if !ok || p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	return p, true
}

// outputImages reads the outputs input of a build step, one output a line,
// and reports whether one of them pushes to a registry: the registry type, or
// the image type with push set, by itself or by the push input of the step.
// The names such an output is given are added to names; without one it pushes
// under the tags of the step. An output whose type is an expression may push.
// One that is not known to push nothing, and is written in another way than
// these, may push under any name. open is set when an expression of the input
// does not end.
func outputImages(v string, push bool, x *expander, names *pushed) (pushes, open bool) {
	lines, open := splitList(v, "\n")
	for _, line := range lines {
		if names.over {
			break
		}
		attrs, _ := splitList(line, ",")
		if strings.HasPrefix(line, "#") || len(attrs) == 1 && !strings.Contains(line, "=") && !strings.ContainsAny(line, "\"$") {
			// A comment, or a directory the files are written to.
			continue
		}
		var kind string
		var name []string
		// unread is set when an attribute is not written out, or an expression
		// is part of one it is not commonly part of: it may bring the one that
		// makes the output push with it, or one more name.
		on, unread := push, strings.Contains(line, `"`)
		for _, attr := range attrs {
			k, val, has := strings.Cut(attr, "=")
			val = strings.TrimSpace(val)
			unread = unread || !has || strings.Contains(k, "${{")
			open := strings.Contains(val, "${{")
			switch k = strings.ToLower(strings.TrimSpace(k)); {
			case k == "type":
				kind = strings.ToLower(val)
				unread = unread || open
			case k == "push":
				on = on || val == "" || !isFalse(val)
				segs, _ := segments(val)
				unread = unread || open && len(segs) > 1
			case k == "name":
				name = append(name, val)
			case strings.HasPrefix(k, "annotation"):
			default:
				unread = unread || open
			}
		}
		if kind == "image" && !on && strings.Contains(line, "${{") {
			// An expression may bring one more attribute with it.
			unread = true
		}
		switch {
		case unread && kind == "", strings.Contains(kind, `"`):
			pushes, names.any = true, true
			continue
		case kind == "local", kind == "tar", kind == "oci", kind == "docker", kind == "cacheonly":
			continue
		case kind == "image" && !on && !unread:
			continue
		case kind == "image", kind == "registry", strings.Contains(kind, "${{"):
		default:
			pushes, names.any = true, true
			continue
		}
		pushes, names.any = true, names.any || unread
		for _, n := range name {
			names.add(strings.TrimSpace(x.expand(n)))
		}
	}
	return pushes, open
}

// metadataImages reads the images input of a docker/metadata-action step: one
// image a line, either the name or name=<name> with further attributes.
func metadataImages(v string, x *expander) (out pushed) {
	for _, line := range strings.Split(x.expand(v), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "name=") {
			name, enabled := "", true
			for _, attr := range strings.Split(line, ",") {
				k, val, _ := strings.Cut(strings.TrimSpace(attr), "=")
				if strings.Contains(k, doubtful) {
					k, val = strings.ReplaceAll(k, doubtful, ""), doubtful+val
				}
				switch strings.TrimSpace(k) {
				case "name":
					name = strings.TrimSpace(val)
				case "enable":
					enabled = !strings.EqualFold(strings.TrimSpace(val), "false")
				}
			}
			if !enabled {
				continue
			}
			if name == "" {
				out.any = true
				continue
			}
			line = name
		}
		if out.add(line); out.over {
			return out
		}
	}
	return out
}

// tagImages reads the tags input of a build step: name:tag entries on lines
// or between commas, any of which may be the tags a metadata step of the job
// put out.
func tagImages(v string, x *expander, metadata map[string]pushed) (out pushed) {
	entries, open := splitList(v, "\n,")
	x.over = x.over || open
	merged := map[string]bool{}
	for _, entry := range entries {
		if segs, _ := segments(entry); len(segs) == 1 && segs[0].expr {
			if id := stepTagsRE.FindStringSubmatch(strings.TrimSpace(segs[0].text)); id != nil {
				if m, ok := metadata[id[1]]; ok {
					if merged[id[1]] {
						continue
					}
					merged[id[1]] = true
					if out.merge(m); out.over {
						return out
					}
				} else {
					// The tags of a step that is not read.
					out.any = true
				}
				continue
			}
		}
		for _, e := range strings.FieldsFunc(x.expand(entry), func(c rune) bool { return c == '\n' || c == ',' }) {
			out.add(strings.TrimSpace(e))
		}
		if out.over || x.over {
			return out
		}
	}
	return out
}

// segment is a piece of a value: text as written, or the inside of one
// expression.
type segment struct {
	text string
	expr bool
}

// segments cuts a value into its text and its expressions. An expression ends
// at the first }} outside a string of the expression. open is set when one
// does not end; what follows its start is then text.
func segments(v string) (out []segment, open bool) {
	for v != "" {
		i := strings.Index(v, "${{")
		if i < 0 {
			return append(out, segment{text: v}), false
		}
		rest := v[i+3:]
		end, inString := -1, false
		for j := 0; j < len(rest); j++ {
			if rest[j] == '\'' {
				inString = !inString
			} else if !inString && strings.HasPrefix(rest[j:], "}}") {
				end = j
				break
			}
		}
		if end < 0 {
			return append(out, segment{text: v}), true
		}
		if i > 0 {
			out = append(out, segment{text: v[:i]})
		}
		out = append(out, segment{text: rest[:end], expr: true})
		v = rest[end+2:]
	}
	return out, false
}

// splitList cuts a value at the characters of seps that are outside its
// expressions. open is set when an expression of the value does not end.
func splitList(v, seps string) (out []string, open bool) {
	var cur strings.Builder
	flush := func() {
		if e := strings.TrimSpace(cur.String()); e != "" {
			out = append(out, e)
		}
		cur.Reset()
	}
	segs, open := segments(v)
	for _, s := range segs {
		if s.expr {
			cur.WriteString("${{" + s.text + "}}")
			continue
		}
		for {
			i := strings.IndexAny(s.text, seps)
			if i < 0 {
				cur.WriteString(s.text)
				break
			}
			cur.WriteString(s.text[:i])
			flush()
			s.text = s.text[i+1:]
		}
	}
	flush()
	return out, open
}

func appendNew(list []string, v string) []string {
	for _, have := range list {
		if have == v {
			return list
		}
	}
	return append(list, v)
}

// maxTagBytes bounds what is written of a tag an expression is part of.
const maxTagBytes = 128

// splitEnd cuts a reference where its name ends: at the first @, and before
// it at the colon that no slash follows. ok is false when what follows the
// name is not written as a tag and a digest are.
//
// What an expression that is not evaluated makes of the two is not known, and
// is not worked out. What is written beside it is looked at only to tell a
// reference from an address, which has a user and a password where a
// reference has its name and tag.
func splitEnd(ref string) (name string, ok bool) {
	name, digest, pinned := strings.Cut(ref, "@")
	if pinned && !digestShape(digest) {
		return "", false
	}
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[i:], "/") {
		if !tagShape(name[i+1:]) {
			return "", false
		}
		name = name[:i]
	}
	return name, true
}

// tagShape reports whether v is written as a tag: one the rest of the program
// reads, or the characters of one beside expressions. A tag may be made of
// the names of the repository too.
func tagShape(v string) bool {
	written := sample.Replace(v)
	if strings.Contains(v, opaque) {
		return openTagRE.MatchString(written) && len(strings.ReplaceAll(written, opaque, "")) <= maxTagBytes
	}
	return nameShape("a", ":"+written)
}

// digestShape reports whether v is written as a digest: one that is written
// out, or an expression alone or after "sha256:".
func digestShape(v string) bool {
	return v == opaque || v == "sha256:"+opaque || nameShape("a", "@"+v)
}

// imageName takes the tag and the digest off a reference and returns the name
// in lower case; false for what is no reference as it is written.
func imageName(ref string) (string, bool) {
	name, ok := splitEnd(ref)
	name = strings.ToLower(name)
	if !ok || name == "" || len(name) > maxPathBytes || !nameShape(name, "") {
		return "", false
	}
	return name, true
}

// What nameOf found of a reference.
const (
	// nameNone: the reference is none that can be pushed.
	nameNone = iota
	// nameWhole: the name is known.
	nameWhole
	// nameEnd: an expression that is not evaluated is part of the name, and
	// how the name ends is known.
	nameEnd
	// nameUnknown: an expression that is not evaluated is part of the name,
	// and nothing of the name is known.
	nameUnknown
)

// endsName reports whether the name of a reference ends in what it starts with.
func endsName(before string) bool {
	// The names of the repository are read as they come to be written: the
	// one of owner and name holds a slash.
	before = sample.Replace(before)
	slash, colon := strings.LastIndexByte(before, '/'), strings.LastIndexByte(before, ':')
	return strings.Contains(before, "@") || (slash >= 0 && colon > slash)
}

// nameOf reads the name of a reference whose expressions were replaced. An
// expression that was not evaluated may stand for anything, so the name is
// known only when what is written before the first such expression already
// ends it: with the colon of a tag, which comes after the last slash of the
// name, or with the @ of a digest. Otherwise the text between that
// expression and the next one, up to where it ends the name, is how the name
// ends, from its first slash on: what stands before that slash may be the
// rest of a registry host, and text without a slash may belong to a tag the
// expression starts.
func nameOf(ref string) (name, tail string, kind int) {
	first := strings.Index(ref, opaque)
	if first < 0 {
		if name, ok := imageName(ref); ok {
			return name, "", nameWhole
		}
		return "", "", nameNone
	}
	if endsName(ref[:first]) {
		// The name ends before the expression, which then is part of the tag
		// or the digest.
		if name, ok := imageName(ref); ok {
			return name, "", nameWhole
		}
		return "", "", nameNone
	}
	// How the name ends is kept only when what follows it is written as the
	// end of a reference, and no other expression is part of the name.
	run, ok := splitEnd(ref[first+len(opaque):])
	i := strings.IndexByte(run, '/')
	if !ok || i < 0 || strings.Contains(run, opaque) {
		return "", "", nameUnknown
	}
	run = strings.ToLower(run[i:])
	// What follows the slash are parts of the path of a repository, which
	// are checked behind a first part that is no host.
	if len(run) > maxPathBytes || !nameShape("a"+run, "") {
		return "", "", nameUnknown
	}
	return "", run, nameEnd
}

const (
	// maxExpansions bounds the expressions replaced for one input of a step,
	// and maxExpanded the length of what one value becomes.
	maxExpansions = 256
	maxExpanded   = 4096
	// maxGrown bounds what the inputs of a workflow become together. Each may
	// be given the same long value again.
	maxGrown = 2 << 20
)

// expander replaces the expressions of one input of a step.
type expander struct {
	// env is the env mapping of the step, and outer what it is given besides.
	env   *vars
	outer outer
	steps int
	// grown is the length of what the values became so far.
	grown int
	// over is set when the input cannot be worked out: it grows past a
	// bound, or an expression of it does not end. What it names is then not
	// known.
	over bool
}

// expand replaces the expressions of v that an image name may be made of: the
// repository's own names, which become placeholders, and a value of env that
// is written with nothing but those. Every other expression becomes opaque,
// and so does a value that holds a character this package uses for itself. A
// value a step before may have changed is marked as doubtful.
func (x *expander) expand(v string) string {
	return x.replace(v, true)
}

func (x *expander) replace(v string, env bool) string {
	if strings.ContainsAny(v, reserved) {
		return opaque
	}
	if x.over {
		return opaque
	}
	segs, open := segments(v)
	if open {
		x.over = true
		return opaque
	}
	var b strings.Builder
	for _, s := range segs {
		if s.expr {
			b.WriteString(x.value(s.text, env))
		} else {
			b.WriteString(s.text)
		}
		if b.Len() > maxExpanded {
			x.over = true
		}
		if x.over {
			return opaque
		}
	}
	x.grown += b.Len()
	return b.String()
}

// value is what one expression stands for. A value of env is looked up only
// when env is set: the expressions of such a value are not looked up in env
// again.
func (x *expander) value(inner string, env bool) string {
	if x.steps++; x.steps > maxExpansions {
		x.over = true
		return opaque
	}
	inner = strings.TrimSpace(inner)
	switch strings.ToLower(inner) {
	case "github.repository":
		return holdRepository
	case "github.repository_owner":
		return holdOwner
	case "github.event.repository.name":
		return holdName
	}
	if key, ok := cutPrefixFold(inner, "env."); ok && env && envKeyRE.MatchString(key) {
		// Whether names that differ by case alone are one variable depends on
		// where the job runs, so a name that has such a neighbour is not
		// looked up.
		envs := append([]*vars{x.env}, x.outer.envs...)
		for _, e := range envs {
			if one, has := e.folded[foldName(key)]; has && one != key {
				return opaque
			}
		}
		for i, e := range envs {
			if val, found := e.values[key]; found {
				if len(val) > maxExpanded {
					// More than what an image name is made of. Every reference
					// would go through it again.
					return opaque
				}
				val = x.replace(val, false)
				if i > 0 && val != opaque && (x.outer.all || x.outer.doubt[foldName(key)]) {
					val = doubtful + markDoubtful.Replace(val)
				}
				return val
			}
		}
	}
	return opaque
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

// filledLen is the length of what fill makes of name.
func filledLen(name, owner, repo string) int {
	return len(name) +
		strings.Count(name, holdRepository)*(len(owner)+len(repo)) +
		strings.Count(name, holdOwner)*(len(owner)-1) +
		strings.Count(name, holdName)*(len(repo)-1)
}

// fill puts the names of a repository into the placeholders of an image
// name.
func fill(name, owner, repo string) string {
	owner, repo = strings.ToLower(owner), strings.ToLower(repo)
	return strings.NewReplacer(holdRepository, owner+"/"+repo, holdOwner, owner, holdName, repo).Replace(name)
}
