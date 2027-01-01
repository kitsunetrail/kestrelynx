package automap

import (
	"encoding/json"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
)

// Dockerfile is what is kept of a Dockerfile: the paths its build takes from
// the build context.
type Dockerfile struct {
	Sources []string `json:"sources,omitempty"`
	// Runs is set when the build runs commands. One that runs none compiles
	// nothing: the sources of a program are then only put into the image.
	Runs bool `json:"runs,omitempty"`
	// Unclear is set when they cannot be read as they are written.
	Unclear bool `json:"unclear,omitempty"`
}

// ParseDockerfile reads a Dockerfile.
func ParseDockerfile(content []byte) (json.RawMessage, error) {
	sources, ok := remediation.DockerfileContextSources(content)
	for _, s := range sources {
		ok = ok && plainText(s, maxPathBytes)
	}
	if !ok || len(newSourceSet(sources).patterns) > maxPatterns {
		return json.Marshal(Dockerfile{Unclear: true})
	}
	return json.Marshal(Dockerfile{Sources: sources, Runs: remediation.DockerfileRuns(content)})
}

// maxPatterns bounds the paths with a wildcard kept of one Dockerfile: each is
// compared with every file of the repository.
const maxPatterns = 32

// sourceSet are the paths a build takes from its context, those that are
// looked up apart from those that are patterns.
type sourceSet struct {
	list     []string
	plain    map[string]bool
	patterns []string
}

func newSourceSet(sources []string) *sourceSet {
	out := &sourceSet{list: sources, plain: make(map[string]bool, len(sources))}
	for _, s := range sources {
		if isPattern(s) {
			out.patterns = append(out.patterns, s)
		} else {
			out.plain[s] = true
		}
	}
	return out
}

// isPattern reports whether path.Match reads p as more than a path.
func isPattern(p string) bool { return strings.ContainsAny(p, `*?[\`) }

// projectFiles are the files that make a directory a project of an ecosystem,
// whether or not it has the files that resolve its packages.
var projectFiles = map[remediation.Ecosystem][]string{
	remediation.EcosystemNode:   {"package.json"},
	remediation.EcosystemPython: {"pyproject.toml", "requirements.txt", "Pipfile", "setup.py"},
	remediation.EcosystemGo:     {"go.mod"},
	remediation.EcosystemJava:   {"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "build.sbt"},
	remediation.EcosystemRust:   {"Cargo.toml"},
	remediation.EcosystemRuby:   {"Gemfile"},
	remediation.EcosystemPHP:    {"composer.json"},
}

// dependencySets are the files that make a directory the root of the
// dependencies of a package manager: every file of a set is there, and one of
// oneOf when it is given.
var dependencySets = []struct {
	eco   remediation.Ecosystem
	files []string
	oneOf []string
}{
	{remediation.EcosystemNode, []string{"package-lock.json", "package.json"}, nil},
	{remediation.EcosystemNode, []string{"pnpm-lock.yaml", "package.json"}, nil},
	{remediation.EcosystemPython, []string{"requirements.txt"}, nil},
	{remediation.EcosystemPython, []string{"uv.lock", "pyproject.toml"}, nil},
	{remediation.EcosystemGo, []string{"go.sum", "go.mod"}, nil},
	{remediation.EcosystemJava, []string{"pom.xml"}, nil},
	{remediation.EcosystemJava, []string{"gradle.lockfile"}, []string{"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}},
	{remediation.EcosystemRust, []string{"Cargo.lock", "Cargo.toml"}, nil},
	{remediation.EcosystemRuby, []string{"Gemfile.lock", "Gemfile"}, nil},
	{remediation.EcosystemPHP, []string{"composer.lock", "composer.json"}, nil},
}

// taking is how a build takes a file of its context.
type taking int

const (
	takenNot   taking = iota
	takenWith         // with a directory that holds it
	takenNamed        // by its own path
)

// takes tells how the sources take a file, by its path in the context.
func (d *decider) takes(sources *sourceSet, p string) (taking, error) {
	if err := d.tick(); err != nil {
		return takenNot, err
	}
	if sources.plain[p] {
		return takenNamed, nil
	}
	how := takenNot
	// The last of the directories is ".", all of the context.
	for dir := p; how == takenNot && dir != "."; {
		if dir = path.Dir(dir); sources.plain[dir] {
			how = takenWith
		}
	}
	for _, s := range sources.patterns {
		if err := d.tick(); err != nil {
			return takenNot, err
		}
		if ok, _ := path.Match(s, p); ok {
			return takenNamed, nil
		}
		for dir := path.Dir(p); how == takenNot && dir != "."; dir = path.Dir(dir) {
			if ok, _ := path.Match(s, dir); ok {
				how = takenWith
			}
		}
	}
	return how, nil
}

// inContext returns the path of a file of the repository in the build
// context, false when it is not in it.
func inContext(context, p string) (string, bool) {
	if context == "." {
		return p, true
	}
	return strings.CutPrefix(p, context+"/")
}

const (
	noteDockerfile = "what the Dockerfile takes from the build context cannot be read as written"
	noteLink       = "the Dockerfile takes files from the build context through a symbolic link"
	noteNotTaken   = "the Dockerfile takes no dependency files from the build context"
	noteSeveral    = "the Dockerfile takes the files of several projects, and which of them resolve the packages is not known"
	notePath       = "the path of the directory with the dependency files is none that is taken"
)

// dependencies is the directory of the repository whose dependency files an
// image is built with, and the ecosystems it is for. note says why there is
// none, or none for all that the Dockerfile takes; it is "" when the build
// context holds no such files.
type dependencies struct {
	dir        string
	ecosystems []string
	note       string
}

// dependenciesOf finds the dependency files an image is built with. They are
// those its Dockerfile takes from the build context; the place they stand at
// says nothing of it.
func (d *decider) dependenciesOf(r *repo, context, dockerfile string) (dependencies, error) {
	none := dependencies{}
	projects := map[remediation.Ecosystem]map[string]bool{}
	resolvable := false
	for eco := range projectFiles {
		dirs, err := d.projects(r, eco)
		if err != nil {
			return none, err
		}
		projects[eco] = dirs
		for dir, resolved := range dirs {
			if _, in := inContext(context, path.Join(dir, "x")); in && resolved {
				resolvable = true
			}
		}
	}
	if !resolvable {
		return none, nil
	}
	parsed, state, err := extract[Dockerfile](d, r, r.byPath[dockerfile], kindDockerfile, ParseDockerfile)
	if err != nil {
		return none, err
	}
	if state != fileRead || parsed.Unclear {
		return dependencies{note: noteDockerfile}, nil
	}
	sources := newSourceSet(parsed.Sources)
	if linked, err := d.takesLink(r, context, sources); err != nil {
		return none, err
	} else if linked {
		return dependencies{note: noteLink}, nil
	}

	taken := map[remediation.Ecosystem]string{}
	named := map[remediation.Ecosystem]bool{}
	for eco, dirs := range projects {
		dir, how, err := d.takenProject(r, eco, dirs, context, sources)
		if err != nil {
			return none, err
		}
		if compiled(eco) {
			if dir, how, err = d.builtFrom(r, eco, projects, context, sources, dir, how, parsed.Runs); err != nil {
				return none, err
			}
		} else if dir != "" {
			if ok, err := d.explained(r, eco, projects, context, sources, dir, how); err != nil {
				return none, err
			} else if !ok {
				dir = ""
			}
		}
		if how != takenNot {
			taken[eco], named[eco] = dir, how == takenNamed
		}
	}
	if len(taken) == 0 {
		return dependencies{note: noteNotTaken}, nil
	}

	// A workload has one directory of dependency files.
	at := map[string][]string{}
	for eco, dir := range taken {
		if dir != "" {
			at[dir] = append(at[dir], string(eco))
		}
	}
	out := dependencies{}
	for dir := range at {
		out.dir = dir
	}
	switch beside := path.Dir(dockerfile); {
	case at[context] != nil:
		out.dir = context
	case at[beside] != nil:
		out.dir = beside
	case len(at) != 1:
		return dependencies{note: noteSeveral}, nil
	}
	out.ecosystems = at[out.dir]
	sort.Strings(out.ecosystems)
	// What only comes along with a directory may be the files of a test or of
	// the documentation: nothing is said of it.
	for eco, dir := range taken {
		if named[eco] && dir != out.dir {
			out.note = noteSeveral
		}
	}
	return out, nil
}

// projects returns the directories of the repository that are a project of
// the ecosystem, and whether each holds the files that resolve its packages.
func (d *decider) projects(r *repo, eco remediation.Ecosystem) (map[string]bool, error) {
	if known, has := r.projects[eco]; has {
		return known, nil
	}
	out := map[string]bool{}
	for _, name := range projectFiles[eco] {
		files, err := d.named(name)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			if err := d.tick(); err != nil {
				return nil, err
			}
			if f.repo != r {
				continue
			}
			dir := path.Dir(f.file.Path)
			if _, seen := out[dir]; !seen {
				out[dir] = resolves(eco, func(name string) bool { return r.has(path.Join(dir, name)) })
			}
		}
		links, err := d.linksNamed(name)
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			if dir := path.Dir(l.file.Path); l.repo == r && !out[dir] {
				out[dir] = false
			}
		}
	}
	kept, names := make(map[string][]string, len(out)), filesOf(eco)
	for dir := range out {
		for _, name := range names {
			p := path.Join(dir, name)
			if _, link := r.links[p]; link || r.has(p) {
				kept[dir] = append(kept[dir], name)
			}
		}
	}
	r.projects[eco], r.kept[eco] = out, kept
	return out, nil
}

// resolves reports whether the files has tells of resolve the packages of an
// ecosystem.
func resolves(eco remediation.Ecosystem, has func(name string) bool) bool {
	for _, set := range dependencySets {
		all := set.eco == eco
		for _, name := range set.files {
			all = all && has(name)
		}
		if all && (len(set.oneOf) == 0 || slices.ContainsFunc(set.oneOf, has)) {
			return true
		}
	}
	return false
}

// takenProject returns the project whose packages the build resolves with the
// files it takes from the context, and how it takes them: by their names, or
// when none is named, along with a directory. The directory is "" when the
// files it takes do not tell the project.
func (d *decider) takenProject(r *repo, eco remediation.Ecosystem, dirs map[string]bool, context string, sources *sourceSet) (string, taking, error) {
	// By how they are taken: the projects with the files that resolve their
	// packages, and those without them.
	var whole, bare [takenNamed + 1][]string
	var linked [takenNamed + 1]bool // one of them is taken with a link
	maven := map[string]bool{}      // the projects whose pom.xml is taken
	resolvable := false
	for dir, resolved := range dirs {
		if _, in := inContext(context, path.Join(dir, "x")); !in {
			continue
		}
		resolvable = resolvable || resolved
		how := map[string]taking{}
		most, link := takenNot, false
		for _, name := range r.kept[eco][dir] {
			p := path.Join(dir, name)
			_, isLink := r.links[p]
			p, _ = inContext(context, p)
			t, err := d.takes(sources, p)
			if err != nil {
				return "", takenNot, err
			}
			how[name], most = t, max(most, t)
			link = link || isLink && t != takenNot
		}
		linked[most] = linked[most] || link
		maven[dir] = how["pom.xml"] != takenNot
		if resolves(eco, func(name string) bool { return how[name] != takenNot }) {
			whole[most] = append(whole[most], dir)
		} else {
			bare[most] = append(bare[most], dir)
		}
	}
	most := takenNamed
	if len(whole[most])+len(bare[most]) == 0 {
		most = takenWith
	}
	if !resolvable || len(whole[most])+len(bare[most]) == 0 {
		return "", takenNot, nil
	}
	if linked[most] {
		// Where the link leads may be another project.
		return "", most, nil
	}
	top := ""
	for _, dir := range whole[most] {
		if top == "" || len(dir) < len(top) || dir == "." {
			top = dir
		}
	}
	// The modules of a Maven project stand below its root.
	for _, dir := range whole[most] {
		if _, below := inContext(top, dir); dir != top && (!below || !maven[dir] || !maven[top]) {
			return "", most, nil
		}
	}
	// A project without the files is a member of the one above it. For Gradle
	// it is one of its own: its packages are resolved nowhere.
	for _, dir := range bare[most] {
		if _, below := inContext(top, dir); eco == remediation.EcosystemJava || !below {
			return "", most, nil
		}
	}
	return top, most, nil
}

// without returns the sources but for those that name the directory dir of the
// repository, or one that holds it. A pattern is none of them: it may take
// some of what is there only.
func without(sources *sourceSet, context, dir string) *sourceSet {
	return newSourceSet(slices.DeleteFunc(slices.Clone(sources.list), func(s string) bool {
		_, below := inContext(path.Join(context, s), dir)
		return !isPattern(s) && (below || path.Join(context, s) == dir)
	}))
}

// filesOf lists the files of the projects of an ecosystem.
func filesOf(eco remediation.Ecosystem) []string {
	out := slices.Clone(projectFiles[eco])
	for _, set := range dependencySets {
		for _, name := range set.files {
			if set.eco == eco && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// explained reports whether all that the Dockerfile takes from the context may
// be of the one project of the ecosystem that stands at top. Where a repository
// has several, the files of one may be in the image as an example beside the
// program of another, or the packages of one may have been gathered anywhere.
// So everything that is taken has to be told: it is of the project or of a
// member of it, or is a file of the repository that is of no project. A
// directory that holds more than this project (COPY . .) may be taken only when
// the build names the dependency files of this one.
func (d *decider) explained(r *repo, eco remediation.Ecosystem, projects map[remediation.Ecosystem]map[string]bool, context string, sources *sourceSet, top string, how taking) (bool, error) {
	dirs := projects[eco]
	if len(dirs) < 2 {
		return true, nil
	}
	members, err := d.members(r, eco, dirs, top)
	if err != nil {
		return false, err
	}
	if len(members) == len(dirs) {
		return true, nil
	}
	rest := without(sources, context, top)
	for _, s := range sources.list {
		// The outcomes of any project may have been gathered around this one:
		// a directory that holds more than it tells the project only when the
		// files of this one are named as well.
		if p := path.Join(context, s); p != top && !slices.Contains(rest.list, s) && (how != takenNamed || s != "." && mayAdd(eco, p)) {
			return false, nil
		}
	}
	carrying := sources
	if how == takenNamed {
		carrying = rest
	}
	for dir := range dirs {
		if members[dir] {
			continue
		}
		for _, name := range r.kept[eco][dir] {
			p, in := inContext(context, path.Join(dir, name))
			if !in {
				break
			}
			if t, err := d.takes(carrying, p); err != nil || t != takenNot {
				return false, err
			}
			if len(carrying.patterns) == 0 {
				break // the others are named one by one, which is seen below
			}
		}
	}
	for _, s := range rest.list {
		p := path.Join(context, s)
		if isPattern(path.Dir(p)) && !isData(p) {
			// It may lead into any of the projects.
			return false, nil
		}
		at := p
		for _, has := dirs[at]; !has && at != "."; _, has = dirs[at] {
			at = path.Dir(at)
		}
		_, inside := dirs[at]
		if inside && !members[at] {
			// The root holds everything, so only its own files are of it.
			if isProjectFile(path.Base(p)) || at != "." && (!isData(p) || ofPackages(p)) {
				return false, nil
			}
			inside = false
		}
		if !inside && eco == remediation.EcosystemPython && strings.Contains(p, "requirements") && (!isText(p) || ofPackages(p)) {
			// Any name may hold what a program is installed from.
			return false, nil
		}
		if inAnother(eco, p, projects) {
			continue
		}
		if isText(p) {
			// Beside the files of the project it may be missing (yarn.lock*).
			// Elsewhere one the repository does not hold may be what another
			// project was resolved with.
			base := path.Base(p)
			packages := ofPackages(p) || resolvesOthers(eco, base, false)
			if inside && (path.Dir(p) == at && (!packages || isPattern(p)) || at != "." && !packages) {
				continue
			}
			if known, err := d.holds(r, p); err != nil || !known || isPattern(p) && resolvesOthers(eco, base, inside) || isPattern(p) && mayAdd(eco, p) {
				return false, err
			}
			continue
		}
		// What is in the directory of a project of its own is of it. Where the
		// programs run without their sources, this goes for the place its
		// build writes to only: any program may have been put elsewhere.
		if inside && at != "." && (p == at || !compiled(eco) || eco == remediation.EcosystemJava && javaProject(p) == at) {
			continue
		}
		// A pattern may match more than what the repository holds.
		if isPattern(p) && (!inside || compiled(eco) && !ofSources(eco, p)) {
			return false, nil
		}
		known, err := d.holds(r, p)
		if err != nil {
			return false, err
		}
		own := p
		if inside {
			own, _ = inContext(at, p)
		}
		if known && !mayAdd(eco, own) {
			continue
		}
		// It was put there before the image, and by what is not known. A
		// project at the root that is not compiled has its own outcome there.
		if !inside || compiled(eco) {
			return false, nil
		}
	}
	return true, nil
}

// members returns the projects that are resolved with the one at top, itself
// among them: the modules a Maven project lists, and for the others the ones
// below it without the files that resolve packages. A Gradle project without
// them is one of its own, and so is one whose files are links: they lead to
// what resolves its packages.
func (d *decider) members(r *repo, eco remediation.Ecosystem, dirs map[string]bool, top string) (map[string]bool, error) {
	out := map[string]bool{top: true}
	if eco != remediation.EcosystemJava {
		for dir, resolved := range dirs {
			if _, below := inContext(top, dir); below && !resolved && !slices.ContainsFunc(filesOf(eco), func(name string) bool {
				_, is := r.links[path.Join(dir, name)]
				return is
			}) {
				out[dir] = true
			}
		}
		return out, nil
	}
	for queue := []string{top}; len(queue) > 0; queue = queue[1:] {
		f, has := r.byPath[path.Join(queue[0], "pom.xml")]
		if !has {
			continue
		}
		pom, state, err := extract[POM](d, r, f, kindPOM, ParsePOM)
		if err != nil {
			return nil, err
		}
		if state != fileRead {
			continue
		}
		for _, m := range pom.Modules {
			if err := d.tick(); err != nil {
				return nil, err
			}
			dir := path.Join(queue[0], m)
			if _, is := dirs[dir]; is && !out[dir] && r.has(path.Join(dir, "pom.xml")) {
				out[dir] = true
				queue = append(queue, dir)
			}
		}
	}
	return out, nil
}

// POM is what is kept of a pom.xml: the modules it lists.
type POM struct {
	Modules []string `json:"modules,omitempty"`
}

// maxModules bounds the modules kept of one pom.xml. The update of a project
// takes no more of them either.
const maxModules = 100

// ParsePOM reads a pom.xml. One with more modules than are kept has none: its
// modules are then not known to be of it.
func ParsePOM(content []byte) (json.RawMessage, error) {
	modules, err := remediation.MavenModules(content)
	if err != nil {
		return nil, err
	}
	var out POM
	seen := map[string]bool{}
	for _, m := range modules {
		if m = strings.TrimSpace(m); m == "" || !plainText(m, maxPathBytes) || seen[m] {
			continue
		}
		if seen[m] = true; len(seen) > maxModules {
			return json.Marshal(POM{})
		}
		out.Modules = append(out.Modules, m)
	}
	return json.Marshal(out)
}

// builtFrom tells the project of a program from all that the Dockerfile takes
// from the context: the project whose files it takes, dir and how as
// takenProject returns them, and the outcomes of a build before the image,
// which are paths the repository does not hold. A build that runs no command
// compiles nothing: the files of a project it takes are not enough then, though
// they may have an outcome among them.
//
// An outcome is of the project when the repository has only one of the
// ecosystem, and none of another in another directory that may write such a
// path. With several, its place tells which only where a Java build puts it
// below a project of its own directory (web/target/web.jar). The places at the
// root (target/app.jar, dist/app.jar) are where the outcomes of any of them are
// gathered.
func (d *decider) builtFrom(r *repo, eco remediation.Ecosystem, projects map[remediation.Ecosystem]map[string]bool, context string, sources *sourceSet, dir string, how taking, runs bool) (string, taking, error) {
	dirs := projects[eco]
	only := ""
	if len(dirs) == 1 {
		for dir := range dirs {
			only = dir
		}
	}
	found := map[string]bool{}
	for _, s := range sources.list {
		p := path.Join(context, s)
		if !mayWrite(eco, p) {
			continue
		}
		at := only
		if only == "" && eco == remediation.EcosystemJava {
			at = javaProject(p)
		}
		if _, has := dirs[at]; !has || only == "" && at == "." {
			continue
		}
		if _, inside := inContext(only, p); only != "" && (only == "." || !inside) && writtenElsewhere(eco, only, p, projects) {
			continue
		}
		known, err := d.holds(r, p)
		if err != nil {
			return "", takenNot, err
		}
		if !known || only == "" && !r.has(p) {
			found[at] = true
		}
	}
	if len(found) == 0 && !runs {
		return "", takenNot, nil
	}
	if how == takenNot {
		// The outcome alone tells the project.
		if len(found) != 1 {
			return "", takenNot, nil
		}
		for at := range found {
			dir = at
		}
		if !dirs[dir] {
			return "", takenNot, nil
		}
	}
	if dir == "" {
		return "", how, nil
	}
	ok, err := d.explained(r, eco, projects, context, sources, dir, how)
	switch {
	case err != nil:
		return "", takenNot, err
	case !ok:
		return "", how, nil
	}
	return dir, max(how, takenWith), nil
}

// textFiles are the ends of the names of files that hold no program.
var textFiles = []string{".cfg", ".conf", ".crt", ".css", ".env", ".gradle", ".html", ".ini", ".js", ".json", ".kts", ".lock", ".lockfile", ".md", ".mod",
	".pem", ".properties", ".py", ".sh", ".sql", ".sum", ".toml", ".txt", ".work", ".xml", ".yaml", ".yml"}

// isText reports whether p is one of these, also as a pattern that lets the
// file be missing (go.sum*).
func isText(p string) bool { return slices.Contains(textFiles, path.Ext(strings.TrimRight(p, "*?"))) }

// isData reports whether p is a file that is part of no program: neither its
// source nor a script that starts it.
func isData(p string) bool {
	ext := path.Ext(strings.TrimRight(p, "*?"))
	return isText(p) && ext != ".js" && ext != ".py" && ext != ".sh"
}

// ofSources reports whether a pattern takes the sources or the project files of
// a compiled ecosystem only (*.go, Cargo.*): the repository may hold a file it
// matches while a program is another.
func ofSources(eco remediation.Ecosystem, p string) bool {
	if ext := path.Ext(p); ext != "" && !isPattern(ext) && !mayWrite(eco, p) {
		return true
	}
	base := path.Base(p)
	return base == "go.*" || base == "Cargo.*"
}

// resolvesOthers reports whether the last part of a pattern takes files packages
// are resolved with: ones the repository does not hold may have been put there.
// Below the project at the root, which has its own, the file that only makes a
// directory a member of it (apps/*/package.json) is none of them.
func resolvesOthers(eco remediation.Ecosystem, base string, inside bool) bool {
	if inside && slices.Contains(projectFiles[eco], base) && !resolves(eco, func(name string) bool { return name == base }) {
		return false
	}
	return slices.ContainsFunc(filesOf(eco), func(name string) bool {
		ok, _ := path.Match(base, name)
		return ok
	})
}

// ofPackages reports whether p may be a file packages are resolved with, by the
// end of its name.
func ofPackages(p string) bool {
	switch path.Ext(strings.TrimRight(p, "*?")) {
	case ".gradle", ".kts", ".lock", ".lockfile", ".mod", ".sum", ".toml", ".txt", ".work":
		return true
	}
	return false
}

// mayAdd reports whether a build may add its outcome to what the repository
// holds at p, a directory or a pattern: whether p is where outcomes are put,
// and not where sources are.
func mayAdd(eco remediation.Ecosystem, p string) bool {
	java := eco == remediation.EcosystemJava
	return java && mayWrite(eco, p) || slices.ContainsFunc(strings.Split(p, "/"), func(part string) bool {
		switch part {
		case "artifacts", "build", "dist", "out":
			return true
		case "bin", "release", "target":
			return compiled(eco)
		case "lib", "libs":
			return java
		}
		return false
	})
}

// compiled reports whether the programs of an ecosystem run without their
// sources.
func compiled(eco remediation.Ecosystem) bool {
	return eco == remediation.EcosystemJava || eco == remediation.EcosystemGo || eco == remediation.EcosystemRust
}

// inAnother reports whether p is an outcome of another ecosystem by its place:
// the closest project it is in is of one whose build may write it, and none of
// eco. A project at the root says nothing of what is gathered there.
func inAnother(eco remediation.Ecosystem, p string, projects map[remediation.Ecosystem]map[string]bool) bool {
	for at := path.Dir(p); at != "." && at != "/"; at = path.Dir(at) {
		if _, has := projects[eco][at]; has {
			return false
		}
		for other, dirs := range projects {
			if _, has := dirs[at]; has && mayWrite(other, p) {
				return true
			}
		}
	}
	return false
}

// writtenElsewhere reports whether a project of another ecosystem, in another
// directory than dir, may have written p.
func writtenElsewhere(eco remediation.Ecosystem, dir, p string, projects map[remediation.Ecosystem]map[string]bool) bool {
	for other, dirs := range projects {
		if other == eco || !mayWrite(other, p) {
			continue
		}
		for at := range dirs {
			if at != dir {
				return true
			}
		}
	}
	return false
}

// mayWrite reports whether the build of a project of the ecosystem may write
// p, by the names builds give their outcomes.
func mayWrite(eco remediation.Ecosystem, p string) bool {
	parts := strings.Split(p, "/")
	has := func(names ...string) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return slices.Contains(names, part) })
	}
	ext := path.Ext(p)
	archive := ext == ".jar" || ext == ".war" || ext == ".ear"
	cargo := has("target") && has("release", "debug")
	gradle := strings.Contains("/"+p+"/", "/build/libs/")
	// A program has no extension that names the kind of its content, though
	// the end of its name may look like one (web-1.2).
	program := !archive && !gradle && (slices.Contains([]string{"", ".exe", ".bin", ".so", ".wasm"}, ext) || strings.ContainsAny(ext, "0123456789*?[-_"))
	switch eco {
	case remediation.EcosystemJava:
		return archive || has("build") || has("target") && !cargo
	case remediation.EcosystemRust:
		return program
	case remediation.EcosystemGo:
		return program && !has("target")
	case remediation.EcosystemNode:
		return !archive && !gradle && has("dist", "build", "out", "public", "static", "www", ".next", ".output")
	case remediation.EcosystemPython:
		return !archive && has("dist")
	}
	return false
}

// javaProject returns the directory whose build writes to p, "" when the
// place does not tell.
func javaProject(p string) string {
	for _, at := range []string{"/target/", "/build/libs/"} {
		if i := strings.LastIndex("/"+p+"/", at); i == 0 {
			return "."
		} else if i > 0 {
			return p[:i-1]
		}
	}
	return ""
}

// holds reports whether the repository holds a file at p, below it, or one
// the pattern p matches.
func (d *decider) holds(r *repo, p string) (bool, error) {
	if r.has(p) || p == "." {
		return true, nil
	}
	if !isPattern(p) {
		if r.dirs == nil {
			r.dirs = map[string]bool{}
			for _, files := range [][]repoindex.File{r.Files, r.linkList} {
				for _, f := range files {
					if err := d.tick(); err != nil {
						r.dirs = nil
						return false, err
					}
					for dir := path.Dir(f.Path); dir != "." && !r.dirs[dir]; dir = path.Dir(dir) {
						r.dirs[dir] = true
					}
				}
			}
		}
		_, link := r.links[p]
		return link || r.dirs[p], nil
	}
	if known, has := r.matched[p]; has {
		return known, nil
	}
	parts := strings.Count(p, "/") + 1
	for _, files := range [][]repoindex.File{r.Files, r.linkList} {
		for _, f := range files {
			if err := d.tick(); err != nil {
				return false, err
			}
			lead, _ := leading(f.Path, parts)
			if ok, _ := path.Match(p, lead); ok {
				r.matched[p] = true
				return true, nil
			}
		}
	}
	r.matched[p] = false
	return false, nil
}
