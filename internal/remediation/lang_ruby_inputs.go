package remediation

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// The files of a Bundler job that the main process writes from Gemfile.lock.
// The project's own Gemfile is never handed to the work container: Bundler
// evaluates a Gemfile as Ruby code, so the one it runs is made here from what
// Gemfile.lock says, from values that passed the lock parser's character rules
// and are written only inside single quotes.
const (
	bundlerGemfileName    = "Gemfile"
	bundlerGemfilePinName = "Gemfile.pin"
	bundlerLockName       = "Gemfile.lock"
)

// bundlerStubRemoteRE is the remote of a stand-in section of the job's
// lockfile: kl-stubs/<n>, n counting the GIT and PATH sections of the
// original lockfile in file order from 0.
var bundlerStubRemoteRE = regexp.MustCompile(`^` + worker.BundlerStubsDir + `/(0|[1-9][0-9]{0,3})$`)

// bundlerTarget is a gem the update takes from one version to another.
type bundlerTarget struct {
	Name, From, To string
}

// bundlerStub is one GIT or PATH section of the original lockfile, kept for
// the restore: its text as it was written and the gem blocks it holds, each a
// gem's line with the lines of its dependencies.
type bundlerStub struct {
	Original string
	Specs    []string
}

// bundlerInputs are the files a Bundler job is given and what the main
// process keeps of the original lockfile to put its GIT and PATH sections
// back.
type bundlerInputs struct {
	Gemfile    []byte
	GemfilePin []byte
	// Lock is the original lockfile with each GIT and PATH section replaced,
	// at its place, by a stand-in PATH section.
	Lock []byte
	// Gemspecs are the stand-in gems by their path in the job, one for each
	// gem of each GIT and PATH section.
	Gemspecs map[string][]byte
	// Stubs are the original sections by their number.
	Stubs []bundlerStub
}

// bundlerQuote writes s as a Ruby string literal in single quotes. Only a
// string that is entirely of the form re may be written, and none of those
// forms holds a quote or a backslash, so nothing is escaped: a value of
// another form is refused.
func bundlerQuote(what string, re *regexp.Regexp, s string) (string, error) {
	if !re.MatchString(s) {
		return "", unsupported(ReasonDependencyFileUnusable, "the %s %q is not of the form a generated Gemfile may hold", what, clip(s, 60))
	}
	return "'" + s + "'", nil
}

var bundlerVersionRE = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)

func quoteGemName(s string) (string, error) { return bundlerQuote("gem name", gemNameRE, s) }

func quoteGemReq(s string) (string, error) {
	if len(s) > maxGemVersionLen+4 {
		return "", unsupported(ReasonDependencyFileUnusable, "the requirement %q is too long", clip(s, 60))
	}
	return bundlerQuote("requirement", gemReqRE, s)
}

func quoteGemVersion(s string) (string, error) {
	if len(s) > maxGemVersionLen {
		return "", unsupported(ReasonDependencyFileUnusable, "the version %q is too long", clip(s, 60))
	}
	return bundlerQuote("version", bundlerVersionRE, s)
}

// gemfileLine writes one gem line: the gem, its requirements and the options
// that follow them.
func gemfileLine(name string, reqs []string, options ...string) (string, error) {
	parts := make([]string, 0, 1+len(reqs)+len(options))
	n, err := quoteGemName(name)
	if err != nil {
		return "", err
	}
	parts = append(parts, n)
	for _, r := range reqs {
		q, err := quoteGemReq(r)
		if err != nil {
			return "", err
		}
		parts = append(parts, q)
	}
	parts = append(parts, options...)
	return "gem " + strings.Join(parts, ", ") + "\n", nil
}

// bundlerGemfile writes the Gemfile of the lockfile: a gem line for each line
// of DEPENDENCIES, in its order. pins holds the version each pinned gem is
// held to by name; a pinned gem that DEPENDENCIES lists has the requirement
// "= <version>" added to its line, and one it does not list has a line of its
// own after the others.
func bundlerGemfile(l *bundlerLock, pins []bundlerTarget) ([]byte, error) {
	var b strings.Builder
	b.WriteString("source 'https://rubygems.org'\n")
	if l.RubyVersion != "" {
		v, err := quoteGemVersion(l.RubyVersion)
		if err != nil {
			return nil, err
		}
		b.WriteString("ruby " + v + "\n")
	}
	pinned := map[string]string{}
	for _, p := range pins {
		if _, dup := pinned[p.Name]; dup {
			return nil, unsupported(ReasonUpdateInputInvalid, "%s is pinned twice", p.Name)
		}
		pinned[p.Name] = p.To
	}
	missing := map[string]bool{}
	for _, n := range l.MissingFromSpecs {
		missing[n] = true
	}
	listed := map[string]bool{}
	for _, d := range l.Dependencies {
		listed[d.Name] = true
		reqs := d.Reqs
		if to, ok := pinned[d.Name]; ok {
			reqs = append(append([]string(nil), reqs...), "= "+to)
		}
		var options []string
		switch o, inSource := l.owner[d.Name]; {
		case d.Bang:
			if !inSource || o < 0 {
				return nil, unsupported(ReasonDependencyFileUnusable, "%s is marked with ! but no git or path section lists it", d.Name)
			}
			q, err := bundlerQuote("path", bundlerStubRemoteRE, worker.BundlerStubsDir+"/"+strconv.Itoa(o))
			if err != nil {
				return nil, err
			}
			options = append(options, "path: "+q)
		case missing[d.Name]:
			options = append(options, "platforms: [:windows, :jruby]")
		}
		line, err := gemfileLine(d.Name, reqs, options...)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	extra := make([]string, 0, len(pins))
	for _, p := range pins {
		if !listed[p.Name] {
			extra = append(extra, p.Name)
		}
	}
	sort.Strings(extra)
	for _, n := range extra {
		line, err := gemfileLine(n, []string{"= " + pinned[n]})
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	return []byte(b.String()), nil
}

// bundlerSpecBlocks are the gem blocks of a source section, each the gem's
// line with its dependency lines, as written.
func bundlerSpecBlocks(src *bundlerSource) []string {
	out := make([]string, len(src.Specs))
	for i, sp := range src.Specs {
		out[i] = strings.Join(sp.Lines, "\n")
	}
	return out
}

// stubGemspec writes the stand-in for a gem of a GIT or PATH section: a gem of
// no files that declares what the lockfile says it depends on.
func stubGemspec(sp bundlerSpec) ([]byte, error) {
	name, err := quoteGemName(sp.Name)
	if err != nil {
		return nil, err
	}
	version, err := quoteGemVersion(sp.Version)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("Gem::Specification.new do |s|\n")
	b.WriteString("  s.name = " + name + "\n")
	b.WriteString("  s.version = " + version + "\n")
	b.WriteString("  s.summary = 'stand-in'\n")
	b.WriteString("  s.authors = ['stand-in']\n")
	b.WriteString("  s.files = []\n")
	for _, d := range sp.Deps {
		dn, err := quoteGemName(d.Name)
		if err != nil {
			return nil, err
		}
		parts := []string{dn}
		for _, r := range d.Reqs {
			q, err := quoteGemReq(r)
			if err != nil {
				return nil, err
			}
			parts = append(parts, q)
		}
		b.WriteString("  s.add_runtime_dependency " + strings.Join(parts, ", ") + "\n")
	}
	b.WriteString("end\n")
	return []byte(b.String()), nil
}

// stubSectionText is the PATH section that stands for the section number k of
// the original, with the original's gem lines.
func stubSectionText(k int, src *bundlerSource) string {
	var b strings.Builder
	b.WriteString("PATH\n  remote: " + worker.BundlerStubsDir + "/" + strconv.Itoa(k) + "\n  specs:\n")
	for _, sp := range src.Specs {
		for _, line := range sp.Lines {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// buildBundlerInputs makes the files of a job that takes the targets to their
// versions: the Gemfile, the Gemfile with the pins, the lockfile with stand-in
// sections and the stand-in gems. A value that is not of the forms the lock
// parser reads is refused, never escaped.
func buildBundlerInputs(l *bundlerLock, targets []bundlerTarget) (*bundlerInputs, error) {
	in := &bundlerInputs{Gemspecs: map[string][]byte{}}
	var err error
	if in.Gemfile, err = bundlerGemfile(l, nil); err != nil {
		return nil, err
	}
	if in.GemfilePin, err = bundlerGemfile(l, targets); err != nil {
		return nil, err
	}
	stubAt := map[int]int{}
	for k, src := range l.Sources {
		stubAt[src.Section] = k
		in.Stubs = append(in.Stubs, bundlerStub{Original: l.Sections[src.Section].Raw, Specs: bundlerSpecBlocks(src)})
		for _, sp := range src.Specs {
			spec, err := stubGemspec(sp)
			if err != nil {
				return nil, err
			}
			in.Gemspecs[worker.BundlerStubsDir+"/"+strconv.Itoa(k)+"/"+sp.Name+".gemspec"] = spec
		}
	}
	raws := make([]string, len(l.Sections))
	for i, sec := range l.Sections {
		raws[i] = sec.Raw
		if k, ok := stubAt[i]; ok {
			raws[i] = stubSectionText(k, l.Sources[k])
		}
	}
	in.Lock = []byte(strings.Join(raws, "\n"))
	return in, nil
}

// files lists the files of the job by their path with the role of each.
func (in *bundlerInputs) files() []cargoFile {
	out := []cargoFile{
		{path: bundlerLockName, role: worker.RoleLockfile, content: in.Lock},
		{path: bundlerGemfileName, role: worker.RoleGemfile, content: in.Gemfile},
		{path: bundlerGemfilePinName, role: worker.RoleGemfilePin, content: in.GemfilePin},
	}
	paths := make([]string, 0, len(in.Gemspecs))
	for p := range in.Gemspecs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		out = append(out, cargoFile{path: p, role: worker.RoleStubGemspec, content: in.Gemspecs[p]})
	}
	return out
}

// restore puts the original GIT and PATH sections back into the lockfile a job
// returned. The result's stand-in sections are matched to the input's by their
// number: every number once, none missing or added, each with the gem blocks
// the input had (their order is free, Bundler sorts them). Any other source
// section is refused. The original sections then take the places the stand-ins
// held, in the order of the original, and the text of the restored lockfile is
// returned.
func (in *bundlerInputs) restore(res *bundlerLock) (string, error) {
	seen := make([]bool, len(in.Stubs))
	var slots []int
	for _, src := range res.Sources {
		if src.Kind != "PATH" {
			return "", fmt.Errorf("the lockfile has a %s section, and only the stand-in sections were given", src.Kind)
		}
		m := bundlerStubRemoteRE.FindStringSubmatch(src.Remote)
		if m == nil || len(src.Header) != 1 {
			return "", fmt.Errorf("the lockfile has the section of %q, which is no stand-in section", clip(strings.Join(src.Header, " "), 80))
		}
		k, _ := strconv.Atoi(m[1])
		switch {
		case k >= len(in.Stubs):
			return "", fmt.Errorf("the lockfile has the stand-in section %d, and only %d were given", k, len(in.Stubs))
		case seen[k]:
			return "", fmt.Errorf("the lockfile has the stand-in section %d twice", k)
		}
		seen[k] = true
		got, want := bundlerSpecBlocks(src), append([]string(nil), in.Stubs[k].Specs...)
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
			return "", fmt.Errorf("the stand-in section %d does not hold the gems it was given", k)
		}
		slots = append(slots, src.Section)
	}
	for k, ok := range seen {
		if !ok {
			return "", fmt.Errorf("the lockfile lacks the stand-in section %d", k)
		}
	}
	raws := make([]string, len(res.Sections))
	for i, sec := range res.Sections {
		raws[i] = sec.Raw
	}
	for n, slot := range slots {
		raws[slot] = in.Stubs[n].Original
	}
	return strings.Join(raws, "\n"), nil
}
