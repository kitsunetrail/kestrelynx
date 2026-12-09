package remediation

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// Bounds of the reading of one container's start settings: the length of one
// argument or script, the words and bytes a script may come to once its
// variables are replaced, and the paths looked up for one container.
const (
	maxStartupArg      = 4096
	maxStartupWords    = 256
	maxStartupExpanded = 64 << 10
	maxStartupResolves = 100000
)

// startupWordsRE is a script handed to a shell in the one form that is read:
// words of plain characters separated by single spaces. A word may be a
// variable alone, "$NAME" or "${NAME}".
var (
	startupScriptRE = regexp.MustCompile(`^(?:[A-Za-z0-9_./:=@%+,-]+|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})(?: (?:[A-Za-z0-9_./:=@%+,-]+|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\}))*$`)
	startupValueRE  = regexp.MustCompile(`^[A-Za-z0-9_./:=@%+,-]+(?: [A-Za-z0-9_./:=@%+,-]+)*$`)
)

func isPathChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '.' || c == '/' || c == '@' || c == '%' || c == '+' || c == '-'
}

// startupReader follows the start settings of the containers of one image to
// the files they name.
type startupReader struct {
	files RemovalFiles
	// owner maps a path the image's packages record, without a leading
	// slash, to every package that records it, each once.
	owner map[string][]string
	kept  map[string]bool
	tries int
	// bases are the directories a name that is not absolute is taken from:
	// the working directory, and every directory an argument names (a
	// wrapper or the program may change to it before it reads a file).
	bases []string
}

// maxStartupBases bounds the directories the arguments of one command line
// may name.
const maxStartupBases = 8

// parts returns an argument and every run of path characters in it: what
// follows an option's sign, or stands between other signs.
func argParts(arg string) []string {
	out := []string{arg}
	start := -1
	for i := 0; i <= len(arg); i++ {
		if i < len(arg) && isPathChar(arg[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && !(start == 0 && i == len(arg)) {
			out = append(out, arg[start:i])
		}
		start = -1
	}
	return out
}

// setBases finds the directories the arguments name. It reports false when
// there are more than are followed.
func (s *startupReader) setBases(argv []string, workdir string) bool {
	s.bases = []string{strings.TrimSuffix(path.Clean(workdir), "/")}
	// names are the argument parts and everything each ends in: a directory
	// may follow an option's letter without a sign between them.
	var names []string
	for _, a := range argv {
		if len(a) > maxStartupArg || strings.Contains(a, "..") {
			return false
		}
		for _, part := range argParts(a) {
			for i := 0; i < len(part); i++ {
				names = append(names, part[i:])
			}
		}
	}
	// A name that is not absolute is taken from every base found so far, the
	// ones the arguments name included: a command line may change the
	// directory more than once, each time from where it then is. This goes
	// on until no name gives a new directory.
	for grown := true; grown; {
		grown = false
		for _, name := range names {
			from := s.bases
			if strings.HasPrefix(name, "/") {
				from = []string{""}
			}
			for _, at := range from {
				s.tries++
				if s.tries > maxStartupResolves {
					return false
				}
				// The root is a directory of every image; a base is written
				// without its closing slash, the root as the empty string.
				base := strings.TrimSuffix(path.Clean(at+"/"+name), "/")
				if containsString(s.bases, base) {
					continue
				}
				if base != "" {
					if _, _, kind, ok := s.files.Resolve(strings.TrimPrefix(base, "/")); !ok || kind != apkremoval.FileDir {
						continue
					}
				}
				if len(s.bases) > maxStartupBases {
					return false
				}
				s.bases = append(s.bases, base)
				grown = true
			}
		}
	}
	return true
}

// climbs reports whether a path has a ".." element. Such a path is not
// followed: what it names depends on the links before the element, which
// cleaning the path as text would skip.
func climbs(p string) bool {
	for _, e := range strings.Split(p, "/") {
		if e == ".." {
			return true
		}
	}
	return false
}

// keepPath records the owners of what a path names: the file it arrives at
// and every link on the way. It reports whether the path names a file.
func (s *startupReader) keepPath(p string) bool {
	s.tries++
	if s.tries > maxStartupResolves || climbs(p) {
		return false
	}
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		return false
	}
	final, links, kind, ok := s.files.Resolve(p)
	if !ok || kind != apkremoval.FileRegular {
		return false
	}
	for _, l := range append(links, final, p) {
		for _, o := range s.owner[l] {
			s.kept[o] = true
		}
	}
	return true
}

// keepArg records the owners of every file an argument names: as a whole, or
// in a part of it that follows an option or a sign. A name that is not
// absolute is taken from each of the bases.
func (s *startupReader) keepArg(arg, workdir string, searchPath []string) bool {
	// ".." anywhere in an argument may be a path through a parent directory,
	// also after an option's sign; such a path is not followed.
	if len(arg) > maxStartupArg || strings.Contains(arg, "..") {
		return false
	}
	for _, part := range argParts(arg) {
		for i := 0; i < len(part) && s.tries <= maxStartupResolves; i++ {
			cand := part[i:]
			if strings.HasPrefix(cand, "/") {
				s.keepPath(cand)
				continue
			}
			for _, base := range s.bases {
				s.keepPath(base + "/" + cand)
			}
		}
		// A word without a directory may be a program a wrapper starts, or a
		// script a shell looks up: every file of that name on PATH is kept.
		if !strings.Contains(part, "/") {
			s.command(part, workdir, searchPath)
		}
	}
	return s.tries <= maxStartupResolves
}

// command resolves the program of a command line: by its path, or through
// PATH. It reports whether it found it. Every file of that name on PATH is
// kept, not the first alone: which of them is run depends on permissions this
// reading does not see. An element of PATH that is not absolute is taken from
// the working directory, as a program started there would take it.
func (s *startupReader) command(name, workdir string, searchPath []string) bool {
	switch {
	case name == "" || climbs(name):
		return false
	case strings.HasPrefix(name, "/"):
		return s.keepPath(name)
	case strings.Contains(name, "/"):
		return s.keepPath(workdir + "/" + name)
	}
	found := false
	for _, dir := range searchPath {
		switch {
		case climbs(dir) || s.tries > maxStartupResolves:
			return false
		case dir == "":
			dir = workdir
		case !strings.HasPrefix(dir, "/"):
			dir = workdir + "/" + dir
		}
		if s.keepPath(dir + "/" + name) {
			found = true
		}
	}
	return found
}

// isShell reports whether a program is a shell by its name.
func isShell(program string) bool {
	switch path.Base(program) {
	case "sh", "ash", "bash", "dash":
		return true
	}
	return false
}

// shellScript reads a command line whose program is a shell. script is the
// script it is handed in the one form that is read, "<shell> -c <script>".
// ok is false for any other command line that gives the shell an option, or
// more than the script: what such a shell runs is not followed. A shell given
// no option runs the file its first argument names, which is read like any
// argument.
func shellScript(argv []string) (script string, handed, ok bool) {
	if !isShell(argv[0]) {
		return "", false, true
	}
	if len(argv) == 3 && argv[1] == "-c" {
		return argv[2], true, true
	}
	for _, a := range argv[1:] {
		if strings.HasPrefix(a, "-") {
			return "", false, false
		}
	}
	return "", false, true
}

// commandLine reads one command line of a container. A script handed to a
// shell is read only in the form startupScriptRE describes, its variables
// replaced by what the container's environment sets them to.
func (s *startupReader) commandLine(argv []string, workdir string, env map[string]string, searchPath []string) bool {
	if len(argv) == 0 {
		return true
	}
	if !s.command(argv[0], workdir, searchPath) {
		return false
	}
	// busybox started as its shell applet is the shell.
	line := argv
	if path.Base(argv[0]) == "busybox" && len(argv) > 1 && isShell(argv[1]) {
		line = argv[1:]
	}
	script, handed, ok := shellScript(line)
	if !ok {
		return false
	}
	if handed {
		if len(script) > maxStartupArg || !startupScriptRE.MatchString(script) {
			return false
		}
		var words []string
		size := 0
		for _, w := range strings.Split(script, " ") {
			if !strings.HasPrefix(w, "$") {
				words = append(words, w)
				size += len(w)
			} else {
				val, set := env[strings.Trim(w, "${}")]
				if !set || len(val) > maxStartupArg || !startupValueRE.MatchString(val) {
					return false
				}
				words = append(words, strings.Split(val, " ")...)
				size += len(val)
			}
			if len(words) > maxStartupWords || size > maxStartupExpanded {
				return false
			}
		}
		for _, w := range words {
			if w == "cd" || isShell(w) {
				return false
			}
		}
		// "exec" in front only replaces the shell with the program.
		if len(words) > 1 && words[0] == "exec" {
			words = words[1:]
		}
		argv = words
		if !s.command(argv[0], workdir, searchPath) {
			return false
		}
	}
	// A shell named after the program is started by a wrapper (env, an init)
	// whose own arguments are not read: what that shell runs is not followed.
	for _, a := range argv[1:] {
		if isShell(a) && !(a == argv[1] && path.Base(argv[0]) == "busybox") {
			return false
		}
	}
	if !s.setBases(argv, workdir) {
		return false
	}
	for _, a := range argv {
		if !s.keepArg(a, workdir, searchPath) {
			return false
		}
	}
	return s.tries <= maxStartupResolves
}

// shellStartupVars are the variables that name a file a shell reads when it
// starts: bash when it is not interactive, and sh and the shells that follow
// it when they are.
var shellStartupVars = []string{"BASH_ENV", "ENV"}

// startupOwners returns the packages that hold a file the containers' start
// settings name, which a removal must leave alone whatever was observed: a
// script a shell reads is never seen executing. ok is false when a setting
// cannot be followed to the files it names.
func startupOwners(db *apkremoval.DB, files RemovalFiles, containers []RemovalContainer) (kept map[string]bool, ok bool) {
	s := &startupReader{files: files, owner: map[string][]string{}, kept: map[string]bool{}}
	// A file is owned under the path its package records and under the path
	// that arrives at: a start setting may name it through other directories
	// than the record does.
	for _, p := range db.Packages {
		seen := map[string]bool{}
		own := func(key string) {
			if !seen[key] {
				seen[key] = true
				s.owner[key] = append(s.owner[key], p.Name)
			}
		}
		for _, f := range p.Files {
			own(f.Path)
			if final, _, _, ok := files.Resolve(f.Path); ok {
				own(final)
			}
		}
	}
	for _, c := range containers {
		if c.Excluded {
			continue
		}
		if c.StartOversize {
			return nil, false
		}
		s.tries = 0
		env := map[string]string{}
		for _, e := range c.Env {
			if k, v, has := strings.Cut(e, "="); has {
				env[k] = v
			}
		}
		pathVar, set := env["PATH"]
		if !set || pathVar == "" {
			return nil, false
		}
		// A shell reads the file one of these names before it runs
		// anything, without the file being named on any command line. A
		// container that sets one, has one whose value is not known, or may
		// have one without it showing here, is not followed.
		for _, name := range shellStartupVars {
			value, set := env[name]
			if value != "" || slices.Contains(c.EnvUnknown, name) || (c.EnvOpen && !set) {
				return nil, false
			}
		}
		searchPath := strings.Split(pathVar, ":")
		workdir := c.WorkingDir
		if workdir == "" {
			workdir = "/"
		}
		if !strings.HasPrefix(workdir, "/") || climbs(workdir) {
			return nil, false
		}
		// A search path that goes through a parent directory is not followed,
		// so no program or script looked up on it is.
		for _, dir := range searchPath {
			if climbs(dir) {
				return nil, false
			}
		}
		main := append(append([]string(nil), c.Entrypoint...), c.Cmd...)
		if !s.commandLine(main, workdir, env, searchPath) {
			return nil, false
		}
		if len(c.Healthcheck) > 0 {
			switch c.Healthcheck[0] {
			case "NONE":
			case "CMD":
				if !s.commandLine(c.Healthcheck[1:], workdir, env, searchPath) {
					return nil, false
				}
			case "CMD-SHELL":
				if len(c.Healthcheck) != 2 || !s.commandLine([]string{"/bin/sh", "-c", c.Healthcheck[1]}, workdir, env, searchPath) {
					return nil, false
				}
			default:
				return nil, false
			}
		}
		for _, line := range c.Execs {
			if !s.commandLine(line, workdir, env, searchPath) {
				return nil, false
			}
		}
	}
	return s.kept, true
}
