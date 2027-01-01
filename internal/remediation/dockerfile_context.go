package remediation

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
)

// maxContextSources bounds the paths DockerfileContextSources lists.
const maxContextSources = 256

// DockerfileContextSources lists the paths that the instructions of a
// Dockerfile take from the build context: the sources of COPY and ADD and the
// bind mounts of RUN, those of another stage or image left out. They are
// cleaned and relative to the context, "." for all of it, and may be patterns
// as path.Match reads them. ok is false when the file, or one of the paths,
// cannot be read as it is written: the build may then take any file.
func DockerfileContextSources(content []byte) (sources []string, ok bool) {
	d, prob := ParseDockerfile(content)
	if prob != nil || d.HasEscape || d.openContinuation || d.Syntax != "" && !IsOfficialDockerfileFrontend(d.Syntax) {
		return nil, false
	}
	seen := map[string]bool{}
	for _, in := range d.instrs {
		var taken []string
		switch in.keyword {
		case "COPY", "ADD":
			taken, ok = copiedPaths(in.keyword, in.args)
		case "RUN":
			taken, ok = boundPaths(in.args)
		default:
			continue
		}
		if !ok {
			return nil, false
		}
		for _, p := range taken {
			// A path is one of the context, however it is written: one that
			// climbs out of it starts at its root again.
			p = strings.TrimPrefix(path.Clean("/"+p), "/")
			if p == "" {
				p = "."
			}
			if _, err := path.Match(p, ""); err != nil || strings.Contains(p, "**") {
				return nil, false
			}
			if !seen[p] {
				seen[p] = true
				sources = append(sources, p)
			}
		}
		if len(sources) > maxContextSources {
			return nil, false
		}
	}
	return sources, true
}

// MavenModules lists the modules of a pom.xml, those of its profiles left out.
func MavenModules(content []byte) ([]string, error) {
	pom, err := parseMavenPOM(content)
	if err != nil {
		return nil, err
	}
	return pom.Modules, nil
}

// DockerfileRuns reports whether a Dockerfile that can be read has a RUN.
func DockerfileRuns(content []byte) bool {
	d, prob := ParseDockerfile(content)
	return prob == nil && slices.ContainsFunc(d.instrs, func(in dockerInstr) bool { return in.keyword == "RUN" })
}

// leadingFlags splits the flags an instruction starts with from the rest.
// ok is false when one is written with quotes, escapes or a variable.
func leadingFlags(args string) (flags [][2]string, rest string, ok bool) {
	rest = strings.TrimLeft(args, " \t")
	for strings.HasPrefix(rest, "--") {
		end := strings.IndexAny(rest, " \t")
		if end < 0 {
			end = len(rest)
		}
		w := rest[:end]
		name, val, _ := strings.Cut(w[2:], "=")
		name = strings.ToLower(name)
		// The owner and the mode of the files say nothing of which they are, and
		// what stands behind --from is not of the context.
		if strings.ContainsAny(w, "\"'\\") || strings.Contains(w, "$") && name != "chown" && name != "chmod" && name != "from" {
			return nil, "", false
		}
		flags = append(flags, [2]string{name, val})
		rest = strings.TrimLeft(rest[end:], " \t")
	}
	return flags, rest, true
}

// copiedPaths reads the sources of a COPY or an ADD.
func copiedPaths(keyword, args string) (paths []string, ok bool) {
	flags, rest, ok := leadingFlags(args)
	if !ok {
		return nil, false
	}
	for _, f := range flags {
		if f[0] == "from" {
			return nil, true
		}
	}
	for _, f := range flags {
		switch f[0] {
		case "chown", "chmod", "link", "parents", "checksum", "keep-git-dir", "unpack":
		default:
			// --exclude leaves files out, and one that is not known may do
			// anything.
			return nil, false
		}
	}
	add := keyword == "ADD"
	var words []string
	if isJSONArgs([]byte(rest)) {
		if json.Unmarshal([]byte(rest), &words) != nil {
			return nil, false
		}
	} else {
		for _, w := range shellWords(rest) {
			plain := unquoteShellWord(w)
			if strings.ContainsAny(plain, "\"'\\") {
				return nil, false
			}
			words = append(words, plain)
		}
	}
	if len(words) < 2 {
		return nil, false
	}
	for _, w := range words[:len(words)-1] {
		l := strings.ToLower(w)
		switch {
		case strings.HasPrefix(w, "<<"):
			// The text of a here-document.
		case add && (strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")):
		case strings.Contains(w, "$"), add && (strings.Contains(l, "://") || strings.HasPrefix(l, "git@")):
			return nil, false
		default:
			paths = append(paths, w)
		}
	}
	return paths, true
}

// boundPaths reads the sources of the bind mounts of a RUN.
func boundPaths(args string) (paths []string, ok bool) {
	flags, _, ok := leadingFlags(args)
	if !ok {
		return nil, false
	}
	for _, f := range flags {
		if f[0] != "mount" {
			continue
		}
		kind, source, from := "bind", ".", false
		for _, attr := range strings.Split(f[1], ",") {
			k, v, _ := strings.Cut(attr, "=")
			switch strings.ToLower(k) {
			case "type":
				kind = strings.ToLower(v)
			case "source", "src":
				source = v
			case "from":
				from = true
			}
		}
		if kind == "bind" && !from {
			paths = append(paths, source)
		}
	}
	return paths, true
}
