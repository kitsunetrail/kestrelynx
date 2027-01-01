package automap

import (
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ComposeFile is what is kept of a Compose file: its services, with what
// tells which image each runs and where it is built from. No environment and
// no other value of the file is kept.
type ComposeFile struct {
	// Services are the services that write an image or a build, or that cannot
	// be read as written, in the order of their names. They are kept as a
	// list: decoded, it takes about what its text does, whatever the number of
	// services and files.
	Services []ComposeService `json:"services,omitempty"`
	// Unclear is set when the services of the file cannot all be told: it is
	// not YAML to its end, holds more than is kept of one, takes in other
	// files, or its services cannot be read as written. Nothing else is kept
	// of it then.
	Unclear bool `json:"unclear,omitempty"`
}

// ComposeService is one service of a Compose file.
type ComposeService struct {
	Name string `json:"name"`
	// Image is the name of the service's image, without tag and in lower
	// case; "" when the service names none.
	Image string `json:"image,omitempty"`
	// Build is set when the service is built from files of the repository.
	Build *ComposeBuild `json:"build,omitempty"`
	// BuildUnread is set when the service writes a build that is not from
	// files of the repository that the file names as they are. Build is nil
	// then.
	BuildUnread bool `json:"build_unread,omitempty"`
	// Sourced is set when the service writes an image or a build. A file
	// that only adds settings to a service of another file does neither.
	Sourced bool `json:"sourced,omitempty"`
	// Unclear is set when which image the service runs cannot be told from
	// what it writes: it is not a mapping written where it stands, it takes
	// its settings from another service, or its image is no name as it is
	// written (a variable). Nothing else is kept of it then.
	Unclear bool `json:"unclear,omitempty"`
}

// ComposeBuild is the build of a service. Context and Dockerfile are as the
// file writes them: the context from the directory of the Compose file, the
// Dockerfile from the context.
type ComposeBuild struct {
	Context    string `json:"context,omitempty"`
	Dockerfile string `json:"dockerfile,omitempty"`
	Target     string `json:"target,omitempty"`
}

const (
	// maxComposeBytes bounds a Compose file that is parsed and
	// maxComposeServices the services kept of one.
	maxComposeBytes    = 1 << 20
	maxComposeServices = 512
)

// serviceNameRE is the name of a service. Compose takes no other, and no
// container of one with a longer name is told by it.
var serviceNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// ParseCompose reads the services of a Compose file. A YAML file without a
// services mapping is not one.
func ParseCompose(content []byte) (json.RawMessage, error) {
	f, err := parseCompose(content)
	if err != nil {
		return nil, err
	}
	return json.Marshal(f)
}

func parseCompose(content []byte) (ComposeFile, error) {
	if len(content) > maxComposeBytes {
		return ComposeFile{Unclear: true}, nil
	}
	doc, more, err := single(content)
	if err != nil {
		return ComposeFile{Unclear: true}, nil
	}
	if doc == nil {
		return ComposeFile{}, errors.New("the file has no services")
	}
	// Several documents are merged into one project, and a root that is not
	// read may hold the services.
	r := &reader{unclear: more}
	root := r.object(doc)
	if _, has := root["include"]; has {
		r.unclear = true
	}
	services, st := object(root["services"])
	if st == absent && !r.unclear {
		return ComposeFile{}, errors.New("the file has no services")
	}
	r.seen(st)
	var out ComposeFile
	for _, name := range sortedKeys(services) {
		if !serviceNameRE.MatchString(name) {
			continue
		}
		svc := composeService(services[name])
		if !svc.Sourced && !svc.Unclear {
			continue
		}
		if len(out.Services) >= maxComposeServices {
			r.unclear = true
			break
		}
		svc.Name = name
		out.Services = append(out.Services, svc)
	}
	if r.unclear {
		return ComposeFile{Unclear: true}, nil
	}
	return out, nil
}

// service returns the service of the given name; false when the file writes
// none, or one without an image and a build.
func (f *ComposeFile) service(name string) (ComposeService, bool) {
	i, ok := sort.Find(len(f.Services), func(i int) int { return strings.Compare(name, f.Services[i].Name) })
	if !ok {
		return ComposeService{}, false
	}
	return f.Services[i], true
}

// composeService reads what a service runs.
func composeService(n *yaml.Node) ComposeService {
	r := &reader{}
	svc := r.object(n)
	if _, has := svc["extends"]; has {
		r.unclear = true
	}
	var s ComposeService
	if n, has := svc["image"]; has {
		v, ok := r.text(n)
		name, named := "", false
		if ok && !strings.ContainsAny(v, reserved) {
			name, named = composeImageName(v)
		}
		if !named {
			r.unclear = true
		}
		s.Sourced, s.Image = true, name
	}
	if n, has := svc["build"]; has {
		b, ok := composeBuild(n)
		if !ok {
			b = nil
		}
		s.Sourced, s.Build, s.BuildUnread = true, b, !ok
	}
	if r.unclear {
		return ComposeService{Unclear: true}
	}
	return s
}

// maxImageBytes bounds the image of a service that is written with a
// variable.
const maxImageBytes = 2 * maxPathBytes

// composeImageName reads the name of the image a service writes. What a
// variable stands for is not known, so with variables the name is known only
// when what is written before the first of them already ends it: with the @
// of a digest, or with the colon of a tag, which no slash follows. Every
// variable then stands in the tag or the digest, and what is written beside
// the variables has to be written as those two are.
func composeImageName(v string) (string, bool) {
	if !strings.Contains(v, "$") {
		return imageName(v)
	}
	if len(v) > maxImageBytes {
		return "", false
	}
	// A text for when a variable is set is there or it is not: the image is
	// read with all of them, then with none.
	for _, set := range []bool{true, false} {
		ref, first, ok := composeImage(v, set)
		if !ok {
			return "", false
		}
		if before := ref[:first]; !strings.Contains(before, "@") && strings.LastIndexByte(before, ':') <= strings.LastIndexByte(before, '/') {
			return "", false
		}
		if name, ok := imageName(ref); ok {
			return name, true
		}
	}
	return "", false
}

// composeImage writes v with opaque for each of its variables, as Compose
// reads them, and returns where the first of them stands, the end of ref when
// there is none. A variable with a text for when it is set (:+, +) stands for
// that text or for nothing: it is written as the text with set, and left out
// without. ok is false when a part of v is not written as a variable that is
// read, when a slash is written after the first variable, or when a variable
// with a text for when it is set stands after an @.
func composeImage(v string, set bool) (ref string, first int, ok bool) {
	var b strings.Builder
	first = -1
	for i := 0; i < len(v); {
		switch {
		case v[i] != '$':
			if v[i] == '/' && first >= 0 {
				return "", 0, false
			}
			b.WriteByte(v[i])
			i++
		case strings.HasPrefix(v[i:], "$$"):
			b.WriteByte('$')
			i += 2
		default:
			n, text, alone, ok := variable(v[i:])
			if !ok {
				return "", 0, false
			}
			if first < 0 {
				first = b.Len()
			}
			switch {
			case !alone:
				b.WriteString(opaque)
			case strings.Contains(b.String(), "@"):
				// A digest is not put together from parts.
				return "", 0, false
			case set:
				b.WriteString(text)
			}
			i += n
		}
	}
	if first < 0 {
		first = b.Len()
	}
	return b.String(), first, true
}

// defaultDigestRE is a digest at the end of the text for an unset variable.
var defaultDigestRE = regexp.MustCompile(`(?:^|@)sha256:[0-9a-f]{64}$`)

// variable reads the variable s starts with, n bytes long: $NAME, ${NAME}, or
// ${NAME} with a text for when it is unset (:-, -) or set (:+, +), or with
// the text of an error (:?, ?). It stands for any value the variable is set
// to, except with a text for when it is set: alone is then true, and it
// stands for text, in which opaque stands for each variable, or for nothing.
// ok is false when s starts with none of them, or when a text that may stand
// there is not written as a tag or a digest is. The text of an error is no
// part of what the variable becomes.
func variable(s string) (n int, text string, alone, ok bool) {
	if !strings.HasPrefix(s, "${") {
		n := variableName(s[1:])
		return 1 + n, "", false, n > 0
	}
	end := closingBrace(s, 2)
	if end < 0 {
		return 0, "", false, false
	}
	in := s[2:end]
	name := variableName(in)
	if name == 0 {
		return 0, "", false, false
	}
	switch rest := strings.TrimPrefix(in[name:], ":"); {
	case in[name:] == "", strings.HasPrefix(rest, "?"):
	case strings.HasPrefix(rest, "-"):
		if _, ok := tagText(defaultDigestRE.ReplaceAllString(rest[1:], "")); !ok {
			return 0, "", false, false
		}
	case strings.HasPrefix(rest, "+"):
		if text, ok = endText(rest[1:]); !ok {
			return 0, "", false, false
		}
		alone = true
	default:
		return 0, "", false, false
	}
	return end + 1, text, alone, true
}

// endText writes s, the text for when a variable is set, with opaque for each
// of its variables: a part of a tag, and after an @ a digest, as in
// ${DIGEST:+@${DIGEST}}.
func endText(s string) (text string, ok bool) {
	tag, digest, pinned := strings.Cut(s, "@")
	if text, ok = tagText(tag); !ok || !pinned {
		return text, ok
	}
	algorithm := ""
	if strings.HasPrefix(digest, "sha256:") {
		algorithm, digest = "sha256:", digest[len("sha256:"):]
	}
	if digest, ok = tagText(digest); !ok || !digestShape(algorithm+digest) {
		return "", false
	}
	return text + "@" + algorithm + digest, true
}

// tagText writes s, a text that may stand in for a variable, with opaque for
// each of its variables. ok is false unless the rest of it is written of the
// characters of a tag.
func tagText(s string) (text string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '$':
			n, _, _, ok := variable(s[i:])
			if !ok {
				return "", false
			}
			b.WriteString(opaque)
			i += n
		case c == '_' || c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			b.WriteByte(c)
			i++
		default:
			return "", false
		}
	}
	return b.String(), true
}

// closingBrace returns where the brace that closes a variable opened before
// from stands in s, past the variables written inside it; -1 when there is
// none.
func closingBrace(s string, from int) int {
	depth := 0
	for i := from; i < len(s); i++ {
		switch {
		case strings.HasPrefix(s[i:], "${"):
			depth++
			i++
		case s[i] == '}' && depth == 0:
			return i
		case s[i] == '}':
			depth--
		}
	}
	return -1
}

// variableName returns the length of the name of a variable s starts with.
func variableName(s string) int {
	n := 0
	for n < len(s) && (s[n] == '_' || s[n] >= 'a' && s[n] <= 'z' || s[n] >= 'A' && s[n] <= 'Z' || n > 0 && s[n] >= '0' && s[n] <= '9') {
		n++
	}
	return n
}

// composeBuild reads the build of a service: a context alone, or a mapping.
// ok is false when the build is not from files of the repository that are
// named as they are: a place of it is not written where it stands, or holds a
// variable, a remote context, or a Dockerfile written into the file.
func composeBuild(n *yaml.Node) (*ComposeBuild, bool) {
	if v, st := text(n); st == plain {
		p, ok := repoPathAllowingParent(v)
		return &ComposeBuild{Context: p}, ok
	}
	r := &reader{}
	m := r.object(n)
	if m == nil || m["dockerfile_inline"] != nil || m["additional_contexts"] != nil {
		return nil, false
	}
	b := &ComposeBuild{Context: "."}
	for _, f := range []struct {
		key string
		set func(string) bool
	}{
		{"context", func(v string) (ok bool) { b.Context, ok = repoPathAllowingParent(v); return ok }},
		{"dockerfile", func(v string) (ok bool) { b.Dockerfile, ok = repoPathAllowingParent(v); return ok }},
		{"target", func(v string) bool { b.Target = v; return stageName(v) }},
	} {
		n, has := m[f.key]
		if !has {
			continue
		}
		if v, ok := r.text(n); !ok || !f.set(v) {
			return nil, false
		}
	}
	return b, !r.unclear
}

// repoPathAllowingParent cleans a relative path that a file writes for a
// build. It may climb out of the directory it is written from; whether it
// stays in the repository shows when it is joined to that directory. It
// refuses what is no such path as it is written: a variable, an expression, a
// template, an address of a repository, an absolute path.
func repoPathAllowingParent(v string) (string, bool) {
	// What is kept is the cleaned path, which is held to the same.
	p := path.Clean(v)
	if !pathShape(v) || !pathShape(p) {
		return "", false
	}
	return p, true
}

// pathShape reports whether v is written as a relative path of a repository
// is.
func pathShape(v string) bool {
	if !plainText(v, maxPathBytes) || strings.ContainsAny(v, "\\?$:#{}") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || v != strings.TrimSpace(v) {
		return false
	}
	// What a build takes for the address of a repository without a scheme.
	l := strings.ToLower(v)
	return !strings.HasPrefix(l, "github.com/") && !strings.HasPrefix(l, "git@") && !strings.HasSuffix(l, ".git")
}

// contextOf returns the directory a build is given, as a path from the root
// of the repository, for the Compose file at composePath.
func (b *ComposeBuild) contextOf(composePath string) string {
	return path.Join(path.Dir(composePath), b.Context)
}

// dockerfileOf returns the Dockerfile a build names, as a path from the root
// of the repository, for the Compose file at composePath; false when the
// build leaves the repository, or the path is none that is kept.
func (b *ComposeBuild) dockerfileOf(composePath string) (string, bool) {
	if b == nil {
		return "", false
	}
	name := b.Dockerfile
	if name == "" {
		name = "Dockerfile"
	}
	p := path.Join(path.Dir(composePath), b.Context, name)
	if p == ".." || strings.HasPrefix(p, "../") || !pathShape(p) {
		return "", false
	}
	return p, true
}
