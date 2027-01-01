package automap

import (
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
)

// Link is where a symbolic link leads, as it is written.
type Link struct {
	Target string `json:"target"`
}

// ParseLink reads the content Git keeps of a symbolic link.
func ParseLink(content []byte) (json.RawMessage, error) {
	if !plainText(string(content), maxLinkBytes) {
		return nil, errors.New("not a path")
	}
	return json.Marshal(Link{Target: string(content)})
}

// maxLinkBytes bounds where a link leads: a system follows no longer one.
const maxLinkBytes = 4096

// maxLinksOnPath bounds the links that are followed for one path.
const maxLinksOnPath = 8

// follow returns the path p leads to, with the links on it followed one part
// after the other as a system does. It is false when that is no place of the
// repository, or cannot be told.
func (d *decider) follow(r *repo, p string) (string, bool, error) {
	at, todo := ".", strings.Split(p, "/")
	for links := 0; len(todo) > 0; {
		if err := d.tick(); err != nil {
			return "", false, err
		}
		part := todo[0]
		todo = todo[1:]
		if part == ".." && at == "." {
			return "", false, nil
		}
		next := path.Join(at, part)
		link, ok := r.links[next]
		if !ok {
			at = next
			continue
		}
		if links++; links > maxLinksOnPath {
			return "", false, nil
		}
		to, state, err := extract[Link](d, r, link, kindLink, ParseLink)
		if err != nil {
			return "", false, err
		}
		if state != fileRead || path.IsAbs(to.Target) {
			return "", false, nil
		}
		rest := strings.Join(append([]string{to.Target}, todo...), "/")
		if len(at)+len(rest) > maxLinkBytes {
			return "", false, nil
		}
		todo = strings.Split(rest, "/")
	}
	return at, true, nil
}

// linksNamed returns the links of the repositories whose path ends with the
// name base.
func (d *decider) linksNamed(base string) ([]fileOf, error) {
	if d.linksByBase == nil {
		byBase := map[string][]fileOf{}
		for _, r := range d.repos {
			for _, l := range r.linkList {
				if err := d.tick(); err != nil {
					return nil, err
				}
				b := path.Base(l.Path)
				byBase[b] = append(byBase[b], fileOf{r, l})
			}
		}
		d.linksByBase = byBase
	}
	return d.linksByBase[base], nil
}

// composeLinks looks at the links that have the name of a file of a Compose
// project, wherever they lie, as the files of such a name are looked at, and at
// the links on the way to the places of the project. The project may have been
// started through one, so a service that is written there is not decided. says
// tells of a file
// whether it may be the one that runs the service. The note is "" when no
// link stands in the way.
func (d *decider) composeLinks(rels []string, says func(ComposeFile) bool) (string, error) {
	for _, rel := range rels {
		parts := strings.Split(rel, "/")
		for n := 1; n <= len(parts); n++ {
			links, err := d.linksNamed(parts[n-1])
			if err != nil {
				return "", err
			}
			lead, rest := path.Join(parts[:n]...), path.Join(parts[n:]...)
			for _, of := range links {
				if err := d.tick(); err != nil {
					return "", err
				}
				if n < len(parts) && !atPlace(of.file.Path, lead) {
					continue
				}
				note := "the file " + at(of.repo, path.Join(of.file.Path, rest)) + ", which may be one its containers name, is reached through a symbolic link"
				to, known, err := d.follow(of.repo, path.Join(of.file.Path, rest))
				if err != nil {
					return "", err
				}
				f, held := of.repo.byPath[to]
				if !known || !held && rest == "" {
					return note, nil
				}
				if !held {
					continue
				}
				file, state, err := extract[ComposeFile](d, of.repo, f, kindCompose, ParseCompose)
				if err != nil {
					return "", err
				}
				if state == fileBlind || state == fileRead && (file.Unclear || says(*file)) {
					return note, nil
				}
			}
		}
	}
	return "", nil
}

// linkedWorkflow reports whether a link of the workflow directory leads to a
// workflow that builds an image and is not read by its own path.
func (d *decider) linkedWorkflow(r *repo, link string) (bool, error) {
	to, known, err := d.follow(r, link)
	if err != nil || !known {
		return false, err
	}
	f, held := r.byPath[to]
	if !held || path.Dir(to) == workflowDir && isYAML(to) {
		return false, nil
	}
	w, state, err := extract[Workflow](d, r, f, kindWorkflow, ParseWorkflow)
	if err != nil {
		return false, err
	}
	return state == fileBlind || state == fileRead && (w.Unclear || len(w.Builds) > 0), nil
}

// linkedManifest reports whether a link leads to a manifest that is not read
// by its own path, as read tells.
func (d *decider) linkedManifest(r *repo, link string, read func(p string) bool) (bool, error) {
	to, known, err := d.follow(r, link)
	if err != nil || !known {
		return false, err
	}
	f, held := r.byPath[to]
	if !held || read(to) {
		return false, nil
	}
	m, state, err := extract[ManifestFile](d, r, f, kindManifest, ParseManifest)
	if err != nil {
		return false, err
	}
	return state != fileRead || m.Unclear || len(m.Objects) > 0, nil
}

// takesLink reports whether the sources of a Dockerfile name a link that may
// lead to the files of a project, or a path below a link.
func (d *decider) takesLink(r *repo, context string, sources *sourceSet) (bool, error) {
	if len(r.linkList) == 0 {
		return false, nil
	}
	leads := func(link string, below bool) (bool, error) {
		if below || isProjectFile(path.Base(link)) {
			return true, nil
		}
		to, known, err := d.follow(r, link)
		return err == nil && (!known || !r.has(to)), err
	}
	for s := range sources.plain {
		p := path.Join(context, s)
		for at := p; at != "."; at = path.Dir(at) {
			if err := d.tick(); err != nil {
				return false, err
			}
			if _, is := r.links[at]; !is {
				continue
			}
			if yes, err := leads(at, at != p); yes || err != nil {
				return yes, err
			}
		}
	}
	for _, s := range sources.patterns {
		p := path.Join(context, s)
		for _, l := range r.linkList {
			if err := d.tick(); err != nil {
				return false, err
			}
			lead, below := leading(p, strings.Count(l.Path, "/")+1)
			if ok, _ := path.Match(lead, l.Path); !ok {
				continue
			}
			if yes, err := leads(l.Path, below); yes || err != nil {
				return yes, err
			}
		}
	}
	return false, nil
}

// leading returns the first n parts of a path, and whether it has more. It is
// "" for a path with fewer.
func leading(p string, n int) (lead string, more bool) {
	for i := range len(p) {
		if p[i] != '/' {
			continue
		}
		if n--; n == 0 {
			return p[:i], true
		}
	}
	if n == 1 {
		return p, false
	}
	return "", false
}

// isProjectFile reports whether files of the name belong to a project.
func isProjectFile(name string) bool {
	for eco := range projectFiles {
		if slices.Contains(filesOf(eco), name) {
			return true
		}
	}
	return false
}
