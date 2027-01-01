package automap

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ManifestFile is what is kept of a YAML file that holds Kubernetes objects:
// the workloads it defines, with their containers and the names of their
// images. No other field of an object is kept.
type ManifestFile struct {
	Objects []KubeObject `json:"objects,omitempty"`
	// Templated is set when the file holds a template action, so it is no
	// manifest as it stands.
	Templated bool `json:"templated,omitempty"`
	// Unclear is set when the file may hold a workload that is not in Objects
	// as the file defines it: a document that writes the kind of a workload is
	// not YAML to its end, there are more objects than are kept, or a place
	// that says what an object is cannot be read as written. Nothing else is
	// kept of it then.
	Unclear bool `json:"unclear,omitempty"`
}

// KubeObject is one workload of a manifest file.
type KubeObject struct {
	// Doc is the position of the object's document among the documents read
	// of the file, from 0.
	Doc        int             `json:"doc"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	Namespace  string          `json:"namespace,omitempty"`
	Containers []KubeContainer `json:"containers,omitempty"`
}

// KubeContainer is a container of a workload's Pod template: one of its
// containers, or an init container that keeps running beside them. Image is
// the name of its image, without tag and in lower case; "" when it cannot be
// read.
type KubeContainer struct {
	Name  string `json:"name"`
	Image string `json:"image,omitempty"`
}

const (
	// maxManifestBytes bounds a manifest file that is parsed,
	// maxManifestDocs the documents read from one and maxContainers the
	// containers kept of one workload.
	maxManifestBytes = 4 << 20
	maxManifestDocs  = 500
	maxContainers    = 64
)

// workloadKinds are the kinds of workload a manifest is read for, with the
// version of the API each is written in and where its Pod spec is.
var workloadKinds = map[string]struct {
	apiVersion string
	podSpec    []string
}{
	"Deployment":  {"apps/v1", []string{"spec", "template", "spec"}},
	"StatefulSet": {"apps/v1", []string{"spec", "template", "spec"}},
	"DaemonSet":   {"apps/v1", []string{"spec", "template", "spec"}},
	"Job":         {"batch/v1", []string{"spec", "template", "spec"}},
	"CronJob":     {"batch/v1", []string{"spec", "jobTemplate", "spec", "template", "spec"}},
	"Pod":         {"v1", []string{"spec"}},
}

// workloadKindRE finds where a text writes the kind of a workload, or of a
// list of them, after the key "kind", in block style, flow style or JSON; or
// writes there what is not read where it stands (an alias, an
// anchor, a tag, a block scalar), or a comment, which the kind may follow. A
// text without a match defines no workload: it is not decoded, whatever else
// it holds.
var workloadKindRE = regexp.MustCompile(`kind["']?\s*:\s*(?:["']?(?:(?:Deployment|StatefulSet|DaemonSet|CronJob|Job|Pod)(?:List)?)\b|[*&!|>#])`)

var (
	dnsLabelRE     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomainRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// ParseManifest reads the workloads of a YAML file. A file without one is
// kept as such, so it is not read again.
func ParseManifest(content []byte) (json.RawMessage, error) {
	return json.Marshal(parseManifest(content))
}

func parseManifest(content []byte) ManifestFile {
	if len(content) > maxManifestBytes || !utf8.Valid(content) {
		return ManifestFile{Unclear: true}
	}
	if bytes.Contains(content, []byte("{{")) {
		return ManifestFile{Templated: true}
	}
	if !workloadKindRE.Match(content) {
		return ManifestFile{}
	}
	if directive(content) {
		return ManifestFile{Unclear: true}
	}
	var out ManifestFile
	r := &reader{}
	docs, parts := 0, 0
	// Each part of the file that a document marker starts is decoded by
	// itself, so what is held at a time is what one part decodes to, and a
	// part that writes no kind of a workload is passed over. The parts that
	// are decoded are counted as the documents are: a part may hold none.
	for rest := content; len(rest) > 0 && !r.unclear; {
		var part []byte
		part, rest = cutDocument(rest)
		if !workloadKindRE.Match(part) {
			continue
		}
		if parts++; parts > maxManifestDocs {
			return ManifestFile{Unclear: true}
		}
		d, err := decode(part)
		if err != nil {
			return ManifestFile{Unclear: true}
		}
		for !r.unclear {
			doc, err := d.next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || docs >= maxManifestDocs {
				return ManifestFile{Unclear: true}
			}
			i := docs
			docs++
			if doc.Kind != yaml.MappingNode {
				// A list or a scalar is no object.
				continue
			}
			obj := r.object(doc)
			if n := obj["kind"]; n != nil && n.Kind != yaml.AliasNode && n.Kind != yaml.ScalarNode {
				// A kind that is a list or a mapping is not the kind of an object.
				continue
			}
			kind, _ := r.text(obj["kind"])
			if kind == "List" || workloadLists[kind] {
				// The objects of a list are not read as definitions: one that
				// holds a workload, or what cannot be told not to be one, is
				// told to be unclear.
				for _, n := range r.list(obj["items"]) {
					item := r.object(n)
					k, _ := r.text(item["kind"])
					_, workload := workloadKinds[k]
					if item == nil || workload || k == "List" || workloadLists[k] || workloadLists[kind] {
						r.unclear = true
						break
					}
				}
				continue
			}
			wk, ok := workloadKinds[kind]
			if !ok {
				continue
			}
			if api, _ := r.text(obj["apiVersion"]); api != wk.apiVersion {
				continue
			}
			o, named := readKubeObject(r, obj, wk.podSpec)
			if r.unclear {
				break
			}
			o.Doc, o.Kind = i, kind
			if named && len(o.Containers) > 0 {
				out.Objects = append(out.Objects, o)
			}
		}
	}
	if r.unclear {
		return ManifestFile{Unclear: true}
	}
	return out
}

// cutDocument cuts a file before the next line that starts with the marker
// of a new document: three hyphens and then a blank or the end of the line.
// Such a line starts a document wherever it stands, or the file is not YAML.
// A marker that is not found, after a line end of another kind, leaves the
// documents it parts in one part, which is decoded as the several it holds.
func cutDocument(content []byte) (part, rest []byte) {
	for i := 0; ; {
		j := bytes.IndexByte(content[i:], '\n')
		if j < 0 {
			return content, nil
		}
		i += j + 1
		if b := content[i:]; bytes.HasPrefix(b, []byte("---")) && (len(b) == 3 || b[3] == ' ' || b[3] == '\t' || b[3] == '\n' || b[3] == '\r') {
			return content[:i], b
		}
	}
}

// workloadLists are the kinds of the lists of workloads.
var workloadLists = func() map[string]bool {
	out := map[string]bool{}
	for kind := range workloadKinds {
		out[kind+"List"] = true
	}
	return out
}()

// readKubeObject reads the names of a workload and its containers. named is
// false for an object that writes no name: it is created under a name of the
// cluster's choosing and defines no workload by name. r is made unclear when
// a name cannot be read as written or is no name, and when there are more
// containers than are kept.
func readKubeObject(r *reader, obj fields, podSpec []string) (o KubeObject, named bool) {
	meta := r.object(obj["metadata"])
	name, has := r.text(meta["name"])
	if has && (len(name) > 253 || !dnsSubdomainRE.MatchString(name)) {
		r.unclear = true
	}
	o.Name = name
	if ns, has := r.text(meta["namespace"]); has {
		if !dnsLabelRE.MatchString(ns) {
			r.unclear = true
		}
		o.Namespace = ns
	}
	at := obj
	for _, key := range podSpec {
		if at = r.object(at[key]); at == nil {
			return o, has
		}
	}
	for _, key := range []string{"containers", "initContainers"} {
		for _, cn := range r.list(at[key]) {
			c := r.object(cn)
			if c == nil {
				// A container that is no mapping, or null.
				r.unclear = true
				return o, has
			}
			if key == "initContainers" {
				if policy, _ := r.text(c["restartPolicy"]); policy != "Always" {
					// An ordinary init container has run and gone.
					continue
				}
			}
			cname, ok := r.text(c["name"])
			if !ok || !dnsLabelRE.MatchString(cname) || len(o.Containers) >= maxContainers {
				r.unclear = true
				return o, has
			}
			kc := KubeContainer{Name: cname}
			if v, ok := r.text(c["image"]); ok && !strings.ContainsAny(v, reserved) {
				kc.Image, _ = imageName(v)
			}
			o.Containers = append(o.Containers, kc)
		}
	}
	return o, has
}
