package automap

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// The files this package reads are walked as YAML nodes and never decoded
// into values. Only what is written where it stands is read: an alias is
// never followed and a merge key never applied, so a file is walked once
// however its parts refer to each other. A place that holds either cannot be
// read, and that is told apart from a place that holds nothing: what a file
// may say at a place that cannot be read is left open by whoever reads it.

// presence is what reading a place of a file found.
type presence int

const (
	// absent: nothing is written there, or null.
	absent presence = iota
	// plain: the value is written where it stands.
	plain
	// hidden: something is there that is not read: an alias, a value of
	// another kind, a value or a key with a tag of its own, a mapping whose
	// entries are not all its own.
	hidden
)

// errNotRead is returned for a file that is not decoded: it is not YAML, it is
// not written in UTF-8, or it holds a directive, which may make the decoded
// file many times its size.
var errNotRead = errors.New("the file is not read as YAML")

// lineStarts are what a line of a YAML file starts after, besides the start
// of the file.
var lineStarts = []string{"\n", "\r", "\u0085", "\u2028", "\u2029"}

const byteOrderMark = "\ufeff"

// directive reports whether a line of the file starts a YAML directive, or
// may: the file is not UTF-8, which the decoder reads all the same. A byte
// order mark is not counted as what a line starts with.
func directive(content []byte) bool {
	if !utf8.Valid(content) {
		return true
	}
	if bytes.Contains(content, []byte(byteOrderMark)) {
		content = bytes.ReplaceAll(content, []byte(byteOrderMark), nil)
	}
	if bytes.HasPrefix(content, []byte("%")) {
		return true
	}
	for _, start := range lineStarts {
		if bytes.Contains(content, []byte(start+"%")) {
			return true
		}
	}
	return false
}

// maxFileMarks bounds the characters that a node can start at or follow in
// what one decoder is given: a workflow or a Compose file, or one part of a
// manifest file. Such a character makes at most two nodes, and every document
// after the first starts with three of them. A node of a decoded document
// takes about 200 bytes with its place in the list of its parent, so what one
// decoder holds takes at most about 80 MiB. The marks are counted together,
// whatever the documents: a decoder may hold on to a document it has
// returned.
const maxFileMarks = 200000

// errDense is what the decoder is given in place of the rest of a file that
// holds more marks than are decoded.
var errDense = errors.New("the file holds more than is decoded")

// markReader hands a file to the decoder and counts the characters that make
// nodes on the way: the indicators of YAML, with a hyphen counted only where
// no letter or digit follows it, which is where it can be one. Past
// maxFileMarks it gives the decoder an error instead of more of the file.
type markReader struct {
	content []byte
	off     int
	marks   int
}

func (r *markReader) Read(p []byte) (int, error) {
	if r.marks > maxFileMarks {
		return 0, errDense
	}
	if r.off >= len(r.content) {
		return 0, io.EOF
	}
	n := copy(p, r.content[r.off:])
	for i := r.off; i < r.off+n; i++ {
		switch r.content[i] {
		case ',', '[', ']', '{', '}', ':', '?':
			r.marks++
		case '-':
			if i+1 >= len(r.content) || !alphanumeric(r.content[i+1]) {
				r.marks++
			}
		}
	}
	r.off += n
	return n, nil
}

func alphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// decoder decodes the documents of a file one after another.
type decoder struct {
	in  *markReader
	dec *yaml.Decoder
}

// decode starts decoding a file. A file that is not decoded gives errNotRead.
func decode(content []byte) (*decoder, error) {
	if directive(content) {
		return nil, errNotRead
	}
	in := &markReader{content: content}
	return &decoder{in: in, dec: yaml.NewDecoder(in)}, nil
}

// next returns the root of the next document that has content; io.EOF after
// the last one, and errNotRead when the rest of the file cannot be decoded or
// holds more marks than are.
func (d *decoder) next() (*yaml.Node, error) {
	for {
		var n yaml.Node
		if err := d.dec.Decode(&n); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, errNotRead
		}
		root := &n
		if n.Kind == yaml.DocumentNode {
			if len(n.Content) == 0 {
				continue
			}
			root = n.Content[0]
		}
		if root.Kind == 0 || (root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" && !tagged(root)) {
			continue
		}
		return root, nil
	}
}

// single decodes a file that is read as one document; nil when no document
// of it has content. more is set when the file holds a second one with
// content, which is where decoding stops: the file is then not read as one
// document, whatever follows. A file that cannot be decoded gives errNotRead
// and no document.
func single(content []byte) (doc *yaml.Node, more bool, err error) {
	d, err := decode(content)
	if err != nil {
		return nil, false, err
	}
	for {
		root, err := d.next()
		switch {
		case errors.Is(err, io.EOF):
			return doc, false, nil
		case err != nil:
			return nil, false, errNotRead
		case doc != nil:
			return doc, true, nil
		}
		doc = root
	}
}

// tagged reports whether a node is written with a tag of its own.
func tagged(n *yaml.Node) bool { return n.Style&yaml.TaggedStyle != 0 }

// null reports whether a node is a null written without a tag.
func null(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && !tagged(n) && n.ShortTag() == "!!null"
}

// fields are the entries of a mapping by key.
type fields map[string]*yaml.Node

// object reads a mapping that is written where the node stands. It is hidden
// when its entries are not all its own or cannot be told apart: a merge key,
// a key that is no plain scalar, a key written twice.
func object(n *yaml.Node) (fields, presence) {
	switch {
	case n == nil:
		return nil, absent
	case null(n):
		return nil, absent
	case n.Kind != yaml.MappingNode || tagged(n):
		return nil, hidden
	}
	out := make(fields, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || tagged(k) || k.ShortTag() == "!!merge" {
			return nil, hidden
		}
		if _, twice := out[k.Value]; twice {
			return nil, hidden
		}
		out[k.Value] = n.Content[i+1]
	}
	return out, plain
}

// list reads a sequence that is written where the node stands.
func list(n *yaml.Node) ([]*yaml.Node, presence) {
	switch {
	case n == nil:
		return nil, absent
	case null(n):
		return nil, absent
	case n.Kind != yaml.SequenceNode || tagged(n):
		return nil, hidden
	}
	return n.Content, plain
}

// numberRE is a number that is written in the one way it is given on in.
var numberRE = regexp.MustCompile(`^(?:0|-?[1-9][0-9]{0,14}|-?(?:0|[1-9][0-9]{0,6})\.[0-9]{0,6}[1-9])$`)

// text reads a scalar that is written where the node stands, as it is
// written: a string, or a number or a truth value. A number that is not
// written as it is given on ("1.10" is given on as 1.1) is not read.
func text(n *yaml.Node) (string, presence) {
	switch {
	case n == nil:
		return "", absent
	case n.Kind != yaml.ScalarNode || tagged(n):
		return "", hidden
	}
	switch n.ShortTag() {
	case "!!null":
		return "", absent
	case "!!str":
		return n.Value, plain
	case "!!bool":
		return strings.ToLower(n.Value), plain
	case "!!int", "!!float":
		if numberRE.MatchString(n.Value) {
			return n.Value, plain
		}
	}
	return "", hidden
}

// reader reads the places of one part of a file that are to be understood
// together. unclear is set as soon as one of them cannot be read as written;
// what the part says is then not known, and whoever reads it keeps nothing of
// it.
type reader struct {
	unclear bool
}

// seen takes what reading a place found and reports whether a value is there.
func (r *reader) seen(st presence) bool {
	if st == hidden {
		r.unclear = true
	}
	return st == plain
}

// object reads a mapping; nil when there is none.
func (r *reader) object(n *yaml.Node) fields {
	m, st := object(n)
	r.seen(st)
	return m
}

// list reads a sequence; nil when there is none.
func (r *reader) list(n *yaml.Node) []*yaml.Node {
	items, st := list(n)
	r.seen(st)
	return items
}

// text reads a scalar; ok is false when there is none.
func (r *reader) text(n *yaml.Node) (v string, ok bool) {
	v, st := text(n)
	return v, r.seen(st)
}

func sortedKeys(m fields) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// plainText reports whether v is printable text of at most max bytes: what a
// name or a path that is kept has to be.
func plainText(v string, max int) bool {
	if v == "" || len(v) > max {
		return false
	}
	if !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '\ufffd' {
			return false
		}
	}
	return true
}
