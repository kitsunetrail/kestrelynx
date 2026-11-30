package remediation

import (
	"fmt"
	"math"
	"path"
	"sort"
	"strings"
)

// Cargo reads .cargo/config.toml and .cargo/config in the directory it runs in
// and in every directory above it. The work container runs cargo without
// them, so a unit is taken only when its configuration cannot change how its
// dependencies resolve: what crates.io serves, which versions may be chosen,
// and which rustc Cargo asks for its version (with resolver 3 and no
// rust-version, Cargo prefers the releases that rustc supports). Every other
// configuration leaves the unit to its owner, as before.

// cargoConfigOpenTables are the tables of Cargo's configuration that only set
// how Cargo builds, runs commands, prints or makes new packages; their contents
// are not read.
var cargoConfigOpenTables = map[string]bool{
	"alias": true, "cargo-new": true, "credential-alias": true, "doc": true, "future-incompat-report": true,
	"cache": true, "install": true, "profile": true, "target": true, "term": true,
}

// cargoConfigFile reports whether a repository path is one of the files of
// Cargo's configuration.
func cargoConfigFile(p string) bool {
	return path.Base(path.Dir(p)) == ".cargo" && (path.Base(p) == "config.toml" || path.Base(p) == "config")
}

// cargoConfigs checks the configuration files of one unit, and that no item is
// set by more than one of them: Cargo merges the files and fails on some
// clashes, which is not worth reproducing. An item is the path of keys from
// the top to a value (for [env], to the variable); two files clash when one's
// item is the other's or lies below it.
type cargoConfigs struct {
	items cargoConfigNode
	names map[string]string // directory -> the name of the file read there
}

// cargoConfigNode is one key of the items read so far: a value set by a file,
// or the keys below it.
type cargoConfigNode struct {
	file string
	kids map[string]*cargoConfigNode
}

// add checks one file. The error is an *UnsupportedError for a configuration
// the unit cannot be taken with, and a plain one for a file that is not valid
// TOML.
func (cs *cargoConfigs) add(file string, data []byte) error {
	dir := path.Dir(file)
	if cs.names == nil {
		cs.names = map[string]string{}
	}
	if other, seen := cs.names[dir]; seen && other != path.Base(file) {
		return unsupported(ReasonUnsupportedSource, "%s has both config and config.toml; Cargo reads only one of them", dir)
	}
	cs.names[dir] = path.Base(file)
	doc, err := parseStrictTOML(data)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	return cs.read(file, doc)
}

// read checks one configuration and adds the items it sets.
func (cs *cargoConfigs) read(file string, doc map[string]any) error {
	refuse := func(format string, args ...any) error {
		return unsupported(ReasonUnsupportedSource, "%s: %s; Cargo's configuration can change where crates come from and how they resolve", file, fmt.Sprintf(format, args...))
	}
	for _, k := range cargoSorted(doc) {
		v := doc[k]
		t, isTable := v.(map[string]any)
		switch {
		case !isTable:
			return refuse("%s is not a table", k)
		case cargoConfigOpenTables[k]:
			if err := cs.leaves(file, cs.items.kid(k), []string{k}, t); err != nil {
				return err
			}
		case (k == "build" || k == "env") && len(t) == 0:
			// An empty table is a value, which a table of another file clashes
			// with.
			if err := cs.leaves(file, cs.items.kid(k), []string{k}, t); err != nil {
				return err
			}
		case k == "build":
			for _, bk := range cargoSorted(t) {
				if !cargoConfigBuildValue(bk, t[bk]) {
					return refuse("build.%s is not one of the settings read here, or not of their type", bk)
				}
				if err := cs.set(file, cs.items.kid(k), []string{k}, bk); err != nil {
					return err
				}
			}
		case k == "env":
			for _, name := range cargoSorted(t) {
				if !cargoConfigEnvName(name) {
					return refuse("env.%s is not one of the variables read here", name)
				}
				if !cargoConfigEnvValue(t[name]) {
					return refuse("env.%s is not a string or a table of value, force and relative", name)
				}
				if err := cs.set(file, cs.items.kid(k), []string{k}, name); err != nil {
					return err
				}
			}
		case k == "registries":
			for _, rk := range cargoSorted(t) {
				ci, ok := t[rk].(map[string]any)
				if rk != "crates-io" || !ok || len(ci) != 1 || ci["protocol"] != "sparse" {
					return refuse("registries.%s is set to more than protocol = \"sparse\" for crates-io", rk)
				}
			}
			if len(t) == 0 {
				return refuse("registries is set without protocol = \"sparse\" for crates-io")
			}
			if err := cs.set(file, cs.items.kid(k).kid("crates-io"), []string{k, "crates-io"}, "protocol"); err != nil {
				return err
			}
		default:
			return refuse("[%s] is set", k)
		}
	}
	return nil
}

// kid is the node of a key below n, made when there is none yet.
func (n *cargoConfigNode) kid(k string) *cargoConfigNode {
	if n.kids == nil {
		n.kids = map[string]*cargoConfigNode{}
	}
	c := n.kids[k]
	if c == nil {
		c = &cargoConfigNode{}
		n.kids[k] = c
	}
	return c
}

// set records the value at the key k below n, the node of the keys at, as set
// by file. It clashes with a value another file set at n (the nodes above n
// are checked on the way down, see leaves), at k, or below k.
func (cs *cargoConfigs) set(file string, n *cargoConfigNode, at []string, k string) error {
	if n.file != "" && n.file != file {
		return cargoConfigClash(n.file, file, at)
	}
	c := n.kid(k)
	if other := c.setBy(file); other != "" {
		return cargoConfigClash(other, file, append(at, k))
	}
	c.file = file
	return nil
}

// setBy is a file other than file that set a value at n or below it.
func (n *cargoConfigNode) setBy(file string) string {
	if n.file != "" && n.file != file {
		return n.file
	}
	for _, k := range cargoSortedNodes(n.kids) {
		if other := n.kids[k].setBy(file); other != "" {
			return other
		}
	}
	return ""
}

func cargoSortedNodes(m map[string]*cargoConfigNode) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func cargoConfigClash(a, b string, at []string) error {
	return unsupported(ReasonUnsupportedSource, "%s and %s both set %s; Cargo merges them, which is not reproduced here", a, b, strings.Join(at, "."))
}

// leaves records every value below t, the table at the node n of the keys at;
// an empty table is a value. at is used as a stack: the keys are not copied
// for every value.
func (cs *cargoConfigs) leaves(file string, n *cargoConfigNode, at []string, t map[string]any) error {
	if n.file != "" && n.file != file {
		return cargoConfigClash(n.file, file, at)
	}
	if len(t) == 0 {
		if other := n.setBy(file); other != "" {
			return cargoConfigClash(other, file, at)
		}
		n.file = file
		return nil
	}
	for _, sk := range cargoSorted(t) {
		sub, ok := t[sk].(map[string]any)
		if !ok {
			if err := cs.set(file, n, at, sk); err != nil {
				return err
			}
			continue
		}
		at = append(at, sk)
		err := cs.leaves(file, n.kid(sk), at, sub)
		at = at[:len(at)-1]
		if err != nil {
			return err
		}
	}
	return nil
}

// cargoConfigBuildValue reports whether a key of [build] is one that sets
// only how the build runs, with a value of its type. The keys that choose
// rustc or where Cargo keeps what it learnt of it (rustc, the wrappers,
// target-dir, build-dir) are not among them.
func cargoConfigBuildValue(k string, v any) bool {
	switch k {
	case "rustflags", "rustdocflags", "target":
		return cargoStringOrStrings(v)
	case "jobs":
		n, ok := v.(int64)
		return ok && n >= math.MinInt32 && n <= math.MaxInt32
	case "incremental":
		_, ok := v.(bool)
		return ok
	}
	return false
}

func cargoStringOrStrings(v any) bool {
	switch t := v.(type) {
	case string:
		return true
	case []any:
		for _, e := range t {
			if _, ok := e.(string); !ok {
				return false
			}
		}
		return true
	}
	return false
}

// cargoConfigEnvName reports whether an [env] variable is one of those read
// here: the flags of the C compiler and linker (CFLAGS, CXXFLAGS, LDFLAGS,
// each also with _ and a target), other names that end in _FLAGS and are not
// of Cargo, rustup or rustc, and RUST_MIN_STACK. The variables that choose a
// toolchain differ from tool to tool, so the ones taken are listed instead of
// the ones refused.
func cargoConfigEnvName(name string) bool {
	for _, base := range []string{"CFLAGS", "CXXFLAGS", "LDFLAGS"} {
		if name == base {
			return true
		}
		if t, ok := strings.CutPrefix(name, base+"_"); ok && cargoEnvTargetName(t) {
			return true
		}
	}
	if name == "RUST_MIN_STACK" {
		return true
	}
	if !strings.HasSuffix(name, "_FLAGS") {
		return false
	}
	for _, p := range []string{"CARGO", "RUSTUP", "RUSTC", "RUST"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

// cargoEnvTargetName reports whether s can be a target name as the C
// compiler's flags name it: letters, digits and underscores.
func cargoEnvTargetName(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// cargoConfigEnvValue reports whether the value of an [env] variable has a
// form Cargo reads: a string, or a table of a string value and, optionally,
// the force and relative flags.
func cargoConfigEnvValue(v any) bool {
	switch t := v.(type) {
	case string:
		return true
	case map[string]any:
		if _, ok := t["value"].(string); !ok {
			return false
		}
		for k, e := range t {
			switch k {
			case "value":
			case "force", "relative":
				if _, ok := e.(bool); !ok {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return false
}

// cargoEmptyPatch reports whether the value of a manifest's patch key changes
// nothing: patch = {} or an empty [patch.crates-io]. Cargo reads the name of
// any other table as a registry, even when it is empty.
func cargoEmptyPatch(v any) bool {
	t, ok := v.(map[string]any)
	if !ok {
		return false
	}
	switch len(t) {
	case 0:
		return true
	case 1:
		ci, ok := t["crates-io"].(map[string]any)
		return ok && len(ci) == 0
	}
	return false
}
