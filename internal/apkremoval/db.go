// Package apkremoval decides which apk packages of an image can be taken out
// of it without removing anything a running container was seen to use.
//
// Everything it reads comes from the image and is untrusted: the installed
// database (lib/apk/db/installed), the world file (etc/apk/world) and the
// kinds of the files the image holds. It reads them under fixed limits,
// never compares versions, and leaves the last word on what a removal takes
// with it to apk itself: the caller runs the selection through a simulated
// `apk del` and goes on only when apk purges exactly the predicted set.
package apkremoval

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Limits bound what one installed database may hold.
type Limits struct {
	MaxPackages int // records
	MaxLinks    int // dependency, provides and install_if entries of all records
	MaxFiles    int // file and directory entries of all records
	MaxEdges    int // dependency and install_if edges after every provider of a name is counted
	// MaxPathBytes bounds the file paths of all records together, each the
	// directory and the name joined; MaxPathLen bounds one of them.
	MaxPathBytes int
	MaxPathLen   int
}

// DefaultLimits are the bounds the removal planning uses.
func DefaultLimits() Limits {
	return Limits{MaxPackages: 5000, MaxLinks: 200000, MaxFiles: 500000, MaxEdges: 500000, MaxPathBytes: 32 << 20, MaxPathLen: 4096}
}

// ErrLimit marks a database that is larger than the limits allow.
var ErrLimit = errors.New("the installed database exceeds a limit")

// ErrMalformed marks a database this package cannot interpret safely.
var ErrMalformed = errors.New("the installed database is malformed")

// File is one file entry of a package: its path without a leading slash and
// the permission bits the database records for it.
type File struct {
	Path string
	// Mode is the recorded permission, 0644 when the record names none. The
	// database records a symbolic link as 0777, so a mode alone never says
	// that a file can be executed.
	Mode uint32
}

// Package is one record of the installed database.
type Package struct {
	Name    string
	Version string
	// Depends, Provides and InstallIf are the entries as written, version
	// constraints included.
	Depends   []string
	Provides  []string
	InstallIf []string
	Files     []File
	Dirs      []string
}

// DB is a parsed installed database.
type DB struct {
	Packages []Package
	byName   map[string]int
	// providers maps a name (a package name or one a package provides) to
	// the packages that satisfy a dependency on it.
	providers map[string][]int
	// negatedInstallIf is set when a record's install_if holds a condition
	// that must not be met. The planning does not model those.
	negatedInstallIf bool
}

// Lookup returns the package of the name.
func (db *DB) Lookup(name string) (Package, bool) {
	i, ok := db.byName[name]
	if !ok {
		return Package{}, false
	}
	return db.Packages[i], true
}

// constraintName returns the name a dependency, provides or world entry is
// about, and whether it carries anything besides the name: a version
// constraint, a repository tag or a conflict mark.
func constraintName(entry string) (name string, conflict bool, tag bool, op string) {
	name, conflict, tag, op, _ = splitConstraint(entry)
	return name, conflict, tag, op
}

// splitConstraint is constraintName with the version the constraint names.
func splitConstraint(entry string) (name string, conflict bool, tag bool, op string, version string) {
	s := entry
	if strings.HasPrefix(s, "!") {
		conflict = true
		s = s[1:]
	}
	if i := strings.IndexAny(s, "<>=~"); i >= 0 {
		j := i
		for j < len(s) && strings.ContainsRune("<>=~", rune(s[j])) {
			j++
		}
		op, version = s[i:j], s[j:]
		s = s[:i]
	}
	if i := strings.IndexByte(s, '@'); i >= 0 {
		tag = true
		s = s[:i]
	}
	return s, conflict, tag, op, version
}

// fields splits a value at spaces and tabs, the separators the database
// uses, and stops with false as soon as it would return more than max
// fields: the bound holds before anything is built.
func fields(val string, max int) ([]string, bool) {
	var out []string
	start := -1
	for i := 0; i <= len(val); i++ {
		if i < len(val) && val[i] != ' ' && val[i] != '\t' {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if len(out) >= max {
				return nil, false
			}
			out = append(out, val[start:i])
			start = -1
		}
	}
	return out, true
}

// ParseInstalled reads an installed database. A database with two records of
// one name, a record without a name, or more than the limits allow is
// refused: the planning has to see every package exactly once.
func ParseInstalled(b []byte, limits Limits) (*DB, error) {
	db := &DB{byName: map[string]int{}, providers: map[string][]int{}}
	var (
		cur         Package
		open        bool
		dir         string
		dirSet      bool
		lastFile    = -1
		links, ents int
		pathBytes   int
	)
	flush := func() error {
		if !open {
			return nil
		}
		if cur.Name == "" {
			return fmt.Errorf("%w: a record has no name", ErrMalformed)
		}
		if cur.Version == "" {
			return fmt.Errorf("%w: package %q has no version", ErrMalformed, cur.Name)
		}
		if _, dup := db.byName[cur.Name]; dup {
			return fmt.Errorf("%w: package %q is recorded twice", ErrMalformed, cur.Name)
		}
		if len(db.Packages) >= limits.MaxPackages {
			return fmt.Errorf("%w: more than %d packages", ErrLimit, limits.MaxPackages)
		}
		db.byName[cur.Name] = len(db.Packages)
		db.Packages = append(db.Packages, cur)
		cur, open, dir, dirSet, lastFile = Package{}, false, "", false, -1
		return nil
	}
	for len(b) > 0 {
		line := b
		if i := indexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			return nil, fmt.Errorf("%w: a line is not of the form <letter>:<value>", ErrMalformed)
		}
		open = true
		val := string(line[2:])
		switch line[0] {
		case 'P':
			cur.Name = val
		case 'V':
			cur.Version = val
		case 'D', 'p', 'i':
			f, ok := fields(val, limits.MaxLinks-links)
			if !ok {
				return nil, fmt.Errorf("%w: more than %d dependency entries", ErrLimit, limits.MaxLinks)
			}
			links += len(f)
			switch line[0] {
			case 'D':
				cur.Depends = append(cur.Depends, f...)
			case 'p':
				cur.Provides = append(cur.Provides, f...)
			default:
				cur.InstallIf = append(cur.InstallIf, f...)
			}
		case 'F':
			if len(val) > limits.MaxPathLen {
				return nil, fmt.Errorf("%w: a directory of package %q is longer than %d bytes", ErrLimit, cur.Name, limits.MaxPathLen)
			}
			if !cleanDir(val) {
				return nil, fmt.Errorf("%w: package %q records a directory that is not a plain relative path", ErrMalformed, cur.Name)
			}
			dir, dirSet, lastFile = val, true, -1
			ents++
			cur.Dirs = append(cur.Dirs, val)
		case 'R':
			if !dirSet {
				return nil, fmt.Errorf("%w: package %q lists a file before any directory", ErrMalformed, cur.Name)
			}
			if !cleanName(val) {
				return nil, fmt.Errorf("%w: package %q records a file name that is not a single path element", ErrMalformed, cur.Name)
			}
			ents++
			if ents > limits.MaxFiles {
				return nil, fmt.Errorf("%w: more than %d file entries", ErrLimit, limits.MaxFiles)
			}
			// The directory is repeated in every path under it, so the paths
			// are bounded before they are built, not after.
			n := len(dir) + 1 + len(val)
			if n > limits.MaxPathLen {
				return nil, fmt.Errorf("%w: a file path of package %q is longer than %d bytes", ErrLimit, cur.Name, limits.MaxPathLen)
			}
			pathBytes += n
			if pathBytes > limits.MaxPathBytes {
				return nil, fmt.Errorf("%w: the file paths take more than %d bytes", ErrLimit, limits.MaxPathBytes)
			}
			p := val
			if dir != "" {
				p = dir + "/" + val
			}
			cur.Files = append(cur.Files, File{Path: p, Mode: 0o644})
			lastFile = len(cur.Files) - 1
		case 'a':
			if lastFile >= 0 {
				mode, ok := recordedMode(val)
				if !ok {
					return nil, fmt.Errorf("%w: package %q records an unreadable file mode", ErrMalformed, cur.Name)
				}
				cur.Files[lastFile].Mode = mode
			}
		}
		if ents > limits.MaxFiles {
			return nil, fmt.Errorf("%w: more than %d file entries", ErrLimit, limits.MaxFiles)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	edges := 0
	for i, p := range db.Packages {
		db.providers[p.Name] = append(db.providers[p.Name], i)
		for _, e := range p.Provides {
			name, _, _, _ := constraintName(e)
			if name == "" || name == p.Name {
				continue
			}
			// Packages are visited in order, so a name this package provides
			// twice has it as the last provider already.
			if l := db.providers[name]; len(l) == 0 || l[len(l)-1] != i {
				db.providers[name] = append(l, i)
			}
		}
	}
	for _, p := range db.Packages {
		for _, e := range p.Depends {
			name, conflict, _, _ := constraintName(e)
			if conflict {
				continue
			}
			edges += len(db.providers[name])
			if edges > limits.MaxEdges {
				return nil, fmt.Errorf("%w: more than %d dependency edges", ErrLimit, limits.MaxEdges)
			}
		}
		for _, e := range p.InstallIf {
			name, conflict, _, _ := constraintName(e)
			if conflict {
				db.negatedInstallIf = true
				continue
			}
			edges += len(db.providers[name])
			if edges > limits.MaxEdges {
				return nil, fmt.Errorf("%w: more than %d dependency edges", ErrLimit, limits.MaxEdges)
			}
		}
	}
	return db, nil
}

func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

// cleanName reports whether a recorded file name is one path element.
func cleanName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

// cleanDir reports whether a recorded directory is the root (empty) or a
// relative path of plain elements: no ".", no "..", no empty one. What a
// package holds is judged by where its files are, so a path that reads one
// way and resolves another is not accepted.
func cleanDir(dir string) bool {
	if dir == "" {
		return true
	}
	// Element by element, without building them: the value is untrusted.
	for start := 0; ; {
		end := strings.IndexByte(dir[start:], '/')
		if end < 0 {
			return cleanName(dir[start:])
		}
		if !cleanName(dir[start : start+end]) {
			return false
		}
		start += end + 1
	}
}

// recordedMode reads the permission of an "a:<uid>:<gid>:<mode>" line.
func recordedMode(val string) (uint32, bool) {
	// Only the third field is read; what follows it is not split.
	f := strings.SplitN(val, ":", 4)
	if len(f) < 3 {
		return 0, false
	}
	m, err := strconv.ParseUint(f[2], 8, 32)
	if err != nil || m > 0o7777 {
		return 0, false
	}
	return uint32(m), true
}

// WorldKind says what a removal may do with one line of the world file.
type WorldKind int

const (
	// WorldRemovable is the plain name of an installed package, alone or
	// pinned to one version: `apk del <name>` takes exactly that line out.
	WorldRemovable WorldKind = iota
	// WorldKept is any other requirement: a provided name, a name apk made
	// for `--virtual`, a tagged or range-constrained one. It stays, and so
	// does everything it needs.
	WorldKept
)

// WorldEntry is one line of the world file.
type WorldEntry struct {
	Raw  string
	Name string
	Kind WorldKind
}

// ErrWorldUnsupported marks a world file with a line the planning does not
// model: a conflict.
var ErrWorldUnsupported = errors.New("the world file holds a line that is not supported")

// ParseWorld reads the world file against the database it belongs to.
func ParseWorld(b []byte, db *DB) ([]WorldEntry, error) {
	var out []WorldEntry
	seen := map[string]bool{}
	for _, raw := range strings.FieldsFunc(string(b), func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		name, conflict, tag, op, version := splitConstraint(raw)
		if conflict {
			return nil, fmt.Errorf("%w: %q", ErrWorldUnsupported, raw)
		}
		if name == "" || (op != "" && version == "") {
			return nil, fmt.Errorf("%w: the world entry %q is incomplete", ErrMalformed, raw)
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: %q is required twice", ErrMalformed, name)
		}
		seen[name] = true
		e := WorldEntry{Raw: raw, Name: name, Kind: WorldKept}
		if _, installed := db.byName[name]; installed && !tag && (op == "" || op == "=") && ValidName(name) {
			e.Kind = WorldRemovable
		}
		if len(db.providers[name]) == 0 {
			return nil, fmt.Errorf("%w: nothing installed satisfies the world entry %q", ErrMalformed, raw)
		}
		out = append(out, e)
	}
	return out, nil
}

// WorldNames reads the entries of a world file without the database they
// belong to, split as ParseWorld splits them. It returns the names the
// entries require, each with whether its entry is a plain one (no tag, and
// no version or an exact one), and whether an entry excludes a package. ok
// is false when an entry is incomplete: the file then says nothing.
func WorldNames(b []byte) (plain map[string]bool, conflict, ok bool) {
	plain = map[string]bool{}
	for _, raw := range strings.FieldsFunc(string(b), func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		name, excluded, tag, op, version := splitConstraint(raw)
		if name == "" || (op != "" && version == "") || (tag && emptyTag(raw)) {
			return nil, conflict || excluded, false
		}
		if excluded {
			conflict = true
			continue
		}
		isPlain := !tag && (op == "" || op == "=")
		if was, seen := plain[name]; seen {
			isPlain = isPlain && was
		}
		plain[name] = isPlain
	}
	return plain, conflict, true
}

// emptyTag reports whether the tag sign of a world entry is followed by no
// tag.
func emptyTag(entry string) bool {
	_, rest, _ := strings.Cut(entry, "@")
	if i := strings.IndexAny(rest, "<>=~"); i >= 0 {
		rest = rest[:i]
	}
	return rest == ""
}

// ValidName reports whether a package name may be written into a command
// line: letters, digits and "+._-" after a leading letter or digit, and no
// ".apk" anywhere, which older apk releases take for a package file.
func ValidName(name string) bool {
	if name == "" || len(name) > 128 || strings.Contains(name, ".apk") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && (c == '+' || c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}
