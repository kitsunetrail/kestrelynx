package remediation

import (
	"fmt"
	"regexp"
	"strconv"
)

// Bounds on the composer.lock the plan reads. The largest lockfile measured
// among public applications is 828 KB with a few hundred packages.
const (
	maxComposerLockBytes    = 32 << 20
	maxComposerLockDepth    = 64
	maxComposerLockValues   = 4_000_000
	maxComposerLockString   = 1 << 20
	maxComposerLockPackages = 4000
)

var (
	// composerNameRE is the form of a package name Composer accepts: lower
	// case vendor and package parts of letters, digits and single separators.
	composerNameRE = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)

	composerContentHashRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	composerPluginAPIRE   = regexp.MustCompile(`^([0-9]+)(?:\.[0-9]+){0,2}$`)
)

// composerLockKeys are the top-level keys of a composer.lock the plan reads.
var composerLockKeys = map[string]bool{
	"_readme": true, "content-hash": true, "packages": true, "packages-dev": true,
	"aliases": true, "minimum-stability": true, "stability-flags": true,
	"prefer-stable": true, "prefer-lowest": true, "platform": true,
	"platform-dev": true, "platform-overrides": true, "plugin-api-version": true,
}

// composerLink is one requirement of a package: a name and a constraint,
// exactly as written.
type composerLink struct{ Name, Constraint string }

// composerSource is the source (version control) location of a locked
// package.
type composerSource struct{ Type, URL, Reference string }

// composerDist is the distribution archive of a locked package.
type composerDist struct{ Type, URL, Reference, Shasum string }

// composerPackage is one entry of the packages or packages-dev array.
type composerPackage struct {
	Name, Version string
	Dev           bool   // the entry is in packages-dev
	Type          string // "library" when the entry has none
	// Require, Conflict, Replace and Provide are in the order written.
	Require, Conflict, Replace, Provide []composerLink
	Source                              *composerSource // nil when the entry has none
	Dist                                *composerDist   // nil when the entry has none
	// HasVersionNormalized is true when the entry has a version_normalized
	// field, which Composer reads in place of version.
	HasVersionNormalized bool
	Raw                  *cjValue // the whole entry, with byte positions
}

// composerLock is a composer.lock the plan reads. Forms that are readable but
// that the plan does not handle (aliases, platform overrides beyond php,
// version_normalized) are reported as fields so the caller picks the reason.
type composerLock struct {
	Raw              *cjValue
	ContentHash      string
	PluginAPIVersion string // "" when the lock has none
	// Packages are the entries of packages in file order, then those of
	// packages-dev in file order.
	Packages []*composerPackage

	HasPlatformOverrides   bool
	PlatformOverridesPHP   string // platform-overrides.php, when it is a string
	PlatformOverridesOther bool   // a key other than php, or a value that is not a string
	AliasesEmpty           bool

	byName map[string]*composerPackage
}

func composerLockUnusable(format string, args ...any) *UnsupportedError {
	return unsupported(ReasonDependencyFileUnusable, "composer.lock: "+format, args...)
}

func composerLockUnsupported(format string, args ...any) *UnsupportedError {
	return unsupported(ReasonUnsupportedLockfile, "composer.lock: "+format, args...)
}

// pkg returns the package of the given name, or nil.
func (l *composerLock) pkg(name string) *composerPackage {
	return l.byName[name]
}

// parseComposerLock reads a composer.lock of the form the plan handles and
// refuses the rest with an UnsupportedError.
//
// The file is a JSON object whose keys are all among the ones Composer 2
// writes, with a content-hash of 32 hex digits, a packages array, a
// packages-dev array (or null or none) and a plugin-api-version of major 2 or
// later. Every entry of the two arrays has a name of Composer's form and a
// string version, and a name is in one entry only. Links are objects of
// strings (or the empty array an old Composer wrote).
func parseComposerLock(data []byte) (*composerLock, error) {
	root, err := parseStrictJSON(data, cjLimits{
		MaxBytes: maxComposerLockBytes, MaxDepth: maxComposerLockDepth,
		MaxValues: maxComposerLockValues, MaxStringBytes: maxComposerLockString,
	})
	if err != nil {
		if cjIsLimit(err) {
			return nil, composerLockUnsupported("%v", err)
		}
		return nil, composerLockUnusable("%v", err)
	}
	if root.Kind != cjObject {
		return nil, composerLockUnusable("the top level is not an object")
	}
	for _, m := range root.Obj {
		if !composerLockKeys[m.Key] {
			return nil, composerLockUnsupported("the key %q is not one the plan reads", cjShort(m.Key))
		}
	}
	l := &composerLock{Raw: root, byName: map[string]*composerPackage{}}

	h := root.get("content-hash")
	if h == nil || h.Kind != cjString || !composerContentHashRE.MatchString(h.Str) {
		return nil, composerLockUnusable("content-hash is not 32 hex digits")
	}
	l.ContentHash = h.Str

	pv := root.get("plugin-api-version")
	if pv == nil {
		return nil, composerLockUnsupported("the file has no plugin-api-version, so Composer 1 wrote it")
	}
	if pv.Kind != cjString {
		return nil, composerLockUnusable("plugin-api-version is not a string")
	}
	m := composerPluginAPIRE.FindStringSubmatch(pv.Str)
	if m == nil {
		return nil, composerLockUnusable("plugin-api-version %q is not a version", cjShort(pv.Str))
	}
	major, err := strconv.Atoi(m[1])
	if err != nil {
		return nil, composerLockUnusable("plugin-api-version %q is not a version", cjShort(pv.Str))
	}
	if major < 2 {
		return nil, composerLockUnsupported("plugin-api-version %s is of Composer 1", pv.Str)
	}
	l.PluginAPIVersion = pv.Str

	pk := root.get("packages")
	if pk == nil || pk.Kind != cjArray {
		return nil, composerLockUnusable("packages is not an array")
	}
	if pd := root.get("packages-dev"); pd != nil && pd.Kind != cjNull && pd.Kind != cjArray {
		return nil, composerLockUnusable("packages-dev is not an array or null")
	}
	for _, sec := range []struct {
		key string
		dev bool
	}{{"packages", false}, {"packages-dev", true}} {
		arr := root.get(sec.key)
		if arr == nil || arr.Kind != cjArray {
			continue
		}
		for i, e := range arr.Arr {
			if len(l.Packages) >= maxComposerLockPackages {
				return nil, composerLockUnsupported("the file has more than %d packages", maxComposerLockPackages)
			}
			p, err := readComposerPackage(e, sec.dev)
			if err != nil {
				return nil, composerLockUnusable("%s entry %d: %v", sec.key, i, err)
			}
			if _, dup := l.byName[p.Name]; dup {
				return nil, composerLockUnusable("the package %s is in more than one entry", p.Name)
			}
			l.byName[p.Name] = p
			l.Packages = append(l.Packages, p)
		}
	}

	switch al := root.get("aliases"); {
	case al == nil:
		l.AliasesEmpty = true
	case al.Kind == cjArray:
		l.AliasesEmpty = len(al.Arr) == 0
	case al.Kind == cjObject:
		l.AliasesEmpty = len(al.Obj) == 0
	default:
		return nil, composerLockUnusable("aliases is not an array")
	}

	switch po := root.get("platform-overrides"); {
	case po == nil || po.Kind == cjNull:
	case po.Kind == cjArray && len(po.Arr) == 0:
	case po.Kind == cjObject:
		l.HasPlatformOverrides = len(po.Obj) > 0
		for _, mm := range po.Obj {
			if mm.Key == "php" && mm.Value.Kind == cjString {
				l.PlatformOverridesPHP = mm.Value.Str
			} else {
				l.PlatformOverridesOther = true
			}
		}
	default:
		return nil, composerLockUnusable("platform-overrides is not an object")
	}
	return l, nil
}

// readComposerPackage reads one entry of packages or packages-dev.
func readComposerPackage(e *cjValue, dev bool) (*composerPackage, error) {
	if e.Kind != cjObject {
		return nil, fmt.Errorf("the entry is not an object")
	}
	p := &composerPackage{Dev: dev, Type: "library", Raw: e}
	n := e.get("name")
	if n == nil || n.Kind != cjString || !composerNameRE.MatchString(n.Str) {
		return nil, fmt.Errorf("name is not a lower case vendor/name")
	}
	if len(n.Str) > maxPackagistNameLen {
		return nil, fmt.Errorf("the name %q... is over %d bytes", cjShort(n.Str), maxPackagistNameLen)
	}
	p.Name = n.Str
	v := e.get("version")
	if v == nil || v.Kind != cjString || v.Str == "" {
		return nil, fmt.Errorf("the package %s has no version string", p.Name)
	}
	p.Version = v.Str
	if t := e.get("type"); t != nil {
		if t.Kind != cjString {
			return nil, fmt.Errorf("the type of %s is not a string", p.Name)
		}
		p.Type = t.Str
	}
	p.HasVersionNormalized = e.get("version_normalized") != nil
	var err error
	for _, f := range []struct {
		key string
		dst *[]composerLink
	}{{"require", &p.Require}, {"conflict", &p.Conflict}, {"replace", &p.Replace}, {"provide", &p.Provide}} {
		if *f.dst, err = readComposerLinks(e.get(f.key), p.Name+" "+f.key); err != nil {
			return nil, err
		}
	}
	if s := e.get("source"); s != nil && s.Kind != cjNull {
		f, err := readComposerStrings(s, p.Name+" source", "type", "url", "reference")
		if err != nil {
			return nil, err
		}
		p.Source = &composerSource{Type: f[0], URL: f[1], Reference: f[2]}
	}
	if d := e.get("dist"); d != nil && d.Kind != cjNull {
		f, err := readComposerStrings(d, p.Name+" dist", "type", "url", "reference", "shasum")
		if err != nil {
			return nil, err
		}
		p.Dist = &composerDist{Type: f[0], URL: f[1], Reference: f[2], Shasum: f[3]}
	}
	return p, nil
}

// readComposerLinks reads a require-like field: an object of strings, or the
// empty array an old Composer wrote for an empty one. A missing field is no
// links.
func readComposerLinks(v *cjValue, what string) ([]composerLink, error) {
	switch {
	case v == nil || v.Kind == cjNull:
		return nil, nil
	case v.Kind == cjArray && len(v.Arr) == 0:
		return nil, nil
	case v.Kind != cjObject:
		return nil, fmt.Errorf("%s is not an object", what)
	}
	links := make([]composerLink, 0, len(v.Obj))
	for _, m := range v.Obj {
		if len(m.Key) > maxPackagistNameLen {
			return nil, fmt.Errorf("%s names %q..., a name too long to be one of a package", what, cjShort(m.Key))
		}
		if m.Value.Kind != cjString {
			return nil, fmt.Errorf("%s of %q is not a string", what, cjShort(m.Key))
		}
		if composerConstraintTooLarge(m.Value.Str) {
			return nil, fmt.Errorf("%s gives %q a constraint too long to be read", what, cjShort(m.Key))
		}
		links = append(links, composerLink{Name: m.Key, Constraint: m.Value.Str})
	}
	return links, nil
}

// readComposerStrings reads an object whose listed keys are strings when they
// are present, and returns their values in the order of keys ("" for a key
// the object lacks).
func readComposerStrings(v *cjValue, what string, keys ...string) ([]string, error) {
	if v.Kind != cjObject {
		return nil, fmt.Errorf("%s is not an object", what)
	}
	out := make([]string, len(keys))
	for i, k := range keys {
		f := v.get(k)
		if f == nil || f.Kind == cjNull {
			continue
		}
		if f.Kind != cjString {
			return nil, fmt.Errorf("%s %s is not a string", what, k)
		}
		out[i] = f.Str
	}
	return out, nil
}
