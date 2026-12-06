package remediation

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Bounds on the composer.json the plan reads.
const (
	maxComposerManifestBytes  = 4 << 20
	maxComposerManifestDepth  = 64
	maxComposerManifestValues = 1_000_000
	maxComposerManifestString = 1 << 20
	// maxComposerCooldownSeconds is ten years. A longer cooldown period is
	// refused rather than computed with.
	maxComposerCooldownSeconds = 10 * 365 * 24 * 3600
)

var (
	composerPeriodRE   = regexp.MustCompile(`^([0-9]+) (second|minute|hour|day|week)s?$`)
	composerDriveRE    = regexp.MustCompile(`^[A-Za-z]:`)
	composerIntegerRE  = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	composerSecondsFor = map[string]int64{"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 7 * 86400}
)

// composerInstallerPath is one entry of extra.installer-paths: a path
// template and the selectors that send a package there.
type composerInstallerPath struct {
	Path string
	// Selectors are "vendor/name", "vendor:x" and "type:x" as written.
	Selectors []string
}

// composerManifest is a composer.json read for what decides whether a lock
// can be updated in place. Settings the plan does not handle are reported as
// fields so the caller picks the reason.
type composerManifest struct {
	Raw        *cjValue
	Name       string
	HasVersion bool
	Version    string

	Require, RequireDev, Conflict, Replace, Provide []composerLink

	MinimumStability string // "" when the file has none
	HasPreferStable  bool
	PreferStable     bool

	HasPlatform   bool
	PlatformPHP   string // config.platform.php, when it is a string
	PlatformOther bool   // a key other than php, or a value that is not a string (false too)

	// HasPolicy is true when config.policy is present and not null.
	HasPolicy bool
	// CooldownSeconds is the cooldown period of config.policy.cooldown in
	// seconds, 0 for none.
	CooldownSeconds int64
	// PolicyUnsupported describes a stricter setting the plan does not
	// reproduce or a form it cannot read, "" when there is none.
	PolicyUnsupported string

	VendorDir    string // config.vendor-dir, "vendor" when the file has none
	VendorDirBad bool   // not a string, not relative, or has "..", "~" or "$"
	LockDisabled bool   // config.lock is false

	// HasRepositories is true when repositories holds an entry other than
	// one that disables Packagist.
	HasRepositories   bool
	PackagistDisabled bool

	HasMergePlugin bool // extra.merge-plugin is present
	// MergeInclude and MergeRequire are the include and require patterns.
	MergeInclude, MergeRequire []string
	// MergeUnreadable is true when the merge-plugin setting has a form the
	// plan cannot list files from: not an object, a key the plugin does not
	// document, or a value of the wrong type.
	MergeUnreadable bool

	HasFlexRequire bool
	// FlexRequire is extra.symfony.require. It is "" when the setting is
	// present but not a string.
	FlexRequire     string
	HasFlexEndpoint bool // extra.symfony.endpoint is present

	InstallerPaths    []composerInstallerPath
	InstallerPathsBad bool // installer-paths is not an object of arrays of strings

	// AllowPlugins holds the entries of config.allow-plugins whose name has
	// no wildcard and whose value is a boolean.
	AllowPlugins map[string]bool
}

func composerManifestUnusable(format string, args ...any) *UnsupportedError {
	return unsupported(ReasonDependencyFileUnusable, "composer.json: "+format, args...)
}

// readComposerManifestJSON reads composer.json bytes as strict JSON with the
// bounds of the plan. The root has to be an object.
func readComposerManifestJSON(data []byte) (*cjValue, error) {
	root, err := parseStrictJSON(data, cjLimits{
		MaxBytes: maxComposerManifestBytes, MaxDepth: maxComposerManifestDepth,
		MaxValues: maxComposerManifestValues, MaxStringBytes: maxComposerManifestString,
	})
	if err != nil {
		if cjIsLimit(err) {
			if len(data) > maxComposerManifestBytes {
				return nil, unsupported(ReasonFileTooLarge, "composer.json: %v", err)
			}
			// Within the size bound, what is over a bound is the nesting or
			// the number of values: the content-hash of such a file is not
			// computed.
			return nil, unsupported(ReasonComposerLockUnverifiable, "composer.json: %v", err)
		}
		return nil, composerManifestUnusable("%v", err)
	}
	if root.Kind != cjObject {
		return nil, composerManifestUnusable("the top level is not an object")
	}
	return root, nil
}

// parseComposerManifest reads a composer.json. A value of a type the keys
// the plan reads cannot have is an error; a setting the plan does not handle
// is a field of the result.
func parseComposerManifest(data []byte) (*composerManifest, error) {
	root, err := readComposerManifestJSON(data)
	if err != nil {
		return nil, err
	}
	m := &composerManifest{Raw: root, VendorDir: "vendor", AllowPlugins: map[string]bool{}}

	if m.Name, _, err = composerOptString(root, "name"); err != nil {
		return nil, err
	}
	if m.Version, m.HasVersion, err = composerOptString(root, "version"); err != nil {
		return nil, err
	}
	if m.MinimumStability, _, err = composerOptString(root, "minimum-stability"); err != nil {
		return nil, err
	}
	if ps := root.get("prefer-stable"); ps != nil && ps.Kind != cjNull {
		if ps.Kind != cjBool {
			return nil, composerManifestUnusable("prefer-stable is not a boolean")
		}
		m.HasPreferStable, m.PreferStable = true, ps.Bool
	}
	for _, f := range []struct {
		key string
		dst *[]composerLink
	}{{"require", &m.Require}, {"require-dev", &m.RequireDev}, {"conflict", &m.Conflict}, {"replace", &m.Replace}, {"provide", &m.Provide}} {
		if *f.dst, err = readComposerLinks(root.get(f.key), f.key); err != nil {
			return nil, composerManifestUnusable("%v", err)
		}
	}

	cfg := root.get("config")
	if cfg != nil && cfg.Kind == cjNull {
		cfg = nil
	}
	if cfg != nil && cfg.Kind != cjObject {
		return nil, composerManifestUnusable("config is not an object")
	}
	if cfg != nil {
		m.readConfig(cfg)
	}
	m.readRepositories(root.get("repositories"))
	if ex := root.get("extra"); ex != nil && ex.Kind == cjObject {
		m.readExtra(ex)
	}
	return m, nil
}

// composerOptString reads an optional string at key. A missing key or null is
// "" with ok false; any other type is an error.
func composerOptString(obj *cjValue, key string) (s string, ok bool, err error) {
	v := obj.get(key)
	if v == nil || v.Kind == cjNull {
		return "", false, nil
	}
	if v.Kind != cjString {
		return "", false, composerManifestUnusable("%s is not a string", key)
	}
	return v.Str, true, nil
}

func (m *composerManifest) readConfig(cfg *cjValue) {
	if pl := cfg.get("platform"); pl != nil && pl.Kind != cjNull {
		switch {
		case pl.Kind == cjObject && len(pl.Obj) > 0:
			m.HasPlatform = true
			for _, mem := range pl.Obj {
				if mem.Key == "php" && mem.Value.Kind == cjString {
					m.PlatformPHP = mem.Value.Str
				} else {
					m.PlatformOther = true
				}
			}
		case pl.Kind == cjObject, pl.Kind == cjArray && len(pl.Arr) == 0:
			// An empty object or array sets nothing.
		default:
			m.HasPlatform, m.PlatformOther = true, true
		}
	}

	if vd := cfg.get("vendor-dir"); vd != nil && vd.Kind != cjNull {
		switch {
		case vd.Kind != cjString:
			m.VendorDirBad = true
		default:
			m.VendorDir = vd.Str
			if composerBadVendorDir(vd.Str) {
				m.VendorDirBad = true
			}
		}
	}
	if lk := cfg.get("lock"); lk != nil && lk.Kind == cjBool && !lk.Bool {
		m.LockDisabled = true
	}

	if ap := cfg.get("allow-plugins"); ap != nil && ap.Kind == cjObject {
		for _, mem := range ap.Obj {
			if mem.Value.Kind == cjBool && !strings.Contains(mem.Key, "*") {
				m.AllowPlugins[mem.Key] = mem.Value.Bool
			}
		}
	}

	m.readPolicy(cfg)
}

// composerBadVendorDir reports whether a vendor-dir is not a relative path
// inside the repository: empty, absolute, a drive path, or holding "..", "~"
// or "$".
func composerBadVendorDir(s string) bool {
	return s == "" || s[0] == '/' || s[0] == '\\' || composerDriveRE.MatchString(s) ||
		strings.Contains(s, "..") || strings.ContainsAny(s, "~$")
}

// The policy settings of config.policy (and the older config.audit) and what
// the plan does with each.
//
//	policy: false                          loosens everything; nothing is read after it
//	advisories.*, malware.*                loosen or tighten with Composer's own data; not read
//	abandoned.block: true                  unsupported (the plan does not reproduce it)
//	abandoned.audit, abandoned.ignore      only about reports and ignores; not read
//	cooldown.period                        read and kept (seconds)
//	cooldown: false                        loosens; no cooldown
//	cooldown.block: false                  loosens; not taken over, the period is kept
//	cooldown.ignore                        loosens; not read
//	ignore-unreachable                     unsupported when set
//	any other name                         a custom policy; unsupported
//	audit.block-abandoned: true            unsupported, unless policy.abandoned is set
//	audit.ignore-unreachable               unsupported when set
//	other audit keys                       loosen or are about reports; not read
//
// A key whose form the plan cannot read (a cooldown that is neither an object
// nor false, a period that is not "<n> <unit>" or whole seconds, one over ten
// years) is unsupported as well.
func (m *composerManifest) readPolicy(cfg *cjValue) {
	setBad := func(format string, args ...any) {
		if m.PolicyUnsupported == "" {
			m.PolicyUnsupported = fmt.Sprintf(format, args...)
		}
	}
	pol := cfg.get("policy")
	if pol != nil && pol.Kind == cjNull {
		pol = nil
	}
	policyKeys := map[string]*cjValue{}
	if pol != nil {
		m.HasPolicy = true
		switch {
		case pol.Kind == cjBool && !pol.Bool:
			// Every policy is off: the rest of the policy settings and
			// config.audit have no effect.
			return
		case pol.Kind != cjObject:
			setBad("config.policy is neither an object nor false")
		default:
			for _, mem := range pol.Obj {
				policyKeys[mem.Key] = mem.Value
			}
		}
	}

	for _, mem := range polMembers(pol) {
		v := mem.Value
		if v.Kind == cjNull {
			continue
		}
		switch mem.Key {
		case "advisories", "malware":
		case "abandoned":
			switch {
			case v.Kind == cjBool && !v.Bool:
			case v.Kind != cjObject:
				setBad("config.policy.abandoned has a form that is not read")
			default:
				if b := v.get("block"); b != nil && b.Kind != cjNull && (b.Kind != cjBool || b.Bool) {
					setBad("config.policy.abandoned.block is set")
				}
			}
		case "cooldown":
			m.readCooldown(v, setBad)
		case "ignore-unreachable":
			setBad("config.policy.ignore-unreachable is set")
		default:
			setBad("config.policy has the custom policy %q", cjShort(mem.Key))
		}
	}

	if au := cfg.get("audit"); au != nil && au.Kind != cjNull {
		if au.Kind != cjObject {
			setBad("config.audit is not an object")
			return
		}
		if ba := au.get("block-abandoned"); ba != nil && ba.Kind != cjNull {
			if _, shadowed := policyKeys["abandoned"]; !shadowed && (ba.Kind != cjBool || ba.Bool) {
				setBad("config.audit.block-abandoned is set")
			}
		}
		if iu := au.get("ignore-unreachable"); iu != nil && iu.Kind != cjNull {
			setBad("config.audit.ignore-unreachable is set")
		}
	}
}

// polMembers returns the members of a policy object, none for any other form.
func polMembers(pol *cjValue) []cjMember {
	if pol == nil || pol.Kind != cjObject {
		return nil
	}
	return pol.Obj
}

// readCooldown reads config.policy.cooldown.
func (m *composerManifest) readCooldown(v *cjValue, setBad func(string, ...any)) {
	if v.Kind == cjBool && !v.Bool {
		return
	}
	if v.Kind != cjObject {
		setBad("config.policy.cooldown is neither an object nor false")
		return
	}
	// block set to false loosens the policy (versions inside the period are
	// reported, not withheld). What loosens is not taken over: the period is
	// kept all the same.
	if b := v.get("block"); b != nil && b.Kind != cjNull && b.Kind != cjBool {
		setBad("config.policy.cooldown.block is not a boolean")
		return
	}
	p := v.get("period")
	if p == nil || p.Kind == cjNull {
		return
	}
	secs, ok := composerPeriodSeconds(p)
	if !ok {
		setBad("config.policy.cooldown.period is not \"<n> <unit>\" or whole seconds, or is over ten years")
		return
	}
	m.CooldownSeconds = secs
}

// composerPeriodSeconds turns a cooldown period into seconds: "<n> <unit>"
// with a unit of second, minute, hour, day or week (or its plural), or a
// whole number of seconds. ok is false for any other form and for a period
// over ten years.
func composerPeriodSeconds(p *cjValue) (int64, bool) {
	var n, unit int64
	switch p.Kind {
	case cjNumber:
		if !composerIntegerRE.MatchString(p.Num) {
			return 0, false
		}
		v, err := strconv.ParseInt(p.Num, 10, 64)
		if err != nil {
			return 0, false
		}
		n, unit = v, 1
	case cjString:
		sub := composerPeriodRE.FindStringSubmatch(p.Str)
		if sub == nil {
			return 0, false
		}
		v, err := strconv.ParseInt(sub[1], 10, 64)
		if err != nil {
			return 0, false
		}
		n, unit = v, composerSecondsFor[sub[2]]
	default:
		return 0, false
	}
	if n > maxComposerCooldownSeconds/unit {
		return 0, false
	}
	return n * unit, true
}

// readRepositories reads the repositories key: a list of repository objects
// or an object of named ones. Packagist is disabled by {"packagist.org":
// false} (or "packagist") as a list entry or a member of the object.
func (m *composerManifest) readRepositories(r *cjValue) {
	if r == nil || r.Kind == cjNull {
		return
	}
	isPackagist := func(k string) bool { return k == "packagist.org" || k == "packagist" }
	// An entry that is the one member {"packagist.org": false} turns
	// Packagist off, in a list and as a value of the named form alike.
	turnsOff := func(e *cjValue) bool {
		return e.Kind == cjObject && len(e.Obj) == 1 && isPackagist(e.Obj[0].Key) &&
			e.Obj[0].Value.Kind == cjBool && !e.Obj[0].Value.Bool
	}
	switch r.Kind {
	case cjArray:
		for _, e := range r.Arr {
			if turnsOff(e) {
				m.PackagistDisabled = true
			} else {
				m.HasRepositories = true
			}
		}
	case cjObject:
		for _, mem := range r.Obj {
			if (isPackagist(mem.Key) && mem.Value.Kind == cjBool && !mem.Value.Bool) || turnsOff(mem.Value) {
				m.PackagistDisabled = true
			} else {
				m.HasRepositories = true
			}
		}
	default:
		m.HasRepositories = true
	}
}

// readExtra reads the parts of extra the plan acts on.
func (m *composerManifest) readExtra(ex *cjValue) {
	if mp := ex.get("merge-plugin"); mp != nil && mp.Kind != cjNull {
		m.HasMergePlugin = true
		m.readMergePlugin(mp)
	}
	if sy := ex.get("symfony"); sy != nil && sy.Kind == cjObject {
		if rq := sy.get("require"); rq != nil && rq.Kind != cjNull {
			m.HasFlexRequire = true
			if rq.Kind == cjString {
				m.FlexRequire = rq.Str
			}
		}
		if ep := sy.get("endpoint"); ep != nil && ep.Kind != cjNull {
			m.HasFlexEndpoint = true
		}
	}
	if ip := ex.get("installer-paths"); ip != nil && ip.Kind != cjNull {
		if ip.Kind != cjObject {
			m.InstallerPathsBad = true
			return
		}
		for _, mem := range ip.Obj {
			if mem.Value.Kind != cjArray {
				m.InstallerPathsBad = true
				continue
			}
			p := composerInstallerPath{Path: mem.Key}
			for _, sel := range mem.Value.Arr {
				if sel.Kind != cjString {
					m.InstallerPathsBad = true
					continue
				}
				p.Selectors = append(p.Selectors, sel.Str)
			}
			m.InstallerPaths = append(m.InstallerPaths, p)
		}
	}
}

// readMergePlugin reads extra.merge-plugin: an object whose include and
// require are a string or an array of strings and whose other documented keys
// (recurse, replace, ignore-duplicates, merge-dev, merge-extra,
// merge-extra-deep, merge-replace, merge-scripts) are booleans that only tune
// how included files merge. Any other form is unreadable.
func (m *composerManifest) readMergePlugin(mp *cjValue) {
	if mp.Kind != cjObject {
		m.MergeUnreadable = true
		return
	}
	for _, mem := range mp.Obj {
		switch mem.Key {
		case "include", "require":
			list, ok := composerStringOrList(mem.Value)
			if !ok {
				m.MergeUnreadable = true
			} else if mem.Key == "include" {
				m.MergeInclude = append(m.MergeInclude, list...)
			} else {
				m.MergeRequire = append(m.MergeRequire, list...)
			}
		case "recurse", "replace", "ignore-duplicates", "merge-dev", "merge-extra",
			"merge-extra-deep", "merge-replace", "merge-scripts":
			if mem.Value.Kind != cjBool && mem.Value.Kind != cjNull {
				m.MergeUnreadable = true
			}
		default:
			m.MergeUnreadable = true
		}
	}
}

// composerStringOrList reads a string or an array of strings. A null reads
// as no strings.
func composerStringOrList(v *cjValue) ([]string, bool) {
	switch v.Kind {
	case cjNull:
		return nil, true
	case cjString:
		return []string{v.Str}, true
	case cjArray:
		out := make([]string, 0, len(v.Arr))
		for _, e := range v.Arr {
			if e.Kind != cjString {
				return nil, false
			}
			out = append(out, e.Str)
		}
		return out, true
	}
	return nil, false
}

// composerRelevantKeys are the top-level keys of composer.json that Composer
// puts in the content hash of a lock.
var composerRelevantKeys = map[string]bool{
	"name": true, "version": true, "require": true, "require-dev": true,
	"conflict": true, "replace": true, "provide": true, "minimum-stability": true,
	"prefer-stable": true, "repositories": true, "extra": true,
}

// composerContentHashes returns the content hash Composer's
// Locker::getContentHash makes of a composer.json: the MD5 of the PHP
// json_encode (no options) of the relevant keys, ordered by key. Composer
// 2.11 and later add config.policy to the relevant content and earlier
// versions do not, so a file with a config.policy has two hashes; a file
// without one has the same value in both.
//
// An error means the hash cannot be worked out here: the file is not a JSON
// object within the bounds, or a relevant value is a number PHP writes in a
// form that depends on the environment (a fraction or exponent, or an integer
// outside int64).
func composerContentHashes(data []byte) (withPolicy, withoutPolicy string, err error) {
	root, err := readComposerManifestJSON(data)
	if err != nil {
		return "", "", err
	}
	withPolicy, err = composerContentHash(root, true)
	if err != nil {
		return "", "", err
	}
	withoutPolicy, err = composerContentHash(root, false)
	if err != nil {
		return "", "", err
	}
	return withPolicy, withoutPolicy, nil
}

// composerContentHash is the hash of one reading of the relevant content.
func composerContentHash(root *cjValue, withPolicy bool) (string, error) {
	type entry struct {
		key string
		val func(sb *strings.Builder) error
	}
	var entries []entry
	for _, mem := range root.Obj {
		if composerRelevantKeys[mem.Key] {
			v := mem.Value
			entries = append(entries, entry{mem.Key, func(sb *strings.Builder) error { return phpEncodeValue(sb, v) }})
		}
	}
	if cfg := root.get("config"); cfg != nil && cfg.Kind == cjObject {
		subs := []string{"platform"}
		if withPolicy {
			subs = append(subs, "policy")
		}
		var picked []cjMember
		for _, k := range subs {
			if v := cfg.get(k); v != nil && v.Kind != cjNull {
				picked = append(picked, cjMember{Key: k, Value: v})
			}
		}
		if len(picked) > 0 {
			entries = append(entries, entry{"config", func(sb *strings.Builder) error {
				return phpEncodeObject(sb, picked)
			}})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].key < entries[j].key })

	var sb strings.Builder
	if len(entries) == 0 {
		sb.WriteString("[]")
	} else {
		sb.WriteByte('{')
		for i, e := range entries {
			if i > 0 {
				sb.WriteByte(',')
			}
			phpEncodeString(&sb, e.key)
			sb.WriteByte(':')
			if err := e.val(&sb); err != nil {
				return "", err
			}
		}
		sb.WriteByte('}')
	}
	sum := md5.Sum([]byte(sb.String()))
	return hex.EncodeToString(sum[:]), nil
}

// phpEncodeValue writes v as PHP's json_decode($s, true) followed by
// json_encode($v) with no options makes it. It returns an error for a number
// whose PHP form depends on the environment.
func phpEncodeValue(sb *strings.Builder, v *cjValue) error {
	switch v.Kind {
	case cjNull:
		sb.WriteString("null")
	case cjBool:
		if v.Bool {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case cjNumber:
		if strings.ContainsAny(v.Num, ".eE") {
			return fmt.Errorf("the number %s has a fraction or exponent", cjShort(v.Num))
		}
		n, err := strconv.ParseInt(v.Num, 10, 64)
		if err != nil {
			return fmt.Errorf("the integer %s is outside int64", cjShort(v.Num))
		}
		// "-0" is the integer 0 in PHP.
		sb.WriteString(strconv.FormatInt(n, 10))
	case cjString:
		phpEncodeString(sb, v.Str)
	case cjArray:
		sb.WriteByte('[')
		for i, e := range v.Arr {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := phpEncodeValue(sb, e); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case cjObject:
		return phpEncodeObject(sb, v.Obj)
	default:
		return errors.New("unknown JSON kind")
	}
	return nil
}

// phpEncodeObject writes the members as a PHP array: a list when its keys
// are the integers 0..n-1 in order (the keys PHP turns into integers are the
// canonical decimal int64 strings), an object otherwise, and "[]" when empty.
func phpEncodeObject(sb *strings.Builder, mems []cjMember) error {
	if len(mems) == 0 {
		sb.WriteString("[]")
		return nil
	}
	isList := true
	for i, mem := range mems {
		if mem.Key != strconv.Itoa(i) {
			isList = false
			break
		}
	}
	if isList {
		sb.WriteByte('[')
		for i, mem := range mems {
			if i > 0 {
				sb.WriteByte(',')
			}
			if err := phpEncodeValue(sb, mem.Value); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
		return nil
	}
	sb.WriteByte('{')
	for i, mem := range mems {
		if i > 0 {
			sb.WriteByte(',')
		}
		phpEncodeString(sb, mem.Key)
		sb.WriteByte(':')
		if err := phpEncodeValue(sb, mem.Value); err != nil {
			return err
		}
	}
	sb.WriteByte('}')
	return nil
}

// phpEncodeString writes s as json_encode does with no options: "/" as "\/",
// every non-ASCII character as \u escapes in lower case hex (a surrogate pair
// beyond the BMP), control characters as \b \f \n \r \t or \u00xx.
func phpEncodeString(sb *strings.Builder, s string) {
	const hexDigits = "0123456789abcdef"
	u := func(c rune) {
		sb.WriteString(`\u`)
		sb.WriteByte(hexDigits[c>>12&0xf])
		sb.WriteByte(hexDigits[c>>8&0xf])
		sb.WriteByte(hexDigits[c>>4&0xf])
		sb.WriteByte(hexDigits[c&0xf])
	}
	sb.WriteByte('"')
	for _, c := range s {
		switch {
		case c == '"':
			sb.WriteString(`\"`)
		case c == '\\':
			sb.WriteString(`\\`)
		case c == '/':
			sb.WriteString(`\/`)
		case c == '\b':
			sb.WriteString(`\b`)
		case c == '\f':
			sb.WriteString(`\f`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c < 0x20:
			u(c)
		case c < 0x80:
			sb.WriteRune(c)
		case c < 0x10000:
			u(c)
		default:
			c -= 0x10000
			u(0xD800 | c>>10)
			u(0xDC00 | c&0x3FF)
		}
	}
	sb.WriteByte('"')
}
