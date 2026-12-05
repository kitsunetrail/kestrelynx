package remediation

import (
	"regexp"
	"sort"
	"strings"
)

// Bounds on the Gemfile.lock the plan reads. The largest lockfile measured
// among public applications has 469 gems from rubygems.org and 41 sections of
// git and path sources in 100 KB.
const (
	maxBundlerLockBytes = 4 << 20
	maxBundlerLockLines = 100000
	// maxBundlerGemNames bounds the distinct gem names across all sources. It
	// is not lower than maxGemIndexNames, the number of names an update looks
	// up, so that the budget of lookups is what decides a large lockfile.
	maxBundlerGemNames = 1000
	// maxBundlerSources bounds the GIT and PATH sections.
	maxBundlerSources = 64
	// maxBundlerReqs bounds the requirements of one dependency.
	maxBundlerReqs = 16
)

// rubygemsRemote is the one remote of the GEM section the plan handles.
const rubygemsRemote = "https://rubygems.org/"

// The forms of the names a Gemfile.lock holds. Only strings that match are
// read, so nothing a lockfile holds reaches a generated Ruby file in another
// form.
var (
	gemNameRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	gemPlatformRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	gemReqRE      = regexp.MustCompile(`^(=|!=|>|<|>=|<=|~>) [0-9]+(\.[0-9A-Za-z]+)*$`)
	gemSha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)

	lockSpecRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,127}) \(([0-9]+(?:\.[0-9A-Za-z]+)*)(?:-([a-z0-9][a-z0-9_.-]*))?\)$`)
	lockDepRE  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,127})(?: \((.+)\))?$`)
	lockSumRE  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,127}) \(([0-9]+(?:\.[0-9A-Za-z]+)*)(?:-([a-z0-9][a-z0-9_.-]*))?\)(?: (sha256=[0-9a-f]{64}|\S+))?$`)

	lockSettingRE = regexp.MustCompile(`^  ([a-z]+): ([!-~]+)$`)
	lockRubyRE    = regexp.MustCompile(`^ {2,3}ruby ([0-9]+\.[0-9]+\.[0-9]+)(?:p[0-9]+)?$`)
	lockBundledRE = regexp.MustCompile(`^ {2,3}([0-9]+\.[0-9]+\.[0-9]+)$`)
	lockABIRE     = regexp.MustCompile(`^  [0-9A-Za-z][0-9A-Za-z._-]*$`)
	rubyFileRE    = regexp.MustCompile(`^(?:ruby-)?([0-9]+\.[0-9]+\.[0-9]+)$`)
)

// minBundlerVersion is the oldest Bundler whose lockfiles the plan reads.
const minBundlerVersion = "2.5.0"

// cooldownBundlerVersion is the first Bundler that reads a cooldown setting
// in a Gemfile.
const cooldownBundlerVersion = "4.0.13"

// bundlerSection is one block of a Gemfile.lock, with the bytes it takes.
type bundlerSection struct {
	Title string // the header line: GEM, GIT, PATH, PLATFORMS, ...
	// Start and End are the byte range of the block in the file: from the
	// header to just after the last line's newline. The blank line between
	// two blocks is outside of both.
	Start, End int
	Raw        string // the bytes of that range
}

// bundlerDep is one dependency line of a spec: a name and the requirements
// that all apply (none for any version).
type bundlerDep struct {
	Name string
	Reqs []string
	Raw  string // the line without its indentation
}

// bundlerSpec is one gem of a source section: a row of one version and
// platform ("" for the ruby platform) and what it depends on.
type bundlerSpec struct {
	Name     string
	Version  string
	Platform string
	Deps     []bundlerDep
	Lines    []string // the spec line and its dependency lines, as written
}

// bundlerSource is a GEM, GIT or PATH section.
type bundlerSource struct {
	Kind    string // "GEM", "GIT" or "PATH"
	Section int    // the index in bundlerLock.Sections
	// Ordinal is the position among the GIT and PATH sections in file order,
	// -1 for the GEM section.
	Ordinal int
	Remote  string
	// Header holds the lines between the section title and "specs:" as
	// written, the remote included.
	Header []string
	Specs  []bundlerSpec
}

// bundlerDirectDep is a line of DEPENDENCIES.
type bundlerDirectDep struct {
	Name string
	Reqs []string
	Bang bool // the gem comes from a git or path source
	Raw  string
}

// bundlerChecksum is a line of CHECKSUMS.
type bundlerChecksum struct {
	Name     string
	Version  string
	Platform string
	Sha256   string // "" for a gem without one (a git or path source)
	Raw      string
}

// bundlerLock is a Gemfile.lock the plan accepts, with what later steps need
// to compare sections byte for byte and to put sections back in place.
type bundlerLock struct {
	Raw      string
	Sections []bundlerSection
	Gem      *bundlerSource
	Sources  []*bundlerSource // the GIT and PATH sections in file order

	Platforms    []string
	Dependencies []bundlerDirectDep
	// MissingFromSpecs names the direct dependencies, other than bundler,
	// that no source lists (gems a platform of the lockfile does not install).
	MissingFromSpecs []string

	// RubyVersion is "x.y.z" from the RUBY VERSION section, "" when there is
	// none.
	RubyVersion string
	// BundledWith is the Bundler version that wrote the lockfile.
	BundledWith string

	Checksums    []bundlerChecksum
	HasChecksums bool
	RubyABIs     []string
	HasRubyABIs  bool

	// owner maps a gem name to its source: Sources index, or -1 for GEM.
	owner map[string]int
}

func lockUnusable(format string, args ...any) *UnsupportedError {
	return unsupported(ReasonDependencyFileUnusable, "Gemfile.lock: "+format, args...)
}

func lockUnsupported(format string, args ...any) *UnsupportedError {
	return unsupported(ReasonUnsupportedLockfile, "Gemfile.lock: "+format, args...)
}

// platformIsWindowsOrJava reports whether a lockfile platform is one of the
// families (windows, java) for which a Gemfile commonly lists gems that the
// lockfile has no row for.
func platformIsWindowsOrJava(p string) bool {
	for _, w := range []string{"mingw", "mswin", "windows", "cygwin", "java", "jruby"} {
		if strings.Contains(p, w) {
			return true
		}
	}
	return false
}

// parseBundlerLock reads a Gemfile.lock of the form the plan handles and
// refuses the rest with an UnsupportedError.
//
// The file is ASCII, made of blocks separated by one blank line, each a title
// and indented lines. It has exactly one GEM section whose remote is
// rubygems.org, any number of GIT and PATH sections (whose gems have no
// platform), PLATFORMS, DEPENDENCIES and BUNDLED WITH (2.5.0 or later), and
// optionally RUBY VERSION (of ruby itself, not another implementation), CHECKSUMS and
// RUBY ABIS. CONTENT ADDRESSES, PLUGIN SOURCE and every other section are
// refused. A gem comes from one source with one version; a gem of
// DEPENDENCIES is marked "!" exactly when a git or path source has it; and
// a gem of DEPENDENCIES that no source lists is accepted only when no
// platform of the lockfile is a windows or java one (bundler itself is
// resolved from BUNDLED WITH, which has to meet its requirement).
func parseBundlerLock(data []byte) (*bundlerLock, error) {
	if len(data) > maxBundlerLockBytes {
		return nil, lockUnsupported("the file is %d bytes, over the limit of %d", len(data), maxBundlerLockBytes)
	}
	for i, c := range data {
		if (c < 0x20 && c != '\n') || c >= 0x7f {
			return nil, lockUnusable("byte %d is not printable ASCII", i)
		}
	}
	text := string(data)
	if text == "" || !strings.HasSuffix(text, "\n") {
		return nil, lockUnusable("the file is empty or does not end with a newline")
	}
	if strings.Count(text, "\n") > maxBundlerLockLines {
		return nil, lockUnsupported("the file has more than %d lines", maxBundlerLockLines)
	}
	l := &bundlerLock{Raw: text, owner: map[string]int{}}

	// Split into blocks.
	type block struct {
		start, end int
		lines      []string
	}
	var blocks []block
	pos := 0
	var cur *block
	for _, line := range strings.SplitAfter(text, "\n") {
		if line == "" {
			break
		}
		body := strings.TrimSuffix(line, "\n")
		start := pos
		pos += len(line)
		if body == "" {
			if cur == nil {
				return nil, lockUnusable("a blank line where a section should start")
			}
			cur.end = start
			blocks = append(blocks, *cur)
			cur = nil
			continue
		}
		if cur == nil {
			if body[0] == ' ' {
				return nil, lockUnusable("an indented line %q outside a section", clip(body, 60))
			}
			cur = &block{start: start}
			cur.lines = append(cur.lines, body)
			continue
		}
		if body[0] != ' ' {
			return nil, lockUnusable("the section %q has no blank line before %q", cur.lines[0], clip(body, 60))
		}
		if strings.TrimRight(body, " ") != body {
			return nil, lockUnusable("a line of %q ends with a space", cur.lines[0])
		}
		cur.lines = append(cur.lines, body)
	}
	if cur == nil {
		return nil, lockUnusable("the file ends with a blank line")
	}
	cur.end = len(text)
	blocks = append(blocks, *cur)

	seen := map[string]bool{}
	for i, b := range blocks {
		title := b.lines[0]
		body := b.lines[1:]
		sec := bundlerSection{Title: title, Start: b.start, End: b.end, Raw: text[b.start:b.end]}
		l.Sections = append(l.Sections, sec)
		switch title {
		case "GEM", "GIT", "PATH":
			src, err := parseBundlerSource(title, body)
			if err != nil {
				return nil, err
			}
			src.Section = i
			src.Ordinal = -1
			if title == "GEM" {
				if l.Gem != nil {
					return nil, lockUnsupported("there is more than one GEM section")
				}
				l.Gem = src
			} else {
				src.Ordinal = len(l.Sources)
				l.Sources = append(l.Sources, src)
				if len(l.Sources) > maxBundlerSources {
					return nil, lockUnsupported("there are more than %d GIT and PATH sections", maxBundlerSources)
				}
			}
			continue
		case "PLATFORMS", "DEPENDENCIES", "RUBY VERSION", "BUNDLED WITH", "CHECKSUMS", "RUBY ABIS":
			if seen[title] {
				return nil, lockUnusable("the section %s is given twice", title)
			}
			seen[title] = true
		case "CONTENT ADDRESSES":
			return nil, lockUnsupported("the section CONTENT ADDRESSES is not handled")
		case "PLUGIN SOURCE":
			return nil, lockUnsupported("the section PLUGIN SOURCE is not handled")
		default:
			return nil, lockUnsupported("the section %q is not one this version reads", clip(title, 40))
		}
		var err error
		switch title {
		case "PLATFORMS":
			err = l.parsePlatforms(body)
		case "DEPENDENCIES":
			err = l.parseDirectDeps(body)
		case "RUBY VERSION":
			err = l.parseRubyVersion(body)
		case "BUNDLED WITH":
			err = l.parseBundledWith(body)
		case "CHECKSUMS":
			err = l.parseChecksums(body)
		case "RUBY ABIS":
			err = l.parseRubyABIs(body)
		}
		if err != nil {
			return nil, err
		}
	}
	if l.Gem == nil {
		return nil, lockUnsupported("there is no GEM section")
	}
	for _, t := range []string{"PLATFORMS", "DEPENDENCIES", "BUNDLED WITH"} {
		if !seen[t] {
			return nil, lockUnusable("the section %s is missing", t)
		}
	}
	if err := l.checkSources(); err != nil {
		return nil, err
	}
	return l, nil
}

// parseBundlerSource reads the lines of a GEM, GIT or PATH section below its
// title.
func parseBundlerSource(kind string, lines []string) (*bundlerSource, error) {
	src := &bundlerSource{Kind: kind}
	allowed := map[string]bool{"remote": true}
	switch kind {
	case "GIT":
		for _, k := range []string{"revision", "ref", "branch", "tag", "glob", "submodules"} {
			allowed[k] = true
		}
	case "PATH":
		allowed["glob"] = true
	}
	i := 0
	keys := map[string]bool{}
	for ; i < len(lines) && lines[i] != "  specs:"; i++ {
		line := lines[i]
		m := lockSettingRE.FindStringSubmatch(line)
		if m == nil {
			return nil, lockUnusable("%s: the line %q is not a setting of the source", kind, clip(line, 60))
		}
		if !allowed[m[1]] {
			return nil, lockUnsupported("%s: the setting %q is not one this version reads", kind, m[1])
		}
		if keys[m[1]] {
			return nil, lockUnsupported("%s: the setting %q is given twice", kind, m[1])
		}
		keys[m[1]] = true
		if m[1] == "remote" {
			src.Remote = m[2]
		}
		src.Header = append(src.Header, line)
	}
	if i == len(lines) {
		return nil, lockUnusable("%s: there is no specs line", kind)
	}
	if !keys["remote"] {
		return nil, lockUnusable("%s: there is no remote", kind)
	}
	if kind == "GEM" {
		if len(src.Header) != 1 || src.Remote != rubygemsRemote {
			return nil, unsupported(ReasonUnsupportedSource, "Gemfile.lock: the GEM section's remote is %q; only %s is handled", clip(strings.Join(src.Header, " "), 100), rubygemsRemote)
		}
	}
	i++
	for ; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(line, "      ") {
			if len(src.Specs) == 0 {
				return nil, lockUnusable("%s: a dependency line comes before any gem", kind)
			}
			dep, err := parseLockDep(strings.TrimPrefix(line, "      "))
			if err != nil {
				return nil, err
			}
			sp := &src.Specs[len(src.Specs)-1]
			sp.Deps = append(sp.Deps, dep)
			sp.Lines = append(sp.Lines, line)
			continue
		}
		if !strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "     ") {
			return nil, lockUnusable("%s: the line %q is not a gem or a dependency", kind, clip(line, 60))
		}
		m := lockSpecRE.FindStringSubmatch(strings.TrimPrefix(line, "    "))
		if m == nil {
			return nil, lockUnusable("%s: the line %q is not a gem and version", kind, clip(line, 60))
		}
		if _, ok := parseGemVersion(m[2]); !ok {
			return nil, lockUnusable("%s: %q is not a version", kind, clip(m[2], 40))
		}
		if m[3] != "" && !gemPlatformRE.MatchString(m[3]) {
			return nil, lockUnusable("%s: %q is not a platform", kind, clip(m[3], 40))
		}
		if m[3] == "ruby" {
			return nil, lockUnsupported("%s: %s (%s-ruby) names the ruby platform, which a row of no platform is", kind, m[1], m[2])
		}
		if kind != "GEM" && m[3] != "" {
			return nil, lockUnsupported("%s: %s has the platform %s; gems of git and path sources have none", kind, m[1], m[3])
		}
		src.Specs = append(src.Specs, bundlerSpec{Name: m[1], Version: m[2], Platform: m[3], Lines: []string{line}})
	}
	return src, nil
}

// parseLockDep reads "name" or "name (req, req)".
func parseLockDep(s string) (bundlerDep, error) {
	m := lockDepRE.FindStringSubmatch(s)
	if m == nil {
		return bundlerDep{}, lockUnusable("%q is not a dependency", clip(s, 60))
	}
	d := bundlerDep{Name: m[1], Raw: s}
	if m[2] != "" {
		reqs, err := parseLockReqs(m[2])
		if err != nil {
			return bundlerDep{}, err
		}
		d.Reqs = reqs
	}
	return d, nil
}

// parseLockReqs reads "req, req".
func parseLockReqs(s string) ([]string, error) {
	parts := strings.Split(s, ", ")
	if len(parts) > maxBundlerReqs {
		return nil, lockUnsupported("a dependency has more than %d requirements", maxBundlerReqs)
	}
	for _, p := range parts {
		if len(p) > maxGemVersionLen+4 || !gemReqRE.MatchString(p) {
			return nil, lockUnusable("%q is not a requirement", clip(p, 60))
		}
		if _, ok := parseGemRequirement(p); !ok {
			return nil, lockUnusable("%q is not a requirement", clip(p, 60))
		}
	}
	return parts, nil
}

func (l *bundlerLock) parsePlatforms(lines []string) error {
	if len(lines) == 0 {
		return lockUnusable("PLATFORMS is empty")
	}
	seen := map[string]bool{}
	for _, line := range lines {
		p, ok := strings.CutPrefix(line, "  ")
		if !ok || !gemPlatformRE.MatchString(p) {
			return lockUnusable("%q is not a platform", clip(line, 60))
		}
		if seen[p] {
			return lockUnusable("the platform %s is listed twice", p)
		}
		seen[p] = true
		l.Platforms = append(l.Platforms, p)
	}
	return nil
}

func (l *bundlerLock) parseDirectDeps(lines []string) error {
	seen := map[string]bool{}
	for _, line := range lines {
		s, ok := strings.CutPrefix(line, "  ")
		if !ok || strings.HasPrefix(s, " ") {
			return lockUnusable("DEPENDENCIES: the line %q is not indented by two spaces", clip(line, 60))
		}
		d := bundlerDirectDep{Raw: s}
		if t, bang := strings.CutSuffix(s, "!"); bang {
			s, d.Bang = t, true
		}
		dep, err := parseLockDep(s)
		if err != nil {
			return err
		}
		d.Name, d.Reqs = dep.Name, dep.Reqs
		if seen[d.Name] {
			return lockUnusable("DEPENDENCIES lists %s twice", d.Name)
		}
		seen[d.Name] = true
		l.Dependencies = append(l.Dependencies, d)
	}
	return nil
}

func (l *bundlerLock) parseRubyVersion(lines []string) error {
	if len(lines) != 1 {
		return lockUnusable("RUBY VERSION has %d lines, not 1", len(lines))
	}
	m := lockRubyRE.FindStringSubmatch(lines[0])
	if m == nil {
		if t := strings.TrimLeft(lines[0], " "); !strings.HasPrefix(t, "ruby ") || strings.Contains(t, "(") {
			return lockUnsupported("RUBY VERSION is %q; only ruby itself is handled", clip(strings.TrimSpace(lines[0]), 60))
		}
		return lockUnusable("RUBY VERSION is %q, not ruby x.y.z or ruby x.y.zpN", clip(strings.TrimSpace(lines[0]), 60))
	}
	if _, ok := parseGemVersion(m[1]); !ok {
		return lockUnusable("RUBY VERSION is %q, not a version of a length the plan reads", clip(m[1], 40))
	}
	l.RubyVersion = m[1]
	return nil
}

func (l *bundlerLock) parseBundledWith(lines []string) error {
	if len(lines) != 1 {
		return lockUnusable("BUNDLED WITH has %d lines, not 1", len(lines))
	}
	m := lockBundledRE.FindStringSubmatch(lines[0])
	if m == nil {
		return lockUnusable("BUNDLED WITH is %q, not x.y.z", clip(strings.TrimSpace(lines[0]), 60))
	}
	if _, ok := parseGemVersion(m[1]); !ok {
		return lockUnusable("BUNDLED WITH is %q, not a version of a length the plan reads", clip(m[1], 40))
	}
	if c, ok := compareVersions(schemeRubyGems, m[1], minBundlerVersion); !ok || c < 0 {
		return lockUnsupported("BUNDLED WITH is %s; Bundler %s or later is handled", m[1], minBundlerVersion)
	}
	l.BundledWith = m[1]
	return nil
}

func (l *bundlerLock) parseChecksums(lines []string) error {
	l.HasChecksums = true
	seen := map[string]bool{}
	for _, line := range lines {
		s, ok := strings.CutPrefix(line, "  ")
		if !ok {
			return lockUnusable("CHECKSUMS: the line %q is not indented by two spaces", clip(line, 60))
		}
		m := lockSumRE.FindStringSubmatch(s)
		if m == nil {
			return lockUnusable("CHECKSUMS: the line %q is not a gem, a version and a checksum", clip(line, 60))
		}
		if m[3] != "" && !gemPlatformRE.MatchString(m[3]) {
			return lockUnusable("CHECKSUMS: %q is not a platform", clip(m[3], 40))
		}
		if m[3] == "ruby" {
			return lockUnsupported("CHECKSUMS: %s (%s-ruby) names the ruby platform, which a row of no platform is", m[1], m[2])
		}
		c := bundlerChecksum{Name: m[1], Version: m[2], Platform: m[3], Raw: s}
		if m[4] != "" {
			sum, ok := strings.CutPrefix(m[4], "sha256=")
			if !ok || !gemSha256RE.MatchString(sum) {
				return lockUnsupported("CHECKSUMS: %s has the checksum %q, which is not a sha256 value", m[1], clip(m[4], 20))
			}
			c.Sha256 = sum
		}
		if _, ok := parseGemVersion(c.Version); !ok {
			return lockUnusable("CHECKSUMS: %q is not a version", clip(c.Version, 40))
		}
		key := c.Name + "\x00" + c.Version + "\x00" + c.Platform
		if seen[key] {
			return lockUnusable("CHECKSUMS lists %s (%s) twice", c.Name, c.Version)
		}
		seen[key] = true
		l.Checksums = append(l.Checksums, c)
	}
	return nil
}

func (l *bundlerLock) parseRubyABIs(lines []string) error {
	l.HasRubyABIs = true
	for _, line := range lines {
		if !lockABIRE.MatchString(line) {
			return lockUnusable("RUBY ABIS: the line %q is not an ABI", clip(line, 60))
		}
		l.RubyABIs = append(l.RubyABIs, strings.TrimPrefix(line, "  "))
	}
	return nil
}

// checkSources applies the rules that tie the sections together.
func (l *bundlerLock) checkSources() error {
	all := append([]*bundlerSource{l.Gem}, l.Sources...)
	versionOf := map[string]string{}
	rows := map[string]bool{}
	for si, src := range all {
		sid := si - 1 // -1 for GEM, else the index in Sources
		for _, sp := range src.Specs {
			if sp.Name == "bundler" {
				return lockUnsupported("bundler is listed as a gem; it is resolved from BUNDLED WITH")
			}
			if o, ok := l.owner[sp.Name]; ok && o != sid {
				return lockUnsupported("%s comes from more than one source", sp.Name)
			}
			if _, ok := l.owner[sp.Name]; !ok && len(l.owner) >= maxBundlerGemNames {
				return lockUnsupported("there are more than %d gems", maxBundlerGemNames)
			}
			l.owner[sp.Name] = sid
			if v, ok := versionOf[sp.Name]; ok && v != sp.Version {
				return lockUnsupported("%s has more than one version (%s and %s)", sp.Name, v, sp.Version)
			}
			versionOf[sp.Name] = sp.Version
			key := sp.Name + "\x00" + sp.Version + "\x00" + sp.Platform
			if rows[key] {
				return lockUnusable("%s (%s) is listed twice", sp.Name, sp.Version)
			}
			rows[key] = true
		}
	}
	windowsOrJava := false
	for _, p := range l.Platforms {
		if platformIsWindowsOrJava(p) {
			windowsOrJava = true
		}
	}
	direct := map[string]bool{}
	for _, d := range l.Dependencies {
		direct[d.Name] = true
		if d.Name == "bundler" {
			if d.Bang {
				return lockUnusable("DEPENDENCIES marks bundler with !")
			}
			if ok, valid := gemRequirementsAllow(d.Reqs, l.BundledWith); !valid || !ok {
				return lockUnsupported("DEPENDENCIES asks for bundler %s, which BUNDLED WITH %s does not meet", strings.Join(d.Reqs, ", "), l.BundledWith)
			}
			continue
		}
		o, listed := l.owner[d.Name]
		switch {
		case !listed:
			if d.Bang {
				return lockUnusable("DEPENDENCIES marks %s with ! but no git or path source has it", d.Name)
			}
			if windowsOrJava {
				return lockUnsupported("DEPENDENCIES has %s, which no source lists, and PLATFORMS has a windows or java platform", d.Name)
			}
			l.MissingFromSpecs = append(l.MissingFromSpecs, d.Name)
		case o < 0 && d.Bang:
			return lockUnusable("DEPENDENCIES marks %s with ! but the GEM section has it", d.Name)
		case o >= 0 && !d.Bang:
			return lockUnusable("DEPENDENCIES lists %s without ! but a git or path source has it", d.Name)
		}
	}
	sort.Strings(l.MissingFromSpecs)
	return nil
}

// gemVersionOf is the one version of a gem across the sources, and whether a
// source lists the gem at all.
func (l *bundlerLock) gemVersionOf(name string) (string, bool) {
	o, ok := l.owner[name]
	if !ok {
		return "", false
	}
	src := l.Gem
	if o >= 0 {
		src = l.Sources[o]
	}
	for _, sp := range src.Specs {
		if sp.Name == name {
			return sp.Version, true
		}
	}
	return "", false
}

// inGemSection reports whether the gem comes from the GEM section.
func (l *bundlerLock) inGemSection(name string) bool {
	o, ok := l.owner[name]
	return ok && o < 0
}

// gemPlatforms are the platforms of the rows the GEM section has for a gem,
// sorted ("" is the ruby platform).
func (l *bundlerLock) gemPlatforms(name string) []string {
	var out []string
	for _, sp := range l.Gem.Specs {
		if sp.Name == name {
			out = append(out, sp.Platform)
		}
	}
	sort.Strings(out)
	return out
}

// platformsWindowsOrJava reports whether a platform of PLATFORMS is a windows
// or java one.
func (l *bundlerLock) platformsWindowsOrJava() bool {
	for _, p := range l.Platforms {
		if platformIsWindowsOrJava(p) {
			return true
		}
	}
	return false
}

// bundlerCooldownCapable reports whether the lockfile's Bundler reads a
// cooldown setting.
func (l *bundlerLock) bundlerCooldownCapable() bool {
	c, ok := compareVersions(schemeRubyGems, l.BundledWith, cooldownBundlerVersion)
	return ok && c >= 0
}

// parseRubyVersionFile reads a .ruby-version file: one line that is x.y.z or
// ruby-x.y.z.
func parseRubyVersionFile(data []byte) (string, error) {
	if len(data) > 64 {
		return "", unsupported(ReasonUnsupportedLockfile, ".ruby-version is %d bytes; one line of a version is expected", len(data))
	}
	s := strings.TrimSuffix(string(data), "\n")
	m := rubyFileRE.FindStringSubmatch(s)
	if m == nil {
		return "", unsupported(ReasonUnsupportedLockfile, ".ruby-version is %q, not x.y.z or ruby-x.y.z", clip(s, 40))
	}
	return m[1], nil
}

// projectRubyVersion is the Ruby version the project asks for: the RUBY
// VERSION of the lockfile, else the .ruby-version file (present says whether
// the file exists), else an UnsupportedError.
func projectRubyVersion(l *bundlerLock, rubyVersionFile []byte, present bool) (string, error) {
	if l.RubyVersion != "" {
		return l.RubyVersion, nil
	}
	if !present {
		return "", unsupported(ReasonUnsupportedLockfile, "Gemfile.lock has no RUBY VERSION and there is no .ruby-version, so the Ruby version is not known")
	}
	return parseRubyVersionFile(rubyVersionFile)
}

// rubySeries is "x.y" of an "x.y.z" version.
func rubySeries(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}
