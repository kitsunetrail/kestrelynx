package remediation

import (
	"regexp"
	"sort"
	"strings"
)

// maxGemVersionLen bounds the length of a version or requirement string the
// plan reads.
const maxGemVersionLen = 64

// gemVersionRE is the form of a version the plan accepts: digits first, then
// dot-separated alphanumeric parts, in ASCII. RubyGems takes more spellings
// (a "-" that stands for ".pre."), which a lockfile does not write.
var gemVersionRE = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)

// gemSegment is one part of a version: a number (kept as the decimal string
// without leading zeros, so a number of any size compares correctly) or a
// run of letters.
type gemSegment struct {
	text  string
	isNum bool
}

// gemVersion is a RubyGems version (Gem::Version): its segments are the runs
// of digits and of letters, split also where a digit meets a letter.
type gemVersion struct {
	segs []gemSegment
	// src is the text the version was read from, which RubyGems normalizes
	// (see canonical); empty for a version made of segments.
	src string
}

// parseGemVersion reads a version as RubyGems does, within the form
// gemVersionRE accepts.
func parseGemVersion(s string) (gemVersion, bool) {
	if len(s) > maxGemVersionLen || !gemVersionRE.MatchString(s) {
		return gemVersion{}, false
	}
	var segs []gemSegment
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '.':
			i++
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			segs = append(segs, gemSegment{text: trimZeros(s[i:j]), isNum: true})
			i = j
		default:
			j := i
			for j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z')) {
				j++
			}
			segs = append(segs, gemSegment{text: s[i:j]})
			i = j
		}
	}
	return gemVersion{segs: segs, src: s}, true
}

// String writes the version with its segments joined by ".".
func (v gemVersion) String() string {
	parts := make([]string, len(v.segs))
	for i, s := range v.segs {
		parts[i] = s.text
	}
	return strings.Join(parts, ".")
}

// prerelease reports whether the version has a letter in it.
func (v gemVersion) prerelease() bool {
	for _, s := range v.segs {
		if !s.isNum {
			return true
		}
	}
	return false
}

// isLetter reports whether c is an ASCII letter.
func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// canonical is the segments RubyGems compares (Gem::Version#canonical_segments),
// made the way it makes them from the version's text as it was written (1.a0b
// is 1, a, 0, b, and 1.a.b is 1, a, b): a trailing run of dots
// and zeros that follows a letter or a dot is dropped, and when the version
// has a letter, so is the first run of zeros and dots that starts the text or
// follows a dot and is followed by a letter. 1.2 and 1.2.0 are one, so are
// 1.0.0.a and 1.a, and so are 1.a.0.b and 1.a.b.
func (v gemVersion) canonical() []gemSegment {
	s := v.src
	if s == "" {
		s = v.String()
	}
	// A trailing run of [.0] that follows a letter or a dot: the leftmost
	// start of one.
	k := len(s)
	for k > 0 && (s[k-1] == '.' || s[k-1] == '0') {
		k--
	}
	for p := k; p < len(s); p++ {
		if p >= 1 && (s[p-1] == '.' || isLetter(s[p-1])) {
			s = s[:p]
			break
		}
	}
	if v.prerelease() {
		// The first run of [0.] that begins the text or follows a dot and is
		// followed by a letter.
		for p := 0; p < len(s); p++ {
			if p > 0 && s[p-1] != '.' {
				continue
			}
			e := p
			for e < len(s) && (s[e] == '0' || s[e] == '.') {
				e++
			}
			if e > p && e < len(s) && isLetter(s[e]) {
				s = s[:p] + s[e:]
				break
			}
		}
	}
	var out []gemSegment
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			out = append(out, gemSegment{text: trimZeros(s[i:j]), isNum: true})
			i = j
		case isLetter(c):
			j := i
			for j < len(s) && isLetter(s[j]) {
				j++
			}
			out = append(out, gemSegment{text: s[i:j]})
			i = j
		default:
			i++
		}
	}
	return out
}

// compare orders two versions as Gem::Version#<=> does: segment by segment,
// a missing segment being 0, a letter segment below any number and letter
// segments by their bytes.
func (v gemVersion) compare(o version) int {
	w := o.(gemVersion)
	a, b := v.canonical(), w.canonical()
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	zero := gemSegment{text: "0", isNum: true}
	for i := 0; i < n; i++ {
		x, y := zero, zero
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		switch {
		case x == y:
			continue
		case !x.isNum && y.isNum:
			return -1
		case x.isNum && !y.isNum:
			return 1
		case x.isNum:
			return cmpNum(x.text, y.text)
		}
		return strings.Compare(x.text, y.text)
	}
	return 0
}

// release is the version without its letter segments and what follows them
// (Gem::Version#release): 1.3.0.pre is 1.3.0.
func (v gemVersion) release() gemVersion {
	for i, s := range v.segs {
		if !s.isNum {
			return gemVersion{segs: v.segs[:i:i]}
		}
	}
	return v
}

// bump is the first version above every version that shares the leading
// segments of this one (Gem::Version#bump): the release part without its last
// segment (when there is more than one), with the new last one increased by 1.
// 1.2.3 bumps to 1.3 and 1.2 to 2.
func (v gemVersion) bump() gemVersion {
	segs := append([]gemSegment{}, v.release().segs...)
	if len(segs) > 1 {
		segs = segs[:len(segs)-1]
	}
	last := segs[len(segs)-1]
	segs[len(segs)-1] = gemSegment{text: incrementDecimal(last.text), isNum: true}
	return gemVersion{segs: segs}
}

// incrementDecimal adds 1 to a decimal string of any length.
func incrementDecimal(s string) string {
	b := []byte(s)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < '9' {
			b[i]++
			return string(b)
		}
		b[i] = '0'
	}
	return "1" + string(b)
}

// gemSeries names the series of releases a version belongs to, for the
// choice of fixes an update of the lockfile may move to: from 1.0 on the
// major version, below it the minor version (so 0.0.x is one series). ok is
// false for a version that does not parse.
func gemSeries(s string) (string, bool) {
	v, ok := parseGemVersion(s)
	if !ok {
		return "", false
	}
	num := func(i int) string {
		if i < len(v.segs) && v.segs[i].isNum {
			return v.segs[i].text
		}
		return "0"
	}
	if num(0) != "0" {
		return num(0), true
	}
	return "0." + num(1), true
}

// --- requirements ---

// gemReq is one requirement of a Gem::Requirement: an operator and a version.
type gemReq struct {
	op string
	v  gemVersion
}

// gemOps are the operators the plan reads.
var gemOps = map[string]bool{"=": true, "!=": true, ">": true, "<": true, ">=": true, "<=": true, "~>": true}

// parseGemRequirement reads "<op> <version>", or a bare version, which means
// "=".
func parseGemRequirement(s string) (gemReq, bool) {
	if len(s) > maxGemVersionLen+4 {
		return gemReq{}, false
	}
	op, ver := "=", s
	if i := strings.IndexByte(s, ' '); i >= 0 {
		op, ver = s[:i], s[i+1:]
		if !gemOps[op] {
			return gemReq{}, false
		}
	} else if s != "" && !(s[0] >= '0' && s[0] <= '9') {
		return gemReq{}, false
	}
	v, ok := parseGemVersion(ver)
	if !ok {
		return gemReq{}, false
	}
	return gemReq{op: op, v: v}, true
}

// parseGemRequirements reads every requirement of a list (they all apply). An
// empty list is the default requirement, ">= 0", which a pre-release of 0 does
// not meet.
func parseGemRequirements(list []string) ([]gemReq, bool) {
	if len(list) == 0 {
		list = []string{">= 0"}
	}
	out := make([]gemReq, 0, len(list))
	for _, s := range list {
		r, ok := parseGemRequirement(s)
		if !ok {
			return nil, false
		}
		out = append(out, r)
	}
	return out, true
}

// satisfiedBy applies the operator as Gem::Requirement does. "~> r" holds for
// the versions from r up to, not including, r with its last written segment
// dropped and the one before it increased; the pre-release parts of a version
// do not count towards that upper bound.
func (r gemReq) satisfiedBy(v gemVersion) bool {
	c := v.compare(r.v)
	switch r.op {
	case "=":
		return c == 0
	case "!=":
		return c != 0
	case ">":
		return c > 0
	case "<":
		return c < 0
	case ">=":
		return c >= 0
	case "<=":
		return c <= 0
	case "~>":
		return c >= 0 && v.release().compare(r.v.bump()) < 0
	}
	return false
}

// gemRequirementsSatisfiedBy reports whether the version meets all of the
// requirements.
func gemRequirementsSatisfiedBy(reqs []gemReq, v gemVersion) bool {
	for _, r := range reqs {
		if !r.satisfiedBy(v) {
			return false
		}
	}
	return true
}

// gemRequirementsAllow reports whether the version, as a string, meets all of
// the requirement strings; ok is false when any of them does not parse.
func gemRequirementsAllow(list []string, version string) (allowed, ok bool) {
	reqs, ok := parseGemRequirements(list)
	if !ok {
		return false, false
	}
	v, ok := parseGemVersion(version)
	if !ok {
		return false, false
	}
	return gemRequirementsSatisfiedBy(reqs, v), true
}

// normalizeGemRequirements writes a set of requirements in a form that is
// equal for equal sets: sorted, without repeats and without the default
// requirement ">= 0". A version is written by its canonical segments, except
// after "~>", which keeps the segments as written because the number of them
// is what sets the upper bound (~> 1.2 and ~> 1.2.0 differ). ok is false when
// a requirement does not parse.
func normalizeGemRequirements(list []string) ([]string, bool) {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range list {
		r, ok := parseGemRequirement(s)
		if !ok {
			return nil, false
		}
		var text string
		if r.op == "~>" {
			text = r.v.String()
		} else {
			segs := r.v.canonical()
			if len(segs) == 0 {
				segs = []gemSegment{{text: "0", isNum: true}}
			}
			text = gemVersion{segs: segs}.String()
		}
		if r.op == ">=" && text == "0" {
			continue
		}
		n := r.op + " " + text
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, true
}

// sameGemRequirements reports whether two lists of requirement strings are
// the same set, whatever their order and spelling (see
// normalizeGemRequirements); false also when either does not parse.
func sameGemRequirements(a, b []string) bool {
	na, ok1 := normalizeGemRequirements(a)
	nb, ok2 := normalizeGemRequirements(b)
	if !ok1 || !ok2 || len(na) != len(nb) {
		return false
	}
	for i := range na {
		if na[i] != nb[i] {
			return false
		}
	}
	return true
}
