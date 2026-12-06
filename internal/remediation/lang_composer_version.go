package remediation

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// maxComposerVersionLen bounds the length of a version string the plan
	// reads.
	maxComposerVersionLen = 128
	// maxComposerConstraintLen bounds the length of a requirement string.
	maxComposerConstraintLen = 8192
	// maxComposerConstraintTerms bounds the number of terms (the parts joined
	// by a space, a comma or "|") of a requirement.
	maxComposerConstraintTerms = 512
	// maxComposerNumberDigits bounds a run of digits in a requirement, so
	// that adding one to a number cannot overflow.
	maxComposerNumberDigits = 18
)

// composerMod is the stability suffix of a version as composer/semver spells
// it: a keyword with optional numbers ("beta2", "RC.1", "patch"), then an
// optional "dev". The expressions are matched case-insensitively.
const composerMod = `[._-]?(?:(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?`

// composerVR is the version part of a requirement term: up to four numbers
// followed by a suffix or by ".x-dev". It has the groups 1-4 (numbers), 5-7
// (the suffix) and 8 (".x-dev").
const composerVR = `v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:` + composerMod + `|\.([x*][.-]?dev))(?:\+\S+)?`

var (
	composerVersionRE   = regexp.MustCompile(`(?i)^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?` + composerMod + `$`)
	composerDateRE      = regexp.MustCompile(`(?i)^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})` + composerMod + `$`)
	composerDevSuffixRE = regexp.MustCompile(`(?i)^(.*?)[.-]?dev$`)
	composerBranchRE    = regexp.MustCompile(`(?i)^v?(\d+)(\.(?:\d+|x|\*))?(\.(?:\d+|x|\*))?(\.(?:\d+|x|\*))?$`)
	composerStabilityRE = regexp.MustCompile(`(?i)` + composerMod + `(?:\+.*)?$`)
	composerPlainRE     = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

	composerOrSplitRE   = regexp.MustCompile(`[\t\n\v\f\r ]*\|\|?[\t\n\v\f\r ]*`)
	composerAliasRE     = regexp.MustCompile(`^([^,\s]+) +as +([^,\s]+)$`)
	composerStabMarkRE  = regexp.MustCompile(`(?i)^([^,\s]*?)@(stable|rc|beta|alpha|dev)$`)
	composerWildAllRE   = regexp.MustCompile(`(?i)^(v)?[x*](\.[x*])*$`)
	composerTildeRE     = regexp.MustCompile(`(?i)^~>?` + composerVR + `$`)
	composerCaretRE     = regexp.MustCompile(`(?i)^\^` + composerVR + `$`)
	composerWildcardRE  = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.[xX*])+$`)
	composerRangeRE     = regexp.MustCompile(`(?i)^(` + composerVR + `) +- +(` + composerVR + `)$`)
	composerOpRE        = regexp.MustCompile(`^(<>|!=|>=?|<=?|==?)?\s*(.*)`)
	composerModTailRE   = regexp.MustCompile(`(?i)-` + composerMod + `$`)
	composerBigNumberRE = regexp.MustCompile(`\d{` + strconv.Itoa(maxComposerNumberDigits+1) + `,}`)

	// The rewrites symfony/flex applies to an extra.symfony.require value
	// before it is read as a requirement.
	composerFlexXRE     = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+)?)\.x$`)
	composerFlexMinorRE = regexp.MustCompile(`^v?(\d+\.\d+)$`)
	composerFlexTailRE  = regexp.MustCompile(`\.x$`)
)

// composerASCIIOK reports whether s holds only printable ASCII and the white
// space characters. composer/semver reads bytes; the plan declines anything
// else instead of deciding how case folding and multibyte text would behave.
func composerASCIIOK(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e {
			continue
		}
		if c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r' {
			continue
		}
		return false
	}
	return true
}

// composerTrim removes what PHP's trim removes.
func composerTrim(s string) string {
	return strings.Trim(s, " \t\n\r\x00\x0b")
}

// composerVersion is a Composer version as VersionParser::normalize writes
// it.
type composerVersion struct {
	// norm is the normalized text: four numbers with an optional "-<stability>"
	// suffix, or "dev-<branch>".
	norm string
	// branch is true for "dev-<branch>"; numBranch for a version written as a
	// numeric branch ("1.x-dev"), which normalizes to a "9999999-dev" form.
	branch, numBranch bool
	stab              string
	patch             bool
	isPlain           bool
	major, minor      string
}

// composerExpandStability is VersionParser::expandStability.
func composerExpandStability(s string) string {
	s = strings.ToLower(s)
	switch s {
	case "a":
		return "alpha"
	case "b":
		return "beta"
	case "p", "pl":
		return "patch"
	case "rc":
		return "RC"
	}
	return s
}

// composerNormalizeBranch is VersionParser::normalizeBranch.
func composerNormalizeBranch(name string) string {
	name = composerTrim(name)
	m := composerBranchRE.FindStringSubmatch(name)
	if m == nil {
		return "dev-" + name
	}
	var b strings.Builder
	b.WriteString(m[1])
	for i := 2; i < 5; i++ {
		if m[i] == "" {
			b.WriteString(".x")
			continue
		}
		b.WriteString(strings.NewReplacer("*", "x", "X", "x").Replace(m[i]))
	}
	return strings.ReplaceAll(b.String(), "x", "9999999") + "-dev"
}

// composerParseStability is VersionParser::parseStability, for a normalized
// version.
func composerParseStability(v string) string {
	if strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev") {
		return "dev"
	}
	m := composerStabilityRE.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return "stable"
	}
	if m[3] != "" {
		return "dev"
	}
	switch m[1] {
	case "beta", "b":
		return "beta"
	case "alpha", "a":
		return "alpha"
	case "rc":
		return "RC"
	}
	return "stable"
}

// composerNormalize is VersionParser::normalize for a version that is neither
// an alias nor carries a stability mark or a reference. branch and numBranch
// report the two kinds of branch; patch reports a "-patch" suffix.
func composerNormalize(raw string) (norm string, branch, numBranch, patch, ok bool) {
	v := composerTrim(raw)
	if v == "" {
		return "", false, false, false, false
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= 0x20 || v[i] > 0x7e || v[i] == '@' || v[i] == '#' {
			return "", false, false, false, false
		}
	}
	switch v {
	case "master", "trunk", "default":
		v = "dev-" + v
	}
	if len(v) >= 4 && strings.EqualFold(v[:4], "dev-") {
		return "dev-" + v[4:], true, false, false, true
	}
	// Build metadata after a "+" is dropped.
	if i := strings.IndexByte(v, '+'); i > 0 && i < len(v)-1 && !strings.Contains(v[:i], ",") {
		v = v[:i]
	}
	var m []string
	var ver string
	index := 0
	if m = composerVersionRE.FindStringSubmatch(v); m != nil {
		ver = m[1]
		for i := 2; i < 5; i++ {
			if m[i] != "" {
				ver += m[i]
			} else {
				ver += ".0"
			}
		}
		index = 5
	} else if m = composerDateRE.FindStringSubmatch(v); m != nil {
		var b strings.Builder
		for i := 0; i < len(m[1]); i++ {
			if m[1][i] >= '0' && m[1][i] <= '9' {
				b.WriteByte(m[1][i])
			} else {
				b.WriteByte('.')
			}
		}
		ver = b.String()
		index = 2
	}
	if index != 0 {
		if m[index] != "" {
			if m[index] == "stable" {
				return ver, false, false, false, true
			}
			exp := composerExpandStability(m[index])
			patch = exp == "patch"
			ver += "-" + exp + strings.TrimLeft(m[index+1], ".-")
		}
		if m[index+2] != "" {
			ver += "-dev"
		}
		return ver, false, false, patch, true
	}
	if m = composerDevSuffixRE.FindStringSubmatch(v); m != nil {
		if n := composerNormalizeBranch(m[1]); !strings.Contains(n, "dev-") {
			return n, false, true, false, true
		}
	}
	return "", false, false, false, false
}

// parseComposerVersion reads a version as VersionParser::normalize does. It
// declines an alias ("1.0 as 2.0"), a "#<ref>", a stability mark ("@dev"),
// white space inside the text and anything but ASCII.
func parseComposerVersion(s string) (composerVersion, bool) {
	if len(s) > maxComposerVersionLen || !composerASCIIOK(s) {
		return composerVersion{}, false
	}
	norm, branch, numBranch, patch, ok := composerNormalize(s)
	if !ok {
		return composerVersion{}, false
	}
	v := composerVersion{norm: norm, branch: branch, numBranch: numBranch, patch: patch}
	v.stab = composerParseStability(norm)
	if composerPlainRE.MatchString(norm) {
		v.isPlain = true
		parts := strings.Split(norm, ".")
		v.major = trimZeros(parts[0])
		v.minor = trimZeros(parts[1])
	}
	return v, true
}

// String is the normalized text.
func (v composerVersion) String() string { return v.norm }

// stability is "stable", "RC", "beta", "alpha" or "dev".
func (v composerVersion) stability() string { return v.stab }

// plain reports a version of four numbers and nothing else.
func (v composerVersion) plain() bool { return v.isPlain }

// devBranch reports "dev-<branch>" and the numeric branches ("1.x-dev").
func (v composerVersion) devBranch() bool { return v.branch || v.numBranch }

// hasPatchSuffix reports a "-patch", "-p" or "-pl" suffix.
func (v composerVersion) hasPatchSuffix() bool { return v.patch }

// compare orders two versions as Composer does: by PHP's version_compare on
// the normalized text (dev < alpha < beta < RC < stable < patch), which is
// what composer/semver's Comparator applies when it is asked to compare
// branches too. Comparator leaves two different "dev-<branch>" names
// unordered (every comparison of them is false except equality); compare
// must give an answer, so it orders those by name, and they are equal only
// when the names are.
func (v composerVersion) compare(o version) int {
	w := o.(composerVersion)
	if v.branch && w.branch {
		return strings.Compare(v.norm, w.norm)
	}
	return phpVersionCompare(v.norm, w.norm)
}

// composerSeriesOf is the series of a plain version: the major version from
// 1.0 on, "0.<minor>" before it.
func composerSeriesOf(v composerVersion) (string, bool) {
	if !v.isPlain {
		return "", false
	}
	if v.major != "0" {
		return v.major, true
	}
	return "0." + v.minor, true
}

// sameComposerVersion reports whether both read as versions with one
// normalized form.
func sameComposerVersion(a, b string) bool {
	va, ok1 := parseComposerVersion(a)
	vb, ok2 := parseComposerVersion(b)
	return ok1 && ok2 && va.norm == vb.norm
}

// --- PHP's version_compare ---

func composerIsDigit(c byte) bool { return c >= '0' && c <= '9' }

func composerIsAlnum(c byte) bool { return composerIsDigit(c) || isLetter(c) }

// phpCanonVersion is php_canonicalize_version: "-", "_" and "+" become ".",
// and a "." is put between a run of digits and a run of other characters.
func phpCanonVersion(v string) string {
	buf := make([]byte, 0, len(v)+4)
	buf = append(buf, v[0])
	lp := v[0]
	isndig := func(c byte) bool { return !composerIsDigit(c) && c != '.' }
	for i := 1; i < len(v); i++ {
		c := v[i]
		lq := buf[len(buf)-1]
		switch {
		case c == '-' || c == '_' || c == '+':
			if lq != '.' {
				buf = append(buf, '.')
			}
		case (isndig(lp) && composerIsDigit(c)) || (composerIsDigit(lp) && isndig(c)):
			if lq != '.' {
				buf = append(buf, '.')
			}
			buf = append(buf, c)
		case !composerIsAlnum(c):
			if lq != '.' {
				buf = append(buf, '.')
			}
		default:
			buf = append(buf, c)
		}
		lp = c
	}
	return string(buf)
}

// phpSpecialForms are the keywords version_compare orders, in the order it
// tries them; a keyword matches a prefix of an element.
var phpSpecialForms = []struct {
	name  string
	order int
}{
	{"dev", 0}, {"alpha", 1}, {"a", 1}, {"beta", 2}, {"b", 2}, {"RC", 3}, {"rc", 3}, {"#", 4}, {"pl", 5}, {"p", 5},
}

func phpSpecialOrder(form string) int {
	for _, f := range phpSpecialForms {
		if strings.HasPrefix(form, f.name) {
			return f.order
		}
	}
	return -1
}

func phpSign(n int) int {
	if n < 0 {
		return -1
	}
	if n > 0 {
		return 1
	}
	return 0
}

// phpAtol is strtol on a run of digits, which stops at the largest number
// instead of overflowing.
func phpAtol(s string) int64 {
	var n int64
	for i := 0; i < len(s) && composerIsDigit(s[i]); i++ {
		d := int64(s[i] - '0')
		if n > (1<<63-1-d)/10 {
			return 1<<63 - 1
		}
		n = n*10 + d
	}
	return n
}

// phpVersionCompare is PHP's version_compare of two version strings.
func phpVersionCompare(o1, o2 string) int {
	if o1 == "" || o2 == "" {
		if o1 == "" && o2 == "" {
			return 0
		}
		if o1 != "" {
			return 1
		}
		return -1
	}
	v1, v2 := o1, o2
	if o1[0] != '#' {
		v1 = phpCanonVersion(o1)
	}
	if o2[0] != '#' {
		v2 = phpCanonVersion(o2)
	}
	p1, p2 := 0, 0
	more1, more2 := true, true
	compare := 0
	for p1 < len(v1) && p2 < len(v2) && more1 && more2 {
		end1, end2 := len(v1), len(v2)
		if i := strings.IndexByte(v1[p1:], '.'); i >= 0 {
			end1, more1 = p1+i, true
		} else {
			more1 = false
		}
		if i := strings.IndexByte(v2[p2:], '.'); i >= 0 {
			end2, more2 = p2+i, true
		} else {
			more2 = false
		}
		e1, e2 := v1[p1:end1], v2[p2:end2]
		d1 := e1 != "" && composerIsDigit(e1[0])
		d2 := e2 != "" && composerIsDigit(e2[0])
		switch {
		case d1 && d2:
			l1, l2 := phpAtol(e1), phpAtol(e2)
			switch {
			case l1 < l2:
				compare = -1
			case l1 > l2:
				compare = 1
			default:
				compare = 0
			}
		case !d1 && !d2:
			compare = phpSign(phpSpecialOrder(e1) - phpSpecialOrder(e2))
		case d1:
			compare = phpSign(phpSpecialOrder("#N#") - phpSpecialOrder(e2))
		default:
			compare = phpSign(phpSpecialOrder(e1) - phpSpecialOrder("#N#"))
		}
		if compare != 0 {
			break
		}
		if more1 {
			p1 = end1 + 1
		}
		if more2 {
			p2 = end2 + 1
		}
	}
	if compare == 0 {
		if more1 {
			if p1 < len(v1) && composerIsDigit(v1[p1]) {
				compare = 1
			} else {
				compare = phpVersionCompare(v1[min(p1, len(v1)):], "#N#")
			}
		} else if more2 {
			if p2 < len(v2) && composerIsDigit(v2[p2]) {
				compare = -1
			} else {
				compare = phpVersionCompare("#N#", v2[min(p2, len(v2)):])
			}
		}
	}
	return compare
}

// phpVersionCompareOp is version_compare with an operator.
func phpVersionCompareOp(a, b, op string) bool {
	c := phpVersionCompare(a, b)
	switch op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	case "==", "=":
		return c == 0
	case "!=", "<>":
		return c != 0
	}
	return false
}

// --- requirements ---

const (
	composerNodeLeaf = iota
	composerNodeAll
	composerNodeMulti
)

// composerNode is a requirement the way composer/semver builds it: a single
// comparison, the match-all requirement, or a conjunction or disjunction of
// requirements.
type composerNode struct {
	kind int
	// op and ver are the comparison of a leaf: one of "==", "!=", "<", "<=",
	// ">" and ">=", and a normalized version.
	op, ver string
	// conj and kids describe a multi node.
	conj bool
	kids []*composerNode
}

// composerConstraint is a parsed requirement. It is evaluated as the
// intervals of versions it allows.
type composerConstraint struct {
	root *composerNode
}

func (n *composerNode) String() string {
	switch n.kind {
	case composerNodeAll:
		return "*"
	case composerNodeLeaf:
		return n.op + " " + n.ver
	}
	parts := make([]string, len(n.kids))
	for i, k := range n.kids {
		parts[i] = k.String()
	}
	sep := " || "
	if n.conj {
		sep = " "
	}
	return "[" + strings.Join(parts, sep) + "]"
}

// String writes the requirement in composer/semver's own form, such as
// "[>= 1.0.0.0-dev < 2.0.0.0-dev]".
func (c composerConstraint) String() string {
	if c.root == nil {
		return ""
	}
	return c.root.String()
}

func composerLeaf(op, ver string) *composerNode {
	return &composerNode{kind: composerNodeLeaf, op: op, ver: ver}
}

// composerManip is VersionParser::manipulateVersionString: the numbers after
// the position become 0 and the one at the position grows by inc. ok is false
// when that number is not one that can grow.
func composerManip(m []string, position, inc int) (string, bool) {
	out := make([]string, 5)
	copy(out, m)
	for i := 4; i > 0; i-- {
		if i > position {
			out[i] = "0"
		} else if i == position && inc != 0 {
			n, err := strconv.ParseInt(out[i], 10, 64)
			if err != nil {
				return "", false
			}
			out[i] = strconv.FormatInt(n+int64(inc), 10)
		}
	}
	return out[1] + "." + out[2] + "." + out[3] + "." + out[4], true
}

// composerNormalizeConstraintVersion normalizes a version inside a
// requirement; a branch ("dev-x") is not accepted there.
func composerNormalizeConstraintVersion(s string) (string, bool) {
	n, branch, _, _, ok := composerNormalize(s)
	if !ok || branch {
		return "", false
	}
	return n, true
}

// composerAndSplit cuts a term list at the separators composer/semver
// recognizes: a comma or spaces, except next to an operator, a "-" of a
// range, or an "as" of an alias. It is the split of VersionParser's
// {(?<!^|as|[=>< ,]) *(?<!-)[, ](?!-) *(?!,|as|$)} written out by hand.
func composerAndSplit(s string) []string {
	n := len(s)
	run := make([]int, n+2)
	for i := n - 1; i >= 0; i-- {
		if s[i] == ' ' {
			run[i] = run[i+1] + 1
		}
	}
	var out []string
	last := 0
	for p := 0; p < n; {
		matched := false
		if p > 0 && !(p >= 2 && s[p-2:p] == "as") && !strings.ContainsRune("=>< ,", rune(s[p-1])) {
			for k := run[p]; k >= 0 && !matched; k-- {
				q := p + k
				if q >= n || s[q-1] == '-' || (s[q] != ',' && s[q] != ' ') {
					continue
				}
				if q+1 < n && s[q+1] == '-' {
					continue
				}
				for m := run[q+1]; m >= 0; m-- {
					r := q + 1 + m
					if r == n || (r == n-1 && s[r] == '\n') || s[r] == ',' || (r+2 <= n && s[r:r+2] == "as") {
						continue
					}
					out = append(out, s[last:p])
					last, p, matched = r, r, true
					break
				}
			}
		}
		if !matched {
			p++
		}
	}
	return append(out, s[last:])
}

// composerTerm reads one term of a requirement (VersionParser::parseConstraint)
// into one or two comparisons. ok is false for anything composer/semver
// rejects and for the forms the plan does not read: an alias and a branch.
func composerTerm(c string) (nodes []*composerNode, ok bool) {
	if composerAliasRE.MatchString(c) {
		return nil, false
	}
	if strings.ContainsAny(c, "\t\n\v\f\r") {
		return nil, false
	}
	modifier := ""
	if m := composerStabMarkRE.FindStringSubmatch(c); m != nil {
		c = m[1]
		if c == "" {
			c = "*"
		}
		if m[2] != "stable" {
			modifier = m[2]
		}
	}
	if m := composerWildAllRE.FindStringSubmatch(c); m != nil {
		if m[1] != "" || m[2] != "" {
			return []*composerNode{composerLeaf(">=", "0.0.0.0-dev")}, true
		}
		return []*composerNode{{kind: composerNodeAll}}, true
	}
	if m := composerTildeRE.FindStringSubmatch(c); m != nil {
		if strings.HasPrefix(c, "~>") {
			return nil, false
		}
		position := 1
		switch {
		case m[4] != "":
			position = 4
		case m[3] != "":
			position = 3
		case m[2] != "":
			position = 2
		}
		if m[8] != "" {
			position++
		}
		suffix := ""
		if m[5] == "" && m[7] == "" && m[8] == "" {
			suffix = "-dev"
		}
		low, ok := composerNormalizeConstraintVersion(c[1:] + suffix)
		if !ok {
			return nil, false
		}
		high, ok := composerManip(m, max(1, position-1), 1)
		if !ok {
			return nil, false
		}
		return []*composerNode{composerLeaf(">=", low), composerLeaf("<", high+"-dev")}, true
	}
	if m := composerCaretRE.FindStringSubmatch(c); m != nil {
		position := 3
		if m[1] != "0" || m[2] == "" {
			position = 1
		} else if m[2] != "0" || m[3] == "" {
			position = 2
		}
		suffix := ""
		if m[5] == "" && m[7] == "" && m[8] == "" {
			suffix = "-dev"
		}
		low, ok := composerNormalizeConstraintVersion(c[1:] + suffix)
		if !ok {
			return nil, false
		}
		high, ok := composerManip(m, position, 1)
		if !ok {
			return nil, false
		}
		return []*composerNode{composerLeaf(">=", low), composerLeaf("<", high+"-dev")}, true
	}
	if m := composerWildcardRE.FindStringSubmatch(c); m != nil {
		position := 1
		if m[3] != "" {
			position = 3
		} else if m[2] != "" {
			position = 2
		}
		low, ok1 := composerManip(m, position, 0)
		high, ok2 := composerManip(m, position, 1)
		if !ok1 || !ok2 {
			return nil, false
		}
		low += "-dev"
		high += "-dev"
		if low == "0.0.0.0-dev" {
			return []*composerNode{composerLeaf("<", high)}, true
		}
		return []*composerNode{composerLeaf(">=", low), composerLeaf("<", high)}, true
	}
	if m := composerRangeRE.FindStringSubmatch(c); m != nil {
		lowSuffix := ""
		if m[6] == "" && m[8] == "" && m[9] == "" {
			lowSuffix = "-dev"
		}
		low, ok := composerNormalizeConstraintVersion(m[1])
		if !ok {
			return nil, false
		}
		lower := composerLeaf(">=", low+lowSuffix)
		high, ok := composerNormalizeConstraintVersion(m[10])
		if !ok {
			return nil, false
		}
		if (m[12] != "" && m[13] != "") || m[15] != "" || m[17] != "" || m[18] != "" {
			return []*composerNode{lower, composerLeaf("<=", high)}, true
		}
		position := 2
		if m[12] == "" {
			position = 1
		}
		hv, ok := composerManip([]string{"", m[11], m[12], m[13], m[14]}, position, 1)
		if !ok {
			return nil, false
		}
		return []*composerNode{lower, composerLeaf("<", hv+"-dev")}, true
	}
	m := composerOpRE.FindStringSubmatch(c)
	if m == nil {
		return nil, false
	}
	ver, ok := composerNormalizeConstraintVersion(m[2])
	if !ok {
		return nil, false
	}
	op := m[1]
	if op == "" || op == "=" {
		op = "=="
	}
	if op == "<>" {
		op = "!="
	}
	if op != "==" && modifier != "" && composerParseStability(ver) == "stable" {
		ver += "-" + modifier
	} else if op == "<" || op == ">=" {
		if !composerModTailRE.MatchString(m[2]) && !strings.HasPrefix(m[2], "dev-") {
			ver += "-dev"
		}
	}
	return []*composerNode{composerLeaf(op, ver)}, true
}

// composerCreateOr is MultiConstraint::create for a disjunction, including
// its merge of neighbouring ranges ">=a <b || >=b <c" into ">=a <c".
func composerCreateOr(groups []*composerNode) *composerNode {
	if len(groups) == 1 {
		return groups[0]
	}
	isRange := func(n *composerNode) bool {
		return n.kind == composerNodeMulti && n.conj && len(n.kids) == 2
	}
	left := groups[0]
	var merged []*composerNode
	optimized := false
	for _, right := range groups[1:] {
		if isRange(left) && isRange(right) &&
			left.kids[0].kind == composerNodeLeaf && left.kids[1].kind == composerNodeLeaf &&
			right.kids[0].kind == composerNodeLeaf && right.kids[1].kind == composerNodeLeaf &&
			left.kids[0].op == ">=" && left.kids[1].op == "<" &&
			right.kids[0].op == ">=" && right.kids[1].op == "<" &&
			left.kids[1].ver == right.kids[0].ver {
			optimized = true
			left = &composerNode{kind: composerNodeMulti, conj: true, kids: []*composerNode{left.kids[0], right.kids[1]}}
		} else {
			merged = append(merged, left)
			left = right
		}
	}
	if optimized {
		merged = append(merged, left)
		if len(merged) == 1 {
			return merged[0]
		}
		return &composerNode{kind: composerNodeMulti, kids: merged}
	}
	return &composerNode{kind: composerNodeMulti, kids: groups}
}

// parseComposerConstraint reads a requirement as VersionParser::parseConstraints
// does. It declines an alias, a "#<ref>", a branch ("dev-<name>") in any
// place, text that composer/semver rejects, and a requirement over the
// length and term limits. A stability mark ("@dev") is read as
// composer/semver reads it.
func parseComposerConstraint(s string) (composerConstraint, bool) {
	if len(s) > maxComposerConstraintLen || !composerASCIIOK(s) || strings.Contains(s, "#") ||
		composerBigNumberRE.MatchString(s) {
		return composerConstraint{}, false
	}
	var groups []*composerNode
	terms := 0
	for _, or := range composerOrSplitRE.Split(composerTrim(s), -1) {
		parts := composerAndSplit(or)
		terms += len(parts)
		if terms > maxComposerConstraintTerms {
			return composerConstraint{}, false
		}
		var objs []*composerNode
		for _, p := range parts {
			nodes, ok := composerTerm(p)
			if !ok {
				return composerConstraint{}, false
			}
			objs = append(objs, nodes...)
		}
		if len(objs) == 1 {
			groups = append(groups, objs[0])
		} else {
			groups = append(groups, &composerNode{kind: composerNodeMulti, conj: true, kids: objs})
		}
	}
	return composerConstraint{root: composerCreateOr(groups)}, true
}

// parseFlexRequire reads an extra.symfony.require value as symfony/flex
// does: "5.4" and "5.x" mean "5.4.*" and "5.*", and a trailing ".x" that
// remains is a branch alias ".x-dev".
func parseFlexRequire(s string) (composerConstraint, bool) {
	s = composerTrim(s)
	if s == "" || len(s) > maxComposerConstraintLen {
		return composerConstraint{}, false
	}
	s = composerFlexXRE.ReplaceAllString(s, "${1}.*")
	s = composerFlexMinorRE.ReplaceAllString(s, "${1}.*")
	s = composerFlexTailRE.ReplaceAllString(s, ".x-dev")
	return parseComposerConstraint(s)
}

// --- the point test ---

// composerMatchSpecific is Constraint::matchSpecific between two comparisons
// of normalized versions that are not branches.
func composerMatchSpecific(this, provider *composerNode) bool {
	noEq := func(op string) string { return strings.ReplaceAll(op, "=", "") }
	isEq, isNE := this.op == "==", this.op == "!="
	pEq, pNE := provider.op == "==", provider.op == "!="
	if isNE || pNE {
		if !isEq && !pEq {
			return true
		}
		return phpVersionCompareOp(provider.ver, this.ver, "!=")
	}
	if !isEq && noEq(this.op) == noEq(provider.op) {
		return true
	}
	v1, v2, op := provider.ver, this.ver, this.op
	if isEq {
		v1, v2, op = this.ver, provider.ver, provider.op
	}
	if phpVersionCompareOp(v1, v2, op) {
		return !(provider.op == noEq(provider.op) && this.op != noEq(this.op) &&
			phpVersionCompareOp(provider.ver, this.ver, "=="))
	}
	return false
}

// composerNodeMatches is Constraint::matches and MultiConstraint::matches
// with the point provider.
func composerNodeMatches(n, pt *composerNode) bool {
	switch n.kind {
	case composerNodeAll:
		return true
	case composerNodeLeaf:
		return composerMatchSpecific(n, pt)
	}
	for _, k := range n.kids {
		var ok bool
		if k.kind == composerNodeLeaf {
			ok = composerMatchSpecific(pt, k)
		} else {
			ok = composerNodeMatches(k, pt)
		}
		if n.conj && !ok {
			return false
		}
		if !n.conj && ok {
			return true
		}
	}
	return n.conj
}

// matches reports whether the requirement allows the version, as
// Constraint::matches does for the version as a point. A "dev-<branch>"
// version is never allowed: composer/semver would let "!=" and "*" allow
// it, but the plan has no use for a branch as a target.
func (c composerConstraint) matches(v composerVersion) bool {
	if c.root == nil || v.branch {
		return false
	}
	return composerNodeMatches(c.root, composerLeaf("==", v.norm))
}

// --- intervals ---

const composerInfinity = "9223372036854775807.0.0.0"

// composerInterval is a stretch of versions between two comparisons (a start
// that is ">" or ">=", an end that is "<" or "<=").
type composerInterval struct {
	startOp, startVer string
	endOp, endVer     string
}

// composerIntervals are the numeric intervals a requirement allows, and
// whether it also allows every branch (composer/semver's "exclude" flag of
// the branch part; the plan reads no branch names).
type composerIntervals struct {
	numeric []composerInterval
	exclude bool
}

var composerOpOrder = map[string]int{">=": -3, "<": -2, ">": 2, "<=": 3}

type composerBorder struct {
	ver, op string
	start   bool
}

func composerGenerate(n *composerNode, stopOnFirst bool) composerIntervals {
	switch n.kind {
	case composerNodeAll:
		return composerIntervals{numeric: []composerInterval{{">=", "0.0.0.0-dev", "<", composerInfinity}}, exclude: true}
	case composerNodeLeaf:
		switch {
		case n.op[0] == '>':
			return composerIntervals{numeric: []composerInterval{{n.op, n.ver, "<", composerInfinity}}}
		case n.op[0] == '<':
			if n.op == "<" && n.ver == "0.0.0.0-dev" {
				return composerIntervals{}
			}
			return composerIntervals{numeric: []composerInterval{{">=", "0.0.0.0-dev", n.op, n.ver}}}
		case n.op == "!=":
			return composerIntervals{numeric: []composerInterval{
				{">=", "0.0.0.0-dev", "<", n.ver},
				{">", n.ver, "<", composerInfinity},
			}, exclude: true}
		}
		return composerIntervals{numeric: []composerInterval{{">=", n.ver, "<=", n.ver}}}
	}
	exclude := n.conj
	groups := make([][]composerInterval, 0, len(n.kids))
	for _, k := range n.kids {
		g := composerGenerate(k, false)
		groups = append(groups, g.numeric)
		if n.conj {
			exclude = exclude && g.exclude
		} else {
			exclude = exclude || g.exclude
		}
	}
	if len(groups) == 1 {
		return composerIntervals{numeric: groups[0], exclude: exclude}
	}
	var borders []composerBorder
	for _, g := range groups {
		for _, iv := range g {
			borders = append(borders,
				composerBorder{iv.startVer, iv.startOp, true},
				composerBorder{iv.endVer, iv.endOp, false})
		}
	}
	sort.SliceStable(borders, func(i, j int) bool {
		a, b := borders[i], borders[j]
		if c := phpVersionCompare(a.ver, b.ver); c != 0 {
			return c < 0
		}
		return composerOpOrder[a.op]-composerOpOrder[b.op] < 0
	})
	threshold := 1
	if n.conj {
		threshold = len(groups)
	}
	var out []composerInterval
	active := 0
	have := false
	var sOp, sVer string
	for _, b := range borders {
		if b.start {
			active++
		} else {
			active--
		}
		if !have && active >= threshold {
			sOp, sVer, have = b.op, b.ver, true
		} else if have && active < threshold {
			if phpVersionCompare(sVer, b.ver) == 0 && ((sOp == ">" && b.op == "<=") || (sOp == ">=" && b.op == "<")) {
				// An empty interval: nothing between the two bounds.
			} else {
				out = append(out, composerInterval{sOp, sVer, b.op, b.ver})
				if stopOnFirst {
					break
				}
			}
			have = false
		}
	}
	return composerIntervals{numeric: out, exclude: exclude}
}

// intersects reports whether some version meets both requirements
// (Intervals::haveIntersections).
func (c composerConstraint) intersects(o composerConstraint) bool {
	if c.root == nil || o.root == nil {
		return false
	}
	if c.root.kind == composerNodeAll || o.root.kind == composerNodeAll {
		return true
	}
	both := &composerNode{kind: composerNodeMulti, conj: true, kids: []*composerNode{c.root, o.root}}
	iv := composerGenerate(both, true)
	return len(iv.numeric) > 0 || iv.exclude
}

// matchAll reports whether the requirement allows every version, as "*"
// does (Intervals::compactConstraint gives the match-all requirement).
func (c composerConstraint) matchAll() bool {
	if c.root == nil {
		return false
	}
	iv := composerGenerate(c.root, false)
	if len(iv.numeric) != 1 || !iv.exclude {
		return false
	}
	x := iv.numeric[0]
	return x.startOp == ">=" && x.startVer == "0.0.0.0-dev" && x.endOp == "<" && x.endVer == composerInfinity
}
