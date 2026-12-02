package remediation

import (
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// maxCargoReqClauses is the most comparators Cargo reads in one requirement.
const maxCargoReqClauses = 32

// Cargo takes only the ASCII space as blank in a requirement.
//
// cargoClauseRE is the shape of one comparator of a Cargo version
// requirement: an optional operator and a version of one to three numeric
// parts, any of which may be a wildcard. A pre-release or build suffix does
// not match, so such a requirement is not evaluated.
var cargoClauseRE = regexp.MustCompile(`^(\^|~|=|>=|<=|>|<)? *([0-9]+|[*xX])(\.([0-9]+|[*xX]))?(\.([0-9]+|[*xX]))?$`)

// cargoReqAllows reports whether the release version v satisfies the version
// requirement of a Cargo.toml dependency. evaluable is false when the answer
// cannot be given: the requirement is not in the grammar below, has a
// pre-release or build part, or v is itself a pre-release (which a
// requirement admits only under extra rules).
//
// A requirement is comparators separated by commas, all of which must hold.
// A comparator without an operator is a caret requirement. The operators are
// ^, ~, =, >, >=, < and <=; a version may be partial ("1", "1.2"), and a
// part may be a wildcard ("*", "1.*", "1.2.*"), which takes no operator.
func cargoReqAllows(req string, v semver) (ok, evaluable bool) {
	if v.isPrerelease() {
		return false, false
	}
	preds, valid := cargoReqPredicates(req)
	if !valid {
		return false, false
	}
	for _, p := range preds {
		if !p.holds(v) {
			return false, true
		}
	}
	return true, true
}

// cargoReqPredicates reads a requirement (see cargoReqAllows) as the bounds
// that all hold of the release versions it allows; valid is false when it is
// not in the grammar.
func cargoReqPredicates(req string) (out []predicate, valid bool) {
	req = strings.Trim(req, " ")
	if req == "" || len(req) > maxSpecifierBytes {
		return nil, false
	}
	clauses := strings.Split(req, ",")
	if len(clauses) > maxCargoReqClauses {
		return nil, false
	}
	for _, clause := range clauses {
		clause = strings.Trim(clause, " ")
		m := cargoClauseRE.FindStringSubmatch(clause)
		if m == nil {
			return nil, false
		}
		// A lone wildcard stands alone, a wildcard major part is the whole
		// version, and every number fits in 64 bits.
		if len(clauses) > 1 && (clause == "*" || clause == "x" || clause == "X") {
			return nil, false
		}
		if strings.Trim(m[2], "*xX") == "" && m[3] != "" {
			return nil, false
		}
		for _, n := range []string{m[2], m[4], m[6]} {
			if n != "" && strings.Trim(n, "*xX") != "" {
				if _, err := strconv.ParseUint(n, 10, 64); err != nil {
					return nil, false
				}
			}
		}
		op := m[1]
		wild := strings.ContainsAny(clause[len(op):], "*xX")
		if wild && op != "" {
			return nil, false
		}
		if op == "" && !wild {
			op = "^"
		}
		version := strings.Trim(clause[len(m[1]):], " ")
		preds, ok := comparatorPredicates(op + version)
		if !ok {
			return nil, false
		}
		out = append(out, preds...)
	}
	return out, true
}

// cargoReqOverlapsSeries reports whether the requirement allows some release
// of the series of v (see cargoSeries): its bounds and the range of the
// series have a release in common. evaluable is false when the requirement
// is not read.
func cargoReqOverlapsSeries(req string, v semver) (overlap, evaluable bool) {
	preds, valid := cargoReqPredicates(req)
	if !valid {
		return false, false
	}
	num := func(s string) uint64 {
		n, _ := strconv.ParseUint(s, 10, 64)
		return n
	}
	// A bound is a release, or none (above every release). next is the
	// release after a release, none after the last one.
	type bound struct {
		v    [3]uint64
		none bool
	}
	less := func(a, b bound) bool {
		switch {
		case a.none:
			return false
		case b.none:
			return true
		}
		for i := range a.v {
			if a.v[i] != b.v[i] {
				return a.v[i] < b.v[i]
			}
		}
		return false
	}
	const top = ^uint64(0)
	next := func(b bound) bound {
		if b.none {
			return b
		}
		out := b
		for i := 2; i >= 0; i-- {
			if out.v[i] < top {
				out.v[i]++
				for j := i + 1; j < 3; j++ {
					out.v[j] = 0
				}
				return out
			}
		}
		return bound{none: true}
	}
	// A bound the requirement gives, read as a release. A part above the
	// largest number Cargo reads comes from a bound one above a release
	// (the next major, minor or patch version); it carries into the part
	// before it, as the releases between do not exist. Any other number that
	// does not fit is not read.
	read := func(val triple) (bound, bool) {
		var parts [3]*big.Int
		for i, p := range val {
			n, ok := new(big.Int).SetString(p, 10)
			if !ok || n.Sign() < 0 {
				return bound{}, false
			}
			parts[i] = n
		}
		limit := new(big.Int).SetUint64(top)
		over := new(big.Int).Add(limit, big.NewInt(1))
		for i := 2; i >= 0; i-- {
			switch parts[i].Cmp(limit) {
			case 1:
				if parts[i].Cmp(over) != 0 {
					return bound{}, false
				}
				if i == 0 {
					return bound{none: true}, true
				}
				parts[i].SetUint64(0)
				for j := i + 1; j < 3; j++ {
					parts[j].SetUint64(0)
				}
				parts[i-1].Add(parts[i-1], big.NewInt(1))
			}
		}
		return bound{v: [3]uint64{parts[0].Uint64(), parts[1].Uint64(), parts[2].Uint64()}}, true
	}
	maj, min, pat := num(v.major), num(v.minor), num(v.patch)
	// The series as releases lo <= x < hi.
	var lo, hi bound
	switch {
	case maj != 0:
		lo = bound{v: [3]uint64{maj, 0, 0}}
		hi = next(bound{v: [3]uint64{maj, top, top}})
	case min != 0:
		lo = bound{v: [3]uint64{0, min, 0}}
		hi = next(bound{v: [3]uint64{0, min, top}})
	default:
		lo = bound{v: [3]uint64{0, 0, pat}}
		hi = next(lo)
	}
	for _, p := range preds {
		b, ok := read(p.val)
		if !ok {
			return false, false
		}
		switch p.op {
		case ">=":
			if less(lo, b) {
				lo = b
			}
		case ">":
			if n := next(b); less(lo, n) {
				lo = n
			}
		case "<":
			if less(b, hi) {
				hi = b
			}
		case "<=":
			if n := next(b); less(n, hi) {
				hi = n
			}
		}
	}
	return less(lo, hi), true
}
