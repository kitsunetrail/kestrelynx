// Package diff compares the vulnerabilities of two tags.
package diff

import "github.com/kitsunetrail/kestrelynx/tools/imagepages/data"

// Result splits the CVE ids of two tags. Each slice keeps the order of the tag
// its entries come from.
type Result struct {
	Resolved  []data.CVE // in from only, as recorded for from
	Remaining []data.CVE // in both, as recorded for to
	New       []data.CVE // in to only
}

// ResolvedSevere is the number of resolved CVEs of Critical or High severity.
func (r Result) ResolvedSevere() int {
	n := 0
	for _, c := range r.Resolved {
		if c.Severity == "CRITICAL" || c.Severity == "HIGH" {
			n++
		}
	}
	return n
}

// Compare compares the CVE ids of from with those of to.
func Compare(from, to data.Tag) Result {
	inFrom, inTo := ids(from), ids(to)
	var r Result
	for _, c := range from.CVEs {
		if !inTo[c.ID] {
			r.Resolved = append(r.Resolved, c)
		}
	}
	for _, c := range to.CVEs {
		if inFrom[c.ID] {
			r.Remaining = append(r.Remaining, c)
		} else {
			r.New = append(r.New, c)
		}
	}
	return r
}

func ids(t data.Tag) map[string]bool {
	m := make(map[string]bool, len(t.CVEs))
	for _, c := range t.CVEs {
		m[c.ID] = true
	}
	return m
}
