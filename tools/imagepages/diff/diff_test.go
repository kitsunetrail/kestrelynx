package diff

import (
	"slices"
	"testing"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

func entries(cves []data.CVE) []string {
	var out []string
	for _, c := range cves {
		out = append(out, c.ID+"/"+c.Severity)
	}
	return out
}

func TestCompare(t *testing.T) {
	from := data.Tag{CVEs: []data.CVE{
		{ID: "a", Severity: "CRITICAL"},
		{ID: "b", Severity: "HIGH"},
		{ID: "c", Severity: "HIGH"},
		{ID: "d", Severity: "LOW"},
	}}
	to := data.Tag{CVEs: []data.CVE{
		{ID: "x", Severity: "CRITICAL"},
		{ID: "b", Severity: "MEDIUM"},
		{ID: "d", Severity: "LOW"},
		{ID: "y", Severity: "LOW"},
	}}
	r := Compare(from, to)
	for _, c := range []struct {
		name      string
		got, want []string
	}{
		{"resolved", entries(r.Resolved), []string{"a/CRITICAL", "c/HIGH"}},
		{"remaining", entries(r.Remaining), []string{"b/MEDIUM", "d/LOW"}},
		{"new", entries(r.New), []string{"x/CRITICAL", "y/LOW"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if n := r.ResolvedSevere(); n != 2 {
		t.Errorf("ResolvedSevere = %d, want 2", n)
	}
}
