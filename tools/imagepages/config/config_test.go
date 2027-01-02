package config

import (
	"strings"
	"testing"
)

const valid = `
past_tags: 2
new_digests_per_run: 5
cve_rows: 3
allowed_sources: [alpine]
images:
  - {name: nginx, source: example.com/nginx, library: nginx, stage: 10}
`

func TestParseValid(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if c.PastTags != 2 || c.NewDigestsPerRun != 5 || c.CVERows != 3 || len(c.Images) != 1 || c.Images[0].Stage != 10 {
		t.Errorf("config = %+v", c)
	}
}

func TestShippedFile(t *testing.T) {
	c, err := Load("../images.yml")
	if err != nil {
		t.Fatal(err)
	}
	if c.PastTags != 10 || c.NewDigestsPerRun != 300 || c.CVERows != 50 || len(c.Images) != 10 || len(c.AllowedSources) != 10 {
		t.Errorf("config = %+v", c)
	}
}

func TestParseErrors(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"bad name", "name: nginx", "name: Nginx", "must match"},
		{"path name", "name: nginx", "name: ../x", "must match"},
		{"reserved", "name: nginx", "name: index", "reserved"},
		{"empty source", "source: example.com/nginx", "source: ''", "source is empty"},
		{"bad library", "library: nginx", "library: a/b", "library"},
		{"past tags", "past_tags: 2", "past_tags: -1", "past_tags"},
		{"new digests", "new_digests_per_run: 5", "new_digests_per_run: -1", "new_digests_per_run"},
		{"cve rows", "cve_rows: 3", "cve_rows: 0", "cve_rows"},
		{"no cve rows", "cve_rows: 3\n", "", "cve_rows"},
		{"unknown key", "past_tags: 2", "past_tag: 2", "past_tag"},
		{"unknown image key", "stage: 10", "stages: 10", "stages"},
		{"duplicate", "stage: 10}", "stage: 10}\n  - {name: nginx, source: a, library: nginx}", "duplicate"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(strings.Replace(valid, c.old, c.new, 1)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
}
