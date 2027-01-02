package tags

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func loadEntries(t *testing.T, image string) []Entry {
	t.Helper()
	data, err := os.ReadFile("testdata/library-" + image + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ParseLibrary(data)
	if err != nil {
		t.Fatalf("ParseLibrary(%s): %v", image, err)
	}
	return entries
}

func loadRegistry(t *testing.T, image string) []string {
	t.Helper()
	data, err := os.ReadFile("testdata/registry-tags-" + image + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(data))
}

// names returns the tag names that keep accepts, in selection order.
func names(sel Selection, keep func(Tag) bool) []string {
	var out []string
	for _, tag := range sel.Tags {
		if keep(tag) {
			out = append(out, tag.Name)
		}
	}
	return out
}

func currentNames(sel Selection) []string {
	return names(sel, func(t Tag) bool { return t.Current })
}

func pastNames(sel Selection, series, variant string) []string {
	return names(sel, func(t Tag) bool { return !t.Current && t.Series == series && t.Variant == variant })
}

func TestSelectRecorded(t *testing.T) {
	tests := []struct {
		image    string
		series   []string
		variants []string
		current  []string // in selection order
	}{
		{"alpine", []string{"3.25", "3.24", "3.23", "3.22"}, []string{""},
			[]string{"3.25.1", "3.24.4", "3.23.8", "3.22.8"}},
		{"httpd", []string{"2"}, []string{"", "alpine"}, []string{"2.4.72", "2.4.72-alpine"}},
		{"memcached", []string{"1"}, []string{"", "alpine"}, []string{"1.6.47", "1.6.47-alpine"}},
		{"mongo", []string{"9", "8.3", "8.0", "7"}, []string{""}, []string{"9.0.9", "8.3.18", "8.0.40", "7.0.50"}},
		{"nginx", []string{"1.31", "1.30"},
			[]string{"", "perl", "otel", "alpine", "alpine-perl", "alpine-slim", "alpine-otel"},
			[]string{
				"1.31.11", "1.31.11-perl", "1.31.11-otel", "1.31.11-alpine", "1.31.11-alpine-perl", "1.31.11-alpine-slim", "1.31.11-alpine-otel",
				"1.30.9", "1.30.9-perl", "1.30.9-otel", "1.30.9-alpine", "1.30.9-alpine-perl", "1.30.9-alpine-slim", "1.30.9-alpine-otel",
			}},
		{"node", []string{"26", "24", "22"}, []string{"alpine", "", "slim"},
			[]string{
				"26.15.1-alpine", "26.15.1", "26.15.1-slim",
				"24.24.0-alpine", "24.24.0", "24.24.0-slim",
				"22.24.0-alpine", "22.24.0", "22.24.0-slim",
			}},
		{"postgres", []string{"19", "18", "17", "16", "15"}, []string{"", "alpine"},
			[]string{
				"19.0", "19.0-alpine", "18.7", "18.7-alpine", "17.12", "17.12-alpine",
				"16.16", "16.16-alpine", "15.20", "15.20-alpine",
			}},
		{"python", []string{"3.15", "3.14", "3.13", "3.12", "3.11"}, []string{"", "slim", "alpine"},
			[]string{
				"3.15.3", "3.15.3-slim", "3.15.3-alpine", "3.14.11", "3.14.11-slim", "3.14.11-alpine",
				"3.13.18", "3.13.18-slim", "3.13.18-alpine", "3.12.16", "3.12.16-slim", "3.12.16-alpine",
				"3.11.18", "3.11.18-slim", "3.11.18-alpine",
			}},
		{"redis", []string{"8.12", "8.10", "8.8", "8.6", "8.4", "8.2", "7.4", "7.2", "6"}, []string{"", "alpine"},
			[]string{
				"8.12.2", "8.12.2-alpine", "8.10.5", "8.10.5-alpine", "8.8.6", "8.8.6-alpine",
				"8.6.10", "8.6.10-alpine", "8.4.10", "8.4.10-alpine", "8.2.13", "8.2.13-alpine",
				"7.4.12", "7.4.12-alpine", "7.2.17", "7.2.17-alpine", "6.2.24", "6.2.24-alpine",
			}},
		{"ubuntu", []string{"26.10", "26.04", "24.04", "22.04"}, []string{""},
			[]string{"26.10", "26.04", "24.04", "22.04"}},
	}
	for _, tt := range tests {
		t.Run(tt.image, func(t *testing.T) {
			sel := Select(loadEntries(t, tt.image), nil, 10)
			if !slices.Equal(sel.Series, tt.series) {
				t.Errorf("Series = %q, want %q", sel.Series, tt.series)
			}
			if !slices.Equal(sel.Variants, tt.variants) {
				t.Errorf("Variants = %q, want %q", sel.Variants, tt.variants)
			}
			if got := currentNames(sel); !slices.Equal(got, tt.current) || len(sel.Tags) != len(tt.current) {
				t.Errorf("current tags = %q of %d tags, want %q", got, len(sel.Tags), tt.current)
			}
		})
	}
}

func TestSelectRecordedPastTags(t *testing.T) {
	node := Select(loadEntries(t, "node"), loadRegistry(t, "node"), 10)

	past := pastNames(node, "26", "")
	if want := []string{"26.15.0", "26.14.0", "26.13.1"}; len(past) != 10 || !slices.Equal(past[:3], want) {
		t.Errorf("past tags of (26, \"\") = %q, want 10 starting with %q", past, want)
	}
	for _, name := range []string{"26.15.1", "26.15", "26"} {
		if slices.Contains(past, name) {
			t.Errorf("past tags of (26, \"\") contain %q", name)
		}
	}
	if past := pastNames(node, "22", "alpine"); len(past) == 0 || past[0] != "22.23.5-alpine" {
		t.Errorf("past tags of (22, alpine) = %q, want 22.23.5-alpine first", past)
	}
	for _, name := range currentNames(node) {
		for _, os := range []string{"bookworm", "trixie", "alpine3."} {
			if strings.Contains(name, os) {
				t.Errorf("current tag %q names an OS release", name)
			}
		}
	}
	// A group starts with its current tag, followed by its past tags.
	if first := node.Tags[0]; !first.Current || first.Series != "26" || node.Tags[1].Current {
		t.Errorf("first tags = %+v, %+v", node.Tags[0], node.Tags[1])
	}

	ubuntu := Select(loadEntries(t, "ubuntu"), loadRegistry(t, "node"), 10)
	for _, tag := range ubuntu.Tags {
		if !tag.Current {
			t.Errorf("ubuntu has past tag %q", tag.Name)
		}
	}
}

func TestParseLibrary(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		want    []Entry
		wantErr bool
	}{
		{
			name: "own, header and built-in architectures",
			file: "# comment\nGitRepo: x\nArchitectures: arm64v8\n\nTags: 2, latest\nSharedTags: 2.0\nArchitectures: amd64, i386\n\n# comment\nTags: 1\n",
			want: []Entry{
				{Aliases: []string{"2", "latest", "2.0"}, Architectures: []string{"amd64", "i386"}},
				{Aliases: []string{"1"}, Architectures: []string{"arm64v8"}},
			},
		},
		{
			name: "no architectures anywhere",
			file: "GitRepo: x\n\nSharedTags: 1\n",
			want: []Entry{{Aliases: []string{"1"}, Architectures: []string{"amd64"}}},
		},
		{
			name: "continuation line and CRLF",
			file: "GitRepo: x\r\n\r\nTags: 1,\r\n  1.0\r\n",
			want: []Entry{{Aliases: []string{"1", "1.0"}, Architectures: []string{"amd64"}}},
		},
		{name: "empty", file: "", wantErr: true},
		{name: "header only", file: "GitRepo: x\n", wantErr: true},
		{name: "not a key line", file: "GitRepo: x\n\nTags: 1\nbroken\n", wantErr: true},
		{name: "continuation without a key", file: " 1.0\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseLibrary([]byte(tt.file))
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("entries = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func entry(aliases ...string) Entry {
	return Entry{Aliases: aliases, Architectures: []string{"amd64"}}
}

func TestSelectSynthetic(t *testing.T) {
	tests := []struct {
		name     string
		entries  []Entry
		registry []string
		limit    int
		want     []string
	}{
		{
			name:     "versions compare as numbers",
			entries:  []Entry{entry("1.10.0", "1.10"), entry("1.9.5", "1.9")},
			registry: []string{"1.9.4", "1.9.10", "1.10.0"},
			limit:    10,
			want:     []string{"1.10.0", "1.9.5", "1.9.4"},
		},
		{
			name:     "past tags are filtered, ordered, unique and bounded",
			entries:  []Entry{entry("2.10.0", "2")},
			registry: []string{"2.2.0", "2.9.0", "2.9.0", "2.9.1-rc1", "2.9.2-alpine", "2.9", "2.11.0", "3.0.0", "2.1.0"},
			limit:    2,
			want:     []string{"2.10.0", "2.9.0", "2.2.0"},
		},
		{
			name:     "no past tags with limit 0",
			entries:  []Entry{entry("2.1.0", "2")},
			registry: []string{"2.0.0"},
			limit:    0,
			want:     []string{"2.1.0"},
		},
		{
			name:    "the newer version wins a series and variant",
			entries: []Entry{entry("5"), entry("5.1", "5")},
			want:    []string{"5.1"},
		},
		{
			name:    "the same version in one series and variant is kept once",
			entries: []Entry{entry("5.1.0", "5", "latest"), entry("5.1.0", "5")},
			want:    []string{"5.1.0"},
		},
		{
			name: "no series is shared with another version",
			// Neither "5" nor "5.1" can stand for one entry alone.
			entries: []Entry{entry("5.1.0", "5.1", "5"), entry("5.1.1", "5.1")},
			want:    []string{"5.1.1", "5.1.0"},
		},
		{
			name: "prereleases, OS releases, other architectures and unversioned aliases",
			entries: []Entry{
				entry("4.0.0a1", "4.0-rc"),
				entry("3.0.0-beta.1", "3"),
				entry("19beta1", "19beta1-alpine"),
				entry("6.0-bookworm", "6.0-alpine3.25", "6.0-ubi9", "6.0-windowsservercore-1809", "latest"),
				{Aliases: []string{"7.0"}, Architectures: []string{"arm64v8", "windows-amd64"}},
				entry("1.0-slim-trixie", "1.0-slim", "alpine"),
			},
			want: []string{"1.0-slim"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sel := Select(tt.entries, tt.registry, tt.limit)
			if got := names(sel, func(Tag) bool { return true }); !slices.Equal(got, tt.want) {
				t.Errorf("tags = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSplitAliasPrerelease(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"3.16.0a3", true},
		{"19beta1", true},
		{"3.16-rc-trixie", true},
		{"26.0.0-rc.1", true},
		{"27.0.0-alpha.0.6.0-alpine3.24", true},
		{"8.0-Preview2", true},
		{"26.15.1", false},
		{"1.31-alpine-perl", false},
		{"3.15-slim-trixie", false},
	}
	for _, tt := range tests {
		a, ok := splitAlias(tt.name)
		if !ok || a.prerelease != tt.want {
			t.Errorf("splitAlias(%q) prerelease = %v, %v; want %v", tt.name, a.prerelease, ok, tt.want)
		}
	}
}
