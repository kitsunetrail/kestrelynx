package automap

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// What pushes the name is taken for the source of the image that runs only
// when it may have pushed it under the tag that runs.
func TestDecideBuildOfTheTagThatRuns(t *testing.T) {
	push := func(tags string) string {
		return "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          " + tags + "\n"
	}
	const meta = "      - uses: docker/metadata-action@v5\n        id: m\n        with:\n          images: ghcr.io/acme/web\n"
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for name, tc := range map[string]struct {
		steps, runs string
		want        bool
	}{
		"the tag":                        {push("tags: ghcr.io/acme/web:stable"), "ghcr.io/acme/web:stable", true},
		"one of the tags":                {push("tags: ghcr.io/acme/web:1,ghcr.io/acme/web:stable"), "ghcr.io/acme/web:stable", true},
		"another tag":                    {push("tags: ghcr.io/acme/web:legacy"), "ghcr.io/acme/web:stable", false},
		"another case":                   {push("tags: ghcr.io/acme/web:Stable"), "ghcr.io/acme/web:stable", false},
		"no tag that runs":               {push("tags: ghcr.io/acme/web:latest"), "ghcr.io/acme/web", true},
		"no tag that runs, another":      {push("tags: ghcr.io/acme/web:1"), "ghcr.io/acme/web", false},
		"a digest that runs":             {push("tags: ghcr.io/acme/web:1"), "ghcr.io/acme/web@" + digest, true},
		"a tag and a digest that run":    {push("tags: ghcr.io/acme/web:1"), "ghcr.io/acme/web:2@" + digest, false},
		"a tag of an expression":         {push("tags: ghcr.io/acme/web:${{ github.sha }}"), "ghcr.io/acme/web:stable", true},
		"a tag of the repository's name": {push("tags: ghcr.io/acme/web:${{ github.event.repository.name }}"), "ghcr.io/acme/web:stable", true},
		"one of an expression as well":   {push("tags: ghcr.io/acme/web:1,ghcr.io/acme/web:${{ github.sha }}"), "ghcr.io/acme/web:stable", true},
		"no tag that is written":         {push("tags: ghcr.io/acme/web"), "ghcr.io/acme/web:stable", true},
		"the tags of the metadata":       {meta + push("tags: ${{ steps.m.outputs.tags }}"), "ghcr.io/acme/web:stable", true},
		"a name of the repository":       {push("tags: ghcr.io/${{ github.repository }}:stable"), "ghcr.io/acme/web:stable", true},
		"the same, another tag":          {push("tags: ghcr.io/${{ github.repository }}:1"), "ghcr.io/acme/web:stable", false},
		"another tag of another name":    {push("tags: ghcr.io/acme/web:stable,ghcr.io/acme/worker:1"), "ghcr.io/acme/web:stable", true},
		"an output by its digest":        {push("outputs: type=image,name=ghcr.io/acme/web,push-by-digest=true,push=true"), "ghcr.io/acme/web:stable", true},
		"an output with the name":        {push("outputs: type=image,name=ghcr.io/acme/web:stable"), "ghcr.io/acme/web:stable", true},
		"in quotes, of an expression":    {push("tags: |\n            \"ghcr.io/acme/web:${{ github.sha }}\""), "ghcr.io/acme/web:stable", true},
		"an output with a note":          {push("outputs: type=image,name=ghcr.io/acme/web,annotation.x=${{ github.sha }},push=${{ github.ref }}"), "ghcr.io/acme/web:stable", true},
		"in quotes":                      {push("tags: |\n            \"ghcr.io/acme/web:stable\""), "ghcr.io/acme/web:stable", true},
	} {
		in := tree{"acme/web": {"Dockerfile": "FROM alpine:3\n", ".github/workflows/a.yml": "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n" + tc.steps}}
		if got := decideOne(t, in, composeWorkload("web", tc.runs)); (got.Build != nil) != tc.want {
			t.Errorf("%s: built by %+v (%s)", name, got.Build, got.BuildNote)
		}
	}

	// Several containers, one of which runs another tag.
	in := tree{"acme/web": {"Dockerfile": "FROM alpine:3\n", ".github/workflows/a.yml": "jobs:\n  b:\n    steps:\n" + push("tags: ghcr.io/acme/web:stable")}}
	if got := decideOne(t, in, composeWorkload("web", "ghcr.io/acme/web:stable"), composeWorkload("web", "ghcr.io/acme/web:old")); got.Build != nil {
		t.Errorf("of two tags: %+v", got.Build)
	}

	// The Compose file of the service says the same of the build.
	w := onHost(composeWorkload("_web", "ghcr.io/acme/web:dev"))
	w.Compose.ConfigFiles, w.Compose.WorkingDir = []string{"/srv/web/compose.yaml"}, "/srv/web"
	in["acme/web"]["compose.yaml"] = "services:\n  _web:\n    image: ghcr.io/acme/web:dev\n    build: .\n"
	if got := decideOne(t, in, w); got.Build == nil || got.Deploy == nil {
		t.Errorf("a build the Compose file has too: %+v (%s), %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	in["acme/web"]["compose.yaml"] = "services:\n  _web:\n    image: ghcr.io/acme/web:dev\n    build:\n      context: .\n      dockerfile: Dockerfile.dev\n"
	in["acme/web"]["Dockerfile.dev"] = "FROM alpine:3\n"
	if got := decideOne(t, in, w); got.Build != nil {
		t.Errorf("another build in the Compose file: %+v", got.Build)
	} else if !strings.Contains(got.BuildNote, "Docker Compose built its image") {
		t.Errorf("another build in the Compose file: %s", got.BuildNote)
	}
}

// A number is given on as the number it is, whatever it is written as.
func TestParseWorkflowReadsNumbersAsTheyAreGivenOn(t *testing.T) {
	for v, want := range map[string]string{
		"1.1": "1.1", "1.10": "", "'1.10'": "1.10", "1.10.0": "1.10.0", "20": "20", "020": "", "0x10": "", "1e3": "", "1.0": "", "+1": "", ".5": "", "0.5": "0.5",
	} {
		raw, err := ParseWorkflow([]byte("env:\n  V: " + v + "\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: " + v + "\n          push: true\n          tags: ghcr.io/acme/v${{ env.V }}:1\n"))
		if err != nil {
			t.Fatal(err)
		}
		context, name := strings.Contains(string(raw), `"context":"`+want+`"`), strings.Contains(string(raw), `"ghcr.io/acme/v`+want+`"`)
		if want == "" {
			context, name = strings.Contains(string(raw), `"unresolved":"context"`), strings.Contains(string(raw), `"any":true`)
		}
		if !context || !name {
			t.Errorf("%s: kept %s", v, raw)
		}
	}
}

// The tags of many metadata steps, each given to many builds, are bounded for
// a build as the ones written in it are. The name counts as pushed under any
// tag then.
func TestParseWorkflowBoundsTheTagsOfMetadata(t *testing.T) {
	workflow := func(metas, tags, builds int) string {
		var in strings.Builder
		in.WriteString("jobs:\n  b:\n    steps:\n")
		for m := range metas {
			fmt.Fprintf(&in, "      - uses: docker/metadata-action@v5\n        id: m%02d\n        with:\n          images: |\n", m)
			for i := range tags {
				fmt.Fprintf(&in, "            ghcr.io/acme/web:%04d\n", m*tags+i)
			}
		}
		for range builds {
			in.WriteString("      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: \"")
			for m := range metas {
				fmt.Fprintf(&in, "${{ steps.m%02d.outputs.tags }},", m)
			}
			in.WriteString("\"\n")
		}
		return in.String()
	}
	parse := func(in string) Workflow {
		if len(in) > maxWorkflowBytes {
			t.Fatalf("%d bytes are not read at all", len(in))
		}
		raw, err := ParseWorkflow([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		var w Workflow
		if err := json.Unmarshal(raw, &w); err != nil {
			t.Fatal(err)
		}
		return w
	}
	start := time.Now()
	w := parse(workflow(64, 64, 64))
	if took := time.Since(start); took > 3*raceSlowdown*time.Second {
		t.Errorf("took %s", took)
	}
	if len(w.Builds) != 64 {
		t.Fatalf("%d builds", len(w.Builds))
	}
	for _, b := range w.Builds {
		if len(b.Tagged) > maxTagged || !slices.Equal(b.Loose, []string{"ghcr.io/acme/web"}) {
			t.Fatalf("%d tags, loose %q", len(b.Tagged), b.Loose)
		}
	}
}

// As many tags as are kept are told from any tag, also when one is written
// twice.
func TestPushedKeepsItsTags(t *testing.T) {
	var a, b, both pushed
	for i := range maxTagged {
		a.add(fmt.Sprintf("localhost:5000/web:%d", i))
	}
	b.add("localhost:5000/web:0")
	both.merge(a)
	both.merge(b)
	both.add("localhost:5000/web:1")
	if len(both.tagged) != maxTagged || len(both.loose) != 0 {
		t.Errorf("%d tags, loose %q", len(both.tagged), both.loose)
	}
	b.add("localhost:5000/web:new")
	both.merge(b)
	if len(both.tagged) != maxTagged || !slices.Equal(both.loose, []string{"localhost:5000/web"}) {
		t.Errorf("one more: %d tags, loose %q", len(both.tagged), both.loose)
	}
}

// The same long list of tags given to many builds is not gone through again
// for each of its entries, and is bounded for the whole file.
func TestParseWorkflowBoundsWhatEnvGrowsTo(t *testing.T) {
	workflow := func(value string, times, builds int) string {
		var in strings.Builder
		in.WriteString("env:\n  T: \"" + value + "\"\njobs:\n  b:\n    steps:\n")
		for range builds {
			in.WriteString("      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: \"")
			for i := 1; i <= maxTagged; i++ {
				fmt.Fprintf(&in, "a:%d,", i%maxTagged)
			}
			in.WriteString(strings.Repeat("${{ env.T }},", times) + "\"\n")
		}
		return in.String()
	}
	var each strings.Builder
	for i := range 600 {
		fmt.Fprintf(&each, "a:%x,", i)
	}
	for what, value := range map[string]string{"one tag": strings.Repeat("a:0,", maxExpanded/4), "many": each.String()} {
		start := time.Now()
		w, err := parseWorkflow([]byte(workflow(value, 256, maxBuilds)))
		if err != nil || !w.Unclear || len(w.Builds) != 0 {
			t.Errorf("%s: unclear %v, %d builds, %v", what, w.Unclear, len(w.Builds), err)
		}
		if took := time.Since(start); took > 2*raceSlowdown*time.Second {
			t.Errorf("%s: took %s", what, took)
		}
	}
	// A list that is as long as they commonly are, in as many builds.
	w, err := parseWorkflow([]byte(workflow("a:0,a:1", 1, maxBuilds)))
	if err != nil || w.Unclear || len(w.Builds) != maxBuilds {
		t.Errorf("a short list: unclear %v, %d builds, %v", w.Unclear, len(w.Builds), err)
	}
}
