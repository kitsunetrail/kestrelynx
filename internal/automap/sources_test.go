package automap

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
)

func pathsOf(paths, links []string) *repo {
	var files []repoindex.File
	for _, p := range paths {
		files = append(files, repoindex.File{Path: p, SHA: "a"})
	}
	for _, p := range links {
		files = append(files, repoindex.File{Path: p, SHA: "a", Link: true})
	}
	return newRepo(repoindex.Repository{Files: files})
}

// What is looked up is what comparing every source with every file finds.
func TestSourcesAreLookedUpAsPatternsAre(t *testing.T) {
	paths := []string{"go.mod", "web/package.json", "web/src/a.js", "api/v1/go.mod", "bin/x/server", "a[b]/f"}
	links := []string{"docs/current", "lib/shared/link"}
	r := pathsOf(paths, links)
	d := &decider{ctx: context.Background()}
	sources := []string{".", "go.mod", "web", "we*", "web/package*.json", "web/*", "api/v1", "api", "api/v2", "ap", "bin/x/server", "bin/server",
		"docs", "docs/current", "docs/current/x", "doc?", "lib/shared", "li[a-c]/shared", "*/*/go.mod", "a[b]", "web/src/a.js/x", "go.mod/x"}
	for _, s := range sources {
		held := s == "."
		for _, f := range append(append([]string{}, paths...), links...) {
			lead, _ := leading(f, strings.Count(s, "/")+1)
			ok, _ := path.Match(s, lead)
			held = held || ok
		}
		for range 2 {
			if got, err := d.holds(r, s); err != nil || got != held {
				t.Errorf("holds %s: %v, want %v (%v)", s, got, held, err)
			}
		}
		for _, f := range paths {
			want := takenNot
			if ok, _ := path.Match(s, f); ok {
				want = takenNamed
			} else if s == "." {
				want = takenWith
			}
			for dir := path.Dir(f); want == takenNot && dir != "."; dir = path.Dir(dir) {
				if ok, _ := path.Match(s, dir); ok {
					want = takenWith
				}
			}
			if got, err := d.takes(newSourceSet([]string{"none", s}), f); err != nil || got != want {
				t.Errorf("%s takes %s: %v, want %v (%v)", s, f, got, want, err)
			}
		}
		// Neither link leads anywhere that is known, so one that is met counts.
		met := false
		for _, l := range links {
			lead, _ := leading(s, strings.Count(l, "/")+1)
			ok, _ := path.Match(lead, l)
			met = met || ok
		}
		d := &decider{ctx: context.Background(), files: &testFiles{}}
		if got, err := d.takesLink(r, ".", newSourceSet([]string{s})); err != nil || got != met {
			t.Errorf("%s takes a link: %v, want %v (%v)", s, got, met, err)
		}
	}
	d = &decider{ctx: context.Background()}
	if got, _ := d.takes(newSourceSet([]string{".", "web", "web/package*.json"}), "web/package.json"); got != takenNamed {
		t.Errorf("a file that is taken by its name too: %v", got)
	}
}

// Many images of one large repository do not go through all of its files again
// for every path their Dockerfiles take.
func TestDecideManyDockerfilesOfALargeRepository(t *testing.T) {
	const images, taken, large = 128, 200, 20000
	files := map[string]string{"requirements.txt": "flask==3\n"}
	for i := range large {
		files[fmt.Sprintf("a/f%05d", i)] = "x"
	}
	var dirs strings.Builder
	for i := range taken {
		files[fmt.Sprintf("z%03d/f", i)] = "x"
		fmt.Fprintf(&dirs, "z%03d ", i)
	}
	dockerfile := "FROM python:3.12\nCOPY requirements.txt /app/\nCOPY " + dirs.String() + "/app/\n"
	var steps [2]strings.Builder
	var running []Workload
	for i := range images {
		files[fmt.Sprintf("Dockerfile.%03d", i)] = dockerfile
		image := fmt.Sprintf("ghcr.io/acme/app%03d:stable", i)
		fmt.Fprintf(&steps[i%2], "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          file: Dockerfile.%03d\n          tags: %s\n", i, image)
		w := composeWorkload(fmt.Sprintf("app%03d", i), image)
		w.Key = fmt.Sprintf("compose:shop-infra:app%03d", i)
		running = append(running, w)
	}
	for i := range steps {
		files[fmt.Sprintf(".github/workflows/w%d.yml", i)] = "jobs:\n  b:\n    steps:\n" + steps[i].String()
	}
	tr := tree{"acme/app": files}
	start := time.Now()
	got, err := Decide(context.Background(), &testFiles{tree: tr}, tr.repositories(), running)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*raceSlowdown*time.Second {
		t.Errorf("took %s", took)
	}
	if len(got) != images {
		t.Fatalf("%d decisions", len(got))
	}
	for _, g := range got {
		if g.Build == nil {
			t.Fatalf("no build: %s", g.BuildNote)
		}
	}
}

// Many images of a repository with many projects.
func TestDecideManyDockerfilesOfManyProjects(t *testing.T) {
	const images, others = 200, 3000
	files := map[string]string{}
	for i := range others {
		files[fmt.Sprintf("p%04d/package.json", i)], files[fmt.Sprintf("p%04d/package-lock.json", i)] = "x", "x"
	}
	var steps [4]strings.Builder
	var running []Workload
	for i := range images {
		files[fmt.Sprintf("p%04d/Dockerfile", i)] = fmt.Sprintf("FROM node:22\nCOPY p%04d/package*.json ./\nRUN npm ci\nCOPY . .\n", i)
		image := fmt.Sprintf("ghcr.io/acme/app%03d:stable", i)
		fmt.Fprintf(&steps[i%4], "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          file: p%04d/Dockerfile\n          tags: %s\n", i, image)
		w := composeWorkload(fmt.Sprintf("app%03d", i), image)
		w.Key = fmt.Sprintf("compose:shop-infra:app%03d", i)
		running = append(running, w)
	}
	for i := range steps {
		files[fmt.Sprintf(".github/workflows/w%d.yml", i)] = "jobs:\n  b:\n    steps:\n" + steps[i].String()
	}
	tr := tree{"acme/app": files}
	start := time.Now()
	got, err := Decide(context.Background(), &testFiles{tree: tr}, tr.repositories(), running)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 15*raceSlowdown*time.Second {
		t.Errorf("took %s", took)
	}
	for _, g := range got {
		if g.Build == nil || g.Build.Dependencies != path.Dir(g.Build.Dockerfile) {
			t.Fatalf("build %+v (%s)", g.Build, g.BuildNote)
		}
	}
	if len(got) != images {
		t.Fatalf("%d decisions", len(got))
	}
}

// The modules of a pom.xml are kept once each, and none when they are more than
// the update of a project takes.
func TestParsePOMBoundsTheModules(t *testing.T) {
	pom := func(modules []string) []byte {
		return []byte("<project><modules><module>" + strings.Join(modules, "</module><module>") + "</module></modules></project>")
	}
	many := make([]string, maxModules+1)
	for i := range many {
		many[i] = fmt.Sprintf("m%d", i)
	}
	for name, tc := range map[string]struct {
		modules []string
		want    int
	}{
		"one many times": {slices.Repeat([]string{"x"}, 65000), 1},
		"as many as fit": {many[:maxModules], maxModules},
		"one more":       {many, 0},
	} {
		raw, err := ParsePOM(pom(tc.modules))
		if err != nil {
			t.Fatal(err)
		}
		var got POM
		if err := json.Unmarshal(raw, &got); err != nil || len(got.Modules) != tc.want {
			t.Errorf("%s: %d modules, %v; want %d", name, len(got.Modules), err, tc.want)
		}
	}
}
