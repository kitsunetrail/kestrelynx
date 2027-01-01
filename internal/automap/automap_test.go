package automap

import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
)

// tree is a set of repositories by full name, each a set of files by path.
type tree map[string]map[string]string

// testFiles serves the files of a tree as the index does: a file is parsed
// when it is asked for, and what a parser refuses cannot be used. A file
// whose content is "(unread)" stands for one whose content cannot be had, and
// one whose content starts with linkTo for a symbolic link.
type testFiles struct {
	tree  tree
	fail  map[string]error // by "repo:path": the read fails with it
	reads []string
}

func (t *testFiles) Extract(_ context.Context, r repoindex.Repository, f repoindex.File, kind string, parse func([]byte) (json.RawMessage, error)) (json.RawMessage, error) {
	at := r.FullName() + ":" + f.Path
	t.reads = append(t.reads, kind+" "+at)
	if err := t.fail[at]; err != nil {
		return nil, err
	}
	content := t.tree[r.FullName()][f.Path]
	if content == unread {
		return nil, repoindex.ErrUnread
	}
	raw, err := parse([]byte(strings.TrimPrefix(content, linkTo)))
	if err != nil {
		return nil, repoindex.ErrUnusable
	}
	return raw, nil
}

const (
	unread = "(unread)"
	linkTo = "(link) "
)

// repositories lists the tree as the index would, private unless the name
// ends in "-public". As in Git, files of the same content are one blob.
func (t tree) repositories() []repoindex.Repository {
	var names []string
	for name := range t {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []repoindex.Repository
	for i, name := range names {
		owner, repo, _ := strings.Cut(name, "/")
		r := repoindex.Repository{
			ID: int64(i + 1), Owner: owner, Name: repo, Private: !strings.HasSuffix(repo, "-public"),
			DefaultBranch: "main", State: repoindex.StateReady, Commit: strings.Repeat("a", 40),
		}
		var paths []string
		for p := range t[name] {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			r.Files = append(r.Files, repoindex.File{Path: p, Size: int64(len(t[name][p])), SHA: fmt.Sprintf("%x", sha1.Sum([]byte(t[name][p]))), Link: strings.HasPrefix(t[name][p], linkTo)})
		}
		out = append(out, r)
	}
	return out
}

func decideOne(t *testing.T, tr tree, w ...Workload) Decision {
	t.Helper()
	got, err := Decide(context.Background(), &testFiles{tree: tr}, tr.repositories(), w)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("%d decisions, want one: %+v", len(got), got)
	}
	return got[0]
}

const publishWorkflow = `
name: Publish
on:
  push:
    branches: [main]
  workflow_dispatch:
env:
  REGISTRY: ghcr.io
  IMAGE_NAME: ${{ github.repository }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/login-action@v3
        with:
          registry: ${{ env.REGISTRY }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - id: meta
        uses: docker/metadata-action@v5
        with:
          images: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}
          tags: |
            type=raw,value=latest
            type=sha
      - uses: docker/build-push-action@v6
        with:
          context: .
          push: true
          tags: ${{ steps.meta.outputs.tags }}
          labels: ${{ steps.meta.outputs.labels }}
`

func TestParseWorkflow(t *testing.T) {
	step := func(with string) string {
		return "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n" + with
	}
	for name, tc := range map[string]struct {
		in   string
		want []Build
	}{
		"the tags of a metadata step, the name from env and the repository": {
			in:   publishWorkflow,
			want: []Build{{Images: []string{"ghcr.io/" + holdRepository}, Context: "."}},
		},
		"a name from env with the tag an expression, and a Dockerfile elsewhere": {
			in: "env:\n  IMAGE: ghcr.io/Acme/Site-Web\n" + step(`
          context: .
          file: apps/web/Dockerfile
          push: ${{ github.event_name != 'pull_request' }}
          target: runtime
          tags: |
            ${{ env.IMAGE }}:${{ github.sha }}
            ${{ env.IMAGE }}:latest
`),
			want: []Build{{Images: []string{"ghcr.io/acme/site-web"}, Context: ".", File: "apps/web/Dockerfile", Target: "runtime"}},
		},
		"names between commas, a registry with a port, the owner and the name of the repository": {
			in: step(`
          push: "true"
          context: ./services/api
          tags: registry.example:5000/${{ github.repository_owner }}/${{ github.event.repository.name }}:1, docker.io/acme/api
`),
			want: []Build{{Images: []string{"registry.example:5000/" + holdOwner + "/" + holdName, "docker.io/acme/api"}, Context: "services/api"}},
		},
		"a step that does not push is not one": {
			in:   step("          tags: ghcr.io/acme/app:test\n          outputs: type=docker,dest=/tmp/image.tar\n") + "      - uses: docker/build-push-action@v6\n        with:\n          push: false\n          tags: ghcr.io/acme/app:x\n",
			want: nil,
		},
		"a name with an expression that is not evaluated is kept by its end, or as any name": {
			in: step(`
          push: true
          tags: |
            ghcr.io/acme/${{ matrix.app }}:latest
            ${{ env.MISSING }}/x:1
            ${{ vars.REGISTRY }}/acme/api:${{ github.sha }}
            ${{ vars.HOST }}:5000/Acme/Worker
            ghcr.io/acme/app:${{ matrix.tag }}
            ghcr.io/acme/tool@${{ steps.build.outputs.digest }}
`),
			want: []Build{{Images: []string{"ghcr.io/acme/app", "ghcr.io/acme/tool"}, Tails: []string{"/x", "/acme/api", "/acme/worker"}, Any: true, Context: "."}},
		},
		"env of the step before the job before the file": {
			in: `
env:
  NAME: from-file
  REG: ghcr.io
jobs:
  b:
    env:
      NAME: from-job
    steps:
      - uses: docker/build-push-action@v6
        env:
          NAME: from-step
        with:
          push: true
          tags: ${{ env.REG }}/acme/${{ env.NAME }}:1
`,
			want: []Build{{Images: []string{"ghcr.io/acme/from-step"}, Context: "."}},
		},
		"an env value that refers to another is not followed": {
			in:   "env:\n  REG: ghcr.io\n  FULL: ${{ env.REG }}/acme/app\n" + step("          push: true\n          tags: ${{ env.FULL }}:1\n"),
			want: []Build{{Tails: []string{"/acme/app"}, Context: "."}},
		},
		"an env value that holds the tags of a metadata step is not followed": {
			in: `
jobs:
  b:
    steps:
      - id: meta
        uses: docker/metadata-action@v5
        with:
          images: ghcr.io/acme/app
      - uses: docker/build-push-action@v6
        env:
          TAGS: ${{ steps.meta.outputs.tags }}
        with:
          push: true
          tags: ${{ env.TAGS }}
`,
			want: []Build{{Any: true, Context: "."}},
		},
		"the tags of a step that is not a metadata step of the job": {
			in:   step("          push: true\n          tags: ${{ steps.other.outputs.tags }}\n"),
			want: []Build{{Any: true, Context: "."}},
		},
		"an output that pushes, with a name of its own and without one": {
			in: step("          tags: ghcr.io/acme/a:1\n          outputs: type=registry\n") +
				"      - uses: docker/build-push-action@v6\n        with:\n          outputs: type=image,name=ghcr.io/acme/b,push=true\n" +
				"      - uses: docker/build-push-action@v6\n        with:\n          tags: ghcr.io/acme/c:1\n          outputs: type=image,push=${{ github.ref == 'refs/heads/main' }}\n" +
				"      - uses: docker/build-push-action@v6\n        with:\n          tags: ghcr.io/acme/d:1\n          outputs: type=${{ matrix.output }}\n" +
				"      - uses: docker/build-push-action@v6\n        with:\n          tags: ghcr.io/acme/e:1\n          outputs: '\"type=image,name=ghcr.io/acme/x,ghcr.io/acme/y\",push=true'\n",
			want: []Build{
				{Images: []string{"ghcr.io/acme/a"}, Context: "."},
				{Images: []string{"ghcr.io/acme/b"}, Context: "."},
				{Images: []string{"ghcr.io/acme/c"}, Context: "."},
				{Images: []string{"ghcr.io/acme/d"}, Any: true, Context: "."},
				{Images: []string{"ghcr.io/acme/e"}, Any: true, Context: "."},
			},
		},
		"an output that pushes nothing": {
			in: step("          tags: ghcr.io/acme/a:1\n          outputs: type=oci,dest=${{ runner.temp }}/image.tar\n") +
				"      - uses: docker/build-push-action@v6\n        with:\n          tags: ghcr.io/acme/b:1\n          outputs: |\n            type=docker\n            type=image,name=ghcr.io/acme/b,push=false\n",
			want: nil,
		},
		"a metadata image with attributes, and one switched off": {
			in: `
jobs:
  b:
    steps:
      - id: m
        uses: docker/metadata-action@v5
        with:
          images: |
            name=ghcr.io/acme/app
            name=docker.io/acme/app,enable=false
            name=quay.io/acme/app,enable=${{ github.ref == 'refs/heads/main' }}
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: ${{ steps.m.outputs.tags }}
`,
			want: []Build{{Images: []string{"ghcr.io/acme/app", "quay.io/acme/app"}, Context: "."}},
		},
		"a job that checks out another repository pushes the name from files that are not known": {
			in: `
jobs:
  b:
    steps:
      - uses: actions/checkout@v4
        with:
          repository: acme/other
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: ghcr.io/acme/app:1
`,
			want: []Build{{Images: []string{"ghcr.io/acme/app"}, Unresolved: "checkout"}},
		},
		"a context, a file or a target that is an expression": {
			in: step("          push: true\n          context: ${{ matrix.dir }}\n          tags: ghcr.io/acme/a:1\n") +
				"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          file: ../Dockerfile\n          tags: ghcr.io/acme/b:1\n" +
				"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          target: ${{ inputs.target }}\n          tags: ghcr.io/acme/c:1\n",
			want: []Build{
				{Images: []string{"ghcr.io/acme/a"}, Unresolved: "context"},
				{Images: []string{"ghcr.io/acme/b"}, Unresolved: "file"},
				{Images: []string{"ghcr.io/acme/c"}, Unresolved: "target"},
			},
		},
		"no jobs":                     {in: "on: push\n", want: nil},
		"a job that calls a workflow": {in: "jobs:\n  b:\n    uses: acme/x/.github/workflows/y.yml@main\n", want: nil},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := parseWorkflow([]byte(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			for i := range got.Builds {
				got.Builds[i].Tagged, got.Builds[i].Loose = nil, nil
			}
			if !reflect.DeepEqual(got.Builds, tc.want) {
				t.Errorf("builds = %+v\nwant     %+v", got.Builds, tc.want)
			}
		})
	}
	if _, err := ParseWorkflow([]byte("# nothing\n")); err == nil {
		t.Error("an empty file was parsed")
	}
	if w, err := parseWorkflow([]byte(strings.Repeat("#", maxWorkflowBytes+1))); err != nil || !w.Unclear {
		t.Errorf("too large: %+v, %v", w, err)
	}
}

// A name is taken only from what the file writes as one: nothing an
// expression that is not evaluated holds, and nothing this package uses for
// itself. A step whose name is not known is kept as one that may push any.
func TestParseWorkflowTakesNoNameFromWhatItDoesNotEvaluate(t *testing.T) {
	step := func(tags string) string {
		return "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: " + tags + "\n"
	}
	for name, tc := range map[string]struct {
		in  string
		any bool
	}{
		"a list inside a string of an expression":  {step(`${{ contains('api,redis,worker', matrix.service) && 'ghcr.io/acme/tools:1' || 'ghcr.io/acme/tools:2' }}`), true},
		"the end of an expression inside a string": {step(`"${{ 'x}},redis:7,' }}"`), true},
		"an expression over lines":                 {step("|\n            ${{ format('{0}',\n            'redis:7,x') }}"), true},
		"an expression where a tag would start":    {step(`registry:${{ format('5000/{0}:1', github.repository) }}`), true},
		"a character of a placeholder":             {step(`"ghcr.io/\x01:1"`), true},
		"a placeholder character from env":         {"env:\n  N: \"ghcr.io/\\x02/app\"\n" + step(`${{ env.N }}:1`), true},
		"env with more than a name":                {step(`${{ env.N || 'redis' }}:1`), true},
		"braces that are no expression":            {step(`ghcr.io/{repository}:1`), true},
		"a name with a blank in it":                {step(`"ghcr.io/acme/a b:1"`), true},
		"nothing but a comment":                    {step(`"# ghcr.io/acme/a:1"`), false},
	} {
		w, err := parseWorkflow([]byte(tc.in))
		if err != nil || w.Unclear {
			t.Errorf("%s: %+v, %v", name, w, err)
			continue
		}
		if !tc.any && len(w.Builds) != 0 {
			t.Errorf("%s: builds %+v", name, w.Builds)
		}
		if tc.any && len(w.Builds) != 1 {
			t.Errorf("%s: builds %+v, want the one that may push any name", name, w.Builds)
		}
		for _, b := range w.Builds {
			if len(b.Images) != 0 || len(b.Tails) != 0 || b.Any != tc.any {
				t.Errorf("%s: build %+v", name, b)
			}
		}
	}
	// The names beside such an entry stay.
	w, err := parseWorkflow([]byte(step(`ghcr.io/acme/a:${{ github.sha }},${{ matrix.x }},ghcr.io/acme/b:${{ 'x,y' }}`)))
	if want := []string{"ghcr.io/acme/a", "ghcr.io/acme/b"}; err != nil || len(w.Builds) != 1 || !reflect.DeepEqual(w.Builds[0].Images, want) || !w.Builds[0].Any {
		t.Errorf("names beside expressions: %+v, %v", w.Builds, err)
	}
}

// What a file can make this package do is bounded by more than its size.
func TestParseWorkflowBounds(t *testing.T) {
	step := func(tags string) string {
		return "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: " + tags + "\n"
	}
	var names []string
	for i := 0; i <= maxImages; i++ {
		names = append(names, fmt.Sprintf("ghcr.io/acme/app%d:1", i))
	}
	var steps, metas strings.Builder
	for i := 0; i <= maxBuilds; i++ {
		steps.WriteString(step(fmt.Sprintf("ghcr.io/acme/app%d:1", i)))
		fmt.Fprintf(&metas, "      - id: m%d\n        uses: docker/metadata-action@v5\n        with:\n          images: ghcr.io/acme/app\n", i)
	}
	jobs := "jobs:\n  b:\n    steps:\n"
	// What a file pushes is not known once a bound cuts it short: nothing is
	// kept of the file, and it says so.
	for name, in := range map[string]string{
		"more expressions than are replaced":       jobs + step("ghcr.io/acme/app:"+strings.Repeat("${{ github.sha }}", maxExpansions+1)),
		"a value that grows past its bound":        "env:\n  A: " + strings.Repeat("a", 3000) + "\n" + jobs + step("ghcr.io/${{ env.A }}${{ env.A }}:1"),
		"metadata images that grow past the bound": "env:\n  A: " + strings.Repeat("a", 3000) + "\n" + jobs + "      - id: m\n        uses: docker/metadata-action@v5\n        with:\n          images: |\n            ghcr.io/${{ env.A }}\n            ghcr.io/${{ env.A }}\n" + step("${{ steps.m.outputs.tags }}"),
		"more names than are kept":                 jobs + step(strings.Join(names, ",")),
		"more build steps than are kept":           jobs + steps.String(),
		"more metadata steps than are kept":        jobs + metas.String(),
		"more bytes than are parsed":               strings.Repeat("#", maxWorkflowBytes+1),
	} {
		w, err := parseWorkflow([]byte(in))
		if err != nil || !w.Unclear || len(w.Builds) != 0 {
			t.Errorf("%s: unclear %v, %d builds, %v", name, w.Unclear, len(w.Builds), err)
		}
	}
}

// A build step that names a directory builds from what the directory of the job
// holds, which is the repository only after a step has checked it out. Without
// a context the action builds from the repository itself.
func TestParseWorkflowBuildsFromADirectoryOnlyAfterACheckout(t *testing.T) {
	const (
		steps    = "jobs:\n  b:\n    steps:\n"
		checkout = "      - uses: actions/checkout@v4\n"
		download = "      - uses: actions/download-artifact@v4\n        with:\n          name: web-context\n          path: .\n"
		build    = "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n"
		open     = `{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"checkout"}]}`
	)
	for name, tc := range map[string]struct{ in, want string }{
		"a context of what another job made":                               {steps + download + build + "          context: .\n", open},
		"a context and a file, with no checkout":                           {steps + build + "          context: web\n          file: web/Dockerfile\n", open},
		"a checkout after the build":                                       {steps + build + "          context: .\n" + checkout, open},
		"a checkout in another job":                                        {"jobs:\n  a:\n    steps:\n" + checkout + "  b:\n    steps:\n" + build + "          context: .\n", open},
		"a context in capitals, with no checkout":                          {steps + build + "          CONTEXT: .\n", open},
		"a checkout that a condition may leave out":                        {steps + download + "      - uses: actions/checkout@v4\n        if: github.event_name == 'pull_request'\n" + build + "          context: .\n", open},
		"a checkout that always runs after one that may not":               {steps + "      - uses: actions/checkout@v4\n        if: github.event_name == 'pull_request'\n" + checkout + build + "          context: web\n", `{"builds":[{"images":["ghcr.io/acme/web"],"context":"web"}]}`},
		"a context that cannot be read, with no checkout":                  {steps + build + "          context: \"{{defaultContext}}:web\"\n", `{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"context"}]}`},
		"a checkout that may fail and let the job go on":                   {steps + "      - uses: actions/checkout@v4\n        id: source\n        continue-on-error: true\n" + download + build + "          context: .\n", open},
		"a checkout with a key that is not known":                          {steps + "      - uses: actions/checkout@v4\n        Continue-On-Error: true\n" + build + "          context: web\n", open},
		"a checkout with an env":                                           {steps + "      - uses: actions/checkout@v4\n        env:\n          A: b\n" + build + "          context: web\n", open},
		"a checkout with a name, an id and a time limit":                   {steps + "      - name: Check out\n        id: source\n        timeout-minutes: 5\n        uses: actions/checkout@v4\n" + build + "          context: web\n", `{"builds":[{"images":["ghcr.io/acme/web"],"context":"web"}]}`},
		"a context that cannot be read, after a checkout into a directory": {steps + "      - uses: actions/checkout@v4\n        with:\n          path: src\n" + build + "          context: \"{{defaultContext}}:web\"\n", `{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"context"}]}`},
		"a checkout of some of the files":                                  {steps + "      - uses: actions/checkout@v4\n        with:\n          sparse-checkout: scripts/verify.sh\n          sparse-checkout-cone-mode: false\n" + download + build + "          context: ./image\n", open},
		"a checkout of some of the files after one of all":                 {steps + checkout + "      - uses: actions/checkout@v4\n        with:\n          Sparse-Checkout: scripts\n" + build + "          context: image\n", open},
		"a checkout with an input that is not known":                       {steps + "      - uses: actions/checkout@v4\n        with:\n          something-new: 1\n" + build + "          context: image\n", open},
		"a checkout of some of the files, and no context":                  {steps + "      - uses: actions/checkout@v4\n        with:\n          sparse-checkout: scripts\n" + build, `{"builds":[{"images":["ghcr.io/acme/web"],"context":"."}]}`},
		"a checkout with the inputs that leave the files as they are":      {steps + "      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n          submodules: recursive\n          persist-credentials: false\n          path: .\n" + build + "          context: image\n", `{"builds":[{"images":["ghcr.io/acme/web"],"context":"image"}]}`},
		"a checkout before the build":                                      {steps + checkout + download + build + "          context: web\n", `{"builds":[{"images":["ghcr.io/acme/web"],"context":"web"}]}`},
		"no context and no checkout":                                       {steps + build, `{"builds":[{"images":["ghcr.io/acme/web"],"context":"."}]}`},
		"no context, a file and no checkout":                               {steps + build + "          file: web/Dockerfile\n", `{"builds":[{"images":["ghcr.io/acme/web"],"context":".","file":"web/Dockerfile"}]}`},
	} {
		if raw, err := ParseWorkflow([]byte(tc.in)); err != nil || withoutTags(raw) != tc.want {
			t.Errorf("%s: kept %s, %v\nwant %s", name, raw, err, tc.want)
		}
	}
}

// The Dockerfile at the root is not the one of a job that builds from what
// another job handed it.
func TestDecideBuildFromWhatAnotherJobMade(t *testing.T) {
	const flow = "jobs:\n  prepare:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/upload-artifact@v4\n        with:\n          name: web-context\n          path: services/web/\n" +
		"  publish:\n    needs: prepare\n    steps:\n      - uses: actions/download-artifact@v4\n        with:\n          name: web-context\n          path: .\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          push: true\n          tags: ghcr.io/acme/web:stable\n"
	tr := tree{
		"acme/suite": {"Dockerfile": "FROM scratch\n", "services/web/Dockerfile": "FROM scratch\n", ".github/workflows/web.yml": flow},
		"acme/infra": {"docker-compose.yml": "services:\n  web:\n    image: ghcr.io/acme/web:stable\n"},
	}
	got := decideOne(t, tr, composeWorkload("web", "ghcr.io/acme/web:stable"))
	if got.Build != nil || !strings.Contains(got.BuildNote, "before it checks the repository out") || got.Deploy == nil {
		t.Errorf("build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
}

// The inputs of a step that are kept are taken only as the step writes them,
// and only when they are what the configuration takes for one.
func TestParseWorkflowKeepsOnlyWhatAStepWrites(t *testing.T) {
	jobs := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n"
	in := jobs +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/a:1\n          target: \"a stage\"\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/b:1\n          target: 1234567890123456\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/c:1\n          context: \" dir\"\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/d:1\n          file: https://user:pw@example.com/Dockerfile\n"
	raw, err := ParseWorkflow([]byte(in))
	want := `{"builds":[{"images":["ghcr.io/acme/a"],"unresolved":"target"},{"images":["ghcr.io/acme/b"],"unresolved":"target"},{"images":["ghcr.io/acme/c"],"unresolved":"context"},{"images":["ghcr.io/acme/d"],"unresolved":"file"}]}`
	if err != nil || withoutTags(raw) != want {
		t.Errorf("kept %s, %v\nwant %s", raw, err, want)
	}
	// One given by an alias is not read.
	for _, input := range []string{"target", "context", "file"} {
		in := "x: &v some/value\n" + jobs + "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/a:1\n          " + input + ": *v\n"
		if raw, err := ParseWorkflow([]byte(in)); err != nil || withoutTags(raw) != `{"builds":[{"images":["ghcr.io/acme/a"],"unresolved":"`+input+`"}]}` {
			t.Errorf("%s given by an alias: kept %s, %v", input, raw, err)
		}
	}
}

// What is kept of a workflow holds no value of it but the image names.
func TestParseWorkflowKeepsNothingElse(t *testing.T) {
	in := strings.ReplaceAll(publishWorkflow, "REGISTRY: ghcr.io", "REGISTRY: ghcr.io\n  API_KEY: sk-not-to-be-kept")
	raw, err := ParseWorkflow([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := withoutTags(raw); got != `{"builds":[{"images":["ghcr.io/\u0001"],"context":"."}],"dispatch":true}` {
		t.Errorf("kept %s", got)
	}
}

// withoutTags is what is kept of a workflow but for the tags of the names.
func withoutTags(raw []byte) string {
	return regexp.MustCompile(`"(?:tagged|loose)":\[[^]]*\],`).ReplaceAllString(string(raw), "")
}

func TestParseCompose(t *testing.T) {
	got, err := parseCompose([]byte(`
name: shop
services:
  web:
    image: GHCR.io/Acme/Shop-Web:${TAG:-latest}
    environment:
      SECRET: not-kept
  db:
    image: ${REGISTRY}/acme/db:1
  local:
    image: app:${TAG}
  search:
    build: ./search
    image: shop-search
  api:
    build:
      context: ../api
      dockerfile: docker/Dockerfile
      target: prod
  odd:
    build:
      context: https://github.com/acme/x.git
  inline:
    build:
      dockerfile_inline: FROM scratch
  moving:
    image: nginx:1
    build: ${DIR}
  staged:
    build:
      context: .
      target: "a stage"
  hosted:
    build: github.com/acme/private
  cloned:
    build:
      context: vendor/tool.git#main
  extra:
    restart: always
`))
	if err != nil {
		t.Fatal(err)
	}
	unread := ComposeService{BuildUnread: true, Sourced: true}
	want := ComposeFile{Services: servicesOf(map[string]ComposeService{
		// A variable in the tag leaves the name known; one in the name does
		// not.
		"web":    {Image: "ghcr.io/acme/shop-web", Sourced: true},
		"db":     {Unclear: true},
		"local":  {Image: "app", Sourced: true},
		"search": {Image: "shop-search", Build: &ComposeBuild{Context: "search"}, Sourced: true},
		"api":    {Build: &ComposeBuild{Context: "../api", Dockerfile: "docker/Dockerfile", Target: "prod"}, Sourced: true},
		// A build that is not from files of the repository named as they
		// are leaves the image known.
		"odd": unread, "inline": unread, "staged": unread, "hosted": unread, "cloned": unread,
		"moving": {Image: "nginx", BuildUnread: true, Sourced: true},
	})}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	for _, tc := range []struct{ file, df string }{{"compose.yml", "search/Dockerfile"}, {"deploy/compose.yml", "deploy/search/Dockerfile"}} {
		if df, ok := serviceOf(got, "search").Build.dockerfileOf(tc.file); !ok || df != tc.df {
			t.Errorf("Dockerfile of search in %s = %q, %v", tc.file, df, ok)
		}
	}
	if df, ok := serviceOf(got, "api").Build.dockerfileOf("deploy/compose.yml"); !ok || df != "api/docker/Dockerfile" {
		t.Errorf("Dockerfile of api = %q, %v", df, ok)
	}
	if _, ok := serviceOf(got, "api").Build.dockerfileOf("compose.yml"); ok {
		t.Error("a build that leaves the repository was resolved")
	}
	if _, err := ParseCompose([]byte("jobs: {}\n")); err == nil {
		t.Error("a file without services was taken for a Compose file")
	}
}

const caddyManifest = `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: caddy
spec:
  template:
    spec:
      initContainers:
        - name: init
          image: busybox:1
      containers:
        - name: caddy
          image: caddy:2.8-alpine
          env:
            - name: TOKEN
              value: not-kept
---
apiVersion: v1
kind: Service
metadata:
  name: caddy
`

func TestParseManifest(t *testing.T) {
	got := parseManifest([]byte(caddyManifest + `---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: sweep
  namespace: jobs
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: sweep
              image: ghcr.io/acme/sweep@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
`))
	want := ManifestFile{Objects: []KubeObject{
		{Doc: 0, Kind: "Deployment", Name: "caddy", Containers: []KubeContainer{{Name: "caddy", Image: "caddy"}}},
		{Doc: 1, Kind: "CronJob", Name: "sweep", Namespace: "jobs", Containers: []KubeContainer{{Name: "sweep", Image: "ghcr.io/acme/sweep"}}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := parseManifest([]byte("kind: Deployment\nmetadata:\n  name: {{ .Values.name }}\n")); !got.Templated || got.Unclear || len(got.Objects) != 0 {
		t.Errorf("a template: %+v", got)
	}
	if got := parseManifest([]byte("a: 1\n")); got.Unclear || len(got.Objects) != 0 {
		t.Errorf("a YAML file without a workload: %+v", got)
	}
}

// shop is a Compose host: the application repositories build the images, a
// deployment repository holds the Compose file.
func shop() tree {
	return tree{
		"acme/shop-frontend": {
			".github/workflows/publish.yml": publishWorkflow,
			".github/workflows/test.yml":    "on: push\njobs:\n  t:\n    steps:\n      - run: make test\n",
			"Dockerfile":                    "FROM node:22\nCOPY package*.json ./\nCOPY pnpm-lock.yaml* ./\n",
			"package.json":                  "{}",
			"pnpm-lock.yaml":                "lockfileVersion: '9.0'\n",
		},
		"acme/shop-infra": {
			"docker-compose.yml": `
services:
  frontend:
    image: ghcr.io/acme/shop-frontend:latest
  search:
    build: ./search
`,
			"search/Dockerfile": "FROM elasticsearch:8\n",
		},
	}
}

// servicesOf lists services as a file keeps them.
func servicesOf(m map[string]ComposeService) []ComposeService {
	var out []ComposeService
	for name, svc := range m {
		svc.Name = name
		out = append(out, svc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func serviceOf(f ComposeFile, name string) ComposeService {
	svc, _ := f.service(name)
	return svc
}

func composeWorkload(service, image string) Workload {
	return Workload{
		Key: "compose/shop-infra/" + service, Image: image,
		Made: Made{By: MadeElsewhere},
		Compose: &ComposeRef{
			Project: "shop-infra", Service: service,
			ConfigFiles: []string{"/srv/shop-infra/docker-compose.yml"}, WorkingDir: "/srv/shop-infra",
		},
	}
}

// onHost is the workload with an image that Compose built where it runs.
func onHost(w Workload) Workload {
	w.Made = Made{By: MadeByCompose, Project: w.Compose.Project, Service: w.Compose.Service}
	return w
}

// A project put together from files of several directories, or run from another
// directory than the repository has its file in, is not decided when a file
// builds the service. The files of another project say nothing of it.
func TestDecideComposeOfSeveralDirectories(t *testing.T) {
	const (
		image    = "services:\n  web:\n    image: ghcr.io/acme/web:stable\n"
		override = "services:\n  web:\n    build:\n      context: .\n      dockerfile: Dockerfile.dev\n"
		restart  = "services:\n  web:\n    restart: always\n"
		built    = "services:\n  web:\n    image: ghcr.io/acme/web:stable\n    build: .\n"
		workflow = "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:stable\n"
	)
	for name, tc := range map[string]struct {
		files   map[string]string // beside the Dockerfiles, "" for one that is not there
		others  tree
		dir     string   // of the project
		configs []string // the Compose files it runs with
		// The Dockerfile and the Compose file decided for an image that was
		// pulled, "" for none, and those for one that Compose built.
		build, deploy    string
		host, hostDeploy string
	}{
		"two directories": {
			files:   map[string]string{"deploy/compose.yaml": image, "compose.override.yaml": override},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"two directories, with settings beside": {
			files:   map[string]string{"deploy/compose.yaml": image, "compose.override.yaml": override, "compose.local.yaml": restart},
			configs: []string{"compose.yaml", "compose.override.yaml", "compose.local.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"two directories, with the image in another repository too": {
			files:   map[string]string{"deploy/compose.yaml": image, "compose.override.yaml": override},
			others:  tree{"acme/infra": {"compose.yaml": image}},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile",
		},
		"only the file that builds is in the repository": {
			files:   map[string]string{"compose.override.yaml": override, "compose.local.yaml": restart},
			configs: []string{"compose.yaml", "compose.override.yaml", "compose.local.yaml"},
			build:   "Dockerfile",
		},
		"the build written in two files of another directory": {
			files:   map[string]string{"compose.yaml": "services:\n  web:\n    build:\n      context: .\n", "compose.dev.yaml": "services:\n  web:\n    build:\n      dockerfile: Dockerfile.dev\n", "deploy/compose.registry.yaml": image},
			configs: []string{"compose.yaml", "compose.dev.yaml", "compose.registry.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.registry.yaml",
		},
		"one file copied, and a file of the same name beside it that was not": {
			files:   map[string]string{"deploy/compose.yaml": image, "deploy/compose.override.yaml": restart, "compose.override.yaml": override},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"two files where they are, the second replaced with one that builds": {
			files:   map[string]string{"deploy/compose.yaml": image, "deploy/compose.override.yaml": restart, "dev/compose.override.yaml": override},
			dir:     "/srv/web/deploy",
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"one file copied, and a link of the same name beside it": {
			files:   map[string]string{"deploy/compose.yaml": image, "deploy/compose.override.yaml": linkTo + "restart.yaml", "deploy/restart.yaml": restart, "compose.override.yaml": override},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"one file, and one of a sample that the project does not have": {
			files:   map[string]string{"deploy/compose.yaml": image, "dev/compose.override.yaml": override},
			configs: []string{"compose.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"two files copied together": {
			files:   map[string]string{"deploy/compose.yaml": image, "deploy/compose.override.yaml": restart},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"files of neither repository, and one of another that builds": {
			others:  tree{"acme/other": {"compose.override.yaml": override}},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile",
		},
		"a file beside it without services": {
			files:   map[string]string{"compose.yaml": image, "compose.volumes.yaml": "volumes:\n  data: {}\n", "deploy/compose.volumes.yaml": "volumes:\n  data: {}\n", "deploy/compose.yaml": "services:\n  web:\n    image: other\n"},
			configs: []string{"compose.yaml", "compose.volumes.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml",
		},
		"one file that builds, copied to a checkout with the name of its directory": {
			files:   map[string]string{"web/compose.yaml": built, "web/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: web", 1)},
			configs: []string{"compose.yaml"},
			build:   "web/Dockerfile", deploy: "web/compose.yaml",
		},
		"one file that builds, copied to a checkout below a directory of the same name": {
			files:   map[string]string{"web/compose.yaml": built, "web/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: web", 1)},
			dir:     "/srv/web/web",
			configs: []string{"compose.yaml"},
			build:   "web/Dockerfile", deploy: "web/compose.yaml",
		},
		"one file that builds, copied to where a link is the Dockerfile": {
			files:   map[string]string{"Dockerfile": linkTo + "Dockerfile.dev", "web/compose.yaml": built, "web/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: web", 1)},
			dir:     "/srv/web/web",
			configs: []string{"compose.yaml"},
			build:   "web/Dockerfile", deploy: "web/compose.yaml",
		},
		"one file that builds, copied to a checkout with the name of the innermost directory": {
			files:   map[string]string{"docker/web/compose.yaml": built, "docker/web/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: docker/web", 1)},
			dir:     "/srv/docker/web",
			configs: []string{"compose.yaml"},
			build:   "docker/web/Dockerfile", deploy: "docker/web/compose.yaml",
		},
		"one file that builds, copied to another directory of the checkout": {
			files:   map[string]string{"web/api/compose.yaml": built, "web/api/Dockerfile": "FROM scratch\n", "api/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: web/api", 1)},
			dir:     "/srv/web/api",
			configs: []string{"compose.yaml"},
			build:   "web/api/Dockerfile", deploy: "web/api/compose.yaml",
		},
		"one file that builds from the directory above, copied to the checkout": {
			files:   map[string]string{"web/compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:stable\n    build:\n      context: ..\n      dockerfile: web/Dockerfile\n", "web/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          file: web/Dockerfile", 1)},
			dir:     "/srv/work/web",
			configs: []string{"compose.yaml"},
			build:   "web/Dockerfile", deploy: "web/compose.yaml",
		},
		"one file that builds from the directory above, where it is": {
			files:   map[string]string{"docker/compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:stable\n    build:\n      context: ..\n      dockerfile: docker/Dockerfile\n", "docker/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          file: docker/Dockerfile", 1)},
			dir:     "/srv/web/docker",
			configs: []string{"compose.yaml"},
			build:   "docker/Dockerfile", deploy: "docker/compose.yaml",
			host: "docker/Dockerfile", hostDeploy: "docker/compose.yaml",
		},
		"a checkout below the directory of the project, and a file of another repository": {
			files:   map[string]string{"compose.yaml": image},
			others:  tree{"acme/infra": {"web/compose.yaml": image}},
			dir:     "/srv/stack",
			configs: []string{"web/compose.yaml"},
			build:   "Dockerfile",
		},
		"a checkout below the directory of the project": {
			files:   map[string]string{"compose.yaml": image},
			dir:     "/srv/stack",
			configs: []string{"web/compose.yaml"},
			build:   "Dockerfile",
		},
		"a checkout below the directory of the project, with a file that builds": {
			files:   map[string]string{"compose.yaml": image, "compose.override.yaml": override},
			dir:     "/srv/stack",
			configs: []string{"web/compose.yaml", "web/compose.override.yaml"},
			build:   "Dockerfile",
		},
		"the image in a file of another repository, whose checkout is below": {
			files:   map[string]string{"compose.yaml": override},
			others:  tree{"acme/infra": {"compose.override.yaml": image}},
			configs: []string{"compose.yaml", "infra/compose.override.yaml"},
			build:   "Dockerfile",
		},
		"the image in a file of another repository, at its place": {
			files:   map[string]string{"compose.yaml": override},
			others:  tree{"acme/infra": {"infra/compose.override.yaml": image}},
			configs: []string{"compose.yaml", "infra/compose.override.yaml"},
			build:   "Dockerfile", deploy: "infra/compose.override.yaml",
		},
		"both files in another repository, and one of the same name that builds": {
			files:   map[string]string{"compose.yaml": override},
			others:  tree{"acme/infra": {"web/compose.yaml": image, "web/compose.override.yaml": restart}},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "web/compose.yaml",
		},
		"a file put into the directory of a service, and one of another project at the root": {
			files:   map[string]string{"deploy/compose.prod.yaml": image},
			others:  tree{"acme/stack": {"compose.yaml": restart, "compose.prod.yaml": image}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml", "web/compose.prod.yaml"},
			build:   "Dockerfile",
		},
		"a checkout below the directory of the project, with a link": {
			files:   map[string]string{"compose.yaml": linkTo + "deploy/web.yaml", "deploy/web.yaml": image},
			others:  tree{"acme/infra": {"web/compose.yaml": image}},
			dir:     "/srv/stack",
			configs: []string{"web/compose.yaml"},
			build:   "Dockerfile",
		},
		"one file that builds from beside the checkout, copied to it": {
			files:   map[string]string{"web/compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:stable\n    build: ../api\n", "api/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: api", 1)},
			configs: []string{"compose.yaml"},
			build:   "api/Dockerfile", deploy: "web/compose.yaml",
		},
		"one file that builds, in a directory with the name of its repository": {
			files:   map[string]string{"Dockerfile": "", "web/compose.yaml": built, "web/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: web", 1)},
			dir:     "/srv/shop/web",
			configs: []string{"compose.yaml"},
			build:   "web/Dockerfile", deploy: "web/compose.yaml",
		},
		"one file that builds, copied to the root": {
			files:   map[string]string{"deploy/compose.yaml": built, "deploy/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: deploy", 1)},
			configs: []string{"compose.yaml"},
			build:   "deploy/Dockerfile", deploy: "deploy/compose.yaml",
		},
		"one file that builds, run where it is": {
			files:   map[string]string{"deploy/compose.yaml": built, "deploy/Dockerfile": "FROM scratch\n", ".github/workflows/build.yml": strings.Replace(workflow, "push: true", "push: true\n          context: deploy", 1)},
			dir:     "/srv/web/deploy",
			configs: []string{"compose.yaml"},
			build:   "deploy/Dockerfile", deploy: "deploy/compose.yaml",
			host: "deploy/Dockerfile", hostDeploy: "deploy/compose.yaml",
		},
		"one file without a build, copied": {
			files:   map[string]string{"deploy/compose.yaml": image},
			configs: []string{"compose.yaml"},
			build:   "Dockerfile", deploy: "deploy/compose.yaml",
		},
		"a file at the root that builds from a checkout of another repository below, kept in a directory": {
			files:   map[string]string{"Dockerfile": "", "compose.yaml": ""},
			others:  tree{"acme/stack": {"stack/compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:stable\n    build: ./web\n", "stack/web/Dockerfile": "FROM scratch\n"}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml"},
		},
		"a file with the image at one place, which may be at another one too": {
			files:   map[string]string{"compose.yaml": built},
			others:  tree{"acme/stack": {"compose.yaml": "services:\n  web:\n    build: ./other\n", "other/Dockerfile": "FROM scratch\n"}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml", "web/compose.yaml"},
			build:   "Dockerfile",
		},
		"the image in a file of another repository, beside one of the same name that builds nothing": {
			files:   map[string]string{"compose.yaml": override},
			others:  tree{"acme/infra": {"compose.yaml": restart, "compose.prod.yaml": image}},
			configs: []string{"compose.yaml", "compose.prod.yaml"},
			build:   "Dockerfile", deploy: "compose.prod.yaml",
		},
		"the image in a file of one repository, and the build in one of a third": {
			others:  tree{"acme/infra": {"compose.prod.yaml": image}, "acme/stack": {"compose.yaml": "services:\n  web:\n    build: ./web\n", "web/Dockerfile": "FROM scratch\n"}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml", "compose.prod.yaml"},
			build:   "Dockerfile", deploy: "compose.prod.yaml",
		},
		"a file put into the directory of a service, where the repository has one of another environment": {
			others:  tree{"acme/stack": {"compose.yaml": restart, "web/compose.prod.yaml": image, "deploy/compose.prod.yaml": image}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml", "web/compose.prod.yaml"},
			build:   "Dockerfile",
		},
		"a file that builds, with settings of this host beside it": {
			files:   map[string]string{"compose.yaml": built, "compose.override.yaml": restart},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml", host: "Dockerfile", hostDeploy: "compose.yaml",
		},
		"a file that builds, with settings beside it that the repository does not have": {
			files:   map[string]string{"compose.yaml": built},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml",
		},
		"a file that builds, with another build beside it": {
			files:   map[string]string{"compose.yaml": built, "compose.override.yaml": override},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml",
		},
		"a file that builds, with an override replaced with one of a directory": {
			files:   map[string]string{"compose.yaml": built, "compose.override.yaml": restart, "dev/compose.override.yaml": override},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml",
		},
		"a file that builds of a checkout below, and one of the directory of the project": {
			files:   map[string]string{"compose.yaml": built, "web/compose.yaml": "services:\n  db:\n    image: postgres:16\n"},
			others:  tree{"acme/stack": {"compose.yaml": restart, "Dockerfile": "FROM scratch\n"}},
			dir:     "/srv/stack",
			configs: []string{"web/compose.yaml", "compose.yaml"},
			build:   "Dockerfile",
		},
		"a file put into the directory of a service, its image written with a variable": {
			files:   map[string]string{"deploy/compose.prod.yaml": "services:\n  web:\n    image: ${REGISTRY:-ghcr.io}/acme/web:stable\n", "web/compose.prod.yaml": image},
			others:  tree{"acme/stack": {"compose.yaml": restart}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml", "web/compose.prod.yaml"},
			build:   "Dockerfile",
		},
		"a file that builds, with a file beside it that has no services": {
			files:   map[string]string{"compose.yaml": built, "compose.volumes.yaml": "volumes:\n  data: {}\n"},
			configs: []string{"compose.yaml", "compose.volumes.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml", host: "Dockerfile", hostDeploy: "compose.yaml",
		},
		"a file that builds, and another repository that builds a service of the name": {
			files:   map[string]string{"compose.yaml": built},
			others:  tree{"acme/other": {"compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/other:1\n    build: .\n", "Dockerfile": "FROM scratch\n"}},
			configs: []string{"compose.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml", host: "Dockerfile", hostDeploy: "compose.yaml",
		},
		"a file that builds, with an override replaced with one of a directory that is a link": {
			files:   map[string]string{"compose.yaml": built, "compose.override.yaml": restart, "dev/compose.override.yaml": linkTo + "compose.dev.yaml", "dev/compose.dev.yaml": override},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml",
		},
		"a file that builds, with a link to an override whose build cannot be read": {
			files:   map[string]string{"compose.yaml": built, "compose.override.yaml": restart, "dev/compose.override.yaml": linkTo + "compose.dev.yaml", "dev/compose.dev.yaml": "services:\n  web:\n    build:\n      context: .\n      dockerfile: ${DF:-Dockerfile.dev}\n"},
			configs: []string{"compose.yaml", "compose.override.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml",
		},
		"a file put into the directory of a service, from a link": {
			files:   map[string]string{"deploy/compose.prod.yaml": linkTo + "site.yaml", "deploy/site.yaml": image, "web/compose.prod.yaml": image},
			others:  tree{"acme/stack": {"compose.yaml": restart}},
			dir:     "/srv/stack",
			configs: []string{"compose.yaml", "web/compose.prod.yaml"},
			build:   "Dockerfile",
		},
		"a file that builds, with a link of the name to the settings of another service": {
			files:   map[string]string{"compose.yaml": built, "db/compose.yaml": linkTo + "db.yaml", "db/db.yaml": "services:\n  db:\n    image: postgres:16\n"},
			configs: []string{"compose.yaml"},
			build:   "Dockerfile", deploy: "compose.yaml", host: "Dockerfile", hostDeploy: "compose.yaml",
		},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"Dockerfile": "FROM scratch\n", "Dockerfile.dev": "FROM scratch\n", ".github/workflows/build.yml": workflow}
			for p, content := range tc.files {
				if files[p] = content; content == "" {
					delete(files, p)
				}
			}
			tr := tree{"acme/web": files}
			for repo, files := range tc.others {
				tr[repo] = files
			}
			w := composeWorkload("web", "ghcr.io/acme/web:stable")
			w.Compose.WorkingDir, w.Compose.ConfigFiles = "/srv/web", nil
			if tc.dir != "" {
				w.Compose.WorkingDir = tc.dir
			}
			for _, c := range tc.configs {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, path.Join(w.Compose.WorkingDir, c))
			}
			for made, want := range map[Made][2]string{
				{By: MadeElsewhere}: {tc.build, tc.deploy},
				{By: MadeByCompose, Project: "shop-infra", Service: "web"}: {tc.host, tc.hostDeploy},
				{}: {},
			} {
				w.Made = made
				got := decideOne(t, tr, w)
				var have [2]string
				if got.Build != nil {
					have[0] = got.Build.Dockerfile
				}
				if got.Deploy != nil {
					have[1] = got.Deploy.Compose
				}
				if have != want {
					t.Errorf("made %d: %q (%s) (%s), want %q", made.By, have, got.BuildNote, got.DeployNote, want)
				}
			}
		})
	}
}

func TestDecideComposeHost(t *testing.T) {
	// The image is built by a workflow of one repository and deployed by the
	// Compose file of another.
	w := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	got := decideOne(t, shop(), w)
	wantBuild := &BuildSource{Repository: "acme/shop-frontend", Branch: "main", Dockerfile: "Dockerfile", Context: ".", Dependencies: ".", Ecosystems: []string{"node"}, Workflow: "publish.yml", Dispatch: true, Private: true}
	wantDeploy := &DeploySource{Repository: "acme/shop-infra", Branch: "main", Compose: "docker-compose.yml", Service: "frontend", Private: true}
	if !reflect.DeepEqual(got.Build, wantBuild) || !reflect.DeepEqual(got.Deploy, wantDeploy) {
		t.Errorf("frontend: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}

	// A service the Compose file builds: the file says where the image is
	// built from too.
	w = onHost(composeWorkload("search", "shop-infra-search"))
	got = decideOne(t, shop(), w)
	wantDeploy = &DeploySource{Repository: "acme/shop-infra", Branch: "main", Compose: "docker-compose.yml", Service: "search", Private: true, Builds: true, BuildDockerfile: "search/Dockerfile"}
	if got.Build != nil || !reflect.DeepEqual(got.Deploy, wantDeploy) || got.BuildNote == "" {
		t.Errorf("search: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
}

func TestDecideBuildSource(t *testing.T) {
	plain := Workload{Key: "container/tool", Image: "ghcr.io/acme/shop-frontend:1"}
	with := func(edit func(tree)) tree {
		tr := shop()
		edit(tr)
		return tr
	}
	fork := func(tr tree) {
		tr["other/fork"] = map[string]string{
			".github/workflows/publish.yml": strings.ReplaceAll(publishWorkflow, "${{ github.repository }}", "acme/shop-frontend"),
			"Dockerfile":                    "FROM node:22\nCOPY package*.json ./\nCOPY pnpm-lock.yaml* ./\n",
		}
	}
	for name, tc := range map[string]struct {
		tree     tree
		want     string // repository and Dockerfile, "" for none
		wantNote string
	}{
		"a container that no project runs has a build source and no deploying file": {
			tree: shop(), want: "acme/shop-frontend Dockerfile",
		},
		"nothing pushes the name": {
			tree: with(func(tr tree) { delete(tr["acme/shop-frontend"], ".github/workflows/publish.yml") }), wantNote: "no workflow",
		},
		"two repositories push the name": {
			tree: with(fork), wantNote: "several installed repositories",
		},
		"two workflows of the repository push the name": {
			tree: with(func(tr tree) {
				tr["acme/shop-frontend"][".github/workflows/nightly.yaml"] = publishWorkflow
			}),
			wantNote: "several build steps",
		},
		"the Dockerfile the step names is not there": {
			tree: with(func(tr tree) { delete(tr["acme/shop-frontend"], "Dockerfile") }), wantNote: "is not a file of the repository",
		},
		"the context is an expression": {
			tree: with(func(tr tree) {
				tr["acme/shop-frontend"][".github/workflows/publish.yml"] = strings.ReplaceAll(publishWorkflow, "context: .", "context: ${{ inputs.dir }}")
			}),
			wantNote: "cannot be read as written",
		},
		"a workflow file below the workflow directory is not one": {
			tree: with(func(tr tree) {
				tr["acme/shop-frontend"][".github/workflows/sub/publish.yml"] = publishWorkflow
			}),
			want: "acme/shop-frontend Dockerfile",
		},
		"a step of another repository may push the name: the end of its name is all that is known": {
			tree: with(func(tr tree) {
				tr["acme/other"] = map[string]string{".github/workflows/ci.yml": strings.ReplaceAll(publishWorkflow, "${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}", "${{ vars.REGISTRY }}/acme/shop-frontend")}
			}),
			wantNote: "ci.yml of acme/other may push its image name",
		},
		"a step of another repository may push any name": {
			tree: with(func(tr tree) {
				tr["acme/other"] = map[string]string{".github/workflows/ci.yml": strings.ReplaceAll(publishWorkflow, "${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}", "${{ matrix.image }}")}
			}),
			wantNote: "ci.yml of acme/other may push its image name",
		},
		"a step of another repository pushes a name that ends otherwise": {
			tree: with(func(tr tree) {
				tr["acme/other"] = map[string]string{".github/workflows/ci.yml": strings.ReplaceAll(publishWorkflow, "${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}", "${{ vars.REGISTRY }}/acme/shop-backend")}
			}),
			want: "acme/shop-frontend Dockerfile",
		},
		"the job that pushes the name checks out another repository": {
			tree: with(func(tr tree) {
				tr["acme/shop-frontend"][".github/workflows/publish.yml"] = strings.Replace(publishWorkflow, "- uses: actions/checkout@v4", "- uses: actions/checkout@v4\n        with:\n          repository: acme/else", 1)
			}),
			wantNote: "checks out another repository",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := decideOne(t, tc.tree, plain)
			have := ""
			if got.Build != nil {
				have = got.Build.Repository + " " + got.Build.Dockerfile
			}
			if have != tc.want || !strings.Contains(got.BuildNote, tc.wantNote) || (tc.want != "") != (got.BuildNote == "") {
				t.Errorf("build %q, note %q; want %q, a note with %q", have, got.BuildNote, tc.want, tc.wantNote)
			}
			if got.Deploy != nil || got.DeployNote != "" {
				t.Errorf("a deploying file for a plain container: %+v, %q", got.Deploy, got.DeployNote)
			}
		})
	}
}

// The dependency files of an image are those its Dockerfile takes, wherever
// others stand.
func TestDecideDependencies(t *testing.T) {
	const (
		notRead, notTaken, several = noteDockerfile, noteNotTaken, noteSeveral
		web                        = "          file: apps/web/Dockerfile\n"
		svc                        = "          context: ./services/web\n          file: ./Dockerfile\n"
	)
	node := func(dir string) []string { return []string{dir + "package.json", dir + "package-lock.json"} }
	for name, tc := range map[string]struct {
		with       string
		dockerfile string // the instructions after the FROM
		files      []string
		want       string
		note       string
	}{
		"named":                        {"", "COPY go.mod go.sum ./\nCOPY . .", []string{"go.mod", "go.sum", "tools/go.mod", "tools/go.sum"}, ".", ""},
		"named by a pattern":           {"", "COPY package*.json ./", append(node("web/"), node("")...), ".", ""},
		"named as JSON":                {"", `COPY ["requirements.txt", "/app/"]`, []string{"requirements.txt"}, ".", ""},
		"named over lines":             {"", "COPY --chown=$UID:0 \\\n  # the lock\n  package.json \\\n  package-lock.json ./", node(""), ".", ""},
		"bound by a RUN":               {"", "RUN --mount=type=cache,target=/c --mount=type=bind,source=uv.lock,target=uv.lock --mount=type=bind,src=pyproject.toml,target=pyproject.toml uv sync", []string{"uv.lock", "pyproject.toml", "docs/requirements.txt"}, ".", ""},
		"bound with the whole context": {"", "RUN --mount=target=. pip install -r requirements.txt", []string{"requirements.txt"}, ".", ""},
		"with the whole context":       {"", "COPY . .", []string{"requirements.txt"}, ".", ""},
		"half a set is none":           {"", "COPY . .", []string{"go.mod"}, "", ""},
		"no such files":                {"", "COPY . .", []string{"main.sh"}, "", ""},

		"the directory of the Dockerfile":                        {web, "COPY apps/web/package.json apps/web/package-lock.json ./", node("apps/web/"), "apps/web", ""},
		"those beside the Dockerfile, others at the root":        {web, "COPY apps/web/requirements.txt /tmp/requirements.txt", []string{"requirements.txt", "apps/web/requirements.txt"}, "apps/web", ""},
		"those at the root, others beside the Dockerfile":        {web, "COPY requirements.txt /tmp/requirements.txt", []string{"requirements.txt", "apps/web/requirements.txt"}, ".", ""},
		"those below, others at the root":                        {"", "COPY src/requirements.txt ./", []string{"requirements.txt", "src/requirements.txt"}, "src", ""},
		"those along with their directory, others at the root":   {"", "COPY src/app/ ./", []string{"requirements.txt", "src/app/requirements.txt"}, "src/app", ""},
		"those along with a directory above, others at the root": {"", "COPY src/ ./", []string{"requirements.txt", "src/app/requirements.txt"}, "", several},
		"the root of a workspace":                                {web, "COPY package.json package-lock.json ./\nCOPY apps/web/package.json apps/web/", append(node(""), "apps/web/package.json"), ".", ""},
		"a file only the Dockerfile stands beside":               {svc, "COPY src/requirements.txt /tmp/requirements.txt", []string{"requirements.txt", "services/web/src/requirements.txt"}, "services/web/src", ""},
		"files out of the context":                               {svc, "COPY . .", []string{"requirements.txt"}, "", ""},
		"a path that climbs out of the context":                  {svc, "COPY ../requirements.txt ./", []string{"requirements.txt", "services/web/requirements.txt"}, "services/web", ""},
		"a context with a longer name beside it":                 {"          context: svc\n", "COPY . .", []string{"svc/requirements.txt", "svc2/requirements.txt"}, "svc", ""},

		"two directories of one kind":                                        {"", "COPY . .", []string{"requirements.txt", "docs/requirements.txt"}, "", several},
		"two named directories of one kind":                                  {"", "COPY a/requirements.txt a/\nCOPY b/requirements.txt b/", []string{"a/requirements.txt", "b/requirements.txt"}, "", several},
		"npm and pnpm are one kind":                                          {"", "COPY . .", append(node("a/"), "b/package.json", "b/pnpm-lock.yaml"), "", several},
		"two kinds, one at the root":                                         {"", "COPY go.mod go.sum ./\nCOPY web/package.json web/package-lock.json web/", append(node("web/"), "go.mod", "go.sum"), ". go", several},
		"two kinds, none at the root":                                        {"", "COPY . .", append(node("web/"), "api/go.mod", "api/go.sum"), "", several},
		"the root holds unused files of the other kind":                      {"", "COPY go.mod go.sum ./\nCOPY src/requirements.txt ./", []string{"go.mod", "go.sum", "requirements.txt", "src/requirements.txt"}, ". go", several},
		"the root holds files of another kind, one of another name is taken": {"", "COPY package*.json ./\nCOPY requirements/prod.txt ./", append(node(""), "requirements.txt", "requirements/prod.txt"), ". node", ""},
		"two kinds in one directory":                                         {"", "COPY . .", append(node(""), "requirements.txt"), ". node python", ""},
		"a kind of several directories beside another":                       {"", "COPY . .", append(node(""), "a/requirements.txt", "b/requirements.txt"), ". node", ""},
		"files of a kind that is not taken at all":                           {"", "COPY requirements.txt ./", append(node(""), "requirements.txt"), ". python", ""},

		"the modules of a Maven project":                                   {"", "COPY pom.xml ./\nCOPY web/pom.xml web/\nCOPY api/pom.xml api/", []string{"pom.xml of web api", "web/pom.xml", "api/pom.xml"}, ".", ""},
		"two npm projects in the modules of a Maven project":               {"", "COPY package*.json ./\nCOPY web/package*.json web/", append(append(node(""), node("web/")...), "pom.xml", "web/pom.xml"), "", several},
		"two Maven projects":                                               {"", "COPY web web\nCOPY api api", []string{"web/pom.xml", "api/pom.xml"}, "", several},
		"Gradle needs a build file":                                        {"", "COPY . .", []string{"gradle.lockfile"}, "", ""},
		"Gradle, the build file named and the lockfile along":              {"", "COPY web/build.gradle.kts web/settings.gradle.kts web/\nCOPY . .", []string{"build.gradle.kts", "gradle.lockfile", "web/build.gradle.kts", "web/settings.gradle.kts", "web/gradle.lockfile"}, "web java", ""},
		"two Gradle projects, once built with Maven":                       {"", "COPY *.gradle gradle.lockfile ./\nCOPY web/build.gradle web/gradle.lockfile web/", []string{"pom.xml", "build.gradle", "settings.gradle", "gradle.lockfile", "web/pom.xml", "web/build.gradle", "web/gradle.lockfile"}, "", several},
		"the root of a Maven project that Gradle builds too":               {"", "COPY . .", []string{"pom.xml of web", "build.gradle", "gradle.lockfile", "web/pom.xml", "web/build.gradle"}, ". java", ""},
		"a Maven project that is no module, with all of the context":       {"", "COPY . .", []string{"pom.xml", "examples/server/pom.xml"}, "", noteSeveral},
		"outcomes of another project by a pattern of directories":          {"", "COPY sdk/pom.xml ./\nCOPY sdk/examples/*/target/ /opt/server/", []string{"sdk/pom.xml", "sdk/examples/server/pom.xml"}, "", noteSeveral},
		"a program put into the directory of the named project":            {"          context: svc\n", "COPY pom.xml ./\nCOPY src/ src/\nCOPY dist/app.jar /opt/server/", []string{"svc/pom.xml", "svc/src/A.java", "server/pom.xml"}, "", noteSeveral},
		"a program beside a file of the same name":                         {"", "COPY sdk/pom.xml ./\nCOPY sdk/src/ src/\nCOPY app.* /opt/server/", []string{"sdk/pom.xml", "sdk/src/A.java", "server/pom.xml", "app.properties"}, "", noteSeveral},
		"another project by a pattern that is not of all":                  {"", "COPY sdk/pom.xml ./\nCOPY sdk/src/ src/\nCOPY sdk/[^ps]* /opt/demo/", []string{"sdk/pom.xml", "sdk/src/A.java", "sdk/demo/pom.xml"}, "", noteSeveral},
		"the sources of a Go project by patterns, others beside":           {"", "COPY go.* ./\nCOPY *.go ./\nCOPY cmd/ cmd/", []string{"go.mod", "go.sum", "main.go", "cmd/a/a.go", "tools/go.mod", "tools/go.sum"}, ".", ""},
		"the sources of a Cargo project by patterns, others beside":        {"", "COPY web/Cargo.* ./\nCOPY web/src/ src/", []string{"web/Cargo.toml", "web/Cargo.lock", "web/src/main.rs", "api/Cargo.toml", "api/Cargo.lock"}, "web", ""},
		"the outcome of the named project at its own place, others beside": {"", "COPY api/pom.xml ./\nCOPY api/target/*.jar /app.jar", []string{"api/pom.xml", "web/pom.xml"}, "api", ""},
		"the site of the named project, others beside":                     {"", "COPY web/package*.json ./\nCOPY web/dist/ dist/", append(node("web/"), node("api/")...), "web", ""},
		"the sources of a module in a directory named like an outcome":     {"", "COPY pom.xml ./\nCOPY libs/core/src/ libs/core/src/", []string{"pom.xml of libs/core", "libs/core/pom.xml", "libs/core/src/A.java", "docs/pom.xml"}, ".", ""},
		"packages gathered beside a file of the same name":                 {"", "COPY sdk/requirements.txt ./\nCOPY site* /srv/", []string{"sdk/requirements.txt", "api/requirements.txt", "site.map"}, "", noteSeveral},
		"another project by a pattern of its kind of files":                {"", "COPY tools/*.xml ./\nCOPY pom.xml /workspace/", []string{"pom.xml", "tools/pom.xml", "tools/logback.xml"}, "", noteSeveral},
		"a program beside the build file by a pattern":                     {"", "COPY build* settings.gradle.kts gradle.lockfile /workspace/\nCOPY src/ src/", []string{"build.gradle.kts", "settings.gradle.kts", "gradle.lockfile", "src/A.java", "server/pom.xml"}, "", noteSeveral},
		"the build files of Gradle by patterns, others beside":             {"", "COPY build.gradle* settings.gradle* gradle.lockfile ./\nCOPY src/ src/", []string{"build.gradle.kts", "settings.gradle.kts", "gradle.lockfile", "src/A.java", "server/pom.xml"}, ".", ""},
		"requirements of another name in another project":                  {"", "COPY sdk/requirements.txt ./\nCOPY api/requirements-prod.txt /srv/", []string{"sdk/requirements.txt", "api/requirements.txt", "api/requirements-prod.txt"}, "", noteSeveral},
		"requirements of another name in no project":                       {"", "COPY sdk/requirements.txt ./\nCOPY requirements/prod.txt /srv/", []string{"sdk/requirements.txt", "api/requirements.txt", "requirements/prod.txt"}, "", noteSeveral},
		"requirements of another name in the project":                      {"", "COPY requirements*.txt ./\nCOPY app/ app/", []string{"requirements.txt", "requirements-dev.txt", "app/main.py", "docs/requirements.txt"}, ".", ""},
		"a sample among the outcomes":                                      {"", "COPY dist/ /opt/server/", []string{"server/pom.xml", "dist/examples/pom.xml", "dist/examples/A.java"}, "", noteSeveral},
		"dependency files put elsewhere before the image":                  {"", "COPY dist/package.json dist/package-lock.json ./\nCOPY dist/main.js ./\nCOPY example/ /opt/example/", append(node("server/"), append(node("example/"), "example/a.js")...), "", noteSeveral},
		"lock files that may be missing, others beside":                    {"", "COPY package.json yarn.lock* package-lock.json* pnpm-lock.yaml* ./\nCOPY next.config.js ./", append(node(""), node("docs/")...), ".", ""},
		"a document on requirements":                                       {"", "COPY api/requirements.txt ./\nCOPY docs/requirements.md docs/", []string{"api/requirements.txt", "worker/requirements.txt", "docs/requirements.md"}, "api", ""},
		"packages of a Pipfile, requirements beside":                       {"", "COPY api/Pipfile api/Pipfile.lock ./\nCOPY docs/requirements.txt /docs/", []string{"api/Pipfile", "api/Pipfile.lock", "docs/requirements.txt"}, "", noteSeveral},
		"a package below the requirements":                                 {"", "COPY requirements.txt setup.py ./\nCOPY lib/ lib/", []string{"requirements.txt", "setup.py", "lib/setup.py", "lib/a.py"}, ".", ""},
		"a sample in a directory of the repository":                        {"", "COPY docker/ /opt/server/", []string{"server/pom.xml", "docker/examples/pom.xml", "docker/start.sh"}, "", noteSeveral},
		"dependency files beside others by a pattern":                      {"", "COPY docker/*.json ./\nCOPY docker/*.js ./\nCOPY example/ /opt/example/", append(node("server/"), append(node("example/"), "docker/config.json", "docker/healthcheck.js")...), "", noteSeveral},
		"named in a context with the name of an outcome":                   {"          context: build\n          file: svc/Dockerfile\n", "COPY web/package.json web/package-lock.json ./\nCOPY . .", append(node("build/web/"), node("worker/")...), "build/web", ""},
		"dependency files by a pattern of directories":                     {"", "COPY --parents docker/*/package.json docker/*/package-lock.json /opt/\nCOPY docker/api/main.js ./", append(node("server/"), append(node("docker/example/"), "docker/api/main.js")...), "", noteSeveral},
		"lock files by a pattern of directories, the root named":           {"", "COPY package.json package-lock.json ./\nCOPY apps/*/package-lock.json apps/", append(node(""), append(node("docs/"), "apps/web/package-lock.json")...), "", noteSeveral},
		"another project file put into the directory of the project":       {"          context: svc\n", "COPY docker/pom.xml ./\nRUN mvn dependency:copy-dependencies\nCOPY pom.xml /opt/example/\nCOPY src/ /opt/example/src/", []string{"svc/pom.xml", "svc/src/A.java", "server/pom.xml"}, "", noteSeveral},
		"settings made before the image in the directory of the project":   {"          context: svc\n", "COPY pom.xml ./\nCOPY src/ src/\nCOPY conf/app.yml /etc/", []string{"svc/pom.xml", "svc/src/A.java", "server/pom.xml"}, "svc", ""},
		"another build file put beside the one of the project":             {"          context: svc\n", "COPY build.gradle settings.gradle ./\nCOPY build.gradle.kts settings.gradle.kts gradle.lockfile /opt/example/\nCOPY src/ /opt/example/src/", []string{"server/build.gradle", "server/settings.gradle", "svc/build.gradle.kts", "svc/settings.gradle.kts", "svc/gradle.lockfile", "svc/src/A.java"}, "", noteSeveral},
		"another project in a directory of one letter":                     {"", "COPY pom.xml ./\nCOPY x/ /opt/server/", []string{"pom.xml", "x/pom.xml"}, "", noteSeveral},
		"a project below whose files are links":                            {"", "COPY sdk/requirements.txt sdk/example.py /opt/examples/\nCOPY sdk/server/ /opt/server/", []string{"sdk/requirements.txt", "sdk/example.py", "sdk/server/main.py", "sdk/server/requirements.txt -> ../../shared/requirements.txt", "shared/requirements.txt"}, "", noteSeveral},
		"a module by the path of its file":                                 {"", "COPY pom.xml ./\nCOPY api/ api/", []string{"pom.xml of api/pom.xml", "api/pom.xml"}, "", noteSeveral},
		"the manifests of a workspace by a pattern of directories":         {"", "COPY package.json package-lock.json ./\nCOPY apps/*/package.json apps/", append(node(""), append(node("docs/"), "apps/web/package.json")...), ".", ""},
		"a link to the lockfile of another project":                        {"", "COPY web web", append(node(""), "web/package.json", "web/package-lock.json -> ../package-lock.json"), "", several},
		"a named link to the files of a project":                           {"", "COPY package*.json ./", append(node("web/"), "package.json -> web/package.json", "package-lock.json -> web/package-lock.json"), "", noteLink},
		"a path below a link":                                              {"", "COPY app/requirements.txt ./\nCOPY tools tools", []string{"app -> services/app", "services/app/requirements.txt", "tools/requirements.txt"}, "", noteLink},
		"a link to a directory":                                            {"", "COPY app ./\nCOPY tools tools", []string{"app -> services/app", "services/app/requirements.txt", "tools/requirements.txt"}, "", noteLink},
		"a link to another file":                                           {"", "COPY README.md go.mod go.sum ./", []string{"README.md -> docs/README.md", "docs/README.md", "go.mod", "go.sum"}, ". go", ""},
		"a link to another file, and a project that is not taken":          {"", "COPY README.md ./", []string{"README.md -> docs/README.md", "docs/README.md", "go.mod", "go.sum"}, "", notTaken},
		"two Gradle projects":                                              {"", "COPY . .", []string{"build.gradle", "gradle.lockfile", "web/build.gradle", "web/gradle.lockfile"}, "", several},
		"gathered from a project without a lockfile":                       {"", "COPY assets/package*.json ./\nCOPY dist/app.jar /app.jar", append(node("assets/"), "build.gradle.kts", "gradle.lockfile", "web/build.gradle.kts"), "assets node", ""},
		"one of several Cargo projects built before the image":             {"", "COPY target/release/web /", []string{"Cargo.toml", "Cargo.lock", "crates/web/Cargo.toml"}, "", notTaken},
		"Gradle, the build file named and no lockfile":                     {"", "COPY web/build.gradle.kts web/\nCOPY . .", []string{"build.gradle.kts", "gradle.lockfile", "web/build.gradle.kts"}, "", several},
		"Gradle, a project without a lockfile along":                       {"", "COPY . .", []string{"build.gradle.kts", "gradle.lockfile", "web/build.gradle.kts"}, "", several},
		"a named project without a lockfile beside another":                {"", "COPY web/package.json web/\nCOPY . .", append(node(""), "web/package.json"), "", several},
		"a project without a lockfile next to another":                     {"", "COPY . .", append(node("web/"), "api/package.json"), "", several},
		"the members of a Cargo workspace":                                 {"", "COPY . .", []string{"Cargo.toml", "Cargo.lock", "crates/web/Cargo.toml"}, ". rust", ""},
		"a Gradle module built before the image":                           {"", "COPY web/build/libs/*.jar /app.jar", []string{"build.gradle", "gradle.lockfile", "web/build.gradle", "web/gradle.lockfile"}, "web java", ""},
		"the root of Maven modules built before the image":                 {"", "COPY target/app.jar /", []string{"pom.xml", "lib/pom.xml"}, "", notTaken},
		"gathered from one of two Maven projects":                          {"", "COPY dist/app.jar /", []string{"pom.xml", "web/pom.xml"}, "", notTaken},
		"gathered from the only project":                                   {"", "COPY dist/app.jar /", []string{"web/pom.xml"}, "web java", ""},
		"Gradle with a build file":                                         {"", "COPY gradle.lockfile build.gradle.kts ./", []string{"gradle.lockfile", "build.gradle.kts"}, ".", ""},

		"built before the image": {"", "COPY target/*.jar app.jar", []string{"pom.xml"}, ".", ""},
		"built before the image without a lockfile, beside an example": {"", "COPY server/build/libs/server.jar /app.jar\nCOPY examples/*.gradle.kts examples/gradle.lockfile /opt/",
			[]string{"server/build.gradle.kts", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteSeveral},
		"a distribution built before the image, beside a site elsewhere": {"", "COPY server/build/install/server/ /opt/server/\nCOPY examples/ /opt/examples/",
			append(node("ui/"), "server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"), "", noteSeveral},
		"two outcomes, one of them in a place of Cargo as well": {"", "COPY server/target/classes/ /app/classes/\nCOPY server/target/dependency/ /app/lib/\nCOPY plugin/build/libs/*.jar /app/plugins/",
			[]string{"server/pom.xml", "plugin/build.gradle.kts", "plugin/gradle.lockfile", "native/Cargo.toml"}, "", notTaken},
		"two outcomes the other way round": {"", "COPY plugin/build/libs/*.jar /app/plugins/\nCOPY server/target/classes/ /app/classes/",
			[]string{"server/pom.xml", "plugin/build.gradle.kts", "plugin/gradle.lockfile", "native/Cargo.toml"}, "", notTaken},
		"an outcome beside an archive of the repository": {"", "COPY dist/*.jar /opt/server/\nCOPY examples/ /opt/examples/",
			[]string{"dist/vendor-driver.jar", "server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteSeveral},
		"a site beside a module built before the image": {"", "COPY server/build/libs/server.jar /app.jar\nCOPY web/build/ /srv/www/",
			append(node("web/"), "server/build.gradle.kts", "server/gradle.lockfile", "tools/build.gradle.kts", "tools/gradle.lockfile"), "server java", ""},
		"a Go project with its directories": {"", "COPY go.mod go.sum ./\nCOPY cmd ./cmd\nCOPY scripts/* ./", []string{"go.mod", "go.sum", "cmd/a.go", "scripts/a", "tools/go.mod"}, ".", ""},
		"without RUN, a program built before the image, beside an example": {"", "COPY server/build/libs/server.jar /app.jar\nCOPY examples/ /opt/examples/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteSeveral},
		"gathered at a root with a site": {"", "COPY build/server/ /opt/server/\nCOPY plugin/build/libs/*.jar /opt/server/lib/",
			append(node(""), "server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"), "", notTaken},
		"handed over to the root": {"", "COPY build/libs/worker.jar /app.jar",
			[]string{"build.gradle.kts", "gradle.lockfile", "worker/build.gradle.kts", "worker/gradle.lockfile"}, "", notTaken},
		"the only Java project, beside a site":                    {"", "COPY server/build/install/server/ /opt/server/", append(node("ui/"), "server/build.gradle.kts", "server/gradle.lockfile"), "server java", ""},
		"a module by the directory of its outcomes":               {"", "COPY server/build/libs/ /app/", []string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "server java", ""},
		"gathered under a name of no build":                       {"", "COPY dist/ /opt/server/lib/\nCOPY plugin/build/libs/*.jar /opt/server/lib/", []string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "", notTaken},
		"gathered in a directory that is kept":                    {"", "COPY artifacts/ /opt/server/lib/\nCOPY plugin/build/libs/*.jar /opt/server/lib/", []string{"artifacts/.gitkeep", "server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "", notTaken},
		"a module beside files of the repository":                 {"", "COPY conf/ /etc/app/\nCOPY entry.sh /\nCOPY plugin/build/libs/*.jar /app/", []string{"conf/a.yml", "entry.sh", "server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "plugin java", ""},
		"a Go project of several, with files that may be missing": {"", "COPY go.mod go.sum* go.work* VERSION.txt ./\nCOPY cmd ./cmd", []string{"go.mod", "go.sum", "cmd/a.go", "tools/go.mod"}, ".", ""},
		"without RUN, a project with its outcomes, beside a part": {"", "COPY server/ /opt/server/\nCOPY plugin/build/libs/*.jar /opt/server/lib/", []string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "", noteSeveral},
		"without RUN, a project and its own outcome":              {"", "COPY server/ /opt/server/\nCOPY server/build/libs/*.jar /opt/server/lib/", []string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "server java", ""},
		"a project with its outcomes, beside a part that is named": {"", "COPY server/ /opt/server/\nCOPY plugin/build/libs/*.jar /opt/server/lib/\nCOPY plugin/build.gradle.kts plugin/gradle.lockfile /opt/examples/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "", noteSeveral},
		"without RUN, a project with its outcomes, beside a part that is named": {"", "COPY server/ /opt/server/\nCOPY plugin/build/libs/*.jar /opt/server/lib/\nCOPY plugin/build.gradle.kts plugin/gradle.lockfile /opt/examples/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "", noteSeveral},
		"a project beside a part that is named": {"", "COPY server/ /opt/server/\nCOPY plugin/build.gradle.kts plugin/gradle.lockfile /opt/examples/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "plugin/build.gradle.kts", "plugin/gradle.lockfile"}, "", noteSeveral},
		"one of several named, then all": {"", "COPY api/go.mod api/go.sum ./\nCOPY . .", []string{"api/go.mod", "api/go.sum", "worker/go.mod", "worker/go.sum"}, "api", ""},
		"one named and one below it":     {"", "COPY go.mod go.sum ./\nCOPY tools/ tools/", []string{"go.mod", "go.sum", "tools/go.mod"}, ".", ""},
		"a project below one that is named": {"", "COPY build.gradle.kts gradle.lockfile ./\nCOPY examples/server/ /opt/server/",
			[]string{"build.gradle.kts", "gradle.lockfile", "examples/server/build.gradle.kts", "examples/server/gradle.lockfile"}, "", noteSeveral},
		"without RUN, an interpreted project beside a part that is named": {"", "COPY server/ /opt/server/\nCOPY client/requirements.txt /opt/examples/", []string{"server/requirements.txt", "client/requirements.txt"}, "", noteSeveral},
		"an interpreted project named, with one below it":                 {"", "COPY web/package*.json ./\nCOPY web/ .", append(node("web/"), node("web/e2e/")...), "web node", ""},
		"an interpreted project and a member":                             {"", "COPY package*.json ./\nCOPY apps/web/ apps/web/", append(node(""), "apps/web/package.json"), ". node", ""},
		"packages installed in another project than the one named":        {"", "COPY server/vendor/ /opt/vendor/\nCOPY client/requirements.txt /opt/examples/", []string{"server/requirements.txt", "client/requirements.txt"}, "", noteSeveral},
		"a site built in the project that is named":                       {"", "COPY web/package*.json ./\nCOPY web/dist ./dist", append(node("web/"), node("api/")...), "web node", ""},
		"a Maven project below one that is named":                         {"", "COPY pom.xml ./\nCOPY src/ src/\nCOPY examples/server/ /opt/server/", []string{"pom.xml", "src/A.java", "examples/server/pom.xml"}, "", noteSeveral},
		"a named Maven project that is no module":                         {"", "COPY pom.xml ./\nCOPY examples/pom.xml examples/", []string{"pom.xml of web", "web/pom.xml", "examples/pom.xml"}, "", noteSeveral},
		"a Maven project and its modules, each a directory":               {"", "COPY pom.xml ./\nCOPY api/ api/\nCOPY libs/core/ libs/core/", []string{"pom.xml of api libs", "api/pom.xml", "libs/pom.xml of core", "libs/core/pom.xml", "docs/pom.xml"}, ".", ""},
		"a module that is a link":                                         {"", "COPY pom.xml ./\nCOPY api/ api/", []string{"pom.xml of api", "api/pom.xml -> pom-project.xml", "api/pom-project.xml"}, "", noteSeveral},
		"packages gathered beside a part that is named":                   {"", "COPY dist/server/ /usr/local/\nCOPY client/requirements.txt client/example.py /opt/examples/", []string{"server/requirements.txt", "client/requirements.txt", "client/example.py"}, "", noteSeveral},
		"packages gathered in a directory that is kept":                   {"", "COPY dist/ /usr/local/\nCOPY client/requirements.txt /opt/examples/", []string{"dist/README.md", "server/requirements.txt", "client/requirements.txt"}, "", noteSeveral},
		"the program of another beside a part that is named":              {"", "COPY server/main.py /opt/server/\nCOPY client/requirements.txt /opt/examples/", []string{"server/main.py", "server/requirements.txt", "client/requirements.txt"}, "", noteSeveral},
		"the site of a project at the root, others below":                 {"", "COPY package*.json ./\nCOPY dist ./dist\nCOPY config ./config", append(append(node(""), node("docs/")...), "config/a.js"), ". node", ""},
		"without RUN, an example alone":                                   {"", "COPY examples/ /opt/examples/", []string{"server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteNotTaken},
		"without RUN, a program built before the image":                   {"", "COPY . /src\nCOPY bin/server /", []string{"go.mod", "go.sum"}, ".", ""},
		"without RUN, an interpreted kind":                                {"", "COPY . /app", node(""), ".", ""},
		"built before the image, beside an example": {"", "COPY server/build/libs/server.jar /app.jar\nCOPY examples/ /opt/examples/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteSeveral},
		"built before the image, with all of the repository": {"", "COPY . /src\nCOPY target/app.jar /", []string{"pom.xml"}, ".", ""},
		"built elsewhere, beside an example": {"", "COPY dist/server.jar /app.jar\nCOPY examples/ /opt/examples/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteSeveral},
		"built before the image, a file of another named": {"", "COPY server/build/libs/server.jar /app.jar\nCOPY examples/build.gradle.kts examples/gradle.lockfile /opt/",
			[]string{"server/build.gradle.kts", "server/gradle.lockfile", "examples/build.gradle.kts", "examples/gradle.lockfile"}, "", noteSeveral},
		"a site built before a Go image of two projects": {"", "COPY . .\nCOPY web/dist /srv",
			append(node("web/"), "go.mod", "go.sum", "tools/go.mod"), ".", ""},
		"a module built before the image":                      {"", "COPY entry.sh /\nCOPY web/target/web.jar app.jar", []string{"entry.sh", "pom.xml", "web/pom.xml"}, "web", ""},
		"a project without a lockfile built before the image":  {"", "COPY web/build/libs/web.jar /app.jar", []string{"build.gradle.kts", "settings.gradle.kts", "gradle.lockfile", "web/build.gradle.kts", "web/settings.gradle.kts"}, "", notTaken},
		"a program built before the image, beside other files": {"", "COPY package*.json ./\nCOPY bin/server /", append(node(""), "go.mod", "go.sum"), ". go node", ""},
		"an archive of Maven beside a Go project":              {"", "COPY web/target/web.jar /app.jar", []string{"go.mod", "go.sum", "web/pom.xml"}, "web java", ""},
		"an archive of Gradle beside a Go project":             {"", "COPY web/build/libs/ /app", []string{"go.mod", "go.sum", "web/build.gradle", "web/gradle.lockfile"}, "web java", ""},
		"a site built beside a Go project":                     {"", "COPY web/dist /srv", append(node("web/"), "go.mod", "go.sum"), "", notTaken},
		"a site built beside a Java project":                   {"", "COPY web/build /srv", append(node("web/"), "api/pom.xml"), "", notTaken},
		"a program and a site built before the image":          {"", "COPY bin/server /\nCOPY web/dist /srv", append(node("web/"), "go.mod", "go.sum"), ". go", ""},
		"a program of Go or of Rust":                           {"", "COPY bin/server /", []string{"api/go.mod", "api/go.sum", "web/Cargo.toml", "web/Cargo.lock"}, "", notTaken},
		"a program of Cargo beside a Go project":               {"", "COPY target/release/web /", []string{"api/go.mod", "api/go.sum", "Cargo.toml", "Cargo.lock"}, ". rust", ""},
		"a program of Cargo beside a Java project":             {"", "COPY web/target/release/web /", []string{"api/pom.xml", "web/Cargo.toml", "web/Cargo.lock"}, "web rust", ""},
		"a program with its version":                           {"", "COPY bin/server-1.2 /", []string{"go.mod", "go.sum", "docs/requirements.txt"}, ". go", ""},
		"a wheel beside a Go project":                          {"", "COPY app.whl /", []string{"go.mod", "go.sum", "py/pyproject.toml"}, "", notTaken},
		"the outcome of another build":                         {"", "COPY dist/ /app", []string{"pom.xml"}, "", notTaken},
		"another stage, with files left out":                   {"", "COPY requirements.txt ./\nCOPY --exclude=*.map --from=${STAGE} /out/ ./", []string{"requirements.txt"}, ".", ""},
		"built before the image, from one of several":          {"", "COPY bin/web /web", []string{"go.mod", "go.sum", "web/go.mod", "web/go.sum"}, "", notTaken},
		"built before the image, of an interpreted kind":       {"", "COPY dist/ /app", []string{"requirements.txt"}, "", notTaken},
		"another file is taken":                                {"", "COPY requirements/prod.txt ./", []string{"requirements.txt", "requirements/prod.txt"}, "", notTaken},
		"another stage is taken from":                          {"", "COPY --from=build /app/requirements.txt ./\nRUN --mount=from=build,source=/x ls", []string{"requirements.txt"}, "", notTaken},
		"a text and a download are taken":                      {"", "COPY <<EOF /x\nCOPY . .\nEOF\nADD https://example.com/requirements.txt /", []string{"requirements.txt"}, "", notTaken},

		"a variable":              {"", "COPY ${APP}/requirements.txt ./", []string{"requirements.txt"}, "", notRead},
		"files left out":          {"", "COPY --exclude=requirements.txt . .", []string{"requirements.txt"}, "", notRead},
		"any directories between": {"", "COPY --parents ./**/requirements.txt ./", []string{"requirements.txt"}, "", notRead},
		"no Dockerfile":           {"", "COPY <<EOF /x", []string{"requirements.txt"}, "", notRead},
	} {
		t.Run(name, func(t *testing.T) {
			at := "Dockerfile"
			if tc.with == web {
				at = "apps/web/Dockerfile"
			} else if strings.Contains(tc.with, "svc") {
				at = "svc/Dockerfile"
			}
			files := map[string]string{at: "FROM alpine:3.22\n" + tc.dockerfile + "\n"}
			if !strings.HasPrefix(name, "without RUN") {
				files[at] += "\nRUN make\n"
			}
			for _, f := range tc.files {
				f, target, link := strings.Cut(f, " -> ")
				f, modules, pom := strings.Cut(f, " of ")
				if files[f] = "x"; link {
					files[f] = linkTo + target
				} else if pom {
					files[f] = "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>a</artifactId><version>1</version><modules><module>" +
						strings.Join(strings.Fields(modules), "</module><module>") + "</module></modules></project>"
				}
			}
			files[".github/workflows/build.yml"] = "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n" + tc.with
			got := decideOne(t, tree{"acme/app": files}, composeWorkload("app", "ghcr.io/acme/app:1"))
			// The ecosystems are written behind the directory where they matter.
			if dir, _, only := strings.Cut(tc.want, " "); got.Build != nil && only {
				if have := dir + " " + strings.Join(got.Build.Ecosystems, " "); got.Build.Dependencies != dir || have != tc.want {
					t.Errorf("dependencies in %q for %q, want %q", got.Build.Dependencies, got.Build.Ecosystems, tc.want)
				}
				tc.want = dir
			}
			if got.Build == nil || got.Build.Dependencies != tc.want || got.Build.DependenciesNote != tc.note {
				t.Errorf("build %+v (%s), want the dependencies in %q (%s)", got.Build, got.BuildNote, tc.want, tc.note)
			}
		})
	}
}

func TestDecideCompose(t *testing.T) {
	frontend := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	search := onHost(composeWorkload("search", "shop-infra-search"))
	with := func(edit func(tree)) tree {
		tr := shop()
		edit(tr)
		return tr
	}
	for name, tc := range map[string]struct {
		tree      tree
		w         Workload
		edit      func(w *Workload)
		want      string // repository and path, "" for none
		wantNote  string
		wantBuild bool
	}{
		"a file of the same name deeper in another repository, with another image": {
			tree: with(func(tr tree) {
				tr["acme/other"] = map[string]string{"deploy/docker-compose.yml": "services:\n  frontend:\n    image: nginx:1\n"}
			}),
			w: frontend, want: "acme/shop-infra docker-compose.yml", wantBuild: true,
		},
		"two repositories hold the file with the service and the image": {
			tree: with(func(tr tree) {
				tr["acme/copy"] = map[string]string{"old/docker-compose.yml": shop()["acme/shop-infra"]["docker-compose.yml"]}
			}),
			w: frontend, wantNote: "several Compose files of the installed repositories", wantBuild: true,
		},
		"the name of the file must end at a directory": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["x-docker-compose.yml"] = tr["acme/shop-infra"]["docker-compose.yml"]
			}),
			w: frontend, want: "acme/shop-infra docker-compose.yml", wantBuild: true,
		},
		"a service that is built, in a repository named like the project": {
			tree: shop(), w: search, want: "acme/shop-infra docker-compose.yml",
		},
		"a service that is built, in a repository of another name, with the name of the project in the file": {
			tree: tree{"acme/deploy": {"docker-compose.yml": "name: shop-infra\nservices:\n  search:\n    build: ./search\n", "search/Dockerfile": "FROM scratch\n"}},
			w:    search, want: "acme/deploy docker-compose.yml",
		},
		"a service that is built, in a file that names no project": {
			tree: tree{"acme/deploy": {"docker-compose.yml": "services:\n  search:\n    build: ./search\n", "search/Dockerfile": "FROM scratch\n"}},
			w:    search, want: "acme/deploy docker-compose.yml",
		},
		"a service that is built, in files of two repositories that name no project": {
			tree: tree{
				"acme/deploy":     {"docker-compose.yml": "services:\n  search:\n    build: ./search\n", "search/Dockerfile": "FROM scratch\n"},
				"acme/shop-infra": {"docker-compose.yml": "services:\n  search:\n    build: ./other\n", "other/Dockerfile": "FROM scratch\n"},
			},
			w: search, wantNote: "several Compose files of the installed repositories",
		},
		"a service that is built from a Dockerfile the repository does not hold": {
			tree: tree{"acme/shop-infra": {"docker-compose.yml": "services:\n  search:\n    build: ./search\n"}},
			w:    search, wantNote: "names no Dockerfile of the repository",
		},
		"a service that is built from outside the repository": {
			tree: tree{"acme/shop-infra": {"docker-compose.yml": "services:\n  search:\n    build: ../search\n"}},
			w:    search, wantNote: "names no Dockerfile of the repository",
		},
		"the image of the service has another name": {
			tree: shop(), w: composeWorkload("frontend", "ghcr.io/acme/else:1"), wantNote: "no Compose file",
		},
		"the containers do not name their files": {
			tree: shop(), w: frontend, edit: func(w *Workload) { w.Compose.ConfigFiles = nil }, wantNote: "do not say which Compose files", wantBuild: true,
		},
		"a file outside the directory of the project": {
			tree: shop(), w: frontend, edit: func(w *Workload) { w.Compose.ConfigFiles = []string{"/etc/compose/docker-compose.yml"} },
			wantNote: "outside the project's directory", wantBuild: true,
		},
		"two files of the project write the image of the service": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.override.yml"] = "services:\n  frontend:\n    image: ghcr.io/acme/shop-frontend:latest\n"
			}),
			w: frontend,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.override.yml")
			},
			wantNote: "several Compose files of the installed repositories", wantBuild: true,
		},
		"the second file of the project adds settings to the service": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.prod.yml"] = "services:\n  search:\n    restart: always\n  frontend:\n    environment:\n      MODE: prod\n"
			}),
			w: search,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.prod.yml")
			},
			want: "acme/shop-infra docker-compose.yml",
		},
		"the second file of the project writes another build and no image": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.override.yml"] = "services:\n  frontend:\n    build:\n      dockerfile: Dockerfile.dev\n"
			}),
			w: frontend,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.override.yml")
			},
			want: "acme/shop-infra docker-compose.yml", wantBuild: true,
		},
		"the second file of the project writes another build, and the first one has a copy elsewhere": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.override.yml"] = "services:\n  frontend:\n    build:\n      dockerfile: Dockerfile.dev\n"
				tr["acme/shop-infra"]["examples/docker-compose.yml"] = tr["acme/shop-infra"]["docker-compose.yml"]
			}),
			w: frontend,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.override.yml")
			},
			wantNote: "several Compose files of the installed repositories", wantBuild: true,
		},
		"both files of the project write a build and the image": {
			tree: tree{"acme/web": {
				".github/workflows/b.yml":      "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: ./deploy/src\n          file: ./deploy/Dockerfile\n          push: true\n          tags: ghcr.io/acme/web:latest\n",
				"Dockerfile":                   "FROM scratch\n",
				"deploy/Dockerfile":            "FROM scratch\n",
				"deploy/compose.yaml":          "services:\n  web:\n    image: ghcr.io/acme/web:latest\n    build:\n      context: ./src\n      dockerfile: ../Dockerfile\n",
				"deploy/compose.override.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:dev\n    build:\n      context: .\n",
			}},
			w: composeWorkload("web", "ghcr.io/acme/web:dev"),
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = []string{"/srv/shop-infra/compose.yaml", "/srv/shop-infra/compose.override.yaml"}
			},
			wantNote: "several Compose files of the installed repositories",
		},
		"a file of another repository at the place of the second one writes a build and no image": {
			tree: with(func(tr tree) {
				tr["acme/other"] = map[string]string{"docker-compose.override.yml": "services:\n  frontend:\n    build: .\n"}
			}),
			w: frontend,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.override.yml")
			},
			want: "acme/shop-infra docker-compose.yml", wantBuild: true,
		},
		"the second file of the project writes an image that cannot be read": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.prod.yml"] = "services:\n  frontend:\n    image: ${FRONTEND_IMAGE}\n"
			}),
			w: frontend,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.prod.yml")
			},
			wantNote: "the service in docker-compose.prod.yml of acme/shop-infra", wantBuild: true,
		},
		"a service that is built and runs an image of another name": {
			tree: shop(), w: composeWorkload("search", "ghcr.io/acme/search:1"), wantNote: "no Compose file",
		},
		// A project runs under the name it was started with, whatever name its
		// file writes.
		"a service that is built, with another name of the project in the file": {
			tree: tree{"acme/shop-infra": {"docker-compose.yml": "name: other\nservices:\n  search:\n    build: ./search\n", "search/Dockerfile": "FROM scratch\n"}},
			w:    search, want: "acme/shop-infra docker-compose.yml",
		},
		"a service that is built, in two repositories of which one writes another name of the project": {
			tree: tree{
				"acme/shop-infra": {"docker-compose.yml": "name: application\nservices:\n  search:\n    build: ./actual\n", "actual/Dockerfile": "FROM scratch\n"},
				"acme/other":      {"docker-compose.yml": "services:\n  search:\n    build: ./other\n", "other/Dockerfile": "FROM scratch\n"},
			},
			w: search, wantNote: "several Compose files of the installed repositories",
		},
		"a file of another project at the place writes a build that cannot be read": {
			tree: tree{
				"acme/shop-frontend": {
					"Dockerfile": "FROM scratch\n", "docker-compose.yml": "services:\n  frontend:\n    image: acme/frontend-dev:latest\n    build: ${BUILD_CONTEXT:-.}\n",
					".github/workflows/publish.yml": shop()["acme/shop-frontend"][".github/workflows/publish.yml"],
				},
				"acme/shop-infra": {"docker-compose.yml": "services:\n  frontend:\n    image: ghcr.io/acme/shop-frontend:${TAG:-latest}\n"},
			},
			w: frontend, want: "acme/shop-infra docker-compose.yml", wantBuild: true,
		},
		// The file of another project at the same place: it runs the service
		// with another image, and what it builds from is not looked at.
		"a file of another project at the place builds the service from outside its directory": {
			tree: tree{
				"acme/shop-frontend": {
					"Dockerfile": "FROM scratch\n", "docker/compose.yml": "services:\n  frontend:\n    build: ..\n",
					".github/workflows/publish.yml": shop()["acme/shop-frontend"][".github/workflows/publish.yml"],
				},
				"acme/shop-infra": {"docker/compose.yml": "services:\n  frontend:\n    image: ghcr.io/acme/shop-frontend:${TAG:-latest}\n"},
			},
			w: frontend, edit: func(w *Workload) { w.Compose.ConfigFiles = []string{"/srv/shop-infra/docker/compose.yml"} },
			want: "acme/shop-infra docker/compose.yml", wantBuild: true,
		},
		"the second file of the project does not define the service": {
			tree: with(func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.override.yml"] = "services:\n  search:\n    ports: ['9200:9200']\n"
			}),
			w: frontend,
			edit: func(w *Workload) {
				w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.override.yml")
			},
			want: "acme/shop-infra docker-compose.yml", wantBuild: true,
		},
		"a service that was built for another project": {
			tree: shop(), w: search, edit: func(w *Workload) { w.Made.Project = "other" }, wantNote: "for another project or service",
		},
		"a service that was built for another service": {
			tree: shop(), w: search, edit: func(w *Workload) { w.Made.Service = "other" }, wantNote: "for another project or service",
		},
		"a service that a builder made that names no project": {
			tree: shop(), w: search, edit: func(w *Workload) { w.Made.Project, w.Made.Service = "", "" }, want: "acme/shop-infra docker-compose.yml",
		},
		"a service that is built, with an image of elsewhere": {
			tree: shop(), w: search, edit: func(w *Workload) { w.Made = Made{By: MadeElsewhere} }, wantNote: "did not build the image that runs",
		},
		"a file below the directory of the project": {
			tree: tree{"acme/shop-infra": {"compose/prod.yml": "services:\n  frontend:\n    image: ghcr.io/acme/shop-frontend:1\n"}},
			w:    frontend, edit: func(w *Workload) { w.Compose.ConfigFiles = []string{"/srv/shop-infra/compose/prod.yml"} },
			want: "acme/shop-infra compose/prod.yml",
		},
		"a file below the directory of the project that builds: its paths are from the directory of the project": {
			tree: tree{"acme/shop-infra": {"compose/prod.yml": "services:\n  search:\n    build: ./search\n", "search/Dockerfile": "FROM scratch\n", "compose/search/Dockerfile": "FROM scratch\n"}},
			w:    search, edit: func(w *Workload) { w.Compose.ConfigFiles = []string{"/srv/shop-infra/compose/prod.yml"} },
			wantNote: "does not run from its directory in the repository",
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := tc.w
			ref := *w.Compose
			w.Compose = &ref
			if tc.edit != nil {
				tc.edit(&w)
			}
			got := decideOne(t, tc.tree, w)
			have := ""
			if got.Deploy != nil {
				have = got.Deploy.Repository + " " + got.Deploy.Compose
			}
			if have != tc.want || !strings.Contains(got.DeployNote, tc.wantNote) || (tc.want != "") != (got.DeployNote == "") {
				t.Errorf("deploy %q, note %q; want %q, a note with %q", have, got.DeployNote, tc.want, tc.wantNote)
			}
			if (got.Build != nil) != tc.wantBuild {
				t.Errorf("build %+v (%s), want one: %v", got.Build, got.BuildNote, tc.wantBuild)
			}
		})
	}
}

// A service that the Compose file builds and a workflow pushes has two
// statements of where its image is built from. They are used when they
// agree. When they do not, who made the image that runs tells which of them
// may be right.
func TestDecideComposeBuildAgainstWorkflow(t *testing.T) {
	workflow := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          context: search\n          tags: ghcr.io/acme/search:1\n"
	base := func() tree {
		return tree{"acme/shop-infra": {
			".github/workflows/search.yml": workflow,
			"docker-compose.yml":           "services:\n  search:\n    image: ghcr.io/acme/search:1\n    build: ./search\n",
			"search/Dockerfile":            "FROM scratch\n",
			"other/Dockerfile":             "FROM scratch\n",
		}}
	}
	w := composeWorkload("search", "ghcr.io/acme/search:1")
	got := decideOne(t, base(), w)
	if got.Build == nil || got.Build.Dockerfile != "search/Dockerfile" || got.Deploy == nil {
		t.Fatalf("agreeing: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	if got.Deploy.Builds {
		t.Errorf("agreeing: the Compose file is said to be where the image is built from, beside the build source %+v", got.Build)
	}
	if got := decideOne(t, base(), onHost(w)); got.Build == nil || got.Build.Dockerfile != "search/Dockerfile" || got.Deploy == nil {
		t.Fatalf("agreeing, built on the host: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	} else if got.Deploy.Builds {
		t.Errorf("agreeing, built on the host: the Compose file is said to be where the image is built from, beside the build source %+v", got.Build)
	}
	// With no workflow, the build of the file is what says it.
	alone := base()
	delete(alone["acme/shop-infra"], ".github/workflows/search.yml")
	if got := decideOne(t, alone, onHost(w)); got.Build != nil || got.Deploy == nil || !got.Deploy.Builds || got.Deploy.BuildDockerfile != "search/Dockerfile" {
		t.Errorf("built on the host, no workflow: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	// An image that was pulled is not built from the file, whatever it writes.
	if got := decideOne(t, alone, w); got.Deploy != nil && got.Deploy.Builds {
		t.Errorf("pulled, no workflow: the Compose file is said to be where the image is built from: %+v", got.Deploy)
	}
	image := "services:\n  search:\n    image: ghcr.io/acme/search:1\n"
	for name, tc := range map[string]struct{ compose, note string }{
		"another Dockerfile": {image + "    build: ./other\n", "disagree"},
		"another target":     {image + "    build:\n      context: search\n      target: debug\n", "disagree"},
		"cannot be read":     {image + "    build: ${DIR}\n", "writes no build of the service that can be read"},
		"a remote one":       {image + "    build: https://example.com/acme/search.git\n", "writes no build of the service that can be read"},
	} {
		tr := base()
		tr["acme/shop-infra"]["docker-compose.yml"] = tc.compose
		// An image that was pulled is the one of the workflow, and the file
		// says otherwise of its service.
		if got := decideOne(t, tr, w); got.Build == nil || got.Build.Dockerfile != "search/Dockerfile" || got.Deploy != nil || !strings.Contains(got.DeployNote, "disagree") {
			t.Errorf("%s: build %+v (%s), deploy %+v (%s)", name, got.Build, got.BuildNote, got.Deploy, got.DeployNote)
		}
		if got := decideOne(t, tr, onHost(w)); got.Build != nil || got.Deploy != nil || !strings.Contains(got.BuildNote, "Docker Compose built its image") || !strings.Contains(got.DeployNote, tc.note) {
			t.Errorf("%s, built on the host: build %+v (%s), deploy %+v (%s)", name, got.Build, got.BuildNote, got.Deploy, got.DeployNote)
		}
	}
}

// site is a cluster deployed from manifests that name no namespace: a
// kustomization, which is not read, gives them one.
func site() tree {
	return tree{"acme/site": {
		".github/workflows/web-image.yml": "env:\n  IMAGE: ghcr.io/acme/site-web\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          file: apps/web/Dockerfile\n          push: true\n          tags: |\n            ${{ env.IMAGE }}:${{ github.sha }}\n            ${{ env.IMAGE }}:latest\n",
		"apps/web/Dockerfile":             "FROM node:22\n",
		"k8s/app/caddy.yaml":              caddyManifest,
		"k8s/app/web.yaml":                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: ghcr.io/acme/site-web:1\n",
		"k8s/app/kustomization.yaml":      "namespace: site\nresources:\n  - caddy.yaml\n  - web.yaml\n",
	}}
}

// elsewhere returns the workload as one that is not known to be the only one
// of its kind and name in the cluster.
func elsewhere(w Workload) Workload {
	ref := *w.Kube
	ref.Elsewhere = true
	w.Kube = &ref
	return w
}

func kubeWorkload(name, container, image string) Workload {
	return Workload{
		Key: "deployment/site/" + name + "/" + container, Image: image,
		Kube: &KubeRef{Kind: "Deployment", Namespace: "site", Name: name, Container: container},
	}
}

func TestDecideKubernetes(t *testing.T) {
	caddy := kubeWorkload("caddy", "caddy", "caddy:2.8-alpine")
	with := func(edit func(files map[string]string)) tree {
		tr := site()
		edit(tr["acme/site"])
		return tr
	}
	explicit := strings.Replace(caddyManifest, "  name: caddy\nspec:", "  name: caddy\n  namespace: site\nspec:", 1)
	for name, tc := range map[string]struct {
		tree     tree
		w        Workload
		want     string
		wantNote string
	}{
		"the manifest names no namespace, and the workload is the only one of its kind and name": {
			tree: site(), w: caddy, want: "k8s/app/caddy.yaml",
		},
		"the manifest names the namespace of the workload": {
			tree: with(func(f map[string]string) { f["k8s/app/caddy.yaml"] = explicit }),
			w:    caddy, want: "k8s/app/caddy.yaml",
		},
		"the manifest names no namespace, and the workload is not known to be the only one": {
			tree: site(), w: elsewhere(caddy), wantNote: "not known to be the only one",
		},
		"the manifest names the namespace, whatever else runs": {
			tree: with(func(f map[string]string) { f["k8s/app/caddy.yaml"] = explicit }),
			w:    elsewhere(caddy), want: "k8s/app/caddy.yaml",
		},
		"the manifest names another namespace": {
			tree: with(func(f map[string]string) {
				f["k8s/app/caddy.yaml"] = strings.Replace(explicit, "namespace: site", "namespace: other", 1)
			}),
			w: caddy, wantNote: "no manifest",
		},
		"one manifest for each namespace": {
			tree: with(func(f map[string]string) {
				f["k8s/app/caddy.yaml"] = explicit
				f["k8s/staging/caddy.yaml"] = strings.Replace(explicit, "namespace: site", "namespace: staging", 1)
			}),
			w: elsewhere(caddy), want: "k8s/app/caddy.yaml",
		},
		"a manifest that names the namespace and one that names none": {
			tree: with(func(f map[string]string) { f["k8s/old/caddy.yaml"] = explicit }),
			w:    caddy, wantNote: "several manifests",
		},
		"the only manifest writes another image, which a kustomization may set": {
			tree: with(func(f map[string]string) {
				f["k8s/app/caddy.yaml"] = strings.Replace(caddyManifest, "caddy:2.8-alpine", "old/proxy:1", 1)
				f["k8s/app/kustomization.yaml"] += "images:\n  - name: old/proxy\n    newName: caddy\n    newTag: 2.8-alpine\n"
			}),
			w: caddy, wantNote: "another image than the one that runs",
		},
		"a manifest that writes another image beside the one that writes it": {
			tree: with(func(f map[string]string) {
				f["k8s/old/caddy.yaml"] = strings.Replace(explicit, "caddy:2.8-alpine", "old/proxy:1", 1)
			}),
			w: caddy, wantNote: "several manifests",
		},
		"a manifest with an extension in capitals": {
			tree: with(func(f map[string]string) { f["k8s/old/caddy.YAML"] = explicit }),
			w:    caddy, wantNote: "several manifests",
		},
		"the image of the container has another name": {
			tree: site(), w: kubeWorkload("caddy", "caddy", "nginx:1"), wantNote: "another image than the one that runs",
		},
		"the container has another name": {
			tree: site(), w: kubeWorkload("caddy", "proxy", "caddy:2"), wantNote: "no manifest",
		},
		"an init container is not a container of the workload": {
			tree: site(), w: kubeWorkload("caddy", "init", "busybox:1"), wantNote: "no manifest",
		},
		"a file of a chart is not read": {
			tree: with(func(f map[string]string) {
				f["k8s/app/Chart.yaml"] = "name: app\n"
			}),
			w: caddy, wantNote: "no manifest",
		},
		"a template is not a manifest": {
			tree: with(func(f map[string]string) {
				f["k8s/app/caddy.yaml"] = strings.Replace(caddyManifest, "caddy:2.8-alpine", "caddy:{{ .Values.tag }}", 1)
			}),
			w: caddy, wantNote: "no manifest",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := decideOne(t, tc.tree, tc.w)
			have := ""
			if got.Deploy != nil {
				have = got.Deploy.Manifest
			}
			if have != tc.want || !strings.Contains(got.DeployNote, tc.wantNote) || (tc.want != "") != (got.DeployNote == "") {
				t.Errorf("deploy %q, note %q; want %q, a note with %q", have, got.DeployNote, tc.want, tc.wantNote)
			}
		})
	}

	// The image a workflow of the same repository pushes: the build source and
	// the manifest are both decided.
	got := decideOne(t, site(), kubeWorkload("web", "web", "ghcr.io/acme/site-web:1"))
	if got.Build == nil || got.Build.Dockerfile != "apps/web/Dockerfile" || got.Build.Workflow != "web-image.yml" || got.Deploy == nil || got.Deploy.Manifest != "k8s/app/web.yaml" {
		t.Errorf("web: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
}

func TestDecideInstancesOfOneKey(t *testing.T) {
	a := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	b := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:1")
	got, err := Decide(context.Background(), &testFiles{tree: shop()}, shop().repositories(), []Workload{a, b, {Key: ""}})
	if err != nil || len(got) != 1 || got[0].Build == nil || got[0].Deploy == nil {
		t.Fatalf("replicas of one name: %+v, %v", got, err)
	}
	c := composeWorkload("frontend", "ghcr.io/acme/else:1")
	got, _ = Decide(context.Background(), &testFiles{tree: shop()}, shop().repositories(), []Workload{a, c})
	if got[0].Build != nil || !strings.Contains(got[0].BuildNote, "different names") || got[0].Deploy != nil {
		t.Errorf("replicas of two names: %+v", got[0])
	}
	d := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	d.Compose = &ComposeRef{Project: "shop-infra", Service: "frontend", ConfigFiles: []string{"/srv/b/docker-compose.yml"}, WorkingDir: "/srv/b"}
	got, _ = Decide(context.Background(), &testFiles{tree: shop()}, shop().repositories(), []Workload{a, d})
	if got[0].Deploy != nil || !strings.Contains(got[0].DeployNote, "different Compose files") || got[0].Build == nil {
		t.Errorf("replicas of two projects: %+v", got[0])
	}
}

// Repositories whose files are not known, and archived ones, are no
// candidates; a file that could not be read this time ends the decision.
func TestDecideReadsOnlyWhatIsReady(t *testing.T) {
	w := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	repos := shop().repositories()
	for i := range repos {
		if repos[i].Name == "shop-frontend" {
			repos[i].Archived = true
		}
	}
	got, err := Decide(context.Background(), &testFiles{tree: shop()}, repos, []Workload{w})
	if err != nil || got[0].Build != nil || got[0].Deploy == nil {
		t.Errorf("with the build repository archived: %+v, %v", got, err)
	}

	short := errors.New("the requests of the cycle are used up")
	files := &testFiles{tree: shop(), fail: map[string]error{"acme/shop-frontend:.github/workflows/test.yml": short}}
	if got, err := Decide(context.Background(), files, shop().repositories(), []Workload{w}); !errors.Is(err, short) || got != nil {
		t.Errorf("with a file that could not be read: %+v, %v", got, err)
	}

	// On a host without Kubernetes workloads no manifest is read, and a
	// Compose file is read only where the containers name one.
	files = &testFiles{tree: site()}
	if _, err := Decide(context.Background(), files, site().repositories(), []Workload{{Key: "container/x", Image: "caddy:2"}}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"workflow/53 acme/site:.github/workflows/web-image.yml"}; !reflect.DeepEqual(files.reads, want) {
		t.Errorf("read %v, want %v", files.reads, want)
	}
}

func TestParseComposeReadsOnlyWhatAServiceWrites(t *testing.T) {
	got, err := parseCompose([]byte(`
x-web: &web
  image: nginx:1.27
x-logging: &logging
  driver: json-file
x-name: &name ghcr.io/acme/app:1
x-build: &build
  context: ./app
services:
  written:
    image: caddy:2
    logging: *logging
  settings:
    logging: *logging
  merged:
    <<: *web
  merged-with-an-image:
    <<: *web
    image: caddy:2
  borrowed:
    image: caddy:2
    extends:
      file: common.yml
      service: base
  aliased:
    image: *name
  aliased-build:
    build: *build
  reset:
    image: caddy:2
    build: !reset null
  emptied:
    build:
  twice:
    image: caddy:2
    image: nginx:1
  whole: *web
`))
	if err != nil {
		t.Fatal(err)
	}
	unclear := ComposeService{Unclear: true}
	want := servicesOf(map[string]ComposeService{
		// An alias in a place that is not read changes nothing.
		"written": {Image: "caddy", Sourced: true},
		// What a merge key, extends, an alias or a tag may bring or take
		// away is not worked out.
		"merged": unclear, "merged-with-an-image": unclear, "borrowed": unclear, "aliased": unclear,
		"twice": unclear, "whole": unclear,
		// A build that is not read leaves the image the service writes.
		"aliased-build": {BuildUnread: true, Sourced: true}, "emptied": {BuildUnread: true, Sourced: true},
		"reset": {Image: "caddy", BuildUnread: true, Sourced: true},
	})
	if !reflect.DeepEqual(got.Services, want) {
		t.Errorf("got  %+v\nwant %+v", got.Services, want)
	}

	var many strings.Builder
	many.WriteString("services:\n")
	for i := 0; i <= maxComposeServices; i++ {
		fmt.Fprintf(&many, "  s%d:\n    image: nginx\n", i)
	}
	for name, in := range map[string]string{
		"more services than are kept":  many.String(),
		"more bytes than are parsed":   strings.Repeat("#", maxComposeBytes+1),
		"not YAML":                     "services:\n  web:\n    image: nginx\nx: [b\n",
		"a directive":                  "%TAG !e! tag:example.com,2000:\n---\nservices:\n  web:\n    image: nginx\n",
		"a service key with a tag":     "services:\n  !!binary d2Vi:\n    image: nginx\n",
		"a root key with a tag":        "!!binary c2VydmljZXM=:\n  web:\n    image: nginx\n",
		"services given by an alias":   "x: &s\n  web:\n    image: nginx\nservices: *s\n",
		"services with a merge key":    "x: &s\n  web:\n    image: nginx\nservices:\n  <<: *s\n",
		"a root with a merge key":      "x: &s\n  services:\n    web:\n      image: nginx\n<<: *s\n",
		"a file that takes in another": "include:\n  - other.yml\nservices:\n  web:\n    image: nginx\n",
		"a second document":            "services:\n  web:\n    image: nginx\n---\nservices:\n  web:\n    image: caddy\n",
		"a root that is a list":        "- services\n",
	} {
		if f, err := parseCompose([]byte(in)); err != nil || !f.Unclear || len(f.Services) != 0 {
			t.Errorf("%s: unclear %v, %d services, %v", name, f.Unclear, len(f.Services), err)
		}
	}
	for name, in := range map[string]string{"no services": "volumes:\n  data: {}\n", "empty": ""} {
		if _, err := parseCompose([]byte(in)); err == nil {
			t.Errorf("%s: read as a Compose file", name)
		}
	}
}

func TestParseManifestReadsWhatRunsAndFlagsWhatItCannotRead(t *testing.T) {
	workload := func(meta, podSpec string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n" + meta + "spec:\n  template:\n    spec:\n" + podSpec
	}
	// An init container that keeps running is a container of the workload.
	got := parseManifest([]byte(workload("  name: web\n", `
      initContainers:
        - name: proxy
          restartPolicy: Always
          image: nginx:1.27
        - name: setup
          image: busybox:1
      containers:
        - name: app
          image: ghcr.io/acme/web:1
`)))
	want := []KubeObject{{Kind: "Deployment", Name: "web", Containers: []KubeContainer{{Name: "app", Image: "ghcr.io/acme/web"}, {Name: "proxy", Image: "nginx"}}}}
	if got.Unclear || !reflect.DeepEqual(got.Objects, want) {
		t.Errorf("a native sidecar: %+v", got)
	}

	containers := "      containers:\n        - name: app\n          image: nginx:1\n"
	for name, in := range map[string]string{
		"a name given by an alias":                             "x: &n web\n" + workload("  name: *n\n", containers),
		"a name that is none":                                  workload("  name: Not_A_Name\n", containers),
		"a namespace that is none":                             workload("  name: web\n  namespace: a/b\n", containers),
		"a container without a name":                           workload("  name: web\n", "      containers:\n        - image: nginx:1\n"),
		"more containers than are kept":                        workload("  name: web\n", "      containers:\n"+strings.Repeat("        - name: app\n          image: nginx:1\n", maxContainers+1)),
		"more documents than are read":                         strings.Repeat("kind: Pod\n---\n", maxManifestDocs) + workload("  name: web\n", containers),
		"more bytes than are parsed":                           strings.Repeat("#", maxManifestBytes+1),
		"an image given by an alias":                           "x: &i nginx:1\n" + workload("  name: web\n", "      containers:\n        - name: app\n          image: *i\n"),
		"a container given by an alias":                        "x: &c\n  name: app\n  image: nginx:1\n" + workload("  name: web\n", "      containers:\n        - *c\n"),
		"containers given by an alias":                         "x: &c\n  - name: app\n    image: nginx:1\n" + workload("  name: web\n", "      containers: *c\n"),
		"a Pod spec with a merge key":                          "x: &s\n  containers:\n    - name: app\n      image: nginx:1\n" + workload("  name: web\n", "      <<: *s\n"),
		"a kind given by an alias":                             "x: &k Deployment\napiVersion: apps/v1\nkind: *k\nmetadata:\n  name: web\n",
		"a root with a merge key":                              "x: &o\n  kind: Deployment\n<<: *o\napiVersion: apps/v1\n",
		"a key written twice":                                  workload("  name: web\n", containers) + "kind: ConfigMap\n",
		"a list of objects":                                    "apiVersion: v1\nkind: List\nitems:\n  - " + strings.ReplaceAll(workload("  name: web\n", containers), "\n", "\n    "),
		"a list of workloads by its kind":                      "apiVersion: apps/v1\nkind: DeploymentList\nitems:\n  - metadata:\n      name: web\n",
		"a list with an object given by an alias":              "x: &d\n  kind: Deployment\nkind: List\nitems:\n  - *d\n",
		"a list in a list":                                     "kind: List\nitems:\n  - kind: List\n    items:\n      - kind: Pod\n",
		"an init container whose policy is given by an alias":  "x: &p Always\n" + workload("  name: web\n", "      initContainers:\n        - name: proxy\n          restartPolicy: *p\n          image: nginx:1\n"+containers),
		"a name with a blank around it":                        workload("  name: \"web \"\n", containers),
		"a key with a tag of its own":                          workload("  !!binary bmFtZQ==: web\n", containers),
		"a name with a tag of its own":                         workload("  name: !!binary d2Vi\n", containers),
		"a document of a workload that is not YAML to its end": workload("  name: web\n", containers) + "---\nkind: Pod\nother: [\n",
		"a name given in another document":                     "x: &n web\n---\n" + workload("  name: *n\n", containers),
		"a directive":                                          "%TAG !e! tag:example.com,2000:\n---\n" + workload("  name: web\n", containers),
		"a directive after a document":                         workload("  name: web\n", containers) + "...\n%TAG !e! tag:example.com,2000:\n---\na: 1\n",
	} {
		if got := parseManifest([]byte(in)); !got.Unclear || len(got.Objects) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A container without an image is kept without one; an object of
	// another API, a document that is no object and one whose kind is no
	// name are not workloads. An alias where nothing is read changes nothing.
	// An object that writes no name is created under one of the cluster's
	// choosing and is no workload by name.
	got = parseManifest([]byte(workload("  name: web\n  annotations: &l\n    app: web\n  labels: *l\n", "      containers:\n        - name: app\n") +
		"---\napiVersion: example.com/v1\nkind: Deployment\nmetadata:\n  name: other\nspec:\n  template:\n    spec:\n" + containers +
		"---\n- a\n---\nkind:\n  - a\n---\n" + workload("  generateName: web-\n", containers)))
	want = []KubeObject{{Doc: 0, Kind: "Deployment", Name: "web", Containers: []KubeContainer{{Name: "app"}}}}
	if got.Unclear || !reflect.DeepEqual(got.Objects, want) {
		t.Errorf("a container without an image, documents that are no workloads: %+v", got)
	}
	// A document that writes the kind of no workload is not decoded: what it
	// holds, YAML or not, has no say on the workloads of the file.
	want = []KubeObject{{Doc: 0, Kind: "Deployment", Name: "web", Containers: []KubeContainer{{Name: "app", Image: "nginx"}}}}
	for name, other := range map[string]string{
		"not YAML":            "other: [\n",
		"a directive of none": "a: 100%\n",
		"dense":               "x: {" + strings.Repeat("a,", maxFileMarks+1) + "}\n",
		"a list of others":    "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n    metadata:\n      name: settings\n    data:\n      a.yaml: |\n        kind: Deployment\n",
		"a ConfigMap":         "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\ndata:\n  a.json: |\n    {\"kind\": \"Dashboard\"}\n",
	} {
		if got := parseManifest([]byte(workload("  name: web\n", containers) + "---\n" + other)); got.Unclear || !reflect.DeepEqual(got.Objects, want) {
			t.Errorf("a document of no workload, %s: %+v", name, got)
		}
		if got := parseManifest([]byte(other)); got.Unclear || len(got.Objects) != 0 {
			t.Errorf("a file of no workload, %s: %+v", name, got)
		}
	}
	// The kind of a workload is found however it is written after its key.
	for _, kind := range []string{"kind: Deployment", "kind:   'Deployment'", "\"kind\": \"Deployment\"", "{kind: Deployment}", "kind:\n  Deployment", "kind: DeploymentList", "kind: *k", "kind: !!str Deployment", "kind: PodList"} {
		if !workloadKindRE.MatchString(kind) {
			t.Errorf("%q: not taken for the kind of a workload", kind)
		}
	}
	for _, kind := range []string{"kind: List", "kind: ConfigMap", "kind: PodDisruptionBudget", "kind: JobSet", "kind: Service", "mode: Deployment", "kind:\n  - Deployment"} {
		if workloadKindRE.MatchString(kind) {
			t.Errorf("%q: taken for the kind of a workload", kind)
		}
	}
}

// A file that could not be read whole keeps open what it could have a say
// on, and nothing else.
func TestDecideLeavesOpenWhatAnUnreadFileMayHold(t *testing.T) {
	frontend := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	caddy := kubeWorkload("caddy", "caddy", "caddy:2.8-alpine")
	web := kubeWorkload("web", "web", "ghcr.io/acme/site-web:1")

	// A workflow of any repository: no build source, the Compose file stays.
	tr := shop()
	tr["acme/other"] = map[string]string{".github/workflows/big.yml": unread}
	got := decideOne(t, tr, frontend)
	if got.Build != nil || !strings.Contains(got.BuildNote, ".github/workflows/big.yml of acme/other could not be read whole") || got.Deploy == nil {
		t.Errorf("an unread workflow: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	// A file at the place the containers name, in any repository: it may be
	// the file of the project. What it writes of a build matters only for an
	// image that Compose built.
	tr = shop()
	tr["acme/other"] = map[string]string{"deploy/docker-compose.yml": unread}
	got = decideOne(t, tr, frontend)
	if got.Deploy != nil || !strings.Contains(got.DeployNote, "deploy/docker-compose.yml of acme/other") ||
		got.Build == nil {
		t.Errorf("an unread Compose file: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	if got = decideOne(t, tr, onHost(frontend)); got.Deploy != nil || got.Build != nil {
		t.Errorf("an unread Compose file, built on the host: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	// A Compose file elsewhere has no say.
	tr = shop()
	tr["acme/other"] = map[string]string{"deploy/compose.yaml": unread}
	if got = decideOne(t, tr, frontend); got.Deploy == nil || got.Build == nil {
		t.Errorf("an unread file elsewhere: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	// A YAML file of any repository: no manifest, the build source stays.
	tr = site()
	tr["acme/other"] = map[string]string{"crds/bundle.yaml": unread}
	got = decideOne(t, tr, web)
	if got.Deploy != nil || !strings.Contains(got.DeployNote, "crds/bundle.yaml of acme/other could not be read whole") || got.Build == nil {
		t.Errorf("an unread YAML file: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	// A manifest that holds a workload it does not say plainly.
	tr = site()
	tr["acme/site"]["k8s/app/odd.yaml"] = "x: &n caddy\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: *n\nspec: {}\n"
	if got = decideOne(t, tr, caddy); got.Deploy != nil || !strings.Contains(got.DeployNote, "k8s/app/odd.yaml") {
		t.Errorf("an unclear manifest: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
	// A YAML file that is not YAML to its end.
	tr = site()
	tr["acme/other"] = map[string]string{"notes/draft.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: caddy\nother: [\n"}
	if got = decideOne(t, tr, caddy); got.Deploy != nil || !strings.Contains(got.DeployNote, "notes/draft.yaml of acme/other could not be read whole") {
		t.Errorf("a file that is not YAML to its end: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
	// A container of the workload whose image is not written where it stands.
	tr = site()
	tr["acme/site"]["k8s/old/caddy.yaml"] = "x: &i caddy:2\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: caddy\n  namespace: site\nspec:\n  template:\n    spec:\n      containers:\n        - name: caddy\n          image: *i\n"
	if got = decideOne(t, tr, caddy); got.Deploy != nil || !strings.Contains(got.DeployNote, "k8s/old/caddy.yaml of acme/site could not be read whole") {
		t.Errorf("an image by an alias: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
	// A container of the workload that names no image.
	tr = site()
	tr["acme/site"]["k8s/app/caddy.yaml"] = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: caddy\n  namespace: site\nspec:\n  template:\n    spec:\n      containers:\n        - name: caddy\n          image: ${IMAGE}\n"
	if got = decideOne(t, tr, caddy); got.Deploy != nil || !strings.Contains(got.DeployNote, "cannot be read as written") {
		t.Errorf("an image that is no name: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
}

// An init container that keeps running is found like a container.
func TestDecideKubernetesFindsANativeSidecar(t *testing.T) {
	tr := site()
	tr["acme/site"]["k8s/app/web.yaml"] = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      initContainers:\n        - name: proxy\n          restartPolicy: Always\n          image: nginx:1.27\n      containers:\n        - name: web\n          image: ghcr.io/acme/site-web:1\n"
	if got := decideOne(t, tr, kubeWorkload("web", "proxy", "nginx:1.27")); got.Deploy == nil || got.Deploy.Manifest != "k8s/app/web.yaml" {
		t.Errorf("a native sidecar: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
}

// For an image that Compose built, the workflow that pushes its name is no
// build source, also when which file deploys the project is not decided.
func TestDecideComposeBuildOfSeveralCandidates(t *testing.T) {
	workflow := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n"
	compose := func(dir string) string {
		return "name: shop-infra\nservices:\n  web:\n    build: " + dir + "\n    image: ghcr.io/acme/web:1\n"
	}
	w := onHost(composeWorkload("web", "ghcr.io/acme/web:1"))
	tr := tree{
		"acme/app":   {".github/workflows/publish.yml": workflow, "Dockerfile": "FROM scratch\n"},
		"acme/infra": {"docker-compose.yml": compose("./web"), "web/Dockerfile": "FROM scratch\n"},
	}
	got := decideOne(t, tr, w)
	if got.Build != nil || got.Deploy != nil || !strings.Contains(got.BuildNote, "Docker Compose built its image") {
		t.Fatalf("one candidate that disagrees: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	// A second candidate does not bring the build source of the workflow
	// back.
	tr["acme/copy"] = map[string]string{"docker-compose.yml": compose("./other"), "other/Dockerfile": "FROM scratch\n"}
	got = decideOne(t, tr, w)
	if got.Build != nil || got.Deploy != nil || !strings.Contains(got.BuildNote, "Docker Compose built its image") || !strings.Contains(got.DeployNote, "several Compose files") {
		t.Errorf("two candidates that disagree: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
}

// A blob that many paths hold is read and decoded once, and what all the
// files hold together is bounded.
func TestDecideBoundsWhatManyFilesHold(t *testing.T) {
	pods := strings.Repeat("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: site\nspec:\n  containers:\n    - name: c\n      image: nginx:1\n---\n", maxManifestDocs-1)
	files := map[string]string{}
	for i := 0; i < 10; i++ {
		files[fmt.Sprintf("k8s/%d/pods.yaml", i)] = pods
	}
	tr := tree{"acme/site": files}
	w := Workload{Key: "pod/site/p/c", Image: "nginx:1", Kube: &KubeRef{Kind: "Pod", Namespace: "site", Name: "p", Container: "c"}}
	tf := &testFiles{tree: tr}
	got, err := Decide(context.Background(), tf, tr.repositories(), []Workload{w})
	if err != nil || got[0].Deploy != nil || !strings.Contains(got[0].DeployNote, "several manifests") {
		t.Fatalf("many copies: %+v, %v", got, err)
	}
	if len(tf.reads) != 1 {
		t.Errorf("a blob held by ten paths was read %d times", len(tf.reads))
	}
	for i := 10; i <= maxKubeObjects/(maxManifestDocs-1); i++ {
		files[fmt.Sprintf("k8s/%d/pods.yaml", i)] = pods
	}
	got, err = Decide(context.Background(), &testFiles{tree: tr}, tr.repositories(), []Workload{w})
	if err != nil || got[0].Deploy != nil || !strings.Contains(got[0].DeployNote, "could not be read whole") {
		t.Errorf("more workloads than are compared: %+v, %v", got, err)
	}

	var steps strings.Builder
	steps.WriteString("jobs:\n  b:\n    steps:\n")
	for i := 0; i < maxBuilds; i++ {
		fmt.Fprintf(&steps, "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app%d:1\n", i)
	}
	files = map[string]string{"Dockerfile": "FROM scratch\n"}
	for i := 0; i <= maxBuildSteps/maxBuilds; i++ {
		files[fmt.Sprintf(".github/workflows/w%d.yml", i)] = steps.String()
	}
	tr = tree{"acme/app": files}
	got, err = Decide(context.Background(), &testFiles{tree: tr}, tr.repositories(), []Workload{{Key: "container/app", Image: "ghcr.io/acme/app0:1"}})
	if err != nil || got[0].Build != nil || !strings.Contains(got[0].BuildNote, "could not be read whole") {
		t.Errorf("more build steps than are compared: %+v, %v", got, err)
	}
}
