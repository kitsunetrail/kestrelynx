package automap

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What a file refers to by an alias or a merge key is never walked: a file
// that repeats one part many times over is told to be unclear at the first
// place that would need it.
func TestParsersDoNotFollowWhatAFileRepeats(t *testing.T) {
	var many strings.Builder
	// Fewer marks than a decoder is given, so that it is the reader that
	// stops at the merge key and at the alias.
	many.WriteString("x: &many [")
	for i := 0; i < 16384; i++ {
		many.WriteString("{},")
	}
	many.WriteString("]\n" + strings.Repeat("<<: *many\n", 16384))

	var keys strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&keys, "            k%d: v\n", i)
	}
	sidecars := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  initContainers:\n" +
		"        - &c\n            name: setup\n" + keys.String() + strings.Repeat("        - *c\n", 100000) +
		"  containers:\n    - name: app\n      image: nginx:1\n"

	steps := "jobs:\n  b:\n    steps:\n      - &s\n        uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n" +
		strings.Repeat("      - *s\n", 80000)
	if len(steps) > maxWorkflowBytes || len(many.String()) > maxComposeBytes {
		t.Fatal("the files are past the size that is read")
	}

	start := time.Now()
	if m := parseManifest([]byte("kind: Pod\n" + many.String())); !m.Unclear || len(m.Objects) != 0 {
		t.Errorf("a manifest that merges one list many times: unclear %v, %d objects", m.Unclear, len(m.Objects))
	}
	if c, err := parseCompose([]byte(many.String() + "services:\n  web:\n    image: nginx\n")); err != nil || !c.Unclear || len(c.Services) != 0 {
		t.Errorf("a Compose file that merges one list many times: %+v, %v", c, err)
	}
	if m := parseManifest([]byte(sidecars)); !m.Unclear || len(m.Objects) != 0 {
		t.Errorf("a Pod that repeats one init container: unclear %v, %d objects", m.Unclear, len(m.Objects))
	}
	if w, err := parseWorkflow([]byte(steps)); err != nil || !w.Unclear || len(w.Builds) != 0 {
		t.Errorf("a job that repeats one step: unclear %v, %d builds, %v", w.Unclear, len(w.Builds), err)
	}
	if took := time.Since(start); took > 20*raceSlowdown*time.Second {
		t.Errorf("the files took %v to read", took)
	}
}

// A file with a directive is not decoded: a tag prefix it declares would be
// written out again for every node that uses it.
func TestParsersDoNotDecodeAFileWithADirective(t *testing.T) {
	prefix := strings.Repeat("p", 60000)
	var nodes strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&nodes, "k%d: !e!t v\n", i)
	}
	in := []byte("%TAG !e! tag:example.com,2000:" + prefix + "\n---\n" + nodes.String() + "services:\n  web:\n    image: nginx\njobs: {}\n")
	if len(in) > maxWorkflowBytes {
		t.Fatal("the file is past the size that is read")
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if m := parseManifest(append(in, "kind: Pod\n"...)); !m.Unclear {
		t.Errorf("a manifest: %+v", m)
	}
	in = in[:len(in):len(in)]
	if c, err := parseCompose(in); err != nil || !c.Unclear {
		t.Errorf("a Compose file: unclear %v, %v", c.Unclear, err)
	}
	if w, err := parseWorkflow(in); err != nil || !w.Unclear {
		t.Errorf("a workflow: unclear %v, %v", w.Unclear, err)
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20 {
		t.Errorf("the three files took %d MiB to read", used>>20)
	}
	// The mark of a directive is one at the start of a line alone, after a
	// byte order mark or not.
	for name, tc := range map[string]struct {
		in   string
		want bool
	}{
		"a directive at the start":            {"%YAML 1.2\n---\na: 1\n", true},
		"a directive after a byte order mark": {"\xef\xbb\xbf%YAML 1.2\n---\na: 1\n", true},
		"a directive after a document":        {"a: 1\n...\n%YAML 1.2\n---\nb: 1\n", true},
		"a directive after a carriage return": {"a: 1\r%YAML 1.2\n", true},
		"a percent sign inside a line":        {"a: 100%\nb: \"%TAG\"\n", false},
	} {
		if got := directive([]byte(tc.in)); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A place of a workflow that may say what is pushed and cannot be read as
// written makes the whole file unclear: it is not read as if the place held
// nothing.
func TestParseWorkflowIsUnclearWhereItCannotRead(t *testing.T) {
	step := func(tags string) string {
		return "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: " + tags + "\n"
	}
	jobs := "jobs:\n  b:\n    steps:\n"
	for name, in := range map[string]string{
		"tags given by an alias":                    "x: &t ghcr.io/acme/app:1\n" + jobs + step("*t"),
		"tags that are a list":                      jobs + step("[ghcr.io/acme/app:1]"),
		"an expression that does not end":           jobs + step(`"ghcr.io/${{ github.repository"`),
		"env that is no mapping":                    "env: [a]\n" + jobs + step("ghcr.io/acme/app:1"),
		"env given by an alias":                     "x: &e\n  N: ghcr.io/acme/app\nenv: *e\n" + jobs + step("${{ env.N }}:1"),
		"with given by an alias":                    "x: &w\n  push: true\n  tags: ghcr.io/acme/app:1\n" + jobs + "      - uses: docker/build-push-action@v6\n        with: *w\n",
		"with that has a merge key":                 "x: &w\n  tags: ghcr.io/acme/app:1\n" + jobs + "      - uses: docker/build-push-action@v6\n        with:\n          <<: *w\n          push: true\n",
		"a step given by an alias":                  "x: &s\n  uses: docker/build-push-action@v6\n" + jobs + "      - *s\n",
		"a step that is no mapping":                 jobs + "      - docker/build-push-action@v6\n",
		"steps given by an alias":                   "x: &s []\njobs:\n  b:\n    steps: *s\n",
		"a job given by an alias":                   "x: &j\n  steps: []\njobs:\n  b: *j\n",
		"jobs with a merge key":                     "x: &j\n  b:\n    steps: []\njobs:\n  <<: *j\n",
		"uses given by an alias":                    "x: &u docker/build-push-action@v6\n" + jobs + "      - uses: *u\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n",
		"push given by an alias":                    "x: &p true\n" + jobs + "      - uses: docker/build-push-action@v6\n        with:\n          push: *p\n          tags: ghcr.io/acme/app:1\n",
		"a metadata id given by an alias":           "x: &i meta\n" + jobs + "      - id: *i\n        uses: docker/metadata-action@v5\n        with:\n          images: ghcr.io/acme/app\n",
		"metadata images that are a list":           jobs + "      - id: m\n        uses: docker/metadata-action@v5\n        with:\n          images: [ghcr.io/acme/app]\n",
		"two metadata steps of one id":              jobs + strings.Repeat("      - id: m\n        uses: docker/metadata-action@v5\n        with:\n          images: ghcr.io/acme/app\n", 2),
		"a key of the root written twice":           jobs + step("ghcr.io/acme/app:1") + "jobs: {}\n",
		"a root with a merge key":                   "x: &r\n  jobs: {}\n<<: *r\n",
		"a root that is a list":                     "- a\n",
		"a second document":                         jobs + step("ghcr.io/acme/app:1") + "---\n" + jobs + step("ghcr.io/acme/other:1"),
		"push with an expression that does not end": jobs + "      - uses: docker/build-push-action@v6\n        with:\n          push: \"${{ github.event_name != 'pull_request'\"\n          tags: ghcr.io/acme/app:1\n",
		"outputs given by an alias":                 "x: &o type=registry\n" + jobs + "      - uses: docker/build-push-action@v6\n        with:\n          outputs: *o\n          tags: ghcr.io/acme/app:1\n",
		"a key of with that has a tag of its own":   jobs + "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          !!binary dGFncw==: ghcr.io/acme/app:1\n",
		"tags with a tag of their own":              jobs + "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: !!binary Z2hjci5pby9hY21lL2FwcDox\n",
		"a file that is not YAML to its end":        jobs + step("ghcr.io/acme/app:1") + "x: [b\n",
		"a file that is not YAML":                   "a: [b\n",
		"a directive":                               "%YAML 1.2\n---\n" + jobs + step("ghcr.io/acme/app:1"),
	} {
		w, err := parseWorkflow([]byte(in))
		if raw, _ := ParseWorkflow([]byte(in)); err != nil || !w.Unclear || string(raw) != `{"unclear":true}` {
			t.Errorf("%s: kept %s, %v", name, raw, err)
		}
	}
	// A value of env that is not written as a text leaves that variable
	// unknown, and the one of the file is not taken for it.
	for name, in := range map[string]string{
		"an env value given by an alias":            "x: &t ghcr.io/acme/app\nenv:\n  N: *t\n" + jobs + step("${{ env.N }}:1"),
		"a step env that hides the one of the file": "env:\n  IMAGE: ghcr.io/acme/api\n" + jobs + "      - uses: docker/build-push-action@v6\n        env:\n          IMAGE: [a]\n        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n",
	} {
		if raw, err := ParseWorkflow([]byte(in)); err != nil || string(raw) != `{"builds":[{"any":true,"context":"."}]}` {
			t.Errorf("%s: kept %s, %v", name, raw, err)
		}
	}
	// Elsewhere an alias changes nothing, and an expression that is not
	// evaluated takes its own name away and no other.
	for name, in := range map[string]string{
		"an alias in a step that builds nothing": "x: &r make test\n" + jobs + "      - run: *r\n" + step("ghcr.io/acme/app:1"),
		"an alias in with of another action":     "x: &k key\n" + jobs + "      - uses: actions/cache@v4\n        with:\n          key: *k\n" + step("ghcr.io/acme/app:1"),
		"a name that is not evaluated beside it": jobs + step("ghcr.io/acme/app:1,${{ matrix.image }}:1"),
	} {
		w, err := parseWorkflow([]byte(in))
		if err != nil || w.Unclear || len(w.Builds) != 1 || len(w.Builds[0].Images) != 1 || w.Builds[0].Images[0] != "ghcr.io/acme/app" {
			t.Errorf("%s: %+v, %v", name, w, err)
		}
	}
}

// A workflow that is cut short by a bound keeps every build source open: the
// repository of another workflow that pushes the name is not taken for the
// only one.
func TestDecideDoesNotChooseBesideAWorkflowItCouldNotWorkOut(t *testing.T) {
	var images strings.Builder
	for i := 0; i < 24; i++ {
		fmt.Fprintf(&images, "            ghcr.io/acme/%s%d\n", strings.Repeat("n", 180), i)
	}
	direct := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n"
	for name, other := range map[string]string{
		"metadata images past the bound": "jobs:\n  b:\n    steps:\n      - id: meta\n        uses: docker/metadata-action@v5\n        with:\n          images: |\n" + images.String() + "            ghcr.io/acme/web\n" +
			"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ steps.meta.outputs.tags }}\n",
		"an expression that does not end": "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: \"ghcr.io/${{ github.repository\"\n",
		"tags given by an alias":          "x: &t ghcr.io/acme/web:1\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: *t\n",
		"a file whose content is not had": unread,
	} {
		tr := tree{
			"acme/web":   {".github/workflows/publish.yml": other, "Dockerfile": "FROM node:22\n"},
			"acme/other": {".github/workflows/publish.yml": direct, "Dockerfile": "FROM node:22\n"},
		}
		got := decideOne(t, tr, Workload{Key: "container/web", Image: "ghcr.io/acme/web:1"})
		if got.Build != nil || !strings.Contains(got.BuildNote, ".github/workflows/publish.yml of acme/web could not be read whole") {
			t.Errorf("%s: build %+v (%s)", name, got.Build, got.BuildNote)
		}
	}
}

// A Compose file at the place the containers name whose service cannot be
// read as written may be the file of the project: another file is not taken
// in its stead, and the build source stays open with it.
func TestDecideComposeDoesNotChooseBesideAServiceItCannotRead(t *testing.T) {
	frontend := composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")
	prod := func(w *Workload) {
		w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/srv/shop-infra/docker-compose.prod.yml")
	}
	for name, tc := range map[string]struct {
		edit func(tr tree)
		w    func(w *Workload)
		note string
	}{
		"an image given by an alias, in another repository": {
			edit: func(tr tree) {
				tr["acme/other"] = map[string]string{"docker-compose.yml": "x-image: &i ghcr.io/acme/shop-frontend:latest\nservices:\n  frontend:\n    image: *i\n"}
			},
			note: "the service in docker-compose.yml of acme/other",
		},
		"an image with a variable in its name, in another repository": {
			edit: func(tr tree) {
				tr["acme/other"] = map[string]string{"docker-compose.yml": "services:\n  frontend:\n    image: ${REGISTRY}/shop-frontend:latest\n"}
			},
			note: "the service in docker-compose.yml of acme/other",
		},
		"an image with a variable in its name and a build, in another repository": {
			edit: func(tr tree) {
				tr["acme/other"] = map[string]string{"docker-compose.yml": "services:\n  frontend:\n    image: ${IMAGE}\n    build: .\n", "Dockerfile": "FROM scratch\n"}
			},
			note: "the service in docker-compose.yml of acme/other",
		},
		"a build that is not from files named as they are, in another repository": {
			edit: func(tr tree) {
				tr["acme/other"] = map[string]string{"docker-compose.yml": "services:\n  frontend:\n    image: ghcr.io/acme/shop-frontend:latest\n    build: https://user:pw@example.com/repo.git\n"}
			},
			note: "several Compose files of the installed repositories",
		},
		"a second file of the project that merges the service": {
			edit: func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.prod.yml"] = "x-image: &image\n  image: nginx:1.27\nx-web: &web\n  <<: *image\nservices:\n  frontend:\n    <<: *web\n"
			},
			w: prod, note: "the service in docker-compose.prod.yml of acme/shop-infra",
		},
		"a second file of the project that extends the service": {
			edit: func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.prod.yml"] = "services:\n  frontend:\n    extends:\n      file: common.yml\n      service: base\n"
			},
			w: prod, note: "the service in docker-compose.prod.yml of acme/shop-infra",
		},
		"a second file of the project that takes in another": {
			edit: func(tr tree) {
				tr["acme/shop-infra"]["docker-compose.prod.yml"] = "include:\n  - more.yml\nservices:\n  search:\n    restart: always\n"
			},
			w: prod, note: "the file docker-compose.prod.yml of acme/shop-infra, which has the name of a file its containers name, could not be read whole",
		},
		"a second file of the project outside its directory": {
			w:    func(w *Workload) { w.Compose.ConfigFiles = append(w.Compose.ConfigFiles, "/etc/common.yml") },
			note: "outside the project's directory",
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr := shop()
			if tc.edit != nil {
				tc.edit(tr)
			}
			w := frontend
			ref := *w.Compose
			w.Compose = &ref
			if tc.w != nil {
				tc.w(&w)
			}
			got := decideOne(t, tr, w)
			if got.Deploy != nil || !strings.Contains(got.DeployNote, tc.note) {
				t.Errorf("deploy %+v (%s), want none and a note with %q", got.Deploy, got.DeployNote, tc.note)
			}
			if got.Build == nil {
				t.Errorf("no build (%s): the image was not built from the file", got.BuildNote)
			}
			if got := decideOne(t, tr, onHost(w)); got.Deploy != nil || got.Build != nil {
				t.Errorf("built on the host: deploy %+v, build %+v, want none", got.Deploy, got.Build)
			}
		})
	}
}

// A Compose service that is built stands for a Dockerfile of its repository.
// It is not taken while a workflow may build the image from elsewhere and
// that could not be settled.
func TestDecideComposeBuildWaitsForTheWorkflows(t *testing.T) {
	search := onHost(composeWorkload("search", "ghcr.io/acme/search:1"))
	pushes := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/search:1\n"
	built := func() tree {
		tr := shop()
		tr["acme/shop-infra"]["docker-compose.yml"] = "services:\n  search:\n    image: ghcr.io/acme/search:1\n    build: ./search\n"
		return tr
	}
	// No workflow pushes the name: the Compose file is taken.
	if got := decideOne(t, built(), search); got.Deploy == nil || got.Build != nil {
		t.Fatalf("without a workflow: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
	for name, edit := range map[string]func(tr tree){
		"a workflow that could not be read": func(tr tree) {
			tr["acme/other"] = map[string]string{".github/workflows/publish.yml": unread}
		},
		"workflows of two repositories push the name": func(tr tree) {
			tr["acme/a"] = map[string]string{".github/workflows/publish.yml": pushes, "Dockerfile": "FROM scratch\n"}
			tr["acme/b"] = map[string]string{".github/workflows/publish.yml": pushes, "Dockerfile": "FROM scratch\n"}
		},
		"a workflow pushes the name from a Dockerfile that is not there": func(tr tree) {
			tr["acme/a"] = map[string]string{".github/workflows/publish.yml": pushes}
		},
		"a workflow pushes the name from a place that cannot be read": func(tr tree) {
			tr["acme/a"] = map[string]string{".github/workflows/publish.yml": strings.Replace(pushes, "push: true", "push: true\n          context: ${{ matrix.dir }}", 1), "Dockerfile": "FROM scratch\n"}
		},
	} {
		tr := built()
		edit(tr)
		got := decideOne(t, tr, search)
		if got.Build != nil || got.Deploy != nil || !strings.Contains(got.DeployNote, "whether a workflow builds its image from elsewhere could not be told") {
			t.Errorf("%s: build %+v (%s), deploy %+v (%s)", name, got.Build, got.BuildNote, got.Deploy, got.DeployNote)
		}
	}
	// A service that only names its image is not built from the repository
	// of the Compose file: the workflows have no say on it.
	tr := shop()
	tr["acme/other"] = map[string]string{".github/workflows/publish.yml": unread}
	if got := decideOne(t, tr, composeWorkload("frontend", "ghcr.io/acme/shop-frontend:latest")); got.Deploy == nil || got.Build != nil {
		t.Errorf("a service with an image alone: build %+v (%s), deploy %+v (%s)", got.Build, got.BuildNote, got.Deploy, got.DeployNote)
	}
}

// A kustomization is not read: what it would add to a manifest is not taken
// from it, and whatever it holds changes no decision.
func TestDecideKubernetesDoesNotReadKustomizations(t *testing.T) {
	web := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.27\n"
	staging := Workload{Key: "deployment/staging/web/app", Image: "nginx:1.27", Kube: &KubeRef{Kind: "Deployment", Namespace: "staging", Name: "web", Container: "app"}}
	for name, kustomization := range map[string]string{
		"one that gives the namespace":       "namespace: staging\nresources:\n  - web.yaml\n",
		"one that gives another namespace":   "namespace: prod\nresources:\n  - web.yaml\n",
		"one that cannot be read as written": "x: &r [web.yaml]\nresources: *r\n",
		"one with entries elsewhere":         "resources:\n  - https://github.com/acme/else//deploy?ref=v1\n  - ../other\n",
	} {
		tr := tree{"acme/site": {"base/web.yaml": web, "base/kustomization.yaml": kustomization, "prod/kustomization.yaml": "namespace: prod\nresources:\n  - ../base\n"}}
		if got := decideOne(t, tr, staging); got.Deploy == nil || got.Deploy.Manifest != "base/web.yaml" {
			t.Errorf("%s: deploy %+v (%s)", name, got.Deploy, got.DeployNote)
		}
		if got := decideOne(t, tr, elsewhere(staging)); got.Deploy != nil || !strings.Contains(got.DeployNote, "not known to be the only one") {
			t.Errorf("%s, the workload not the only one: deploy %+v (%s)", name, got.Deploy, got.DeployNote)
		}
	}
}

// A file with the name of a kustomization may hold a workload, and is read
// for one like every other YAML file.
func TestDecideKubernetesReadsAKustomizationFileForObjects(t *testing.T) {
	web := "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.27\n"
	prod := Workload{Key: "deployment/prod/web/app", Image: "nginx:1.27", Kube: &KubeRef{Kind: "Deployment", Namespace: "prod", Name: "web", Container: "app"}}
	tr := tree{"acme/a": {"deep/kustomization.yaml": web}, "acme/b": {"web.yaml": web}}
	if got := decideOne(t, tr, prod); got.Deploy != nil || !strings.Contains(got.DeployNote, "several manifests") {
		t.Errorf("a workload in a file named kustomization.yaml: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
	tr["acme/a"]["deep/kustomization.yaml"] = unread
	if got := decideOne(t, tr, prod); got.Deploy != nil || !strings.Contains(got.DeployNote, "deep/kustomization.yaml of acme/a could not be read whole") {
		t.Errorf("an unread file named kustomization.yaml: deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
}

// The work of a decision grows with the files, not with their product: many
// objects are decided in the time their number takes, and a decision that
// runs out of time decides nothing.
func TestDecideKubernetesManyObjects(t *testing.T) {
	var docs strings.Builder
	for i := 0; i < maxManifestDocs; i++ {
		docs.WriteString("apiVersion: v1\nkind: Pod\nmetadata: {name: web, namespace: staging}\nspec:\n  containers: [{name: app, image: nginx:1.27}]\n---\n")
	}
	files := map[string]string{}
	for i := 0; i < 150; i++ {
		files[fmt.Sprintf("m%d/pods.yaml", i)] = docs.String()
	}
	tr := tree{"acme/site": files}
	pod := func(namespace string) Workload {
		return Workload{Key: "pod/" + namespace + "/web/app", Image: "nginx:1.27", Kube: &KubeRef{Kind: "Pod", Namespace: namespace, Name: "web", Container: "app"}}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	got, err := Decide(ctx, &testFiles{tree: tr}, tr.repositories(), []Workload{pod("prod"), pod("staging")})
	if err != nil || len(got) != 2 || got[0].Deploy != nil || !strings.Contains(got[0].DeployNote, "no manifest") || got[1].Deploy != nil || !strings.Contains(got[1].DeployNote, "several manifests") {
		t.Fatalf("decisions %+v, %v", got, err)
	}

	done, stop := context.WithCancel(context.Background())
	stop()
	if _, err := Decide(done, &testFiles{tree: tr}, tr.repositories(), []Workload{pod("prod")}); err == nil {
		t.Error("a decision whose time is over decided something")
	}
}

// The name of a reference with an expression that is not evaluated is known
// only when what is written before the expression already ends it.
func TestNameOf(t *testing.T) {
	x := opaque
	for ref, want := range map[string]struct {
		name, tail string
		kind       int
	}{
		"ghcr.io/acme/app:1": {"ghcr.io/acme/app", "", nameWhole},
		// What follows the name has to be written as a tag and a digest are.
		"token@example.com/acme/app:" + x: {"", "", nameNone},
		"ghcr.io/acme/app:" + x + "/more": {"", "", nameNone},
		"ghcr.io/acme/app..x:" + x:        {"", "", nameNone},
		"host_name.example.com/app:" + x:  {"", "", nameNone},
		"ghcr.io/acme/app:" + x:           {"ghcr.io/acme/app", "", nameWhole},
		"ghcr.io/acme/app:v" + x + "-a":   {"ghcr.io/acme/app", "", nameWhole},
		// An @ ends the name, and what follows it has to be written as a
		// digest is.
		"acme/app@" + x:                {"acme/app", "", nameWhole},
		"token@" + x + "/acme/app:1":   {"", "", nameNone},
		"app@" + x:                     {"app", "", nameWhole},
		"acme/app@sha256:" + x:         {"acme/app", "", nameWhole},
		"ghcr.io/acme/app" + x:         {"", "", nameUnknown},
		"ghcr.io/acme/" + x:            {"", "", nameUnknown},
		"ghcr.io/acme/" + x + ":1":     {"", "", nameUnknown},
		"ghcr.io/acme/" + x + "-app:1": {"", "", nameUnknown},
		// A tag or a digest that is not written as one is read.
		"ghcr.io/acme/app:" + x + "@sha256:5000":                             {"", "", nameNone},
		"ghcr.io/acme/app:" + x + "@sha256:" + strings.Repeat("a", 64):       {"ghcr.io/acme/app", "", nameWhole},
		"ghcr.io/acme/app@sha256:abc" + x:                                    {"", "", nameNone},
		"ghcr.io/acme/app@" + x + ".example.com":                             {"", "", nameNone},
		"ghcr.io/acme/app@" + x + "cafe":                                     {"", "", nameNone},
		"ghcr.io/acme/app:-" + x:                                             {"", "", nameNone},
		"ghcr.io/acme/app:" + strings.Repeat("a", maxTagBytes+1) + x:         {"", "", nameNone},
		"ghcr.io/acme/app:" + strings.Repeat("a", maxTagBytes) + x + "@" + x: {"ghcr.io/acme/app", "", nameWhole},
		// The name of owner and repository holds a slash, so a colon after
		// it is the one of a tag.
		holdRepository + ":" + x: {holdRepository, "", nameWhole},
		holdOwner + ":" + x:      {"", "", nameUnknown},
		// A colon before any slash may be the one of a port.
		"app:" + x:            {"", "", nameUnknown},
		"registry:" + x:       {"", "", nameUnknown},
		"localhost:5000/" + x: {"", "", nameUnknown},
		// How the name ends, from the text after the expression.
		x + "/acme/app:1":                     {"", "/acme/app", nameEnd},
		x + "/acme/App":                       {"", "/acme/app", nameEnd},
		x + "/acme/app:" + x:                  {"", "/acme/app", nameEnd},
		x + "/acme/app@" + x:                  {"", "/acme/app", nameEnd},
		x + "/acme/app@sha256:" + x:           {"", "/acme/app", nameEnd},
		x + "/acme/app@sha256:5000":           {"", "", nameUnknown},
		x + "/acme/app:" + x + "@example.com": {"", "", nameUnknown},
		x + "/acme/app:" + x + "@sha256:5000": {"", "", nameUnknown},
		x + "/acme/app:" + x + "@" + x:        {"", "/acme/app", nameEnd},
		x + "/acme/app:bad!tag":               {"", "", nameUnknown},
		x + "/acme/app:" + holdName + "-" + x: {"", "/acme/app", nameEnd},
		// The name of an owner is no digit of a digest.
		"acme/app:1@sha256:" + strings.Repeat("a", 63) + holdOwner:    {"", "", nameNone},
		x + "/acme/app@sha256:" + strings.Repeat("a", 63) + holdOwner: {"", "", nameUnknown},
		x + "/acme/app@example.com":                                   {"", "", nameUnknown},
		x + "/acme/app@sha256:" + strings.Repeat("a", 64):             {"", "/acme/app", nameEnd},
		x + ":5000/acme/app":                                          {"", "/acme/app", nameEnd},
		x + ".example.com/acme/app:1":                                 {"", "/acme/app", nameEnd},
		x + "more/app:1":                                              {"", "/app", nameEnd},
		"ghcr.io/" + x + "/app:1":                                     {"", "/app", nameEnd},
		"ghcr.io/" + x + "/app:" + x:                                  {"", "/app", nameEnd},
		x + "/acme/" + x:                                              {"", "", nameUnknown},
		x + "/acme/" + x + "/app":                                     {"", "", nameUnknown},
		x + "/acme/app" + x:                                           {"", "", nameUnknown},
		x + "/acme/a b":                                               {"", "", nameUnknown},
		x + "/" + strings.Repeat("a", 600):                            {"", "", nameUnknown},
		"not a name":                                                  {"", "", nameNone},
		"ghcr.io/acme/a b:" + x:                                       {"", "", nameNone},
		"":                                                            {"", "", nameNone},
	} {
		if name, tail, kind := nameOf(ref); name != want.name || tail != want.tail || kind != want.kind {
			t.Errorf("%q: name %q, tail %q, kind %d; want %+v", ref, name, tail, kind, want)
		}
	}
}

// What is kept of a file holds nothing a file may hide a secret in: an
// address with a password, a target or a path that is none.
func TestParsersKeepNoAddressOrTextOfTheirOwn(t *testing.T) {
	compose := "services:\n  a:\n    image: ghcr.io/acme/a:1\n    build: https://user:hunter2@example.com/repo.git\n" +
		"  b:\n    build:\n      context: .\n      dockerfile: https://user:hunter2@example.com/Dockerfile\n" +
		"  c:\n    build:\n      context: .\n      target: hunter2 stage\n" +
		"  d:\n    image: https://user:hunter2@example.com/d\n"
	raw, err := ParseCompose([]byte(compose))
	if err != nil || strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "example.com") {
		t.Errorf("a Compose file: kept %s, %v", raw, err)
	}
	workflow := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/a:1\n          context: https://user:hunter2@example.com/repo.git\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/b:1\n          target: 1hunter2\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: https://user:hunter2@example.com/c\n" +
		"  c:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: https://user:hunter2@example.com/repo.git\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/d:1\n"
	raw, err = ParseWorkflow([]byte(workflow))
	if err != nil || strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "example.com") {
		t.Errorf("a workflow: kept %s, %v", raw, err)
	}
	manifest := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  annotations:\n    note: hunter2\nspec:\n  containers:\n    - name: app\n      image: nginx:1\n      env:\n        - name: PASSWORD\n          value: hunter2\n"
	raw, err = ParseManifest([]byte(manifest))
	if err != nil || strings.Contains(string(raw), "hunter2") {
		t.Errorf("a manifest: kept %s, %v", raw, err)
	}
}

// A workflow is read as the runner gives it to the action: the inputs by
// their names whatever their case, env by the name as it is written, and not
// from the file where a step of the job may have set it.
func TestParseWorkflowReadsInputsAndEnvAsTheRunnerDoes(t *testing.T) {
	jobs := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n"
	build := "      - uses: docker/build-push-action@v6\n"
	for name, tc := range map[string]struct {
		in   string
		want string
	}{
		"inputs in capitals": {
			jobs + build + "        with:\n          PUSH: true\n          TAGS: ghcr.io/acme/web:1\n          FILE: docker/prod.Dockerfile\n          Context: app\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"context":"app","file":"docker/prod.Dockerfile"}]}`,
		},
		"an input written twice in different case": {
			jobs + build + "        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n          file: a/Dockerfile\n          FILE: b/Dockerfile\n",
			`{"unclear":true}`,
		},
		"a checkout of another repository with the input in capitals": {
			jobs + "      - uses: actions/checkout@v4\n        with:\n          Repository: acme/else\n" + build + "        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"checkout"}]}`,
		},
		"a checkout into a directory": {
			jobs + "      - uses: actions/checkout@v4\n        with:\n          path: app\n" + build + "        with:\n          context: ./app\n          push: true\n          tags: ghcr.io/acme/web:1\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"checkout"}]}`,
		},
		"a checkout into the workspace, written out": {
			jobs + "      - uses: actions/checkout@v4\n        with:\n          path: ./\n" + build + "        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"context":"."}]}`,
		},
		"env of the step in another case than the one of the file": {
			"env:\n  IMAGE: ghcr.io/acme/web\n" + jobs + build + "        env:\n          image: ghcr.io/acme/other\n        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n",
			`{"builds":[{"any":true,"context":"."}]}`,
		},
		"env asked for in another case than it is written": {
			"env:\n  Image: ghcr.io/acme/web\n" + jobs + build + "        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n",
			`{"builds":[{"any":true,"context":"."}]}`,
		},
		"env of the file where a step of the job may set it": {
			"env:\n  IMAGE: ghcr.io/acme/web\n" + jobs + "      - run: echo \"IMAGE=ghcr.io/acme/other\" >> \"$GITHUB_ENV\"\n" + build + "        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n",
			`{"builds":[{"any":true,"context":"."}]}`,
		},
		"env of the file where a step that is not read runs commands": {
			"x: &r echo\nenv:\n  IMAGE: ghcr.io/acme/web\n" + jobs + "      - run: *r\n" + build + "        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n",
			`{"builds":[{"any":true,"context":"."}]}`,
		},
		"env of the step itself where a step of the job may set it": {
			jobs + "      - run: echo \"IMAGE=ghcr.io/acme/other\" >> \"$GITHUB_ENV\"\n" + build + "        env:\n          IMAGE: ghcr.io/acme/web\n        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"context":"."}]}`,
		},
		"outputs that are one expression": {
			"env:\n  EXPORT: type=registry\n" + jobs + build + "        with:\n          outputs: ${{ env.EXPORT }}\n          tags: ghcr.io/acme/web:1\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"any":true,"context":"."}]}`,
		},
		"an output with an expression after its type": {
			jobs + build + "        with:\n          outputs: type=oci,dest=${{ runner.temp }}/image.tar\n          tags: ghcr.io/acme/web:1\n",
			`{}`,
		},
		"text after an expression that may belong to a tag": {
			jobs + build + "        with:\n          push: true\n          tags: ${{ vars.TAGGED }}-prod\n",
			`{"builds":[{"any":true,"context":"."}]}`,
		},
		"a path with a control character": {
			jobs + build + "        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n          file: \"private\\u0080value\"\n",
			`{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"file"}]}`,
		},
	} {
		if raw, err := ParseWorkflow([]byte(tc.in)); err != nil || withoutTags(raw) != tc.want {
			t.Errorf("%s: kept %s, %v\nwant %s", name, raw, err, tc.want)
		}
	}

	// More names than are kept of a step, whichever input gives them.
	var outputs, images strings.Builder
	for i := 0; i <= maxImages; i++ {
		fmt.Fprintf(&outputs, "            type=registry,name=ghcr.io/acme/image-%d\n", i)
		fmt.Fprintf(&images, "            ghcr.io/acme/image-%d\n", i)
	}
	meta := func(id string) string {
		return "      - id: " + id + "\n        uses: docker/metadata-action@v5\n        with:\n          images: |\n" + strings.Replace(images.String(), "image-0\n", "image-"+id+"\n", 1)
	}
	half := strings.Join(strings.SplitAfter(images.String(), "\n")[:maxImages/2+1], "")
	for name, in := range map[string]string{
		"outputs":                  jobs + build + "        with:\n          outputs: |\n" + outputs.String(),
		"the images of a metadata": jobs + meta("m") + build + "        with:\n          push: true\n          tags: ${{ steps.m.outputs.tags }}\n",
		"two metadata steps together": jobs +
			"      - id: a\n        uses: docker/metadata-action@v5\n        with:\n          images: |\n" + half +
			"      - id: b\n        uses: docker/metadata-action@v5\n        with:\n          images: |\n" + strings.ReplaceAll(half, "image-", "other-") +
			build + "        with:\n          push: true\n          tags: |\n            ${{ steps.a.outputs.tags }}\n            ${{ steps.b.outputs.tags }}\n",
	} {
		if raw, err := ParseWorkflow([]byte(in)); err != nil || string(raw) != `{"unclear":true}` {
			t.Errorf("more names than are kept from %s: kept %d bytes, %v", name, len(raw), err)
		}
	}
}

// What is kept as an image name is written as one: an address is none.
func TestParsersKeepNoAddressAsAnImageName(t *testing.T) {
	for _, ref := range []string{
		"https://ghp_EXAMPLE@example.com/acme/web",
		"https://example.com/acme/web",
		"user:hunter2@example.com/acme/web",
		"ghcr.io//acme/web",
		"ghcr.io/acme/web:",
		"ghcr.io/acme/web:a b",
		"ghcr.io/acme/web@sha256:abc",
		"ghcr.io:port/acme/web",
		"-acme/web",
		"ghcr.io/acme/web..prod:1",
		"registry_bad.example.com/acme/web:1",
		"a.b-c_d/e__f:latest",
		"ghp_EXAMPLE@example.com/acme/web:${TAG:-latest}",
		"ghp_EXAMPLE@${REGISTRY}/acme/web:latest",
		"ghcr.io/acme/web:1/extra",
	} {
		if name, ok := imageName(ref); ok {
			t.Errorf("%q: taken for the name %q", ref, name)
		}
		compose, _ := ParseCompose([]byte("services:\n  web:\n    image: " + ref + "\n"))
		workflow, _ := ParseWorkflow([]byte("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: \"" + ref + "\"\n"))
		manifest, _ := ParseManifest([]byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: app\n      image: \"" + ref + "\"\n"))
		for kind, raw := range map[string]string{"Compose": string(compose), "workflow": string(workflow), "manifest": string(manifest)} {
			if strings.Contains(raw, "ghp_") || strings.Contains(raw, "https") || strings.Contains(raw, "user") || strings.Contains(raw, "example.com") || strings.Contains(raw, "..") || strings.Contains(raw, "c_d") || strings.Contains(raw, "extra") {
				t.Errorf("%q in a %s file: kept %s", ref, kind, raw)
			}
		}
	}
	for ref, want := range map[string]string{
		"ghcr.io/acme/web:1.2-rc_3": "ghcr.io/acme/web",
		"localhost:5000/web":        "localhost:5000/web",
		"Acme/Web":                  "acme/web",
		"web@sha256:" + strings.Repeat("0123456789abcdef", 4): "web",
		"registry.example.com:5000/a-b_c/e__f.g:latest":       "registry.example.com:5000/a-b_c/e__f.g",
	} {
		if name, ok := imageName(ref); !ok || name != want {
			t.Errorf("%q: %q, %v", ref, name, ok)
		}
	}
}

// A file that is not UTF-8 is not decoded, and a line starts after every
// character the decoder ends one at.
func TestDirectiveInEveryEncodingAndAfterEveryLineEnd(t *testing.T) {
	utf16 := func(s string, bigEndian bool) []byte {
		out := []byte{0xff, 0xfe}
		if bigEndian {
			out = []byte{0xfe, 0xff}
		}
		for _, r := range s {
			if bigEndian {
				out = append(out, 0, byte(r))
			} else {
				out = append(out, byte(r), 0)
			}
		}
		return out
	}
	tagged := "%TAG !e! tag:example.com,2000:sample/\n---\na: !e!t value\nkind: Pod\n"
	for name, in := range map[string][]byte{
		"UTF-16, little end first":       utf16(tagged, false),
		"UTF-16, big end first":          utf16(tagged, true),
		"after a next line character":    []byte("a: 1\u0085" + tagged),
		"after a line separator":         []byte("a: 1\u2028" + tagged),
		"after a paragraph separator":    []byte("a: 1\u2029" + tagged),
		"after a byte order mark inside": []byte("a: 1\n\ufeff" + tagged),
		"after two byte order marks":     []byte("\ufeff\ufeff" + tagged),
		"bytes that are no text":         {0x80, 0x81},
	} {
		if !directive(in) {
			t.Errorf("%s: decoded", name)
		}
		if m := parseManifest(in); !m.Unclear {
			t.Errorf("%s: a manifest %+v", name, m)
		}
	}
}

// Files of one content at many places are bounded by the names they give
// together.
func TestDecideBoundsTheNamesOfAllBuildSteps(t *testing.T) {
	var steps strings.Builder
	steps.WriteString("jobs:\n  b:\n    steps:\n")
	for i := 0; i < maxBuilds; i++ {
		steps.WriteString("      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: |\n")
		for j := 0; j < maxImages; j++ {
			fmt.Fprintf(&steps, "            ghcr.io/acme/image-%d-%d:1\n", i, j)
		}
	}
	files := map[string]string{"Dockerfile": "FROM scratch\n", ".github/workflows/web.yml": "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n"}
	web := Workload{Key: "container/web", Image: "ghcr.io/acme/web:1"}
	tr := tree{"acme/web": files}
	if got := decideOne(t, tr, web); got.Build == nil {
		t.Fatalf("the workflow alone: %+v (%s)", got.Build, got.BuildNote)
	}
	for i := 0; i <= maxBuildNames/(maxBuilds*maxImages); i++ {
		files[fmt.Sprintf(".github/workflows/many-%d.yml", i)] = steps.String()
	}
	if got := decideOne(t, tr, web); got.Build != nil || !strings.Contains(got.BuildNote, "could not be read whole") {
		t.Errorf("more names than are kept: build %+v (%s)", got.Build, got.BuildNote)
	}
}

// A file named Kustomization is YAML without the extension, and an object in
// it is counted like any other.
func TestDecideKubernetesReadsAFileNamedKustomization(t *testing.T) {
	web := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  namespace: prod\nspec:\n  containers:\n    - name: app\n      image: nginx:1.27\n"
	prod := Workload{Key: "pod/prod/web/app", Image: "nginx:1.27", Kube: &KubeRef{Kind: "Pod", Namespace: "prod", Name: "web", Container: "app"}}
	tr := tree{"acme/a": {"deploy/objects/Kustomization": web}, "acme/b": {"web.yaml": web}}
	if got := decideOne(t, tr, prod); got.Deploy != nil || !strings.Contains(got.DeployNote, "several manifests") {
		t.Errorf("deploy %+v (%s)", got.Deploy, got.DeployNote)
	}
}

// A file is decoded only while the characters that make its nodes are fewer
// than a bound, whatever the file is read as. The dense part stands where no
// reader looks, so that it is the bound that tells. A manifest file is decoded
// part by part, each under the bound by itself.
func TestParsersDecodeNoFileOfMoreNodesThanAreHeld(t *testing.T) {
	dense := func(marks int) string { return "x: {" + strings.Repeat("a,", marks) + "}\n" }
	pod := func(name string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: " + name + "\nspec:\n  containers:\n    - name: app\n      image: nginx:1.27\n"
	}
	workflow := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n"
	compose := "services:\n  web:\n    image: nginx\n"
	for name, tc := range map[string]struct {
		marks   int
		unclear bool
	}{"below the bound": {maxFileMarks - 100, false}, "over the bound": {maxFileMarks + 1, true}} {
		if m := parseManifest([]byte(pod("web") + dense(tc.marks))); m.Unclear != tc.unclear || (!tc.unclear && len(m.Objects) != 1) {
			t.Errorf("a manifest %s: unclear %v, %d objects", name, m.Unclear, len(m.Objects))
		}
		if w, err := parseWorkflow([]byte(dense(tc.marks) + workflow)); err != nil || w.Unclear != tc.unclear || (!tc.unclear && len(w.Builds) != 1) {
			t.Errorf("a workflow %s: unclear %v, %d builds, %v", name, w.Unclear, len(w.Builds), err)
		}
		if f, err := parseCompose([]byte(dense(tc.marks) + compose)); err != nil || f.Unclear != tc.unclear || (!tc.unclear && len(f.Services) != 1) {
			t.Errorf("a Compose file %s: unclear %v, %d services, %v", name, f.Unclear, len(f.Services), err)
		}
	}
	// A hyphen inside a word is not where a node starts.
	words := "x: " + strings.Repeat("a-b-c-d-e-f-g-h ", maxFileMarks/4) + "\n"
	if m := parseManifest([]byte(pod("web") + words)); m.Unclear || len(m.Objects) != 1 {
		t.Errorf("hyphens inside words were counted")
	}

	// The parts of a manifest file are decoded one by one: what a part gave a
	// name to is not held when the next is decoded, so each is under the
	// bound by itself.
	parts := func(n, marks int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "---\n%sx: &d%02d {%s}\n", pod(fmt.Sprintf("web-%d", i)), i, strings.Repeat("a,", marks))
		}
		return b.String()
	}
	if m := parseManifest([]byte(parts(3, maxFileMarks/2))); m.Unclear || len(m.Objects) != 3 || m.Objects[2].Doc != 2 {
		t.Errorf("parts under the bound each: unclear %v, %d objects", m.Unclear, len(m.Objects))
	}
	if m := parseManifest([]byte(parts(2, maxFileMarks/2) + parts(1, maxFileMarks+1))); !m.Unclear {
		t.Errorf("a part over the bound is read: %d objects", len(m.Objects))
	}
	// A marker that a line end of another kind stands before parts nothing
	// here: the documents are decoded together and counted together.
	if m := parseManifest([]byte(strings.ReplaceAll(parts(3, maxFileMarks/2), "}\n---\n", "}\r---\n"))); !m.Unclear {
		t.Errorf("documents that are not parted are read past the bound: %d objects", len(m.Objects))
	}
}

func TestCutDocument(t *testing.T) {
	for in, want := range map[string][]string{
		"a: 1\n":                        {"a: 1\n"},
		"a: 1\n---\nb: 1\n":             {"a: 1\n", "---\nb: 1\n"},
		"---\na: 1\n--- b\n---\tc\n---": {"---\na: 1\n", "--- b\n", "---\tc\n", "---"},
		"a: 1\n---b\n ---\n--- \r\nc\n": {"a: 1\n---b\n ---\n", "--- \r\nc\n"},
		"a: |\n  ---\n---\r\n":          {"a: |\n  ---\n", "---\r\n"},
		"a: 1\r---\rb: 1\n":             {"a: 1\r---\rb: 1\n"},
	} {
		var got []string
		for rest := []byte(in); len(rest) > 0; {
			var part []byte
			part, rest = cutDocument(rest)
			got = append(got, string(part))
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A name that is longer than one is kept once the names of the repository are
// filled in is not held for comparison.
func TestDecideHoldsNoNameThatIsLongOnceFilledIn(t *testing.T) {
	wf := "jobs:\n  b:\n    steps:\n      - id: m\n        uses: docker/metadata-action@v5\n        with:\n          images: |\n" +
		"            ${{ vars.REGISTRY }}/" + strings.Repeat("${{ github.repository }}", 120) + "\n" +
		"            ghcr.io/" + strings.Repeat("${{ github.repository }}", 120) + "\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ steps.m.outputs.tags }}\n"
	tr := tree{"acme/web": {".github/workflows/a.yml": wf, ".github/workflows/b.yml": wf + "# b\n"}}
	d := &decider{ctx: context.Background(), files: &testFiles{tree: tr}}
	for _, r := range tr.repositories() {
		d.repos = append(d.repos, newRepo(r))
	}
	steps, err := d.buildSteps()
	if err != nil || len(steps) != 2 || d.buildsBlind != "" {
		t.Fatalf("%d steps, %v (blind %q)", len(steps), err, d.buildsBlind)
	}
	for _, s := range steps {
		if len(s.Tails) != 1 || len(s.Images) != 1 {
			t.Fatalf("parsed %d tails and %d images, want one of each", len(s.Tails), len(s.Images))
		}
		if len(s.tails) != 0 || len(s.names) != 0 {
			t.Errorf("%d tails and %d names are held", len(s.tails), len(s.names))
		}
	}
}

// What an action takes for the address of a repository is no path of the
// repository the workflow is in.
func TestParseWorkflowTakesNoAddressForAContext(t *testing.T) {
	for _, context := range []string{"github.com/acme/private.git#main", "vendor/tool.git", "docker/app#main", "GitHub.com/acme/private", "a:b", "./github.com/acme/private.git/", "./ docker", "./~docker"} {
		raw, err := ParseWorkflow([]byte("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n          context: " + context + "\n"))
		if err != nil || withoutTags(raw) != `{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"context"}]}` {
			t.Errorf("%s: kept %s, %v", context, raw, err)
		}
	}
}

// A path is kept as it is compared: one that is another thing once it is
// cleaned is not kept.
func TestParsersKeepNoPathThatIsAnotherOnceCleaned(t *testing.T) {
	for _, file := range []string{"./ Dockerfile", "docker/../ Dockerfile", "./github.com/acme/private.git", "./~Dockerfile"} {
		raw, err := ParseWorkflow([]byte("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:1\n          file: \"" + file + "\"\n"))
		if err != nil || withoutTags(raw) != `{"builds":[{"images":["ghcr.io/acme/web"],"unresolved":"file"}]}` {
			t.Errorf("%q in a workflow: kept %s, %v", file, raw, err)
		}
		for _, build := range []string{"      context: .\n      dockerfile: \"" + file + "\"\n", "      context: \"" + file + "\"\n"} {
			raw, err = ParseCompose([]byte("services:\n  web:\n    image: nginx\n    build:\n" + build))
			if err != nil || string(raw) != `{"services":[{"name":"web","image":"nginx","build_unread":true,"sourced":true}]}` {
				t.Errorf("%q in a Compose file: kept %s, %v", file, raw, err)
			}
		}
	}
}

// A tag is written with what the runner fills in and with what it is not
// known to: the name before it is kept.
func TestParseWorkflowKeepsTheNameBeforeATagOfExpressions(t *testing.T) {
	for _, tag := range []string{
		"${{ github.event.repository.name }}-${{ github.run_number }}",
		"${{ github.repository_owner }}-${{ github.sha }}",
		"${{ github.run_number }}-${{ github.event.repository.name }}",
		"v1-${{ github.event.repository.name }}",
	} {
		raw, err := ParseWorkflow([]byte("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/${{ github.repository }}:" + tag + "\n"))
		if err != nil || withoutTags(raw) != `{"builds":[{"images":["ghcr.io/\u0001"],"context":"."}]}` {
			t.Errorf("%s: kept %s, %v", tag, raw, err)
		}
	}
}

// A step that writes a variable changes what the steps after it are given,
// and not what the ones before it were.
func TestParseWorkflowReadsEnvAsTheStepIsGivenIt(t *testing.T) {
	head := "env:\n  REGISTRY: ghcr.io\n  IMAGE_NAME: ${{ github.repository }}\njobs:\n  b:\n    steps:\n"
	write := "      - run: cat vars.env >> \"$GITHUB_ENV\"\n"
	meta := "      - id: m\n        uses: docker/metadata-action@v5\n        with:\n          images: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}\n"
	build := "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}:${{ steps.version.outputs.tag }}\n"
	byMeta := "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ steps.m.outputs.tags }}\n"
	known, open := `{"builds":[{"images":["ghcr.io/\u0001"],"context":"."}]}`, `{"builds":[{"images":["ghcr.io/\u0001"],"unsure":true,"context":"."}]}`
	for name, tc := range map[string]struct{ in, want string }{
		"written after the build":                    {head + build + write, known},
		"written before the build":                   {head + write + build, open},
		"written between the metadata and the build": {head + meta + write + byMeta, known},
		"written before the metadata":                {head + write + meta + byMeta, open},
	} {
		if raw, err := ParseWorkflow([]byte(tc.in)); err != nil || withoutTags(raw) != tc.want {
			t.Errorf("%s: kept %s, %v\nwant %s", name, raw, err, tc.want)
		}
	}
}

// A run that sets one variable on a line of its own changes that variable
// alone; one that writes to the file of the variables in another way may
// change any.
func TestParseWorkflowReadsWhichVariablesARunSets(t *testing.T) {
	for run, want := range map[string]string{
		`echo "SHORT_SHA=${GITHUB_SHA::7}" >> "$GITHUB_ENV"`:                                    "SHORT_SHA",
		`echo "SHORT_SHA=${GITHUB_SHA::7}" >> $GITHUB_ENV`:                                      "SHORT_SHA",
		`echo SHORT_SHA=$(git rev-parse --short HEAD) >> $GITHUB_ENV`:                           "SHORT_SHA",
		`echo "V=$(echo "$GITHUB_REF" | cut -d/ -f3)" >> ${GITHUB_ENV}`:                         "V",
		`echo 'V=1' | tee -a "${GITHUB_ENV}"`:                                                   "V",
		`echo V=${{ github.run_number }} >> $GITHUB_ENV`:                                        "V",
		"set -e\nif true; then\n  echo \"A=1\" >> $GITHUB_ENV\nfi\necho B=2 >> $GITHUB_ENV\r\n": "A B",
		`make test`:           "",
		`echo "IMAGE_NAME=x"`: "",
		`printf 'SHORT_SHA=%s\n' "${GITHUB_SHA::7}" >> "$GITHUB_ENV"`:                                                  "SHORT_SHA",
		`printf "V=%s\n" $(git describe) >> $GITHUB_ENV`:                                                               "V",
		`echo "TAG=${GITHUB_REF_NAME//\//-}" >> "$GITHUB_ENV"`:                                                         "TAG",
		`echo TAG=${GITHUB_REF_NAME//\//-} >> $GITHUB_ENV`:                                                             "TAG",
		"{\n  echo \"A=1\"\n  echo B=2\n} >> \"$GITHUB_ENV\"\necho C=3 >> $GITHUB_ENV":                                 "A B C",
		`echo "TAG=$(node -p 'require("./package.json").version')" >> "$GITHUB_ENV"`:                                   "TAG",
		`echo "TAG=$(node -p "require('./package.json').version")" >> $GITHUB_ENV`:                                     "TAG",
		`echo TAG=$(node -p "require('./package.json').version") >> $GITHUB_ENV`:                                       "TAG",
		`echo "TAG=v$(jq -r '.version' package.json)-$((GITHUB_RUN_NUMBER + 1))" >> $GITHUB_ENV`:                       "TAG",
		`echo "DIR=$(basename "$(dirname "$GITHUB_WORKSPACE")")" >> $GITHUB_ENV`:                                       "DIR",
		`echo "V=$(grep -oP '(?<=version = ")[^"]+' pyproject.toml)" >> $GITHUB_ENV`:                                   "V",
		`echo "INFO={\"sha\":\"$GITHUB_SHA\"}" >> "$GITHUB_ENV"`:                                                       "INFO",
		`echo "TAG=${GITHUB_SHA::7}" >> "$GITHUB_ENV" # short tag`:                                                     "TAG",
		`echo "TAG=${GITHUB_SHA::7}" >> "$GITHUB_ENV";`:                                                                "TAG",
		`printf "INFO={\"sha\":\"%s\"}\n" "$GITHUB_SHA" >> $GITHUB_ENV`:                                                "INFO",
		"{\n  # names\n\n  echo \"A=$X\" # short\n  echo \"B=$Y\";\n} >> \"$GITHUB_ENV\" # both":                       "A B",
		"{\n  # Written to GITHUB_ENV\n  echo \"A=$X\"\n} >> $GITHUB_ENV":                                              "A",
		`echo "A=1" >> $GITHUB_ENV # GITHUB_ENV of the job`:                                                            "A",
		`echo "A=1" >> "$GITHUB_ENV" # Save to "$GITHUB_ENV"`:                                                          "A",
		"{\n  echo \"A=$X\" # for \"$GITHUB_ENV\"\n} >> $GITHUB_ENV # don't":                                           "A",
		`echo "N=$env:GITHUB_RUN_NUMBER" >> $env:GITHUB_ENV`:                                                           "N",
		`echo "N=$env:GITHUB_RUN_NUMBER" >> "$Env:GITHUB_ENV"`:                                                         "N",
		`echo "V=${GITHUB_REF_NAME#"$prefix"}" >> "$GITHUB_ENV"`:                                                       "V",
		`echo V=${GITHUB_REF_NAME#"${prefix}"} >> "$GITHUB_ENV"`:                                                       "V",
		`echo "V=${TAG:-${GITHUB_SHA::7}}" >> "$GITHUB_ENV"`:                                                           "V",
		`echo "V=${GITHUB_REF//\//-}" >> "$GITHUB_ENV"`:                                                                "V",
		`printf "TAG=${GITHUB_REF_NAME//\//-}\n" >> "$GITHUB_ENV"`:                                                     "TAG",
		`printf "TAG=$(git describe --match "v*")\n" >> "$GITHUB_ENV"`:                                                 "TAG",
		`printf 'VERSION_RE=%s\n' '^v[0-9]+\.[0-9]+$' >> "$GITHUB_ENV"`:                                                "VERSION_RE",
		`printf 'VERSION_RE=%s\n' "^v[0-9]+\.$X" >> "$GITHUB_ENV"`:                                                     "VERSION_RE",
		`echo "D=$(date -u +'%d-%b-%Y')" >> "$GITHUB_ENV"`:                                                             "D",
		`printf 'D=%(%d-%b-%Y)T\n' -1 >> "$GITHUB_ENV"`:                                                                "D",
		`printf "D=%(%d-%b-%Y)T-%s\n" -1 "$X" >> "$GITHUB_ENV"`:                                                        "D",
		`printf 'D=%s\t%s\n' "$X" "$Y" >> "$GITHUB_ENV"`:                                                               "D",
		`printf "D=%s\t%s\n" "$X" "$Y" >> "$GITHUB_ENV"`:                                                               "D",
		`printf 'D={\"a\":\\%s}\n' "$X" >> "$GITHUB_ENV"`:                                                              "D",
		`echo "D=a\tb" >> "$GITHUB_ENV"`:                                                                               "D",
		`echo 'D=a\tb' >> "$GITHUB_ENV"`:                                                                               "D",
		`echo D="$X\t$Y" >> "$GITHUB_ENV"`:                                                                             "D",
		`echo D='a\tb' >> "$GITHUB_ENV"`:                                                                               "D",
		`echo D="^v[0-9]+\.[0-9]+" >> "$GITHUB_ENV"`:                                                                   "D",
		`echo 'D=^\d+\.\d+$' >> "$GITHUB_ENV"`:                                                                         "D",
		`echo "D=C:\\tools" >> "$GITHUB_ENV"`:                                                                          "D",
		`printf 'D=%s\n' "a\tb" >> "$GITHUB_ENV"`:                                                                      "D",
		`printf "D=a\.b\n" >> "$GITHUB_ENV"`:                                                                           "D",
		`printf D='%s\t%s\n' "$X" "$Y" >> "$GITHUB_ENV"`:                                                               "D",
		`printf D="%s\n" "$X" >> "$GITHUB_ENV"`:                                                                        "D",
		`printf D=%s\\n "$X" >> "$GITHUB_ENV"`:                                                                         "D",
		`printf D=%s'\n' "$X" >> "$GITHUB_ENV"`:                                                                        "D",
		`printf 'D=%s'"\n" "$X" >> "$GITHUB_ENV"`:                                                                      "D",
		`printf "D="'%s\n' "$X" >> "$GITHUB_ENV"`:                                                                      "D",
		`printf D="$X"'\n' >> "$GITHUB_ENV"`:                                                                           "D",
		`printf D=${X}-$(date +%s)"\n" >> "$GITHUB_ENV"`:                                                               "D",
		`echo "D="$X >> "$GITHUB_ENV"`:                                                                                 "D",
		`echo 'D='"$X" >> "$GITHUB_ENV"`:                                                                               "D",
		`echo "D=$X"-1 >> "$GITHUB_ENV"`:                                                                               "D",
		`echo "D=a"'b'$(date) >> "$GITHUB_ENV"`:                                                                        "D",
		`echo D={\"a\":\"$X\"} >> "$GITHUB_ENV"`:                                                                       "D",
		`echo D=a\ b >> "$GITHUB_ENV"`:                                                                                 "D",
		`printf D=\"%s\"'\n' "$X" >> "$GITHUB_ENV"`:                                                                    "D",
		`echo D=%b >> "$GITHUB_ENV"`:                                                                                   "D",
		`printf 'D=%s\n' "$(date -u +%d-%b-%Y)" >> "$GITHUB_ENV"`:                                                      "D",
		`printf "D=$(date +%b)-%-5s-100%%\n" "$X" >> "$GITHUB_ENV"`:                                                    "D",
		`printf "D=${X%b*}\n" >> "$GITHUB_ENV"`:                                                                        "D",
		`echo "A=1"\nB=2 >> $GITHUB_ENV`:                                                                               "A",
		`echo "A=100\%" >> $GITHUB_ENV`:                                                                                "A",
		`echo 'A={\"a\":1}\\n' >> $GITHUB_ENV`:                                                                         "A",
		`echo "A=1" | tee -a "$GITHUB_ENV" "$GITHUB_OUTPUT"`:                                                           "A",
		`echo "A=1" | tee -a $GITHUB_OUTPUT $GITHUB_ENV`:                                                               "A",
		`echo "A=1" | tee -a "$GITHUB_OUTPUT" >> "$GITHUB_ENV"`:                                                        "A",
		`echo "A=1" | tee --append "$GITHUB_ENV" > /dev/null`:                                                          "A",
		`echo "A=1" | tee -a "$GITHUB_ENV" | tee -a "${GITHUB_STEP_SUMMARY}"`:                                          "A",
		"{\n  echo \"A=1\"\n} | tee -a \"$GITHUB_ENV\" \"$GITHUB_OUTPUT\"":                                             "A",
		`echo "A=1" | tee -a "$GITHUB_ENV" "$GITHUB_WORKSPACE"/.env.production`:                                        "A",
		`echo "A=1" | tee -a '.env.production' $GITHUB_ENV ./web-"$X"/'a b'`:                                           "A",
		`echo "A=1" | tee -a "$(pwd)/x-${X:-y}.env" >> $GITHUB_ENV`:                                                    "A",
		`echo "A=1" | tee -a "$GITHUB_ENV" "${{ github.workspace }}/.env.production"`:                                  "A",
		`echo "A=1" | tee -a ${{ github.workspace }}/.env "$GITHUB_ENV"`:                                               "A",
		`printf A=${{ github.sha }}-%s"\n" "$X" >> "$GITHUB_ENV"`:                                                      "A",
		`echo A=${{ github.sha }}-1 >> "$GITHUB_ENV"`:                                                                  "A",
		`echo A=${{ format('{0}-{1}', github.run_number, github.run_attempt) }} >> "$GITHUB_ENV"`:                      "A",
		`printf "A=${{ join(matrix.os, ', ') }}-%s\n" "$X" >> $GITHUB_ENV`:                                             "A",
		"echo \"A=${{\n  github.sha }}\" >> $GITHUB_ENV":                                                               "A",
		`echo "A=1" >> ${{ github.env }}`:                                                                              "A",
		`echo "A=1" | tee -a "${{ github.env }}" x`:                                                                    "A",
		`echo "A=${{ env.X || '}}' }}" >> $GITHUB_ENV`:                                                                 "A",
		`echo "A=${X#${{ inputs.prefix }}}" >> $GITHUB_ENV`:                                                            "A",
		`echo "${{ github.environment }} ${{ github.sha }}"`:                                                           "",
		`echo "A=${{ github.env }}" >> $GITHUB_ENV`:                                                                    "A",
		`echo "A=${X#"$p"}"; echo "B=1" >> "$GITHUB_ENV"`:                                                              "B",
		"echo \"A=1 #\nB=2\" >> $GITHUB_ENV":                                                                           "A B",
		`echo "A=\\nB=2" >> $GITHUB_ENV`:                                                                               "A B",
		`echo "A=$(a)"; echo "B=$(b)" >> $GITHUB_ENV`:                                                                  "B",
		`printf 'A=1\nB=%s\n' "$B" >> $GITHUB_ENV`:                                                                     "A B",
		`printf 'A=\t\nB=%s\n' "$B" >> $GITHUB_ENV`:                                                                    "A B",
		`echo "A=\nB=1" >> $GITHUB_ENV`:                                                                                "A B",
		`echo A="$X\nB=1" >> $GITHUB_ENV`:                                                                              "A B",
		`echo A='1\nB=1' >> $GITHUB_ENV`:                                                                               "A B",
		`echo "A=1\\nB=1" >> $GITHUB_ENV`:                                                                              "A B",
		`printf A='%s\nB=1\n' "$X" >> $GITHUB_ENV`:                                                                     "A B",
		`printf A='1\n'B='2\n' >> $GITHUB_ENV`:                                                                         "A B",
		`printf A=1\\'nB=1\n' >> $GITHUB_ENV`:                                                                          "A B",
		`echo "A="'1\nB=1' >> $GITHUB_ENV`:                                                                             "A B",
		`echo "A=1" "B=2"; true >> $GITHUB_ENV`:                                                                        "",
		`echo A=1\\nB=2 >> $GITHUB_ENV`:                                                                                "A B",
		`echo 'A=1\\\nB=1' >> $GITHUB_ENV`:                                                                             "A B",
		`echo "A=1" | tee -a "$GITHUB_ENV"; ./more.sh`:                                                                 "A",
		`echo "A=1" | tee >(x) "$GITHUB_ENV"`:                                                                          "A",
		`echo "A=1" | tee -a "$GITHUB_ENV" | xargs x`:                                                                  "A",
		`echo "A=1" && echo "B=2" >> $GITHUB_ENV`:                                                                      "B",
		`echo A=1; echo B=2 >> $GITHUB_ENV`:                                                                            "B",
		`echo -e "A=1\nB=2" >> $GITHUB_ENV`:                                                                            "A B",
		`echo "A=1\nB=2" >> $GITHUB_ENV`:                                                                               "A B",
		"{ echo \"A=1\"\n} >> $GITHUB_ENV":                                                                             "A",
		`echo "A=1" >> '${{ github.env }}'`:                                                                            "A",
		"echo A=`git rev-parse --short HEAD` >> \"$GITHUB_ENV\"":                                                       "A",
		"echo \"A=`git log -1 --format=\"%h\"`\" >> $GITHUB_ENV":                                                       "A",
		"cat >> \"$GITHUB_ENV\" <<EOF\nA=$(date)\nB=1\nEOF\necho C=1":                                                  "A B",
		"cat <<-'EOF' | tee -a $GITHUB_ENV\n\tA=$X\n\tEOF":                                                             "A",
		`cat <<< "A=$X" >> $GITHUB_ENV`:                                                                                "A",
		`if [ -n "$X" ]; then echo "A=$X" >> $GITHUB_ENV; else echo "B=1" >> $GITHUB_ENV; fi`:                          "A B",
		`test -n "$X" && echo "A=$X" >> "$GITHUB_ENV" || true`:                                                         "A",
		`(echo A=1; echo B=1) >> $GITHUB_ENV`:                                                                          "A B",
		`{ X=$(date); echo "A=$X"; } >> $GITHUB_ENV`:                                                                   "A",
		"set_env() {\n  echo \"A=$1\" >> \"$GITHUB_ENV\"\n}\nset_env 1":                                                "A",
		"case \"$REF\" in\n  refs/tags/*) echo \"A=1\" >> $GITHUB_ENV ;;\n  a|b) echo \"B=1\" >> $GITHUB_ENV ;;\nesac": "A B",
		"echo \"A=1\" \\\n  >> $GITHUB_ENV":                                                                            "A",
		`echo "A=${X:-'it s'}" >> "$GITHUB_ENV"`:                                                                       "A",
		`{ printf "A=/"; printf "B=%s\n" "$X" "$Y"; } >> $GITHUB_ENV`:                                                  "A B",
		`echo "A=1" >> "$GITHUB_ENV"; cat "$GITHUB_ENV"`:                                                               "A",
		`>> "$GITHUB_ENV" echo "A=1"`:                                                                                  "A",
		`echo "A=1" >&2 && echo "written to $GITHUB_ENV"`:                                                              "",
		"# don't\nX=(a \"b c\")\nfor x in \"${X[@]}\"; do echo $((x << 1)); done\necho A=1 >> $GITHUB_ENV":             "A",
		"echo \"A=1`nB=2\" >> $env:GITHUB_ENV":                                                                         "A B",
		`echo -E "A=C:\new" >> $GITHUB_ENV`:                                                                            "A",
		`echo "A=C:\new\text" >> $GITHUB_ENV`:                                                                          "A",
		`{ echo "A=C:\new"; echo "B=1"; } >> $GITHUB_ENV`:                                                              "A B",
		`echo "A=$(cat $GITHUB_ENV)" >> $GITHUB_ENV`:                                                                   "?",
		// Any variable may be set.
		`echo "A=1\c" >> $GITHUB_ENV`:                                                   "?",
		`echo "A=1" >> "${{ github[ 'env' ] }}x"`:                                       "?",
		`echo "A=${X:-it's}" >> "${GITHUB_ENV:?}"`:                                      "?",
		`export -p >> $GITHUB_ENV`:                                                      "?",
		`set >> $GITHUB_ENV`:                                                            "?",
		"if true; then\n  ./more.sh\nfi | tee -a $GITHUB_ENV":                           "?",
		`echo "A=$X" | sed p >> $GITHUB_ENV`:                                            "?",
		`for i in 1 2; do echo "A$i=1" >> $GITHUB_ENV; done`:                            "?",
		`while read -r l; do echo "$l"; done < x >> $GITHUB_ENV`:                        "?",
		"cat x - >> $GITHUB_ENV <<EOF\nA=1\nEOF":                                        "?",
		"cat >> $GITHUB_ENV <<EOF\n$X\nEOF":                                             "?",
		"python3 - <<EOF\nopen('$GITHUB_ENV', 'a')\nEOF":                                "?",
		`exec >> "$GITHUB_ENV"`:                                                         "?",
		`{ echo "A=1"; ./more.sh; } >> $GITHUB_ENV`:                                     "?",
		"echo \"A<<EOF\" >> $GITHUB_ENV\ncat x >> $GITHUB_ENV\necho EOF >> $GITHUB_ENV": "?",
		`echo -n "A=1" >> $GITHUB_ENV`:                                                  "?",
		`cp vars.env "$GITHUB_ENV"`:                                                     "?",
		`sed -i s/a/b/ $GITHUB_ENV`:                                                     "?",
		`./more.sh ${{ github.env }}`:                                                   "?",
		`cat vars.env >> ${{ github['env'] }}`:                                          "?",
		`x ${{ format('{0}', github.env) }}`:                                            "?",
		`printf "A=%s %-5b\n" "$X" '1\nB=2' >> "$GITHUB_ENV"`:                           "?",
		`printf 'A=%b\n' '1\nB=2' >> "$GITHUB_ENV"`:                                     "?",
		`echo "A=1" 2>> $GITHUB_ENV`:                                                    "?",
		`echo "A=$(echo B=1 >> $GITHUB_ENV)" >> $GITHUB_ENV # x`:                        "?",
		`echo "A=1 # $(echo B=1 >> $GITHUB_ENV)" >> $GITHUB_ENV`:                        "?",
		"{\n  echo \"A=$X\"; . ./more.sh\n} >> $GITHUB_ENV":                             "?",
		`echo "A=1" >> $GITHUB_ENV; . ./more.sh $GITHUB_ENV`:                            "?",
		`echo "A=1" >> $GITHUB_ENV#x`:                                                   "?",
		`echo "A=$(echo ")"; echo "B=1" >> $GITHUB_ENV`:                                 "?",
		`echo "A=$(a" >> $GITHUB_ENV; echo ")" "B=1" >> $GITHUB_ENV`:                    "?",
		`printf "V=%s" "$V" >> $GITHUB_ENV`:                                             "?",
		`printf 'A=%(%d-%b)b\n' "$B" >> $GITHUB_ENV`:                                    "?",
		`printf 'A=\012B=%s\n' "$B" >> $GITHUB_ENV`:                                     "?",
		`printf 'A=\x0aB=%s\n' "$B" >> $GITHUB_ENV`:                                     "?",
		`echo "A=1\0012B=1" >> $GITHUB_ENV`:                                             "?",
		`printf 'A=1\%b\n' "$B" >> $GITHUB_ENV`:                                         "?",
		`printf 'A=1\u000aB=1\n' >> $GITHUB_ENV`:                                        "?",
		`printf A='%b\n' "$B" >> $GITHUB_ENV`:                                           "?",
		`printf A=%b"\n" "$B" >> $GITHUB_ENV`:                                           "?",
		`printf A=1%'b\n' "$B" >> $GITHUB_ENV`:                                          "?",
		`printf A="1" >> $GITHUB_ENV`:                                                   "?",
		`printf A=\%b'\n' "$B" >> $GITHUB_ENV`:                                          "?",
		`echo "A=1" | sed p | tee -a "$GITHUB_ENV"`:                                     "?",
		`echo "A=$(x >> $GITHUB_ENV)" >> x`:                                             "?",
		`./more.sh | tee -a "$GITHUB_ENV"`:                                              "?",
		`printf "$F" "$B" >> $GITHUB_ENV`:                                               "?",
		"{\n  echo \"A=1\"\n  cat vars.env\n} >> $GITHUB_ENV":                           "?",
		"echo \"A=1\"\n} >> $GITHUB_ENV":                                                "?",
		`echo "$NAME=1" >> $GITHUB_ENV`:                                                 "?",
		`cat vars.env >> $GITHUB_ENV`:                                                   "?",
		`echo "A<<EOF" >> $GITHUB_ENV`:                                                  "?",
		"printf 'A=1' \\\necho \"B=2\" >> $GITHUB_ENV":                                  "?",
		`F=$GITHUB_ENV`: "?",
		strings.Repeat("echo A=1 >> $GITHUB_ENV\n", maxEnvWrites+1): "?",
	} {
		names, ok := envWrites(run, "")
		got := strings.Join(names, " ")
		if !ok {
			got = "?"
		}
		if got != want {
			t.Errorf("%q sets %q, want %q", run, got, want)
		}
	}

	head := "env:\n  REGISTRY: ghcr.io\n  IMAGE_NAME: ${{ github.repository }}\njobs:\n  b:\n    steps:\n"
	sha := "      - run: echo \"SHORT_SHA=${GITHUB_SHA::7}\" >> \"$GITHUB_ENV\"\n"
	name := "      - run: echo \"IMAGE_NAME=acme/other\" >> \"$GITHUB_ENV\"\n"
	build := "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}:${{ env.SHORT_SHA }}\n"
	meta := "      - id: m\n        uses: docker/metadata-action@v5\n        with:\n          images: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}\n          tags: type=raw,value=${{ env.SHORT_SHA }}\n" +
		"      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ steps.m.outputs.tags }}\n"
	dated := "env:\n  RELEASED: 2026-12-21\njobs:\n  b:\n    steps:\n"
	known, open := `{"builds":[{"images":["ghcr.io/\u0001"],"context":"."}]}`, `{"builds":[{"any":true,"context":"."}]}`
	for what, tc := range map[string]struct{ in, want string }{
		"another variable":                   {head + sha + build, known},
		"another variable, by the metadata":  {head + sha + meta, known},
		"the variable of the name":           {head + name + build, open},
		"the variable of the name, then one": {head + name + sha + build, open},
		"one, then the variable of the name": {head + sha + name + build, open},
		"a date in the env":                  {dated + "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/${{ github.repository }}:${{ env.RELEASED }}\n", known},
		"a date as the name":                 {dated + "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ env.RELEASED }}\n", open},
	} {
		if raw, err := ParseWorkflow([]byte(tc.in)); err != nil || withoutTags(raw) != tc.want {
			t.Errorf("%s: kept %s, %v\nwant %s", what, raw, err, tc.want)
		}
	}
}

// Names past the number that is kept of a step are not compared with the ones
// before them.
func TestParseWorkflowStopsAtMoreNamesThanAreKept(t *testing.T) {
	var names strings.Builder
	names.WriteString("type=registry")
	for i := 0; i < 90000; i++ {
		fmt.Fprintf(&names, ",name=%04s", strconv.FormatInt(int64(i), 36))
	}
	start := time.Now()
	raw, err := ParseWorkflow([]byte("jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          outputs: " + names.String() + "\n"))
	if err != nil || string(raw) != `{"unclear":true}` {
		t.Errorf("kept %d bytes, %v", len(raw), err)
	}
	if took := time.Since(start); took > 3*raceSlowdown*time.Second {
		t.Errorf("took %s", took)
	}
}

// What is no part of a workload has no say on it: a directory that is no path
// as paths are kept, the files of another project at the place of a Compose
// project, and the documents of a YAML file that define no workload.
func TestDecideLooksPastWhatIsNoPartOfTheWorkload(t *testing.T) {
	jobs := "jobs:\n  b:\n    steps:\n"
	build := "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n"
	publish := jobs + build + "          tags: ghcr.io/${{ github.repository }}:1\n"
	deployed := func(files ...string) Workload {
		return Workload{Key: "compose/deploy/web", Image: "ghcr.io/acme/web:1", Made: Made{By: MadeElsewhere}, Compose: &ComposeRef{Project: "deploy", Service: "web", ConfigFiles: files, WorkingDir: "/srv/deploy"}}
	}

	t.Run("a directory of dependencies cut off the path of the Dockerfile", func(t *testing.T) {
		tr := tree{"acme/web": {
			"vendor/tool.git/Dockerfile": "FROM scratch\nCOPY vendor/tool.git/requirements.txt /\n", "vendor/tool.git/requirements.txt": "flask==3\n",
			".github/workflows/publish.yml": jobs + build + "          tags: ghcr.io/acme/web:1\n          file: vendor/tool.git/Dockerfile\n",
		}}
		got := decideOne(t, tr, Workload{Key: "container/web", Image: "ghcr.io/acme/web:1"})
		if got.Build == nil || got.Build.Dependencies != "" || got.Build.DependenciesNote != notePath {
			t.Errorf("build %+v (%s)", got.Build, got.BuildNote)
		}
	})
	t.Run("the override file of another project at the same place", func(t *testing.T) {
		tr := tree{
			"acme/web": {
				"Dockerfile": "FROM scratch\n", ".github/workflows/publish.yml": publish,
				"compose.override.yaml": "services:\n  web:\n    image: acme/web-dev:latest\n    build: ${BUILD_CONTEXT:-.}\n",
			},
			"acme/deploy": {
				"compose.yaml":          "services:\n  web:\n    image: ghcr.io/acme/web:${TAG:-latest}\n",
				"compose.override.yaml": "services:\n  web:\n    restart: always\n",
			},
		}
		got := decideOne(t, tr, deployed("/srv/deploy/compose.yaml", "/srv/deploy/compose.override.yaml"))
		if got.Deploy == nil || got.Deploy.Repository != "acme/deploy" || got.Deploy.Compose != "compose.yaml" || got.Build == nil || got.Build.Repository != "acme/web" {
			t.Errorf("deploy %+v (%s), build %+v (%s)", got.Deploy, got.DeployNote, got.Build, got.BuildNote)
		}
	})
	t.Run("another image at the same place, its digest given by a variable", func(t *testing.T) {
		tr := tree{
			"acme/web": {
				"Dockerfile": "FROM scratch\n", ".github/workflows/publish.yml": publish,
				"compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web-dev@sha256:${DEV_SHA}\n",
			},
			"acme/deploy": {"compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:${TAG:-latest}\n"},
		}
		got := decideOne(t, tr, deployed("/srv/deploy/compose.yaml"))
		if got.Deploy == nil || got.Deploy.Repository != "acme/deploy" || got.Build == nil || got.Build.Repository != "acme/web" {
			t.Errorf("deploy %+v (%s), build %+v (%s)", got.Deploy, got.DeployNote, got.Build, got.BuildNote)
		}
	})
	t.Run("many documents that hold JSON and define no workload", func(t *testing.T) {
		panel := `{"id":1,"type":"timeseries","title":"API 1","gridPos":{"h":8,"w":12,"x":0,"y":0},"targets":[{"refId":"A","expr":"sum(rate(http_requests_total{job=\"api1\"}[5m]))"}]}`
		var b strings.Builder
		for i := 0; i < 80; i++ {
			fmt.Fprintf(&b, "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: dashboard-%02d\ndata:\n  dashboard.json: |\n    {\"title\":\"API\",\"panels\":[%s]}\n", i, strings.TrimSuffix(strings.Repeat(panel+",", 80), ","))
		}
		raw, err := ParseManifest([]byte(b.String()))
		if err != nil || strings.Contains(string(raw), "unclear") {
			t.Errorf("%d bytes kept as %s, %v", b.Len(), raw, err)
		}
		// With a workload in the file too, the workload is read.
		pod := "---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: app\n      image: nginx:1.27\n"
		raw, err = ParseManifest([]byte(b.String() + pod))
		if err != nil || strings.Contains(string(raw), "unclear") || !strings.Contains(string(raw), `"name":"web"`) {
			t.Errorf("with a Pod: kept as %s, %v", raw, err)
		}
	})
}

// What stands in for a variable of an image may bring a slash with it; the
// text of an error never becomes part of the image.
func TestParseComposeReadsPastTheTextOfAnError(t *testing.T) {
	for image, want := range map[string]string{
		"ghcr.io/acme/web-dev:${DEV_TAG:?Set DEV_TAG in ./dev.env}": "ghcr.io/acme/web-dev",
		"ghcr.io/acme/web-dev:${DEV_TAG?see ./dev.env}":             "ghcr.io/acme/web-dev",
		"ghcr.io/acme/web@${DIGEST:?see ./dev.env}":                 "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG:-latest}":                           "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG:-${OTHER:?set it in ./dev.env}}":    "ghcr.io/acme/web",
		"ghcr.io/acme/web:$TAG":                                     "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG}-${ARCH:-amd64}":                    "ghcr.io/acme/web",
		"nginx:stable-${FLAVOR:-alpine}":                            "nginx",
		"nginx:${NGINX_TAG}":                                        "nginx",
		"postgres:${PG:?see https://example.com/docs}":              "postgres",
		"localhost:5000/app:${TAG}":                                 "localhost:5000/app",
		"ghcr.io/acme/web@sha256:${SHA}":                            "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG}@sha256:" + strings.Repeat("a", 64): "ghcr.io/acme/web",
		// What is written beside the variables is no tag or no digest as
		// they are read.
		"ghp_EXAMPLE:${PASSWORD}@sha256:5000":                                 "",
		"ghp_EXAMPLE@${DEV}db":                                                "",
		"ghcr.io/acme/web@sha256:abc${SHA}":                                   "",
		"ghcr.io/acme/web:-${TAG}":                                            "",
		"ghcr.io/acme/web:${TAG:-latest}${DIGEST:+@${DIGEST}}":                "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG:-latest}${SHA:+@sha256:${SHA}}":               "ghcr.io/acme/web",
		"ghcr.io/acme/web:1${DIGEST:+@${DIGEST}}":                             "ghcr.io/acme/web",
		"ghcr.io/acme/web:1${DIGEST:+@md5:${DIGEST}}":                         "",
		"ghcr.io/acme/web${DIGEST:+@${DIGEST}}":                               "",
		"ghp_EXAMPLE:${PASSWORD}${HOST:+@example.com}":                        "",
		"ghp_EXAMPLE:${PASSWORD}@${HOST}${SUFFIX:+.example.com}":              "",
		"ghp_EXAMPLE:${PASSWORD}@example.com":                                 "",
		"nginx:1.27${VARIANT:+-alpine}":                                       "nginx",
		"nginx:1.27${VARIANT:+-${VARIANT}}":                                   "nginx",
		"ghcr.io/acme/web:${DEV:+dev-}${TAG}":                                 "ghcr.io/acme/web",
		"ghcr.io/acme/web${DEV:+-dev}:1":                                      "",
		"ghcr.io/acme/web:${DEV:+-dev}":                                       "",
		"ghcr.io/acme/web@${DIGEST:-sha256:" + strings.Repeat("a", 64) + "}":  "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG:-1.2@sha256:" + strings.Repeat("a", 64) + "}": "ghcr.io/acme/web",
		// A text that may stand in for a variable and is none of a tag or
		// a digest.
		"ghp_EXAMPLE:${DEV:+password@dev.example.com}": "",
		"ghp_EXAMPLE@${DEV:+dev.}db":                   "",
		"ghcr.io/acme/web:${TAG:+dev}":                 "ghcr.io/acme/web",
		"ghcr.io/acme/web:${TAG:-a:b}":                 "",
		"ghcr.io/acme/web:${TAG:-a@b}":                 "",
		"ghcr.io/acme/web:${TAG:-a b}":                 "",
		// The name does not end before the first variable.
		"${REGISTRY}/app:1":      "",
		"${IMAGE}":               "",
		"nginx${SUFFIX}:1":       "",
		"ghcr.io/acme/${NAME}:1": "",
		"localhost:5000/${NAME}": "",
		// What is written after the variable is no part of a digest.
		"ghp_EXAMPLE@${REGISTRY:?Set REGISTRY in ./dev.env}.example.com": "",
		"ghcr.io/acme/web@${DIGEST}.example.com":                         "",
		"ghp_EXAMPLE@${HOST}:5000":                                       "",
		// A slash may come to stand after the variable.
		"ghcr.io/acme/web:${TAG:-a/b}":                   "",
		"ghcr.io/acme/web:${TAG:+a/b}":                   "",
		"ghcr.io/acme/web:${TAG-${OTHER:-a/b}}":          "",
		"ghcr.io/acme/web@${DIGEST:?see the notes}/more": "",
		"ghp_EXAMPLE@${REGISTRY}/acme/web:latest":        "",
		"ghcr.io/acme/web:$TAG/more":                     "",
		// Not written as a variable is.
		"ghcr.io/acme/web:${TAG":                                     "",
		"ghcr.io/acme/web:${:?see ./dev.env}":                        "",
		"ghcr.io/acme/web:${TAG:}":                                   "",
		"ghcr.io/acme/web:${TAG!x}":                                  "",
		"ghcr.io/acme/web:$":                                         "",
		"ghcr.io/acme/web:${TAG:?" + strings.Repeat("x", 1100) + "}": "",
	} {
		c, err := parseCompose([]byte("services:\n  web:\n    image: \"" + image + "\"\n"))
		if err != nil {
			t.Errorf("%s: %v", image, err)
			continue
		}
		svc := serviceOf(c, "web")
		if want == "" && (svc.Image != "" || !c.Unclear && !svc.Unclear) {
			t.Errorf("%s: read as %+v", image, svc)
		}
		if want != "" && (c.Unclear || svc.Unclear || svc.Image != want) {
			t.Errorf("%s: %+v (file unclear %v), want %s", image, svc, c.Unclear, want)
		}
	}
}

func TestDecideReadsWhatIsWrittenBesideTheWorkload(t *testing.T) {
	jobs := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n"
	build := "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n"
	publish := jobs + build + "          tags: ghcr.io/${{ github.repository }}:1\n"
	pod := "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: app\n      image: nginx:1.27\n"
	web := Workload{Key: "pod/prod/web/app", Image: "nginx:1.27", Kube: &KubeRef{Kind: "Pod", Namespace: "prod", Name: "web", Container: "app"}}

	t.Run("another image at the same place, its tag a variable that has to be set", func(t *testing.T) {
		tr := tree{
			"acme/web": {
				"Dockerfile": "FROM scratch\n", ".github/workflows/publish.yml": publish,
				"compose.yaml": "services:\n  web:\n    image: \"ghcr.io/acme/web-dev:${DEV_TAG:?Set DEV_TAG in ./dev.env}\"\n",
			},
			"acme/deploy": {"compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:${TAG:-latest}\n"},
		}
		got := decideOne(t, tr, Workload{Key: "compose/deploy/web", Image: "ghcr.io/acme/web:1", Made: Made{By: MadeElsewhere}, Compose: &ComposeRef{Project: "deploy", Service: "web", ConfigFiles: []string{"/srv/deploy/compose.yaml"}, WorkingDir: "/srv/deploy"}})
		if got.Deploy == nil || got.Deploy.Repository != "acme/deploy" || got.Build == nil || got.Build.Repository != "acme/web" {
			t.Errorf("deploy %+v (%s), build %+v (%s)", got.Deploy, got.DeployNote, got.Build, got.BuildNote)
		}
	})
	t.Run("another image at the same place, a short name with a variable in its tag", func(t *testing.T) {
		tr := tree{
			"acme/web": {
				"Dockerfile": "FROM scratch\n", ".github/workflows/publish.yml": publish,
				"compose.yaml": "services:\n  web:\n    image: nginx:stable-${FLAVOR:-alpine}\n",
			},
			"acme/deploy": {"compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:${TAG:-latest}\n"},
		}
		got := decideOne(t, tr, Workload{Key: "compose/deploy/web", Image: "ghcr.io/acme/web:1", Made: Made{By: MadeElsewhere}, Compose: &ComposeRef{Project: "deploy", Service: "web", ConfigFiles: []string{"/srv/deploy/compose.yaml"}, WorkingDir: "/srv/deploy"}})
		if got.Deploy == nil || got.Deploy.Repository != "acme/deploy" || got.Build == nil || got.Build.Repository != "acme/web" {
			t.Errorf("deploy %+v (%s), build %+v (%s)", got.Deploy, got.DeployNote, got.Build, got.BuildNote)
		}
	})
	t.Run("another repository that pushes under its own name, the tag an expression", func(t *testing.T) {
		tr := tree{
			"acme/web": {
				"Dockerfile": "FROM scratch\n", ".github/workflows/publish.yml": jobs + build + "          tags: ghcr.io/${{ github.repository }}:${{ github.sha }}\n",
			},
			"acme/deploy": {"compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:${TAG:-latest}\n"},
			"acme/other": {
				"Dockerfile": "FROM scratch\n", ".github/workflows/hub.yml": jobs + build + "          tags: ${{ github.repository }}:${{ github.sha }}\n",
			},
		}
		got := decideOne(t, tr, Workload{Key: "compose/deploy/web", Image: "ghcr.io/acme/web:1", Made: Made{By: MadeElsewhere}, Compose: &ComposeRef{Project: "deploy", Service: "web", ConfigFiles: []string{"/srv/deploy/compose.yaml"}, WorkingDir: "/srv/deploy"}})
		if got.Deploy == nil || got.Deploy.Repository != "acme/deploy" || got.Build == nil || got.Build.Repository != "acme/web" {
			t.Errorf("deploy %+v (%s), build %+v (%s)", got.Deploy, got.DeployNote, got.Build, got.BuildNote)
		}
	})
	t.Run("a manifest under a directory named as a scope is", func(t *testing.T) {
		got := decideOne(t, tree{"acme/deploy": {"apps/@acme/web/pod.yaml": pod}}, web)
		if got.Deploy == nil || got.Deploy.Manifest != "apps/@acme/web/pod.yaml" {
			t.Errorf("deploy %+v (%s)", got.Deploy, got.DeployNote)
		}
	})
	t.Run("a Dockerfile and a context under a directory named as a scope is", func(t *testing.T) {
		tr := tree{"acme/web": {
			"packages/@acme/web/Dockerfile": "FROM scratch\nCOPY requirements.txt /\n", "packages/@acme/web/requirements.txt": "flask",
			".github/workflows/publish.yml": jobs + build + "          tags: ghcr.io/acme/web:1\n          context: packages/@acme/web\n          file: packages/@acme/web/Dockerfile\n",
		}}
		got := decideOne(t, tr, composeWorkload("web", "ghcr.io/acme/web:1"))
		if got.Build == nil || got.Build.Dockerfile != "packages/@acme/web/Dockerfile" || got.Build.Dependencies != "packages/@acme/web" {
			t.Errorf("build %+v (%s)", got.Build, got.BuildNote)
		}
		tr["acme/web"][".github/workflows/publish.yml"] = jobs + build + "          tags: ghcr.io/acme/web:1\n          context: git@example.com/acme/web\n"
		if got := decideOne(t, tr, composeWorkload("web", "ghcr.io/acme/web:1")); got.Build != nil {
			t.Errorf("an address: %+v", got.Build)
		}
	})
	t.Run("a Dockerfile that is not read", func(t *testing.T) {
		tr := tree{"acme/web": {
			"Dockerfile": unread, "requirements.txt": "flask",
			".github/workflows/publish.yml": jobs + build + "          tags: ghcr.io/acme/web:1\n",
		}}
		w := composeWorkload("web", "ghcr.io/acme/web:1")
		if got := decideOne(t, tr, w); got.Build == nil || got.Build.Dependencies != "" || got.Build.DependenciesNote != noteDockerfile {
			t.Errorf("build %+v (%s)", got.Build, got.BuildNote)
		}
		files := &testFiles{tree: tr, fail: map[string]error{"acme/web:Dockerfile": errors.New("no answer")}}
		if got, err := Decide(context.Background(), files, tr.repositories(), []Workload{w}); err == nil {
			t.Errorf("decided %+v without the Dockerfile", got)
		}
	})
	t.Run("a kind written after a comment", func(t *testing.T) {
		commented := strings.Replace(pod, "kind: Pod\n", "kind: # standalone workload\n  Pod\n", 1)
		got := decideOne(t, tree{"acme/a": {"web.yaml": commented}, "acme/b": {"web.yaml": pod}}, web)
		if got.Deploy != nil || !strings.Contains(got.DeployNote, "several manifests") {
			t.Errorf("deploy %+v (%s)", got.Deploy, got.DeployNote)
		}
	})
	t.Run("more parts to decode than documents are read", func(t *testing.T) {
		if m := parseManifest([]byte(strings.Repeat("--- #kind: Pod\n", maxManifestDocs+1))); !m.Unclear {
			t.Errorf("read as %+v", m)
		}
		if m := parseManifest([]byte(strings.Repeat("--- #kind: Pod\n", maxManifestDocs))); m.Unclear {
			t.Errorf("as many parts as are read: %+v", m)
		}
		// The documents of one part, which a carriage return alone does not
		// cut, are counted by themselves.
		one := "kind: ConfigMap\r---\r"
		if m := parseManifest([]byte("# kind: Pod\r" + strings.Repeat(one, maxManifestDocs) + "kind: ConfigMap\r")); !m.Unclear {
			t.Errorf("more documents in one part than are read: %+v", m)
		}
		if m := parseManifest([]byte("# kind: Pod\r" + strings.Repeat(one, maxManifestDocs-1) + "kind: ConfigMap\r")); m.Unclear {
			t.Errorf("as many documents in one part as are read: %+v", m)
		}
	})
}

// A project may name many files, and the path of one may end like those of
// others: a file is then at several places of the project and is looked at
// once.
func TestDecideLooksAtAComposeFileOnce(t *testing.T) {
	var configs []string
	files := map[string]string{}
	rel := "compose.yaml"
	for i := 0; i < 16; i++ {
		configs = append(configs, "/srv/web/"+rel)
		rel = "a/" + rel
	}
	deepest := strings.TrimPrefix(configs[15], "/srv/web/")
	for i := 0; i < 2000; i++ {
		files[fmt.Sprintf("d%d/%s", i, deepest)] = "services:\n  web:\n    image: ghcr.io/acme/web:1\n"
	}
	w := composeWorkload("web", "ghcr.io/acme/web:1")
	w.Compose.WorkingDir, w.Compose.ConfigFiles = "/srv/web", configs
	tr := tree{"acme/deploy": files}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := decideOne(t, tr, w)
	runtime.ReadMemStats(&after)
	if got.Deploy != nil || !strings.Contains(got.DeployNote, "several Compose files of the installed repositories") {
		t.Errorf("deploy %+v, note %q", got.Deploy, got.DeployNote)
	}
	t.Logf("%d KiB", (after.TotalAlloc-before.TotalAlloc)>>10)
}

// A variable of a large env is found without going through all of them, in
// every step.
func TestParseWorkflowLooksUpEnvOnce(t *testing.T) {
	var in strings.Builder
	in.WriteString("env:\n  X: \"\"\n")
	for i := 0; i < 60000; i++ {
		fmt.Fprintf(&in, "  k%s: 1\n", strconv.FormatInt(int64(i), 36))
	}
	in.WriteString("jobs:\n  b:\n    steps:\n")
	step := "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: " + strings.Repeat("${{env.X}}", 200) + "\n"
	in.WriteString(strings.Repeat(step, 120))
	if in.Len() > maxWorkflowBytes {
		t.Fatalf("%d bytes are not read at all", in.Len())
	}
	start := time.Now()
	raw, err := ParseWorkflow([]byte(in.String()))
	if err != nil {
		t.Fatal(err)
	}
	// The names are empty, and the file is read to its end.
	if took := time.Since(start); took > 5*raceSlowdown*time.Second || string(raw) != "{}" {
		t.Errorf("took %s and kept %s", took, raw)
	}
}

// A long name that is set stays one text, however often another is set after
// it and however many steps are given both.
func TestParseWorkflowKeepsTheNamesOfVariablesOnce(t *testing.T) {
	const long, rounds = 200000, 2000
	allocated := func(name string) uint64 {
		in := "jobs:\n  b:\n    steps:\n      - run: echo " + name + "=1 >> $GITHUB_ENV\n" +
			strings.Repeat("      - run: echo X=1 >> $GITHUB_ENV\n      - uses: docker/build-push-action@v6\n", rounds)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if raw, err := ParseWorkflow([]byte(in)); err != nil || string(raw) != "{}" {
			t.Fatalf("kept %s, %v", raw, err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	// What the steps take whatever the name is, is left out: with the race
	// detector it is a lot.
	short, used := allocated("A"), allocated(strings.Repeat("A", long))
	if used > short+long*rounds/4 {
		t.Errorf("%d bytes were allocated, %d with a short name", used, short)
	}
}

// A build of the Compose file that is given another directory than the one of
// the workflow builds another image, though both name one Dockerfile.
func TestDecideComposeBuildOfAnotherContext(t *testing.T) {
	tr := func(context string) tree {
		return tree{"acme/web": {
			"Dockerfile": "FROM scratch\nCOPY requirements.txt /\n", "prod/requirements.txt": "a==1\n", "dev/requirements.txt": "a==1\n",
			".github/workflows/b.yml": "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: ./prod\n          file: ./Dockerfile\n          push: true\n          tags: ghcr.io/acme/web:latest\n",
			"docker-compose.yml":      "services:\n  web:\n    image: ghcr.io/acme/web:dev\n    build:\n      context: " + context + "\n      dockerfile: ../Dockerfile\n",
		}}
	}
	w := onHost(composeWorkload("web", "ghcr.io/acme/web:dev"))
	if got := decideOne(t, tr("./dev"), w); got.Build != nil || got.Deploy != nil || !strings.Contains(got.DeployNote, "disagree") {
		t.Errorf("another directory: %+v, %+v (%s)", got.Build, got.Deploy, got.BuildNote)
	}
	if got := decideOne(t, tr("./prod"), w); got.Build == nil || got.Build.Dependencies != "prod" || got.Deploy == nil {
		t.Errorf("the same directory: %+v, %+v (%s)", got.Build, got.Deploy, got.BuildNote)
	}
}

// In PowerShell a backtick stands before the characters a backslash stands
// before elsewhere, and writes a line break and the like before others.
func TestEnvWritesPowerShell(t *testing.T) {
	const to = " >> $env:GITHUB_ENV"
	for run, want := range map[string]string{
		"echo \"A={`\"sha`\":`\"$env:GITHUB_SHA`\"}\"" + to:        "A",
		"echo \"A={`\"sha`\":`\"1`\"}\"" + to + " # as `\"json`\"": "A",
		"echo \"A=$(git log -1 --format=`\"%h`\")\"" + to:          "A",
		"echo \"A={`\"sha`\":1}\" >> \"${env:GITHUB_ENV}\"":        "A",
		"echo \"A=1\" >> ${Env:GITHUB_ENV}":                        "A",
		"echo \"A=1`nB=2\" >> ${env:GITHUB_ENV}":                   "A B",
		"echo \"A=C:\\dir\\\"" + to:                                "A",
		"echo \"A=`$5 ``x``\"" + to:                                "A",
		"echo \"A=1\"" + to + " # not `n":                          "A",
		"echo \"A=1`nB=2\"" + to:                                   "A B",
		"echo \"A=`\"1`\"`r`nB=2\"" + to:                           "A B",
		"echo \"A=C:\\`nB=2\"" + to:                                "A B",
		"echo \"A=`\"1`\"\"; echo \"B=2\"" + to:                    "B",
		"echo \"A=`\"1\"" + to:                                     "A",
	} {
		if names, ok := envWrites(run, "pwsh"); !ok || strings.Join(names, " ") != want {
			t.Errorf("%s sets %q, %v, want %q", run, names, ok, want)
		}
	}
	for _, run := range []string{"Get-Content x" + to, "echo \"$x=1\"" + to} {
		if names, ok := envWrites(run, "pwsh"); ok {
			t.Errorf("%s sets %q", run, names)
		}
	}
}

// endlessContext is over after a number of questions, whatever the clock.
type endlessContext struct {
	context.Context
	left int
}

func (c *endlessContext) Err() error {
	if c.left--; c.left < 0 {
		return context.DeadlineExceeded
	}
	return nil
}

// Also a decision with little to look at is not made after its time.
func TestDecideAfterItsTime(t *testing.T) {
	tr := tree{"acme/site": {"web.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  containers: [{name: app, image: nginx:1}]\n"}}
	w := kubeWorkload("web", "app", "nginx:1")
	w.Kube.Kind = "Pod"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := Decide(ctx, &testFiles{tree: tr}, tr.repositories(), []Workload{w}); err == nil {
		t.Errorf("decided %+v", got)
	}
}

// Every loop over what the repositories hold ends with the time of the
// decision, also where nothing matches.
func TestDecideEndsWithItsTime(t *testing.T) {
	pods := strings.Repeat("apiVersion: v1\nkind: Pod\nmetadata: {name: web}\nspec:\n  containers: [{name: other, image: nginx:1}]\n---\n", maxManifestDocs)
	files := map[string]string{}
	for i := 0; i < 20; i++ {
		files[fmt.Sprintf("m%d/pods.yaml", i)] = pods
	}
	for i := 0; i < 5000; i++ {
		files[fmt.Sprintf("d%d/compose.txt", i)] = ""
	}
	tr := tree{"acme/site": files}
	compose := composeWorkload("web", "ghcr.io/acme/web:1")
	compose.Compose.ConfigFiles = []string{"/srv/shop-infra/x/compose.txt"}
	for name, w := range map[string]Workload{"Compose": compose, "Kubernetes": kubeWorkload("web", "app", "nginx:1")} {
		if w.Kube != nil {
			w.Kube.Kind = "Pod"
		}
		var many []Workload
		for i := 0; i < 200; i++ {
			w.Key = fmt.Sprintf("%s-%d", name, i)
			many = append(many, w)
		}
		// Enough for the repositories to be read, and for a part of the
		// workloads.
		ctx := &endlessContext{context.Background(), 400}
		if _, err := Decide(ctx, &testFiles{tree: tr}, tr.repositories(), many); err == nil {
			t.Errorf("%s: a decision whose time is over decided something", name)
		}
		if _, err := Decide(context.Background(), &testFiles{tree: tr}, tr.repositories(), many); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What else a run does has no say in what it sets.
func TestEnvWritesReadsWhatStandsAround(t *testing.T) {
	for _, run := range []string{
		"set -euo pipefail\nIFS=$'\\n\\t'",
		"X=$'it\\'s'",
		"X=\"${LIST//$'\\n'/ }\"",
		"X=\"${LIST//$'\\''/}\"",
		"X=\"${LIST//'\"'/}\"",
		"X=\"${LIST//'$'/\\'}\"",
		"while IFS= read -r l; do x \"$l\"; done < <(git ls-files | grep '(a')",
		"make 2> >(tee errors.log >&2)",
		"diff <(sort a) <(sort b)",
		"((n << 1)) || true\nfor ((i=0; i<3; i++)); do x; done",
		"if [[ $X =~ ^v([0-9]+)(\\.|$) ]]; then x; fi",
		"docker run -e \"ENV=${ENV:-prod}\" x",
		"cat <<'EOF' > x\nit's\nEOF",
	} {
		names, ok := envWrites(run+"\necho \"A=1\" >> \"$GITHUB_ENV\"", "")
		if !ok || strings.Join(names, " ") != "A" {
			t.Errorf("behind %q sets %q, %v", run, names, ok)
		}
	}
	for _, tc := range []struct{ run, in, want string }{
		{"echo A=1 >> \"%GITHUB_ENV%\"", "cmd", "A"},
		{"REM In GITHUB_ENV\necho A=1>>\"%github_env%\"", "cmd", "A"},
		{"type x>>%github_env%", "cmd", "?"},
		{"echo A=1 >> $github_env", "bash", "?"},
		{"if defined GITHUB_ENV (\n  echo A=1>>\"%GITHUB_ENV%\"\n)", "cmd", "?"},
		{"if not \"%GITHUB_ENV%\"==\"\" (echo A=1>>\"%GITHUB_ENV%\")", "cmd", "?"},
		{"if exist \"%GITHUB_ENV%\" echo A=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"if defined X (echo A=1>>\"%GITHUB_ENV%\") else (echo B=1>>\"%GITHUB_ENV%\")", "cmd", "?"},
		{"if defined GITHUB_ENV type x>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"echo A=1 >> \"$GITHUB_ENV\"\nn=$(wc -l < \"$GITHUB_ENV\")", "bash", "?"},
		{"echo A=1 >> \"$GITHUB_ENV\"\nexport N=$(grep -c x \"$GITHUB_ENV\")", "bash", "?"},
		{"n=\"$(cat \"$GITHUB_ENV\")\" x", "bash", "?"},
		{"f=$(echo \"$GITHUB_ENV\")\n./more.sh >> $f", "bash", "?"},
		{"d=${GITHUB_ENV%/*}", "bash", "?"},
		{": \"${F:=$GITHUB_ENV}\"\necho A=1 >> \"$F\"", "bash", "?"},
		{": \"${F=${GITHUB_ENV}}\"\necho A=1 >> \"$F\"", "bash", "?"},
		{"echo \"${F:-$GITHUB_ENV}\"\necho A=1 >> $GITHUB_ENV", "bash", "A"},
		{"printf -v F %s \"$GITHUB_ENV\"\necho A=1 >> \"$F\"", "bash", "?"},
		{"read -r F <<< \"$GITHUB_ENV\"\necho A=1 >> \"$F\"", "bash", "?"},
		{"n=$(cat $GITHUB_ENV)$(./x >> $GITHUB_ENV)", "bash", "?"},
		{"REM Export it to GITHUB_ENV\necho A=1>>\"%GITHUB_ENV%\"", "cmd", "A"},
		{"echo A=%ProgramFiles(x86)%\\Kits>>\"%GITHUB_ENV%\"", "cmd", "A"},
		{"echo A=1^&2>>\"%GITHUB_ENV%\"", "cmd", "A"},
		{"if x (echo B=1) else echo A=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"echo A=1) else echo B=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"if [ -n \"${GITHUB_ENV+x}\" ]; then echo A=1 >> \"$GITHUB_ENV\"; fi", "bash", "A"},
		{"X=${GITHUB_ENV:+y}; echo A=1 >> \"$GITHUB_ENV\"", "bash", "A"},
		{"./more.sh ${GITHUB_ENV:+$GITHUB_ENV}", "bash", "?"},
		{"./more.sh \"${GITHUB_ENV%/*}\"", "bash", "?"},
		{"ls \"${GITHUB_ENV%/*}\"\necho A=1 >> $GITHUB_ENV", "bash", "A"},
		{"echo A=1 >> \"$GITHUB_ENV\"\nwc -l < \"$GITHUB_ENV\"", "bash", "A"},
		{"while read -r l; do x; done < $GITHUB_ENV\necho A=1 >> $GITHUB_ENV", "bash", "A"},
		{"echo \"$(wc -l < \"$GITHUB_ENV\") lines\"\necho A=1 >> $GITHUB_ENV", "bash", "?"},
		{"x \"$(echo B=1 >> $GITHUB_ENV)\"", "bash", "?"},
		{"x \"$( (./more.sh $GITHUB_ENV) )\"", "bash", "?"},
		{"GITHUB_ENV=\"${GITHUB_ENV:-/dev/null}\"\necho A=1 >> \"$GITHUB_ENV\"", "bash", "A"},
		{"GITHUB_ENV=x\necho A=1 >> \"$GITHUB_ENV\"", "bash", "?"},
		{": \"${GITHUB_ENV:=/dev/null}\"\necho A=1 >> \"$GITHUB_ENV\"", "bash", "A"},
		{"echo A=1>>\"${{ github.env }}\"", "cmd", "A"},
		{"type x>>${{ github.env }}", "cmd", "?"},
		{": \"${GITHUB_ENV:?}\"\ntouch \"$GITHUB_ENV\"\necho A=1 >> $GITHUB_ENV", "bash", "A"},
		{": > $GITHUB_ENV\necho A=1 >> $GITHUB_ENV", "bash", "A"},
		{"echo A=1>>\"%GITHUB_ENV%\"", "cmd", "A"},
		{"@echo off\nREM x\nif x (\n  echo A=C:\\new dir>>%GITHUB_ENV%\n)", "cmd", "A"},
		{"(echo A=1)>>\"%GITHUB_ENV%\"", "cmd", "A"},
		{"echo A=1 & echo B=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"if x echo A=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"type x>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"echo %N%=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"x ^\necho A=1>>\"%GITHUB_ENV%\"", "cmd", "?"},
		{"echo A=1>>!GITHUB_ENV!", "cmd", "?"},
		{"echo \"A=1\\nB=1\" >> $GITHUB_ENV", "bash", "A"},
		{"echo \"A=1\\nB=1\" >> $GITHUB_ENV", "sh", "A B"},
		{"echo \"A=C:\\new\" >> $GITHUB_ENV", "sh", "?"},
		{"echo -e \"A=1\\nB=1\" >> $GITHUB_ENV", "bash", "A B"},
		{"echo A=1 >> \"%GITHUB_ENV%\"", "", "?"},
		{"echo A=1 >> $GITHUB_ENV", "python", "?"},
		{"echo A=1 >> $GITHUB_ENV", "bash -el {0}", "A"},
		{"echo A=1 >> $GITHUB_ENV", "/bin/sh -e {0}", "A"},
		{"echo \"A=1\" >> \"${{ format('{0}', github.env) }}\"", "bash", "?"},
		{"echo $'A=1\\nB=2' >> $GITHUB_ENV", "bash", "?"},
		{"echo A=$'1' >> $GITHUB_ENV", "bash", "A"},
		{"{\n  echo \"E=${ENV:-prod}\"\n  echo \"A=1\"\n} >> \"$GITHUB_ENV\"", "bash", "E A"},
		{"{\n  echo \"E=${ENV:-prod}\"\n  echo \"A=1\"\n} >> \"$GITHUB_ENV\"", "", "E A"},
	} {
		names, ok := envWrites(tc.run, tc.in)
		got := strings.Join(names, " ")
		if !ok {
			got = "?"
		}
		if got != tc.want {
			t.Errorf("%q in %q sets %q, want %q", tc.run, tc.in, got, tc.want)
		}
	}
}

func TestEnvWritesPowerShellTexts(t *testing.T) {
	const to = " >> $env:GITHUB_ENV"
	for run, want := range map[string]string{
		"if ($env:GITHUB_ENV) {\n  echo \"A=1\"" + to + "\n}":                               "?",
		"if (Test-Path $env:GITHUB_ENV) { echo \"A=1\"" + to + " }":                         "?",
		"if (-not [string]::IsNullOrEmpty($env:GITHUB_ENV)) { echo \"A=1\"" + to + " } # x": "?",
		"if ($env:GITHUB_ENV -ne '' -and $X.a(1)) { echo \"A=1\"" + to + " }":               "?",
		"if ($IsLinux) { echo \"A=1\"" + to + " }":                                          "?",
		"if ($X) { echo \"A=1\"" + to + " } else { echo \"B=1\"" + to + " }":                "?",
		"if (Add-Content $env:GITHUB_ENV x) { echo \"A=1\"" + to + " }":                     "?",
		"echo \"A=1\" >> $env:github_env":                                                   "A",
		"Get-Content x >> $env:github_env":                                                  "?",
		"# ===== Names =====\n\"A=1\"" + to:                                                 "A",
		"# The name of `web`\necho \"A=1\"" + to:                                            "A",
		"x `\necho \"A=1\"" + to:                                                            "?",
		"x \"# `\necho \"A=1\"" + to:                                                        "?",
		"x # `web`\necho \"A=1\"" + to:                                                      "A",
		"echo \"A=1\"" + to + " `\n  ; echo \"B=1\"" + to:                                   "?",
		"\"A=1\",\n# x\n\"B=1\"" + to:                                                       "?",
		"\"A=1\"" + to:                                                                      "A",
		"'A=1'" + to:                                                                        "A",
		"\"A=C:\\new\\text\"" + to:                                                          "A",
		"echo \"A=C:\\new\\text\"" + to:                                                     "A",
		"Write-Output 'A=C:\\new'" + to:                                                     "A",
		"echo \"A=1\" \"B=2\"" + to:                                                         "A B",
		"echo \"A=1\", \"B=2\"" + to:                                                        "?",
		"\"A=1\",\n\"B=2\"" + to:                                                            "?",
		"@(\n  \"A=1\"\n  \"B=2\"\n)" + to:                                                  "?",
		"@\"\nA=1\nB=2\n\"@" + to:                                                           "?",
		"\"A={0}\" -f $x" + to:                                                              "?",
		"$lines" + to:                                                                       "?",
		"\"A=1\" | Out-File $env:GITHUB_ENV":                                                "?",
		"Add-Content $env:GITHUB_ENV \"A=1\"":                                               "?",
		"$x = 1\n\"A=1\"" + to + "\n\"B=2\"" + to:                                           "A B",
	} {
		names, ok := envWrites(run, "")
		got := strings.Join(names, " ")
		if !ok {
			got = "?"
		}
		if got != want {
			t.Errorf("%s sets %q, want %q", run, got, want)
		}
	}
}

func TestParseWorkflowReadsTheDefaultShell(t *testing.T) {
	const run = "    steps:\n      - run: echo V=1 >> $GITHUB_ENV\n"
	const build = "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ env.IMAGE }}:1\n"
	const python = "defaults:\n  run:\n    shell: python\n"
	for what, tc := range map[string]struct {
		in    string
		known bool
	}{
		"none":                  {"env:\n  IMAGE: ghcr.io/acme/web\njobs:\n  b:\n" + run + build, true},
		"of the file":           {python + "env:\n  IMAGE: ghcr.io/acme/web\njobs:\n  b:\n" + run + build, false},
		"of the job":            {"env:\n  IMAGE: ghcr.io/acme/web\njobs:\n  b:\n    " + strings.ReplaceAll(strings.TrimSpace(python), "\n", "\n    ") + "\n" + run + build, false},
		"of the step":           {python + "env:\n  IMAGE: ghcr.io/acme/web\njobs:\n  b:\n" + run + "        shell: bash\n" + build, true},
		"a directory, no shell": {"defaults:\n  run:\n    working-directory: web\nenv:\n  IMAGE: ghcr.io/acme/web\njobs:\n  b:\n" + run + build, true},
	} {
		out, err := ParseWorkflow([]byte(tc.in))
		if err != nil {
			t.Fatal(err)
		}
		image, unsure := strings.Contains(string(out), "ghcr.io/acme/web"), strings.Contains(string(out), `"unsure":true`)
		if !image || unsure == tc.known {
			t.Errorf("%s: reads %s", what, out)
		}
	}
}

// What a step before may have changed stays one, whatever the file gives it.
func TestDecideBuildUnderADoubtfulName(t *testing.T) {
	const own = "acme/web:Dockerfile"
	const behind = "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          file: Dockerfile.legacy\n          tags: ghcr.io/acme/web:${{ github.ref_name }}\n"
	const run = "      - run: |\n          echo A=1 >> $GITHUB_ENV\n          echo \"V=x\"\n"
	push := func(with string) string {
		return "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          " + with + "\n"
	}
	meta := func(images string) string {
		return "      - uses: docker/metadata-action@v5\n        id: meta\n        with:\n          images: " + images + "\n" + push("tags: ${{ steps.meta.outputs.tags }}")
	}
	for name, tc := range map[string]struct{ v, steps, want string }{
		"no name":                        {"''", run + push("tags: ghcr.io/${{ env.V }}:latest") + behind, ""},
		"no reference at all":            {"''", run + push("tags: ${{ env.V }}") + behind, ""},
		"no reference of a list":         {"\"x:1,\"", run + push("tags: ${{ env.V }}") + behind, ""},
		"no output":                      {"''", run + push("outputs: \"type=registry,name=${{ env.V }}\"") + behind, ""},
		"no image":                       {"''", run + meta("${{ env.V }}") + behind, ""},
		"an output pushed by a variable": {"x", "      - run: echo \"E=push=true\" >> $GITHUB_ENV\n" + push("outputs: \"type=image,name=ghcr.io/acme/web:latest,${{ env.E }}\"") + behind, ""},
		"an output of no push":           {"x", push("outputs: \"type=local,${{ env.E }}\"") + behind, "acme/web:Dockerfile.legacy"},
		"no name of an image":            {"''", run + meta("name=${{ env.V }}") + behind, ""},
		"an attribute":                   {"x=y", run + meta("\"name=,${{ env.V }}\"") + behind, ""},
		"an image left out":              {"'false'", run + meta("\"name=ghcr.io/acme/web,enable=${{ env.V }}\"") + behind, ""},
		"given by its own env":           {"''", strings.ReplaceAll(run, "      - run", "      - env:\n          V: a\n        run") + push("tags: ghcr.io/${{ env.V }}:latest") + behind, ""},
		"the path by another name":       {"''", "      - env:\n          OUT: ${{ github.env }}\n        run: ./more.sh >> $OUT\n" + push("tags: ghcr.io/${{ env.V }}:latest") + behind, ""},
		"the tag of another":             {"stable", run + push("tags: ghcr.io/acme/worker:${{ env.V }}") + push("tags: ghcr.io/acme/web:latest"), own},
		"no tag of another":              {"''", run + push("tags: ghcr.io/acme/worker:${{ env.V }}") + push("tags: ghcr.io/acme/web:latest"), own},
		"the tag of its own":             {"''", run + push("tags: ghcr.io/acme/web:v${{ env.V }}-${{ github.sha }}"), own},
		"the digest of another":          {strings.Repeat("a", 64), run + push("tags: ghcr.io/acme/worker@sha256:${{ env.V }}") + push("tags: ghcr.io/acme/web:latest"), own},
		"the path behind an alias":       {"''", "      - env: &e\n          OUT: ${{ github.env }}\n        uses: x/y@v1\n      - env: *e\n        run: ./more.sh >> $OUT\n" + push("tags: ghcr.io/${{ env.V }}:latest") + behind, ""},
		"its digest":                     {"''", run + push("tags: ghcr.io/acme/web@sha256:${{ env.V }}"), own},
		"no tag, and another":            {"''", run + push("tags: ghcr.io/acme/web:${{ env.V }}") + behind, ""},
		"a port":                         {"5000", run + push("tags: localhost:${{ env.V }}/web") + behind, ""},
		"set nowhere":                    {"''", push("tags: ghcr.io/acme${{ env.V }}/web:latest") + strings.ReplaceAll(behind, "acme/web", "acme/worker"), own},
	} {
		t.Run(name, func(t *testing.T) {
			flow := "env:\n  V: " + tc.v + "\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n" + tc.steps
			got := decideOne(t, tree{"acme/web": {"Dockerfile": "FROM alpine:3\n", "Dockerfile.legacy": "FROM alpine:3\n", ".github/workflows/a.yml": flow}}, composeWorkload("web", "ghcr.io/acme/web:latest"))
			built := ""
			if got.Build != nil {
				built = got.Build.Repository + ":" + got.Build.Dockerfile
			}
			if built != tc.want {
				t.Errorf("built by %q (%s), want %q", built, got.BuildNote, tc.want)
			}
		})
	}
}

// A step is left out only when it is written in a way that pushes nothing:
// the image is not taken to be built by the step that is left.
func TestDecideBuildBesideAStepThatIsNotRead(t *testing.T) {
	const own, behind = "Dockerfile", "Dockerfile.legacy"
	for with, want := range map[string]string{
		// Not pushed.
		"tags: ghcr.io/acme/web:1":                                            behind,
		"push: false\ntags: ghcr.io/acme/web:1":                               behind,
		"push: 'False'\ntags: ghcr.io/acme/web:1":                             behind,
		"tags: ghcr.io/acme/web:1\noutputs: type=docker":                      behind,
		"tags: ghcr.io/acme/web:1\noutputs: type=oci,dest=x.tar":              behind,
		"tags: ghcr.io/acme/web:1\noutputs: ./out":                            behind,
		"tags: ghcr.io/acme/web:1\noutputs: type=image,push=false":            behind,
		"tags: ghcr.io/acme/web:1\noutputs: type=image,name=ghcr.io/acme/web": behind,
		"push: true": behind,
		"push: true\ntags: '# ghcr.io/acme/web:1'": behind,
		// Pushed under the name, beside the other one.
		"push: true\ntags: ghcr.io/acme/web:1":                                  "",
		"push: ${{ github.ref }}\ntags: ghcr.io/acme/web:1":                     "",
		"push: true\noutputs: type=image,name=ghcr.io/acme/web:1":               "",
		"push: true\noutputs: type=image,name=ghcr.io/acme/web:1,push=false":    "",
		"push: ${{ inputs.push }}\noutputs: type=image,name=ghcr.io/acme/web:1": "",
		"outputs: type=image,name=ghcr.io/acme/web:1,push=1":                    "",
		"outputs: type=registry,name=ghcr.io/acme/web:1":                        "",
		"push: true\ntags: |\n  \"ghcr.io/acme/web:1\"":                         "",
		"push: true\ntags: |\n  \"ghcr.io/acme/web:${{ github.sha }}\"":         "",
		// Not read.
		"push: true\ntags: |\n  \"ghcr.io/acme/web:1":                                   "",
		"push: true\ntags: ghcr.io/acme/web:1;ghcr.io/acme/web:2":                       "",
		"push: maybe\ntags: ghcr.io/acme/web:1":                                         "",
		"outputs: type=image,name=ghcr.io/acme/web:1,${{ env.E }}":                      "",
		"outputs: type=image,name=ghcr.io/acme/web:1,push":                              "",
		"tags: ghcr.io/acme/web:1\noutputs: type=image,oci-mediatypes=true${{ env.E }}": "",
		"outputs: type=other,name=x":                                                    "",
		"outputs: ${{ env.E }}":                                                         "",
		"outputs: |\n  \"type=image\",\"name=ghcr.io/acme/web:1\",push=true":            "",
		"outputs: |\n  type=image,\"name=ghcr.io/acme/web:1\",push=true":                "",
		"outputs: type=${{ env.E }}":                                                    "",
		"outputs: type=image,push=true${{ env.E }}":                                     "",
		"outputs: type=registry,oci-mediatypes=true${{ env.E }}":                        "",
		"tags: ghcr.io/acme/worker:1\noutputs: type=registry,x=true${{ env.E }}":        "",
		"tags: ghcr.io/acme/worker:1\noutputs: type=${{ env.E }}":                       "",
		"tags: ghcr.io/acme/worker:1\noutputs: type=image,push=true${{ env.E }}":        "",
		"push: true\noutputs: type=registry":                                            "",
		// Of another name.
		"tags: ghcr.io/acme/worker:1\noutputs: type=registry":                      behind,
		"tags: ghcr.io/acme/worker:1\noutputs: type=image,push=${{ inputs.push }}": behind,
		"push: true\ntags: |\n  \"ghcr.io/acme/worker:1\"":                         behind,
	} {
		flow := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          " + strings.ReplaceAll(with, "\n", "\n          ") +
			"\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          file: Dockerfile.legacy\n          tags: ghcr.io/acme/web:${{ github.ref_name }}\n"
		got := decideOne(t, tree{"acme/web": {own: "FROM alpine:3\n", behind: "FROM alpine:3\n", ".github/workflows/a.yml": flow}}, composeWorkload("web", "ghcr.io/acme/web:latest"))
		built := ""
		if got.Build != nil {
			built = got.Build.Dockerfile
		}
		if built != want {
			t.Errorf("beside %q: built by %q (%s), want %q", with, built, got.BuildNote, want)
		}
	}
	for images, want := range map[string]string{
		"ghcr.io/acme/web":                        "",
		"name=ghcr.io/acme/web,enable=true":       "",
		"'\"name=ghcr.io/acme/web\",enable=true'": "",
		"'\"ghcr.io/acme/web\"'":                  "",
		"name=ghcr.io/acme/web,enable=false":      behind,
		"ghcr.io/acme/worker":                     behind,
		"'ghcr.io/acme/web ghcr.io/acme/worker'":  "",
		"'# ghcr.io/acme/web'":                    behind,
	} {
		flow := "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/metadata-action@v5\n        id: m\n        with:\n          images: " + images +
			"\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ${{ steps.m.outputs.tags }}\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          file: Dockerfile.legacy\n          tags: ghcr.io/acme/web:${{ github.ref_name }}\n"
		got := decideOne(t, tree{"acme/web": {own: "FROM alpine:3\n", behind: "FROM alpine:3\n", ".github/workflows/a.yml": flow}}, composeWorkload("web", "ghcr.io/acme/web:latest"))
		built := ""
		if got.Build != nil {
			built = got.Build.Dockerfile
		}
		if built != want {
			t.Errorf("beside the images %q: built by %q (%s), want %q", images, built, got.BuildNote, want)
		}
	}
}

// The files of the default branch are not the ones a job builds from that
// checks out another one.
func TestDecideBuildOfACheckedOutRef(t *testing.T) {
	const more = "      - uses: actions/checkout@v4\n        with:\n          ref: "
	for name, tc := range map[string]struct {
		checkout string
		want     bool
	}{
		"none":                       {"      - uses: actions/checkout@v4\n", true},
		"empty":                      {more + "''\n", true},
		"the default branch":         {more + "main\n", true},
		"the default branch whole":   {more + "refs/heads/main\n", true},
		"written both ways":          {more + "main\n" + more + "refs/heads/main\n", true},
		"what started the run":       {more + "${{ github.sha }}\n", true},
		"another branch":             {more + "release/1.x\n", false},
		"a tag of the same name":     {more + "refs/tags/main\n", false},
		"a variable":                 {more + "${{ env.BRANCH }}\n", false},
		"a variable of the default":  {more + "${{ env.DEFAULT }}\n", true},
		"a variable that may change": {"      - run: jq -r .env x.json >> $GITHUB_ENV\n" + more + "${{ env.BRANCH }}\n", false},
		"behind several":             {more + "main\n" + more + "refs/heads/main\n" + more + "a\n" + more + "b\n", false},
		"longer than is kept":        {more + strings.Repeat("a", maxPathBytes+1) + "\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			flow := "env:\n  BRANCH: release/1.x\n  DEFAULT: main\njobs:\n  b:\n    steps:\n" + tc.checkout + "      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          context: .\n          tags: ghcr.io/acme/web:stable\n"
			got := decideOne(t, tree{"acme/web": {"Dockerfile": "FROM alpine:3\n", ".github/workflows/a.yml": flow}}, composeWorkload("web", "ghcr.io/acme/web:stable"))
			if (got.Build != nil) != tc.want {
				t.Errorf("built by %+v (%s)", got.Build, got.BuildNote)
			}
		})
	}
}

// What a run was read to set is not relied on alone.
func TestDecideBuildBehindARunThatMayRenameIt(t *testing.T) {
	flow := func(static, run string) string {
		return "env:\n  IMAGE_NAME: " + static + "\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          " +
			strings.ReplaceAll(run, "\n", "\n          ") + "\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/${{ env.IMAGE_NAME }}:latest\n"
	}
	other := map[string]string{"Dockerfile": "FROM alpine:3\n", ".github/workflows/a.yml": "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/web:${{ github.ref_name }}\n"}
	for name, tc := range map[string]struct {
		static, run string
		other       bool
		want        string // the repository of the Dockerfile
	}{
		"not read, and nothing of the name":       {"acme/web", "jq -r .env x.json >> $GITHUB_ENV", false, "acme/web"},
		"not read, and the name is read":          {"acme/web", "x \"${IMAGE_NAME}\" $IMAGE_NAME ${{ env.IMAGE_NAME }} >> $GITHUB_ENV", false, "acme/web"},
		"not read, and the name is written":       {"acme/web", "x IMAGE_NAME >> $GITHUB_ENV", false, ""},
		"not read, and another builds it":         {"acme/web-dev", "jq -r .env x.json >> $GITHUB_ENV", true, ""},
		"not read, and another builds it as well": {"acme/web", "jq -r .env x.json >> $GITHUB_ENV", true, ""},
		"read":                                     {"acme/web-dev", "echo \"SHA=1\" >> $GITHUB_ENV", true, "acme/legacy"},
		"read, and the name is read":               {"acme/web-dev", "echo \"SHA=$IMAGE_NAME\" >> $GITHUB_ENV", true, "acme/legacy"},
		"read, and the name is given a value":      {"acme/web-dev", "echo \"SHA=1\" >> $GITHUB_ENV\necho \"IMAGE_NAME=acme/web\" >> \"$file\"", true, ""},
		"the same, and nothing else builds it":     {"acme/web", "echo \"SHA=1\" >> $GITHUB_ENV\nIMAGE_NAME=x ./more.sh", false, "acme/web"},
		"given a value behind the mark of a break": {"acme/web-dev", "echo \"SHA=1\" >> $GITHUB_ENV\nx \"\\nIMAGE_NAME=acme/web\"", true, ""},
		"no word of the file":                      {"acme/web-dev", "IMAGE_NAME=acme/web make", true, "acme/legacy"},
	} {
		t.Run(name, func(t *testing.T) {
			in := tree{"acme/web": {"Dockerfile": "FROM alpine:3\n", ".github/workflows/a.yml": flow(tc.static, tc.run)}}
			if tc.other {
				in["acme/legacy"] = other
			}
			got := decideOne(t, in, composeWorkload("web", "ghcr.io/acme/web:latest"))
			repository := ""
			if got.Build != nil {
				repository = got.Build.Repository
			}
			if repository != tc.want {
				t.Errorf("built by %q (%s), want %q", repository, got.BuildNote, tc.want)
			}
		})
	}
}
