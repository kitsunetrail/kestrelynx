package remediation

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// recordingGitHub is the fake GitHub that also keeps the commit messages.
type recordingGitHub struct {
	*fakePRGitHub
	messages []string
}

func (g *recordingGitHub) CreateCommit(ctx context.Context, repo, message, tree string, parents []string) (string, error) {
	g.messages = append(g.messages, message)
	return g.fakePRGitHub.CreateCommit(ctx, repo, message, tree, parents)
}

// runRecording is prHarness.run with the commit messages kept.
func runRecording(h *prHarness, gh *recordingGitHub, plan Plan) PRStageResult {
	h.t.Helper()
	h.clock = h.clock.Add(24 * time.Hour)
	now := h.clock
	stage, err := NewPRStage(PRStageConfig{GitHub: gh, Source: h.gh, Resolver: h.gh, Store: h.store, Limits: h.limits, Now: func() time.Time { return now }, UsesApp: h.usesApp})
	if err != nil {
		h.t.Fatal(err)
	}
	res := stage.Run(context.Background(), PRStageInput{Plan: plan, Containers: h.containers, Mappings: h.mappings,
		Kubernetes: h.kube, Kustomize: h.kust, HelmValues: h.helm, Management: h.management})
	h.gh.checkInvariants(h.t)
	return res
}

// publicScenario is one kind of update that ends in one pull request. The
// values of its environment are told apart from what the files say.
type publicScenario struct {
	name string
	// kind is the kind the marker names, prefix the branch prefix.
	kind, prefix string
	// image says the update names a candidate tag.
	image bool
	// path is the edited file and files what the repository holds that the
	// public text may repeat.
	path  string
	files []string
	// workload is a workload key the body of a private repository says.
	workload string
	build    func(t *testing.T) (*prHarness, Plan)
}

const (
	secretProject  = "secret-project"
	secretWebKey   = "compose/secret-project/web"
	secretNS       = "secret-ns"
	secretKubeKey  = "deployment/secret-ns/web/app"
	secretKubeFile = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.25.3\n"
	secretKustApp  = "deployment/secret-ns/secret-api/secret-app"
	secretKustSide = "deployment/secret-ns/secret-api/secret-sidecar"
	secretKustCron = "cronjob/secret-ns/secret-report/secret-job"
	secretDFKey    = "compose/secret-project/secret-svc"
	secretLangKey  = "compose/secret-project/secret-lang"
)

func secretItemIDs(it *Item) {
	it.Current.ManifestDigest = "sha256:" + hex64('9')
	it.BaselineScan, it.CandidateScan = "secret-scan-base", "secret-scan-candidate"
}

func secretManagement(workload string) []WorkloadChains {
	return []WorkloadChains{{Workload: workload, Chains: [][]ChainOwner{{
		{Kind: OwnerKubernetes, Resource: ResourceDeployment, Name: "secret-object", Scope: secretNS},
		{Kind: OwnerHelm, Name: "secret-release", Scope: secretNS, Confidence: ConfidenceClaimed},
		{Kind: OwnerFlux, ResourceID: ResourceIDFluxKustomization, Name: "secret-flux", Scope: "secret-flux-ns", Confidence: ConfidenceClaimed},
	}}}}
}

func secretCompose(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	h := newPRHarness(t)
	d := configKey('a').Digest
	mk := func(name, project, service string) inventory.Container {
		return inventory.Container{Name: name, Workload: inventory.Workload{Kind: inventory.WorkloadCompose, Group: project, Name: service},
			Image: inventory.RunningImage{Ref: "nginx:1.25.3", Config: d}}
	}
	h.containers = []inventory.Container{mk("secret-ctr-web", secretProject, "web"), mk("secret-ctr-worker", secretProject, "worker"), mk("secret-ctr-extra", "secret-other", "secret-extra")}
	for i := range h.mappings {
		m := &h.mappings[i]
		m.Project, m.Workload = secretProject, "compose/"+secretProject+"/"+m.Service
	}
	it := nginxItem("1.25.4", '1', []string{"CVE-1"}, []string{"CVE-2"})
	secretItemIDs(&it)
	it.Services = []ServiceRef{
		{Project: secretProject, Service: "web", Container: "secret-ctr-web", Workload: secretWebKey},
		{Project: secretProject, Service: "worker", Container: "secret-ctr-worker", Workload: "compose/secret-project/worker"},
		{Project: "secret-other", Service: "secret-extra", Container: "secret-ctr-extra", Workload: "compose/secret-other/secret-extra"},
	}
	return h, testPlan(it)
}

func secretKube(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	h := newKubePRHarness(t)
	h.gh.commitFiles(testRepo, "main", map[string]string{"apps/web.yaml": secretKubeFile})
	h.gh.humanMoved = map[string]bool{}
	c := kubeContainerOf("secret-pod-1", "web", "app", kubeRunning, "nginx:1.25.3", 'a')
	c.Name, c.Workload.Group = "secret-ns/secret-pod-1/app", secretNS
	h.containers = []inventory.Container{c}
	h.kube = []KubernetesMapping{kubeMapping(secretKubeKey, "apps/web.yaml")}
	h.management = secretManagement(secretKubeKey)
	it := kubeItemOf(kubeRunning, 'a', "1.25.4", '1', secretKubeKey)
	secretItemIDs(&it)
	it.Management = secretManagement(secretKubeKey)
	return h, kubePlan(it)
}

// secretKustContainers moves the containers of the Kustomize and Helm
// harnesses to names that no file says.
func secretKustContainers(h *prHarness) Item {
	mk := func(kind inventory.WorkloadKind, workload, pod, container string) inventory.Container {
		c := kustContainer(kind, workload, pod, container, kustRunningID, "nginx:1.25.3", 'a')
		c.Name, c.Workload.Group = secretNS+"/"+pod+"/"+container, secretNS
		return c
	}
	h.containers = []inventory.Container{
		mk(inventory.WorkloadDeployment, "secret-api", "secret-pod-1", "secret-app"),
		mk(inventory.WorkloadDeployment, "secret-api", "secret-pod-1", "secret-sidecar"),
		mk(inventory.WorkloadCronJob, "secret-report", "secret-pod-2", "secret-job"),
	}
	h.management = secretManagement(secretKustApp)
	it := kustItem(secretKustApp, secretKustSide, secretKustCron)
	secretItemIDs(&it)
	it.Management = secretManagement(secretKustApp)
	return it
}

func secretKustomize(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	h := newKustPRHarness(t)
	it := secretKustContainers(h)
	h.kust = kustMapping(secretKustSide, secretKustCron)
	h.kust[0].Workload = secretKustApp
	return h, kustPlan(it)
}

func secretHelm(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	h := newHelmPRHarness(t)
	it := secretKustContainers(h)
	h.helm = helmMapping("image", secretKustSide, secretKustCron)
	h.helm[0].Workload = secretKustApp
	return h, kustPlan(it)
}

func secretDockerfile(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	h := newDFPRHarness(t)
	it := dfPlanItem("3.12.5-slim", '5', []string{"CVE-1"}, []string{"CVE-2"})
	it.Workloads = []string{secretDFKey}
	e := &it.Entities[0]
	e.Services = []ServiceRef{{Project: secretProject, Service: "secret-svc", Container: "secret-ctr", Workload: secretDFKey}}
	e.Running.Ref = "registry.internal.example/secret-img:1"
	e.Running.ManifestDigest = "sha256:" + hex64('9')
	e.BaselineScan, e.CandidateScan = "secret-scan-base", "secret-scan-candidate"
	return h, dfPlan(it)
}

func secretLanguage(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	fx := langFixtures()["npm"]
	h := langHarness(t, fx)
	it := h.langItem(fx)
	it.Workloads = []string{secretLangKey}
	it.Packages[0].Origins = []FindingOrigin{{Entity: "secret-entity"}}
	return h, prLangPlan(it)
}

func secretRemovalItem(t *testing.T) RemovalItem {
	t.Helper()
	it := rmPRItem(t)
	it.Workloads = []string{"compose/secret-project/secret-web"}
	it.Images = append([]RemovalImageState(nil), it.Images...)
	img := &it.Images[0]
	img.Image.Ref = "registry.internal.example/secret-img:web"
	img.Containers = append([]RemovalObserved(nil), img.Containers...)
	img.Containers[0].Name = "secret-ctr"
	return it
}

func secretRemoval(t *testing.T) (*prHarness, Plan) {
	t.Helper()
	return rmPRHarness(t), rmPRPlan(secretRemovalItem(t))
}

func publicScenarios() []publicScenario {
	return []publicScenario{
		{name: "compose", prefix: composeBranchPrefix, image: true, path: "compose.yml", files: []string{composeYML}, workload: secretWebKey, build: secretCompose},
		{name: "kubernetes", kind: prKindKubernetes, prefix: kubernetesBranchPrefix, image: true, path: "apps/web.yaml", files: []string{secretKubeFile}, workload: secretKubeKey, build: secretKube},
		{name: "kustomize", kind: prKindKustomize, prefix: kustomizeBranchPrefix, image: true, path: kustPath, files: []string{kustFile}, workload: secretKustApp, build: secretKustomize},
		{name: "helm", kind: prKindHelm, prefix: helmBranchPrefix, image: true, path: helmPath, files: []string{helmFile}, workload: secretKustApp, build: secretHelm},
		{name: "dockerfile", kind: prKindDockerfile, prefix: dockerfileBranchPrefix, image: true, path: "Dockerfile", files: []string{dfContent}, workload: secretDFKey, build: secretDockerfile},
		{name: "language", kind: prKindLanguage, prefix: languageBranchPrefix, path: "package-lock.json", files: []string{"{\"name\":\"app\"}\n", "{\"lock\":2}\n"}, workload: secretLangKey, build: secretLanguage},
		{name: "removal", kind: prKindRemoval, prefix: removalBranchPrefix, path: "Dockerfile", files: []string{nodeDockerfile}, workload: "compose/secret-project/secret-web", build: secretRemoval},
	}
}

// environmentValues gathers from a scenario what names what runs where.
// Values that the edited files or their path say are not among them.
func environmentValues(h *prHarness, plan Plan, said []string) []string {
	seen := map[string]bool{}
	add := func(vs ...string) {
		for _, v := range vs {
			if v == "" {
				continue
			}
			inFile := false
			for _, f := range said {
				inFile = inFile || strings.Contains(f, v)
			}
			if !inFile {
				seen[v] = true
			}
		}
	}
	refs := func(ss []ServiceRef) {
		for _, s := range ss {
			add(s.Project, s.Service, s.Container, s.Workload)
		}
	}
	image := func(i ImageState) {
		add(i.ConfigDigest, i.ManifestDigest, i.Entity, strings.TrimPrefix(i.ConfigDigest, "sha256:"), strings.TrimPrefix(i.ManifestDigest, "sha256:"))
	}
	chains := func(ms []WorkloadChains) {
		for _, m := range ms {
			add(m.Workload)
			for _, c := range m.Chains {
				for _, o := range c {
					add(o.Name, o.Scope)
				}
			}
		}
	}
	for _, c := range h.containers {
		add(c.Name, c.Workload.Group, c.Workload.Name, c.Image.Config.String(), c.Image.Config.Hex)
		if c.Workload.Kind == inventory.WorkloadCompose {
			add("compose/" + c.Workload.Group + "/" + c.Workload.Name)
		}
		add(strings.Split(c.Name, "/")...)
	}
	for _, m := range h.mappings {
		add(m.Workload, m.Project)
	}
	for _, m := range h.kube {
		add(m.Workload)
	}
	for _, m := range h.kust {
		add(m.Workload)
		add(m.Affects...)
	}
	for _, m := range h.helm {
		add(m.Workload)
		add(m.Affects...)
	}
	chains(h.management)
	for _, it := range plan.Items {
		image(it.Current)
		// The running reference counts when the file writes the image
		// another way.
		add(it.Current.Ref, repoOfRef(it.Current.Ref))
		add(it.BaselineScan, it.CandidateScan)
		refs(it.Services)
		chains(it.Management)
	}
	for _, it := range plan.DockerfileItems {
		add(it.Workloads...)
		for _, e := range it.Entities {
			add(e.Running.Ref)
			image(e.Running)
			add(e.BaselineScan, e.CandidateScan)
			refs(e.Services)
		}
	}
	for _, it := range plan.LanguageItems {
		add(it.Workloads...)
		for _, p := range it.Packages {
			for _, o := range p.Origins {
				add(o.Entity)
			}
		}
	}
	for _, it := range plan.RemovalItems {
		add(it.Workloads...)
		for _, i := range it.Images {
			add(i.Image.Ref, i.InstalledSHA256, i.WorldSHA256)
			image(i.Image)
			for _, c := range i.Containers {
				add(c.Name, c.ObservedSince.UTC().Format(time.RFC3339))
			}
		}
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// markerKeys are the keys of the JSON of the marker line of body.
func markerKeys(t *testing.T, body string) []string {
	t.Helper()
	lines := markerLines(body)
	if len(lines) != 1 {
		t.Fatalf("marker lines = %d", len(lines))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &m); err != nil {
		t.Fatal(err)
	}
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func publicBranchName(t *testing.T, sc publicScenario, m PRMarker, tag string) string {
	t.Helper()
	names := []string{sc.path}
	var got string
	var err error
	switch sc.name {
	case "compose":
		got, err = BranchName(names, tag, m.AttemptKey)
	case "kubernetes":
		got, err = KubernetesBranchName(names, tag, m.AttemptKey)
	case "kustomize":
		got, err = KustomizeBranchName(names, tag, m.AttemptKey)
	case "helm":
		got, err = HelmBranchName(names, tag, m.AttemptKey)
	case "dockerfile":
		got, err = DockerfileBranchName(names, tag, m.AttemptKey)
	case "language":
		got, err = LanguageBranchName(names, string(ManagerNpm), m.AttemptKey)
	case "removal":
		got, err = RemovalBranchName(names, m.AttemptKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPublicPRStage(t *testing.T) {
	for _, sc := range publicScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			h, plan := sc.build(t)
			h.gh.setPublic(testRepo)
			gh := &recordingGitHub{fakePRGitHub: h.gh}
			res := runRecording(h, gh, plan)
			u := onlyUnit(t, res)
			wantStatus(t, u, PRStatusCreated, "")
			pulls := h.gh.pulls(testRepo)
			if len(pulls) != 1 || len(gh.messages) != 1 {
				t.Fatalf("pulls = %d, commits = %d", len(pulls), len(gh.messages))
			}
			pr := pulls[0]
			t.Logf("title %q\nhead %q\ncommit %q\n%s", pr.Title, pr.HeadRef, gh.messages[0], pr.Body)

			values := environmentValues(h, plan, append([]string{sc.path}, sc.files...))
			t.Logf("looked for %q", values)
			if !containsString(values, sc.workload) {
				t.Fatalf("the workload key %q is not among the values looked for", sc.workload)
			}
			for where, text := range map[string]string{"title": pr.Title, "body": pr.Body, "branch": pr.HeadRef, "commit message": gh.messages[0]} {
				for _, v := range values {
					if strings.Contains(text, v) {
						t.Errorf("the %s holds %q:\n%s", where, v, text)
					}
				}
				if strings.Contains(text, "secret") {
					t.Errorf("the %s holds a value of the environment:\n%s", where, text)
				}
			}

			m, err := parsePRMarker(pr.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !m.Public || m.Kind != sc.kind || m.verify(testRepoID) != nil {
				t.Errorf("marker %+v", m)
			}
			want := []string{"attempt_key", "base_branch", "base_sha", "changes", "head_sha", "input_blob_sha", "path", "public", "repo_id", "target_key", "update_key", "v"}
			if sc.kind != "" {
				want = append(want, "kind")
			}
			if sc.image {
				want = append(want, "candidate_digest", "candidate_tag")
			}
			sort.Strings(want)
			if got := markerKeys(t, pr.Body); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("marker keys %v, want %v", got, want)
			}

			if !strings.HasPrefix(pr.HeadRef, sc.prefix) || !strings.HasSuffix(pr.HeadRef, "-"+m.AttemptKey[:12]) {
				t.Errorf("branch %q, want the prefix %q and the attempt key at the end", pr.HeadRef, sc.prefix)
			}
			if wantName := publicBranchName(t, sc, m, m.CandidateTag); pr.HeadRef != wantName {
				t.Errorf("branch %q, want %q", pr.HeadRef, wantName)
			}

			// The next cycle sees the open pull request and writes nothing.
			writes := h.gh.writeCount()
			wantStatus(t, onlyUnit(t, runRecording(h, gh, plan)), PRStatusOpen, "")
			if h.gh.writeCount() != writes {
				t.Error("the second cycle wrote")
			}
			// The records are lost; the marker alone keeps the update from
			// being proposed twice.
			if err := removeAll(h.dir); err != nil {
				t.Fatal(err)
			}
			wantStatus(t, onlyUnit(t, runRecording(h, gh, plan)), PRStatusOpen, "")
			if h.gh.writeCount() != writes {
				t.Error("the recovered cycle wrote")
			}
			rec := h.load()
			if len(rec.PRs) != 1 || !rec.PRs[0].Recovered || rec.PRs[0].Kind != kindOf(sc.kind) {
				t.Errorf("records = %+v", rec.PRs)
			}
			if n := len(h.gh.pulls(testRepo)); n != 1 {
				t.Errorf("pulls = %d", n)
			}
		})
	}
}

// A repository that is not public gets the body and the marker it always had,
// with what the public ones leave out.
func TestPublicOffKeepsPrivatePullRequests(t *testing.T) {
	for _, sc := range publicScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			h, plan := sc.build(t)
			wantStatus(t, onlyUnit(t, h.run(plan)), PRStatusCreated, "")
			body := h.gh.pulls(testRepo)[0].Body
			if !strings.Contains(body, "`"+sc.workload+"`") {
				t.Errorf("the body lacks the workload key %q:\n%s", sc.workload, body)
			}
			m, err := parsePRMarker(body)
			if err != nil {
				t.Fatal(err)
			}
			if m.Public || len(m.Locations) == 0 {
				t.Errorf("marker %+v", m)
			}
		})
	}
}

// The comment that says a removal would not be proposed now leaves out the
// detail of the reason in a public repository only, and is said once.
func TestPublicPRStageRemovalNote(t *testing.T) {
	const detail = "the container secret-ctr no longer matches"
	for _, public := range []bool{true, false} {
		name := "private"
		if public {
			name = "public"
		}
		t.Run(name, func(t *testing.T) {
			h := rmPRHarness(t)
			if public {
				h.gh.setPublic(testRepo)
			}
			it := secretRemovalItem(t)
			wantStatus(t, onlyUnit(t, h.run(rmPRPlan(it))), PRStatusCreated, "")
			it.Checks = []RemovalCheck{{Number: 1, State: PRStateOpen, Outcome: RemovalCheckBroken, Reason: ReasonRemovalKeptByConfig, Detail: detail}}
			h.run(rmPRPlan(it))
			h.run(rmPRPlan(it))
			cs := h.gh.comments(testRepo, 1)
			if len(cs) != 1 {
				t.Fatalf("%d comments, want one", len(cs))
			}
			// Another detail of the same reason is another comment only
			// where the detail is said.
			it.Checks[0].Detail = "the container secret-other no longer matches"
			h.run(rmPRPlan(it))
			want := 2
			if public {
				want = 1
			}
			if again := h.gh.comments(testRepo, 1); len(again) != want {
				t.Fatalf("%d comments after another detail, want %d", len(again), want)
			}
			if !strings.Contains(cs[0].Body, "`"+string(ReasonRemovalKeptByConfig)+"`") {
				t.Errorf("the comment lacks the reason:\n%s", cs[0].Body)
			}
			if public && strings.Contains(cs[0].Body, "secret") {
				t.Errorf("the comment holds the detail:\n%s", cs[0].Body)
			}
			if !public && !strings.Contains(cs[0].Body, detail) {
				t.Errorf("the comment lacks the detail:\n%s", cs[0].Body)
			}
		})
	}
}

// A record recovered from the marker of another repository under the same
// update key does not stand for this repository's update: the marker of a
// public repository gives its update key as written.
func TestPublicRecordOfAnotherRepositoryIsNotTaken(t *testing.T) {
	shared := strings.Repeat("a", 64)
	rec := PRRecord{Repo: "example/public", RepoID: 1, State: PRStateOpen, Recovered: true, MarkerOnly: true}
	rec.UpdateKey = shared
	r := &prRun{file: PRStoreFile{PRs: []PRRecord{rec}}}
	if got := r.recordByUpdateKey(2, shared); got != nil {
		t.Errorf("another repository got the record %+v", got)
	}
	if got := r.recordByUpdateKey(1, shared); got == nil {
		t.Error("the repository of the record did not get it")
	}
}
