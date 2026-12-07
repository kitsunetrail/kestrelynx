package kubework

import (
	"strings"
	"testing"
	"time"
)

func testParams() Params {
	f := newFake()
	r := testRunnerNoT(f)
	return r.params(testSpec("job-1"), testNodeImg)
}

func TestBuildPodShape(t *testing.T) {
	p := BuildPod(testParams())
	spec := specOf(p)
	if p["metadata"].(pm)["namespace"] != "kestrelynx-work" || len(labelsOf(p)) != 4 {
		t.Errorf("metadata %+v", p["metadata"])
	}
	if spec["automountServiceAccountToken"] != false || spec["hostNetwork"] != nil && spec["hostNetwork"] != false {
		t.Errorf("token or host network: %+v", spec)
	}
	if spec["restartPolicy"] != "Never" || spec["priorityClassName"] != "kestrelynx-work" {
		t.Errorf("restart or priority: %v %v", spec["restartPolicy"], spec["priorityClassName"])
	}
	recv, work := receiveOf(p), workOf(p)
	if recv["stdin"] != true || recv["stdinOnce"] != true || work["stdin"] == true {
		t.Errorf("stdin: receive %v/%v work %v", recv["stdin"], recv["stdinOnce"], work["stdin"])
	}
	for _, c := range []pm{recv, work} {
		sc := secOf(c)
		if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true || sc["runAsNonRoot"] != true {
			t.Errorf("%v security context: %+v", c["name"], sc)
		}
		if !strings.HasPrefix(c["terminationMessagePath"].(string), "/root/.kestrelynx-termination/") {
			t.Errorf("%v termination path %v", c["name"], c["terminationMessagePath"])
		}
	}
	if secOf(recv)["runAsUser"] != int64(10002) || secOf(work)["runAsUser"] != int64(10001) {
		t.Errorf("users: %v %v", secOf(recv)["runAsUser"], secOf(work)["runAsUser"])
	}
	// /work is read-only for the job.
	foundRO := false
	for _, m := range work["volumeMounts"].([]any) {
		if m.(pm)["mountPath"] == "/work" && m.(pm)["readOnly"] == true {
			foundRO = true
		}
	}
	if !foundRO {
		t.Error("/work is not mounted read-only into the work container")
	}
	if strings.Contains(strings.ToLower(mustJSON(p)), "hostpath") {
		t.Error("a hostPath volume")
	}
}

func TestParamsValidate(t *testing.T) {
	bad := map[string]func(p *Params){
		"no namespace":      func(p *Params) { p.Namespace = "" },
		"tag image":         func(p *Params) { p.WorkImage = "node:24" },
		"bad instance":      func(p *Params) { p.Instance = "xyz" },
		"bad session":       func(p *Params) { p.Session = "" },
		"no command":        func(p *Params) { p.Entrypoint = nil },
		"deadline too long": func(p *Params) { p.ActiveDeadlineSeconds = MaxActiveDeadlineSeconds + 1 },
		"no memory":         func(p *Params) { p.Resources.MemoryBytes = 0 },
		"other cover":       func(p *Params) { p.Cover = "/var/lib/data" },
	}
	for name, mutate := range bad {
		p := testParams()
		mutate(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := testParams().Validate(); err != nil {
		t.Errorf("good params: %v", err)
	}
}

// The Pod of an image that declares a volume covers it with an empty memory
// volume mounted read only, the same Pod the admission check tries.
func TestBuildPodCoversTheDeclaredVolume(t *testing.T) {
	p := testParams()
	if n := len(specOf(BuildPod(p))["volumes"].([]any)); n != 5 {
		t.Fatalf("%d volumes without a cover", n)
	}
	p.Cover = CoverablePaths[0]
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	got := BuildPod(p)
	want := BuildPod(testParams())
	withCover(CoverablePaths[0], true, nil)(want)
	if mustJSON(normalized(got)) != mustJSON(normalized(want)) {
		t.Errorf("the Pod with a cover differs from the one the admission check tries:\n%s\n%s", mustJSON(got), mustJSON(want))
	}
}

func TestCheckPodAllowsOnlyTheListedServerAdditions(t *testing.T) {
	req := BuildPod(testParams())
	server := func(mutate func(p pm)) pm {
		p := deepCopy(req)
		meta := p["metadata"].(pm)
		meta["uid"], meta["resourceVersion"], meta["creationTimestamp"] = testUID(1), "7", "2026-10-21T00:00:00Z"
		specOf(p)["preemptionPolicy"] = "Never"
		specOf(p)["priority"] = float64(-100)
		specOf(p)["schedulerName"] = "default-scheduler"
		specOf(p)["serviceAccount"] = specOf(p)["serviceAccountName"]
		specOf(p)["tolerations"] = deepCopyList(defaultTolerations)
		for _, c := range append(specOf(p)["containers"].([]any), specOf(p)["initContainers"].([]any)...) {
			c.(pm)["imagePullPolicy"] = "IfNotPresent"
		}
		if mutate != nil {
			mutate(p)
		}
		return p
	}
	if _, err := CheckPod(req, server(nil), false, ""); err != nil {
		t.Fatalf("a Pod with the usual defaults: %v", err)
	}
	// Kubernetes 1.34 and newer set the generation of a Pod to 1.
	if _, err := CheckPod(req, server(func(p pm) { p["metadata"].(pm)["generation"] = float64(1) }), false, ""); err != nil {
		t.Errorf("a Pod with a generation: %v", err)
	}
	// Quantities in their canonical spelling.
	canon := server(func(p pm) {
		l := resourcesOf(workOf(p))["limits"].(pm)
		l["cpu"] = "1"
	})
	if _, err := CheckPod(req, canon, false, ""); err != nil {
		t.Errorf("canonical quantity: %v", err)
	}
	wrong := map[string]func(p pm){
		"other quantity": func(p pm) { resourcesOf(workOf(p))["limits"].(pm)["cpu"] = "4" },
		"toleration": func(p pm) {
			specOf(p)["tolerations"] = append(specOf(p)["tolerations"].([]any), pm{"operator": "Exists"})
		},
		"host alias":            func(p pm) { specOf(p)["hostAliases"] = []any{pm{"ip": "1.2.3.4"}} },
		"initContainer":         func(p pm) { specOf(p)["initContainers"] = append(specOf(p)["initContainers"].([]any), pm{"name": "x"}) },
		"owner":                 func(p pm) { p["metadata"].(pm)["ownerReferences"] = []any{pm{"name": "x"}} },
		"finalizer":             func(p pm) { p["metadata"].(pm)["finalizers"] = []any{"x"} },
		"label":                 func(p pm) { labelsOf(p)["x"] = "y" },
		"pull policy":           func(p pm) { workOf(p)["imagePullPolicy"] = "Always" },
		"preemption":            func(p pm) { specOf(p)["preemptionPolicy"] = "PreemptLowerPriority" },
		"not a Pod":             func(p pm) { p["kind"] = "Secret" },
		"generation zero":       func(p pm) { p["metadata"].(pm)["generation"] = float64(0) },
		"generation negative":   func(p pm) { p["metadata"].(pm)["generation"] = float64(-1) },
		"generation fractional": func(p pm) { p["metadata"].(pm)["generation"] = 1.5 },
		"generation string":     func(p pm) { p["metadata"].(pm)["generation"] = "1" },
		"generation null":       func(p pm) { p["metadata"].(pm)["generation"] = nil },
		"generation elsewhere":  func(p pm) { specOf(p)["generation"] = float64(1) },
		"observed generation":   func(p pm) { p["metadata"].(pm)["observedGeneration"] = float64(1) },
	}
	for name, mutate := range wrong {
		if _, err := CheckPod(req, server(mutate), false, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A node name before scheduling is refused, and after it must stay.
	placed := server(func(p pm) { specOf(p)["nodeName"] = "n1" })
	if _, err := CheckPod(req, placed, false, ""); err == nil {
		t.Error("a new Pod that names a node was accepted")
	}
	if n, err := CheckPod(req, placed, true, ""); err != nil || n != "n1" {
		t.Errorf("placed Pod: %q %v", n, err)
	}
	if _, err := CheckPod(req, placed, true, "n2"); err == nil {
		t.Error("a Pod that moved nodes was accepted")
	}
}

func TestCollect(t *testing.T) {
	f := newFake()
	r := testRunner(t, f)
	now := time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC)
	pod := func(name, instance, session, job string, age time.Duration, uid string) map[string]any {
		return pm{"metadata": pm{
			"name": name, "uid": uid, "creationTimestamp": now.Add(-age).Format(time.RFC3339),
			"labels": pm{LabelWork: LabelWorkValue, LabelInstance: instance, LabelSession: session, LabelJob: job},
		}}
	}
	nm := func(job string) string { return PodNamePrefix + testInstance + "-" + job }
	j := func(c string) string { return strings.Repeat(c, 16) }
	f.listExtra = []map[string]any{
		pod(nm(j("1")), testInstance, "ffffffffffffffff", j("1"), time.Minute, "uid-old-session"),
		pod(nm(j("2")), testInstance, testSession, j("2"), time.Minute, "uid-young"),
		pod(nm(j("3")), testInstance, testSession, j("3"), 3*time.Hour, "uid-aged"),
		// Not ours: the name does not follow from the labels, the labels carry
		// a different instance, an extra label, or are not those of a work Pod.
		pod("kestrelynx-work-other", testInstance, "ffffffffffffffff", j("4"), 9*time.Hour, "uid-badname"),
		pod(PodNamePrefix+strings.Repeat("e", 32)+"-"+j("5"), strings.Repeat("e", 32), "ffffffffffffffff", j("5"), 9*time.Hour, "uid-otherinstance"),
		pod(nm(j("6")), testInstance, "ffffffffffffffff", j("7"), 9*time.Hour, "uid-namemismatch"),
	}
	extra := pod(nm(j("8")), testInstance, "ffffffffffffffff", j("8"), 9*time.Hour, "uid-extralabel")
	extra["metadata"].(pm)["labels"].(pm)["more"] = "x"
	f.listExtra = append(f.listExtra, extra)

	n, err := r.Collect(t.Context(), now)
	if err != nil || n != 2 {
		t.Fatalf("collected %d, %v", n, err)
	}
	got := strings.Join(f.deleteUID, ",")
	if got != "uid-old-session,uid-aged" && got != "uid-aged,uid-old-session" {
		t.Errorf("deleted with UIDs %q", got)
	}
}

func TestCollectKeepsWhatItCannotRead(t *testing.T) {
	f := newFake()
	r := testRunner(t, f)
	f.listExtra = []map[string]any{
		{"metadata": pm{"name": PodNamePrefix + testInstance + "-" + strings.Repeat("1", 16), "labels": pm{}}},
		{"metadata": pm{"uid": "x"}},
		{},
	}
	if n, err := r.Collect(t.Context(), time.Now()); err != nil || n != 0 || len(f.deleted) != 0 {
		t.Fatalf("%d %v %v", n, err, f.deleted)
	}
}

// A generation the request itself names must come back unchanged: the server's
// permission to add one does not cover a request that carries one.
func TestCheckPodGenerationInRequest(t *testing.T) {
	req := BuildPod(testParams())
	req["metadata"].(pm)["generation"] = float64(1)
	got := deepCopy(req)
	meta := got["metadata"].(pm)
	meta["uid"], meta["resourceVersion"], meta["creationTimestamp"] = testUID(1), "7", "2026-10-21T00:00:00Z"
	specOf(got)["preemptionPolicy"] = "Never"
	specOf(got)["priority"] = float64(-100)
	specOf(got)["schedulerName"] = "default-scheduler"
	specOf(got)["serviceAccount"] = specOf(got)["serviceAccountName"]
	specOf(got)["tolerations"] = deepCopyList(defaultTolerations)
	for _, c := range append(specOf(got)["containers"].([]any), specOf(got)["initContainers"].([]any)...) {
		c.(pm)["imagePullPolicy"] = "IfNotPresent"
	}
	if _, err := CheckPod(req, got, false, ""); err != nil {
		t.Fatalf("an unchanged generation: %v", err)
	}
	meta["generation"] = float64(2)
	if _, err := CheckPod(req, got, false, ""); err == nil {
		t.Error("a changed generation was accepted")
	}
}

// The Pod of a ruby image has no volume at the gem directory the image leaves
// open to everyone: the read-only root is what keeps the job from writing
// there, and the job's own gem, home and Bundler directories are under the
// memory volume of the home.
func TestBuildPodOfARubyImageMountsNothingAtTheGemDirectory(t *testing.T) {
	p := testParams()
	p.WorkImage = "docker.io/library/ruby@sha256:" + strings.Repeat("5", 64)
	p.Env = append(p.Env, "GEM_HOME=/home/worker/ruby-gem-home", "HOME=/home/worker/ruby-home")
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	pod := BuildPod(p)
	if mustJSON(normalized(pod)) == mustJSON(normalized(BuildPod(testParams()))) {
		t.Error("the image and environment are not in the Pod")
	}
	work := workOf(pod)
	if sec := secOf(work); sec["readOnlyRootFilesystem"] != true {
		t.Errorf("security context: %+v", sec)
	}
	for _, m := range work["volumeMounts"].([]any) {
		if path := m.(pm)["mountPath"].(string); strings.HasPrefix(path, "/usr/local") {
			t.Errorf("a mount at %s", path)
		}
	}
	if n := len(specOf(pod)["volumes"].([]any)); n != 5 {
		t.Errorf("%d volumes", n)
	}
}

// The Pod of a composer image has no volume at the web root the image leaves
// open to everyone, and none at /var/tmp: the read-only root is what keeps the
// job from writing there, and the job's Composer home and cache are under the
// memory volume of the home.
func TestBuildPodOfAComposerImageMountsNothingAtTheWebRoot(t *testing.T) {
	p := testParams()
	p.WorkImage = "docker.io/library/composer@sha256:" + strings.Repeat("6", 64)
	p.Env = append(p.Env, "HOME=/home/worker", "COMPOSER_HOME=/home/worker/composer-home", "COMPOSER_CACHE_DIR=/home/worker/composer-cache")
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	pod := BuildPod(p)
	if mustJSON(normalized(pod)) == mustJSON(normalized(BuildPod(testParams()))) {
		t.Error("the image and environment are not in the Pod")
	}
	work := workOf(pod)
	if sec := secOf(work); sec["readOnlyRootFilesystem"] != true {
		t.Errorf("security context: %+v", sec)
	}
	mounted := map[string]bool{}
	for _, m := range work["volumeMounts"].([]any) {
		mounted[m.(pm)["mountPath"].(string)] = true
	}
	for _, path := range []string{"/var/www/html", "/var/tmp", "/var/www"} {
		if mounted[path] {
			t.Errorf("a mount at %s", path)
		}
	}
	if !mounted["/tmp"] || !mounted["/home/worker"] {
		t.Errorf("mounts: %v", mounted)
	}
	if n := len(specOf(pod)["volumes"].([]any)); n != 5 {
		t.Errorf("%d volumes", n)
	}
}
