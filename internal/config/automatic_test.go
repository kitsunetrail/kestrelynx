package config

import (
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

func autoBuild(workload, repo, dockerfile string) RemediationMapping {
	return RemediationMapping{Workload: workload, Repository: repo, BaseBranch: "main", Dockerfile: &RemediationDockerfileSource{Path: dockerfile}}
}

func autoCompose(workload, repo, path, service string) RemediationMapping {
	return RemediationMapping{Workload: workload, Repository: repo, BaseBranch: "main", Compose: &RemediationComposeSource{Path: path, Service: service}}
}

func workloadsOf(ms []RemediationMapping) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Workload+" "+m.Repository)
	}
	return out
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func refusals(rs []RefusedMapping) map[string]string {
	out := map[string]string{}
	for _, r := range rs {
		out[r.Mapping.Workload+" "+r.Mapping.Repository] = r.Reason
	}
	return out
}

func TestWithAutomaticMappings(t *testing.T) {
	written := []RemediationMapping{
		{Entry: 0, Workload: "compose/shop/web", Repository: "acme/web", BaseBranch: "release", Dockerfile: &RemediationDockerfileSource{Path: "Dockerfile"}},
		{Entry: 1, Workload: "compose/shop/db", Repository: "acme/infra", BaseBranch: "main", Compose: &RemediationComposeSource{Path: "compose.yml", Service: "db"}},
	}
	c := Config{Remediation: RemediationConfig{Mappings: written}}
	auto := []RemediationMapping{
		// Used: a build source and a deploying file of one workload in two
		// repositories.
		autoBuild("compose/shop/api", "acme/api", "Dockerfile"),
		autoCompose("compose/shop/api", "acme/deploy", "compose.yml", "api"),
		// The workload has a written mapping.
		autoCompose("compose/shop/web", "acme/deploy", "compose.yml", "web"),
		// Not a mapping the configuration could hold.
		autoBuild("compose/shop/bad", "acme/api", "../Dockerfile"),
		// A written mapping names the repository, for another workload and
		// another file.
		autoBuild("compose/shop/worker", "Acme/Web", "worker/Dockerfile"),
		autoCompose("compose/other/queue", "acme/infra", "other.yml", "queue"),
		// Two decided mappings edit one service: neither is used.
		autoCompose("compose/a/cache", "acme/deploy", "compose.yml", "cache"),
		autoCompose("compose/b/cache", "acme/deploy", "compose.yml", "cache"),
		// Used, though it shares its repository with the two above.
		autoBuild("container/tool", "acme/deploy", "docker/Dockerfile"),
	}
	all, refused := c.WithAutomaticMappings(auto)
	want := []string{
		"compose/shop/web acme/web", "compose/shop/db acme/infra",
		"compose/shop/api acme/api", "compose/shop/api acme/deploy", "container/tool acme/deploy",
	}
	if got := workloadsOf(all); !reflect.DeepEqual(got, want) {
		t.Errorf("mappings = %v\nwant       %v", got, want)
	}
	wantRefused := map[string]string{
		"compose/shop/web acme/deploy":   RefusedWritten,
		"compose/shop/bad acme/api":      RefusedInvalid,
		"compose/shop/worker Acme/Web":   RefusedRepository,
		"compose/other/queue acme/infra": RefusedRepository,
		"compose/a/cache acme/deploy":    RefusedByAnother,
		"compose/b/cache acme/deploy":    RefusedByAnother,
	}
	if got := refusals(refused); !reflect.DeepEqual(got, wantRefused) {
		t.Errorf("refused = %v\nwant      %v", got, wantRefused)
	}
	if !reflect.DeepEqual(all[:2], written) || !reflect.DeepEqual(c.Remediation.Mappings, written) {
		t.Error("the mappings of the configuration were changed")
	}
	for _, m := range all[2:] {
		if m.Entry != AutomaticEntry {
			t.Errorf("%s has entry %d", m.Workload, m.Entry)
		}
	}
	// The same mappings in another order give the same ones.
	reversed := make([]RemediationMapping, len(auto))
	for i, m := range auto {
		reversed[len(auto)-1-i] = m
	}
	again, refusedAgain := c.WithAutomaticMappings(reversed)
	if got, want := sorted(workloadsOf(again[2:])), sorted(workloadsOf(all[2:])); !reflect.DeepEqual(got, want) {
		t.Errorf("mappings in the other order = %v\nwant                           %v", got, want)
	}
	if got := refusals(refusedAgain); !reflect.DeepEqual(got, wantRefused) {
		t.Errorf("refused in the other order = %v\nwant                         %v", got, wantRefused)
	}
	// What is returned passes the checks of the configuration as a whole.
	if err := validateMappings(all, false); err != nil {
		t.Errorf("the mappings do not pass together: %v", err)
	}

	if all, refused := c.WithAutomaticMappings(nil); !reflect.DeepEqual(all, written) || refused != nil {
		t.Errorf("without decided mappings: %v, %v", all, refused)
	}
}

func TestWithAutomaticMappingsOnKubernetes(t *testing.T) {
	c := Config{Kubernetes: KubernetesConfig{Enabled: true}}
	manifest := func(workload, path string) RemediationMapping {
		return RemediationMapping{Workload: workload, Repository: "acme/site", BaseBranch: "main", Manifest: &RemediationManifestSource{Path: path}}
	}
	all, refused := c.WithAutomaticMappings([]RemediationMapping{
		manifest("deployment/site/web/web", "k8s/web.yaml"),
		autoBuild("deployment/site/web/web", "acme/site", "Dockerfile"),
		// A Compose key and a Compose file belong to the Docker adapter.
		autoCompose("compose/shop/api", "acme/infra", "compose.yml", "api"),
		manifest("compose/shop/api", "k8s/api.yaml"),
	})
	if got, want := workloadsOf(all), []string{"deployment/site/web/web acme/site", "deployment/site/web/web acme/site"}; !reflect.DeepEqual(got, want) {
		t.Errorf("mappings = %v", got)
	}
	if len(refused) != 2 || refused[0].Reason != RefusedInvalid || refused[1].Reason != RefusedInvalid {
		t.Errorf("refused = %+v", refused)
	}
}

// One object of a manifest file that writes no namespace is the object of
// every namespace the file is applied to: a mapping decided for the workload
// of one namespace may not take it from a mapping of another.
func TestWithAutomaticMappingsOfOneManifestObject(t *testing.T) {
	const repo = "acme/apps"
	manifest := func(workload, repo, path string) RemediationMapping {
		return RemediationMapping{Workload: workload, Repository: repo, BaseBranch: "main", Manifest: &RemediationManifestSource{Path: path}}
	}
	named := func(workload, kind, name string) RemediationMapping {
		m := manifest(workload, repo, "k8s/all.yaml")
		m.Manifest.ObjectKind, m.Manifest.ObjectName = kind, name
		return m
	}
	written := manifest("deployment/prod/web/web", "acme/site", "k8s/web.yaml")
	written.Entry = 0
	c := Config{
		Kubernetes:  KubernetesConfig{Enabled: true},
		Remediation: RemediationConfig{Mappings: []RemediationMapping{written}},
	}
	auto := []RemediationMapping{
		// The written mapping names the repository.
		manifest("deployment/staging/web/web", "Acme/Site", "k8s/web.yaml"),
		// Two decided mappings name one container of one object, one of
		// them by the names the other leaves to its workload.
		manifest("deployment/prod/api/api", repo, "k8s/all.yaml"),
		named("deployment/staging/api/api", "Deployment", "api"),
		// Used: another container of that object, another object of the
		// file, the same path of another repository.
		manifest("deployment/prod/api/proxy", repo, "k8s/all.yaml"),
		manifest("statefulset/prod/api/api", repo, "k8s/all.yaml"),
		manifest("deployment/staging/web/web", "acme/other", "k8s/web.yaml"),
	}
	want := []string{
		"deployment/prod/web/web acme/site",
		"deployment/prod/api/proxy " + repo, "statefulset/prod/api/api " + repo, "deployment/staging/web/web acme/other",
	}
	wantRefused := map[string]string{
		"deployment/staging/web/web Acme/Site": RefusedRepository,
		"deployment/prod/api/api " + repo:      RefusedByAnother,
		"deployment/staging/api/api " + repo:   RefusedByAnother,
	}
	for _, order := range []string{"given", "reversed"} {
		in := append([]RemediationMapping(nil), auto...)
		if order == "reversed" {
			for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
				in[i], in[j] = in[j], in[i]
			}
		}
		all, refused := c.WithAutomaticMappings(in)
		if len(all) == 0 || !reflect.DeepEqual(all[0], written) {
			t.Fatalf("%s: the mapping of the configuration is not the first one: %+v", order, all)
		}
		if got := workloadsOf(all); !reflect.DeepEqual(sorted(got), sorted(want)) {
			t.Errorf("%s: mappings = %v\nwant %v", order, got, want)
		}
		if got := refusals(refused); !reflect.DeepEqual(got, wantRefused) {
			t.Errorf("%s: refused = %v\nwant %v", order, got, wantRefused)
		}
	}

	// The check is one of the decided mappings only: the configuration may
	// write both, and they stay.
	both := []RemediationMapping{written, manifest("deployment/staging/web/web", "acme/site", "k8s/web.yaml")}
	both[1].Entry = 1
	c.Remediation.Mappings = both
	if all, refused := c.WithAutomaticMappings(nil); !reflect.DeepEqual(all, both) || refused != nil {
		t.Errorf("two written mappings of one object: %v, %v", all, refused)
	}
}

// The container an entry of the configuration acts on has its image decided
// there, whichever repository a mapping decided for it names.
func TestWithAutomaticMappingsOfAContainerAnEntryActsOn(t *testing.T) {
	written := RemediationMapping{
		Entry: 0, Workload: "deployment/prod/web/web", Repository: "acme/apps", BaseBranch: "main",
		Kustomize: &RemediationKustomizeSource{Path: "k8s/kustomization.yaml", Image: "ghcr.io/acme/web", Affects: []string{"deployment/prod/worker/worker"}},
	}
	c := Config{Kubernetes: KubernetesConfig{Enabled: true}, Remediation: RemediationConfig{Mappings: []RemediationMapping{written}}}
	if err := validateMappings(c.Remediation.Mappings, true); err != nil {
		t.Fatal(err)
	}
	all, refused := c.WithAutomaticMappings([]RemediationMapping{
		{Workload: "deployment/prod/worker/worker", Repository: "acme/other", BaseBranch: "main", Manifest: &RemediationManifestSource{Path: "k8s/worker.yaml"}},
		autoBuild("deployment/prod/worker/worker", "acme/other", "Dockerfile"),
	})
	if len(all) != 2 || all[1].Dockerfile == nil || len(refused) != 1 || refused[0].Reason != RefusedByConfiguration {
		t.Errorf("mappings %+v\nrefused %+v", all, refused)
	}
}

// One pair that collides does not have every pair of a large host compared.
func TestWithAutomaticMappingsOfManyWorkloads(t *testing.T) {
	var c Config
	c.Kubernetes.Enabled = true
	for i := 0; i < 200; i++ {
		m := autoBuild(fmt.Sprintf("deployment/prod/written%d/app", i), fmt.Sprintf("acme/written%d", i), "Dockerfile")
		m.Entry = i
		c.Remediation.Mappings = append(c.Remediation.Mappings, m)
	}
	var auto []RemediationMapping
	for i := 0; i < 10000; i++ {
		auto = append(auto, autoBuild(fmt.Sprintf("pod/prod/web%d/app", i), "acme/web", "Dockerfile"))
	}
	for i, ns := range []string{"prod", "staging"} {
		auto[i].Workload = "pod/" + ns + "/web/app"
		auto[i].Manifest = &RemediationManifestSource{Path: "pods.yaml"}
	}
	start := time.Now()
	all, refused := c.WithAutomaticMappings(auto)
	if took := time.Since(start); took > 5*raceSlowdown*time.Second {
		t.Errorf("took %s", took)
	}
	if len(all) != 200+9998 || len(refused) != 2 || refused[0].Reason != RefusedByAnother {
		t.Errorf("%d mappings, refused %+v", len(all), refused)
	}
}

func TestManifestObjectKind(t *testing.T) {
	if ManifestObjectKind(inventory.WorkloadStatefulSet) != "StatefulSet" || ManifestObjectKind(inventory.WorkloadCompose) != "" {
		t.Error("the kinds of the manifest objects are not those of the workloads")
	}
}
