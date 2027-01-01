package remediation

import (
	"reflect"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// A unit is the configuration's when a mapping of the configuration names
// it, whatever else names it too; one that only decided mappings name is not.
func TestUnitsOfTellWrittenFromDecided(t *testing.T) {
	m := func(workload, repo string, automatic bool) DependencyMapping {
		return DependencyMapping{Workload: workload, Repository: repo, BaseBranch: "main", Directory: ".", Automatic: automatic}
	}
	units := unitsOf([]DependencyMapping{
		m("compose/a/web", "acme/web", true),
		m("compose/b/web", "ACME/web", true),
		m("compose/a/api", "acme/api", true),
		m("compose/b/api", "acme/api", false),
		m("compose/a/db", "acme/db", false),
	})
	want := map[string]bool{"acme/web": false, "acme/api": true, "acme/db": true}
	if len(units) != len(want) {
		t.Fatalf("%d units, want %d", len(units), len(want))
	}
	for _, u := range units {
		if written, ok := want[u.repo]; !ok || u.written != written {
			t.Errorf("unit %s: written = %v", u.repo, u.written)
		}
	}
}

// A mapping for some ecosystems leaves the findings of the others alone,
// though the directory holds files that would match them.
func TestLanguagePlan_MappingOfSomeEcosystems(t *testing.T) {
	gh := newFakeGitHub()
	npmRepo(gh, "ex/app", ".")
	gh.put("ex/app", ".", "requirements.txt", requirements)
	web, api := depMapping("compose/shop/web", "ex/app", "."), depMapping("compose/shop/api", "ex/app", ".")
	web.Ecosystems, api.Ecosystems = []Ecosystem{EcosystemNode}, []Ecosystem{EcosystemPython}
	both := []scanner.Finding{
		nodeFinding("CVE-1", "lodash", "4.17.20", "4.17.21"),
		pyFinding("CVE-2", "requests", "2.31.0", "2.32.0"),
	}
	got := func(deps ...DependencyMapping) map[DependencyManager][]string {
		out := map[DependencyManager][]string{}
		for _, it := range langPlan(t, gh, deps, nil, langInput("shop", "web", both...), langInput("shop", "api", both...)).LanguageItems {
			out[it.Manager] = it.Workloads
		}
		return out
	}
	type want = map[DependencyManager][]string
	if m, w := got(web), (want{ManagerNpm: {"compose/shop/web"}}); !reflect.DeepEqual(m, w) {
		t.Errorf("one workload: %v, want %v", m, w)
	}
	if m, w := got(web, api), (want{ManagerNpm: {"compose/shop/web"}, ManagerPip: {"compose/shop/api"}}); !reflect.DeepEqual(m, w) {
		t.Errorf("two workloads: %v, want %v", m, w)
	}
	web.Ecosystems = nil
	if m, w := got(web, api), (want{ManagerNpm: {"compose/shop/web"}, ManagerPip: {"compose/shop/api", "compose/shop/web"}}); !reflect.DeepEqual(m, w) {
		t.Errorf("a mapping for all: %v, want %v", m, w)
	}

	// What a scan that is not pinned saw is listed for the workload it is of.
	web.Ecosystems = []Ecosystem{EcosystemNode}
	loose := langInput("shop", "api", both...)
	loose.Scan.Pinned = false
	items := langPlan(t, gh, []DependencyMapping{web, api}, nil, loose).LanguageItems
	if len(items) != 1 || !reflect.DeepEqual(items[0].Workloads, []string{"compose/shop/api"}) || len(items[0].Packages) != 1 {
		t.Errorf("not pinned: %+v", items)
	}
}
