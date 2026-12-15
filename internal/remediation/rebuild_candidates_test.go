package remediation

import (
	"errors"
	"reflect"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

const (
	rbCommit      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rbOtherCommit = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func rbMapping(workload, workflow string) RebuildMapping {
	return RebuildMapping{Workload: workload, Repository: "ex/app", BaseBranch: "main", Path: "Dockerfile", Workflow: workflow}
}

func rbEntityKey(h byte) string { return "config:sha256:" + hex64(h) }

func rbOriginKey(ref string, h byte) string { return ref + "|" + rbEntityKey(h) }

func rbBaseDigest(c byte) string { return "sha256:" + hex64(c) }

func rbGone(vuln, name string) RebuildPackage {
	return RebuildPackage{Name: name, Version: "1", Class: inventory.ClassOS, Type: "debian", BaseVersion: "2", VulnIDs: []string{vuln}}
}

// rbEntity is a running image of the Compose service svc of project p whose
// base's floating tag moved to the base with the digest, compared with it.
func rbEntity(ref string, h byte, svc string, base byte, gone ...RebuildPackage) DockerfileEntity {
	return DockerfileEntity{
		Services:     []ServiceRef{{Project: "p", Service: svc}},
		Running:      ImageState{Ref: ref, Entity: rbEntityKey(h)},
		CurrentBase:  &ImageState{Ref: "python:3.12-slim", ManifestDigest: rbBaseDigest(base)},
		Category:     CategoryNotComparable,
		Reason:       ReasonFloatingBaseUnconfirmed,
		RebuildCheck: &RebuildCheck{Status: RebuildChecked, Gone: gone},
	}
}

// rbItem is a Dockerfile item of ex/app on main, read from rbCommit, whose
// check is the entities' taken together.
func rbItem(key string, es ...DockerfileEntity) DockerfileItem {
	it := DockerfileItem{
		Key: key, Category: CategoryNotComparable, Reason: ReasonFloatingBaseUnconfirmed,
		Source:       DockerfileSource{Repository: "ex/app", BaseBranch: "main", CommitSHA: rbCommit, Path: "Dockerfile", Targets: []string{""}},
		Entities:     es,
		RebuildCheck: &RebuildCheck{Status: RebuildChecked},
	}
	for _, e := range es {
		for _, s := range e.Services {
			if !containsString(it.Workloads, s.WorkloadKey()) {
				it.Workloads = append(it.Workloads, s.WorkloadKey())
			}
		}
		if e.RebuildCheck != nil {
			it.RebuildCheck.Gone = append(it.RebuildCheck.Gone, e.RebuildCheck.Gone...)
		}
		it.RebuildRuntimes = append(it.RebuildRuntimes, e.RebuildRuntimes...)
	}
	return it
}

// rbStandard is one item with one image of compose/p/app, pulled from a
// registry, and the mapping that names build.yml for it.
func rbStandard() (Plan, map[string]ImageOrigin, []RebuildMapping) {
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")))}}
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry}
	return plan, origins, []RebuildMapping{rbMapping("compose/p/app", "build.yml")}
}

func TestRebuildCandidates_Standard(t *testing.T) {
	plan, origins, ms := rbStandard()
	got := rebuildCandidates(plan, origins, nil, ms)
	if len(got) != 1 {
		t.Fatalf("%d candidates: %+v", len(got), got)
	}
	c := got[0]
	if c.key != "ex/app:build.yml@main" || c.repo != "ex/app" || c.workflow != "build.yml" || c.branch != "main" || c.commit != rbCommit {
		t.Errorf("candidate %+v", c)
	}
	if !reflect.DeepEqual(c.items, []string{"df1"}) || !reflect.DeepEqual(c.pairs, []RebuildPair{{Item: "df1", BaseDigest: rbBaseDigest('1')}}) {
		t.Errorf("items %v pairs %v", c.items, c.pairs)
	}
	want := []RebuildWorkload{{
		Workload: "compose/p/app", Entities: []string{rbEntityKey('a')},
		Findings: []RebuildFinding{{VulnID: "CVE-A", Name: "libc", Version: "1", Class: inventory.ClassOS, Type: "debian"}},
	}}
	if !reflect.DeepEqual(c.workloads, want) {
		t.Errorf("workloads %+v", c.workloads)
	}
	u := c.unit()
	if u.Key != c.key || u.PlanCommit != rbCommit || !u.HasItem("df1") || u.HasItem("df2") || u.Status != "" {
		t.Errorf("unit %+v", u)
	}
}

func TestRebuildCandidates_ItemConditions(t *testing.T) {
	for name, change := range map[string]func(*DockerfileItem){
		"another reason":           func(it *DockerfileItem) { it.Reason = ReasonSameContent },
		"an image whose tag stays": func(it *DockerfileItem) { it.Entities[0].Reason = ReasonSameContent },
		"no commit":                func(it *DockerfileItem) { it.Source.CommitSHA = "" },
		"no check":                 func(it *DockerfileItem) { it.RebuildCheck = nil },
		"not checked": func(it *DockerfileItem) {
			it.RebuildCheck.Status, it.RebuildCheck.Reason = RebuildNotChecked, ReasonBaselineRescanLimit
		},
		"nothing gone": func(it *DockerfileItem) { it.RebuildCheck.Gone = nil },
		"no current base": func(it *DockerfileItem) {
			it.Entities[0].CurrentBase = nil
		},
		"current base without a manifest digest": func(it *DockerfileItem) {
			it.Entities[0].CurrentBase.ManifestDigest = ""
		},
		"the image has none of the findings gone": func(it *DockerfileItem) {
			it.Entities[0].RebuildCheck.Gone = nil
		},
	} {
		plan, origins, ms := rbStandard()
		change(&plan.DockerfileItems[0])
		if got := rebuildCandidates(plan, origins, nil, ms); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestRebuildCandidates_MappingMustMatchTheItem(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*RebuildMapping)
		want   int
	}{
		"same":                         {func(*RebuildMapping) {}, 1},
		"repository in another case":   {func(m *RebuildMapping) { m.Repository = "Ex/App" }, 1},
		"no workflow":                  {func(m *RebuildMapping) { m.Workflow = "" }, 0},
		"another workload":             {func(m *RebuildMapping) { m.Workload = "compose/p/other" }, 0},
		"another repository":           {func(m *RebuildMapping) { m.Repository = "ex/other" }, 0},
		"another branch":               {func(m *RebuildMapping) { m.BaseBranch = "develop" }, 0},
		"another Dockerfile":           {func(m *RebuildMapping) { m.Path = "docker/Dockerfile" }, 0},
		"a target the item is not for": {func(m *RebuildMapping) { m.Target = "runtime" }, 0},
	} {
		plan, origins, ms := rbStandard()
		tc.change(&ms[0])
		if got := rebuildCandidates(plan, origins, nil, ms); len(got) != tc.want {
			t.Errorf("%s: %d candidates, want %d", name, len(got), tc.want)
		}
	}
}

// A workload is left out when any image it runs was built on the host, or
// when that cannot be told.
func TestRebuildCandidates_HostBuiltImagesAreLeftOut(t *testing.T) {
	for name, origin := range map[string]ImageOrigin{"host": ImageFromHost, "unknown": ImageFromUnknown, "not in the map": ""} {
		plan, origins, ms := rbStandard()
		if origin == "" {
			origins = map[string]ImageOrigin{}
		} else {
			origins[rbOriginKey("ghcr.io/ex/app:1", 'a')] = origin
		}
		if got := rebuildCandidates(plan, origins, nil, ms); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// One of the two images of the workload was built on the host: the
	// workload is left out, and the other workload of the item stays.
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1",
		rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")),
		rbEntity("p-app", 'b', "app", '1', rbGone("CVE-A", "libc")),
		rbEntity("ghcr.io/ex/worker:1", 'c', "worker", '1', rbGone("CVE-A", "libc")),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'):    ImageFromRegistry,
		rbOriginKey("p-app", 'b'):               ImageFromHost,
		rbOriginKey("ghcr.io/ex/worker:1", 'c'): ImageFromRegistry,
	}
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")})
	if len(got) != 1 || len(got[0].workloads) != 1 || got[0].workloads[0].Workload != "compose/p/worker" {
		t.Fatalf("%+v", got)
	}
	if !reflect.DeepEqual(got[0].workloads[0].Entities, []string{rbEntityKey('c')}) {
		t.Errorf("entities %v", got[0].workloads[0].Entities)
	}
}

// An image whose own floating tag already points at other content was built
// again; one whose tag still points at what runs, or whose tag is pinned, was
// not.
func TestRebuildCandidates_AlreadyRebuiltImagesAreLeftOut(t *testing.T) {
	key := rbOriginKey("ghcr.io/ex/app:1", 'a')
	for name, tc := range map[string]struct {
		item Item
		want int
	}{
		"floating tag with other content": {Item{Key: key, Kind: TagFloating, Category: CategoryPullAgain, Candidate: &ImageState{Ref: "ghcr.io/ex/app:1"}}, 0},
		"floating tag with the same":      {Item{Key: key, Kind: TagFloating, Category: CategoryExcluded, Reason: ReasonSameContent}, 1},
		"pinned tag with a newer one":     {Item{Key: key, Kind: TagPinned, Category: CategoryPRCandidate, Candidate: &ImageState{Ref: "ghcr.io/ex/app:2"}}, 1},
		"item of another image":           {Item{Key: rbOriginKey("ghcr.io/ex/app:1", 'z'), Kind: TagFloating, Candidate: &ImageState{}}, 1},
	} {
		plan, origins, ms := rbStandard()
		plan.Items = []Item{tc.item}
		if got := rebuildCandidates(plan, origins, nil, ms); len(got) != tc.want {
			t.Errorf("%s: %d candidates, want %d", name, len(got), tc.want)
		}
	}
}

// A workload stays only with a finding of its own among the ones the item
// shows gone.
func TestRebuildCandidates_WorkloadNeedsAFindingOfItsOwn(t *testing.T) {
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1",
		rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")),
		rbEntity("ghcr.io/ex/worker:1", 'c', "worker", '1'),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'):    ImageFromRegistry,
		rbOriginKey("ghcr.io/ex/worker:1", 'c'): ImageFromRegistry,
	}
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")})
	if len(got) != 1 || len(got[0].workloads) != 1 || got[0].workloads[0].Workload != "compose/p/app" {
		t.Fatalf("%+v", got)
	}
	// The pair of the workload left out is not part of the request.
	if len(got[0].pairs) != 1 {
		t.Errorf("pairs %v", got[0].pairs)
	}
}

// The findings of a language runtime the base carries count like those of
// its packages.
func TestRebuildCandidates_RuntimeFindings(t *testing.T) {
	e := rbEntity("ghcr.io/ex/app:1", 'a', "app", '1')
	e.RebuildRuntimes = []RuntimeRebuild{{Package: "node", Installed: "22.1.0", BaseVersion: "22.2.0", Disappearing: []string{"CVE-N"}, Remaining: []string{"CVE-R"}}}
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", e)}}
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry}
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml")})
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	want := []RebuildFinding{{VulnID: "CVE-N", Name: "node", Version: "22.1.0", Runtime: true}}
	if !reflect.DeepEqual(got[0].workloads[0].Findings, want) {
		t.Errorf("findings %+v", got[0].workloads[0].Findings)
	}
}

// Images of one workload on different platforms have different current bases;
// each is a pair of its own.
func TestRebuildCandidates_OnePairPerCurrentBase(t *testing.T) {
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1",
		rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc")),
		rbEntity("ghcr.io/ex/app:1", 'b', "app", '2', rbGone("CVE-A", "libc")),
		rbEntity("ghcr.io/ex/app:1", 'c', "app", '2', rbGone("CVE-B", "openssl")),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry,
		rbOriginKey("ghcr.io/ex/app:1", 'b'): ImageFromRegistry,
		rbOriginKey("ghcr.io/ex/app:1", 'c'): ImageFromRegistry,
	}
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml")})
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	wantPairs := []RebuildPair{{Item: "df1", BaseDigest: rbBaseDigest('1')}, {Item: "df1", BaseDigest: rbBaseDigest('2')}}
	if !reflect.DeepEqual(got[0].pairs, wantPairs) {
		t.Errorf("pairs %v", got[0].pairs)
	}
	w := got[0].workloads[0]
	if len(w.Entities) != 3 || len(w.Findings) != 2 || w.EntitiesUnknown {
		t.Errorf("workload %+v", w)
	}
}

func TestRebuildCandidates_UnitsJoinItemsOfOneWorkflow(t *testing.T) {
	two := func() (Plan, map[string]ImageOrigin) {
		second := rbItem("df0", rbEntity("ghcr.io/ex/worker:1", 'c', "worker", '2', rbGone("CVE-B", "openssl")))
		second.Source.Path = "worker/Dockerfile"
		plan := Plan{DockerfileItems: []DockerfileItem{
			rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))),
			second,
		}}
		return plan, map[string]ImageOrigin{
			rbOriginKey("ghcr.io/ex/app:1", 'a'):    ImageFromRegistry,
			rbOriginKey("ghcr.io/ex/worker:1", 'c'): ImageFromRegistry,
		}
	}
	worker := rbMapping("compose/p/worker", "build.yml")
	worker.Path = "worker/Dockerfile"

	plan, origins := two()
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), worker})
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	c := got[0]
	if !reflect.DeepEqual(c.items, []string{"df0", "df1"}) || c.commit != rbCommit || len(c.pairs) != 2 || len(c.workloads) != 2 {
		t.Errorf("candidate %+v", c)
	}
	if c.pairs[0].Item != "df0" || c.workloads[0].Workload != "compose/p/app" {
		t.Errorf("not sorted: pairs %v workloads %+v", c.pairs, c.workloads)
	}

	// Items read from different commits leave the unit without one.
	plan, origins = two()
	plan.DockerfileItems[1].Source.CommitSHA = rbOtherCommit
	got = rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), worker})
	if len(got) != 1 || got[0].commit != "" {
		t.Errorf("%+v", got)
	}

	// Another workflow is another unit; units come in the order of their keys.
	plan, origins = two()
	worker.Workflow = "a-worker.yml"
	got = rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), worker})
	if len(got) != 2 || got[0].key != "ex/app:a-worker.yml@main" || got[1].key != "ex/app:build.yml@main" {
		t.Errorf("%+v", got)
	}
}

// One workload in two items of a unit is one entry with the images and
// findings of both.
func TestRebuildCandidates_WorkloadOfTwoItemsIsJoined(t *testing.T) {
	second := rbItem("df2", rbEntity("ghcr.io/ex/app:1", 'b', "app", '2', rbGone("CVE-B", "openssl")))
	second.Source.Targets = []string{"runtime"}
	plan := Plan{DockerfileItems: []DockerfileItem{
		rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))),
		second,
	}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry,
		rbOriginKey("ghcr.io/ex/app:1", 'b'): ImageFromRegistry,
	}
	other := rbMapping("compose/p/app", "build.yml")
	other.Target = "runtime"
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), other})
	if len(got) != 1 || len(got[0].workloads) != 1 {
		t.Fatalf("%+v", got)
	}
	w := got[0].workloads[0]
	if len(w.Entities) != 2 || len(w.Findings) != 2 {
		t.Errorf("workload %+v", w)
	}
}

// An image whose entity is not confirmed is still part of the request.
func TestRebuildCandidates_UnconfirmedEntity(t *testing.T) {
	e := rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGone("CVE-A", "libc"))
	e.Running.Entity = Unconfirmed
	plan := Plan{DockerfileItems: []DockerfileItem{rbItem("df1", e)}}
	origins := map[string]ImageOrigin{"ghcr.io/ex/app:1|" + Unconfirmed: ImageFromRegistry}
	got := rebuildCandidates(plan, origins, nil, []RebuildMapping{rbMapping("compose/p/app", "build.yml")})
	if len(got) != 1 || !got[0].workloads[0].EntitiesUnknown || len(got[0].workloads[0].Entities) != 0 {
		t.Errorf("%+v", got)
	}
}

// --- The Dockerfile's update of every OS package ---

// rbApk is the update of every package of an Alpine image.
func rbApk() DockerfileUpgrade {
	return DockerfileUpgrade{Manager: UpgradeManagerAPK, Command: "apk upgrade", Line: 3}
}

// rbUpgradeFinding is a finding of an Alpine package that has a fixed version.
func rbUpgradeFinding(vuln, pkg, installed, fixed string) scanner.Finding {
	return scanner.Finding{
		VulnID: vuln, Package: pkg, InstalledVer: installed, FixedVer: fixed, Status: scanner.StatusFixed,
		Class: inventory.ClassOS, Type: "alpine", Target: "ghcr.io/ex/app:1 (alpine 3.20.3)",
	}
}

// rbUpgradeImage is the cycle's scan of the running image ref with the
// entity of h, run by the Compose service svc of project p.
func rbUpgradeImage(ref string, h byte, svc string, fs ...scanner.Finding) ImageInput {
	return ImageInput{
		Scan: scanner.ImageScan{
			Image: ref, OSFamily: "alpine", Pinned: true, Findings: fs,
			Subject:  inventory.ImageSubject{Ref: ref, Key: configKey(h), Resolved: true},
			Packages: []scanner.ResultPackages{{Class: inventory.ClassOS, Type: "alpine"}},
		},
		Services: []ServiceRef{{Project: "p", Service: svc}},
	}
}

// rbUpgradeEntity is a running image of the item whose base's tag did not move.
func rbUpgradeEntity(ref string, h byte, svc string) DockerfileEntity {
	return DockerfileEntity{
		Services: []ServiceRef{{Project: "p", Service: svc}},
		Running:  ImageState{Ref: ref, Entity: rbEntityKey(h)},
		Category: CategoryExcluded,
		Reason:   ReasonSameContent,
	}
}

// rbUpgradeItem is a Dockerfile item of ex/app on main, read from rbCommit,
// that runs apk upgrade and has no comparison with the current base.
func rbUpgradeItem(key string, es ...DockerfileEntity) DockerfileItem {
	it := DockerfileItem{
		Key: key, Category: CategoryExcluded, Reason: ReasonSameContent,
		Source:          DockerfileSource{Repository: "ex/app", BaseBranch: "main", CommitSHA: rbCommit, Path: "Dockerfile", Targets: []string{""}},
		Entities:        es,
		PackageUpgrades: []DockerfileUpgrade{rbApk()},
	}
	for _, e := range es {
		for _, s := range e.Services {
			if !containsString(it.Workloads, s.WorkloadKey()) {
				it.Workloads = append(it.Workloads, s.WorkloadKey())
			}
		}
	}
	return it
}

// rbUpgradeStandard is one item with one image of compose/p/app, pulled from
// a registry, whose scan has a finding of musl a fixed version exists of, and
// the mapping that names build.yml for it.
func rbUpgradeStandard() (Plan, map[string]ImageOrigin, []ImageInput, []RebuildMapping) {
	plan := Plan{DockerfileItems: []DockerfileItem{rbUpgradeItem("df1", rbUpgradeEntity("ghcr.io/ex/app:1", 'a', "app"))}}
	origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry}
	images := []ImageInput{rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app", rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1"))}
	return plan, origins, images, []RebuildMapping{rbMapping("compose/p/app", "build.yml")}
}

func TestRebuildCandidates_UpgradeOfAnOSPackage(t *testing.T) {
	plan, origins, images, ms := rbUpgradeStandard()
	got := rebuildCandidates(plan, origins, images, ms)
	if len(got) != 1 {
		t.Fatalf("%d candidates: %+v", len(got), got)
	}
	c := got[0]
	if !c.upgrades || c.key != "ex/app:build.yml@main" || c.commit != rbCommit || !reflect.DeepEqual(c.items, []string{"df1"}) {
		t.Errorf("candidate %+v", c)
	}
	if want := []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}}; !reflect.DeepEqual(c.pairs, want) {
		t.Errorf("pairs %v", c.pairs)
	}
	want := []RebuildWorkload{{
		Workload: "compose/p/app", Entities: []string{rbEntityKey('a')},
		Findings: []RebuildFinding{{VulnID: "CVE-M", Name: "musl", Version: "1.2.4-r0", Class: inventory.ClassOS, Type: "alpine"}},
	}}
	if !reflect.DeepEqual(c.workloads, want) {
		t.Errorf("workloads %+v", c.workloads)
	}

	// Without the scans of the cycle there is no finding, so no reason.
	if got := rebuildCandidates(plan, origins, nil, ms); len(got) != 0 {
		t.Errorf("without scans: %+v", got)
	}
	// An item without the update has no such reason.
	plan.DockerfileItems[0].PackageUpgrades = nil
	if got := rebuildCandidates(plan, origins, images, ms); len(got) != 0 {
		t.Errorf("without the update: %+v", got)
	}
}

func TestRebuildCandidates_UpgradeFindingsThatDoNotCount(t *testing.T) {
	for name, change := range map[string]func(it *DockerfileItem, im *ImageInput){
		"a package the Dockerfile pins": func(it *DockerfileItem, _ *ImageInput) { it.PackageUpgrades[0].Pinned = []string{"musl"} },
		"another distribution than the update reaches": func(_ *DockerfileItem, im *ImageInput) {
			im.Scan.Findings[0].Type = "debian"
		},
		"a finding of a package of a language": func(_ *DockerfileItem, im *ImageInput) {
			im.Scan.Findings[0].Class, im.Scan.Findings[0].Type = inventory.ClassLang, "npm"
		},
		"a finding that is not fixed": func(_ *DockerfileItem, im *ImageInput) {
			im.Scan.Findings[0].Status = scanner.StatusAffected
		},
		"a fixed finding without a version": func(_ *DockerfileItem, im *ImageInput) { im.Scan.Findings[0].FixedVer = "" },
		"a scan that failed":                func(_ *DockerfileItem, im *ImageInput) { im.Scan.Err = errors.New("scan failed") },
		"the scan of another image": func(_ *DockerfileItem, im *ImageInput) {
			im.Scan.Subject.Key = configKey('z')
		},
		"the scan of another reference": func(_ *DockerfileItem, im *ImageInput) {
			im.Scan.Subject.Ref, im.Scan.Image = "ghcr.io/ex/app:2", "ghcr.io/ex/app:2"
		},
	} {
		plan, origins, images, ms := rbUpgradeStandard()
		change(&plan.DockerfileItems[0], &images[0])
		if got := rebuildCandidates(plan, origins, images, ms); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// The findings that count are told from the ones that do not by the
	// update's package manager: a finding of Debian counts for apt, and one
	// that does not count leaves the others as they are.
	plan, origins, images, ms := rbUpgradeStandard()
	plan.DockerfileItems[0].PackageUpgrades = []DockerfileUpgrade{{Manager: UpgradeManagerAPT, Command: "apt-get upgrade", Line: 3}}
	images[0].Scan.Findings = []scanner.Finding{
		rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1"),
		{VulnID: "CVE-D", Package: "libc6", InstalledVer: "2.36-9", FixedVer: "2.36-9+deb12u1", Status: scanner.StatusFixed, Class: inventory.ClassOS, Type: "debian"},
	}
	got := rebuildCandidates(plan, origins, images, ms)
	if len(got) != 1 || !reflect.DeepEqual(got[0].pairs, []RebuildPair{{Item: "df1", Package: "libc6", Fixed: "2.36-9+deb12u1"}}) {
		t.Errorf("apt update: %+v", got)
	}

	// Only the findings that count are what the workload is listed with.
	plan, origins, images, ms = rbUpgradeStandard()
	plan.DockerfileItems[0].PackageUpgrades[0].Pinned = []string{"busybox"}
	images[0].Scan.Findings = append(images[0].Scan.Findings,
		rbUpgradeFinding("CVE-B", "busybox", "1.36.1-r0", "1.36.1-r1"),
		scanner.Finding{VulnID: "CVE-N", Package: "node-gyp", InstalledVer: "1", FixedVer: "2", Status: scanner.StatusFixed, Class: inventory.ClassLang, Type: "npm"})
	got = rebuildCandidates(plan, origins, images, ms)
	if len(got) != 1 || len(got[0].workloads[0].Findings) != 1 || got[0].workloads[0].Findings[0].VulnID != "CVE-M" || len(got[0].pairs) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestRebuildCandidates_UpgradePairsPerPackageAndFixedVersion(t *testing.T) {
	plan, origins, images, ms := rbUpgradeStandard()

	// Two findings of one package and one fixed version are one pair.
	images[0].Scan.Findings = []scanner.Finding{
		rbUpgradeFinding("CVE-M1", "musl", "1.2.4-r0", "1.2.4-r1"),
		rbUpgradeFinding("CVE-M2", "musl", "1.2.4-r0", "1.2.4-r1"),
	}
	got := rebuildCandidates(plan, origins, images, ms)
	if len(got) != 1 || !reflect.DeepEqual(got[0].pairs, []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}}) {
		t.Fatalf("one fixed version: %+v", got)
	}
	if f := got[0].workloads[0].Findings; len(f) != 2 || f[0].VulnID != "CVE-M1" || f[1].VulnID != "CVE-M2" {
		t.Errorf("findings %+v", f)
	}

	// Two fixed versions of one package are two pairs.
	images[0].Scan.Findings = []scanner.Finding{
		rbUpgradeFinding("CVE-M1", "musl", "1.2.4-r0", "1.2.4-r1"),
		rbUpgradeFinding("CVE-M2", "musl", "1.2.4-r0", "1.2.4-r2"),
	}
	got = rebuildCandidates(plan, origins, images, ms)
	want := []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}, {Item: "df1", Package: "musl", Fixed: "1.2.4-r2"}}
	if len(got) != 1 || !reflect.DeepEqual(got[0].pairs, want) {
		t.Errorf("two fixed versions: %+v", got)
	}
}

func TestRebuildCandidates_UpgradeDroppedForTheEntitysDeclaredReference(t *testing.T) {
	for _, reason := range []Reason{ReasonDeclaredRefMismatch, ReasonDeclaredRefUnavailable} {
		plan, origins, images, ms := rbUpgradeStandard()
		plan.DockerfileItems[0].Entities[0].Reason = reason
		if got := rebuildCandidates(plan, origins, images, ms); len(got) != 0 {
			t.Errorf("%s: %+v", reason, got)
		}
	}
	// The same item with another reason of the entity is a candidate.
	plan, origins, images, ms := rbUpgradeStandard()
	plan.DockerfileItems[0].Entities[0].Reason = ReasonSameContent
	if got := rebuildCandidates(plan, origins, images, ms); len(got) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestRebuildCandidates_UpgradeWorkloadIsLeftOutLikeTheOthers(t *testing.T) {
	for name, origin := range map[string]ImageOrigin{"host": ImageFromHost, "unknown": ImageFromUnknown, "not in the map": ""} {
		plan, origins, images, ms := rbUpgradeStandard()
		if origin == "" {
			origins = map[string]ImageOrigin{}
		} else {
			origins[rbOriginKey("ghcr.io/ex/app:1", 'a')] = origin
		}
		if got := rebuildCandidates(plan, origins, images, ms); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}

	itemKey := rbOriginKey("ghcr.io/ex/app:1", 'a')
	for name, tc := range map[string]struct {
		item Item
		want int
	}{
		"floating tag with other content": {Item{Key: itemKey, Kind: TagFloating, Category: CategoryPullAgain, Candidate: &ImageState{Ref: "ghcr.io/ex/app:1"}}, 0},
		"floating tag with the same":      {Item{Key: itemKey, Kind: TagFloating, Category: CategoryExcluded, Reason: ReasonSameContent}, 1},
		"pinned tag with a newer one":     {Item{Key: itemKey, Kind: TagPinned, Category: CategoryPRCandidate, Candidate: &ImageState{Ref: "ghcr.io/ex/app:2"}}, 1},
	} {
		plan, origins, images, ms := rbUpgradeStandard()
		plan.Items = []Item{tc.item}
		if got := rebuildCandidates(plan, origins, images, ms); len(got) != tc.want {
			t.Errorf("%s: %d candidates, want %d", name, len(got), tc.want)
		}
	}

	// One image of the workload built on the host leaves the workload out;
	// the other workload of the item stays.
	plan := Plan{DockerfileItems: []DockerfileItem{rbUpgradeItem("df1",
		rbUpgradeEntity("ghcr.io/ex/app:1", 'a', "app"),
		rbUpgradeEntity("p-app", 'b', "app"),
		rbUpgradeEntity("ghcr.io/ex/worker:1", 'c', "worker"),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'):    ImageFromRegistry,
		rbOriginKey("p-app", 'b'):               ImageFromHost,
		rbOriginKey("ghcr.io/ex/worker:1", 'c'): ImageFromRegistry,
	}
	fix := rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1")
	images := []ImageInput{
		rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app", fix),
		rbUpgradeImage("p-app", 'b', "app", fix),
		rbUpgradeImage("ghcr.io/ex/worker:1", 'c', "worker", fix),
	}
	got := rebuildCandidates(plan, origins, images, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")})
	if len(got) != 1 || len(got[0].workloads) != 1 || got[0].workloads[0].Workload != "compose/p/worker" {
		t.Fatalf("%+v", got)
	}
}

func TestRebuildCandidates_UpgradeNeedsAFindingOfTheWorkloadsOwnImage(t *testing.T) {
	plan := Plan{DockerfileItems: []DockerfileItem{rbUpgradeItem("df1",
		rbUpgradeEntity("ghcr.io/ex/app:1", 'a', "app"),
		rbUpgradeEntity("ghcr.io/ex/worker:1", 'c', "worker"),
	)}}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'):    ImageFromRegistry,
		rbOriginKey("ghcr.io/ex/worker:1", 'c'): ImageFromRegistry,
	}
	images := []ImageInput{
		rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app", rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1")),
		rbUpgradeImage("ghcr.io/ex/worker:1", 'c', "worker"),
	}
	got := rebuildCandidates(plan, origins, images, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), rbMapping("compose/p/worker", "build.yml")})
	if len(got) != 1 || len(got[0].workloads) != 1 || got[0].workloads[0].Workload != "compose/p/app" {
		t.Fatalf("%+v", got)
	}
	if !reflect.DeepEqual(got[0].pairs, []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}}) {
		t.Errorf("pairs %v", got[0].pairs)
	}
}

// rbGoneAlpine is a finding of an Alpine package the current base no longer has.
func rbGoneAlpine(vuln, name, version string) RebuildPackage {
	return RebuildPackage{Name: name, Version: version, Class: inventory.ClassOS, Type: "alpine", BaseVersion: "9", VulnIDs: []string{vuln}}
}

// An item that gives both reasons is one unit with the pairs and the findings
// of both, and a finding the two name is listed once.
func TestRebuildCandidates_BothReasonsOfOneItem(t *testing.T) {
	both := func() (Plan, map[string]ImageOrigin, []ImageInput, []RebuildMapping) {
		it := rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGoneAlpine("CVE-G", "libc-utils", "0.7")))
		it.PackageUpgrades = []DockerfileUpgrade{rbApk()}
		origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry}
		images := []ImageInput{rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app", rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1"))}
		return Plan{DockerfileItems: []DockerfileItem{it}}, origins, images, []RebuildMapping{rbMapping("compose/p/app", "build.yml")}
	}
	plan, origins, images, ms := both()
	got := rebuildCandidates(plan, origins, images, ms)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	wantPairs := []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}, {Item: "df1", BaseDigest: rbBaseDigest('1')}}
	if !got[0].upgrades || !reflect.DeepEqual(got[0].pairs, wantPairs) {
		t.Errorf("upgrades %v, pairs %v", got[0].upgrades, got[0].pairs)
	}
	wantFindings := []RebuildFinding{
		{VulnID: "CVE-G", Name: "libc-utils", Version: "0.7", Class: inventory.ClassOS, Type: "alpine"},
		{VulnID: "CVE-M", Name: "musl", Version: "1.2.4-r0", Class: inventory.ClassOS, Type: "alpine"},
	}
	if f := got[0].workloads[0].Findings; !reflect.DeepEqual(f, wantFindings) {
		t.Errorf("findings %+v", f)
	}

	// The upgrade finding is one the base's comparison names too.
	plan, origins, images, ms = both()
	gone := []RebuildPackage{rbGoneAlpine("CVE-M", "musl", "1.2.4-r0")}
	plan.DockerfileItems[0].Entities[0].RebuildCheck.Gone = gone
	plan.DockerfileItems[0].RebuildCheck.Gone = gone
	got = rebuildCandidates(plan, origins, images, ms)
	if len(got) != 1 || len(got[0].workloads[0].Findings) != 1 || len(got[0].pairs) != 2 {
		t.Errorf("a finding both reasons name: %+v", got)
	}
}

// An item whose comparison with the current base cannot be used still gives
// the reason of the update.
func TestRebuildCandidates_UpgradeWhenTheBaseHasNoManifestDigest(t *testing.T) {
	for name, change := range map[string]func(e *DockerfileEntity){
		"no current base": func(e *DockerfileEntity) { e.CurrentBase = nil },
		"no digest":       func(e *DockerfileEntity) { e.CurrentBase.ManifestDigest = "" },
	} {
		it := rbItem("df1", rbEntity("ghcr.io/ex/app:1", 'a', "app", '1', rbGoneAlpine("CVE-G", "libc-utils", "0.7")))
		it.PackageUpgrades = []DockerfileUpgrade{rbApk()}
		change(&it.Entities[0])
		origins := map[string]ImageOrigin{rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry}
		images := []ImageInput{rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app", rbUpgradeFinding("CVE-M", "musl", "1.2.4-r0", "1.2.4-r1"))}
		ms := []RebuildMapping{rbMapping("compose/p/app", "build.yml")}
		got := rebuildCandidates(Plan{DockerfileItems: []DockerfileItem{it}}, origins, images, ms)
		if len(got) != 1 {
			t.Fatalf("%s: %+v", name, got)
		}
		if want := []RebuildPair{{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"}}; !reflect.DeepEqual(got[0].pairs, want) {
			t.Errorf("%s: pairs %v", name, got[0].pairs)
		}
		if f := got[0].workloads[0].Findings; len(f) != 1 || f[0].VulnID != "CVE-M" {
			t.Errorf("%s: findings %+v", name, f)
		}
		// Without the update the same item is no candidate.
		it.PackageUpgrades = nil
		if got := rebuildCandidates(Plan{DockerfileItems: []DockerfileItem{it}}, origins, images, ms); len(got) != 0 {
			t.Errorf("%s, without the update: %+v", name, got)
		}
	}
}

// The pairs of the two kinds are in one order: by item, then the pairs with no
// base digest (of an OS package) by package and fixed version, then the pairs
// of a base by digest.
func TestRebuildCandidates_PairsOfBothKindsAreSorted(t *testing.T) {
	it := rbItem("df1",
		rbEntity("ghcr.io/ex/app:1", 'a', "app", '2', rbGoneAlpine("CVE-G", "libc-utils", "0.7")),
		rbEntity("ghcr.io/ex/app:1", 'b', "app", '1', rbGoneAlpine("CVE-G", "libc-utils", "0.7")),
	)
	it.PackageUpgrades = []DockerfileUpgrade{rbApk()}
	origins := map[string]ImageOrigin{
		rbOriginKey("ghcr.io/ex/app:1", 'a'): ImageFromRegistry,
		rbOriginKey("ghcr.io/ex/app:1", 'b'): ImageFromRegistry,
	}
	images := []ImageInput{
		rbUpgradeImage("ghcr.io/ex/app:1", 'a', "app",
			rbUpgradeFinding("CVE-M2", "musl", "1.2.4-r0", "1.2.4-r2"),
			rbUpgradeFinding("CVE-B", "busybox", "1.36.1-r0", "1.36.1-r1")),
		rbUpgradeImage("ghcr.io/ex/app:1", 'b', "app",
			rbUpgradeFinding("CVE-M1", "musl", "1.2.4-r0", "1.2.4-r1")),
	}
	second := rbUpgradeItem("df0", rbUpgradeEntity("ghcr.io/ex/app:1", 'a', "app"))
	second.Source.Targets = []string{"runtime"}
	other := rbMapping("compose/p/app", "build.yml")
	other.Target = "runtime"
	got := rebuildCandidates(Plan{DockerfileItems: []DockerfileItem{it, second}}, origins, images, []RebuildMapping{rbMapping("compose/p/app", "build.yml"), other})
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	want := []RebuildPair{
		{Item: "df0", Package: "busybox", Fixed: "1.36.1-r1"},
		{Item: "df0", Package: "musl", Fixed: "1.2.4-r2"},
		{Item: "df1", Package: "busybox", Fixed: "1.36.1-r1"},
		{Item: "df1", Package: "musl", Fixed: "1.2.4-r1"},
		{Item: "df1", Package: "musl", Fixed: "1.2.4-r2"},
		{Item: "df1", BaseDigest: rbBaseDigest('1')},
		{Item: "df1", BaseDigest: rbBaseDigest('2')},
	}
	if !reflect.DeepEqual(got[0].pairs, want) {
		t.Errorf("pairs\n%v\nwant\n%v", got[0].pairs, want)
	}
}
