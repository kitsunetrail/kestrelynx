package remediation

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func publicInput(lang BodyLanguage) publicBodyInput {
	dbAt := time.Date(2026, 10, 9, 1, 2, 3, 0, time.UTC)
	return publicBodyInput{
		Path: "compose.yml", BaseBranch: "main", BaseSHA: hex40('1'),
		Changes:      []publicChange{{Location: "services.web.image", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
		CandidateTag: "1.25.4", CandidateDigest: topDigest('a'),
		Resolved:     []publicVuln{{ID: "CVE-2026-0001", Package: "libc6", Severity: "HIGH"}},
		TrivyVersion: "0.71.2", DBUpdatedAt: &dbAt,
		Marker: "<!-- marker -->", Language: lang,
	}
}

func mustPublicBody(t *testing.T, in publicBodyInput) string {
	t.Helper()
	body, err := buildPublicPRBody(in)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(body, "\n"); lines[len(lines)-1] != in.Marker {
		t.Errorf("the marker is not the last line:\n%s", body)
	}
	return body
}

func wantContains(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("missing %q in:\n%s", p, body)
		}
	}
}

func wantLacks(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(body, p) {
			t.Errorf("unexpected %q in:\n%s", p, body)
		}
	}
}

func TestPublicBodyOfChanges(t *testing.T) {
	got := mustPublicBody(t, publicInput(BodyEN))
	want := "## What this changes\n\n" +
		"- File: `compose.yml` (branch `main` at `" + hex40('1') + "`)\n" +
		"- `services.web.image`: `nginx:1.25.3` → `nginx:1.25.4`\n" +
		"- Candidate: `1.25.4` (`" + topDigest('a') + "`)\n" +
		"\n## Vulnerabilities\n\n" +
		"Resolved by this change (1):\n\n" +
		"- `CVE-2026-0001`: `libc6` (`HIGH`)\n" +
		"\n## Scan\n\n" +
		"- Trivy: `0.71.2`\n" +
		"- Vulnerability database built at: 2026-10-09T01:02:03Z\n" +
		"\n<!-- marker -->"
	if got != want {
		t.Errorf("body:\n%q\nwant:\n%q", got, want)
	}
}

func TestPublicBodySections(t *testing.T) {
	in := publicInput(BodyEN)
	in.Changes, in.CandidateTag, in.CandidateDigest = nil, "", ""
	in.Added = []string{"RUN apk del curl"}
	in.Packages = []publicPackage{{Name: "curl", From: "8.0-r0"}, {Name: "lodash", From: "4.17.20", To: "4.17.21"}}
	in.Resolved = nil
	in.Remaining = []publicVuln{{ID: "CVE-2026-0002", Package: "busybox", Version: "1.36-r0"}}
	in.ObservedDays, in.JobNote = 14, true
	body := mustPublicBody(t, in)
	wantContains(t, body,
		"Adds these instructions:\n\n```dockerfile\nRUN apk del curl\n```\n",
		"- `curl`: `8.0-r0` → removed\n",
		"- `lodash`: `4.17.20` → `4.17.21`\n",
		"Resolved by this change (0):\n\n- none\n",
		"Remaining after this change (1):\n\n- `CVE-2026-0002`: `busybox` `1.36-r0`\n",
		"at least 14 days of observation",
		enPRText.KCronJob)
	wantLacks(t, body, "Candidate:")

	bare := publicInput(BodyEN)
	bare.TrivyVersion, bare.DBUpdatedAt = "", nil
	body = mustPublicBody(t, bare)
	wantLacks(t, body, "## Scan", "Trivy", "Remaining", "observation", "Jobs", "Adds these")

	bare.DBUpdatedAt = publicInput(BodyEN).DBUpdatedAt
	body = mustPublicBody(t, bare)
	wantContains(t, body, "## Scan", "database built at")
	wantLacks(t, body, "Trivy")
}

func TestPublicBodyJapanese(t *testing.T) {
	in := publicInput(BodyJA)
	in.Added = []string{"RUN apk del curl"}
	in.Packages = []publicPackage{{Name: "curl", From: "8.0-r0"}}
	in.Remaining = []publicVuln{{ID: "CVE-2026-0002", Package: "busybox"}}
	in.ObservedDays, in.JobNote = 14, true
	body := mustPublicBody(t, in)
	wantContains(t, body, "## 変更内容", "## 脆弱性", "## スキャン", "- ファイル: `compose.yml`",
		"次の命令を追加します。", "→ 削除", "この変更で解消するもの (1 件)", "この変更の後も残るもの (1 件)",
		"14 日以上の観測", jaPRText.KCronJob, "- 候補: ")
	wantLacks(t, body, "What this changes", "Resolved", "Candidate")
}

func TestPublicBodySortsAndMerges(t *testing.T) {
	vs := []publicVuln{
		{ID: "CVE-2", Package: "a", Version: "1"},
		{ID: "CVE-1", Package: "b", Version: "2"},
		{ID: "CVE-1", Package: "b", Version: "1"},
		{ID: "CVE-1", Package: "a"},
		{ID: "CVE-1", Package: "a", Severity: "HIGH"},
		{ID: "CVE-2", Package: "a", Version: "1"},
	}
	want := []publicVuln{
		{ID: "CVE-1", Package: "a", Severity: "HIGH"},
		{ID: "CVE-1", Package: "b", Version: "1"},
		{ID: "CVE-1", Package: "b", Version: "2"},
		{ID: "CVE-2", Package: "a", Version: "1"},
	}
	if got := publicVulnList(vs); !reflect.DeepEqual(got, want) {
		t.Errorf("publicVulnList = %v, want %v", got, want)
	}
	in := publicInput(BodyEN)
	in.Resolved = vs
	first := mustPublicBody(t, in)
	reversed := append([]publicVuln(nil), vs...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	in.Resolved = reversed
	if second := mustPublicBody(t, in); first != second {
		t.Errorf("the body depends on the order of the findings:\n%s\n%s", first, second)
	}
	wantContains(t, first, "Resolved by this change (4):")
}

func TestPublicBodyCutsLists(t *testing.T) {
	in := publicInput(BodyEN)
	in.Changes = nil
	for i := 0; i < maxListedNames+2; i++ {
		in.Changes = append(in.Changes, publicChange{Location: fmt.Sprintf("loc%03d", i), Old: "a:1", New: "a:2"})
		in.Packages = append(in.Packages, publicPackage{Name: fmt.Sprintf("pkg%03d", i), From: "1", To: "2"})
	}
	in.Resolved, in.Remaining = nil, nil
	for i := 0; i < maxListedVulns+3; i++ {
		in.Resolved = append(in.Resolved, publicVuln{ID: fmt.Sprintf("CVE-R-%03d", i), Package: "p"})
		in.Remaining = append(in.Remaining, publicVuln{ID: fmt.Sprintf("CVE-M-%03d", i), Package: "p"})
	}
	body := mustPublicBody(t, in)
	wantContains(t, body, "loc049", "- and 2 more\n", "pkg049", "- and 2 more packages\n",
		"Resolved by this change (33):", "CVE-R-029", "CVE-M-029", "- and 3 more\n")
	wantLacks(t, body, "loc050", "pkg050", "CVE-R-030", "CVE-M-030")

	// A body over the limit is cut and still ends with the marker.
	in.Added = []string{strings.Repeat("x", maxPRBodyChars)}
	body = mustPublicBody(t, in)
	wantContains(t, body, enPRText.CutNote)
	if n := len([]rune(body)); n > maxPRBodyChars {
		t.Errorf("body has %d characters", n)
	}
}

// secretImage is an image state every field of which names what runs.
func secretImage() ImageState {
	return ImageState{
		Ref: "registry.internal.example/secret-img@" + topDigest('e'), Tag: "secret-tag",
		TopDigest: "sha256:secret-top", ManifestDigest: "sha256:secret-manifest", ConfigDigest: "sha256:secret-config",
		Platform: "secret-os/secret-arch",
	}
}

const secretWorkload = "deployment/secret-ns/secret-app/secret-ctr"

func secretChains() []WorkloadChains {
	return []WorkloadChains{{Workload: secretWorkload, Chains: [][]ChainOwner{{
		{Kind: OwnerFlux, Name: "secret-flux", Scope: "secret-ns", ResourceID: ResourceIDFluxHelmRelease},
		{Kind: OwnerHelm, Name: "secret-release", Scope: "secret-ns"},
	}}}}
}

// secretContext is a unit and an attempt whose every field the public body
// does not copy names what runs.
func secretContext() (*unitCtx, *AttemptRecord) {
	img := secretImage()
	dbAt := time.Date(2026, 10, 9, 1, 2, 3, 0, time.UTC)
	vuln := func(id, pkg string) VulnSummary {
		return VulnSummary{VulnID: id, Package: PackageCoord{Ecosystem: "debian", Class: inventory.ClassOS, Name: pkg}, Severity: "HIGH", Layers: []string{"sha256:secret-layer"}}
	}
	current := img
	evidence := &VerificationSummary{
		TrivyVersion: "0.71.2", VulnDBUpdatedAt: &dbAt, Severities: []string{"secret-severity"}, Scope: "secret-scope",
		PlanGeneratedAt: time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
		Items: []ItemEvidence{{
			ItemKey: "secret-item", Current: img, CurrentBase: &current,
			Layers: &LayerConfirmation{Status: "secret-status"}, Candidate: img,
			BaselineScan: "secret-baseline", CandidateScan: "secret-candidate",
			Locations:      []string{"secret-location"},
			Resolved:       []VulnSummary{vuln("CVE-2026-0001", "libc6")},
			Remaining:      []VulnSummary{vuln("CVE-2026-0002", "zlib1g")},
			OtherResolved:  []VulnSummary{vuln("CVE-2026-0003", "secret-other-resolved")},
			OtherRemaining: []VulnSummary{vuln("CVE-2026-0004", "secret-other-remaining")},
			Introduced:     []VulnSummary{vuln("CVE-2026-0005", "secret-introduced")},
		}},
	}
	c := &unitCtx{
		u: &composeUnit{
			key: "secret-unit-key", current: img.Ref, normRef: img.Ref,
			services: []string{"secret-svc"}, locations: []string{"secret-unit-location"}, workloads: []string{secretWorkload},
			also: []ServiceRef{{Project: "secret-project", Service: "secret-svc", Container: "secret-container", Workload: secretWorkload}},
		},
	}
	a := &AttemptRecord{
		Path: "deploy/app.yaml", BaseBranch: "main", BaseSHA: hex40('1'),
		Services: []string{"secret-svc"}, Locations: []string{secretWorkload}, CurrentRef: img.Ref,
		CandidateTag: "1.25.4", CandidateDigest: topDigest('a'),
		Affected: []string{secretWorkload}, Evidence: evidence,
		Branch: "secret-branch", Detail: "secret-detail",
	}
	return c, a
}

func publicBodyFor(t *testing.T, c *unitCtx, a *AttemptRecord, change prChange) (publicBodyInput, string) {
	t.Helper()
	in := publicBodyOf(c, a, change, "<!-- marker -->", BodyEN)
	body := mustPublicBody(t, in)
	wantLacks(t, body, "secret", "1999")
	wantContains(t, body, "`deploy/app.yaml`", "`main`", hex40('1'))
	return in, body
}

func TestPublicBodyOfImageUpdates(t *testing.T) {
	kube := func(route string) *kubeUnitData {
		k := &kubeUnitData{
			targets: []ManifestTarget{{Namespace: "secret-ns", Name: "secret-app", Container: "secret-ctr"}}, declared: "secret-declared", file: "secret-file",
			location: map[string]string{secretWorkload: "secret-location"}, management: secretChains(),
		}
		if route != "" {
			k.kustomize = &kustomizeUnitData{route: route, item: "secret-item", mapped: []string{secretWorkload}, viaInit: []string{secretWorkload}}
		}
		return k
	}
	for _, tc := range []struct {
		name    string
		set     func(u *composeUnit)
		change  prChange
		want    []publicChange
		jobNote bool
	}{
		{
			name:   "compose",
			set:    func(u *composeUnit) {},
			change: prChange{compose: []ComposeChange{{Service: "secret-svc", Location: "services.web.image", Old: "nginx:1.25.3", New: "nginx:1.25.4"}}},
			want:   []publicChange{{Location: "services.web.image", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
		},
		{
			name: "kubernetes",
			set:  func(u *composeUnit) { u.kube = kube("") },
			change: prChange{
				manifest:  []ManifestImageChange{{Workload: secretWorkload, Location: "Deployment/web/api/containers/app", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
				unchanged: []string{"Deployment/secret-ns/secret-app/containers/secret-container"},
			},
			want: []publicChange{{Location: "Deployment/web/api/containers/app", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
		},
		{
			name: "kubernetes cronjob",
			set:  func(u *composeUnit) { u.kube = kube("") },
			change: prChange{manifest: []ManifestImageChange{
				{Workload: secretWorkload, Location: "CronJob/web/backup/containers/app", Old: "nginx:1.25.3", New: "nginx:1.25.4"}}},
			want:    []publicChange{{Location: "CronJob/web/backup/containers/app", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
			jobNote: true,
		},
		{
			// The workload that runs does not decide the note.
			name: "kustomize",
			set: func(u *composeUnit) {
				u.kube = kube(routeKustomize)
				u.workloads = []string{"cronjob/secret-ns/secret-job/secret-ctr"}
			},
			change: prChange{kustomize: KustomizeChange{Location: "images[nginx].newTag", Repository: "nginx", Old: "1.25.3", New: "1.25.4"}},
			want:   []publicChange{{Location: "images[nginx].newTag", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
		},
		{
			name:   "helm",
			set:    func(u *composeUnit) { u.kube = kube(routeHelmValues) },
			change: prChange{helm: HelmValuesChange{Location: "image.tag", Repository: "nginx", Old: "1.25.3", New: "1.25.4"}},
			want:   []publicChange{{Location: "image.tag", Old: "nginx:1.25.3", New: "nginx:1.25.4"}},
		},
		{
			name: "dockerfile",
			set: func(u *composeUnit) {
				u.df = &dockerfileUnitData{targets: []string{"secret-target"}, stageName: "secret-stage", platform: "secret-platform", commit: "secret-commit", automatic: true}
			},
			change: prChange{dockerfile: DockerfileChange{Stage: 1, Line: 3, Old: "debian:12.5", New: "debian:12.6"}},
			want:   []publicChange{{Location: "line 3", Old: "debian:12.5", New: "debian:12.6"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, a := secretContext()
			tc.set(c.u)
			in, body := publicBodyFor(t, c, a, tc.change)
			if !reflect.DeepEqual(in.Changes, tc.want) || in.JobNote != tc.jobNote {
				t.Errorf("changes = %v, job note = %v", in.Changes, in.JobNote)
			}
			wantContains(t, body, "`CVE-2026-0001`: `libc6` (`HIGH`)", "`CVE-2026-0002`: `zlib1g` (`HIGH`)",
				"- Candidate: `1.25.4`", "`0.71.2`", "2026-10-09T01:02:03Z")
			wantLacks(t, body, "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005")
		})
	}
}

func TestPublicBodyOfLanguageUpdate(t *testing.T) {
	c, a := secretContext()
	item := &LanguageItem{
		Key: "secret-item", Workloads: []string{secretWorkload}, Manager: ManagerCargo, Detail: "secret-detail",
		Packages: []LanguagePackage{
			{Name: "tokio", Installed: "1.18.0", AdoptedVersion: "1.18.4", Action: ActionUpdate, Detail: "secret-package-detail",
				Origins: []FindingOrigin{{Entity: "secret-entity"}},
				CVEs:    []CVERef{{VulnID: "CVE-2026-1111", Severity: scanner.SeverityCritical}}},
			{Name: "once", Installed: "0.1.0", Removed: true, Action: ActionUpdate},
			{Name: "secret-manual", Installed: "9", Action: ActionManual},
		},
		SourceCheck: &SourceCheck{Conditions: scanner.ScanConditions{TrivyVersion: "0.70.0",
			VulnerabilityDB: scanner.DBInfo{UpdatedAt: time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)}}},
	}
	c.u.lang = &languageUnitData{item: item, manager: ManagerCargo, root: "secret-root", record: &LangRecord{
		Manager:          "cargo",
		Packages:         []LangKeyEntry{{Name: "tokio", From: "1.18.0", Adopted: "1.18.4", Positions: []string{"secret-position"}}},
		Remaining:        []LangRemaining{{Name: "secret-remaining"}},
		InputFingerprint: "secret-fingerprint",
		Runtime:          &RuntimeRecord{ID: "secret-runtime"},
		Tool:             &ToolRecord{Name: "secret-tool"},
	}}
	in, body := publicBodyFor(t, c, a, prChange{})
	wantContains(t, body, "- `tokio`: `1.18.0` → `1.18.4`", "- `once`: `0.1.0` → removed",
		"`CVE-2026-1111`: `tokio` (`CRITICAL`)", "`0.70.0`", "2026-10-08T00:00:00Z")
	wantLacks(t, body, "Candidate", "CVE-2026-0001")
	if len(in.Changes) != 0 {
		t.Errorf("changes = %v", in.Changes)
	}

	item.SourceCheck = nil
	in, body = publicBodyFor(t, c, a, prChange{})
	wantLacks(t, body, "## Scan")
}

func TestPublicBodyOfRemoval(t *testing.T) {
	c, a := secretContext()
	since := time.Date(1999, 1, 2, 0, 0, 0, 0, time.UTC)
	finding := func(id, pkg string, remains bool) RemovalFinding {
		return RemovalFinding{VulnID: id, Package: PackageCoord{Name: pkg}, Version: "8.0-r0", Severity: "HIGH", Remains: remains, Entities: []string{"secret-entity"}}
	}
	item := &RemovalItem{
		Key: "secret-item", Workloads: []string{secretWorkload}, ObservationDays: 14, Target: "secret-target",
		Images: []RemovalImageState{{Image: secretImage(), InstalledSHA256: "secret-installed", WorldSHA256: "secret-world",
			Containers: []RemovalObserved{{ID: "secret-id", Name: "secret-container", ObservedSince: since}}}},
		Removed:  []RemovalPackage{{Name: "curl", Version: "8.0-r0"}},
		Findings: []RemovalFinding{finding("CVE-2026-1111", "curl", false), finding("CVE-2026-2222", "libcurl", true)},
		Runtime:  "secret-runtime", ApkVersion: "secret-apk",
	}
	c.u.rm = &removalUnitData{item: item, record: RemovalRecord{Images: []RemovalBasis{{}}, Runtime: "secret-runtime"}, commit: "secret-commit"}
	a.Evidence = nil
	in, body := publicBodyFor(t, c, a, prChange{removal: DockerfileRemovalEdit{Stage: 0, Line: 9, Added: []string{"RUN apk del curl"}}})
	wantContains(t, body, "```dockerfile\nRUN apk del curl\n```", "- `curl`: `8.0-r0` → removed",
		"Resolved by this change (1):\n\n- `CVE-2026-1111`: `curl` `8.0-r0` (`HIGH`)",
		"Remaining after this change (1):\n\n- `CVE-2026-2222`: `libcurl` `8.0-r0` (`HIGH`)",
		"at least 14 days")
	wantLacks(t, body, "Candidate", "## Scan")
	if in.CandidateTag != "" || len(in.Changes) != 0 {
		t.Errorf("input = %+v", in)
	}
}
