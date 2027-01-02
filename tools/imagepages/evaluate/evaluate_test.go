package evaluate

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/intel"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/nodecore"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

func recorded(t *testing.T) (report, meta []byte) {
	t.Helper()
	report, err := os.ReadFile("../testdata/sbom-report-node-26.15.1-alpine.json")
	if err != nil {
		t.Fatal(err)
	}
	meta, err = os.ReadFile("../testdata/meta-node-26.15.1-alpine.json")
	if err != nil {
		t.Fatal(err)
	}
	return report, meta
}

func TestRecordedReportNeedsMergedImageConfig(t *testing.T) {
	report, meta := recorded(t)
	merged, created, err := Merge(report, meta)
	if err != nil {
		t.Fatal(err)
	}
	if created != "2026-12-17T18:21:34Z" {
		t.Errorf("created = %q", created)
	}
	scan, err := scanner.ParseReport(merged)
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 54 {
		t.Errorf("findings = %d, want 54", len(scan.Findings))
	}
	// An advisor without a snapshot reports a detected runtime as unchecked.
	advisor := &nodecore.Advisor{}
	got := advisor.Augment(scan, severities)
	if !reflect.DeepEqual(got.Unchecked, []string{inventory.NodeRuntimePackage}) || len(got.Findings) != 0 {
		t.Errorf("merged: %+v", got)
	}
	plain, err := scanner.ParseReport(report)
	if err != nil {
		t.Fatal(err)
	}
	if got := advisor.Augment(plain, severities); len(got.Unchecked) != 0 {
		t.Errorf("unmerged: %+v", got)
	}
}

type fakeAdvisor struct{ findings []scanner.Finding }

func (f fakeAdvisor) Augment(scanner.ImageScan, []string) scanner.RuntimeAugment {
	return scanner.RuntimeAugment{Findings: f.findings}
}

func TestReportSources(t *testing.T) {
	report, meta := recorded(t)
	res, err := Report(report, meta, []Runtime{
		{"nodejs", fakeAdvisor{[]scanner.Finding{{VulnID: "CVE-0", Package: "node", Severity: "CRITICAL"}}}},
		{"python", fakeAdvisor{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alpine", "ghsa", "nodejs"}; !reflect.DeepEqual(res.Sources, want) {
		t.Errorf("sources = %v, want %v", res.Sources, want)
	}
	if res.OSFamily != "alpine" || res.OSName != "3.25.1" || res.OSEOSL {
		t.Errorf("os = %+v", res)
	}
	if res.CVEs[0].Severity != "CRITICAL" || !slices.ContainsFunc(res.CVEs, func(c data.CVE) bool { return c.ID == "CVE-0" }) {
		t.Errorf("advisor finding missing or unsorted: %+v", res.CVEs[0])
	}
}

func TestSourceTypeFallbackAndBlocking(t *testing.T) {
	ids, err := reportSources([]byte(`{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Type":"redhat","Packages":[{"Name":"a"}],"Vulnerabilities":[
		{"VulnerabilityID":"CVE-1"},
		{"VulnerabilityID":"CVE-2","DataSource":{"ID":""}},
		{"VulnerabilityID":"CVE-3","DataSource":{"ID":"ghsa"},"SeveritySource":"nvd"}]},{"Type":"jar"}]}`))
	if err != nil || !reflect.DeepEqual(ids, map[string]bool{"type:redhat": true, "ghsa": true, "nvd": true}) {
		t.Errorf("ids = %v, %v", ids, err)
	}
	for name, raw := range map[string]string{
		"no schema version": `{"Results":[]}`,
		"empty report":      `{}`,
		"no id":             `{"SchemaVersion":2,"Results":[{"Type":"alpine","Vulnerabilities":[{}]}]}`,
	} {
		if _, err := reportSources([]byte(raw)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if got := Disallowed([]string{"alpine", "nvd", "type:jar"}, []string{"alpine"}); !reflect.DeepEqual(got, []string{"nvd", "type:jar"}) {
		t.Errorf("disallowed = %v", got)
	}
	if got := Disallowed([]string{"alpine"}, []string{"alpine"}); got != nil {
		t.Errorf("disallowed = %v", got)
	}
	if got := Disallowed([]string{"alpine"}, nil); len(got) != 1 {
		t.Errorf("empty allow list: %v", got)
	}
}

func TestReportRefusesWhatSaysNothing(t *testing.T) {
	meta := []byte(`{"ImageID":"sha256:aa","ImageConfig":{"created":"2026-01-01T00:00:00Z","os":"linux","architecture":"amd64"}}`)
	withOS := `{"SchemaVersion":2,"Metadata":{"ImageID":"sha256:aa","OS":{"Family":"alpine","Name":"3.25.1"}},
		"Results":[{"Class":"os-pkgs","Type":"alpine","Packages":[{"Name":"musl","Version":"1.2.5-r9"}]}]}`
	if res, err := Report([]byte(withOS), meta, nil); err != nil || len(res.CVEs) != 0 || res.OSFamily != "alpine" {
		t.Errorf("an image without vulnerabilities: %+v, %v", res, err)
	}
	cases := map[string][2]string{
		"no operating system": {`{"SchemaVersion":2,"Metadata":{},"Results":[{"Packages":[{"Name":"a"}]}]}`, string(meta)},
		"no packages":         {`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.25.1"}}}`, string(meta)},
		"language packages only": {`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.25.1"}},
			"Results":[{"Class":"lang-pkgs","Type":"node-pkg","Packages":[{"Name":"tar"}]}]}`, string(meta)},
		"nameless packages": {`{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.25.1"}},
			"Results":[{"Class":"os-pkgs","Type":"alpine","Packages":[{},null]}]}`, string(meta)},
		"null image config":  {withOS, `{"ImageConfig":null}`},
		"empty image config": {withOS, `{"ImageConfig":{}}`},
		"another platform":   {withOS, `{"ImageConfig":{"os":"linux","architecture":"arm64"}}`},
		"another image":      {withOS, `{"ImageID":"sha256:bb","ImageConfig":{"os":"linux","architecture":"amd64"}}`},
	}
	for name, c := range cases {
		if _, err := Report([]byte(c[0]), []byte(c[1]), nil); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestGroup(t *testing.T) {
	var findings []scanner.Finding
	for i := 7; i > 0; i-- {
		findings = append(findings, scanner.Finding{VulnID: "CVE-1", Package: fmt.Sprintf("p%d", i), Severity: "LOW"})
	}
	findings = append(findings,
		scanner.Finding{VulnID: "CVE-1", Package: "p1", Severity: "HIGH", FixedVer: "2"},
		scanner.Finding{VulnID: "CVE-2", Package: "a", Severity: "weird"},
		scanner.Finding{VulnID: "CVE-3", Package: "a", Severity: "CRITICAL", Status: scanner.StatusNotAffected},
	)
	got := group(findings)
	want := []data.CVE{
		{ID: "CVE-1", Severity: "HIGH", Packages: []string{"p1", "p2", "p3", "p4", "p5"}, PackageCount: 7, Fixed: true},
		{ID: "CVE-2", Severity: "UNKNOWN", Packages: []string{"a"}, PackageCount: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	if c := Count(got); c != (data.Counts{Total: 2, High: 1, Unknown: 1, Fixable: 1}) {
		t.Errorf("counts = %+v", c)
	}
}

func TestApplyIntelSortOrder(t *testing.T) {
	cves := []data.CVE{
		{ID: "E", Severity: "LOW"},
		{ID: "D", Severity: "HIGH"},
		{ID: "C", Severity: "HIGH"},
		{ID: "B", Severity: "HIGH"},
		{ID: "A", Severity: "HIGH"},
		{ID: "F", Severity: "CRITICAL"},
	}
	ApplyIntel(cves, map[string]intel.Enrichment{
		"B": {EPSS: 0.1, EPSSKnown: true},
		"A": {EPSS: 0, EPSSKnown: true, KEV: true},
		"D": {EPSS: 0.9, EPSSKnown: true},
		"E": {EPSS: 1, EPSSKnown: true},
	})
	var order string
	for _, c := range cves {
		order += c.ID
	}
	if order != "FDBACE" {
		t.Errorf("order = %s", order)
	}
	if !cves[3].KEV || cves[3].EPSS == nil || *cves[3].EPSS != 0 || cves[4].EPSS != nil {
		t.Errorf("intel not applied: %+v", cves)
	}
}
