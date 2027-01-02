// Package evaluate turns the Trivy report of one stored SBOM into the results
// of a tag.
package evaluate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/intel"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/data"
)

// osPackagesClass is the Class of the report's result for the packages of the
// operating system.
const osPackagesClass = "os-pkgs"

// maxPackages is how many package names a vulnerability keeps.
const maxPackages = 5

// severities are the severities reported, highest first.
var severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// Runtime is a language runtime advisor and the data source id its findings
// count as.
type Runtime struct {
	SourceID string
	Advisor  scanner.RuntimeAdvisor
}

// Result is what one report says about an image.
type Result struct {
	Created          string
	OSFamily, OSName string
	OSEOSL           bool
	Sources          []string // sorted data source ids
	CVEs             []data.CVE
	// Unchecked lists the runtimes that were detected but could not be
	// checked against advisories.
	Unchecked []string
}

// Report evaluates a `trivy sbom` JSON report together with the stored
// Metadata object of the image.
func Report(raw, meta []byte, runtimes []Runtime) (Result, error) {
	sources, err := reportSources(raw)
	if err != nil {
		return Result{}, err
	}
	merged, created, err := Merge(raw, meta)
	if err != nil {
		return Result{}, err
	}
	scan, err := scanner.ParseReport(merged)
	if err != nil {
		return Result{}, err
	}
	// Without an operating system Trivy finds no packages, and the image
	// would read as one without vulnerabilities.
	if scan.OSFamily == "" {
		return Result{}, errors.New("trivy report names no operating system")
	}
	findings, unchecked := augment(scan, runtimes, sources)

	res := Result{
		Created:   created,
		OSFamily:  scan.OSFamily,
		OSName:    scan.OSName,
		OSEOSL:    scan.OSEOSL,
		Sources:   []string{},
		CVEs:      group(findings),
		Unchecked: unchecked,
	}
	for id := range sources {
		res.Sources = append(res.Sources, id)
	}
	sort.Strings(res.Sources)
	return res, nil
}

// augment returns the findings of scan followed by those of the runtime
// advisors, adding the ids of the advisors that found something to sources.
// Every advisor sees the scan as Trivy reported it, not as an earlier advisor
// extended it.
func augment(scan scanner.ImageScan, runtimes []Runtime, sources map[string]bool) (findings []scanner.Finding, unchecked []string) {
	findings = slices.Clone(scan.Findings)
	for _, rt := range runtimes {
		a := rt.Advisor.Augment(scan, slices.Clone(severities))
		if len(a.Findings) > 0 {
			sources[rt.SourceID] = true
		}
		findings = append(findings, a.Findings...)
		unchecked = append(unchecked, a.Unchecked...)
	}
	sort.Strings(unchecked)
	return findings, unchecked
}

// reportSources collects the data source ids of every vulnerability of the
// raw report: its DataSource.ID, or "type:<Result.Type>" when it has none,
// and the source of its severity when the report names one. A report that
// lists no package of the operating system is refused: the part of the image
// every covered image has was not read.
func reportSources(raw []byte) (map[string]bool, error) {
	var r struct {
		SchemaVersion int `json:"SchemaVersion"`
		Results       []struct {
			Class    string `json:"Class"`
			Type     string `json:"Type"`
			Packages []struct {
				Name string `json:"Name"`
			} `json:"Packages"`
			Vulnerabilities []struct {
				VulnerabilityID string `json:"VulnerabilityID"`
				SeveritySource  string `json:"SeveritySource"`
				DataSource      *struct {
					ID string `json:"ID"`
				} `json:"DataSource"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("parse trivy report: %w", err)
	}
	if r.SchemaVersion == 0 {
		return nil, errors.New("trivy report has no schema version")
	}
	ids := map[string]bool{}
	osPackages := 0
	for _, res := range r.Results {
		for _, p := range res.Packages {
			if res.Class == osPackagesClass && p.Name != "" {
				osPackages++
			}
		}
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" {
				return nil, errors.New("trivy report has a vulnerability without an id")
			}
			if v.DataSource != nil && v.DataSource.ID != "" {
				ids[v.DataSource.ID] = true
			} else {
				ids["type:"+res.Type] = true
			}
			if v.SeveritySource != "" {
				ids[v.SeveritySource] = true
			}
		}
	}
	if osPackages == 0 {
		return nil, errors.New("trivy report lists no operating system packages")
	}
	return ids, nil
}

// Merge adds to the report's Metadata the image config of the stored meta,
// and the image id, digests and tags when the report lacks them. It also
// returns the image's creation time, "" when unknown.
func Merge(raw, meta []byte) (merged []byte, created string, err error) {
	var report, md, stored map[string]json.RawMessage
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, "", fmt.Errorf("parse trivy report: %w", err)
	}
	if report == nil {
		return nil, "", fmt.Errorf("trivy report is not an object")
	}
	if m, ok := report["Metadata"]; ok {
		if err := json.Unmarshal(m, &md); err != nil {
			return nil, "", fmt.Errorf("parse report metadata: %w", err)
		}
	}
	if md == nil {
		md = map[string]json.RawMessage{}
	}
	if err := json.Unmarshal(meta, &stored); err != nil {
		return nil, "", fmt.Errorf("parse stored metadata: %w", err)
	}
	config, ok := stored["ImageConfig"]
	if !ok || len(config) == 0 || config[0] != '{' {
		return nil, "", fmt.Errorf("stored metadata has no ImageConfig")
	}
	// Both files of a content come from the same image.
	if a, b := md["ImageID"], stored["ImageID"]; a != nil && b != nil && !bytes.Equal(a, b) {
		return nil, "", fmt.Errorf("the SBOM is of image %s and the stored metadata of %s", a, b)
	}
	md["ImageConfig"] = config
	for _, key := range []string{"ImageID", "RepoDigests", "RepoTags"} {
		if _, has := md[key]; !has {
			if v, ok := stored[key]; ok {
				md[key] = v
			}
		}
	}
	if report["Metadata"], err = json.Marshal(md); err != nil {
		return nil, "", err
	}
	if merged, err = json.Marshal(report); err != nil {
		return nil, "", err
	}

	var c struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	}
	if err := json.Unmarshal(config, &c); err != nil {
		return nil, "", fmt.Errorf("parse stored image config: %w", err)
	}
	if c.OS != "linux" || c.Architecture != "amd64" {
		return nil, "", fmt.Errorf("stored image config is of platform %q/%q, want linux/amd64", c.OS, c.Architecture)
	}
	var t struct {
		Created time.Time `json:"created"`
	}
	// An unreadable creation time is reported as unknown.
	if json.Unmarshal(config, &t) == nil && !t.Created.IsZero() {
		created = t.Created.UTC().Format(time.RFC3339)
	}
	return merged, created, nil
}

// rank orders severities: a higher severity has a higher rank.
func rank(severity string) int {
	if i := slices.Index(severities, severity); i >= 0 {
		return len(severities) - i
	}
	return 1 // UNKNOWN
}

// group makes one item per vulnerability id. Findings stating the package is
// not affected are left out, as the scan report of KestreLynx leaves them out.
func group(findings []scanner.Finding) []data.CVE {
	type acc struct {
		severity string
		packages map[string]bool
		fixed    bool
	}
	byID := map[string]*acc{}
	for _, f := range findings {
		if f.Status == scanner.StatusNotAffected {
			continue
		}
		a := byID[f.VulnID]
		if a == nil {
			a = &acc{severity: "UNKNOWN", packages: map[string]bool{}}
			byID[f.VulnID] = a
		}
		if sev := strings.ToUpper(string(f.Severity)); rank(sev) > rank(a.severity) {
			a.severity = sev
		}
		a.packages[f.Package] = true
		a.fixed = a.fixed || f.FixedVer != ""
	}
	out := []data.CVE{}
	for id, a := range byID {
		names := make([]string, 0, len(a.packages))
		for n := range a.packages {
			names = append(names, n)
		}
		sort.Strings(names)
		total := len(names)
		if total > maxPackages {
			names = names[:maxPackages]
		}
		out = append(out, data.CVE{ID: id, Severity: a.severity, Packages: names, PackageCount: total, Fixed: a.fixed})
	}
	Sort(out)
	return out
}

// Sort orders by severity (highest first), then EPSS (highest first, missing
// last), then id.
func Sort(cves []data.CVE) {
	sort.Slice(cves, func(i, j int) bool {
		a, b := cves[i], cves[j]
		if ra, rb := rank(a.Severity), rank(b.Severity); ra != rb {
			return ra > rb
		}
		if (a.EPSS == nil) != (b.EPSS == nil) {
			return a.EPSS != nil
		}
		if a.EPSS != nil && *a.EPSS != *b.EPSS {
			return *a.EPSS > *b.EPSS
		}
		return a.ID < b.ID
	})
}

// ApplyIntel sets EPSS and KEV on each item and sorts the items again.
func ApplyIntel(cves []data.CVE, found map[string]intel.Enrichment) {
	for i := range cves {
		e := found[cves[i].ID]
		cves[i].KEV = e.KEV
		cves[i].EPSS = nil
		if e.EPSSKnown {
			score := e.EPSS
			cves[i].EPSS = &score
		}
	}
	Sort(cves)
}

// Count counts the items by severity.
func Count(cves []data.CVE) data.Counts {
	c := data.Counts{Total: len(cves)}
	for _, v := range cves {
		switch v.Severity {
		case "CRITICAL":
			c.Critical++
		case "HIGH":
			c.High++
		case "MEDIUM":
			c.Medium++
		case "LOW":
			c.Low++
		default:
			c.Unknown++
		}
		if v.Fixed {
			c.Fixable++
		}
	}
	return c
}

// Disallowed returns the ids of sources that are not in allowed, in the order
// of sources.
func Disallowed(sources, allowed []string) []string {
	var out []string
	for _, s := range sources {
		if !slices.Contains(allowed, s) {
			out = append(out, s)
		}
	}
	return out
}
