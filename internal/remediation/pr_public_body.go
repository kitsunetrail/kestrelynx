package remediation

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A public repository shows its pull requests to anyone, so their body is the
// short one built here. It is put together from what it may say rather than by
// taking things out of the other bodies: a value that is not copied into
// publicBodyInput cannot appear in it.

// publicBodyInput is what the body of a pull request of a public repository
// says. Every field comes from the files of the repository, from a registry or
// from the vulnerability database: nothing in it names what runs where.
type publicBodyInput struct {
	Path, BaseBranch, BaseSHA string
	// Changes are the edited places of the file, as the file has them.
	Changes []publicChange
	// Added are the instructions a removal of packages adds to the Dockerfile.
	Added []string
	// Packages are the packages a language update moves or a removal removes.
	Packages                      []publicPackage
	CandidateTag, CandidateDigest string // "" when the update has no candidate image
	Resolved, Remaining           []publicVuln
	// ObservedDays is, for a removal of packages, the least number of days the
	// packages were not seen in use; 0 otherwise.
	ObservedDays int
	TrivyVersion string
	DBUpdatedAt  *time.Time
	// JobNote says the edited manifest is of a Job or a CronJob.
	JobNote  bool
	Marker   string
	Language BodyLanguage
}

// publicChange is one edited place of the file.
type publicChange struct {
	Location, Old, New string
}

// publicPackage is one package that moves; To is "" for one that is removed.
type publicPackage struct {
	Name, From, To string
}

// publicVuln is one vulnerability of a package; Version and Severity may be "".
type publicVuln struct {
	ID, Package, Version, Severity string
}

// publicVulnList sorts the vulnerabilities by ID, package and version and
// keeps one of each, with a severity when any of them has one.
func publicVulnList(vs []publicVuln) []publicVuln {
	sorted := append([]publicVuln(nil), vs...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Severity < b.Severity
	})
	var out []publicVuln
	for _, v := range sorted {
		if n := len(out); n > 0 && out[n-1].ID == v.ID && out[n-1].Package == v.Package && out[n-1].Version == v.Version {
			if out[n-1].Severity == "" {
				out[n-1].Severity = v.Severity
			}
			continue
		}
		out = append(out, v)
	}
	return out
}

func writePublicVulns(t *prText, b *strings.Builder, head string, vs []publicVuln) {
	fmt.Fprintf(b, head, len(vs))
	if len(vs) == 0 {
		b.WriteString(t.None)
		return
	}
	for i, v := range vs {
		if i == maxListedVulns {
			fmt.Fprintf(b, t.LineMore, len(vs)-maxListedVulns)
			break
		}
		line := "- " + mdCode(v.ID) + ": " + mdCode(v.Package)
		if v.Version != "" {
			line += " " + mdCode(v.Version)
		}
		if v.Severity != "" {
			line += " (" + mdCode(v.Severity) + ")"
		}
		b.WriteString(line + "\n")
	}
}

// buildPublicPRBody renders the body of a pull request of a public repository.
// The text is cut like buildPRBody's and ends with the marker.
func buildPublicPRBody(in publicBodyInput) (string, error) {
	t := textFor(in.Language)
	var b strings.Builder
	b.WriteString("## " + t.PHeadWhat + "\n\n")
	fmt.Fprintf(&b, t.PFile, mdCode(in.Path), mdCode(in.BaseBranch), mdCode(in.BaseSHA))
	for i, c := range in.Changes {
		if i == maxListedNames {
			fmt.Fprintf(&b, t.LineMore, len(in.Changes)-maxListedNames)
			break
		}
		fmt.Fprintf(&b, t.PChange, mdCode(c.Location), mdCode(c.Old), mdCode(c.New))
	}
	if in.CandidateTag != "" {
		fmt.Fprintf(&b, t.PCandidate, mdCode(in.CandidateTag), mdCode(in.CandidateDigest))
	}
	if len(in.Added) > 0 {
		b.WriteString("\n" + t.PAdded)
		b.WriteString(fencedDockerfile(in.Added))
	}
	if len(in.Packages) > 0 {
		b.WriteString("\n")
		for i, p := range in.Packages {
			if i == maxListedNames {
				fmt.Fprintf(&b, t.LineMorePkgs, len(in.Packages)-maxListedNames)
				break
			}
			if p.To == "" {
				fmt.Fprintf(&b, t.PPackageRemoved, mdCode(p.Name), mdCode(p.From))
				continue
			}
			fmt.Fprintf(&b, t.PPackage, mdCode(p.Name), mdCode(p.From), mdCode(p.To))
		}
	}

	b.WriteString("\n## " + t.PHeadVulns + "\n\n")
	writePublicVulns(t, &b, t.PResolved, publicVulnList(in.Resolved))
	if remaining := publicVulnList(in.Remaining); len(remaining) > 0 {
		writePublicVulns(t, &b, t.PRemaining, remaining)
	}
	if in.ObservedDays > 0 {
		fmt.Fprintf(&b, t.PObserved, in.ObservedDays)
	}
	if in.JobNote {
		b.WriteString("\n" + t.KCronJob)
	}

	if in.TrivyVersion != "" || in.DBUpdatedAt != nil {
		b.WriteString("\n## " + t.PHeadScan + "\n\n")
		if in.TrivyVersion != "" {
			fmt.Fprintf(&b, t.ScanTrivy, mdCode(in.TrivyVersion))
		}
		if in.DBUpdatedAt != nil {
			fmt.Fprintf(&b, t.DBBuilt, in.DBUpdatedAt.UTC().Format(time.RFC3339))
		}
	}

	return assembleBodyText(b.String(), in.Marker, t.CutNote)
}

// publicBodyOf gathers what the body of a pull request of a public repository
// says from the unit, its attempt and the change made to the file. It copies
// only what comes from the files, a registry or the vulnerability database;
// what the unit and the attempt know of the running workloads is left behind.
func publicBodyOf(c *unitCtx, a *AttemptRecord, change prChange, marker string, lang BodyLanguage) publicBodyInput {
	in := publicBodyInput{
		Path: a.Path, BaseBranch: a.BaseBranch, BaseSHA: a.BaseSHA,
		Marker: marker, Language: lang,
	}
	switch {
	case c.u.lang != nil:
		publicLanguage(&in, c.u.lang)
		return in
	case c.u.rm != nil:
		publicRemoval(&in, c.u.rm.item, change.removal)
		return in
	}

	// The other kinds are tag updates, verified by comparing images.
	in.CandidateTag, in.CandidateDigest = a.CandidateTag, a.CandidateDigest
	if ev := a.Evidence; ev != nil {
		for _, it := range ev.Items {
			for _, v := range it.Resolved {
				in.Resolved = append(in.Resolved, publicVuln{ID: v.VulnID, Package: v.Package.Name, Severity: v.Severity})
			}
			for _, v := range it.Remaining {
				in.Remaining = append(in.Remaining, publicVuln{ID: v.VulnID, Package: v.Package.Name, Severity: v.Severity})
			}
		}
		in.TrivyVersion, in.DBUpdatedAt = ev.TrivyVersion, ev.VulnDBUpdatedAt
	}

	switch {
	case c.u.kube != nil && c.u.kube.kustomize != nil:
		if c.u.kube.kustomize.route == routeHelmValues {
			h := change.helm
			in.Changes = []publicChange{{Location: h.Location, Old: h.Repository + ":" + h.Old, New: h.Repository + ":" + h.New}}
		} else {
			k := change.kustomize
			in.Changes = []publicChange{{Location: k.Location, Old: k.Repository + ":" + k.Old, New: k.Repository + ":" + k.New}}
		}
	case c.u.kube != nil:
		for _, m := range change.manifest {
			in.Changes = append(in.Changes, publicChange{Location: m.Location, Old: m.Old, New: m.New})
			// The kind is read from the place in the file, not from the
			// workloads that run.
			if kind, _, _ := strings.Cut(m.Location, "/"); kind == "Job" || kind == "CronJob" {
				in.JobNote = true
			}
		}
	case c.u.df != nil:
		d := change.dockerfile
		in.Changes = []publicChange{{Location: "line " + strconv.Itoa(d.Line), Old: d.Old, New: d.New}}
	default:
		for _, x := range change.compose {
			in.Changes = append(in.Changes, publicChange{Location: x.Location, Old: x.Old, New: x.New})
		}
	}
	return in
}

// publicLanguage fills in what a language package update says. The packages
// and their findings are those the language body lists; the record of the
// update is not used for them because it keeps the version a package moved
// from for some managers only.
func publicLanguage(in *publicBodyInput, lang *languageUnitData) {
	for _, p := range updatedPackages(lang.item) {
		to := p.AdoptedVersion
		if p.Removed {
			to = ""
		}
		in.Packages = append(in.Packages, publicPackage{Name: p.Name, From: p.Installed, To: to})
		for _, v := range p.CVEs {
			in.Resolved = append(in.Resolved, publicVuln{ID: v.VulnID, Package: p.Name, Severity: string(v.Severity)})
		}
	}
	if sc := lang.item.SourceCheck; sc != nil {
		in.TrivyVersion = sc.Conditions.TrivyVersion
		if at := sc.Conditions.VulnerabilityDB.UpdatedAt; !at.IsZero() {
			in.DBUpdatedAt = &at
		}
	}
}

// publicRemoval fills in what a removal of packages says. Its body states no
// scan conditions, as the item keeps none.
func publicRemoval(in *publicBodyInput, item *RemovalItem, edit DockerfileRemovalEdit) {
	in.Added = edit.Added
	for _, p := range item.Removed {
		in.Packages = append(in.Packages, publicPackage{Name: p.Name, From: p.Version})
	}
	for _, f := range item.Findings {
		v := publicVuln{ID: f.VulnID, Package: f.Package.Name, Version: f.Version, Severity: f.Severity}
		if f.Remains {
			in.Remaining = append(in.Remaining, v)
		} else {
			in.Resolved = append(in.Resolved, v)
		}
	}
	in.ObservedDays = item.ObservationDays
}
