// Package scanner runs Trivy against container images and converts its JSON
// output into KestreLynx's neutral Finding/ImageScan types.
//
// The neutral types deliberately hide Trivy's schema so that downstream
// packages (analyze, notify) never import Trivy-shaped data, and so a
// different scanner could be substituted later. See docs/TRIVY_OUTPUT.md for
// the validated field mapping this code depends on.
package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/kitsunetrail/kestrelynx/internal/imagefs"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// PkgClass distinguishes OS packages (distro versioning, not semver) from
// language packages (semver). This drives whether analyze applies a semver
// breaking-change judgement.
//
// PkgClass itself now lives in inventory (the shared observation vocabulary
// scanner, analyze, and remediation all build on); this is a type alias so
// every existing scanner.PkgClass call site keeps compiling unchanged.
type PkgClass = inventory.PkgClass

const (
	ClassOS   = inventory.ClassOS
	ClassLang = inventory.ClassLang
)

// Status mirrors Trivy's vulnerability status and is the primary axis for
// triage (more meaningful than "has a fixed version"). See docs/TRIVY_OUTPUT.md §5.
//
// Trivy defines eight values. The raw value is kept as-is (apart from the
// missing-key case, see ParseReport), including values outside this list:
// deciding what a status means for the report is analyze's job, not the
// parser's.
type Status string

const (
	StatusFixed              Status = "fixed"
	StatusAffected           Status = "affected"
	StatusWontFix            Status = "will_not_fix"
	StatusFixDeferred        Status = "fix_deferred"
	StatusUnderInvestigation Status = "under_investigation"
	StatusEndOfLife          Status = "end_of_life"
	StatusNotAffected        Status = "not_affected"
	StatusUnknown            Status = "unknown"
)

// Severity is limited in practice to the levels scan.severity selects
// (UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL) because KestreLynx asks Trivy to
// filter, but the raw string is preserved as-is.
type Severity string

const (
	SeverityUnknown  Severity = "UNKNOWN"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

// Finding is one vulnerability in one package of one image.
type Finding struct {
	Image        string
	Class        PkgClass
	Package      string
	InstalledVer string
	FixedVer     string // empty unless Status == fixed
	Status       Status
	Severity     Severity
	VulnID       string
	URL          string
	Title        string // short human-readable summary of the vulnerability, if Trivy supplied one

	// Type is Trivy's raw Result.Type for the package's Result. It is kept
	// verbatim (not just the PackageRef.Ecosystem it normalizes to through
	// the allowlist) so a value outside that allowlist is not lost, only
	// classified as unknown for aggregation purposes.
	Type string
	// Target is Trivy's Result.Target with a single leading "/" stripped if
	// present, so it compares equal to the container-rooted paths runtime
	// evidence reports. For an OS Result this is a descriptive label
	// ("image:tag (distro version)"), not a path; for a lang Result it is
	// either a path (a compiled binary) or a runtime label ("Python",
	// "Node.js", "Java").
	Target string
	// PkgPath is Trivy's per-vulnerability PkgPath (e.g. the site-packages
	// METADATA file, or the node_modules package.json) a language package
	// was found at, normalized the same way as Target. Empty when Trivy
	// didn't report one (typically OS packages, and any language package
	// resolved without a distinct file path).
	PkgPath string
	// RuntimeSource says where a runtime finding's version came from: "" for
	// Trivy's own findings, RuntimeSourceEnv for the image's environment
	// variables and RuntimeSourceRelease for the JDK's release file read from
	// the image's layers.
	RuntimeSource string
	// RuntimeSameAsEnv is set on RuntimeSourceRelease findings only: the JDK
	// is the one the environment variables describe (its directory is
	// JAVA_HOME resolved in the image, JAVA_VERSION has the Temurin form, and
	// the JDK does not come from mixed layers).
	RuntimeSameAsEnv bool
	// AltTargets are the other executable paths of the same runtime (for
	// example jre/bin/java next to bin/java), normalized like Target.
	AltTargets []string
	// TargetsIncomplete is true when some executable path of the runtime
	// could not be resolved, so Target and AltTargets may not list them all.
	TargetsIncomplete bool
	// LayerDiffID and LayerDigest are Trivy's Layer.DiffID and Layer.Digest of
	// the layer the vulnerable package was attributed to, verbatim. Either is
	// empty when the report carried none (Trivy attributes a package to a
	// layer only for images it could read layer by layer). LayerDiffID is the
	// value that can be looked up in ImageScan.DiffIDs.
	LayerDiffID string
	LayerDigest string
}

// PackageRef is f's aggregation identity: Ecosystem (Type normalized through
// the allowlist), Class, Name (== Package), and Version (== InstalledVer).
// It is a method, not a stored field, so there is exactly one place that
// computes it: every caller — analyze's aggregation, a test fixture built by
// hand that never set Type — gets a value that is always consistent with
// Class/Package/InstalledVer/Type, rather than a second, independently
// settable copy that could silently drift from them.
func (f Finding) PackageRef() inventory.PackageRef {
	return inventory.PackageRef{
		Ecosystem: inventory.ParseEcosystem(f.Type),
		Class:     f.Class,
		Name:      f.Package,
		Version:   f.InstalledVer,
	}
}

// ScanSource distinguishes where a scan target's bytes are fetched from: it
// determines both the trivy invocation shape and how analyze treats a scan
// that could not be pinned (see docs/development/image-identity-model.md).
type ScanSource string

const (
	// SourceLocal is the runtime's own image store (Docker): a scan that
	// fell back to scanning by reference there had no better option, and a
	// clean result is trusted the same way it always has been.
	SourceLocal ScanSource = "local"
	// SourceRemote is a registry (Kubernetes, reached over the network): a
	// scan that could not be pinned there is scanning whatever a mutable tag
	// currently resolves to, so a clean result must not be trusted the same
	// way — see analyze's unconfirmed accounting.
	SourceRemote ScanSource = "remote"
)

// ImageScan is the result of scanning a single image. Err is non-nil when the
// scan itself failed (e.g. image could not be pulled); callers should surface
// it rather than dropping it.
type ImageScan struct {
	Image    string
	OSFamily string
	// OSName is Metadata.OS.Name verbatim: the OS release the family is at
	// ("12.5" for Debian, "22.04" for Ubuntu, "3.19.1" for Alpine); empty when
	// the report carried none.
	OSName   string
	OSEOSL   bool // base OS is end-of-life: no more security updates
	Findings []Finding
	Err      error
	// Cause is why the scan failed, "" when it did not. RegistryHost is the
	// registry host a failed scan of a registry was to fetch the image from
	// ("docker.io" for a reference without a host), "" for a scan of the
	// local image store or when none can be read.
	Cause        FailureCause
	RegistryHost string

	// Identity fields. They describe what was actually scanned, separately
	// from Image (the display name pinned to the caller's reference). See
	// docs/development/image-identity-model.md.
	Subject         inventory.ImageSubject // the identity this scan was asked to confirm (ScanTarget.Subject)
	ScannedKey      inventory.EntityKey    // the entity Trivy's own metadata resolved to scanning, zero value if it didn't resolve one
	RegistryDigests []string               // Metadata.RepoDigests, sorted; a display/correlation attribute, never an identity
	// Platform is Metadata.ImageConfig.{os,architecture,variant}, copied
	// through without validation or normalization (empty stays empty; never
	// guessed). For a registry-kind pin it is the evidence reconcileTarget
	// checks against the requested Subject.Key.Platform.
	Platform inventory.Platform
	// Pinned is true only when Subject.Resolved, the scan itself succeeded
	// (Err == nil), and ScannedKey equals Subject.Key — it is derived from
	// those three facts alone and never set independently of them.
	Pinned bool
	Source ScanSource // where this scan's bytes came from

	// ComposeProject and ComposeService are the com.docker.compose.project and
	// com.docker.compose.service labels of the image's own configuration
	// (Metadata.ImageConfig.config.Labels), "" when absent. Docker Compose puts
	// them on an image it builds; an image pulled from a registry carries them
	// only if its publisher built it with Compose.
	ComposeProject string
	ComposeService string
	// ComposeBuilt is set when the image carries any of the labels Docker
	// Compose (2.12 and later) puts on an image it builds. Its classic builder
	// writes neither of the two above, only the one that names the builder.
	ComposeBuilt bool

	// DiffIDs is Metadata.DiffIDs, the image's filesystem layer IDs from the
	// bottom layer up, verbatim; nil when the report carried none.
	DiffIDs []string

	// TrivyVersion is the report's Trivy.Version, "" when the report did not
	// carry one.
	TrivyVersion string
	// Packages lists, per Result, every package Trivy reported (not only the
	// vulnerable ones), in report order. At most maxRetainedPackages packages
	// are kept across the whole scan.
	Packages []ResultPackages
	// PackagesTruncated is true when the report held more packages than
	// maxRetainedPackages, so Packages is a prefix of the full list and must
	// not be read as complete.
	PackagesTruncated bool

	// ConfigEnv is Metadata.ImageConfig.config.Env verbatim ("NAME=value"),
	// at most maxConfigEnv entries of at most maxConfigEnvLen bytes each;
	// longer entries are dropped. nil when the report carried none.
	ConfigEnv []string
	// ConfigUser is Metadata.ImageConfig.config.User verbatim, at most
	// maxConfigUserLen bytes; "" when the report carried none.
	ConfigUser string
	// ConfigShell is Metadata.ImageConfig.config.Shell verbatim, at most
	// maxConfigShell entries of at most maxConfigShellLen bytes each; nil when
	// the report carried none.
	ConfigShell []string
	// ConfigVolumes are the keys of Metadata.ImageConfig.config.Volumes in
	// ascending order, at most maxConfigVolumes of at most maxConfigVolumeLen
	// bytes each; nil when the report carried none.
	ConfigVolumes []string
	// ConfigOversize is true when the User, the Shell or the Volumes passed
	// their bounds. Then ConfigUser, ConfigShell and ConfigVolumes are all
	// empty, which does not mean the image sets none of them.
	ConfigOversize bool
	// ConfigEntrypoint, ConfigCmd and ConfigWorkingDir are
	// Metadata.ImageConfig.config.Entrypoint, .Cmd and .WorkingDir verbatim:
	// what the image starts its process with when nothing overrides it. The
	// image's environment, which the start settings may refer to, is in
	// ConfigEnv. nil/"" when the report carried none.
	ConfigEntrypoint []string
	ConfigCmd        []string
	ConfigWorkingDir string
	// ConfigStartOversize is true when Entrypoint, Cmd or WorkingDir passed
	// its bounds or had a JSON type other than the expected one. Then all
	// three are empty and say nothing. It is separate from ConfigOversize,
	// which keeps its meaning, and does not concern ConfigEnv.
	ConfigStartOversize bool
	// RuntimeUnchecked lists, sorted and without duplicates, the package
	// names of the language runtimes a RuntimeAdvisor detected in this image
	// but could not check against advisories this cycle, so the absence of
	// their findings says nothing. nil when every detected runtime was
	// checked.
	RuntimeUnchecked []string
	// RuntimeUncheckedReason says, per package name of RuntimeUnchecked, why
	// it was not checked: ReasonAdvisories, ReasonDeferred or
	// ReasonUnreadable. nil when RuntimeUnchecked is empty.
	RuntimeUncheckedReason map[string]string
	// RuntimeRetired lists, sorted and without duplicates, the package names
	// of the runtimes whose earlier findings no longer apply because the
	// image now holds only runtimes that are not checked. nil when none.
	RuntimeRetired []string

	// JavaImage is what reading the image's JDK files came to.
	JavaImage JavaImageState
	// ImageFiles is the outcome of reading the image's layers for its Java
	// runtimes, handed to the Java advisor. nil when the image was not read.
	// It is working data of one scan and is never persisted.
	ImageFiles *imagefs.Outcome

	// ConfigEnvTruncated is true when an entry of the image's environment was
	// dropped from ConfigEnv for its count or its length.
	ConfigEnvTruncated bool
	// HasJarResult is true when the report held a Result of Type "jar".
	HasJarResult bool
}

// Why a runtime of RuntimeUnchecked was not checked.
const (
	// ReasonAdvisories: the advisory data was unavailable.
	ReasonAdvisories = "advisories"
	// ReasonDeferred: reading the image was put off to the next cycle.
	ReasonDeferred = "deferred"
	// ReasonUnreadable: the image cannot be read and nothing else says what
	// runtime it holds.
	ReasonUnreadable = "unreadable"
)

// Values of Finding.RuntimeSource.
const (
	RuntimeSourceEnv     = "env"
	RuntimeSourceRelease = "release"
)

// Values of JavaImageState.Kind.
const (
	// JavaImageComplete: the image's JDKs were read.
	JavaImageComplete = "complete"
	// JavaImageDeferred: reading was put off to the next cycle.
	JavaImageDeferred = "deferred"
	// JavaImagePermanent: the image cannot be read.
	JavaImagePermanent = "permanent"
)

// JavaImageState is what reading an image's JDK files came to; the zero value
// means it was not attempted (no hint of Java, or reading is off).
type JavaImageState struct {
	// Kind is "" (not attempted), JavaImageComplete, JavaImageDeferred or
	// JavaImagePermanent.
	Kind string
	// HasJDK: the read found a JDK. HasExcluded: one of them is of a vendor
	// that is not checked.
	HasJDK      bool
	HasExcluded bool
	// Suppressed: a CVE was left out because the vendor's fix cannot be told
	// from the version.
	Suppressed bool
	// UsedEnvFallback: the image could not be read and the environment
	// variables gave the runtime instead.
	UsedEnvFallback bool
	// Reason says why the read was deferred or permanent.
	Reason string
}

// Bounds on ImageScan.ConfigEnv, so a hostile report cannot make the parser
// hold unbounded memory. Real images set a few dozen variables.
const (
	maxConfigEnv    = 1024
	maxConfigEnvLen = 32 << 10
)

// Bounds on ImageScan.ConfigUser, ConfigShell and ConfigVolumes.
const (
	maxConfigUserLen   = 256
	maxConfigShell     = 32
	maxConfigShellLen  = 4096
	maxConfigVolumes   = 256
	maxConfigVolumeLen = 4096
)

// Bounds on ImageScan.ConfigEntrypoint, ConfigCmd and ConfigWorkingDir.
const (
	maxConfigStartList  = 256
	maxConfigStartLen   = 8 << 10
	maxConfigWorkingDir = 4096
	maxConfigStartRaw   = 8 * maxConfigStartList * maxConfigStartLen
	maxConfigWorkingRaw = 8 * maxConfigWorkingDir
)

// Bounds on the JSON text of those three values. A legitimate value at its
// bound fits several times over, with every character written as an escape.
// A longer one is not decoded at all.
const (
	maxConfigUserRaw    = 8 * maxConfigUserLen
	maxConfigShellRaw   = 1 << 20
	maxConfigVolumesRaw = 8 << 20
)

// The decoders below read the values of the image config that have bounds. They
// look at the JSON as it is read and stop at the first bound that is passed, so
// a huge array or object is never built. over is set when a bound is passed,
// and then the value is not kept; a value of the wrong shape is an error, as it
// is for any field of the report.

func isNull(b []byte) bool { return string(bytes.TrimSpace(b)) == "null" }

type configUser struct {
	v    string
	over bool
}

func (u *configUser) UnmarshalJSON(b []byte) error {
	*u = configUser{}
	if isNull(b) {
		return nil
	}
	if len(b) > maxConfigUserRaw {
		u.over = true
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if len(s) > maxConfigUserLen {
		u.over = true
		return nil
	}
	u.v = s
	return nil
}

type configShell struct {
	v    []string
	over bool
}

func (c *configShell) UnmarshalJSON(b []byte) error {
	*c = configShell{}
	if isNull(b) {
		return nil
	}
	if len(b) > maxConfigShellRaw {
		c.over = true
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil {
		return err
	} else if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("config Shell is not an array")
	}
	var out []string
	for dec.More() {
		if len(out) >= maxConfigShell {
			c.over = true
			return nil
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case string:
			if len(t) > maxConfigShellLen {
				c.over = true
				return nil
			}
			out = append(out, t)
		case nil:
			out = append(out, "")
		default:
			return fmt.Errorf("config Shell holds a value that is not a string")
		}
	}
	c.v = out
	return nil
}

type configVolumes struct {
	v    []string // the keys, ascending
	over bool
}

func (c *configVolumes) UnmarshalJSON(b []byte) error {
	*c = configVolumes{}
	if isNull(b) {
		return nil
	}
	if len(b) > maxConfigVolumesRaw {
		c.over = true
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil {
		return err
	} else if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("config Volumes is not an object")
	}
	seen := map[string]struct{}{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("config Volumes holds a key that is not a string")
		}
		if len(key) > maxConfigVolumeLen {
			c.over = true
			return nil
		}
		if _, dup := seen[key]; !dup && len(seen) >= maxConfigVolumes {
			c.over = true
			return nil
		}
		seen[key] = struct{}{}
		var skip struct{}
		if err := dec.Decode(&skip); err != nil {
			return err
		}
	}
	for k := range seen {
		c.v = append(c.v, k)
	}
	sort.Strings(c.v)
	return nil
}

// configStartList is the Entrypoint or the Cmd. Unlike the decoders above it
// never returns an error: a value that is not an array of strings is reported
// as over, so the start settings can be ignored without failing the scan.
type configStartList struct {
	v    []string
	over bool
}

func (c *configStartList) UnmarshalJSON(b []byte) error {
	*c = configStartList{}
	if isNull(b) {
		return nil
	}
	if len(b) > maxConfigStartRaw {
		c.over = true
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil {
		c.over = true
		return nil
	} else if d, ok := tok.(json.Delim); !ok || d != '[' {
		c.over = true
		return nil
	}
	var out []string
	for dec.More() {
		if len(out) >= maxConfigStartList {
			c.over = true
			return nil
		}
		tok, err := dec.Token()
		if err != nil {
			c.over = true
			return nil
		}
		switch t := tok.(type) {
		case string:
			if len(t) > maxConfigStartLen {
				c.over = true
				return nil
			}
			out = append(out, t)
		default:
			// Anything but a string, a null among them, is not a word of a
			// command line: the list is not read as one with a gap in it.
			c.over = true
			return nil
		}
	}
	c.v = out
	return nil
}

// configWorkingDir is the WorkingDir; like configStartList it never fails.
type configWorkingDir struct {
	v    string
	over bool
}

func (w *configWorkingDir) UnmarshalJSON(b []byte) error {
	*w = configWorkingDir{}
	if isNull(b) {
		return nil
	}
	var s string
	if len(b) > maxConfigWorkingRaw || json.Unmarshal(b, &s) != nil || len(s) > maxConfigWorkingDir {
		w.over = true
		return nil
	}
	w.v = s
	return nil
}

// RuntimeAdvisor adds findings for a language runtime Trivy does not report
// (a runtime unpacked from a tarball rather than installed through a package
// manager). Trivy.Scan calls it on every successful image scan.
type RuntimeAdvisor interface {
	// Augment returns what to add to scan. severities are the upper-case
	// severities the scan reports; findings of any other severity must be
	// left out, the same way Trivy's --severity leaves them out.
	Augment(scan ImageScan, severities []string) RuntimeAugment
}

// RuntimeAugment is what a RuntimeAdvisor adds to one image scan.
type RuntimeAugment struct {
	Findings []Finding
	// Packages are the package lists of the added runtimes, so the runtime
	// counts as present in the image even when it has no findings.
	Packages []ResultPackages
	// Unchecked lists the package names of the runtimes that were detected
	// but could not be checked.
	Unchecked []string
	// UncheckedReason gives the reason of an Unchecked package (the Reason
	// constants); a package without an entry means ReasonAdvisories.
	UncheckedReason map[string]string
	// Retired lists the package names of the runtimes that are no longer
	// tracked: the image holds only runtimes that are not checked.
	Retired []string
	// JavaImage, when set, is what the advisor made of the image's JDK files.
	JavaImage *JavaImageState
}

// maxRetainedPackages bounds how many packages ParseReport keeps per scan, so
// a hostile or corrupt report cannot make the parser hold unbounded memory.
// Real images list a few thousand packages at most.
const maxRetainedPackages = 200000

// ResultPackages is the package list of one Trivy Result.
type ResultPackages struct {
	Target   string // Result.Target, normalized like Finding.Target
	Class    PkgClass
	Type     string // Result.Type, verbatim
	Packages []Package
}

// Package is one installed package from a Trivy Result.
type Package struct {
	Name    string
	Version string // formatted like Finding.InstalledVer (epoch and release included)
	// PkgPath is the file the package was found at, normalized like
	// Finding.PkgPath; empty when Trivy reported none.
	PkgPath string
	// Relationship is how Trivy relates the package to what it was found
	// in, verbatim: "root" for the main module of a Go binary, "direct",
	// "indirect" or "unknown"; empty when Trivy reported none.
	Relationship string
	// ID and DependsOn are, for a package of a pom.xml, Trivy's identifier of
	// the package and those of the packages it depends on (at most
	// maxDependsOn of them): the dependency graph Trivy resolved. Empty for
	// any other result.
	ID        string
	DependsOn []string
}

// maxDependsOn bounds the dependencies kept of one package.
const maxDependsOn = 256

// ScanTarget names the image to scan. Subject carries the identity to pin
// to: Subject.Ref is always the display name pinned to the result;
// Subject.Key, when Subject.Resolved, is the entity the caller wants Trivy
// to confirm instead of a reference that could move between enumeration and
// scan. Registry is where to fetch from when Source is SourceRemote (zero
// value for Docker).
type ScanTarget struct {
	Subject  inventory.ImageSubject
	Registry inventory.RegistryRef
	Source   ScanSource
}

// trivyReport is the subset of Trivy's JSON schema (SchemaVersion 2) that
// KestreLynx depends on. Fields we don't use are intentionally omitted.
type trivyReport struct {
	ArtifactName string `json:"ArtifactName"`
	Trivy        struct {
		Version string `json:"Version"`
	} `json:"Trivy"`
	Metadata struct {
		OS struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
			EOSL   bool   `json:"EOSL"`
		} `json:"OS"`
		ImageID     string   `json:"ImageID"`
		DiffIDs     []string `json:"DiffIDs"`
		RepoDigests []string `json:"RepoDigests"`
		ImageConfig struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
			Config       struct {
				Labels  map[string]string `json:"Labels"`
				Env     []string          `json:"Env"`
				User    configUser        `json:"User"`
				Shell   configShell       `json:"Shell"`
				Volumes configVolumes     `json:"Volumes"`

				Entrypoint configStartList  `json:"Entrypoint"`
				Cmd        configStartList  `json:"Cmd"`
				WorkingDir configWorkingDir `json:"WorkingDir"`
			} `json:"config"`
		} `json:"ImageConfig"`
	} `json:"Metadata"`
	Results []struct {
		Class    string `json:"Class"`
		Type     string `json:"Type"`
		Target   string `json:"Target"`
		Packages []struct {
			Name         string   `json:"Name"`
			Version      string   `json:"Version"`
			Release      string   `json:"Release"`
			Epoch        int      `json:"Epoch"`
			FilePath     string   `json:"FilePath"`
			Relationship string   `json:"Relationship"`
			ID           string   `json:"ID"`
			DependsOn    []string `json:"DependsOn"`
		} `json:"Packages"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			PkgPath          string `json:"PkgPath"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Status           string `json:"Status"`
			Severity         string `json:"Severity"`
			PrimaryURL       string `json:"PrimaryURL"`
			Title            string `json:"Title"`
			Layer            struct {
				Digest string `json:"Digest"`
				DiffID string `json:"DiffID"`
			} `json:"Layer"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// ParseReport converts one Trivy JSON report into an ImageScan. It is pure and
// fully testable, kept separate from CLI execution so parsing can be verified
// against recorded fixtures.
func ParseReport(data []byte) (ImageScan, error) {
	var r trivyReport
	if err := json.Unmarshal(data, &r); err != nil {
		return ImageScan{}, fmt.Errorf("parse trivy report: %w", err)
	}

	var diffIDs []string
	if len(r.Metadata.DiffIDs) > 0 {
		diffIDs = append([]string(nil), r.Metadata.DiffIDs...)
	}

	var registryDigests []string
	if len(r.Metadata.RepoDigests) > 0 {
		registryDigests = append([]string(nil), r.Metadata.RepoDigests...)
		sort.Strings(registryDigests)
	}

	scan := ImageScan{
		Image:           r.ArtifactName,
		OSFamily:        r.Metadata.OS.Family,
		OSName:          r.Metadata.OS.Name,
		OSEOSL:          r.Metadata.OS.EOSL,
		TrivyVersion:    r.Trivy.Version,
		DiffIDs:         diffIDs,
		RegistryDigests: registryDigests,
		Platform: inventory.Platform{
			OS:           r.Metadata.ImageConfig.OS,
			Architecture: r.Metadata.ImageConfig.Architecture,
			Variant:      r.Metadata.ImageConfig.Variant,
		},
	}
	if l := r.Metadata.ImageConfig.Config.Labels; l != nil {
		for _, name := range []string{"com.docker.compose.project", "com.docker.compose.service", "com.docker.compose.image.builder"} {
			_, has := l[name]
			scan.ComposeBuilt = scan.ComposeBuilt || has
		}
		if v := l["com.docker.compose.project"]; len(v) <= 256 {
			scan.ComposeProject = v
		}
		if v := l["com.docker.compose.service"]; len(v) <= 256 {
			scan.ComposeService = v
		}
	}
	for _, e := range r.Metadata.ImageConfig.Config.Env {
		if len(scan.ConfigEnv) >= maxConfigEnv {
			scan.ConfigEnvTruncated = true
			break
		}
		if len(e) <= maxConfigEnvLen {
			scan.ConfigEnv = append(scan.ConfigEnv, e)
		} else {
			scan.ConfigEnvTruncated = true
		}
	}
	cfg := r.Metadata.ImageConfig.Config
	if cfg.User.over || cfg.Shell.over || cfg.Volumes.over {
		scan.ConfigOversize = true
	} else {
		scan.ConfigUser = cfg.User.v
		scan.ConfigShell = cfg.Shell.v
		scan.ConfigVolumes = cfg.Volumes.v
	}
	if cfg.Entrypoint.over || cfg.Cmd.over || cfg.WorkingDir.over {
		scan.ConfigStartOversize = true
	} else {
		scan.ConfigEntrypoint = cfg.Entrypoint.v
		scan.ConfigCmd = cfg.Cmd.v
		scan.ConfigWorkingDir = cfg.WorkingDir.v
	}
	// A Metadata.ImageID that fails the boundary check is never normalized
	// or guessed at: ScannedKey simply stays the zero value, same as an
	// entity that never resolved one.
	if d, ok := inventory.ParseDigest(inventory.DigestConfig, r.Metadata.ImageID); ok {
		scan.ScannedKey = inventory.EntityKey{Digest: d}
	}

	retained := 0
	for _, res := range r.Results {
		class := classOf(res.Class)
		target := trimLeadingSlash(res.Target)
		if res.Type == "jar" && len(res.Packages) > 0 {
			scan.HasJarResult = true
		}
		if len(res.Packages) > 0 {
			rp := ResultPackages{Target: target, Class: class, Type: res.Type}
			for _, p := range res.Packages {
				if retained >= maxRetainedPackages {
					scan.PackagesTruncated = true
					break
				}
				pkg := Package{
					Name:         p.Name,
					Version:      formatPackageVersion(p.Epoch, p.Version, p.Release),
					PkgPath:      trimLeadingSlash(p.FilePath),
					Relationship: p.Relationship,
				}
				if res.Type == "pom" {
					pkg.ID = p.ID
					pkg.DependsOn = p.DependsOn
					if len(pkg.DependsOn) > maxDependsOn {
						pkg.DependsOn = pkg.DependsOn[:maxDependsOn]
					}
				}
				rp.Packages = append(rp.Packages, pkg)
				retained++
			}
			if len(rp.Packages) > 0 {
				scan.Packages = append(scan.Packages, rp)
			}
		}
		for _, v := range res.Vulnerabilities {
			// Trivy stores the status as an enum whose zero value is
			// "unknown" and serializes it with omitempty, so an unknown
			// status arrives as a missing key rather than the string.
			status := Status(v.Status)
			if status == "" {
				status = StatusUnknown
			}
			scan.Findings = append(scan.Findings, Finding{
				Image:        r.ArtifactName,
				Class:        class,
				Package:      v.PkgName,
				InstalledVer: v.InstalledVersion,
				FixedVer:     v.FixedVersion,
				Status:       status,
				Severity:     Severity(v.Severity),
				VulnID:       v.VulnerabilityID,
				URL:          v.PrimaryURL,
				Title:        v.Title,
				Type:         res.Type,
				Target:       target,
				PkgPath:      trimLeadingSlash(v.PkgPath),
				LayerDiffID:  v.Layer.DiffID,
				LayerDigest:  v.Layer.Digest,
			})
		}
	}

	return scan, nil
}

// classOf maps Trivy's Result.Class to our PkgClass. Trivy uses "os-pkgs" for
// distro packages and "lang-pkgs" for language dependencies; anything else is
// treated as a language package (the conservative choice, since OS handling
// suppresses semver and we'd rather not wrongly suppress it).
func classOf(trivyClass string) PkgClass {
	if trivyClass == "os-pkgs" {
		return ClassOS
	}
	return ClassLang
}

// trimLeadingSlash strips a single leading "/" from a Trivy path field
// (Result.Target, Vulnerability.PkgPath) so it compares equal to the
// container-rooted, slash-stripped paths runtime evidence reports. Values
// that aren't paths at all (an OS Result's descriptive Target, a language
// runtime label like "Python") never start with "/" and pass through
// unchanged.
func trimLeadingSlash(s string) string {
	if len(s) > 0 && s[0] == '/' {
		return s[1:]
	}
	return s
}

// formatPackageVersion renders a package version the way Trivy writes
// Vulnerability.InstalledVersion: "[epoch:]version[-release]", the epoch
// omitted when zero.
func formatPackageVersion(epoch int, version, release string) string {
	v := version
	if release != "" {
		v += "-" + release
	}
	if epoch != 0 {
		v = fmt.Sprintf("%d:%s", epoch, v)
	}
	return v
}
