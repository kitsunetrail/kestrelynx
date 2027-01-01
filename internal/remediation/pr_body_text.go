package remediation

import "fmt"

// BodyLanguage selects the wording of pull request bodies. The empty value is
// English, the wording every deployment has always had.
type BodyLanguage string

const (
	// BodyEN is the historical English wording, pinned byte for byte.
	BodyEN BodyLanguage = "en"
	// BodyJA is the Japanese wording.
	BodyJA BodyLanguage = "ja"
)

// validate reports whether l names a wording.
func (l BodyLanguage) validate() error {
	switch l {
	case "", BodyEN, BodyJA:
		return nil
	}
	return fmt.Errorf("remediation: unknown pull request language %q (allowed: en, ja)", string(l))
}

// prText is every sentence of a pull request body that depends on the
// language. A field is a format string; one with two or more verbs uses
// explicit argument indexes so a translation can reorder them. The marker, the
// keys, names, versions, digests, paths and example commands are arguments and
// never part of the text.
type prText struct {
	// Section headings, without the Markdown prefix.
	HeadWhat, HeadChange, HeadVerification                          string
	HeadVulnTargets, HeadManifestEdits                              string
	HeadChain, LChainIntro, LChainLine, LChainViaLine, LSourceBasis string
	LSourceBasisPositions, LChainCarried                            string

	// Shared pieces.
	ListSep      string // between items of a code list
	ListMore     string // after a cut list: %d
	LineMore     string // a list line: %d
	LineMoreFor  string // a list line: %d more for package %s
	LineMorePkgs string // a list line: %d
	None         string // a list line
	NoFiles      string
	CutNote      string

	// Vulnerability lists.
	TitleResolved, TitleRemaining, TitleIntroduced    string
	TitleRemainingTargeted, TitleOtherRemaining       string
	TitleOtherResolvedImage, TitleOtherRemainingImage string
	ListTitle                                         string // %[1]s title, %[2]d count
	VulnLine                                          string // %[1]s id, %[2]s package, %[3]s ecosystem, %[4]s class
	VulnSeverity, VulnKEV, VulnPriority               string
	VulnLineLang                                      string // %[1]s id, %[2]s package
	SourceVulnLine                                    string // %[1]s id, %[2]s package, %[3]s version
	SourceFixed                                       string

	// Lines shared by the image bodies.
	VerRecord        string // %[1]s generated at, %[2]s baseline, %[3]s candidate
	ScanTrivy        string
	DBBuilt          string
	SeverityLine     string // %s
	ScopeLine        string // %s
	TagDigest        string
	PlatformManifest string
	ConfigDigest     string
	PlatformLine     string
	Locations        string
	DigestNote       string

	// SourceNote follows the workloads in Dockerfile and language bodies that
	// name a container started outside Compose. SourceNoteAutomatic stands in
	// its place when no mapping of the configuration names the repository.
	SourceNote          string
	SourceNoteAutomatic string

	// Compose bodies.
	CWhat, CRunning, CServices, CWorkloads, CAlso, CChange string
	CVerRunning, CCandidate, CScanned                      string
	CTargets                                               string // %[1]d resolved, %[2]d remaining
	COther                                                 string // %[1]d no longer reported, %[2]d remaining, %[3]d introduced

	// Dockerfile bodies.
	DWhat, DBaseNow, DEdited, DWorkloads, DChange   string
	DRunning, DCurrentBase, DCandidateBase, DVerRec string
	DTargets, DOther, DScanned                      string

	// Kubernetes bodies.
	HeadPremises, HeadDeploy                       string
	KWhat, KRunning, KDeclared, KContainers, KAlso string
	KPremiseSource, KPremiseOwner, KCronJob        string
	KReflect, KChainsIntro, KChainLine, KNoChains  string
	KUnconfirmed, KUnchanged                       string
	KOwnerNative, KOwnerHelm, KOwnerArgo           string
	KOwnerFluxKust, KOwnerFluxHelm, KChainSep      string

	// Kustomize bodies reuse the Kubernetes lines and add these.
	KustWhat, KustContainers, KustViaInit string
	KustPremiseEntry, KustPremiseSet      string

	// Helm values bodies reuse the Kustomize lines and add these.
	HelmWhat, HelmPremiseKey, HelmFluxRelease, HelmNoRelease string
	HelmQuoted                                               string

	// Language package bodies.
	LWhat, LDir, LManager, LWorkloads, LFiles                                  string
	LEntryOne, LEntryMany                                                      string
	LMajorPkgs, LMajorEdits, LChangeIntro, LPkgLine, LMajor                    string
	LOtherVersions, LOtherVersionLine                                          string
	LEditsIntro, LEditsMajor, LEditLine                                        string
	LOps, LNoOps, LStep, LScratch                                              string
	LEnvRuntime, LEnvPip, LEnvTool, LEnvToolDefault                            string
	LEnvToolSource, LEnvNone                                                   string
	LEnvToolDeclared, LEnvToolInRange                                          string
	LEnvBasisFile, LEnvBasisRange, LEnvBasisDefault                            string
	LEnvExcludedEOL, LEnvExcludedEngines, LEnvExcludedDecl, LEnvFloor          string
	LEnvPyBasisFile, LEnvPyBasisRange, LEnvPyExcludedEOL, LEnvPyExcludedDecl   string
	LDeprecatedGained, LDeprecatedChanged, LDeprecatedLost, LDeprecatedPresent string
	LFollowedTitle, LFollowedLine, LFollowedMove                               string
	LEntries, LTruncated, LTitleChanged, LTitleAdded                           string
	LTitleRemoved, LLookup, LNote                                              string
	LSourceHead, LBefore, LAfter, LSourceCounts, LListCut                      string
	LBothScans, LDBBuilt, LScanTail                                            string
	LInstallCheck                                                              string
	RegistryNpm, RegistryPyPI                                                  string
	// Go module bodies.
	RegistryGo, RegistryGoSum, LGoBuildCheck, LEnvGoBasis                                                   string
	LGoHead, LGoLine, LGoLineForm, LGoToolchain, LGoNoToolchain, LGoProxyChecked, LGoSumChecked, LGoScanned string
	LGoCollateralTitle, LGoRaised, LGoAdded, LGoSumAddedTitle                                               string
	// Maven bodies.
	RegistryMaven, LMavenBuildCheck, LMavenHead, LMavenEditVersion, LMavenEditProperty, LMavenEditOverride string
	LMavenEditPin, LMavenResolvedBy, LMavenOverrideNote, LMavenMovesTitle, LMavenMove, LMavenMoveNone      string
	LMavenNoTool                                                                                           string
	// Gradle bodies.
	LGradleBuildCheck, LGradleHead, LGradleEditCatalogVersion, LGradleEditCatalogLibrary, LGradleEditDeclaration string
	LGradleEditProperty, LGradleEditOverride, LGradleEditConstraint, LGradleChecked, LGradleOverrideNote         string
	LGradleConstraintNote, LGradleMovesTitle, LGradleMove, LGradleMoveNone, LGradleCompanionsTitle               string
	LGradleCompanion                                                                                             string
	// Cargo bodies.
	RegistryCrates, LCargoBuildCheck, LCargoHead, LCargoRan, LCargoChecked, LCargoLockVersion                                    string
	LCargoTargetsTitle, LCargoTarget, LCargoOthersTitle, LCargoChanged, LCargoAdded, LCargoRemoved                               string
	LCargoRustMax, LCargoRustNone                                                                                                string
	LCargoRemovedLine, LCargoRemovedWithLine, LCargoPkgWithLine, LCargoMove, LCargoChainIntro, LCargoChainLine, LCargoOthersNote string
	LCargoPlannedRemaining, LCargoTargetRemoved, LCargoTargetRemained, LCargoCheckedMoved, LCargoCheckedListed                   string
	// Bundler bodies.
	RegistryRubyGems, LBundlerBuildCheck, LBundlerHead, LBundlerRan, LBundlerChecked, LBundlerRuby, LBundlerCooldown                   string
	LBundlerRubyGemsMax, LBundlerTargetsTitle, LBundlerTarget, LBundlerOthersTitle, LBundlerChanged, LBundlerAdded                     string
	LBundlerRemoved, LBundlerRubySideTitle, LBundlerRubySideIntro, LBundlerRubySideLine, LBundlerPlannedRemaining, LBundlerPlannedLine string
	// Composer bodies.
	RegistryPackagist, LComposerBuildCheck, LComposerScriptNote, LComposerHead, LComposerRan, LComposerVersion, LComposerInputs string
	LComposerPHP, LComposerPHPConfig, LComposerPHPLock, LComposerPHPImage, LComposerPHPImageNote                                string
	LComposerRepos, LComposerChecked, LComposerCooldown, LComposerPluginAPI                                                     string
	LComposerTargetsTitle, LComposerTarget, LComposerOthersTitle, LComposerChanged, LComposerAdded                              string
	LComposerRemoved, LComposerExtTitle, LComposerExtIntro, LComposerExtLine                                                    string
	LComposerToolTitle, LComposerToolIntro, LComposerToolLine, LComposerSeveralTitle, LComposerSeveralIntro                     string
	LComposerSeveralLine, LComposerPlannedRemaining, LComposerPlannedLine                                                       string
	LComposerSourceLock, LComposerSourceScanned                                                                                 string
	RelDirect, RelTransitive, RelMixed, RelUnknown                                                                              string

	// The short body of a pull request of a public repository.
	PHeadWhat, PHeadVulns, PHeadScan string
	PFile                            string // %[1]s path, %[2]s branch, %[3]s commit
	PChange                          string // %[1]s place, %[2]s old, %[3]s new
	PCandidate                       string // %[1]s tag, %[2]s digest
	PAdded                           string
	PPackage                         string // %[1]s name, %[2]s from, %[3]s to
	PPackageRemoved                  string // %[1]s name, %[2]s from
	PResolved, PRemaining            string // %d
	PObserved                        string // %d days
}

// sourceNote is the note on the workloads started outside Compose.
func (t *prText) sourceNote(automatic bool) string {
	if automatic {
		return t.SourceNoteAutomatic
	}
	return t.SourceNote
}

// textFor returns the wording of l; any unknown value falls back to English,
// but NewPRStage rejects those before they get here.
func textFor(l BodyLanguage) *prText {
	if l == BodyJA {
		return &jaPRText
	}
	return &enPRText
}

var enPRText = prText{
	HeadWhat:              "What",
	HeadChange:            "Change",
	HeadVerification:      "Verification",
	HeadVulnTargets:       "Vulnerabilities this update targets",
	HeadManifestEdits:     "Manifest edits",
	HeadChain:             "Packages updated along with the fix",
	LChainIntro:           "These packages required older versions of the packages above and were updated within the ranges in %s.\n\n",
	LChainLine:            "- %[1]s: %[2]s to %[3]s (it required %[4]s %[5]s)\n",
	LChainViaLine:         "- %[1]s: %[2]s to %[3]s (%[6]s, which it brings in, required %[4]s %[5]s)\n",
	LSourceBasisPositions: "- The findings of the two scans were compared by\n  - Package, version and vulnerability ID\n  - The number of lockfile entries and of requirements that point to a version with a vulnerability\n  - Place by place against the original, for every requirement into an entry with a vulnerability that the original did not have as it is\n",
	LChainCarried:         "- %[1]d vulnerabilities stay at the same place in a version the update moved to\n  - For example: %[2]s for %[3]s %[4]s to %[5]s\n  - The update does not fix them\n",
	LSourceBasis:          "- The findings of the two scans were compared by\n  - Package, version and vulnerability ID\n  - The number of lockfile entries and of requirements that point to a version with a vulnerability\n",

	ListSep:      ", ",
	ListMore:     " and %d more",
	LineMore:     "- and %d more\n",
	LineMoreFor:  "- and %[1]d more for %[2]s\n",
	LineMorePkgs: "- and %d more packages\n",
	None:         "- none\n",
	NoFiles:      "no files",
	CutNote:      "\n_The rest of this description was cut to fit the length limit._\n",

	TitleResolved:            "Resolved",
	TitleRemaining:           "Remaining",
	TitleIntroduced:          "Introduced",
	TitleRemainingTargeted:   "Remaining among the targeted findings",
	TitleOtherRemaining:      "Other findings that remain in the candidate base image",
	TitleOtherResolvedImage:  "Other findings the candidate image no longer reports",
	TitleOtherRemainingImage: "Other findings that remain in the candidate image",
	ListTitle:                "\n**%[1]s (%[2]d)**\n\n",
	VulnLine:                 "- %[1]s in %[2]s (%[3]s, %[4]s)",
	VulnSeverity:             ", severity %s",
	VulnKEV:                  ", in the CISA KEV catalog",
	VulnPriority:             ", priority %s",
	VulnLineLang:             "- %[1]s in %[2]s",
	SourceVulnLine:           "- %[1]s in %[2]s %[3]s",
	SourceFixed:              ", fixed in %s",

	VerRecord:        "- Verification record\n  - Plan generated at: %[1]s\n  - Baseline scan: %[2]s\n  - Candidate scan: %[3]s\n",
	ScanTrivy:        "- Trivy: %s\n",
	DBBuilt:          "- Vulnerability database built at: %s\n",
	SeverityLine:     "- Severity range: %s\n",
	ScopeLine:        "- Scope: %s\n",
	TagDigest:        "  - Tag digest: %s\n",
	PlatformManifest: "  - Platform manifest: %s\n",
	ConfigDigest:     "  - Config digest: %s\n",
	PlatformLine:     "  - Platform: %s\n",
	Locations:        "- Locations: %s\n",
	DigestNote:       "  - The running digest comes from the container runtime; whether it is the image config digest or an index or manifest digest is not confirmed.\n",

	CWhat:       "KestreLynx proposes a new image tag for %[1]d Compose service(s) in %[2]s of %[3]s.\n\n",
	CRunning:    "- Running image: %s\n",
	CServices:   "- Services edited: %s\n",
	CWorkloads:  "- Workloads running them: %s\n",
	CAlso:       "- Also running this image, not edited (no Compose mapping): %s\n",
	CChange:     "- %[1]s: %[2]s to %[3]s\n",
	CVerRunning: "- Running: %s\n",
	CCandidate:  "- Candidate: %s\n",
	CScanned:    "Both images were scanned under these conditions:",
	CTargets:    "- Findings this update targets (fixed findings of the running image)\n  - Resolved: %[1]d\n  - Remaining: %[2]d\n",
	COther:      "- Other findings of the running image, outside this update's targets (such as findings with no fixed version)\n  - No longer reported for the candidate image: %[1]d\n  - Remaining in the candidate image: %[2]d\n- Findings introduced by the candidate image: %[3]d\n",

	DWhat:               "KestreLynx proposes a newer tag for the base image of %[1]s in %[2]s.\n\n",
	DBaseNow:            "- Base image now: %s\n",
	DEdited:             "- Edited: the FROM of stage %[1]d, line %[2]d\n",
	DWorkloads:          "- Workloads built from it: %s\n",
	SourceNote:          "- The link between a `container/` workload and this repository comes from the mappings in the configuration and was not checked by KestreLynx\n",
	SourceNoteAutomatic: "- The link between a `container/` workload and this repository was worked out by KestreLynx from the name of the image a workflow of this repository pushes\n",
	DChange:             "- FROM on line %[1]d: %[2]s to %[3]s\n",
	DRunning:            "- Running image: %s\n",
	DCurrentBase:        "- Current base image: %s\n",
	DCandidateBase:      "- Candidate base image: %s\n",
	DVerRec:             "- Verification record\n  - Plan generated at: %[1]s\n  - Scan of the current base: %[2]s\n  - Scan of the candidate base: %[3]s\n",
	DTargets:            "- Fixable findings in the base image\n  - Resolved: %[1]d\n  - Remaining: %[2]d\n",
	DOther:              "- Other findings of the compared base images\n  - Remaining in the candidate base image: %[1]d\n  - Introduced by the candidate base image: %[2]d\n",
	DScanned:            "Both base images were scanned under these conditions:",

	HeadPremises:     "What this change relies on",
	HeadDeploy:       "After merging",
	KWhat:            "KestreLynx proposes a new image tag for %[1]d container(s) in %[2]s of %[3]s.\n\n",
	KRunning:         "- Running image: %s\n",
	KDeclared:        "- Image declared in the Pod specs: %s\n",
	KContainers:      "- Containers edited: %s\n",
	KAlso:            "- Also running this image, not edited (no manifest mapping): %s\n",
	KPremiseSource:   "- This file is taken to be the one the cluster is deployed from, with the final value of the image: another file, a Helm values file or a setting of a GitOps tool may override it. KestreLynx did not check this.\n",
	KPremiseOwner:    "- No other tool is taken to own this image tag. Only Flux image automation markers on the edited lines and Argo CD Image Updater write-back files in the directory were looked for.\n",
	KCronJob:         "- Jobs that already exist are not affected: a change to a CronJob applies to the Jobs it starts after the change is applied, and the Pod template of an existing Job cannot be changed.\n",
	KReflect:         "- Merging this pull request may deploy the change: a tool outside KestreLynx (Argo CD, Flux or a CI job) can apply a merged change automatically. KestreLynx does not deploy it and does not know whether such a tool is set up. Review the change before merging.\n",
	KChainsIntro:     "- Management tools detected on the workloads, read from markers on the objects (claims, not verified facts):\n",
	KChainLine:       "  - %[1]s: %[2]s\n",
	KNoChains:        "- No management tool was detected for these workloads. That does not mean there is none: Argo CD tracking by label is not read, and Jobs and Pods are not checked for markers.\n",
	KUnchanged:       "\nContainers of the same Pod template that use the same image and are not changed, so they keep its tag: %s\n",
	KUnconfirmed:     "- Not confirmed: whether the change was rolled out after merging, and whether the findings are gone from the running image.\n",
	KOwnerNative:     "%[1]s %[2]s",
	KOwnerHelm:       "Helm release %[1]s in %[2]s",
	KOwnerArgo:       "Argo CD application %s",
	KOwnerFluxKust:   "Flux Kustomization %[1]s in %[2]s",
	KOwnerFluxHelm:   "Flux HelmRelease %[1]s in %[2]s",
	KChainSep:        " -> ",
	KustWhat:         "KestreLynx proposes a new tag for the Kustomize images entry %[1]s in %[2]s of %[3]s, which sets the image of %[4]d container(s).\n\n",
	KustContainers:   "- Containers the edit is declared to act on (the configuration lists them): %s\n",
	KustViaInit:      "- Ordinary init containers among them, checked through the status of their Pods and the scan of the container of the same Pod that ran the same image: %s\n",
	KustPremiseEntry: "- The entry is taken to act on those containers and no others. KestreLynx does not render the kustomization. It checked only that the running images are the entry's result, and that no container outside the list, in the same namespace (or the same Helm release or Flux Kustomization) or in the same Pod template, declares the same image.\n",
	KustPremiseSet:   "- The list of containers is taken to be complete. Only the containers named in the configuration were checked one by one.\n",
	HelmWhat:         "KestreLynx proposes a new image tag at the key %[1]s of the Helm values file %[2]s of %[3]s, which sets the image of %[4]d container(s).\n\n",
	HelmPremiseKey:   "- The key is taken to hold the final value of the image. KestreLynx does not render the chart. It did not check that no other values file, no `--set` of a CI job, and no setting of Argo CD (parameters, valuesObject, valuesFrom) overrides it, and that no other tool owns the tag; it checked only that the value in this file matches the running images, that no container outside the list, in the same namespace (or the same Helm release or Flux Kustomization) or in the same Pod template, declares the same image, and that the Flux image automation markers and Argo CD Image Updater write-back files are absent.\n",
	HelmFluxRelease:  "- Flux HelmRelease management markers were detected on these workloads (read from markers on the objects, so a claim, not a verified fact): %s. The `spec.values` of a HelmRelease is not read here and can take precedence over this file.\n",
	HelmQuoted:       "- The new tag is written in double quotes, which the old one did not have: without them it would not be read as a string (Helm reads YAML 1.1, where `1.10` is a number and `on` a boolean).\n",
	HelmNoRelease:    "- No Helm release and no Flux HelmRelease was detected for these workloads, so it is not known that this values file is what deploys them.\n",

	LWhat:                     "KestreLynx proposes updating %[1]d package %[2]s in %[3]s of %[4]s with %[5]s.\n\n",
	LDir:                      "- Dependency directory: %s\n",
	LManager:                  "- Package manager: %s\n",
	LWorkloads:                "- Workloads running these packages: %s\n",
	LFiles:                    "- Files changed: %s\n",
	LEntryOne:                 "entry",
	LEntryMany:                "entries",
	LMajorPkgs:                "**%d package(s) move to another major version (for 0.x, another minor version). Review these first: the application may need changes.**\n",
	LMajorEdits:               "**%d manifest edit(s) allow a new major version and no longer allow the one before; see Manifest edits below.**\n",
	LChangeIntro:              "Running version to version after the update, with how the project requires the package:\n\n",
	LPkgLine:                  "- %[1]s: %[2]s to %[3]s (%[4]s)",
	LMajor:                    " — **major version change**",
	LOtherVersions:            "\nOther versions of these crates that this pull request does not update; each stays in Cargo.lock as it is (the reason is in parentheses):\n\n",
	LOtherVersionLine:         "- %[1]s: %[2]s (%[3]s)\n",
	LEditsIntro:               "The version specifier of these direct dependencies did not allow a fixed version, so it was edited before the lockfile was updated.\n\n",
	LEditsMajor:               "**%d edit(s) below allow a new major version (for 0.x, a new minor version) and no longer allow the one before. Review these first: the application may need changes.**\n\n",
	LEditLine:                 "- %[1]s, %[2]s, %[3]s: %[4]s to %[5]s",
	LEnvRuntime:               "- Runtime: %[1]s %[2]s\n  - Official image: %[3]s\n",
	LEnvBasisFile:             "Version chosen: the major version %s name(s)",
	LEnvBasisRange:            "Version chosen: the lowest series updates run on that %s allow",
	LEnvBasisDefault:          "Version chosen: the project declares no Node.js version, so the newest series in long-term support among those updates run on",
	LEnvExcludedEOL:           "Node.js %[1]s is not used because its support ended on %[2]s",
	LEnvExcludedEngines:       "Node.js %[1]s is not used because %[2]s %[3]s needs Node.js %[4]s",
	LEnvExcludedDecl:          "Node.js %s is not used because a declaration does not allow it",
	LEnvFloor:                 "- The packages the update added or changed were checked: the engines.node of each allows Node.js %s, the lowest version the declarations allow\n",
	LEnvPyBasisFile:           "Version chosen: the minor version %s name(s)",
	LEnvPyBasisRange:          "Version chosen: the lowest series updates run on that %s allow",
	LEnvPyExcludedEOL:         "Python %[1]s is not used because its support ended on %[2]s",
	LEnvPyExcludedDecl:        "Python %s is not used because a declaration does not allow the Python of that image",
	LEnvPip:                   "- pip: %s, the one in that image\n",
	LEnvTool:                  "- Package manager: %[1]s %[2]s\n  - Version chosen: %[3]s\n  - Archive sha256: %[4]s\n",
	LEnvToolDefault:           "the version this build selects when the project declares none",
	LEnvToolSource:            "source %s",
	LEnvToolDeclared:          "the exact version the project declares",
	LEnvToolInRange:           "this build's default version, which the version ranges the project declares allow",
	LFollowedTitle:            "Entries whose dependencies moved to newer versions along with the update",
	LFollowedLine:             "- %s\n",
	LFollowedMove:             "  - %[1]s %[2]s to %[3]s\n",
	LDeprecatedGained:         "- %s gained a deprecation note. Its author deprecated it on npm, which has nothing to do with this update\n",
	LDeprecatedChanged:        "- The deprecation note of %s changed. Its author changed it on npm, which has nothing to do with this update\n",
	LDeprecatedPresent:        "- %s is deprecated on npm. The note belongs to the updated version, and equals what npm publishes for it\n",
	LDeprecatedLost:           "- %s lost its deprecation note. Its author removed it on npm, which has nothing to do with this update\n",
	LEnvNone:                  "- Versions that ran: no record of them (this update was made before they were recorded)\n",
	LOps:                      "**Operations run**\n\n",
	LNoOps:                    "- none recorded\n",
	LStep:                     "- %[1]s\n  - Exit code: %[2]d\n",
	LScratch:                  "  - Run on a scratch copy; its result was only compared\n",
	LEntries:                  "\n**Lockfile entries**\n\n- Added: %[1]d\n- Changed: %[2]d\n- Removed: %[3]d\n",
	LTruncated:                "- The lists are cut\n",
	LTitleChanged:             "Changed",
	LTitleAdded:               "Added",
	LTitleRemoved:             "Removed",
	LLookup:                   "Every version the update added or changed was looked up in %[1]s and compared with the distribution the lockfile points at.\n",
	LNote:                     "\n- Note from the run: %s\n",
	LSourceHead:               "\n**Scan of the dependency files before and after (Trivy, filesystem mode)**\n\n",
	LBefore:                   "- Before: %s\n",
	LAfter:                    "- After: %s\n",
	LSourceCounts:             "- Findings over every package of the files, not only the updated ones\n  - Resolved: %[1]d\n  - Remaining: %[2]d\n  - Introduced: %[3]d\n",
	LListCut:                  "- The lists below are cut\n",
	LBothScans:                "\nBoth scans ran under these conditions:\n\n- Trivy: %s\n",
	LDBBuilt:                  "- Vulnerability database built at: %s\n",
	LScanTail:                 "- Severity range: %s\n- Settings: the same in both scans\n\nThe repository's own Trivy configuration, ignore files and VEX documents were not read.\n",
	LInstallCheck:             "- Before merging, run a CI job that installs from the lockfile\n  - For example: %s\n",
	RegistryNpm:               "the npm registry",
	RegistryPyPI:              "PyPI",
	RegistryGo:                "the Go module proxy (proxy.golang.org)",
	RegistryGoSum:             "the Go checksum database (sum.golang.org)",
	LGoBuildCheck:             "- Before merging, run a CI job that builds and tests with go.mod as it is\n  - For example: %s\n  - Do not run go get, go mod tidy or a build with -mod=mod before it\n  - The checks above assume a build that stops when go.mod lacks a module it needs, which is what the go command does by default\n",
	LEnvGoBasis:               "Version chosen: the lowest supported Go that is at least the go and toolchain lines of go.mod and the go lines of the targets' new versions",
	LGoHead:                   "\n**Go module update**\n\n",
	LGoLine:                   "- The go line of go.mod goes from %[1]s to %[2]s\n  - It is the highest go line the versions the update moved to declare\n  - It stays at or below Go %[3]s, which the running binaries were built with\n  - A higher go line can change language features and default behaviour (the GODEBUG defaults)\n  - That the build still succeeds was not checked\n",
	LGoLineForm:               "- The go line of go.mod is written %[2]s in place of %[1]s, the same Go release\n",
	LGoToolchain:              "- The toolchain line of go.mod goes from %[1]s to %[2]s\n",
	LGoNoToolchain:            "none",
	LGoProxyChecked:           "- Each target version was confirmed on %s\n  - Published\n  - In its canonical form\n  - Not retracted\n- The go.mod of every version the update moved to was read from it\n  - Every module that moved besides the targets is required at that version by those go.mod files\n",
	LGoSumChecked:             "- go.sum was checked against %s\n  - Every line the update added or changed\n  - Both hashes (of the module and of its go.mod) of every version the update moved to\n",
	LGoScanned:                "- The scans below cover the versions go.mod writes\n  - A build with the go command's default -mod=readonly uses exactly those\n  - It stops when go.mod lacks a module it needs or writes a lower version than one it needs\n",
	LGoCollateralTitle:        "Modules the update also moved, which the targets' new versions require",
	LGoRaised:                 "- %[1]s: %[2]s to %[3]s\n",
	LGoAdded:                  "- %[1]s: added at %[2]s\n",
	LGoSumAddedTitle:          "go.sum lines of the versions the update moved to, added from the checksum database",
	RegistryMaven:             "Maven Central",
	LMavenBuildCheck:          "- Before merging, check what Maven resolves and run the build\n  - For example: %s\n  - The check above used Trivy's resolution of the pom files, not Maven's\n",
	LMavenHead:                "\n**Maven update**\n\n",
	LMavenEditVersion:         "- %[1]s: the version of %[2]s goes from %[3]s to %[4]s\n",
	LMavenEditProperty:        "- %[1]s: the property %[2]s goes from %[3]s to %[4]s (it sets the version of %[5]s)\n",
	LMavenEditOverride:        "- %[1]s: the property %[2]s of a parent pom is set to %[4]s in place of %[3]s (it sets the version of %[5]s)\n",
	LMavenEditPin:             "- %[1]s: %[2]s is pinned to %[4]s in dependencyManagement\n",
	LMavenResolvedBy:          "- The releases were confirmed on %s\n- The pom files before and after were scanned with Trivy resolving them through Maven Central\n  - Forms whose resolution Trivy does not reproduce (profiles, other repositories, version ranges, relocations and the like) would have stopped the update\n",
	LMavenOverrideNote:        "- An override of a parent's property or a pin in dependencyManagement stays until it is removed\n  - Take it out when the parent (Spring Boot, say) is upgraded to a release that brings the fix\n  - Otherwise it keeps this version\n",
	LMavenMovesTitle:          "Packages whose resolved version also changed",
	LMavenMove:                "- %[1]s: %[2]s to %[3]s\n",
	LMavenMoveNone:            "none",
	LMavenNoTool:              "- No package manager was run: KestreLynx edited the pom files itself, as described below\n",
	LGradleBuildCheck:         "- Before merging, run a CI job that prints the dependencies and builds and tests with gradle.lockfile as it is\n  - For example: %s\n  - Do not run --write-locks or --update-locks before it\n  - Those replace the gradle.lockfile that was checked above\n",
	LGradleHead:               "\n**Gradle update**\n\n",
	LGradleEditCatalogVersion: "- %[1]s: the catalog version %[2]s goes from %[3]s to %[4]s (it sets the version of %[5]s)\n",
	LGradleEditCatalogLibrary: "- %[1]s: the version of the library %[2]s goes from %[3]s to %[4]s\n",
	LGradleEditDeclaration:    "- %[1]s: the version of %[2]s goes from %[3]s to %[4]s\n",
	LGradleEditProperty:       "- %[1]s: the property %[2]s goes from %[3]s to %[4]s (it sets the version of %[5]s)\n",
	LGradleEditOverride:       "- %[1]s: the property %[2]s of the Spring Boot BOM is set to %[4]s in place of %[3]s (it sets the version of %[5]s)\n",
	LGradleEditConstraint:     "- %[1]s: a dependency constraint on %[2]s at %[4]s is added at the end\n",
	LGradleChecked:            "- gradle.lockfile was made again by Gradle %[1]s in a work container, from the files as edited above\n- KestreLynx checked what came back\n  - Only gradle.lockfile changed\n  - No entry was removed\n  - The locked configurations are the same\n  - Every target is at its release in every configuration it was in\n  - Every version added or changed has a pom on %[2]s\n",
	LGradleOverrideNote:       "- A property of the Spring Boot BOM that is set in the project stays until it is removed\n  - Take the override out when the Spring Boot plugin is upgraded to a release that brings the fix\n  - Otherwise it keeps this version\n",
	LGradleConstraintNote:     "- A constraint stays until it is removed\n  - Take it out when the dependency that brings the package is upgraded to a release that requires the fixed version\n",
	LGradleMovesTitle:         "Packages whose locked version also changed, or that were added",
	LGradleMove:               "- %[1]s: %[2]s to %[3]s\n",
	LGradleMoveNone:           "not locked",
	LGradleCompanionsTitle:    "Packages whose version the same value sets, confirmed on Maven Central",
	LGradleCompanion:          "- %[1]s at %[2]s: %[3]s\n",
	RegistryCrates:            "crates.io",
	LCargoBuildCheck:          "- Before merging, run a CI job that builds and tests with Cargo.lock as it is\n  - For example: %s\n  - --locked makes cargo stop when Cargo.lock would have to change\n",
	LCargoHead:                "\n**Cargo update**\n\n",
	LCargoRan:                 "- Only cargo update was run, in a work container\n  - Nothing was built\n  - The source files were not sent\n  - The build targets were sent as empty files\n",
	LCargoChecked:             "- KestreLynx checked what came back\n  - Only Cargo.lock changed\n  - The Cargo.toml files are as they were sent\n  - The packages of the workspace are the same\n%[2]s  - Every crate at a version Cargo.lock did not have before is a release the %[1]s index lists, not yanked, with the checksum Cargo.lock gives\n",
	LCargoLockVersion:         "- The version of the Cargo.lock format goes from %[1]s to %[2]s\n",
	LCargoTargetsTitle:        "Crates the update was asked to move",
	LCargoTarget:              "- %[1]s: %[2]s to %[3]s\n",
	LCargoOthersTitle:         "Other crates whose version changed, or that were added or removed",
	LCargoChanged:             "- %[1]s: %[2]s to %[3]s\n",
	LCargoAdded:               "- %[1]s: added at %[2]s\n",
	LCargoRemoved:             "- %[1]s: %[2]s removed\n",
	LCargoRustMax:             "- Of the crates at a version Cargo.lock did not have before, the highest rust-version the %[1]s index declares is %[2]s\n",
	LCargoRustNone:            "- Of the %[2]d crates at a version Cargo.lock did not have before, %[1]d have no rust-version in the %[3]s index that could be read\n",
	LCargoRemovedLine:         "- %[1]s %[2]s is no longer used",
	LCargoRemovedWithLine:     "- %[1]s %[2]s is no longer used (with %[3]s)",
	LCargoPkgWithLine:         "- %[1]s %[2]s → %[3]s (with %[4]s)",
	LCargoOthersNote:          "The crates that depend on the targets were moved, so the crates below them may have moved to the newest releases of their series.\n\n",
	LCargoMove:                "%[1]s %[2]s → %[3]s",
	LCargoTargetRemoved:       "- %[1]s: %[2]s is no longer used\n",
	LCargoTargetRemained:      "- %[1]s: stays at %[2]s (not fixed)\n",
	LCargoCheckedMoved:        "  - Every target is at its release\n",
	LCargoCheckedListed:       "  - Each target is listed below with what became of it: the version it was taken to, no longer used, or still there\n",
	LCargoChainIntro:          "These crates the workspace uses directly were updated within the requirements of %s so that Cargo could choose the versions above. The crates they bring in may have moved to the newest releases of their series.\n\n",
	LCargoChainLine:           "- %[1]s: %[2]s to %[3]s\n",
	LCargoPlannedRemaining:    "\nCrates fixed only in other series that this pull request does not count among its fixes (the reason is in parentheses):\n\n",
	RegistryRubyGems:          "rubygems.org",
	LBundlerBuildCheck:        "- Before merging, run a CI job that installs from Gemfile.lock as it is\n  - Set `BUNDLE_FROZEN=true` before the first Bundler start, so that Bundler stops when Gemfile.lock would have to change\n  - After `bundle install`, check that the lockfile the same Bundler uses (in Bundler 4.0.24, `Bundler.definition.lockfile`) is the Gemfile.lock of this pull request: `BUNDLE_GEMFILE` or a setting in the Gemfile can select another one\n  - Check that Gemfile.lock is unchanged\n  - For example:\n\n%s",
	LBundlerHead:              "\n**Bundler update**\n\n",
	LBundlerRan:               "- Only Bundler was run, in a work container\n  - The Gemfile of the project was not sent; a Gemfile written from Gemfile.lock was used\n  - No gem was installed, and no code of the project or of a gem was run\n",
	LBundlerChecked:           "- KestreLynx checked what came back\n  - Only Gemfile.lock changed\n  - The PLATFORMS, DEPENDENCIES, RUBY VERSION and BUNDLED WITH sections are as they were\n  - Every gem at a version Gemfile.lock did not have before is a release the %[1]s index lists, with the dependencies the index gives\n  - Every dependency Gemfile.lock lists for its platforms is met, and no gem went to a lower version\n",
	LBundlerRuby:              "  - The Ruby version of the project, %[1]s, meets what each of those releases requires\n",
	LBundlerCooldown:          "  - Each of those releases is at least %[1]d days old, the cooldown the Gemfile sets\n",
	LBundlerRubyGemsMax:       "- The highest RubyGems requirement of those releases is %[1]s; the environment that installs them has to meet it\n",
	LBundlerTargetsTitle:      "Gems the update was asked to move",
	LBundlerTarget:            "- %[1]s: %[2]s to %[3]s\n",
	LBundlerOthersTitle:       "Other gems whose version changed, or that were added or removed",
	LBundlerChanged:           "- %[1]s: %[2]s to %[3]s\n",
	LBundlerAdded:             "- %[1]s: added at %[2]s\n",
	LBundlerRemoved:           "- %[1]s: %[2]s removed\n",
	LBundlerRubySideTitle:     "Gems also bundled with Ruby",
	LBundlerRubySideIntro:     "The image has a copy of these gems that Ruby itself bundles. This pull request does not change it, so its findings stay.\n\n",
	LBundlerRubySideLine:      "- %[1]s: %[2]s\n",
	LBundlerPlannedRemaining:  "\nGems this pull request does not update, because no version that fixes them was chosen (the reason is in parentheses):\n\n",
	LBundlerPlannedLine:       "- %[1]s (%[2]s)\n",
	RegistryPackagist:         "Packagist",
	LComposerBuildCheck:       "- Before merging, run a CI job that checks composer.lock\n  - `composer validate --no-check-publish` checks that composer.lock matches composer.json\n  - `composer install` installs from composer.lock\n  - `composer check-platform-reqs`, run in the image that actually runs the project, checks that its PHP version and extensions meet the requirements; add `--no-dev` for a production image\n  - When composer.lock has `platform-overrides`, `composer install` judges the PHP version by it and not by the PHP it runs on, so it does not show whether that image meets the requirements\n  - For example:\n\n%s",
	LComposerScriptNote:       "# in the image that runs the project; add --no-dev for a production image",
	LComposerHead:             "\n**Composer update**\n\n",
	LComposerRan:              "- The dependencies were updated with Composer in a work container\n",
	LComposerVersion:          "  - Composer version: %[1]s\n",
	LComposerInputs:           "  - The composer.json it was given was written from the project's; the composer.lock was the one in the repository\n  - No package was installed, and no script or plugin of the project or of a package was run\n",
	LComposerPHP:              "- The update resolved for PHP %[1]s, which was taken from %[2]s\n",
	LComposerPHPConfig:        "`config.platform.php` of composer.json",
	LComposerPHPLock:          "`platform-overrides` of composer.lock",
	LComposerPHPImage:         "the `PHP_VERSION` of the running image",
	LComposerPHPImageNote:     "  - The update used it only to resolve; composer.lock gets no `platform-overrides`, as before\n",
	LComposerRepos:            "- composer.json has a `repositories` setting\n  - The update did not carry it over; the new versions were chosen from Packagist\n",
	LComposerChecked:          "- KestreLynx checked what came back\n  - Only composer.lock changed\n  - The entries of the packages whose version did not change are kept as they were\n  - Every package at a version composer.lock did not have before is a release %[1]s lists\n  - Every version brought in is a stable release with no vulnerability or malware mark of %[1]s against it\n  - Every version brought in meets the PHP version above and the Composer version that ran\n  - Every requirement between the packages of composer.lock that could be judged is met\n  - The update adds no requirement or conflict between the packages that could not be judged\n  - No conflict that could be judged applies\n  - No package went to a lower version\n",
	LComposerCooldown:         "  - Every version brought in is at least %[1]s old, the cooldown period composer.json sets\n",
	LComposerPluginAPI:        "- `plugin-api-version` of composer.lock changed from %[1]s to %[2]s, the version the Composer that ran writes\n",
	LComposerTargetsTitle:     "Packages the update was asked to move",
	LComposerTarget:           "- %[1]s: %[2]s to %[3]s\n",
	LComposerOthersTitle:      "Other packages whose version changed, or that were added or removed",
	LComposerChanged:          "- %[1]s: %[2]s to %[3]s\n",
	LComposerAdded:            "- %[1]s: added at %[2]s\n",
	LComposerRemoved:          "- %[1]s: %[2]s removed\n",
	LComposerExtTitle:         "PHP extensions and libraries newly required",
	LComposerExtIntro:         "Neither composer.json nor a package of composer.lock required these before. Whether the image that runs the project has them was not checked.\n\n",
	LComposerExtLine:          "- %[1]s\n",
	LComposerToolTitle:        "What the packages added or updated ask of Composer",
	LComposerToolIntro:        "Only the requirements that differ from those of the version a package replaces, and those of added packages, are listed. Check them against the Composer your environment uses.\n\n",
	LComposerToolLine:         "- %[1]s %[2]s: %[3]s %[4]s\n",
	LComposerSeveralTitle:     "The same version in other places",
	LComposerSeveralIntro:     "The image has the same version of these packages in more than one `installed.json`. This pull request changes composer.lock only, so which copy it fixes is not known.\n\n",
	LComposerSeveralLine:      "- %[1]s: %[2]s\n",
	LComposerPlannedRemaining: "\nPackages whose vulnerabilities this pull request is not shown to clear (the reason is in parentheses):\n\n",
	LComposerPlannedLine:      "- %[1]s (%[2]s)\n",
	LComposerSourceLock:       "- Full composer.lock in the repository: %s\n- Full composer.lock of this pull request: %s\n",
	LComposerSourceScanned:    "- Files given to Trivy: a lockfile written from composer.lock that holds only the names and versions of its packages (packages at a branch or another development version are left out of it)\n  - Before: %s\n  - After: %s\n",
	RelDirect:                 "direct dependency",
	RelTransitive:             "transitive dependency",
	RelMixed:                  "direct and transitive dependency",
	RelUnknown:                "relation not known",

	PHeadWhat:       "What this changes",
	PHeadVulns:      "Vulnerabilities",
	PHeadScan:       "Scan",
	PFile:           "- File: %[1]s (branch %[2]s at %[3]s)\n",
	PChange:         "- %[1]s: %[2]s → %[3]s\n",
	PCandidate:      "- Candidate: %[1]s (%[2]s)\n",
	PAdded:          "Adds these instructions:\n\n",
	PPackage:        "- %[1]s: %[2]s → %[3]s\n",
	PPackageRemoved: "- %[1]s: %[2]s → removed\n",
	PResolved:       "Resolved by this change (%d):\n\n",
	PRemaining:      "\nRemaining after this change (%d):\n\n",
	PObserved:       "\nThe packages this change removes were not seen in use during at least %d days of observation.\n",
}

var jaPRText = prText{
	HeadWhat:              "概要",
	HeadChange:            "変更内容",
	HeadVerification:      "確認したこと",
	HeadVulnTargets:       "この更新が対象とする脆弱性",
	HeadManifestEdits:     "manifest の編集",
	HeadChain:             "あわせて更新したパッケージ",
	LChainIntro:           "上のパッケージの古い版を要求していたため、%s の範囲内で更新しました。\n\n",
	LChainLine:            "- %[1]s: %[2]s から %[3]s へ（%[4]s %[5]s を要求していた）\n",
	LChainViaLine:         "- %[1]s: %[2]s から %[3]s へ（これが使う %[6]s が %[4]s %[5]s を要求していた）\n",
	LSourceBasisPositions: "- 2 つのスキャンの所見を次のとおり比べました\n  - パッケージ・版・脆弱性 ID\n  - 脆弱性のある版を指す lockfile のエントリ数と依存の数\n  - 脆弱性のあるエントリを指す依存のうち更新前になかったもの (更新前と位置ごとに照合)\n",
	LChainCarried:         "- 更新で版が変わった位置に、同じ脆弱性が %[1]d 件残っています\n  - 例: %[3]s %[4]s から %[5]s の %[2]s\n  - この更新では直りません\n",
	LSourceBasis:          "- 2 つのスキャンの所見を次のとおり比べました\n  - パッケージ・版・脆弱性 ID\n  - 脆弱性のある版を指す lockfile のエントリ数と依存の数\n",

	ListSep:      "、",
	ListMore:     "、ほか %d 件",
	LineMore:     "- ほか %d 件\n",
	LineMoreFor:  "- %[2]s について、ほか %[1]d 件\n",
	LineMorePkgs: "- ほか %d 個のパッケージ\n",
	None:         "- なし\n",
	NoFiles:      "ファイルなし",
	CutNote:      "\n_長さの上限に収めるため、この説明の残りを省略しました。_\n",

	TitleResolved:            "解消",
	TitleRemaining:           "残存",
	TitleIntroduced:          "新規",
	TitleRemainingTargeted:   "対象の所見のうち残存",
	TitleOtherRemaining:      "候補のベースイメージに残るその他の所見",
	TitleOtherResolvedImage:  "候補のイメージで検出されなくなるその他の所見",
	TitleOtherRemainingImage: "候補のイメージに残るその他の所見",
	ListTitle:                "\n**%[1]s (%[2]d)**\n\n",
	VulnLine:                 "- %[2]s の %[1]s (%[3]s、%[4]s)",
	VulnSeverity:             "、重大度 %s",
	VulnKEV:                  "、CISA KEV カタログに掲載",
	VulnPriority:             "、優先度 %s",
	VulnLineLang:             "- %[2]s の %[1]s",
	SourceVulnLine:           "- %[2]s %[3]s の %[1]s",
	SourceFixed:              "、修正版 %s",

	VerRecord:        "- 確認の記録\n  - 計画の生成時刻: %[1]s\n  - 変更前のスキャン: %[2]s\n  - 候補のスキャン: %[3]s\n",
	ScanTrivy:        "- Trivy: %s\n",
	DBBuilt:          "- 脆弱性データベースの作成時刻: %s\n",
	SeverityLine:     "- 重大度の範囲: %s\n",
	ScopeLine:        "- 対象範囲: %s\n",
	TagDigest:        "  - タグの digest: %s\n",
	PlatformManifest: "  - プラットフォームの manifest: %s\n",
	ConfigDigest:     "  - config digest: %s\n",
	PlatformLine:     "  - プラットフォーム: %s\n",
	Locations:        "- 場所: %s\n",
	DigestNote:       "  - 稼働中の digest はコンテナランタイムから得たもので、イメージの config digest か、index または manifest の digest かは確認していません。\n",

	CWhat:       "KestreLynx は、%[3]s の %[2]s にある %[1]d 件の Compose サービスについて、新しいイメージタグを提案します。\n\n",
	CRunning:    "- 稼働中のイメージ: %s\n",
	CServices:   "- 編集したサービス: %s\n",
	CWorkloads:  "- これらを実行しているワークロード: %s\n",
	CAlso:       "- 同じイメージを実行していますが編集していないもの (Compose の対応付けなし): %s\n",
	CChange:     "- %[1]s: %[2]s から %[3]s へ\n",
	CVerRunning: "- 稼働中: %s\n",
	CCandidate:  "- 候補: %s\n",
	CScanned:    "両方のイメージを次の条件でスキャンしました。",
	CTargets:    "- この更新が対象とする所見 (稼働中のイメージの修正可能な所見)\n  - 解消: %[1]d 件\n  - 残存: %[2]d 件\n",
	COther:      "- 稼働中のイメージのその他の所見 (この更新の対象外。修正版の報告がないものなど)\n  - 候補のイメージで検出されなくなるもの: %[1]d 件\n  - 候補のイメージに残るもの: %[2]d 件\n- 候補のイメージで新たに入る所見: %[3]d 件\n",

	DWhat:               "KestreLynx は、%[2]s の %[1]s にあるベースイメージについて、新しいタグを提案します。\n\n",
	DBaseNow:            "- 現在のベースイメージ: %s\n",
	DEdited:             "- 編集した箇所: ステージ %[1]d の FROM (%[2]d 行目)\n",
	DWorkloads:          "- このイメージから作られるワークロード: %s\n",
	SourceNote:          "- `container/` のワークロードとこのリポジトリとの対応は、設定の対応付けによるもので、KestreLynx は確かめていない\n",
	SourceNoteAutomatic: "- `container/` のワークロードとこのリポジトリとの対応は、このリポジトリの workflow が push するイメージの名前から KestreLynx が決めた\n",
	DChange:             "- %[1]d 行目の FROM: %[2]s から %[3]s へ\n",
	DRunning:            "- 稼働中のイメージ: %s\n",
	DCurrentBase:        "- 現在のベースイメージ: %s\n",
	DCandidateBase:      "- 候補のベースイメージ: %s\n",
	DVerRec:             "- 確認の記録\n  - 計画の生成時刻: %[1]s\n  - 現在のベースのスキャン: %[2]s\n  - 候補のベースのスキャン: %[3]s\n",
	DTargets:            "- ベースイメージにある修正可能な所見\n  - 解消: %[1]d 件\n  - 残存: %[2]d 件\n",
	DOther:              "- 比較した両ベースイメージのその他の所見\n  - 候補のベースイメージに残るもの: %[1]d 件\n  - 候補のベースイメージで新たに入るもの: %[2]d 件\n",
	DScanned:            "両方のベースイメージを次の条件でスキャンしました。",

	HeadPremises:     "この変更の前提",
	HeadDeploy:       "マージ後",
	KWhat:            "KestreLynx は、%[3]s の %[2]s にある %[1]d 個のコンテナについて、新しいイメージのタグを提案します。\n\n",
	KRunning:         "- 稼働中のイメージ: %s\n",
	KDeclared:        "- Pod の spec が指すイメージ: %s\n",
	KContainers:      "- 編集するコンテナ: %s\n",
	KAlso:            "- 同じイメージで稼働しているが編集しないもの(マニフェストの対応付けがない): %s\n",
	KPremiseSource:   "- このファイルがクラスタへの配備元であり、イメージの最終的な値がここにあるものとして扱います。別のファイル、Helm の values、GitOps ツールの設定がこの値を上書きしている場合があります。KestreLynx はこれを確認していません。\n",
	KPremiseOwner:    "- 他のツールがこのイメージのタグを管理していないものとして扱います。確認したのは、編集する行の Flux image automation の目印と、同じディレクトリの Argo CD Image Updater の書き戻しファイルだけです。\n",
	KCronJob:         "- すでにある Job には反映されません。CronJob の変更は、適用後に開始される Job から効き、既存の Job の Pod テンプレートは変更できません。\n",
	KReflect:         "- このプルリクエストをマージすると、変更がそのまま配備される場合があります。KestreLynx の外のツール(Argo CD、Flux、CI)が、マージされた変更を自動で反映できるためです。KestreLynx は配備を行わず、そのようなツールがあるかどうかも分かりません。マージ前に変更を確認してください。\n",
	KChainsIntro:     "- ワークロードで検出した管理ツール(オブジェクトの目印から読んだもので、検証済みの事実ではありません):\n",
	KChainLine:       "  - %[1]s: %[2]s\n",
	KNoChains:        "- これらのワークロードでは管理ツールを検出できませんでした。ないことを意味しません。Argo CD のラベルによる追跡は読まず、Job と Pod は目印を調べていません。\n",
	KUnchanged:       "\n同じ Pod テンプレートで同じイメージを使うが、変更しないコンテナ(現在のタグのまま残ります): %s\n",
	KUnconfirmed:     "- 未確認: マージ後にロールアウトされたか、稼働中のイメージから所見が消えたか。\n",
	KOwnerNative:     "%[1]s %[2]s",
	KOwnerHelm:       "Helm リリース %[1]s(%[2]s)",
	KOwnerArgo:       "Argo CD アプリケーション %s",
	KOwnerFluxKust:   "Flux Kustomization %[1]s(%[2]s)",
	KOwnerFluxHelm:   "Flux HelmRelease %[1]s(%[2]s)",
	KChainSep:        " -> ",
	KustWhat:         "KestreLynx は、%[3]s の %[2]s にある Kustomize の images の項目 %[1]s について、新しいタグを提案します。この項目は %[4]d 個のコンテナのイメージを決めます。\n\n",
	KustContainers:   "- 編集が作用するものとして宣言されたコンテナ(設定に列挙されたもの): %s\n",
	KustViaInit:      "- そのうち通常の init container(Pod の status と、同じ Pod の同じイメージを動かしたコンテナのスキャンで確認): %s\n",
	KustPremiseEntry: "- この項目が、列挙したコンテナだけに作用するものとして扱います。kustomization は描画しません。確認したのは、稼働中のイメージが項目の結果と一致すること、そして列挙にないコンテナ(同じ namespace、または同じ Helm リリース・Flux Kustomization のもの、または同じ Pod テンプレートのもの)が同じイメージを宣言していないことだけです。\n",
	KustPremiseSet:   "- 列挙したコンテナが作用先のすべてであるものとして扱います。コンテナ単位で確認したのは、設定に挙げたものだけです。\n",
	HelmWhat:         "KestreLynx は、%[3]s の Helm の values ファイル %[2]s のキー %[1]s について、新しいイメージのタグを提案します。このキーは %[4]d 個のコンテナのイメージを決めます。\n\n",
	HelmPremiseKey:   "- このキーが、イメージの最終的な値を持つものとして扱います。チャートは描画しません。他の values ファイル、CI の `--set`、Argo CD の設定(parameters、valuesObject、valuesFrom)が上書きしていないこと、他のツールがタグを管理していないことは確認していません。確認したのは、このファイルの値が稼働中のイメージと一致すること、列挙にないコンテナ(同じ namespace、または同じ Helm リリース・Flux Kustomization のもの、または同じ Pod テンプレートのもの)が同じイメージを宣言していないこと、Flux image automation の目印と Argo CD Image Updater の書き戻しファイルがないことだけです。\n",
	HelmFluxRelease:  "- 次のワークロードで Flux HelmRelease の管理マーカーを検出しました(オブジェクトの目印から読んだもので、検証済みの事実ではありません): %s。HelmRelease の `spec.values` はここでは読まず、このファイルより優先されることがあります。\n",
	HelmQuoted:       "- 新しいタグは、元のタグにはなかった二重引用符で囲んで書きます。囲まないと文字列として読まれないためです(Helm は YAML 1.1 で読み、`1.10` は数値、`on` は真偽値になります)。\n",
	HelmNoRelease:    "- これらのワークロードでは Helm リリースも Flux HelmRelease も検出できなかったため、この values ファイルが配備に使われるかは分かりません。\n",

	LWhat:                     "KestreLynx は、%[4]s の %[3]s にある %[1]d 件のパッケージ%[2]sを %[5]s で更新することを提案します。\n\n",
	LDir:                      "- 依存関係のディレクトリ: %s\n",
	LManager:                  "- パッケージマネージャー: %s\n",
	LWorkloads:                "- これらのパッケージを実行しているワークロード: %s\n",
	LFiles:                    "- 変更したファイル: %s\n",
	LEntryOne:                 "エントリ",
	LEntryMany:                "エントリ",
	LMajorPkgs:                "**%d 件のパッケージが別のメジャーバージョンに上がります (0.x では別のマイナーバージョン)。アプリケーションの変更が必要になることがあるため、最初に確認してください。**\n",
	LMajorEdits:               "**%d 件の manifest の編集で、新しいメジャーバージョンを許可し、それまで許可していたメジャーバージョンを許可しなくなります。下の「manifest の編集」を参照してください。**\n",
	LChangeIntro:              "更新前の稼働中の版から更新後の版へ、プロジェクトがそのパッケージをどう要求しているかとあわせて示します。\n\n",
	LPkgLine:                  "- %[1]s: %[2]s から %[3]s へ (%[4]s)",
	LMajor:                    " — **メジャーバージョンの変更**",
	LOtherVersions:            "\nこの PR で上げない、同じ名前のほかの版です。どれも Cargo.lock にそのまま残ります (括弧内は理由)。\n\n",
	LOtherVersionLine:         "- %[1]s: %[2]s (%[3]s)\n",
	LEditsIntro:               "これらの直接依存のバージョン指定は修正済みの版を許可していなかったため、lockfile の更新前に編集しました。\n\n",
	LEditsMajor:               "**以下の %d 件の編集は、新しいメジャーバージョン (0.x では新しいマイナーバージョン) を許可し、それまで許可していたメジャーバージョン (0.x ではマイナーバージョン) を許可しなくなります。アプリケーションの変更が必要になることがあるため、最初に確認してください。**\n\n",
	LEditLine:                 "- %[1]s、%[2]s、%[3]s: %[4]s から %[5]s へ",
	LEnvRuntime:               "- 実行環境: %[1]s %[2]s\n  - 公式イメージ: %[3]s\n",
	LEnvBasisFile:             "選んだ版: %s が指す主要な版",
	LEnvBasisRange:            "選んだ版: %s を満たす対応イメージの中で最小の主要な版",
	LEnvBasisDefault:          "選んだ版: Node.js の版の宣言がないため、対応イメージの中で長期サポート(LTS)中の最新の主要な版",
	LEnvExcludedEOL:           "Node.js %[1]s は %[2]s にサポート終了のため使わない",
	LEnvExcludedEngines:       "%[2]s %[3]s が Node.js %[4]s を要求するため Node.js %[1]s は使わない",
	LEnvExcludedDecl:          "宣言が許さないため Node.js %s は使わない",
	LEnvFloor:                 "- 更新で追加・変更したパッケージは、engines.node が宣言の許す最小の Node.js %s を許すことを確認した\n",
	LEnvPyBasisFile:           "選んだ版: %s が指す小版",
	LEnvPyBasisRange:          "選んだ版: %s を満たす対応イメージの中で最小の小版",
	LEnvPyExcludedEOL:         "Python %[1]s は %[2]s にサポート終了のため使わない",
	LEnvPyExcludedDecl:        "宣言がそのイメージの Python を許さないため Python %s は使わない",
	LEnvPip:                   "- pip: %s (そのイメージに入っているもの)\n",
	LEnvTool:                  "- パッケージマネージャー: %[1]s %[2]s\n  - 選んだ版: %[3]s\n  - アーカイブの sha256: %[4]s\n",
	LEnvToolDefault:           "プロジェクトの指定がないときにこのビルドが選ぶ版",
	LEnvToolSource:            "根拠 %s",
	LEnvToolDeclared:          "プロジェクトが正確に指定している版",
	LEnvToolInRange:           "プロジェクトが指定する範囲を満たす、このビルドの既定の版",
	LFollowedTitle:            "更新に伴って依存先が新しい版に寄ったエントリ",
	LFollowedLine:             "- %s\n",
	LFollowedMove:             "  - %[1]s を %[2]s から %[3]s へ\n",
	LDeprecatedGained:         "- %s に非推奨の注記が付きました。npm で作者が非推奨にしたためで、今回の更新とは関係ありません\n",
	LDeprecatedChanged:        "- %s の非推奨の注記が変わりました。npm で作者が変更したためで、今回の更新とは関係ありません\n",
	LDeprecatedPresent:        "- %s は npm で非推奨になっています。更新後の版の注記で、npm の値と一致しています\n",
	LDeprecatedLost:           "- %s の非推奨の注記が外れました。npm で作者が解除したためで、今回の更新とは関係ありません\n",
	LEnvNone:                  "- 実行した版: 記録なし (記録を残す前に作られた更新です)\n",
	LOps:                      "**実行した操作**\n\n",
	LNoOps:                    "- 記録なし\n",
	LStep:                     "- %[1]s\n  - 終了コード: %[2]d\n",
	LScratch:                  "  - 作業用コピーで実行し、結果は比較だけに使いました\n",
	LEntries:                  "\n**lockfile のエントリ**\n\n- 追加: %[1]d 件\n- 変更: %[2]d 件\n- 削除: %[3]d 件\n",
	LTruncated:                "- 一覧は途中で切ってあります\n",
	LTitleChanged:             "変更",
	LTitleAdded:               "追加",
	LTitleRemoved:             "削除",
	LLookup:                   "更新で追加または変更した版はすべて %[1]sに照会し、lockfile が指す配布物と照合しました。\n",
	LNote:                     "\n- 実行時のメモ: %s\n",
	LSourceHead:               "\n**依存関係ファイルの更新前後のスキャン (Trivy、ファイルシステムモード)**\n\n",
	LBefore:                   "- 更新前: %s\n",
	LAfter:                    "- 更新後: %s\n",
	LSourceCounts:             "- ファイルの全パッケージの所見 (更新したパッケージに限らない)\n  - 解消: %[1]d 件\n  - 残存: %[2]d 件\n  - 新規: %[3]d 件\n",
	LListCut:                  "- 以下の一覧は途中で切ってあります\n",
	LBothScans:                "\n両方のスキャンを次の条件で実行しました。\n\n- Trivy: %s\n",
	LDBBuilt:                  "- 脆弱性データベースの作成時刻: %s\n",
	LScanTail:                 "- 重大度の範囲: %s\n- 設定: 両方のスキャンで同じ\n\nリポジトリ自身の Trivy 設定、ignore ファイル、VEX ドキュメントは読んでいません。\n",
	LInstallCheck:             "- マージ前に CI で lockfile からのインストールを実行してください\n  - 例: %s\n",
	RegistryNpm:               "npm レジストリ",
	RegistryPyPI:              "PyPI",
	RegistryGo:                "Go module proxy (proxy.golang.org)",
	RegistryGoSum:             "Go の checksum database (sum.golang.org)",
	LGoBuildCheck:             "- マージ前に、CI で go.mod をそのまま使うビルドとテストを実行してください\n  - 例: %s\n  - その前に go get・go mod tidy・-mod=mod のビルドは実行しないでください\n  - 上の確認は、go.mod に必要なモジュールが足りなければビルドが止まるという、go コマンドの既定の動きを前提にしています\n",
	LEnvGoBasis:               "選んだ版: go.mod の go・toolchain の行と、対象の新しい版の go の行のうち最も高い版以上で、サポート中の Go の最小の版",
	LGoHead:                   "\n**Go モジュールの更新**\n\n",
	LGoLine:                   "- go.mod の go の行が %[1]s から %[2]s に上がります\n  - 更新後の版の go.mod が宣言する最も高い go の行に合わせています\n  - 稼働中のバイナリをビルドした Go %[3]s 以下に収まっています\n  - go の行が上がると、言語の機能や既定の動き (GODEBUG の既定値) が変わることがあります\n  - ビルドが通ることは確かめていません\n",
	LGoLineForm:               "- go.mod の go の行の書き方が %[1]s から %[2]s に変わります (同じ Go の版)\n",
	LGoToolchain:              "- go.mod の toolchain の行が %[1]s から %[2]s に変わります\n",
	LGoNoToolchain:            "なし",
	LGoProxyChecked:           "- 対象の版を %sで確かめました\n  - 公開されていること\n  - 正規の表記であること\n  - 撤回されていないこと\n- 更新後の各版の go.mod もそこから取得しました\n  - 対象のほかに動いたモジュールは、すべてそれらの go.mod がその版で要求しているものです\n",
	LGoSumChecked:             "- go.sum は %sと照合しました\n  - 更新で追加・変更したすべての行\n  - 更新後の版ごとの 2 つのハッシュ (モジュールと go.mod)\n",
	LGoScanned:                "- 下のスキャンの対象は、go.mod に書かれた版です\n  - go コマンドの既定の -mod=readonly のビルドはこの版だけを使います\n  - 必要なモジュールが go.mod にない、または書かれた版が必要な版より低い場合、そのビルドは止まります\n",
	LGoCollateralTitle:        "対象の新しい版が要求するため、あわせて上がったモジュール",
	LGoRaised:                 "- %[1]s: %[2]s から %[3]s へ\n",
	LGoAdded:                  "- %[1]s: %[2]s を追加\n",
	LGoSumAddedTitle:          "更新後の版について checksum database から補った go.sum の行",
	RegistryMaven:             "Maven Central",
	LMavenBuildCheck:          "- マージ前に、Maven が解決する依存を確かめ、ビルドを実行してください\n  - 例: %s\n  - 上の確認は、Maven ではなく Trivy による pom ファイルの解決で行いました\n",
	LMavenHead:                "\n**Maven の更新**\n\n",
	LMavenEditVersion:         "- %[1]s: %[2]s の版を %[3]s から %[4]s に変えます\n",
	LMavenEditProperty:        "- %[1]s: プロパティ %[2]s を %[3]s から %[4]s に変えます (%[5]s の版を決めています)\n",
	LMavenEditOverride:        "- %[1]s: 親の pom のプロパティ %[2]s を、%[3]s の代わりに %[4]s で上書きします (%[5]s の版を決めています)\n",
	LMavenEditPin:             "- %[1]s: dependencyManagement で %[2]s を %[4]s に固定します\n",
	LMavenResolvedBy:          "- 版は %s で確かめました\n- 更新前後の pom ファイルは、Trivy が Maven Central から解決してスキャンしました\n  - Trivy が解決を再現できない書き方 (profile、ほかのリポジトリ、版の範囲、relocation など) があれば、更新を止めています\n",
	LMavenOverrideNote:        "- 親のプロパティの上書きと dependencyManagement の固定は、消すまで残ります\n  - 修正を含む版に親 (Spring Boot など) を上げるときに外してください\n  - 外さないと、この版に固定されたままになります\n",
	LMavenMovesTitle:          "あわせて解決後の版が変わったパッケージ",
	LMavenMove:                "- %[1]s: %[2]s から %[3]s へ\n",
	LMavenMoveNone:            "なし",
	LMavenNoTool:              "- パッケージマネージャーは実行していません。KestreLynx が pom ファイルを直接書き換えました (内容は下記のとおり)\n",
	LGradleBuildCheck:         "- マージ前に、CI で依存の一覧の表示と、gradle.lockfile をそのまま使うビルドとテストを実行してください\n  - 例: %s\n  - その前に --write-locks や --update-locks は実行しないでください\n  - 実行すると、上で確認した gradle.lockfile が置き換わります\n",
	LGradleHead:               "\n**Gradle の更新**\n\n",
	LGradleEditCatalogVersion: "- %[1]s: カタログの版 %[2]s を %[3]s から %[4]s に変えます (%[5]s の版を決めています)\n",
	LGradleEditCatalogLibrary: "- %[1]s: ライブラリ %[2]s の版を %[3]s から %[4]s に変えます\n",
	LGradleEditDeclaration:    "- %[1]s: %[2]s の版を %[3]s から %[4]s に変えます\n",
	LGradleEditProperty:       "- %[1]s: プロパティ %[2]s を %[3]s から %[4]s に変えます (%[5]s の版を決めています)\n",
	LGradleEditOverride:       "- %[1]s: Spring Boot の BOM のプロパティ %[2]s を、%[3]s の代わりに %[4]s で上書きします (%[5]s の版を決めています)\n",
	LGradleEditConstraint:     "- %[1]s: 末尾に、%[2]s を %[4]s 以上にする constraints を追加します\n",
	LGradleChecked:            "- gradle.lockfile は、上のとおり書き換えたファイルから、作業用コンテナの Gradle %[1]s で作り直しました\n- 返ってきた結果を KestreLynx が次のとおり検査しました\n  - 変わったのは gradle.lockfile だけ\n  - エントリの削除はなし\n  - lock する構成は同じ\n  - 対象はすべての構成で目標の版\n  - 追加または変更された版にはすべて %[2]s に pom がある\n",
	LGradleOverrideNote:       "- プロジェクトに設定した Spring Boot の BOM のプロパティは、消すまで残ります\n  - 修正を含む版に Spring Boot のプラグインを上げるときに上書きを外してください\n  - 外さないと、この版のままになります\n",
	LGradleConstraintNote:     "- constraints は消すまで残ります\n  - そのパッケージを持ち込む依存が、修正版を要求する版に上がったら外してください\n",
	LGradleMovesTitle:         "あわせて lock された版が変わった、または追加されたパッケージ",
	LGradleMove:               "- %[1]s: %[2]s から %[3]s へ\n",
	LGradleMoveNone:           "lock なし",
	LGradleCompanionsTitle:    "同じ値で版が決まるパッケージ (Maven Central で確認済み)",
	LGradleCompanion:          "- %[1]s を %[2]s に: %[3]s\n",
	RegistryCrates:            "crates.io",
	LCargoBuildCheck:          "- マージ前に、CI で Cargo.lock をそのまま使うビルドとテストを実行してください\n  - 例: %s\n  - --locked を付けると、Cargo.lock の変更が必要になった時点で cargo が止まります\n",
	LCargoHead:                "\n**Cargo の更新**\n\n",
	LCargoRan:                 "- 作業用コンテナで実行したのは cargo update だけです\n  - ビルドはしていません\n  - ソースファイルは渡していません\n  - ビルド対象は空のファイルにして渡しました\n",
	LCargoChecked:             "- 返ってきた結果を KestreLynx が次のとおり検査しました\n  - 変わったのは Cargo.lock だけ\n  - Cargo.toml は渡したまま\n  - ワークスペースのパッケージは同じ\n%[2]s  - 更新前の Cargo.lock になかった版の crate はすべて、%[1]s の索引にある版で、yank されておらず、チェックサムが Cargo.lock のものと一致する\n",
	LCargoLockVersion:         "- Cargo.lock の形式の版を %[1]s から %[2]s に変えます\n",
	LCargoTargetsTitle:        "更新の対象にした crate",
	LCargoTarget:              "- %[1]s: %[2]s から %[3]s へ\n",
	LCargoOthersTitle:         "あわせて版が変わった、追加された、または削除された crate",
	LCargoChanged:             "- %[1]s: %[2]s から %[3]s へ\n",
	LCargoAdded:               "- %[1]s: %[2]s で追加\n",
	LCargoRemoved:             "- %[1]s: %[2]s を削除\n",
	LCargoRustMax:             "- 更新前の Cargo.lock になかった版の crate について、%[1]s の索引が示す rust-version のうち最も高いのは %[2]s です\n",
	LCargoRustNone:            "- 更新前の Cargo.lock になかった版の crate %[2]d 個のうち、%[3]s の索引に読み取れる rust-version がないのは %[1]d 個です\n",
	LCargoRemovedLine:         "- %[1]s %[2]s を使わなくなる",
	LCargoRemovedWithLine:     "- %[1]s %[2]s を使わなくなる（%[3]s も更新）",
	LCargoPkgWithLine:         "- %[1]s %[2]s → %[3]s（%[4]s も更新）",
	LCargoOthersNote:          "依存元を動かしたことで、その下の crate が系の最新の版まで動くことがあります。\n\n",
	LCargoMove:                "%[1]s %[2]s → %[3]s",
	LCargoTargetRemoved:       "- %[1]s: %[2]s を使わなくなる\n",
	LCargoTargetRemained:      "- %[1]s: %[2]s のまま（直らなかった）\n",
	LCargoCheckedMoved:        "  - 対象はすべて目標の版\n",
	LCargoCheckedListed:       "  - 対象ごとに、採用した版・使わなくなった・残った、のどれかを下に列挙\n",
	LCargoChainIntro:          "上のパッケージの版を Cargo が選べるように、ワークスペースが直接使うこれらの crate を %s の要求の範囲内で更新しました。その下の crate も、系の最新の版まで動くことがあります。\n\n",
	LCargoChainLine:           "- %[1]s: %[2]s から %[3]s へ\n",
	LCargoPlannedRemaining:    "\nこの PR の修正対象には数えていない、他の系の版で直る crate です (括弧内は理由)。\n\n",
	RegistryRubyGems:          "rubygems.org",
	LBundlerBuildCheck:        "- マージ前に、CI で Gemfile.lock をそのまま使うインストールを実行してください\n  - Bundler を最初に起動する前に `BUNDLE_FROZEN=true` を設定すると、Gemfile.lock の変更が必要になった時点で Bundler が止まります\n  - `bundle install` の後に、同じ Bundler が使う lockfile(Bundler 4.0.24 では `Bundler.definition.lockfile`)がこの PR の Gemfile.lock であることを確かめてください。`BUNDLE_GEMFILE` や Gemfile の設定で別の lockfile が選ばれることがあります\n  - Gemfile.lock が変わっていないことを確かめてください\n  - 例:\n\n%s",
	LBundlerHead:              "\n**Bundler の更新**\n\n",
	LBundlerRan:               "- 作業用コンテナで実行したのは Bundler だけです\n  - プロジェクトの Gemfile は渡さず、Gemfile.lock から作った Gemfile を使いました\n  - gem のインストールはしておらず、プロジェクトや gem のコードも実行していません\n",
	LBundlerChecked:           "- 返ってきた結果を KestreLynx が次のとおり検査しました\n  - 変わったのは Gemfile.lock だけ\n  - PLATFORMS・DEPENDENCIES・RUBY VERSION・BUNDLED WITH の節は元のまま\n  - 更新前の Gemfile.lock になかった版の gem はすべて、%[1]s の索引にある版で、依存は索引のものと一致する\n  - Gemfile.lock が platform ごとに載せているすべての依存が満たされ、版が下がった gem はない\n",
	LBundlerRuby:              "  - プロジェクトの Ruby の版 %[1]s は、それらの版の要求を満たす\n",
	LBundlerCooldown:          "  - それらの版はすべて、Gemfile の cooldown の %[1]d 日以上前に公開されたもの\n",
	LBundlerRubyGemsMax:       "- それらの版の RubyGems の要求のうち最も高いのは %[1]s です。インストールする環境はそれを満たす必要があります\n",
	LBundlerTargetsTitle:      "更新の対象にした gem",
	LBundlerTarget:            "- %[1]s: %[2]s から %[3]s へ\n",
	LBundlerOthersTitle:       "あわせて版が変わった、追加された、または削除された gem",
	LBundlerChanged:           "- %[1]s: %[2]s から %[3]s へ\n",
	LBundlerAdded:             "- %[1]s: %[2]s で追加\n",
	LBundlerRemoved:           "- %[1]s: %[2]s を削除\n",
	LBundlerRubySideTitle:     "Ruby 本体にも同梱されている gem",
	LBundlerRubySideIntro:     "イメージには、Ruby 本体が同梱するこれらの gem の写しもあります。この PR はそれを変えないので、その所見は残ります。\n\n",
	LBundlerRubySideLine:      "- %[1]s: %[2]s\n",
	LBundlerPlannedRemaining:  "\nこの PR で更新しない gem です。修正する版を選べませんでした (括弧内は理由)。\n\n",
	LBundlerPlannedLine:       "- %[1]s (%[2]s)\n",
	RegistryPackagist:         "Packagist",
	LComposerBuildCheck:       "- マージ前に、CI で composer.lock を確かめるジョブを実行してください\n  - `composer validate --no-check-publish` で、composer.lock が composer.json と合っていることを確かめられます\n  - `composer install` は composer.lock からインストールします\n  - `composer check-platform-reqs` を、プロジェクトを実際に動かすイメージで実行すると、その PHP の版と拡張が要求を満たすことを確かめられます。本番用のイメージには `--no-dev` を付けてください\n  - composer.lock に `platform-overrides` があると、`composer install` は PHP の版をそれで判定し、実行している PHP では判定しません。そのため、このイメージが要求を満たすかは `composer install` では分かりません\n  - 例:\n\n%s",
	LComposerScriptNote:       "# プロジェクトを動かすイメージで実行する。本番用イメージでは --no-dev を付ける",
	LComposerHead:             "\n**Composer の更新**\n\n",
	LComposerRan:              "- 作業用コンテナで Composer を使って依存を更新しました\n",
	LComposerVersion:          "  - Composer の版: %[1]s\n",
	LComposerInputs:           "  - 渡した composer.json はプロジェクトのものから作り直したもので、composer.lock はリポジトリのものです\n  - パッケージのインストールはしておらず、プロジェクトやパッケージのスクリプトとプラグインも実行していません\n",
	LComposerPHP:              "- 更新は PHP %[1]s で解決しました。この版は%[2]sから取りました\n",
	LComposerPHPConfig:        " composer.json の `config.platform.php` ",
	LComposerPHPLock:          " composer.lock の `platform-overrides` ",
	LComposerPHPImage:         "稼働イメージの `PHP_VERSION` ",
	LComposerPHPImageNote:     "  - 解決にだけ使ったので、composer.lock に `platform-overrides` は足していません (元のまま)\n",
	LComposerRepos:            "- composer.json に `repositories` の設定があります\n  - 更新はそれを引き継いでおらず、新しい版は Packagist から選びました\n",
	LComposerChecked:          "- 返ってきた結果を KestreLynx が次のとおり検査しました\n  - 変わったのは composer.lock だけ\n  - 版が変わらないパッケージのエントリは元のまま\n  - 更新前の composer.lock になかった版のパッケージはすべて、%[1]s にある版\n  - 入る版はすべて安定版で、%[1]s が脆弱性の報告やマルウェアの印を付けていない\n  - 入る版はすべて、上の PHP の版と、実行した Composer の版を満たす\n  - composer.lock のパッケージ間の要求のうち、判定できたものはすべて満たされている\n  - パッケージ間の要求と conflict で判定できないものは、更新で増えていない\n  - 判定できた conflict に当たるものはない\n  - 版が下がったパッケージはない\n",
	LComposerCooldown:         "  - 入る版はすべて、composer.json の cooldown の期間 (%[1]s) 以上前に公開されたもの\n",
	LComposerPluginAPI:        "- composer.lock の `plugin-api-version` を %[1]s から %[2]s に変えます (実行した Composer が書く版)\n",
	LComposerTargetsTitle:     "更新の対象にしたパッケージ",
	LComposerTarget:           "- %[1]s: %[2]s から %[3]s へ\n",
	LComposerOthersTitle:      "あわせて版が変わった、追加された、または削除されたパッケージ",
	LComposerChanged:          "- %[1]s: %[2]s から %[3]s へ\n",
	LComposerAdded:            "- %[1]s: %[2]s で追加\n",
	LComposerRemoved:          "- %[1]s: %[2]s を削除\n",
	LComposerExtTitle:         "新しく要求される PHP の拡張とライブラリ",
	LComposerExtIntro:         "更新前は、composer.json も composer.lock のパッケージも要求していなかったものです。プロジェクトを動かすイメージにあるかは確かめていません。\n\n",
	LComposerExtLine:          "- %[1]s\n",
	LComposerToolTitle:        "更新または追加されたパッケージが Composer に求めるもの",
	LComposerToolIntro:        "置き換える版の要求と違うものと、追加されたパッケージのものだけを載せています。使っている環境の Composer の版で確かめてください。\n\n",
	LComposerToolLine:         "- %[1]s %[2]s: %[3]s %[4]s\n",
	LComposerSeveralTitle:     "ほかの場所にある同じ版",
	LComposerSeveralIntro:     "イメージには、これらのパッケージの同じ版が複数の `installed.json` にあります。この PR は composer.lock だけを変えるので、どの写しを直すかは分かりません。\n\n",
	LComposerSeveralLine:      "- %[1]s: %[2]s\n",
	LComposerPlannedRemaining: "\nこの PR で脆弱性の解消を確認できなかったパッケージです (括弧内は理由)。\n\n",
	LComposerPlannedLine:      "- %[1]s (%[2]s)\n",
	LComposerSourceLock:       "- リポジトリの composer.lock 全体: %s\n- この PR の composer.lock 全体: %s\n",
	LComposerSourceScanned:    "- Trivy に渡したファイル: composer.lock から作った、パッケージの名前と版だけを載せた lockfile (ブランチなどの開発版のパッケージは含めていません)\n  - 更新前: %s\n  - 更新後: %s\n",
	RelDirect:                 "直接依存",
	RelTransitive:             "間接依存",
	RelMixed:                  "直接依存かつ間接依存",
	RelUnknown:                "関係は不明",

	PHeadWhat:       "変更内容",
	PHeadVulns:      "脆弱性",
	PHeadScan:       "スキャン",
	PFile:           "- ファイル: %[1]s (ブランチ %[2]s、コミット %[3]s)\n",
	PChange:         "- %[1]s: %[2]s → %[3]s\n",
	PCandidate:      "- 候補: %[1]s (%[2]s)\n",
	PAdded:          "次の命令を追加します。\n\n",
	PPackage:        "- %[1]s: %[2]s → %[3]s\n",
	PPackageRemoved: "- %[1]s: %[2]s → 削除\n",
	PResolved:       "この変更で解消するもの (%d 件):\n\n",
	PRemaining:      "\nこの変更の後も残るもの (%d 件):\n\n",
	PObserved:       "\n削除するパッケージの使用は、%d 日以上の観測のあいだ記録されませんでした。\n",
}
