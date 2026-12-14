// User-facing wording for the Slack channel message and thread report, kept
// in one typed dictionary so a translation only ever has to fill in this
// file. Everything else in this package renders vulnerability data (CVE ids,
// package names, versions, image references, Trivy titles, URLs) untouched —
// only the surrounding English prose lives here.
//
// A finding's severity/status vocabulary (CRITICAL, HIGH, fixed, ...) and
// Slack mrkdwn syntax (*, _, <url|text>) are not translated either: the
// former is scanner-standard terminology callers already rely on verbatim
// (e.g. the generic webhook's severity_counts keys), and the latter is
// Slack's own markup, not prose.
package notify

// Language selects which messages dictionary a rendering uses.
type Language string

const (
	// LanguageEN is the default: the wording every existing deployment has
	// always seen. enMessages is the historical, byte-pinned English text —
	// changing any of its values changes what a live deployment shows.
	LanguageEN Language = "en"
	// LanguageJA selects the Japanese dictionary.
	LanguageJA Language = "ja"
)

// messages is every translatable string the Slack channel message and
// thread report can print. Fields group roughly by the view that uses them;
// each is a fmt format string — arguments are documented at each call site,
// and any field taking two or more verbs uses positional (%[1]s-style)
// verbs so a translation can reorder them freely.
type messages struct {
	// Lang is the language of the dictionary.
	Lang Language

	// --- header / role line ---
	HeaderNamed                string // "🛡️ *KestreLynx* [%[1]s] — scan results for %[2]s\n" (environment name, generated-at)
	HeaderDefault              string // "🛡️ *KestreLynx* — scan results for %s\n" (generated-at)
	RoleEverythingOpen         string // "Everything currently open."
	RoleChangesSinceLastScan   string // "Changes since the last scan."
	ImagesScannedAffected      string // "%[1]d images scanned, %[2]d affected\n"
	AllClear                   string // "\n✅ All clear (no HIGH/CRITICAL vulnerabilities found)\n"
	LowerRiskSummarizedWebhook string // "\n_%d lower-risk fix(es) summarized — full list in the generic webhook payload._\n"
	LowerRiskSummarized        string // "\n_%d lower-risk fix(es) summarized._\n"

	// --- diff mode framing ---
	NoChangesSinceLastScan  string // "\nNo changes since last scan.\n"
	HeadingNewEOSL          string // "\n*⛔ New: base OS end-of-life (top priority)*\n"
	WeeklyFullReportHeading string // "\n*📋 Weekly full report — everything currently open*\n"

	// --- replaced images ---
	ReplacedHeading string // "\n*🔄 Image content changed (%d)*\n"
	ReplacedLine    string // "• %[1]s: image updated (%[2]s → %[3]s)\n" (ref, prev digests, new digests)

	// --- reference changes (history carried to a new tag or digest) ---
	RefChangeLine string // "🔄 Image reference updated: %[1]s %[2]s → %[3]s (history carried over)\n" (repository, old tag, new tag)

	// --- identity / unresolved references ---
	UnconfirmedRefsLine string // "⏳ unconfirmed this cycle, holding previous findings — %s\n" (comma-joined refs)
	// RuntimeUncheckedLine says a language runtime of some images was not
	// matched against advisories this cycle: "ℹ️ Advisories for %[1]s could not be fetched, so the runtime of %[2]d image(s) was not checked.\n"
	// (runtime names joined with RuntimeNameSeparator, count of distinct images)
	RuntimeUncheckedLine string
	RuntimeNameSeparator string // ", " between the runtime names of RuntimeUncheckedLine
	// The Java runtime notes of the image-reading check; each takes the count
	// of distinct images.
	RuntimeDeferredLine   string // reading was put off to the next scan
	RuntimeUnreadableLine string // the runtime cannot be read
	RuntimeRetiredLine    string // tracking ended: the distribution is not checked

	// --- new/changed findings ---
	NewSinceLastScanHeading string // "\n*🆕 New since last scan (%d)*\n"
	MoreCount               string // " (+%d more)" — shared by the new-CVE-id list, the collapsed lower-risk list, the runtime process list and the CVE line of a compact card
	EscalatedTo             string // "⬆️ escalated to %s" (priority label: ACT NOW/WATCH/LOW)
	FixNowAvailable         string // "fix now available"
	Unmuted                 string // "↩️ Unmuted (%s)" (unmutedReason text)

	// --- resolved findings ---
	ResolvedHeading       string // "\n*✅ Resolved since last scan (%d)*\n"
	BaseOSNoLongerEOL     string // "• %s — base OS no longer EOL\n" (ref)
	ResolvedImagePackages string // "• %[1]s: %[2]s\n" (ref, comma-joined packages)
	NoLongerEndOfLife     string // "• %[1]s: %[2]s — no longer end-of-life\n" (ref, package)

	// --- "open now" heartbeat, triage-off ---
	OpenNowUnconfirmedHolding string // "\n📌 Open now: unconfirmed — holding previous findings until re-confirmed\n"
	OpenNowNotRescanned       string // "\n📌 Open now: not re-scanned — holding previous findings until the next successful scan\n"
	OpenNowAllClear           string // "\n🎉 Open now: none — all clear\n"
	OpenNowCriticalHigh       string // "CRITICAL %[1]d / HIGH %[2]d%[4]s across %[3]d image(s)" (%[4]s: the OpenNowSevExtra parts for levels below HIGH, "" when none)
	OpenNowSevExtra           string // " / %[1]s %[2]d" (level name, count) for a level below HIGH in the open-now line
	OpenNowPrefix             string // "\n📌 Open now: %s" (joined segments)
	OldestUnresolvedStale     string // " — ⏰ oldest unresolved %d day(s)"
	OldestUnresolved          string // " — oldest unresolved %d day(s)"
	DetailsInWebhook          string // "_Details in the generic webhook payload._\n"

	// --- EOL/CRITICAL/care/safe segments ---
	SegEOLBase    string // "⛔ %d EOL base"
	SegEOLPackage string // "⛔ %d EOL package"
	SegCritical   string // "🔴 %d CRITICAL"
	SegNeedCare   string // "🟠 %d need care"
	SegSafe       string // "🟢 %d safe"
	SegWatch      string // "👀 %d watch" — shared by the priority line and the open-now line
	SegLow        string // "🔕 %d low" — shared by the priority line and the open-now line
	PriorityLine  string // "*Priority:* %s\n" (joined segments)

	// --- scan failures ---
	ScanFailuresHeading    string // "\n*⚠️ %d image(s) could not be scanned (vulnerabilities not checked)*\n" (distinct images)
	ScanFailureCauseLine   string // "• %s\n" (one of the cause texts below)
	ScanFailureItem        string // "  • %[1]s — %[2]s\n" (workloads, image)
	ScanFailureItemImage   string // "  • %s\n" (image, when no workload is known)
	ScanCauseLocalRegistry string // "Images in the local registry (%s) cannot be fetched by KestreLynx" (registry host)
	ScanCauseRegistryAuth  string // "No valid login for the registry (%s), so the images could not be fetched" (registry host)
	ScanCauseNotFound      string // "The images were not found in the registry (%s)" (registry host)
	ScanCauseRateLimited   string // "The registry (%s) refused too many requests, so the images could not be fetched" (registry host)
	ScanCauseUnreachable   string // "Could not connect to the registry (%s), so the images could not be fetched" (registry host)
	ScanCauseVulnDB        string // "Could not get the vulnerability database"
	ScanCauseMismatch      string // "The image scanned did not match the one running"
	ScanCauseUnknown       string // "The cause could not be determined (see the log)"
	WorkloadCompose        string // "Compose %s" (project/service)
	WorkloadContainer      string // "container %s" (container name)

	// --- status sections, triage off ---
	ActionableTitle     string // "✅ Actionable now (fixed)" (bare title; format.go wraps it "\n*%s*\n", thread.go wraps it "*%s*")
	WatchSectionTitle   string // "ℹ️ No fix yet (affected / waiting on upstream)"
	WontFixSectionTitle string // "🔕 No fix planned for this OS release (will_not_fix)"

	// --- upgrade-risk labels ---
	RiskDistroUpdate string // "🟢 upgrade: distro security patch"
	RiskSafe         string // "🟢 upgrade: low-risk"
	RiskCaution      string // "🟠 upgrade: major version bump — needs care"
	RiskUnknown      string // "⚪ upgrade: risk unknown"

	// --- end-of-life wording ---
	EOLPackageText   string // "end-of-life: no fix planned for this release"
	EOLRuntimeText   string // "end-of-life: no fix will be released for this series; upgrade the series (manual)" (a language runtime itself)
	EOLSectionReason string // "no fix will be released for this release"

	// --- triage headline / intel warnings ---
	SegActNow            string // "🚨 %d act now" (the priority line only; the open-now line uses OpenNowActNow instead)
	IntelDegradedWarning string // "⚠️ Vulnerability intel (KEV/EPSS) unavailable — severity-only triage, nothing demoted to low\n"
	IntelKEVUnavailable  string // "⚠️ CISA KEV data unavailable — act-now detection may be incomplete\n"
	IntelEPSSUnavailable string // "⚠️ EPSS data unavailable — triage is using KEV and severity only\n"
	IntelStale           string // "\n_Intel data is %d day(s) old (feeds unreachable)._\n"

	// --- act now / watch / low buckets ---
	ActNowHeading       string // "\n*🚨 Act now (%d) — exploited or likely to be*\n"
	WatchHeading        string // "\n*👀 Watch (%d) — not urgent, keep an eye on*\n"
	LowHeading          string // "\n*🔕 Low priority (%[1]d)* — %[2]d finding(s) across %[3]d image(s), no exploitation signal (not in KEV, EPSS below threshold)."
	TriageLowInUseCount string // " · ▶ %d in use"

	// --- evidence lines ---
	// VendorAdvisoryLinkLabel replaces analyze.Ref.Label as the Slack link
	// text for a "vendor" reference (the KEV note's advisory link) — display
	// only: analyze.Ref.Label itself and the webhook payload's ref label
	// always stay the English "vendor advisory" (analyze/triage.go,
	// format.go's refPayload).
	VendorAdvisoryLinkLabel string // "vendor advisory"
	EvidenceSeverityOnly    string // "severity only (intel unavailable)"
	EvidenceKEV             string // "CISA KEV (exploited in the wild)"
	EvidenceEPSSPrefix      string // "EPSS %s" (epssString result)
	EvidenceRansomware      string // "🧨 ransomware campaign"

	// --- diff-mode triage ---
	OpenNowActNow          string // "🚨 %d act-now"
	OldestActNowWatchStale string // " — ⏰ oldest act-now/watch unresolved %d day(s)"
	OldestActNowWatch      string // " — oldest act-now/watch unresolved %d day(s)"
	PriorityLabelActNow    string // "ACT NOW"
	PriorityLabelWatch     string // "WATCH"
	PriorityLabelLow       string // "LOW"

	// --- end-of-life sections ---
	EOSLHeading               string // "\n*⛔ Base OS end-of-life (top priority)*\n"
	EOLPackageHeading         string // "\n*⛔ Package end-of-life (%[1]d) — %[2]s*\n" (count, EOLSectionReason)
	EOLPackagesChangedHeading string // "\n*⛔ New: package end-of-life (%[1]d) — %[2]s*\n" (count, EOLSectionReason)
	EOLFoldNewPackages        string // "%d package(s) newly end-of-life"
	EOLFoldWithNewCVEs        string // "%d end-of-life package(s) with new CVEs"

	// --- thread report ---
	ThreadTitle              string // "📊 *Everything open now — %s*" (generated-at)
	EOLBaseImagesHeading     string // "*⛔ EOL base images (%d)*"
	MutedLine                string // "🔇 Muted — no fix available and not in use for 7+ days: %d\n"
	ThreadActNowHeading      string // "*🚨 ACT NOW (%d) — exploited or likely to be*"
	ThreadWatchHeading       string // "*👀 WATCH (%d) — not urgent, keep an eye on*"
	ThreadLowHeading         string // "\n*🔕 LOW (%d)* — no exploitation signal"
	ThreadLowDetailsSuffix   string // "; details in the generic webhook payload"
	ThreadLowInUseCount      string // "▶ in use among low: %d\n"
	EOLPackagesThreadHeading string // "*⛔ EOL packages (%[1]d) — %[2]s*" (count, EOLSectionReason)
	ThreadContinued          string // " _(cont.)_" (appended to a section title repeated on a later message)

	// --- runtime warnings ---
	RuntimeWarningUnavailable       string // "⚠️ Runtime evidence unavailable: %s\n" (status text)
	RuntimeWarningEventsUnavailable string // "⚠️ Short-lived programs are not observed (eBPF unavailable: %s); using sampling only\n" (events reason text)

	// --- newer release of KestreLynx ---
	NewReleaseLine string // "⬆️ KestreLynx %[1]s is available (running %[2]s)\n" (newest release, linked to its page; running build)

	// --- Sensor status text ---
	StatusTextNotReporting      string // "the Sensor has not reported yet"
	StatusTextEvidenceInvalid   string // "the evidence file failed validation"
	StatusTextStale             string // "the Sensor's last report is stale"
	StatusTextPermissionDenied  string // "the Sensor's reads are being denied"
	StatusTextIsolationFailed   string // "the Sensor's sandbox failed to start"
	StatusTextIsolationDegraded string // "the Sensor's sandbox is running degraded"
	StatusTextDegraded          string // "the Sensor is degraded"
	StatusTextOK                string // "ok"
	StatusTextUnknown           string // "unknown" (runtimeStatusText's own default branch)

	// --- unavailable-package reason text ---
	ReasonSensorNotReporting   string // "sensor not reporting"
	ReasonSensorStale          string // "sensor report is stale"
	ReasonEvidenceInvalid      string // "evidence invalid"
	ReasonIsolationFailed      string // "sensor isolation failed"
	ReasonPermissionDenied     string // "permission denied"
	ReasonInitializing         string // "index not built yet"
	ReasonStalled              string // "worker stalled"
	ReasonParseFailed          string // "package database parse failed"
	ReasonTruncated            string // "evidence truncated"
	ReasonIncomplete           string // "evidence incomplete"
	ReasonGenerationUnverified string // "container generation unverified"
	ReasonContainerNotObserved string // "container not observed"
	ReasonDBAbsent             string // "package database absent"
	ReasonDBError              string // "package database error"
	ReasonDBUnsupported        string // "package database unsupported"
	ReasonNoFileList           string // "no file list for this package"
	ReasonAttributionAmbiguous string // "multiple owners"
	ReasonFileReplaced         string // "file replaced"
	ReasonVersionMismatch      string // "version mismatch"
	ReasonEcosystemUnmapped    string // "ecosystem not mapped"
	ReasonBinaryPathUnknown    string // "binary path unknown"
	ReasonUnknown              string // "unknown" (reasonText's own default branch)

	// --- eBPF events-unavailable reason text ---
	EventsReasonKernelUnsupported string // "kernel unsupported"
	EventsReasonBTFMissing        string // "BTF missing"
	EventsReasonPermission        string // "permission denied"
	EventsReasonAttachFailed      string // "attach failed"
	EventsReasonCgroupV1          string // "cgroup v1"
	EventsReasonUnknown           string // "unknown" (eventsReasonText's own default branch)

	// --- in-use evidence phrasing ---
	KindRunningAs        string // "running as" (+ escaped executable path)
	KindLoadedBy         string // "loaded by" (+ escaped executable path)
	KindExecutedEvt      string // "executed" (+ escaped executable path)
	KindLibraryLoadEvent string // "library loaded" (+ escaped executable path)
	KindBinaryRunning    string // "in running binary" (+ escaped executable path)
	KindBinaryExecuted   string // "binary executed" (+ escaped executable path)
	KindRuntimeRunning   string // "runtime is running" (+ escaped executable path)
	KindRuntimeExecuted  string // "runtime executed" (+ escaped executable path)
	RuntimeInUseFallback string // "in use" — the shared, normally-unreachable fallback word for an unrecognized evidence kind, an evidence-kind-less in-use container, and the unattributed phrase's own fallback
	InUsePrefix          string // "▶ in use (%s)" (evidence kind phrase) — the act-now/thread full line
	InUseFallbackArrow   string // "▶ in use" — representativeContainer's own not-reached fallback
	HighPrivilegeNote    string // "runs with elevated privilege"
	LastConfirmedPrefix  string // "last confirmed %s" (formatted timestamp)

	// --- unattributed evidence phrasing ---
	UnattrRunning             string // "running"
	UnattrLoadedAsLibrary     string // "loaded as a library"
	UnattrExecuted            string // "executed"
	UnattrLibraryLoadObserved string // "library load observed"
	ProcessesPrefix           string // "processes: %s" (comma-joined executable names)

	// --- compact watch-bucket wording ---
	ShortWordRunning  string // "running"
	ShortWordLoaded   string // "loaded"
	ShortWordExecuted string // "executed" (runtimeShortWord's own default branch)

	// --- exposure phrasing ---
	ExposurePublishedAll      string // "published on all interfaces"
	ExposurePublishedLoopback string // "published on loopback only"
	ExposureListening         string // "listening (not published)"

	// --- muting ---
	UnmutedNowInUse                string // "now in use"
	UnmutedActNow                  string // "act now"
	UnmutedFixAvailable            string // "fix available"
	UnmutedNowEndOfLife            string // "now end-of-life"
	UnmutedInsufficientObservation string // "insufficient observation"
	UnmutedNotEligible             string // "not an eligible status"
	RuntimeSummaryCounts           string // "\n🔎 Runtime: ▶ %[1]d in use · %[2]d not observed · %[3]d unavailable\n"
	RuntimeSummaryNote             string // "_In use: an OS package is executed or loaded by a running program; a language package is in a running binary or its runtime (python, node, java, …) is running. Not observed covers the observation window only and does not mean unused._\n"

	// --- thread per-package runtime line ---
	ThreadNotObserved        string // "▷ not observed"
	ThreadRuntimeUnavailable string // "▷ runtime evidence unavailable (%s)" (reason text)

	// --- Slack Web API delivery ---
	// These two lines close the first channel message as its footer: the
	// pointer at the thread, or the link to the last posted one.
	ThreadPostedNotice string // "\n_📊 Everything open now is in this message's thread ↓_\n"
	LastReportLink     string // "\n🔗 Everything open as of the last report → <%s|thread>\n" (permalink URL; the link label "thread" is part of this string)

	// --- Block Kit cards ---
	// Labels are bare words: the renderer adds the ": " separator and the
	// surrounding mrkdwn.
	LblImage       string // "Image"
	LblInstalled   string // "Installed"
	LblFixed       string // "Fixed in"
	LblFixedNone   string // "none" (value of the fixed-in line when no fix exists)
	LblUpgradeRisk string // "Upgrade risk"
	LblFindings    string // "Findings"
	LblCVEs        string // "CVEs": the vulnerabilities of the package
	CardCVEsMore   string // "+%d more": the vulnerabilities a detail card does not name
	LblRuntime     string // "Runtime"
	LblEvidence    string // "Evidence"
	LblExposure    string // "Exposure"
	LblPrivilege   string // "Privilege"
	LblLastSeen    string // "Last seen"
	LblChange      string // "Change"
	LblDetails     string // "Details"
	LblStatus      string // "Status"
	LblAction      string // "Action"
	LblLocation    string // "Location": the archives a Java package was found in

	// Upgrade-risk values, without the leading "upgrade:" the RiskXxx labels carry.
	RiskValueDistroUpdate string // "🟢 distro security patch"
	RiskValueSafe         string // "🟢 low-risk"
	RiskValueCaution      string // "🟠 major version bump — needs care"
	RiskValueUnknown      string // "⚪ risk unknown"

	// What to do when there is no fix, shown after the fixed-in "none".
	FixNoteMitigate   string // "consider mitigation"
	FixNoteWontFix    string // "no fix planned for this OS release, consider replacing"
	FixNoteEOL        string // "end-of-life: no fix planned for this release, consider a supported version"
	FixNoteEOLRuntime string // the same as EOLRuntimeText, for a language runtime itself

	CardNewCVEs     string // "new CVEs: %s" (linked CVE ids)
	CardSeeActNow   string // "🚨 see Act now"
	CardEOSLStatus  string // "base OS is EOL (no more security updates coming)"
	CardFoldedEOL   string // "includes %d end-of-life package(s)"
	CardNewEOSLNote string // "includes %d newly end-of-life package(s)"
	CardBaseEOL     string // "base OS already EOL"
	CardCollapsed   string // "+%[1]d lower-risk fixes (%[2]s): %[3]s" (count, severity summary, comma-joined names)
	CardCounts      string // "CRITICAL %[1]d / HIGH %[2]d"
	CardBaseWait    string // value of the action line: %[1]s base image name, %[2]s its tag

	// The action line of a finding whose image tag's own series has no fix,
	// with what a newer series showed. %[1]s is CardSubjectBase or
	// CardSubjectImage, %[2]s the image name, %[3]s its tag, %[4]s the newer
	// tag; the clauses follow in CardClauseWrap.
	CardSubjectBase        string // "base image"
	CardSubjectImage       string // "image"
	CardNewerResolved      string // "%[1]s %[2]s %[3]s → %[4]s resolves it"
	CardNewerPartial       string // "%[1]s %[2]s %[3]s → %[4]s resolves part of it"
	CardNewerWait          string // "waiting for a newer %[1]s of %[2]s %[3]s"
	CardNewerWaitUntagged  string // "waiting for a newer %[1]s of %[2]s" (no tag)
	CardPartialClause      string // "%[1]d of %[2]d" (resolved, fixed findings of the card)
	CardChangeMinor        string // "minor update"
	CardChangeMajor        string // "major update"
	CardOwnNoNewer         string // "no newer tag in the same series"
	CardOwnNotFixed        string // "not resolved by the newer tag of the same series"
	CardWithNew            string // "with new findings"
	CardBaseCompared       string // "base images compared"
	CardCheckedNotFixed    string // "not resolved in the checked tag(s) %s either" (tags)
	CardOwnCheckedNotFixed string // "not resolved by the newer tag of the same series or the checked tag(s) %s" (tags)
	CardNoNewerSeries      string // "no newer tag in the same series or in a newer series of the same form"
	CardClauseWrap         string // " (%s)"
	CardClauseJoin         string // ", "
	CardTagJoin            string // " and "
	// The action line of a card whose image has a candidate tag in its own
	// series. %[1]s is CardSubjectImage, %[2]s the image name, %[3]s its tag,
	// %[4]s the candidate tag; the clause takes the candidate tag.
	CardNewerUnknown       string
	CardSameSeriesNotFixed string
	// The action lines of an image whose plan item is not a candidate of its
	// own series. %[1]s is the subject (CardSubjectImage), %[2]s the image
	// name and %[3]s its tag where they are named; CardImageDecision takes
	// the name and CardPullDecision the name and the tag. The clauses stand
	// in the parentheses after a line; CardDecisionClause takes the reason.
	CardPullResolved       string
	CardPullPartial        string
	CardPullUnknown        string
	CardContentWait        string
	CardPullNotFixed       string
	CardSameContentRunning string
	CardOwnSameContent     string
	// CardCommitTag is the line of a tag that names a commit and has no
	// newer content, for an image and for the base image of a Dockerfile;
	// CardCommitTagNoNewer is its clause.
	CardCommitTag        string
	CardCommitTagNoNewer string
	CardDecisionClause   string
	CardImageDecision    string
	CardPullDecision     string
	// The action lines that only give the reason a newer version of the
	// subject (%[1]s) was not looked at; the reason follows in parentheses.
	CardNotChecked  string
	CardCheckFailed string
	CardCheckLater  string
	// The action lines about the base image of a Dockerfile beyond those
	// shared with the image's own tag. CardBaseContentUnchanged is the
	// clause of a floating base whose tag did not move. The rebuild lines
	// say what building again on the tag's current content does; the clauses
	// CardRebuildFixedInBase and CardRebuildComparedBase take the base's
	// name (%[1]s) and tag (%[2]s).
	CardBaseDecision         string
	CardBaseContentUnchanged string
	CardRebuildResolved      string
	CardRebuildFixedInBase   string
	CardRebuildPartial       string
	CardRebuildComparedBase  string
	CardRebuildStillPresent  string
	CardRebuildUnknown       string
	CardRebuildNotInBase     string
	// CardRebuildUpgrade is the line of an OS package the Dockerfile's own
	// update of the OS packages installs a fixed version of, and
	// CardRebuildUpgradeBy its clause, which takes that command.
	CardRebuildUpgrade   string
	CardRebuildUpgradeBy string
	// The clauses of the action line about the CI start of a rebuild; %s is
	// the workflow file name and the last one of a refusal the reason.
	CardRebuildCIStarted string
	// How the run the request started ended.
	CardRebuildCIRunSuccess   string
	CardRebuildCIRunFailure   string
	CardRebuildCIRunCancelled string
	CardRebuildCIUnknown      string
	CardRebuildCIRefused      string
	CardRebuildCISkipped      string
	// The action lines about the dependency files that install a language
	// package. In the pull request lines %[1]s names the pull request and
	// %[2]s the version it updates the package to; %[3]s of
	// CardLangPRReplaced is the pull request that replaced it. The candidate
	// lines take the file (%[1]s) and a version (%[2]s), CardLangRebuild the
	// version, and the others the file. CardLangRemoved says the package is no
	// longer used after the update.
	CardLangPR               string
	CardLangPRMerged         string
	CardLangPRClosed         string
	CardLangPRReplaced       string
	CardLangCandidate        string
	CardLangRemoved          string
	CardLangCandidateAtLeast string
	CardLangRebuild          string
	CardLangOutOfReach       string
	CardLangNotAutomatic     string
	CardLangItemFailed       string
	CardLangItemLater        string
	CardLangRubySide         string // "the copy Ruby itself bundles stays (%s)" (the reason)
	CardLangUnknownSideFile  string // "whether updating %[1]s also fixes the copy found in another place cannot be told (%[2]s)" (the file, the reason)
	CardLangUnknownSide      string // "whether this pull request fixes the copy found elsewhere cannot be told (%s)" (the reason)
	CardLangSeveral          string // "the same version is also in another installed.json of the image, so which copy updating %s fixes cannot be told" (the file)
	CardLangUnconfirmed      string
	// The pull request clause of an action line. %[1]s names the pull
	// requests, or is the reason of a clause that names none; %[2]s of
	// CardPRReplaced is the pull request that replaced them.
	CardPR              string
	CardPRMergedRunning string
	CardPRMergedRebuild string
	// The lines of a card whose package a pull request of a removal purges.
	CardRemovalPR         string // "removal proposed in Pull Request %s"
	CardRemovalRecheck    string // "Pull Request %s, which removes it, needs another look"
	CardRemovalMergedWait string // "removal merged in Pull Request %s; waiting for the image to be rebuilt"
	CardRemovalMismatch   string // "removal merged in Pull Request %s, but the rebuilt image does not match it"
	CardPRClosed          string
	CardPRReplaced        string
	CardPRModified        string
	CardPRNotCreated      string
	CardPRWontCreate      string
	CardPRUnconfirmed     string
	// The action line of a package of a global node_modules. The owner is the
	// package installed there, the directory is the node_modules, the file is
	// the dependency file that does not install it (CardDependencyFiles when
	// the item names none).
	CardGlobalBundledVersion string // %[1]s owner, %[2]s its version, %[3]s directory, %[4]s file
	CardGlobalBundled        string // %[1]s owner, %[2]s directory, %[3]s file
	CardGlobalSelf           string // %[1]s directory, %[2]s owner, %[3]s file
	CardDependencyFiles      string
	CardAgeLine              string // "⏱ open %[1]d day(s) · first seen %[2]s" (days, formatted date)
	CardAgeToday             string // "⏱ first seen today"
	ChannelContinued         string // " _(cont. %[1]d/%[2]d)_" (message number, total) appended to the channel header of a continuation message

	// Fallback text (the notification preview / screen-reader text).
	FbFull               string // "KestreLynx %[1]s %[2]s — %[3]s" (generated-at, role, joined segments)
	FbPlain              string // "KestreLynx %[1]s %[2]s" (generated-at, role)
	FbContinued          string // "KestreLynx %[1]s %[2]s (cont. %[3]d/%[4]d)" (generated-at, role, number, total)
	FbRoleEverythingOpen string // "Everything currently open" (the role phrase of the fallback text, without the role line's period)
	FbRoleChanges        string // "Changes since the last scan"
	FbRoleNoChanges      string // "No changes since last scan"
	FbRoleWeekly         string // "📋 Weekly full report — everything currently open"
	FbSegNew             string // "🆕 %d new"
	FbSegResolved        string // "✅ %d resolved"
	FbSegScanFailed      string // "⚠️ %d image(s) not scanned"
	FbSegEOLNew          string // "⛔ %d new EOL"
	FbSegReplaced        string // "🔄 %d image(s) updated"
	FbSegRefChanged      string // "🔄 %d reference update(s)"
	FbSegActionable      string // "✅ %d fixable"
	FbSegNoFix           string // "ℹ️ %d no fix yet"
	FbSegWontFix         string // "🔕 %d with no fix planned for this OS release"
	FbThread             string // "%[1]s — %[2]s · %[3]s" (role, short section name, first image)
	FbThreadCont         string // " (cont.)"
	FbThreadMoreImage    string // " +%d more image(s)"
	FbThreadPackages     string // " (%d package(s))"
	ShortEOLBase         string // "⛔ EOL base"
	ShortEOLPackage      string // "⛔ EOL packages"

	// --- fix plan ---
	// The fix plan is a message of its own: a heading, one summary line and,
	// per image, the files that are changed or proposed to change.
	PlanHeading          string // "*🔧 Fix plan*"
	PlanNothing          string // "No updates to propose."
	PlanNotSaved         string // "_The fix plan could not be saved._"
	PlanUnavailableDB    string // "_Fix plan unavailable this cycle: the scan databases could not be prepared._"
	PlanUnavailableOther string // "_Fix plan unavailable this cycle._"
	PlanFallback         string // "KestreLynx %[1]s fix plan — %[2]s" (generated-at time, summary)
	PlanFallbackCont     string // "KestreLynx %[1]s fix plan (%[2]d/%[3]d)"

	// Summary lines: the pull requests by status, or without any, the
	// proposals by kind.
	PlanPRCounts         string // "Pull requests: %s" (the joined segments)
	PlanPRSegCreated     string // "%d created" (opened in this cycle)
	PlanPRSegOpen        string // "%d open"
	PlanPRSegMerged      string // "%d merged"
	PlanPRSegClosed      string // "%d closed without merging"
	PlanPRSegManual      string // "%d need a decision"
	PlanPRSegDeferred    string // "%d deferred"
	PlanPRSegBlocked     string // "%d blocked or failed"
	PlanCounts           string // "%s" (the joined segments)
	PlanSegCandidate     string // "%d update candidate(s)"
	PlanSegRepull        string // "%d re-pull"
	PlanSegRebuild       string // "%d rebuild"
	PlanSegDecide        string // "%d need a decision"
	PlanSegNotComparable string // "%d not comparable"
	PlanSegFailed        string // "%d failed"
	PlanSegDeferred      string // "%d deferred"
	PlanSegNewerSeries   string // "%d resolved in a newer series"

	// Labels of the lines of an item.
	PlanLblService       string // "Service"
	PlanLblFile          string // "File to change"
	PlanLblPR            string // "Pull request"
	PlanLblUpdate        string // "Update"
	PlanLblCandidate     string // "Update candidate"
	PlanLblRepull        string // "Re-pull"
	PlanLblRebuild       string // "Rebuild"
	PlanLblDecide        string // "Needs a decision"
	PlanLblNotComparable string // "Not comparable"
	PlanLblFailed        string // "Failed"
	PlanLblDeferred      string // "Deferred"
	PlanLblMajor         string // "⚠️ Major version change"
	PlanLblPullPolicy    string // "Pull policy"
	PlanLblManagedBy     string // "Managed by (from markers)"
	PlanLblNewerSeries   string // "Newer series"

	// Values.
	PlanPullRestart              string // "restarting the Pods pulls the new content"
	PlanPullChangeTag            string // "nodes keep the image they have, so a restart does not help; a fixed tag or a digest is needed"
	PlanPullImportToNode         string // "the image has to be brought to the node"
	PlanPullValue                string // "%[1]s: %[2]s (%[3]s)" (policy, guidance, workloads)
	PlanOwnerHelm                string // "Helm release %[1]s (%[2]s)" (name, namespace)
	PlanOwnerArgoCD              string // "Argo CD app %s"
	PlanOwnerFluxKust            string // "Flux Kustomization %[2]s/%[1]s" (name, namespace)
	PlanOwnerFluxHelm            string // "Flux HelmRelease %[2]s/%[1]s" (name, namespace)
	PlanManagedValue             string // "%[1]s: %[2]s" (workload, chain), when several workloads are shown
	PlanFileValue                string // "%[2]s in %[1]s" (repository, path)
	PlanPRValue                  string // "%[1]s (%[2]s)" (link, status)
	PlanPRStatusCreated          string // "opened now"
	PlanPRStatusOpen             string // "open"
	PlanPRStatusMerged           string // "merged"
	PlanPRStatusClosed           string // "closed without merging"
	PlanChange                   string // "%[1]s %[2]s → %[3]s" (name, old version, new version)
	PlanBaseImageValue           string // "base image %[1]s %[2]s → %[3]s" (image, old tag, new tag)
	PlanListSep                  string // ", " (between the items of a value)
	PlanMore                     string // " and %d more" (after a list cut at ten)
	PlanMajorZero                string // "%s (0.x minor change)" (a package change)
	PlanMajorEdit                string // "%[1]s specifier %[2]s → %[3]s (%[4]s)" (package, old, new, file)
	PlanResolves                 string // "resolves %d finding(s)"
	PlanResolvesPartial          string // "resolves %[1]d of %[2]d findings" (resolved, targeted)
	PlanKEVClause                string // "%d KEV"
	PlanUndetectedClause         string // "%d not detected on the running image"
	PlanClauseJoin               string // ", " (between the clauses)
	PlanClauseWrap               string // " (%s)" (around the joined clauses)
	PlanNewerMinor               string // "minor update"
	PlanNewerMajor               string // "major update"
	PlanNewerUnverified          string // "compatibility not checked"
	PlanNewerBaseCompared        string // "base images compared, the rebuilt image not checked"
	PlanNewerWithNew             string // "%[1]s in a newer series resolves %[2]d finding(s) and adds %[3]d" (change, resolved, introduced)
	PlanPackageReason            string // "%[1]s %[2]s → %[3]s: %[4]s%[5]s" (name, installed, target, reason, the lockfile note)
	PlanLockfileUnchanged        string // " (the lockfile did not change)"
	PlanLeftOut                  string // "%[1]s %[2]s → %[3]s left out because %[4]s" (name, old, target, reason)
	PlanBOMRaise                 string // " (raising %[1]s to %[2]s reaches it)" (the BOM or its property, the release)
	PlanChangeWith               string // "%[1]s %[2]s → %[3]s (with %[4]s)" (name, old, new, the direct dependencies updated with it)
	PlanChangeRemoved            string // "%[1]s %[2]s is no longer used" (name, old version)
	PlanChangeRemovedWith        string // "%[1]s %[2]s is no longer used (with %[3]s)" (name, old, the direct dependencies updated with it)
	PlanHeldBy                   string // " (%s)" (after the reason of a crate held back by the crates that depend on it; the declarations)
	PlanHold                     string // "%[1]s %[2]s requires %[3]s %[4]s" (the dependent, its version, the crate, the requirement)
	PlanChainHeldBack            string // "%[1]s %[2]s cannot be raised to the fixed %[3]s (the dependent %[4]s limits the version of %[1]s)" (name, installed, target, the dependents with their versions)
	PlanChainNotFixedTops        string // "%[1]s %[2]s → %[3]s: re-resolving %[4]s ... did not reach the fixed version this time" (name, installed, target, the direct dependencies), when no holder is recorded
	PlanOtherMajor               string // "%[1]s %[2]s has its fixes only in another major version (%[3]s)" (name, installed, the lowest fix)
	PlanOtherMajorDirect         string // PlanOtherMajor when go.mod requires the package itself
	PlanOtherMajorHeld           string // PlanOtherMajor with "(the dependent %[4]s uses it)" (..., the modules with their versions)
	PlanOtherSeries              string // "per the vulnerability data, newer versions in the %[4]s series do not fix %[1]s %[2]s (fixed version: %[3]s)" (name, installed, the fix, the series of installed), for Cargo
	PlanOtherSeriesEach          string // PlanOtherSeries with the fix of each advisory in place of one (name, installed, each advisory with its fix, the series of installed)
	PlanGoLineRaised             string // "%[1]s %[2]s cannot be raised to the fixed %[3]s without raising the go line of go.mod to %[4]s (the go.mod of %[5]s %[6]s declares go %[4]s; ... Go %[7]s)" (name, installed, target, go line, module, version, build Go)
	PlanGoLineRaisedUnknown      string // PlanGoLineRaised when the build Go is not known (no %[7]s)
	PlanGoRuntimeMissing         string // "%[1]s %[2]s needs Go %[4]s to be raised to the fixed %[3]s (the go.mod of %[5]s %[6]s declares it ...)" (name, installed, target, go line, module, version)
	PlanDecidedByParent          string // "%[1]s %[2]s cannot be raised to the fixed %[3]s (the version is decided by the parent pom %[4]s %[5]s)" (name, installed, target, the pom, its version)
	PlanDecidedByBOM             string // PlanDecidedByParent for a BOM
	PlanDecidedBySpringBoot      string // PlanDecidedByParent for the BOM of Spring Boot %[5]s (%[4]s is not shown)
	PlanHintSameMinor            string // "newest in the same minor version"
	PlanUsedBy                   string // "%[1]s %[2]s cannot be raised to the fixed %[3]s (the dependent %[4]s uses %[1]s %[5]s)" (name, installed, target, the dependents with their versions, the version they bring)
	PlanUsedByIn                 string // PlanUsedBy in the Gradle configuration %[6]s
	PlanDeclaredIn               string // "%[1]s %[2]s cannot be raised to the fixed %[3]s (%[4]s declares %[1]s %[2]s directly)" (name, installed, target, the configuration)
	PlanHintSetsFix              string // "specifies a fixed version"
	PlanHintSetsNoFix            string // "does not specify a fixed version"
	PlanHintNotSet               string // "does not specify %s" (package)
	PlanHintRelease              string // "%[1]s %[2]s (%[3]s): %[4]s" (dependent, version, which release it is, what it allows)
	PlanHintInSpec               string // "newest within the range %s specifies" (manifest file)
	PlanHintLatest               string // "newest"
	PlanHintFixes                string // "can use a fixed %s" (package)
	PlanHintFixesNotRaised       string // "can use a fixed %s, but this update did not raise it" (package), for the newest release within the range when the update still did not reach the fix
	PlanHintNoFix                string // "cannot use a fixed %s" (package)
	PlanHintDropped              string // "does not use %s directly" (package)
	PlanHintVia                  string // "which release of %[1]s brings in this %[2]s is not checked" (direct dependencies, dependent)
	PlanHintBullet               string // "  • %s"
	PlanTrialRun                 string // "%[1]sthe cargo update below %[2]s (resolution checked with the cargo of Rust %[3]s)" (PlanTrialRaise or PlanTrialKeep, PlanTrialUses or PlanTrialGone..., the Rust version)
	PlanTrialRaise               string // "with %s in Cargo.toml, " (PlanTrialRaiseItem items)
	PlanTrialRaiseItem           string // "%[1]s raised to %[2]s" (crate, version)
	PlanTrialKeep                string // "without changing Cargo.toml, "
	PlanTrialUses                string // "brings in a fixed %s" (crate)
	PlanTrialGone                string // "drops %s" (crate)
	PlanTrialGoneCratesIO        string // "drops %s of crates.io" (crate), when a package of the workspace has the name
	PlanTrialNotFixedRaised      string // "with %[1]s in Cargo.toml, a vulnerable version is still used (tried with the cargo of Rust %[2]s%[3]s)" (PlanTrialRaiseItem items, the Rust version, PlanTrialSep and what holds it)
	PlanTrialNotFixedUnlock      string // "after unlocking the dependencies, a vulnerable version is still used (tried with the cargo of Rust %[1]s%[2]s)" (the Rust version, PlanTrialSep and what holds it)
	PlanTrialSep                 string // "; " (between the parts in the parentheses)
	PlanTrialHolder              string // "%[1]s %[2]s still uses %[3]s %[4]s" (parent, its version, crate, version)
	PlanTrialHolderVia           string // "%[2]s %[3]s through %[1]s still uses %[4]s %[5]s" (the crates the workspace uses, parent, its version, crate, version)
	PlanTrialHolderMember        string // "the member %[1]s %[2]s uses %[3]s %[4]s directly" (member, its version, crate, version)
	PlanTrialNoRelease           string // "%s has no newer stable release that is not yanked" (crate)
	PlanTrialNoReleaseFeatures   string // "%s has no newer stable release, not yanked, with the features in use" (crate)
	PlanTrialNotRewritable       string // "the declarations of %s cannot be rewritten" (crate)
	PlanTrialTogether            string // "with all of the raises above at once, a vulnerable version of %[1]s is still used (tried with the cargo of Rust %[2]s)" (crates, the Rust version)
	PlanChainRejected            string // "%[1]s %[2]s → %[3]s needs %[4]s updated as well, and that update was not adopted because %[5]s" (..., why)
	PlanChainHeld                string // "%[1]s %[2]s → %[3]s is held back by %[4]s, and updating %[4]s was not tried because %[5]s" (..., why)
	PlanChainWaiting             string // "... a version it brings in is less than 72 hours old, so it is tried again after %[5]s" (..., the time)
	PlanNotUpdated               string // "%[1]s %[2]s cannot be raised to the fixed %[3]s (...)" (name, installed, target)
	PlanNotInFile                string // "packages that are not in %s (...)" (lockfile)
	PlanWrongVersion             string // "packages whose version in the image differs from %s (...)" (lockfile)
	PlanBulletVersions           string // "  • %[1]s: the image has %[2]s, %[3]s has %[4]s" (name, image version, lockfile, lockfile versions)
	PlanBullet                   string // "  • %[1]s %[2]s" (name, installed)
	PlanRebuildValue             string // "%[1]s %[2]s: a rebuild is expected to pick up %[3]s or later" (name, installed, lowest fixed version)
	PlanDockerfileRebuild        string // "the base of the running image does not match the latest %s; rebuilding with `docker compose build --pull` picks up the current base"
	PlanDockerfileRebuildMapping string // the same for an image built outside Compose: pull the base again, rebuild and deploy again
	PlanDockerfileRebuildMixed   string // the same for a Dockerfile shared by Compose services and containers started with docker run
	PlanRebuildUnchecked         string // " (which findings disappear could not be confirmed)", after the guidance when the images were not compared
	PlanRebuildPartial           string // " (some findings could not be confirmed)", after the guidance when some findings could not be matched

	// The CI start of a rebuild in the fix plan: the value of the rebuild line,
	// where %[1]s is the workflow file name and %[2]s a link to the run or a reason.
	PlanRebuildCIStarted string
	// PlanRebuildCIWithRun puts the link to the run (%[2]s) after what is said
	// of the workflow (%[1]s).
	PlanRebuildCIWithRun string
	PlanRebuildCIRunLink string
	// How the run a request started ended; %[1]s is the workflow file name.
	PlanRebuildCIRunSuccess   string
	PlanRebuildCIRunFailure   string
	PlanRebuildCIRunCancelled string
	PlanRebuildCIRunUnknown   string
	// What looking at the running images after the request ended with. The
	// texts say what the check found, and nothing of when the images changed:
	// that may have been before the request went out.
	// PlanRebuildCIThen joins it (%[2]s) to what is said of the workflow
	// (%[1]s). The counts are findings: gone, and remaining where there are
	// two; the last argument of those texts is when the check of the images began.
	// The counts are of the whole request, which may be for several images, and
	// the text is shown under each of them: it says so, and that a finding was
	// looked for in the images it was expected to leave, not in every image.
	// The number of PlanRebuildCIExpired is the days a request is followed up.
	PlanRebuildCIThen       string
	PlanRebuildCINotSeenYet string
	PlanRebuildCIResolved   string
	PlanRebuildCIRemaining  string
	PlanRebuildCIExpired    string
	PlanRebuildCIUnknown    string
	PlanRebuildCIRefused    string
	PlanRebuildCISkipped    string
	PlanRebuildCIBlocked    string
	PlanRebuildCIHeading    string
	PlanRebuildCIUnit       string
	PlanRebuildCIProblem    string
	PlanRebuildGone         string // "  • gone if the current base's version carries over: %s"
	PlanRebuildRemaining    string // "  • also in the current base: %s"
	PlanRebuildNotInBase    string // "  • not in the current base: %s"
	PlanRebuildOnlyInBase   string // "  • new in the current base: %s"
	PlanRebuildOwner        string // "%[1]s %[2]s (%[3]d packages with what it bundles)"
	PlanRebuildOwnerPart    string // "%[2]d packages bundled with %[1]s"
	PlanBaseNotDeployed     string // "PR %[1]s (base image %[2]s %[3]s → %[4]s) is merged, but ..." (pull request link, image, old tag, new tag)
	// The removal of packages no container was seen to use.
	PlanLblRemoval           string // "Removal"
	PlanLblRemovalCandidate  string // "Removal candidate"
	PlanLblRecheck           string // "Needs another look"
	PlanRemovalValue         string // "%[1]d unobserved package(s), apk del %[2]s" (count, names)
	PlanSegRemoval           string // "%d removal candidate(s)"
	PlanRemovalFindings      string // "%d finding(s) expected to go"
	PlanRemovalRecheck       string // "PR %[1]s: %[2]s" (pull request link, what a check found)
	PlanRemovalInUse         string // "a container was seen to use %s" (names)
	PlanRemovalBroken        string // "it would not be proposed now: %s" (reason)
	PlanRemovalDiffers       string // "worked out again, the removal differs"
	PlanRemovalNoted         string // "an earlier check left a comment on it"
	PlanRemovalMergedWait    string // "PR %s (package removal) is merged, but ..." (pull request link)
	PlanRemovalMismatch      string // "PR %s (package removal) is merged, but ..." (pull request link)
	PlanRemovalMergedUnknown string // "PR %s (package removal) is merged; whether ..." (pull request link)
	PlanRemovalLeft          string // "still present: %s"
	PlanRemovalMissing       string // "missing: %s"
	PlanRemovalNotProposed   string // "Build stages with no package removal proposed: %s" (reasons with counts)
	PlanRemovalReasonCount   string // "%[1]s ×%[2]d" (reason, count)
	PlanBaseLayersMismatch   string // "the running image was not built from %s, which the FROM names (...)" (base image reference)
	PlanRebuildRuntime       string // "%[1]s has %[2]s %[3]s now; ... %[5]d of the %[6]d findings of %[2]s %[4]s are expected to disappear ..." (base ref, runtime, base version, installed version, disappearing, total)
	PlanRuntimeEOL           string // "%[1]s reached the end of its support on %[2]s; upgrade the runtime before updating" (runtime name, date)
	PlanRuntimeEOLNoDate     string // the same for a runtime the table has no date for (runtime name)
	PlanRubyCooldown         string // "a version the update brings in was published less than %d days ago, the cooldown the Gemfile sets" (days)
	PlanComposerCooldown     string // "a version the update brings in was published less than %s ago, the cooldown period composer.json sets" (period)
	PlanComposerSeveral      string // "%[1]s %[2]s: the same version is also in another installed.json of the image, so which copy updating %[3]s fixes cannot be told" (name, installed, file)
	PeriodDays               string // "%d days"
	PeriodHours              string // "%d hours"
	PeriodMinutes            string // "%d minutes"
	PeriodSeconds            string // "%d seconds"
	PeriodDay                string // "1 day"
	PeriodHour               string // "1 hour"
	PeriodMinute             string // "1 minute"
	PeriodSecond             string // "1 second"

	// Conditions that stop pull request writes.
	PlanPRProblemLine       string // "⚠️ Pull request writes are stopped: %s" (the joined reasons)
	PlanPRProblemJoin       string // "; " (between the reasons)
	PlanPRProblemBlocked    string // "a repository, branch or pull request is not in the expected state"
	PlanPRProblemStorage    string // "the pull request records could not be saved"
	PlanPRProblemFull       string // "the operation log is full"
	PlanPRProblemUnverified string // "existing pull requests could not be verified"
}

// enMessages is the historical English wording, unchanged byte-for-byte from
// what this package printed before the language dictionary existed. Every
// golden test in testdata/golden pins this text; do not edit a value here
// without regenerating every affected golden file and checking each one by
// eye.
var enMessages = messages{
	Lang:                       LanguageEN,
	HeaderNamed:                "🛡️ *KestreLynx* [%[1]s] — scan results for %[2]s\n",
	HeaderDefault:              "🛡️ *KestreLynx* — scan results for %s\n",
	RoleEverythingOpen:         "Everything currently open.",
	RoleChangesSinceLastScan:   "Changes since the last scan.",
	ImagesScannedAffected:      "%[1]d images scanned, %[2]d affected\n",
	AllClear:                   "\n✅ All clear (no HIGH/CRITICAL vulnerabilities found)\n",
	LowerRiskSummarizedWebhook: "\n_%d lower-risk fix(es) summarized — full list in the generic webhook payload._\n",
	LowerRiskSummarized:        "\n_%d lower-risk fix(es) summarized._\n",

	NoChangesSinceLastScan:  "\nNo changes since last scan.\n",
	HeadingNewEOSL:          "\n*⛔ New: base OS end-of-life (top priority)*\n",
	WeeklyFullReportHeading: "\n*📋 Weekly full report — everything currently open*\n",

	ReplacedHeading: "\n*🔄 Image content changed (%d)*\n",
	ReplacedLine:    "• %[1]s: image updated (%[2]s → %[3]s)\n",

	RefChangeLine: "🔄 Image reference updated: %[1]s %[2]s → %[3]s (history carried over)\n",

	UnconfirmedRefsLine:   "⏳ unconfirmed this cycle, holding previous findings — %s\n",
	RuntimeUncheckedLine:  "ℹ️ Advisories for %[1]s could not be fetched, so the runtime of %[2]d image(s) was not checked.\n",
	RuntimeDeferredLine:   "ℹ️ Reading the Java runtime of %[1]d image(s) was postponed to the next scan.\n",
	RuntimeUnreadableLine: "ℹ️ The Java runtime of %[1]d image(s) cannot be read.\n",
	RuntimeRetiredLine:    "ℹ️ Stopped checking the Java runtime of %[1]d image(s) because it changed to a distribution that is not checked.\n",
	RuntimeNameSeparator:  ", ",

	NewSinceLastScanHeading: "\n*🆕 New since last scan (%d)*\n",
	MoreCount:               " (+%d more)",
	EscalatedTo:             "⬆️ escalated to %s",
	FixNowAvailable:         "fix now available",
	Unmuted:                 "↩️ Unmuted (%s)",

	ResolvedHeading:       "\n*✅ Resolved since last scan (%d)*\n",
	BaseOSNoLongerEOL:     "• %s — base OS no longer EOL\n",
	ResolvedImagePackages: "• %[1]s: %[2]s\n",
	NoLongerEndOfLife:     "• %[1]s: %[2]s — no longer end-of-life\n",

	OpenNowUnconfirmedHolding: "\n📌 Open now: unconfirmed — holding previous findings until re-confirmed\n",
	OpenNowNotRescanned:       "\n📌 Open now: not re-scanned — holding previous findings until the next successful scan\n",
	OpenNowAllClear:           "\n🎉 Open now: none — all clear\n",
	OpenNowCriticalHigh:       "CRITICAL %[1]d / HIGH %[2]d%[4]s across %[3]d image(s)",
	OpenNowSevExtra:           " / %[1]s %[2]d",
	OpenNowPrefix:             "\n📌 Open now: %s",
	OldestUnresolvedStale:     " — ⏰ oldest unresolved %d day(s)",
	OldestUnresolved:          " — oldest unresolved %d day(s)",
	DetailsInWebhook:          "_Details in the generic webhook payload._\n",

	SegEOLBase:    "⛔ %d EOL base",
	SegEOLPackage: "⛔ %d EOL package",
	SegCritical:   "🔴 %d CRITICAL",
	SegNeedCare:   "🟠 %d need care",
	SegSafe:       "🟢 %d safe",
	SegWatch:      "👀 %d watch",
	SegLow:        "🔕 %d low",
	PriorityLine:  "*Priority:* %s\n",

	ScanFailuresHeading:    "\n*⚠️ %d image(s) could not be scanned (vulnerabilities not checked)*\n",
	ScanFailureCauseLine:   "• %s\n",
	ScanFailureItem:        "  • %[1]s — %[2]s\n",
	ScanFailureItemImage:   "  • %s\n",
	ScanCauseLocalRegistry: "Images in the local registry (%s) cannot be fetched by KestreLynx",
	ScanCauseRegistryAuth:  "No valid login for the registry (%s), so the images could not be fetched",
	ScanCauseNotFound:      "The images were not found in the registry (%s)",
	ScanCauseRateLimited:   "The registry (%s) refused too many requests, so the images could not be fetched",
	ScanCauseUnreachable:   "Could not connect to the registry (%s), so the images could not be fetched",
	ScanCauseVulnDB:        "Could not get the vulnerability database",
	ScanCauseMismatch:      "The image scanned did not match the one running",
	ScanCauseUnknown:       "The cause could not be determined (see the log)",
	WorkloadCompose:        "Compose %s",
	WorkloadContainer:      "container %s",

	ActionableTitle:     "✅ Actionable now (fixed)",
	WatchSectionTitle:   "ℹ️ No fix yet (affected / waiting on upstream)",
	WontFixSectionTitle: "🔕 No fix planned for this OS release (will_not_fix)",

	RiskDistroUpdate: "🟢 upgrade: distro security patch",
	RiskSafe:         "🟢 upgrade: low-risk",
	RiskCaution:      "🟠 upgrade: major version bump — needs care",
	RiskUnknown:      "⚪ upgrade: risk unknown",

	EOLPackageText:   "end-of-life: no fix planned for this release",
	EOLRuntimeText:   "end-of-life: no fix will be released for this series, so the series has to be upgraded (manual)",
	EOLSectionReason: "no fix will be released for this release",

	SegActNow:            "🚨 %d act now",
	IntelDegradedWarning: "⚠️ Vulnerability intel (KEV/EPSS) unavailable — severity-only triage, nothing demoted to low\n",
	IntelKEVUnavailable:  "⚠️ CISA KEV data unavailable — act-now detection may be incomplete\n",
	IntelEPSSUnavailable: "⚠️ EPSS data unavailable — triage is using KEV and severity only\n",
	IntelStale:           "\n_Intel data is %d day(s) old (feeds unreachable)._\n",

	ActNowHeading:       "\n*🚨 Act now (%d) — exploited or likely to be*\n",
	WatchHeading:        "\n*👀 Watch (%d) — not urgent, keep an eye on*\n",
	LowHeading:          "\n*🔕 Low priority (%[1]d)* — %[2]d finding(s) across %[3]d image(s), no exploitation signal (not in KEV, EPSS below threshold).",
	TriageLowInUseCount: " · ▶ %d in use",

	VendorAdvisoryLinkLabel: "vendor advisory",
	EvidenceSeverityOnly:    "severity only (intel unavailable)",
	EvidenceKEV:             "CISA KEV (exploited in the wild)",
	EvidenceEPSSPrefix:      "EPSS %s",
	EvidenceRansomware:      "🧨 ransomware campaign",

	OpenNowActNow:          "🚨 %d act-now",
	OldestActNowWatchStale: " — ⏰ oldest act-now/watch unresolved %d day(s)",
	OldestActNowWatch:      " — oldest act-now/watch unresolved %d day(s)",
	PriorityLabelActNow:    "ACT NOW",
	PriorityLabelWatch:     "WATCH",
	PriorityLabelLow:       "LOW",

	EOSLHeading:               "\n*⛔ Base OS end-of-life (top priority)*\n",
	EOLPackageHeading:         "\n*⛔ Package end-of-life (%[1]d) — %[2]s*\n",
	EOLPackagesChangedHeading: "\n*⛔ New: package end-of-life (%[1]d) — %[2]s*\n",
	EOLFoldNewPackages:        "%d package(s) newly end-of-life",
	EOLFoldWithNewCVEs:        "%d end-of-life package(s) with new CVEs",

	ThreadTitle:              "📊 *Everything open now — %s*",
	EOLBaseImagesHeading:     "*⛔ EOL base images (%d)*",
	MutedLine:                "🔇 Muted — no fix available and not in use for 7+ days: %d\n",
	ThreadActNowHeading:      "*🚨 ACT NOW (%d) — exploited or likely to be*",
	ThreadWatchHeading:       "*👀 WATCH (%d) — not urgent, keep an eye on*",
	ThreadLowHeading:         "\n*🔕 LOW (%d)* — no exploitation signal",
	ThreadLowDetailsSuffix:   "; details in the generic webhook payload",
	ThreadLowInUseCount:      "▶ in use among low: %d\n",
	EOLPackagesThreadHeading: "*⛔ EOL packages (%[1]d) — %[2]s*",
	ThreadContinued:          " _(cont.)_",

	RuntimeWarningUnavailable:       "⚠️ Runtime evidence unavailable: %s\n",
	RuntimeWarningEventsUnavailable: "⚠️ Short-lived programs are not observed (eBPF unavailable: %s); using sampling only\n",

	NewReleaseLine: "⬆️ KestreLynx %[1]s is available (running %[2]s)\n",

	StatusTextNotReporting:      "the Sensor has not reported yet",
	StatusTextEvidenceInvalid:   "the evidence file failed validation",
	StatusTextStale:             "the Sensor's last report is stale",
	StatusTextPermissionDenied:  "the Sensor's reads are being denied",
	StatusTextIsolationFailed:   "the Sensor's sandbox failed to start",
	StatusTextIsolationDegraded: "the Sensor's sandbox is running degraded",
	StatusTextDegraded:          "the Sensor is degraded",
	StatusTextOK:                "ok",
	StatusTextUnknown:           "unknown",

	ReasonSensorNotReporting:   "sensor not reporting",
	ReasonSensorStale:          "sensor report is stale",
	ReasonEvidenceInvalid:      "evidence invalid",
	ReasonIsolationFailed:      "sensor isolation failed",
	ReasonPermissionDenied:     "permission denied",
	ReasonInitializing:         "index not built yet",
	ReasonStalled:              "worker stalled",
	ReasonParseFailed:          "package database parse failed",
	ReasonTruncated:            "evidence truncated",
	ReasonIncomplete:           "evidence incomplete",
	ReasonGenerationUnverified: "container generation unverified",
	ReasonContainerNotObserved: "container not observed",
	ReasonDBAbsent:             "package database absent",
	ReasonDBError:              "package database error",
	ReasonDBUnsupported:        "package database unsupported",
	ReasonNoFileList:           "no file list for this package",
	ReasonAttributionAmbiguous: "multiple owners",
	ReasonFileReplaced:         "file replaced",
	ReasonVersionMismatch:      "version mismatch",
	ReasonEcosystemUnmapped:    "ecosystem not mapped",
	ReasonBinaryPathUnknown:    "binary path unknown",
	ReasonUnknown:              "unknown",

	EventsReasonKernelUnsupported: "kernel unsupported",
	EventsReasonBTFMissing:        "BTF missing",
	EventsReasonPermission:        "permission denied",
	EventsReasonAttachFailed:      "attach failed",
	EventsReasonCgroupV1:          "cgroup v1",
	EventsReasonUnknown:           "unknown",

	KindRunningAs:        "running as",
	KindLoadedBy:         "loaded by",
	KindExecutedEvt:      "executed",
	KindLibraryLoadEvent: "library loaded",
	KindBinaryRunning:    "in running binary",
	KindBinaryExecuted:   "binary executed",
	KindRuntimeRunning:   "runtime is running",
	KindRuntimeExecuted:  "runtime executed",
	RuntimeInUseFallback: "in use",
	InUsePrefix:          "▶ in use (%s)",
	InUseFallbackArrow:   "▶ in use",
	HighPrivilegeNote:    "runs with elevated privilege",
	LastConfirmedPrefix:  "last confirmed %s",

	UnattrRunning:             "running",
	UnattrLoadedAsLibrary:     "loaded as a library",
	UnattrExecuted:            "executed",
	UnattrLibraryLoadObserved: "library load observed",
	ProcessesPrefix:           "processes: %s",

	ShortWordRunning:  "running",
	ShortWordLoaded:   "loaded",
	ShortWordExecuted: "executed",

	ExposurePublishedAll:      "published on all interfaces",
	ExposurePublishedLoopback: "published on loopback only",
	ExposureListening:         "listening (not published)",

	UnmutedNowInUse:                "now in use",
	UnmutedActNow:                  "act now",
	UnmutedFixAvailable:            "fix available",
	UnmutedNowEndOfLife:            "now end-of-life",
	UnmutedInsufficientObservation: "insufficient observation",
	UnmutedNotEligible:             "not an eligible status",
	RuntimeSummaryCounts:           "\n🔎 Runtime: ▶ %[1]d in use · %[2]d not observed · %[3]d unavailable\n",
	RuntimeSummaryNote:             "_In use: an OS package is executed or loaded by a running program; a language package is in a running binary or its runtime (python, node, java, …) is running. Not observed covers the observation window only and does not mean unused._\n",

	ThreadNotObserved:        "▷ not observed",
	ThreadRuntimeUnavailable: "▷ runtime evidence unavailable (%s)",

	ThreadPostedNotice: "\n_📊 Everything open now is in this message's thread ↓_\n",
	LastReportLink:     "\n🔗 Everything open as of the last report → <%s|thread>\n",

	LblImage:       "Image",
	LblInstalled:   "Installed",
	LblFixed:       "Fixed in",
	LblFixedNone:   "none",
	LblUpgradeRisk: "Upgrade risk",
	LblFindings:    "Findings",
	LblCVEs:        "CVEs",
	CardCVEsMore:   "+%d more",
	LblRuntime:     "Runtime",
	LblEvidence:    "Evidence",
	LblExposure:    "Exposure",
	LblPrivilege:   "Privilege",
	LblLastSeen:    "Last seen",
	LblChange:      "Change",
	LblDetails:     "Details",
	LblStatus:      "Status",
	LblAction:      "Action",
	LblLocation:    "Location",

	RiskValueDistroUpdate: "🟢 distro security patch",
	RiskValueSafe:         "🟢 low-risk",
	RiskValueCaution:      "🟠 major version bump — needs care",
	RiskValueUnknown:      "⚪ risk unknown",

	FixNoteMitigate:   "consider mitigation",
	FixNoteWontFix:    "no fix planned for this OS release, consider replacing",
	FixNoteEOL:        "end-of-life: no fix planned for this release, consider a supported version",
	FixNoteEOLRuntime: "end-of-life: no fix will be released for this series, so the series has to be upgraded (manual)",

	CardNewCVEs:     "new CVEs: %s",
	CardSeeActNow:   "🚨 see Act now",
	CardEOSLStatus:  "base OS is EOL (no more security updates coming)",
	CardFoldedEOL:   "includes %d end-of-life package(s)",
	CardNewEOSLNote: "includes %d newly end-of-life package(s)",
	CardBaseEOL:     "base OS already EOL",
	CardCollapsed:   "+%[1]d lower-risk fixes (%[2]s): %[3]s",
	CardCounts:      "CRITICAL %[1]d / HIGH %[2]d",
	CardBaseWait:    "waiting for a newer base image of %[1]s %[2]s (no newer tag in the same series)",

	CardSubjectBase:        "base image",
	CardSubjectImage:       "image",
	CardNewerResolved:      "%[1]s %[2]s %[3]s → %[4]s resolves it",
	CardNewerPartial:       "%[1]s %[2]s %[3]s → %[4]s resolves part of it",
	CardNewerWait:          "waiting for a newer %[1]s of %[2]s %[3]s",
	CardNewerWaitUntagged:  "waiting for a newer %[1]s of %[2]s",
	CardPartialClause:      "%[1]d of %[2]d",
	CardChangeMinor:        "minor update",
	CardChangeMajor:        "major update",
	CardOwnNoNewer:         "no newer tag in the same series",
	CardOwnNotFixed:        "not resolved by the newer tag of the same series",
	CardWithNew:            "with new findings",
	CardBaseCompared:       "base images compared",
	CardCheckedNotFixed:    "not resolved in the checked tag(s) %s either",
	CardOwnCheckedNotFixed: "not resolved by the newer tag of the same series or the checked tag(s) %s",
	CardNoNewerSeries:      "no newer tag in the same series or in a newer series of the same form",
	CardClauseWrap:         " (%s)",
	CardClauseJoin:         ", ",
	CardTagJoin:            " and ",
	CardNewerUnknown:       "whether %[1]s %[2]s %[3]s → %[4]s resolves it could not be confirmed",
	CardSameSeriesNotFixed: "not resolved in %s of the same series",

	CardPullResolved:       "pulling %[1]s %[2]s %[3]s again resolves it",
	CardPullPartial:        "pulling %[1]s %[2]s %[3]s again resolves part of it",
	CardPullUnknown:        "whether pulling %[1]s %[2]s %[3]s again resolves it could not be confirmed",
	CardContentWait:        "waiting for new content of %[1]s %[2]s %[3]s",
	CardPullNotFixed:       "pulling again does not resolve it",
	CardSameContentRunning: "the tag has the same content as the running image",
	CardOwnSameContent:     "the newer tag of the same series has the same content",
	CardCommitTag:          "%[1]s %[2]s %[3]s needs to be changed to a newer tag",
	CardCommitTagNoNewer:   "the tag names one commit, so no newer tag can be chosen automatically",
	CardDecisionClause:     "decision needed: %s",
	CardImageDecision:      "updating image %s needs a decision",
	CardPullDecision:       "pulling image %[1]s %[2]s again needs a decision",
	CardNotChecked:         "a newer %s has not been checked",
	CardCheckFailed:        "a newer %s could not be checked",
	CardCheckLater:         "a newer %s will be checked in a later run",

	CardBaseDecision:          "updating the base image needs a decision",
	CardBaseContentUnchanged:  "the tag's content has not changed since the image was built",
	CardRebuildResolved:       "a rebuild is expected to resolve it",
	CardRebuildFixedInBase:    "fixed in the current base image %[1]s %[2]s",
	CardRebuildPartial:        "a rebuild is expected to resolve part of it",
	CardRebuildComparedBase:   "compared with the current base image %[1]s %[2]s",
	CardRebuildStillPresent:   "still present in its current content",
	CardRebuildUnknown:        "whether a rebuild resolves it could not be confirmed",
	CardRebuildNotInBase:      "the current base image has no package at the same location",
	CardRebuildUpgrade:        "a rebuild without the build cache is expected to resolve it",
	CardRebuildUpgradeBy:      "the Dockerfile runs %s",
	CardRebuildCIStarted:      "started %s in CI",
	CardRebuildCIRunSuccess:   "the run of %s in CI succeeded",
	CardRebuildCIRunFailure:   "the run of %s in CI failed",
	CardRebuildCIRunCancelled: "the run of %s in CI was cancelled",
	CardRebuildCIUnknown:      "whether %s started in CI is not known",
	CardRebuildCIRefused:      "could not start %s in CI: %s",
	CardRebuildCISkipped:      "did not start %s in CI: %s",

	CardLangPR:               "updated to %[2]s in Pull Request %[1]s",
	CardLangPRMerged:         "updated to %[2]s in Pull Request %[1]s; merged, but not yet in the running image",
	CardLangPRClosed:         "the update to %[2]s in Pull Request %[1]s was closed without merging",
	CardLangPRReplaced:       "the update to %[2]s in Pull Request %[1]s was closed without merging and replaced by %[3]s",
	CardLangCandidate:        "candidate to update to %[2]s through %[1]s",
	CardLangRemoved:          "no longer used after the update of %[1]s",
	CardLangCandidateAtLeast: "candidate to update to %[2]s or later through %[1]s",
	CardLangRebuild:          "a rebuild is expected to install %s or later",
	CardLangOutOfReach:       "updating %s cannot fix it",
	CardLangNotAutomatic:     "it could not be fixed automatically through %s",
	CardLangItemFailed:       "%s could not be updated",
	CardLangItemLater:        "updating %s is deferred to a later run",
	CardLangRubySide:         "the copy Ruby itself bundles stays (%s)",
	CardLangUnknownSideFile:  "whether updating %[1]s also fixes the copy found in another place cannot be told (%[2]s)",
	CardLangUnknownSide:      "whether this pull request fixes the copy found in another place cannot be told (%s)",
	CardLangSeveral:          "the same version is also in another installed.json of the image, so which copy updating %s fixes cannot be told",
	CardLangUnconfirmed:      "the update to %s could not be confirmed",

	CardPR:                "Pull Request %s",
	CardPRMergedRunning:   "Pull Request %s is merged; the running image has not been updated",
	CardPRMergedRebuild:   "Pull Request %s is merged; waiting for the image to be rebuilt",
	CardRemovalPR:         "removal proposed in Pull Request %s",
	CardRemovalRecheck:    "Pull Request %s, which removes it, needs another look",
	CardRemovalMergedWait: "removal merged in Pull Request %s; waiting for the image to be rebuilt",
	CardRemovalMismatch:   "removal merged in Pull Request %s, but the rebuilt image does not match it",
	CardPRClosed:          "Pull Request %s was closed without merging",
	CardPRReplaced:        "Pull Request %[1]s was closed without merging and replaced by %[2]s",
	CardPRModified:        "Pull Request %s differs from its original content",
	CardPRNotCreated:      "Pull Request not created: %s",
	CardPRWontCreate:      "Pull Request will not be created: %s",
	CardPRUnconfirmed:     "Pull Request creation is unconfirmed: %s",

	CardGlobalBundledVersion: "bundled with %[1]s %[2]s (%[3]s); updating %[4]s will not fix it",
	CardGlobalBundled:        "bundled with %[1]s (%[2]s); updating %[3]s will not fix it",
	CardGlobalSelf:           "%[2]s itself in %[1]s; updating %[3]s will not fix it",
	CardDependencyFiles:      "the dependency files",
	CardAgeLine:              "⏱ open %[1]d day(s) · first seen %[2]s",
	CardAgeToday:             "⏱ first seen today",
	ChannelContinued:         " _(cont. %[1]d/%[2]d)_",

	FbFull:               "KestreLynx %[1]s %[2]s — %[3]s",
	FbPlain:              "KestreLynx %[1]s %[2]s",
	FbContinued:          "KestreLynx %[1]s %[2]s (cont. %[3]d/%[4]d)",
	FbRoleEverythingOpen: "Everything currently open",
	FbRoleChanges:        "Changes since the last scan",
	FbRoleNoChanges:      "No changes since last scan",
	FbRoleWeekly:         "📋 Weekly full report — everything currently open",
	FbSegNew:             "🆕 %d new",
	FbSegResolved:        "✅ %d resolved",
	FbSegScanFailed:      "⚠️ %d image(s) not scanned",
	FbSegEOLNew:          "⛔ %d new EOL",
	FbSegReplaced:        "🔄 %d image(s) updated",
	FbSegRefChanged:      "🔄 %d reference update(s)",
	FbSegActionable:      "✅ %d fixable",
	FbSegNoFix:           "ℹ️ %d no fix yet",
	FbSegWontFix:         "🔕 %d with no fix planned for this OS release",
	FbThread:             "%[1]s — %[2]s · %[3]s",
	FbThreadCont:         " (cont.)",
	FbThreadMoreImage:    " +%d more image(s)",
	FbThreadPackages:     " (%d package(s))",
	ShortEOLBase:         "⛔ EOL base",
	ShortEOLPackage:      "⛔ EOL packages",

	PlanHeading:          "*🔧 Fix plan*",
	PlanNothing:          "No updates to propose.",
	PlanNotSaved:         "_The fix plan could not be saved._",
	PlanUnavailableDB:    "_Fix plan unavailable this cycle: the scan databases could not be prepared._",
	PlanUnavailableOther: "_Fix plan unavailable this cycle._",
	PlanFallback:         "KestreLynx %[1]s fix plan — %[2]s",
	PlanFallbackCont:     "KestreLynx %[1]s fix plan (%[2]d/%[3]d)",

	PlanPRCounts:         "Pull requests: %s",
	PlanPRSegCreated:     "%d created",
	PlanPRSegOpen:        "%d open",
	PlanPRSegMerged:      "%d merged",
	PlanPRSegClosed:      "%d closed without merging",
	PlanPRSegManual:      "%d need a decision",
	PlanPRSegDeferred:    "%d deferred",
	PlanPRSegBlocked:     "%d blocked or failed",
	PlanCounts:           "%s",
	PlanSegCandidate:     "%d update candidate(s)",
	PlanSegRepull:        "%d re-pull",
	PlanSegRebuild:       "%d rebuild",
	PlanSegDecide:        "%d need a decision",
	PlanSegNotComparable: "%d not comparable",
	PlanSegFailed:        "%d failed",
	PlanSegDeferred:      "%d deferred",
	PlanSegNewerSeries:   "%d resolved in a newer series",

	PlanLblService:       "Service",
	PlanLblFile:          "File to change",
	PlanLblPR:            "Pull request",
	PlanLblUpdate:        "Update",
	PlanLblCandidate:     "Update candidate",
	PlanLblRepull:        "Re-pull",
	PlanLblRebuild:       "Rebuild",
	PlanLblDecide:        "Needs a decision",
	PlanLblNotComparable: "Not comparable",
	PlanLblFailed:        "Failed",
	PlanLblDeferred:      "Deferred",
	PlanLblMajor:         "⚠️ Major version change",
	PlanLblPullPolicy:    "Pull policy",
	PlanLblManagedBy:     "Managed by (from markers)",
	PlanLblNewerSeries:   "Newer series",

	PlanPullRestart:              "restarting the Pods pulls the new content",
	PlanPullChangeTag:            "nodes keep the image they have, so a restart does not help; a fixed tag or a digest is needed",
	PlanPullImportToNode:         "the image has to be brought to the node",
	PlanPullValue:                "%[1]s: %[2]s (%[3]s)",
	PlanOwnerHelm:                "Helm release %[1]s (%[2]s)",
	PlanOwnerArgoCD:              "Argo CD app %s",
	PlanOwnerFluxKust:            "Flux Kustomization %[2]s/%[1]s",
	PlanOwnerFluxHelm:            "Flux HelmRelease %[2]s/%[1]s",
	PlanManagedValue:             "%[1]s: %[2]s",
	PlanFileValue:                "%[2]s in %[1]s",
	PlanPRValue:                  "%[1]s (%[2]s)",
	PlanPRStatusCreated:          "opened now",
	PlanPRStatusOpen:             "open",
	PlanPRStatusMerged:           "merged",
	PlanPRStatusClosed:           "closed without merging",
	PlanChange:                   "%[1]s %[2]s → %[3]s",
	PlanBaseImageValue:           "base image %[1]s %[2]s → %[3]s",
	PlanListSep:                  ", ",
	PlanMore:                     " and %d more",
	PlanMajorZero:                "%s (0.x minor change)",
	PlanMajorEdit:                "%[1]s specifier %[2]s → %[3]s (%[4]s)",
	PlanResolves:                 "resolves %d finding(s)",
	PlanResolvesPartial:          "resolves %[1]d of %[2]d findings",
	PlanKEVClause:                "%d KEV",
	PlanUndetectedClause:         "%d not detected on the running image",
	PlanClauseJoin:               ", ",
	PlanClauseWrap:               " (%s)",
	PlanNewerMinor:               "minor update",
	PlanNewerMajor:               "major update",
	PlanNewerUnverified:          "compatibility not checked",
	PlanNewerBaseCompared:        "base images compared, the rebuilt image not checked",
	PlanNewerWithNew:             "%[1]s in a newer series resolves %[2]d finding(s) and adds %[3]d",
	PlanPackageReason:            "%[1]s %[2]s → %[3]s: %[4]s%[5]s",
	PlanLockfileUnchanged:        " (the lockfile did not change)",
	PlanLeftOut:                  "%[1]s %[2]s → %[3]s left out because %[4]s",
	PlanBOMRaise:                 " (raising %[1]s to %[2]s reaches it)",
	PlanChangeWith:               "%[1]s %[2]s → %[3]s (with %[4]s)",
	PlanChangeRemoved:            "%[1]s %[2]s is no longer used",
	PlanHeldBy:                   " (%s)",
	PlanHold:                     "%[1]s %[2]s requires %[3]s %[4]s",
	PlanChangeRemovedWith:        "%[1]s %[2]s is no longer used (with %[3]s)",
	PlanChainHeldBack:            "%[1]s %[2]s cannot be raised to the fixed %[3]s (the dependent %[4]s limits the version of %[1]s)",
	PlanChainNotFixedTops:        "%[1]s %[2]s → %[3]s: re-resolving %[4]s within the project's ranges did not reach the fixed version this time",
	PlanOtherMajor:               "%[1]s %[2]s has its fixes only in another major version (%[3]s)",
	PlanOtherMajorDirect:         "%[1]s %[2]s has its fixes only in another major version (%[3]s) (go.mod requires it directly, so the imports need rewriting)",
	PlanOtherMajorHeld:           "%[1]s %[2]s has its fixes only in another major version (%[3]s) (the dependent %[4]s uses it)",
	PlanOtherSeries:              "per the vulnerability data, newer versions in the %[4]s series do not fix %[1]s %[2]s (fixed version: %[3]s)",
	PlanOtherSeriesEach:          "per the vulnerability data, newer versions in the %[4]s series do not fix %[1]s %[2]s (fixed version of each vulnerability: %[3]s)",
	PlanGoLineRaised:             "%[1]s %[2]s cannot be raised to the fixed %[3]s without raising the go line of go.mod to %[4]s (the go.mod of %[5]s %[6]s declares go %[4]s; the running binaries were built with Go %[7]s)",
	PlanGoLineRaisedUnknown:      "%[1]s %[2]s cannot be raised to the fixed %[3]s without raising the go line of go.mod to %[4]s (the go.mod of %[5]s %[6]s declares go %[4]s; the Go the running binaries were built with is not known)",
	PlanGoRuntimeMissing:         "%[1]s %[2]s needs Go %[4]s to be raised to the fixed %[3]s (the go.mod of %[5]s %[6]s declares it, and no supported Go is that new)",
	PlanDecidedByParent:          "%[1]s %[2]s cannot be raised to the fixed %[3]s (the version is decided by the parent pom %[4]s %[5]s)",
	PlanDecidedByBOM:             "%[1]s %[2]s cannot be raised to the fixed %[3]s (the version is decided by the BOM %[4]s %[5]s)",
	PlanDecidedBySpringBoot:      "%[1]s %[2]s cannot be raised to the fixed %[3]s (the version is decided by the BOM of Spring Boot %[5]s)",
	PlanHintSameMinor:            "newest in the same minor version",
	PlanUsedBy:                   "%[1]s %[2]s cannot be raised to the fixed %[3]s (the dependent %[4]s uses %[1]s %[5]s)",
	PlanUsedByIn:                 "%[1]s %[2]s cannot be raised to the fixed %[3]s (in %[6]s, the dependent %[4]s uses %[1]s %[5]s)",
	PlanDeclaredIn:               "%[1]s %[2]s cannot be raised to the fixed %[3]s (%[4]s declares %[1]s %[2]s directly)",
	PlanHintSetsFix:              "specifies a fixed version",
	PlanHintSetsNoFix:            "does not specify a fixed version",
	PlanHintNotSet:               "does not specify %s",
	PlanHintRelease:              "%[1]s %[2]s (%[3]s): %[4]s",
	PlanHintInSpec:               "newest within the range %s specifies",
	PlanHintLatest:               "newest",
	PlanHintFixes:                "can use a fixed %s",
	PlanHintFixesNotRaised:       "can use a fixed %s, but this update did not raise it",
	PlanHintNoFix:                "cannot use a fixed %s",
	PlanHintDropped:              "does not use %s directly",
	PlanHintVia:                  "which release of %[1]s brings in this %[2]s is not checked",
	PlanHintBullet:               "  • %s",
	PlanTrialRun:                 "%[1]sthe cargo update below %[2]s (resolution checked with the cargo of Rust %[3]s)",
	PlanTrialRaise:               "with %s in Cargo.toml, ",
	PlanTrialRaiseItem:           "%[1]s raised to %[2]s",
	PlanTrialKeep:                "without changing Cargo.toml, ",
	PlanTrialUses:                "brings in a fixed %s",
	PlanTrialGone:                "drops %s",
	PlanTrialGoneCratesIO:        "drops %s of crates.io",
	PlanTrialNotFixedRaised:      "with %[1]s in Cargo.toml, a vulnerable version is still used (tried with the cargo of Rust %[2]s%[3]s)",
	PlanTrialNotFixedUnlock:      "after unlocking the dependencies, a vulnerable version is still used (tried with the cargo of Rust %[1]s%[2]s)",
	PlanTrialSep:                 "; ",
	PlanTrialHolder:              "%[1]s %[2]s still uses %[3]s %[4]s",
	PlanTrialHolderVia:           "%[2]s %[3]s through %[1]s still uses %[4]s %[5]s",
	PlanTrialHolderMember:        "the member %[1]s %[2]s uses %[3]s %[4]s directly",
	PlanTrialNoRelease:           "%s has no newer stable release that is not yanked",
	PlanTrialNoReleaseFeatures:   "%s has no newer stable release, not yanked, with the features in use",
	PlanTrialNotRewritable:       "the declarations of %s cannot be rewritten",
	PlanTrialTogether:            "with all of the raises above at once, a vulnerable version of %[1]s is still used (tried with the cargo of Rust %[2]s)",
	PlanChainRejected:            "%[1]s %[2]s → %[3]s needs %[4]s updated as well, and that update was not adopted because %[5]s",
	PlanChainHeld:                "%[1]s %[2]s → %[3]s is held back by %[4]s, and updating %[4]s was not tried because %[5]s",
	PlanChainWaiting:             "%[1]s %[2]s → %[3]s needs %[4]s updated as well; a version it brings in is less than 72 hours old, so it is tried again after %[5]s",
	PlanNotUpdated:               "%[1]s %[2]s cannot be raised to the fixed %[3]s (the cause could not be determined)",
	PlanNotInFile:                "packages that are not in %s (they probably came into the image by a route other than the lockfile, so updating the lockfile cannot fix them)",
	PlanWrongVersion:             "packages whose version in the image differs from %s (the image may not have been built from the current %[1]s, so rebuild it and check again)",
	PlanBulletVersions:           "  • %[1]s: the image has %[2]s, %[3]s has %[4]s",
	PlanBullet:                   "  • %[1]s %[2]s",
	PlanRebuildValue:             "%[1]s %[2]s: a rebuild is expected to pick up %[3]s or later",
	PlanDockerfileRebuild:        "the base of the running image does not match the latest %s; rebuilding with `docker compose build --pull` picks up the current base",
	PlanDockerfileRebuildMapping: "the base of the running image does not match the latest %s; pull the base again, rebuild the image (for example with `docker build --pull`) and deploy it again",
	PlanDockerfileRebuildMixed:   "the base of the running image does not match the latest %s; rebuild with `docker compose build --pull` for the Compose services and with `docker build --pull` or the like for the `docker run` containers, then recreate the containers",
	PlanRebuildUnchecked:         " (which findings disappear could not be confirmed)",
	PlanRebuildPartial:           " (some findings could not be confirmed)",
	PlanRebuildCIStarted:         "started `%[1]s` in CI",
	PlanRebuildCIWithRun:         "%[1]s (%[2]s)",
	PlanRebuildCIRunLink:         "view run",
	PlanRebuildCIRunSuccess:      "the run of `%[1]s` in CI succeeded",
	PlanRebuildCIRunFailure:      "the run of `%[1]s` in CI failed",
	PlanRebuildCIRunCancelled:    "the run of `%[1]s` in CI was cancelled",
	PlanRebuildCIRunUnknown:      "how the run of `%[1]s` in CI ended could not be read",
	PlanRebuildCIThen:            "%[1]s; %[2]s",
	PlanRebuildCINotSeenYet:      "whether the findings are gone from the image is not confirmed yet",
	PlanRebuildCIResolved:        "across all the images this request covers, with each finding looked for in the running images it was expected to leave: %[1]d gone, none remaining (checked %[2]s)",
	PlanRebuildCIRemaining:       "across all the images this request covers, with each finding looked for in the running images it was expected to leave: %[1]d gone, %[2]d remaining (checked %[3]s)",
	PlanRebuildCIExpired:         "checking ended %[1]d days after the request",
	PlanRebuildCIUnknown:         "whether `%[1]s` started in CI is not known (check the workflow's runs on GitHub; it is not started again automatically)",
	PlanRebuildCIRefused:         "could not start `%[1]s` in CI: %[2]s (it is tried again next time)",
	PlanRebuildCISkipped:         "did not start `%[1]s` in CI: %[2]s (it is decided again next time)",
	PlanRebuildCIBlocked:         "did not start `%[1]s` in CI: %[2]s",
	PlanRebuildCIHeading:         "CI rebuilds",
	PlanRebuildCIUnit:            "%[1]s (%[2]s)",
	PlanRebuildCIProblem:         "CI rebuilds are stopped: %s",
	PlanRebuildGone:              "  • gone if the current base's version carries over: %s",
	PlanRebuildRemaining:         "  • also in the current base: %s",
	PlanRebuildNotInBase:         "  • not in the current base: %s",
	PlanRebuildOnlyInBase:        "  • new in the current base: %s",
	PlanRebuildOwner:             "%[1]s %[2]s (%[3]d packages with what it bundles)",
	PlanRebuildOwnerPart:         "%[2]d packages bundled with %[1]s",
	PlanBaseNotDeployed:          "PR %[1]s (base image %[2]s %[3]s → %[4]s) is merged, but the running image is still built from %[3]s",
	PlanLblRemoval:               "Removal",
	PlanLblRemovalCandidate:      "Removal candidate",
	PlanLblRecheck:               "Needs another look",
	PlanRemovalValue:             "%[1]d unobserved package(s), apk del %[2]s",
	PlanSegRemoval:               "%d removal candidate(s)",
	PlanRemovalFindings:          "%d finding(s) expected to go",
	PlanRemovalRecheck:           "PR %[1]s: %[2]s",
	PlanRemovalInUse:             "a container was seen to use %s",
	PlanRemovalBroken:            "it would not be proposed now: %s",
	PlanRemovalDiffers:           "worked out again, the removal differs",
	PlanRemovalNoted:             "an earlier check left a comment on it",
	PlanRemovalMergedWait:        "PR %s (package removal) is merged, but the running image was not rebuilt since",
	PlanRemovalMismatch:          "PR %s (package removal) is merged, but the rebuilt image does not match it",
	PlanRemovalMergedUnknown:     "PR %s (package removal) is merged; whether the running images were rebuilt with it could not be checked",
	PlanRemovalLeft:              "still present: %s",
	PlanRemovalMissing:           "missing: %s",
	PlanRemovalNotProposed:       "Build stages with no package removal proposed: %s",
	PlanRemovalReasonCount:       "%[1]s ×%[2]d",
	PlanBaseLayersMismatch:       "the running image was not built from %s, which the FROM names (the image was not rebuilt after the Dockerfile changed, or the tag was moved after the build)",
	PlanRebuildRuntime:           "%[2]s in the current %[1]s is %[3]s; if the rebuild takes over this version, %[5]d of the %[6]d findings of the detected %[2]s %[4]s are expected to disappear (the rebuilt image is not checked)",
	PlanRuntimeEOL:               "%[1]s reached the end of its support on %[2]s; upgrade the runtime before updating",
	PlanRuntimeEOLNoDate:         "%[1]s is past the end of its support; upgrade the runtime before updating",
	PlanRubyCooldown:             "a version the update brings in was published less than %d days ago, the cooldown the Gemfile sets",
	PlanComposerCooldown:         "a version the update brings in was published less than %s ago, the cooldown period composer.json sets",
	PlanComposerSeveral:          "%[1]s %[2]s: the same version is also in another installed.json of the image, so which copy updating %[3]s fixes cannot be told",
	PeriodDays:                   "%d days",
	PeriodHours:                  "%d hours",
	PeriodMinutes:                "%d minutes",
	PeriodSeconds:                "%d seconds",
	PeriodDay:                    "1 day",
	PeriodHour:                   "1 hour",
	PeriodMinute:                 "1 minute",
	PeriodSecond:                 "1 second",

	PlanPRProblemLine:       "⚠️ Pull request writes are stopped: %s",
	PlanPRProblemJoin:       "; ",
	PlanPRProblemBlocked:    "a repository, branch or pull request is not in the expected state",
	PlanPRProblemStorage:    "the pull request records could not be saved",
	PlanPRProblemFull:       "the operation log is full",
	PlanPRProblemUnverified: "existing pull requests could not be verified",
}

// jaMessages is the Japanese dictionary.
var jaMessages = messages{
	Lang:                       LanguageJA,
	HeaderNamed:                "🛡️ *KestreLynx* [%[1]s] — %[2]sのスキャン結果\n",
	HeaderDefault:              "🛡️ *KestreLynx* — %sのスキャン結果\n",
	RoleEverythingOpen:         "未解決の所見の全体",
	RoleChangesSinceLastScan:   "前回のスキャンからの変化",
	ImagesScannedAffected:      "イメージ%[1]d件をスキャン、%[2]d件に影響あり\n",
	AllClear:                   "\n✅ 問題なし (HIGH/CRITICALの脆弱性なし)\n",
	LowerRiskSummarizedWebhook: "\n_低リスクの修正%d件を集約 — 全件は汎用Webhookのペイロードに記載_\n",
	LowerRiskSummarized:        "\n_低リスクの修正%d件を集約_\n",

	NoChangesSinceLastScan:  "\n前回のスキャンから変化なし\n",
	HeadingNewEOSL:          "\n*⛔ 新規: ベースOSのサポート終了(EOL) (最優先)*\n",
	WeeklyFullReportHeading: "\n*📋 週次全体レポート — 未解決の所見の全体*\n",

	ReplacedHeading: "\n*🔄 イメージの内容が変化 (%d件)*\n",
	ReplacedLine:    "• %[1]s: イメージ更新 (%[2]s → %[3]s)\n",

	RefChangeLine: "🔄 イメージ参照の更新: %[1]s %[2]s → %[3]s(検出履歴を引き継ぎ)\n",

	UnconfirmedRefsLine:   "⏳ 今回は未確認、前回の所見を保持 — %s\n",
	RuntimeUncheckedLine:  "ℹ️ %[1]s の脆弱性情報を取得できなかったため、%[2]d 件のイメージの本体を照合していません。\n",
	RuntimeDeferredLine:   "ℹ️ %[1]d 件のイメージで Java 本体の読み取りを次回に回しました。\n",
	RuntimeUnreadableLine: "ℹ️ %[1]d 件のイメージで Java 本体を読み取れません。\n",
	RuntimeRetiredLine:    "ℹ️ %[1]d 件のイメージで Java 本体が照合しない配布元に変わったため、照合をやめました。\n",
	RuntimeNameSeparator:  "・",

	NewSinceLastScanHeading: "\n*🆕 前回のスキャンからの新規検出 (%d件)*\n",
	MoreCount:               " (ほか +%d件)",
	EscalatedTo:             "⬆️ %sに優先度昇格",
	FixNowAvailable:         "修正版が利用可能",
	Unmuted:                 "↩️ 通知を再開 (%s)",

	ResolvedHeading:       "\n*✅ 前回のスキャンからの解消 (%d件)*\n",
	BaseOSNoLongerEOL:     "• %s — ベースOSのEOLが解消\n",
	ResolvedImagePackages: "• %[1]s: %[2]s\n",
	NoLongerEndOfLife:     "• %[1]s: %[2]s — サポート終了(EOL)が解消\n",

	OpenNowUnconfirmedHolding: "\n📌 現在の未解決: 未確認 — 再確認まで前回の所見を保持\n",
	OpenNowNotRescanned:       "\n📌 現在の未解決: 未再スキャン — 次のスキャン成功まで前回の所見を保持\n",
	OpenNowAllClear:           "\n🎉 現在の未解決: なし — 問題なし\n",
	OpenNowCriticalHigh:       "CRITICAL %[1]d件 / HIGH %[2]d件%[4]s、イメージ%[3]d件",
	OpenNowSevExtra:           " / %[1]s %[2]d件",
	OpenNowPrefix:             "\n📌 現在の未解決: %s",
	OldestUnresolvedStale:     " — ⏰ 未解決の最長期間%d日",
	OldestUnresolved:          " — 未解決の最長期間%d日",
	DetailsInWebhook:          "_詳細は汎用Webhookのペイロードに記載_\n",

	SegEOLBase:    "⛔ EOLのベースOS%d件",
	SegEOLPackage: "⛔ EOLのパッケージ%d件",
	SegCritical:   "🔴 CRITICAL %d件",
	SegNeedCare:   "🟠 要注意%d件",
	SegSafe:       "🟢 安全%d件",
	SegWatch:      "👀 要監視%d件",
	SegLow:        "🔕 低優先度%d件",
	PriorityLine:  "*優先度:* %s\n",

	ScanFailuresHeading:    "\n*⚠️ スキャンできなかったイメージ %d件（脆弱性は確認できていない）*\n",
	ScanFailureCauseLine:   "• %s\n",
	ScanFailureItem:        "  • %[1]s — %[2]s\n",
	ScanFailureItemImage:   "  • %s\n",
	ScanCauseLocalRegistry: "ローカルレジストリ（%s）のイメージは KestreLynx から取得できない",
	ScanCauseRegistryAuth:  "レジストリ（%s）のログイン情報が無い、または違うため、イメージを取得できない",
	ScanCauseNotFound:      "レジストリ（%s）にイメージが見つからない",
	ScanCauseRateLimited:   "レジストリ（%s）の取得回数の制限にかかり、イメージを取得できなかった",
	ScanCauseUnreachable:   "レジストリ（%s）に接続できず、イメージを取得できなかった",
	ScanCauseVulnDB:        "脆弱性データベースを取得できなかった",
	ScanCauseMismatch:      "スキャンしたイメージが、動いているイメージと一致しなかった",
	ScanCauseUnknown:       "原因を分類できなかった（詳細はログ）",
	WorkloadCompose:        "Compose %s",
	WorkloadContainer:      "コンテナ %s",

	ActionableTitle:     "✅ 今すぐ対応可能 (fixed)",
	WatchSectionTitle:   "ℹ️ 修正版なし (affected / 上流の対応待ち)",
	WontFixSectionTitle: "🔕 このOSリリースでは修正予定なし (will_not_fix)",

	RiskDistroUpdate: "🟢 アップグレード: ディストリのセキュリティパッチ",
	RiskSafe:         "🟢 アップグレード: 低リスク",
	RiskCaution:      "🟠 アップグレード: メジャーバージョン更新 — 要注意",
	RiskUnknown:      "⚪ アップグレード: リスク不明",

	EOLPackageText:   "サポート終了(EOL): このリリースでは修正予定なし",
	EOLRuntimeText:   "サポート終了(EOL): この系列には修正版が出ないため、系列を上げる必要がある(手動)",
	EOLSectionReason: "このリリースには修正版が出ない",

	SegActNow:            "🚨 今すぐ対応%d件",
	IntelDegradedWarning: "⚠️ 脅威情報 (KEV/EPSS) が利用できない — 深刻度のみで優先度を判定、低優先度への引き下げなし\n",
	IntelKEVUnavailable:  "⚠️ CISA KEVデータが利用できない — 今すぐ対応の検出に漏れの可能性あり\n",
	IntelEPSSUnavailable: "⚠️ EPSSデータが利用できない — KEVと深刻度のみで優先度を判定\n",
	IntelStale:           "\n_脅威情報は%d日前のもの (配信元に接続できない)_\n",

	ActNowHeading:       "\n*🚨 今すぐ対応 (%d件) — 悪用あり、または悪用の可能性が高い*\n",
	WatchHeading:        "\n*👀 要監視 (%d件) — 緊急性は低いが継続監視*\n",
	LowHeading:          "\n*🔕 低優先度 (%[1]d件)* — イメージ%[3]d件で所見%[2]d件、悪用の兆候なし (KEV未掲載、EPSSはしきい値未満)",
	TriageLowInUseCount: " · ▶ 使用中%d件",

	EvidenceSeverityOnly: "深刻度のみ (脅威情報が利用できない)",
	EvidenceKEV:          "CISA KEV (実際の攻撃で悪用あり)",
	EvidenceEPSSPrefix:   "EPSS %s",
	EvidenceRansomware:   "🧨 ランサムウェア攻撃",

	OpenNowActNow:          "🚨 今すぐ対応%d件",
	OldestActNowWatchStale: " — ⏰ 今すぐ対応/要監視の未解決の最長期間%d日",
	OldestActNowWatch:      " — 今すぐ対応/要監視の未解決の最長期間%d日",
	PriorityLabelActNow:    "今すぐ対応",
	PriorityLabelWatch:     "要監視",
	PriorityLabelLow:       "低優先度",

	EOSLHeading:               "\n*⛔ ベースOSのサポート終了(EOL) (最優先)*\n",
	EOLPackageHeading:         "\n*⛔ パッケージのサポート終了(EOL) (%[1]d件) — %[2]s*\n",
	EOLPackagesChangedHeading: "\n*⛔ 新規: パッケージのサポート終了(EOL) (%[1]d件) — %[2]s*\n",
	EOLFoldNewPackages:        "パッケージ%d件が新たにサポート終了(EOL)",
	EOLFoldWithNewCVEs:        "新規CVEのあるサポート終了(EOL)のパッケージ%d件",

	ThreadTitle:              "📊 *未解決の所見の全体 — %s*",
	EOLBaseImagesHeading:     "*⛔ EOLのベースOSのイメージ (%d件)*",
	MutedLine:                "🔇 通知オフ — 修正版がなく7日以上使用が確認されない: %d件\n",
	ThreadActNowHeading:      "*🚨 今すぐ対応 (%d件) — 悪用あり、または悪用の可能性が高い*",
	ThreadWatchHeading:       "*👀 要監視 (%d件) — 緊急性は低いが継続監視*",
	ThreadLowHeading:         "\n*🔕 低優先度 (%d件)* — 悪用の兆候なし",
	ThreadLowDetailsSuffix:   "; 詳細は汎用Webhookのペイロードに記載",
	ThreadLowInUseCount:      "▶ 低優先度のうち使用中: %d件\n",
	EOLPackagesThreadHeading: "*⛔ EOLのパッケージ (%[1]d件) — %[2]s*",
	ThreadContinued:          " _(続き)_",

	RuntimeWarningUnavailable:       "⚠️ 稼働時の証拠が利用できない: %s\n",
	RuntimeWarningEventsUnavailable: "⚠️ 短命なプログラムは観測できない (eBPFが利用できない: %s); サンプリングのみ使用\n",

	NewReleaseLine: "⬆️ 新しいリリース %[1]s があります（現在 %[2]s）\n",

	StatusTextNotReporting:      "Sensorからの報告がまだない",
	StatusTextEvidenceInvalid:   "証拠ファイルの検証失敗",
	StatusTextStale:             "Sensorの最終報告が古い",
	StatusTextPermissionDenied:  "Sensorの読み取りが拒否されている",
	StatusTextIsolationFailed:   "Sensorのサンドボックス起動失敗",
	StatusTextIsolationDegraded: "Sensorのサンドボックスが一部制限の効かない状態で稼働中",
	StatusTextDegraded:          "Sensorの一部機能が利用できない",
	StatusTextOK:                "正常",
	StatusTextUnknown:           "不明",

	ReasonSensorNotReporting:   "Sensorの報告なし",
	ReasonSensorStale:          "Sensorの報告が古い",
	ReasonEvidenceInvalid:      "証拠が無効",
	ReasonIsolationFailed:      "Sensorの隔離失敗",
	ReasonPermissionDenied:     "権限不足",
	ReasonInitializing:         "索引が未構築",
	ReasonStalled:              "ワーカーの処理が停滞",
	ReasonParseFailed:          "パッケージデータベースの解析失敗",
	ReasonTruncated:            "証拠の切り詰め",
	ReasonIncomplete:           "証拠が不完全",
	ReasonGenerationUnverified: "コンテナの世代が未確認",
	ReasonContainerNotObserved: "コンテナが未観測",
	ReasonDBAbsent:             "パッケージデータベースなし",
	ReasonDBError:              "パッケージデータベースのエラー",
	ReasonDBUnsupported:        "パッケージデータベースが未対応",
	ReasonNoFileList:           "このパッケージのファイル一覧なし",
	ReasonAttributionAmbiguous: "所有元が複数",
	ReasonFileReplaced:         "ファイルが置き換えられている",
	ReasonVersionMismatch:      "バージョン不一致",
	ReasonEcosystemUnmapped:    "エコシステムの対応付けなし",
	ReasonBinaryPathUnknown:    "バイナリのパス不明",
	ReasonUnknown:              "不明",

	EventsReasonKernelUnsupported: "カーネルが未対応",
	EventsReasonBTFMissing:        "BTFなし",
	EventsReasonPermission:        "権限不足",
	EventsReasonAttachFailed:      "アタッチ失敗",
	EventsReasonCgroupV1:          "cgroup v1",
	EventsReasonUnknown:           "不明",

	KindRunningAs:        "実行中:",
	KindLoadedBy:         "読み込んだプログラム:",
	KindExecutedEvt:      "実行を観測:",
	KindLibraryLoadEvent: "ライブラリ読み込みを観測:",
	KindBinaryRunning:    "組み込み先の実行中バイナリ:",
	KindBinaryExecuted:   "バイナリの実行を観測:",
	KindRuntimeRunning:   "稼働中の実行環境:",
	KindRuntimeExecuted:  "実行環境の実行を観測:",
	RuntimeInUseFallback: "使用中",
	InUsePrefix:          "▶ 使用中 (%s)",
	InUseFallbackArrow:   "▶ 使用中",
	HighPrivilegeNote:    "高い権限で実行",
	LastConfirmedPrefix:  "最終確認%s",

	UnattrRunning:             "実行中",
	UnattrLoadedAsLibrary:     "ライブラリとして読み込み済み",
	UnattrExecuted:            "実行を観測",
	UnattrLibraryLoadObserved: "ライブラリの読み込みを観測",
	ProcessesPrefix:           "プロセス: %s",

	ShortWordRunning:  "実行中",
	ShortWordLoaded:   "読み込み済み",
	ShortWordExecuted: "実行を観測",

	ExposurePublishedAll:      "全インターフェースに公開",
	ExposurePublishedLoopback: "ループバックのみに公開",
	ExposureListening:         "待ち受け中 (未公開)",

	UnmutedNowInUse:                "使用中になった",
	UnmutedActNow:                  "今すぐ対応",
	UnmutedFixAvailable:            "修正版あり",
	UnmutedNowEndOfLife:            "サポート終了(EOL)となった",
	UnmutedInsufficientObservation: "観測不足",
	UnmutedNotEligible:             "対象外の状態",
	RuntimeSummaryCounts:           "\n🔎 稼働時の使用状況: ▶ 使用中%[1]d件 · 使用が確認されない%[2]d件 · 判定できない%[3]d件\n",
	RuntimeSummaryNote:             "_使用中: OSパッケージは稼働中のプログラムが実行または読み込み。言語パッケージは稼働中のバイナリに含まれるか、その実行環境 (python, node, java, …) が稼働中。使用が確認されないとは観測期間内に限った状態であり、未使用を意味しない。_\n",

	ThreadNotObserved:        "▷ 使用が確認されない",
	ThreadRuntimeUnavailable: "▷ 稼働時の使用状況を判定できない (%s)",

	VendorAdvisoryLinkLabel: "ベンダーのアドバイザリ",

	ThreadPostedNotice: "\n_📊 未解決の所見の全体はこのメッセージのスレッド ↓_\n",
	LastReportLink:     "\n🔗 前回のレポート時点の未解決の所見の全体 → <%s|スレッド>\n",

	LblImage:       "イメージ",
	LblInstalled:   "現在",
	LblFixed:       "修正版",
	LblFixedNone:   "なし",
	LblUpgradeRisk: "更新の注意度",
	LblFindings:    "検出件数",
	LblCVEs:        "CVE",
	CardCVEsMore:   "ほか +%d件",
	LblRuntime:     "使用状況",
	LblEvidence:    "観測根拠",
	LblExposure:    "公開状態",
	LblPrivilege:   "権限",
	LblLastSeen:    "最終確認",
	LblChange:      "変化",
	LblDetails:     "詳細",
	LblStatus:      "状態",
	LblAction:      "対応",
	LblLocation:    "場所",

	RiskValueDistroUpdate: "🟢 ディストリのセキュリティパッチ",
	RiskValueSafe:         "🟢 低リスク",
	RiskValueCaution:      "🟠 メジャーバージョン更新 — 要注意",
	RiskValueUnknown:      "⚪ リスク不明",

	FixNoteMitigate:   "緩和策を検討",
	FixNoteWontFix:    "このOSリリースでは修正予定なし、置き換えを検討",
	FixNoteEOL:        "サポート終了(EOL): このリリースでは修正予定なし、サポート中のバージョンを検討",
	FixNoteEOLRuntime: "サポート終了(EOL): この系列には修正版が出ないため、系列を上げる必要がある(手動)",

	CardNewCVEs:     "新しいCVE %s",
	CardSeeActNow:   "🚨 今すぐ対応を参照",
	CardEOSLStatus:  "ベースOSがEOL (今後のセキュリティ更新なし)",
	CardFoldedEOL:   "サポート終了(EOL)のパッケージ%d件を含む",
	CardNewEOSLNote: "新たにサポート終了(EOL)となったパッケージ%d件を含む",
	CardBaseEOL:     "ベースOSは既にEOL",
	CardCollapsed:   "低リスクの修正 +%[1]d件 (%[2]s): %[3]s",
	CardCounts:      "CRITICAL %[1]d / HIGH %[2]d",
	CardBaseWait:    "元イメージ %[1]s %[2]s の新しい版待ち（同じ系列に新しい版なし）",

	CardSubjectBase:        "元イメージ",
	CardSubjectImage:       "イメージ",
	CardNewerResolved:      "%[1]s %[2]s %[3]s → %[4]s で解消",
	CardNewerPartial:       "%[1]s %[2]s %[3]s → %[4]s で一部解消",
	CardNewerWait:          "%[1]s %[2]s %[3]s の新しい版待ち",
	CardNewerWaitUntagged:  "%[1]s %[2]s の新しい版待ち",
	CardPartialClause:      "%[2]d件中%[1]d件",
	CardChangeMinor:        "minor の更新",
	CardChangeMajor:        "major の更新",
	CardOwnNoNewer:         "同じ系列に新しい版なし",
	CardOwnNotFixed:        "同じ系列の新しい版では未解消",
	CardWithNew:            "新たな所見あり",
	CardBaseCompared:       "ベースの比較",
	CardCheckedNotFixed:    "確認した %s でも未解消",
	CardOwnCheckedNotFixed: "同じ系列の新しい版と、確認した %s で未解消",
	CardNoNewerSeries:      "同じ系列にも、条件に合う新しい系列にも新しい版なし",
	CardClauseWrap:         "（%s）",
	CardClauseJoin:         "、",
	CardTagJoin:            " と ",
	CardNewerUnknown:       "%[1]s %[2]s %[3]s → %[4]s で解消するか確認できない",
	CardSameSeriesNotFixed: "同じ系列の %s では未解消",

	CardPullResolved:       "%[1]s %[2]s %[3]s の再pullで解消",
	CardPullPartial:        "%[1]s %[2]s %[3]s の再pullで一部解消",
	CardPullUnknown:        "%[1]s %[2]s %[3]s の再pullで解消するか確認できない",
	CardContentWait:        "%[1]s %[2]s %[3]s の新しい内容待ち",
	CardPullNotFixed:       "再pullでも未解消",
	CardSameContentRunning: "タグの内容は稼働中と同じ",
	CardOwnSameContent:     "同じ系列の新しいタグも内容は同じ",
	CardCommitTag:          "%[1]s %[2]s %[3]s は新しいタグへの変更が必要",
	CardCommitTagNoNewer:   "コミットごとのタグで、新しいタグを自動で選べない",
	CardDecisionClause:     "要判断: %s",
	CardImageDecision:      "イメージ %s の更新は要判断",
	CardPullDecision:       "イメージ %[1]s %[2]s の再pullは要判断",
	CardNotChecked:         "%sの新しい版は確認していない",
	CardCheckFailed:        "%sの新しい版を確認できなかった",
	CardCheckLater:         "%sの新しい版は次回以降に確認",

	CardBaseDecision:          "元イメージの更新は要判断",
	CardBaseContentUnchanged:  "タグの内容は作成時から変わっていない",
	CardRebuildResolved:       "再ビルドで解消する見込み",
	CardRebuildFixedInBase:    "現在の元イメージ %[1]s %[2]s では修正済み",
	CardRebuildPartial:        "再ビルドで一部解消する見込み",
	CardRebuildComparedBase:   "現在の元イメージ %[1]s %[2]s との比較",
	CardRebuildStillPresent:   "現在の内容にも残る",
	CardRebuildUnknown:        "再ビルドで解消するか確認できない",
	CardRebuildNotInBase:      "現在の元イメージに同じ場所のパッケージがない",
	CardRebuildUpgrade:        "キャッシュを使わない再ビルドで解消する見込み",
	CardRebuildUpgradeBy:      "Dockerfile に %s あり",
	CardRebuildCIStarted:      "CI の %s を起動済み",
	CardRebuildCIRunSuccess:   "CI の %s の実行は成功",
	CardRebuildCIRunFailure:   "CI の %s の実行は失敗",
	CardRebuildCIRunCancelled: "CI の %s の実行は取り消された",
	CardRebuildCIUnknown:      "CI の %s を起動できたか分からない",
	CardRebuildCIRefused:      "CI の %s を起動できなかった: %s",
	CardRebuildCISkipped:      "CI の %s の起動を見送った: %s",

	CardLangPR:               "Pull Request %[1]s で %[2]s に更新",
	CardLangPRMerged:         "Pull Request %[1]s で %[2]s に更新、マージ済み、稼働中のイメージには未反映",
	CardLangPRClosed:         "Pull Request %[1]s で %[2]s に更新する変更は未マージでクローズ",
	CardLangPRReplaced:       "Pull Request %[1]s で %[2]s に更新する変更は未マージでクローズ、%[3]s に置き換え",
	CardLangCandidate:        "%[1]s の更新で %[2]s に上げる候補",
	CardLangRemoved:          "%[1]s の更新で使わなくなる",
	CardLangCandidateAtLeast: "%[1]s の更新で %[2]s 以上に上げる候補",
	CardLangRebuild:          "再ビルドで %s 以上が入る見込み",
	CardLangOutOfReach:       "%s の更新では直せない",
	CardLangNotAutomatic:     "%s では自動修正できない",
	CardLangItemFailed:       "%s を更新できない",
	CardLangItemLater:        "%s の更新は次回以降",
	CardLangRubySide:         "Ruby 本体に同梱の写しは残る(%s)",
	CardLangUnknownSideFile:  "%[1]s の更新で別の場所の写しも直るかは分からない(%[2]s)",
	CardLangUnknownSide:      "別の場所にある写しをこの PR が直すかは分からない(%s)",
	CardLangSeveral:          "同じ版が別の installed.json にもあり、%s の更新でどの写しが直るかは分からない",
	CardLangUnconfirmed:      "%s の更新内容を確認できない",

	CardPR:                "Pull Request %s",
	CardPRMergedRunning:   "Pull Request %s はマージ済み、稼働中のイメージは未更新",
	CardPRMergedRebuild:   "Pull Request %s はマージ済み、イメージの再ビルド待ち",
	CardRemovalPR:         "Pull Request %s で削除を提案",
	CardRemovalRecheck:    "削除を提案した Pull Request %s は確かめ直しが必要",
	CardRemovalMergedWait: "Pull Request %s で削除をマージ済み、イメージの再ビルド待ち",
	CardRemovalMismatch:   "Pull Request %s で削除をマージ済みだが、再ビルド後のイメージと合わない",
	CardPRClosed:          "Pull Request %s は未マージでクローズ",
	CardPRReplaced:        "Pull Request %[1]s は未マージでクローズ、%[2]s に置き換え",
	CardPRModified:        "Pull Request %s の内容は作成時と異なる",
	CardPRNotCreated:      "Pull Request は未作成: %s",
	CardPRWontCreate:      "Pull Request は作成しない: %s",
	CardPRUnconfirmed:     "Pull Request の作成結果は未確認: %s",

	CardGlobalBundledVersion: "%[1]s %[2]s の同梱物（%[3]s）で、%[4]s の更新では直らない",
	CardGlobalBundled:        "%[1]s の同梱物（%[2]s）で、%[3]s の更新では直らない",
	CardGlobalSelf:           "%[1]s に入っている %[2]s 本体で、%[3]s の更新では直らない",
	CardDependencyFiles:      "依存ファイル",
	CardAgeLine:              "⏱ 未解決%[1]d日 · 初回検出%[2]s",
	CardAgeToday:             "⏱ 本日初検出",
	ChannelContinued:         " _(続き %[1]d/%[2]d)_",

	FbFull:               "KestreLynx %[1]s %[2]s — %[3]s",
	FbPlain:              "KestreLynx %[1]s %[2]s",
	FbContinued:          "KestreLynx %[1]s %[2]s (続き %[3]d/%[4]d)",
	FbRoleEverythingOpen: "未解決の所見の全体",
	FbRoleChanges:        "前回のスキャンからの変化",
	FbRoleNoChanges:      "前回のスキャンから変化なし",
	FbRoleWeekly:         "📋 週次全体レポート — 未解決の所見の全体",
	FbSegNew:             "🆕 新規検出%d件",
	FbSegResolved:        "✅ 解消%d件",
	FbSegScanFailed:      "⚠️ スキャンできなかったイメージ%d件",
	FbSegEOLNew:          "⛔ 新規EOL%d件",
	FbSegReplaced:        "🔄 イメージ更新%d件",
	FbSegRefChanged:      "🔄 参照の更新%d件",
	FbSegActionable:      "✅ 修正版あり%d件",
	FbSegNoFix:           "ℹ️ 修正版なし%d件",
	FbSegWontFix:         "🔕 このOSリリースでは修正予定なし%d件",
	FbThread:             "%[1]s — %[2]s · %[3]s",
	FbThreadCont:         " (続き)",
	FbThreadMoreImage:    " ほか%dイメージ",
	FbThreadPackages:     " (%dパッケージ)",
	ShortEOLBase:         "⛔ EOLのベースOS",
	ShortEOLPackage:      "⛔ EOLのパッケージ",

	PlanHeading:          "*🔧 修正計画*",
	PlanNothing:          "提案できる更新はありません。",
	PlanNotSaved:         "_修正計画を保存できませんでした。_",
	PlanUnavailableDB:    "_今回は修正計画を作成できませんでした: スキャン用データベースを用意できませんでした。_",
	PlanUnavailableOther: "_今回は修正計画を作成できませんでした。_",
	PlanFallback:         "KestreLynx %[1]s 修正計画 — %[2]s",
	PlanFallbackCont:     "KestreLynx %[1]s 修正計画 (%[2]d/%[3]d)",

	PlanPRCounts:         "Pull Request: %s",
	PlanPRSegCreated:     "作成 %d件",
	PlanPRSegOpen:        "オープン中 %d件",
	PlanPRSegMerged:      "マージ済み %d件",
	PlanPRSegClosed:      "未マージでクローズ %d件",
	PlanPRSegManual:      "要判断 %d件",
	PlanPRSegDeferred:    "延期 %d件",
	PlanPRSegBlocked:     "停止・失敗 %d件",
	PlanCounts:           "%s",
	PlanSegCandidate:     "更新候補 %d件",
	PlanSegRepull:        "再pull %d件",
	PlanSegRebuild:       "再ビルド %d件",
	PlanSegDecide:        "要判断 %d件",
	PlanSegNotComparable: "比較不能 %d件",
	PlanSegFailed:        "失敗 %d件",
	PlanSegDeferred:      "保留 %d件",
	PlanSegNewerSeries:   "新しい系列で解消 %d件",

	PlanLblService:       "サービス",
	PlanLblFile:          "修正するファイル",
	PlanLblPR:            "Pull Request",
	PlanLblUpdate:        "更新",
	PlanLblCandidate:     "更新候補",
	PlanLblRepull:        "再pull",
	PlanLblRebuild:       "再ビルド",
	PlanLblDecide:        "要判断",
	PlanLblNotComparable: "比較不能",
	PlanLblFailed:        "失敗",
	PlanLblDeferred:      "保留",
	PlanLblMajor:         "⚠️ メジャーバージョンの変更",
	PlanLblPullPolicy:    "pullポリシー",
	PlanLblManagedBy:     "管理元(目印による推定)",
	PlanLblNewerSeries:   "新しい系列",

	PlanPullRestart:              "Podを再起動すると新しい中身を取得する",
	PlanPullChangeTag:            "ノードにある古い中身が使われるため再起動では直らない。固定タグへの変更かdigest指定が要る",
	PlanPullImportToNode:         "ノードへのイメージの取り込みが要る",
	PlanPullValue:                "%[1]s: %[2]s (%[3]s)",
	PlanOwnerHelm:                "Helmリリース %[1]s (%[2]s)",
	PlanOwnerArgoCD:              "Argo CDアプリ %s",
	PlanOwnerFluxKust:            "Flux Kustomization %[2]s/%[1]s",
	PlanOwnerFluxHelm:            "Flux HelmRelease %[2]s/%[1]s",
	PlanManagedValue:             "%[1]s: %[2]s",
	PlanFileValue:                "%[1]s の %[2]s",
	PlanPRValue:                  "%[1]s (%[2]s)",
	PlanPRStatusCreated:          "今回作成",
	PlanPRStatusOpen:             "オープン中",
	PlanPRStatusMerged:           "マージ済み",
	PlanPRStatusClosed:           "未マージでクローズ",
	PlanChange:                   "%[1]s %[2]s → %[3]s",
	PlanBaseImageValue:           "ベースイメージ %[1]s %[2]s → %[3]s",
	PlanListSep:                  "、",
	PlanMore:                     " ほか%d件",
	PlanMajorZero:                "%s (0.x のマイナー変更)",
	PlanMajorEdit:                "%[1]s の指定 %[2]s → %[3]s (%[4]s)",
	PlanResolves:                 "所見%d件が解消",
	PlanResolvesPartial:          "所見%[2]d件中%[1]d件が解消",
	PlanKEVClause:                "KEV %d件",
	PlanUndetectedClause:         "稼働中のイメージで未検出 %d件",
	PlanClauseJoin:               "、",
	PlanClauseWrap:               " (%s)",
	PlanNewerMinor:               "minor の更新",
	PlanNewerMajor:               "major の更新",
	PlanNewerUnverified:          "互換性は未確認",
	PlanNewerBaseCompared:        "ベースの比較、再ビルド後は未確認",
	PlanNewerWithNew:             "新しい系列の %[1]s で所見%[2]d件が解消、新たな所見%[3]d件",
	PlanPackageReason:            "%[1]s %[2]s → %[3]s は%[4]s%[5]s",
	PlanLockfileUnchanged:        " (lockfile は変わらず)",
	PlanLeftOut:                  "%[1]s %[2]s → %[3]s は%[4]sため除外",
	PlanBOMRaise:                 " (%[1]s を %[2]s に上げれば届く)",
	PlanChangeWith:               "%[1]s %[2]s → %[3]s（%[4]s も更新）",
	PlanChangeRemoved:            "%[1]s %[2]s を使わなくなる",
	PlanHeldBy:                   "（%s）",
	PlanHold:                     "%[1]s %[2]s が %[3]s %[4]s を要求",
	PlanChangeRemovedWith:        "%[1]s %[2]s を使わなくなる（%[3]s も更新）",
	PlanChainHeldBack:            "%[1]s %[2]s を修正版の %[3]s に上げられない（依存元の %[4]s が %[1]s の版を制限）",
	PlanChainNotFixedTops:        "%[1]s %[2]s → %[3]s: %[4]s をプロジェクトの範囲内で解決し直したが、今回の再解決では修正版に届かなかった",
	PlanOtherMajor:               "%[1]s %[2]s の修正版は別のメジャー版（%[3]s）にしかない",
	PlanOtherMajorDirect:         "%[1]s %[2]s の修正版は別のメジャー版（%[3]s）にしかない（go.mod で直接指定・import の書き換えが必要）",
	PlanOtherMajorHeld:           "%[1]s %[2]s の修正版は別のメジャー版（%[3]s）にしかない（依存元の %[4]s が使っている）",
	PlanOtherSeries:              "脆弱性情報では、%[1]s %[2]s は %[4]s 系の新しい版に上げても直らない（修正版は %[3]s）",
	PlanOtherSeriesEach:          "脆弱性情報では、%[1]s %[2]s は %[4]s 系の新しい版に上げても直らない（脆弱性ごとの修正版は %[3]s）",
	PlanGoLineRaised:             "%[1]s %[2]s を修正版の %[3]s に上げると、go.mod の go の行が %[4]s に上がる（%[5]s %[6]s の go.mod が go %[4]s を指定・稼働中のバイナリは Go %[7]s でビルド）",
	PlanGoLineRaisedUnknown:      "%[1]s %[2]s を修正版の %[3]s に上げると、go.mod の go の行が %[4]s に上がる（%[5]s %[6]s の go.mod が go %[4]s を指定・稼働中のバイナリをビルドした Go は不明）",
	PlanGoRuntimeMissing:         "%[1]s %[2]s を修正版の %[3]s に上げるには Go %[4]s が必要（%[5]s %[6]s の go.mod が指定・サポート中の Go にない）",
	PlanDecidedByParent:          "%[1]s %[2]s を修正版の %[3]s に上げられない（版は親 pom の %[4]s %[5]s が決めている）",
	PlanDecidedByBOM:             "%[1]s %[2]s を修正版の %[3]s に上げられない（版は BOM の %[4]s %[5]s が決めている）",
	PlanDecidedBySpringBoot:      "%[1]s %[2]s を修正版の %[3]s に上げられない（版は Spring Boot %[5]s の BOM が決めている）",
	PlanHintSameMinor:            "同じマイナー版の最新",
	PlanUsedBy:                   "%[1]s %[2]s を修正版の %[3]s に上げられない（依存元の %[4]s が %[1]s %[5]s を使っている）",
	PlanUsedByIn:                 "%[1]s %[2]s を修正版の %[3]s に上げられない（%[6]s では依存元の %[4]s が %[1]s %[5]s を使っている）",
	PlanDeclaredIn:               "%[1]s %[2]s を修正版の %[3]s に上げられない（%[4]s で %[1]s %[2]s を直接指定している）",
	PlanHintSetsFix:              "修正版を指定している",
	PlanHintSetsNoFix:            "修正版を指定していない",
	PlanHintNotSet:               "%s を指定していない",
	PlanHintRelease:              "%[1]s %[2]s（%[3]s）: %[4]s",
	PlanHintInSpec:               "%s で指定している範囲の最新",
	PlanHintLatest:               "最新",
	PlanHintFixes:                "修正版の %s を使える",
	PlanHintFixesNotRaised:       "修正版の %s を使えるが、今回の更新では上げられなかった",
	PlanHintNoFix:                "修正版の %s を使えない",
	PlanHintDropped:              "%s を直接は使っていない",
	PlanHintVia:                  "%[1]s のどの版でこの %[2]s が入るかは未確認",
	PlanHintBullet:               "  • %s",
	PlanTrialRun:                 "%[1]s次の cargo update を実行すると、%[2]s（Rust %[3]s の cargo で依存の解決を確認）",
	PlanTrialRaise:               "Cargo.toml で %s に上げ、",
	PlanTrialRaiseItem:           "%[1]s を %[2]s",
	PlanTrialKeep:                "Cargo.toml を変えずに、",
	PlanTrialUses:                "修正版の %s を使える",
	PlanTrialGone:                "%s を使わなくなる",
	PlanTrialGoneCratesIO:        "crates.io の %s を使わなくなる",
	PlanTrialNotFixedRaised:      "%[1]s に上げても修正版にならない（Rust %[2]s の cargo で試行%[3]s）",
	PlanTrialNotFixedUnlock:      "依存の固定を外しても修正版にならない（Rust %[1]s の cargo で試行%[2]s）",
	PlanTrialSep:                 "。",
	PlanTrialHolder:              "%[1]s %[2]s が %[3]s %[4]s を使い続ける",
	PlanTrialHolderVia:           "%[1]s 経由の %[2]s %[3]s が %[4]s %[5]s を使い続ける",
	PlanTrialHolderMember:        "member の %[1]s %[2]s が %[3]s %[4]s を直接使う",
	PlanTrialNoRelease:           "%s に取り下げられていない新しい安定版がない",
	PlanTrialNoReleaseFeatures:   "%s に、使っている features を持つ取り下げられていない新しい安定版がない",
	PlanTrialNotRewritable:       "%s の宣言を書き換えられない",
	PlanTrialTogether:            "上の上げ方をすべて同時に当てると、%[1]s は修正版にならない（Rust %[2]s の cargo で試行）",
	PlanChainRejected:            "%[1]s %[2]s → %[3]s には %[4]s の更新も必要だが、%[5]sため採用しない",
	PlanChainHeld:                "%[1]s %[2]s → %[3]s は %[4]s に止められていて、%[5]sため %[4]s の更新を試していない",
	PlanChainWaiting:             "%[1]s %[2]s → %[3]s には %[4]s の更新も必要だが、入る版の公開から72時間経っていないため %[5]s 以降に再試行する",
	PlanNotUpdated:               "%[1]s %[2]s を修正版の %[3]s に上げられない（原因は確かめられなかった）",
	PlanNotInFile:                "%s に無いパッケージ（lockfile 以外の経路でイメージに入ったものとみられ、lockfile の更新では直せない）",
	PlanWrongVersion:             "イメージに入っている版が %s と違うパッケージ（イメージが今の %[1]s から作られていない可能性があるため、作り直してから確認してください）",
	PlanBulletVersions:           "  • %[1]s: イメージは %[2]s、%[3]s は %[4]s",
	PlanBullet:                   "  • %[1]s %[2]s",
	PlanRebuildValue:             "%[1]s %[2]s: 再ビルドで %[3]s 以上が入る見込み",
	PlanDockerfileRebuild:        "稼働中のイメージのベースが、最新の %s と一致しない。`docker compose build --pull` で再ビルドすると現在のベースが入る",
	PlanDockerfileRebuildMapping: "稼働中のイメージのベースが、最新の %s と一致しない。ベースを取り直して再ビルドし(`docker build --pull` など)、デプロイし直す",
	PlanDockerfileRebuildMixed:   "稼働中のイメージのベースが、最新の %s と一致しない。Compose のサービスは `docker compose build --pull` で、`docker run` のコンテナは `docker build --pull` などで再ビルドし、それぞれコンテナを作り直す",
	PlanRebuildUnchecked:         "(消える所見は確認できなかった)",
	PlanRebuildPartial:           "(一部の所見は確認できなかった)",
	PlanRebuildCIStarted:         "CI の `%[1]s` を起動済み",
	PlanRebuildCIWithRun:         "%[1]s（%[2]s）",
	PlanRebuildCIRunLink:         "実行を見る",
	PlanRebuildCIRunSuccess:      "CI の `%[1]s` の実行は成功",
	PlanRebuildCIRunFailure:      "CI の `%[1]s` の実行は失敗",
	PlanRebuildCIRunCancelled:    "CI の `%[1]s` の実行は取り消された",
	PlanRebuildCIRunUnknown:      "CI の `%[1]s` の実行の結果を確認できなかった",
	PlanRebuildCIThen:            "%[1]s。%[2]s",
	PlanRebuildCINotSeenYet:      "イメージで所見が消えたかはまだ確認できていない",
	PlanRebuildCIResolved:        "この起動の要求に含まれる全イメージで、対象の所見 %[1]d 件はどれも、それぞれの稼働中のイメージになかった（%[2]s の確認）",
	PlanRebuildCIRemaining:       "この起動の要求に含まれる全イメージで、対象の所見をそれぞれの稼働中のイメージで調べたところ、%[1]d 件はなく、%[2]d 件が残っていた（%[3]s の確認）",
	PlanRebuildCIExpired:         "起動の要求から %[1]d 日たったので確認を終了",
	PlanRebuildCIUnknown:         "CI の `%[1]s` を起動できたか分からない（GitHub の Actions で実行を確かめる。自動では起動し直さない）",
	PlanRebuildCIRefused:         "CI の `%[1]s` を起動できなかった: %[2]s（次回もう一度試す）",
	PlanRebuildCISkipped:         "CI の `%[1]s` の起動を見送った: %[2]s（次回あらためて判断する）",
	PlanRebuildCIBlocked:         "CI の `%[1]s` の起動を見送った: %[2]s",
	PlanRebuildCIHeading:         "CI の起動",
	PlanRebuildCIUnit:            "%[1]s (%[2]s)",
	PlanRebuildCIProblem:         "CI の起動を止めている: %s",
	PlanRebuildGone:              "  • 現在のベースの版を引き継げば消える見込み: %s",
	PlanRebuildRemaining:         "  • 現在のベースにも残る: %s",
	PlanRebuildNotInBase:         "  • 現在のベースにない: %s",
	PlanRebuildOnlyInBase:        "  • 現在のベースで新しく出る: %s",
	PlanRebuildOwner:             "%[1]s %[2]s(同梱を含め%[3]dパッケージ)",
	PlanRebuildOwnerPart:         "%[1]s に同梱の%[2]dパッケージ",
	PlanBaseNotDeployed:          "PR %[1]s（ベースイメージ %[2]s %[3]s → %[4]s）はマージ済みだが、稼働中のイメージはまだ %[3]s から作られている",
	PlanLblRemoval:               "削除",
	PlanLblRemovalCandidate:      "削除候補",
	PlanLblRecheck:               "要確認",
	PlanRemovalValue:             "使用を観測していないパッケージ%[1]d個、apk del %[2]s",
	PlanSegRemoval:               "削除候補 %d件",
	PlanRemovalFindings:          "所見%d件が消える見込み",
	PlanRemovalRecheck:           "PR %[1]s: %[2]s",
	PlanRemovalInUse:             "コンテナで %s の使用を観測",
	PlanRemovalBroken:            "今なら提案しない: %s",
	PlanRemovalDiffers:           "求め直した削除の内容が違う",
	PlanRemovalNoted:             "以前の確かめ直しでコメントを付けた",
	PlanRemovalMergedWait:        "PR %s（パッケージの削除）はマージ済みだが、稼働中のイメージは再ビルドされていない",
	PlanRemovalMismatch:          "PR %s（パッケージの削除）はマージ済みだが、再ビルド後のイメージと合わない",
	PlanRemovalMergedUnknown:     "PR %s（パッケージの削除）はマージ済みだが、稼働中のイメージへの反映を確認できない",
	PlanRemovalLeft:              "残っている: %s",
	PlanRemovalMissing:           "ない: %s",
	PlanRemovalNotProposed:       "パッケージの削除を提案しなかったビルドステージ: %s",
	PlanRemovalReasonCount:       "%[1]s（%[2]d件）",
	PlanBaseLayersMismatch:       "稼働中のイメージが FROM の %s から作られていない（Dockerfile を変えた後にイメージを作り直していないか、タグの中身が作成後に差し替わった）",
	PlanRebuildRuntime:           "現在の %[1]s の %[2]s は %[3]s。この版を引き継げば、検出中の %[2]s %[4]s の %[6]d 件のうち %[5]d 件は出なくなる見込み(再ビルド後のイメージは未確認)",
	PlanRuntimeEOL:               "%[1]s は %[2]s にサポート終了。実行環境を上げてから更新してください",
	PlanRuntimeEOLNoDate:         "%[1]s はサポート終了。実行環境を上げてから更新してください",
	PlanRubyCooldown:             "更新で入る版の公開から、Gemfile の cooldown の %d 日が経っていない",
	PlanComposerCooldown:         "更新で入る版の公開から、composer.json の cooldown の期間(%s)が経っていない",
	PlanComposerSeveral:          "%[1]s %[2]s: 同じ版が別の installed.json にもあり、%[3]s の更新でどの写しが直るかは分からない",
	PeriodDays:                   "%d 日",
	PeriodHours:                  "%d 時間",
	PeriodMinutes:                "%d 分",
	PeriodSeconds:                "%d 秒",
	PeriodDay:                    "1 日",
	PeriodHour:                   "1 時間",
	PeriodMinute:                 "1 分",
	PeriodSecond:                 "1 秒",

	PlanPRProblemLine:       "⚠️ Pull Requestの作成を停止中: %s",
	PlanPRProblemJoin:       "、",
	PlanPRProblemBlocked:    "リポジトリ、ブランチ、Pull Requestのいずれかが想定の状態でない",
	PlanPRProblemStorage:    "Pull Requestの記録を保存できない",
	PlanPRProblemFull:       "操作ログが満杯",
	PlanPRProblemUnverified: "既存のPull Requestを確認できない",
}

// messagesFor resolves a Language to its dictionary, defaulting to English
// for the zero value or any value config validation should already have
// rejected.
func messagesFor(lang Language) messages {
	if lang == LanguageJA {
		return jaMessages
	}
	return enMessages
}
