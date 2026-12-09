package remediation

import (
	"context"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// Reasons the removal of packages comes to nothing for a unit, or waits.
const (
	ReasonRemovalObservationShort     Reason = "removal_observation_short"      // the containers were not observed for long enough yet
	ReasonRemovalStartupNotObserved   Reason = "removal_startup_not_observed"   // a container was not observed from its start
	ReasonRemovalUsageUnavailable     Reason = "removal_usage_unavailable"      // what a container uses cannot be judged
	ReasonRemovalContainerExcluded    Reason = "removal_container_excluded"     // a container is left out of runtime observation
	ReasonRemovalContainerDBDiffers   Reason = "removal_container_db_differs"   // a container uses a package the image does not hold
	ReasonRemovalDBUnreadable         Reason = "removal_db_unreadable"          // the image's package records could not be read
	ReasonRemovalWorldUnsupported     Reason = "removal_world_unsupported"      // the world file holds a line that is not supported
	ReasonRemovalStartupUnresolved    Reason = "removal_startup_unresolved"     // what a container starts with cannot be followed to files
	ReasonRemovalImagesDiffer         Reason = "removal_images_differ"          // the running images of the unit do not agree
	ReasonRemovalImageShared          Reason = "removal_image_shared"           // an image is run by workloads of more than one Dockerfile
	ReasonRemovalSimulationFailed     Reason = "removal_simulation_failed"      // apk could not be run
	ReasonRemovalSimulationMismatch   Reason = "removal_simulation_mismatch"    // apk does not remove what was predicted
	ReasonRemovalNotApplicable        Reason = "removal_not_applicable"         // the image is not one whose packages apk manages, or was not scanned
	ReasonRemovalConfigIncomplete     Reason = "removal_config_incomplete"      // the image's configuration was larger than is read
	ReasonRemovalApkSeriesUnsupported Reason = "removal_apk_series_unsupported" // no work image runs the apk series of the image
	ReasonRemovalAwaitingRebuild      Reason = "removal_awaiting_rebuild"       // a merged base image update has not been built and deployed yet
	ReasonRemovalKeptByConfig         Reason = "removal_kept_by_config"         // the settings now name a package of the removal as one to keep
	ReasonRemovalWorldChanged         Reason = "removal_world_changed"          // the world file no longer holds the entries the removal was made for
	ReasonRemovalMappingUnconfirmed   Reason = "removal_mapping_unconfirmed"    // the build stage of another workload of the same source could not be confirmed
	ReasonRemovalSelectionChanged     Reason = "removal_selection_changed"      // the removal would be chosen differently now
	ReasonRemovalStageUnknown         Reason = "removal_stage_unknown"          // the build stage of a pull request cannot be found in the Dockerfile as it is

	// The reasons the selection of packages gives, as the plan carries them.
	ReasonRemovalDBInconsistent    Reason = "removal_db_inconsistent"      // the records do not describe a consistent installation
	ReasonRemovalDBUnsupported     Reason = "removal_db_unsupported"       // the records hold a condition that is not modelled
	ReasonRemovalProviderAmbiguous Reason = "removal_provider_ambiguous"   // more than one package satisfies a dependency of what would go
	ReasonRemovalNothingRemovable  Reason = "removal_nothing_removable"    // no vulnerable package can go without taking one that stays
	ReasonRemovalTooMany           Reason = "removal_too_many_packages"    // more names than one command takes
	ReasonRemovalTooCostly         Reason = "removal_selection_too_costly" // the selection took more work than is allowed
	ReasonRemovalNeededByInUse     Reason = "removal_needed_by_in_use"     // a package in use needs it
	ReasonRemovalNeededByKept      Reason = "removal_needed_by_kept"       // a package that stays needs it
	ReasonRemovalDataOnly          Reason = "removal_data_only"            // it holds data only
	ReasonRemovalWouldRemoveKept   Reason = "removal_would_remove_kept"    // removing it would take along a package that stays
)

// RemovalFiles answers what the paths of an image's final file system are.
// Paths carry no leading slash.
type RemovalFiles interface {
	apkremoval.Files
	// Resolve follows a path to what it names, through every link on the
	// way. links are the paths of the links it went through, final the path
	// it arrived at. ok is false when the path cannot be followed with
	// certainty.
	Resolve(path string) (final string, links []string, kind apkremoval.FileKind, ok bool)
}

// RemovalContainer is one container that runs an image, as the removal part
// needs it.
type RemovalContainer struct {
	// ID is the container's ID as its runtime gives it.
	ID   string
	Name string
	// Excluded is a container left out of runtime observation by its label.
	Excluded bool
	// Supports says the Sensor's record of the container can support "not
	// observed"; Reason says why not.
	Supports bool
	Reason   string
	// SinceStart says the container's processes were watched from its start.
	SinceStart bool
	// ObservedSince is when the observation of the container began: the later
	// of GenerationSince, when the Sensor's record of it began, and the
	// container's own start.
	ObservedSince   time.Time
	GenerationSince time.Time
	// StartedAt is when the runtime says the container started; InitPID and
	// InitStarttime name its first process as the Sensor's record does. With
	// the ID they tell one run of a container from another of the same name.
	StartedAt     time.Time
	InitPID       int
	InitStarttime uint64
	// The settings the container starts with. StartOversize is set when
	// they were larger than is read.
	Entrypoint  []string
	Cmd         []string
	Healthcheck []string
	WorkingDir  string
	Env         []string
	// EnvUnknown are the names of variables the container has whose values
	// are not known; they are not in Env.
	EnvUnknown []string
	// EnvOpen says the container may have variables that are in neither.
	EnvOpen bool
	// Execs are further command lines the runtime runs in the container
	// (the commands of exec probes and lifecycle hooks on Kubernetes).
	Execs         [][]string
	StartOversize bool
	// InUse are the OS packages the record of the container names as used.
	InUse []apkremoval.Ref
}

// RemovalRecords are the apk records of an image and its file system, read
// from its layers. Reason is set when they could not be read; Deferred then
// says the next cycle may read them. One of the two records may still be
// there with a Reason, when it was read and the other was not: nothing is
// worked out from it, but what it alone shows against a removal is found.
type RemovalRecords struct {
	Reason   Reason
	Detail   string
	Deferred bool

	// Installed and World are the records byte for byte, and InstalledPath
	// and WorldPath the paths they were found at once every link was
	// followed.
	Installed     []byte
	World         []byte
	InstalledPath string
	WorldPath     string
	// InstalledAsked is the one of the database's two paths it was read by,
	// before any link was followed. It is set exactly when the database was
	// read, whatever it holds.
	InstalledAsked string
	// WorldRead says the world file was read, whatever it holds and whether
	// or not the database was.
	WorldRead bool
	Files     RemovalFiles
}

// RemovalImage is what the removal part knows of one running image beyond
// its scan. Reason is set, and the rest empty, for an image the part cannot
// work on.
type RemovalImage struct {
	Reason Reason
	Detail string

	// User, Shell and Volumes are what the image's configuration sets.
	User    string
	Shell   []string
	Volumes []string

	Containers []RemovalContainer
	// Usage answers for any OS package of the image.
	Usage func(apkremoval.Ref) apkremoval.Usage
	// Read reads the image's records. It is called only for an image whose
	// unit is worked on, and at most once a cycle.
	Read func(ctx context.Context) RemovalRecords
}

// ApkRun is one run of apk in a work container.
type ApkRun struct {
	Stdout    string
	Stderr    string
	ExitCode  int
	Truncated bool
}

// ApkSimulationRequest asks apk what a removal does, on the image's records
// alone.
type ApkSimulationRequest struct {
	// Series is the major version of the apk the image holds: 2 or 3.
	Series    int
	Installed []byte
	World     []byte
	// WorldDel is the world file with the kept packages added.
	WorldDel []byte
	Keep     []string
	Remove   []string
}

// ApkSimulationResult is what apk printed. Add is nil when nothing was kept.
type ApkSimulationResult struct {
	Add *ApkRun
	Del ApkRun
	// ApkVersion is what `apk --version` printed in the work image, and
	// Runtime the entry of the runtime table that was used.
	ApkVersion string
	Runtime    string
}

// ApkSimulator runs apk's own simulation of a removal. ErrApkSeriesUnsupported
// is returned for a series no work image runs.
type ApkSimulator interface {
	SimulateRemoval(ctx context.Context, req ApkSimulationRequest) (ApkSimulationResult, error)
}

// RemovalConfig is what the removal part is run with.
type RemovalConfig struct {
	// ObservationDays is how long every container must have been observed.
	ObservationDays int
	// Keep names packages that are never removed.
	Keep      []string
	Simulator ApkSimulator
	// Proposals are the pull requests of removals the records hold, open or
	// merged. Each is checked again on what runs now, whether or not its
	// build stage has anything to propose.
	Proposals []RemovalProposal
}

// RemovalPackage names one package of an image.
type RemovalPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// RemovalSkipped is a vulnerable package the removal leaves in the image.
type RemovalSkipped struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Reason  Reason   `json:"reason"`
	By      []string `json:"by,omitempty"`
}

// RemovalObserved is one container the judgement rests on.
type RemovalObserved struct {
	// ID is the container's ID, and GenerationSince when the Sensor's record
	// of it began: together they say which record the judgement used.
	ID              string    `json:"id,omitempty"`
	Name            string    `json:"name"`
	ObservedSince   time.Time `json:"observed_since"`
	GenerationSince time.Time `json:"generation_since,omitempty"`
	// StartedAt is when the runtime says the container started; InitPID and
	// InitStarttime name its first process as the Sensor's record does.
	StartedAt     time.Time `json:"started_at,omitempty"`
	InitPID       int       `json:"init_pid,omitempty"`
	InitStarttime uint64    `json:"init_starttime,omitempty"`
	SinceStart    bool      `json:"since_start"`
}

// RemovalImageState is one running image of a removal item.
type RemovalImageState struct {
	Image      ImageState        `json:"image"`
	Containers []RemovalObserved `json:"containers,omitempty"`
	// InstalledSHA256 and WorldSHA256 are the digests of the records the
	// judgement was made on.
	InstalledSHA256 string `json:"installed_sha256,omitempty"`
	WorldSHA256     string `json:"world_sha256,omitempty"`
}

// RemovalFinding is one vulnerability of a package the removal purges.
type RemovalFinding struct {
	VulnID   string       `json:"vuln_id"`
	Package  PackageCoord `json:"package"`
	Version  string       `json:"version"`
	Severity string       `json:"severity,omitempty"`
	// Remains says the same vulnerability is also reported for a package of
	// the image that stays, so the removal does not clear it.
	Remains bool `json:"remains,omitempty"`
	// Entities are the running images the finding was reported for.
	Entities []string `json:"entities,omitempty"`
}

// RemovalCheckOutcome is what checking the pull request of a removal again
// came to.
type RemovalCheckOutcome string

// The outcomes of an open pull request are listed in the order they are
// decided in: the first that holds is the outcome.
const (
	// RemovalCheckInUse: a container was seen to use a package the pull
	// request removes.
	RemovalCheckInUse RemovalCheckOutcome = "in_use"
	// RemovalCheckBroken: the settings, the source or the observation show a
	// reason for which this removal would not be proposed now.
	RemovalCheckBroken RemovalCheckOutcome = "premise_broken"
	// RemovalCheckUnknown: the rest could not be checked this cycle.
	RemovalCheckUnknown RemovalCheckOutcome = "not_checked"
	// RemovalCheckDiffers: worked out again, the removal adds other
	// instructions or purges other packages than the pull request says.
	RemovalCheckDiffers RemovalCheckOutcome = "differs"
	// RemovalCheckSame: worked out again, the removal is the one the pull
	// request proposes.
	RemovalCheckSame RemovalCheckOutcome = "same"

	// The outcomes of a merged pull request, by the images that run now.
	// RemovalMergedUnknown: an image could not be checked.
	RemovalMergedUnknown RemovalCheckOutcome = "merged_not_checked"
	// RemovalMergedWaiting: an image the pull request was made from still
	// runs; the merge has not been built and deployed.
	RemovalMergedWaiting RemovalCheckOutcome = "merged_awaiting_rebuild"
	// RemovalMergedMismatch: a newer image still holds a package or a
	// finding the pull request removes, or lacks a package it keeps.
	RemovalMergedMismatch RemovalCheckOutcome = "merged_mismatch"
	// RemovalMergedApplied: every image is a newer one that holds none of
	// what the pull request removes and all it keeps.
	RemovalMergedApplied RemovalCheckOutcome = "merged_applied"
)

// RemovalProposal is a pull request of a removal the records hold, open or
// merged, as the plan needs it to check the removal again.
type RemovalProposal struct {
	Repository string
	BaseBranch string
	Path       string
	// Location is the build stage, as the pull request records name it.
	Location string
	Number   int
	URL      string
	State    PRState
	Record   RemovalRecord
	// Findings are the vulnerabilities the pull request was made to clear.
	Findings []FixTarget
}

// RemovalCheck is the outcome of checking one pull request of a removal
// again on what runs now.
type RemovalCheck struct {
	Number  int                 `json:"number"`
	URL     string              `json:"url,omitempty"`
	State   PRState             `json:"state"`
	Outcome RemovalCheckOutcome `json:"outcome"`
	Reason  Reason              `json:"reason,omitempty"`
	Detail  string              `json:"detail,omitempty"`
	// InUse are the packages the pull request removes that a container was
	// seen to use.
	InUse []string `json:"in_use,omitempty"`
	// NowAdded are the instructions the removal adds when worked out again,
	// NowPurged the packages it then purges that the pull request does not
	// list and NoLongerPurged those the pull request lists that stay.
	NowAdded       []string `json:"now_added,omitempty"`
	NowPurged      []string `json:"now_purged,omitempty"`
	NoLongerPurged []string `json:"no_longer_purged,omitempty"`
	// Left are the packages and findings a newer image still holds after the
	// merge, and Missing the packages the pull request keeps that it lacks.
	Left         []RemovalPackage `json:"left,omitempty"`
	LeftFindings []string         `json:"left_findings,omitempty"`
	Missing      []string         `json:"missing,omitempty"`
	// Mismatches say, image by image, what a newer image holds against the
	// merged pull request.
	Mismatches []RemovalMismatch `json:"mismatches,omitempty"`
	// Removed are the packages the pull request purges and Entities the
	// running images it was confirmed on, as its record names them.
	Removed  []RemovalPackage `json:"removed,omitempty"`
	Entities []string         `json:"entities,omitempty"`
	// Noted says this tool left a comment on the pull request about what a
	// check found, in this cycle or an earlier one: a person has to look at
	// the pull request again.
	Noted bool `json:"noted,omitempty"`
}

// RemovalMismatch is what one image built since a merged removal holds
// against it: Left are packages the pull request purges that it still holds,
// NotKept packages the pull request keeps that it holds without their entry
// in the world.
type RemovalMismatch struct {
	Entity  string           `json:"entity"`
	Left    []RemovalPackage `json:"left,omitempty"`
	NotKept []RemovalPackage `json:"not_kept,omitempty"`
	// Findings are the packages a finding of the pull request is still
	// reported for, and Missing the names it keeps that the image lacks, or
	// holds without their entry in the world.
	Findings []RemovalPackage `json:"findings,omitempty"`
	Missing  []string         `json:"missing,omitempty"`
}

// RemovalItem is the plan entry of one build stage of a Dockerfile: the
// packages its image holds that no container was seen to use, and what
// removing them takes.
type RemovalItem struct {
	Key       string   `json:"key"`
	Workloads []string `json:"workloads"`

	Category Category `json:"category"`
	Reason   Reason   `json:"reason,omitempty"`
	Detail   string   `json:"detail,omitempty"`

	Source DockerfileSource `json:"source"`
	// Target is the build stage the workloads name, "" for the last.
	Target string              `json:"target,omitempty"`
	Images []RemovalImageState `json:"images,omitempty"`
	// ObservationDays is how long every container had to be observed.
	ObservationDays int `json:"observation_days"`

	// Remove are the world entries to delete and Keep the data packages
	// added to the world so that they stay; Removed is every package the
	// deletion purges and Targets the vulnerable ones among them.
	Remove  []string         `json:"remove,omitempty"`
	Keep    []string         `json:"keep,omitempty"`
	Removed []RemovalPackage `json:"removed,omitempty"`
	Targets []RemovalPackage `json:"targets,omitempty"`
	// Findings are the vulnerabilities reported for the purged packages in
	// the scans of the running images. The image built with the edit was not
	// scanned.
	Findings []RemovalFinding `json:"findings,omitempty"`
	// Skipped are the vulnerable packages not seen in use that stay, and
	// SkippedMore says the list was cut.
	Skipped     []RemovalSkipped `json:"skipped,omitempty"`
	SkippedMore bool             `json:"skipped_more,omitempty"`

	// Added are the instructions the edit appends, and Line where.
	Added []string `json:"added,omitempty"`
	Line  int      `json:"line,omitempty"`
	// ApkVersion is the apk that confirmed the removal, and Runtime the work
	// image it ran in.
	ApkVersion string `json:"apk_version,omitempty"`
	Runtime    string `json:"runtime,omitempty"`

	// BuildVerified is always false: the image is not built with the edit,
	// and not started.
	BuildVerified bool `json:"build_verified"`

	// Checks are the outcomes of checking the pull requests of removals of
	// this build stage again, open and merged ones.
	Checks []RemovalCheck `json:"checks,omitempty"`

	// edit is the request the instructions were made with, kept for the pull
	// request stage.
	edit *DockerfileRemovalRequest
}

// CountRemoval returns how many removal items are in category c.
func (p Plan) CountRemoval(c Category) int {
	n := 0
	for _, it := range p.RemovalItems {
		if it.Category == c {
			n++
		}
	}
	return n
}
