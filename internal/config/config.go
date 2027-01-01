// Package config loads and validates KestreLynx's single YAML config file.
// Parsing applies defaults, so an empty file is enough to run: without a
// notify target the results are written to the log only.
package config

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/regauth"
	"github.com/kitsunetrail/kestrelynx/internal/worker"
	"gopkg.in/yaml.v3"
)

// Config is the validated runtime configuration.
type Config struct {
	Schedule   ScheduleConfig
	Scan       ScanConfig
	Notify     NotifyConfig
	Kubernetes KubernetesConfig
	State      StateConfig
	Triage     TriageConfig
	// ReleaseCheck is the lookup of the newest release of KestreLynx itself.
	ReleaseCheck ReleaseCheckConfig
	Environment  EnvironmentConfig
	Runtime      RuntimeConfig
	Remediation  RemediationConfig
	// Registries are the logins for private image registries, by host. They
	// apply to every image fetched from a registry, whether or not the fix plan
	// is on. An image from a host that is not listed is reached anonymously.
	Registries []RegistryLogin
	// Unused names the keys the file sets that no longer do anything. They
	// are still accepted, so a file written for an earlier version loads.
	Unused []string
	// NoFile says the path of the file held an empty directory in place of a
	// file, and every setting took its default as for an empty file. Docker
	// leaves such a directory where the file it was to mount did not exist.
	NoFile bool
}

// EnvironmentConfig names the environment this instance is watching
// (docs/development/environment-workload-model.md). Name is the only
// user-facing key; Kind is not configurable — it's set by the composition
// root to match whichever Runtime Adapter it wired up.
// ReleaseCheckConfig is the lookup of the newest release of KestreLynx. When
// it is on, a scan asks the registry the project publishes in which release
// is the newest, unless an answer less than 20 hours old is kept, and the
// notification says so when the running one is older.
type ReleaseCheckConfig struct {
	Enabled bool
}

type EnvironmentConfig struct {
	Name string // "" = the unnamed default environment; current single-host behavior, unchanged.
}

type ScheduleConfig struct {
	DailyAt    string // "HH:MM" local time; empty means run every 24h from start
	RunOnStart bool   // run one scan immediately on startup
	// Timezone names the zone local time is in, as Asia/Tokyo does: the one
	// DailyAt and the day of the weekly report are read in and the times in
	// the log are written in. Empty leaves it to the process, which goes by
	// the TZ environment variable, without it by /etc/localtime, and by UTC
	// when there is neither.
	Timezone string
}

// Location returns the zone Timezone names, or nil when it is empty and the
// zone of the process stands.
func (s ScheduleConfig) Location() *time.Location {
	if s.Timezone == "" {
		return nil
	}
	loc, err := loadTimezone(s.Timezone)
	if err != nil {
		return nil
	}
	return loc
}

// loadTimezone reads a zone by its name in the IANA database. "Local" is
// refused: it would name whatever zone the process happens to run in, which is
// what leaving the setting out already means.
func loadTimezone(name string) (*time.Location, error) {
	if name == "Local" {
		return nil, errors.New("Local is not a zone name")
	}
	return time.LoadLocation(name)
}

// DailyTime parses DailyAt into hour and minute. ok is false when DailyAt is
// empty (i.e. interval mode rather than wall-clock mode).
func (s ScheduleConfig) DailyTime() (hour, min int, ok bool) {
	if s.DailyAt == "" {
		return 0, 0, false
	}
	t, err := time.Parse("15:04", s.DailyAt)
	if err != nil {
		return 0, 0, false
	}
	return t.Hour(), t.Minute(), true
}

type ScanConfig struct {
	Severity          []string // Trivy severities to report, e.g. HIGH, CRITICAL
	NodeRuntime       NodeRuntimeConfig
	PythonRuntime     PythonRuntimeConfig
	JavaRuntime       JavaRuntimeConfig
	CVERecordSeverity CVERecordSeverityConfig
}

// CVERecordSeverityConfig controls the lookup of a severity in the CVE record
// for the vulnerabilities Trivy reports as UNKNOWN: a CVE that its publisher
// has scored and the sources Trivy reads have not yet.
type CVERecordSeverityConfig struct {
	Enabled bool
}

// NodeRuntimeConfig controls the check of the Node.js binary of official node
// images against Node.js's own security advisories, which Trivy does not
// report.
type NodeRuntimeConfig struct {
	Enabled bool
}

// PythonRuntimeConfig controls the check of the CPython of official python
// images against the Python Software Foundation's security advisories, which
// Trivy does not report.
type PythonRuntimeConfig struct {
	Enabled bool
}

// JavaRuntimeConfig controls the check of the JDK of Temurin-based images
// against the OpenJDK vulnerability advisories, which Trivy does not report.
// An empty URL means the public site; a URL is set only to read the same data
// from a mirror in a closed environment.
type JavaRuntimeConfig struct {
	Enabled bool
	// AdvisoriesURL is the advisory list page; each advisory is the date
	// appended to it.
	AdvisoriesURL string
	// ReleasesURL is the Temurin release list, to which the page number is
	// added as a query parameter.
	ReleasesURL string
	// FeatureReleasesURL is the Temurin list of release series.
	FeatureReleasesURL string
	// ReadImages turns on reading the JDK's release file out of the image
	// layers of the images that show a hint of Java; off, only the image's
	// environment variables are used.
	ReadImages bool
	// RegistryBytesPerCycle and DockerBytesPerCycle bound what one cycle
	// reads for it: compressed bytes from registries, bytes of the Docker
	// export stream.
	RegistryBytesPerCycle int64
	DockerBytesPerCycle   int64
}

// Defaults of the Java image read limits.
const (
	defaultJavaRegistryBytesPerCycle = 2 << 30
	defaultJavaDockerBytesPerCycle   = 8 << 30
)

// Email TLS modes. Unencrypted SMTP is not accepted.
const (
	EmailTLSStartTLS = "starttls" // connect plain, then STARTTLS
	EmailTLSImplicit = "tls"      // implicit TLS (typically port 465)
)

type NotifyConfig struct {
	SlackWebhookURL string
	// Slack Web API delivery: a bot token (chat:write) plus destination
	// channel. Replaces the webhook and additionally posts the full report to
	// the summary's thread.
	SlackBotToken     string
	SlackChannel      string
	GenericWebhookURL string
	// Email is the optional SMTP destination. Zero value means unset.
	Email         EmailConfig
	NotifyOnClean bool   // also notify when nothing was found
	Mode          string // "diff" (default) or "full"
	FullReportDay string // diff mode: weekday of the weekly full report; "never" disables
	// Language selects the wording dictionary Slack and email messages
	// render from ("en" or "ja"). Never affects the generic webhook
	// payload, which is always English (it's consumed programmatically,
	// not read in Slack). Defaults to "en".
	Language string
}

// EmailConfig is the SMTP destination under notify.email. Every required
// field must be set together; a partial block is a configuration error.
type EmailConfig struct {
	Host     string
	Port     int
	TLS      string // EmailTLSStartTLS or EmailTLSImplicit
	Username string
	Password Secret
	From     string
	To       []string
}

// Configured reports whether any email field is set, which makes the whole
// block required and validated.
func (e EmailConfig) Configured() bool {
	return e.Host != "" || e.Port != 0 || e.TLS != "" || e.Username != "" || e.Password != "" || e.From != "" || len(e.To) > 0
}

// FullReportWeekday parses FullReportDay into a time.Weekday. ok is false when
// the weekly full report is disabled ("never").
func (n NotifyConfig) FullReportWeekday() (time.Weekday, bool) {
	day, ok := weekdays[strings.ToLower(n.FullReportDay)]
	return day, ok
}

// KubernetesConfig selects and configures the Kubernetes Runtime Adapter, used
// instead of the Docker socket. The field shapes mirror kubernetes.Options
// (internal/kubernetes/kubernetes.go): every field left empty falls back to
// that package's in-cluster default.
type KubernetesConfig struct {
	Enabled bool
	// Detected says that the file left kubernetes.enabled out and Enabled is
	// true because the process runs inside a cluster.
	Detected      bool
	APIServer     string   // "" = build from KUBERNETES_SERVICE_HOST/PORT
	TokenFile     string   // "" = the projected ServiceAccount token's default path
	CAFile        string   // "" = the projected cluster CA's default path
	TLSServerName string   // "" = don't override; validate against APIServer as-is
	Namespaces    []string // empty = every namespace
}

type StateConfig struct {
	Path string // where diff-mode scan state is persisted
}

// TriageConfig controls the Phase 1+ triage layer (docs/TRIAGE_SPEC.md §7).
// Disabling it also stops the KEV/EPSS feed downloads — the explicit way out
// for users who don't want the extra egress.
type TriageConfig struct {
	Enabled    bool
	ActNowEPSS float64 // EPSS probability at or above which a CVE is act_now
	WatchEPSS  float64 // EPSS probability at or above which a CVE is at least watch
	KEVURL     string  // override for air-gapped mirrors; empty = CISA
	EPSSURL    string  // override for air-gapped mirrors; empty = FIRST/Empirical Security
}

// RuntimeConfig controls the optional runtime-usage overlay: an opt-in
// Sensor companion process observes which packages are actually exercised
// by a running container, and this main body reads what it wrote to show
// usage alongside the ordinary vulnerability findings. Disabled by
// default — with no Sensor deployed there is nothing at EvidenceDir to read,
// and the main body must not fail a scan cycle over a directory nobody asked
// it to look at.
type RuntimeConfig struct {
	Enabled bool
	// EvidenceDir is where the Sensor writes its evidence file
	// (evidence.FileName inside it). Always an absolute path — Load resolves
	// it once at startup, and it is shared with the Sensor container only
	// through a mounted volume, never a relative path meaningful to just one
	// of the two containers.
	EvidenceDir string
	// MuteUnfixableNotInUse hides (from Slack rows only — the generic
	// webhook always keeps everything) a package finding with no fix coming
	// (affected or will_not_fix) that nothing has used for at least 7 days
	// of Sensor observation and that isn't act_now, replacing it with a
	// single count. Meaningful only when Enabled is also true; false is
	// simply inert otherwise (no runtime verdict exists to judge against),
	// not a configuration error.
	MuteUnfixableNotInUse bool
	// Kubernetes says where the evidence of a cluster's nodes is fetched
	// from. It is read only with kubernetes.enabled: every node then has a
	// Sensor of its own and a relay that hands the Sensor's file on, and
	// EvidenceDir is not used.
	Kubernetes RuntimeKubernetesConfig
}

// RuntimeKubernetesConfig names the Sensor and relay DaemonSets of a cluster
// and how their relays are reached.
type RuntimeKubernetesConfig struct {
	// Namespace holds both DaemonSets, SensorDaemonSet and RelayDaemonSet
	// are their names. A Pod counts as one of theirs by its owner reference
	// to the DaemonSet of that name, not by its labels.
	Namespace       string
	SensorDaemonSet string
	RelayDaemonSet  string
	// RelayPort is the port the relays listen on; TLSServerName is the name
	// their certificate is checked against (they are reached by Pod IP).
	RelayPort     int
	TLSServerName string
	// CAFile holds the CA of the relays' certificate and TokenFile the token
	// they accept, both mounted from a Secret.
	CAFile    string
	TokenFile string
	// StoreDir is where the evidence fetched from the nodes is kept, on the
	// main body's own volume. Always absolute.
	StoreDir string
	// ExcludeNodes are names of nodes left out: nothing is fetched from
	// them and their missing evidence is not reported as a failure.
	ExcludeNodes []string
}

// RemediationConfig controls the optional fix plan: for each running image
// with a fixed vulnerability, it looks for a newer image in the registry,
// rescans it and reports whether it would resolve the findings. The plan is
// read-only — nothing is pulled, changed or created.
type RemediationConfig struct {
	// Enabled is remediation.enabled as written, and true as well when the
	// key is left out next to a setting that needs the plan (pull requests
	// switched on, package removal, rebuilds switched on, a rebuild
	// workflow).
	Enabled bool
	// EnabledUnset says that remediation.enabled is left out and nothing
	// written needs the plan: the plan then runs in the cycles that find a
	// registered GitHub App.
	EnabledUnset bool
	// PullRequests switches on opening pull requests that update the image
	// tag of Compose services. It needs Enabled, a GitHub token and Docker
	// mode.
	PullRequests RemediationPullRequestsConfig
	GitHub       RemediationGitHubConfig
	// StorageDir holds the plan and delivery records. Always absolute.
	StorageDir string
	// Mappings tell, per running workload, where its source lives. They have
	// no effect unless the plan runs.
	Mappings []RemediationMapping
	// Rebuild switches on starting the workflows that were found to build the
	// running images, for the fix targets no mapping is written for.
	Rebuild RemediationRebuildConfig
	Limits  RemediationLimits
	// Worker configures the containers language package updates run in.
	Worker RemediationWorkerConfig
	// PackageRemoval switches on pull requests that remove OS packages no
	// container was seen to use.
	PackageRemoval RemediationPackageRemoval
}

// RemediationPackageRemoval configures the removal of vulnerable OS packages
// the Sensor never saw a container use. It needs pull requests and the
// runtime evidence of the Sensor.
type RemediationPackageRemoval struct {
	Enabled bool
	// ObservationDays is how long every container of an image must have
	// been observed, from its start on, before a package counts as unused.
	ObservationDays int
	// Keep names packages that are never removed.
	Keep []string
}

// Bounds of remediation.package_removal.
const (
	defaultRemovalObservationDays = 7
	minRemovalObservationDays     = 1
	maxRemovalObservationDays     = 90
	maxRemovalKeep                = 256
)

// RemediationWorkerConfig configures where language package updates run. With
// pull requests enabled they run in throwaway containers of the official
// Node.js and Python images this build pins by digest, with package manager
// releases this process fetches and checks.
type RemediationWorkerConfig struct {
	// Registry is a mirror of Docker Hub, as a host (with a port) and a path
	// ("registry.example.com:5000/dockerhub"). It replaces the host and path
	// the official images are pulled from; the digests stay those of the
	// build, so a mirror that changes an image is refused. Empty pulls from
	// Docker Hub.
	Registry string
	// ToolVersions sets how package manager releases are chosen and kept.
	ToolVersions RemediationToolVersions
	// RuntimeTable sets how the table of the official images is kept up to
	// date.
	RuntimeTable RemediationRuntimeTable
	// ProgramDir, when set, is the directory the work program files are read
	// from instead of the build's own, which are checked against the hashes
	// the build embeds. It is meant for developing the program.
	ProgramDir string
	// Kubernetes configures the work Pods that language package updates run
	// in with Kubernetes. It is used only when Namespace is set.
	Kubernetes RemediationWorkerKubernetes
}

// RemediationRuntimeTable sets how the runtime table (which official images
// the work containers use, pinned by digest) is kept up to date between
// builds.
type RemediationRuntimeTable struct {
	// Update turns on fetching the published table at the start of each
	// cycle. Off, the table of the build is used, and a table an earlier run
	// fetched is not.
	Update bool
	// Repository is the repository the table is fetched from, without a tag
	// ("registry.example.com/mirror/kestrelynx-runtimes"). Empty means the
	// repository the project publishes it in.
	Repository string
}

// RemediationWorkerKubernetes locates and limits the work Pods.
type RemediationWorkerKubernetes struct {
	// Namespace is the namespace the work Pods are created in. Setting it turns
	// the feature on; the namespace, its admission policy and the rest are
	// applied by the user (deploy/kubernetes/work).
	Namespace string
	// ServiceAccount is the service account of the work Pods, one without
	// permissions and without a token.
	ServiceAccount string
	// ReceiverImage is the KestreLynx image, pinned by digest, that the
	// receiving init container runs; empty means the image of KestreLynx's own
	// Pod (read from its status).
	ReceiverImage string
	// RuntimeClass is accepted so that a configuration naming one is not
	// silently ignored; work Pods do not support a RuntimeClass, and updates
	// are reported as manual while one is set.
	RuntimeClass string
	// PriorityClass is the user's PriorityClass that never preempts.
	PriorityClass string
	// MaxConcurrentPods bounds the work Pods that exist at once, not counting
	// Pods already being deleted.
	MaxConcurrentPods int
}

// RemediationToolVersions holds the settings of the package manager cache.
type RemediationToolVersions struct {
	// MinReleaseAge is how long a release must have been published before it
	// is run. CacheMaxSize is the capacity of the cache in bytes.
	MinReleaseAge time.Duration
	CacheMaxSize  int64
}

// RemediationPullRequestsConfig is the switch for pull requests.
type RemediationPullRequestsConfig struct {
	// Enabled is remediation.pull_requests.enabled as written.
	Enabled bool
	// Unset says the key is left out: pull requests are then opened only in
	// the repositories of owners that have a registered GitHub App, in the
	// cycles that find one.
	Unset bool
}

// RemediationRebuildConfig is remediation.rebuild. A workflow may deploy what
// it builds, so none is started for a fix target that was decided from what
// runs unless Enabled is written, and then only a workflow that is prepared
// for it: one that can be started by hand, declares the input that turns its
// build cache off, and pulls the base image anew. A mapping written by hand
// names its workflow itself and does not need the switch.
type RemediationRebuildConfig struct {
	Enabled bool
}

// RemediationGitHubConfig holds the GitHub credentials of the fix plan.
type RemediationGitHubConfig struct {
	// Token is an optional token for reading the mapped repositories of every
	// owner that has no entry in Tokens; empty means anonymous access (public
	// repositories only). An owner may be sent with a registered GitHub App
	// instead; pull requests are turned off at start when a mapped owner has
	// neither a registered app nor a token of the configuration.
	Token Secret
	// Tokens are the tokens of particular owners (users or organizations),
	// used instead of Token for their repositories. A fine-grained token
	// reaches the repositories of one owner only.
	Tokens []RemediationGitHubToken
}

// RemediationGitHubToken is the token for the repositories of one owner.
type RemediationGitHubToken struct {
	Owner string
	Token Secret
}

// TokenFor returns the token used for a repository, owner/name: the owner's
// own token, or Token. Owners compare case-insensitively, as GitHub names do.
func (g RemediationGitHubConfig) TokenFor(repo string) Secret {
	owner, _, _ := strings.Cut(repo, "/")
	for _, t := range g.Tokens {
		if strings.EqualFold(t.Owner, owner) {
			return t.Token
		}
	}
	return g.Token
}

// RegistryLogin is the login for one private image registry.
type RegistryLogin struct {
	// Host is the registry host as it is written in image references, with
	// the port if there is one: "ghcr.io", "registry.example.com:5000".
	Host     string
	Username string
	// Password is the password or access token. For ghcr.io it is a personal
	// access token (classic) with read:packages.
	Password Secret
	// TokenHosts are hosts of token services besides Host itself that may
	// receive this login when Host's authentication challenge names them.
	// Without an entry here the login goes to Host only.
	TokenHosts []string
}

// Secret is a credential that formats as a placeholder, so printing or
// logging a Config cannot leak it. Use Value to read it.
type Secret string

// Value returns the credential itself.
func (s Secret) Value() string { return string(s) }

func (s Secret) redacted() string {
	if s == "" {
		return ""
	}
	return "[redacted]"
}

// Format implements fmt.Formatter, covering every verb.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.redacted()) }

// UnmarshalYAML reads a plain string; see secretFromNode.
func (s *Secret) UnmarshalYAML(n *yaml.Node) error {
	v, err := secretFromNode(n)
	*s = v
	return err
}

// secretFromNode extracts a secret from a YAML node, accepting a plain string
// (or an empty/null value, meaning unset) and rejecting any other kind or
// explicit tag with an error that does not contain the value. The check runs
// on the raw node, before any scalar conversion: the decoder's own errors
// (`!!null abc`, `!!int abc`) quote the value.
func secretFromNode(n *yaml.Node) (Secret, error) {
	if n.Kind == 0 {
		return "", nil
	}
	if n.Kind == yaml.ScalarNode {
		switch n.ShortTag() {
		case "!!str":
			return Secret(n.Value), nil
		case "!!null":
			switch n.Value {
			case "", "~", "null", "Null", "NULL":
				return "", nil
			}
		}
	}
	return "", fmt.Errorf("line %d: a secret must be a plain string (quote it if it looks like a number or boolean)", n.Line)
}

func (s Secret) String() string               { return s.redacted() }
func (s Secret) GoString() string             { return `"` + s.redacted() + `"` }
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.redacted()), nil }
func (s Secret) LogValue() slog.Value         { return slog.StringValue(s.redacted()) }

// RemediationMapping ties a running workload to the repository that
// holds its source. At least one source is set, and at most one of Compose,
// Manifest, Kustomize and HelmValues, the sources that decide the image tag.
type RemediationMapping struct {
	// Entry is the position of the mapping in remediation.mappings, which
	// messages about it name.
	Entry int
	// Workload is the running workload: compose/<project>/<service> with the
	// Docker adapter, <kind>/<namespace>/<name>/<container> with Kubernetes.
	Workload string
	// Repository is the GitHub repository, owner/name.
	Repository string
	BaseBranch string
	// Compose names the Compose file (and the service in it) that deploys
	// the workload.
	Compose *RemediationComposeSource
	// Manifest names the Kubernetes manifest file that defines the workload's
	// container.
	Manifest *RemediationManifestSource
	// Kustomize names the kustomization file whose images entry sets the
	// workload's container image.
	Kustomize *RemediationKustomizeSource
	// HelmValues names the values file and the key in it that set the
	// workload's container image.
	HelmValues *RemediationHelmValuesSource
	// Dependencies names the directory whose lockfiles resolve the
	// workload's language packages.
	Dependencies *RemediationDependenciesSource
	// Dockerfile names the Dockerfile that builds the workload's image.
	Dockerfile *RemediationDockerfileSource
	// RebuildWorkflow is the file name of the workflow under .github/workflows
	// of Repository that builds the workload's image. Naming it lets
	// KestreLynx start that workflow on BaseBranch when a rebuild is expected
	// to remove findings; "" starts nothing.
	RebuildWorkflow string
	// RebuildNotReady is set only on a mapping that was decided from what
	// runs: it names what the workflow lacks to be started (a reason of the
	// rebuild part), and the workflow is then not started; "" for a workflow
	// that is prepared.
	RebuildNotReady string
}

// RemediationComposeSource locates a service in a Compose file.
type RemediationComposeSource struct {
	Path    string // repository-relative, normalized
	Service string // the service in the file; left out, the service of the workload key
}

// RemediationManifestSource locates the object that defines a Kubernetes
// workload's container in a manifest file.
type RemediationManifestSource struct {
	Path string // repository-relative, normalized
	// ObjectKind and ObjectName name the object in the file when it is not
	// the workload's own kind and name (a name prefix a later tool adds, for
	// example); empty means the workload's.
	ObjectKind string
	ObjectName string
}

// RemediationKustomizeSource locates the images entry of a kustomization file
// that sets a workload's container image. The entry acts on every container
// the kustomization renders with that image name, so the containers it acts on
// besides the workload's own are listed in Affects.
type RemediationKustomizeSource struct {
	Path string // repository-relative, normalized
	// Image is the name of the entry (the image name before it is changed),
	// without a tag or a digest.
	Image string
	// Affects are the other containers the entry acts on, as workload keys.
	Affects []string
}

// RemediationHelmValuesSource locates the image key of a Helm values file. The
// key acts on every container the chart renders from it, so the containers it
// acts on besides the workload's own are listed in Affects.
type RemediationHelmValuesSource struct {
	Path string // repository-relative, normalized
	// Key is the dot-separated path of the key that holds the image: a mapping
	// with repository and tag, or a "repository:tag" string.
	Key string
	// Affects are the other containers the key acts on, as workload keys.
	Affects []string
}

// RemediationDependenciesSource locates a dependency root.
type RemediationDependenciesSource struct {
	Directory string // repository-relative, normalized; "." is the root
	// Ecosystems are the kinds of packages the files resolve for the
	// workload, set for a mapping that was decided automatically; nil means
	// every kind. The configuration has no key for it.
	Ecosystems []string
}

// RemediationDockerfileSource locates the Dockerfile that builds a workload's
// image.
type RemediationDockerfileSource struct {
	Path   string // repository-relative, normalized
	Target string // the build stage of the running image; empty means the last stage
}

// RemediationLimits caps the work of one plan cycle. Every value is positive;
// work past a limit is reported as deferred, never dropped.
type RemediationLimits struct {
	CandidateScansPerCycle   int           // candidate image scans
	BaselineRescansPerCycle  int           // rescans of a running image to match the plan's scan conditions
	RegistryRequestsPerCycle int           // registry HTTP requests, token exchanges included
	TagPagesPerRepository    int           // tag listing pages for one repository
	CycleTimeout             time.Duration // deadline of the plan stage
	NewPRsPerCycle           int           // pull requests one cycle may open
	OpenPRs                  int           // pull requests of this tool that may be open at once
	DependencyJobsPerCycle   int           // dependency update jobs (work containers) one cycle may run
	JobTimeout               time.Duration // deadline of one work container, from creation to deletion
}

// rawConfig mirrors the YAML shape. Pointers are used where "absent" must be
// distinguished from a zero value (booleans whose default is true).
type rawConfig struct {
	Schedule struct {
		DailyAt    string `yaml:"daily_at"`
		RunOnStart *bool  `yaml:"run_on_start"`
		Timezone   string `yaml:"timezone"`
	} `yaml:"schedule"`
	Scan struct {
		Severity    []string `yaml:"severity"`
		NodeRuntime struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"node_runtime"`
		PythonRuntime struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"python_runtime"`
		JavaRuntime struct {
			Enabled            *bool  `yaml:"enabled"`
			AdvisoriesURL      string `yaml:"advisories_url"`
			ReleasesURL        string `yaml:"releases_url"`
			FeatureReleasesURL string `yaml:"feature_releases_url"`
			ReadImages         *bool  `yaml:"read_images"`
			ReadLimits         struct {
				RegistryBytesPerCycle *string `yaml:"registry_bytes_per_cycle"`
				DockerBytesPerCycle   *string `yaml:"docker_bytes_per_cycle"`
			} `yaml:"read_limits"`
		} `yaml:"java_runtime"`
		CVERecordSeverity struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"cve_record_severity"`
	} `yaml:"scan"`
	Notify struct {
		SlackWebhookURL   string `yaml:"slack_webhook_url"`
		SlackBotToken     string `yaml:"slack_bot_token"`
		SlackChannel      string `yaml:"slack_channel"`
		GenericWebhookURL string `yaml:"generic_webhook_url"`
		Email             struct {
			Host     string    `yaml:"host"`
			Port     int       `yaml:"port"`
			TLS      string    `yaml:"tls"`
			Username string    `yaml:"username"`
			Password yaml.Node `yaml:"password"`
			From     string    `yaml:"from"`
			To       []string  `yaml:"to"`
		} `yaml:"email"`
		NotifyOnClean bool   `yaml:"notify_on_clean"`
		Mode          string `yaml:"mode"`
		FullReportDay string `yaml:"full_report_day"`
		Language      string `yaml:"language"`
	} `yaml:"notify"`
	Kubernetes struct {
		Enabled       *bool    `yaml:"enabled"`
		APIServer     string   `yaml:"api_server"`
		TokenFile     string   `yaml:"token_file"`
		CAFile        string   `yaml:"ca_file"`
		TLSServerName string   `yaml:"tls_server_name"`
		Namespaces    []string `yaml:"namespaces"`
	} `yaml:"kubernetes"`
	State struct {
		Path string `yaml:"path"`
	} `yaml:"state"`
	Triage struct {
		Enabled    *bool    `yaml:"enabled"`
		ActNowEPSS *float64 `yaml:"act_now_epss"`
		WatchEPSS  *float64 `yaml:"watch_epss"`
		KEVURL     string   `yaml:"kev_url"`
		EPSSURL    string   `yaml:"epss_url"`
		// DiscussionLinks is read only so that a file that still has the
		// key loads; nothing uses its value.
		DiscussionLinks *bool `yaml:"discussion_links"`
	} `yaml:"triage"`
	ReleaseCheck struct {
		Enabled *bool `yaml:"enabled"`
	} `yaml:"release_check"`
	Environment struct {
		Name string `yaml:"name"`
	} `yaml:"environment"`
	Runtime struct {
		Enabled               *bool  `yaml:"enabled"`
		EvidenceDir           string `yaml:"evidence_dir"`
		MuteUnfixableNotInUse *bool  `yaml:"mute_unfixable_not_in_use"`
		Kubernetes            struct {
			Namespace       string   `yaml:"namespace"`
			SensorDaemonSet string   `yaml:"sensor_daemonset"`
			RelayDaemonSet  string   `yaml:"relay_daemonset"`
			RelayPort       *int     `yaml:"relay_port"`
			TLSServerName   string   `yaml:"tls_server_name"`
			CAFile          string   `yaml:"ca_file"`
			TokenFile       string   `yaml:"token_file"`
			StoreDir        string   `yaml:"store_dir"`
			ExcludeNodes    []string `yaml:"exclude_nodes"`
		} `yaml:"kubernetes"`
	} `yaml:"runtime"`
	Remediation struct {
		Enabled      *bool `yaml:"enabled"`
		PullRequests struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"pull_requests"`
		PackageRemoval struct {
			Enabled         *bool    `yaml:"enabled"`
			ObservationDays *int     `yaml:"observation_days"`
			Keep            []string `yaml:"keep"`
		} `yaml:"package_removal"`
		Rebuild struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"rebuild"`
		GitHub struct {
			// A raw node, so the value is checked before the decoder can
			// quote it in an error.
			Token  yaml.Node `yaml:"token"`
			Tokens []struct {
				Owner string    `yaml:"owner"`
				Token yaml.Node `yaml:"token"`
			} `yaml:"tokens"`
		} `yaml:"github"`
		StorageDir string `yaml:"storage_dir"`
		Worker     struct {
			Registry     string `yaml:"registry"`
			ProgramDir   string `yaml:"program_dir"`
			RuntimeTable struct {
				Update     *bool  `yaml:"update"`
				Repository string `yaml:"repository"`
			} `yaml:"runtime_table"`
			ToolVersions struct {
				MinReleaseAge *time.Duration `yaml:"min_release_age"`
				CacheMaxSize  *string        `yaml:"cache_max_size"`
			} `yaml:"tool_versions"`
			Kubernetes struct {
				Namespace         string `yaml:"namespace"`
				ServiceAccount    string `yaml:"service_account"`
				ReceiverImage     string `yaml:"receiver_image"`
				RuntimeClass      string `yaml:"runtime_class"`
				PriorityClass     string `yaml:"priority_class"`
				MaxConcurrentPods *int   `yaml:"max_concurrent_pods"`
			} `yaml:"kubernetes"`
		} `yaml:"worker"`
		Mappings []struct {
			Workload   string `yaml:"workload"`
			Repository string `yaml:"repository"`
			BaseBranch string `yaml:"base_branch"`
			Compose    *struct {
				Path    string    `yaml:"path"`
				Service yaml.Node `yaml:"service"`
			} `yaml:"compose"`
			Manifest *struct {
				Path   string `yaml:"path"`
				Object *struct {
					Kind string `yaml:"kind"`
					Name string `yaml:"name"`
				} `yaml:"object"`
			} `yaml:"manifest"`
			Kustomize *struct {
				Path    string   `yaml:"path"`
				Image   string   `yaml:"image"`
				Affects []string `yaml:"affects"`
			} `yaml:"kustomize"`
			HelmValues *struct {
				Path    string   `yaml:"path"`
				Key     string   `yaml:"key"`
				Affects []string `yaml:"affects"`
			} `yaml:"helm_values"`
			Dependencies *struct {
				Directory string `yaml:"directory"`
			} `yaml:"dependencies"`
			Dockerfile *struct {
				Path   string `yaml:"path"`
				Target string `yaml:"target"`
			} `yaml:"dockerfile"`
			RebuildWorkflow yaml.Node `yaml:"rebuild_workflow"`
		} `yaml:"mappings"`
		// The limits are pointers so an explicit 0 (rejected) is told apart
		// from an omitted key (defaulted).
		Limits struct {
			CandidateScansPerCycle   *int           `yaml:"candidate_scans_per_cycle"`
			BaselineRescansPerCycle  *int           `yaml:"baseline_rescans_per_cycle"`
			RegistryRequestsPerCycle *int           `yaml:"registry_requests_per_cycle"`
			TagPagesPerRepository    *int           `yaml:"tag_pages_per_repository"`
			CycleTimeout             *time.Duration `yaml:"cycle_timeout"`
			NewPRsPerCycle           *int           `yaml:"new_prs_per_cycle"`
			OpenPRs                  *int           `yaml:"open_prs"`
			DependencyJobsPerCycle   *int           `yaml:"dependency_jobs_per_cycle"`
			JobTimeout               *time.Duration `yaml:"job_timeout"`
		} `yaml:"limits"`
	} `yaml:"remediation"`
	Registries []struct {
		Host     string `yaml:"host"`
		Username string `yaml:"username"`
		// A raw node, like the GitHub token's.
		Password   yaml.Node `yaml:"password"`
		TokenHosts []string  `yaml:"token_hosts"`
	} `yaml:"registries"`
}

const (
	defaultStatePath     = "/var/lib/kestrelynx/state.json"
	defaultFullReportDay = "monday"
	// defaultNotifyLanguage is the wording every deployment saw before
	// notify.language existed.
	defaultNotifyLanguage = "en"
	// Default EPSS thresholds (docs/TRIAGE_SPEC.md §4): 10% predicted
	// exploitation probability is act_now territory, 1% is worth watching.
	defaultActNowEPSS = 0.10
	defaultWatchEPSS  = 0.01
	// defaultEvidenceDir mirrors the Sensor's own --evidence-dir default
	// (internal/sensor), so an unconfigured runtime.evidence_dir and an
	// unconfigured Sensor flag agree on the volume path without either side
	// having to spell it out.
	defaultEvidenceDir = "/var/lib/kestrelynx-runtime"
	// The defaults of runtime.kubernetes are the names and paths the
	// manifests under deploy/kubernetes use.
	defaultRuntimeNamespace       = "kestrelynx-runtime"
	defaultRuntimeSensorDaemonSet = "kestrelynx-sensor"
	defaultRuntimeRelayDaemonSet  = "kestrelynx-relay"
	defaultRuntimeRelayPort       = 8443
	defaultRuntimeRelayServerName = "kestrelynx-relay"
	defaultRuntimeRelayCAFile     = "/etc/kestrelynx-relay/ca.crt"
	defaultRuntimeRelayTokenFile  = "/etc/kestrelynx-relay/token"
)

// Provisional defaults for the fix plan's per-cycle limits. They are
// deliberately small so a first run stays cheap for registries and for the
// host; they are to be revisited once real runs show what a cycle costs. The
// cycle timeout in particular is a first guess, not a measured value.
const (
	defaultCandidateScansPerCycle   = 10
	defaultBaselineRescansPerCycle  = 10
	defaultRegistryRequestsPerCycle = 200
	defaultTagPagesPerRepository    = 20
	defaultCycleTimeout             = 30 * time.Minute
	defaultNewPRsPerCycle           = 3
	defaultOpenPRs                  = 10
	defaultDependencyJobsPerCycle   = 3
	// defaultJobTimeout is the time one work container gets; it is the
	// default of the update stage itself, and a test keeps the two equal.
	defaultJobTimeout = 6 * time.Minute
	// minJobTimeout is the shortest time the update stage accepts for one
	// container.
	minJobTimeout = time.Minute
	// jobTimeoutMargin is the time the update stage keeps for itself within a
	// container's time: the job's own deadline is the timeout less this.
	jobTimeoutMargin = 30 * time.Second
	// maxJobTimeout is the longest container time whose job deadline the work
	// program accepts.
	maxJobTimeout                = time.Duration(worker.MaxDeadlineSeconds)*time.Second + jobTimeoutMargin
	defaultRemediationStorageDir = "/var/lib/kestrelynx/remediation"
)

var validSeverities = map[string]bool{
	"UNKNOWN": true, "LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true,
}

var weekdays = map[string]time.Weekday{
	"sunday": time.Sunday, "monday": time.Monday, "tuesday": time.Tuesday,
	"wednesday": time.Wednesday, "thursday": time.Thursday,
	"friday": time.Friday, "saturday": time.Saturday,
}

// Environment is what the place the process runs in settles for the settings
// a file leaves open.
type Environment struct {
	// Kubernetes is the value of kubernetes.enabled for a file without the
	// key. It is true inside a Pod, where the cluster is what there is to
	// scan, so that the file does not have to say so.
	Kubernetes bool
}

// Load reads and parses the config file at path for a process running in env.
//
// An empty directory at path is read as an empty file, with Config.NoFile
// set: Docker makes one where the file a container mounts does not exist on
// the host, so this is what starting without having written a file looks
// like. A directory that holds anything is an error, as a missing path is.
func Load(path string, env Environment) (Config, error) {
	if entries, err := os.ReadDir(path); err == nil {
		if len(entries) > 0 {
			return Config{}, fmt.Errorf("read config %s: it is a directory, not a file", path)
		}
		cfg, err := ParseIn(nil, env)
		cfg.NoFile = err == nil
		return cfg, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	return ParseIn(data, env)
}

// Parse parses YAML bytes, applies defaults, and validates, for a process
// that does not run inside a cluster.
func Parse(data []byte) (Config, error) {
	return ParseIn(data, Environment{})
}

// ParseIn is Parse for a process running in env.
func ParseIn(data []byte, env Environment) (Config, error) {
	var raw rawConfig
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	// A file with no document in it (empty, or comments only) decodes to
	// io.EOF and sets nothing: every setting takes its default.
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	// The decoder stops after one document. A file whose keys are indented, as
	// in a ConfigMap, ends that document at the first key at the left margin, so
	// anything after it would be dropped without a word.
	var rest yaml.Node
	if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("parse config: the file has content after its first YAML document, which would not be read; give every top-level key the same indentation and use one document")
	}

	githubToken, err := secretFromNode(&raw.Remediation.GitHub.Token)
	if err != nil {
		return Config{}, fmt.Errorf("config: remediation.github.token: %w", err)
	}
	var githubTokens []RemediationGitHubToken
	for i := range raw.Remediation.GitHub.Tokens {
		t := &raw.Remediation.GitHub.Tokens[i]
		tok, err := secretFromNode(&t.Token)
		if err != nil {
			return Config{}, fmt.Errorf("config: remediation.github.tokens[%d].token: %w", i, err)
		}
		githubTokens = append(githubTokens, RemediationGitHubToken{Owner: t.Owner, Token: tok})
	}

	rw := raw.Remediation.Worker
	wk := RemediationWorkerConfig{
		Registry: rw.Registry, ProgramDir: rw.ProgramDir,
		RuntimeTable: RemediationRuntimeTable{
			Update:     rw.RuntimeTable.Update == nil || *rw.RuntimeTable.Update,
			Repository: rw.RuntimeTable.Repository,
		},
		ToolVersions: RemediationToolVersions{
			MinReleaseAge: durationOr(rw.ToolVersions.MinReleaseAge, defaultToolMinReleaseAge),
			CacheMaxSize:  defaultToolCacheMaxSize,
		},
	}
	if k := rw.Kubernetes; k.Namespace != "" || k.ServiceAccount != "" || k.ReceiverImage != "" || k.RuntimeClass != "" || k.PriorityClass != "" || k.MaxConcurrentPods != nil {
		wk.Kubernetes = RemediationWorkerKubernetes{
			Namespace: k.Namespace, ServiceAccount: nonEmptyOr(k.ServiceAccount, defaultWorkServiceAccount),
			ReceiverImage: k.ReceiverImage, RuntimeClass: k.RuntimeClass,
			PriorityClass:     nonEmptyOr(k.PriorityClass, defaultWorkPriorityClass),
			MaxConcurrentPods: intOr(k.MaxConcurrentPods, defaultMaxConcurrentPods),
		}
	}
	if sz := rw.ToolVersions.CacheMaxSize; sz != nil {
		n, err := parseByteSize(*sz)
		if err != nil {
			return Config{}, fmt.Errorf("config: remediation.worker.tool_versions.cache_max_size: %w", err)
		}
		wk.ToolVersions.CacheMaxSize = n
	}

	javaRegistryBytes, err := readLimitOr(raw.Scan.JavaRuntime.ReadLimits.RegistryBytesPerCycle, defaultJavaRegistryBytesPerCycle, "scan.java_runtime.read_limits.registry_bytes_per_cycle")
	if err != nil {
		return Config{}, err
	}
	javaDockerBytes, err := readLimitOr(raw.Scan.JavaRuntime.ReadLimits.DockerBytesPerCycle, defaultJavaDockerBytesPerCycle, "scan.java_runtime.read_limits.docker_bytes_per_cycle")
	if err != nil {
		return Config{}, err
	}

	var registries []RegistryLogin
	for i := range raw.Registries {
		rr := &raw.Registries[i]
		pw, err := secretFromNode(&rr.Password)
		if err != nil {
			return Config{}, fmt.Errorf("config: registries[%d].password: %w", i, err)
		}
		registries = append(registries, RegistryLogin{Host: rr.Host, Username: rr.Username, Password: pw, TokenHosts: rr.TokenHosts})
	}

	emailPassword, err := secretFromNode(&raw.Notify.Email.Password)
	if err != nil {
		return Config{}, fmt.Errorf("config: notify.email.password: %w", err)
	}
	email := EmailConfig{
		Host: raw.Notify.Email.Host, Port: raw.Notify.Email.Port, TLS: raw.Notify.Email.TLS,
		Username: raw.Notify.Email.Username, Password: emailPassword,
		From: raw.Notify.Email.From, To: raw.Notify.Email.To,
	}

	var unused []string
	if raw.Triage.DiscussionLinks != nil {
		unused = append(unused, "triage.discussion_links")
	}

	c := Config{
		Registries: registries,
		Unused:     unused,
		Schedule: ScheduleConfig{
			DailyAt:    raw.Schedule.DailyAt,
			Timezone:   raw.Schedule.Timezone,
			RunOnStart: boolOr(raw.Schedule.RunOnStart, true),
		},
		Scan: ScanConfig{
			Severity: raw.Scan.Severity,
			NodeRuntime: NodeRuntimeConfig{
				Enabled: boolOr(raw.Scan.NodeRuntime.Enabled, true),
			},
			PythonRuntime: PythonRuntimeConfig{
				Enabled: boolOr(raw.Scan.PythonRuntime.Enabled, true),
			},
			JavaRuntime: JavaRuntimeConfig{
				Enabled:            boolOr(raw.Scan.JavaRuntime.Enabled, true),
				AdvisoriesURL:      strings.TrimSpace(raw.Scan.JavaRuntime.AdvisoriesURL),
				ReleasesURL:        strings.TrimSpace(raw.Scan.JavaRuntime.ReleasesURL),
				FeatureReleasesURL: strings.TrimSpace(raw.Scan.JavaRuntime.FeatureReleasesURL),
				ReadImages:         boolOr(raw.Scan.JavaRuntime.ReadImages, true),

				RegistryBytesPerCycle: javaRegistryBytes,
				DockerBytesPerCycle:   javaDockerBytes,
			},
			CVERecordSeverity: CVERecordSeverityConfig{
				Enabled: boolOr(raw.Scan.CVERecordSeverity.Enabled, true),
			},
		},
		Notify: NotifyConfig{
			SlackWebhookURL:   raw.Notify.SlackWebhookURL,
			SlackBotToken:     raw.Notify.SlackBotToken,
			SlackChannel:      raw.Notify.SlackChannel,
			GenericWebhookURL: raw.Notify.GenericWebhookURL,
			Email:             email,
			NotifyOnClean:     raw.Notify.NotifyOnClean,
			Mode:              raw.Notify.Mode,
			FullReportDay:     raw.Notify.FullReportDay,
			Language:          raw.Notify.Language,
		},
		Kubernetes: KubernetesConfig{
			Enabled:       boolOr(raw.Kubernetes.Enabled, env.Kubernetes),
			Detected:      raw.Kubernetes.Enabled == nil && env.Kubernetes,
			APIServer:     raw.Kubernetes.APIServer,
			TokenFile:     raw.Kubernetes.TokenFile,
			CAFile:        raw.Kubernetes.CAFile,
			TLSServerName: raw.Kubernetes.TLSServerName,
			Namespaces:    raw.Kubernetes.Namespaces,
		},
		State: StateConfig{Path: raw.State.Path},
		Triage: TriageConfig{
			Enabled:    boolOr(raw.Triage.Enabled, true),
			ActNowEPSS: floatOr(raw.Triage.ActNowEPSS, defaultActNowEPSS),
			WatchEPSS:  floatOr(raw.Triage.WatchEPSS, defaultWatchEPSS),
			KEVURL:     raw.Triage.KEVURL,
			EPSSURL:    raw.Triage.EPSSURL,
		},
		ReleaseCheck: ReleaseCheckConfig{Enabled: boolOr(raw.ReleaseCheck.Enabled, true)},
		Environment:  EnvironmentConfig{Name: raw.Environment.Name},
		Runtime: RuntimeConfig{
			Enabled:               boolOr(raw.Runtime.Enabled, false),
			EvidenceDir:           raw.Runtime.EvidenceDir,
			MuteUnfixableNotInUse: boolOr(raw.Runtime.MuteUnfixableNotInUse, false),
			Kubernetes: RuntimeKubernetesConfig{
				Namespace:       raw.Runtime.Kubernetes.Namespace,
				SensorDaemonSet: raw.Runtime.Kubernetes.SensorDaemonSet,
				RelayDaemonSet:  raw.Runtime.Kubernetes.RelayDaemonSet,
				RelayPort:       intOr(raw.Runtime.Kubernetes.RelayPort, defaultRuntimeRelayPort),
				TLSServerName:   raw.Runtime.Kubernetes.TLSServerName,
				CAFile:          raw.Runtime.Kubernetes.CAFile,
				TokenFile:       raw.Runtime.Kubernetes.TokenFile,
				StoreDir:        raw.Runtime.Kubernetes.StoreDir,
				ExcludeNodes:    raw.Runtime.Kubernetes.ExcludeNodes,
			},
		},
		Remediation: RemediationConfig{
			Enabled:      boolOr(raw.Remediation.Enabled, false),
			EnabledUnset: raw.Remediation.Enabled == nil,
			PullRequests: RemediationPullRequestsConfig{
				Enabled: boolOr(raw.Remediation.PullRequests.Enabled, false),
				Unset:   raw.Remediation.PullRequests.Enabled == nil,
			},
			PackageRemoval: RemediationPackageRemoval{
				Enabled:         boolOr(raw.Remediation.PackageRemoval.Enabled, false),
				ObservationDays: intOr(raw.Remediation.PackageRemoval.ObservationDays, defaultRemovalObservationDays),
				Keep:            raw.Remediation.PackageRemoval.Keep,
			},
			Rebuild:    RemediationRebuildConfig{Enabled: boolOr(raw.Remediation.Rebuild.Enabled, false)},
			GitHub:     RemediationGitHubConfig{Token: githubToken, Tokens: githubTokens},
			StorageDir: raw.Remediation.StorageDir,
			Worker:     wk,
			Limits: RemediationLimits{
				CandidateScansPerCycle:   intOr(raw.Remediation.Limits.CandidateScansPerCycle, defaultCandidateScansPerCycle),
				BaselineRescansPerCycle:  intOr(raw.Remediation.Limits.BaselineRescansPerCycle, defaultBaselineRescansPerCycle),
				RegistryRequestsPerCycle: intOr(raw.Remediation.Limits.RegistryRequestsPerCycle, defaultRegistryRequestsPerCycle),
				TagPagesPerRepository:    intOr(raw.Remediation.Limits.TagPagesPerRepository, defaultTagPagesPerRepository),
				CycleTimeout:             durationOr(raw.Remediation.Limits.CycleTimeout, defaultCycleTimeout),
				NewPRsPerCycle:           intOr(raw.Remediation.Limits.NewPRsPerCycle, defaultNewPRsPerCycle),
				OpenPRs:                  intOr(raw.Remediation.Limits.OpenPRs, defaultOpenPRs),
				DependencyJobsPerCycle:   intOr(raw.Remediation.Limits.DependencyJobsPerCycle, defaultDependencyJobsPerCycle),
				JobTimeout:               durationOr(raw.Remediation.Limits.JobTimeout, defaultJobTimeout),
			},
		},
	}
	for i, m := range raw.Remediation.Mappings {
		rm := RemediationMapping{Entry: i, Workload: m.Workload, Repository: m.Repository, BaseBranch: m.BaseBranch}
		if m.Compose != nil {
			var service string
			if n := &m.Compose.Service; n.Kind != 0 {
				// The key is there: it says what it says, read as any other
				// string of the file, and an empty or null value stays empty
				// and is refused.
				if err := n.Decode(&service); err != nil {
					return Config{}, fmt.Errorf("config: remediation.mappings[%d].compose.service: line %d: must be a service name", i, n.Line)
				}
			} else if _, s, err := ParseWorkloadKey(m.Workload); err == nil {
				// The service of a Compose file is nearly always the service the
				// container runs as, which the workload key already names, so a
				// mapping without the key takes it from there.
				service = s
			}
			rm.Compose = &RemediationComposeSource{Path: m.Compose.Path, Service: service}
		}
		if m.Manifest != nil {
			rm.Manifest = &RemediationManifestSource{Path: m.Manifest.Path}
			if m.Manifest.Object != nil {
				rm.Manifest.ObjectKind, rm.Manifest.ObjectName = m.Manifest.Object.Kind, m.Manifest.Object.Name
			}
		}
		if m.Kustomize != nil {
			rm.Kustomize = &RemediationKustomizeSource{Path: m.Kustomize.Path, Image: m.Kustomize.Image, Affects: append([]string(nil), m.Kustomize.Affects...)}
		}
		if m.HelmValues != nil {
			rm.HelmValues = &RemediationHelmValuesSource{Path: m.HelmValues.Path, Key: m.HelmValues.Key, Affects: append([]string(nil), m.HelmValues.Affects...)}
		}
		if m.Dependencies != nil {
			rm.Dependencies = &RemediationDependenciesSource{Directory: m.Dependencies.Directory}
		}
		if m.Dockerfile != nil {
			rm.Dockerfile = &RemediationDockerfileSource{Path: m.Dockerfile.Path, Target: m.Dockerfile.Target}
		}
		if n := &m.RebuildWorkflow; n.Kind != 0 {
			// The key is there: an empty or null value is not a way to leave it
			// out, and is refused with the other values that name no file.
			var name string
			if err := n.Decode(&name); err != nil || name == "" {
				return Config{}, fmt.Errorf("config: remediation.mappings[%d].rebuild_workflow: line %d: must be the file name of a workflow under .github/workflows", i, n.Line)
			}
			rm.RebuildWorkflow = name
		}
		c.Remediation.Mappings = append(c.Remediation.Mappings, rm)
	}
	impliedRemediation(&c.Remediation)

	applyDefaults(&c)
	if err := validate(&c); err != nil {
		return Config{}, err
	}
	return c, nil
}

func applyDefaults(c *Config) {
	// schedule.daily_at intentionally has no default: empty means interval mode
	// (run every 24h from start), per docs/ARCHITECTURE.md §5.
	if len(c.Scan.Severity) == 0 {
		c.Scan.Severity = []string{"HIGH", "CRITICAL"}
	}
	if c.Notify.Mode == "" {
		c.Notify.Mode = "diff"
	}
	if c.Notify.FullReportDay == "" {
		c.Notify.FullReportDay = defaultFullReportDay
	}
	if c.Notify.Language == "" {
		c.Notify.Language = defaultNotifyLanguage
	}
	if c.State.Path == "" {
		c.State.Path = defaultStatePath
	}
	if c.Runtime.EvidenceDir == "" {
		c.Runtime.EvidenceDir = defaultEvidenceDir
	}
	rk := &c.Runtime.Kubernetes
	for _, d := range []struct {
		value *string
		def   string
	}{
		{&rk.Namespace, defaultRuntimeNamespace}, {&rk.SensorDaemonSet, defaultRuntimeSensorDaemonSet},
		{&rk.RelayDaemonSet, defaultRuntimeRelayDaemonSet}, {&rk.TLSServerName, defaultRuntimeRelayServerName},
		{&rk.CAFile, defaultRuntimeRelayCAFile}, {&rk.TokenFile, defaultRuntimeRelayTokenFile},
	} {
		if *d.value == "" {
			*d.value = d.def
		}
	}
	if rk.StoreDir == "" {
		// Beside the state file, on the volume that outlives the Pod.
		rk.StoreDir = filepath.Join(filepath.Dir(c.State.Path), "node-evidence")
	}
	if c.Remediation.StorageDir == "" {
		c.Remediation.StorageDir = defaultRemediationStorageDir
	}
}

// namespacePattern matches a DNS-1123 label, the syntax Kubernetes namespace
// names use. It mirrors inventory.environmentNamePattern's rule (lowercase
// alphanumerics and hyphens, 1-63 bytes, alphanumeric ends) but is kept as its
// own regexp since it validates an unrelated config key.
var namespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validateEmail checks notify.email. An all-empty block is allowed (email
// unset). Any set field requires a complete, TLS-only SMTP destination.
// validateSourceURL accepts an empty URL (the default) or an absolute http or
// https URL with a host. Its errors never repeat the URL, which may carry the
// credentials of a mirror; the caller names the setting.
func validateSourceURL(s string) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an absolute http or https URL")
	}
	return nil
}

func validateEmail(e *EmailConfig) error {
	if e == nil || !e.Configured() {
		return nil
	}
	if e.Host == "" {
		return fmt.Errorf("config: notify.email.host is required when email is configured")
	}
	if err := validateSMTPHost(e.Host); err != nil {
		return fmt.Errorf("config: notify.email.host: %w", err)
	}
	if e.Port < 1 || e.Port > 65535 {
		return fmt.Errorf("config: notify.email.port must be 1–65535")
	}
	tlsMode := strings.ToLower(strings.TrimSpace(e.TLS))
	if tlsMode != EmailTLSStartTLS && tlsMode != EmailTLSImplicit {
		return fmt.Errorf("config: notify.email.tls must be %q or %q", EmailTLSStartTLS, EmailTLSImplicit)
	}
	e.TLS = tlsMode
	if (e.Username == "") != (e.Password == "") {
		return fmt.Errorf("config: notify.email.username and notify.email.password must be set together")
	}
	if e.Username != "" {
		if err := regauth.ValidateSecretText(e.Username); err != nil {
			return fmt.Errorf("config: notify.email.username: %v", err)
		}
		if err := regauth.ValidateSecretText(e.Password.Value()); err != nil {
			return fmt.Errorf("config: notify.email.password: %v", err)
		}
	}
	if e.From == "" {
		return fmt.Errorf("config: notify.email.from is required when email is configured")
	}
	if _, err := mail.ParseAddress(e.From); err != nil {
		return fmt.Errorf("config: notify.email.from is not a valid address")
	}
	if len(e.To) == 0 {
		return fmt.Errorf("config: notify.email.to must list at least one recipient")
	}
	for i, addr := range e.To {
		if strings.TrimSpace(addr) == "" {
			return fmt.Errorf("config: notify.email.to[%d] is empty", i)
		}
		if _, err := mail.ParseAddress(addr); err != nil {
			return fmt.Errorf("config: notify.email.to[%d] is not a valid address", i)
		}
	}
	return nil
}

// validateSMTPHost checks that host is a bare hostname or IP for SMTP, with
// no scheme, user information, path, or port (the port is notify.email.port).
// Errors never include the configured value: it may contain a password when
// someone pastes a URL with userinfo.
func validateSMTPHost(host string) error {
	if host == "" {
		return fmt.Errorf("must not be empty")
	}
	if strings.Contains(host, "://") {
		return fmt.Errorf("must be a host name without a scheme")
	}
	if strings.ContainsAny(host, "/@?# \t") {
		return fmt.Errorf("must be a host name only, without a path or user information")
	}
	u, err := url.Parse("smtp://" + host)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("is not a valid host name")
	}
	if u.Port() != "" {
		return fmt.Errorf("must not include a port; set notify.email.port")
	}
	name := u.Hostname()
	if ip := net.ParseIP(name); ip != nil {
		return nil
	}
	// Reject a lone trailing dot and require at least one label character.
	name = strings.TrimSuffix(name, ".")
	if name == "" || strings.Contains(name, "..") {
		return fmt.Errorf("is not a valid host name")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("is not a valid host name")
		}
		for i, r := range label {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || (r == '-' && i > 0 && i < len(label)-1)
			if !ok {
				return fmt.Errorf("is not a valid host name")
			}
		}
	}
	return nil
}

func validate(c *Config) error {
	for _, ns := range c.Kubernetes.Namespaces {
		if !namespacePattern.MatchString(ns) {
			return fmt.Errorf("config: invalid kubernetes.namespaces entry %q: must be 1-63 bytes of lowercase alphanumerics and hyphens, starting and ending with an alphanumeric", ns)
		}
	}
	if c.Kubernetes.APIServer != "" && !strings.HasPrefix(c.Kubernetes.APIServer, "https://") {
		return fmt.Errorf("config: kubernetes.api_server must use https, got %q", c.Kubernetes.APIServer)
	}
	if (c.Notify.SlackBotToken == "") != (c.Notify.SlackChannel == "") {
		return fmt.Errorf("config: slack_bot_token and slack_channel must be set together")
	}
	if c.Notify.SlackBotToken != "" && c.Notify.SlackWebhookURL != "" {
		return fmt.Errorf("config: configure either slack_webhook_url or slack_bot_token, not both")
	}
	if err := validateEmail(&c.Notify.Email); err != nil {
		return err
	}
	for i, s := range c.Scan.Severity {
		up := strings.ToUpper(strings.TrimSpace(s))
		if !validSeverities[up] {
			return fmt.Errorf("config: invalid scan.severity %q (allowed: UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL)", s)
		}
		c.Scan.Severity[i] = up
	}
	for key, u := range map[string]string{
		"scan.java_runtime.advisories_url":       c.Scan.JavaRuntime.AdvisoriesURL,
		"scan.java_runtime.releases_url":         c.Scan.JavaRuntime.ReleasesURL,
		"scan.java_runtime.feature_releases_url": c.Scan.JavaRuntime.FeatureReleasesURL,
	} {
		if err := validateSourceURL(u); err != nil {
			return fmt.Errorf("config: %s: %w", key, err)
		}
	}
	// Empty daily_at is valid (interval mode). Only a non-empty, unparseable
	// value is an error.
	if _, _, ok := c.Schedule.DailyTime(); !ok && c.Schedule.DailyAt != "" {
		return fmt.Errorf("config: schedule.daily_at %q is not a valid HH:MM time", c.Schedule.DailyAt)
	}
	if tz := c.Schedule.Timezone; tz != "" {
		if _, err := loadTimezone(tz); err != nil {
			return fmt.Errorf("config: schedule.timezone %q is not a time zone name such as Asia/Tokyo or UTC", tz)
		}
	}
	m := strings.ToLower(c.Notify.Mode)
	if m != "diff" && m != "full" {
		return fmt.Errorf("config: invalid notify.mode %q (allowed: diff, full)", c.Notify.Mode)
	}
	c.Notify.Mode = m
	if day := strings.ToLower(c.Notify.FullReportDay); day != "never" {
		if _, ok := weekdays[day]; !ok {
			return fmt.Errorf("config: invalid notify.full_report_day %q (a weekday name or \"never\")", c.Notify.FullReportDay)
		}
	}
	lang := strings.ToLower(c.Notify.Language)
	if lang != "en" && lang != "ja" {
		return fmt.Errorf("config: invalid notify.language %q (allowed: en, ja)", c.Notify.Language)
	}
	c.Notify.Language = lang
	if c.Triage.Enabled {
		if c.Triage.WatchEPSS <= 0 || c.Triage.WatchEPSS > c.Triage.ActNowEPSS || c.Triage.ActNowEPSS > 1 {
			return fmt.Errorf("config: triage thresholds must satisfy 0 < watch_epss (%v) <= act_now_epss (%v) <= 1", c.Triage.WatchEPSS, c.Triage.ActNowEPSS)
		}
	}
	if err := inventory.ValidateEnvironmentName(c.Environment.Name); err != nil {
		return fmt.Errorf("config: environment.name: %w", err)
	}
	if c.Runtime.Enabled {
		if !filepath.IsAbs(c.Runtime.EvidenceDir) {
			return fmt.Errorf("config: runtime.evidence_dir %q must be an absolute path", c.Runtime.EvidenceDir)
		}
		if c.Kubernetes.Enabled {
			if err := validateRuntimeKubernetes(c.Runtime.Kubernetes); err != nil {
				return err
			}
		}
	}
	if err := validateRegistries(c.Registries); err != nil {
		return err
	}
	return validateRemediation(c)
}

// validateRuntimeKubernetes checks where the evidence of a cluster's nodes is
// fetched from. The names go into requests to the API and the files are read
// every cycle, so a mistake shows when the settings are loaded.
func validateRuntimeKubernetes(rk RuntimeKubernetesConfig) error {
	if !namespacePattern.MatchString(rk.Namespace) {
		return fmt.Errorf("config: runtime.kubernetes.namespace %q must be a namespace name", rk.Namespace)
	}
	for _, n := range []struct{ key, value string }{
		{"sensor_daemonset", rk.SensorDaemonSet}, {"relay_daemonset", rk.RelayDaemonSet},
	} {
		if !inventory.ValidDNS1123Subdomain(n.value) {
			return fmt.Errorf("config: runtime.kubernetes.%s %q is not a Kubernetes object name", n.key, n.value)
		}
	}
	if rk.SensorDaemonSet == rk.RelayDaemonSet {
		return fmt.Errorf("config: runtime.kubernetes.sensor_daemonset and relay_daemonset are both %q", rk.SensorDaemonSet)
	}
	if rk.RelayPort < 1 || rk.RelayPort > 65535 {
		return fmt.Errorf("config: runtime.kubernetes.relay_port %d is out of range", rk.RelayPort)
	}
	if !validDNSName(rk.TLSServerName) {
		return fmt.Errorf("config: runtime.kubernetes.tls_server_name %q is not a DNS name", rk.TLSServerName)
	}
	for _, f := range []struct{ key, value string }{
		{"ca_file", rk.CAFile}, {"token_file", rk.TokenFile}, {"store_dir", rk.StoreDir},
	} {
		if !filepath.IsAbs(f.value) {
			return fmt.Errorf("config: runtime.kubernetes.%s %q must be an absolute path", f.key, f.value)
		}
	}
	seen := map[string]bool{}
	for _, n := range rk.ExcludeNodes {
		if !inventory.ValidDNS1123Subdomain(n) {
			return fmt.Errorf("config: runtime.kubernetes.exclude_nodes: %q is not the name of a node", n)
		}
		if seen[n] {
			return fmt.Errorf("config: runtime.kubernetes.exclude_nodes names %q twice", n)
		}
		seen[n] = true
	}
	return nil
}

// validDNSName says whether s is a DNS name a certificate can carry: a DNS
// subdomain each of whose labels is at most 63 bytes.
func validDNSName(s string) bool {
	if !inventory.ValidDNS1123Subdomain(s) {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

// validateRemediation checks the remediation section. Limits, storage and
// mappings are checked whether or not the plan is enabled, so a mistake shows
// at load time rather than the day the plan is switched on.
// validatePackageRemoval checks remediation.package_removal. The values are
// checked whether the part is enabled or not, so that a file that is wrong
// does not start to fail the day it is switched on. Enabling it needs what
// it works with: pull requests, and the Sensor's evidence, which Kubernetes
// does not have.
func validatePackageRemoval(c *Config) error {
	p := c.Remediation.PackageRemoval
	if p.ObservationDays < minRemovalObservationDays || p.ObservationDays > maxRemovalObservationDays {
		return fmt.Errorf("config: remediation.package_removal.observation_days must be between %d and %d, got %d", minRemovalObservationDays, maxRemovalObservationDays, p.ObservationDays)
	}
	if len(p.Keep) > maxRemovalKeep {
		return fmt.Errorf("config: remediation.package_removal.keep holds more than %d names", maxRemovalKeep)
	}
	seen := map[string]bool{}
	for _, n := range p.Keep {
		if !apkremoval.ValidName(n) {
			return fmt.Errorf("config: remediation.package_removal.keep: %q is not a package name", n)
		}
		if seen[n] {
			return fmt.Errorf("config: remediation.package_removal.keep names %q twice", n)
		}
		seen[n] = true
	}
	if !p.Enabled {
		return nil
	}
	switch {
	case !c.Remediation.Enabled:
		return fmt.Errorf("config: remediation.package_removal.enabled requires remediation.enabled")
	case !c.Remediation.PullRequests.Enabled && !c.Remediation.PullRequests.Unset:
		// Left out, pull requests are opened where a GitHub App is
		// registered, and package removal follows them.
		return fmt.Errorf("config: remediation.package_removal.enabled requires remediation.pull_requests.enabled")
	case !c.Runtime.Enabled:
		return fmt.Errorf("config: remediation.package_removal.enabled requires runtime.enabled")
	}
	// On Kubernetes apk runs in a namespace named after the work namespace,
	// and that name has to be a namespace's too.
	if ns := c.Remediation.Worker.Kubernetes.Namespace; c.Kubernetes.Enabled && ns != "" && !namespacePattern.MatchString(ns+OfflineWorkNamespaceSuffix) {
		return fmt.Errorf("config: remediation.worker.kubernetes.namespace %q is too long: with remediation.package_removal.enabled, apk runs in the namespace %q", ns, ns+OfflineWorkNamespaceSuffix)
	}
	return nil
}

// OfflineWorkNamespaceSuffix is what the name of the work namespace is given
// to name the namespace whose work Pods have no network.
const OfflineWorkNamespaceSuffix = "-offline"

func validateRemediation(c *Config) error {
	r := &c.Remediation
	// A setting that needs the plan has switched it on unless
	// remediation.enabled is written as false.
	if r.PullRequests.Enabled && !r.Enabled {
		return fmt.Errorf("config: remediation.pull_requests.enabled requires remediation.enabled")
	}
	if err := validateGitHubTokens(r); err != nil {
		return err
	}
	if !filepath.IsAbs(r.StorageDir) {
		return fmt.Errorf("config: remediation.storage_dir %q must be an absolute path", r.StorageDir)
	}
	for _, l := range []struct {
		key string
		val int
	}{
		{"candidate_scans_per_cycle", r.Limits.CandidateScansPerCycle},
		{"baseline_rescans_per_cycle", r.Limits.BaselineRescansPerCycle},
		{"registry_requests_per_cycle", r.Limits.RegistryRequestsPerCycle},
		{"tag_pages_per_repository", r.Limits.TagPagesPerRepository},
		{"new_prs_per_cycle", r.Limits.NewPRsPerCycle},
		{"open_prs", r.Limits.OpenPRs},
		{"dependency_jobs_per_cycle", r.Limits.DependencyJobsPerCycle},
	} {
		if l.val <= 0 {
			return fmt.Errorf("config: remediation.limits.%s must be positive, got %d", l.key, l.val)
		}
	}
	if r.Limits.CycleTimeout <= 0 {
		return fmt.Errorf("config: remediation.limits.cycle_timeout must be positive, got %s", r.Limits.CycleTimeout)
	}
	if r.Limits.JobTimeout < minJobTimeout || r.Limits.JobTimeout > maxJobTimeout {
		return fmt.Errorf("config: remediation.limits.job_timeout must be between %s and %s, got %s", minJobTimeout, maxJobTimeout, r.Limits.JobTimeout)
	}
	if err := validateWorker(r.Worker, c.Kubernetes.Enabled); err != nil {
		return err
	}
	if err := validatePackageRemoval(c); err != nil {
		return err
	}
	return validateMappings(r.Mappings, c.Kubernetes.Enabled)
}

// validateGitHubTokens checks the form of the GitHub tokens. A repository
// without a token is not an error: an owner may be sent with a registered
// GitHub App instead, and what has no credential at run time is turned off
// when the process starts.
func validateGitHubTokens(r *RemediationConfig) error {
	bad := func(tok string) bool {
		return strings.IndexFunc(tok, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0
	}
	if bad(r.GitHub.Token.Value()) {
		return fmt.Errorf("config: remediation.github.token must not contain whitespace or control characters")
	}
	seen := map[string]int{}
	for i, t := range r.GitHub.Tokens {
		at := fmt.Sprintf("remediation.github.tokens[%d]", i)
		if !github.ValidOwner(t.Owner) {
			return fmt.Errorf("config: %s.owner %q must be a GitHub user or organization name", at, t.Owner)
		}
		if j, dup := seen[strings.ToLower(t.Owner)]; dup {
			return fmt.Errorf("config: %s.owner %q repeats remediation.github.tokens[%d]", at, t.Owner, j)
		}
		seen[strings.ToLower(t.Owner)] = i
		if t.Token.Value() == "" {
			return fmt.Errorf("config: %s.token is required", at)
		}
		if bad(t.Token.Value()) {
			return fmt.Errorf("config: %s.token must not contain whitespace or control characters", at)
		}
	}
	// Starting a workflow is a write of its own, whether pull requests are on
	// or not: it needs remediation on.
	for _, m := range r.Mappings {
		if m.RebuildWorkflow != "" && !r.Enabled {
			return fmt.Errorf("config: remediation.mappings[%d].rebuild_workflow requires remediation.enabled", m.Entry)
		}
	}
	if r.Rebuild.Enabled && !r.Enabled {
		return errors.New("config: remediation.rebuild.enabled requires remediation.enabled")
	}
	return nil
}

// impliedRemediation switches the plan on when remediation.enabled is left
// out next to a setting that needs it: pull requests switched on, package
// removal, rebuilds switched on, or a rebuild workflow. Written as false, the key stays false and
// validation refuses the setting that needs it.
func impliedRemediation(r *RemediationConfig) {
	if !r.EnabledUnset {
		return
	}
	needed := r.PullRequests.Enabled || r.PackageRemoval.Enabled || r.Rebuild.Enabled
	for _, m := range r.Mappings {
		needed = needed || m.RebuildWorkflow != ""
	}
	if needed {
		r.Enabled, r.EnabledUnset = true, false
	}
}

// validateRegistries checks the registry logins. No message contains a
// password or a username.
func validateRegistries(rs []RegistryLogin) error {
	seen := map[string]bool{}
	for i, rr := range rs {
		at := fmt.Sprintf("config: registries[%d]", i)
		if err := regauth.ValidateHost(rr.Host); err != nil {
			return fmt.Errorf("%s.host: %v", at, err)
		}
		host := regauth.NormalizeHost(rr.Host)
		if seen[host] {
			return fmt.Errorf("%s.host: %s is configured twice", at, host)
		}
		seen[host] = true
		if err := regauth.ValidateUsername(rr.Username); err != nil {
			return fmt.Errorf("%s.username: %v", at, err)
		}
		if err := regauth.ValidateSecretText(rr.Password.Value()); err != nil {
			return fmt.Errorf("%s.password: %v", at, err)
		}
		for j, th := range rr.TokenHosts {
			if err := regauth.ValidateHost(th); err != nil {
				return fmt.Errorf("%s.token_hosts[%d]: %v", at, j, err)
			}
		}
	}
	return nil
}

// RegistryCredentials returns the configured registry logins for the
// registry client and the scanner.
func (c Config) RegistryCredentials() (*regauth.Store, error) {
	creds := make([]regauth.Credential, 0, len(c.Registries))
	for _, rr := range c.Registries {
		creds = append(creds, regauth.New(rr.Host, rr.Username, rr.Password.Value(), rr.TokenHosts))
	}
	return regauth.NewStore(creds)
}

// registryRE is the form of the mirror setting: a lowercase host, optionally
// with a port, and optionally a path, with no scheme, tag or digest.
var registryRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)

// Bounds of the cache of package manager releases.
const (
	defaultToolMinReleaseAge = 72 * time.Hour
	defaultToolCacheMaxSize  = 1 << 30
	minToolCacheMaxSize      = 128 << 20
)

// validateWorker checks the settings of the work containers.
func validateWorker(w RemediationWorkerConfig, kubernetes bool) error {
	if err := validateWorkerKubernetes(w.Kubernetes, kubernetes); err != nil {
		return err
	}
	if w.Registry != "" {
		if !registryRE.MatchString(w.Registry) || strings.Contains(w.Registry, "//") || strings.Contains(w.Registry, "..") {
			return fmt.Errorf("config: remediation.worker.registry must be a host and an optional path, for example registry.example.com:5000/dockerhub, with no scheme, tag or digest")
		}
	}
	if r := w.RuntimeTable.Repository; r != "" {
		if !registryRE.MatchString(r) || !strings.Contains(r, "/") || strings.Contains(r, "//") || strings.Contains(r, "..") {
			return fmt.Errorf("config: remediation.worker.runtime_table.repository must be a host and a repository path, for example registry.example.com/mirror/kestrelynx-runtimes, with no scheme, tag or digest")
		}
	}
	if w.ProgramDir != "" && !filepath.IsAbs(w.ProgramDir) {
		return fmt.Errorf("config: remediation.worker.program_dir must be an absolute path")
	}
	if w.ToolVersions.MinReleaseAge <= 0 {
		return fmt.Errorf("config: remediation.worker.tool_versions.min_release_age must be positive, got %s", w.ToolVersions.MinReleaseAge)
	}
	if w.ToolVersions.CacheMaxSize < minToolCacheMaxSize {
		return fmt.Errorf("config: remediation.worker.tool_versions.cache_max_size must be at least 128MiB, got %d bytes", w.ToolVersions.CacheMaxSize)
	}
	return nil
}

// readLimitOr reads the size a read-limit key holds, def when it is unset.
// The error names the key and never the value.
func readLimitOr(p *string, def int64, key string) (int64, error) {
	if p == nil {
		return def, nil
	}
	n, err := parseByteSize(*p)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("config: %s must be a size above zero such as 2GiB, 512MiB or a number of bytes", key)
	}
	return n, nil
}

// parseByteSize reads a size such as "1GiB", "512MiB" or a plain number of
// bytes.
func parseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mult   int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"B", 1}}
	mult := int64(1)
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, u.suffix)), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		return 0, fmt.Errorf("%q is not a size such as 1GiB, 512MiB or a number of bytes", s)
	}
	return n * mult, nil
}

func boolOr(p *bool, def bool) bool {
	if p != nil {
		return *p
	}
	return def
}

func stringOr(p *string, def string) string {
	if p != nil {
		return *p
	}
	return def
}

func intOr(p *int, def int) int {
	if p != nil {
		return *p
	}
	return def
}

func durationOr(p *time.Duration, def time.Duration) time.Duration {
	if p != nil {
		return *p
	}
	return def
}

func floatOr(p *float64, def float64) float64 {
	if p != nil {
		return *p
	}
	return def
}

// Defaults of remediation.worker.kubernetes.
const (
	defaultWorkServiceAccount = "kestrelynx-work"
	defaultWorkPriorityClass  = "kestrelynx-work"
	defaultMaxConcurrentPods  = 1
	maxMaxConcurrentPods      = 16
)

var (
	workImageRE = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(:[0-9]+)?(/[a-z0-9]+([._-][a-z0-9]+)*)+@sha256:[0-9a-f]{64}$`)
)

// validateWorkerKubernetes checks the settings of the work Pods. They are
// checked whether or not the feature is on, so a mistake shows at load time.
func validateWorkerKubernetes(k RemediationWorkerKubernetes, kubernetes bool) error {
	if k == (RemediationWorkerKubernetes{}) {
		return nil
	}
	if !kubernetes {
		return fmt.Errorf("config: remediation.worker.kubernetes requires kubernetes.enabled")
	}
	if k.Namespace == "" {
		return fmt.Errorf("config: remediation.worker.kubernetes.namespace must be set when the other settings of remediation.worker.kubernetes are")
	}
	if !namespacePattern.MatchString(k.Namespace) {
		return fmt.Errorf("config: remediation.worker.kubernetes.namespace %q must be a namespace name", k.Namespace)
	}
	if !inventory.ValidDNS1123Subdomain(k.ServiceAccount) || !inventory.ValidDNS1123Subdomain(k.PriorityClass) {
		return fmt.Errorf("config: remediation.worker.kubernetes.service_account and priority_class must be object names")
	}
	if k.RuntimeClass != "" && !inventory.ValidDNS1123Subdomain(k.RuntimeClass) {
		return fmt.Errorf("config: remediation.worker.kubernetes.runtime_class %q must be an object name", k.RuntimeClass)
	}
	if k.ReceiverImage != "" && !workImageRE.MatchString(k.ReceiverImage) {
		return fmt.Errorf("config: remediation.worker.kubernetes.receiver_image must be a repository pinned by digest (repository@sha256:...)")
	}
	if k.MaxConcurrentPods < 1 || k.MaxConcurrentPods > maxMaxConcurrentPods {
		return fmt.Errorf("config: remediation.worker.kubernetes.max_concurrent_pods must be between 1 and %d, got %d", maxMaxConcurrentPods, k.MaxConcurrentPods)
	}
	return nil
}

func nonEmptyOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
