// Command kestrelynx regularly scans images used by running Docker and Kubernetes
// containers with Trivy and sends changes since the last scan and priorities
// based on severity, CISA KEV, and EPSS to Slack, email, or a webhook.
// For Docker and Compose, remediation plans and pull requests (experimental)
// support remediation from comparing update candidates to creating GitHub pull
// requests, with both features disabled by default. Users handle merging,
// rebuilding, and deployment. See docs/ for more detail.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/cverecord"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/intel"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/javacore"
	"github.com/kitsunetrail/kestrelynx/internal/kubernetes"
	"github.com/kitsunetrail/kestrelynx/internal/nodecore"
	"github.com/kitsunetrail/kestrelynx/internal/notify"
	"github.com/kitsunetrail/kestrelynx/internal/pycore"
	"github.com/kitsunetrail/kestrelynx/internal/regauth"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/state"
)

func main() {
	// `kestrelynx sensor ...` is a distinct subcommand (the Sensor's
	// observer/probe entry point, see sensor.go), dispatched before the
	// default flag set below ever parses os.Args: it never reaches
	// flag.Parse() with "-config", so this leaves every other invocation
	// (no args, "-config ...", "--help", ...) exactly as it behaved before
	// this subcommand existed.
	if len(os.Args) > 1 && os.Args[1] == "sensor" {
		runSensorCommand(os.Args[2:])
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "sensor-relay" {
		runSensorRelayCommand(os.Args[2:])
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "sensor-evidence-dir" {
		runSensorEvidenceDirCommand(os.Args[2:])
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "sensor-relay-secrets" {
		runSensorRelaySecretsCommand(os.Args[2:])
		return
	}

	// `kestrelynx receive` is the init container of a work Pod (see receive.go);
	// like sensor it is dispatched before the flag set parses os.Args.
	if len(os.Args) > 1 && os.Args[1] == "receive" {
		os.Exit(runReceiveCommand())
	}

	configPath := flag.String("config", "/etc/kestrelynx/config.yml", "path to config file")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	cfg, err := config.Load(*configPath, config.Environment{Kubernetes: scansClusterByDefault(os.Getenv, dockerSocket)})
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	useTimezone(cfg.Schedule)
	if cfg.Kubernetes.Detected {
		log.Info("running inside a Kubernetes cluster without a Docker socket; scanning the cluster (kubernetes.enabled is not set)")
	}
	for _, key := range cfg.Unused {
		log.Warn("config key no longer does anything and can be removed", "key", key)
	}
	if os.Getenv("DOCKER_CONFIG") != "" {
		log.Warn("DOCKER_CONFIG is set, but image scans do not read registry logins from it; list them under registries")
	}

	if cfg.NoFile {
		log.Warn("no config file was found: its path holds an empty directory, which Docker makes when the file does not exist on the host. Every setting takes its default. To set anything, remove that directory, write the file and create the container again", "path", *configPath)
	}

	// What has nothing to write to GitHub with is turned off before anything
	// is built from the configuration.
	turnOffWithoutGitHubCredentials(&cfg, log)

	// Without a notify target the scans, and the pull requests when they are
	// on, run as they do with one, and the runner writes the results to the
	// log in place of sending them.
	notifier := buildNotifier(cfg.Notify)
	if notifier == nil {
		log.Warn("no notify target is configured: the results of every scan are written to this log only. Set one under notify (slack_webhook_url, slack_bot_token, generic_webhook_url or email) to be notified")
	}

	lister, envKind, scanSource, err := buildLister(cfg, log)
	if err != nil {
		log.Error("configure runtime adapter", "err", err)
		os.Exit(1)
	}

	// Kind identifies the Runtime Adapter this composition root wired up; it
	// is never config-driven (only Name is) — buildLister derives it
	// mechanically from whichever adapter cfg.Kubernetes.Enabled selected.
	env := inventory.Environment{Name: cfg.Environment.Name, Kind: envKind}

	r := runner.Runner{
		Lister:                   lister,
		Scanner:                  buildScanner(cfg),
		Notifier:                 notifier,
		NotifyOnClean:            cfg.Notify.NotifyOnClean,
		FullReportDay:            runner.NoFullReport,
		Environment:              env,
		Source:                   scanSource,
		Now:                      time.Now,
		Log:                      log,
		EmailConfigured:          cfg.Notify.Email.Configured(),
		GenericWebhookConfigured: cfg.Notify.GenericWebhookURL != "",
		WorkloadKeys:             &runner.WorkloadKeyLog{},
	}
	if cfg.Notify.Mode == "diff" {
		r.Store = state.FileStore{Path: cfg.State.Path, Env: env}
		if day, ok := cfg.Notify.FullReportWeekday(); ok {
			r.FullReportDay = day
		}
	}
	if cfg.Triage.Enabled {
		// The intel cache lives next to the diff state so one volume mount
		// covers both.
		r.Intel = &intel.Source{
			CacheDir: filepath.Join(filepath.Dir(cfg.State.Path), "intel"),
			KEVURL:   cfg.Triage.KEVURL,
			EPSSURL:  cfg.Triage.EPSSURL,
			Log:      log,
		}
		r.ActNowEPSS = cfg.Triage.ActNowEPSS
		r.WatchEPSS = cfg.Triage.WatchEPSS
	}
	if rc := buildReleaseCheck(cfg, log); rc != nil {
		r.Release = rc
	}
	// One advisor per language runtime serves every image scan of the cycle
	// (the normal scanner and, below, the fix plan's comparison scanner), so
	// they all match the runtimes against the same data. Fs scans in work.go
	// never get them.
	runtimeAdvisors, runtimeRefreshers := buildRuntimes(cfg, log)
	r.RuntimeRefreshers = runtimeRefreshers
	r.Scanner = withRuntimes(r.Scanner.(scanner.Trivy), runtimeAdvisors)
	// One reader of the JDK files of image layers serves every image scan of
	// the cycle, and the cycle starts with a new read budget. The scans of the
	// running images come before those of the fix plan, so the plan's
	// candidate and base images are read with what they leave.
	imageReader := buildImageReader(cfg, log)
	if imageReader != nil {
		r.BeforeCycle = append(r.BeforeCycle, func(context.Context) { imageReader.NewCycle() })
		if imageReader.java {
			// The images whose read was put off go first in the next cycle.
			r.ScanFirst = imageReader.Priority
		}
	}
	r.Scanner = withImageFiles(r.Scanner.(scanner.Trivy), imageReader)
	// One source of CVE record severities serves every scan of the cycle,
	// image and fs alike, and answers the same for all of them: the cycle
	// starts by making it forget the answers of the one before.
	unscored := buildCVERecordSeverity(cfg, log)
	if unscored != nil {
		r.BeforeCycle = append(r.BeforeCycle, func(context.Context) { unscored.BeginCycle() })
	}
	r.Scanner = withUnscored(r.Scanner.(scanner.Trivy), unscored)
	if cfg.Runtime.Enabled {
		r.MuteUnfixableNotInUse = cfg.Runtime.MuteUnfixableNotInUse
		switch client := lister.(type) {
		case *kubernetes.Client:
			// Every node has a Sensor of its own: its evidence is fetched
			// from the relay Pod on that node every cycle.
			collect, err := buildNodeEvidence(cfg, client)
			if err != nil {
				log.Error("runtime: the evidence of the nodes cannot be collected", "err", err)
				os.Exit(1)
			}
			r.NodeEvidence = collect
		case *docker.Client:
			configureDockerRuntime(cfg.Runtime.EvidenceDir, dockerSocket, log, &r)
			r.Inspector = client
		default:
			log.Warn("runtime.enabled is set but the current runtime adapter cannot inspect containers; runtime usage will show as unavailable")
			r.Evidence = evidence.NewFileProvider(cfg.Runtime.EvidenceDir)
		}
	} else if _, ok := lister.(*docker.Client); ok {
		removeManagedSensor(dockerSocket, log)
	}

	if cfg.Remediation.Enabled {
		for _, w := range cfg.MappingsOutsideScope() {
			log.Warn("a remediation mapping names a workload outside kubernetes.namespaces and has no effect", "workload", w)
		}
		// The runtime table of the work containers: the one of the build, or
		// a newer one an earlier run fetched. The published table is looked
		// up now, before anything is made from the table, and at the start of
		// every cycle, before the plan reads the table.
		tables := newRuntimeTables(cfg, log)
		tables.Refresh(context.Background())
		r.BeforeCycle = append(r.BeforeCycle, func(ctx context.Context) { tables.Refresh(ctx) })
		// The credentials of GitHub start every cycle before anything of the
		// cycle reads or writes there.
		ghAuth := newGitHubAuth(cfg.Remediation)
		r.BeforeCycle = append([]func(context.Context){func(ctx context.Context) { ghAuth.beginCycle(ctx, log) }}, r.BeforeCycle...)
		r.Plan = buildPlanConfig(cfg, ghAuth)
		r.Plan.Scanner = withImageFiles(withUnscored(withRuntimes(r.Plan.Scanner.(scanner.Trivy), runtimeAdvisors), unscored), imageReader)
		r.Plan.RunningScanner = withImageFiles(withUnscored(withRuntimes(r.Plan.RunningScanner.(scanner.Trivy), runtimeAdvisors), unscored), imageReader)
		if unscored != nil {
			r.Plan.Unscored = unscored
		}
		r.Plan.Runtimes = runtimeAdvisors
		// The work containers of Docker serve every stage that runs jobs and
		// are set up by the first that needs them.
		workSetup := dockerJobsOnce(cfg, log)
		if cfg.Remediation.PullRequests.Enabled && len(r.Plan.Dependencies) > 0 {
			if cfg.Kubernetes.Enabled {
				r.Plan.Language = withMavenUpdater(cfg, kubernetesLanguageConfig(cfg, log))
			} else {
				r.Plan.Language = withMavenUpdater(cfg, buildLanguageConfigOn(cfg, log, workSetup))
			}
		}
		if pr := cfg.Remediation.PackageRemoval; pr.Enabled && imageReader != nil {
			// Config validation has made sure of pull requests and of the
			// Sensor's evidence. apk runs where the other jobs do: in the
			// work containers of a Docker host, or in work Pods of a
			// namespace without network on a cluster.
			apkSetup := dockerApkJobs(workSetup)
			if cfg.Kubernetes.Enabled {
				apkSetup = kubernetesApkJobsOnce(cfg, log)
			}
			r.Plan.Removal = &runner.RemovalConfig{
				ObservationDays: pr.ObservationDays, Keep: pr.Keep, Files: imageReader,
				Simulator: newApkSimulator(apkSetup),
			}
			if cfg.Kubernetes.Enabled {
				if _, problem := apkSetup(); problem != nil {
					log.Warn("package removal: apk cannot be run, so no removal is proposed", "reason", problem.reason, "detail", problem.detail, "err", problem.err)
				}
			} else if jobs, problem := workSetup(); problem != nil {
				log.Warn("package removal: apk cannot be run, so no removal is proposed", "reason", problem.reason, "detail", problem.detail, "err", problem.err)
			} else if r.Plan.Language == nil || r.Plan.Language.BeforeCycle == nil {
				// The update stage, when it runs, brings the clients up to
				// date with the runtime table at the start of a cycle.
				r.BeforeCycle = append(r.BeforeCycle, jobs.work.beforeCycle)
			}
			if r.Plan.PullRequests != nil {
				store := r.Plan.PullRequests.Store
				r.Plan.Removal.Proposals = func() []remediation.RemovalProposal { return remediation.RemovalProposals(store) }
			}
			log.Info("package removal: enabled", "observation_days", pr.ObservationDays, "keep", len(pr.Keep))
		}
		l := cfg.Remediation.Limits
		log.Info("fix plan enabled",
			"candidate_scans_per_cycle", l.CandidateScansPerCycle,
			"baseline_rescans_per_cycle", l.BaselineRescansPerCycle,
			"registry_requests_per_cycle", l.RegistryRequestsPerCycle,
			"tag_pages_per_repository", l.TagPagesPerRepository,
			"cycle_timeout", l.CycleTimeout,
			"storage_dir", cfg.Remediation.StorageDir,
			"mappings", len(cfg.Remediation.Mappings),
			"registry_logins", len(cfg.Registries),
			"github_token_set", cfg.Remediation.GitHub.Token != "",
			"github_owner_tokens", len(cfg.Remediation.GitHub.Tokens),
			"pull_requests", cfg.Remediation.PullRequests.Enabled,
			"new_prs_per_cycle", l.NewPRsPerCycle,
			"open_prs", l.OpenPRs,
			"dependency_jobs_per_cycle", l.DependencyJobsPerCycle,
			"job_timeout", l.JobTimeout)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("kestrelynx started",
		"daily_at", cfg.Schedule.DailyAt,
		"utc_offset", time.Now().Format("-07:00"),
		"run_on_start", cfg.Schedule.RunOnStart,
		"severity", cfg.Scan.Severity,
		"cve_record_severity", cfg.Scan.CVERecordSeverity.Enabled,
		"mode", cfg.Notify.Mode,
		"full_report_day", cfg.Notify.FullReportDay,
		"triage", cfg.Triage.Enabled,
		"registry_logins", len(cfg.Registries))

	if kc, ok := lister.(*kubernetes.Client); ok && cfg.Schedule.RunOnStart {
		waitOwnPodRunning(ctx, kc, cfg.Kubernetes, log)
	}

	if err := r.Loop(ctx, cfg.Schedule); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("runner loop", "err", err)
		os.Exit(1)
	}
	log.Info("kestrelynx stopped")
}

// gitHubRequestsPerCycle is the provisional request budget of a
// cycle's GitHub client; like the other plan limits it is to be revisited once
// real runs show what a cycle costs.
const gitHubRequestsPerCycle = 200

// workloadParts splits a mapping's workload key: the project and service of a
// Compose key, nothing for a Kubernetes key or a container/<name> key, which
// are used whole. ok is false
// for a key of neither form, which config validation has already refused.
func workloadParts(key string) (project, service string, ok bool) {
	if p, s, err := config.ParseWorkloadKey(key); err == nil {
		return p, s, true
	}
	if _, err := config.ParseKubernetesWorkloadKey(key); err == nil {
		return "", "", true
	}
	if _, err := inventory.ParseContainerKey(key); err == nil {
		return "", "", true
	}
	return "", "", false
}

// dependencyMappings picks the mappings that read a dependency root. Config
// validation has already checked the workload keys.
func dependencyMappings(ms []config.RemediationMapping) []remediation.DependencyMapping {
	var out []remediation.DependencyMapping
	for _, m := range ms {
		if m.Dependencies == nil {
			continue
		}
		project, service, ok := workloadParts(m.Workload)
		if !ok {
			continue
		}
		out = append(out, remediation.DependencyMapping{
			Workload: m.Workload, Project: project, Service: service,
			Repository: m.Repository, BaseBranch: m.BaseBranch, Directory: m.Dependencies.Directory,
		})
	}
	return out
}

// composeMappings picks the mappings that edit a Compose file. Config
// validation has already checked the workload keys.
func composeMappings(ms []config.RemediationMapping) []remediation.ComposeMapping {
	var out []remediation.ComposeMapping
	for _, m := range ms {
		if m.Compose == nil {
			continue
		}
		project, service, ok := workloadParts(m.Workload)
		if !ok {
			continue
		}
		out = append(out, remediation.ComposeMapping{
			Workload: m.Workload, Project: project, Service: service,
			Repository: m.Repository, BaseBranch: m.BaseBranch, Path: m.Compose.Path, ComposeService: m.Compose.Service,
		})
	}
	return out
}

// dockerfileMappings picks the mappings that name a Dockerfile. Config
// validation has already checked the workload keys.
func dockerfileMappings(ms []config.RemediationMapping) []remediation.DockerfileMapping {
	var out []remediation.DockerfileMapping
	for _, m := range ms {
		if m.Dockerfile == nil {
			continue
		}
		project, service, ok := workloadParts(m.Workload)
		if !ok {
			continue
		}
		out = append(out, remediation.DockerfileMapping{
			Workload: m.Workload, Project: project, Service: service,
			Repository: m.Repository, BaseBranch: m.BaseBranch, Path: m.Dockerfile.Path, Target: m.Dockerfile.Target,
		})
	}
	return out
}

// rebuildMappings picks the mappings that name a workflow to rebuild the
// image with. Config validation has already checked that each has a
// Dockerfile mapping.
func rebuildMappings(ms []config.RemediationMapping) []remediation.RebuildMapping {
	var out []remediation.RebuildMapping
	for _, m := range ms {
		if m.RebuildWorkflow == "" || m.Dockerfile == nil {
			continue
		}
		out = append(out, remediation.RebuildMapping{
			Workload: m.Workload, Repository: m.Repository, BaseBranch: m.BaseBranch,
			Path: m.Dockerfile.Path, Target: m.Dockerfile.Target, Workflow: m.RebuildWorkflow,
		})
	}
	return out
}

// buildRebuildConfig assembles the stage that starts the workflows the
// mappings name, nil when none does. It has a write client of its own, so it
// works with pull requests off, and the only write that client is used for is
// starting a workflow. Each cycle gets its own client with its own request
// budget; all clients share the one credential choice passed in.
func buildRebuildConfig(rc config.RemediationConfig, creds github.Credentials) *runner.RebuildConfig {
	mappings := rebuildMappings(rc.Mappings)
	if len(mappings) == 0 {
		return nil
	}
	store := remediation.RebuildStore{Dir: rc.StorageDir}
	return &runner.RebuildConfig{
		NewStage: func() (runner.RebuildStage, error) {
			return remediation.NewRebuildStage(remediation.RebuildStageConfig{
				GitHub:   github.NewWriter(github.Options{Credentials: creds, Budget: github.NewBudget(gitHubRequestsPerCycle)}),
				Store:    store,
				Mappings: mappings,
			})
		},
		Store: store,
	}
}

// kubernetesMappings picks the mappings that edit a Kubernetes manifest.
// Config validation has already checked the workload keys.
func kubernetesMappings(ms []config.RemediationMapping) []remediation.KubernetesMapping {
	var out []remediation.KubernetesMapping
	for _, m := range ms {
		if m.Manifest == nil {
			continue
		}
		out = append(out, remediation.KubernetesMapping{
			Workload: m.Workload, Repository: m.Repository, BaseBranch: m.BaseBranch,
			Path: m.Manifest.Path, ObjectKind: m.Manifest.ObjectKind, ObjectName: m.Manifest.ObjectName,
		})
	}
	return out
}

// kustomizeMappings picks the mappings that edit a Kustomize images entry.
func kustomizeMappings(ms []config.RemediationMapping) []remediation.KustomizeMapping {
	var out []remediation.KustomizeMapping
	for _, m := range ms {
		if m.Kustomize == nil {
			continue
		}
		out = append(out, remediation.KustomizeMapping{
			Workload: m.Workload, Repository: m.Repository, BaseBranch: m.BaseBranch,
			Path: m.Kustomize.Path, Image: m.Kustomize.Image, Affects: append([]string(nil), m.Kustomize.Affects...),
		})
	}
	return out
}

// helmValuesMappings picks the mappings that edit a Helm values key.
func helmValuesMappings(ms []config.RemediationMapping) []remediation.HelmValuesMapping {
	var out []remediation.HelmValuesMapping
	for _, m := range ms {
		if m.HelmValues == nil {
			continue
		}
		out = append(out, remediation.HelmValuesMapping{
			Workload: m.Workload, Repository: m.Repository, BaseBranch: m.BaseBranch,
			Path: m.HelmValues.Path, Key: m.HelmValues.Key, Affects: append([]string(nil), m.HelmValues.Affects...),
		})
	}
	return out
}

// dockerfileRepositories lists the repositories of the Dockerfile mappings,
// each once.
func dockerfileRepositories(ms []remediation.DockerfileMapping) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range ms {
		if k := strings.ToLower(m.Repository); !seen[k] {
			seen[k] = true
			out = append(out, m.Repository)
		}
	}
	return out
}

// pullRequestRepositories lists the repositories the pull request stage
// examines besides those of the Compose mappings: those of the Dockerfile and
// dependency mappings, each once. A repository with an open pull request of
// this tool is reconciled even in a cycle that has nothing new to propose.
func pullRequestRepositories(ms []config.RemediationMapping) []string {
	var out []string
	seen := map[string]bool{}
	add := func(repo string) {
		if k := strings.ToLower(repo); !seen[k] {
			seen[k] = true
			out = append(out, repo)
		}
	}
	for _, repo := range dockerfileRepositories(dockerfileMappings(ms)) {
		add(repo)
	}
	for _, m := range dependencyMappings(ms) {
		add(m.Repository)
	}
	for _, m := range kubernetesMappings(ms) {
		add(m.Repository)
	}
	for _, m := range kustomizeMappings(ms) {
		add(m.Repository)
	}
	for _, m := range helmValuesMappings(ms) {
		add(m.Repository)
	}
	return out
}

// ownerTokens converts the per-owner GitHub tokens of the configuration.
func ownerTokens(g config.RemediationGitHubConfig) []github.OwnerToken {
	var out []github.OwnerToken
	for _, t := range g.Tokens {
		out = append(out, github.OwnerToken{Owner: t.Owner, Token: github.Token(t.Token.Value())})
	}
	return out
}

// buildPullRequestConfig assembles the pull request stage. The write client
// exists only here, so with pull requests off nothing in the process can
// write to GitHub. Each cycle gets its own write and read clients, each with
// its own request budget; all clients share the one credential choice passed
// in.
func buildPullRequestConfig(rc config.RemediationConfig, creds github.Credentials, logins *github.Logins, language string, usesApp func(owner string) bool) *runner.PullRequestConfig {
	store := remediation.PRStore{Dir: rc.StorageDir}
	limits := remediation.PRLimits{NewPRsPerCycle: rc.Limits.NewPRsPerCycle, OpenPRs: rc.Limits.OpenPRs}
	return &runner.PullRequestConfig{
		NewStage: func(resolver remediation.CandidateResolver) (runner.PRStage, error) {
			stage, err := remediation.NewPRStage(remediation.PRStageConfig{
				GitHub:   github.NewWriter(github.Options{Credentials: creds, Logins: logins, Budget: github.NewBudget(gitHubRequestsPerCycle)}),
				Source:   github.New(github.Options{Credentials: creds, Budget: github.NewBudget(gitHubRequestsPerCycle)}),
				Resolver: resolver,
				Store:    store,
				Limits:   limits,
				Language: remediation.BodyLanguage(language),
				UsesApp:  usesApp,
			})
			if err != nil {
				return nil, err
			}
			return stage, nil
		},
		Mappings:     composeMappings(rc.Mappings),
		Kubernetes:   kubernetesMappings(rc.Mappings),
		Kustomize:    kustomizeMappings(rc.Mappings),
		HelmValues:   helmValuesMappings(rc.Mappings),
		Repositories: pullRequestRepositories(rc.Mappings),
		Store:        store,
	}
}

// buildRuntimes builds the advisor and the refresher of every language
// runtime the config enables, in the order the refreshers are called (Node.js,
// CPython, then Java). Both slices are empty when none is enabled.
func buildRuntimes(cfg config.Config, log *slog.Logger) ([]scanner.RuntimeAdvisor, []runner.RuntimeRefresher) {
	var advisors []scanner.RuntimeAdvisor
	var refreshers []runner.RuntimeRefresher
	if cfg.Scan.NodeRuntime.Enabled {
		advisor, refresher := buildNodeRuntime(cfg, log)
		advisors = append(advisors, advisor)
		refreshers = append(refreshers, refresher)
	}
	if cfg.Scan.PythonRuntime.Enabled {
		advisor, refresher := buildPythonRuntime(cfg, log)
		advisors = append(advisors, advisor)
		refreshers = append(refreshers, refresher)
	}
	if cfg.Scan.JavaRuntime.Enabled {
		advisor, refresher := buildJavaRuntime(cfg, log)
		advisors = append(advisors, advisor)
		refreshers = append(refreshers, refresher)
	}
	return advisors, refreshers
}

// buildCVERecordSeverity builds the source of the severities CVE records state,
// for the vulnerabilities Trivy reports without one, or nil when the config
// turns it off. Its answers are cached in a cve-records directory next to the
// diff state, like the other advisory data.
func buildCVERecordSeverity(cfg config.Config, log *slog.Logger) *cverecord.Source {
	if !cfg.Scan.CVERecordSeverity.Enabled {
		return nil
	}
	return &cverecord.Source{
		CacheDir: filepath.Join(filepath.Dir(cfg.State.Path), "cve-records"),
		Log:      log,
	}
}

// withUnscored returns tr filling in severities from src; a nil src leaves tr
// as it is.
func withUnscored(tr scanner.Trivy, src *cverecord.Source) scanner.Trivy {
	if src != nil {
		tr.Unscored = src
	}
	return tr
}

// withRuntimes returns tr with the advisors appended to its runtime checks.
func withRuntimes(tr scanner.Trivy, advisors []scanner.RuntimeAdvisor) scanner.Trivy {
	tr.Runtimes = append(tr.Runtimes, advisors...)
	return tr
}

// buildNodeRuntime builds the Node.js advisory data source and the advisor the
// image scanners share. The data is cached in a nodejs directory next to the
// diff state, like the intel cache, whether or not triage is enabled, so one
// volume mount covers all of it.
func buildNodeRuntime(cfg config.Config, log *slog.Logger) (*nodecore.Advisor, nodecore.Refresher) {
	advisor := &nodecore.Advisor{}
	return advisor, nodecore.Refresher{
		Source: &nodecore.Source{
			CacheDir: filepath.Join(filepath.Dir(cfg.State.Path), "nodejs"),
			Log:      log,
		},
		Advisor: advisor,
	}
}

// buildPythonRuntime builds the CPython advisory data source and the advisor
// the image scanners share. The data is cached in a python directory next to
// the diff state, like the Node.js data.
func buildPythonRuntime(cfg config.Config, log *slog.Logger) (*pycore.Advisor, pycore.Refresher) {
	advisor := &pycore.Advisor{}
	return advisor, pycore.Refresher{
		Source: &pycore.Source{
			CacheDir: filepath.Join(filepath.Dir(cfg.State.Path), "python"),
			Log:      log,
		},
		Advisor: advisor,
	}
}

// buildJavaRuntime builds the OpenJDK advisory data source and the advisor the
// image scanners share. The data is cached in a java directory next to the
// diff state, like the Node.js data.
func buildJavaRuntime(cfg config.Config, log *slog.Logger) (*javacore.Advisor, javacore.Refresher) {
	advisor := &javacore.Advisor{Log: log}
	j := cfg.Scan.JavaRuntime
	return advisor, javacore.Refresher{
		Source: &javacore.Source{
			CacheDir:           filepath.Join(filepath.Dir(cfg.State.Path), "java"),
			AdvisoriesURL:      j.AdvisoriesURL,
			ReleasesURL:        j.ReleasesURL,
			FeatureReleasesURL: j.FeatureReleasesURL,
			Log:                log,
		},
		Advisor: advisor,
	}
}

// buildScanner assembles the scanner of a cycle without prepared databases: the
// plan is off, or its databases could not be prepared. The registry logins
// apply whether or not the plan is on, so a private image scans the same either
// way. Its authentication checks have no request budget, which is the plan's.
func buildScanner(cfg config.Config) scanner.Trivy {
	// Config validation has rejected a host listed twice, the only way the
	// store can fail to build.
	auth, _ := cfg.RegistryCredentials()
	return scanner.Trivy{
		Severity:   cfg.Scan.Severity,
		DockerHost: trivyDockerHost(cfg),
		Auth:       auth,
		Challenger: registry.New(registry.Options{Auth: auth}),
	}
}

// buildPlanConfig assembles the fix plan and, with pull requests enabled, the
// pull request stage. Every GitHub client is built over the credentials of
// ghAuth. With Kubernetes, config validation allows manifest,
// Dockerfile and dependency mappings.
func buildPlanConfig(cfg config.Config, ghAuth *githubAuth) *runner.PlanConfig {
	rc := cfg.Remediation
	l := rc.Limits
	// Config validation has rejected a host listed twice, the only way the
	// store can fail to build; without logins the store is nil and every
	// registry is reached anonymously.
	auth, _ := cfg.RegistryCredentials()
	challenger := &cycleChallenger{}
	pc := &runner.PlanConfig{
		// Comparison mode: the databases PrepareDB fixes are the only ones
		// any scan of the cycle uses. The registry logins reach Trivy only for
		// a scan that fetches from the login's own host.
		Scanner: scanner.Trivy{Severity: cfg.Scan.Severity, SkipDBUpdate: true, Auth: auth, Challenger: challenger, DockerHost: trivyDockerHost(cfg)},
		// Scanning what runs must not depend on what the plan has left of its
		// budget, nor take from it.
		RunningScanner: scanner.Trivy{Severity: cfg.Scan.Severity, SkipDBUpdate: true, Auth: auth, Challenger: registry.New(registry.Options{Auth: auth}), DockerHost: trivyDockerHost(cfg)},
		NewRegistry: func(b *registry.Budget) remediation.Registry {
			c := registry.New(registry.Options{Budget: b, MaxTagPages: l.TagPagesPerRepository, Auth: auth})
			challenger.use(c)
			return c
		},
		Limits: remediation.Limits{
			MaxCandidateScans:  l.CandidateScansPerCycle,
			MaxBaselineRescans: l.BaselineRescansPerCycle,
			MaxTagPages:        l.TagPagesPerRepository,
		},
		MaxRegistryRequests: l.RegistryRequestsPerCycle,
		CycleTimeout:        l.CycleTimeout,
		Plans:               remediation.PlanStore{Path: remediation.DefaultPlanPath(rc.StorageDir)},
		Delivered:           remediation.DeliveredStore{Path: remediation.DefaultDeliveredPath(rc.StorageDir)},
	}
	// One credential choice serves every GitHub client of the process.
	creds := github.Credentials(ghAuth.creds)
	if rc.PullRequests.Enabled {
		pc.PullRequests = buildPullRequestConfig(rc, creds, ghAuth.logins, cfg.Notify.Language, ghAuth.usesApp)
	}
	pc.Rebuilds = buildRebuildConfig(rc, creds)
	pc.Dependencies = dependencyMappings(rc.Mappings)
	pc.Dockerfiles = dockerfileMappings(rc.Mappings)
	pc.Composes = composeMappings(rc.Mappings)
	if len(pc.Dependencies) > 0 || len(pc.Dockerfiles) > 0 || len(pc.Composes) > 0 {
		// One client per cycle: its request budget and file byte total are
		// per-cycle counters. The credential choice is shared with the other clients.
		pc.NewGitHub = func() remediation.GitHubReader {
			return github.New(github.Options{Credentials: creds, Budget: github.NewBudget(gitHubRequestsPerCycle)})
		}
	}
	return pc
}

// dockerSocket is the path of the Docker socket inside the KestreLynx container.
// A socket elsewhere on the host is mounted at this path. Tests point it away
// from the real daemon.
var dockerSocket = "/var/run/docker.sock"

// useTimezone makes the zone the configuration names the local one of the
// process. Everything that goes by local time follows: the time of day of the
// daily scan, the day of the weekly report and the times in the log. Without
// the setting the zone the process started in stays: the one the TZ
// environment variable names, without it the one of /etc/localtime, and UTC
// when there is neither.
func useTimezone(s config.ScheduleConfig) {
	if loc := s.Location(); loc != nil {
		time.Local = loc
	}
}

// scansClusterByDefault reports whether a config file that leaves
// kubernetes.enabled out is to scan a Kubernetes cluster: the process runs in
// a Pod, which is given the address of the API server in these two variables,
// and nothing is mounted where the Docker socket goes. A Pod that was given a
// Docker socket was set up to scan the Docker daemon of its node, and goes on
// doing that.
func scansClusterByDefault(getenv func(string) string, socket string) bool {
	if getenv("KUBERNETES_SERVICE_HOST") == "" || getenv("KUBERNETES_SERVICE_PORT") == "" {
		return false
	}
	_, err := os.Lstat(socket)
	return errors.Is(err, fs.ErrNotExist)
}

// trivyDockerHost is the Docker socket image scans read local images from:
// the one the container list comes from, or none on Kubernetes, where no
// Docker socket is used.
func trivyDockerHost(cfg config.Config) string {
	if cfg.Kubernetes.Enabled {
		return ""
	}
	return dockerSocket
}

// ownPodWait bounds how long the first cycle waits for this process's own
// Pod to show as running, and how often it looks.
const (
	ownPodWaitTimeout  = 30 * time.Second
	ownPodWaitInterval = 500 * time.Millisecond
)

// waitOwnPodRunning holds the cycle run on start until the API shows this
// process's own containers running. Without it, that cycle can list the
// cluster before the kubelet has reported them, leave this Pod's image out,
// and report its findings as resolved, only for the next cycle to report them
// as new. Outside a Pod, or when the Pod cannot be read (another cluster's
// API server, a hostname that is not the Pod name), it does not wait.
func waitOwnPodRunning(ctx context.Context, c *kubernetes.Client, kc config.KubernetesConfig, log *slog.Logger) {
	ns, pod, err := ownPod(kc)
	if err != nil {
		log.Debug("not waiting for this Pod to run", "err", err)
		return
	}
	ok, err := c.WaitPodRunning(ctx, ns, pod, ownPodWaitTimeout, ownPodWaitInterval)
	switch {
	case err != nil:
		log.Info("this Pod could not be read; scanning without waiting for it to show as running", "namespace", ns, "pod", pod, "err", err)
	case !ok && ctx.Err() == nil:
		log.Warn("this Pod did not show as running in time; its own image may be left out of the first scan", "namespace", ns, "pod", pod, "waited", ownPodWaitTimeout)
	}
}

// buildLister constructs the Runtime Adapter cfg.Kubernetes.Enabled selects
// and reports which inventory.EnvironmentKind it wired up, along with the
// scanner.ScanSource that adapter's images must be scanned as (a registry
// digest reached over the network for Kubernetes, the runtime's own image
// store for Docker). Docker is the default path and behaves exactly as it
// did before this adapter existed.
func buildLister(cfg config.Config, log *slog.Logger) (runner.ContainerLister, inventory.EnvironmentKind, scanner.ScanSource, error) {
	if cfg.Kubernetes.Enabled {
		client, err := kubernetes.New(kubernetes.Options{
			APIServer:     cfg.Kubernetes.APIServer,
			TokenFile:     cfg.Kubernetes.TokenFile,
			CAFile:        cfg.Kubernetes.CAFile,
			TLSServerName: cfg.Kubernetes.TLSServerName,
			Namespaces:    cfg.Kubernetes.Namespaces,
			Log:           log,
		})
		if err != nil {
			return nil, "", "", fmt.Errorf("kubernetes: %w", err)
		}
		return client, inventory.KindKubernetes, scanner.SourceRemote, nil
	}

	dockerClient := docker.New(dockerSocket)
	dockerClient.Log = log
	return dockerClient, inventory.KindDocker, scanner.SourceLocal, nil
}

// buildNotifier assembles the configured notify targets into one Notifier. It
// is nil when none is configured.
func buildNotifier(c config.NotifyConfig) runner.Notifier {
	var notifiers []notify.Notifier
	lang := notify.Language(c.Language)
	// Config validation guarantees the token and webhook are mutually
	// exclusive; the API path adds the thread report the webhook can't do.
	if c.SlackBotToken != "" {
		notifiers = append(notifiers, notify.SlackAPINotifier{Token: c.SlackBotToken, Channel: c.SlackChannel, Language: lang})
	}
	if c.SlackWebhookURL != "" {
		notifiers = append(notifiers, notify.SlackNotifier{WebhookURL: c.SlackWebhookURL, Language: lang})
	}
	if c.GenericWebhookURL != "" {
		notifiers = append(notifiers, notify.WebhookNotifier{URL: c.GenericWebhookURL})
	}
	if c.Email.Configured() {
		notifiers = append(notifiers, notify.EmailNotifier{
			Host: c.Email.Host, Port: c.Email.Port, TLS: c.Email.TLS,
			Username: c.Email.Username, Password: c.Email.Password.Value(),
			From: c.Email.From, To: append([]string(nil), c.Email.To...),
			Language: lang,
		})
	}
	if len(notifiers) == 0 {
		return nil
	}
	return notify.Multi(notifiers...)
}

// cycleChallenger answers the scanner's authentication checks with the
// registry client of the cycle being planned, so that those requests count
// against the cycle's registry request budget like all the others. The plan
// builds the client when a cycle starts (use) and scans only after that, one
// cycle at a time.
type cycleChallenger struct {
	mu     sync.Mutex
	client *registry.Client
}

func (c *cycleChallenger) use(cl *registry.Client) {
	c.mu.Lock()
	c.client = cl
	c.mu.Unlock()
}

func (c *cycleChallenger) Challenges(ctx context.Context, repo string) ([]regauth.Challenge, error) {
	c.mu.Lock()
	cl := c.client
	c.mu.Unlock()
	if cl == nil {
		return nil, errors.New("no registry client for this cycle")
	}
	return cl.Challenges(ctx, repo)
}
