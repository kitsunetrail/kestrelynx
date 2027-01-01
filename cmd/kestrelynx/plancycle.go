package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/cverecord"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
	"github.com/kitsunetrail/kestrelynx/internal/runtimetable"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// planSetup decides, when a cycle starts, whether the cycle has a fix plan
// and what it may write to GitHub, and builds the plan configuration the
// cycle runs with. Nothing a cycle decides outlives it: the next cycle reads
// the registrations again and decides anew, so registering a GitHub App,
// removing one or giving an owner a credential takes effect without a
// restart.
//
// What is written in the configuration decides first. A switch that is left
// out follows the registered apps: remediation.enabled left out runs the
// plan in the cycles that find a registered app, and
// remediation.pull_requests.enabled left out opens pull requests in those
// cycles, with the apps only. A cycle that leaves the pull requests off runs
// as a process started with them off does, in every part that depends on
// them.
//
// The work containers, the credentials and the runtime table are made once,
// by start or by the first cycle that needs them, and serve every cycle
// after.
type planSetup struct {
	cfg             config.Config
	log             *slog.Logger
	store           githubapp.Store
	runtimeAdvisors []scanner.RuntimeAdvisor
	unscored        *cverecord.Source
	imageReader     *cycleImageReader

	// issuer and indexSource replace, when set, what the apps get their
	// tokens from and what their repositories are read with.
	issuer      githubapp.Issuer
	indexSource func() repoindex.Source

	// Made by prepare.
	ready     bool
	ghAuth    *githubAuth
	tables    *runtimetable.Manager
	workSetup func() (*dockerJobs, *workProblem)

	// language is nil until a cycle updates dependencies.
	language *runner.LanguageUpdateConfig

	// Made by the first cycle that removes packages.
	removalReady  bool
	apkSimulator  *apkSimulator
	removalBefore func(context.Context)

	// memory is what the plans of the cycles keep from one to the next.
	memory runner.PlanMemory

	// auto decides the fix targets of the workloads the configuration maps
	// nowhere; made by prepare.
	auto *autoMapper
	// decided are the mappings the previous cycle ran with when it decided
	// fix targets, nil when it decided none. The next cycle checks the
	// permissions of the apps by them, before it has decided its own.
	decided []config.RemediationMapping

	// said is the choice the log last named, nil before the first.
	said *planChoice
	// warned holds what the choice of the previous cycle warned of, so that a
	// state that lasts is said once and not in every cycle.
	warned map[string]bool
}

// planChoice is what a cycle runs with.
type planChoice struct {
	plan, pullRequests, removal bool
	mappings                    int
}

// cycleState is what a cycle that starts now runs with.
type cycleState struct {
	// rc is the configuration of the cycle: the one of the file with the
	// switches set as the cycle has them.
	rc config.RemediationConfig
	// plan is whether the cycle has a fix plan.
	plan bool
	// appsOnly is set when the pull requests are on only because the
	// registered apps switch them on.
	appsOnly bool
	// unreadable is why the registrations switch nothing on, nil when they
	// were read or nothing asked for them.
	unreadable error
	// gaps are the owners that keep a feature off.
	gaps credentialGaps
	// noApps is set when the registrations were read and there is none.
	noApps bool
	// owners are the owners with a registered app, lower case: the ones
	// whose installed repositories are read for fix targets.
	owners []string
}

// decideCycle reads the registrations and decides what a cycle that starts
// now runs with. What there is to say goes to emit.
func decideCycle(rc config.RemediationConfig, store githubapp.Store, emit func(level slog.Level, msg string, args ...any)) cycleState {
	st := cycleState{}
	// Only registrations that could be read switch anything on.
	regs, err := store.Registered()
	if err != nil {
		st.unreadable = err
		emit(slog.LevelError, "the GitHub App registrations cannot be read, so they switch nothing on", "err", err)
	}
	apps := len(regs)
	st.noApps = err == nil && apps == 0
	if !rc.Enabled && !(rc.EnabledUnset && apps > 0) {
		st.rc = rc
		return st
	}
	st.plan = true
	for _, reg := range regs {
		st.owners = append(st.owners, strings.ToLower(reg.Owner))
	}
	rc.Enabled = true
	if rc.PullRequests.Unset && apps > 0 {
		rc.PullRequests.Enabled = true
		st.appsOnly = true
	}
	st.gaps = turnOffWithoutGitHubCredentials(&rc, store, emit, st.appsOnly)
	if !rc.PullRequests.Enabled {
		// Package removal opens pull requests.
		rc.PackageRemoval.Enabled = false
	}
	st.rc = rc
	return st
}

// choose returns what the cycle about to start runs with, for the log and in
// full.
func (p *planSetup) choose() (planChoice, cycleState) {
	warned := map[string]bool{}
	emit := func(level slog.Level, msg string, args ...any) {
		key := msg + fmt.Sprint(args...)
		warned[key] = true
		if !p.warned[key] {
			p.log.Log(context.Background(), level, msg, args...)
		}
	}
	st := decideCycle(p.cfg.Remediation, p.store, emit)
	p.warned = warned
	if !st.plan {
		return planChoice{}, st
	}
	return planChoice{
		plan:         true,
		pullRequests: st.rc.PullRequests.Enabled,
		removal:      st.rc.PackageRemoval.Enabled && p.imageReader != nil,
		mappings:     len(st.rc.Mappings),
	}, st
}

// say writes the choice to the log when it differs from the one last
// written. A process that never had a plan says nothing.
func (p *planSetup) say(c planChoice) {
	prev := p.said
	if prev != nil && *prev == c {
		return
	}
	p.said = &c
	switch {
	case c.plan:
		rc := p.cfg.Remediation
		l := rc.Limits
		p.log.Info("fix plan enabled",
			"candidate_scans_per_cycle", l.CandidateScansPerCycle,
			"baseline_rescans_per_cycle", l.BaselineRescansPerCycle,
			"registry_requests_per_cycle", l.RegistryRequestsPerCycle,
			"tag_pages_per_repository", l.TagPagesPerRepository,
			"cycle_timeout", l.CycleTimeout,
			"storage_dir", rc.StorageDir,
			"mappings", c.mappings,
			"registry_logins", len(p.cfg.Registries),
			"github_token_set", rc.GitHub.Token != "",
			"github_owner_tokens", len(rc.GitHub.Tokens),
			"pull_requests", c.pullRequests,
			"new_prs_per_cycle", l.NewPRsPerCycle,
			"open_prs", l.OpenPRs,
			"dependency_jobs_per_cycle", l.DependencyJobsPerCycle,
			"job_timeout", l.JobTimeout)
		if c.removal && (prev == nil || !prev.removal) {
			pr := rc.PackageRemoval
			p.log.Info("package removal: enabled", "observation_days", pr.ObservationDays, "keep", len(pr.Keep))
		}
	case prev != nil && prev.plan:
		p.log.Info("fix plan off: remediation.enabled is not set and no registered GitHub App was read")
	}
}

// prepare makes what every cycle with a plan shares. The runtime table of
// the work containers is the one of the build, or a newer one an earlier run
// fetched; the published table is looked up here, before anything is made
// from the table, and again at the start of every cycle after. It reports
// whether this call made them.
func (p *planSetup) prepare() bool {
	if p.ready {
		return false
	}
	p.ready = true
	for _, w := range p.cfg.MappingsOutsideScope() {
		p.log.Warn("a remediation mapping names a workload outside kubernetes.namespaces and has no effect", "workload", w)
	}
	p.tables = newRuntimeTables(p.cfg, p.log)
	p.tables.Refresh(context.Background())
	if p.issuer != nil {
		p.ghAuth = newGitHubAuthWith(p.cfg.Remediation, p.issuer)
	} else {
		p.ghAuth = newGitHubAuth(p.cfg.Remediation)
	}
	// The repositories of the apps are read as the apps and never with a
	// token of the configuration.
	p.auto = newAutoMapper(p.cfg, p.log, appCredentials{p.ghAuth.creds})
	if p.indexSource != nil {
		p.auto.newSource = p.indexSource
	}
	// The work containers of Docker serve every stage that runs jobs and are
	// set up by the first that needs them.
	p.workSetup = dockerJobsOnce(p.cfg, p.log)
	return true
}

// start says what the process starts with, and for a plan the configuration
// switches on makes what its cycles need, so that what cannot be set up is
// in the log before the first cycle.
func (p *planSetup) start() {
	choice, st := p.choose()
	p.say(choice)
	if !choice.plan {
		return
	}
	p.prepare()
	p.build(st)
}

// forCycle returns the plan configuration of the cycle about to start, nil
// for a cycle without a plan. The credentials of GitHub start their cycle
// here, before anything of the cycle reads or writes there, and the runtime
// table is looked up before the plan reads it.
func (p *planSetup) forCycle(ctx context.Context) *runner.PlanConfig {
	choice, st := p.choose()
	p.say(choice)
	if st.noApps {
		p.decided = nil
		p.forgetRepositories()
	}
	if !choice.plan {
		return nil
	}
	fresh := p.prepare()
	expected := st.rc.Mappings
	if len(st.owners) > 0 && p.decided != nil {
		expected = p.decided
	}
	p.ghAuth.setCycle(expected, st.rc.PullRequests.Enabled, st.owners)
	p.ghAuth.beginCycle(ctx, p.log)
	if !fresh {
		p.tables.Refresh(ctx)
	}
	pc := p.build(st)
	pc.AfterScan = p.afterScan(st, pc)
	if pc.Removal != nil && p.removalBefore != nil && (pc.Language == nil || pc.Language.BeforeCycle == nil) {
		// The update stage, when it runs, brings the work clients up to date
		// with the runtime table at the start of a cycle; without it the
		// removal does.
		p.removalBefore(ctx)
	}
	return pc
}

// forgetRepositories drops what earlier cycles of the process kept of the
// repositories of the apps. A process that read none has nothing to drop: the
// command that removes the last registration removes what is on the host.
func (p *planSetup) forgetRepositories() {
	if p.auto == nil || p.auto.index == nil {
		return
	}
	if err := dropIndex(p.cfg.Remediation); err != nil {
		p.log.Warn("no GitHub App is registered, and what was kept of the repositories of the apps could not be removed; the next cycle tries it again", "err", err)
		return
	}
	p.auto.index = nil
}

// afterScan returns what gives the cycle the fix targets decided from what
// runs: the plan configuration of the cycle with every part that is made from
// the mappings made anew from those of the configuration and the decided
// ones. The scanners, the registry client and the stores stay the ones the
// cycle started with. A cycle that decides nothing keeps its configuration.
func (p *planSetup) afterScan(st cycleState, pc *runner.PlanConfig) func(context.Context, []inventory.Container, []scanner.ImageScan) *runner.PlanConfig {
	return func(ctx context.Context, containers []inventory.Container, scans []scanner.ImageScan) *runner.PlanConfig {
		all, ok := p.auto.mappings(ctx, st.rc, st.owners, containers, scans)
		if !ok || len(all) == len(st.rc.Mappings) {
			p.decided = nil
			return nil
		}
		p.decided = all
		with := st
		with.rc.Mappings = all
		made := p.build(with)
		out := *pc
		out.AfterScan = nil
		out.Dependencies, out.Dockerfiles, out.Composes, out.NewGitHub = made.Dependencies, made.Dockerfiles, made.Composes, made.NewGitHub
		out.PullRequests, out.Rebuilds, out.Language, out.Removal = made.PullRequests, made.Rebuilds, made.Language, made.Removal
		return &out
	}
}

// build assembles the plan configuration of one cycle from what the cycle
// runs with.
func (p *planSetup) build(st cycleState) *runner.PlanConfig {
	rc := st.rc
	cfg := p.cfg
	cfg.Remediation = rc
	pc := buildPlanConfig(cfg, p.ghAuth)
	if len(st.owners) == 0 && len(rebuildMappings(rc.Mappings)) == 0 {
		// The switch alone is of the fix targets decided from what runs,
		// and without a registered app none was ever decided: there is
		// nothing to start and nothing to follow.
		pc.Rebuilds = nil
	}
	if st.appsOnly && pc.PullRequests != nil {
		// What the apps switched on is written as an app or not at all.
		pc.PullRequests = buildPullRequestConfig(rc, appCredentials{p.ghAuth.creds}, p.ghAuth.logins, cfg.Notify.Language, p.ghAuth.usesApp)
	}
	pc.Scanner = withImageFiles(withUnscored(withRuntimes(pc.Scanner.(scanner.Trivy), p.runtimeAdvisors), p.unscored), p.imageReader)
	pc.RunningScanner = withImageFiles(withUnscored(withRuntimes(pc.RunningScanner.(scanner.Trivy), p.runtimeAdvisors), p.unscored), p.imageReader)
	if p.unscored != nil {
		pc.Unscored = p.unscored
	}
	pc.Runtimes = p.runtimeAdvisors
	pc.Memory = &p.memory
	if rc.PullRequests.Enabled && len(pc.Dependencies) > 0 {
		pc.Language = p.languageConfig()
	}
	if rc.PackageRemoval.Enabled && p.imageReader != nil {
		pc.Removal = p.removalConfig(rc, pc)
	}
	return pc
}

// languageConfig returns the dependency update stage, made by the first
// cycle that has pull requests on and a dependency mapping.
func (p *planSetup) languageConfig() *runner.LanguageUpdateConfig {
	if p.language == nil {
		if p.cfg.Kubernetes.Enabled {
			p.language = withMavenUpdater(p.cfg, kubernetesLanguageConfig(p.cfg, p.log))
		} else {
			p.language = withMavenUpdater(p.cfg, buildLanguageConfigOn(p.cfg, p.log, p.workSetup))
		}
	}
	return p.language
}

// removalConfig returns the removal of the cycle. Config validation has
// made sure of the Sensor's evidence, and the cycle of pull requests. apk
// runs where the other jobs do: in the work containers of a Docker host, or
// in work Pods of a namespace without network on a cluster. What runs it is
// set up by the first cycle that removes packages, and a failure is said
// then.
func (p *planSetup) removalConfig(rc config.RemediationConfig, pc *runner.PlanConfig) *runner.RemovalConfig {
	if !p.removalReady {
		p.removalReady = true
		apkSetup := dockerApkJobs(p.workSetup)
		if p.cfg.Kubernetes.Enabled {
			apkSetup = kubernetesApkJobsOnce(p.cfg, p.log)
		}
		p.apkSimulator = newApkSimulator(apkSetup)
		if p.cfg.Kubernetes.Enabled {
			if _, problem := apkSetup(); problem != nil {
				p.log.Warn("package removal: apk cannot be run, so no removal is proposed", "reason", problem.reason, "detail", problem.detail, "err", problem.err)
			}
		} else if jobs, problem := p.workSetup(); problem != nil {
			p.log.Warn("package removal: apk cannot be run, so no removal is proposed", "reason", problem.reason, "detail", problem.detail, "err", problem.err)
		} else {
			p.removalBefore = jobs.work.beforeCycle
		}
	}
	pr := rc.PackageRemoval
	rm := &runner.RemovalConfig{
		ObservationDays: pr.ObservationDays, Keep: pr.Keep, Files: p.imageReader,
		Simulator: p.apkSimulator,
	}
	if pc.PullRequests != nil {
		store := pc.PullRequests.Store
		rm.Proposals = func() []remediation.RemovalProposal { return remediation.RemovalProposals(store) }
	}
	return rm
}
