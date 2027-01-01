package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func TestBuildPlanConfig(t *testing.T) {
	cfg := config.Config{
		State: config.StateConfig{Path: "/var/lib/kestrelynx/state.json"},
		Remediation: config.RemediationConfig{
			Enabled:    true,
			StorageDir: "/data/remediation",
			Limits: config.RemediationLimits{
				CandidateScansPerCycle: 3, BaselineRescansPerCycle: 4, RegistryRequestsPerCycle: 50,
				TagPagesPerRepository: 5, CycleTimeout: 7 * time.Minute,
			},
		},
	}
	pc := testPlanConfig(cfg)
	if pc.Limits.MaxCandidateScans != 3 || pc.Limits.MaxBaselineRescans != 4 || pc.Limits.MaxTagPages != 5 ||
		pc.MaxRegistryRequests != 50 || pc.CycleTimeout != 7*time.Minute {
		t.Errorf("plan config = %+v", pc)
	}
	ps, ok := pc.Plans.(remediation.PlanStore)
	ds, ok2 := pc.Delivered.(remediation.DeliveredStore)
	if !ok || !ok2 || ps.Path != "/data/remediation/plan.json" || ds.Path != "/data/remediation/delivered.json" {
		t.Errorf("stores = %+v / %+v, want them under storage_dir", pc.Plans, pc.Delivered)
	}
	if pc.NewGitHub != nil {
		t.Error("a GitHub client is built without a dependencies mapping")
	}

	cfg.Remediation.Mappings = []config.RemediationMapping{
		{Workload: "compose/p/web", Repository: "ex/deploy", BaseBranch: "main", Compose: &config.RemediationComposeSource{Path: "c.yml", Service: "web"}},
	}
	// A Compose mapping is read too: the build section of its service may name
	// a Dockerfile.
	if pc := testPlanConfig(cfg); pc.NewGitHub == nil || len(pc.Composes) != 1 || len(pc.Dockerfiles) != 0 {
		t.Errorf("a compose-only mapping gives no GitHub client or no compose mapping: %+v", pc)
	}
	cfg.Remediation.Mappings = append(cfg.Remediation.Mappings,
		config.RemediationMapping{Workload: "compose/p/api", Repository: "ex/app", BaseBranch: "main", Dependencies: &config.RemediationDependenciesSource{Directory: "."}})
	pc = testPlanConfig(cfg)
	if pc.NewGitHub == nil || pc.NewGitHub() == nil {
		t.Fatal("no GitHub client factory with a dependencies mapping")
	}
	if pc.NewGitHub() == pc.NewGitHub() {
		t.Error("the GitHub client must be new for each cycle")
	}
}

func TestDependencyMappings(t *testing.T) {
	got := dependencyMappings([]config.RemediationMapping{
		{Workload: "compose/shop/web", Repository: "ex/deploy", BaseBranch: "main", Compose: &config.RemediationComposeSource{Path: "c.yml", Service: "web"}},
		{Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "release", Dependencies: &config.RemediationDependenciesSource{Directory: "backend"}},
		{Workload: "not-a-key", Repository: "ex/app", BaseBranch: "main", Dependencies: &config.RemediationDependenciesSource{Directory: "."}},
	})
	if len(got) != 1 {
		t.Fatalf("mappings = %+v, want only the valid dependencies mapping", got)
	}
	want := remediation.DependencyMapping{Workload: "compose/shop/api", Project: "shop", Service: "api", Repository: "ex/app", BaseBranch: "release", Directory: "backend"}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("mapping = %+v, want %+v", got[0], want)
	}
	cfg := config.Config{
		State: config.StateConfig{Path: "/var/lib/kestrelynx/state.json"},
		Remediation: config.RemediationConfig{
			Enabled: true, StorageDir: "/data/remediation",
			Mappings: []config.RemediationMapping{{Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "main", Dependencies: &config.RemediationDependenciesSource{Directory: "."}}},
		},
	}
	if pc := testPlanConfig(cfg); len(pc.Dependencies) != 1 || pc.NewGitHub == nil {
		t.Errorf("plan config = %+v", pc)
	}
}

func TestBuildPlanConfig_PullRequests(t *testing.T) {
	cfg := config.Config{
		State: config.StateConfig{Path: "/var/lib/kestrelynx/state.json"},
		Remediation: config.RemediationConfig{
			Enabled: true, StorageDir: "/data/remediation",
			GitHub: config.RemediationGitHubConfig{Token: "ghp_exampletoken"},
			Limits: config.RemediationLimits{NewPRsPerCycle: 2, OpenPRs: 5},
			Mappings: []config.RemediationMapping{
				{Workload: "compose/shop/web", Repository: "ex/deploy", BaseBranch: "main", Compose: &config.RemediationComposeSource{Path: "deploy/compose.yml", Service: "web"}},
				{Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "main", Dependencies: &config.RemediationDependenciesSource{Directory: "."}},
			},
		},
	}
	if pc := testPlanConfig(cfg); pc.PullRequests != nil {
		t.Fatal("a pull request stage is built with pull requests off")
	}

	cfg.Remediation.PullRequests.Enabled = true
	pc := testPlanConfig(cfg)
	if pc.PullRequests == nil || pc.PullRequests.NewStage == nil {
		t.Fatalf("no pull request stage with pull requests on: %+v", pc.PullRequests)
	}
	want := []remediation.ComposeMapping{{
		Workload: "compose/shop/web", Project: "shop", Service: "web", Repository: "ex/deploy", BaseBranch: "main",
		Path: "deploy/compose.yml", ComposeService: "web",
	}}
	if got := pc.PullRequests.Mappings; len(got) != 1 || got[0] != want[0] {
		t.Errorf("mappings = %+v, want only the compose mapping %+v", got, want)
	}
	if st, ok := pc.PullRequests.Store.(remediation.PRStore); !ok || st.Dir != "/data/remediation" {
		t.Errorf("store = %+v, want the records under storage_dir", pc.PullRequests.Store)
	}
	a, err := pc.PullRequests.NewStage(nil)
	if err == nil || a != nil {
		t.Errorf("a stage without a resolver was built: %v, %v", a, err)
	}
	reg := fakeResolver{}
	s1, err := pc.PullRequests.NewStage(reg)
	if err != nil || s1 == nil {
		t.Fatalf("NewStage: %v", err)
	}
	if s2, _ := pc.PullRequests.NewStage(reg); s1 == s2 {
		t.Error("the stage (and its clients and budgets) must be new for each cycle")
	}

	cfg.Remediation.Limits = config.RemediationLimits{}
	if _, err := testPlanConfig(cfg).PullRequests.NewStage(reg); err == nil {
		t.Error("a stage with no limits was built")
	}
}

type fakeResolver struct{}

func (fakeResolver) Resolve(context.Context, string, string, inventory.Platform) (registry.Resolution, error) {
	return registry.Resolution{}, nil
}

func TestDockerfileMappings(t *testing.T) {
	ms := []config.RemediationMapping{
		{Workload: "compose/shop/web", Repository: "ex/deploy", BaseBranch: "main", Compose: &config.RemediationComposeSource{Path: "c.yml", Service: "web"}},
		{Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "release", Dockerfile: &config.RemediationDockerfileSource{Path: "api/Dockerfile", Target: "runtime"}},
		{Workload: "compose/shop/worker", Repository: "EX/App", BaseBranch: "release", Dockerfile: &config.RemediationDockerfileSource{Path: "api/Dockerfile"}},
		{Workload: "not-a-key", Repository: "ex/app", BaseBranch: "main", Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"}},
	}
	got := dockerfileMappings(ms)
	if len(got) != 2 {
		t.Fatalf("mappings = %+v, want the two valid Dockerfile mappings", got)
	}
	want := remediation.DockerfileMapping{Workload: "compose/shop/api", Project: "shop", Service: "api", Repository: "ex/app", BaseBranch: "release", Path: "api/Dockerfile", Target: "runtime"}
	if got[0] != want {
		t.Errorf("mapping = %+v, want %+v", got[0], want)
	}
	if repos := dockerfileRepositories(got); len(repos) != 1 || repos[0] != "ex/app" {
		t.Errorf("repositories = %v, want the repository once", repos)
	}

	cfg := config.Config{
		State: config.StateConfig{Path: "/var/lib/kestrelynx/state.json"},
		Remediation: config.RemediationConfig{
			Enabled: true, StorageDir: "/data/remediation",
			GitHub:   config.RemediationGitHubConfig{Token: "ghp_exampletoken"},
			Limits:   config.RemediationLimits{NewPRsPerCycle: 2, OpenPRs: 5},
			Mappings: ms[:3],
		},
	}
	pc := testPlanConfig(cfg)
	if len(pc.Dockerfiles) != 2 || pc.NewGitHub == nil {
		t.Errorf("plan config = %+v, want the Dockerfile mappings and a GitHub client", pc)
	}
	cfg.Remediation.PullRequests.Enabled = true
	pc = testPlanConfig(cfg)
	if pc.PullRequests == nil || len(pc.PullRequests.Repositories) != 1 || pc.PullRequests.Repositories[0] != "ex/app" {
		t.Errorf("pull request config = %+v, want the Dockerfile repository", pc.PullRequests)
	}
}

func TestBuildPlanConfigPassesRegistryLoginsToScannerAndClient(t *testing.T) {
	cfg := config.Config{Remediation: config.RemediationConfig{
		Enabled: true, StorageDir: "/data/remediation",
		Limits: config.RemediationLimits{TagPagesPerRepository: 5},
	}, Registries: []config.RegistryLogin{{Host: "ghcr.io", Username: "me", Password: "pw-value", TokenHosts: []string{"auth.example.com"}}}}
	pc := testPlanConfig(cfg)
	tr, ok := pc.Scanner.(scanner.Trivy)
	if !ok {
		t.Fatalf("scanner is %T", pc.Scanner)
	}
	cred, ok := tr.Auth.For("ghcr.io")
	if !ok || cred.Username != "me" || cred.Password() != "pw-value" || !cred.AllowsTokenHost("auth.example.com") {
		t.Errorf("the scanner's credential = %v, %v", cred, ok)
	}
	if _, ok := tr.Auth.For("docker.io"); ok {
		t.Error("a login appeared for a host that was not configured")
	}
	if c, ok := pc.NewRegistry(registry.NewBudget(1)).(*registry.Client); !ok || c == nil {
		t.Errorf("registry client = %T", c)
	}

	cfg.Registries = nil
	if tr := testPlanConfig(cfg).Scanner.(scanner.Trivy); len(tr.Auth.Hosts()) != 0 {
		t.Error("logins appeared without configuration")
	}
}

// The scanner's authentication checks use the cycle's registry client, so
// they spend the cycle's request budget.
func TestBuildPlanConfigChallengesShareTheCycleBudget(t *testing.T) {
	cfg := config.Config{Remediation: config.RemediationConfig{
		Enabled: true, StorageDir: "/data/remediation",
		Limits: config.RemediationLimits{TagPagesPerRepository: 5},
	}, Registries: []config.RegistryLogin{{Host: "ghcr.io", Username: "me", Password: "pw-value"}}}
	pc := testPlanConfig(cfg)
	ch := pc.Scanner.(scanner.Trivy).Challenger
	if _, err := ch.Challenges(context.Background(), "ghcr.io/org/app"); err == nil {
		t.Error("a check before any cycle has a client must fail, not run unaccounted")
	}
	b := registry.NewBudget(0)
	pc.NewRegistry(b)
	if _, err := ch.Challenges(context.Background(), "ghcr.io/org/app"); !errors.Is(err, registry.ErrBudgetExhausted) {
		t.Errorf("err = %v; the check should have been refused by the cycle's budget", err)
	}
	// A new cycle's budget replaces the old one.
	b2 := registry.NewBudget(5)
	pc.NewRegistry(b2)
	_, _ = ch.Challenges(context.Background(), "127.0.0.1:1/org/app")
	if b2.Used() == 0 {
		t.Error("the new cycle's budget was not used")
	}
}

func TestTrivyDockerHost(t *testing.T) {
	cfg := config.Config{}
	if got := trivyDockerHost(cfg); got != "/var/run/docker.sock" {
		t.Errorf("docker host = %q, want the mounted socket", got)
	}
	if tr, ok := testPlanConfig(cfg).Scanner.(scanner.Trivy); !ok || tr.DockerHost != "/var/run/docker.sock" {
		t.Errorf("plan scanner = %#v, want the mounted socket", testPlanConfig(cfg).Scanner)
	}
	cfg.Kubernetes.Enabled = true
	if got := trivyDockerHost(cfg); got != "" {
		t.Errorf("docker host on Kubernetes = %q, want none", got)
	}
}

func TestBuildPlanConfigSplitsAMappingWithSeveralSources(t *testing.T) {
	cfg := config.Config{
		State: config.StateConfig{Path: "/var/lib/kestrelynx/state.json"},
		Remediation: config.RemediationConfig{
			Enabled: true, StorageDir: "/data/remediation",
			PullRequests: config.RemediationPullRequestsConfig{Enabled: true},
			GitHub:       config.RemediationGitHubConfig{Token: "ghp_exampletoken"},
			Limits:       config.RemediationLimits{NewPRsPerCycle: 2, OpenPRs: 5},
			Mappings: []config.RemediationMapping{{
				Workload: "compose/shop/web", Repository: "ex/app", BaseBranch: "release",
				Compose:      &config.RemediationComposeSource{Path: "c.yml", Service: "web"},
				Dockerfile:   &config.RemediationDockerfileSource{Path: "Dockerfile", Target: "runtime"},
				Dependencies: &config.RemediationDependenciesSource{Directory: "."},
			}},
		},
	}
	pc := testPlanConfig(cfg)
	if len(pc.Composes) != 1 || len(pc.Dockerfiles) != 1 || len(pc.Dependencies) != 1 {
		t.Fatalf("plan config = %+v, want one mapping of each source", pc)
	}
	wantDF := remediation.DockerfileMapping{Workload: "compose/shop/web", Project: "shop", Service: "web", Repository: "ex/app", BaseBranch: "release", Path: "Dockerfile", Target: "runtime"}
	if pc.Dockerfiles[0] != wantDF {
		t.Errorf("Dockerfile mapping = %+v, want %+v", pc.Dockerfiles[0], wantDF)
	}
	wantDep := remediation.DependencyMapping{Workload: "compose/shop/web", Project: "shop", Service: "web", Repository: "ex/app", BaseBranch: "release", Directory: "."}
	if !reflect.DeepEqual(pc.Dependencies[0], wantDep) {
		t.Errorf("dependencies mapping = %+v, want %+v", pc.Dependencies[0], wantDep)
	}
	if pc.Composes[0].Path != "c.yml" || pc.Composes[0].Repository != "ex/app" {
		t.Errorf("compose mapping = %+v", pc.Composes[0])
	}
	if pc.PullRequests == nil || len(pc.PullRequests.Mappings) != 1 || len(pc.PullRequests.Repositories) != 1 {
		t.Errorf("pull request config = %+v, want the compose mapping and its repository once", pc.PullRequests)
	}
}

func withRegistryLogin(enabled bool) config.Config {
	return config.Config{Remediation: config.RemediationConfig{
		Enabled: enabled, StorageDir: "/data/remediation",
		Limits: config.RemediationLimits{TagPagesPerRepository: 5},
	}, Registries: []config.RegistryLogin{{Host: "ghcr.io", Username: "me", Password: "pw-value"}}}
}

// A private image on Kubernetes can only be fetched with a login, so the
// scanner of a cycle without the plan must hold the logins too.
func TestBuildScannerHoldsTheRegistryLoginsWithThePlanOff(t *testing.T) {
	tr := buildScanner(withRegistryLogin(false))
	cred, ok := tr.Auth.For("ghcr.io")
	if !ok || cred.Username != "me" || cred.Password() != "pw-value" {
		t.Errorf("credential = %v, %v", cred, ok)
	}
	if tr.Challenger == nil {
		t.Error("a scanner without a challenger withholds every login")
	}
	if tr.SkipDBUpdate {
		t.Error("the scanner of a cycle without prepared databases must update them itself")
	}
}

func TestBuildScannerWithoutLogins(t *testing.T) {
	if hosts := buildScanner(config.Config{}).Auth.Hosts(); len(hosts) != 0 {
		t.Errorf("hosts = %v", hosts)
	}
}

// The authentication checks of the running images' scans stay outside the
// plan's budget, which the plan's scanner keeps spending.
func TestBuildPlanConfigRunningScannerIsOutsideTheCycleBudget(t *testing.T) {
	pc := testPlanConfig(withRegistryLogin(true))
	tr, ok := pc.RunningScanner.(scanner.Trivy)
	if !ok {
		t.Fatalf("running scanner is %T", pc.RunningScanner)
	}
	if _, ok := tr.Auth.For("ghcr.io"); !ok {
		t.Error("the running images' scanner has no login")
	}
	if !tr.SkipDBUpdate {
		t.Error("the running images' scanner must use the prepared databases")
	}
	pc.NewRegistry(registry.NewBudget(0))
	// A loopback address the client refuses before sending anything shows
	// which limit answered without any request leaving the test.
	if _, err := tr.Challenger.Challenges(context.Background(), "127.0.0.1/org/app"); !errors.Is(err, registry.ErrForbiddenAddress) {
		t.Errorf("err = %v, want the address policy rather than the spent budget", err)
	}
}

// Image scans overwrite DOCKER_CONFIG, so a manifest that sets it would tell
// the user that a login is in use when it is not.
func TestSuppliedDeploymentDoesNotOfferDockerConfigLogins(t *testing.T) {
	data, err := os.ReadFile("../../deploy/kubernetes/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "DOCKER_CONFIG") {
		t.Error("deployment.yaml mentions DOCKER_CONFIG")
	}
}

func TestBuildPlanConfig_Rebuilds(t *testing.T) {
	ms := []config.RemediationMapping{
		{Workload: "compose/shop/web", Repository: "ex/deploy", BaseBranch: "main", Compose: &config.RemediationComposeSource{Path: "c.yml", Service: "web"}},
		{Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "release", Dockerfile: &config.RemediationDockerfileSource{Path: "api/Dockerfile", Target: "runtime"}, RebuildWorkflow: "build.yml"},
		{Workload: "compose/shop/worker", Repository: "ex/app", BaseBranch: "release", Dockerfile: &config.RemediationDockerfileSource{Path: "worker/Dockerfile"}},
	}
	got := rebuildMappings(ms)
	want := remediation.RebuildMapping{Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "release", Path: "api/Dockerfile", Target: "runtime", Workflow: "build.yml"}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("mappings = %+v, want only %+v", got, want)
	}

	cfg := config.Config{
		State: config.StateConfig{Path: "/var/lib/kestrelynx/state.json"},
		Remediation: config.RemediationConfig{
			Enabled: true, StorageDir: "/data/remediation",
			GitHub:   config.RemediationGitHubConfig{Token: "ghp_exampletoken"},
			Mappings: ms,
		},
	}
	// The stage does not depend on pull requests being on.
	pc := testPlanConfig(cfg)
	if pc.PullRequests != nil || pc.Rebuilds == nil || pc.Rebuilds.NewStage == nil {
		t.Fatalf("pull requests %+v, rebuilds %+v", pc.PullRequests, pc.Rebuilds)
	}
	if st, ok := pc.Rebuilds.Store.(remediation.RebuildStore); !ok || st.Dir != "/data/remediation" {
		t.Errorf("store = %+v, want the records under storage_dir", pc.Rebuilds.Store)
	}
	s1, err := pc.Rebuilds.NewStage()
	if err != nil || s1 == nil {
		t.Fatalf("NewStage: %v", err)
	}
	if s2, _ := pc.Rebuilds.NewStage(); s1 == s2 {
		t.Error("the stage (and its client and budget) must be new for each cycle")
	}

	// Without a mapping that names a workflow there is no stage.
	cfg.Remediation.Mappings = ms[:1]
	if pc := testPlanConfig(cfg); pc.Rebuilds != nil {
		t.Errorf("a rebuild stage without a workflow: %+v", pc.Rebuilds)
	}
	cfg.Remediation.Mappings = []config.RemediationMapping{ms[0], ms[2]}
	if pc := testPlanConfig(cfg); pc.Rebuilds != nil {
		t.Errorf("a rebuild stage without a workflow: %+v", pc.Rebuilds)
	}

	// Rebuilds switched on for the fix targets decided from what runs keep the
	// stage in the cycles that decide none, so that the earlier requests are
	// followed.
	cfg.Remediation.Rebuild.Enabled = true
	if pc := testPlanConfig(cfg); pc.Rebuilds == nil || pc.Rebuilds.NewStage == nil {
		t.Errorf("no rebuild stage with rebuilds switched on: %+v", pc.Rebuilds)
	}
}

func TestRebuildMappingsCarriesWhatTheWorkflowLacks(t *testing.T) {
	df := &config.RemediationDockerfileSource{Path: "Dockerfile"}
	got := rebuildMappings([]config.RemediationMapping{
		{Entry: config.AutomaticEntry, Workload: "compose/shop/api", Repository: "ex/app", BaseBranch: "main",
			Dockerfile: df, RebuildWorkflow: "build.yml", RebuildNotReady: "rebuild_no_cache_input"},
		{Entry: 1, Workload: "compose/shop/web", Repository: "ex/app", BaseBranch: "main", Dockerfile: df, RebuildWorkflow: "build.yml"},
	})
	if len(got) != 2 || got[0].NotReady != remediation.ReasonRebuildNoCacheInput || !got[0].Found || got[1].NotReady != "" || got[1].Found {
		t.Errorf("mappings = %+v", got)
	}
}

func TestBuildRebuildConfigOfTheSwitch(t *testing.T) {
	rc := config.RemediationConfig{Enabled: true, StorageDir: t.TempDir()}
	if got := buildRebuildConfig(rc, newGitHubAuth(rc).creds); got != nil {
		t.Errorf("a stage without a mapping and with rebuilds off: %+v", got)
	}
	rc.Rebuild.Enabled = true
	if got := buildRebuildConfig(rc, newGitHubAuth(rc).creds); got == nil || got.NewStage == nil {
		t.Errorf("no stage with rebuilds switched on: %+v", got)
	}
}

// testPlanConfig is buildPlanConfig over the credentials the configuration
// makes, as the process builds them.
func testPlanConfig(cfg config.Config) *runner.PlanConfig {
	return buildPlanConfig(cfg, newGitHubAuth(cfg.Remediation))
}
