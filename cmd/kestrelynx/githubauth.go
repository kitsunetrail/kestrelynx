package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
)

// What a request to an owner's repositories is sent with, as the log names it.
const (
	authApp          = "app"
	authOwnerToken   = "owner token"
	authDefaultToken = "default token"
	authAnonymous    = "anonymous"
	authError        = "error"
)

// githubAuthDirName is the directory of the app registrations inside the
// storage directory.
const githubAuthDirName = "github-apps"

// githubAppStore is where the app registrations of a remediation
// configuration are kept: the process and the github subcommands read and
// write the same directory.
func githubAppStore(rc config.RemediationConfig) githubapp.Store {
	return githubapp.Store{Dir: filepath.Join(rc.StorageDir, githubAuthDirName)}
}

// githubAuth is the one credential choice of the process: the registered app
// of an owner when it has one, and otherwise the tokens of the configuration.
// Every GitHub client is built over creds, and the writers that ask who they
// write as share logins, so each token's login is read once per process.
type githubAuth struct {
	creds  *githubapp.Credentials
	logins *github.Logins

	tokens config.RemediationGitHubConfig

	// mappings and pullRequests are those of the cycle that runs: what the
	// cycle reads and whether its pull request stage is on. They are set
	// between cycles, by the goroutine that runs them.
	mappings     []config.RemediationMapping
	pullRequests bool
	// appOwners are the owners whose installed repositories the cycle reads
	// for fix targets, lower case.
	appOwners []string

	mu      sync.Mutex
	last    map[string]authChoice // by owner, as the previous cycle saw it; nil before the first
	lacking map[string]bool       // owners whose app lacked a permission in the previous cycle
}

// authChoice is what an owner's requests are sent with.
type authChoice struct {
	kind string
	slug string // of the app, when kind is authApp
}

// newGitHubAuth builds the credentials of a remediation configuration. The
// registrations are not read until the first request or the first cycle.
func newGitHubAuth(rc config.RemediationConfig) *githubAuth {
	return newGitHubAuthWith(rc, github.NewAppAPI(github.AppOptions{}))
}

// newGitHubAuthWith is newGitHubAuth with the issuer of installation access
// tokens chosen by the caller.
func newGitHubAuthWith(rc config.RemediationConfig, issuer githubapp.Issuer) *githubAuth {
	fallback := github.StaticCredentials(github.Token(rc.GitHub.Token.Value()), ownerTokens(rc.GitHub))
	a := &githubAuth{
		creds: githubapp.NewCredentials(githubapp.CredentialsOptions{
			Store:    githubAppStore(rc),
			Fallback: fallback,
			Issuer:   issuer,
		}),
		logins:   &github.Logins{},
		tokens:   rc.GitHub,
		mappings: rc.Mappings,
	}
	a.pullRequests = rc.PullRequests.Enabled
	return a
}

// appCredentials send a request only as a registered GitHub App: an owner
// without one gets an error where the credentials under it would send a token
// of the configuration, or nothing. They write the pull requests of a cycle
// that has them on because of the registered apps alone. The tokens of the
// configuration were not given for those, whatever becomes of a registration
// between the decision of the cycle and its requests.
type appCredentials struct{ *githubapp.Credentials }

func (c appCredentials) Authorization(ctx context.Context, owner string) (string, error) {
	if _, ok, err := c.Credentials.Registration(owner); err == nil && !ok {
		return "", &github.CredentialError{Owner: owner, Reason: "no GitHub App is registered for the owner, and without remediation.pull_requests.enabled set to true pull requests are opened as a GitHub App only"}
	}
	return c.Credentials.Authorization(ctx, owner)
}

// setCycle tells the credentials what the cycle about to start reads and
// whether it opens pull requests; beginCycle reports and checks by it.
func (a *githubAuth) setCycle(mappings []config.RemediationMapping, pullRequests bool, appOwners []string) {
	a.mappings = mappings
	a.pullRequests = pullRequests
	a.appOwners = appOwners
}

// cycleOwners returns the owners the cycle sends requests to: those of the
// mapped repositories and those whose installed repositories it reads.
func (a *githubAuth) cycleOwners() []string {
	out := mappingOwners(a.mappings)
	seen := map[string]bool{}
	for _, o := range out {
		seen[o] = true
	}
	for _, o := range a.appOwners {
		if o = strings.ToLower(o); o != "" && !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	sort.Strings(out)
	return out
}

// mappingOwners returns the owners of the mapped repositories, lower case,
// without repeats, by name.
func mappingOwners(ms []config.RemediationMapping) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range ms {
		owner, _, _ := strings.Cut(m.Repository, "/")
		owner = strings.ToLower(owner)
		if owner == "" || seen[owner] {
			continue
		}
		seen[owner] = true
		out = append(out, owner)
	}
	sort.Strings(out)
	return out
}

// tokenKind names the token of the configuration an owner's requests are sent
// with when it has no app, as StaticCredentials chooses it: the owner's own
// non-empty token, else the default one, else none.
func tokenKind(g config.RemediationGitHubConfig, owner string) string {
	for _, t := range g.Tokens {
		if strings.EqualFold(t.Owner, owner) && t.Token != "" {
			return authOwnerToken
		}
	}
	if g.Token != "" {
		return authDefaultToken
	}
	return authAnonymous
}

// usesApp reports whether the requests to the repositories of owner are sent
// with a registered app, as read in this cycle.
func (a *githubAuth) usesApp(owner string) bool {
	_, registered, err := a.creds.Registration(owner)
	return err == nil && registered
}

// choose reads what the requests to owner are sent with in this cycle. It
// names the registration's slug and the kind of token, never a credential.
func (a *githubAuth) choose(owner string) authChoice {
	reg, registered, err := a.creds.Registration(owner)
	switch {
	case err != nil:
		return authChoice{kind: authError}
	case registered:
		return authChoice{kind: authApp, slug: reg.Slug}
	}
	return authChoice{kind: tokenKind(a.tokens, owner)}
}

// beginCycle starts a cycle of the credentials, so that the registrations are
// read again, and says in the log what each mapped owner is sent with. An
// owner whose choice differs from the previous cycle's is reported as a
// change; the first cycle has nothing to compare with. For each owner sent
// with an app it then checks that the installation access token carries the
// permissions the process needs, and says in the log what to change when it
// does not.
func (a *githubAuth) beginCycle(ctx context.Context, log *slog.Logger) {
	a.creds.BeginCycle()
	current := map[string]authChoice{}
	var appOwners []string
	a.mu.Lock()
	for _, owner := range a.cycleOwners() {
		c := a.choose(owner)
		current[owner] = c
		if c.kind == authApp {
			appOwners = append(appOwners, owner)
		}
		log.Info("github credentials", "owner", owner, "auth", c.kind, "app", c.slug)
		if prev, ok := a.last[owner]; ok && prev != c {
			log.Warn("github credentials changed", "owner", owner,
				"from", prev.kind, "from_app", prev.slug, "to", c.kind, "to_app", c.slug)
		}
	}
	a.last = current
	a.mu.Unlock()
	for _, owner := range appOwners {
		a.checkPermissions(ctx, log, owner, current[owner].slug)
	}
}

// permissionRank orders the levels of a permission.
func permissionRank(level string) int {
	switch level {
	case "read":
		return 1
	case "write":
		return 2
	case "admin":
		return 3
	}
	return 0
}

// permissionLabels are the names the settings page of an app gives the
// permissions it is asked about.
var permissionLabels = map[string]string{
	"contents":      "Contents",
	"metadata":      "Metadata",
	"pull_requests": "Pull requests",
	"actions":       "Actions",
}

// requiredPermissions returns the permissions the requests of this process
// to the repositories of owner need, by name; none when no request is made to
// them. A request is made when pull requests are on (for every mapped
// owner), when a mapping of the owner names a rebuild workflow, or when the
// fix plan reads one of its repositories (dependencies, a Dockerfile or a
// Compose file). Each of those reads the repository (contents and metadata
// at read); pull requests write branches and pull requests; the rebuild
// starts a workflow, and reads the commit and the workflow file with the
// read of the repository.
func (a *githubAuth) requiredPermissions(owner string) map[string]string {
	reads, rebuilds := false, false
	for _, o := range a.appOwners {
		// The repositories the app is installed on are read for fix targets.
		reads = reads || strings.EqualFold(o, owner)
	}
	for _, m := range dependencyMappings(a.mappings) {
		reads = reads || strings.EqualFold(ownerOfRepo(m.Repository), owner)
	}
	for _, m := range dockerfileMappings(a.mappings) {
		reads = reads || strings.EqualFold(ownerOfRepo(m.Repository), owner)
	}
	for _, m := range composeMappings(a.mappings) {
		reads = reads || strings.EqualFold(ownerOfRepo(m.Repository), owner)
	}
	for _, m := range rebuildMappings(a.mappings) {
		rebuilds = rebuilds || strings.EqualFold(ownerOfRepo(m.Repository), owner)
	}
	if !a.pullRequests && !reads && !rebuilds {
		return nil
	}
	need := map[string]string{"contents": "read", "metadata": "read"}
	if a.pullRequests {
		need["contents"] = "write"
		need["pull_requests"] = "write"
	}
	if rebuilds {
		need["actions"] = "write"
	}
	return need
}

func ownerOfRepo(repository string) string {
	owner, _, _ := strings.Cut(repository, "/")
	return owner
}

// missingPermissions returns, by name in order, the permissions of need that
// have is below.
func missingPermissions(need, have map[string]string) []string {
	var out []string
	for name, level := range need {
		if permissionRank(have[name]) < permissionRank(level) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func levelOrNone(level string) string {
	if level == "" {
		return "none"
	}
	return level
}

// credentialReason is what to log of an error of the credentials: the reason
// of a *github.CredentialError, which holds no secret, and nothing of any
// other error.
func credentialReason(err error) string {
	var ce *github.CredentialError
	if errors.As(err, &ce) {
		return ce.Reason
	}
	return "the permissions could not be checked"
}

// checkPermissions compares what the installation access token of owner may
// do with what the process needs, and logs how to close the gap. An owner
// that lacked a permission in the previous cycle gets a new token first, so
// that an approval made since shows. A failure ends the check of this owner
// only.
func (a *githubAuth) checkPermissions(ctx context.Context, log *slog.Logger, owner, slug string) {
	a.mu.Lock()
	again := a.lacking[owner]
	a.mu.Unlock()
	if again {
		a.creds.Renew(owner)
	}
	need := a.requiredPermissions(owner)
	if len(need) == 0 {
		// Nothing is sent to this owner's repositories: no token is asked for.
		return
	}
	have, err := a.creds.Permissions(ctx, owner)
	if err != nil {
		log.Warn("github app permissions could not be checked", "owner", owner, "app", slug, "reason", credentialReason(err))
		return
	}
	missing := missingPermissions(need, have)
	a.mu.Lock()
	if a.lacking == nil {
		a.lacking = map[string]bool{}
	}
	if len(missing) == 0 {
		delete(a.lacking, owner)
	} else {
		a.lacking[owner] = true
	}
	a.mu.Unlock()
	if len(missing) == 0 {
		return
	}
	appHas, err := a.creds.AppPermissions(ctx, owner)
	if err != nil {
		log.Warn("github app permissions could not be checked", "owner", owner, "app", slug, "reason", credentialReason(err))
		return
	}
	approve := "Settings > Applications"
	if reg, ok, err := a.creds.Registration(owner); err == nil && ok && reg.OwnerType == githubapp.OwnerTypeOrganization {
		approve = "Settings > GitHub Apps"
	}
	for _, name := range missing {
		label := permissionLabels[name]
		if label == "" {
			label = name
		}
		if permissionRank(appHas[name]) < permissionRank(need[name]) {
			log.Warn("github app lacks a permission", "owner", owner, "app", slug,
				"permission", name, "required", need[name], "current", levelOrNone(appHas[name]),
				"action", fmt.Sprintf("open Settings > Developer settings > GitHub Apps > %s > Permissions & events of the account %s and set %q to %q", slug, owner, label, need[name]))
			continue
		}
		log.Warn("github app permission is not yet approved on the installation", "owner", owner, "app", slug,
			"permission", name, "required", need[name], "current", levelOrNone(have[name]),
			"action", fmt.Sprintf("approve the change of permissions on the installation: open %s of the account %s, then the app %s", approve, owner, slug))
	}
}
