package main

import (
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

// githubAuth is the one credential choice of the process: the registered app
// of an owner when it has one, and otherwise the tokens of the configuration.
// Every GitHub client is built over creds, and the writers that ask who they
// write as share logins, so each token's login is read once per process.
type githubAuth struct {
	creds  *githubapp.Credentials
	logins *github.Logins

	tokens   config.RemediationGitHubConfig
	mappings []config.RemediationMapping

	mu   sync.Mutex
	last map[string]authChoice // by owner, as the previous cycle saw it; nil before the first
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
	return &githubAuth{
		creds: githubapp.NewCredentials(githubapp.CredentialsOptions{
			Store:    githubapp.Store{Dir: filepath.Join(rc.StorageDir, githubAuthDirName)},
			Fallback: fallback,
			Issuer:   issuer,
		}),
		logins:   &github.Logins{},
		tokens:   rc.GitHub,
		mappings: rc.Mappings,
	}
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
// change; the first cycle has nothing to compare with.
func (a *githubAuth) beginCycle(log *slog.Logger) {
	a.creds.BeginCycle()
	current := map[string]authChoice{}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, owner := range mappingOwners(a.mappings) {
		c := a.choose(owner)
		current[owner] = c
		log.Info("github credentials", "owner", owner, "auth", c.kind, "app", c.slug)
		if prev, ok := a.last[owner]; ok && prev != c {
			log.Warn("github credentials changed", "owner", owner,
				"from", prev.kind, "from_app", prev.slug, "to", c.kind, "to_app", c.slug)
		}
	}
	a.last = current
}
