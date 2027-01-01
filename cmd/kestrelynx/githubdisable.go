package main

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
)

// credentialGaps are the owners that a cycle has nothing to write with, by the
// feature they keep off.
type credentialGaps struct {
	pullRequests, rebuilds []string
}

// turnOffWithoutGitHubCredentials looks at what each mapped owner is written
// to GitHub with in the cycle about to start, and turns off, in rc, the
// features that write for an owner that has nothing to write with. rc is the
// cycle's own copy of the configuration: the next cycle looks again, so a
// feature turned off here is back in the cycle after the owner got something
// to be written with, and the configuration file is not touched.
//
// An owner can be written as with a registered GitHub App or with a token of
// the configuration. Pull requests (and with them package removal) need one
// for every mapped owner, and starting the rebuild workflows needs one for
// every owner that names a workflow; a feature that lacks one is turned off
// for all its mappings. The fix plan itself reads and goes on.
//
// appsOnly is set in a cycle whose pull requests are on only because
// remediation.pull_requests.enabled is left out. What lets such a cycle
// write is the installation of an app, which its owner chose the
// repositories of; a token of the configuration does not, so every mapped
// owner needs an app. The rebuild workflows are written into the
// configuration either way, and are started with an app or a token.
//
// The registration of every mapped owner is read once, whatever the owner is
// used for, and one that cannot be read is reported then, for the owner is
// not sent with anything else in its place. What there is to say goes to
// emit, which the caller writes to the log; the owners that kept a feature
// off are returned.
func turnOffWithoutGitHubCredentials(rc *config.RemediationConfig, store githubapp.Store, emit func(level slog.Level, msg string, args ...any), appsOnly bool) credentialGaps {
	var out credentialGaps
	if !rc.Enabled {
		return out
	}
	ownerOf := func(repository string) string {
		owner, _, _ := strings.Cut(repository, "/")
		return strings.ToLower(owner)
	}
	// registered holds, by owner, whether an app is registered; an owner whose
	// registration cannot be read counts as having one.
	registered := map[string]bool{}
	look := func(repository string) {
		owner := ownerOf(repository)
		if _, done := registered[owner]; done {
			return
		}
		_, _, ok, err := store.Lookup(owner)
		if err != nil {
			// Its requests fail with a credential error of their own; the
			// owner has to register again.
			emit(slog.LevelError, "the GitHub App registration of an owner cannot be read: run \"kestrelynx github unregister "+owner+"\", then \"kestrelynx github register "+owner+"\"", "owner", owner, "err", err)
			ok = true
		}
		registered[owner] = ok
	}
	for _, m := range rc.Mappings {
		look(m.Repository)
	}
	hasApp := func(repository string) bool { return registered[ownerOf(repository)] }
	hasCredential := func(repository string) bool {
		return hasApp(repository) || rc.GitHub.TokenFor(repository) != ""
	}

	// gaps collects the owners that lack what a feature writes with, and the
	// settings that name them.
	type gaps struct {
		seen           map[string]bool
		owners, places []string
	}
	add := func(g *gaps, repository, place string) {
		if g.seen == nil {
			g.seen = map[string]bool{}
		}
		if owner := ownerOf(repository); !g.seen[owner] {
			g.seen[owner] = true
			g.owners = append(g.owners, owner)
		}
		g.places = append(g.places, place)
	}
	registerCommands := func(owners []string) string {
		var cmds []string
		for _, o := range owners {
			cmds = append(cmds, fmt.Sprintf("kestrelynx github register %s", o))
		}
		return strings.Join(cmds, " and ")
	}

	if rc.PullRequests.Enabled {
		writes := hasCredential
		if appsOnly {
			writes = hasApp
		}
		var g gaps
		for _, m := range rc.Mappings {
			if !writes(m.Repository) {
				add(&g, m.Repository, fmt.Sprintf("remediation.mappings[%d].repository (%s)", m.Entry, m.Repository))
			}
		}
		if len(g.owners) > 0 {
			out.pullRequests = g.owners
			rc.PullRequests.Enabled = false
			feature := "pull requests"
			if rc.PackageRemoval.Enabled {
				rc.PackageRemoval.Enabled = false
				feature = "pull requests and package removal"
			}
			if appsOnly {
				emit(slog.LevelWarn, feature+" are left off for this cycle: remediation.pull_requests.enabled is not set, and some mapped owners have no GitHub App registered",
					"owners", strings.Join(g.owners, ", "),
					"settings", strings.Join(g.places, ", "),
					"action", "run "+registerCommands(g.owners)+", or set remediation.pull_requests.enabled to true to open pull requests with the tokens of the configuration")
			} else {
				emit(slog.LevelWarn, feature+" are turned off for this cycle: some mapped owners have no GitHub App registered and no token is set for them",
					"owners", strings.Join(g.owners, ", "),
					"settings", strings.Join(g.places, ", "),
					"action", "run "+registerCommands(g.owners)+"; they are on again from the cycle after that")
			}
		}
	}

	var g gaps
	for _, m := range rc.Mappings {
		if m.RebuildWorkflow != "" && !hasCredential(m.Repository) {
			add(&g, m.Repository, fmt.Sprintf("remediation.mappings[%d].repository (%s)", m.Entry, m.Repository))
		}
	}
	if len(g.owners) > 0 {
		// The cycle's copy gets mappings of its own: the configuration keeps
		// the workflows for the cycles to come.
		mappings := make([]config.RemediationMapping, len(rc.Mappings))
		copy(mappings, rc.Mappings)
		for i := range mappings {
			mappings[i].RebuildWorkflow = ""
		}
		rc.Mappings = mappings
		rc.Rebuild.Enabled = false
		out.rebuilds = g.owners
		emit(slog.LevelWarn, "the rebuild workflows are turned off for this cycle: some mapped owners have no GitHub App registered and no token is set for them",
			"owners", strings.Join(g.owners, ", "),
			"settings", strings.Join(g.places, ", "),
			"action", "run "+registerCommands(g.owners)+"; they are on again from the cycle after that")
	}
	return out
}
