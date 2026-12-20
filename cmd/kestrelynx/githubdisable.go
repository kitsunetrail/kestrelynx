package main

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
)

// turnOffWithoutGitHubCredentials looks at what each mapped owner is written
// to GitHub with, and turns off, for this run of the process, the features
// that write for an owner that has nothing to write with. An owner can be
// written as with a registered GitHub App or with a token of the
// configuration. Pull requests (and with them package removal) need one for
// every mapped owner, and starting the rebuild workflows needs one for every
// owner that names a workflow; a feature that lacks one is turned off for all
// its mappings, in cfg only, and the configuration file is not touched. The
// fix plan itself reads and goes on.
//
// The registration of every mapped owner is read once, whatever the owner is
// used for, and one that cannot be read is reported then, for the owner is
// not sent with anything else in its place.
//
// A registration is used from the next cycle on, with no restart. A restart
// is what turns a feature back on that is turned off here, as the choice is
// made once, when the process starts.
func turnOffWithoutGitHubCredentials(cfg *config.Config, log *slog.Logger) {
	rc := &cfg.Remediation
	if !rc.Enabled {
		return
	}
	store := githubapp.Store{Dir: filepath.Join(rc.StorageDir, githubAuthDirName)}
	ownerOf := func(repository string) string {
		owner, _, _ := strings.Cut(repository, "/")
		return strings.ToLower(owner)
	}
	// registered holds, by owner, whether an app is registered; an owner whose
	// registration cannot be read counts as having one.
	registered := map[string]bool{}
	for _, m := range rc.Mappings {
		owner := ownerOf(m.Repository)
		if _, done := registered[owner]; done {
			continue
		}
		_, _, ok, err := store.Lookup(owner)
		if err != nil {
			// Its requests fail with a credential error of their own; the
			// owner has to register again.
			log.Error("the GitHub App registration of an owner cannot be read: run \"kestrelynx github unregister "+owner+"\", then \"kestrelynx github register "+owner+"\", and restart KestreLynx", "owner", owner, "err", err)
			ok = true
		}
		registered[owner] = ok
	}
	hasCredential := func(repository string) bool {
		return registered[ownerOf(repository)] || rc.GitHub.TokenFor(repository) != ""
	}

	// missing lists the mappings, by position, whose owner has nothing to
	// write with.
	missing := func(want func(config.RemediationMapping) bool) (owners, places []string) {
		seen := map[string]bool{}
		for i, m := range rc.Mappings {
			if !want(m) || hasCredential(m.Repository) {
				continue
			}
			owner := ownerOf(m.Repository)
			if !seen[owner] {
				seen[owner] = true
				owners = append(owners, owner)
			}
			places = append(places, fmt.Sprintf("remediation.mappings[%d].repository (%s)", i, m.Repository))
		}
		return owners, places
	}
	warn := func(feature string, owners, places []string) {
		var cmds []string
		for _, o := range owners {
			cmds = append(cmds, fmt.Sprintf("kestrelynx github register %s", o))
		}
		log.Warn(feature+" are turned off for this run: some mapped owners have no GitHub App registered and no token is set for them",
			"owners", strings.Join(owners, ", "),
			"settings", strings.Join(places, ", "),
			"action", "run "+strings.Join(cmds, " and ")+", then restart KestreLynx to turn them back on")
	}

	if rc.PullRequests.Enabled {
		if owners, places := missing(func(config.RemediationMapping) bool { return true }); len(owners) > 0 {
			rc.PullRequests.Enabled = false
			feature := "pull requests"
			if rc.PackageRemoval.Enabled {
				rc.PackageRemoval.Enabled = false
				feature = "pull requests and package removal"
			}
			warn(feature, owners, places)
		}
	}
	if owners, places := missing(func(m config.RemediationMapping) bool { return m.RebuildWorkflow != "" }); len(owners) > 0 {
		for i := range rc.Mappings {
			rc.Mappings[i].RebuildWorkflow = ""
		}
		warn("the rebuild workflows", owners, places)
	}
}
