package main

import (
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/config"
)

// nextCycle is what a cycle that starts now runs with, from the configuration
// this command read and the registrations of the host as they are.
func (c *githubCommand) nextCycle() cycleState {
	return decideCycle(c.rc, c.store, func(slog.Level, string, ...any) {})
}

// sayOwners lists the commands that register the owners.
func (c *githubCommand) sayOwners(owners []string) {
	for _, o := range owners {
		c.say("  %s", c.command("register", o))
	}
}

// sayRebuildGaps names the owners that keep the rebuild workflows off.
func (c *githubCommand) sayRebuildGaps(st cycleState) {
	if len(st.gaps.rebuilds) == 0 {
		return
	}
	c.say("")
	c.say("The rebuild workflows are not started until each of these owners has a GitHub App, or a token in the configuration file:")
	c.sayOwners(st.gaps.rebuilds)
}

// startsRebuilds reports whether the configuration of a cycle names a rebuild
// workflow to start, or switches the rebuilds of the fix targets decided from
// what runs on.
func startsRebuilds(rc config.RemediationConfig) bool {
	for _, m := range rc.Mappings {
		if m.RebuildWorkflow != "" && m.Dockerfile != nil {
			return true
		}
	}
	return rc.Rebuild.Enabled
}

// beforeInstall says, with the link that installs the app, what the choice of
// the repositories there decides.
func (c *githubCommand) beforeInstall() {
	if !c.rc.Enabled && !c.rc.EnabledUnset {
		return
	}
	c.say("")
	c.say("Choose only the repositories KestreLynx may work on. It reads them to find where the running workloads are built and deployed, and that is where its pull requests go. A pull request can start the CI of its repository.")
	c.say("When KestreLynx runs on several hosts, give a repository to the app of one host only, or set remediation.pull_requests.enabled to false on the others.")
}

// afterRegister says what the cycles do once the app of owner is registered,
// from the configuration this command read.
func (c *githubCommand) afterRegister(owner string) {
	c.say("")
	if !c.rc.Enabled && !c.rc.EnabledUnset {
		c.say("remediation.enabled is false in the configuration file, so no fix plan is made and no pull request is opened: the app is not used.")
		return
	}
	st := c.nextCycle()
	if st.unreadable != nil {
		c.say("A GitHub App registration on this host cannot be read, so the registrations switch nothing on: %v", st.unreadable)
		c.say("Remove it with \"%s\" and register the owner again with \"%s\".", c.command("unregister", "<owner>"), c.command("register", "<owner>"))
	}
	if !st.plan {
		return
	}
	does := []string{"makes fix plans"}
	if st.rc.PullRequests.Enabled {
		does = append(does, "opens pull requests")
	}
	if startsRebuilds(st.rc) {
		does = append(does, "starts the rebuild workflows")
	}
	last := len(does) - 1
	list := does[last]
	if last > 0 {
		list = strings.Join(does[:last], ", ") + " and " + list
	}
	c.say("From the next cycle, KestreLynx %s. No change of the configuration file and no restart is needed.", list)
	c.say("")
	c.say("For a running workload that remediation.mappings does not name, the repository to fix is looked for among the repositories the app is installed on. The log of KestreLynx says what was found for each workload, and why when nothing was.")
	switch {
	case st.rc.PullRequests.Enabled:
	case len(st.gaps.pullRequests) > 0 && st.appsOnly:
		c.say("")
		c.say("Pull requests stay off until each of these owners of the mappings has a GitHub App too:")
		c.sayOwners(st.gaps.pullRequests)
		c.say("To open pull requests with the tokens of the configuration file instead, set remediation.pull_requests.enabled to true and restart KestreLynx.")
	case len(st.gaps.pullRequests) > 0:
		c.say("")
		c.say("Pull requests stay off until each of these owners of the mappings has a GitHub App, or a token in the configuration file:")
		c.sayOwners(st.gaps.pullRequests)
	case !c.rc.PullRequests.Unset:
		c.say("remediation.pull_requests.enabled is false in the configuration file, so no pull request is opened.")
	default:
		c.say("No pull request is opened until the registrations can be read.")
	}
	if tokenKind(c.rc.GitHub, owner) != authAnonymous {
		c.say("The requests to the repositories of %s are sent with the app, not with the token of the configuration.", owner)
	}
	c.sayRebuildGaps(st)
}

// afterUnregister says what the cycles do without the app of owner, from the
// configuration this command read.
func (c *githubCommand) afterUnregister() {
	if !c.rc.Enabled && !c.rc.EnabledUnset {
		return
	}
	st := c.nextCycle()
	switch {
	case st.unreadable != nil:
		c.say("")
		c.say("A GitHub App registration on this host cannot be read, so the registrations switch nothing on: %v", st.unreadable)
	case !st.plan:
		c.say("")
		c.say("No GitHub App is registered on this host now, and remediation.enabled is not set: from the next cycle no fix plan is made and no pull request is opened.")
		return
	case st.rc.PullRequests.Enabled:
	case len(st.gaps.pullRequests) > 0:
		c.say("")
		if st.appsOnly {
			c.say("Pull requests are off from the next cycle, until each of these owners of the mappings has a GitHub App:")
		} else {
			c.say("Pull requests are off from the next cycle, until each of these owners of the mappings has a GitHub App, or a token in the configuration file:")
		}
		c.sayOwners(st.gaps.pullRequests)
		c.say("After a registration they are on again from the next cycle, with no restart.")
	case c.rc.PullRequests.Unset:
		c.say("")
		c.say("No GitHub App is registered on this host now, and remediation.pull_requests.enabled is not set: from the next cycle no pull request is opened.")
	}
	c.sayRebuildGaps(st)
}

// appRef is an app that a registration of the host refers to.
type appRef struct{ slug, ownerType string }

// unregister removes the registration of owner from this host and says what
// stays on GitHub and what the owner is sent with afterwards.
func (c *githubCommand) unregister(owner string) int {
	var apps []appRef
	reg, _, registered, err := c.store.Lookup(owner)
	if err == nil && registered {
		apps = append(apps, appRef{reg.Slug, reg.OwnerType})
	}
	// A registration that cannot be read was one, and its repositories may
	// have been read.
	registered = registered || err != nil
	if reg, _, ok, err := c.store.Pending(owner); err == nil && ok {
		apps = append(apps, appRef{reg.Slug, reg.OwnerType})
	}
	removed, err := c.store.Remove(owner)
	if err != nil {
		c.fail("The registration of %s could not be removed: %v", owner, err)
		return 1
	}
	if !removed {
		c.say("No GitHub App is registered, or waiting for its installation, for %s. Nothing to do.", owner)
		return 0
	}
	c.say("Removed the registration of %s and its private key from this host.", owner)
	if regs, err := c.store.Registered(); registered && err == nil && len(regs) == 0 {
		if err := dropIndex(c.rc); err != nil {
			c.say("What was kept of the repositories of the apps could not be removed: %v", err)
			c.say("It is in the directory %s. Look at what else is there before you delete it.", filepath.Join(c.rc.StorageDir, indexDirName))
		}
	}
	c.say("")
	c.say("The app and its installation stay on GitHub. To delete what is no longer wanted:")
	if len(apps) == 0 {
		c.say("  user account: https://github.com/settings/apps")
		c.say("  organization: https://github.com/organizations/%s/settings/apps", owner)
		c.say("  choose the app, then Advanced > Delete GitHub App")
	}
	for _, a := range apps {
		c.say("  %s, then Advanced > Delete GitHub App", appSettingsURL(owner, a.ownerType, a.slug))
	}
	c.say("")

	kind := tokenKind(c.rc.GitHub, owner)
	c.say("From the next cycle, the requests to the repositories of %s are sent with: %s", owner, afterAuthText(kind))
	c.afterUnregister()
	c.say("")
	c.say("The running KestreLynx reads its configuration file only when it starts. If the file was changed and KestreLynx was not restarted, what it uses can differ from the above.")
	return 0
}

func afterAuthText(kind string) string {
	switch kind {
	case authOwnerToken:
		return "the token set for this owner in the configuration file"
	case authDefaultToken:
		return "the default token of the configuration file"
	}
	return "no token (public repositories only)"
}
