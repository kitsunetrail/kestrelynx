package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/githubapp"
)

// githubAppPages is where the pages that start and end the creation of an app
// are served from. It is set at build time only, with
// -ldflags "-X main.githubAppPages=..."; no environment variable, setting or
// argument changes it.
var githubAppPages = "https://kestrelynx.dev/github-app/"

const (
	githubUsage = "usage: kestrelynx github register [-config <path>] <owner>\n" +
		"       kestrelynx github unregister [-config <path>] <owner>\n"

	// defaultConfigPath is where the process reads its configuration when
	// -config is not given.
	defaultConfigPath = "/etc/kestrelynx/config.yml"

	// A pasted line is "<state>.<code>": a state of 43 characters, a dot and
	// a code of at most 200.
	pasteStateLen    = 43
	pasteCodeMaxLen  = 200
	pasteMaxLen      = pasteStateLen + 1 + pasteCodeMaxLen
	pasteAttempts    = 3
	pasteStateTTL    = time.Hour
	installPoll      = 5 * time.Second
	installWait      = 15 * time.Minute
	jwtRenewalMargin = time.Minute
)

// wantedAppPermissions is what the registration page asks of the app, and what
// the app made from it must have, no more and no less.
var wantedAppPermissions = map[string]string{
	"contents":      "write",
	"pull_requests": "write",
	"actions":       "write",
	"metadata":      "read",
}

// githubAppAPI is what the subcommand asks of GitHub.
type githubAppAPI interface {
	OwnerType(ctx context.Context, owner string) (string, error)
	ConvertManifest(ctx context.Context, code string) (github.ManifestApp, error)
	Installation(ctx context.Context, jwt, owner, ownerType string) (int64, error)
}

// githubCommandRequested reports whether the arguments after the program name
// ask for the github subcommand.
func githubCommandRequested(args []string) bool {
	return len(args) > 0 && args[0] == "github"
}

// githubArgs are the parsed arguments of the github subcommand.
type githubArgs struct {
	action     string // "register" or "unregister"
	owner      string
	configPath string
}

// parseGitHubArgs reads the arguments after "github". done is true when the
// command ends here, with the exit code: 2 for a mistake in the arguments, 0
// for a request for help.
func parseGitHubArgs(args []string, stderr io.Writer) (a githubArgs, exit int, done bool) {
	if len(args) == 0 || (args[0] != "register" && args[0] != "unregister") {
		fmt.Fprint(stderr, githubUsage)
		return a, 2, true
	}
	a.action = args[0]
	fs := flag.NewFlagSet("kestrelynx github "+a.action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, githubUsage) }
	fs.StringVar(&a.configPath, "config", defaultConfigPath, "path to config file")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return a, 0, true
		}
		return a, 2, true
	}
	if fs.NArg() != 1 {
		fmt.Fprint(stderr, githubUsage)
		return a, 2, true
	}
	a.owner = fs.Arg(0)
	if !github.ValidOwner(a.owner) {
		fmt.Fprintf(stderr, "%q is not a valid GitHub user or organization name\n", a.owner)
		return a, 2, true
	}
	return a, 0, false
}

// runGitHubCommand runs `kestrelynx github ...` and returns the exit code: 0
// for success, 1 for a failure or an interruption, 2 for a mistake in the
// arguments.
func runGitHubCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a, exit, done := parseGitHubArgs(args, stderr)
	if done {
		return exit
	}
	cfg, err := config.Load(a.configPath, githubConfigEnvironment())
	if err != nil {
		fmt.Fprintf(stderr, "cannot load the config file %s: %v\n", a.configPath, err)
		return 1
	}
	c := &githubCommand{
		rc:         cfg.Remediation,
		configPath: a.configPath,
		store:      githubAppStore(cfg.Remediation),
		api:        github.NewAppAPI(github.AppOptions{}),
		pages:      githubAppPages,
		in:         stdin,
		out:        stdout,
		errw:       stderr,
		now:        time.Now,
		sleep:      sleepContext,
		rand:       rand.Reader,
	}
	if f, ok := stdin.(*os.File); ok {
		c.hide = inputHider(f)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if a.action == "register" {
		return c.register(ctx, a.owner)
	}
	return c.unregister(a.owner)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// githubCommand holds what register and unregister work with, so that a test
// can replace GitHub, the clock, the waits, the random source and the input.
type githubCommand struct {
	rc config.RemediationConfig
	// configPath is the configuration file that was read; the commands this
	// one tells to run name it when it is not the default.
	configPath string
	store      githubapp.Store
	api        githubAppAPI
	pages      string

	in   io.Reader
	out  io.Writer
	errw io.Writer
	// hide turns off the echo of the input and returns what restores it; it is
	// nil unless the input is a terminal.
	hide func() (restore func(), err error)

	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
	rand  io.Reader

	reader *bufio.Reader
}

// githubConfigEnvironment is what the configuration is read with: the same
// as the process reads it with, so that a file that leaves
// kubernetes.enabled out is read the same way. A test replaces it.
var githubConfigEnvironment = func() config.Environment { return configEnvironment(os.Getenv, dockerSocket) }

// command is the command line to tell the user to run: the subcommand
// (register or unregister) for owner, over the configuration file this command
// was run with.
func (c *githubCommand) command(action, owner string) string {
	s := "kestrelynx github " + action
	if c.configPath != "" && c.configPath != defaultConfigPath {
		s += " -config " + shellQuote(c.configPath)
	}
	return s + " " + owner
}

// shellQuote quotes s for a POSIX shell when it holds a character that needs
// it.
func shellQuote(s string) string {
	safe := s != ""
	for i := 0; i < len(s) && safe; i++ {
		c := s[i]
		safe = c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte("_@%+=:,./-", c) >= 0
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (c *githubCommand) say(format string, args ...any) {
	fmt.Fprintf(c.out, format+"\n", args...)
}

func (c *githubCommand) fail(format string, args ...any) {
	fmt.Fprintf(c.errw, format+"\n", args...)
}

// errText is the text of err with each of secrets masked.
func errText(err error, secrets ...string) string {
	t := err.Error()
	for _, s := range secrets {
		if s != "" {
			t = strings.ReplaceAll(t, s, "[redacted]")
		}
	}
	return t
}

func (c *githubCommand) startURL(state, owner, ownerType string) string {
	return strings.TrimSuffix(c.pages, "/") + "/start/#state=" + state + "&owner=" + owner + "&type=" + ownerType
}

// register creates the GitHub App of owner, or continues a registration that
// waits for the installation.
func (c *githubCommand) register(ctx context.Context, owner string) int {
	if _, _, registered, err := c.store.Lookup(owner); err != nil || registered {
		if err != nil {
			c.fail("The saved registration of %s cannot be read: %v", owner, err)
		} else {
			c.fail("A GitHub App is already registered for %s.", owner)
		}
		c.fail("To register again, run \"%s\" first, then register.", c.command("unregister", owner))
		return 1
	}
	reg, key, pending, err := c.store.Pending(owner)
	if err != nil {
		c.fail("The registration of %s that waits for the installation cannot be read: %v", owner, err)
		c.fail("Run \"%s\" first, then register.", c.command("unregister", owner))
		return 1
	}
	if pending {
		c.say("A registration of %s is waiting for the installation of the app %s. Continuing from there; no new app is made.", owner, reg.Slug)
		return c.awaitInstallation(ctx, reg, key)
	}

	ownerType, err := c.api.OwnerType(ctx, owner)
	switch {
	case ctx.Err() != nil:
		c.fail("Interrupted. Nothing was created.")
		return 1
	case errors.Is(err, github.ErrAccountNotFound):
		c.fail("GitHub has no user or organization named %s.", owner)
		return 1
	case err != nil:
		c.fail("Could not look up %s on GitHub: %s", owner, errText(err))
		return 1
	}

	state, err := c.newState()
	if err != nil {
		c.fail("Could not make a random value: %v", err)
		return 1
	}
	started := c.now()
	c.say("Registering a GitHub App for %s (%s).", owner, strings.ToLower(ownerType))
	c.say("")
	c.say("1. Open this address in your browser:")
	c.say("")
	c.say("   %s", c.startURL(state, owner, ownerType))
	c.say("")
	c.say("2. On GitHub, press \"Create GitHub App\".")
	c.say("3. Paste here the one line the page shows afterwards, then press Enter.")
	c.say("")
	c.say("Do not install the app yet: this command shows the link to install it after it has checked the app.")

	code, exit := c.readPasted(ctx, state, started, owner, ownerType)
	if exit != 0 {
		return exit
	}

	app, err := c.api.ConvertManifest(ctx, code)
	if err != nil {
		switch {
		case ctx.Err() != nil:
			c.fail("Interrupted while the app was being received.")
		case errors.Is(err, github.ErrManifestCodeUnusable):
			c.fail("GitHub did not accept the code: it has expired, was used already, or is wrong.")
		default:
			c.fail("The app could not be received from GitHub: %s", errText(err, code))
		}
		c.deleteGuidance(owner, ownerType, "")
		return 1
	}
	if problems := checkManifestApp(app, owner, ownerType); len(problems) > 0 {
		c.fail("The app GitHub made is not what was asked for, so it was not saved:")
		for _, p := range problems {
			c.fail("  - %s", p)
		}
		// The app is where GitHub made it, which is not the account that was
		// asked for when the browser was signed in as another one.
		delOwner, delType, slug := owner, ownerType, app.Slug
		if !strings.EqualFold(app.OwnerLogin, owner) || app.OwnerType != ownerType {
			if github.ValidOwner(app.OwnerLogin) && (app.OwnerType == githubapp.OwnerTypeUser || app.OwnerType == githubapp.OwnerTypeOrganization) {
				delOwner, delType = app.OwnerLogin, app.OwnerType
			} else {
				delOwner, delType, slug = owner, "", ""
			}
		}
		if !strings.EqualFold(app.OwnerLogin, owner) && ownerType == githubapp.OwnerTypeUser {
			c.fail("Sign in to GitHub as %s in the browser before you open the address, then register again.", owner)
		}
		c.deleteGuidance(delOwner, delType, slug)
		return 1
	}
	reg = githubapp.Registration{AppID: app.ID, Slug: app.Slug, Owner: app.OwnerLogin, OwnerType: ownerType}
	if err := c.store.SavePending(reg, []byte(app.PEM.Value())); err != nil {
		switch {
		case errors.Is(err, githubapp.ErrPending), errors.Is(err, githubapp.ErrRegistered):
			c.fail("Another command saved an app for %s while this one was running, so the app made now was not saved.", owner)
		default:
			c.fail("The app could not be saved on this host: %s", errText(err))
		}
		c.deleteGuidance(owner, ownerType, app.Slug)
		return 1
	}
	saved, key, ok, err := c.store.Pending(owner)
	if err != nil || !ok {
		c.fail("The saved app cannot be read back: run \"%s\", then register again.", c.command("unregister", owner))
		c.deleteGuidance(owner, ownerType, app.Slug)
		return 1
	}
	if saved.AppID != reg.AppID {
		c.fail("Another command saved an app for %s while this one was running, so the app made now was not saved.", owner)
		c.deleteGuidance(owner, ownerType, app.Slug)
		return 1
	}
	c.say("")
	c.say("The app %s was created and its key is saved on this host.", app.Slug)
	return c.awaitInstallation(ctx, reg, key)
}

func (c *githubCommand) newState() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(c.rand, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// readPasted waits for the line the page shows and returns its code. A
// non-zero exit means the command ends with it.
func (c *githubCommand) readPasted(ctx context.Context, state string, started time.Time, owner, ownerType string) (string, int) {
	if c.reader == nil {
		c.reader = bufio.NewReaderSize(c.in, 4096)
	}
	if c.hide != nil {
		restore, err := c.hide()
		if err != nil {
			c.say("Warning: the characters you paste cannot be hidden on this screen.")
		} else {
			defer restore()
			c.say("What you paste is not shown on the screen.")
		}
	}
	for attempt := 1; attempt <= pasteAttempts; attempt++ {
		c.say("")
		fmt.Fprint(c.out, "Paste the line and press Enter: ")
		type result struct {
			line string
			long bool
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			line, long, err := readLimitedLine(c.reader, pasteMaxLen)
			ch <- result{line, long, err}
		}()
		var r result
		select {
		case <-ctx.Done():
			c.say("")
			c.fail("Interrupted.")
			c.pasteAbandoned(owner, ownerType)
			return "", 1
		case r = <-ch:
		}
		c.say("")
		if r.err != nil {
			c.fail("The input ended before a line was pasted.")
			if c.hide == nil {
				// Not a terminal: most often an exec into the container
				// without one, where the input is closed from the start.
				c.fail("The command reads the line from a terminal. Run it with one, for example with \"docker exec -it\" or \"kubectl exec -it\".")
			}
			c.pasteAbandoned(owner, ownerType)
			return "", 1
		}
		if c.now().Sub(started) > pasteStateTTL {
			c.fail("This registration was started more than an hour ago and has expired. Run the command again.")
			c.pasteAbandoned(owner, ownerType)
			return "", 1
		}
		code, problem := checkPasted(r.line, r.long, state)
		if problem == "" {
			return code, 0
		}
		c.fail("The pasted text is not the line the page shows (%s).", problem)
		if attempt < pasteAttempts {
			c.fail("Paste the whole line again (%d of %d tries left).", pasteAttempts-attempt, pasteAttempts)
		}
	}
	c.fail("The pasted text was wrong %d times.", pasteAttempts)
	c.pasteAbandoned(owner, ownerType)
	return "", 1
}

// pasteAbandoned says what to do when the command ends before the app was
// received: an app the user already made on GitHub stays there.
func (c *githubCommand) pasteAbandoned(owner, ownerType string) {
	c.fail("Nothing was saved on this host. If you already pressed \"Create GitHub App\", that app exists on GitHub and is of no use now.")
	c.deleteGuidance(owner, ownerType, "")
}

// readLimitedLine reads one line of at most limit bytes. A longer line is
// read to its end and reported as long, with nothing of it kept. EOF is
// returned only when no byte was read.
func readLimitedLine(br *bufio.Reader, limit int) (line string, long bool, err error) {
	var buf []byte
	total := 0
	for {
		chunk, err := br.ReadSlice('\n')
		total += len(chunk)
		if !long {
			buf = append(buf, chunk...)
			if len(buf) > limit+2 {
				long, buf = true, nil
			}
		}
		switch {
		case err == nil:
			return strings.TrimSpace(string(buf)), long, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && total > 0:
			return strings.TrimSpace(string(buf)), long, nil
		default:
			return "", false, err
		}
	}
}

func isURLSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// checkPasted splits the line the page shows into the state and the code. It
// returns the code, or what is wrong with the line, in words that hold nothing
// of it.
func checkPasted(line string, long bool, state string) (code, problem string) {
	if long || len(line) > pasteMaxLen {
		return "", "too long"
	}
	s, rest, found := strings.Cut(line, ".")
	if !found {
		return "", "it has no \".\""
	}
	if !isURLSafe(s) || !isURLSafe(rest) {
		return "", "it holds characters other than letters, digits, \"-\" and \"_\" around the \".\""
	}
	if len(s) != len(state) || subtle.ConstantTimeCompare([]byte(s), []byte(state)) != 1 {
		return "", "it is not from this registration"
	}
	if rest == "" {
		return "", "it has no code after the \".\""
	}
	return rest, ""
}

// checkManifestApp compares the app GitHub made with what was asked for and
// returns what differs, in words that hold no secret.
func checkManifestApp(app github.ManifestApp, owner, ownerType string) []string {
	var out []string
	if !strings.EqualFold(app.OwnerLogin, owner) {
		out = append(out, fmt.Sprintf("the app belongs to the account %q, not %q", app.OwnerLogin, owner))
	}
	if app.OwnerType != ownerType {
		out = append(out, fmt.Sprintf("the account type is %q, not %q", app.OwnerType, ownerType))
	}
	names := map[string]bool{}
	for n := range wantedAppPermissions {
		names[n] = true
	}
	for n := range app.Permissions {
		names[n] = true
	}
	var sorted []string
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		want, got := wantedAppPermissions[n], app.Permissions[n]
		if want == got {
			continue
		}
		switch {
		case want == "":
			out = append(out, fmt.Sprintf("the permission %q is given (%q) but was not asked for", n, got))
		case got == "":
			out = append(out, fmt.Sprintf("the permission %q (%s) is missing", n, want))
		default:
			out = append(out, fmt.Sprintf("the permission %q is %q, not %q", n, got, want))
		}
	}
	if len(app.Events) > 0 {
		out = append(out, fmt.Sprintf("the app subscribes to %d events, but none was asked for", len(app.Events)))
	}
	return out
}

// appSettingsURL is the page of one app, and the list of apps when the slug is
// not known or not usable.
func appSettingsURL(owner, ownerType, slug string) string {
	list := ownerType != githubapp.OwnerTypeOrganization
	base := "https://github.com/settings/apps"
	if !list {
		base = "https://github.com/organizations/" + owner + "/settings/apps"
	}
	if slug != "" && len(slug) <= 100 && isSlug(slug) {
		return base + "/" + slug
	}
	return base
}

func isSlug(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return s != ""
}

// deleteGuidance says how to delete, on GitHub, an app that was made and must
// not be used. The slug is empty when it is not known, and the account type is
// empty when it is not known in which account the app was made.
func (c *githubCommand) deleteGuidance(owner, ownerType, slug string) {
	c.fail("Do not install the app that was just made. Delete it on GitHub, then register again:")
	if ownerType == "" {
		c.fail("  open the app settings of the account the app was made in (https://github.com/settings/apps for a user, https://github.com/organizations/<account>/settings/apps for an organization), choose the app, then Advanced > Delete GitHub App")
		return
	}
	if slug != "" && isSlug(slug) {
		c.fail("  open %s, then Advanced > Delete GitHub App", appSettingsURL(owner, ownerType, slug))
		return
	}
	c.fail("  open %s, choose the app, then Advanced > Delete GitHub App", appSettingsURL(owner, ownerType, ""))
}

// awaitInstallation shows the link to install the app and waits until GitHub
// reports the installation, then makes the registration final.
func (c *githubCommand) awaitInstallation(ctx context.Context, reg githubapp.Registration, key githubapp.Key) int {
	c.say("")
	c.say("Now install the app: open this address, choose the repositories to give it, and press Install.")
	c.say("")
	c.say("   https://github.com/apps/%s/installations/new", reg.Slug)
	c.beforeInstall()
	c.say("")
	c.say("Waiting for the installation (checked every %d seconds, for up to %d minutes). Press Ctrl-C to stop.", int(installPoll/time.Second), int(installWait/time.Minute))

	deadline := c.now().Add(installWait)
	var jwt string
	var jwtExp time.Time
	var told, suspendedTold bool
	for {
		now := c.now()
		if !now.Before(deadline) {
			c.fail("The installation was not seen in %d minutes.", int(installWait/time.Minute))
			c.leave(reg, c.resumeGuidance)
			return 1
		}
		if jwt == "" || !now.Before(jwtExp.Add(-jwtRenewalMargin)) {
			var err error
			jwt, jwtExp, err = key.JWT(reg.AppID, now)
			if err != nil {
				c.fail("The key of the app cannot sign a request.")
				c.leave(reg, func(owner string) {
					c.fail("Run \"%s\", then register again.", c.command("unregister", owner))
				})
				return 1
			}
		}
		_, err := c.api.Installation(ctx, jwt, reg.Owner, reg.OwnerType)
		switch {
		case err == nil:
			return c.finish(reg)
		case ctx.Err() != nil:
			c.say("")
			c.fail("Stopped.")
			c.leave(reg, c.resumeGuidance)
			return 1
		case errors.Is(err, github.ErrAppUnauthorized):
			c.fail("GitHub refused the app's signature. Check that the clock of this host is right and that the key of the app has not been revoked.")
			c.leave(reg, func(owner string) {
				c.fail("The app stays saved on this host. Run the same command again after fixing it: %s", c.command("register", owner))
			})
			return 1
		case errors.Is(err, github.ErrInstallationSuspended):
			if !suspendedTold {
				suspendedTold = true
				c.say("The installation is suspended. Unsuspend it on GitHub to go on.")
			}
		case errors.Is(err, github.ErrInstallationNotFound):
			// Not installed yet.
		default:
			if !told {
				told = true
				c.say("The installation could not be checked just now (%s). Trying again.", errText(err, jwt))
			}
		}
		if err := c.sleep(ctx, installPoll); err != nil {
			c.say("")
			c.fail("Stopped.")
			c.leave(reg, c.resumeGuidance)
			return 1
		}
	}
}

func (c *githubCommand) resumeGuidance(owner string) {
	c.fail("The app stays saved on this host and waits for the installation.")
	c.fail("Run the same command again to continue from the installation check: %s", c.command("register", owner))
	c.fail("To start over, run \"%s\" first, then register.", c.command("unregister", owner))
}

// Where the registration a command works on stands on the host.
const (
	standsPending    = iota // the same app waits for its installation
	standsRegistered        // the same app is registered
	standsChanged           // neither: another command cancelled it or made it again
	standsUnreadable        // what is saved cannot be read
)

// standing reads what is saved for the owner of reg now and compares it with
// reg. Another command can cancel a registration, make it again or finish it
// while this one waits, so what this command saved is not taken to be there
// still.
func (c *githubCommand) standing(reg githubapp.Registration) int {
	saved, _, ok, err := c.store.Lookup(reg.Owner)
	switch {
	case err != nil:
		return standsUnreadable
	case ok && saved.AppID == reg.AppID:
		return standsRegistered
	case ok:
		return standsChanged
	}
	saved, _, ok, err = c.store.Pending(reg.Owner)
	switch {
	case err != nil:
		return standsUnreadable
	case ok && saved.AppID == reg.AppID:
		return standsPending
	}
	return standsChanged
}

// leave says what is saved on the host when the command ends without having
// made the registration final. stillPending is the advice for an app that
// still waits for its installation; it is not given when another command
// changed what is saved, because it would then be about another app.
func (c *githubCommand) leave(reg githubapp.Registration, stillPending func(owner string)) {
	switch c.standing(reg) {
	case standsPending:
		stillPending(reg.Owner)
	case standsRegistered:
		c.fail("Another command has made the registration of the app %s for %s final meanwhile.", reg.Slug, reg.Owner)
	case standsUnreadable:
		c.fail("What is saved for %s on this host cannot be read now.", reg.Owner)
		c.fail("Run the command again to go on from what is saved: %s", c.command("register", reg.Owner))
	default:
		c.changedGuidance(reg)
	}
}

// changedGuidance says that what is saved for the owner is no longer the app
// this command worked on. It names no command that removes something: what is
// saved now belongs to another command.
func (c *githubCommand) changedGuidance(reg githubapp.Registration) {
	c.fail("The app %s is no longer what is saved for %s on this host: another command cancelled the registration or made it again.", reg.Slug, reg.Owner)
	c.fail("Run the command again to go on from what is saved now: %s", c.command("register", reg.Owner))
}

// finish makes the registration final and says what is left to do.
func (c *githubCommand) finish(reg githubapp.Registration) int {
	if err := c.store.Promote(reg); err != nil {
		// Another command that waited for the same app may have made it final
		// first; that is this registration, done.
		switch standing := c.standing(reg); {
		case standing == standsRegistered:
		case errors.Is(err, githubapp.ErrPendingChanged), errors.Is(err, githubapp.ErrNotPending), errors.Is(err, githubapp.ErrRegistered):
			c.fail("The installation was found, but this command did not register the app.")
			c.leave(reg, c.resumeGuidance)
			return 1
		default:
			c.fail("The installation was found, but the registration could not be made final: %s", errText(err))
			c.leave(reg, func(owner string) {
				c.fail("Run the same command again, or run \"%s\" and register again.", c.command("unregister", owner))
			})
			return 1
		}
	}
	c.say("")
	c.say("The app %s is installed on %s and registered.", reg.Slug, reg.Owner)
	c.afterRegister(reg.Owner)
	return 0
}
