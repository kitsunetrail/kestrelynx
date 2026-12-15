package remediation

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// A Dockerfile that updates every OS package while it builds gets the fixed
// version of an OS package from the distribution on its next build, whatever
// the base image holds. The build is not run here: the instructions are read,
// and only a command that plainly updates all packages on every build
// counts. A command with an option this file does not know, with packages
// named, or anywhere but at the start of an instruction written plainly
// does not.

// Package managers a DockerfileUpgrade names.
const (
	UpgradeManagerAPK = "apk"
	UpgradeManagerAPT = "apt"
	UpgradeManagerDNF = "dnf"
)

// DockerfileUpgrade is a command of a Dockerfile that updates every OS
// package of the image the Dockerfile builds.
type DockerfileUpgrade struct {
	// Manager is the package manager: "apk", "apt" or "dnf".
	Manager string `json:"manager"`
	// Command is the program and its subcommand as written, "apk upgrade" or
	// "apt-get dist-upgrade".
	Command string `json:"command"`
	// Line is the 1-based line of the instruction that runs it.
	Line int `json:"line"`
	// Pinned are the OS packages of the running images that the Dockerfile
	// may install at a version it names, which the update leaves there.
	Pinned []string `json:"pinned,omitempty"`
}

// osPackages are OS packages of running images: the versions each is
// installed at, by its name.
type osPackages map[string]map[string]bool

// add takes one package at the version it is installed at.
func (p osPackages) add(name, version string) {
	if p[name] == nil {
		p[name] = map[string]bool{}
	}
	p[name][version] = true
}

// upgradeEcosystems are the distributions each package manager updates.
var upgradeEcosystems = map[string][]inventory.Ecosystem{
	UpgradeManagerAPK: {inventory.EcosystemAlpine, inventory.EcosystemWolfi, inventory.EcosystemChainguard},
	UpgradeManagerAPT: {inventory.EcosystemDebian, inventory.EcosystemUbuntu},
	UpgradeManagerDNF: {
		inventory.EcosystemRedHat, inventory.EcosystemCentOS, inventory.EcosystemCentOSStream, inventory.EcosystemRocky,
		inventory.EcosystemAlma, inventory.EcosystemFedora, inventory.EcosystemOracle, inventory.EcosystemAmazon,
	},
}

// Reaches reports whether the update is of the packages of the distribution
// eco. A package in Pinned stays at its version all the same.
func (u DockerfileUpgrade) Reaches(eco inventory.Ecosystem) bool {
	for _, e := range upgradeEcosystems[u.Manager] {
		if e == eco {
			return true
		}
	}
	return false
}

// argSpec says how the options of a package manager are read: the ones that
// take the next word as their value, and the ones an update of every package
// may carry. Any other option makes the command not count.
type argSpec struct {
	longArg, longOK map[string]bool
	shortArg        string
	shortOK         string
	// shortLong names the long option a short one with a value stands for,
	// and valueOK says which values of an option leave the update one of
	// every package; an option without an entry takes any value.
	shortLong map[byte]string
	valueOK   map[string]func(string) bool
}

func wordSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

// prefixedBy gives a check of an option's value: it starts with one of the
// prefixes, compared without regard to case.
func prefixedBy(prefixes ...string) func(string) bool {
	return func(v string) bool {
		v = strings.ToLower(v)
		for _, p := range prefixes {
			if strings.HasPrefix(v, p) {
				return true
			}
		}
		return false
	}
}

var (
	apkArgs = argSpec{
		longArg: wordSet("repository", "wait", "timeout", "virtual", "root", "arch", "cache-dir", "keys-dir", "repositories-file", "progress-fd", "cache-max-age"),
		longOK: wordSet("no-cache", "update-cache", "available", "latest", "quiet", "verbose", "no-progress", "progress", "purge",
			"no-interactive", "force", "force-overwrite", "force-refresh", "clean-protected", "prune", "no-self-upgrade",
			"no-check-certificate", "repository", "wait", "timeout"),
		shortArg:  "Xtp",
		shortOK:   "UalqvfX",
		shortLong: map[byte]string{'X': "repository"},
	}
	// The value of an apt option sets any configuration item, among them the
	// ones that only download or simulate: only the items known to leave the
	// update as it is count.
	aptArgs = argSpec{
		longArg: wordSet("option", "config-file", "target-release", "default-release"),
		longOK: wordSet("yes", "assume-yes", "quiet", "no-install-recommends", "no-install-suggests", "with-new-pkgs",
			"auto-remove", "autoremove", "purge", "fix-broken", "allow-downgrades", "allow-remove-essential",
			"allow-change-held-packages", "allow-unauthenticated", "force-yes", "show-upgraded", "verbose-versions", "option",
			"allow-releaseinfo-change"),
		shortArg:  "oct",
		shortOK:   "yqfuVo",
		shortLong: map[byte]string{'o': "option"},
		valueOK: map[string]func(string) bool{
			"option": prefixedBy("dpkg::options::=", "dpkg::use-pty=", "apt::install-recommends=", "apt::install-suggests=", "acquire::retries="),
		},
	}
	dnfArgs = argSpec{
		longArg:  wordSet("setopt", "enablerepo", "disablerepo", "releasever", "disableplugin", "repo", "exclude", "installroot"),
		longOK:   wordSet("assumeyes", "refresh", "nodocs", "best", "allowerasing", "quiet", "verbose", "nogpgcheck", "setopt"),
		shortArg: "x",
		shortOK:  "yqv",
		valueOK: map[string]func(string) bool{
			"setopt": func(v string) bool {
				return v == "tsflags=nodocs" || strings.HasPrefix(v, "install_weak_deps=") || strings.HasPrefix(v, "keepcache=")
			},
		},
	}
)

// read splits the arguments of a package manager into its subcommand, the
// words after it that are not options, and whether every option is one an
// update of every package may carry.
func (s argSpec) read(args []string) (sub string, rest []string, optionsOK bool) {
	optionsOK = true
	// value checks the value of an option that takes one; present is false
	// when the arguments end before it.
	value := func(name, v string, present bool) {
		if check := s.valueOK[name]; check != nil && (!present || !check(v)) {
			optionsOK = false
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--"):
			name, v, hasValue := strings.Cut(a[2:], "=")
			if !s.longOK[name] {
				optionsOK = false
			}
			switch {
			case !s.longArg[name]:
			case hasValue:
				value(name, v, true)
			default:
				i++
				if i < len(args) {
					value(name, args[i], true)
				} else {
					value(name, "", false)
				}
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for k := 1; k < len(a); k++ {
				c := a[k]
				if strings.IndexByte(s.shortOK, c) < 0 {
					optionsOK = false
				}
				if strings.IndexByte(s.shortArg, c) < 0 {
					continue
				}
				// The value is the rest of the word, or the next word.
				name := s.shortLong[c]
				switch {
				case k < len(a)-1:
					value(name, strings.TrimPrefix(a[k+1:], "="), true)
				case i+1 < len(args):
					i++
					value(name, args[i], true)
				default:
					value(name, "", false)
				}
				break
			}
		case sub == "":
			sub = a
		default:
			rest = append(rest, a)
		}
	}
	return sub, rest, optionsOK
}

// pkgCommand is what one command does to the OS packages.
type pkgCommand struct {
	manager string
	command string
	upgrade bool // updates every package
	refresh bool // fetches the package lists (apt)
}

// packageCommand reads one command, given as its words, as a command of a
// package manager; ok is false for any other command.
func packageCommand(words []string) (c pkgCommand, ok bool) {
	if len(words) < 2 {
		return c, false
	}
	prog := words[0]
	switch prog {
	case "apk":
		sub, rest, optionsOK := apkArgs.read(words[1:])
		c.manager, c.command = UpgradeManagerAPK, prog+" "+sub
		if sub != "upgrade" {
			return c, false
		}
		c.upgrade = optionsOK && len(rest) == 0
	case "apt-get", "apt":
		sub, rest, optionsOK := aptArgs.read(words[1:])
		c.manager, c.command = UpgradeManagerAPT, prog+" "+sub
		switch sub {
		case "upgrade", "dist-upgrade", "full-upgrade":
			c.upgrade = optionsOK && len(rest) == 0
		case "update":
			c.refresh = optionsOK && len(rest) == 0
		default:
			return c, false
		}
	case "dnf", "dnf5", "yum", "microdnf":
		sub, rest, optionsOK := dnfArgs.read(words[1:])
		c.manager, c.command = UpgradeManagerDNF, prog+" "+sub
		switch sub {
		case "upgrade", "update":
			c.upgrade = optionsOK && len(rest) == 0
		default:
			return c, false
		}
	default:
		return c, false
	}
	return c, true
}

// A RUN instruction is not interpreted as a shell script. Only its start is
// read, and only while it is made of these, in the shell form with the
// default shell:
//
//   - words of letters, digits and "_./:=@+,%~-", and quoted text without
//     "$", a backquote or a backslash;
//   - the separators "&&" and ";".
//
// Reading stops at the first other character and at the first command that
// is not one of a few that test nothing and end nothing (set, export, echo,
// cd, ":", true, and the package managers installing, updating or removing
// packages). An update of every package counts when it is reached that way:
// every build that succeeds has then run it, unless a command before it
// failed. Loops, branches, pipes, redirections, variables, here-documents
// and scripts handed to a shell are never read, so an update written with
// them does not count.

// runStart is how far the start of a RUN instruction can be read.
type runStart struct {
	// upgrade is the update of every package the start reaches, nil when it
	// reaches none.
	upgrade *pkgCommand
}

// safeWordByte reports whether c may stand in a word outside quotes.
func safeWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_./:=@+,%~-", c) >= 0
}

var (
	setArgRE = regexp.MustCompile(`^(?:-[eux]+|[-+]o|pipefail)$`)
	// pkgPrograms are the package managers, and pkgSubcommands their
	// subcommands that install, update or remove packages.
	pkgPrograms    = wordSet("apk", "apt-get", "apt", "dnf", "dnf5", "yum", "microdnf")
	pkgSubcommands = wordSet("update", "upgrade", "dist-upgrade", "full-upgrade", "add", "install", "del", "remove",
		"purge", "clean", "autoremove", "autoclean", "makecache")
)

// frontendAssign is the one variable assignment read in front of a command
// or given to export: it only keeps apt from asking questions.
const frontendAssign = "DEBIAN_FRONTEND=noninteractive"

// pkgSubcommand gives the subcommand of a package manager command, "" for
// any other command.
func pkgSubcommand(words []string) string {
	if len(words) < 2 || !pkgPrograms[words[0]] {
		return ""
	}
	spec := dnfArgs
	switch words[0] {
	case "apk":
		spec = apkArgs
	case "apt-get", "apt":
		spec = aptArgs
	}
	sub, _, _ := spec.read(words[1:])
	return sub
}

// plainCommand reports whether a command, given as its words, tests nothing
// and ends nothing.
func plainCommand(words []string) bool {
	switch words[0] {
	case "set":
		for _, w := range words[1:] {
			if !setArgRE.MatchString(w) {
				return false
			}
		}
		return true
	case "export":
		for _, w := range words[1:] {
			if w != frontendAssign {
				return false
			}
		}
		return true
	case "echo", ":", "true":
		return true
	case "cd":
		return len(words) == 2
	}
	return pkgSubcommands[pkgSubcommand(words)]
}

// readRunStart reads the start of a shell script as far as it is made of
// commands that test nothing, and reports the update of every package it
// reaches.
func readRunStart(script string) runStart {
	lists := false // apt has fetched its package lists
	var words []string
	var cur []byte
	inWord := false
	// take judges the command read so far; it reports whether reading goes
	// on, and the update when the command is one.
	take := func() (*pkgCommand, bool) {
		if inWord {
			words = append(words, string(cur))
			cur, inWord = nil, false
		}
		cmd := words
		words = nil
		for len(cmd) > 0 && cmd[0] == frontendAssign {
			cmd = cmd[1:]
		}
		if len(cmd) == 0 {
			return nil, false
		}
		if c, ok := packageCommand(cmd); ok {
			switch {
			case c.refresh:
				lists = true
			case c.upgrade && (c.manager != UpgradeManagerAPT || lists):
				return &c, false
			}
		}
		return nil, plainCommand(cmd)
	}
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch {
		case safeWordByte(c):
			inWord = true
			cur = append(cur, c)
		case c == '\'' || c == '"':
			end := strings.IndexByte(script[i+1:], c)
			if end < 0 {
				return runStart{}
			}
			text := script[i+1 : i+1+end]
			if strings.ContainsAny(text, "\r\n") || (c == '"' && strings.ContainsAny(text, "$`\\")) {
				return runStart{}
			}
			inWord = true
			cur = append(cur, text...)
			i += 1 + end
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, string(cur))
				cur, inWord = nil, false
			}
		case c == ';' || (c == '&' && i+1 < len(script) && script[i+1] == '&'):
			if c == '&' {
				i++
			}
			up, on := take()
			if up != nil {
				if backgrounds(script[i+1:]) {
					return runStart{}
				}
				return runStart{upgrade: up}
			}
			if !on {
				return runStart{}
			}
		default:
			return runStart{}
		}
	}
	up, _ := take()
	return runStart{upgrade: up}
}

// backgrounds reports whether the rest of a script may send the list it
// continues to the background, the update with it: a "&" that is neither
// half of "&&" nor the "&" of a redirection such as 2>&1. Quotes are not
// read, so a "&" inside them counts too.
func backgrounds(rest string) bool {
	for i := 0; i < len(rest); i++ {
		if rest[i] != '&' {
			continue
		}
		switch {
		case i+1 < len(rest) && rest[i+1] == '&':
			i++
		case i > 0 && (rest[i-1] == '>' || rest[i-1] == '<'):
		default:
			return true
		}
	}
	return false
}

// runArgs joins the lines of a RUN instruction up to the end of its
// continuation and gives what follows the keyword and the instruction's own
// options (--mount, --network); ok is false when nothing does.
func runArgs(text []byte) (args []byte, ok bool) {
	lines := splitDockerLines(text)
	var logical []byte
	for i, first := 0, true; i < len(lines); i, first = i+1, false {
		t := text[lines[i].start:lines[i].end]
		if !first && isBlankOrComment(t) {
			continue
		}
		body, cont := trimContinuation(t, '\\')
		logical = append(logical, body...)
		if !cont {
			break
		}
	}
	logical = bytes.TrimLeft(logical, " \t")
	k := bytes.IndexAny(logical, " \t")
	if k < 0 {
		return nil, false
	}
	rest := bytes.TrimLeft(logical[k:], " \t")
	for bytes.HasPrefix(rest, []byte("--")) {
		j := bytes.IndexAny(rest, " \t")
		if j < 0 {
			return nil, false
		}
		rest = bytes.TrimLeft(rest[j:], " \t")
	}
	return rest, true
}

// runUpgrade gives the update of every package one RUN instruction runs,
// nil when it has none that counts. The JSON form runs one command without
// a shell.
func runUpgrade(text []byte) *pkgCommand {
	args, ok := runArgs(text)
	if !ok {
		return nil
	}
	if isJSONArgs(args) {
		var words []string
		if json.Unmarshal(bytes.TrimSpace(args), &words) != nil {
			return nil
		}
		// Without a shell there is no update of the lists before it, which
		// apt needs.
		if c, ok := packageCommand(words); ok && c.upgrade && c.manager != UpgradeManagerAPT {
			return &c
		}
		return nil
	}
	return readRunStart(string(args)).upgrade
}

var (
	// pinCommentRE matches the comment lines of an instruction, pinJoinRE
	// its line continuations, and pinSpaceRE what stands between words
	// besides blanks: the brackets and commas of the JSON form and the
	// operators of the shell. Quotes and backslashes are dropped, so that a
	// name and a version quoted apart are one word.
	pinCommentRE = regexp.MustCompile(`(?m)^[ \t]*#.*\r?\n?`)
	pinJoinRE    = regexp.MustCompile(`\\\r?\n`)
	pinSpaceRE   = regexp.MustCompile("[\\[\\],;&|()`]")
	pinDropper   = strings.NewReplacer(`"`, "", `'`, "", `\`, "")
	// variablePinRE matches a word that installs at a version a package
	// whose name is a variable.
	variablePinRE = regexp.MustCompile(`^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)[:@=<>~-]`)
	// variableNameRE matches the start of a word that may be a package whose
	// name has a variable in it: the start of a name, then a variable
	// ("postgresql${PG_MAJOR}" of "postgresql${PG_MAJOR}-client=${PG_VERSION}").
	variableNameRE = regexp.MustCompile(`^[A-Za-z0-9+._-]+\$(?:\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*)`)
	// rpmVersionRE matches where a version may follow in a word the way an
	// RPM is given: after a "-" or a "_", a digit or a variable.
	rpmVersionRE = regexp.MustCompile(`[-_][0-9$]`)
)

// holdWords are the words of the commands that keep packages at a version
// without naming them in a way read here, by the package manager they are
// of.
var holdWords = map[string]string{
	"apt-mark":           UpgradeManagerAPT,
	"--set-selections":   UpgradeManagerAPT,
	"versionlock":        UpgradeManagerDNF,
	"config-manager":     UpgradeManagerDNF,
	"yum-config-manager": UpgradeManagerDNF,
}

// packageFiles are the endings of the files of packages, by the package
// manager that installs them.
var packageFiles = map[string]string{
	".apk": UpgradeManagerAPK,
	".deb": UpgradeManagerAPT,
	".rpm": UpgradeManagerDNF,
}

// configDirs are the directories of the package managers' configuration,
// with the paths under each that only say where packages come from.
var configDirs = []struct {
	dir, manager string
	benign       []string
}{
	{"/etc/apk", UpgradeManagerAPK, []string{"/repositories", "/keys"}},
	{"/etc/apt", UpgradeManagerAPT, []string{"/sources.list", "/keyrings", "/trusted.gpg"}},
	{"/etc/dnf", UpgradeManagerDNF, nil},
	{"/etc/yum", UpgradeManagerDNF, []string{".repos.d"}},
}

// configNames are the names that stand for a package manager's
// configuration wherever they are written.
var configNames = []struct{ name, manager string }{
	{"APT_CONFIG", UpgradeManagerAPT},
	{"apt.conf", UpgradeManagerAPT},
	{"dnf.conf", UpgradeManagerDNF},
	{"yum.conf", UpgradeManagerDNF},
}

// maxPinWord is the longest name read for a package kept at a version,
// maxNameCuts the most places in one word a version is looked for at after a
// "-" or a "_", and maxPinValues the most values of variables read in one
// word.
const (
	maxPinWord   = 256
	maxNameCuts  = 8
	maxPinValues = 4
)

// nameByte reports whether c may stand in the name of a package.
func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '_' || c == '-'
}

// fileHolds is what a Dockerfile says, anywhere in it, that can keep an
// update from installing the fixed version of a package. It is read loosely,
// from every instruction of every stage and without reading commands: what
// one stage writes another can copy, and reading too much only loses lines.
type fileHolds struct {
	// pinned are the starts of words that something other than the end of
	// the word follows: a version, a repository tag, an architecture, a
	// variable ("libssl3" of libssl3=3.5.1-r0); and the starts of words up
	// to a "-" or a "_" a version may follow, the way an RPM is given ("jq"
	// of jq-1.6-15.el9). Most are no packages; the ones that are packages of
	// a running image are taken for installed at a version.
	pinned map[string]bool
	// versions are what follows a "=" in a word, or stands as the default
	// of a variable ("3.5.1-r0" of libssl3=3.5.1-r0). A package of a running
	// image that is installed at one of them is taken for installed at that
	// version, whatever the word names: a package may be asked for by a name
	// another one provides (openssh-client, which openssh-client-default
	// provides), and one installed at a version brings the ones built with
	// it at the same version.
	versions map[string]bool
	// blocked are the package managers that are not said to update at all:
	// the file names their configuration (a file that makes an update only
	// download, a preference or a world file that keeps versions), holds or
	// locks packages, installs the file of a package, or installs at a
	// version a package whose name is a variable or has one in it.
	blocked map[string]bool
}

func (h *fileHolds) block(managers ...string) {
	for _, m := range managers {
		h.blocked[m] = true
	}
}

// read takes the text of one instruction.
func (h *fileHolds) read(text []byte) {
	for _, n := range configNames {
		if bytes.Contains(text, []byte(n.name)) {
			h.block(n.manager)
		}
	}
	// The lists of repositories and their keys only say where packages come
	// from.
	for _, c := range configDirs {
		rest := text
		for {
			i := bytes.Index(rest, []byte(c.dir))
			if i < 0 {
				break
			}
			rest = rest[i+len(c.dir):]
			benign := false
			for _, b := range c.benign {
				benign = benign || bytes.HasPrefix(rest, []byte(b))
			}
			if !benign {
				h.block(c.manager)
			}
		}
	}

	script := pinCommentRE.ReplaceAllString(string(text), "")
	script = pinJoinRE.ReplaceAllString(script, " ")
	script = pinSpaceRE.ReplaceAllString(pinDropper.Replace(script), " ")
	for _, w := range strings.Fields(script) {
		if m, ok := holdWords[path.Base(w)]; ok {
			h.block(m)
		}
		// A value given to a variable may be a package and its version
		// (ENV SSL_SPEC=libssl3=3.5.1-r0): what follows each of the first
		// "=" is read like a word of its own.
		// So may the default a variable is expanded with
		// ("${SSL_DEP:-libssl3=3.5.1-r0}").
		for _, op := range []string{":-", ":+"} {
			rest := w
			for n := 0; n < maxPinValues; n++ {
				i := strings.Index(rest, op)
				if i < 0 {
					break
				}
				rest = rest[i+len(op):]
				h.word(rest)
				h.version(rest)
			}
		}
		for n := 0; n <= maxPinValues; n++ {
			h.word(w)
			i := strings.IndexByte(w, '=')
			if i < 0 {
				break
			}
			w = w[i+1:]
			if n < maxPinValues {
				h.version(w)
			}
		}
	}
}

// version takes what may be the version a package is installed at.
func (h *fileHolds) version(v string) {
	// The default of a variable ends with the variable.
	v = strings.TrimRight(v, "}")
	if v != "" && len(v) <= maxPinWord {
		h.versions[v] = true
	}
}

// installs reports whether the file may install a package at a version it
// names: name is the package and versions are the ones it is installed at.
func (h *fileHolds) installs(name string, versions map[string]bool) bool {
	if h.pinned[name] {
		return true
	}
	for v := range versions {
		if h.versions[v] {
			return true
		}
	}
	return false
}

// word takes one word, or the value a word gives a variable.
func (h *fileHolds) word(w string) {
	// A package whose name is a variable is not known here.
	if variablePinRE.MatchString(w) {
		h.block(UpgradeManagerAPK, UpgradeManagerAPT, UpgradeManagerDNF)
	}
	// Neither is one whose name has a variable in it: the start of the word
	// is not the name of the package. It is installed at a version when an
	// operator of one follows the variable, and the way an RPM is given it
	// may be when a "-" or a "_" does with a digit or a variable after it.
	if m := variableNameRE.FindString(w); m != "" {
		rest := w[len(m):]
		if strings.ContainsAny(rest, "=<>~") {
			h.block(UpgradeManagerAPK, UpgradeManagerAPT, UpgradeManagerDNF)
		} else if rpmVersionRE.MatchString(rest) {
			h.block(UpgradeManagerDNF)
		}
	}
	if end := nameEnd(w); end > 0 && end < len(w) && end <= maxPinWord {
		h.pinned[w[:end]] = true
	}
	// A package may be given as a file in a directory, and a redirection may
	// follow it without a blank.
	if i := strings.IndexAny(w, "<>"); i >= 0 {
		w = w[:i]
	}
	if i := strings.LastIndexByte(w, '/'); i >= 0 {
		w = w[i+1:]
	}
	if len(w) > maxPinWord {
		w = w[:maxPinWord]
	}
	// The file of a package installs the version it holds, and its name
	// does not always say which package that is: the package manager that
	// installs such files is not said to update.
	// The name may end the default of a variable ("${DEB:-tool.deb}").
	for ext, manager := range packageFiles {
		if strings.HasSuffix(strings.TrimRight(w, "}"), ext) {
			h.block(manager)
		}
	}
	end := nameEnd(w)
	cuts := 0
	for i := 1; i < end && cuts < maxNameCuts; i++ {
		// An RPM is given as name-version-release. The version starts with
		// a digit, or is a variable.
		if w[i] != '-' && w[i] != '_' {
			continue
		}
		digit := i+1 < end && w[i+1] >= '0' && w[i+1] <= '9'
		variable := i+1 == end && end < len(w) && w[end] == '$'
		if !digit && !variable {
			continue
		}
		h.pinned[w[:i]] = true
		cuts++
	}
}

// nameEnd gives the length of the start of w that may be the name of a
// package.
func nameEnd(w string) int {
	end := 0
	for end < len(w) && nameByte(w[end]) {
		end++
	}
	return end
}

// fileRead is what a Dockerfile was read as for the updates of the OS
// packages.
type fileRead struct {
	// stages are, for each stage, the first update of every package of each
	// package manager.
	stages [][]DockerfileUpgrade
	holds  fileHolds
}

// upgradesRead reads the file once, whichever build targets ask. It gives
// nil for a file that is not read: one with an escape directive, or with a
// SHELL instruction, after which a RUN is not a script of the default shell.
func (d *Dockerfile) upgradesRead() *fileRead {
	if d.read {
		return d.upgrades
	}
	d.read = true
	d.reads++
	if d.HasEscape || len(d.content) == 0 {
		return nil
	}
	r := &fileRead{stages: make([][]DockerfileUpgrade, len(d.Stages)), holds: fileHolds{pinned: map[string]bool{}, versions: map[string]bool{}, blocked: map[string]bool{}}}
	stage := -1
	line, at := 1, 0
	for _, ins := range d.instrs {
		line += bytes.Count(d.content[at:ins.start], []byte("\n"))
		at = ins.start
		switch ins.keyword {
		case "FROM":
			stage++
			continue
		case "SHELL":
			return nil
		}
		text := d.content[ins.start:ins.end]
		r.holds.read(text)
		if ins.keyword != "RUN" || stage < 0 || stage >= len(r.stages) {
			continue
		}
		c := runUpgrade(text)
		if c == nil {
			continue
		}
		seen := false
		for _, u := range r.stages[stage] {
			seen = seen || u.Manager == c.manager
		}
		if !seen {
			r.stages[stage] = append(r.stages[stage], DockerfileUpgrade{Manager: c.manager, Command: c.command, Line: line})
		}
	}
	d.upgrades = r
	return r
}

// packageUpgrades gives the commands that update every OS package in the
// stages in chain, the stages an image is built through, one for each
// package manager; packages are the OS packages of the image.
func (d *Dockerfile) packageUpgrades(chain []int, packages osPackages) []DockerfileUpgrade {
	return d.upgradesOver([][]int{chain}, packages)
}

// upgradesOver gives the updates every one of the chains runs, each chain
// being the stages one build target is built through. Each carries the ones
// among packages, the OS packages of the running images, that the file may
// install at a version.
func (d *Dockerfile) upgradesOver(chains [][]int, packages osPackages) []DockerfileUpgrade {
	if d == nil || len(chains) == 0 {
		return nil
	}
	r := d.upgradesRead()
	if r == nil {
		return nil
	}
	var shared map[string]DockerfileUpgrade
	for ci, chain := range chains {
		// A build runs the stages in the order of the file.
		order := append([]int(nil), chain...)
		sort.Ints(order)
		found := map[string]DockerfileUpgrade{}
		for _, idx := range order {
			if idx < 0 || idx >= len(r.stages) {
				continue
			}
			for _, u := range r.stages[idx] {
				if _, ok := found[u.Manager]; !ok && !r.holds.blocked[u.Manager] {
					found[u.Manager] = u
				}
			}
		}
		if ci == 0 {
			shared = found
			continue
		}
		for m := range shared {
			if _, ok := found[m]; !ok {
				delete(shared, m)
			}
		}
	}
	if len(shared) == 0 {
		return nil
	}
	var pinned []string
	for name, versions := range packages {
		if r.holds.installs(name, versions) {
			pinned = append(pinned, name)
		}
	}
	sort.Strings(pinned)
	out := make([]DockerfileUpgrade, 0, len(shared))
	for _, u := range shared {
		u.Pinned = pinned
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manager < out[j].Manager })
	return out
}

// sharedUpgrades gives the updates every build target of a Dockerfile item
// runs: an item stands for all of its targets, and a target without the
// update is not rebuilt with it. packages are the OS packages of the item's
// running images.
func sharedUpgrades(d *Dockerfile, bases map[string]DockerfileBase, packages osPackages) []DockerfileUpgrade {
	targets := make([]string, 0, len(bases))
	for t := range bases {
		targets = append(targets, t)
	}
	sort.Strings(targets)
	chains := make([][]int, len(targets))
	for i, t := range targets {
		chains[i] = bases[t].Chain
	}
	return d.upgradesOver(chains, packages)
}
