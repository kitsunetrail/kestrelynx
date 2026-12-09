package remediation

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// Reasons a Dockerfile is left alone by the removal of packages. Each names a
// property of the file, or of the image built from it, that makes appending a
// removal to the build stage unsafe or impossible to judge.
const (
	ReasonRemovalStageShared            Reason = "removal_stage_shared"            // another stage builds on, or copies from, the stage
	ReasonRemovalDockerfileShell        Reason = "removal_dockerfile_shell"        // a SHELL instruction, or a shell the image sets, runs RUN
	ReasonRemovalDockerfileOnBuild      Reason = "removal_dockerfile_onbuild"      // the stage holds ONBUILD
	ReasonRemovalDockerfileVolume       Reason = "removal_dockerfile_volume"       // a volume covers the package database or a removed file
	ReasonRemovalDockerfileUnterminated Reason = "removal_dockerfile_unterminated" // the file ends inside an instruction
	ReasonRemovalUserUnresolved         Reason = "removal_user_unresolved"         // the user the stage ends with cannot be restored safely
	ReasonRemovalAlreadyInSource        Reason = "removal_already_in_source"       // the stage already deletes one of the packages
	ReasonRemovalApkPath                Reason = "removal_no_apk"                  // no known path of apk
	ReasonRemovalDockerfileUnsupported  Reason = "removal_dockerfile_unsupported"  // the file is written in a way whose reading by Docker is not certain
)

var apkPaths = []string{"/sbin/apk", "/usr/sbin/apk", "/usr/bin/apk", "/bin/apk"}

// ApkPaths returns the paths of the apk program a removal may be written
// with. Which of them the image holds is established against the image; the
// path is never taken from what the image records about itself.
func ApkPaths() []string { return append([]string(nil), apkPaths...) }

// stableFrontendRE is a "# syntax" value that names a released version of
// Docker's own Dockerfile frontend: docker/dockerfile:1, :1.7, :1.7.1.
var stableFrontendRE = regexp.MustCompile(`^(?:(?:index\.)?docker\.io/)?docker/dockerfile:1(?:\.[0-9]+){0,2}$`)

// syntaxLineRE is a comment that sets the frontend, wherever Docker would
// look for one.
var syntaxLineRE = regexp.MustCompile(`(?i)^\s*(?:#|//)\s*syntax\s*=`)

// removalUserRE is the form of a user a USER instruction may be written
// with: a name or a number, optionally followed by a group of the same form.
var removalUserRE = regexp.MustCompile(`^(?:[a-z_][a-z0-9_-]{0,31}|[0-9]{1,10})(?::(?:[a-z_][a-z0-9_-]{0,31}|[0-9]{1,10}))?$`)

// DockerfileRemovalRequest asks for packages to be removed at the end of one
// build stage.
type DockerfileRemovalRequest struct {
	Content []byte // the file as read from Git
	Target  string // the build stage, "" for the last
	// Remove are the world entries to delete and Keep the data packages to
	// add to the world first, both by package name.
	Remove []string
	Keep   []string
	// ApkPath is the path apk is run by, one of ApkPaths.
	ApkPath string
	// ImageUser, ImageShell and ImageVolumes are the user, the shell and the
	// volumes the configuration of the running image sets: what the build
	// stage ends with, whatever instruction or base image set it.
	ImageUser    string
	ImageShell   []string
	ImageVolumes []string
	// Paths are the absolute paths a volume must not cover: the package
	// database, the world file and every file of a package the removal
	// purges, each under every name it can be reached by.
	Paths []string
	// ResolveVolume, when set, returns the path a volume's path arrives at in
	// the image once every link is followed, and false for one the image does
	// not hold. A volume is checked under both: one mounted on a link to a
	// directory covers what is under that directory.
	ResolveVolume func(path string) (string, bool)
}

// DockerfileRemovalEdit is the edited file and what was added to it.
type DockerfileRemovalEdit struct {
	Content []byte
	Stage   int      // index of the build stage
	Line    int      // 1-based line of the first added instruction
	Added   []string // the added instructions, one per line
}

// isRootUser reports whether a user, as an image configuration or a USER
// instruction writes it, is root: empty, 0 or root, with no group or one that
// is 0 or root.
func isRootUser(u string) bool {
	user, group, hasGroup := strings.Cut(u, ":")
	if user != "" && user != "0" && user != "root" {
		return false
	}
	return !hasGroup || group == "0" || group == "root"
}

// instructionOf returns the keyword and arguments an instruction acts as:
// those of the instruction an ONBUILD wraps, for an ONBUILD.
func instructionOf(in dockerInstr) (keyword, args string) {
	if in.keyword != "ONBUILD" {
		return in.keyword, in.args
	}
	rest := strings.TrimLeft(in.args, " \t")
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		return strings.ToUpper(rest), ""
	}
	return strings.ToUpper(rest[:end]), rest[end:]
}

// stageSources lists what the flags of an instruction name as the stage they
// take files from: --from of COPY and ADD, and from= within --mount of RUN.
// uncertain is set when such a value cannot be read as a plain name.
func stageSources(keyword, args string) (sources []string, uncertain bool) {
	if keyword != "COPY" && keyword != "ADD" && keyword != "RUN" {
		return nil, false
	}
	for _, raw := range shellWords(args) {
		w := unquoteShellWord(raw)
		if !strings.HasPrefix(w, "--") {
			// Flags come first; the rest is the command or the paths.
			break
		}
		if w != raw {
			// A flag written with quotes or escapes: Docker reads through
			// them, and what it then names is not worked out here.
			uncertain = true
			continue
		}
		name, val, _ := strings.Cut(w[2:], "=")
		var vals []string
		switch strings.ToLower(name) {
		case "from":
			vals = []string{val}
		case "mount":
			for _, f := range strings.Split(val, ",") {
				if k, v, ok := strings.Cut(f, "="); ok && strings.EqualFold(strings.TrimSpace(k), "from") {
					vals = append(vals, v)
				}
			}
			if strings.ContainsAny(val, "\"'\\$") {
				uncertain = true
			}
		}
		for _, v := range vals {
			if v == "" || strings.ContainsAny(v, "\"'\\$") {
				uncertain = true
				continue
			}
			sources = append(sources, v)
		}
	}
	return sources, uncertain
}

// volumesOf reads the paths of a VOLUME instruction, written as a JSON array
// or as words. ok is false when a path cannot be read as a literal.
func volumesOf(args string) (paths []string, ok bool) {
	t := strings.TrimSpace(args)
	if strings.HasPrefix(t, "[") {
		if json.Unmarshal([]byte(t), &paths) == nil {
			for _, p := range paths {
				if strings.Contains(p, "$") {
					return nil, false
				}
			}
			return paths, true
		}
	}
	paths = nil
	for _, w := range shellWords(t) {
		if strings.ContainsAny(w, "\"'\\$") {
			return nil, false
		}
		paths = append(paths, w)
	}
	return paths, true
}

// cleanAbs reduces an absolute path to its plain elements. ok is false for a
// path that is not absolute or that climbs above the root.
func cleanAbs(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	var out []string
	for _, el := range strings.Split(p, "/") {
		switch el {
		case "", ".":
		case "..":
			if len(out) == 0 {
				return "", false
			}
			out = out[:len(out)-1]
		default:
			out = append(out, el)
		}
	}
	return "/" + strings.Join(out, "/"), true
}

// covers reports whether a volume at dir holds path: the same path, or one
// below it.
func covers(dir, path string) bool {
	return dir == "/" || path == dir || strings.HasPrefix(path, dir+"/")
}

// plainNameRE is a package name written out, one that apk made for
// --virtual included.
var plainNameRE = regexp.MustCompile(`^\.?[A-Za-z0-9][A-Za-z0-9+._-]*$`)

// plainApkOptions are the options of apk that change neither which packages a
// deletion names nor which it takes along.
var plainApkOptions = map[string]bool{
	"--no-cache": true, "--no-network": true, "--purge": true, "--quiet": true, "-q": true, "--no-progress": true,
}

func isNameChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '.' || c == '_' || c == '-'
}

// deletesOneOf reports whether an instruction deletes one of the packages
// with apk, or deletes packages in a way that leaves open which.
//
// A command that holds the words apk and del anywhere passes in one form
// only: it starts with apk (by a path or not), holds del once, nothing but
// the options of plainApkOptions besides, and after del at least one package
// name written out, none of them one of the packages. Every other command
// with those two words — a pattern, a variable, a redirection, another
// option, names that come from another command or a file, apk run through
// another program — is taken as a deletion of the packages, and so is left
// to a person.
//
// The instruction is read in every way it may be meant: the source text with
// a here-document body, the joined lines, the decoded array of the exec form.
func deletesOneOf(source []byte, args string, names map[string]bool) bool {
	readings := []string{string(source), args}
	// The exec form: an array after the flags of RUN, if there are any.
	rest := strings.TrimSpace(args)
	for strings.HasPrefix(rest, "--") {
		end := strings.IndexAny(rest, " \t")
		if end < 0 {
			break
		}
		rest = strings.TrimSpace(rest[end:])
	}
	var list []string
	if json.Unmarshal([]byte(rest), &list) == nil {
		readings = append(readings, strings.Join(list, " "))
	}
	plain := strings.NewReplacer("\"", "", "'", "", "[", " ", "]", " ", ",", " ")
	for _, r := range readings {
		r = strings.NewReplacer("\\\r\n", "", "\\\n", "").Replace(r)
		// apkAlone and delAlone note commands that hold one of the two words
		// without the other. Both in one instruction may be one deletion that
		// the splitting cut in two — a substitution it does not follow to its
		// end, for one — so that is not passed either.
		apkAlone, delAlone := false, false
		for n, cmd := range topLevelCommands(r) {
			cmd = plain.Replace(cmd)
			hasApk, hasDel := false, false
			for _, run := range strings.FieldsFunc(cmd, func(c rune) bool { return !isNameChar(c) }) {
				hasApk = hasApk || run == "apk"
				hasDel = hasDel || run == "del"
			}
			apkAlone = apkAlone || (hasApk && !hasDel)
			delAlone = delAlone || (hasDel && !hasApk)
			if apkAlone && delAlone {
				return true
			}
			if !hasApk || !hasDel {
				continue
			}
			words := strings.Fields(cmd)
			if n == 0 {
				// The first command of a reading may still carry the name of
				// the instruction and the flags of RUN.
				for len(words) > 0 {
					if u := strings.ToUpper(words[0]); u != "RUN" && u != "ONBUILD" && !strings.HasPrefix(words[0], "--") {
						break
					}
					words = words[1:]
				}
			}
			if len(words) == 0 {
				return true
			}
			if w := words[0]; w != "apk" && !(strings.HasPrefix(w, "/") && strings.HasSuffix(w, "/apk") && !strings.ContainsAny(w, "$`*?")) {
				return true
			}
			del, named := false, 0
			for _, w := range words[1:] {
				switch {
				case plainApkOptions[w]:
				case w == "del" && !del:
					del = true
				case del && plainNameRE.MatchString(w) && !names[w]:
					named++
				default:
					return true
				}
			}
			if !del || named == 0 {
				return true
			}
		}
	}
	return false
}

// topLevelCommands splits a script where one command ends and the next
// begins: at ";", "&&", "||", "|" and a line break that stand outside quotes
// and outside a command substitution. What a substitution or a quoted string
// holds stays in the command it is written in. A single "&" and a
// parenthesis do not end a command either: they may belong to a redirection
// within it, and a command that holds one does not pass the reading of
// deletesOneOf anyway.
//
// The splitting is an approximation of the shell's: it does not follow every
// construct to its end (a case inside a substitution, for one) and may then
// cut one command in two. deletesOneOf does not rely on it being right: an
// instruction in which the words it looks for fall into different pieces is
// refused.
func topLevelCommands(script string) []string {
	var out []string
	var quote byte
	depth, start := 0, 0
	backquoted := false
	cut := func(end, next int) {
		if strings.TrimSpace(script[start:end]) != "" {
			out = append(out, script[start:end])
		}
		start = next
	}
	for i := 0; i < len(script); i++ {
		c := script[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '`':
			// A back quote opens or closes a substitution, in or out of
			// double quotes.
			backquoted = !backquoted
		case c == '$' && i+1 < len(script) && script[i+1] == '(':
			depth++
			i++
		case c == '(' && depth > 0:
			depth++
		case c == ')' && depth > 0:
			depth--
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case depth > 0 || backquoted:
		case c == ';' || c == '\n':
			cut(i, i+1)
		case (c == '&' || c == '|') && i+1 < len(script) && script[i+1] == c:
			cut(i, i+2)
			i++
		case c == '|':
			cut(i, i+1)
		}
	}
	cut(len(script), len(script))
	return out
}

// lexesCleanly reports whether the arguments of an instruction end outside
// any quote, not on an escape character, and hold no "${" that is empty or
// never closed: what Docker cannot split into words.
func lexesCleanly(args string) bool {
	var quote byte
	for i := 0; i < len(args); i++ {
		c := args[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
		case c == '\\':
			if i+1 >= len(args) {
				return false
			}
			i++
		case c == '$' && i+1 < len(args) && args[i+1] == '{':
			end := strings.IndexByte(args[i:], '}')
			if end <= 2 || strings.Contains(args[i+2:i+end], "${") {
				// Empty, never closed, or one expansion inside another.
				return false
			}
		case quote == '"':
			if c == '"' {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		}
	}
	return quote == 0
}

// uncertainReading reports a way the file is written that this parser and
// Docker's may read differently, so that where a stage ends is not certain:
// white space other than spaces and tabs, a "<<" that stands alone, a
// frontend comment in a place only Docker looks at.
func uncertainReading(d *Dockerfile, content []byte) string {
	if bytes.ContainsAny(content, "\v\f") {
		return "the file holds a vertical tab or a form feed"
	}
	for _, r := range string(content) {
		if r > unicode.MaxASCII && unicode.IsSpace(r) {
			return "the file holds white space other than spaces, tabs and line breaks"
		}
	}
	for i, c := range content {
		if c == '\r' && (i+1 >= len(content) || content[i+1] != '\n') {
			return "the file holds a carriage return that does not end a line"
		}
	}
	directives := true
	for n, l := range splitDockerLines(content) {
		text := content[l.start:l.end]
		rest := bytes.TrimLeft(text, " \t")
		if n == 0 && bytes.HasPrefix(rest, []byte("#!")) {
			return "the file starts with an interpreter line"
		}
		if directives && d.Syntax == "" && syntaxLineRE.Match(text) {
			return "a comment names a frontend where this parser does not read one"
		}
		if !isBlankOrComment(text) {
			directives = false
		}
	}
	for _, in := range d.instrs {
		if !strings.Contains(in.args, "<<") {
			continue
		}
		// Whether a "<<" opens a here-document decides where the instruction
		// ends. Docker does not look for one in a line it cannot split into
		// words, and reads a "<<" that stands alone as no here-document.
		if !lexesCleanly(in.args) {
			return "an instruction with \"<<\" ends inside a quote"
		}
		for _, w := range shellWords(in.args) {
			if dockerfileHeredocOpRE.MatchString(w) {
				return "an instruction holds a \"<<\" that stands alone"
			}
		}
	}
	return ""
}

// EditDockerfileRemoval appends, at the end of the target stage, the
// instructions that remove packages from the image the stage builds, and
// changes nothing else. The removal runs after everything the stage does, so
// a package the build itself uses is still there while it is used.
//
// It refuses a file where that cannot be done safely: a stage other stages
// build on, a shell or a volume that changes what RUN does, a user it could
// not restore. Every name it writes is checked first; nothing an image
// records about itself reaches the file unchecked.
//
// The result is verified before it is returned: the bytes before and after
// the insertion are those of the original, and a re-parse finds the original
// instructions unchanged and the added ones, word for word, in the target
// stage.
func EditDockerfileRemoval(req DockerfileRemovalRequest) (res DockerfileRemovalEdit, prob *DockerfileProblem) {
	defer func() {
		if r := recover(); r != nil {
			res, prob = DockerfileRemovalEdit{}, dockerfileProblem(ReasonDockerfileInvalid, "internal error while editing: %v", r)
		}
	}()
	none := DockerfileRemovalEdit{}
	if len(req.Remove) == 0 {
		return none, dockerfileProblem(ReasonDockerfileInvalid, "no package to remove")
	}
	remove, keep := append([]string(nil), req.Remove...), append([]string(nil), req.Keep...)
	sort.Strings(remove)
	sort.Strings(keep)
	seen := map[string]bool{}
	for _, n := range append(append([]string(nil), remove...), keep...) {
		if !apkremoval.ValidName(n) || seen[n] {
			return none, dockerfileProblem(ReasonDockerfileInvalid, "%q is not a package name that may be written, or is named twice", n)
		}
		seen[n] = true
	}
	apkOK := false
	for _, p := range apkPaths {
		apkOK = apkOK || p == req.ApkPath
	}
	if !apkOK {
		return none, dockerfileProblem(ReasonRemovalApkPath, "%q is not a known path of apk", req.ApkPath)
	}

	d, prob := ParseDockerfile(req.Content)
	if prob != nil {
		return none, prob
	}
	switch {
	case d.HasEscape:
		return none, dockerfileProblem(ReasonDockerfileEscape, "the file sets the escape directive")
	case d.Syntax != "" && !stableFrontendRE.MatchString(strings.TrimSpace(d.Syntax)):
		return none, dockerfileProblem(ReasonDockerfileFrontend, "the file uses the frontend %q", d.Syntax)
	case d.openContinuation:
		return none, dockerfileProblem(ReasonRemovalDockerfileUnterminated, "the file ends inside an instruction")
	case len(req.ImageShell) > 0:
		return none, dockerfileProblem(ReasonRemovalDockerfileShell, "the image sets the shell RUN uses")
	}
	if why := uncertainReading(d, req.Content); why != "" {
		return none, dockerfileProblem(ReasonRemovalDockerfileUnsupported, "%s", why)
	}
	base, prob := d.ResolveBase(req.Target)
	if prob != nil {
		return none, prob
	}
	// A FROM whose image is written with a variable may name any stage, and
	// one written with quotes or escapes names what Docker makes of it: what
	// the target is built from, or what is built from the target, is then not
	// known. The --platform flag names no stage and may hold a variable.
	for _, st := range d.Stages {
		if strings.Contains(st.Image, "$") {
			return none, dockerfileProblem(ReasonDockerfileVariable, "the FROM of stage %d is written with a variable", st.Index)
		}
		if strings.ContainsAny(st.Image, "\"'\\") {
			return none, dockerfileProblem(ReasonRemovalDockerfileUnsupported, "the FROM of stage %d is written with quotes or escapes", st.Index)
		}
	}
	// ONBUILD of a stage the target is built from runs when the target's
	// build starts: what it does to the packages is not followed.
	if base.OnBuildInherited {
		return none, dockerfileProblem(ReasonDockerfileOnBuild, "a stage the target inherits from has ONBUILD")
	}
	ti := base.Chain[0]
	target := d.Stages[ti]
	inChain := map[int]bool{}
	for _, s := range base.Chain {
		inChain[s] = true
	}
	if target.OnBuild {
		return none, dockerfileProblem(ReasonRemovalDockerfileOnBuild, "the stage holds ONBUILD")
	}

	removeSet := map[string]bool{}
	for _, n := range remove {
		removeSet[n] = true
	}
	var paths []string
	for _, p := range req.Paths {
		c, ok := cleanAbs(p)
		if !ok {
			return none, dockerfileProblem(ReasonDockerfileInvalid, "%q is not an absolute path", p)
		}
		paths = append(paths, c)
	}
	volumes := append([]string(nil), req.ImageVolumes...)
	for _, v := range volumes {
		if strings.Contains(v, "$") {
			return none, dockerfileProblem(ReasonRemovalDockerfileVolume, "a volume of the image is written with a variable")
		}
	}
	last, lastUser, hasUser := -1, "", false
	for i, in := range d.instrs {
		keyword, args := instructionOf(in)
		if in.stage == ti {
			last = i
			switch in.keyword {
			case "USER":
				lastUser, hasUser = strings.TrimSpace(in.args), true
			}
			if keyword == "RUN" && deletesOneOf(req.Content[in.start:in.end], args, removeSet) {
				return none, dockerfileProblem(ReasonRemovalAlreadyInSource, "the stage already deletes one of the packages")
			}
		}
		if inChain[in.stage] {
			switch keyword {
			case "SHELL":
				return none, dockerfileProblem(ReasonRemovalDockerfileShell, "a SHELL instruction changes what RUN runs")
			case "VOLUME":
				v, ok := volumesOf(args)
				if !ok {
					return none, dockerfileProblem(ReasonRemovalDockerfileVolume, "a volume is not written as a plain path")
				}
				volumes = append(volumes, v...)
			}
		}
		if in.stage == ti || in.stage < 0 {
			continue
		}
		// Another stage: it must not build on the target or take files of it.
		if in.keyword == "FROM" {
			if s := d.Stages[in.stage]; target.Name != "" && strings.EqualFold(s.Image, target.Name) {
				return none, dockerfileProblem(ReasonRemovalStageShared, "stage %d is built from the stage", in.stage)
			}
			continue
		}
		sources, uncertain := stageSources(keyword, args)
		if uncertain {
			return none, dockerfileProblem(ReasonRemovalStageShared, "stage %d takes files from a stage that cannot be told", in.stage)
		}
		for _, src := range sources {
			// A number names a stage by its position, however it is written.
			n, err := strconv.Atoi(src)
			if (target.Name != "" && strings.EqualFold(src, target.Name)) || (err == nil && n == ti) {
				return none, dockerfileProblem(ReasonRemovalStageShared, "stage %d takes files from the stage", in.stage)
			}
		}
	}
	for _, v := range volumes {
		c, ok := cleanAbs(v)
		if !ok {
			return none, dockerfileProblem(ReasonRemovalDockerfileVolume, "the volume %q is not an absolute path", v)
		}
		// A path through a parent directory names what its links decide,
		// which the path as text does not show.
		for _, e := range strings.Split(v, "/") {
			if e == ".." {
				return none, dockerfileProblem(ReasonRemovalDockerfileVolume, "the volume %q goes through a parent directory", v)
			}
		}
		at := []string{c}
		if req.ResolveVolume != nil {
			if real, ok := req.ResolveVolume(c); ok {
				at = append(at, real)
			}
		}
		for _, dir := range at {
			for _, p := range paths {
				if covers(dir, p) {
					return none, dockerfileProblem(ReasonRemovalDockerfileVolume, "the volume %q covers a path the removal changes", c)
				}
			}
		}
	}

	// The user the stage ends with, and whether it has to be switched.
	restore := ""
	switch {
	case !hasUser && isRootUser(req.ImageUser):
	case hasUser && !strings.ContainsAny(lastUser, "$\"'\\ \t") && isRootUser(lastUser) && isRootUser(req.ImageUser):
	case hasUser && lastUser == req.ImageUser && removalUserRE.MatchString(lastUser):
		restore = lastUser
	default:
		return none, dockerfileProblem(ReasonRemovalUserUnresolved, "the user the stage ends with cannot be restored")
	}

	var added []string
	if restore != "" {
		added = append(added, "USER 0")
	}
	run := "RUN "
	if len(keep) > 0 {
		run += req.ApkPath + " add --no-network " + strings.Join(keep, " ") + " && "
	}
	run += req.ApkPath + " del --no-network " + strings.Join(remove, " ")
	added = append(added, run)
	if restore != "" {
		added = append(added, "USER "+restore)
	}

	// Insert after the last instruction of the stage and its line break.
	in := d.instrs[last]
	pos, nl, lead := in.end, "\n", ""
	switch {
	case bytes.HasPrefix(req.Content[pos:], []byte("\r\n")):
		pos, nl = pos+2, "\r\n"
	case bytes.HasPrefix(req.Content[pos:], []byte("\n")):
		pos++
	default:
		// The instruction ends the file without a line break.
		if bytes.Contains(req.Content, []byte("\r\n")) {
			nl = "\r\n"
		}
		lead = nl
	}
	text := lead + strings.Join(added, nl) + nl
	out := spliceSpans(req.Content, []composeSpan{{start: pos, end: pos, repl: text}})
	edit := DockerfileRemovalEdit{Content: out, Stage: ti, Line: 1 + bytes.Count(req.Content[:pos], []byte("\n")), Added: added}
	if lead != "" {
		edit.Line++
	}
	if prob := verifyDockerfileRemoval(req.Content, out, pos, text, d, ti, added); prob != nil {
		return none, prob
	}
	return edit, nil
}

// verifyDockerfileRemoval checks an edit against the original.
func verifyDockerfileRemoval(orig, edited []byte, pos int, text string, od *Dockerfile, stage int, added []string) *DockerfileProblem {
	bad := func(format string, args ...any) *DockerfileProblem {
		return dockerfileProblem(ReasonDockerfileInvalid, "verification of the edit failed: "+format, args...)
	}
	n := len(text)
	if len(edited) != len(orig)+n || !bytes.Equal(orig[:pos], edited[:pos]) || !bytes.Equal(orig[pos:], edited[pos+n:]) {
		return bad("bytes outside the insertion changed")
	}
	if string(edited[pos:pos+n]) != text {
		return bad("the inserted bytes are not the ones meant")
	}
	// Where the stage ends is worked out again from the original, not taken
	// from the edit.
	last := -1
	for i, in := range od.instrs {
		if in.stage == stage {
			last = i
		}
	}
	if last < 0 {
		return bad("the stage holds no instruction")
	}
	want := od.instrs[last].end
	switch {
	case bytes.HasPrefix(orig[want:], []byte("\r\n")):
		want += 2
	case bytes.HasPrefix(orig[want:], []byte("\n")):
		want++
	}
	if pos != want {
		return bad("the insertion is not right after the last instruction of the stage")
	}
	nd, prob := ParseDockerfile(edited)
	if prob != nil {
		return bad("the result does not parse: %s", prob.Detail)
	}
	if nd.Syntax != od.Syntax || nd.HasEscape != od.HasEscape || nd.openContinuation {
		return bad("parser directives changed")
	}
	if len(nd.instrs) != len(od.instrs)+len(added) {
		return bad("the number of instructions is %d, want %d", len(nd.instrs), len(od.instrs)+len(added))
	}
	for i, a := range od.instrs {
		j, shift := i, 0
		if i > last {
			j, shift = i+len(added), n
		}
		b := nd.instrs[j]
		if a.keyword != b.keyword || a.args != b.args || a.stage != b.stage || a.start+shift != b.start || a.end+shift != b.end {
			return bad("instruction %d (%s) moved or changed", i+1, a.keyword)
		}
	}
	for k, line := range added {
		b := nd.instrs[last+1+k]
		keyword, args, _ := strings.Cut(line, " ")
		if b.keyword != keyword || strings.TrimSpace(b.args) != args || b.stage != stage {
			return bad("added instruction %d reads %s%s in stage %d", k+1, b.keyword, b.args, b.stage)
		}
		if got := string(edited[b.start:b.end]); got != line {
			return bad("added instruction %d is written %q", k+1, got)
		}
	}
	if len(nd.Stages) != len(od.Stages) {
		return bad("the number of stages changed")
	}
	addedLines := bytes.Count(edited[pos:pos+n], []byte("\n"))
	for i, a := range od.Stages {
		b := nd.Stages[i]
		wantLine := a.Line
		if i > stage {
			wantLine += addedLines
		}
		if a.Name != b.Name || a.Platform != b.Platform || a.Image != b.Image || a.OnBuild != b.OnBuild || b.Line != wantLine {
			return bad("stage %d changed", i)
		}
	}
	return nil
}
