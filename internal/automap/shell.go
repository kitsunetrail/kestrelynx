package automap

import (
	"regexp"
	"strings"
)

// How a run writes variables for the steps after it is read as a shell reads
// it: the run is split into commands and their words, and a command that
// writes to the file of the variables has to be an echo or a printf, or a
// group of them, or a cat of a text that stands in the run. What a parameter
// or a command puts into a word is not known; it is taken to be of one line,
// and to hold nothing a printf takes for a part of its format.

// In a word, unknown stands for what is not known, and envFile for the path of
// the file of the variables. lineBreak is one that PowerShell writes for a mark
// within a line.
const (
	unknown   = '\ue000'
	envFile   = '\ue001'
	lineBreak = '\ue002'
)

// cmdText is what an echo of cmd writes, without another command.
const cmdText = `(?:[^&|<>()^]|\^[^\r\n]|\([^&|<>()^]*\))*`

// maxShellDepth bounds the groups and substitutions within each other.
const maxShellDepth = 50

var (
	// expressionRE is an expression in a run. Its value is filled in before a
	// shell reads the run. envExprRE is the name expressions have for the file
	// of the variables.
	expressionRE = regexp.MustCompile(`\$\{\{(?:[^'}]|'[^']*'|\}[^}'])*\}\}`)
	envExprRE    = regexp.MustCompile(`(?i:\bgithub\s*(?:\.\s*env\b|\[\s*'env'\s*\]))`)
	// powerShellRE and posixRE are in what a workflow calls these shells.
	powerShellRE = regexp.MustCompile(`(?i:\b(?:pwsh|powershell)\b)`)
	posixRE      = regexp.MustCompile(`(?i:\b(?:ba|da|z|a|k)?sh\b)`)
	bashRE       = regexp.MustCompile(`(?i:\bbash\b)`)
	cmdRE        = regexp.MustCompile(`(?i:\bcmd\b)`)
	cmdNoteRE    = regexp.MustCompile(`(?i:^[ \t]*@?[ \t]*(?:rem\b|::))`)
	// cmdEchoRE is a line of cmd that sets a variable.
	cmdEchoRE = regexp.MustCompile(`(?i:^[ \t]*@?(?:echo[ \t]+([a-z_][a-z0-9_.-]*)=` + cmdText + `|\([ \t]*echo[ \t]+([a-z_][a-z0-9_.-]*)=` + cmdText + `\)[ \t]*)>>?[ \t]*"?(?:%GITHUB_ENV%|\x{e001})"?[ \t]*\r?$)`)
	// powerShellEnvRE is the file of the variables in PowerShell.
	powerShellEnvRE = regexp.MustCompile(`(?i:\$env:GITHUB_ENV\b|\$\{env:GITHUB_ENV\})`)
	// envParamRE is the parameter with the path of the file, or with what
	// stands in for it when it is not set.
	envParamRE = regexp.MustCompile(`^\$(?:GITHUB_ENV|\{GITHUB_ENV(?::?[-?=].*)?\})$`)
	// envIsSetRE tells whether there is one, or how long it is.
	envIsSetRE = regexp.MustCompile("^\\$\\{(?:GITHUB_ENV:?\\+[^$`]*|#GITHUB_ENV)\\}$")
	// envGivesRE gives a parameter a value where it is used.
	envGivesRE = regexp.MustCompile(`\$\{[A-Za-z0-9_]+(?:\[[^]]*\])?:?=`)
	// setsRE is a line of the file of the variables that sets one.
	setsRE = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.-]*)=`)
	// assignRE is a word that sets a variable of the shell.
	assignRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)
	// verbRE is what a format says of an argument, or of a time.
	verbRE = regexp.MustCompile(`^%[-+ #0'*.]*[0-9*.]*(?:hh|h|ll|l|j|z|t|L)?(?:\([^()]*\)T|[diouxXeEfFgGaAcsbq%])`)
)

// maxEnvWrites bounds the variables that are known to be set by the steps of
// a job.
const maxEnvWrites = 64

// maxShellBytes bounds what a workflow calls a shell.
const maxShellBytes = 256

// envWrites returns the variables a run sets for the steps after it. ok is
// false when it names the file they are written to and what it writes there
// cannot be told: it may then set any. in is the shell the run is said to be
// for. Without one it is of PowerShell when it names the file as that does.
func envWrites(run, in string) (names []string, ok bool) {
	if strings.ContainsAny(run, string(unknown)+string(envFile)+string(lineBreak)) {
		return nil, false
	}
	run = expressionRE.ReplaceAllStringFunc(run, func(e string) string {
		switch m := envExprRE.FindString(e); {
		case m == "":
			return string(unknown)
		case strings.TrimSpace(strings.Trim(e, "${}")) == m:
			return string(envFile)
		}
		return "GITHUB_ENV"
	})
	if namesEnv(run) == 0 {
		return nil, true
	}
	run = strings.ReplaceAll(run, "\r\n", "\n")
	var set variables
	switch {
	case len(in) > maxShellBytes:
		return nil, false
	case powerShellRE.MatchString(in) || in == "" && powerShellEnvRE.MatchString(run):
		lines, ok := fromPowerShell(run)
		for _, line := range lines {
			ok = ok && (&shell{in: line, power: true}).sets(&set)
		}
		return set.names, ok
	case in == "" || bashRE.MatchString(in):
		if !(&shell{in: run}).sets(&set) {
			return nil, false
		}
		if in == "" && strings.Contains(run, "\\") {
			// Where there is no bash the run is of sh, whose echo may read
			// backslashes. A step that then writes a line that sets nothing
			// fails, and no build follows.
			var more variables
			if (&shell{in: run, escapes: true}).sets(&more) {
				for _, name := range more.names {
					set.names = appendNew(set.names, name)
				}
			} else if !more.broken {
				return nil, false
			}
		}
		return set.names, len(set.names) <= maxEnvWrites
	case posixRE.MatchString(in):
		ok = (&shell{in: run, escapes: true}).sets(&set)
		return set.names, ok
	case cmdRE.MatchString(in):
		return fromCmd(run)
	}
	return nil, false
}

// variables are the ones a run sets. broken is set when it writes a line that
// can set none, at which the runner ends the step.
type variables struct {
	names  []string
	broken bool
}

// sets adds the variables that the run sets.
func (s *shell) sets(to *variables) bool {
	list, ok := s.list("", 0)
	return ok && s.at == len(s.in) && writesOf(list, to)
}

// fromCmd returns the variables that a run of cmd sets. Only an echo on a line
// of its own is read.
func fromCmd(run string) (names []string, ok bool) {
	joined := false
	for _, line := range strings.Split(run, "\n") {
		note := cmdNoteRE.MatchString(line)
		if namesEnv(line) > 0 && (!note || joined) {
			m := cmdEchoRE.FindStringSubmatch(line)
			if m == nil || joined || len(names) >= maxEnvWrites {
				return nil, false
			}
			names = append(names, m[1]+m[2])
		}
		joined = strings.HasSuffix(strings.TrimSpace(line), "^")
	}
	return names, true
}

// namesEnvFile reports whether a run names the file of the variables.
func namesEnvFile(run string) bool { return namesEnv(run) > 0 || envExprRE.MatchString(run) }

// namesEnv counts the places that name the file of the variables.
// Its name is taken in any case, as Windows takes it.
func namesEnv(s string) int {
	n := strings.Count(s, string(envFile))
	for ; len(s) >= len("GITHUB_ENV"); s = s[1:] {
		i := strings.IndexByte(s, '_')
		if i < 0 {
			break
		}
		if i >= len("GITHUB") && i+len("_ENV") <= len(s) && strings.EqualFold(s[i-len("GITHUB"):i+len("_ENV")], "GITHUB_ENV") {
			n++
		}
		s = s[i:]
	}
	return n
}

// fromPowerShell returns the lines of a run that name the file of the
// variables as a POSIX shell would have them. A backtick starts there what a
// backslash does elsewhere, before a letter it writes a line break and the
// like. ok is false when such a line goes on with what the one before it
// starts, or goes on itself.
func fromPowerShell(run string) (out []string, ok bool) {
	before := ""
	for _, line := range strings.Split(powerShellEnvRE.ReplaceAllLiteralString(run, string(envFile)), "\n") {
		if namesEnv(line) == 0 {
			if line = strings.TrimSpace(withoutNote(line)); line != "" {
				before = line
			}
			continue
		}
		if before != "" && strings.IndexByte(",|+(`", before[len(before)-1]) >= 0 || strings.HasSuffix(withoutNote(line), "`") {
			return nil, false
		}
		before = ""
		var b strings.Builder
		for i := 0; i < len(line); i++ {
			special := i+1 < len(line) && strings.IndexByte("\"$`", line[i+1]) >= 0
			switch {
			case line[i] == '\\':
				b.WriteString(`\\`)
			case line[i] != '`':
				b.WriteByte(line[i])
			case special:
				i++
				b.WriteByte('\\')
				b.WriteByte(line[i])
			case i+1 < len(line):
				if i++; line[i] == 'n' {
					b.WriteRune(lineBreak)
				} else if strings.IndexByte("0abefrtuv", line[i]) < 0 {
					b.WriteByte(line[i])
				}
			}
		}
		out = append(out, b.String())
	}
	return out, true
}

// withoutNote returns a line of PowerShell up to its comment.
func withoutNote(line string) string {
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '`' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || strings.IndexByte(" \t;(){}|,", line[i-1]) >= 0):
			return line[:i]
		}
	}
	return line
}

// shell reads a run.
type shell struct {
	in string
	at int
	// docs are the here-documents whose text starts on the next line.
	docs []*redirect
	// power is set for a line of PowerShell, and escapes when an echo reads
	// backslashes on its own.
	power, escapes bool
}

// word is a word of a command, without the quotes.
type word struct {
	text string
	// hidden is set when a part that is not known names the file of the
	// variables.
	hidden bool
	// derived is set when such a part does not write to it.
	derived bool
	quoted  bool
	// escaped is set when a part has escapes of its own, which may break its
	// line. sets is set when the word gives a variable of the shell a value.
	escaped bool
	sets    bool
}

// redirect sends what a command writes elsewhere, or gives it a text to read.
type redirect struct {
	fd, op string
	to     word
	doc    string
	hasDoc bool
}

// command is a simple command, or a group of statements when group is set.
type command struct {
	words []word
	redir []*redirect
	group []pipeline
	is    bool // it is a group
	power bool // it is of PowerShell
	// escapes is set when an echo reads backslashes on its own.
	escapes bool
}

type pipeline []*command

// list reads statements up to the word or the character that closes a group,
// or to the end of the run.
func (s *shell) list(end string, depth int) ([]pipeline, bool) {
	if depth > maxShellDepth {
		return nil, false
	}
	var out []pipeline
	var pipe pipeline
	joined := false // a | stands before what comes next
	flush := func() {
		if len(pipe) > 0 {
			out, pipe = append(out, pipe), nil
		}
		joined = false
	}
	for {
		if !s.space() {
			return nil, false
		}
		if s.at >= len(s.in) {
			flush()
			return out, end == "" && len(s.docs) == 0
		}
		switch c := s.in[s.at]; c {
		case '\n':
			s.at++
			if flush(); !s.readDocs() {
				return nil, false
			}
			continue
		case ';', '&':
			s.at++
			flush()
			continue
		case '|':
			s.at++
			if s.next("|") {
				flush()
			} else {
				s.next("&")
				joined = true
			}
			continue
		case ')':
			s.at++
			flush()
			if end == ")" {
				return out, true
			}
			// It ends a pattern of a case.
			if end != "" && end != "}" || s.power {
				return nil, false
			}
			continue
		}
		if !joined {
			flush()
		}
		joined = false
		cmd := &command{power: s.power, escapes: s.escapes}
		if from := s.at; strings.HasPrefix(s.in[from:], "((") {
			// Sums, not a group.
			if !s.skip(depth, false) || namesEnv(s.in[from:s.at]) > 0 {
				return nil, false
			}
			cmd.words = append(cmd.words, word{text: ":"})
		} else if s.in[s.at] == '(' {
			s.at++
			group, ok := s.list(")", depth+1)
			if !ok {
				return nil, false
			}
			// Behind the name of a function they hold nothing.
			cmd.group, cmd.is = group, len(group) > 0
		}
		closed, ok := s.command(cmd, end, depth)
		if !ok {
			return nil, false
		}
		if closed {
			flush()
			return out, true
		}
		if len(cmd.words)+len(cmd.redir) > 0 || cmd.is {
			pipe = append(pipe, cmd)
		}
	}
}

// keywords stand before a command and change nothing of what it writes.
var keywords = map[string]bool{"if": true, "then": true, "elif": true, "else": true, "while": true, "until": true, "do": true, "!": true, "time": true}

// command reads the words of a command and where they send what it writes, up
// to what ends it. closed is set when it is the word end that closes a group.
func (s *shell) command(cmd *command, end string, depth int) (closed, ok bool) {
	for {
		if !s.space() {
			return false, false
		}
		if s.at >= len(s.in) || strings.IndexByte("\n;|()", s.in[s.at]) >= 0 {
			return false, true
		}
		if s.in[s.at] == '&' && !strings.HasPrefix(s.in[s.at:], "&>") {
			return false, true
		}
		fd := s.at
		for s.at < len(s.in) && s.in[s.at] >= '0' && s.in[s.at] <= '9' {
			s.at++
		}
		if s.at < len(s.in) && (s.in[s.at] == '<' || s.in[s.at] == '>' || fd == s.at && s.in[s.at] == '&') {
			if r := s.at; r+1 < len(s.in) && s.in[r+1] == '(' {
				// What a command reads or writes through a file.
				if s.at = r + 1; !s.skip(depth, false) {
					return false, false
				}
				if namesEnv(s.in[r:s.at]) > 0 {
					return false, false
				}
				cmd.words = append(cmd.words, word{text: string(unknown), quoted: true})
				continue
			}
			if !s.redirect(cmd, s.in[fd:s.at], depth) {
				return false, false
			}
			continue
		}
		s.at = fd
		w, ok := s.word(depth)
		if !ok {
			return false, false
		}
		if len(cmd.words) == 0 && !cmd.is && !w.quoted {
			switch {
			case w.text == "{":
				group, ok := s.list("}", depth+1)
				if !ok {
					return false, false
				}
				cmd.group, cmd.is = group, true
				continue
			case w.text == "}" && end == "}":
				return true, true
			case keywords[w.text]:
				continue
			}
		}
		cmd.words = append(cmd.words, w)
	}
}

// redirect reads a redirection whose operator starts here.
func (s *shell) redirect(cmd *command, fd string, depth int) bool {
	r := &redirect{fd: fd}
	for _, op := range []string{"&>>", "&>", "<<<", "<<-", "<<", "<&", "<>", "<", ">>", ">&", ">|", ">"} {
		if s.next(op) {
			r.op = op
			break
		}
	}
	if r.op == "" || !s.space() || s.at >= len(s.in) {
		return false
	}
	from := s.at
	if to := s.in[from:]; strings.HasPrefix(to, "<(") || strings.HasPrefix(to, ">(") {
		// The file is what a command reads or writes.
		if s.at++; !s.skip(depth, false) || namesEnv(s.in[from:s.at]) > 0 {
			return false
		}
		r.to = word{text: string(unknown), quoted: true}
		cmd.redir = append(cmd.redir, r)
		return r.op != "<<" && r.op != "<<-"
	}
	w, ok := s.word(depth)
	if !ok || s.at == from {
		return false
	}
	r.to = w
	if r.op == "<<" || r.op == "<<-" {
		if strings.ContainsRune(w.text, unknown) || namesEnv(s.in[from:s.at]) > 0 {
			return false
		}
		s.docs = append(s.docs, r)
	}
	cmd.redir = append(cmd.redir, r)
	return true
}

// readDocs reads the texts of the here-documents of the line that ended.
func (s *shell) readDocs() bool {
	for _, r := range s.docs {
		from := s.at
		for {
			if s.at >= len(s.in) {
				return false
			}
			start := s.at
			line := s.in[start:]
			if i := strings.IndexByte(line, '\n'); i >= 0 {
				line = line[:i]
				s.at++
			}
			s.at += len(line)
			if r.op == "<<-" {
				line = strings.TrimLeft(line, "\t")
			}
			if line == r.to.text {
				r.doc = s.in[from:start]
				break
			}
		}
		r.hasDoc = true
	}
	s.docs = nil
	return true
}

func (s *shell) next(op string) bool {
	if !strings.HasPrefix(s.in[s.at:], op) {
		return false
	}
	s.at += len(op)
	return true
}

// space skips the blanks between words, the ends of lines that a backslash
// joins, and a comment.
func (s *shell) space() bool {
	for s.at < len(s.in) {
		switch c := s.in[s.at]; {
		case c == ' ' || c == '\t':
			s.at++
		case strings.HasPrefix(s.in[s.at:], "\\\n"):
			s.at += 2
		case c == '#':
			for s.at < len(s.in) && s.in[s.at] != '\n' {
				s.at++
			}
		default:
			return true
		}
	}
	return true
}

// word reads a word.
func (s *shell) word(depth int) (word, bool) {
	var b strings.Builder
	w := word{}
	equals := false
	// part adds what is not known of the text from i on.
	part := func(i int) {
		if raw := s.in[i:s.at]; envParamRE.MatchString(raw) && namesEnv(raw) == 1 {
			b.WriteRune(envFile)
		} else {
			b.WriteRune(unknown)
			switch {
			case namesEnv(raw) == 0 || envIsSetRE.MatchString(raw) && namesEnv(raw) == 1:
			case strings.HasPrefix(raw, "${") && !strings.ContainsAny(raw, "`(") && !envGivesRE.MatchString(raw):
				w.derived = true
			default:
				w.hidden = true
			}
		}
	}
	for s.at < len(s.in) && strings.IndexByte(" \t\n;|&<>()", s.in[s.at]) < 0 {
		i := s.at
		switch c := s.in[i]; c {
		case '\'':
			w.quoted = true
			end := strings.IndexByte(s.in[i+1:], '\'')
			if end < 0 {
				return w, false
			}
			b.WriteString(s.in[i+1 : i+1+end])
			s.at += end + 2
		case '\\':
			w.quoted = true
			if s.at += 2; s.at > len(s.in) {
				return w, false
			}
			if s.in[i+1] != '\n' {
				b.WriteByte(s.in[i+1])
			}
		case '"':
			w.quoted = true
			for s.at++; ; {
				if s.at >= len(s.in) {
					return w, false
				}
				i := s.at
				c := s.in[i]
				if s.at++; c == '"' {
					break
				}
				switch {
				case c == '\\' && s.at < len(s.in) && s.in[s.at] == '\n':
					s.at++
				case c == '\\' && s.at < len(s.in) && strings.IndexByte("\"$`\\", s.in[s.at]) >= 0:
					b.WriteByte(s.in[s.at])
					s.at++
				case c == '$' || c == '`':
					if s.at = i; !s.expansion(depth, true) {
						return w, false
					}
					if s.at == i {
						b.WriteByte(c)
						s.at++
					} else {
						part(i)
					}
				default:
					b.WriteByte(c)
				}
			}
		case '$', '`':
			if c == '$' && i+1 < len(s.in) && s.in[i+1] == '"' {
				// It is translated.
				s.at++
				continue
			}
			if strings.HasPrefix(s.in[i:], "$'") {
				w.quoted = true
				if s.at++; !s.skipEscaped() {
					return w, false
				}
				if raw := s.in[i+2 : s.at-1]; strings.IndexByte(raw, '\\') < 0 {
					b.WriteString(raw)
				} else {
					w.escaped = true
					part(i)
				}
				continue
			}
			if !s.expansion(depth, false) {
				return w, false
			}
			if s.at == i {
				b.WriteByte(c)
				s.at++
			} else {
				part(i)
			}
		default:
			if c == ',' && s.power {
				// A list, of which each part is a line.
				return w, false
			}
			if c == '=' && !w.quoted && !equals {
				equals = true
				w.sets = assignRE.MatchString(b.String() + "=")
			}
			b.WriteByte(c)
			s.at++
		}
	}
	w.text = strings.ReplaceAll(b.String(), string(lineBreak), "\n")
	return w, true
}

// expansion skips a parameter or the output of a command. It skips nothing at
// a $ that starts none. quoted is set between double quotes.
func (s *shell) expansion(depth int, quoted bool) bool {
	if depth > maxShellDepth {
		return false
	}
	if s.in[s.at] == '`' {
		for s.at++; s.at < len(s.in); s.at++ {
			if s.in[s.at] == '\\' {
				s.at++
			} else if s.in[s.at] == '`' {
				s.at++
				return true
			}
		}
		return false
	}
	if s.at+1 >= len(s.in) {
		return true
	}
	isName := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	switch c := s.in[s.at+1]; {
	case c == '{' || c == '(':
		s.at++
		return s.skip(depth, quoted && c == '{')
	case c >= '0' && c <= '9' || strings.IndexByte("?$!#@*-", c) >= 0:
		s.at += 2
	case isName(c):
		for s.at++; s.at < len(s.in) && isName(s.in[s.at]); s.at++ {
		}
	}
	return true
}

// skip skips from an opening parenthesis or brace to the one that closes it.
// In a parameter between double quotes not every shell takes a single quote for
// one, so the parameter must not end between two of them.
func (s *shell) skip(depth int, quoted bool) bool {
	open := s.in[s.at]
	end := byte(')')
	if open == '{' {
		end = '}'
	}
	if depth > maxShellDepth {
		return false
	}
	for s.at++; s.at < len(s.in); {
		switch c := s.in[s.at]; c {
		case end:
			s.at++
			return true
		case '\\':
			s.at += 2
		case '\'':
			i := strings.IndexByte(s.in[s.at+1:], '\'')
			if i < 0 || quoted && strings.IndexByte(s.in[s.at+1:s.at+1+i], '}') >= 0 {
				return false
			}
			s.at += i + 2
		case '"':
			if !s.skipQuoted(depth + 1) {
				return false
			}
		case '$', '`':
			i := s.at
			if strings.HasPrefix(s.in[i:], "$'") {
				if s.at++; !s.skipEscaped() {
					return false
				}
				continue
			}
			if !s.expansion(depth+1, quoted) {
				return false
			}
			if s.at == i {
				s.at++
			}
		case '(':
			if open != '(' {
				s.at++
			} else if !s.skip(depth+1, false) {
				return false
			}
		case '#':
			if open == '(' && strings.IndexByte(" \t\n", s.in[s.at-1]) >= 0 {
				for s.at < len(s.in) && s.in[s.at] != '\n' {
					s.at++
				}
			} else {
				s.at++
			}
		default:
			s.at++
		}
	}
	return false
}

// skipEscaped skips a text between single quotes in which a backslash may
// stand before one.
func (s *shell) skipEscaped() bool {
	for s.at++; s.at < len(s.in); s.at++ {
		switch s.in[s.at] {
		case '\'':
			s.at++
			return true
		case '\\':
			s.at++
		}
	}
	return false
}

// skipQuoted skips a text between double quotes.
func (s *shell) skipQuoted(depth int) bool {
	for s.at++; s.at < len(s.in); {
		switch s.in[s.at] {
		case '"':
			s.at++
			return true
		case '\\':
			s.at += 2
		case '$', '`':
			i := s.at
			if !s.expansion(depth, true) {
				return false
			}
			if s.at == i {
				s.at++
			}
		default:
			s.at++
		}
	}
	return false
}

// writesOf adds the variables that statements set in the file of the
// variables. It is false when one of them names the file and what it does with
// it cannot be told.
func writesOf(list []pipeline, to *variables) bool {
	for _, pipe := range list {
		// from is the command whose output a row of tee passes on, and read
		// that it was looked at.
		from, read := 0, false
		for i, cmd := range pipe {
			if cmd.name() != "tee" {
				from, read = i, false
			}
			if cmd.is {
				if !writesOf(cmd.group, to) {
					return false
				}
			}
			sink, ok := cmd.sink()
			if !ok {
				return false
			}
			if !sink || read {
				continue
			}
			read = true
			if name := pipe[from].name(); name == "fi" || name == "done" || name == "esac" {
				// It writes what the commands before it wrote.
				return false
			}
			text, ok := pipe[from].writes()
			if !ok || !setBy(text, to) || len(to.names) > maxEnvWrites {
				return false
			}
		}
	}
	return true
}

// name is the name of a simple command.
func (c *command) name() string {
	if c.is || len(c.words) == 0 {
		return ""
	}
	return c.words[0].text
}

// readsOnly are the commands that look at a path they are given and write
// nothing.
var readsOnly = map[string]bool{
	":": true, "[": true, "[[": true, "test": true, "echo": true, "printf": true,
	"cat": true, "cut": true, "diff": true, "file": true, "grep": true, "head": true, "ls": true, "nl": true, "od": true, "sha256sum": true, "stat": true, "tail": true, "touch": true, "wc": true,
}

// sink reports whether the command sends what it writes to the file of the
// variables. ok is false when it names the file in another way.
func (c *command) sink() (sink, ok bool) {
	for i, w := range c.words {
		if w.hidden {
			return false, false
		}
		if namesEnv(w.text) == 0 && !w.derived {
			continue
		}
		switch {
		case w.sets && w.text == "GITHUB_ENV="+string(envFile):
			// It stays the one it is.
		case i > 0 && readsOnly[c.name()] && (c.name() != "printf" || !strings.HasPrefix(c.words[1].text, "-v")):
		case i > 0 && c.name() == "tee" && w.text == string(envFile):
			sink = true
		default:
			return false, false
		}
	}
	for _, r := range c.redir {
		switch {
		case r.to.hidden:
			return false, false
		case r.to.text == string(envFile) && r.stdout():
			sink = true
		case r.op == "<" || r.op == "<<<" && readsOnly[c.name()]:
			// It is read. The text of a <<< is the path itself.
		case namesEnv(r.to.text) > 0 || r.to.derived:
			return false, false
		}
		// What a text names is not looked at unless it is written to the file,
		// and one given to a program may be a program itself.
		if r.hasDoc && c.name() != "cat" && namesEnv(r.doc) > 0 {
			return false, false
		}
	}
	return sink, true
}

// stdout reports whether the redirection is of what a command writes to its
// output.
func (r *redirect) stdout() bool {
	return (r.fd == "" || r.fd == "1") && (r.op == ">" || r.op == ">>" || r.op == ">|") || r.op == "&>" || r.op == "&>>"
}

// silent reports whether a command writes nothing to its output.
func silent(name string, args []string) bool {
	switch name {
	case ":", "true", "[", "[[", "test", "shift", "for", "fi", "done":
		return true
	case "set", "export":
		// Without a value to set they list the ones there are.
		return len(args) > 0 && args[0] != "-p" && (len(args) > 1 || args[0] != "-o" && args[0] != "+o")
	}
	return false
}

// writes returns what the command writes to its output. What an argument
// makes of a time or a number is not known, as is what a parameter holds.
func (c *command) writes() (string, bool) {
	if c.is {
		if len(c.words) > 0 || c.power {
			return "", false
		}
		var out strings.Builder
		for _, pipe := range c.group {
			if len(pipe) != 1 {
				return "", false
			}
			cmd := pipe[0]
			text, ok := cmd.writes()
			if !ok {
				return "", false
			}
			// What a member sends elsewhere is not written by the group.
			if !cmd.elsewhere() {
				out.WriteString(text)
			}
		}
		return out.String(), true
	}
	words := c.words
	if c.power {
		return c.powerWrites()
	}
	for len(words) > 0 && words[0].sets {
		words = words[1:]
	}
	if len(words) == 0 {
		return "", true
	}
	args := make([]string, 0, len(words))
	for _, w := range words[1:] {
		if w.escaped {
			return "", false
		}
		args = append(args, w.text)
	}
	switch name := words[0].text; {
	case name == "echo":
		escapes := c.escapes
		for len(args) > 0 && (args[0] == "-e" || args[0] == "-E") {
			// The echo of a sh writes them, and still reads the rest.
			escapes = c.escapes || args[0] == "-e"
			args = args[1:]
		}
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return "", false
		}
		text, ok := strings.Join(args, " "), true
		if escapes {
			marks := numbers
			if c.escapes {
				marks = "c0"
			}
			text, ok = unescaped(text, marks, false)
		}
		return text + "\n", ok
	case name == "printf":
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			return "", false
		}
		text, ok := unescaped(args[0], numbers, true)
		if marks := strings.Count(text, string(unknown)) - strings.Count(args[0], string(unknown)); marks > 0 && len(args)-1 > marks {
			// The arguments that are left go through the format again, which may
			// then start on a line of its own.
			text += text
		}
		return text, ok
	case name == "cat" && len(args) == 0:
		text, has := "", false
		for _, r := range c.redir {
			if r.op == "<<<" {
				text, has = r.to.text+"\n", !r.to.escaped
			} else if r.hasDoc {
				text, has = r.text()
				if !has {
					return "", false
				}
			}
		}
		return text, has
	case silent(name, args):
		return "", true
	}
	return "", false
}

// powerWrites returns what a command of PowerShell writes: a text that stands
// alone, or each argument of an echo on a line of its own.
func (c *command) powerWrites() (string, bool) {
	words := c.words
	if len(words) > 0 && !words[0].quoted {
		if name := strings.ToLower(words[0].text); name != "echo" && name != "write-output" {
			return "", false
		}
		words = words[1:]
	} else if len(words) > 1 {
		return "", false
	}
	var b strings.Builder
	for _, w := range words {
		if strings.HasPrefix(w.text, "-") && !w.quoted {
			return "", false
		}
		b.WriteString(w.text + "\n")
	}
	return b.String(), len(words) > 0
}

// elsewhere reports whether a redirection takes away what the command writes
// to its output.
func (c *command) elsewhere() bool {
	for _, r := range c.redir {
		if r.stdout() || r.op == ">&" && (r.fd == "" || r.fd == "1") && r.to.text != "1" {
			return true
		}
	}
	return false
}

// text returns the text of a here-document, with what is not known of it
// filled in. Only its lines are of use: what starts on one and ends on another
// is not read.
func (r *redirect) text() (string, bool) {
	lines := strings.SplitAfter(r.doc, "\n")
	for i, line := range lines {
		if r.op == "<<-" {
			line = strings.TrimLeft(line, "\t")
		}
		if !r.to.quoted {
			if strings.HasSuffix(line, "\\\n") {
				return "", false
			}
			var b strings.Builder
			s := &shell{in: strings.TrimSuffix(line, "\n")}
			for s.at < len(s.in) {
				at := s.at
				switch c := s.in[at]; {
				case c == '\\' && at+1 < len(s.in) && strings.IndexByte("$`\\", s.in[at+1]) >= 0:
					b.WriteByte(s.in[at+1])
					s.at += 2
				case c == '$' || c == '`':
					if !s.expansion(0, true) {
						return "", false
					}
					if s.at > at {
						if namesEnv(s.in[at:s.at]) > 0 {
							return "", false
						}
						b.WriteRune(unknown)
						continue
					}
					fallthrough
				default:
					b.WriteByte(c)
					s.at++
				}
			}
			line = b.String() + line[len(s.in):]
		}
		lines[i] = line
	}
	return strings.Join(lines, ""), true
}

// numbers are the letters that start the number of a character behind a
// backslash, or end the text there, in a format and for an echo that is told
// to read them. The echo of a sh knows two of them.
const numbers = "0123456789cxuUN"

// unescaped returns what is written of a text whose backslashes the command
// reads. A format has its own marks for the arguments.
// numbers are the letters behind a backslash that start the number of a
// character, or end the text.
func unescaped(text, numbers string, format bool) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\' && i+1 == len(text):
			// Nothing stands behind it.
			b.WriteByte(c)
		case c == '\\':
			next := text[i+1]
			switch {
			case format && next == '%':
				b.WriteByte(c)
				continue
			case strings.HasPrefix(text[i+1:], string(unknown)), strings.IndexByte(numbers, next) >= 0:
				// The number of a character, or what is not known.
				return "", false
			case next == 'n':
				b.WriteByte('\n')
			case next == '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte(c)
				b.WriteByte(next)
			}
			i++
		case c == '%' && format:
			verb := verbRE.FindString(text[i:])
			switch {
			case verb == "", strings.HasSuffix(verb, "b"):
				return "", false
			case verb == "%%":
				b.WriteByte('%')
			default:
				b.WriteRune(unknown)
			}
			i += len(verb) - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), true
}

// setBy adds the variables that the lines of a text set in the file they are
// written to.
func setBy(text string, to *variables) bool {
	if text == "" {
		return true
	}
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] != "" {
		// The next one that writes goes on with the line.
		return false
	}
	for _, line := range lines[:len(lines)-1] {
		if line == "" {
			continue
		}
		m := setsRE.FindStringSubmatch(line)
		if m == nil {
			to.broken = !strings.ContainsAny(line, "=<"+string(unknown)+string(envFile))
			return false
		}
		to.names = append(to.names, m[1])
	}
	return true
}
