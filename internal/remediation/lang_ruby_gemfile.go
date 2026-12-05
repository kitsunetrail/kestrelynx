package remediation

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Bounds on what is read of a Gemfile and the files it includes.
const (
	maxGemfileFiles    = 32
	maxGemfileDepth    = 8
	maxGemfileFileSize = 1 << 20
	// maxCooldownDays is the largest cooldown the plan honours.
	maxCooldownDays = 365
)

var (
	// gemfileSourceRE is the one form of the first statement that carries a
	// cooldown.
	gemfileSourceRE = regexp.MustCompile(`^source (?:"https://rubygems\.org"|'https://rubygems\.org'), cooldown: ([0-9]+)[ \t]*(?:#.*)?$`)

	cooldownWordRE = regexp.MustCompile(`(?i)cooldown`)
	lockfileWordRE = regexp.MustCompile(`(?i)\blockfile\b`)
)

// gemfileEvalTargets lists the files a Gemfile includes by eval_gemfile with a
// plain string, in order of appearance.
//
// The raw text is searched for the word eval_gemfile (with a word boundary on
// both sides, after "self." or any other receiver or none), wherever it is:
// what a comment or a string holds counts as a call too, which at worst makes
// the plan read a file the Gemfile does not include. After the word, white
// space, line breaks, comments to the end of a line and one "(" are skipped;
// what follows is followed when it is a string literal with no escape and no
// interpolation that stands alone as the argument. A call whose first argument
// is anything else (a variable, a method call, an interpolated string, a
// literal that goes on in an expression such as "a" + "b") is not followed:
// what such an include holds is not read, which is a limit of reading a
// Gemfile as text.
func gemfileEvalTargets(text string) []string {
	const word = "eval_gemfile"
	var out []string
	for i := 0; ; {
		k := strings.Index(text[i:], word)
		if k < 0 {
			break
		}
		start := i + k
		end := start + len(word)
		i = end
		if (start > 0 && rubyIdentChar(text[start-1])) || (end < len(text) && (rubyIdentChar(text[end]) || text[end] == '?' || text[end] == '!')) {
			continue
		}
		if target, after, ok := evalArgument(text, end); ok {
			out = append(out, target)
			i = after
		}
	}
	return out
}

func rubyIdentChar(c byte) bool {
	return c == '_' || isLetter(c) || (c >= '0' && c <= '9')
}

// evalArgument reads, after the name of a call that ends at i, an optional
// parenthesis and a string literal that is plain and stands alone as the
// argument, skipping white space, line breaks and comments before each. It
// returns the string and where the literal ends.
func evalArgument(text string, i int) (target string, end int, ok bool) {
	n := len(text)
	skip := func() {
		for i < n {
			switch {
			case text[i] == ' ' || text[i] == '\t' || text[i] == '\n' || text[i] == '\r':
				i++
			case text[i] == '#':
				for i < n && text[i] != '\n' {
					i++
				}
			default:
				return
			}
		}
	}
	skip()
	if i < n && text[i] == '(' {
		i++
		skip()
	}
	if i >= n || (text[i] != '\'' && text[i] != '"') {
		return "", 0, false
	}
	q := text[i]
	j := i + 1
	for j < n && text[j] != q {
		switch {
		case text[j] == '\\' || text[j] == '\n' || text[j] == 0:
			return "", 0, false
		case q == '"' && text[j] == '#' && j+1 < n && (text[j+1] == '{' || text[j+1] == '$' || text[j+1] == '@'):
			return "", 0, false
		}
		j++
	}
	if j >= n || j == i+1 {
		return "", 0, false
	}
	target, end = text[i+1:j], j+1
	// The literal has to be the whole argument.
	k := end
	for k < n && (text[k] == ' ' || text[k] == '\t') {
		k++
	}
	if k < n && strings.IndexByte("+-*/%.[<>=&|?:'\"\\", text[k]) >= 0 {
		return "", 0, false
	}
	return target, end, true
}

// resolveGemfileTarget finds the repository path of a file an eval_gemfile
// call names, relative to the directory of the file that calls it. A path
// that leaves the repository (absolute, or climbing out of it) is refused.
func resolveGemfileTarget(caller, target string) (string, error) {
	if target == "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "~") || strings.ContainsAny(target, "\x00\\") {
		return "", unsupported(ReasonUnsupportedSource, "%s includes %q, which is not a path inside the repository", caller, clip(target, 60))
	}
	p := path.Join(path.Dir(caller), target)
	if p == ".." || strings.HasPrefix(p, "../") || p == "." {
		return "", unsupported(ReasonUnsupportedSource, "%s includes %q, which is outside the repository", caller, clip(target, 60))
	}
	return p, nil
}

// gemfileText is a file the plan read.
type gemfileText struct {
	Path string
	Text string
}

// gemfileScan is what the plan learns from the Gemfile and the files it
// includes.
type gemfileScan struct {
	Files []gemfileText // in the order they were read
	// Absent lists the targets of eval_gemfile that do not exist.
	Absent []string
	// Dirs lists, sorted, the directories the included files were looked
	// up in, so that a file added to one later is noticed.
	Dirs []string
	// CooldownPresent says the files mention cooldown (in the one form that
	// is read); Cooldown is its days, 0 for none.
	CooldownPresent bool
	Cooldown        int
}

// gemfileReadFunc reads a repository file: its bytes, whether it exists, and
// an error when it cannot be read.
type gemfileReadFunc func(path string) (data []byte, found bool, err error)

// scanGemfiles reads the Gemfile of the directory dir ("." for the root) and
// the other files in it named in names (files whose names start with Gemfile,
// Gemfile.lock excluded), then follows the eval_gemfile includes with a
// constant string (see gemfileEvalTargets) to a bounded depth and number of
// files. Texts are read through read; nothing else is touched.
//
// It then settles two things about what the files say. The word lockfile in
// any of them is refused, as a Gemfile can name another lockfile with it.
// Cooldown is read from one form only: the word appears once in all the
// files, in the first statement of the Gemfile, written exactly as
//
//	source "https://rubygems.org", cooldown: <days>
//
// (either quote, a trailing comment allowed). Days is 0, which asks for no
// cooldown, or 1 to 365. Any other appearance of the word is refused.
func scanGemfiles(dir string, names []string, read gemfileReadFunc) (*gemfileScan, error) {
	root := pathIn(dir, "Gemfile")
	sc := &gemfileScan{}
	haveRoot := false
	for _, n := range names {
		if n == "Gemfile" {
			haveRoot = true
		}
	}
	if !haveRoot {
		return nil, unsupported(ReasonDependencyFilesNotFound, "%s was not found", root)
	}
	type item struct {
		path  string
		depth int
		// listed marks a file the directory listing showed, which has to be
		// there to read; an include's target may be absent.
		listed bool
	}
	sorted := append([]string{}, names...)
	sort.Strings(sorted)
	var queue []item
	for _, n := range sorted {
		if !strings.HasPrefix(n, "Gemfile") || n == "Gemfile.lock" || strings.Contains(n, "/") {
			continue
		}
		queue = append(queue, item{pathIn(dir, n), 0, true})
	}
	// Every distinct path counts when it is queued, one that turns out to be
	// absent as much as one that is read, so the limit bounds the reads and
	// the lookups of directories that follow.
	queued := map[string]bool{}
	var distinct []item
	for _, it := range queue {
		if !queued[it.path] {
			queued[it.path] = true
			distinct = append(distinct, it)
		}
	}
	queue = distinct
	if len(queue) > maxGemfileFiles {
		return nil, unsupported(ReasonUnsupportedSource, "%s and the files it includes come to more than %d files", root, maxGemfileFiles)
	}
	dirs := map[string]bool{}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		data, found, err := read(it.path)
		if err != nil {
			return nil, err
		}
		if !found && it.listed {
			return nil, unsupported(ReasonDependencyFileUnusable, "%s is in the directory listing but could not be read", it.path)
		}
		if !found {
			sc.Absent = append(sc.Absent, it.path)
			continue
		}
		if len(data) > maxGemfileFileSize {
			return nil, unsupported(ReasonFileTooLarge, "%s is %d bytes, over the limit of %d", it.path, len(data), maxGemfileFileSize)
		}
		text := string(data)
		sc.Files = append(sc.Files, gemfileText{Path: it.path, Text: text})
		for _, target := range gemfileEvalTargets(text) {
			if it.depth+1 > maxGemfileDepth {
				return nil, unsupported(ReasonUnsupportedSource, "%s includes files more than %d levels deep", root, maxGemfileDepth)
			}
			p, err := resolveGemfileTarget(it.path, target)
			if err != nil {
				return nil, err
			}
			dirs[path.Dir(p)] = true
			if queued[p] {
				continue
			}
			if len(queued) >= maxGemfileFiles {
				return nil, unsupported(ReasonUnsupportedSource, "%s and the files it includes come to more than %d files", root, maxGemfileFiles)
			}
			queued[p] = true
			queue = append(queue, item{p, it.depth + 1, false})
		}
	}
	for d := range dirs {
		sc.Dirs = append(sc.Dirs, d)
	}
	sort.Strings(sc.Dirs)

	count := 0
	for _, f := range sc.Files {
		if lockfileWordRE.MatchString(f.Text) {
			return nil, unsupported(ReasonUnsupportedSource, "%s mentions lockfile, which can make Bundler use another lockfile", f.Path)
		}
		count += len(cooldownWordRE.FindAllStringIndex(f.Text, -1))
	}
	if count == 0 {
		return sc, nil
	}
	sc.CooldownPresent = true
	if count > 1 {
		return nil, unsupported(ReasonUnsupportedSource, "the Gemfile files mention cooldown %d times; only one in the first line of the Gemfile, as source \"https://rubygems.org\", cooldown: <days>, is read", count)
	}
	for _, f := range sc.Files {
		if f.Path != root {
			continue
		}
		line, next, ok := gemfileFirstStatement(f.Text)
		if !ok {
			break
		}
		m := gemfileSourceRE.FindStringSubmatch(line)
		// The statement has to end with its line: the one after it must not
		// carry it on.
		if m == nil || gemfileContinues(next) {
			break
		}
		days, err := strconv.Atoi(m[1])
		if err != nil || len(m[1]) > 4 || (len(m[1]) > 1 && m[1][0] == '0') || days > maxCooldownDays {
			return nil, unsupported(ReasonUnsupportedSource, "%s sets cooldown to %q; 0, or 1 to %d days, is read", root, clip(m[1], 12), maxCooldownDays)
		}
		sc.Cooldown = days
		return sc, nil
	}
	return nil, unsupported(ReasonUnsupportedSource, "the Gemfile files mention cooldown other than as the first line of %s, source \"https://rubygems.org\", cooldown: <days>", root)
}

// gemfileFirstStatement is the first line of a Gemfile that is not blank and
// not a comment (a magic comment such as frozen_string_literal included), and
// the first line after it that is not blank and not a comment either ("" when
// there is none).
func gemfileFirstStatement(text string) (line, next string, ok bool) {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimRight(l, "\r")
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if !ok {
			line, ok = l, true
			continue
		}
		return line, l, true
	}
	return line, "", ok
}

// gemfileContinues reports whether a line, which follows a complete-looking
// statement, may carry the statement on: a line that starts with a "." or
// "&." (a method call on the value before it, as in "1" then ".next") or with
// an operator or a closing or separating character. Reading a statement as
// ended where its line ends would then give a value other than the one Ruby
// computes.
func gemfileContinues(next string) bool {
	t := strings.TrimLeft(next, " \t")
	return t != "" && strings.IndexByte(".&+-*/%|^<>=?:,)]}\\~!", t[0]) >= 0
}

// checkCooldownBundler refuses a cooldown the lockfile's Bundler would not
// read: one older than the Bundler that introduced it cannot evaluate such a
// Gemfile.
func (s *gemfileScan) checkCooldownBundler(l *bundlerLock) error {
	if s.CooldownPresent && !l.bundlerCooldownCapable() {
		return unsupported(ReasonUnsupportedSource, "the Gemfile sets cooldown, which Bundler %s, the version in BUNDLED WITH, does not read (it came with %s)", l.BundledWith, cooldownBundlerVersion)
	}
	return nil
}
