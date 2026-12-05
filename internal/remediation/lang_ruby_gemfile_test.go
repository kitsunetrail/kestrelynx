package remediation

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// memFiles is a repository of files by path.
type memFiles map[string]string

func (m memFiles) read(p string) ([]byte, bool, error) {
	s, ok := m[p]
	return []byte(s), ok, nil
}

func scanMem(t *testing.T, dir string, files memFiles) (*gemfileScan, error) {
	t.Helper()
	var names []string
	for p := range files {
		if d, base := filepath.ToSlash(filepath.Dir(p)), filepath.Base(p); d == dir {
			names = append(names, base)
		}
	}
	sort.Strings(names)
	return scanGemfiles(dir, names, files.read)
}

func TestGemfileEvalTargets(t *testing.T) {
	text := `source "https://rubygems.org"
eval_gemfile "a"
eval_gemfile 'b'  # comment
eval_gemfile("c")
eval_gemfile('d') if File.exist?('d')
  eval_gemfile "./e/Gemfile"
eval_gemfile "f" unless ENV['X']
eval_gemfile File.expand_path("g", __dir__)
eval_gemfile file
eval_gemfile "h#{x}"
eval_gemfile "i\n"
eval_gemfile "j'
eval_gemfile 'k"
send(:eval_gemfile, "l")
# eval_gemfile "m"
if x then eval_gemfile "n" end
Dir["Gemfile.local*"].each { |f| eval_gemfile f }
eval_gemfile "o" + "p"
eval_gemfile ""
eval_gemfile "q"` + "\r\n"
	got := gemfileEvalTargets(text)
	want := []string{"a", "b", "c", "d", "./e/Gemfile", "f", "m", "n", "q"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("targets = %q, want %q", got, want)
	}
}

// The word eval_gemfile is looked for in the raw text, wherever it is; what
// follows it is followed when it is a plain string, whatever comes between.
func TestGemfileEvalTargetsAsTokens(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"self receiver":           {"self.eval_gemfile(\"deps.rb\")\n", []string{"deps.rb"}},
		"self receiver bare":      {"self.eval_gemfile 'deps.rb'\n", []string{"deps.rb"}},
		"self with spaces":        {"self . eval_gemfile 'deps.rb'\n", []string{"deps.rb"}},
		"multi-line parens":       {"eval_gemfile(\n  \"deps.rb\"\n)\n", []string{"deps.rb"}},
		"line breaks apart":       {"eval_gemfile  (\n\n 'deps.rb' )\n", []string{"deps.rb"}},
		"a comment in parens":     {"eval_gemfile( # the shared file\n  \"deps.rb\")\n", []string{"deps.rb"}},
		"comments between":        {"eval_gemfile # a\n# b\n  'deps.rb'\n", []string{"deps.rb"}},
		"after a shift":           {"mask = 1<<SHIFT\neval_gemfile \"deps.rb\"\n", []string{"deps.rb"}},
		"after a shift of a name": {"x = 1 <<FLAG\ngem 'a'\neval_gemfile 'deps.rb'\n", []string{"deps.rb"}},
		"after a semicolon":       {"x = 1; eval_gemfile 'deps.rb'\n", []string{"deps.rb"}},
		"in a block":              {"group :dev do\n  eval_gemfile 'dev.rb'\nend\n", []string{"dev.rb"}},
		"in a then":               {"if x then eval_gemfile 'n.rb' end\n", []string{"n.rb"}},
		// What a comment or a string holds counts as a call: reading a file
		// that is not included only adds to what is checked.
		"in a comment":               {"# eval_gemfile 'deps.rb'\n", []string{"deps.rb"}},
		"in a string":                {"puts \"see eval_gemfile 'deps.rb' too\"\n", []string{"deps.rb"}},
		"another receiver":           {"Bundler.eval_gemfile 'deps.rb'\n", []string{"deps.rb"}},
		"a symbol":                   {"send :eval_gemfile, 'deps.rb'\n", nil},
		"a longer name":              {"my_eval_gemfile 'deps.rb'\neval_gemfile_all 'deps.rb'\n", nil},
		"a variable":                 {"eval_gemfile path\neval_gemfile(File.join(dir, 'x'))\n", nil},
		"interpolated":               {"eval_gemfile \"#{dir}/x\"\n", nil},
		"escaped":                    {"eval_gemfile 'a\\\\b'\n", nil},
		"a literal in an expression": {"eval_gemfile 'a' + 'b'\neval_gemfile 'c'.dup\n", nil},
		"an empty string":            {"eval_gemfile ''\n", nil},
	} {
		if got := gemfileEvalTargets(c.text); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: targets = %q, want %q", name, got, c.want)
		}
	}
}

func TestResolveGemfileTarget(t *testing.T) {
	for _, c := range []struct{ caller, target, want string }{
		{"Gemfile", "./Gemfile.modules", "Gemfile.modules"},
		{"Gemfile", "UserGemfile", "UserGemfile"},
		{"app/Gemfile", "../Gemfile.shared", "Gemfile.shared"},
		{"app/Gemfile", "sub/../x/Gemfile", "app/x/Gemfile"},
		{"a/b/Gemfile", "../../c", "c"},
	} {
		got, err := resolveGemfileTarget(c.caller, c.target)
		if err != nil || got != c.want {
			t.Errorf("%s + %s = %q, %v; want %q", c.caller, c.target, got, err, c.want)
		}
	}
	for _, c := range []struct{ caller, target string }{
		{"Gemfile", "../x"},
		{"Gemfile", "../../x"},
		{"app/Gemfile", "../../x"},
		{"Gemfile", "/etc/passwd"},
		{"Gemfile", "~/Gemfile"},
		{"Gemfile", ".."},
		{"Gemfile", "."},
		{"Gemfile", "a\\b"},
		{"Gemfile", ""},
		{"a/Gemfile", "../.."},
	} {
		if got, err := resolveGemfileTarget(c.caller, c.target); err == nil {
			t.Errorf("%s + %q = %q, want a refusal", c.caller, c.target, got)
		} else if unsupportedReason(err) != ReasonUnsupportedSource {
			t.Errorf("%s + %q: %v", c.caller, c.target, err)
		}
	}
}

func TestScanGemfilesCooldown(t *testing.T) {
	ok := func(first string) string { return first + "\n\ngem 'rack'\n" }
	for name, c := range map[string]struct {
		text string
		days int
	}{
		"no cooldown":       {"source 'https://rubygems.org'\ngem 'rack'\n", 0},
		"double quotes":     {ok(`source "https://rubygems.org", cooldown: 7`), 7},
		"single quotes":     {ok(`source 'https://rubygems.org', cooldown: 3`), 3},
		"comment":           {ok(`source "https://rubygems.org", cooldown: 14 # a week or two`), 14},
		"after comments":    {"# frozen_string_literal: true\n\n# a comment\n" + ok(`source "https://rubygems.org", cooldown: 5`), 5},
		"zero":              {ok(`source "https://rubygems.org", cooldown: 0`), 0},
		"upper limit":       {ok(`source "https://rubygems.org", cooldown: 365`), 365},
		"CRLF":              {"source \"https://rubygems.org\", cooldown: 7\r\ngem 'x'\r\n", 7},
		"trailing spaces":   {ok("source \"https://rubygems.org\", cooldown: 7  "), 7},
		"a plain next line": {"source 'https://rubygems.org', cooldown: 4\n\n# c\ngem 'x'\n", 4},
		"nothing after":     {"source 'https://rubygems.org', cooldown: 4", 4},
		"magic then source": {"# -*- mode: ruby -*-\n# frozen_string_literal: true\nsource 'https://rubygems.org', cooldown: 2\n", 2},
	} {
		sc, err := scanMem(t, ".", memFiles{"Gemfile": c.text})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if sc.Cooldown != c.days || sc.CooldownPresent != (strings.Contains(c.text, "cooldown")) {
			t.Errorf("%s: cooldown %d present %v", name, sc.Cooldown, sc.CooldownPresent)
		}
	}
	for name, text := range map[string]string{
		"not the first statement":        "ruby '3.4.0'\nsource \"https://rubygems.org\", cooldown: 7\n",
		"indented":                       " source \"https://rubygems.org\", cooldown: 7\n",
		"inside a block":                 "source 'https://rubygems.org'\ngroup :x do\n  gem 'a', cooldown: 7\nend\n",
		"another line":                   "source 'https://rubygems.org'\nsource 'https://rubygems.org', cooldown: 7\n",
		"twice":                          "source 'https://rubygems.org', cooldown: 7\nsource 'https://rubygems.org', cooldown: 7\n",
		"comment too":                    "source 'https://rubygems.org', cooldown: 7 # no cooldown for gems\n",
		"variable":                       "source 'https://rubygems.org', cooldown: days\n",
		"environment":                    "source 'https://rubygems.org', cooldown: ENV['DAYS'].to_i\n",
		"conditional":                    "source 'https://rubygems.org', cooldown: 7 if ENV['CI']\n",
		"interpolated":                   "source \"https://rubygems.org\", cooldown: \"#{x}\"\n",
		"a variable assignment":          "cooldown = 7\nsource 'https://rubygems.org', cooldown: cooldown\n",
		"another host":                   "source 'https://gems.example.com', cooldown: 7\n",
		"parentheses":                    "source('https://rubygems.org', cooldown: 7)\n",
		"no space":                       "source 'https://rubygems.org',cooldown: 7\n",
		"symbol rocket":                  "source 'https://rubygems.org', :cooldown => 7\n",
		"above the limit":                "source 'https://rubygems.org', cooldown: 366\n",
		"a method call on the next line": "source 'https://rubygems.org', cooldown: 1\n.next\n",
		"a safe call on the next line":   "source 'https://rubygems.org', cooldown: 1\n&.next\n",
		"a call after a comment line":    "source 'https://rubygems.org', cooldown: 1 # days\n# more\n\n  .next\n",
		"an operator on the next line":   "source 'https://rubygems.org', cooldown: 1\n+ 1\n",
		"a separator on the next line":   "source 'https://rubygems.org', cooldown: 1\n, 2\n",
		"far above the limit":            "source 'https://rubygems.org', cooldown: 99999999999999999999\n",
		"leading zero":                   "source 'https://rubygems.org', cooldown: 007\n",
		"leading zero single":            "source 'https://rubygems.org', cooldown: 07\n",
		"negative":                       "source 'https://rubygems.org', cooldown: -1\n",
		"float":                          "source 'https://rubygems.org', cooldown: 7.5\n",
		"underscore":                     "source 'https://rubygems.org', cooldown: 1_0\n",
		"mixed quotes":                   "source \"https://rubygems.org', cooldown: 7\n",
		"continued":                      "source 'https://rubygems.org', cooldown: 7 \\\n  .to_i\n",
		"block comment first":            "=begin\nx\n=end\nsource 'https://rubygems.org', cooldown: 7\n",
		"only in a comment":              "# set a cooldown here\nsource 'https://rubygems.org'\n",
		"uppercase in a name":            "source 'https://rubygems.org'\nCOOLDOWN = 7\n",
		"inside an identifier":           "source 'https://rubygems.org'\ncooldown_days = 7\n",
		"in a string":                    "source 'https://rubygems.org'\nputs 'cooldown'\n",
		"env style":                      "source 'https://rubygems.org'\nENV['BUNDLE_COOLDOWN'] = '7'\n",
		"only blank lines":               "\n\n\n",
	} {
		sc, err := scanMem(t, ".", memFiles{"Gemfile": text})
		if name == "only blank lines" {
			if err != nil || sc.CooldownPresent {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted with cooldown %d", name, sc.Cooldown)
		} else if unsupportedReason(err) != ReasonUnsupportedSource {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestScanGemfilesLockfileWord(t *testing.T) {
	for name, files := range map[string]memFiles{
		"in the Gemfile":     {"Gemfile": "source 'https://rubygems.org'\nlockfile 'other.lock'\n"},
		"in a comment":       {"Gemfile": "source 'https://rubygems.org'\n# keep the lockfile in sync\n"},
		"in an included one": {"Gemfile": "eval_gemfile 'x/inc'\n", "x/inc": "lockfile 'y'\n"},
		"in Gemfile.local":   {"Gemfile": "source 'https://rubygems.org'\n", "Gemfile.local": "lockfile 'y'\n"},
		"uppercase":          {"Gemfile": "Lockfile 'y'\n"},
	} {
		if _, err := scanMem(t, ".", files); err == nil || unsupportedReason(err) != ReasonUnsupportedSource || !strings.Contains(err.Error(), "lockfile") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Gemfile.lock and similar words are not it.
	if _, err := scanMem(t, ".", memFiles{"Gemfile": "# see Gemfile.lock\nsource 'https://rubygems.org'\ngem 'lockfile_tools'\ngem 'x' # relockfiles\n"}); err != nil {
		t.Errorf("Gemfile.lock and gem names: %v", err)
	}
}

func TestScanGemfilesFiles(t *testing.T) {
	// Other files named Gemfile*, Gemfile.lock left out, includes followed
	// relative to the file that includes them.
	files := memFiles{
		"app/Gemfile":           "source 'https://rubygems.org', cooldown: 2\neval_gemfile 'mods/Gemfile.mods'\neval_gemfile \"../shared/Gemfile.base\"\n",
		"app/Gemfile.local":     "eval_gemfile 'extra'\n",
		"app/Gemfile.lock":      "lockfile cooldown\n",
		"app/mods/Gemfile.mods": "eval_gemfile '../deep/x' # again\n",
		"app/deep/x":            "gem 'x'\n",
		"app/extra":             "gem 'y'\n",
		"shared/Gemfile.base":   "gem 'z'\n",
		"app/Gemfile.txt/x":     "cooldown\n",
		"other/Gemfile":         "cooldown 5\n",
	}
	sc, err := scanMem(t, "app", files)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range sc.Files {
		paths = append(paths, f.Path)
	}
	want := []string{"app/Gemfile", "app/Gemfile.local", "app/mods/Gemfile.mods", "shared/Gemfile.base", "app/extra", "app/deep/x"}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("read %q, want %q", paths, want)
	}
	if sc.Cooldown != 2 || !sc.CooldownPresent {
		t.Errorf("cooldown %d", sc.Cooldown)
	}
	wantDirs := []string{"app", "app/deep", "app/mods", "shared"}
	if !reflect.DeepEqual(sc.Dirs, wantDirs) {
		t.Errorf("dirs = %q, want %q", sc.Dirs, wantDirs)
	}
	// A target that does not exist is noted, not an error.
	sc, err = scanMem(t, ".", memFiles{"Gemfile": "eval_gemfile 'gone'\ngem 'x'\n"})
	if err != nil || !reflect.DeepEqual(sc.Absent, []string{"gone"}) || sc.CooldownPresent {
		t.Errorf("absent: %+v %v", sc, err)
	}
	// An include of itself or in a cycle is read once.
	sc, err = scanMem(t, ".", memFiles{"Gemfile": "eval_gemfile 'Gemfile'\neval_gemfile 'a'\n", "a": "eval_gemfile 'Gemfile'\neval_gemfile 'a'\n"})
	if err != nil || len(sc.Files) != 2 {
		t.Errorf("cycle: %+v %v", sc, err)
	}
	// The Gemfile is required.
	if _, err := scanGemfiles(".", []string{"Gemfile.local"}, files.read); unsupportedReason(err) != ReasonDependencyFilesNotFound {
		t.Errorf("no Gemfile: %v", err)
	}
	// Cooldown in an included file is not the first statement of the Gemfile.
	if _, err := scanMem(t, ".", memFiles{"Gemfile": "source 'https://rubygems.org'\neval_gemfile 'x'\n", "x": "source 'https://rubygems.org', cooldown: 7\n"}); unsupportedReason(err) != ReasonUnsupportedSource {
		t.Errorf("cooldown in an include: %v", err)
	}
	// A read error is passed on as it is.
	if _, err := scanGemfiles(".", []string{"Gemfile"}, func(string) ([]byte, bool, error) { return nil, false, os.ErrPermission }); err != os.ErrPermission {
		t.Errorf("read error: %v", err)
	}
}

func TestScanGemfilesBounds(t *testing.T) {
	// A chain of includes: depth.
	chain := func(n int) memFiles {
		f := memFiles{"Gemfile": "eval_gemfile 'g1'\n"}
		for i := 1; i <= n; i++ {
			next := "gem 'x'\n"
			if i < n {
				next = "eval_gemfile 'g" + itoa(i+1) + "'\n"
			}
			f["g"+itoa(i)] = next
		}
		return f
	}
	if _, err := scanMem(t, ".", chain(maxGemfileDepth)); err != nil {
		t.Errorf("at the depth limit: %v", err)
	}
	if _, err := scanMem(t, ".", chain(maxGemfileDepth+1)); err == nil || !strings.Contains(err.Error(), "levels deep") {
		t.Errorf("over the depth limit: %v", err)
	}
	// Many files: count.
	wide := func(n int) memFiles {
		f := memFiles{}
		root := ""
		for i := 1; i < n; i++ {
			root += "eval_gemfile 'w" + itoa(i) + "'\n"
			f["w"+itoa(i)] = "gem 'x'\n"
		}
		f["Gemfile"] = root
		return f
	}
	if _, err := scanMem(t, ".", wide(maxGemfileFiles)); err != nil {
		t.Errorf("at the file limit: %v", err)
	}
	if _, err := scanMem(t, ".", wide(maxGemfileFiles+1)); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("over the file limit: %v", err)
	}
	// Outside the repository.
	for _, target := range []string{"../x", "/etc/x", "../../Gemfile"} {
		if _, err := scanMem(t, ".", memFiles{"Gemfile": "eval_gemfile '" + target + "'\n"}); unsupportedReason(err) != ReasonUnsupportedSource {
			t.Errorf("%s: %v", target, err)
		}
	}
	if _, err := scanMem(t, "app", memFiles{"app/Gemfile": "eval_gemfile '../../x'\n"}); unsupportedReason(err) != ReasonUnsupportedSource {
		t.Errorf("climbing out from a directory: %v", err)
	}
	// A file over the size limit.
	if _, err := scanMem(t, ".", memFiles{"Gemfile": strings.Repeat("#", maxGemfileFileSize+1)}); unsupportedReason(err) != ReasonFileTooLarge {
		t.Errorf("a large file: %v", err)
	}
}

func TestCooldownNeedsABundlerThatReadsIt(t *testing.T) {
	sc, err := scanMem(t, ".", memFiles{"Gemfile": "source 'https://rubygems.org', cooldown: 7\n"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(bundled string) *bundlerLock {
		return mustParseLock(t, strings.Replace(miniLock, "  2.6.9\n", "  "+bundled+"\n", 1))
	}
	for bw, ok := range map[string]bool{"2.6.9": false, "4.0.12": false, "4.0.13": true, "4.0.14": true, "4.1.1": true, "5.0.0": true} {
		if err := sc.checkCooldownBundler(mk(bw)); (err == nil) != ok {
			t.Errorf("BUNDLED WITH %s: %v", bw, err)
		} else if err != nil && unsupportedReason(err) != ReasonUnsupportedSource {
			t.Errorf("%s: %v", bw, err)
		}
	}
	// A zero is a cooldown setting too.
	sc0, _ := scanMem(t, ".", memFiles{"Gemfile": "source 'https://rubygems.org', cooldown: 0\n"})
	if sc0.checkCooldownBundler(mk("2.6.9")) == nil {
		t.Error("cooldown: 0 with an old Bundler")
	}
	// Without cooldown any Bundler will do.
	scNone, _ := scanMem(t, ".", memFiles{"Gemfile": "source 'https://rubygems.org'\n"})
	if err := scNone.checkCooldownBundler(mk("2.6.9")); err != nil {
		t.Errorf("no cooldown: %v", err)
	}
}

// The Gemfiles of the eleven public applications (testdata/bundler).
func TestScanGemfilesRealFiles(t *testing.T) {
	for app, want := range map[string]struct {
		days  int
		files []string
		dirs  []string
	}{
		"chatwoot":    {},
		"docuseal":    {},
		"errbit":      {files: []string{"Gemfile", "UserGemfile"}, dirs: []string{"."}},
		"huginn":      {days: 3},
		"loomio":      {},
		"manyfold":    {},
		"mastodon":    {},
		"maybe":       {},
		"openproject": {days: 7, files: []string{"Gemfile", "Gemfile.modules"}, dirs: []string{"."}},
		"postal":      {},
		"zammad":      {},
	} {
		base := filepath.Join("testdata", "bundler", app)
		entries, err := os.ReadDir(base)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "Gemfile") {
				names = append(names, e.Name())
			}
		}
		read := func(p string) ([]byte, bool, error) {
			b, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(p)))
			if os.IsNotExist(err) {
				return nil, false, nil
			}
			return b, err == nil, err
		}
		sc, err := scanGemfiles(".", names, read)
		if err != nil {
			t.Errorf("%s: %v", app, err)
			continue
		}
		if sc.Cooldown != want.days || sc.CooldownPresent != (want.days > 0) {
			t.Errorf("%s: cooldown %d (present %v), want %d", app, sc.Cooldown, sc.CooldownPresent, want.days)
		}
		var got []string
		for _, f := range sc.Files {
			got = append(got, f.Path)
		}
		if want.files != nil && !reflect.DeepEqual(got, want.files) {
			t.Errorf("%s: read %q, want %q", app, got, want.files)
		}
		if want.dirs != nil && !reflect.DeepEqual(sc.Dirs, want.dirs) {
			t.Errorf("%s: dirs %q, want %q", app, sc.Dirs, want.dirs)
		}
		if len(sc.Absent) != 0 {
			t.Errorf("%s: absent %q", app, sc.Absent)
		}
	}
}

// The calls the line-by-line reading missed are followed, with the checks of a
// cooldown and of lockfile in the files they name.
func TestScanGemfilesFollowsTokenCalls(t *testing.T) {
	for name, gemfile := range map[string]string{
		"self":      "self.eval_gemfile(\"deps.rb\")\n",
		"multiline": "eval_gemfile(\n  'deps.rb'\n)\n",
	} {
		_, err := scanMem(t, ".", memFiles{"Gemfile": gemfile, "deps.rb": "lockfile 'other.lock'\n"})
		if unsupportedReason(err) != ReasonUnsupportedSource {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A comment after the parenthesis, and a shift before the call, do not
	// hide it.
	for name, gemfile := range map[string]string{
		"comment in parens": "eval_gemfile( # shared\n  \"deps.rb\")\n",
		"shift before":      "mask = 1<<SHIFT\neval_gemfile \"deps.rb\"\n",
	} {
		_, err := scanMem(t, ".", memFiles{"Gemfile": gemfile, "deps.rb": "lockfile 'other.lock'\n"})
		if unsupportedReason(err) != ReasonUnsupportedSource {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Every distinct path counts when it is queued, the absent ones too, and the
// path over the limit is refused before it is read.
func TestScanGemfilesCountsAbsentPaths(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxGemfileFiles+5; i++ {
		fmt.Fprintf(&b, "eval_gemfile 'absent%d'\n", i)
	}
	reads := 0
	files := memFiles{"Gemfile": b.String()}
	counting := func(p string) ([]byte, bool, error) { reads++; return files.read(p) }
	_, err := scanGemfiles(".", []string{"Gemfile"}, counting)
	if unsupportedReason(err) != ReasonUnsupportedSource || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err = %v", err)
	}
	if reads > maxGemfileFiles {
		t.Errorf("%d reads, over the limit of %d", reads, maxGemfileFiles)
	}
	// Exactly the limit, absent paths included, is fine.
	b.Reset()
	for i := 0; i < maxGemfileFiles-1; i++ {
		fmt.Fprintf(&b, "eval_gemfile 'absent%d'\n", i)
	}
	sc, err := scanMem(t, ".", memFiles{"Gemfile": b.String()})
	if err != nil || len(sc.Absent) != maxGemfileFiles-1 {
		t.Errorf("at the limit: %v", err)
	}
	// The same path named twice is one.
	sc, err = scanMem(t, ".", memFiles{"Gemfile": strings.Repeat("eval_gemfile 'again'\n", 100)})
	if err != nil || len(sc.Absent) != 1 {
		t.Errorf("repeated: %v %+v", err, sc)
	}
}

// A file the listing shows has to be read; only an include's target may be
// absent.
func TestScanGemfilesListedFileMustBeRead(t *testing.T) {
	_, err := scanGemfiles(".", []string{"Gemfile"}, func(string) ([]byte, bool, error) { return nil, false, nil })
	if unsupportedReason(err) != ReasonDependencyFileUnusable {
		t.Errorf("a Gemfile that is listed but not found: %v", err)
	}
	files := memFiles{"Gemfile": "gem 'x'\n"}
	_, err = scanGemfiles(".", []string{"Gemfile", "Gemfile.local"}, files.read)
	if unsupportedReason(err) != ReasonDependencyFileUnusable || !strings.Contains(err.Error(), "Gemfile.local") {
		t.Errorf("a Gemfile.local that is listed but not found: %v", err)
	}
	// An include of a file the listing has is the same listed file.
	files = memFiles{"Gemfile": "eval_gemfile 'Gemfile.local'\n", "Gemfile.local": "gem 'y'\n"}
	sc, err := scanGemfiles(".", []string{"Gemfile", "Gemfile.local"}, files.read)
	if err != nil || len(sc.Files) != 2 || len(sc.Absent) != 0 {
		t.Errorf("both listed: %v %+v", err, sc)
	}
}
