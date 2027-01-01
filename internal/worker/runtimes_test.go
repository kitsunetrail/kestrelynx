package worker

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRuntimeTableIsConsistent(t *testing.T) {
	specs := Runtimes()
	for _, id := range []string{"node20", "node22", "node24", "node26", "python3.9", "python3.10", "python3.11", "python3.12", "python3.13", "python3.14", "python3.15", "golang1.26", "golang1.27"} {
		if _, ok := LookupRuntime(id); !ok {
			t.Errorf("%s is not in the table", id)
		}
	}
	for _, id := range []string{"node20", "python3.9", "python3.10"} {
		if r, _ := LookupRuntime(id); r.HasImage() {
			t.Errorf("%s has an image, but it is out of support", id)
		}
	}
	// The versions and digests are whatever the update workflow last pinned;
	// only their shape and agreement with each other are checked.
	for _, r := range specs {
		if !r.HasImage() {
			continue
		}
		if r.ImageRef() != r.Image+"@"+r.IndexDigest || r.Platforms["linux/amd64"] == r.Platforms["linux/arm64"] {
			t.Errorf("%s: image ref %s, platforms %v", r.ID, r.ImageRef(), r.Platforms)
		}
		if r.Kind != KindApk && r.Tag != r.Series+strings.TrimPrefix(r.Tag, r.Series) || !strings.HasPrefix(r.ExactTag, r.Version) {
			t.Errorf("%s: tags %s / %s do not fit version %s", r.ID, r.Tag, r.ExactTag, r.Version)
		}
		switch r.Kind {
		case KindNode:
			if r.VersionEnv() != "NODE_VERSION" || r.Interpreter() != "/usr/local/bin/node" || r.InterpreterName() != "node" || r.Pip != "" {
				t.Errorf("%s: %+v", r.ID, r)
			}
		case KindPython:
			if r.VersionEnv() != "PYTHON_VERSION" || r.Interpreter() != "/usr/local/bin/"+r.ID || r.InterpreterName() != r.ID || r.Pip == "" {
				t.Errorf("%s: %+v", r.ID, r)
			}
		case KindGolang:
			if r.VersionEnv() != "GOLANG_VERSION" || r.Interpreter() != "/usr/local/go/bin/go" || r.InterpreterName() != "go" || r.Pip != "" ||
				r.Image != "golang" || r.Label() != "Go "+r.Series || !slices.Contains(r.CoveredPaths, "/go") {
				t.Errorf("%s: %+v", r.ID, r)
			}
		case KindGradle:
			if r.VersionEnv() != "GRADLE_VERSION" || r.Interpreter() != GradleExecutable || r.InterpreterName() != "gradle" || r.Pip != "" ||
				r.Image != "gradle" || r.ID != "gradle"+r.Version+"-jdk"+r.JDK || r.Tag != r.Version+"-jdk"+r.JDK || r.Tag != r.ExactTag ||
				r.EOL != "" || r.Support != "" || r.EndOfLife(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("%s: %+v", r.ID, r)
			}
			if !gradleRunsOn(r.Version, r.JDK) {
				t.Errorf("%s: Gradle %s does not run on JDK %s", r.ID, r.Version, r.JDK)
			}
			if !slices.Contains(r.Volumes, "/home/gradle/.gradle") || !slices.Contains(r.CoveredPaths, "/home/gradle") {
				t.Errorf("%s: volumes %v, covered %v", r.ID, r.Volumes, r.CoveredPaths)
			}
		case KindRust:
			if r.VersionEnv() != "RUST_VERSION" || r.Interpreter() != "" || r.InterpreterName() != "cargo" || r.Pip != "" ||
				r.Image != "rust" || r.Label() != "Rust "+r.Series || r.Tag != r.Series+"-slim-trixie" || r.ExactTag != r.Version+"-slim-trixie" ||
				!r.VolumesEmpty || len(r.Volumes) != 0 {
				t.Errorf("%s: %+v", r.ID, r)
			}
		case KindRuby:
			if r.VersionEnv() != "RUBY_VERSION" || r.Interpreter() != "/usr/local/bin/ruby" || r.InterpreterName() != "ruby" || r.Pip != "" ||
				r.Image != "ruby" || r.Label() != "Ruby "+r.Series || r.Tag != r.Series+"-slim-trixie" || r.ExactTag != r.Version+"-slim-trixie" ||
				!r.VolumesEmpty || len(r.Volumes) != 0 || !slices.Contains(r.CoveredPaths, RubyGemHome) ||
				!ValidRubyGemsVersion(r.RubyGems) || (r.GemrcSHA256 != "" && !ValidSHA256(r.GemrcSHA256)) {
				t.Errorf("%s: %+v", r.ID, r)
			}
		case KindComposer:
			if r.VersionEnv() != "COMPOSER_VERSION" || r.Interpreter() != ComposerPHPPath || r.InterpreterName() != "php" || r.Pip != "" ||
				r.Image != "composer" || r.Label() != "Composer "+r.Series || r.Tag != r.Series || r.ExactTag != r.Version ||
				r.EOL != "" || r.Support != "" || r.EndOfLife(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) ||
				!r.VolumesEmpty || len(r.Volumes) != 0 || !slices.Contains(r.CoveredPaths, ComposerWebRoot) ||
				!ValidPHPVersion(r.PHP) || !ValidComposerAPIVersion(r.ComposerPluginAPI) || !ValidComposerAPIVersion(r.ComposerRuntimeAPI) {
				t.Errorf("%s: %+v", r.ID, r)
			}
		case KindApk:
			// The series is the one of apk-tools; the version, the tags and
			// the image are Alpine's.
			if r.VersionEnv() != "" || r.Interpreter() != ApkPath || r.InterpreterName() != "apk" || r.Pip != "" ||
				r.Image != "alpine" || r.Label() != "apk-tools "+r.Series || r.ExactTag != r.Version || !strings.HasPrefix(r.Version, r.Tag+".") ||
				r.EOL != "" || r.Support != "" || !r.VolumesEmpty || len(r.Volumes) != 0 {
				t.Errorf("%s: %+v", r.ID, r)
			}
		default:
			t.Errorf("%s: unexpected kind %q", r.ID, r.Kind)
		}
		for p, d := range r.Tested {
			if r.Platforms[p] != d {
				t.Errorf("%s: tested %s digest %s is not the pinned manifest", r.ID, p, d)
			}
		}
	}
	// Support ends later for a later series of the same language.
	byKind := map[RuntimeKind][]RuntimeSpec{}
	for _, r := range specs {
		byKind[r.Kind] = append(byKind[r.Kind], r)
	}
	for kind, list := range byKind {
		for _, a := range list {
			for _, b := range list {
				if len(a.Series) == len(b.Series) && a.Series < b.Series && a.EOL > b.EOL {
					t.Errorf("%s: %s ends after %s", kind, a.ID, b.ID)
				}
			}
		}
	}
	if len(specs) < 11 {
		t.Errorf("%d rows", len(specs))
	}
}

// gradleRunsOn is Gradle's compatibility matrix for running Gradle itself: JDK
// 17 from Gradle 8.0, JDK 21 from 8.5 and JDK 25 from 9.1.0.
func gradleRunsOn(version, jdk string) bool {
	var v [3]int
	for i, p := range strings.Split(version, ".") {
		v[i], _ = strconv.Atoi(p)
	}
	least := map[string][3]int{"17": {8, 0, 0}, "21": {8, 5, 0}, "25": {9, 1, 0}}
	l, ok := least[jdk]
	if !ok {
		return false
	}
	for i := range v {
		if v[i] != l[i] {
			return v[i] > l[i]
		}
	}
	return true
}

func TestParseRuntimesRejects(t *testing.T) {
	good := `{"schema":1,"runtimes":[{"id":"node20","kind":"node","series":"20","support":"end_of_life","eol":"2026-04-30","checked":"2026-10-12"}]}`
	if _, err := parseRuntimes([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"schema":     strings.Replace(good, `"schema":1`, `"schema":2`, 1),
		"id":         strings.Replace(good, `"id":"node20"`, `"id":"node21"`, 1),
		"kind":       strings.Replace(good, `"kind":"node"`, `"kind":"php"`, 1),
		"eol":        strings.Replace(good, `2026-04-30`, `soon`, 1),
		"no digests": strings.Replace(good, `"series":"20"`, `"series":"20","image":"node","version":"20.1.0"`, 1),
		"lts_from":   strings.Replace(good, `"eol":"2026-04-30"`, `"eol":"2026-04-30","lts_from":"later"`, 1),
		"go id":      strings.Replace(good, `"id":"node20","kind":"node"`, `"id":"golang1.20","kind":"golang"`, 1),
		"duplicate":  strings.Replace(good, `}]}`, `},{"id":"node20","kind":"node","series":"20","eol":"2026-04-30"}]}`, 1),
	} {
		if _, err := parseRuntimes([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEndOfLife(t *testing.T) {
	day := func(s string) time.Time { v, _ := time.Parse("2006-01-02", s); return v }
	n20, _ := LookupRuntime("node20")
	n24, _ := LookupRuntime("node24")
	p310, _ := LookupRuntime("python3.10")
	for _, c := range []struct {
		r    RuntimeSpec
		now  string
		want bool
	}{
		{n20, "2026-10-12", true},
		{n20, "2026-04-30", false}, // the last day of support
		{n20, "2026-05-01", true},
		{n24, "2026-10-12", false},
		{n24, "2028-04-30", false},
		{n24, "2028-05-01", true},
		{p310, "2026-10-12", true},
	} {
		if got := c.r.EndOfLife(day(c.now)); got != c.want {
			t.Errorf("%s on %s = %v, want %v", c.r.ID, c.now, got, c.want)
		}
	}
	// The time of day does not matter.
	if n20.EndOfLife(time.Date(2026, 4, 30, 23, 59, 0, 0, time.UTC)) {
		t.Error("the last day ends too early")
	}
}

func TestPnpmFixedConfig(t *testing.T) {
	for v, want := range map[string]string{"9.15.9": "", "10.34.4": "--config.manage-package-manager-versions=false", "11.28.5": "--config.pmOnFail=ignore", "12.11.2": "--config.pmOnFail=ignore"} {
		got, err := PnpmFixedConfig(v)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s = %v, %v; want %q", v, got, err, want)
		}
	}
	for _, v := range []string{"8.0.0", "13.0.0", "x"} {
		if _, err := PnpmFixedConfig(v); err == nil {
			t.Errorf("%s accepted", v)
		}
	}
}

func TestArgvPnpmConfigFollowsToolVersion(t *testing.T) {
	for v, want := range map[string]string{"10.34.4": "--config.manage-package-manager-versions=false", "11.28.5": "--config.pmOnFail=ignore"} {
		j := testJob(ManagerPnpm)
		j.Tool = testTool(ManagerPnpm, v)
		a, err := Argv(j, Step{ID: "a", Op: OpPnpmRelock})
		if err != nil || a[len(a)-1] != want {
			t.Errorf("%s: %v, %v", v, a, err)
		}
	}
	j := testJob(ManagerPnpm)
	j.Tool = nil
	if _, err := Argv(j, Step{ID: "a", Op: OpPnpmRelock}); err == nil {
		t.Error("pnpm without a tool accepted")
	}
	j = testJob(ManagerNpm)
	j.Runtime = testRuntime(ManagerUv)
	if _, err := Argv(j, Step{ID: "a", Op: OpNpmRelock}); err == nil {
		t.Error("npm in a Python runtime accepted")
	}
}

func TestJobRuntimeAndToolValidation(t *testing.T) {
	ok := func() *Job { return goodJob() }
	mut := map[string]func(*Job){
		"unknown runtime":    func(j *Job) { j.Runtime.ID = "node99" },
		"python for npm":     func(j *Job) { j.Runtime = testRuntime(ManagerUv) },
		"version off series": func(j *Job) { j.Runtime.Version = "22.1.0" },
		"pip on node":        func(j *Job) { j.Runtime.Pip = "26.2.1" },
		"no tool":            func(j *Job) { j.Tool = nil },
		"wrong tool":         func(j *Job) { j.Tool = testTool(ManagerPnpm, "11.28.5") },
		"bad path":           func(j *Job) { j.Tool.Path = "tools/other.tgz" },
		"bad format":         func(j *Job) { j.Tool.Format = FormatWheel },
		"not run with node":  func(j *Job) { j.Tool.RunWithNode = false },
		"no size":            func(j *Job) { j.Tool.Size = 0 },
		"huge":               func(j *Job) { j.Tool.Size = MaxToolArchiveBytes + 1 },
		"short sha512":       func(j *Job) { j.Tool.SHA512 = strings.Repeat("b", 64) },
		"entry escapes":      func(j *Job) { j.Tool.Entry = "../x" },
		"entry absolute":     func(j *Job) { j.Tool.Entry = "/bin/sh" },
		"range version":      func(j *Job) { j.Tool.Version = "^11.0.0" },
	}
	for name, f := range mut {
		j := ok()
		f(j)
		if err := j.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// uv and pip.
	uj := testJob(ManagerUv)
	uj.Inputs = []Input{{Path: "pyproject.toml", SHA256: strings.Repeat("a", 64)}, {Path: "uv.lock", SHA256: strings.Repeat("a", 64)}}
	uj.Steps = []Step{{ID: "c", Op: OpUvCheck}}
	uj.Outputs, uj.DeadlineSeconds = []string{"pyproject.toml", "uv.lock"}, 10
	if err := uj.Validate(); err != nil {
		t.Errorf("uv job: %v", err)
	}
	pj := testJob(ManagerPip)
	pj.Tool = testTool(ManagerUv, "0.13.0")
	pj.Inputs = []Input{{Path: "requirements.txt", SHA256: strings.Repeat("a", 64)}}
	pj.Steps = []Step{{ID: "d", Op: OpPipDryRun}}
	pj.Outputs, pj.DeadlineSeconds = []string{"requirements.txt"}, 10
	if err := pj.Validate(); err == nil {
		t.Error("pip with a tool accepted")
	}
	pj.Tool = nil
	pj.Runtime.Pip = ""
	if err := pj.Validate(); err == nil {
		t.Error("pip without the version of pip accepted")
	}
}

func TestProgramSHA256(t *testing.T) {
	if _, err := ProgramSHA256("riscv64"); err == nil {
		t.Error("riscv64 accepted")
	}
	if got := ProgramFileName("arm64"); got != "kestrelynx-worker-arm64" {
		t.Error(got)
	}
}

func TestLongTermSupportAndTheDefaultNodeRuntime(t *testing.T) {
	day := func(s string) time.Time { v, _ := time.Parse("2006-01-02", s); return v }
	// The rows are fixed for the test: the table gains and loses series, and
	// the cases below name the series and the days their support changes.
	var node, python RuntimeSpec
	for _, r := range Runtimes() {
		if r.HasImage() && r.Kind == KindNode {
			node = r
		}
		if r.HasImage() && r.Kind == KindPython {
			python = r
		}
	}
	if node.ID == "" || python.ID == "" {
		t.Fatal("the table has no Node.js or no Python row with an image")
	}
	series := func(s, lts, eol string) RuntimeSpec {
		r := node
		r.ID, r.Series, r.Version, r.LTSFrom, r.EOL = "node"+s, s, s+".0.0", lts, eol
		return r
	}
	t.Cleanup(OverrideRuntimesForTest([]RuntimeSpec{
		series("22", "2024-10-29", "2027-04-30"), series("24", "2025-10-28", "2028-04-30"), series("26", "2026-10-28", "2029-04-30"), python,
	}))
	n26, _ := LookupRuntime("node26")
	for _, c := range []struct {
		now  string
		want bool
	}{{"2026-10-27", false}, {"2026-10-28", true}, {"2029-04-30", true}, {"2029-05-01", false}} {
		if got := n26.InLTS(day(c.now)); got != c.want {
			t.Errorf("node26 on %s: in LTS = %v, want %v", c.now, got, c.want)
		}
	}
	if python.InLTS(day("2026-10-13")) {
		t.Error("a Python series is never in long-term support")
	}
	for _, c := range []struct{ now, want string }{
		{"2024-10-29", "node22"}, // the newer series are not in long-term support yet
		{"2026-10-13", "node24"},
		{"2026-10-28", "node26"},
		{"2029-05-01", "node26"},
	} {
		got, ok := DefaultNodeRuntime(day(c.now))
		if !ok || got != c.want {
			t.Errorf("default Node.js runtime on %s = %q (%v), want %s", c.now, got, ok, c.want)
		}
	}
}

func TestManagerKinds(t *testing.T) {
	for m, want := range map[Manager]RuntimeKind{
		ManagerNpm: KindNode, ManagerPnpm: KindNode, ManagerUv: KindPython, ManagerPip: KindPython, ManagerGo: KindGolang,
		ManagerGradle: KindGradle, ManagerCargo: KindRust, ManagerBundler: KindRuby, ManagerComposer: KindComposer,
	} {
		if got := KindFor(m); got != want {
			t.Errorf("KindFor(%s) = %q, want %q", m, got, want)
		}
		if !m.Known() {
			t.Errorf("%s is not known", m)
		}
	}
	// A manager the protocol does not have is no kind at all, and no row of
	// the table is of that kind.
	for _, m := range []Manager{"", "php", "yarn", "Go", "GO", "Cargo", "Bundler", "Composer"} {
		if k := KindFor(m); k != "" {
			t.Errorf("KindFor(%q) = %q", m, k)
		}
		if m.Known() {
			t.Errorf("%q is known", m)
		}
		for _, r := range Runtimes() {
			if r.Kind == KindFor(m) {
				t.Errorf("%s is taken for a runtime of the manager %q", r.ID, m)
			}
		}
	}
}

func TestRuntimeSpecOfAnUnknownKindHasNothing(t *testing.T) {
	r := RuntimeSpec{ID: "php8.4", Kind: "php", Series: "8.4"}
	if r.VersionEnv() != "" || r.Interpreter() != "" || r.InterpreterName() != "" {
		t.Errorf("%q %q %q", r.VersionEnv(), r.Interpreter(), r.InterpreterName())
	}
	if got := r.Label(); got != "php 8.4" {
		t.Errorf("label %q", got)
	}
}

// rubyRow is the row of a Ruby series that pins an image.
func rubyRow() RuntimeSpec {
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	return RuntimeSpec{
		ID: "ruby3.4", Kind: KindRuby, Series: "3.4", Version: "3.4.13", RubyGems: "3.6.9", GemrcSHA256: digest("a")[7:],
		Image: "ruby", Tag: "3.4-slim-trixie", ExactTag: "3.4.13-slim-trixie", IndexDigest: digest("b"),
		Platforms:    map[string]string{"linux/amd64": digest("c"), "linux/arm64": digest("d")},
		CoveredPaths: []string{"/tmp", "/var/tmp", "/run/lock", RubyGemHome}, VolumesEmpty: true,
		Support: "supported", EOL: "2028-03-31", Checked: "2026-12-05",
	}
}

func TestCheckRuntimeRowRuby(t *testing.T) {
	if err := checkRuntimeRow(rubyRow()); err != nil {
		t.Fatal(err)
	}
	noGemrc := rubyRow()
	noGemrc.GemrcSHA256 = ""
	if err := checkRuntimeRow(noGemrc); err != nil {
		t.Errorf("a row of an image without a gemrc: %v", err)
	}
	for name, mod := range map[string]func(*RuntimeSpec){
		"no rubygems":               func(r *RuntimeSpec) { r.RubyGems = "" },
		"rubygems not a version":    func(r *RuntimeSpec) { r.RubyGems = "3.6" },
		"rubygems with suffix":      func(r *RuntimeSpec) { r.RubyGems = "3.6.9.dev" },
		"gemrc too short":           func(r *RuntimeSpec) { r.GemrcSHA256 = "abc" },
		"gemrc upper case":          func(r *RuntimeSpec) { r.GemrcSHA256 = strings.ToUpper(r.GemrcSHA256) },
		"gemrc not hex":             func(r *RuntimeSpec) { r.GemrcSHA256 = strings.Repeat("g", 64) },
		"other image":               func(r *RuntimeSpec) { r.Image = "node" },
		"version of another series": func(r *RuntimeSpec) { r.Version = "3.3.14" },
		"pip":                       func(r *RuntimeSpec) { r.Pip = "24.0" },
	} {
		r := rubyRow()
		mod(&r)
		if err := checkRuntimeRow(r); err == nil && name != "pip" {
			t.Errorf("%s: accepted", name)
		}
	}
	// A row without an image carries neither of the two fields; and no other
	// kind carries them.
	gone := RuntimeSpec{ID: "ruby3.2", Kind: KindRuby, Series: "3.2", Support: "end_of_life", EOL: "2026-03-31", Checked: "2026-12-05"}
	if err := checkRuntimeRow(gone); err != nil {
		t.Errorf("a series out of support: %v", err)
	}
	for _, f := range []func(*RuntimeSpec){func(r *RuntimeSpec) { r.RubyGems = "3.6.9" }, func(r *RuntimeSpec) { r.GemrcSHA256 = strings.Repeat("a", 64) }} {
		r := gone
		f(&r)
		if err := checkRuntimeRow(r); err == nil {
			t.Errorf("a row without an image carrying %+v accepted", r)
		}
	}
	node := RuntimeSpec{ID: "node24", Kind: KindNode, Series: "24", Support: "lts", EOL: "2028-04-30", Checked: "2026-12-05", RubyGems: "3.6.9"}
	if err := checkRuntimeRow(node); err == nil {
		t.Error("a Node.js row with a RubyGems version accepted")
	}
}

func TestRubyRuntimeJob(t *testing.T) {
	r := rubyRow()
	if got := r.JobRuntime(); got != (Runtime{ID: "ruby3.4", Version: "3.4.13", RubyGems: "3.6.9", GemrcSHA256: r.GemrcSHA256}) {
		t.Errorf("job runtime %+v", got)
	}
	if got := RubyDefaultGemDir("3.4"); got != "/usr/local/lib/ruby/gems/3.4.0" {
		t.Errorf("default gem dir %q", got)
	}
	if got := RubyDefaultGemDir("4.0"); got != "/usr/local/lib/ruby/gems/4.0.0" {
		t.Errorf("default gem dir %q", got)
	}
	if !slices.Contains(ImageCoverPaths(), RubyGemHome) {
		t.Error("the gem directory of the ruby image is not one a container covers")
	}
}
