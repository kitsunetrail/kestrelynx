package worker

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func composerInput(path, role string) Input {
	return Input{Path: path, Size: 10, SHA256: strings.Repeat("a", 64), Role: role}
}

func goodComposerJob() *Job {
	return &Job{
		Protocol: ProtocolVersion, Manager: ManagerComposer, Runtime: testRuntime(ManagerComposer),
		Inputs: []Input{composerInput("composer.lock", RoleLockfile), composerInput("composer.json", RoleManifest)},
		Steps: []Step{{ID: "update", Op: OpComposerUpdate, Packages: []Package{
			{Name: "monolog/monolog", Version: "3.8.0"}, {Name: "symfony/polyfill-mbstring", Version: "v1.31.0"},
		}}},
		Outputs:         []string{"composer.lock", "composer.json"},
		DeadlineSeconds: 300, StepTimeoutSeconds: 280,
	}
}

func TestComposerJobValidate(t *testing.T) {
	if err := goodComposerJob().Validate(); err != nil {
		t.Fatalf("good composer job: %v", err)
	}
	if !RunsFromImage(ManagerComposer) || !ManagerComposer.Known() || KindFor(ManagerComposer) != KindComposer {
		t.Error("composer is not a manager that runs from the image of its Composer runtime")
	}
	// The order of the inputs and of the outputs does not matter.
	j := goodComposerJob()
	j.Inputs[0], j.Inputs[1] = j.Inputs[1], j.Inputs[0]
	j.Outputs[0], j.Outputs[1] = j.Outputs[1], j.Outputs[0]
	if err := j.Validate(); err != nil {
		t.Errorf("the files the other way round: %v", err)
	}

	h := strings.Repeat("a", 64)
	mutations := map[string]func(*Job){
		"protocol":                      func(j *Job) { j.Protocol = 5 },
		"no lockfile":                   func(j *Job) { j.Inputs = j.Inputs[1:] },
		"no manifest":                   func(j *Job) { j.Inputs = j.Inputs[:1] },
		"no inputs":                     func(j *Job) { j.Inputs = nil },
		"a duplicate lockfile":          func(j *Job) { j.Inputs = append(j.Inputs, j.Inputs[0]) },
		"a duplicate manifest":          func(j *Job) { j.Inputs = append(j.Inputs, j.Inputs[1]) },
		"a third file":                  func(j *Job) { j.Inputs = append(j.Inputs, composerInput("auth.json", RoleManifest)) },
		"a nested manifest":             func(j *Job) { j.Inputs[1].Path = "app/composer.json" },
		"a manifest of another case":    func(j *Job) { j.Inputs[1].Path = "Composer.json" },
		"the lock named as the json":    func(j *Job) { j.Inputs[1].Path = "composer.lock.json" },
		"an absolute path":              func(j *Job) { j.Inputs[1].Path = "/composer.json" },
		"a role swapped":                func(j *Job) { j.Inputs[0].Role, j.Inputs[1].Role = j.Inputs[1].Role, j.Inputs[0].Role },
		"no role":                       func(j *Job) { j.Inputs[1].Role = "" },
		"an empty-file role":            func(j *Job) { j.Inputs[1].Role = RoleEmpty },
		"a Bundler role":                func(j *Job) { j.Inputs[1].Role = RoleGemfile },
		"a size over the file limit":    func(j *Job) { j.Inputs[1].Size = MaxInputFileBytes + 1 },
		"a negative size":               func(j *Job) { j.Inputs[1].Size = -1 },
		"a bad hash":                    func(j *Job) { j.Inputs[1].SHA256 = "xyz" },
		"an upper case hash":            func(j *Job) { j.Inputs[1].SHA256 = strings.ToUpper(h[:60] + "ABCD") },
		"no outputs":                    func(j *Job) { j.Outputs = nil },
		"only the lockfile as output":   func(j *Job) { j.Outputs = []string{"composer.lock"} },
		"only the manifest as output":   func(j *Job) { j.Outputs = []string{"composer.json"} },
		"a foreign output":              func(j *Job) { j.Outputs = []string{"composer.lock", "vendor/autoload.php"} },
		"a duplicate output":            func(j *Job) { j.Outputs = []string{"composer.lock", "composer.lock"} },
		"a third output":                func(j *Job) { j.Outputs = append(j.Outputs, "composer.lock") },
		"a tool":                        func(j *Job) { j.Tool = testTool(ManagerComposer, "2.11.3") },
		"a node runtime":                func(j *Job) { j.Runtime = testRuntime(ManagerNpm) },
		"a ruby runtime":                func(j *Job) { j.Runtime = testRuntime(ManagerBundler) },
		"an unknown runtime":            func(j *Job) { j.Runtime.ID = "composer1" },
		"a version of another series":   func(j *Job) { j.Runtime.Version = "1.10.27" },
		"a version that is no version":  func(j *Job) { j.Runtime.Version = "2.11" },
		"pip":                           func(j *Job) { j.Runtime.Pip = "26.2.1" },
		"RubyGems":                      func(j *Job) { j.Runtime.RubyGems = "3.6.9" },
		"no PHP":                        func(j *Job) { j.Runtime.PHP = "" },
		"a PHP that is no version":      func(j *Job) { j.Runtime.PHP = "8.5" },
		"no plugin API":                 func(j *Job) { j.Runtime.ComposerPluginAPI = "" },
		"a plugin API with two numbers": func(j *Job) { j.Runtime.ComposerPluginAPI = "2.11" },
		"no runtime API":                func(j *Job) { j.Runtime.ComposerRuntimeAPI = "" },
		"a runtime API of letters":      func(j *Job) { j.Runtime.ComposerRuntimeAPI = "2.2.x" },
		"a replacement":                 func(j *Job) { j.Replacements = []Input{{Path: "composer.lock", SHA256: h}} },
		"no steps":                      func(j *Job) { j.Steps = nil },
		"two steps": func(j *Job) {
			j.Steps = append(j.Steps, Step{ID: "again", Op: OpComposerUpdate, Packages: j.Steps[0].Packages})
		},
		"a scratch step":        func(j *Job) { j.Steps[0].Scratch = true },
		"no packages":           func(j *Job) { j.Steps[0].Packages = nil },
		"another manager's op":  func(j *Job) { j.Steps[0].Op = OpCargoUpdate },
		"a Bundler op":          func(j *Job) { j.Steps[0].Op = OpBundlerRelock },
		"a bad step id":         func(j *Job) { j.Steps[0].ID = "Update" },
		"a pip target":          func(j *Job) { j.Steps[0].Target = &Target{PythonVersion: "3.13"} },
		"hashes required":       func(j *Job) { j.Steps[0].RequireHashes = true },
		"deadline zero":         func(j *Job) { j.DeadlineSeconds = 0 },
		"step timeout too long": func(j *Job) { j.StepTimeoutSeconds = j.DeadlineSeconds + 1 },
	}
	for name, mut := range mutations {
		j := goodComposerJob()
		mut(j)
		if err := j.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestComposerRoleOnlyForComposerCargoAndBundler(t *testing.T) {
	j := goodGradleJob()
	j.Inputs[1].Role = RoleManifest
	if err := j.Validate(); err == nil {
		t.Error("the manifest role on a Gradle input accepted")
	}
}

func TestComposerPackages(t *testing.T) {
	ok := func(p ...Package) error {
		j := goodComposerJob()
		j.Steps[0].Packages = p
		return j.Validate()
	}
	for _, p := range []Package{
		{Name: "monolog/monolog", Version: "3.8.0"},
		{Name: "symfony/polyfill-mbstring", Version: "v1.31.0"},
		{Name: "symfony/polyfill-mbstring", Version: "V1.31.0"},
		{Name: "a/b", Version: "1"},
		{Name: "a/b", Version: "1.2"},
		{Name: "a/b", Version: "1.2.3.4"},
		{Name: "a1/b2", Version: "0.0.1"},
		{Name: "my_vendor/my.package-name", Version: "10.20.30"},
		{Name: "vendor/name--suffix", Version: "1.0.0"},
		{Name: "vendor-x/y", Version: "1.0.0"},
		{Name: "7zip/7zip", Version: "7.0.0"},
		{Name: "a/b", Version: strings.Repeat("1", 18)},
		{Name: "a/b", Version: strings.Repeat("9", 18) + "." + strings.Repeat("9", 18) + "." + strings.Repeat("9", 18) + "." + strings.Repeat("9", 4)},
		{Name: strings.Repeat("a", 100) + "/" + strings.Repeat("b", 99), Version: "1.0.0"},
	} {
		if err := ok(p); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for name, p := range map[string]Package{
		"no name":                  {Version: "1.0.0"},
		"no vendor":                {Name: "monolog", Version: "1.0.0"},
		"no name part":             {Name: "monolog/", Version: "1.0.0"},
		"no vendor part":           {Name: "/monolog", Version: "1.0.0"},
		"two slashes":              {Name: "a/b/c", Version: "1.0.0"},
		"an upper case name":       {Name: "Monolog/Monolog", Version: "1.0.0"},
		"an upper case name part":  {Name: "monolog/Monolog", Version: "1.0.0"},
		"a dash first":             {Name: "-a/b", Version: "1.0.0"},
		"a dash first in the name": {Name: "a/-b", Version: "1.0.0"},
		"a dot first":              {Name: ".a/b", Version: "1.0.0"},
		"an underscore first":      {Name: "a/_b", Version: "1.0.0"},
		"a dash last":              {Name: "a-/b", Version: "1.0.0"},
		"a dash last in the name":  {Name: "a/b-", Version: "1.0.0"},
		"two dashes in the vendor": {Name: "a--b/c", Version: "1.0.0"},
		"three dashes in the name": {Name: "a/b---c", Version: "1.0.0"},
		"two dots":                 {Name: "a/b..c", Version: "1.0.0"},
		"a mixed separator":        {Name: "a/b._c", Version: "1.0.0"},
		"a space":                  {Name: "a/b c", Version: "1.0.0"},
		"a colon":                  {Name: "a/b:c", Version: "1.0.0"},
		"an at sign":               {Name: "@a/b", Version: "1.0.0"},
		"a wildcard":               {Name: "a/*", Version: "1.0.0"},
		"a non-ASCII name":         {Name: "a/bé", Version: "1.0.0"},
		"a long name":              {Name: strings.Repeat("a", 100) + "/" + strings.Repeat("b", 100), Version: "1.0.0"},
		"no version":               {Name: "a/b"},
		"a dash version":           {Name: "a/b", Version: "-1.0.0"},
		"a constraint":             {Name: "a/b", Version: "^1.0"},
		"a range":                  {Name: "a/b", Version: ">=1.0"},
		"a wildcard version":       {Name: "a/b", Version: "1.*"},
		"a dev branch":             {Name: "a/b", Version: "dev-main"},
		"a stability":              {Name: "a/b", Version: "1.0.0-beta1"},
		"a stability suffix":       {Name: "a/b", Version: "1.0.0@dev"},
		"build metadata":           {Name: "a/b", Version: "1.0.0+b"},
		"five numbers":             {Name: "a/b", Version: "1.2.3.4.5"},
		"a trailing dot":           {Name: "a/b", Version: "1.0."},
		"an empty segment":         {Name: "a/b", Version: "1..0"},
		"a letter first":           {Name: "a/b", Version: "a1"},
		"two vs":                   {Name: "a/b", Version: "vv1.0"},
		"a number of 19 digits":    {Name: "a/b", Version: strings.Repeat("1", 19)},
		"a later number of 19":     {Name: "a/b", Version: "1." + strings.Repeat("1", 19)},
		"a space in the version":   {Name: "a/b", Version: "1.0 "},
		"a long version":           {Name: "a/b", Version: strings.Repeat("1.", 33) + "1"},
		"a current version":        {Name: "a/b", Version: "1.0.1", From: "1.0.0"},
		"a lowest version":         {Name: "a/b", Version: "1.0.1", AtLeast: "1.0.0"},
		"a dash current version":   {Name: "a/b", Version: "1.0.1", From: "-1"},
	} {
		if err := ok(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// 64 packages are within the limit of a step; a 65th, a repeated name and
	// no package are not.
	var pkgs []Package
	for i := 0; i < MaxComposerUpdate; i++ {
		pkgs = append(pkgs, Package{Name: "vendor/pkg" + itoa(i), Version: "1.0.1"})
	}
	if err := ok(pkgs...); err != nil {
		t.Errorf("%d packages: %v", MaxComposerUpdate, err)
	}
	if err := ok(append(pkgs, Package{Name: "vendor/extra", Version: "1.0.0"})...); err == nil {
		t.Errorf("%d packages accepted", MaxComposerUpdate+1)
	}
	if err := ok(Package{Name: "a/b", Version: "1.0.1"}, Package{Name: "a/b", Version: "1.0.2"}); err == nil {
		t.Error("a package named twice accepted")
	}
	if err := ok(); err == nil {
		t.Error("a step of no package accepted")
	}
}

func TestComposerNameAndVersionLimits(t *testing.T) {
	if !ValidComposerName(strings.Repeat("a", 100) + "/" + strings.Repeat("b", 99)) {
		t.Error("a name of 200 bytes rejected")
	}
	if ValidComposerName(strings.Repeat("a", 100) + "/" + strings.Repeat("b", 100)) {
		t.Error("a name of 201 bytes accepted")
	}
	if !ValidComposerVersion("v" + strings.Repeat("1", 18)) {
		t.Error("a version with a number of 18 digits rejected")
	}
	if ValidComposerVersion("v" + strings.Repeat("1", 19)) {
		t.Error("a version with a number of 19 digits accepted")
	}
	for _, s := range []string{"", "v", ".1", "1.", "1.0.0.0.0", "1.0-dev", "1.0\n", "v1.0\n"} {
		if ValidComposerVersion(s) {
			t.Errorf("%q accepted as a version", s)
		}
	}
	for _, s := range []string{"", "a", "a/", "/a", "A/b", "a/b\n", "a/b/c"} {
		if ValidComposerName(s) {
			t.Errorf("%q accepted as a name", s)
		}
	}
}

func TestComposerArgv(t *testing.T) {
	j := goodComposerJob()
	flags := []string{
		"--with-dependencies", "--minimal-changes", "--no-install", "--no-scripts", "--no-plugins",
		"--no-interaction", "--no-audit", "--no-progress", "--ignore-platform-req=ext-*",
	}
	for name, c := range map[string]struct {
		pkgs []Package
		want []string
	}{
		"one package": {[]Package{{Name: "monolog/monolog", Version: "3.8.0"}},
			append([]string{"/usr/local/bin/php", "/usr/bin/composer", "update", "monolog/monolog:3.8.0"}, flags...)},
		"two packages": {[]Package{{Name: "monolog/monolog", Version: "3.8.0"}, {Name: "symfony/polyfill-mbstring", Version: "v1.31.0"}},
			append([]string{"/usr/local/bin/php", "/usr/bin/composer", "update", "monolog/monolog:3.8.0", "symfony/polyfill-mbstring:v1.31.0"}, flags...)},
	} {
		step := Step{ID: "update", Op: OpComposerUpdate, Packages: c.pkgs}
		got, err := Argv(*j, step)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q (%v)\nwant %q", name, got, err, c.want)
		}
	}
	got, _ := Argv(*j, j.Steps[0])
	for _, a := range []string{"--with", "--with-all-dependencies", "--ignore-platform-reqs", "--no-blocking", "--no-cooldown", "install", "require", "--dev", "-W"} {
		if contains(got, a) {
			t.Errorf("the command line has %q", a)
		}
	}
	if got[0] != ComposerPHPPath || got[1] != ComposerPath || got[2] != "update" {
		t.Errorf("the command line starts %q", got[:3])
	}
	// The programs of the image are the ones the package names, whatever the
	// series of the runtime.
	if spec, ok := RuntimeFromID("composer2"); !ok || spec.Interpreter() != ComposerPHPPath || spec.InterpreterName() != "php" {
		t.Errorf("the interpreter of composer2: %+v", spec)
	}
	// A step of no package has no command line, even when it is not checked
	// first (a composer update with no name updates everything).
	if _, err := composerArgv(Step{ID: "update", Op: OpComposerUpdate}); err == nil {
		t.Error("a command line was made for no package")
	}
	if _, err := Argv(*j, Step{ID: "update", Op: OpComposerUpdate}); err == nil {
		t.Error("Argv made a command line for no package")
	}
	for name, mod := range map[string]func(*Job){
		"a node runtime": func(j *Job) { j.Runtime.ID = "node24" },
		"a ruby runtime": func(j *Job) { j.Runtime.ID = "ruby3.4" },
	} {
		k := *goodComposerJob()
		mod(&k)
		if _, err := Argv(k, k.Steps[0]); err == nil {
			t.Errorf("%s: a command line was made", name)
		}
	}
	// A package that starts with a dash does not become an option.
	if _, err := Argv(*j, Step{ID: "update", Op: OpComposerUpdate, Packages: []Package{{Name: "-a/b", Version: "1.0.0"}}}); err == nil {
		t.Error("a name with a dash first was given a command line")
	}
}

func TestComposerInputRole(t *testing.T) {
	for p, want := range map[string]string{"composer.lock": RoleLockfile, "composer.json": RoleManifest} {
		if got, err := ComposerInputRole(p); err != nil || got != want {
			t.Errorf("%q: %q, %v", p, got, err)
		}
	}
	for _, p := range []string{"", "Composer.json", "composer.lock/", "composer.lock.bak", "app/composer.json", "./composer.json", "/composer.json",
		"auth.json", "vendor/autoload.php", "composer.phar", "Gemfile.lock", "Cargo.lock"} {
		if got, err := ComposerInputRole(p); err == nil {
			t.Errorf("%q has the role %q", p, got)
		}
	}
}

func TestComposerRuntimeID(t *testing.T) {
	spec, ok := RuntimeFromID("composer2")
	if !ok || spec.Kind != KindComposer || spec.Series != "2" || spec.ID != "composer2" {
		t.Errorf("composer2: %+v %v", spec, ok)
	}
	if spec, ok := RuntimeFromID("composer10"); !ok || spec.Series != "10" {
		t.Errorf("composer10: %+v %v", spec, ok)
	}
	for _, id := range []string{"composer", "composer0", "composer02", "composer2.1", "composer2.11.3", "Composer2", "composer-2", "composer2x", "composer100", " composer2"} {
		if _, ok := RuntimeFromID(id); ok {
			t.Errorf("%q is an id of a runtime", id)
		}
	}
}

func TestComposerRuntimeRow(t *testing.T) {
	row, ok := LookupRuntime("composer2")
	if !ok || !row.HasImage() {
		t.Fatal("no row with an image for composer2")
	}
	if row.Image != "composer" || row.Tag != "2" || row.ExactTag != row.Version || row.EOL != "" || row.Support != "" {
		t.Errorf("row %+v", row)
	}
	// The job's runtime carries the three fields of the row and the check of
	// the main process takes only exactly those.
	rt := row.JobRuntime()
	if rt.PHP != row.PHP || rt.ComposerPluginAPI != row.ComposerPluginAPI || rt.ComposerRuntimeAPI != row.ComposerRuntimeAPI || rt.Version != row.Version || rt.PHP == "" {
		t.Errorf("job runtime %+v", rt)
	}
	j := goodComposerJob()
	if err := CheckJobRuntime(*j); err != nil {
		t.Errorf("the runtime of the row: %v", err)
	}
	for name, mod := range map[string]func(*Runtime){
		"another PHP":         func(r *Runtime) { r.PHP = "8.4.1" },
		"another plugin API":  func(r *Runtime) { r.ComposerPluginAPI = "2.9.0" },
		"another runtime API": func(r *Runtime) { r.ComposerRuntimeAPI = "2.1.0" },
		"another Composer":    func(r *Runtime) { r.Version = "2.0.0" },
	} {
		k := *goodComposerJob()
		mod(&k.Runtime)
		if err := CheckJobRuntime(k); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The three fields travel under their own keys and are left out of a
	// runtime that has none.
	b, err := json.Marshal(rt)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"php":`, `"composer_plugin_api":`, `"composer_runtime_api":`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("%s has no %s", b, key)
		}
	}
	b, _ = json.Marshal(testRuntime(ManagerNpm))
	for _, key := range []string{"php", "composer"} {
		if strings.Contains(string(b), key) {
			t.Errorf("a Node.js runtime has %s: %s", key, b)
		}
	}
}

func TestComposerRowChecks(t *testing.T) {
	row, _ := LookupRuntime("composer2")
	mk := func(mod func(*RuntimeSpec)) error {
		r := row.clone()
		mod(&r)
		raw, err := json.Marshal(runtimeTableFile{Schema: 1, Runtimes: []RuntimeSpec{r}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseRuntimes(raw)
		return err
	}
	if err := mk(func(*RuntimeSpec) {}); err != nil {
		t.Fatalf("the row itself: %v", err)
	}
	for name, mod := range map[string]func(*RuntimeSpec){
		"no PHP":                    func(r *RuntimeSpec) { r.PHP = "" },
		"a PHP of two numbers":      func(r *RuntimeSpec) { r.PHP = "8.5" },
		"no plugin API":             func(r *RuntimeSpec) { r.ComposerPluginAPI = "" },
		"no runtime API":            func(r *RuntimeSpec) { r.ComposerRuntimeAPI = "" },
		"a runtime API of letters":  func(r *RuntimeSpec) { r.ComposerRuntimeAPI = "x.y.z" },
		"an end of support":         func(r *RuntimeSpec) { r.EOL = "2030-01-01" },
		"a support state":           func(r *RuntimeSpec) { r.Support = "supported" },
		"pip":                       func(r *RuntimeSpec) { r.Pip = "26.2.1" },
		"another image":             func(r *RuntimeSpec) { r.Image = "php" },
		"a version of another line": func(r *RuntimeSpec) { r.Version = "1.10.27"; r.ExactTag = "1.10.27" },
		"an exact tag off":          func(r *RuntimeSpec) { r.ExactTag = "2" },
		"a JDK":                     func(r *RuntimeSpec) { r.JDK = "21" },
		"no web root covered":       func(r *RuntimeSpec) { r.CoveredPaths = []string{"/tmp", "/var/tmp"} },
		"another path covered":      func(r *RuntimeSpec) { r.CoveredPaths = append(r.CoveredPaths, "/var/www") },
		"no image but a PHP": func(r *RuntimeSpec) {
			*r = RuntimeSpec{ID: r.ID, Kind: r.Kind, Series: r.Series, PHP: r.PHP, Checked: r.Checked}
		},
	} {
		err := mk(mod)
		switch name {
		case "no web root covered":
			// The row is accepted as a table row; whether the image needs the
			// path covered is what the scan of the image records, and the
			// program checks the container itself.
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		default:
			if err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
	// Other kinds may not carry the fields.
	node, _ := LookupRuntime("node24")
	n := node.clone()
	n.PHP = "8.5.13"
	raw, _ := json.Marshal(runtimeTableFile{Schema: 1, Runtimes: []RuntimeSpec{n}})
	if _, err := parseRuntimes(raw); err == nil {
		t.Error("a Node.js row with a PHP version accepted")
	}
}

func TestComposerRowIsTestedOnlyWhenTheDigestIs(t *testing.T) {
	row, _ := LookupRuntime("composer2")
	if d, ok := row.Tested["linux/amd64"]; ok && d != row.Platforms["linux/amd64"] {
		t.Errorf("tested %s, pinned %s", d, row.Platforms["linux/amd64"])
	}
}

func TestComposerRuntimeAdopt(t *testing.T) {
	// A row of a table that was fetched is read like one of the build, with
	// its three fields.
	row, _ := LookupRuntime("composer2")
	raw, err := json.Marshal(runtimeTableFile{Schema: 1, Updated: "2026-12-07T00:00:00Z", Runtimes: []RuntimeSpec{row}})
	if err != nil {
		t.Fatal(err)
	}
	table, dropped, err := AdoptRuntimeTable(raw, mustTime(t, "2026-12-07T01:00:00Z"))
	if err != nil || len(dropped) != 0 || table.Len() != 1 {
		t.Fatalf("adopt: %d rows, dropped %v, %v", table.Len(), dropped, err)
	}
	got := table.Runtimes()[0]
	if got.PHP != row.PHP || got.ComposerPluginAPI != row.ComposerPluginAPI || got.ComposerRuntimeAPI != row.ComposerRuntimeAPI {
		t.Errorf("adopted %+v", got)
	}
	// A value that is too long is refused whichever field it is in.
	bad := row.clone()
	bad.ComposerPluginAPI = strings.Repeat("1", 300)
	raw, _ = json.Marshal(runtimeTableFile{Schema: 1, Updated: "2026-12-07T00:00:00Z", Runtimes: []RuntimeSpec{bad}})
	if _, _, err := AdoptRuntimeTable(raw, mustTime(t, "2026-12-07T01:00:00Z")); err == nil {
		t.Error("a plugin API version of 300 bytes accepted")
	}
}
