package worker

import (
	"reflect"
	"strings"
	"testing"
)

func bundlerInput(path, role string) Input {
	return Input{Path: path, Size: 10, SHA256: strings.Repeat("a", 64), Role: role}
}

func goodBundlerJob() *Job {
	return &Job{
		Protocol: ProtocolVersion, Manager: ManagerBundler, Runtime: testRuntime(ManagerBundler), Tool: testTool(ManagerBundler, "2.6.9"),
		Inputs: []Input{
			bundlerInput("Gemfile.lock", RoleLockfile), bundlerInput("Gemfile", RoleGemfile), bundlerInput("Gemfile.pin", RoleGemfilePin),
			bundlerInput("kl-stubs/0/kl_stub.gemspec", RoleStubGemspec), bundlerInput("kl-stubs/10/other-gem.gemspec", RoleStubGemspec),
		},
		Steps: []Step{
			{ID: "pin", Op: OpBundlerPin, Packages: []Package{{Name: "rack", From: "3.1.8", Version: "3.1.16"}}},
			{ID: "relock", Op: OpBundlerRelock},
		},
		Outputs:         []string{"Gemfile.lock", "Gemfile", "Gemfile.pin", "kl-stubs/0/kl_stub.gemspec", "kl-stubs/10/other-gem.gemspec"},
		DeadlineSeconds: 300, StepTimeoutSeconds: 280,
	}
}

func TestBundlerJobValidate(t *testing.T) {
	if err := goodBundlerJob().Validate(); err != nil {
		t.Fatalf("good bundler job: %v", err)
	}
	if RunsFromImage(ManagerBundler) || !ManagerBundler.Known() || KindFor(ManagerBundler) != KindRuby {
		t.Error("bundler is not a manager that brings its tool and runs in the image of a Ruby runtime")
	}
	// A job of only the lockfile and the two Gemfiles, and one of the most
	// inputs, are within the limits.
	j := goodBundlerJob()
	j.Inputs = j.Inputs[:3]
	j.Outputs = []string{"Gemfile.lock"}
	if err := j.Validate(); err != nil {
		t.Errorf("the three files alone: %v", err)
	}
	j = goodBundlerJob()
	j.Inputs = j.Inputs[:3]
	for i := 0; len(j.Inputs) < MaxBundlerInputs; i++ {
		j.Inputs = append(j.Inputs, bundlerInput("kl-stubs/"+itoa(i)+"/g.gemspec", RoleStubGemspec))
	}
	j.Outputs = []string{"Gemfile.lock"}
	if err := j.Validate(); err != nil {
		t.Errorf("%d inputs: %v", MaxBundlerInputs, err)
	}
	j.Inputs = append(j.Inputs, bundlerInput("kl-stubs/999/g.gemspec", RoleStubGemspec))
	if err := j.Validate(); err == nil {
		t.Errorf("%d inputs accepted", MaxBundlerInputs+1)
	}

	h := strings.Repeat("a", 64)
	mutations := map[string]func(*Job){
		"protocol":                               func(j *Job) { j.Protocol = 4 },
		"no lockfile":                            func(j *Job) { j.Inputs = j.Inputs[1:] },
		"no Gemfile":                             func(j *Job) { j.Inputs = append(j.Inputs[:1], j.Inputs[2:]...) },
		"no Gemfile.pin":                         func(j *Job) { j.Inputs = append(j.Inputs[:2], j.Inputs[3:]...) },
		"a duplicate lockfile":                   func(j *Job) { j.Inputs = append(j.Inputs, j.Inputs[0]) },
		"a duplicate stand-in":                   func(j *Job) { j.Inputs = append(j.Inputs, j.Inputs[3]) },
		"a nested lockfile":                      func(j *Job) { j.Inputs[0].Path = "app/Gemfile.lock" },
		"a lockfile of another name":             func(j *Job) { j.Inputs[0].Path = "Gemfile.pin.lock" },
		"a role off":                             func(j *Job) { j.Inputs[1].Role = RoleLockfile },
		"no role":                                func(j *Job) { j.Inputs[1].Role = "" },
		"the stand-in role on a root file":       func(j *Job) { j.Inputs[2].Role = RoleStubGemspec },
		"a manifest role":                        func(j *Job) { j.Inputs[3].Role = RoleManifest },
		"an unknown role":                        func(j *Job) { j.Inputs[3].Role = "source" },
		"a stand-in at the root":                 func(j *Job) { j.Inputs[3].Path = "kl_stub.gemspec" },
		"a stand-in in a wrong directory":        func(j *Job) { j.Inputs[3].Path = "stubs/0/kl_stub.gemspec" },
		"a stand-in number with a leading zero":  func(j *Job) { j.Inputs[3].Path = "kl-stubs/01/kl_stub.gemspec" },
		"a stand-in number that is not a number": func(j *Job) { j.Inputs[3].Path = "kl-stubs/a/kl_stub.gemspec" },
		"a negative number":                      func(j *Job) { j.Inputs[3].Path = "kl-stubs/-1/kl_stub.gemspec" },
		"a deeper stand-in":                      func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/lib/kl_stub.gemspec" },
		"a stand-in of another type":             func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/kl_stub.rb" },
		"a stand-in name with a slash":           func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/a/b.gemspec" },
		"a stand-in name that starts with a dot": func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/.x.gemspec" },
		"a stand-in name over 100 bytes":         func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/" + strings.Repeat("a", 101) + ".gemspec" },
		"a stand-in name with a space":           func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/a b.gemspec" },
		"a stand-in with no name":                func(j *Job) { j.Inputs[3].Path = "kl-stubs/0/.gemspec" },
		"a path with ..":                         func(j *Job) { j.Inputs[3].Path = "kl-stubs/../0/x.gemspec" },
		"an absolute path":                       func(j *Job) { j.Inputs[1].Path = "/Gemfile" },
		"an undeclared file":                     func(j *Job) { j.Inputs = append(j.Inputs, bundlerInput(".bundle/config", RoleGemfile)) },
		"a size over the file limit":             func(j *Job) { j.Inputs[1].Size = MaxInputFileBytes + 1 },
		"a negative size":                        func(j *Job) { j.Inputs[1].Size = -1 },
		"a total over the limit": func(j *Job) {
			j.Inputs[0].Size, j.Inputs[1].Size, j.Inputs[2].Size = MaxInputFileBytes, MaxInputFileBytes, 1
		},
		"a bad hash":                       func(j *Job) { j.Inputs[1].SHA256 = "xyz" },
		"an upper case hash":               func(j *Job) { j.Inputs[1].SHA256 = strings.ToUpper(h[:60] + "ABCD") },
		"a foreign output":                 func(j *Job) { j.Outputs = []string{"Gemfile.pin.lock"} },
		"a duplicate output":               func(j *Job) { j.Outputs = []string{"Gemfile.lock", "Gemfile.lock"} },
		"no outputs":                       func(j *Job) { j.Outputs = nil },
		"no tool":                          func(j *Job) { j.Tool = nil },
		"the tool of another manager":      func(j *Job) { j.Tool = testTool(ManagerNpm, "11.19.0") },
		"a tarball of bundler":             func(j *Job) { j.Tool.Format, j.Tool.RunWithNode = FormatNpmTgz, true; j.Tool.Path = ToolPath(*j.Tool) },
		"a gem run with node":              func(j *Job) { j.Tool.RunWithNode = true },
		"a gem with another entry":         func(j *Job) { j.Tool.Entry = "exe/bundler" },
		"a tool path off":                  func(j *Job) { j.Tool.Path = "tools/bundler-2.6.9.tgz" },
		"a pre-release tool":               func(j *Job) { j.Tool.Version = "4.1.0.beta3" },
		"a replacement":                    func(j *Job) { j.Replacements = []Input{{Path: "Gemfile.lock", SHA256: h}} },
		"a node runtime":                   func(j *Job) { j.Runtime = testRuntime(ManagerNpm) },
		"a rust runtime":                   func(j *Job) { j.Runtime = Runtime{ID: "rust1.100", Version: "1.100.0"} },
		"a version of another series":      func(j *Job) { j.Runtime.Version = "3.3.14" },
		"pip":                              func(j *Job) { j.Runtime.Pip = "26.2.1" },
		"no rubygems":                      func(j *Job) { j.Runtime.RubyGems = "" },
		"a rubygems that is not a version": func(j *Job) { j.Runtime.RubyGems = "3.6" },
		"a gemrc that is not a hash":       func(j *Job) { j.Runtime.GemrcSHA256 = "zz" },
		"no steps":                         func(j *Job) { j.Steps = nil },
		"only the pin":                     func(j *Job) { j.Steps = j.Steps[:1] },
		"only the relock":                  func(j *Job) { j.Steps = j.Steps[1:] },
		"the steps the other way round":    func(j *Job) { j.Steps[0], j.Steps[1] = j.Steps[1], j.Steps[0] },
		"a third step": func(j *Job) {
			j.Steps = append(j.Steps, Step{ID: "again", Op: OpBundlerRelock})
		},
		"two pins":         func(j *Job) { j.Steps[1] = Step{ID: "pin2", Op: OpBundlerPin, Packages: j.Steps[0].Packages} },
		"a scratch pin":    func(j *Job) { j.Steps[0].Scratch = true },
		"a scratch relock": func(j *Job) { j.Steps[1].Scratch = true },
		"packages on the relock": func(j *Job) {
			j.Steps[1].Packages = []Package{{Name: "rack", From: "3.1.8", Version: "3.1.16"}}
		},
		"no packages in the pin": func(j *Job) { j.Steps[0].Packages = nil },
		"another manager's op":   func(j *Job) { j.Steps[0].Op = OpCargoUpdate },
	}
	for name, mut := range mutations {
		j := goodBundlerJob()
		mut(j)
		if err := j.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func itoa(n int) string {
	var b []byte
	if n == 0 {
		return "0"
	}
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestBundlerRoleOnlyForBundlerAndCargo(t *testing.T) {
	// The roles of a Bundler job do not go on the inputs of another manager.
	for _, role := range []string{RoleGemfile, RoleGemfilePin, RoleStubGemspec} {
		j := goodGradleJob()
		j.Inputs[1].Role = role
		if err := j.Validate(); err == nil {
			t.Errorf("the role %q on a Gradle input accepted", role)
		}
	}
	// A Cargo job takes none of them either.
	c := goodCargoJob()
	c.Inputs[2].Role = RoleStubGemspec
	if err := c.Validate(); err == nil {
		t.Error("the stand-in role on a Cargo input accepted")
	}
}

func TestBundlerPackages(t *testing.T) {
	ok := func(p Package) error {
		j := goodBundlerJob()
		j.Steps[0].Packages = []Package{p}
		return j.Validate()
	}
	for _, p := range []Package{
		{Name: "rack", From: "3.1.8", Version: "3.1.16"},
		{Name: "activesupport", From: "7.1.3.4", Version: "8.0.5.2"},
		{Name: "nokogiri", From: "1.18.0", Version: "1.19.7"},
		{Name: "rails-html-sanitizer", From: "1.0", Version: "1.6.0"},
		{Name: "a.b_c-d", From: "0.1.0", Version: "0.2.0.rc1"},
		{Name: "7zip", From: "1", Version: "2"},
		{Name: strings.Repeat("a", 100), From: "1.0.0", Version: "1.0.1"},
		{Name: "x", From: strings.Repeat("1", 64), Version: "2"},
	} {
		if err := ok(p); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for name, p := range map[string]Package{
		"no name":             {From: "1.0.0", Version: "1.0.1"},
		"a dash first":        {Name: "-p", From: "1.0.0", Version: "1.0.1"},
		"a dot first":         {Name: ".p", From: "1.0.0", Version: "1.0.1"},
		"an underscore first": {Name: "_p", From: "1.0.0", Version: "1.0.1"},
		"a long name":         {Name: strings.Repeat("a", 101), From: "1.0.0", Version: "1.0.1"},
		"a space":             {Name: "r ack", From: "1.0.0", Version: "1.0.1"},
		"an equals sign":      {Name: "rack=3", From: "1.0.0", Version: "1.0.1"},
		"a slash":             {Name: "a/b", From: "1.0.0", Version: "1.0.1"},
		"a non-ASCII name":    {Name: "räck", From: "1.0.0", Version: "1.0.1"},
		"no from":             {Name: "rack", Version: "1.0.1"},
		"no version":          {Name: "rack", From: "1.0.0"},
		"the same version":    {Name: "rack", From: "1.0.0", Version: "1.0.0"},
		"a dash version":      {Name: "rack", From: "1.0.0", Version: "-1.0.1"},
		"a dash from":         {Name: "rack", From: "-1.0.0", Version: "1.0.1"},
		"a requirement":       {Name: "rack", From: "1.0.0", Version: "~> 1.0.1"},
		"an equals version":   {Name: "rack", From: "1.0.0", Version: "= 1.0.1"},
		"a v":                 {Name: "rack", From: "v1.0.0", Version: "v1.0.1"},
		"a letter first":      {Name: "rack", From: "a1", Version: "1.0.1"},
		"a trailing dot":      {Name: "rack", From: "1.0.", Version: "1.0.1"},
		"an empty segment":    {Name: "rack", From: "1..0", Version: "1.0.1"},
		"a dash in a version": {Name: "rack", From: "1.0.0-rc1", Version: "1.0.1"},
		"a plus":              {Name: "rack", From: "1.0.0", Version: "1.0.1+b"},
		"a long version":      {Name: "rack", From: "1", Version: strings.Repeat("1", 65)},
		"at least":            {Name: "rack", From: "1.0.0", Version: "1.0.1", AtLeast: "1.0.0"},
	} {
		if err := ok(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// 64 gems are within the limit of a step, a repeated name is not.
	j := goodBundlerJob()
	j.Steps[0].Packages = nil
	for i := 0; i < MaxBundlerPin; i++ {
		j.Steps[0].Packages = append(j.Steps[0].Packages, Package{Name: "gem" + itoa(i), From: "1.0.0", Version: "1.0.1"})
	}
	if err := j.Validate(); err != nil {
		t.Errorf("%d gems: %v", MaxBundlerPin, err)
	}
	j.Steps[0].Packages = append(j.Steps[0].Packages, Package{Name: "gem100", From: "1.0.0", Version: "1.0.1"})
	if err := j.Validate(); err == nil {
		t.Errorf("%d gems accepted", MaxBundlerPin+1)
	}
	j = goodBundlerJob()
	j.Steps[0].Packages = []Package{{Name: "rack", From: "1.0.0", Version: "1.0.1"}, {Name: "rack", From: "1.0.0", Version: "1.0.2"}}
	if err := j.Validate(); err == nil {
		t.Error("a gem named twice accepted")
	}
}

func TestBundlerResultFits(t *testing.T) {
	// Every input as an output, with the most inputs and the copies after both
	// steps and at the end, is a result of well under what a result holds.
	j := goodBundlerJob()
	j.Inputs = j.Inputs[:3]
	for i := 0; len(j.Inputs) < MaxBundlerInputs; i++ {
		j.Inputs = append(j.Inputs, bundlerInput("kl-stubs/"+itoa(i)+"/"+strings.Repeat("g", 100)+".gemspec", RoleStubGemspec))
	}
	j.Outputs = nil
	for _, in := range j.Inputs {
		j.Outputs = append(j.Outputs, in.Path)
	}
	j.Steps[0].ID = strings.Repeat("s", 32)
	if err := j.Validate(); err != nil {
		t.Errorf("%d inputs returned: %v", MaxBundlerInputs, err)
	}
	// The size of the copies counts: a lockfile that is a third of what a
	// result holds does not fit three times.
	j.Outputs = []string{"Gemfile.lock"}
	j.Inputs[0].Size = MaxOutTotalBytes / 2
	if err := j.Validate(); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("copies over the total size: %v", err)
	}
}

func TestBundlerArgv(t *testing.T) {
	j := goodBundlerJob()
	lib, bundle := BundlerDir+"/lib", BundlerDir+"/exe/bundle"
	for name, c := range map[string]struct {
		step Step
		want []string
	}{
		"pin one gem": {Step{ID: "pin", Op: OpBundlerPin, Packages: []Package{{Name: "rack", From: "3.1.8", Version: "3.1.16"}}},
			[]string{"/usr/local/bin/ruby", "-I", lib, bundle, "lock", "--update", "rack", "--conservative"}},
		"pin gems": {Step{ID: "pin", Op: OpBundlerPin, Packages: []Package{{Name: "rack", From: "3.1.8", Version: "3.1.16"}, {Name: "nokogiri", From: "1.18.0", Version: "1.19.7"}}},
			[]string{"/usr/local/bin/ruby", "-I", lib, bundle, "lock", "--update", "rack", "nokogiri", "--conservative"}},
		"relock": {Step{ID: "relock", Op: OpBundlerRelock},
			[]string{"/usr/local/bin/ruby", "-I", lib, bundle, "lock"}},
	} {
		got, err := Argv(*j, c.step)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q (%v)\nwant %q", name, got, err, c.want)
		}
	}
	for _, a := range []string{"gem", "--local", "install"} {
		for _, step := range j.Steps {
			got, _ := Argv(*j, step)
			if contains(got, a) {
				t.Errorf("the command line of %s has %q", step.ID, a)
			}
		}
	}
	// The ruby is the one of the runtime of the job, whatever its series.
	for _, id := range []string{"ruby3.3", "ruby4.0"} {
		k := *j
		k.Runtime.ID = id
		got, err := Argv(k, j.Steps[1])
		if err != nil || got[0] != "/usr/local/bin/ruby" {
			t.Errorf("%s: %q %v", id, got, err)
		}
	}
	for name, mod := range map[string]func(*Job){
		"no tool":        func(j *Job) { j.Tool = nil },
		"another entry":  func(j *Job) { j.Tool.Entry = "exe/bundler" },
		"a node runtime": func(j *Job) { j.Runtime.ID = "node24" },
	} {
		k := *goodBundlerJob()
		mod(&k)
		if _, err := Argv(k, k.Steps[1]); err == nil {
			t.Errorf("%s: a command line was made", name)
		}
	}
	if _, err := Argv(*j, Step{ID: "pin", Op: OpBundlerPin}); err == nil {
		t.Error("a pin of no gems was given a command line")
	}
}

func TestBundlerInputRole(t *testing.T) {
	for p, want := range map[string]string{
		"Gemfile.lock": RoleLockfile, "Gemfile": RoleGemfile, "Gemfile.pin": RoleGemfilePin,
		"kl-stubs/0/a.gemspec": RoleStubGemspec, "kl-stubs/123456/a-b_c.d.gemspec": RoleStubGemspec,
	} {
		if got, err := BundlerInputRole(p); err != nil || got != want {
			t.Errorf("%q: %q, %v", p, got, err)
		}
	}
	for _, p := range []string{"", "gemfile", "Gemfile.lock/", "Gemfile.lock.bak", "kl-stubs", "kl-stubs/0", "kl-stubs/0/", "kl-stubs/1234567/a.gemspec",
		"kl-stubs/00/a.gemspec", "kl-stubs/0/a.gemspec/", "KL-stubs/0/a.gemspec", "./Gemfile", "a/../Gemfile"} {
		if got, err := BundlerInputRole(p); err == nil {
			t.Errorf("%q has the role %q", p, got)
		}
	}
}

func TestValidRubyGemsVersion(t *testing.T) {
	for _, s := range []string{"3.5.22", "3.6.9", "4.0.20", "10.0.0"} {
		if !ValidRubyGemsVersion(s) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{"", "3", "3.6", "3.6.9.1", "3.6.9.dev", "v3.6.9", "3.6.x", " 3.6.9", "3.6.9\n"} {
		if ValidRubyGemsVersion(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestToolPathOfAGem(t *testing.T) {
	if got := ToolPath(*testTool(ManagerBundler, "2.6.9")); got != "tools/bundler-2.6.9.gem" {
		t.Errorf("path %q", got)
	}
}
