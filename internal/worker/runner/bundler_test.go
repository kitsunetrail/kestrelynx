//go:build unix

package runner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// ---- the gem ----

// gemBytes makes a .gem file: a tar of metadata.gz, data.tar.gz and
// checksums.yaml.gz, where data.tar.gz holds the given entries.
func gemBytes(t *testing.T, outer []tarEntry, data []tarEntry) []byte {
	t.Helper()
	tarGz := func(entries []tarEntry) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, e := range entries {
			typ := e.typ
			if typ == 0 {
				typ = tar.TypeReg
			}
			h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link}
			if typ == tar.TypeReg {
				h.Size = int64(len(e.body))
			}
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if typ == tar.TypeReg {
				tw.Write([]byte(e.body))
			}
		}
		tw.Close()
		gz.Close()
		return buf.Bytes()
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range outer {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		body := e.body
		if e.name == "data.tar.gz" && body == "" && typ == tar.TypeReg {
			body = string(tarGz(data))
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o444, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(body))
		}
	}
	tw.Close()
	return buf.Bytes()
}

var plainGemMembers = []tarEntry{{name: "metadata.gz", body: "m"}, {name: "data.tar.gz"}, {name: "checksums.yaml.gz", body: "c"}}

func writeGem(t *testing.T, outer, data []tarEntry) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bundler.gem")
	if err := os.WriteFile(p, gemBytes(t, outer, data), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUnpackGem(t *testing.T) {
	root := t.TempDir()
	p := writeGem(t, plainGemMembers, []tarEntry{
		{name: "exe/bundle", body: "#!/usr/bin/env ruby\n"}, {name: "lib/bundler.rb", body: "x"}, {name: "lib/bundler/version.rb", body: "y"},
		{name: "empty/", typ: tar.TypeDir},
	})
	if err := unpackGem(p, root, "exe/bundle", smallLimits); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{"exe/bundle": 0o755, "lib/bundler.rb": 0o644, "lib/bundler": os.ModeDir | 0o755, "empty": os.ModeDir | 0o755} {
		st, err := os.Stat(filepath.Join(root, path))
		if err != nil || st.Mode() != mode {
			t.Errorf("%s: %v %v, want %v", path, st, err, mode)
		}
	}
	// metadata.gz and checksums.yaml.gz are not unpacked.
	entries, _ := os.ReadDir(root)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"empty", "exe", "lib"}) {
		t.Errorf("unpacked %v", names)
	}
}

func TestUnpackGemRefuses(t *testing.T) {
	file := func(n, b string) tarEntry { return tarEntry{name: n, body: b} }
	good := []tarEntry{file("exe/bundle", "x")}
	cases := map[string]struct {
		outer  []tarEntry
		data   []tarEntry
		limits unpackLimits
		want   string
	}{
		"symlink":                      {plainGemMembers, append([]tarEntry{file("exe/bundle", "")}, tarEntry{name: "l", typ: tar.TypeSymlink, link: "/etc/passwd"}), smallLimits, "not a regular"},
		"hard link":                    {plainGemMembers, append([]tarEntry{file("exe/bundle", "")}, tarEntry{name: "l", typ: tar.TypeLink, link: "exe/bundle"}), smallLimits, "not a regular"},
		"fifo":                         {plainGemMembers, append([]tarEntry{file("exe/bundle", "")}, tarEntry{name: "f", typ: tar.TypeFifo}), smallLimits, "not a regular"},
		"device":                       {plainGemMembers, append([]tarEntry{file("exe/bundle", "")}, tarEntry{name: "d", typ: tar.TypeChar}), smallLimits, "not a regular"},
		"absolute":                     {plainGemMembers, []tarEntry{file("/etc/x", ""), file("exe/bundle", "")}, smallLimits, "absolute"},
		"dotdot":                       {plainGemMembers, []tarEntry{file("../x", ""), file("exe/bundle", "")}, smallLimits, "invalid element"},
		"dotdot in the middle":         {plainGemMembers, []tarEntry{file("lib/../../x", ""), file("exe/bundle", "")}, smallLimits, "invalid element"},
		"dot":                          {plainGemMembers, []tarEntry{file("./exe/bundle", "")}, smallLimits, "invalid element"},
		"duplicate":                    {plainGemMembers, []tarEntry{file("exe/bundle", "a"), file("exe/bundle", "b")}, smallLimits, "twice"},
		"file then dir":                {plainGemMembers, []tarEntry{file("exe/bundle", ""), file("exe", "")}, smallLimits, "file and a directory"},
		"dir under a file":             {plainGemMembers, []tarEntry{file("a", ""), file("a/b", ""), file("exe/bundle", "")}, smallLimits, "file and a directory"},
		"too many files":               {plainGemMembers, []tarEntry{file("exe/bundle", ""), file("a", ""), file("b", "")}, unpackLimits{Files: 2, Bytes: 100}, "more than 2 entries"},
		"too many bytes":               {plainGemMembers, []tarEntry{file("exe/bundle", strings.Repeat("a", 60)), file("b", strings.Repeat("a", 60))}, unpackLimits{Files: 10, Bytes: 100}, "more than 100 bytes"},
		"no entry":                     {plainGemMembers, []tarEntry{file("lib/bundler.rb", "")}, smallLimits, "no file"},
		"entry is a dir":               {plainGemMembers, []tarEntry{{name: "exe/bundle", typ: tar.TypeDir}}, smallLimits, "no file"},
		"no data":                      {[]tarEntry{file("metadata.gz", "m"), file("checksums.yaml.gz", "c")}, good, smallLimits, "no \"data.tar.gz\""},
		"two data":                     {append(slices.Clone(plainGemMembers), tarEntry{name: "data.tar.gz"}), good, smallLimits, "listed twice"},
		"data is a link":               {[]tarEntry{{name: "data.tar.gz", typ: tar.TypeSymlink, link: "/etc/passwd"}}, good, smallLimits, "not a regular"},
		"a member that is a directory": {[]tarEntry{{name: "metadata.gz", typ: tar.TypeDir}, {name: "data.tar.gz"}}, good, smallLimits, "not a regular"},
		"a member in a directory":      {[]tarEntry{file("x/metadata.gz", "m"), {name: "data.tar.gz"}}, good, smallLimits, "not a plain name"},
		"data that is not gzip":        {[]tarEntry{file("data.tar.gz", "not gzip data at all")}, nil, smallLimits, "gzip"},
	}
	for name, c := range cases {
		err := unpackGem(writeGem(t, c.outer, c.data), t.TempDir(), "exe/bundle", c.limits)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	// A file that is not a tar at all.
	p := filepath.Join(t.TempDir(), "x.gem")
	os.WriteFile(p, []byte("not a tar"), 0o644)
	if err := unpackGem(p, t.TempDir(), "exe/bundle", smallLimits); err == nil {
		t.Error("a file that is not a tar was unpacked")
	}
}

// ---- the environment of the children ----

func TestBundlerChildEnv(t *testing.T) {
	for k, v := range map[string]string{
		"RUBYOPT": "-rx", "RUBYLIB": "/x", "GEM_HOME": "/x", "GEM_PATH": "/x", "GEMRC": "/x", "BUNDLE_GEMFILE": "/x/Gemfile",
		"BUNDLE_MIRROR__ALL": "https://m", "BUNDLE_RUBYGEMS__PKG__GITHUB__COM": "user:token", "BUNDLE_FROZEN": "true", "BUNDLE_DEPLOYMENT": "true",
		"BUNDLE_LOCKFILE": "/x/lock", "BUNDLE_COOLDOWN": "7", "BUNDLE_APP_CONFIG": "/usr/local/bundle", "BUNDLE_USER_HOME": "/x", "HTTPS_PROXY": "http://p",
		"https_proxy": "http://p", "http_proxy": "http://p", "BUNDLE_FORCE_RUBY_PLATFORM": "1", "BUNDLE_PATH": "/x", "RUBYGEMS_GEMDEPS": "-", "BUNDLE_WITHOUT": "x",
	} {
		t.Setenv(k, v)
	}
	c := Config{TmpDir: "/tmp", HomeDir: "/home/worker", Path: "/opt/kestrelynx-tools/bin:/usr/bin:/bin",
		rubyGemDir: "/usr/local/lib/ruby/gems/3.4.0", bundleGemfile: "/tmp/kestrelynx-worker-1/main/Gemfile.pin"}
	got := map[string]string{}
	for _, kv := range c.childEnv(worker.ManagerBundler) {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := got[k]; dup {
			t.Errorf("%s is set twice", k)
		}
		got[k] = v
	}
	want := map[string]string{
		"GEM_HOME": "/home/worker/ruby-gem-home", "GEM_PATH": "/home/worker/ruby-gem-home:/usr/local/lib/ruby/gems/3.4.0",
		"HOME": "/home/worker/ruby-home", "BUNDLE_USER_HOME": "/home/worker/bundle-user-home", "BUNDLE_APP_CONFIG": "/home/worker/bundle-config",
		"GEMRC": "/dev/null", "BUNDLE_SILENCE_ROOT_WARNING": "1", "BUNDLE_GEMFILE": "/tmp/kestrelynx-worker-1/main/Gemfile.pin",
		"PATH": "/opt/kestrelynx-tools/bin:/usr/bin:/bin",
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q (set: %v), want %q", k, g, ok, v)
		}
	}
	for k := range got {
		if (strings.HasPrefix(k, "BUNDLE") || strings.HasPrefix(k, "GEM") || strings.HasPrefix(k, "RUBY")) && want[k] == "" {
			t.Errorf("unexpected variable %s=%s", k, got[k])
		}
	}
	for _, k := range []string{"https_proxy", "HTTPS_PROXY", "http_proxy", "RUBYOPT", "RUBYLIB"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s reached the command", k)
		}
	}
	// A step with no Gemfile of its own sets none, and the other managers get
	// none of it.
	c.bundleGemfile = ""
	for _, kv := range c.childEnv(worker.ManagerBundler) {
		if strings.HasPrefix(kv, "BUNDLE_GEMFILE=") {
			t.Errorf("%s with no Gemfile", kv)
		}
	}
	for _, m := range []worker.Manager{worker.ManagerNpm, worker.ManagerPnpm, worker.ManagerUv, worker.ManagerPip, worker.ManagerGo, worker.ManagerGradle, worker.ManagerCargo} {
		for _, kv := range c.childEnv(m) {
			if strings.HasPrefix(kv, "BUNDLE") || strings.HasPrefix(kv, "GEM") || strings.HasPrefix(kv, "RUBY") {
				t.Errorf("%s env has %s", m, kv)
			}
		}
	}
	// With no default gem directory the path is the empty one alone.
	c.rubyGemDir = ""
	if p := c.rubyGemPath(); p != "/home/worker/ruby-gem-home" {
		t.Errorf("GEM_PATH %q", p)
	}
}

func TestPrepareRubyDirs(t *testing.T) {
	e := newEnv(t)
	if err := e.cfg.prepareRubyDirs(); err != nil {
		t.Fatal(err)
	}
	// Made again over what is there and empty, it is fine; with something in a
	// directory, or a link in its place, it is not.
	if err := e.cfg.prepareRubyDirs(); err != nil {
		t.Errorf("empty directories: %v", err)
	}
	e.write(filepath.Join(e.cfg.HomeDir, "bundle-config", "config"), "BUNDLE_MIRROR__ALL: x\n")
	if err := e.cfg.prepareRubyDirs(); err == nil {
		t.Error("a directory with a settings file accepted")
	}
	e2 := newEnv(t)
	if err := os.Symlink(t.TempDir(), filepath.Join(e2.cfg.HomeDir, "ruby-gem-home")); err != nil {
		t.Fatal(err)
	}
	if err := e2.cfg.prepareRubyDirs(); err == nil {
		t.Error("a link in place of a directory accepted")
	}
}

// ---- what ruby reports ----

func goodProbe(extra ...string) string {
	return strings.Join(append([]string{
		"ruby=3.4.13", "rubygems=3.6.9", "gem_home=/home/worker/ruby-gem-home", "default_dir=/usr/local/lib/ruby/gems/3.4.0",
		"gem_path=/home/worker/ruby-gem-home", "gem_path=/usr/local/lib/ruby/gems/3.4.0", "sysconfdir=/usr/local/etc",
	}, extra...), "\n") + "\n"
}

func TestParseRubyProbe(t *testing.T) {
	p, err := parseRubyProbe(goodProbe("plugin=/usr/local/lib/ruby/gems/3.4.0/gems/rdoc-7.0.4/lib/rubygems_plugin.rb"))
	if err != nil || p.ruby != "3.4.13" || p.rubygems != "3.6.9" || p.sysconfDir != "/usr/local/etc" || len(p.gemPath) != 2 || len(p.plugins) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	for name, out := range map[string]string{
		"empty":            "",
		"a line of no key": goodProbe("junk"),
		"an unknown key":   goodProbe("x=1"),
		"a key twice":      goodProbe("ruby=3.4.13"),
		"no value":         goodProbe("plugin="),
		"no rubygems":      strings.Replace(goodProbe(), "rubygems=3.6.9\n", "", 1),
		"no sysconfdir":    strings.Replace(goodProbe(), "sysconfdir=/usr/local/etc\n", "", 1),
	} {
		if _, err := parseRubyProbe(out); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckRubyProbe(t *testing.T) {
	spec, _ := worker.RuntimeFromID("ruby3.4")
	c := &Config{HomeDir: "/home/worker", rubyGemDir: worker.RubyDefaultGemDir("3.4")}
	gemrc := filepath.Join(t.TempDir(), "etc")
	if err := os.MkdirAll(gemrc, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(gemrc, "gemrc"), []byte("gem: --no-document\n"), 0o644)
	job := &worker.Job{Runtime: worker.Runtime{ID: "ruby3.4", Version: "3.4.13", RubyGems: "3.6.9", GemrcSHA256: sum("gem: --no-document\n")}}
	probe := func(extra ...string) rubyProbe {
		p, err := parseRubyProbe(strings.Replace(goodProbe(extra...), "/usr/local/etc", gemrc, 1))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := c.checkRubyProbe(spec, job, probe()); err != nil {
		t.Fatal(err)
	}
	// What the image has below its default gem directory is not what the job
	// brought.
	if err := c.checkRubyProbe(spec, job, probe("plugin=/usr/local/lib/ruby/gems/3.4.0/gems/rdoc-7.0.4/lib/rubygems_plugin.rb",
		"plugin=/usr/local/lib/ruby/gems/3.4.0/plugins/rdoc_plugin.rb")); err != nil {
		t.Errorf("a plugin of the image: %v", err)
	}
	for name, mod := range map[string]struct {
		extra []string
		job   func(*worker.Job)
		probe func(*rubyProbe)
	}{
		"another ruby":                            {nil, func(j *worker.Job) { j.Runtime.Version = "3.4.12" }, nil},
		"another rubygems":                        {nil, func(j *worker.Job) { j.Runtime.RubyGems = "3.6.8" }, nil},
		"a gemrc that is not the row's":           {nil, func(j *worker.Job) { j.Runtime.GemrcSHA256 = strings.Repeat("0", 64) }, nil},
		"a gemrc where the row has none":          {nil, func(j *worker.Job) { j.Runtime.GemrcSHA256 = "" }, nil},
		"no gemrc where the row has one":          {nil, nil, func(p *rubyProbe) { p.sysconfDir = t.TempDir() }},
		"a relative sysconfdir":                   {nil, nil, func(p *rubyProbe) { p.sysconfDir = "etc" }},
		"an unclean sysconfdir":                   {nil, nil, func(p *rubyProbe) { p.sysconfDir = gemrc + "/../etc" }},
		"another default dir":                     {nil, nil, func(p *rubyProbe) { p.defaultDir = "/usr/local/lib/ruby/gems/3.3.0" }},
		"another gem home":                        {nil, nil, func(p *rubyProbe) { p.gemHome = "/usr/local/bundle" }},
		"a third gem directory":                   {nil, nil, func(p *rubyProbe) { p.gemPath = append(p.gemPath, "/usr/local/bundle") }},
		"the image's gem directory":               {nil, nil, func(p *rubyProbe) { p.gemPath = []string{"/home/worker/ruby-gem-home", "/usr/local/bundle"} }},
		"a plugin in the gem home":                {[]string{"plugin=/home/worker/ruby-gem-home/gems/x-1/lib/rubygems_plugin.rb"}, nil, nil},
		"a plugin in the plugin directory":        {[]string{"plugin=/home/worker/ruby-gem-home/plugins/x_plugin.rb"}, nil, nil},
		"a plugin of the image's gem directory":   {[]string{"plugin=/usr/local/bundle/gems/x-1/lib/rubygems_plugin.rb"}, nil, nil},
		"a plugin in another version's directory": {[]string{"plugin=/usr/local/lib/ruby/gems/3.3.0/gems/x-1/lib/rubygems_plugin.rb"}, nil, nil},
		"a plugin beside the default directory":   {[]string{"plugin=/usr/local/lib/ruby/gems/3.4.0x/plugins/x_plugin.rb"}, nil, nil},
		"a plugin in another Gem.path directory":  {[]string{"plugin=/usr/local/bundle/plugins/x_plugin.rb"}, nil, nil},
	} {
		j := *job
		if mod.job != nil {
			mod.job(&j)
		}
		p := probe(mod.extra...)
		if mod.probe != nil {
			mod.probe(&p)
		}
		if err := c.checkRubyProbe(spec, &j, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A row with no gemrc accepts an image with none.
	none := *job
	none.Runtime.GemrcSHA256 = ""
	p := probe()
	p.sysconfDir = t.TempDir()
	if err := c.checkRubyProbe(spec, &none, p); err != nil {
		t.Errorf("no gemrc, none expected: %v", err)
	}
	// A link where the gemrc would be counts as a file that is there.
	if err := os.Symlink("/nonexistent", filepath.Join(p.sysconfDir, "gemrc")); err != nil {
		t.Fatal(err)
	}
	if err := c.checkRubyProbe(spec, &none, p); err == nil {
		t.Error("a dangling link as the gemrc accepted")
	}
}

func TestCheckBundlerReport(t *testing.T) {
	lib := "/opt/kestrelynx-tools/bundler/lib"
	good := "version=2.6.9\nloaded=" + lib + "/bundler/version.rb\n"
	if err := checkBundlerReport(good, "2.6.9", lib); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"another version":         strings.Replace(good, "2.6.9", "2.6.8", 1),
		"a longer version":        strings.Replace(good, "2.6.9", "2.6.99", 1),
		"the image's bundler":     "version=2.6.9\nloaded=/usr/local/lib/ruby/gems/3.4.0/gems/bundler-2.6.9/lib/bundler/version.rb\n",
		"a sibling directory":     "version=2.6.9\nloaded=/opt/kestrelynx-tools/bundler/lib-x/bundler/version.rb\n",
		"the directory itself":    "version=2.6.9\nloaded=" + lib + "\n",
		"a path with ..":          "version=2.6.9\nloaded=" + lib + "/../../x/bundler/version.rb\n",
		"a relative path":         "version=2.6.9\nloaded=lib/bundler/version.rb\n",
		"no file":                 "version=2.6.9\n",
		"no version":              "loaded=" + lib + "/bundler/version.rb\n",
		"two files":               good + "loaded=" + lib + "/bundler/version.rb\n",
		"two versions":            good + "version=2.6.9\n",
		"something else":          good + "x\n",
		"the output of --version": "Bundler version 2.6.9\n",
		"nothing":                 "",
	} {
		if err := checkBundlerReport(out, "2.6.9", lib); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A path through a link to the directory is the directory.
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "lib")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := checkBundlerReport("version=1.0.0\nloaded="+real+"/bundler/version.rb\n", "1.0.0", link); err != nil {
		t.Errorf("the real path of a linked lib: %v", err)
	}
}

// ---- the pins and the lockfile ----

func TestBundlerPinMovesTheLockfileBack(t *testing.T) {
	tree := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(tree, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	exists := func(name string) bool { _, err := os.Lstat(filepath.Join(tree, name)); return err == nil }
	write("Gemfile.lock", "old\n")
	cfg := &Config{}
	pin, err := beginBundlerStep(cfg, worker.Step{ID: "pin", Op: worker.OpBundlerPin}, tree)
	if err != nil || pin == nil {
		t.Fatalf("%v %v", pin, err)
	}
	if cfg.bundleGemfile != filepath.Join(tree, "Gemfile.pin") || read("Gemfile.pin.lock") != "old\n" {
		t.Fatalf("gemfile %q, pin lock %q", cfg.bundleGemfile, read("Gemfile.pin.lock"))
	}
	write("Gemfile.pin.lock", "new\n")
	if err := pin.finish(true); err != nil {
		t.Fatal(err)
	}
	if read("Gemfile.lock") != "new\n" || exists("Gemfile.pin.lock") {
		t.Errorf("lock %q, pin lock there: %v", read("Gemfile.lock"), exists("Gemfile.pin.lock"))
	}

	// A step that failed leaves Gemfile.lock as it was and no pin lockfile.
	pin, err = beginBundlerStep(cfg, worker.Step{ID: "pin", Op: worker.OpBundlerPin}, tree)
	if err != nil {
		t.Fatal(err)
	}
	write("Gemfile.pin.lock", "half written\n")
	if err := pin.finish(false); err != nil {
		t.Fatal(err)
	}
	if read("Gemfile.lock") != "new\n" || exists("Gemfile.pin.lock") {
		t.Errorf("after a failed step: lock %q, pin lock there: %v", read("Gemfile.lock"), exists("Gemfile.pin.lock"))
	}
	// A failed step that wrote nothing is fine too.
	pin, _ = beginBundlerStep(cfg, worker.Step{ID: "pin", Op: worker.OpBundlerPin}, tree)
	os.Remove(filepath.Join(tree, "Gemfile.pin.lock"))
	if err := pin.finish(false); err != nil {
		t.Errorf("no pin lockfile after a failure: %v", err)
	}

	// A step that succeeded but left no lockfile, or something that is not a
	// plain file, is not a success.
	pin, _ = beginBundlerStep(cfg, worker.Step{ID: "pin", Op: worker.OpBundlerPin}, tree)
	os.Remove(filepath.Join(tree, "Gemfile.pin.lock"))
	if err := pin.finish(true); err == nil {
		t.Error("a success with no pin lockfile accepted")
	}
	pin, _ = beginBundlerStep(cfg, worker.Step{ID: "pin", Op: worker.OpBundlerPin}, tree)
	os.Remove(filepath.Join(tree, "Gemfile.pin.lock"))
	if err := os.Symlink("/etc/passwd", filepath.Join(tree, "Gemfile.pin.lock")); err != nil {
		t.Fatal(err)
	}
	if err := pin.finish(true); err == nil || exists("Gemfile.pin.lock") {
		t.Errorf("a link as the pin lockfile: %v (still there: %v)", err, exists("Gemfile.pin.lock"))
	}
	if read("Gemfile.lock") != "new\n" {
		t.Errorf("Gemfile.lock became %q", read("Gemfile.lock"))
	}

	// The step without pins reads the Gemfile and makes no copy.
	cfg = &Config{}
	if pin, err := beginBundlerStep(cfg, worker.Step{ID: "relock", Op: worker.OpBundlerRelock}, tree); pin != nil || err != nil || cfg.bundleGemfile != filepath.Join(tree, "Gemfile") {
		t.Errorf("relock: %v %v %q", pin, err, cfg.bundleGemfile)
	}
	if exists("Gemfile.pin.lock") {
		t.Error("the relock step made a pin lockfile")
	}
	// A pin lockfile that is already there is not overwritten.
	write("Gemfile.pin.lock", "x")
	if _, err := beginBundlerStep(&Config{}, worker.Step{ID: "pin", Op: worker.OpBundlerPin}, tree); err == nil {
		t.Error("a pin lockfile that was already there accepted")
	}
}

// ---- a job with a fake ruby ----

// fakeBundle is the exe/bundle of the fake gem: it records its command line,
// the Gemfile it was given and its environment, and appends to the lockfile
// of that Gemfile, as Bundler names it.
const fakeBundle = `#!/bin/sh
{ echo "ARGS=$*"; echo "GEMFILE=$BUNDLE_GEMFILE"; echo "PWD=$PWD"; n=0; for d in "$GEM_HOME" "$HOME" "$BUNDLE_USER_HOME" "$BUNDLE_APP_CONFIG"; do n=$((n + $(ls -A "$d" | wc -l))); done; echo "DIRS=$n"; env | sort; echo "FILES=$(ls -A | tr '\n' ' ')"; echo "---"; } >> %[1]s
case "$BUNDLE_GEMFILE" in *Gemfile.pin) lock=Gemfile.pin.lock ;; *) lock=Gemfile.lock ;; esac
[ -f "$lock" ] || { echo "no $lock" >&2; exit 3; }
echo "# $1" >> "$lock"
%[2]s
`

// fakeRuby answers the two scripts of the program and starts the file it is
// given first, as ruby does.
const fakeRuby = `#!/bin/sh
case "$1" in
-e)
cat <<'PROBE'
%[1]sPROBE
exit 0
;;
-I)
  if [ "$3" = "-e" ]; then printf 'version=%%s\nloaded=%%s/bundler/version.rb\n' %[2]s "$2"; exit 0; fi
  script="$3"; shift 3
  exec sh "$script" "$@"
;;
esac
exit 9
`

type bundlerEnv struct {
	*env
	record, gemrc string
	tool          *worker.Tool
	version       string
}

var bundlerFiles = []struct{ path, role, content string }{
	{"Gemfile.lock", worker.RoleLockfile, "GEM\n  specs:\n    rack (3.1.8)\n"},
	{"Gemfile", worker.RoleGemfile, "gem 'rack'\n"},
	{"Gemfile.pin", worker.RoleGemfilePin, "gem 'rack', '= 3.1.16'\n"},
	{"kl-stubs/0/kl_stub.gemspec", worker.RoleStubGemspec, "Gem::Specification.new\n"},
}

// bundlerFixture is a work directory with a gem as the main process places it
// and a fake ruby in its place in the image; extra is added to the fake
// bundle script.
func bundlerFixture(t *testing.T, extra string) (*bundlerEnv, *worker.Job) {
	t.Helper()
	spec, ok := worker.LookupRuntime("ruby3.4")
	if !ok || !spec.HasImage() {
		t.Fatal("no ruby3.4 row with an image in the table")
	}
	e := newEnv(t)
	b := &bundlerEnv{env: e, record: filepath.Join(t.TempDir(), "record"), version: "2.6.9"}
	e.cfg.BinDir = filepath.Join(e.cfg.TmpDir, "tools", "bin")
	e.cfg.Path = e.cfg.BinDir + ":/usr/bin:/bin"
	toolsRoot := filepath.Join(e.cfg.TmpDir, "tools")
	if err := os.MkdirAll(toolsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	old := worker.BundlerDir
	worker.BundlerDir = filepath.Join(toolsRoot, "bundler")
	t.Cleanup(func() { worker.BundlerDir = old })

	// The system gemrc of the fake image.
	etc := filepath.Join(t.TempDir(), "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	gemrcBody := "gem: --no-document\n"
	e.write(filepath.Join(etc, "gemrc"), gemrcBody)
	probe := fmt.Sprintf("ruby=%s\nrubygems=%s\ngem_home=%s\ndefault_dir=%s\ngem_path=%s\ngem_path=%s\nsysconfdir=%s\n",
		spec.Version, spec.RubyGems, filepath.Join(e.cfg.HomeDir, "ruby-gem-home"), worker.RubyDefaultGemDir("3.4"),
		filepath.Join(e.cfg.HomeDir, "ruby-gem-home"), worker.RubyDefaultGemDir("3.4"), etc)
	ruby := filepath.Join(t.TempDir(), "ruby")
	e.write(ruby, fmt.Sprintf(fakeRuby, probe, "'"+b.version+"'"))
	if err := os.Chmod(ruby, 0o755); err != nil {
		t.Fatal(err)
	}
	e.cfg.Environment = &EnvironmentConfig{
		SkipSelfCheck: true, ToolsRoot: toolsRoot, ArchiveUID: uint32(os.Getuid()), VersionTimeout: 10 * time.Second,
		Interpreter: func(worker.RuntimeSpec) string { return worker.RubyExecutable },
		// The directory of the default gems of the fake image is not on this
		// machine.
		Stat: func(p string) (fs.FileInfo, error) {
			if p == worker.RubyDefaultGemDir("3.4") {
				return os.Stat(t.TempDir())
			}
			return os.Stat(p)
		},
	}
	oldRuby := worker.RubyExecutable
	worker.RubyExecutable = ruby
	t.Cleanup(func() { worker.RubyExecutable = oldRuby })

	gem := gemBytes(t, plainGemMembers, []tarEntry{
		{name: "exe/bundle", body: fmt.Sprintf(fakeBundle, b.record, extra)}, {name: "lib/bundler.rb", body: "x"}, {name: "lib/bundler/version.rb", body: "y"},
	})
	h256, h512 := sha256.Sum256(gem), sha512.Sum512(gem)
	tool := &worker.Tool{Name: worker.ManagerBundler, Version: b.version, Format: worker.FormatGem, Entry: worker.BundlerEntry,
		Size: int64(len(gem)), SHA256: hex.EncodeToString(h256[:]), SHA512: hex.EncodeToString(h512[:])}
	tool.Path = worker.ToolPath(*tool)
	b.tool = tool
	if err := os.MkdirAll(filepath.Join(e.cfg.WorkDir, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.cfg.WorkDir, tool.Path), gem, 0o644); err != nil {
		t.Fatal(err)
	}

	rt := spec.JobRuntime()
	rt.GemrcSHA256 = sum(gemrcBody)
	job := &worker.Job{
		Protocol: worker.ProtocolVersion, Manager: worker.ManagerBundler, Runtime: rt, Tool: tool,
		Steps: []worker.Step{
			{ID: "pin", Op: worker.OpBundlerPin, Packages: []worker.Package{{Name: "rack", From: "3.1.8", Version: "3.1.16"}, {Name: "rake", From: "13.0.0", Version: "13.0.6"}}},
			{ID: "relock", Op: worker.OpBundlerRelock},
		},
		DeadlineSeconds: 30,
	}
	for _, f := range bundlerFiles {
		p := filepath.Join(e.cfg.WorkDir, "src", filepath.FromSlash(f.path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		e.write(p, f.content)
		job.Inputs = append(job.Inputs, worker.Input{Path: f.path, Size: int64(len(f.content)), SHA256: sum(f.content), Role: f.role})
		job.Outputs = append(job.Outputs, f.path)
	}
	return b, job
}

// runs returns what the fake bundle recorded for each of its runs.
func (b *bundlerEnv) runs() []map[string]string {
	b.t.Helper()
	data, err := os.ReadFile(b.record)
	if err != nil {
		b.t.Fatalf("bundle did not run: %v", err)
	}
	var out []map[string]string
	for _, block := range strings.Split(strings.TrimSpace(string(data)), "---\n") {
		if strings.TrimSpace(block) == "" {
			continue
		}
		m := map[string]string{}
		for _, l := range strings.Split(strings.TrimSpace(block), "\n") {
			k, v, _ := strings.Cut(l, "=")
			m[k] = v
		}
		out = append(out, m)
	}
	return out
}

func TestBundlerJobRunsPinThenRelock(t *testing.T) {
	b, job := bundlerFixture(t, "")
	t.Setenv("RUBYOPT", "-rx")
	t.Setenv("BUNDLE_MIRROR__ALL", "https://m")
	t.Setenv("BUNDLE_FROZEN", "true")
	res, err := b.run(job)
	if err != nil || res == nil || res.Status != worker.StatusCompleted {
		t.Fatalf("err %v result %+v", err, res)
	}
	lib, bundle := worker.BundlerDir+"/lib", worker.BundlerDir+"/exe/bundle"
	if len(res.Steps) != 2 ||
		strings.Join(res.Steps[0].Argv, " ") != strings.Join([]string{b.cfgRuby(), "-I", lib, bundle, "lock", "--update", "rack", "rake", "--conservative"}, " ") ||
		strings.Join(res.Steps[1].Argv, " ") != strings.Join([]string{b.cfgRuby(), "-I", lib, bundle, "lock"}, " ") {
		t.Errorf("steps %+v", res.Steps)
	}
	runs := b.runs()
	if len(runs) != 2 {
		t.Fatalf("bundle ran %d times", len(runs))
	}
	if runs[0]["ARGS"] != "lock --update rack rake --conservative" || runs[1]["ARGS"] != "lock" {
		t.Errorf("args %q %q", runs[0]["ARGS"], runs[1]["ARGS"])
	}
	if !strings.HasSuffix(runs[0]["GEMFILE"], "/main/Gemfile.pin") || !strings.HasSuffix(runs[1]["GEMFILE"], "/main/Gemfile") {
		t.Errorf("gemfiles %q %q", runs[0]["GEMFILE"], runs[1]["GEMFILE"])
	}
	for i, r := range runs {
		if r["DIRS"] != "0" {
			t.Errorf("run %d: the directories it was given are not empty (%s entries)", i, r["DIRS"])
		}
		for k, v := range map[string]string{
			"GEM_HOME": filepath.Join(b.cfg.HomeDir, "ruby-gem-home"), "HOME": filepath.Join(b.cfg.HomeDir, "ruby-home"),
			"BUNDLE_USER_HOME": filepath.Join(b.cfg.HomeDir, "bundle-user-home"), "BUNDLE_APP_CONFIG": filepath.Join(b.cfg.HomeDir, "bundle-config"),
			"GEMRC": "/dev/null", "BUNDLE_SILENCE_ROOT_WARNING": "1",
			"GEM_PATH": filepath.Join(b.cfg.HomeDir, "ruby-gem-home") + ":" + worker.RubyDefaultGemDir("3.4"),
		} {
			if r[k] != v {
				t.Errorf("run %d: %s = %q, want %q", i, k, r[k], v)
			}
		}
		for _, k := range []string{"RUBYOPT", "BUNDLE_MIRROR__ALL", "BUNDLE_FROZEN", "RUBYLIB"} {
			if v, ok := r[k]; ok {
				t.Errorf("run %d: %s=%s reached bundle", i, k, v)
			}
		}
	}
	// The first run saw the copy of the lockfile for its Gemfile, the second
	// did not.
	if !strings.Contains(runs[0]["FILES"], "Gemfile.pin.lock") || strings.Contains(runs[1]["FILES"], "Gemfile.pin.lock") {
		t.Errorf("files %q / %q", runs[0]["FILES"], runs[1]["FILES"])
	}
	// The lockfile carries what both runs wrote, and no other file changed.
	want := bundlerFiles[0].content + "# lock\n# lock\n"
	if got := b.read("final", "Gemfile.lock"); got != want {
		t.Errorf("lockfile %q, want %q", got, want)
	}
	if got := b.read("steps", "pin", "Gemfile.lock"); got != bundlerFiles[0].content+"# lock\n" {
		t.Errorf("lockfile after the pin %q", got)
	}
	for _, f := range bundlerFiles[1:] {
		for _, dir := range [][]string{{"final"}, {"steps", "pin"}, {"steps", "relock"}} {
			if got := b.read(append(dir, f.path)...); got != f.content {
				t.Errorf("%v %s = %q", dir, f.path, got)
			}
		}
	}
	for _, name := range b.files() {
		if strings.Contains(name, "Gemfile.pin.lock") {
			t.Errorf("%s was returned", name)
		}
	}
	// The gem was unpacked where the command line names it and the image's own
	// directory of gems was not written.
	if _, err := os.Stat(bundle); err != nil {
		t.Errorf("the gem is not unpacked: %v", err)
	}
}

func (b *bundlerEnv) cfgRuby() string { return worker.RubyExecutable }

func (b *bundlerEnv) files() []string {
	var out []string
	for name := range b.env.files {
		out = append(out, name)
	}
	return out
}

func TestBundlerJobFailsWhenThePinFails(t *testing.T) {
	b, job := bundlerFixture(t, `case "$1" in lock) [ -n "$FAIL_NEVER" ] || exit 7 ;; esac`)
	res, _ := b.run(job)
	if res == nil || res.Status != worker.StatusStepFailed || len(res.Steps) != 1 || res.Steps[0].ExitCode != 7 {
		t.Fatalf("result %+v", res)
	}
	if len(b.runs()) != 1 {
		t.Error("the relock ran after a failed pin")
	}
}

func TestBundlerJobRefusals(t *testing.T) {
	cases := map[string]struct {
		extra  string
		reason string
	}{
		"the Gemfile changed":    {`echo "gem 'evil'" > Gemfile`, worker.ReasonInputModified},
		"Gemfile.pin changed":    {`echo "gem 'evil'" > Gemfile.pin`, worker.ReasonInputModified},
		"a stand-in changed":     {`echo "x" >> kl-stubs/0/kl_stub.gemspec`, worker.ReasonInputModified},
		"a stand-in removed":     {`rm kl-stubs/0/kl_stub.gemspec`, worker.ReasonInputModified},
		"a file left behind":     {`echo x > extra.rb`, worker.ReasonUnexpectedFiles},
		"a settings directory":   {`mkdir .bundle`, worker.ReasonUnexpectedFiles},
		"a lockfile of the pins": {`echo x > Gemfile.pin.lock.bak`, worker.ReasonUnexpectedFiles},
	}
	for name, c := range cases {
		b, job := bundlerFixture(t, c.extra)
		res, _ := b.run(job)
		if res == nil || res.Status != worker.StatusStepFailed || len(res.Steps) == 0 || res.Steps[len(res.Steps)-1].Reason != c.reason {
			t.Errorf("%s: %+v", name, res)
		}
	}
	// A pin lockfile that the step leaves besides the one it was given is not
	// returned; the step that made it and moved it back is the only one.
	b, job := bundlerFixture(t, `case "$BUNDLE_GEMFILE" in *Gemfile.pin) ;; *) cp Gemfile.lock Gemfile.pin.lock ;; esac`)
	res, _ := b.run(job)
	if res == nil || res.Status != worker.StatusStepFailed || res.Steps[len(res.Steps)-1].Reason != worker.ReasonUnexpectedFiles {
		t.Errorf("a Gemfile.pin.lock left by the relock: %+v", res)
	}
}

func TestBundlerEnvironmentRefusals(t *testing.T) {
	cases := map[string]struct {
		change func(*bundlerEnv, *worker.Job)
		status worker.Status
		want   string
	}{
		"the default gem directory is not there": {func(b *bundlerEnv, j *worker.Job) {
			b.cfg.Environment.Stat = func(string) (fs.FileInfo, error) { return nil, os.ErrNotExist }
		}, worker.StatusEnvironmentRejected, "not in"},
		"the default gem directory is a file": {func(b *bundlerEnv, j *worker.Job) {
			b.cfg.Environment.Stat = func(string) (fs.FileInfo, error) { return os.Stat(os.Args[0]) }
		}, worker.StatusEnvironmentRejected, "not in"},
		"ruby reports another version": {func(b *bundlerEnv, j *worker.Job) { j.Runtime.Version = "3.4.12" }, worker.StatusEnvironmentRejected, "reports"},
		"rubygems another version":     {func(b *bundlerEnv, j *worker.Job) { j.Runtime.RubyGems = "3.6.8" }, worker.StatusEnvironmentRejected, "RubyGems reports"},
		"another gemrc":                {func(b *bundlerEnv, j *worker.Job) { j.Runtime.GemrcSHA256 = strings.Repeat("0", 64) }, worker.StatusEnvironmentRejected, "not the file"},
		"ruby missing": {func(b *bundlerEnv, j *worker.Job) {
			worker.RubyExecutable = "/nonexistent/ruby"
		}, worker.StatusEnvironmentRejected, "not there"},
		"a plugin": {func(b *bundlerEnv, j *worker.Job) {
			ruby := b.cfgRuby()
			data, _ := os.ReadFile(ruby)
			b.write(ruby, strings.Replace(string(data), "sysconfdir=", "plugin="+filepath.Join(b.cfg.HomeDir, "ruby-gem-home/plugins/x_plugin.rb")+"\nsysconfdir=", 1))
		}, worker.StatusEnvironmentRejected, "plugin"},
		"a gem directory with something in it": {func(b *bundlerEnv, j *worker.Job) {
			os.MkdirAll(filepath.Join(b.cfg.HomeDir, "ruby-gem-home", "gems"), 0o755)
		}, worker.StatusEnvironmentRejected, "not an empty directory"},
		"bundler reports another version": {func(b *bundlerEnv, j *worker.Job) {
			j.Tool.Version = "2.6.8"
			j.Tool.Path = worker.ToolPath(*j.Tool)
			os.Rename(filepath.Join(b.cfg.WorkDir, "tools", "bundler-2.6.9.gem"), filepath.Join(b.cfg.WorkDir, j.Tool.Path))
		}, worker.StatusInputRejected, "reports"},
		"gem altered": {func(b *bundlerEnv, j *worker.Job) {
			os.WriteFile(filepath.Join(b.cfg.WorkDir, j.Tool.Path), []byte("changed"), 0o644)
		}, worker.StatusInputRejected, "bytes"},
		"gem hash differs":       {func(b *bundlerEnv, j *worker.Job) { j.Tool.SHA256 = strings.Repeat("0", 64) }, worker.StatusInputRejected, "hashes"},
		"gem missing":            {func(b *bundlerEnv, j *worker.Job) { os.Remove(filepath.Join(b.cfg.WorkDir, j.Tool.Path)) }, worker.StatusInputRejected, "no such file"},
		"gem unpacked elsewhere": {func(b *bundlerEnv, j *worker.Job) { worker.BundlerDir = "/opt/other/bundler" }, worker.StatusInputRejected, "look for it"},
	}
	for name, c := range cases {
		b, job := bundlerFixture(t, "")
		c.change(b, job)
		res, _ := b.run(job)
		if res == nil || res.Status != c.status || !strings.Contains(res.Error, c.want) {
			t.Errorf("%s: %+v, want %s containing %q", name, res, c.status, c.want)
		}
		if res != nil && len(res.Steps) != 0 {
			t.Errorf("%s: a step ran", name)
		}
	}
}

func TestBundlerJobWithAnImageBundlerLoaded(t *testing.T) {
	// The Bundler that loads is not the unpacked one: the job does not start.
	b, job := bundlerFixture(t, "")
	ruby := b.cfgRuby()
	data, _ := os.ReadFile(ruby)
	b.write(ruby, strings.Replace(string(data), `"$2"; exit 0`, `"/usr/local/lib/ruby/gems/3.4.0/gems/bundler-2.6.9/lib"; exit 0`, 1))
	res, _ := b.run(job)
	if res == nil || res.Status != worker.StatusInputRejected || !strings.Contains(res.Error, "not from the unpacked gem") {
		t.Errorf("%+v", res)
	}
}

func TestNeedsReadOnlyRoot(t *testing.T) {
	for m, want := range map[worker.Manager]bool{
		worker.ManagerCargo: true, worker.ManagerBundler: true, worker.ManagerComposer: true,
		worker.ManagerNpm: false, worker.ManagerPnpm: false, worker.ManagerUv: false, worker.ManagerPip: false, worker.ManagerGo: false, worker.ManagerGradle: false,
	} {
		if got := needsReadOnlyRoot(m); got != want {
			t.Errorf("needsReadOnlyRoot(%s) = %v", m, got)
		}
	}
}
