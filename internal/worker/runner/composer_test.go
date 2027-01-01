//go:build unix

package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// ---- the environment of the children ----

func TestComposerChildEnv(t *testing.T) {
	for k, v := range map[string]string{
		"COMPOSER": "/x/other.json", "COMPOSER_HOME": "/tmp", "COMPOSER_CACHE_DIR": "/x", "COMPOSER_AUTH": `{"github-oauth":{"github.com":"t"}}`,
		"COMPOSER_VENDOR_DIR": "/x", "COMPOSER_POLICY_BLOCK_INSECURE": "0", "COMPOSER_POLICY_ADVISORIES": "ignore", "COMPOSER_NO_BLOCKING": "1",
		"COMPOSER_WITH_ALL_DEPENDENCIES": "1", "COMPOSER_ALLOW_SUPERUSER": "1", "COMPOSER_ROOT_VERSION": "9.9.9", "COMPOSER_NO_INTERACTION": "0",
		"COMPOSER_DISABLE_NETWORK": "1", "COMPOSER_MEMORY_LIMIT": "1", "COMPOSER_PROCESS_TIMEOUT": "1", "COMPOSER_MIRROR_PATH_REPOS": "1",
		"COMPOSER_BIN_DIR": "/x", "COMPOSER_DISABLE_XDEBUG_WARN": "1", "COMPOSER_IGNORE_PLATFORM_REQ": "ext-x", "COMPOSER_NO_AUDIT": "0",
		"PHP_INI_SCAN_DIR": "/x", "PHPRC": "/x", "PHP_INI_DIR": "/x", "PHP_VERSION": "7", "PHPIZE_DEPS": "x",
		"HTTPS_PROXY": "http://p", "https_proxy": "http://p", "HTTP_PROXY": "http://p", "http_proxy": "http://p", "NO_PROXY": "x", "ALL_PROXY": "http://p",
		"CGI_HTTP_PROXY": "http://p", "http_proxy_request_fulluri": "1", "SSL_CERT_FILE": "/x", "SSL_CERT_DIR": "/x", "CURL_CA_BUNDLE": "/x",
		"GIT_SSH_COMMAND": "x", "GIT_CONFIG_GLOBAL": "/x", "GITHUB_TOKEN": "t", "XDEBUG_MODE": "debug", "TZ": "x",
	} {
		t.Setenv(k, v)
	}
	c := Config{TmpDir: "/tmp", HomeDir: "/home/worker", Path: "/opt/kestrelynx-tools/bin:/usr/bin:/bin"}
	got := map[string]string{}
	for _, kv := range c.childEnv(worker.ManagerComposer) {
		k, v, _ := strings.Cut(kv, "=")
		if _, dup := got[k]; dup {
			t.Errorf("%s is set twice", k)
		}
		got[k] = v
	}
	want := map[string]string{
		"COMPOSER_HOME": "/home/worker/composer-home", "COMPOSER_CACHE_DIR": "/home/worker/composer-cache",
		"COMPOSER_ROOT_VERSION": "dev-main", "COMPOSER_NO_INTERACTION": "1",
		"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/worker", "TMPDIR": "/tmp",
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q (set: %v), want %q", k, g, ok, v)
		}
	}
	// Every variable of the environment is one the program sets itself: none
	// of the above is passed on from the program's own environment.
	allowed := map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "TERM": true, "NO_COLOR": true,
		"XDG_CACHE_HOME": true, "XDG_DATA_HOME": true, "XDG_CONFIG_HOME": true, "XDG_STATE_HOME": true}
	for k := range got {
		if _, set := want[k]; !set && !allowed[k] {
			t.Errorf("unexpected variable %s=%s", k, got[k])
		}
		if strings.HasPrefix(k, "COMPOSER") && want[k] == "" {
			t.Errorf("unexpected variable %s=%s", k, got[k])
		}
		if strings.HasPrefix(k, "PHP") || strings.Contains(strings.ToLower(k), "proxy") {
			t.Errorf("%s reached the command", k)
		}
	}
	// The other managers get none of it.
	for _, m := range []worker.Manager{worker.ManagerNpm, worker.ManagerPnpm, worker.ManagerUv, worker.ManagerPip, worker.ManagerGo, worker.ManagerGradle, worker.ManagerCargo, worker.ManagerBundler} {
		for _, kv := range c.childEnv(m) {
			if strings.HasPrefix(kv, "COMPOSER") || strings.HasPrefix(kv, "PHP") {
				t.Errorf("%s env has %s", m, kv)
			}
		}
	}
}

func TestPrepareComposerDirs(t *testing.T) {
	e := newEnv(t)
	if err := e.cfg.prepareComposerDirs(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"composer-home", "composer-cache"} {
		if st, err := os.Stat(filepath.Join(e.cfg.HomeDir, name)); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", name, st, err)
		}
	}
	// Made again over what is there and empty, it is fine; with something in a
	// directory, or a link in its place, it is not.
	if err := e.cfg.prepareComposerDirs(); err != nil {
		t.Errorf("empty directories: %v", err)
	}
	e.write(filepath.Join(e.cfg.HomeDir, "composer-home", "auth.json"), `{"github-oauth":{}}`)
	if err := e.cfg.prepareComposerDirs(); err == nil {
		t.Error("a home with an auth.json accepted")
	}
	e2 := newEnv(t)
	if err := os.Symlink(t.TempDir(), filepath.Join(e2.cfg.HomeDir, "composer-cache")); err != nil {
		t.Fatal(err)
	}
	if err := e2.cfg.prepareComposerDirs(); err == nil {
		t.Error("a link in place of a directory accepted")
	}
}

// ---- what php and composer report ----

func goodComposerProbe(extra ...string) string {
	return strings.Join(append([]string{"php=8.5.13", "composer=2.11.3", "plugin_api=2.11.0", "runtime_api=2.2.2"}, extra...), "\n") + "\n"
}

func TestParseComposerProbe(t *testing.T) {
	p, err := parseComposerProbe(goodComposerProbe())
	if err != nil || p.php != "8.5.13" || p.composer != "2.11.3" || p.pluginAPI != "2.11.0" || p.runtimeAPI != "2.2.2" {
		t.Fatalf("%+v %v", p, err)
	}
	for name, out := range map[string]string{
		"empty":            "",
		"a line of no key": goodComposerProbe("junk"),
		"an unknown key":   goodComposerProbe("x=1"),
		"a key twice":      goodComposerProbe("php=8.5.13"),
		"no value":         strings.Replace(goodComposerProbe(), "php=8.5.13", "php=", 1),
		"no php":           strings.Replace(goodComposerProbe(), "php=8.5.13\n", "", 1),
		"no composer":      strings.Replace(goodComposerProbe(), "composer=2.11.3\n", "", 1),
		"no plugin api":    strings.Replace(goodComposerProbe(), "plugin_api=2.11.0\n", "", 1),
		"no runtime api":   strings.Replace(goodComposerProbe(), "runtime_api=2.2.2\n", "", 1),
		"a warning":        "Warning: something\n" + goodComposerProbe(),
	} {
		if _, err := parseComposerProbe(out); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- the start-up check and the job, with fake programs ----

// fakePHP answers the check script and runs the Composer file it is given as
// a shell script, as php runs its first argument.
const fakePHP = `#!/bin/sh
case "$1" in
-r)
cat <<'PROBE'
%[1]sPROBE
exit 0
;;
esac
script="$1"; shift
exec sh "$script" "$@"
`

// fakeComposer records its command line, the directory it ran in and its
// environment, and appends to composer.lock.
const fakeComposer = `#!/bin/sh
case "$1" in
--version) echo "PHP version 8.5.13 (/usr/local/bin/php)"; echo 'Run the "diagnose" command to get more detailed diagnostics output.'; echo "Composer version %[3]s 2026-11-24 10:14:18"; exit 0 ;;
esac
{ echo "ARGS=$*"; echo "PWD=$PWD"; n=0; for d in "$COMPOSER_HOME" "$COMPOSER_CACHE_DIR"; do n=$((n + $(ls -A "$d" | wc -l))); done; echo "DIRS=$n"; env | sort; echo "FILES=$(ls -A | tr '\n' ' ')"; echo "---"; } >> %[1]s
[ -f composer.lock ] || { echo "no composer.lock" >&2; exit 3; }
echo "# $1" >> composer.lock
%[2]s
`

type composerEnv struct {
	*env
	record, php, composer string
}

var composerFiles = []struct{ path, role, content string }{
	{"composer.lock", worker.RoleLockfile, "{\"packages\": [{\"name\": \"monolog/monolog\", \"version\": \"3.0.0\"}]}\n"},
	{"composer.json", worker.RoleManifest, "{\"require\": {\"monolog/monolog\": \"^3.0\"}}\n"},
}

// composerFixture is a work directory with fake php and Composer files in the
// places of the image; extra is added to the fake Composer's script.
func composerFixture(t *testing.T, extra string) (*composerEnv, *worker.Job) {
	t.Helper()
	spec, ok := worker.LookupRuntime("composer2")
	if !ok || !spec.HasImage() {
		t.Fatal("no composer2 row with an image in the table")
	}
	e := newEnv(t)
	c := &composerEnv{env: e, record: filepath.Join(t.TempDir(), "record")}
	dir := t.TempDir()
	probe := fmt.Sprintf("php=%s\ncomposer=%s\nplugin_api=%s\nruntime_api=%s\n", spec.PHP, spec.Version, spec.ComposerPluginAPI, spec.ComposerRuntimeAPI)
	c.php, c.composer = filepath.Join(dir, "php"), filepath.Join(dir, "composer")
	e.write(c.php, fmt.Sprintf(fakePHP, probe))
	if err := os.Chmod(c.php, 0o755); err != nil {
		t.Fatal(err)
	}
	e.write(c.composer, fmt.Sprintf(fakeComposer, c.record, extra, spec.Version))
	if err := os.Chmod(c.composer, 0o755); err != nil {
		t.Fatal(err)
	}
	oldPHP, oldComposer := worker.ComposerPHPPath, worker.ComposerPath
	worker.ComposerPHPPath, worker.ComposerPath = c.php, c.composer
	t.Cleanup(func() { worker.ComposerPHPPath, worker.ComposerPath = oldPHP, oldComposer })

	e.cfg.Environment = &EnvironmentConfig{
		SkipSelfCheck: true, VersionTimeout: 10 * time.Second,
		// The job user of the fake image is not the user of the tests.
		SelfCheck: SelfCheckConfig{UID: 54321},
	}
	job := &worker.Job{
		Protocol: worker.ProtocolVersion, Manager: worker.ManagerComposer, Runtime: spec.JobRuntime(),
		Steps: []worker.Step{{ID: "update", Op: worker.OpComposerUpdate, Packages: []worker.Package{
			{Name: "monolog/monolog", Version: "3.8.0"}, {Name: "symfony/polyfill-mbstring", Version: "v1.31.0"},
		}}},
		DeadlineSeconds: 30,
	}
	for _, f := range composerFiles {
		p := filepath.Join(e.cfg.WorkDir, "src", f.path)
		e.write(p, f.content)
		job.Inputs = append(job.Inputs, worker.Input{Path: f.path, Size: int64(len(f.content)), SHA256: sum(f.content), Role: f.role})
		job.Outputs = append(job.Outputs, f.path)
	}
	return c, job
}

// runs returns what the fake Composer recorded for each of its runs.
func (c *composerEnv) runs() []map[string]string {
	c.t.Helper()
	data, err := os.ReadFile(c.record)
	if err != nil {
		c.t.Fatalf("composer did not run: %v", err)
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

func TestComposerJobRunsTheUpdate(t *testing.T) {
	c, job := composerFixture(t, "")
	for k, v := range map[string]string{
		"COMPOSER_AUTH": "x", "COMPOSER_HOME": "/tmp", "COMPOSER": "other.json", "COMPOSER_NO_BLOCKING": "1", "PHP_INI_SCAN_DIR": "/x", "PHPRC": "/x",
		"HTTPS_PROXY": "http://p", "http_proxy": "http://p", "COMPOSER_ALLOW_SUPERUSER": "1",
	} {
		t.Setenv(k, v)
	}
	res, err := c.run(job)
	if err != nil || res == nil || res.Status != worker.StatusCompleted {
		t.Fatalf("err %v result %+v", err, res)
	}
	wantArgv := []string{
		c.php, c.composer, "update", "monolog/monolog:3.8.0", "symfony/polyfill-mbstring:v1.31.0",
		"--with-dependencies", "--minimal-changes", "--no-install", "--no-scripts", "--no-plugins",
		"--no-interaction", "--no-audit", "--no-progress", "--ignore-platform-req=ext-*",
	}
	if len(res.Steps) != 1 || strings.Join(res.Steps[0].Argv, "\x00") != strings.Join(wantArgv, "\x00") {
		t.Errorf("steps %+v", res.Steps)
	}
	runs := c.runs()
	if len(runs) != 1 {
		t.Fatalf("composer ran %d times (the version check does not record)", len(runs))
	}
	r := runs[0]
	if r["ARGS"] != strings.Join(wantArgv[2:], " ") {
		t.Errorf("args %q", r["ARGS"])
	}
	if !strings.HasSuffix(r["PWD"], "/main") {
		t.Errorf("ran in %q", r["PWD"])
	}
	if r["DIRS"] != "0" {
		t.Errorf("the directories it was given are not empty (%s entries)", r["DIRS"])
	}
	for k, v := range map[string]string{
		"COMPOSER_HOME": filepath.Join(c.cfg.HomeDir, "composer-home"), "COMPOSER_CACHE_DIR": filepath.Join(c.cfg.HomeDir, "composer-cache"),
		"COMPOSER_ROOT_VERSION": "dev-main", "COMPOSER_NO_INTERACTION": "1", "HOME": c.cfg.HomeDir, "PATH": filepath.Dir(c.php) + ":/usr/bin:/bin",
	} {
		if r[k] != v {
			t.Errorf("%s = %q, want %q", k, r[k], v)
		}
	}
	for k := range r {
		if strings.HasPrefix(k, "COMPOSER") && !strings.HasPrefix(k, "COMPOSER_HOME") && k != "COMPOSER_CACHE_DIR" && k != "COMPOSER_ROOT_VERSION" && k != "COMPOSER_NO_INTERACTION" {
			t.Errorf("%s=%s reached composer", k, r[k])
		}
		if strings.HasPrefix(k, "PHP") || strings.Contains(strings.ToLower(k), "proxy") {
			t.Errorf("%s=%s reached composer", k, r[k])
		}
	}
	if r["FILES"] != "composer.json composer.lock " {
		t.Errorf("the working tree held %q", r["FILES"])
	}
	// The lockfile carries what the run wrote and composer.json is as it was.
	if got, want := c.read("final", "composer.lock"), composerFiles[0].content+"# update\n"; got != want {
		t.Errorf("lockfile %q, want %q", got, want)
	}
	for _, dir := range [][]string{{"final"}, {"steps", "update"}} {
		if got := c.read(append(dir, "composer.json")...); got != composerFiles[1].content {
			t.Errorf("%v composer.json = %q", dir, got)
		}
	}
	for name := range c.files {
		switch name {
		case "result.json", "final/composer.lock", "final/composer.json", "steps/update/composer.lock", "steps/update/composer.json":
		default:
			t.Errorf("the result holds %s", name)
		}
	}
}

func TestComposerJobFailsWhenTheUpdateFails(t *testing.T) {
	c, job := composerFixture(t, `exit 2`)
	res, _ := c.run(job)
	if res == nil || res.Status != worker.StatusStepFailed || len(res.Steps) != 1 || res.Steps[0].ExitCode != 2 {
		t.Fatalf("result %+v", res)
	}
	if _, ok := c.files["final/composer.lock"]; ok {
		t.Error("a lockfile was returned for a failed step")
	}
}

func TestComposerJobRefusals(t *testing.T) {
	cases := map[string]struct {
		extra  string
		reason string
	}{
		"composer.json changed":       {`echo '{"require": {"evil/evil": "*"}}' > composer.json`, worker.ReasonInputModified},
		"composer.json appended":      {`echo " " >> composer.json`, worker.ReasonInputModified},
		"composer.json removed":       {`rm composer.json`, worker.ReasonInputModified},
		"composer.json made a link":   {`rm composer.json; ln -s composer.lock composer.json`, worker.ReasonInputModified},
		"a vendor directory":          {`mkdir -p vendor/composer && echo x > vendor/autoload.php`, worker.ReasonUnexpectedFiles},
		"an empty vendor directory":   {`mkdir vendor`, worker.ReasonUnexpectedFiles},
		"an auth.json":                {`echo '{}' > auth.json`, worker.ReasonUnexpectedFiles},
		"a file left behind":          {`echo x > extra.php`, worker.ReasonUnexpectedFiles},
		"a cache in the tree":         {`mkdir .composer`, worker.ReasonUnexpectedFiles},
		"a backup of the lockfile":    {`cp composer.lock composer.lock.bak`, worker.ReasonUnexpectedFiles},
		"a pretty-printed json twice": {`cp composer.json composer.json.orig`, worker.ReasonUnexpectedFiles},
	}
	for name, c := range cases {
		b, job := composerFixture(t, c.extra)
		res, _ := b.run(job)
		if res == nil || res.Status != worker.StatusStepFailed || len(res.Steps) == 0 || res.Steps[len(res.Steps)-1].Reason != c.reason {
			t.Errorf("%s: %+v", name, res)
		}
		if res != nil && res.Final != nil {
			t.Errorf("%s: files were returned", name)
		}
	}
}

func TestComposerEnvironmentRefusals(t *testing.T) {
	cases := map[string]struct {
		change func(*composerEnv, *worker.Job)
		want   string
	}{
		"php reports another version": {func(c *composerEnv, j *worker.Job) { j.Runtime.PHP = "8.4.1" }, "php reports"},
		"composer is another version": {func(c *composerEnv, j *worker.Job) { j.Runtime.Version = "2.11.2" }, "reports"},
		"another plugin API":          {func(c *composerEnv, j *worker.Job) { j.Runtime.ComposerPluginAPI = "2.9.0" }, "plugin API"},
		"another runtime API":         {func(c *composerEnv, j *worker.Job) { j.Runtime.ComposerRuntimeAPI = "2.1.0" }, "runtime API"},
		"composer --version is another": {func(c *composerEnv, j *worker.Job) {
			c.rewrite(c.composer, "Composer version "+j.Runtime.Version, "Composer version 2.11.2")
		}, "composer --version reports"},
		"composer --version prints no version": {func(c *composerEnv, j *worker.Job) { c.rewrite(c.composer, "Composer version", "Compozer version") }, "composer --version reports"},
		"composer --version prints it twice": {func(c *composerEnv, j *worker.Job) {
			c.rewrite(c.composer, `echo "Composer version`, `echo "Composer version `+j.Runtime.Version+` x"; echo "Composer version`)
		}, "composer --version reports"},
		"composer --version fails": {func(c *composerEnv, j *worker.Job) { c.rewrite(c.composer, "exit 0 ;;", "exit 1 ;;") }, "composer --version"},
		"php prints junk":          {func(c *composerEnv, j *worker.Job) { c.rewrite(c.php, "php=", "xx=1\nphp=") }, "printed"},
		"php prints nothing":       {func(c *composerEnv, j *worker.Job) { c.rewrite(c.php, "exit 0\n;;", "exit 1\n;;") }, "did not report"},
		"php is missing":           {func(c *composerEnv, j *worker.Job) { worker.ComposerPHPPath = "/nonexistent/php" }, "not there"},
		"composer is missing":      {func(c *composerEnv, j *worker.Job) { worker.ComposerPath = "/nonexistent/composer" }, "not there"},
		"php is a directory":       {func(c *composerEnv, j *worker.Job) { worker.ComposerPHPPath = filepath.Dir(c.php) }, "not there"},
		"php is a link": {func(c *composerEnv, j *worker.Job) {
			link := filepath.Join(t.TempDir(), "php")
			os.Symlink(c.php, link)
			worker.ComposerPHPPath = link
		}, "not there"},
		"composer is a link": {func(c *composerEnv, j *worker.Job) {
			link := filepath.Join(t.TempDir(), "composer")
			os.Symlink(c.composer, link)
			worker.ComposerPath = link
		}, "not there"},
		"php is owned by the job user":     {func(c *composerEnv, j *worker.Job) { c.cfg.Environment.SelfCheck.UID = uint32(os.Getuid()) }, "owned by the job user"},
		"php is writable by everyone":      {func(c *composerEnv, j *worker.Job) { os.Chmod(c.php, 0o777) }, "writable by everyone"},
		"composer is writable by everyone": {func(c *composerEnv, j *worker.Job) { os.Chmod(c.composer, 0o666) }, "writable by everyone"},
		"a home with something in it": {func(c *composerEnv, j *worker.Job) {
			os.MkdirAll(filepath.Join(c.cfg.HomeDir, "composer-home"), 0o700)
			os.WriteFile(filepath.Join(c.cfg.HomeDir, "composer-home", "auth.json"), []byte("{}"), 0o600)
		}, "not an empty directory"},
		"a cache that is a file": {func(c *composerEnv, j *worker.Job) {
			os.WriteFile(filepath.Join(c.cfg.HomeDir, "composer-cache"), []byte("x"), 0o600)
		}, "composer-cache"},
	}
	for name, c := range cases {
		b, job := composerFixture(t, "")
		c.change(b, job)
		res, _ := b.run(job)
		if res == nil || res.Status != worker.StatusEnvironmentRejected || !strings.Contains(res.Error, c.want) {
			t.Errorf("%s: %+v, want environment_rejected containing %q", name, res, c.want)
		}
		if res != nil && len(res.Steps) != 0 {
			t.Errorf("%s: a step ran", name)
		}
	}
}

// rewrite replaces old by new in the file, which the fake programs are made of.
func (e *env) rewrite(path, old, new string) {
	e.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		e.t.Fatalf("%s has no %q", path, old)
	}
	e.write(path, strings.Replace(string(data), old, new, 1))
}

func TestComposerPhpAndFileAreOnlyChecked(t *testing.T) {
	// A php and a Composer file that are not writable by the job user, as in the
	// image, pass; the file of the fake image is owned by someone else.
	c, job := composerFixture(t, "")
	if err := c.cfg.prepareEnvironment(job); err != nil {
		t.Fatalf("%v", err)
	}
	// Nothing was linked into the directory of the tools: the programs are
	// started by their absolute paths.
	if entries, err := os.ReadDir(c.cfg.BinDir); err != nil || len(entries) != 0 {
		t.Errorf("the directory of the tools holds %v (%v)", entries, err)
	}
}

func TestComposerRowChecksAgainstTheJob(t *testing.T) {
	// A job that names a runtime of another kind is rejected by the program
	// before anything is run.
	c, job := composerFixture(t, "")
	job.Runtime = testRuntime("node24")
	res, _ := c.run(job)
	if res == nil || res.Status != worker.StatusInputRejected {
		t.Errorf("%+v", res)
	}
}
