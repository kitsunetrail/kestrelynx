package remediation

import (
	"sort"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

const startupPath = "PATH=/usr/local/bin:/usr/bin:/bin"

// startupImage is a small image: busybox holds the shell through a link, the
// program app-run is a link of one package to a file of another, and some
// packages hold a script, a configuration file and a health check program.
func startupImage() (*apkremoval.DB, rmFiles) {
	pkg := func(name string, paths ...string) apkremoval.Package {
		p := apkremoval.Package{Name: name, Version: "1-r0"}
		for _, f := range paths {
			p.Files = append(p.Files, apkremoval.File{Path: f, Mode: 0755})
		}
		return p
	}
	db := &apkremoval.DB{Packages: []apkremoval.Package{
		pkg("busybox", "bin/busybox"),
		pkg("applink", "usr/local/bin/app-run"),
		pkg("app", "opt/app/bin/run"),
		pkg("scripts", "srv/run.sh"),
		pkg("conf", "etc/x.conf"),
		pkg("health", "usr/bin/healthy"),
		pkg("unrelated", "usr/bin/other"),
	}}
	files := rmFiles{
		known: map[string]bool{},
		kinds: map[string]apkremoval.FileKind{},
		links: map[string]string{"bin/sh": "bin/busybox", "usr/local/bin/app-run": "opt/app/bin/run"},
	}
	for _, p := range db.Packages {
		for _, f := range p.Files {
			files.known[f.Path] = true
		}
	}
	return db, files
}

func keptNames(m map[string]bool) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func sameNames(got map[string]bool, want ...string) bool {
	g := keptNames(got)
	sort.Strings(want)
	if len(g) != len(want) {
		return false
	}
	for i := range g {
		if g[i] != want[i] {
			return false
		}
	}
	return true
}

// startupContainer is a container with the usual search path and the given
// command.
func startupContainer(cmd ...string) RemovalContainer {
	return RemovalContainer{Name: "c", Cmd: cmd, WorkingDir: "/srv", Env: []string{startupPath}}
}

func TestStartupOwners_Followed(t *testing.T) {
	db, files := startupImage()
	shScript := func(script string, env ...string) RemovalContainer {
		c := startupContainer("/bin/sh", "-c", script)
		c.Env = append(c.Env, env...)
		return c
	}
	tests := []struct {
		name string
		c    RemovalContainer
		want []string
	}{
		{"the program found through PATH keeps its package and every link on the way",
			startupContainer("app-run"), []string{"app", "applink"}},
		// The package that holds a link to the file is kept with the package
		// that holds the file: both own it.
		{"a program named by its path",
			startupContainer("/opt/app/bin/run"), []string{"app", "applink"}},
		{"a program named relative to the working directory",
			RemovalContainer{Cmd: []string{"./run.sh"}, WorkingDir: "/srv", Env: []string{startupPath}}, []string{"scripts"}},
		{"a search path entry that is not absolute is taken from the working directory",
			RemovalContainer{Cmd: []string{"app-run"}, Env: []string{"PATH=usr/local/bin"}}, []string{"app", "applink"}},
		{"a relative script argument is taken from the working directory",
			startupContainer("app-run", "run.sh"), []string{"app", "applink", "scripts"}},
		{"an option whose value is a path keeps the owner of the path",
			startupContainer("app-run", "--config=/etc/x.conf"), []string{"app", "applink", "conf"}},
		{"entrypoint and command are read together",
			RemovalContainer{Entrypoint: []string{"app-run"}, Cmd: []string{"/etc/x.conf"}, Env: []string{startupPath}}, []string{"app", "applink", "conf"}},
		{"nothing to start names no package",
			RemovalContainer{Env: []string{startupPath}}, nil},
		{"a shell script naming the program through a variable",
			shScript("$APP --flag", "APP=/opt/app/bin/run"), []string{"app", "applink", "busybox"}},
		{"a shell script naming the program and a variable argument",
			shScript("app-run $CONF", "CONF=/etc/x.conf"), []string{"app", "applink", "busybox", "conf"}},
		{"a shell script in braces",
			shScript("${APP} run.sh", "APP=app-run"), []string{"app", "applink", "busybox", "scripts"}},
		{"a health check command",
			func() RemovalContainer {
				c := startupContainer("app-run")
				c.Healthcheck = []string{"CMD", "healthy", "--x"}
				return c
			}(), []string{"app", "applink", "health"}},
		{"a health check shell command",
			func() RemovalContainer {
				c := startupContainer("app-run")
				c.Healthcheck = []string{"CMD-SHELL", "healthy --x"}
				return c
			}(), []string{"app", "applink", "busybox", "health"}},
		{"a disabled health check",
			func() RemovalContainer {
				c := startupContainer("app-run")
				c.Healthcheck = []string{"NONE"}
				return c
			}(), []string{"app", "applink"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kept, ok := startupOwners(db, files, []RemovalContainer{tc.c})
			if !ok {
				t.Fatal("ok = false, want the start settings followed")
			}
			if !sameNames(kept, tc.want...) {
				t.Errorf("kept = %v, want %v", keptNames(kept), tc.want)
			}
		})
	}
}

// A script handed to a shell that starts with the shell's own word "exec"
// is the usual way to write an entrypoint.
func TestStartupOwners_ShellScriptWithExecIsFollowed(t *testing.T) {
	db, files := startupImage()
	c := startupContainer("/bin/sh", "-c", "exec $APP --flag")
	c.Env = append(c.Env, "APP=/opt/app/bin/run")
	kept, ok := startupOwners(db, files, []RemovalContainer{c})
	if !ok {
		t.Fatal("a script that starts with exec was not followed")
	}
	if !sameNames(kept, "app", "applink", "busybox") {
		t.Errorf("kept = %v", keptNames(kept))
	}
}

func TestStartupOwners_NotFollowable(t *testing.T) {
	db, files := startupImage()
	sh := func(script string, env ...string) RemovalContainer {
		c := startupContainer("/bin/sh", "-c", script)
		c.Env = append(c.Env, env...)
		return c
	}
	withHealth := func(h ...string) RemovalContainer {
		c := startupContainer("app-run")
		c.Healthcheck = h
		return c
	}
	tests := []struct {
		name string
		c    RemovalContainer
	}{
		{"a variable that is not set", sh("$APP --flag")},
		{"a variable with a value of other characters", sh("$APP --flag", "APP=/opt/app/bin/run;x")},
		{"quotes in the script", sh(`app-run "a b"`)},
		{"a semicolon in the script", sh("app-run; app-run")},
		{"an and-list in the script", sh("app-run && app-run")},
		{"a pipe in the script", sh("app-run | app-run")},
		{"a redirect in the script", sh("app-run > /dev/null")},
		{"a cd in the script", sh("cd /srv")},
		{"a program that is not found", startupContainer("missing-program")},
		{"a program in the script that is not found", sh("missing-program --flag")},
		{"a shell that is not found", startupContainer("/bin/zsh", "-c", "app-run")},
		{"a program named through a parent directory",
			RemovalContainer{Cmd: []string{"../opt/app/bin/run"}, WorkingDir: "/srv", Env: []string{startupPath}}},
		{"an argument that names a file through a parent directory", startupContainer("app-run", "/opt/app/../conf/x.conf")},
		{"a shell given an option other than the script", startupContainer("/bin/sh", "-ec", "app-run")},
		{"a shell handed a script and more arguments", startupContainer("/bin/sh", "-c", "app-run", "name")},
		{"a script that comes to too many words", sh("app-run $MANY", "MANY="+strings.Repeat("a ", 300)+"a")},
		{"no PATH", RemovalContainer{Cmd: []string{"app-run"}}},
		{"an empty PATH", RemovalContainer{Cmd: []string{"app-run"}, Env: []string{"PATH="}}},
		{"a relative working directory", RemovalContainer{Cmd: []string{"app-run"}, WorkingDir: "srv", Env: []string{startupPath}}},
		{"start settings that were too large", RemovalContainer{Cmd: []string{"app-run"}, Env: []string{startupPath}, StartOversize: true}},
		{"an unknown form of health check", withHealth("FOO", "healthy")},
		{"a health check program that is not found", withHealth("CMD", "missing-program")},
		{"a shell health check with extra elements", withHealth("CMD-SHELL", "healthy", "extra")},
		{"a shell health check with another syntax", withHealth("CMD-SHELL", "healthy && healthy")},
		{"an over-long argument", startupContainer("app-run", string(make([]byte, maxStartupArg+1)))},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kept, ok := startupOwners(db, files, []RemovalContainer{tc.c})
			if ok || kept != nil {
				t.Errorf("kept = %v, ok = %v, want not followed", keptNames(kept), ok)
			}
		})
	}
}

// An excluded container is not read, whatever its settings; the ones that
// are read keep their owners.
func TestStartupOwners_ExcludedContainersAreSkipped(t *testing.T) {
	db, files := startupImage()
	excluded := RemovalContainer{Name: "x", Excluded: true, Cmd: []string{"healthy"}, StartOversize: true}
	kept, ok := startupOwners(db, files, []RemovalContainer{excluded, startupContainer("app-run")})
	if !ok {
		t.Fatal("ok = false, want the excluded container left out of the reading")
	}
	if !sameNames(kept, "app", "applink") {
		t.Errorf("kept = %v, want the owners of the read container only", keptNames(kept))
	}
}

// Every container is read: one that cannot be followed stops the reading
// even when the others can.
func TestStartupOwners_EveryContainerMustBeFollowable(t *testing.T) {
	db, files := startupImage()
	if _, ok := startupOwners(db, files, []RemovalContainer{startupContainer("app-run"), startupContainer("missing-program")}); ok {
		t.Error("ok = true, want false when one container cannot be followed")
	}
	kept, ok := startupOwners(db, files, []RemovalContainer{startupContainer("app-run"), startupContainer("healthy")})
	if !ok || !sameNames(kept, "app", "applink", "health") {
		t.Errorf("kept = %v, ok = %v, want the owners of both", keptNames(kept), ok)
	}
}
