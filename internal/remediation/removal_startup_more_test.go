package remediation

import (
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// startupImagePlus is the small start-settings image with more packages: each
// entry is a package name and the files it records.
func startupImagePlus(extra map[string][]string) (*apkremoval.DB, rmFiles) {
	db, files := startupImage()
	for name, paths := range extra {
		p := apkremoval.Package{Name: name, Version: "1-r0"}
		for _, f := range paths {
			p.Files = append(p.Files, apkremoval.File{Path: f, Mode: 0755})
			files.known[f] = true
		}
		db.Packages = append(db.Packages, p)
	}
	return db, files
}

func TestStartupOwners_MoreNotFollowable(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{
		"coreutils": {"usr/bin/env"},
		"tini":      {"sbin/tini"},
	})
	sh := func(script string) RemovalContainer {
		return startupContainer("/bin/sh", "-c", script)
	}
	tests := []struct {
		name string
		c    RemovalContainer
	}{
		{"an option whose value goes through a parent directory",
			startupContainer("app-run", "--require=../vendor/start.cjs")},
		{"a shell started by env",
			startupContainer("/usr/bin/env", "sh", "-c", "app-run")},
		{"a shell started by an init wrapper",
			startupContainer("/sbin/tini", "--", "/bin/sh", "/srv/run.sh")},
		{"a script word that is itself a shell", sh("sh run.sh")},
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

func TestStartupOwners_MoreFollowed(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{
		"tini":     {"sbin/tini"},
		"runner":   {"usr/local/bin/run.sh"},
		"tool-a":   {"usr/local/bin/tool"},
		"tool-b":   {"usr/bin/tool"},
		"shared-1": {"opt/shared/file"},
		"shared-2": {"opt/shared/file"},
	})
	tests := []struct {
		name string
		c    RemovalContainer
		want []string
	}{
		{"busybox given the shell applet is read as the shell",
			startupContainer("busybox", "sh", "-c", "app-run"), []string{"app", "applink", "busybox"}},
		{"a wrapper that is not a shell keeps the owner of the program it is given",
			RemovalContainer{Cmd: []string{"/sbin/tini", "--", "app-run"}, WorkingDir: "/srv", Env: []string{startupPath}},
			[]string{"app", "applink", "tini"}},
		{"a script a shell finds on PATH rather than in the working directory",
			RemovalContainer{Cmd: []string{"sh", "run.sh"}, WorkingDir: "/work", Env: []string{startupPath}},
			[]string{"busybox", "runner"}},
		{"two files of the same name on PATH keep both owners",
			startupContainer("tool"), []string{"tool-a", "tool-b"}},
		{"a path recorded by two packages keeps both",
			startupContainer("/opt/shared/file"), []string{"shared-1", "shared-2"}},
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

// A file a package records under one path is owned under the path that
// arrives at it too: a start setting may name it through other directories.
func TestStartupOwners_AFileIsOwnedUnderThePathItArrivesAt(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{"vendor": {"legacy/start.cjs"}})
	delete(files.known, "legacy/start.cjs")
	files.known["opt/vendor/start.cjs"] = true
	files.links["legacy/start.cjs"] = "opt/vendor/start.cjs"
	kept, ok := startupOwners(db, files, []RemovalContainer{startupContainer("app-run", "/opt/vendor/start.cjs")})
	if !ok || !kept["vendor"] {
		t.Errorf("kept = %v, ok = %v, want the package that records the file under another path", keptNames(kept), ok)
	}
}

// A name that is not absolute is taken from every directory an argument
// names, not from the working directory alone: a wrapper may change to it.
func TestStartupOwners_ARelativeNameIsTakenFromTheDirectoriesTheArgumentsName(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{"coreutils": {"usr/bin/env"}, "site": {"opt/site/start.cjs"}})
	files.kinds["opt/site"] = apkremoval.FileDir
	c := startupContainer("/usr/bin/env", "-C", "/opt/site", "app-run", "start.cjs")
	kept, ok := startupOwners(db, files, []RemovalContainer{c})
	if !ok || !kept["site"] || !kept["app"] {
		t.Errorf("kept = %v, ok = %v, want the owner of the file in the directory the arguments name", keptNames(kept), ok)
	}
}

// A search path that goes through a parent directory is not followed, so
// nothing looked up on it is taken for found.
func TestStartupOwners_ASearchPathThroughAParentDirectoryIsNotFollowed(t *testing.T) {
	db, files := startupImage()
	c := RemovalContainer{Cmd: []string{"/bin/sh", "run.sh"}, WorkingDir: "/", Env: []string{"PATH=/opt/old/../bin:/srv"}}
	if kept, ok := startupOwners(db, files, []RemovalContainer{c}); ok {
		t.Errorf("kept = %v, ok = true, want not followed", keptNames(kept))
	}
	c.WorkingDir, c.Env = "/srv/../srv", []string{startupPath}
	if _, ok := startupOwners(db, files, []RemovalContainer{c}); ok {
		t.Error("a working directory through a parent directory was followed")
	}
}

// The root and a directory written right after an option's letter are
// directories an argument names too.
func TestStartupOwners_TheRootAndADirectoryAfterAnOptionLetterAreBases(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{"coreutils": {"usr/bin/env"}, "site": {"opt/site/start.cjs"}, "rootapp": {"app/start.cjs"}})
	files.kinds["opt/site"] = apkremoval.FileDir
	for name, c := range map[string]struct {
		argv []string
		want string
	}{
		"the root":                      {[]string{"/usr/bin/env", "-C", "/", "app-run", "app/start.cjs"}, "rootapp"},
		"a directory after the letter":  {[]string{"/usr/bin/env", "-C/opt/site", "app-run", "start.cjs"}, "site"},
		"a directory after an equals":   {[]string{"app-run", "--cwd=/opt/site", "start.cjs"}, "site"},
		"a directory given by its name": {[]string{"/usr/bin/env", "-C", "/opt/site", "app-run", "start.cjs"}, "site"},
	} {
		kept, ok := startupOwners(db, files, []RemovalContainer{startupContainer(c.argv...)})
		if !ok || !kept[c.want] {
			t.Errorf("%s: kept = %v, ok = %v, want %s", name, keptNames(kept), ok, c.want)
		}
	}
}

// A directory written right after an option's letter is found also when it
// is not absolute: it is taken from the working directory.
func TestStartupOwners_ARelativeDirectoryAfterAnOptionLetterIsABase(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{"coreutils": {"usr/bin/env"}, "site": {"srv/site/start.cjs"}})
	files.kinds["srv/site"] = apkremoval.FileDir
	kept, ok := startupOwners(db, files, []RemovalContainer{startupContainer("/usr/bin/env", "-Csite", "app-run", "start.cjs")})
	if !ok || !kept["site"] {
		t.Errorf("kept = %v, ok = %v, want the owner of the file in the directory", keptNames(kept), ok)
	}
}

// A command line may change the directory more than once, each time from
// where it then is: a directory an argument names is looked for from the
// directories found before it too.
func TestStartupOwners_ADirectoryIsTakenFromTheDirectoriesFoundBeforeIt(t *testing.T) {
	db, files := startupImagePlus(map[string][]string{"coreutils": {"usr/bin/env"}, "worker": {"srv/site/worker/start.cjs"}})
	files.kinds["srv/site"], files.kinds["srv/site/worker"] = apkremoval.FileDir, apkremoval.FileDir
	c := startupContainer("/usr/bin/env", "-C", "site", "/usr/bin/env", "-C", "worker", "app-run", "start.cjs")
	kept, ok := startupOwners(db, files, []RemovalContainer{c})
	if !ok || !kept["worker"] {
		t.Errorf("kept = %v, ok = %v, want the owner of the file in the nested directory", keptNames(kept), ok)
	}
}
