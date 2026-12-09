package remediation

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
)

// These tests build real images with Docker: the Dockerfile of a case as it
// is, and again with the removal EditDockerfileRemoval appends. They check
// that the second build lacks exactly the packages the selection predicted,
// keeps the data packages it said it would, ends with the same user and still
// runs. They need Docker and the network (KESTRELYNX_DOCKER_IT=1).

func dockerOut(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, errb.String())
	}
	return out.String()
}

func buildImage(t *testing.T, dockerfile []byte, tag, target string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), dockerfile, 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"build", "-q", "-t", tag}
	if target != "" {
		args = append(args, "--target", target)
	}
	dockerOut(t, "", append(args, dir)...)
	t.Cleanup(func() { exec.Command("docker", "image", "rm", "-f", tag).Run() })
}

// imageFileOf returns a file of an image, read without starting it.
func imageFileOf(t *testing.T, tag, path string) []byte {
	t.Helper()
	id := strings.TrimSpace(dockerOut(t, "", "create", tag))
	defer exec.Command("docker", "rm", id).Run()
	dst := filepath.Join(t.TempDir(), "f")
	dockerOut(t, "", "cp", "-L", id+":"+path, dst)
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// lstatFiles answers file kinds with the image's own shell.
type lstatFiles map[string]apkremoval.FileKind

func (l lstatFiles) Kind(p string) apkremoval.FileKind { return l[p] }

func lstatImage(t *testing.T, tag string, db *apkremoval.DB) lstatFiles {
	t.Helper()
	var paths []string
	for _, p := range db.Packages {
		for _, f := range p.Files {
			paths = append(paths, f.Path)
		}
	}
	out := dockerOut(t, strings.Join(paths, "\n")+"\n", "run", "--rm", "-i", "--network", "none", "--user", "0", "--entrypoint", "/bin/sh", tag, "-c",
		`while IFS= read -r p; do if [ -L "/$p" ]; then echo "l $p"; elif [ -f "/$p" ]; then echo "f $p"; elif [ -d "/$p" ]; then echo "d $p"; elif [ -e "/$p" ]; then echo "o $p"; else echo "m $p"; fi; done`)
	kinds := lstatFiles{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		k, p, _ := strings.Cut(line, " ")
		kinds[p] = map[string]apkremoval.FileKind{"l": apkremoval.FileSymlink, "f": apkremoval.FileRegular, "d": apkremoval.FileDir, "o": apkremoval.FileOther, "m": apkremoval.FileMissing}[k]
	}
	return kinds
}

func packagesOf(t *testing.T, tag string) (*apkremoval.DB, []byte) {
	t.Helper()
	db, err := apkremoval.ParseInstalled(imageFileOf(t, tag, "/lib/apk/db/installed"), apkremoval.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return db, imageFileOf(t, tag, "/etc/apk/world")
}

func refsOf(db *apkremoval.DB) map[apkremoval.Ref]bool {
	m := map[apkremoval.Ref]bool{}
	for _, p := range db.Packages {
		m[apkremoval.Ref{Name: p.Name, Version: p.Version}] = true
	}
	return m
}

func TestIntegrationRemovalBuilds(t *testing.T) {
	if os.Getenv("KESTRELYNX_DOCKER_IT") != "1" {
		t.Skip("set KESTRELYNX_DOCKER_IT=1 to build images with Docker")
	}
	for _, c := range []struct {
		name       string
		dockerfile string
		target     string
		inUse      []string
		vulnerable []string
		wantRemove []string
		wantKeep   []string
		smoke      []string // a command the rebuilt image must still run
	}{
		{name: "node-root",
			dockerfile: "FROM node:24-alpine\nWORKDIR /app\nCMD [\"node\", \"--version\"]\n",
			inUse:      []string{"busybox", "musl", "libstdc++", "libgcc"}, vulnerable: []string{"libssl3", "libcrypto3", "zlib"},
			wantRemove: []string{"apk-tools"}, wantKeep: []string{"ca-certificates-bundle"},
			smoke: []string{"node", "-e", "require('fs').accessSync('/etc/ssl/certs/ca-certificates.crt')"}},
		{name: "node-user",
			dockerfile: "FROM node:24-alpine\nWORKDIR /app\nUSER node\nCMD [\"node\", \"--version\"]\n",
			inUse:      []string{"busybox", "musl", "libstdc++", "libgcc"}, vulnerable: []string{"libssl3"},
			wantRemove: []string{"apk-tools"}, wantKeep: []string{"ca-certificates-bundle"},
			smoke: []string{"node", "-e", "if (process.getuid() === 0) process.exit(1)"}},
		{name: "apk2-own-package",
			dockerfile: "FROM alpine:3.22\nRUN apk add --no-cache curl\nRUN curl --version\nCMD [\"true\"]\n",
			inUse:      []string{"busybox", "musl"}, vulnerable: []string{"libcurl"},
			wantRemove: []string{"curl"}, wantKeep: []string{},
			smoke: []string{"/bin/sh", "-c", "! command -v curl && apk --version"}},
		{name: "wolfi",
			dockerfile: "FROM cgr.dev/chainguard/wolfi-base\nCMD [\"true\"]\n",
			inUse:      []string{"busybox"}, vulnerable: []string{"apk-tools"},
			wantRemove: []string{"apk-tools", "wolfi-base"}, wantKeep: []string{},
			smoke: []string{"/bin/sh", "-c", "! command -v apk"}},
		{name: "middle-target-heredoc",
			dockerfile: "FROM alpine:3.23 AS tools\nRUN true\n\nFROM alpine:3.23 AS web\nRUN <<EOF\napk add --no-cache jq\njq --version\nEOF\n\nFROM alpine:3.23 AS other\nCOPY --from=tools /etc/os-release /o\n",
			target:     "web",
			inUse:      []string{"busybox", "musl"}, vulnerable: []string{"oniguruma"},
			wantRemove: []string{"jq"}, wantKeep: []string{},
			smoke: []string{"/bin/sh", "-c", "! command -v jq"}},
		{name: "nginx-modules",
			dockerfile: "FROM nginx:1.30-alpine\nCOPY <<EOF /usr/share/nginx/html/index.html\nhello\nEOF\n",
			inUse:      []string{"nginx", "busybox", "musl", "pcre2", "zlib", "libssl3", "libcrypto3", "gettext-envsubst"},
			vulnerable: []string{"libcurl", "libxml2", "libpng"},
			wantRemove: []string{"curl", "nginx-module-image-filter", "nginx-module-njs", "nginx-module-xslt"}, wantKeep: []string{"ncurses-terminfo-base"},
			smoke: []string{"nginx", "-t"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A tag of this run alone: another run on the same daemon neither
			// reads nor removes these images.
			run := strconv.FormatInt(time.Now().UnixNano(), 36)
			orig, edited := "klrm-it-"+c.name+":orig-"+run, "klrm-it-"+c.name+":edited-"+run
			buildImage(t, []byte(c.dockerfile), orig, c.target)
			db, world := packagesOf(t, orig)
			entries, err := apkremoval.ParseWorld(world, db)
			if err != nil {
				t.Fatal(err)
			}
			inUse := map[string]bool{}
			for _, n := range c.inUse {
				inUse[n] = true
			}
			vulnerable := map[apkremoval.Ref]bool{}
			for _, n := range c.vulnerable {
				p, ok := db.Lookup(n)
				if !ok {
					t.Fatalf("the image holds no %s", n)
				}
				vulnerable[apkremoval.Ref{Name: p.Name, Version: p.Version}] = true
			}
			res := apkremoval.Select(apkremoval.Input{DB: db, World: entries, Files: lstatImage(t, orig, db), Vulnerable: vulnerable,
				Usage: func(r apkremoval.Ref) apkremoval.Usage {
					if inUse[r.Name] {
						return apkremoval.UsageInUse
					}
					return apkremoval.UsageNotObserved
				}})
			if res.Selection == nil {
				t.Fatalf("no selection: %s %+v", res.Reason, res.Skipped)
			}
			sel := res.Selection
			if !reflect.DeepEqual(sel.Remove, c.wantRemove) || !reflect.DeepEqual(append([]string{}, sel.Keep...), c.wantKeep) {
				t.Fatalf("remove %v keep %v, want %v %v", sel.Remove, sel.Keep, c.wantRemove, c.wantKeep)
			}

			var cfg []struct {
				Config struct {
					User    string
					Shell   []string
					Volumes map[string]struct{}
				}
			}
			if err := json.Unmarshal([]byte(dockerOut(t, "", "image", "inspect", orig)), &cfg); err != nil {
				t.Fatal(err)
			}
			apkPath := ""
			for _, p := range ApkPaths() {
				if exec.Command("docker", "run", "--rm", "--network", "none", "--user", "0", "--entrypoint", "/bin/sh", orig, "-c", "test -x "+p).Run() == nil {
					apkPath = p
					break
				}
			}
			paths := []string{"/lib/apk/db/installed", "/etc/apk/world"}
			var volumes []string
			for v := range cfg[0].Config.Volumes {
				volumes = append(volumes, v)
			}
			edit, prob := EditDockerfileRemoval(DockerfileRemovalRequest{
				Content: []byte(c.dockerfile), Target: c.target, Remove: sel.Remove, Keep: sel.Keep, ApkPath: apkPath,
				ImageUser: cfg[0].Config.User, ImageShell: cfg[0].Config.Shell, ImageVolumes: volumes, Paths: paths,
			})
			if prob != nil {
				t.Fatal(prob)
			}
			t.Logf("apk at %s, user %q; added at line %d: %s", apkPath, cfg[0].Config.User, edit.Line, strings.Join(edit.Added, " / "))

			buildImage(t, edit.Content, edited, c.target)
			after, worldAfter := packagesOf(t, edited)

			// Exactly the predicted packages are gone, and nothing was added.
			before, now := refsOf(db), refsOf(after)
			var gone []apkremoval.Ref
			for r := range before {
				if !now[r] {
					gone = append(gone, r)
				}
			}
			for r := range now {
				if !before[r] {
					t.Errorf("the rebuilt image holds %v, which the first did not", r)
				}
			}
			sort.Slice(gone, func(a, b int) bool { return gone[a].Name < gone[b].Name })
			if !reflect.DeepEqual(gone, sel.Removed) {
				t.Errorf("the rebuilt image lacks %v, the selection predicted %v", gone, sel.Removed)
			}

			// The world, line by line: the removed entries gone, the kept ones
			// added, every other line as it was written.
			removed := map[string]bool{}
			for _, n := range sel.Remove {
				removed[n] = true
			}
			var want []string
			for _, line := range strings.Split(strings.TrimRight(string(world), "\n"), "\n") {
				name := line
				if i := strings.IndexAny(line, "<>=~@"); i >= 0 {
					name = line[:i]
				}
				if !removed[name] {
					want = append(want, line)
				}
			}
			want = append(want, sel.Keep...)
			got := strings.Split(strings.TrimRight(string(worldAfter), "\n"), "\n")
			sort.Strings(want)
			sort.Strings(got)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("world lines %q, want %q", got, want)
			}

			// The same user, and the image still runs.
			var cfgAfter []struct{ Config struct{ User string } }
			if err := json.Unmarshal([]byte(dockerOut(t, "", "image", "inspect", edited)), &cfgAfter); err != nil {
				t.Fatal(err)
			}
			if cfgAfter[0].Config.User != cfg[0].Config.User {
				t.Errorf("user %q, was %q", cfgAfter[0].Config.User, cfg[0].Config.User)
			}
			args := append([]string{"run", "--rm", "--network", "none", "--entrypoint", c.smoke[0], edited}, c.smoke[1:]...)
			dockerOut(t, "", args...)
		})
	}
}
