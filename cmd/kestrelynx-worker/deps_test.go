package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestProgramBuildsFromTheDirectoriesTheImageCopies lists what the program
// depends on when it is built the way the image builds it. The image's build
// stage for the program is given go.mod, this directory and internal/worker
// and nothing else: a dependency on any other package of the module, or on
// another module, is a program the image cannot build.
func TestProgramBuildsFromTheDirectoriesTheImageCopies(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool to list the dependencies with")
	}
	out, err := exec.Command(goTool, "list", "-deps", "-tags", "kestrelynx_worker", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	const module = "github.com/kitsunetrail/kestrelynx/"
	for _, pkg := range strings.Fields(string(out)) {
		rel, ok := strings.CutPrefix(pkg, module)
		if !ok {
			t.Errorf("the program depends on %s, a package of another module", pkg)
			continue
		}
		if rel != "cmd/kestrelynx-worker" && rel != "internal/worker" && !strings.HasPrefix(rel, "internal/worker/") {
			t.Errorf("the program depends on %s, which the image's build stage is not given", pkg)
		}
	}
}
