package automap

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A repository with a symbolic link where the file of a project may stand
// says as little of it as one whose file cannot be read.
func TestDecideComposeThroughALink(t *testing.T) {
	const image = "ghcr.io/acme/web:latest"
	own := "services:\n  web:\n    image: ghcr.io/acme/web:${TAG:-latest}\n"
	for name, tc := range map[string]struct {
		files   map[string]string // of acme/deploy
		at      string            // the Compose file, below /srv/deploy
		decided bool              // the example of acme/web is taken
	}{
		"to the file of an environment": {map[string]string{"compose.yaml": linkTo + "compose.production.yaml", "compose.production.yaml": own}, "compose.yaml", false},
		"from a directory below":        {map[string]string{"prod/compose.yaml": linkTo + "../files/web.yaml", "files/web.yaml": own}, "compose.yaml", false},
		"to a link":                     {map[string]string{"compose.yaml": linkTo + "a", "a": linkTo + "b.yaml", "b.yaml": own}, "compose.yaml", false},
		"to itself":                     {map[string]string{"compose.yaml": linkTo + "compose.yaml", "x": "x"}, "compose.yaml", false},
		"to a file that is not held":    {map[string]string{"compose.yaml": linkTo + ".local/compose.yaml", "x": "x"}, "compose.yaml", false},
		"out of the repository":         {map[string]string{"compose.yaml": linkTo + "../../compose.yaml", "x": "x"}, "compose.yaml", false},
		"to a path of the host":         {map[string]string{"compose.yaml": linkTo + "/etc/compose.yaml", "x": "x"}, "compose.yaml", false},
		"to a file that is not read":    {map[string]string{"compose.yaml": linkTo + "web.yaml", "web.yaml": unread}, "compose.yaml", false},
		"up from where a link leads":    {map[string]string{"compose.yaml": linkTo + "current/../web.yaml", "current": linkTo + "releases/v2/app", "releases/v2/app/x": "x", "releases/v2/web.yaml": own, "web.yaml": "services: {}\n"}, "compose.yaml", false},
		"a directory on the way":        {map[string]string{"examples": linkTo + "envs/prod", "envs/prod/compose.yaml": own}, "examples/compose.yaml", false},

		"a directory without the file":        {map[string]string{"examples": linkTo + "docs", "docs/README.md": "x"}, "examples/compose.yaml", true},
		"to a file of another service":        {map[string]string{"compose.yaml": linkTo + "db.yaml", "db.yaml": strings.ReplaceAll(own, "web:\n", "db:\n")}, "compose.yaml", true},
		"to a file with another image":        {map[string]string{"compose.yaml": linkTo + "x.yaml", "x.yaml": strings.ReplaceAll(own, "acme/web", "acme/other")}, "compose.yaml", true},
		"to a file that builds another image": {map[string]string{"compose.yaml": linkTo + "compose.dev.yaml", "Dockerfile": "FROM alpine:3\n", "compose.dev.yaml": "services:\n  web:\n    image: acme/web-dev:latest\n    build: .\n"}, "compose.yaml", true},
		"at another place":                    {map[string]string{"old.yaml": linkTo + "compose.production.yaml", "compose.production.yaml": own}, "compose.yaml", true},
		"at a place with a longer name":       {map[string]string{"my-examples": linkTo + "envs", "envs/compose.yaml": strings.ReplaceAll(own, "acme/web", "acme/other")}, "examples/compose.yaml", true},
	} {
		t.Run(name, func(t *testing.T) {
			w := composeWorkload("web", image)
			w.Compose.WorkingDir, w.Compose.ConfigFiles = "/srv/deploy", []string{"/srv/deploy/" + tc.at}
			got := decideOne(t, tree{"acme/deploy": tc.files, "acme/web": {"examples/compose.yaml": own}}, w)
			if (got.Deploy != nil) != tc.decided {
				t.Errorf("deploy %+v (%s), want decided %v", got.Deploy, got.DeployNote, tc.decided)
			}
			if tc.decided && got.Deploy != nil && got.Deploy.Repository != "acme/web" {
				t.Errorf("deploy %+v", got.Deploy)
			}
			if !tc.decided && !strings.Contains(got.DeployNote, "acme/deploy") {
				t.Errorf("the note %q does not name the repository with the link", got.DeployNote)
			}
		})
	}
}

func TestDecideWorkflowThroughALink(t *testing.T) {
	const builds = "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          tags: ghcr.io/acme/app:1\n"
	for name, tc := range map[string]struct {
		files   map[string]string // of acme/other
		decided bool
	}{
		"to a workflow elsewhere":    {map[string]string{".github/workflows/a.yml": linkTo + "../../ci/a.yml", "ci/a.yml": builds}, false},
		"the directory is a link":    {map[string]string{".github/workflows": linkTo + "../ci", "ci/a.yml": builds}, false},
		"to one that builds nothing": {map[string]string{".github/workflows/a.yml": linkTo + "../../ci/a.yml", "ci/a.yml": "jobs:\n  b:\n    steps:\n      - run: make\n"}, true},
		"to nothing":                 {map[string]string{".github/workflows/a.yml": linkTo + "gone.yml", "x": "x"}, true},
		"elsewhere":                  {map[string]string{"ci/a.yml": linkTo + "b.yml", "ci/b.yml": builds}, true},
	} {
		t.Run(name, func(t *testing.T) {
			got := decideOne(t, tree{
				"acme/app":   {"Dockerfile": "FROM alpine:3\n", ".github/workflows/build.yml": builds},
				"acme/other": tc.files,
			}, composeWorkload("app", "ghcr.io/acme/app:1"))
			if (got.Build != nil) != tc.decided {
				t.Errorf("build %+v (%s), want decided %v", got.Build, got.BuildNote, tc.decided)
			}
		})
	}
}

func TestDecideManifestThroughALink(t *testing.T) {
	const web = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: site\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: ghcr.io/acme/web:1\n"
	for name, tc := range map[string]struct {
		files   map[string]string // of acme/site beside k8s/web.yaml
		decided bool
	}{
		"to a file without the extension": {map[string]string{"prod.yaml": linkTo + "k8s/prod.txt", "k8s/prod.txt": web}, false},
		"to a manifest":                   {map[string]string{"prod.yaml": linkTo + "k8s/web.yaml"}, true},
		"to the values of a chart":        {map[string]string{"values.yaml": linkTo + "chart/values.yaml", "chart/Chart.yaml": "name: x\n", "chart/values.yaml": "a: 1\n"}, true},
		"out of the repository":           {map[string]string{"prod.yaml": linkTo + "/etc/prod.yaml"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"k8s/web.yaml": web}
			for p, c := range tc.files {
				files[p] = c
			}
			got := decideOne(t, tree{"acme/site": files}, kubeWorkload("web", "web", "ghcr.io/acme/web:1"))
			if (got.Deploy != nil) != tc.decided {
				t.Errorf("deploy %+v (%s), want decided %v", got.Deploy, got.DeployNote, tc.decided)
			}
		})
	}
}

// What a link leads to counts where the files of a project are merged.
func TestDecideComposeOverrideThroughALink(t *testing.T) {
	w := onHost(composeWorkload("web", "ghcr.io/acme/web:1"))
	w.Compose.WorkingDir, w.Compose.ConfigFiles = "/srv/web", []string{"/srv/web/compose.yaml", "/srv/web/compose.prod.yaml"}
	got := decideOne(t, tree{"acme/web": {
		"compose.prod.yaml": "services:\n  web:\n    image: ghcr.io/acme/web:1\n    build: .\n",
		"compose.yaml":      linkTo + "dev.yaml",
		"dev.yaml":          "services:\n  web:\n    image: web-dev\n    build: .\n",
		"Dockerfile":        "FROM alpine:3\n",
	}}, w)
	if got.Deploy != nil {
		t.Errorf("deploy %+v", got.Deploy)
	}
}

func TestFollow(t *testing.T) {
	files := map[string]string{"x/y/f": "x", "l": linkTo + "x/y", "abs": linkTo + "/x", "loop": linkTo + "loop", "h0": "x", "long": linkTo + strings.Repeat("x/../", 300) + "x/y/f"}
	for i := 1; i <= 9; i++ {
		files[fmt.Sprintf("h%d", i)] = linkTo + fmt.Sprintf("h%d", i-1)
	}
	tr := tree{"acme/app": files}
	d := &decider{ctx: t.Context(), files: &testFiles{tree: tr}}
	r := newRepo(tr.repositories()[0])
	for p, want := range map[string]string{
		"x/y/f": "x/y/f", "long": "x/y/f", "l/f": "x/y/f", "l/../z": "x/z", "x/../l": "x/y", "h8": "h0",
		"h9": "", "loop": "", "abs/f": "", "../f": "", "x/../../f": "",
	} {
		if got, known, err := d.follow(r, p); err != nil || known != (want != "") || got != want {
			t.Errorf("%s leads to %q, %v, %v, want %q", p, got, known, err, want)
		}
	}
}

// Links whose places add up to more than a system follows lead nowhere.
func TestDecideLongLinks(t *testing.T) {
	long := strings.TrimSuffix(strings.Repeat("a/", 1980), "/")
	files := map[string]string{"l7": linkTo + long}
	for i := 1; i < 7; i++ {
		files[fmt.Sprintf("l%d", i)] = linkTo + fmt.Sprintf("l%d/", i+1) + long
	}
	for i := range 256 {
		files[fmt.Sprintf(".github/workflows/%03d.yml", i)] = linkTo + "../../l1/" + long
	}
	start := time.Now()
	got := decideOne(t, tree{
		"acme/app":   {"Dockerfile": "FROM alpine:3\n", ".github/workflows/a.yml": "jobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          push: true\n          tags: ghcr.io/acme/app:1\n"},
		"acme/other": files,
	}, composeWorkload("app", "ghcr.io/acme/app:1"))
	if got.Build == nil {
		t.Errorf("not decided: %s", got.BuildNote)
	}
	if took := time.Since(start); took > 5*raceSlowdown*time.Second {
		t.Errorf("took %v", took)
	}
}
