package main

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/automap"
	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/github"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/repoindex"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// fakeIndexSource serves repositories from memory as GitHub would: by owner,
// each with the files of its default branch.
type fakeIndexSource struct {
	// repos holds the files of each repository by owner/name.
	repos map[string]map[string]string
	// public and truncated name repositories that are so.
	public, truncated map[string]bool
	// blobErr fails the read of every file.
	blobErr error
	calls   []string
}

func hashOf(parts ...string) string {
	sum := sha1.Sum([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func (f *fakeIndexSource) InstallationRepositories(_ context.Context, owner string, page int) ([]github.InstalledRepository, int64, error) {
	f.calls = append(f.calls, "list "+owner)
	var names []string
	for name := range f.repos {
		if o, _, _ := strings.Cut(name, "/"); strings.EqualFold(o, owner) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []github.InstalledRepository
	for _, name := range names {
		o, n, _ := strings.Cut(name, "/")
		id := int64(0)
		for _, b := range []byte(name) {
			id = id*31 + int64(b)
		}
		out = append(out, github.InstalledRepository{
			ID: id%1_000_000 + 1, Owner: o, Name: n, Private: !f.public[name],
			DefaultBranch: "main", PushedAt: hashOf(name, f.treeOf(name)),
		})
	}
	return out, int64(len(out)), nil
}

// treeOf is a hash over the files of a repository, which stands for its
// commit and for its tree.
func (f *fakeIndexSource) treeOf(repo string) string {
	var parts []string
	for p, c := range f.repos[repo] {
		parts = append(parts, p+"\x01"+c)
	}
	sort.Strings(parts)
	return hashOf(append([]string{repo}, parts...)...)
}

func (f *fakeIndexSource) ResolveBranch(_ context.Context, repo, _ string) (string, error) {
	return f.treeOf(repo), nil
}

func (f *fakeIndexSource) RootTree(_ context.Context, repo, _ string) (string, error) {
	return f.treeOf(repo), nil
}

func (f *fakeIndexSource) RecursiveTree(_ context.Context, repo, _ string) ([]github.TreeFile, bool, error) {
	f.calls = append(f.calls, "tree "+repo)
	if f.truncated[repo] {
		return nil, true, nil
	}
	var out []github.TreeFile
	for p, c := range f.repos[repo] {
		out = append(out, github.TreeFile{Path: p, Size: int64(len(c)), SHA: hashOf(repo, p, c)})
	}
	return out, false, nil
}

func (f *fakeIndexSource) ReadBlob(_ context.Context, repo, sha string, _ int64) ([]byte, error) {
	f.calls = append(f.calls, "blob "+repo)
	if f.blobErr != nil {
		return nil, f.blobErr
	}
	for p, c := range f.repos[repo] {
		if hashOf(repo, p, c) == sha {
			return []byte(c), nil
		}
	}
	return nil, github.ErrNotFound
}

const shopWorkflow = `
on: push
jobs:
  build:
    steps:
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: ghcr.io/${{ github.repository }}:latest
`

// shopRepos are the repositories of a Compose host: one builds the image of
// a service, the other holds the Compose file.
func shopRepos() map[string]map[string]string {
	return map[string]map[string]string{
		"acme/frontend": {
			".github/workflows/publish.yml": shopWorkflow,
			"Dockerfile":                    "FROM node:22\nCOPY package*.json ./\nCOPY pnpm-lock.yaml* ./\n",
			"package.json":                  "{}",
			"package-lock.json":             "{}",
		},
		"acme/infra": {
			"docker-compose.yml": "services:\n  frontend:\n    image: ghcr.io/acme/frontend:latest\n  db:\n    image: postgres:17\n",
		},
	}
}

func shopContainer(service, image string) inventory.Container {
	return inventory.Container{
		ID: service, Name: "shop-" + service + "-1",
		Workload: inventory.Workload{Kind: inventory.WorkloadCompose, Group: "shop", Name: service},
		Image:    inventory.RunningImage{Ref: image, Config: imageDigest(image)},
		Compose:  &inventory.ComposeOrigin{ConfigFiles: []string{"/srv/shop/docker-compose.yml"}, WorkingDir: "/srv/shop", LabelsBuilds: true},
	}
}

func shopRunning() []inventory.Container {
	return []inventory.Container{
		shopContainer("frontend", "ghcr.io/acme/frontend:latest"),
		shopContainer("db", "postgres:17"),
		{ID: "x", Name: "tool", Image: inventory.RunningImage{Ref: "sha256:" + strings.Repeat("a", 64)}},
	}
}

func imageDigest(image string) inventory.Digest {
	d, _ := inventory.ParseDigest(inventory.DigestConfig, fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(image))))
	return d
}

// scansOf are the scans of what runs, of images that no Compose built.
func scansOf(containers []inventory.Container) []scanner.ImageScan {
	var out []scanner.ImageScan
	for _, img := range inventory.DistinctImages(containers) {
		key, ok := inventory.EntityKeyOf(img)
		out = append(out, scanner.ImageScan{Image: img.Ref, Subject: inventory.ImageSubject{Ref: img.Ref, Key: key, Resolved: ok}, ScannedKey: key, Pinned: ok})
	}
	return out
}

func shopScans() []scanner.ImageScan { return scansOf(shopRunning()) }

// Who made an image is known from the scan of that very image, and that Compose
// did not make it only for a project of a Compose that says when it did.
func TestMadeBy(t *testing.T) {
	const ref = "ghcr.io/acme/frontend:latest"
	elsewhere := automap.Made{By: automap.MadeElsewhere}
	for name, tc := range map[string]struct {
		container func(c *inventory.Container)
		scan      func(s *scanner.ImageScan)
		want      automap.Made
	}{
		"an image without the labels": {want: elsewhere},
		"an image with the labels": {
			scan: func(s *scanner.ImageScan) { s.ComposeBuilt, s.ComposeProject, s.ComposeService = true, "shop", "web" },
			want: automap.Made{By: automap.MadeByCompose, Project: "shop", Service: "web"},
		},
		"an image with the label of the classic builder": {
			scan: func(s *scanner.ImageScan) { s.ComposeBuilt = true }, want: automap.Made{By: automap.MadeByCompose},
		},
		"an image with the labels, in a project of an older Compose": {
			container: func(c *inventory.Container) { c.Compose.LabelsBuilds = false },
			scan:      func(s *scanner.ImageScan) { s.ComposeBuilt = true }, want: automap.Made{By: automap.MadeByCompose},
		},
		"an image without the labels, in a project of an older Compose": {
			container: func(c *inventory.Container) { c.Compose.LabelsBuilds = false },
		},
		"an image without the labels, in a project that names no files": {
			container: func(c *inventory.Container) { c.Compose = nil },
		},
		"a scan that failed":       {scan: func(s *scanner.ImageScan) { s.Err = errors.New("boom") }},
		"a scan of what is unsure": {scan: func(s *scanner.ImageScan) { s.Pinned = false }},
		"a scan of another image of the reference": {
			scan: func(s *scanner.ImageScan) { s.ScannedKey.Digest = imageDigest("another") },
		},
		"an image that is not known": {container: func(c *inventory.Container) { c.Image.Config = inventory.Digest{} }},
	} {
		c := shopContainer("frontend", ref)
		s := scansOf([]inventory.Container{c})
		if tc.container != nil {
			tc.container(&c)
		}
		if tc.scan != nil {
			tc.scan(&s[0])
		}
		if got := madeBy(s)(c); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// The workflow is no build source of an image that Compose built on the host,
// and what the image says reaches the decision.
func TestAutoMapperKeepsToWhoMadeTheImage(t *testing.T) {
	a, logged := testAutoMapper(t, &fakeIndexSource{repos: shopRepos()}, nil)
	containers := shopRunning()
	scans := scansOf(containers)
	for i := range scans {
		if scans[i].Image == "ghcr.io/acme/frontend:latest" {
			scans[i].ComposeBuilt, scans[i].ComposeProject, scans[i].ComposeService = true, "shop", "frontend"
		}
	}
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scans)
	want := []string{"compose/shop/db acme/infra@main compose=docker-compose.yml#db"}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("decided %v, want %v", got, want)
	}
	if out := logged(); !strings.Contains(out, "Docker Compose built its image") {
		t.Errorf("the log does not say why:\n%s", out)
	}
}

// A service that Compose built from its Compose file has that file as its fix
// target, and the log names the Dockerfile of the build as where the image is
// built from, with no reason for a missing build source.
func TestAutoMapperSaysTheBuildOfTheComposeFile(t *testing.T) {
	repos := shopRepos()
	repos["acme/infra"]["docker-compose.yml"] += "  search:\n    build: ./search\n"
	repos["acme/infra"]["search/Dockerfile"] = "FROM elasticsearch:8\n"
	a, logged := testAutoMapper(t, &fakeIndexSource{repos: repos}, nil)
	containers := append(shopRunning(), shopContainer("search", "shop-search"))
	scans := scansOf(containers)
	for i := range scans {
		if scans[i].Image == "shop-search" {
			scans[i].ComposeBuilt, scans[i].ComposeProject, scans[i].ComposeService = true, "shop", "search"
		}
	}
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scans)
	const want = "compose/shop/search acme/infra@main compose=docker-compose.yml#search"
	if got := mappingLines(all); !ok || !slices.Contains(got, want) {
		t.Fatalf("mappings = %v, %v, want one of them to be %q", got, ok, want)
	}
	var line string
	for _, l := range strings.Split(logged(), "\n") {
		if strings.Contains(l, "workload=compose/shop/search") {
			line = l
		}
	}
	for _, s := range []string{
		"msg=\"automatic fix target\" workload=compose/shop/search",
		"built_from=\"acme/infra@main Dockerfile search/Dockerfile, named by the build of service search in Compose file docker-compose.yml\"",
		"deployed_from=\"acme/infra@main Compose file docker-compose.yml, service search\"",
	} {
		if !strings.Contains(line, s) {
			t.Errorf("the line lacks %q:\n%s", s, line)
		}
	}
	if strings.Contains(line, "no_build_source") {
		t.Errorf("the line gives a reason for a missing build source:\n%s", line)
	}
}

func testAutoMapper(t *testing.T, src *fakeIndexSource, edit func(c *config.Config)) (*autoMapper, func() string) {
	t.Helper()
	c := config.Config{Remediation: config.RemediationConfig{StorageDir: t.TempDir()}}
	if edit != nil {
		edit(&c)
	}
	log, buf := authLogger()
	a := newAutoMapper(c, log, nil)
	a.newSource = func() repoindex.Source { return src }
	return a, func() string { s := buf.String(); buf.Reset(); return s }
}

func mappingLines(ms []config.RemediationMapping) []string {
	var out []string
	for _, m := range ms {
		l := m.Workload + " " + m.Repository + "@" + m.BaseBranch
		if m.Dockerfile != nil {
			l += " dockerfile=" + m.Dockerfile.Path
		}
		if m.Dependencies != nil {
			l += " dependencies=" + m.Dependencies.Directory + ":" + strings.Join(m.Dependencies.Ecosystems, ",")
		}
		if m.Compose != nil {
			l += " compose=" + m.Compose.Path + "#" + m.Compose.Service
		}
		if m.Manifest != nil {
			l += " manifest=" + m.Manifest.Path
		}
		if m.RebuildWorkflow != "" {
			l += " rebuild=" + m.RebuildWorkflow
		}
		out = append(out, l)
	}
	return out
}

func TestAutoMapperDecidesTheFixTargets(t *testing.T) {
	src := &fakeIndexSource{repos: shopRepos()}
	a, logged := testAutoMapper(t, src, nil)
	containers := shopRunning()
	ctx := context.Background()

	all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	want := []string{
		"compose/shop/db acme/infra@main compose=docker-compose.yml#db",
		"compose/shop/frontend acme/frontend@main dockerfile=Dockerfile dependencies=.:node",
		"compose/shop/frontend acme/infra@main compose=docker-compose.yml#frontend",
	}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("mappings = %v, %v\nwant %v", got, ok, want)
	}
	out := logged()
	for _, s := range []string{
		"the repositories of the GitHub Apps are read\" owners=1 repositories=2",
		"workload=compose/shop/frontend built_from=\"acme/frontend@main Dockerfile Dockerfile, dependencies in . (node)\" deployed_from=\"acme/infra@main Compose file docker-compose.yml, service frontend\"",
		"workload=compose/shop/db deployed_from=",
		"not decided, write a mapping for the workload in remediation.mappings to set one\" workload=container/tool",
		"msg=\"automatic fix targets\" workloads=3 mappings=3",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("the log lacks %q:\n%s", s, out)
		}
	}

	// A cycle that finds the same says nothing, and reads no file again.
	src.calls = nil
	again, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	if !ok || !reflect.DeepEqual(mappingLines(again), want) {
		t.Fatalf("the second cycle: %v, %v", mappingLines(again), ok)
	}
	if out := logged(); out != "" {
		t.Errorf("the second cycle says:\n%s", out)
	}
	if !reflect.DeepEqual(src.calls, []string{"list acme"}) {
		t.Errorf("the second cycle asked for %v", src.calls)
	}

	// A process that starts over reads the saved list and no file.
	b, _ := testAutoMapper(t, src, func(c *config.Config) { c.Remediation.StorageDir = a.cfg.Remediation.StorageDir })
	src.calls = nil
	if all, ok := b.mappings(ctx, b.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); !ok || !reflect.DeepEqual(mappingLines(all), want) {
		t.Fatalf("after a restart: %v, %v", mappingLines(all), ok)
	}
	if !reflect.DeepEqual(src.calls, []string{"list acme"}) {
		t.Errorf("after a restart the cycle asked for %v", src.calls)
	}

	// What changes is said: the workflow no longer pushes the image.
	src.repos["acme/frontend"][".github/workflows/publish.yml"] = "on: push\njobs: {}\n"
	all, ok = a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	if !ok || len(all) != 2 {
		t.Fatalf("after the workflow changed: %v, %v", mappingLines(all), ok)
	}
	if out := logged(); !strings.Contains(out, "workload=compose/shop/frontend deployed_from=") || !strings.Contains(out, "no_build_source=") || strings.Contains(out, "workload=compose/shop/db") {
		t.Errorf("the log of the change:\n%s", out)
	}
}

func TestAutoMapperLeavesTheWrittenMappingsAlone(t *testing.T) {
	written := config.RemediationMapping{
		Entry: 0, Workload: "compose/shop/frontend", Repository: "other/frontend", BaseBranch: "release",
		Dockerfile: &config.RemediationDockerfileSource{Path: "docker/Dockerfile"},
	}
	a, logged := testAutoMapper(t, &fakeIndexSource{repos: shopRepos()}, func(c *config.Config) {
		c.Remediation.Mappings = []config.RemediationMapping{written}
	})
	containers := shopRunning()
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	want := []string{
		"compose/shop/frontend other/frontend@release dockerfile=docker/Dockerfile",
		"compose/shop/db acme/infra@main compose=docker-compose.yml#db",
	}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("mappings = %v, %v\nwant %v", got, ok, want)
	}
	if out := logged(); strings.Contains(out, "workload=compose/shop/frontend") {
		t.Errorf("a workload the configuration maps is in the log of the decisions:\n%s", out)
	}
}

func TestAutoMapperDecidesNothing(t *testing.T) {
	containers := shopRunning()
	ctx := context.Background()

	t.Run("without a registered app", func(t *testing.T) {
		src := &fakeIndexSource{repos: shopRepos()}
		a, logged := testAutoMapper(t, src, nil)
		if all, ok := a.mappings(ctx, a.cfg.Remediation, nil, containers, scansOf(containers)); ok || all != nil || len(src.calls) != 0 || logged() != "" {
			t.Errorf("mappings = %v, %v; calls %v", all, ok, src.calls)
		}
	})
	t.Run("while a repository cannot be listed whole", func(t *testing.T) {
		src := &fakeIndexSource{repos: shopRepos(), truncated: map[string]bool{"acme/infra": true}}
		a, logged := testAutoMapper(t, src, nil)
		for i := 0; i < 2; i++ {
			if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); ok || all != nil {
				t.Fatalf("mappings = %v, %v", all, ok)
			}
		}
		out := logged()
		if n := strings.Count(out, "nothing is decided while a repository of the GitHub Apps cannot be read"); n != 1 || !strings.Contains(out, "acme/infra: ") {
			t.Errorf("said %d times:\n%s", n, out)
		}
		// It is decided again once the repository can be read.
		src.truncated = nil
		src.repos["acme/infra"]["README.md"] = "x"
		if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); !ok || len(all) != 3 {
			t.Errorf("after the repository changed: %v, %v", mappingLines(all), ok)
		}
	})
	t.Run("while the files cannot all be read", func(t *testing.T) {
		src := &fakeIndexSource{repos: shopRepos(), blobErr: github.ErrBudgetExhausted}
		a, logged := testAutoMapper(t, src, nil)
		for i := 0; i < 2; i++ {
			if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); ok || all != nil {
				t.Fatalf("mappings = %v, %v", all, ok)
			}
		}
		if out := logged(); strings.Count(out, "not every file of the repositories could be read in this cycle") != 1 {
			t.Errorf("the log:\n%s", out)
		}
		src.blobErr = nil
		if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); !ok || len(all) != 3 {
			t.Errorf("once the files can be read: %v, %v", mappingLines(all), ok)
		}
	})
	t.Run("with a failure that is not one of reading", func(t *testing.T) {
		src := &fakeIndexSource{repos: shopRepos(), blobErr: errors.New("boom")}
		a, _ := testAutoMapper(t, src, nil)
		if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); ok || all != nil {
			t.Errorf("mappings = %v, %v", all, ok)
		}
	})
}

// A public repository is a fix target like any other: what is written to it
// names nothing of what runs, so it is not left out.
func TestAutoMapperTakesPublicRepositories(t *testing.T) {
	src := &fakeIndexSource{repos: shopRepos(), public: map[string]bool{"acme/frontend": true}}
	a, logged := testAutoMapper(t, src, nil)
	containers := shopRunning()
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	want := []string{
		"compose/shop/db acme/infra@main compose=docker-compose.yml#db",
		"compose/shop/frontend acme/frontend@main dockerfile=Dockerfile dependencies=.:node",
		"compose/shop/frontend acme/infra@main compose=docker-compose.yml#frontend",
	}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("mappings = %v, %v", got, ok)
	}
	if out := logged(); strings.Contains(out, "public") {
		t.Errorf("the log:\n%s", out)
	}
}

func TestAutomaticMappings(t *testing.T) {
	rc := config.RemediationConfig{Rebuild: config.RemediationRebuildConfig{Enabled: true}}
	build := func(repo string) *automap.BuildSource {
		return &automap.BuildSource{Repository: repo, Branch: "main", Dockerfile: "docker/Dockerfile", Target: "runtime", Workflow: "publish.yml",
			Dispatch: true, NoCache: true, Pull: true, Private: true}
	}
	ms, results := automaticMappings(rc, []automap.Decision{
		// One repository builds and deploys: one entry.
		{Workload: "deployment/site/web/web", Build: build("acme/app"),
			Deploy: &automap.DeploySource{Repository: "Acme/App", Branch: "main", Manifest: "k8s/web.yaml", Private: true}},
		// Nothing was decided.
		{Workload: "deployment/site/db/db", BuildNote: "no workflow", DeployNote: "no manifest"},
	})
	want := []string{
		"deployment/site/web/web acme/app@main dockerfile=docker/Dockerfile manifest=k8s/web.yaml rebuild=publish.yml",
	}
	if got := mappingLines(ms); !reflect.DeepEqual(got, want) {
		t.Fatalf("mappings = %v\nwant %v", got, want)
	}
	if ms[0].Dockerfile.Target != "runtime" {
		t.Errorf("the stage was lost: %+v", ms[0].Dockerfile)
	}
	if ms[0].RebuildNotReady != "" {
		t.Errorf("a prepared workflow is marked: %q", ms[0].RebuildNotReady)
	}
	if r := results["deployment/site/web/web"]; !strings.Contains(r.build, ", rebuilt by publish.yml") || strings.Contains(r.build, "not rebuilt") || !strings.Contains(r.build, "stage runtime") || r.deploy == "" {
		t.Errorf("the result of web: %+v", r)
	}
	if r := results["deployment/site/db/db"]; r.build != "" || r.deploy != "" || r.buildNote != "no workflow" || r.deployNote != "no manifest" {
		t.Errorf("the result of db: %+v", r)
	}
}

// With remediation.rebuild.enabled the workflow that builds is set on the
// mapping, marked with the first thing it lacks, and the log says all of them.
func TestAutomaticMappingsRebuildWorkflow(t *testing.T) {
	const (
		noTrigger = "it has no workflow_dispatch trigger"
		noInput   = "its workflow_dispatch declares no no_cache input"
		noPull    = "its build step has no pull: true"
	)
	for name, tc := range map[string]struct {
		off                     bool
		file                    string
		dispatch, noCache, pull bool
		workflow                string
		notReady                remediation.Reason
		said                    string
	}{
		"prepared":                              {file: "publish.yml", dispatch: true, noCache: true, pull: true, workflow: "publish.yml", said: ", rebuilt by publish.yml"},
		"no trigger":                            {file: "publish.yml", noCache: true, pull: true, workflow: "publish.yml", notReady: remediation.ReasonRebuildNoDispatchTrigger, said: ", not rebuilt by publish.yml: " + noTrigger},
		"no input":                              {file: "publish.yml", dispatch: true, pull: true, workflow: "publish.yml", notReady: remediation.ReasonRebuildNoCacheInput, said: ", not rebuilt by publish.yml: " + noInput},
		"no pull":                               {file: "publish.yml", dispatch: true, noCache: true, workflow: "publish.yml", notReady: remediation.ReasonRebuildNoBasePull, said: ", not rebuilt by publish.yml: " + noPull},
		"lacks everything":                      {file: "publish.yml", workflow: "publish.yml", notReady: remediation.ReasonRebuildNoDispatchTrigger, said: ", not rebuilt by publish.yml: " + noTrigger + ", " + noInput + ", " + noPull},
		"switched off":                          {off: true, file: "publish.yml", dispatch: true, noCache: true, pull: true},
		"switched off and not prepared":         {off: true, file: "publish.yml"},
		"a file name that cannot be dispatched": {file: "publish build.yml", dispatch: true, noCache: true, pull: true},
	} {
		t.Run(name, func(t *testing.T) {
			rc := config.RemediationConfig{Rebuild: config.RemediationRebuildConfig{Enabled: !tc.off}}
			ms, results := automaticMappings(rc, []automap.Decision{{Workload: "compose/p/web", Build: &automap.BuildSource{
				Repository: "acme/app", Branch: "main", Dockerfile: "Dockerfile", Workflow: tc.file,
				Dispatch: tc.dispatch, NoCache: tc.noCache, Pull: tc.pull, Private: true,
			}}})
			if len(ms) != 1 {
				t.Fatalf("mappings = %v", mappingLines(ms))
			}
			if ms[0].RebuildWorkflow != tc.workflow || ms[0].RebuildNotReady != string(tc.notReady) {
				t.Errorf("workflow %q, not ready %q; want %q, %q", ms[0].RebuildWorkflow, ms[0].RebuildNotReady, tc.workflow, tc.notReady)
			}
			want := "acme/app@main Dockerfile Dockerfile" + tc.said
			if got := results["compose/p/web"].build; got != want {
				t.Errorf("result %q, want %q", got, want)
			}
		})
	}
}

// The workflow of a public repository is set as that of any other.
func TestAutomaticMappingsOfAPublicRepository(t *testing.T) {
	rc := config.RemediationConfig{Rebuild: config.RemediationRebuildConfig{Enabled: true}}
	ms, results := automaticMappings(rc, []automap.Decision{{Workload: "compose/p/web", Build: &automap.BuildSource{
		Repository: "acme/app", Branch: "main", Dockerfile: "Dockerfile", Workflow: "publish.yml", Dispatch: true, NoCache: true, Pull: true,
	}}})
	r := results["compose/p/web"]
	if len(ms) != 1 || ms[0].RebuildWorkflow != "publish.yml" || ms[0].RebuildNotReady != "" || r.buildNote != "" || !strings.HasSuffix(r.build, ", rebuilt by publish.yml") {
		t.Errorf("mappings %v, result %+v", mappingLines(ms), r)
	}
}

// A cycle of a host with a registered app and nothing written decides its
// fix targets after the scans and runs the rest with them: every part that
// is made from the mappings, on the scanners and the registry client the
// cycle started with.
func TestPlanCycleAddsTheDecidedFixTargets(t *testing.T) {
	p, buf := cycleSetup(t, nil)
	src := &fakeIndexSource{repos: shopRepos()}
	p.indexSource = func() repoindex.Source { return src }
	authTestRegister(t, p.cfg.Remediation.StorageDir, "Acme", "acme-app")
	ctx := context.Background()
	containers := shopRunning()

	pc := p.forCycle(ctx)
	if pc == nil || pc.AfterScan == nil || pc.PullRequests == nil || len(pc.Dockerfiles) != 0 || pc.NewGitHub != nil || pc.Language != nil {
		t.Fatalf("the cycle starts with %+v", pc)
	}
	next := pc.AfterScan(ctx, containers, shopScans())
	if next == nil {
		t.Fatalf("nothing was decided:\n%s", buf)
	}
	if len(next.Dockerfiles) != 1 || next.Dockerfiles[0].Repository != "acme/frontend" || len(next.Dependencies) != 1 || !reflect.DeepEqual(next.Dependencies[0].Ecosystems, []remediation.Ecosystem{remediation.EcosystemNode}) || len(next.Composes) != 2 || next.NewGitHub == nil {
		t.Errorf("the plan reads %+v, %+v, %+v", next.Dockerfiles, next.Dependencies, next.Composes)
	}
	if next.PullRequests == nil || len(next.PullRequests.Mappings) != 2 || !reflect.DeepEqual(next.PullRequests.Repositories, []string{"acme/frontend"}) {
		t.Errorf("the pull requests: %+v", next.PullRequests)
	}
	if next.Language == nil {
		t.Error("the dependencies that were decided have no update stage")
	}
	if next.AfterScan != nil || next.Memory != pc.Memory || next.Plans != pc.Plans || next.Delivered != pc.Delivered {
		t.Error("the plan of the rest of the cycle is not the one the cycle started with")
	}
	if a, b := next.Scanner.(scanner.Trivy), pc.Scanner.(scanner.Trivy); a.Challenger != b.Challenger {
		t.Error("the scanner of the rest of the cycle is not the one the registry client of the cycle answers for")
	}
	if len(pc.Dockerfiles) != 0 || pc.Language != nil {
		t.Error("the plan the cycle started with was changed")
	}

	// The next cycle starts without them again and decides them again; the
	// owner of the app is among those the credentials report.
	pc = p.forCycle(ctx)
	if len(pc.Dockerfiles) != 0 {
		t.Errorf("the next cycle starts with %+v", pc.Dockerfiles)
	}
	if next := pc.AfterScan(ctx, containers, shopScans()); next == nil || len(next.Dockerfiles) != 1 {
		t.Errorf("the next cycle decided %+v", next)
	}
	if !strings.Contains(buf.String(), "msg=\"github credentials\" owner=acme auth=app") {
		t.Errorf("the owner of the app is not reported:\n%s", buf)
	}

	// With the app gone the plan is gone, and nothing is read.
	if _, err := p.store.Remove("acme"); err != nil {
		t.Fatal(err)
	}
	src.calls = nil
	if pc := p.forCycle(ctx); pc != nil || len(src.calls) != 0 {
		t.Errorf("after the removal: plan %v, calls %v", pc, src.calls)
	}
}

// A cycle that decides nothing keeps the plan it started with.
func TestPlanCycleKeepsItsPlanWhenNothingIsDecided(t *testing.T) {
	p, _ := cycleSetup(t, nil)
	authTestRegister(t, p.cfg.Remediation.StorageDir, "acme", "acme-app")
	ctx := context.Background()
	containers := shopRunning()
	pc := p.forCycle(ctx)
	if pc == nil || pc.AfterScan == nil {
		t.Fatalf("the cycle starts with %+v", pc)
	}
	// The installation reaches no repository.
	if next := pc.AfterScan(ctx, containers, shopScans()); next != nil {
		t.Errorf("a plan was made from nothing: %+v", next)
	}
}

// Nothing chooses among repositories that push one image name: what an image
// says of its source is not taken for where it was built.
func TestAutoMapperChoosesNoneOfTwoRepositoriesThatPushAName(t *testing.T) {
	repos := shopRepos()
	repos["acme/fork"] = map[string]string{
		".github/workflows/publish.yml": strings.ReplaceAll(shopWorkflow, "${{ github.repository }}", "acme/frontend"),
		"Dockerfile":                    "FROM node:22\nCOPY package*.json ./\nCOPY pnpm-lock.yaml* ./\n",
	}
	a, logged := testAutoMapper(t, &fakeIndexSource{repos: repos}, nil)
	containers := shopRunning()
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	for _, m := range all {
		if m.Dockerfile != nil {
			t.Errorf("a build source was decided: %v", mappingLines(all))
		}
	}
	if out := logged(); !ok || !strings.Contains(out, "workflows of several installed repositories push its image name") {
		t.Errorf("mappings %v, %v; the log:\n%s", mappingLines(all), ok, out)
	}
}

// A workload that runs an image of a workload the configuration maps is left
// to the configuration: what the plan finds for an image it finds for every
// workload that runs it.
func TestAutoMapperLeavesTheImagesOfWrittenMappingsAlone(t *testing.T) {
	written := config.RemediationMapping{
		Entry: 0, Workload: "compose/shop/db", Repository: "acme/db", BaseBranch: "main",
		Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"},
	}
	a, logged := testAutoMapper(t, &fakeIndexSource{repos: shopRepos()}, func(c *config.Config) {
		c.Remediation.Mappings = []config.RemediationMapping{written}
	})
	containers := shopRunning()
	// The service that is mapped runs the image of the frontend too.
	containers[1].Image = containers[0].Image
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	if !ok || len(all) != 1 || !reflect.DeepEqual(all[0], written) {
		t.Errorf("mappings = %v, %v; want the written one alone", mappingLines(all), ok)
	}
	if out := logged(); !strings.Contains(out, "workload=compose/shop/frontend") || !strings.Contains(out, "it runs an image that a workload with a mapping in remediation.mappings runs too") {
		t.Errorf("the log does not say why the frontend has no fix target:\n%s", out)
	}
}

// What the cycle switched off when it started stays off in what is decided
// after its scans: a rebuild workflow that lacks a credential is not started
// for a fix target either.
func TestAutoMapperKeepsWhatTheCycleSwitchedOff(t *testing.T) {
	written := config.RemediationMapping{
		Entry: 0, Workload: "compose/shop/db", Repository: "acme/db", BaseBranch: "main",
		Dockerfile: &config.RemediationDockerfileSource{Path: "Dockerfile"}, RebuildWorkflow: "build.yml",
	}
	a, _ := testAutoMapper(t, &fakeIndexSource{repos: shopRepos()}, func(c *config.Config) {
		c.Remediation.Mappings = []config.RemediationMapping{written}
		c.Remediation.Rebuild.Enabled = true
	})
	containers := shopRunning()
	ctx := context.Background()

	all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	want := []string{
		"compose/shop/db acme/db@main dockerfile=Dockerfile rebuild=build.yml",
		"compose/shop/frontend acme/frontend@main dockerfile=Dockerfile dependencies=.:node rebuild=publish.yml",
		"compose/shop/frontend acme/infra@main compose=docker-compose.yml#frontend",
	}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("with the workflows on: %v, %v\nwant %v", got, ok, want)
	}

	// The cycle runs without the rebuild workflows.
	rc := a.cfg.Remediation
	off := written
	off.RebuildWorkflow = ""
	rc.Mappings, rc.Rebuild.Enabled = []config.RemediationMapping{off}, false
	all, ok = a.mappings(ctx, rc, []string{"acme"}, containers, scansOf(containers))
	want = []string{
		"compose/shop/db acme/db@main dockerfile=Dockerfile",
		"compose/shop/frontend acme/frontend@main dockerfile=Dockerfile dependencies=.:node",
		"compose/shop/frontend acme/infra@main compose=docker-compose.yml#frontend",
	}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("with the workflows off for the cycle: %v, %v\nwant %v", got, ok, want)
	}
}

// A fix target in a repository the configuration maps a workload to is not
// used, and the log says so without naming it as a target; what is decided
// beside it is used and said.
func TestAutoMapperSaysWhatTheConfigurationDoesNotTake(t *testing.T) {
	written := config.RemediationMapping{
		Entry: 0, Workload: "compose/other/queue", Repository: "acme/infra", BaseBranch: "main",
		Compose: &config.RemediationComposeSource{Path: "other/docker-compose.yml", Service: "queue"},
	}
	a, logged := testAutoMapper(t, &fakeIndexSource{repos: shopRepos()}, func(c *config.Config) {
		c.Remediation.Mappings = []config.RemediationMapping{written}
	})
	containers := shopRunning()
	all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	want := []string{
		"compose/other/queue acme/infra@main compose=other/docker-compose.yml#queue",
		"compose/shop/frontend acme/frontend@main dockerfile=Dockerfile dependencies=.:node",
	}
	if got := mappingLines(all); !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("mappings = %v, %v\nwant %v", got, ok, want)
	}
	out := logged()
	for _, s := range []string{
		"msg=\"automatic fix target\" workload=compose/shop/frontend built_from=\"acme/frontend@main Dockerfile Dockerfile, dependencies in . (node)\" not_used=",
		"not decided, write a mapping for the workload in remediation.mappings to set one\" workload=compose/shop/db no_build_source=\"no workflow of an installed repository pushes its image name with docker/build-push-action\" not_used=",
	} {
		if !strings.Contains(out, s) {
			t.Errorf("the log lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "deployed_from=") {
		t.Errorf("the log names a fix target that is not used:\n%s", out)
	}
}

// More files than are kept is said once, and decided again when it is over.
func TestAutoMapperSaysOnceThatTheFilesAreTooMany(t *testing.T) {
	src := &fakeIndexSource{repos: shopRepos(), blobErr: repoindex.ErrFull}
	a, logged := testAutoMapper(t, src, nil)
	containers := shopRunning()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); ok || all != nil {
			t.Fatalf("mappings = %v, %v", all, ok)
		}
	}
	if out := logged(); strings.Count(out, "hold more files to look at than are kept") != 1 || !strings.Contains(out, "level=WARN") || strings.Contains(out, "not every file") {
		t.Errorf("the log:\n%s", out)
	}
	// After a cycle that only could not read every file, too.
	src.blobErr = github.ErrBudgetExhausted
	a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	src.blobErr = repoindex.ErrFull
	a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers))
	if out := logged(); strings.Count(out, "hold more files to look at than are kept") != 1 {
		t.Errorf("the log after a cycle that was short of files:\n%s", out)
	}
	src.blobErr = nil
	if all, ok := a.mappings(ctx, a.cfg.Remediation, []string{"acme"}, containers, scansOf(containers)); !ok || len(all) != 3 {
		t.Errorf("once the files can be read: %v, %v", mappingLines(all), ok)
	}
	if out := logged(); !strings.Contains(out, "msg=\"automatic fix targets\" workloads=3 mappings=3") {
		t.Errorf("the log once the files can be read:\n%s", out)
	}
}

// A manifest that names no namespace is the fix target of a Kubernetes
// workload only when the workload is known to be the only one of its kind and
// name: every namespace is looked at, and no other runs one.
func TestAutoMapperKubernetesNamespaces(t *testing.T) {
	manifest := func(namespace string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n" + namespace + "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.27\n"
	}
	web := func(namespace string) inventory.Container {
		return inventory.Container{
			ID: namespace, Name: namespace + "/web-5d8f7c9b6-abcde/app",
			Workload: inventory.Workload{Kind: inventory.WorkloadDeployment, Group: namespace, Name: "web"},
			Image:    inventory.RunningImage{Ref: "nginx:1.27"},
		}
	}
	both := []inventory.Container{web("site"), web("staging")}
	only := func(c *config.Config) { c.Kubernetes.Namespaces = []string{"site"} }
	for name, tc := range map[string]struct {
		manifest   string
		containers []inventory.Container
		edit       func(c *config.Config)
		want       []string
		note       string
	}{
		"no namespace, the only workload of the name": {
			manifest: manifest(""), containers: both[:1],
			want: []string{"deployment/site/web/app acme/site@main manifest=k8s/web.yaml"},
		},
		"no namespace, the name runs in two namespaces": {
			manifest: manifest(""), containers: both, note: "not known to be the only one",
		},
		"no namespace, not every namespace is looked at": {
			manifest: manifest(""), containers: both[:1], edit: only, note: "not known to be the only one",
		},
		"the namespace is named, the name runs in two namespaces": {
			manifest: manifest("  namespace: site\n"), containers: both,
			want: []string{"deployment/site/web/app acme/site@main manifest=k8s/web.yaml"}, note: "no manifest",
		},
		"the namespace is named, not every namespace is looked at": {
			manifest: manifest("  namespace: site\n"), containers: both[:1], edit: only,
			want: []string{"deployment/site/web/app acme/site@main manifest=k8s/web.yaml"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			src := &fakeIndexSource{repos: map[string]map[string]string{"acme/site": {"k8s/web.yaml": tc.manifest}}}
			a, logged := testAutoMapper(t, src, func(c *config.Config) {
				c.Kubernetes.Enabled = true
				if tc.edit != nil {
					tc.edit(c)
				}
			})
			all, ok := a.mappings(context.Background(), a.cfg.Remediation, []string{"acme"}, tc.containers, scansOf(tc.containers))
			if got := mappingLines(all); !ok || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("mappings = %v, %v\nwant %v", got, ok, tc.want)
			}
			if out := logged(); tc.note != "" && !strings.Contains(out, tc.note) || t.Failed() {
				t.Errorf("the log, which is to hold %q:\n%s", tc.note, out)
			}
		})
	}
}
