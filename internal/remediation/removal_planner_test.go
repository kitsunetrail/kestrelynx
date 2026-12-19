package remediation

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

var rmNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// rmFiles is the file system of a test image: every path the records list is
// a regular file unless kinds says otherwise, links are followed through
// their targets, and extra are files no package holds.
type rmFiles struct {
	known map[string]bool
	kinds map[string]apkremoval.FileKind
	links map[string]string
}

func (f rmFiles) Kind(p string) apkremoval.FileKind {
	if k, ok := f.kinds[p]; ok {
		return k
	}
	if f.known[p] {
		return apkremoval.FileRegular
	}
	return apkremoval.FileMissing
}

func (f rmFiles) Resolve(p string) (string, []string, apkremoval.FileKind, bool) {
	var links []string
	for i := 0; i < 8; i++ {
		t, ok := f.links[p]
		if !ok {
			return p, links, f.Kind(p), true
		}
		links = append(links, p)
		p = t
	}
	return "", nil, apkremoval.FileUnknown, false
}

func rmCase(t *testing.T, name string) (installed, world []byte, files rmFiles) {
	t.Helper()
	dir := filepath.Join("..", "apkremoval", "testdata", "cases", name)
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	installed, world = read("installed"), read("world")
	db, err := apkremoval.ParseInstalled(installed, apkremoval.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	files = rmFiles{known: map[string]bool{}, kinds: map[string]apkremoval.FileKind{}, links: map[string]string{"bin/sh": "bin/busybox"}}
	for _, p := range db.Packages {
		for _, f := range p.Files {
			files.known[f.Path] = true
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(read("kinds"))), "\n") {
		k, p, _ := strings.Cut(line, " ")
		files.kinds[p] = map[string]apkremoval.FileKind{"l": apkremoval.FileSymlink, "d": apkremoval.FileDir, "o": apkremoval.FileOther, "m": apkremoval.FileMissing}[k]
	}
	for _, p := range []string{"usr/local/bin/node", "usr/local/bin/docker-entrypoint.sh", "app/main.js"} {
		files.known[p] = true
	}
	return installed, world, files
}

// rmSim answers with what the real apk printed for a recorded case.
type rmSim struct {
	t     *testing.T
	name  string
	calls []ApkSimulationRequest
	err   error
	tweak func(*ApkSimulationResult)
}

func (s *rmSim) SimulateRemoval(_ context.Context, req ApkSimulationRequest) (ApkSimulationResult, error) {
	s.calls = append(s.calls, req)
	if s.err != nil {
		return ApkSimulationResult{}, s.err
	}
	dir := filepath.Join("..", "apkremoval", "testdata", "cases", s.name)
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			s.t.Fatal(err)
		}
		return string(b)
	}
	res := ApkSimulationResult{Del: ApkRun{Stdout: read("apk-del.out")}, ApkVersion: strings.TrimSpace(read("apk-version.out")), Runtime: "apk3"}
	if len(req.Keep) > 0 {
		res.Add = &ApkRun{Stdout: read("apk-add.out")}
	}
	if s.tweak != nil {
		s.tweak(&res)
	}
	return res, nil
}

const nodeDockerfile = "FROM node:24-alpine\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"main.js\"]\n"

func nodeContainer(name string, since time.Time) RemovalContainer {
	return RemovalContainer{
		Name: name, Supports: true, SinceStart: true, ObservedSince: since,
		Entrypoint: []string{"docker-entrypoint.sh"}, Cmd: []string{"node", "main.js"}, WorkingDir: "/app",
		Env: []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "NODE_VERSION=24.23.0"},
	}
}

// nodeInput is a scanned node:24-alpine image of the Compose service svc, with
// findings on the libraries apk-tools brings and one container that was
// watched from its start for eight days.
func nodeInput(t *testing.T, svc string, h byte) ImageInput {
	t.Helper()
	installed, world, files := rmCase(t, "node24")
	db, _ := apkremoval.ParseInstalled(installed, apkremoval.DefaultLimits())
	var fs []scanner.Finding
	for _, n := range []string{"libssl3", "libcrypto3", "zlib"} {
		p, _ := db.Lookup(n)
		f := finding("CVE-"+n, n, p.Version, p.Version+".1", scanner.SeverityHigh)
		f.Class = scanner.ClassOS
		fs = append(fs, f)
	}
	in := dfInput("app:"+svc, h, svc, nil, fs...)
	inUse := map[string]bool{"busybox": true, "musl": true, "libstdc++": true, "libgcc": true}
	in.Removal = &RemovalImage{
		User:       "node",
		Containers: []RemovalContainer{nodeContainer("p-"+svc+"-1", rmNow.Add(-8*24*time.Hour))},
		Usage: func(r apkremoval.Ref) apkremoval.Usage {
			if inUse[r.Name] {
				return apkremoval.UsageInUse
			}
			return apkremoval.UsageNotObserved
		},
		Read: func(context.Context) RemovalRecords {
			return RemovalRecords{Installed: installed, World: world, InstalledPath: "lib/apk/db/installed", WorldPath: "etc/apk/world", Files: files}
		},
	}
	for _, c := range []string{"busybox", "musl"} {
		p, _ := db.Lookup(c)
		in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: p.Name, Version: p.Version})
	}
	return in
}

func (e *dfEnv) removalPlan(t *testing.T, sim ApkSimulator, keep []string, dockerfiles []DockerfileMapping, inputs ...ImageInput) Plan {
	t.Helper()
	p, err := NewPlanner(Config{
		Registry: e.reg, Scanner: e.scn, Prepared: prepared,
		GitHub: e.gh, Dockerfiles: dockerfiles,
		Removal: &RemovalConfig{ObservationDays: 7, Keep: keep, Simulator: sim},
		Now:     func() time.Time { return rmNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return p.Plan(context.Background(), inputs)
}

func onlyRemoval(t *testing.T, p Plan) RemovalItem {
	t.Helper()
	if len(p.RemovalItems) != 1 {
		t.Fatalf("plan has %d removal items: %+v", len(p.RemovalItems), p.RemovalItems)
	}
	return p.RemovalItems[0]
}

func nodeEnv(t *testing.T, dockerfile string) (*dfEnv, *rmSim, []DockerfileMapping) {
	t.Helper()
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", dockerfile)
	return e, &rmSim{t: t, name: "node24"}, []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "")}
}

func TestRemovalCandidate(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, nodeInput(t, "web", 'a')))
	if it.Category != CategoryPRCandidate {
		t.Fatalf("%s %s: %s", it.Category, it.Reason, it.Detail)
	}
	if !reflect.DeepEqual(it.Remove, []string{"apk-tools"}) || !reflect.DeepEqual(it.Keep, []string{"ca-certificates-bundle"}) || len(it.Removed) != 6 || len(it.Targets) != 3 {
		t.Fatalf("remove %v keep %v removed %v targets %v", it.Remove, it.Keep, it.Removed, it.Targets)
	}
	want := []string{"USER 0", "RUN /sbin/apk add --no-network ca-certificates-bundle && /sbin/apk del --no-network apk-tools", "USER node"}
	if !reflect.DeepEqual(it.Added, want) || it.Line != 6 {
		t.Fatalf("added %q at line %d", it.Added, it.Line)
	}
	if it.ApkVersion == "" || it.Runtime != "apk3" || it.BuildVerified {
		t.Fatalf("apk %q runtime %q verified %v", it.ApkVersion, it.Runtime, it.BuildVerified)
	}
	if it.Key != "removal:ex/app@main:Dockerfile#stages[0]" || *it.Source.Stage != 0 || len(it.Images) != 1 || it.Images[0].InstalledSHA256 == "" || len(it.Images[0].Containers) != 1 {
		t.Fatalf("key %q source %+v images %+v", it.Key, it.Source, it.Images)
	}
	// apk was asked on the image's own records, with the kept package added
	// to the world of the deletion alone.
	if len(sim.calls) != 1 {
		t.Fatalf("%d simulations", len(sim.calls))
	}
	req := sim.calls[0]
	if req.Series != 3 || !reflect.DeepEqual(req.Remove, it.Remove) || !reflect.DeepEqual(req.Keep, it.Keep) ||
		strings.Contains(string(req.World), "ca-certificates-bundle") || !strings.HasSuffix(string(req.WorldDel), "\nca-certificates-bundle\n") {
		t.Fatalf("request %+v", req)
	}
}

func TestRemovalWaitsAndRefuses(t *testing.T) {
	for _, c := range []struct {
		name   string
		mut    func(*ImageInput)
		cat    Category
		reason Reason
	}{
		{"observed for too short", func(in *ImageInput) { in.Removal.Containers[0].ObservedSince = rmNow.Add(-6 * 24 * time.Hour) }, CategoryDeferred, ReasonRemovalObservationShort},
		{"not observed from the start", func(in *ImageInput) { in.Removal.Containers[0].SinceStart = false }, CategoryManual, ReasonRemovalStartupNotObserved},
		{"a container that cannot be judged", func(in *ImageInput) { in.Removal.Containers[0].Supports = false }, CategoryNoCandidate, ReasonRemovalUsageUnavailable},
		{"a container observed from the future", func(in *ImageInput) { in.Removal.Containers[0].ObservedSince = rmNow.Add(time.Hour) }, CategoryNoCandidate, ReasonRemovalUsageUnavailable},
		{"an excluded container", func(in *ImageInput) {
			in.Removal.Containers = append(in.Removal.Containers, RemovalContainer{Name: "batch", Excluded: true})
		}, CategoryNoCandidate, ReasonRemovalContainerExcluded},
		{"a second container observed for too short", func(in *ImageInput) {
			in.Removal.Containers = append(in.Removal.Containers, nodeContainer("p-web-2", rmNow.Add(-time.Hour)))
		}, CategoryDeferred, ReasonRemovalObservationShort},
		{"a container that uses a package the image does not hold", func(in *ImageInput) {
			in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "agent", Version: "1"})
		}, CategoryNoCandidate, ReasonRemovalContainerDBDiffers},
		{"a container that uses another version", func(in *ImageInput) {
			in.Removal.Containers[0].InUse = append(in.Removal.Containers[0].InUse, apkremoval.Ref{Name: "zlib", Version: "0"})
		}, CategoryNoCandidate, ReasonRemovalContainerDBDiffers},
		{"records that could not be read this cycle", func(in *ImageInput) {
			in.Removal.Read = func(context.Context) RemovalRecords {
				return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Deferred: true, Detail: "budget"}
			}
		}, CategoryDeferred, ReasonRemovalDBUnreadable},
		{"records that cannot be read", func(in *ImageInput) {
			in.Removal.Read = func(context.Context) RemovalRecords {
				return RemovalRecords{Reason: ReasonRemovalDBUnreadable, Detail: "gone"}
			}
		}, CategoryNoCandidate, ReasonRemovalDBUnreadable},
		{"a start script handed to a shell with quotes", func(in *ImageInput) {
			in.Removal.Containers[0].Entrypoint, in.Removal.Containers[0].Cmd = []string{"/bin/sh", "-c", "exec node \"$@\""}, nil
		}, CategoryNoCandidate, ReasonRemovalStartupUnresolved},
		{"start settings larger than is read", func(in *ImageInput) { in.Removal.Containers[0].StartOversize = true }, CategoryNoCandidate, ReasonRemovalStartupUnresolved},
		{"no PATH", func(in *ImageInput) { in.Removal.Containers[0].Env = nil }, CategoryNoCandidate, ReasonRemovalStartupUnresolved},
		{"a health check that runs apk", func(in *ImageInput) {
			in.Removal.Containers[0].Healthcheck = []string{"CMD", "/sbin/apk", "--version"}
		}, CategoryNoCandidate, ReasonRemovalNothingRemovable},
		{"a user the image does not end with", func(in *ImageInput) { in.Removal.User = "app" }, CategoryManual, ReasonRemovalUserUnresolved},
		{"a volume over the records", func(in *ImageInput) { in.Removal.Volumes = []string{"/lib"} }, CategoryManual, ReasonRemovalDockerfileVolume},
		{"an image the part cannot work on", func(in *ImageInput) {
			in.Removal = &RemovalImage{Reason: ReasonRemovalNotApplicable, Detail: "not apk"}
		}, "", ""},
	} {
		e, sim, maps := nodeEnv(t, nodeDockerfile)
		in := nodeInput(t, "web", 'a')
		c.mut(&in)
		p := e.removalPlan(t, sim, nil, maps, in)
		if c.cat == "" {
			if len(p.RemovalItems) != 0 {
				t.Errorf("%s: %d items", c.name, len(p.RemovalItems))
			}
			continue
		}
		it := onlyRemoval(t, p)
		if it.Category != c.cat || it.Reason != c.reason {
			t.Errorf("%s: %s %s (%s), want %s %s", c.name, it.Category, it.Reason, it.Detail, c.cat, c.reason)
		}
		if len(it.Added) != 0 || len(it.Remove) != 0 {
			t.Errorf("%s: an edit was prepared: %q", c.name, it.Added)
		}
		if c.cat != CategoryPRCandidate && c.reason != ReasonRemovalUserUnresolved && c.reason != ReasonRemovalDockerfileVolume && len(sim.calls) != 0 {
			t.Errorf("%s: apk was run", c.name)
		}
	}
}

func TestRemovalKeepsWhatTheOperatorNames(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	it := onlyRemoval(t, e.removalPlan(t, sim, []string{"apk-tools"}, maps, nodeInput(t, "web", 'a')))
	if it.Category != CategoryNoCandidate || it.Reason != ReasonRemovalNothingRemovable || len(sim.calls) != 0 {
		t.Fatalf("%s %s, %d simulations", it.Category, it.Reason, len(sim.calls))
	}
	if len(it.Skipped) != 3 || it.Skipped[0].Reason != ReasonRemovalNeededByKept || !reflect.DeepEqual(it.Skipped[0].By, []string{"apk-tools"}) {
		t.Fatalf("skipped %+v", it.Skipped)
	}
}

func TestRemovalNeedsApkToAgree(t *testing.T) {
	for name, c := range map[string]struct {
		tweak  func(*ApkSimulationResult)
		err    error
		cat    Category
		reason Reason
	}{
		"apk purges one package less": {tweak: func(r *ApkSimulationResult) {
			r.Del.Stdout = "(1/5) Purging apk-tools (3.0.11-r0)\n(2/5) Purging libapk (3.0.11-r0)\n(3/5) Purging ssl_client (1.38.0-r9)\n(4/5) Purging zlib (1.4-r0)\n(5/5) Purging libssl3 (3.5.10-r0)\nOK: 5 MiB in 14 packages\n"
		}, cat: CategoryNoCandidate, reason: ReasonRemovalSimulationMismatch},
		"apk prints an error": {tweak: func(r *ApkSimulationResult) { r.Del.Stderr = "WARNING: x\n" }, cat: CategoryNoCandidate, reason: ReasonRemovalSimulationMismatch},
		"the output was cut":  {tweak: func(r *ApkSimulationResult) { r.Del.Truncated = true }, cat: CategoryNoCandidate, reason: ReasonRemovalSimulationMismatch},
		"adding changes the installation": {tweak: func(r *ApkSimulationResult) {
			r.Add.Stdout = "(1/1) Upgrading ca-certificates-bundle (1 -> 2)\nOK: 10 MiB in 19 packages\n"
		}, cat: CategoryNoCandidate, reason: ReasonRemovalSimulationMismatch},
		"the kept package was not run": {tweak: func(r *ApkSimulationResult) { r.Add = nil }, cat: CategoryNoCandidate, reason: ReasonRemovalSimulationMismatch},
		"apk could not be run":         {err: errors.New("no container"), cat: CategoryDeferred, reason: ReasonRemovalSimulationFailed},
		"no work image for the series": {err: ErrApkSeriesUnsupported, cat: CategoryNoCandidate, reason: ReasonRemovalApkSeriesUnsupported},
	} {
		e, sim, maps := nodeEnv(t, nodeDockerfile)
		sim.tweak, sim.err = c.tweak, c.err
		it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, nodeInput(t, "web", 'a')))
		if it.Category != c.cat || it.Reason != c.reason || len(it.Added) != 0 {
			t.Errorf("%s: %s %s (%s), added %q", name, it.Category, it.Reason, it.Detail, it.Added)
		}
	}
	// Without a work container nothing is proposed.
	e, _, maps := nodeEnv(t, nodeDockerfile)
	if it := onlyRemoval(t, e.removalPlan(t, nil, nil, maps, nodeInput(t, "web", 'a'))); it.Category != CategoryFailed || it.Reason != ReasonRemovalSimulationFailed {
		t.Errorf("no simulator: %s %s", it.Category, it.Reason)
	}
}

func TestRemovalUnitsFollowTheBuildStage(t *testing.T) {
	two := "FROM node:24-alpine AS base\nRUN true\n\nFROM base AS web\nUSER node\nCMD [\"node\", \"main.js\"]\n\nFROM base AS batch\nUSER node\nCMD [\"node\", \"batch.js\"]\n"
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", two)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/batch", "Dockerfile", "batch")}
	web, batch := nodeInput(t, "web", 'a'), nodeInput(t, "batch", 'b')
	batch.Removal.Containers[0].SinceStart = false
	p := e.removalPlan(t, sim, nil, maps, web, batch)
	if len(p.RemovalItems) != 2 {
		t.Fatalf("%d items", len(p.RemovalItems))
	}
	byKey := map[string]RemovalItem{}
	for _, it := range p.RemovalItems {
		byKey[it.Key] = it
	}
	w, b := byKey["removal:ex/app@main:Dockerfile#stages[1]:web"], byKey["removal:ex/app@main:Dockerfile#stages[2]:batch"]
	if w.Category != CategoryPRCandidate || w.Line != 7 {
		t.Errorf("web: %s %s line %d", w.Category, w.Reason, w.Line)
	}
	if b.Category != CategoryManual || b.Reason != ReasonRemovalStartupNotObserved {
		t.Errorf("batch: %s %s", b.Category, b.Reason)
	}

	// Two workloads of one stage: every image has to come to the same.
	e = newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
	maps = []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", ""), dfMapping("compose/p/web2", "Dockerfile", "")}
	a, c := nodeInput(t, "web", 'a'), nodeInput(t, "web2", 'c')
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, a, c))
	if it.Category != CategoryPRCandidate || len(it.Images) != 2 || !reflect.DeepEqual(it.Workloads, []string{"compose/p/web", "compose/p/web2"}) {
		t.Fatalf("two images that agree: %s %s, %d images, %v", it.Category, it.Reason, len(it.Images), it.Workloads)
	}
	c = nodeInput(t, "web2", 'c')
	c.Removal.Containers[0].ObservedSince = rmNow.Add(-time.Hour)
	if it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, a, c)); it.Category != CategoryDeferred || it.Reason != ReasonRemovalObservationShort {
		t.Fatalf("one image still waits: %s %s", it.Category, it.Reason)
	}
}

func TestRemovalNeedsAnUnusedVulnerablePackage(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	in := nodeInput(t, "web", 'a')
	in.Removal.Usage = func(apkremoval.Ref) apkremoval.Usage { return apkremoval.UsageInUse }
	if p := e.removalPlan(t, sim, nil, maps, in); len(p.RemovalItems) != 0 {
		t.Fatalf("everything in use: %+v", p.RemovalItems)
	}
	in = nodeInput(t, "web", 'a')
	in.Scan.Findings = nil
	if p := e.removalPlan(t, sim, nil, maps, in); len(p.RemovalItems) != 0 {
		t.Fatalf("no finding: %+v", p.RemovalItems)
	}
	// And nothing at all without the part.
	p, err := NewPlanner(Config{Registry: e.reg, Scanner: e.scn, Prepared: prepared, GitHub: e.gh, Dockerfiles: maps, Now: func() time.Time { return rmNow }})
	if err != nil {
		t.Fatal(err)
	}
	if plan := p.Plan(context.Background(), []ImageInput{nodeInput(t, "web", 'a')}); len(plan.RemovalItems) != 0 {
		t.Fatalf("part off: %+v", plan.RemovalItems)
	}
}

func TestVerifyApkSimulation(t *testing.T) {
	sel := apkremoval.Selection{Remove: []string{"a"}, Removed: []apkremoval.Ref{{Name: "a", Version: "1-r0"}, {Name: "b", Version: "2-r0"}}}
	good := "(1/2) Purging a (1-r0)\n(2/2) Purging b (2-r0)\nOK: 1 MiB in 3 packages\n"
	if err := VerifyApkSimulation(ApkSimulationResult{Del: ApkRun{Stdout: good}}, sel); err != nil {
		t.Fatal(err)
	}
	// apk pads the position to the width of the count.
	wide := apkremoval.Selection{Remove: []string{"p0"}}
	var out strings.Builder
	for i := 0; i < 12; i++ {
		name := "p" + string(rune('a'+i))
		wide.Removed = append(wide.Removed, apkremoval.Ref{Name: name, Version: "1"})
		pos := "( "
		if i+1 >= 10 {
			pos = "("
		}
		out.WriteString(pos + itoa(i+1) + "/12) Purging " + name + " (1)\n")
	}
	out.WriteString("OK: 0 B in 0 packages\n")
	if err := VerifyApkSimulation(ApkSimulationResult{Del: ApkRun{Stdout: out.String()}}, wide); err != nil {
		t.Fatal(err)
	}
	for name, del := range map[string]ApkRun{
		"another version":     {Stdout: "(1/2) Purging a (1-r0)\n(2/2) Purging b (3-r0)\nOK: 1 MiB in 3 packages\n"},
		"a package twice":     {Stdout: "(1/2) Purging a (1-r0)\n(2/2) Purging a (1-r0)\nOK: 1 MiB in 3 packages\n"},
		"one more":            {Stdout: "(1/3) Purging a (1-r0)\n(2/3) Purging b (2-r0)\n(3/3) Purging c (1-r0)\nOK: 1 MiB in 3 packages\n"},
		"one less":            {Stdout: "(1/1) Purging a (1-r0)\nOK: 1 MiB in 3 packages\n"},
		"out of order":        {Stdout: "(2/2) Purging a (1-r0)\n(1/2) Purging b (2-r0)\nOK: 1 MiB in 3 packages\n"},
		"a wrong count":       {Stdout: "(1/3) Purging a (1-r0)\n(2/3) Purging b (2-r0)\nOK: 1 MiB in 3 packages\n"},
		"another operation":   {Stdout: "(1/2) Purging a (1-r0)\n(2/2) Upgrading b (2-r0 -> 3-r0)\nOK: 1 MiB in 3 packages\n"},
		"a line that is none": {Stdout: "(1/2) Purging a (1-r0)\nWorld updated\n(2/2) Purging b (2-r0)\nOK: 1 MiB in 3 packages\n"},
		"no summary":          {Stdout: "(1/2) Purging a (1-r0)\n(2/2) Purging b (2-r0)\n"},
		"two summaries":       {Stdout: "(1/2) Purging a (1-r0)\nOK: 1 MiB in 3 packages\n(2/2) Purging b (2-r0)\nOK: 1 MiB in 3 packages\n"},
		"a line after":        {Stdout: good + "more\n"},
		"no final line break": {Stdout: strings.TrimSuffix(good, "\n")},
		"an error stream":     {Stdout: good, Stderr: "x"},
		"a failure":           {Stdout: good, ExitCode: 1},
		"cut":                 {Stdout: good, Truncated: true},
		"nothing":             {},
	} {
		if err := VerifyApkSimulation(ApkSimulationResult{Del: del}, sel); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The kept packages: run when there are any, and changing nothing.
	kept := sel
	kept.Keep = []string{"k"}
	if err := VerifyApkSimulation(ApkSimulationResult{Del: ApkRun{Stdout: good}}, kept); err == nil {
		t.Error("kept packages not run: accepted")
	}
	if err := VerifyApkSimulation(ApkSimulationResult{Add: &ApkRun{Stdout: "OK: 1 MiB in 3 packages\n"}, Del: ApkRun{Stdout: good}}, sel); err == nil {
		t.Error("an add without kept packages: accepted")
	}
	if err := VerifyApkSimulation(ApkSimulationResult{Add: &ApkRun{Stdout: "OK: 1 MiB in 3 packages\n"}, Del: ApkRun{Stdout: good}}, kept); err != nil {
		t.Error(err)
	}
	if err := VerifyApkSimulation(ApkSimulationResult{Add: &ApkRun{Stdout: "(1/1) Installing k (1)\nOK: 1 MiB in 4 packages\n"}, Del: ApkRun{Stdout: good}}, kept); err == nil {
		t.Error("an add that installs: accepted")
	}
}

// The recorded outputs of the real apk pass for the selections they were
// recorded for, whatever the series.
func TestVerifyApkSimulationOnRecordedRuns(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join("..", "apkremoval", "testdata", "cases", "*"))
	checked := 0
	for _, dir := range dirs {
		del, err := os.ReadFile(filepath.Join(dir, "apk-del.out"))
		if err != nil {
			continue
		}
		in, _, _ := rmCase(t, filepath.Base(dir))
		db, _ := apkremoval.ParseInstalled(in, apkremoval.DefaultLimits())
		var sel apkremoval.Selection
		for _, l := range strings.Split(strings.TrimSpace(string(del)), "\n") {
			if _, rest, ok := strings.Cut(l, ") Purging "); ok {
				name, _, _ := strings.Cut(rest, " ")
				p, ok := db.Lookup(name)
				if !ok {
					t.Fatalf("%s: %s is not in the records", dir, name)
				}
				sel.Removed = append(sel.Removed, apkremoval.Ref{Name: p.Name, Version: p.Version})
			}
		}
		res := ApkSimulationResult{Del: ApkRun{Stdout: string(del)}}
		if add, err := os.ReadFile(filepath.Join(dir, "apk-add.out")); err == nil {
			res.Add = &ApkRun{Stdout: string(add)}
			sel.Keep = []string{"kept"}
		}
		if err := VerifyApkSimulation(res, sel); err != nil {
			t.Errorf("%s: %v", filepath.Base(dir), err)
		}
		checked++
	}
	if checked < 20 {
		t.Fatalf("only %d recorded runs were found", checked)
	}
}

// A build stage whose containers cannot be judged is still reported, with why,
// though nothing in its image is known to be unused.
func TestRemovalReportsABuildStageThatCannotBeObserved(t *testing.T) {
	e, sim, maps := nodeEnv(t, nodeDockerfile)
	in := nodeInput(t, "web", 'a')
	in.Removal.Usage = func(apkremoval.Ref) apkremoval.Usage { return apkremoval.UsageUnavailable }
	in.Removal.Containers[0].Supports, in.Removal.Containers[0].Reason = false, "container_not_observed"
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, in))
	if it.Category != CategoryNoCandidate || it.Reason != ReasonRemovalUsageUnavailable || len(sim.calls) != 0 {
		t.Errorf("%s %s (%s), %d simulations", it.Category, it.Reason, it.Detail, len(sim.calls))
	}
}

// Every image of a build stage has to be one the removal can work on before
// any of them is read: one that was not scanned stops the stage with its own
// reason, and the records of the other are left alone.
func TestRemovalChecksEveryImageBeforeItReadsOne(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", ""), dfMapping("compose/p/api", "Dockerfile", "")}
	web, api := nodeInput(t, "web", 'a'), nodeInput(t, "api", 'b')
	reads := 0
	read := web.Removal.Read
	web.Removal.Read = func(ctx context.Context) RemovalRecords {
		reads++
		return read(ctx)
	}
	api.Removal = &RemovalImage{Reason: ReasonRemovalNotApplicable, Detail: "the image was not scanned"}
	it := onlyRemoval(t, e.removalPlan(t, sim, nil, maps, web, api))
	if it.Category != CategoryNoCandidate || it.Reason != ReasonRemovalNotApplicable || it.Detail != "the image was not scanned" {
		t.Errorf("%s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	if reads != 0 || len(sim.calls) != 0 {
		t.Errorf("%d reads and %d simulations for a stage that cannot be a candidate", reads, len(sim.calls))
	}
}

// One image under two references is one image: when the workloads of two
// build stages run it, it is not known to be built by either.
func TestRemovalCountsAnImageByWhatItIs(t *testing.T) {
	two := "FROM node:24-alpine AS base\nRUN true\n\nFROM base AS web\nUSER node\nCMD [\"node\", \"main.js\"]\n\nFROM base AS batch\nUSER node\nCMD [\"node\", \"batch.js\"]\n"
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", two)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", "web"), dfMapping("compose/p/batch", "Dockerfile", "batch")}
	// The same image content under the references app:web and app:batch.
	p := e.removalPlan(t, sim, nil, maps, nodeInput(t, "web", 'a'), nodeInput(t, "batch", 'a'))
	if len(p.RemovalItems) != 2 {
		t.Fatalf("%d items", len(p.RemovalItems))
	}
	for _, it := range p.RemovalItems {
		if it.Category != CategoryManual || it.Reason != ReasonRemovalImageShared {
			t.Errorf("%s: %s %s", it.Key, it.Category, it.Reason)
		}
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}

// What could not be confirmed about the mapping of one workload stops the
// whole build stage: the other workload's image alone does not make a
// candidate.
func TestRemovalStopsOnAMappingThatCouldNotBeConfirmed(t *testing.T) {
	e := newDFEnv()
	e.gh.put("ex/app", ".", "Dockerfile", nodeDockerfile)
	sim := &rmSim{t: t, name: "node24"}
	maps := []DockerfileMapping{dfMapping("compose/p/web", "Dockerfile", ""), dfMapping("compose/p/api", "Dockerfile", "")}
	// The Compose file the mapping of api names is not in the repository.
	composes := []ComposeMapping{{Workload: "compose/p/api", Project: "p", Service: "api", Repository: "ex/app", BaseBranch: "main", Path: "compose.yml", ComposeService: "api"}}
	pl, err := NewPlanner(Config{
		Registry: e.reg, Scanner: e.scn, Prepared: prepared, GitHub: e.gh, Dockerfiles: maps, Composes: composes,
		Removal: &RemovalConfig{ObservationDays: 7, Simulator: sim}, Now: func() time.Time { return rmNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	p := pl.Plan(context.Background(), []ImageInput{nodeInput(t, "web", 'a'), nodeInput(t, "api", 'b')})
	for _, it := range p.RemovalItems {
		if it.Category == CategoryPRCandidate {
			t.Errorf("%s is a candidate though the mapping of api could not be confirmed (%v)", it.Key, it.Workloads)
		}
	}
	if len(sim.calls) != 0 {
		t.Errorf("%d simulations", len(sim.calls))
	}
}
