package runner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/imagefs"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// fakeRemovalFiles answers every read with out and counts the reads.
type fakeRemovalFiles struct {
	out   imagefs.FilesOutcome
	calls int
	paths []string
}

func (f *fakeRemovalFiles) ReadFiles(_ context.Context, _ imagefs.Target, paths []string) imagefs.FilesOutcome {
	f.calls++
	f.paths = paths
	return f.out
}

func apkFilesComplete() imagefs.FilesOutcome {
	return imagefs.FilesOutcome{
		Kind: imagefs.Complete,
		FS:   &imagefs.FS{},
		Files: map[string]imagefs.FileResult{
			imagefs.ApkDBPath:    {Status: imagefs.FileRead, Content: []byte("P:busybox\n"), Path: "lib/apk/db/installed"},
			imagefs.ApkWorldPath: {Status: imagefs.FileRead, Content: []byte("busybox\n"), Path: "etc/apk/world"},
		},
	}
}

const removalWorkload = "compose/shop/web"

func removalScan() scanner.ImageScan {
	key := mustConfigKey("sha256:" + hex64('a'))
	return scanner.ImageScan{
		Image: "app:1", Subject: inventory.ImageSubject{Ref: "app:1", Key: key, Resolved: true},
		ScannedKey: key, Pinned: true, Source: scanner.SourceLocal, Platform: linuxAmd64, OSFamily: "alpine",
		DiffIDs:    []string{"sha256:" + hex64('1')},
		ConfigUser: "app", ConfigShell: []string{"/bin/ash", "-c"}, ConfigVolumes: []string{"/data"},
	}
}

func removalInput(scan scanner.ImageScan) remediation.ImageInput {
	return remediation.ImageInput{
		Scan:     scan,
		Target:   scanner.ScanTarget{Subject: scan.Subject, Source: scan.Source},
		Services: []remediation.ServiceRef{{Project: "shop", Service: "web"}},
	}
}

func removalRunner(files RemovalFileReader) Runner {
	return Runner{
		Now: clock,
		Plan: &PlanConfig{
			Dockerfiles: []remediation.DockerfileMapping{{Workload: removalWorkload}},
			Removal:     &RemovalConfig{ObservationDays: 7, Files: files},
		},
	}
}

func removalContainer(id, name, ref, content string) inventory.Container {
	cfg, ok := inventory.ParseDigest(inventory.DigestConfig, "sha256:"+content)
	if !ok {
		panic("test fixture: invalid digest")
	}
	return inventory.Container{ID: id, Name: name, Image: inventory.RunningImage{Ref: ref, Config: cfg}}
}

// removalView is a view of the Sensor in which the container id runs the
// image of scan and its record names openssl as used.
func removalView(scan scanner.ImageScan, id string) *analyze.RuntimeView {
	boot := clock().Add(-24 * time.Hour)
	gen := evidence.Generation{
		Container:      evidence.ContainerRef{Runtime: "docker", ID: id},
		Init:           evidence.InitProcess{PID: 77, Starttime: 100},
		State:          evidence.StateObserving,
		StartedAt:      clock().Add(-8 * 24 * time.Hour),
		LastVerifiedAt: clock(),
		PackageDB:      evidence.PackageDBInfo{Kind: evidence.DBKindApk, Status: evidence.DBStatusOK},
		EventsCoverage: evidence.CoverageSinceStart,
		OSPackages: []evidence.OSPackageEvidence{{Name: "openssl", Version: "3.0.7-r0",
			Kinds: map[evidence.EvidenceKind]evidence.KindObservation{evidence.KindExe: {FirstSeen: clock(), LastSeen: clock(), Samples: 1}}}},
	}
	sensor := evidence.SensorInfo{IntervalSeconds: 30, HeartbeatAt: clock(), Status: evidence.SensorOK}
	return &analyze.RuntimeView{
		Info:     analyze.RuntimeInfo{Sensor: sensor},
		Snapshot: evidence.Snapshot{Schema: evidence.Schema, Sensor: sensor, Generations: []evidence.Generation{gen}},
		Inspect: analyze.GenerationInspect{
			BootTime: boot,
			ByContainer: map[string]docker.InspectResult{id: {
				Pid: 77, StartedAt: boot.Add(time.Second), Image: scan.Subject.Key.Digest,
				Start: docker.StartSettings{Entrypoint: []string{"/app"}, WorkingDir: "/srv"},
			}},
		},
	}
}

func TestAttachRemoval_InputWithoutAMappedWorkloadGetsNothing(t *testing.T) {
	scan := removalScan()
	in := removalInput(scan)
	in.Services = []remediation.ServiceRef{{Project: "shop", Service: "db"}}
	inputs := []remediation.ImageInput{in}
	removalRunner(&fakeRemovalFiles{}).attachRemoval(inputs, nil, &analyze.RuntimeView{})
	if inputs[0].Removal != nil {
		t.Errorf("Removal = %+v, want nil for a workload no Dockerfile is mapped for", inputs[0].Removal)
	}
}

func TestAttachRemoval_ComposeMappingsCountToo(t *testing.T) {
	r := removalRunner(&fakeRemovalFiles{})
	r.Plan.Dockerfiles = nil
	r.Plan.Composes = []remediation.ComposeMapping{{Workload: removalWorkload}}
	inputs := []remediation.ImageInput{removalInput(removalScan())}
	r.attachRemoval(inputs, nil, &analyze.RuntimeView{})
	if inputs[0].Removal == nil {
		t.Error("Removal = nil for a workload with a Compose mapping")
	}
}

func TestAttachRemoval_NothingToDoWithoutTheSettingsOrAView(t *testing.T) {
	for name, r := range map[string]Runner{
		"no plan":    {Now: clock},
		"no removal": {Now: clock, Plan: &PlanConfig{Dockerfiles: []remediation.DockerfileMapping{{Workload: removalWorkload}}}},
	} {
		t.Run(name, func(t *testing.T) {
			inputs := []remediation.ImageInput{removalInput(removalScan())}
			r.attachRemoval(inputs, nil, &analyze.RuntimeView{})
			if inputs[0].Removal != nil {
				t.Errorf("Removal = %+v, want nil", inputs[0].Removal)
			}
		})
	}
	t.Run("no view", func(t *testing.T) {
		inputs := []remediation.ImageInput{removalInput(removalScan())}
		removalRunner(&fakeRemovalFiles{}).attachRemoval(inputs, nil, nil)
		if inputs[0].Removal != nil {
			t.Errorf("Removal = %+v, want nil", inputs[0].Removal)
		}
	})
}

func TestAttachRemoval_ImagesThePartCannotWorkOnCarryTheReason(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*scanner.ImageScan)
		want   remediation.Reason
	}{
		{"scan failed", func(s *scanner.ImageScan) { s.Err = errors.New("boom") }, remediation.ReasonRemovalNotApplicable},
		{"not apk", func(s *scanner.ImageScan) { s.OSFamily = "debian" }, remediation.ReasonRemovalNotApplicable},
		{"not pinned", func(s *scanner.ImageScan) { s.Pinned = false }, remediation.ReasonRemovalNotApplicable},
		{"configuration too large", func(s *scanner.ImageScan) { s.ConfigOversize = true }, remediation.ReasonRemovalConfigIncomplete},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scan := removalScan()
			tc.mutate(&scan)
			files := &fakeRemovalFiles{out: apkFilesComplete()}
			inputs := []remediation.ImageInput{removalInput(scan)}
			removalRunner(files).attachRemoval(inputs, []inventory.Container{removalContainer(hex64('c'), "web-1", "app:1", hex64('a'))}, removalView(scan, hex64('c')))
			rm := inputs[0].Removal
			if rm == nil || rm.Reason != tc.want || rm.Detail == "" {
				t.Fatalf("Removal = %+v, want reason %s with a detail", rm, tc.want)
			}
			// Nothing is judged from such an image. Its records can be asked
			// for when it was scanned and is known by what it is, whatever
			// its configuration and whatever the scan took its system for.
			if rm.Usage != nil || (rm.Read != nil) != (scan.Err == nil && scan.Pinned) {
				t.Errorf("Removal = %+v, want nothing to judge, and a reader for an image that was scanned and is pinned", rm)
			}
			// What its containers were seen to use is still handed on: it
			// counts against a pull request whatever is wrong with the image.
			if len(rm.Containers) != 1 || len(rm.Containers[0].InUse) != 1 {
				t.Errorf("Containers = %+v, want the container with what it uses", rm.Containers)
			}
			if files.calls != 0 {
				t.Errorf("the image was read %d times", files.calls)
			}
		})
	}
}

func TestAttachRemoval_AlpineImageGetsItsConfigurationContainersAndUsage(t *testing.T) {
	scan := removalScan()
	idA, idB, idC := hex64('c'), hex64('d'), hex64('e')
	containers := []inventory.Container{
		removalContainer(idA, "web-1", "app:1", hex64('a')),
		removalContainer(idB, "web-old", "app:1", hex64('b')),   // same reference, another image
		removalContainer(idC, "other-1", "other:1", hex64('a')), // same image, another reference
	}
	files := &fakeRemovalFiles{out: apkFilesComplete()}
	inputs := []remediation.ImageInput{removalInput(scan)}
	removalRunner(files).attachRemoval(inputs, containers, removalView(scan, idA))
	rm := inputs[0].Removal
	if rm == nil || rm.Reason != "" {
		t.Fatalf("Removal = %+v, want a usable one", rm)
	}
	if rm.User != "app" || len(rm.Shell) != 2 || rm.Shell[0] != "/bin/ash" || len(rm.Volumes) != 1 || rm.Volumes[0] != "/data" {
		t.Errorf("configuration = %q %v %v", rm.User, rm.Shell, rm.Volumes)
	}
	// Every container of the image counts, also one that runs it under
	// another reference; one of another image under the same reference does
	// not.
	if len(rm.Containers) != 2 || rm.Containers[0].Name != "web-1" || rm.Containers[1].Name != "other-1" {
		t.Fatalf("Containers = %+v, want web-1 and other-1 (the same image)", rm.Containers)
	}
	if o := rm.Containers[1]; o.Supports || o.Reason == "" {
		t.Errorf("the container the Sensor holds no record of = %+v, want one that cannot be judged", o)
	}
	c := rm.Containers[0]
	if !c.Supports || !c.SinceStart || c.Excluded || c.Reason != "" || c.WorkingDir != "/srv" || len(c.Entrypoint) != 1 || c.Entrypoint[0] != "/app" {
		t.Errorf("container = %+v", c)
	}
	if len(c.InUse) != 1 || c.InUse[0] != (apkremoval.Ref{Name: "openssl", Version: "3.0.7-r0"}) {
		t.Errorf("InUse = %v", c.InUse)
	}
	if got := rm.Usage(apkremoval.Ref{Name: "openssl", Version: "3.0.7-r0"}); got != apkremoval.UsageInUse {
		t.Errorf("Usage(openssl) = %v, want in use", got)
	}
	// The other container of the image cannot be judged, so a package no
	// record names as used is not known to be unused.
	if got := rm.Usage(apkremoval.Ref{Name: "curl", Version: "8.0-r0"}); got != apkremoval.UsageUnavailable {
		t.Errorf("Usage(curl) = %v, want unavailable", got)
	}
	// With the image's one container judged, it is not observed.
	alone := []remediation.ImageInput{removalInput(scan)}
	removalRunner(files).attachRemoval(alone, containers[:1], removalView(scan, idA))
	if got := alone[0].Removal.Usage(apkremoval.Ref{Name: "curl", Version: "8.0-r0"}); got != apkremoval.UsageNotObserved {
		t.Errorf("Usage(curl) with one container = %v, want not observed", got)
	}
}

func TestAttachRemoval_UsageIsUnavailableWhenAContainerCannotBeJudged(t *testing.T) {
	scan := removalScan()
	// The Sensor holds nothing for the container.
	view := removalView(scan, hex64('f'))
	inputs := []remediation.ImageInput{removalInput(scan)}
	removalRunner(&fakeRemovalFiles{}).attachRemoval(inputs, []inventory.Container{removalContainer(hex64('c'), "web-1", "app:1", hex64('a'))}, view)
	rm := inputs[0].Removal
	if rm == nil || len(rm.Containers) != 1 || rm.Containers[0].Supports || rm.Containers[0].Reason == "" {
		t.Fatalf("Removal = %+v, want one container that does not support not-observed, with a reason", rm)
	}
	if got := rm.Usage(apkremoval.Ref{Name: "curl", Version: "8.0-r0"}); got != apkremoval.UsageUnavailable {
		t.Errorf("Usage = %v, want unavailable", got)
	}
}

func TestAttachRemoval_ReadReadsTheImageOnce(t *testing.T) {
	scan := removalScan()
	files := &fakeRemovalFiles{out: apkFilesComplete()}
	inputs := []remediation.ImageInput{removalInput(scan)}
	removalRunner(files).attachRemoval(inputs, nil, removalView(scan, hex64('c')))
	rm := inputs[0].Removal
	if rm == nil || rm.Read == nil {
		t.Fatalf("Removal = %+v, want a reader", rm)
	}
	if files.calls != 0 {
		t.Fatalf("the image was read before anyone asked (%d)", files.calls)
	}
	first := rm.Read(context.Background())
	second := rm.Read(context.Background())
	if files.calls != 1 {
		t.Errorf("the image was read %d times, want once", files.calls)
	}
	if first.Reason != "" || string(first.Installed) != "P:busybox\n" || string(first.World) != "busybox\n" || first.Files == nil {
		t.Errorf("records = %+v", first)
	}
	if string(second.Installed) != string(first.Installed) || second.InstalledPath != first.InstalledPath {
		t.Errorf("a second call gave other records: %+v", second)
	}
	if len(files.paths) != 3 || files.paths[0] != imagefs.ApkDBPath || files.paths[1] != imagefs.ApkUsrDBPath || files.paths[2] != imagefs.ApkWorldPath {
		t.Errorf("paths = %v, want the two places of the installed database and the world file", files.paths)
	}
}

func TestReadRemovalRecords_FailuresAreUnreadableRecords(t *testing.T) {
	scan := removalScan()
	target := scanner.ScanTarget{Subject: scan.Subject, Source: scan.Source}

	withFiles := func(mut func(*imagefs.FilesOutcome)) *fakeRemovalFiles {
		out := apkFilesComplete()
		mut(&out)
		return &fakeRemovalFiles{out: out}
	}
	tests := []struct {
		name     string
		files    RemovalFileReader
		scan     scanner.ImageScan
		deferred bool
	}{
		{"deferred", withFiles(func(o *imagefs.FilesOutcome) { o.Kind, o.Detail = imagefs.Deferred, "budget" }), scan, true},
		{"permanent", withFiles(func(o *imagefs.FilesOutcome) { o.Kind, o.Detail = imagefs.Permanent, "gone" }), scan, false},
		{"database missing", withFiles(func(o *imagefs.FilesOutcome) {
			o.Files[imagefs.ApkDBPath] = imagefs.FileResult{Status: imagefs.FileMissing}
		}), scan, false},
		{"world file unreadable", withFiles(func(o *imagefs.FilesOutcome) {
			o.Files[imagefs.ApkWorldPath] = imagefs.FileResult{Status: imagefs.FileUnreadable}
		}), scan, false},
		{"database too big", withFiles(func(o *imagefs.FilesOutcome) {
			o.Files[imagefs.ApkDBPath] = imagefs.FileResult{Status: imagefs.FileTooBig}
		}), scan, false},
		{"no file system", withFiles(func(o *imagefs.FilesOutcome) { o.FS = nil }), scan, false},
		{"no reader", nil, scan, false},
		{"image known by a reference alone", &fakeRemovalFiles{out: apkFilesComplete()}, func() scanner.ImageScan { s := scan; s.Pinned = false; return s }(), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := &RemovalConfig{Files: tc.files}
			got := rc.readRemovalRecords(context.Background(), tc.scan, target)
			if got.Reason != remediation.ReasonRemovalDBUnreadable || got.Detail == "" {
				t.Fatalf("records = %+v, want removal_db_unreadable with a detail", got)
			}
			if got.Deferred != tc.deferred {
				t.Errorf("Deferred = %v, want %v", got.Deferred, tc.deferred)
			}
			// Nothing is handed on to work a removal out from: no file
			// system. A record that was read is, whatever became of the
			// other, and says that it was read.
			dbRead := tc.name == "world file unreadable" || tc.name == "no file system"
			worldRead := tc.name == "database missing" || tc.name == "database too big" || tc.name == "no file system"
			if got.Files != nil || (got.InstalledAsked != "") != dbRead || got.WorldRead != worldRead ||
				(got.Installed != nil) != dbRead || (got.World != nil) != worldRead {
				t.Errorf("records = %+v, want only the records that were read (database %v, world %v)", got, dbRead, worldRead)
			}
		})
	}
}

func TestRemovalPlanConfig(t *testing.T) {
	if got := removalPlanConfig(nil, &analyze.RuntimeView{}); got != nil {
		t.Errorf("without settings = %+v, want nil", got)
	}
	rc := &RemovalConfig{ObservationDays: 9, Keep: []string{"busybox"}}
	if got := removalPlanConfig(rc, nil); got != nil {
		t.Errorf("without a view = %+v, want nil", got)
	}
	got := removalPlanConfig(rc, &analyze.RuntimeView{})
	if got == nil || got.ObservationDays != 9 || len(got.Keep) != 1 || got.Keep[0] != "busybox" {
		t.Errorf("config = %+v", got)
	}
}

// The package database is at one of two paths. One that is only under usr is
// read from there; an image that holds one at each, not the same file, has no
// one database, and one whose first path cannot be read with certainty is not
// read from the other.
func TestReadRemovalRecords_TheDatabaseUnderUsr(t *testing.T) {
	scan := removalScan()
	target := scanner.ScanTarget{Subject: scan.Subject, Source: scan.Source}
	usr := imagefs.FileResult{Status: imagefs.FileRead, Content: []byte("P:usr\n"), Path: "usr/lib/apk/db/installed"}
	lib := imagefs.FileResult{Status: imagefs.FileRead, Content: []byte("P:lib\n"), Path: "lib/apk/db/installed"}
	world := imagefs.FileResult{Status: imagefs.FileRead, Content: []byte("usr\n"), Path: "etc/apk/world"}
	read := func(files map[string]imagefs.FileResult) remediation.RemovalRecords {
		rc := &RemovalConfig{Files: &fakeRemovalFiles{out: imagefs.FilesOutcome{Kind: imagefs.Complete, FS: &imagefs.FS{}, Files: files}}}
		return rc.readRemovalRecords(context.Background(), scan, target)
	}
	got := read(map[string]imagefs.FileResult{
		imagefs.ApkDBPath: {Status: imagefs.FileMissing}, imagefs.ApkUsrDBPath: usr, imagefs.ApkWorldPath: world})
	if got.Reason != "" || string(got.Installed) != "P:usr\n" || got.InstalledPath != "usr/lib/apk/db/installed" {
		t.Errorf("only under usr: %+v", got)
	}
	// Both paths arrive at one file: /lib is a link to usr/lib.
	same := lib
	same.Content, same.Path = usr.Content, usr.Path
	got = read(map[string]imagefs.FileResult{imagefs.ApkDBPath: same, imagefs.ApkUsrDBPath: usr, imagefs.ApkWorldPath: world})
	if got.Reason != "" || got.InstalledPath != "usr/lib/apk/db/installed" {
		t.Errorf("one file under two names: %+v", got)
	}
	got = read(map[string]imagefs.FileResult{imagefs.ApkDBPath: lib, imagefs.ApkUsrDBPath: usr, imagefs.ApkWorldPath: world})
	if got.Reason != remediation.ReasonRemovalDBUnreadable {
		t.Errorf("two databases: %+v", got)
	}
	got = read(map[string]imagefs.FileResult{
		imagefs.ApkDBPath: {Status: imagefs.FileUnreadable}, imagefs.ApkUsrDBPath: usr, imagefs.ApkWorldPath: world})
	if got.Reason != remediation.ReasonRemovalDBUnreadable {
		t.Errorf("a first path that cannot be read: %+v", got)
	}
}
