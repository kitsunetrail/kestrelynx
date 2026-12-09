package runner

import (
	"context"
	"fmt"
	"strings"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/apkremoval"
	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/imagefs"
	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/remediation"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// RemovalFileReader reads files out of an image's layers
// (*imagefs.Reader does, with the cycle's budget).
type RemovalFileReader interface {
	ReadFiles(ctx context.Context, t imagefs.Target, paths []string) imagefs.FilesOutcome
}

// RemovalConfig turns on the removal of OS packages no container was seen to
// use.
type RemovalConfig struct {
	// ObservationDays is how long every container must have been observed.
	ObservationDays int
	// Keep names packages that are never removed.
	Keep []string
	// Files reads the package records of the running images.
	Files RemovalFileReader
	// Simulator has apk confirm what a removal purges.
	Simulator remediation.ApkSimulator
	// Proposals returns the pull requests of removals the records hold, which
	// every cycle checks again; nil when pull requests are not recorded.
	Proposals func() []remediation.RemovalProposal
}

// apkFamilies are the OS families whose packages apk manages.
var apkFamilies = map[string]bool{"alpine": true, "wolfi": true, "chainguard": true}

// removalPlanConfig is the planner's part of the removal settings; nil when
// the part is off or the cycle has no view of the Sensor.
func removalPlanConfig(rc *RemovalConfig, view *analyze.RuntimeView) *remediation.RemovalConfig {
	if rc == nil || view == nil {
		return nil
	}
	out := &remediation.RemovalConfig{ObservationDays: rc.ObservationDays, Keep: rc.Keep, Simulator: rc.Simulator}
	if rc.Proposals != nil {
		out.Proposals = rc.Proposals()
	}
	return out
}

// imageFiles answers about an image's file system from its layers.
type imageFiles struct{ fs *imagefs.FS }

func fileKindOf(k imagefs.PathKind) apkremoval.FileKind {
	switch k {
	case imagefs.KindFile:
		return apkremoval.FileRegular
	case imagefs.KindDir:
		return apkremoval.FileDir
	case imagefs.KindLink:
		return apkremoval.FileSymlink
	case imagefs.KindOther:
		return apkremoval.FileOther
	case imagefs.KindMissing:
		return apkremoval.FileMissing
	}
	return apkremoval.FileUnknown
}

func (f imageFiles) Kind(path string) apkremoval.FileKind {
	st, err := f.fs.Lstat(path)
	if err != nil {
		return apkremoval.FileUnknown
	}
	return fileKindOf(st.Kind)
}

func (f imageFiles) Resolve(path string) (string, []string, apkremoval.FileKind, bool) {
	res, err := f.fs.Resolve(path)
	if err != nil {
		return "", nil, apkremoval.FileUnknown, false
	}
	return res.Path, res.Links, fileKindOf(res.Kind), true
}

// readRemovalRecords reads the apk records of one scanned image.
func (rc *RemovalConfig) readRemovalRecords(ctx context.Context, scan scanner.ImageScan, target scanner.ScanTarget) remediation.RemovalRecords {
	fail := func(deferred bool, format string, args ...any) remediation.RemovalRecords {
		return remediation.RemovalRecords{Reason: remediation.ReasonRemovalDBUnreadable, Deferred: deferred, Detail: fmt.Sprintf(format, args...)}
	}
	if rc.Files == nil {
		return fail(false, "no image reader is set up")
	}
	it, ok := scanner.ImageFileTarget(scan, target)
	if !ok {
		return fail(false, "the image is known by a reference alone")
	}
	out := rc.Files.ReadFiles(ctx, it, []string{imagefs.ApkDBPath, imagefs.ApkUsrDBPath, imagefs.ApkWorldPath})
	switch out.Kind {
	case imagefs.Complete:
	case imagefs.Deferred:
		return fail(true, "the image could not be read this cycle: %s", out.Detail)
	default:
		return fail(false, "the image could not be read: %s", out.Detail)
	}
	// The database is at one of two paths, the first of which is looked at
	// first, as the Sensor does. An image that holds one at each, not the
	// same file, has no one database to read.
	file := func(p string) imagefs.FileResult {
		if f, ok := out.Files[p]; ok {
			return f
		}
		return imagefs.FileResult{Status: imagefs.FileMissing}
	}
	db, usr, world := file(imagefs.ApkDBPath), file(imagefs.ApkUsrDBPath), file(imagefs.ApkWorldPath)
	asked := imagefs.ApkDBPath
	switch {
	case db.Status == imagefs.FileMissing && usr.Status == imagefs.FileRead:
		db, asked = usr, imagefs.ApkUsrDBPath
	case db.Status == imagefs.FileRead && usr.Status == imagefs.FileMissing:
	case db.Status == imagefs.FileRead && usr.Status == imagefs.FileRead && db.Path == usr.Path:
	case db.Status == imagefs.FileRead:
		return fail(false, "the image holds a package database at %s and something else at %s", imagefs.ApkDBPath, imagefs.ApkUsrDBPath)
	}
	if db.Status != imagefs.FileRead || world.Status != imagefs.FileRead || out.FS == nil {
		rec := fail(false, "the package records of the image could not be read (%s: %s, %s: %s)", imagefs.ApkDBPath, db.Status, imagefs.ApkWorldPath, world.Status)
		// A database that was read is handed on though the rest was not:
		// what it alone shows against a removal can still be found.
		if db.Status == imagefs.FileRead {
			rec.Installed, rec.InstalledPath, rec.InstalledAsked = db.Content, db.Path, asked
		}
		if world.Status == imagefs.FileRead {
			rec.World, rec.WorldPath, rec.WorldRead = world.Content, world.Path, true
		}
		return rec
	}
	return remediation.RemovalRecords{
		Installed: db.Content, World: world.Content, InstalledPath: db.Path, WorldPath: world.Path, InstalledAsked: asked, WorldRead: true, Files: imageFiles{out.FS},
	}
}

// attachRemoval gives every planner input whose workloads are mapped to a
// Dockerfile what the removal part needs of its image: what its containers
// were seen to use, how they start, and a way to read its package records.
// An image the part cannot work on carries the reason instead. scans and
// targets are the cycle's, in the order of each other; an input is matched to
// its scan by the image it names.
func (r Runner) attachRemoval(inputs []remediation.ImageInput, containers []inventory.Container, view *analyze.RuntimeView) {
	pc := r.Plan
	if pc == nil || pc.Removal == nil || view == nil {
		return
	}
	rc := pc.Removal
	mapped := map[string]bool{}
	for _, m := range pc.Dockerfiles {
		mapped[m.Workload] = true
	}
	for _, m := range pc.Composes {
		mapped[m.Workload] = true
	}
	now := r.now()
	type observation struct {
		obs        analyze.OSObservation
		containers []remediation.RemovalContainer
	}
	observed := map[inventory.EntityKey]observation{}
	for i := range inputs {
		in := &inputs[i]
		relevant := false
		for _, s := range in.Services {
			relevant = relevant || mapped[s.WorkloadKey()]
		}
		if !relevant {
			continue
		}
		scan, target := in.Scan, in.Target
		rm := &remediation.RemovalImage{User: scan.ConfigUser, Shell: scan.ConfigShell, Volumes: scan.ConfigVolumes}
		in.Removal = rm
		switch {
		case scan.Err != nil:
			rm.Reason, rm.Detail = remediation.ReasonRemovalNotApplicable, "the image was not scanned"
		case !apkFamilies[strings.ToLower(scan.OSFamily)]:
			rm.Reason, rm.Detail = remediation.ReasonRemovalNotApplicable, "the packages of the image are not managed by apk"
		case !scan.Pinned:
			rm.Reason, rm.Detail = remediation.ReasonRemovalNotApplicable, "the image is known by a reference alone"
		case scan.ConfigOversize:
			rm.Reason, rm.Detail = remediation.ReasonRemovalConfigIncomplete, "the configuration of the image is larger than is read"
		}
		// What the containers were seen to use is handed on whether or not the
		// image can be worked on: a use that was observed counts against a
		// pull request of a removal whatever else is wrong with the image.
		if !scan.Subject.Key.Digest.Valid() {
			continue
		}
		// Every container of the image counts, under whatever reference it
		// runs: one started from another tag of the same image uses the same
		// packages.
		var own []inventory.Container
		for _, c := range containers {
			if key, ok := inventory.EntityKeyOf(c.Image); ok && key == scan.Subject.Key {
				own = append(own, c)
			}
		}
		// One image under several references is observed once, and what was
		// observed is held once: every reference shares it.
		seen, done := observed[scan.Subject.Key]
		if !done {
			kubeOf := map[string]*inventory.KubeContainer{}
			for _, c := range own {
				if c.Kube != nil {
					kubeOf[c.Name] = c.Kube
				}
			}
			seen.obs = analyze.ObserveOS(scan.Subject, own, *view, now)
			for _, c := range seen.obs.Containers {
				oc := remediation.RemovalContainer{
					ID: c.ID, Name: c.Name, Excluded: c.Excluded, Supports: c.Supports, Reason: string(c.Reason), SinceStart: c.SinceStart,
					ObservedSince: c.ObservedSince, GenerationSince: c.GenerationSince,
					StartedAt: c.StartedAt, InitPID: c.InitPID, InitStarttime: c.InitStarttime,
				}
				// What a Pod starts a container with is the image's own
				// settings with the Pod's put over them.
				start := c.Start
				if kc, isKube := kubeOf[c.Name]; isKube {
					start = kubeStartSettings(scan, kc.Start)
				}
				oc.Entrypoint, oc.Cmd, oc.Healthcheck, oc.WorkingDir, oc.Env = start.Entrypoint, start.Cmd, start.Healthcheck, start.WorkingDir, start.Env
				oc.EnvUnknown, oc.EnvOpen, oc.Execs, oc.StartOversize = start.EnvUnknown, start.EnvOpen, start.Execs, start.Oversize
				for _, p := range c.InUse {
					oc.InUse = append(oc.InUse, apkremoval.Ref{Name: p.Name, Version: p.Version})
				}
				seen.containers = append(seen.containers, oc)
			}
			observed[scan.Subject.Key] = seen
		}
		obs := seen.obs
		rm.Containers = seen.containers
		// The package records of an image that was scanned can be asked for
		// whatever its configuration and whatever the scan took its system
		// for: a pull request of a removal is checked against them. An image
		// that holds none simply gives none.
		if scan.Err == nil && scan.Pinned {
			var read *remediation.RemovalRecords
			rm.Read = func(ctx context.Context) remediation.RemovalRecords {
				if read == nil {
					rec := rc.readRemovalRecords(ctx, scan, target)
					read = &rec
				}
				return *read
			}
		}
		if rm.Reason != "" {
			continue
		}
		rm.Usage = func(ref apkremoval.Ref) apkremoval.Usage {
			switch obs.Usage(ref.Name, ref.Version) {
			case evidence.UsageInUse:
				return apkremoval.UsageInUse
			case evidence.UsageNotObserved:
				return apkremoval.UsageNotObserved
			}
			return apkremoval.UsageUnavailable
		}
	}
}

// kubeStartSettings are the settings a Kubernetes container starts with: the
// image's own, with what the Pod spec sets put over them the way the kubelet
// does. A command replaces the image's entrypoint and, unless arguments are
// given too, leaves no arguments; arguments alone replace the image's.
//
// What cannot be told is left out rather than guessed. A variable whose value
// comes from elsewhere (a Secret, a ConfigMap, a field of the Pod) or refers
// to another variable is not set here and is named as unknown, so anything
// that needs it is not followed; with variables taken from a whole ConfigMap
// or Secret, any variable the spec does not set itself may have another value
// than the image gives it, and only the spec's own are kept. A command, an
// argument or the command of a probe or hook that refers to a variable in the
// form the kubelet expands leaves the whole of the settings unknown.
func kubeStartSettings(scan scanner.ImageScan, ks inventory.KubeStart) docker.StartSettings {
	unknown := docker.StartSettings{Oversize: true}
	if ks.Oversize || scan.ConfigStartOversize || scan.ConfigEnvTruncated {
		return unknown
	}
	out := docker.StartSettings{Entrypoint: scan.ConfigEntrypoint, Cmd: scan.ConfigCmd, WorkingDir: scan.ConfigWorkingDir, Execs: ks.Execs, EnvOpen: ks.EnvFrom}
	if len(ks.Command) > 0 {
		out.Entrypoint, out.Cmd = ks.Command, nil
	}
	if len(ks.Args) > 0 {
		out.Cmd = ks.Args
	}
	// The kubelet replaces $(NAME) in a command, in arguments and in the
	// command of an exec probe with the value of the Pod's variable.
	for _, words := range append([][]string{ks.Command, ks.Args}, ks.Execs...) {
		for _, w := range words {
			if strings.Contains(w, "$(") {
				return unknown
			}
		}
	}
	if ks.WorkingDir != "" {
		out.WorkingDir = ks.WorkingDir
	}
	var names []string
	values := map[string]string{}
	set := func(name, value string) {
		if _, had := values[name]; !had {
			names = append(names, name)
		}
		values[name] = value
	}
	if !ks.EnvFrom {
		for _, e := range scan.ConfigEnv {
			if name, value, ok := strings.Cut(e, "="); ok {
				set(name, value)
			}
		}
	}
	unknownNames := map[string]bool{}
	for _, e := range ks.Env {
		if e.Indirect || strings.Contains(e.Value, "$(") {
			delete(values, e.Name)
			unknownNames[e.Name] = true
			continue
		}
		delete(unknownNames, e.Name)
		set(e.Name, e.Value)
	}
	for _, e := range ks.Env {
		if unknownNames[e.Name] {
			out.EnvUnknown = append(out.EnvUnknown, e.Name)
			delete(unknownNames, e.Name)
		}
	}
	for _, name := range names {
		if value, ok := values[name]; ok {
			out.Env = append(out.Env, name+"="+value)
			delete(values, name)
		}
	}
	return out
}
