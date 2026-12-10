package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
)

// sensorStartTimeout bounds the one try to bring the Sensor container up at
// startup: it covers the inspects, the create and the start.
const sensorStartTimeout = 2 * time.Minute

// mountCovers reports whether dir is a mount point, or below one other than
// the root, in the given /proc/self/mountinfo text: a line whose fifth field,
// the mount point, is dir or a parent of it. A volume or bind mount of dir or
// of a directory above it is what a Sensor started by hand writes through.
func mountCovers(mountinfo, dir string) bool {
	dir = filepath.Clean(dir)
	for _, line := range strings.Split(mountinfo, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		mp := filepath.Clean(unescapeMountinfo(f[4]))
		if mp == "/" {
			continue
		}
		if dir == mp || strings.HasPrefix(dir, mp+"/") {
			return true
		}
	}
	return false
}

// unescapeMountinfo undoes the octal escapes (\040 for a space) the kernel
// writes into the paths of mountinfo.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// evidenceDirMounted reports whether dir is on a mount of this container
// other than the root.
// It is false with an error when the mount table cannot be read.
func evidenceDirMounted(dir string) (bool, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	return mountCovers(string(data), dir), nil
}

// configureDockerRuntime wires the runtime evidence of a Docker host. When
// runtime.evidence_dir is on a mount of this container, a Sensor started by hand
// writes to it and the file is read from there. Otherwise this process keeps
// the Sensor container itself and reads the evidence out of it.
func configureDockerRuntime(evidenceDir, socket string, log *slog.Logger, r *runner.Runner) {
	mounted, err := evidenceDirMounted(evidenceDir)
	if err != nil {
		log.Warn("runtime: the mounts of this container cannot be read; the evidence is read from runtime.evidence_dir", "err", err)
		mounted = true
	}
	if mounted {
		log.Info("runtime: reading the evidence of a Sensor started by hand", "evidence_dir", evidenceDir)
		r.Evidence = evidence.NewFileProvider(evidenceDir)
		return
	}
	sensor := docker.NewSensor(socket, log)
	ensure := func(ctx context.Context) error {
		_, err := sensor.Ensure(ctx)
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), sensorStartTimeout)
	switch state, err := sensor.Ensure(ctx); {
	case err != nil:
		log.Error("runtime: the Sensor container cannot be started; runtime usage will show as not reported", "err", err)
	case state == docker.SensorExternal:
		log.Info("runtime: a Sensor container that this process did not make is running; it is left as it is and its evidence is read")
	default:
		log.Info("runtime: this process keeps the Sensor container")
	}
	cancel()
	r.BeforeCycle = append(r.BeforeCycle, func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, sensorStartTimeout)
		defer cancel()
		if err := ensure(ctx); err != nil {
			log.Warn("runtime: the Sensor container cannot be kept running", "err", err)
		}
	})
	provider := evidence.NewSourceProvider(sensor.Evidence)
	provider.Identity = sensor.Identity
	r.Evidence = provider
}

// removeManagedSensor takes down the Sensor container this process made in an
// earlier run, now that runtime.enabled is off. The evidence volume stays.
func removeManagedSensor(socket string, log *slog.Logger) {
	if _, err := os.ReadFile("/proc/self/mountinfo"); err != nil {
		// The same rule as with runtime.enabled on: a process that cannot
		// tell how it was set up neither makes nor removes a container.
		log.Warn("runtime: the mounts of this container cannot be read; a Sensor container is not looked for", "err", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), sensorStartTimeout)
	defer cancel()
	removed, err := docker.NewSensor(socket, log).Remove(ctx)
	if err != nil {
		log.Warn("runtime: the Sensor container made by this process cannot be removed", "err", err)
		return
	}
	if removed {
		log.Info("runtime is disabled; the Sensor container made by this process is removed")
	}
}
