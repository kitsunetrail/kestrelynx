package main

import (
	"log/slog"
	"path/filepath"

	"github.com/kitsunetrail/kestrelynx/internal/config"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/internal/releasecheck"
	"github.com/kitsunetrail/kestrelynx/internal/runner"
)

// release is what scripts/describe-release.sh printed for the commit the
// program was built from, set at build time with
// -ldflags "-X main.release=...": the release
// tag alone ("v0.3.0") or followed by the distance from it
// ("v0.3.0-5-g9423492"). A build that leaves it unset names no release.
var release = ""

// buildReleaseCheck returns the lookup of the newest release of KestreLynx,
// or nil when release_check.enabled is false or the build names no release
// to compare with. What the project publishes about its newest release is
// public and is read without credentials, also when the configuration has a
// login for its host. The answer is kept in a directory next to the diff
// state, like the advisory data.
func buildReleaseCheck(cfg config.Config, log *slog.Logger) runner.ReleaseChecker {
	if !cfg.ReleaseCheck.Enabled {
		return nil
	}
	c, ok := releasecheck.New(registry.New(registry.Options{}), release, version,
		filepath.Join(filepath.Dir(cfg.State.Path), "release-check"), log)
	if !ok {
		log.Info("release check: this build names no release, so newer releases are not looked up")
		return nil
	}
	return c
}
