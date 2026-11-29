// Package releasecheck looks up the newest release of KestreLynx and says
// whether the running build is older.
//
// The newest release is the image the tag latest names in the repository the
// project publishes its image in. Its version and commit are read from the
// annotations of the image index, so the lookup fetches the index once and
// nothing of the image itself. Nothing about the installation is sent.
package releasecheck

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

const (
	// Repository is where the project publishes its image.
	Repository = "ghcr.io/kitsunetrail/kestrelynx"
	// Tag names the newest release: it moves only when a release is published.
	Tag = "latest"

	versionAnnotation  = "org.opencontainers.image.version"
	revisionAnnotation = "org.opencontainers.image.revision"

	releasePage = "https://github.com/kitsunetrail/kestrelynx/releases/tag/v"

	defaultTimeout = 20 * time.Second
)

// Registry reads the annotations of what a tag names (implemented by
// registry.Client).
type Registry interface {
	Annotations(ctx context.Context, repo, tag string) (registry.Annotated, error)
}

// Checker compares the running build with the newest release.
type Checker struct {
	reg      Registry
	running  string  // as shown: "0.3.0" or "0.3.0-5-g9423492"
	base     version // the release the build was made from
	revision string  // the commit the build was made from; "" when unknown
	timeout  time.Duration
	log      *slog.Logger
}

// New returns the checker of a build. build is what
// scripts/describe-release.sh printed for the commit the build was made from,
// the release tag alone ("v0.3.0") or followed by the distance from it
// ("v0.3.0-5-g9423492"); revision is that commit. ok is false when build names no release, as in a build made
// outside the project's publishing workflow: such a build cannot be placed
// before or after a release, and nothing is looked up for it.
func New(reg Registry, build, revision string, log *slog.Logger) (c *Checker, ok bool) {
	base, running, ok := parseBuild(build)
	if !ok || reg == nil {
		return nil, false
	}
	if log == nil {
		log = slog.Default()
	}
	return &Checker{reg: reg, running: running, base: base, revision: revision, timeout: defaultTimeout, log: log}, true
}

// Check looks up the newest release once. It returns the release when it is
// newer than the running build and nil otherwise. A lookup that fails, or a
// newest release that does not state its version, is logged and is nil too:
// the scan and its notification go on without it.
func (c *Checker) Check(ctx context.Context) *analyze.NewRelease {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	a, err := c.reg.Annotations(ctx, Repository, Tag)
	if err != nil {
		c.log.Warn("the newest release could not be looked up; the notification says nothing about a newer release", "err", err)
		return nil
	}
	latest, ok := parseRelease(a.Annotations[versionAnnotation])
	if !ok {
		c.log.Info("the newest release does not state its version; the running build is not compared with it")
		return nil
	}
	// The build of the commit a release was made from is that release,
	// although it was built before the release tag existed and so names the
	// release before it.
	if rev := a.Annotations[revisionAnnotation]; c.revision != "" && rev == c.revision {
		return nil
	}
	if !c.base.less(latest) {
		return nil
	}
	c.log.Info("a newer release is published", "running", c.running, "latest", latest.String())
	return &analyze.NewRelease{Running: c.running, Latest: latest.String(), URL: releasePage + latest.String()}
}

// version is a release number.
type version struct{ major, minor, patch int }

func (v version) String() string {
	return strconv.Itoa(v.major) + "." + strconv.Itoa(v.minor) + "." + strconv.Itoa(v.patch)
}

func (v version) less(o version) bool {
	if v.major != o.major {
		return v.major < o.major
	}
	if v.minor != o.minor {
		return v.minor < o.minor
	}
	return v.patch < o.patch
}

// Each number is at most six digits, so a value read from outside cannot
// overflow and the text made from it stays short. scripts/describe-release.sh
// counts the same tags as releases.
const num = `(0|[1-9][0-9]{0,5})`

var (
	releaseRE = regexp.MustCompile(`^v?` + num + `\.` + num + `\.` + num + `$`)
	buildRE   = regexp.MustCompile(`^v?` + num + `\.` + num + `\.` + num + `(-(0|[1-9][0-9]{0,5})-g[0-9a-f]{4,40})?$`)
)

// parseRelease reads a release number: three numbers, with or without a
// leading v. A pre-release or anything else is not a release.
func parseRelease(s string) (version, bool) {
	m := releaseRE.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	return numbers(m), true
}

// parseBuild reads what `git describe` says of a build. running is the text
// shown for it: the input without the leading v.
func parseBuild(s string) (base version, running string, ok bool) {
	m := buildRE.FindStringSubmatch(s)
	if m == nil {
		return version{}, "", false
	}
	base = numbers(m)
	return base, base.String() + m[4], true
}

func numbers(m []string) version {
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return version{a, b, c}
}
