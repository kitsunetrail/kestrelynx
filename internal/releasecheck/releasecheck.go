// Package releasecheck looks up the newest release of KestreLynx and says
// whether the running build is older.
//
// The project publishes the version and the commit of the newest release as
// the annotations of a small artifact, in a repository of its own next to the
// image. A lookup fetches the manifest of that artifact once and nothing of
// the image. Nothing about the installation is sent. The answer is kept on
// disk and used again until it is refreshAfter old, so neither a restart nor
// a second scan of the day looks it up again.
package releasecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

const (
	// Repository is where the project publishes what its newest release is
	// (.github/workflows/release-info.yml).
	Repository = "ghcr.io/kitsunetrail/kestrelynx-release"
	// Tag is the tag of the form this package reads: the version and the
	// commit as annotations. It moves when a release is published.
	Tag = "1"
	// SavedName is the file the last answer is kept in.
	SavedName = "newest-release.json"

	versionAnnotation  = "org.opencontainers.image.version"
	revisionAnnotation = "org.opencontainers.image.revision"

	releasePage = "https://github.com/kitsunetrail/kestrelynx/releases/tag/v"

	defaultTimeout = 20 * time.Second
	// refreshAfter is the age past which the kept answer is looked up again.
	// Slightly under a day so a daily schedule looks it up every cycle.
	refreshAfter = 20 * time.Hour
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
	dir      string  // where the last answer is kept
	timeout  time.Duration
	now      func() time.Time
	log      *slog.Logger
}

// New returns the checker of a build. build is what
// scripts/describe-release.sh printed for the commit the build was made from,
// the release tag alone ("v0.3.0") or followed by the distance from it
// ("v0.3.0-5-g9423492"); revision is that commit. dir is the directory the
// last answer is kept in, which holds nothing else. ok is false when build
// names no release, as in a build made outside the project's publishing
// workflow: such a build cannot be placed before or after a release, and
// nothing is looked up for it.
func New(reg Registry, build, revision, dir string, log *slog.Logger) (c *Checker, ok bool) {
	base, running, ok := parseBuild(build)
	if !ok || reg == nil {
		return nil, false
	}
	if log == nil {
		log = slog.Default()
	}
	return &Checker{reg: reg, running: running, base: base, revision: revision, dir: dir, timeout: defaultTimeout, now: time.Now, log: log}, true
}

// Check returns the newest release when it is newer than the running build and
// nil otherwise. The answer of an earlier lookup is used until it is
// refreshAfter old. A lookup that fails, or that finds no version, is logged
// and leaves the earlier answer in use however old it is: a release it named
// is still published. Without an earlier answer it is nil, and the scan and
// its notification go on without it.
func (c *Checker) Check(ctx context.Context) *analyze.NewRelease {
	n, ok := c.newest(ctx)
	if !ok {
		return nil
	}
	// The build of the commit a release was made from is that release,
	// although it was built before the release tag existed and so names the
	// release before it.
	if c.revision != "" && n.revision == c.revision {
		return nil
	}
	if !c.base.less(n.version) {
		return nil
	}
	latest := n.version.String()
	c.log.Info("a newer release is published", "running", c.running, "latest", latest)
	return &analyze.NewRelease{Running: c.running, Latest: latest, URL: releasePage + latest}
}

// newestRelease is what a lookup found.
type newestRelease struct {
	version  version
	revision string
}

// newest returns the newest release, from the kept answer or from a lookup.
// ok is false when neither has one.
func (c *Checker) newest(ctx context.Context) (n newestRelease, ok bool) {
	kept, at, err := c.load()
	have := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.log.Warn("the kept answer about the newest release cannot be read; it is looked up again", "err", err)
	}
	now := c.now()
	// An answer dated in the future was kept before the clock was set back.
	if have && !at.After(now) && now.Sub(at) < refreshAfter {
		return kept, true
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	a, err := c.reg.Annotations(ctx, Repository, Tag)
	if err != nil {
		c.log.Warn("the newest release could not be looked up", "earlier_answer_used", have, "err", err)
		return kept, have
	}
	v, ok := parseRelease(a.Annotations[versionAnnotation])
	if !ok {
		c.log.Warn("the published information about the newest release states no version", "earlier_answer_used", have)
		return kept, have
	}
	n = newestRelease{version: v, revision: a.Annotations[revisionAnnotation]}
	if err := c.save(n, now); err != nil {
		c.log.Warn("the answer about the newest release could not be kept; the next scan looks it up again", "err", err)
	}
	return n, true
}

// savedFile is the form of SavedName.
type savedFile struct {
	Schema    int       `json:"schema"`
	CheckedAt time.Time `json:"checked_at"`
	Version   string    `json:"version"`
	Revision  string    `json:"revision,omitempty"`
}

func (c *Checker) load() (newestRelease, time.Time, error) {
	body, err := os.ReadFile(filepath.Join(c.dir, SavedName))
	if err != nil {
		return newestRelease{}, time.Time{}, err
	}
	var s savedFile
	if err := json.Unmarshal(body, &s); err != nil {
		return newestRelease{}, time.Time{}, fmt.Errorf("parse %s: %w", SavedName, err)
	}
	v, ok := parseRelease(s.Version)
	if s.Schema != 1 || !ok {
		return newestRelease{}, time.Time{}, fmt.Errorf("%s holds no release this build can read", SavedName)
	}
	return newestRelease{version: v, revision: s.Revision}, s.CheckedAt, nil
}

// save replaces the kept answer in one step, so a reader never sees half of it.
func (c *Checker) save(n newestRelease, at time.Time) error {
	body, err := json.Marshal(savedFile{Schema: 1, CheckedAt: at.UTC(), Version: n.version.String(), Revision: n.revision})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.dir, SavedName+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nothing is left of it after the rename
	_, err = tmp.Write(append(body, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(c.dir, SavedName))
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
