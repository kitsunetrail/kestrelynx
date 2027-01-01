// Package docker lists running containers via the Docker Engine API over a
// docker.sock mount. It deliberately avoids the full Docker Go SDK to
// keep the binary small (single `docker run`, no heavy deps); only the
// /containers/json endpoint is needed (a single GET — nothing is controlled).
package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
)

// Client talks to the Docker Engine API. The socket is mounted read-only; this
// client only issues GET requests. Log, when set, receives diagnostics (an
// ImageID that fails the ContentID boundary check); nil falls back to
// slog.Default.
type Client struct {
	httpClient *http.Client
	baseURL    string
	Log        *slog.Logger

	// selfID is this process's own container ID ("" when unknown). Only the
	// first RunningContainers call uses it, to wait out the startup window in
	// which dockerd does not list a container it has just started.
	selfID   string
	listed   atomic.Bool // set once the first RunningContainers call has begun
	selfWait selfWait
}

// selfWait bounds and paces the first-listing wait; the fields exist so tests
// can run it without real time.
type selfWait struct {
	interval time.Duration
	limit    time.Duration
	sleep    func(ctx context.Context, d time.Duration) error
	now      func() time.Time
}

const (
	selfWaitInterval = 200 * time.Millisecond
	selfWaitLimit    = 5 * time.Second
)

func defaultSelfWait() selfWait {
	return selfWait{
		interval: selfWaitInterval,
		limit:    selfWaitLimit,
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		now: time.Now,
	}
}

func (c *Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// New returns a Client that dials the Docker daemon over the given unix socket.
func New(socketPath string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		httpClient: &http.Client{Transport: transport, Timeout: 15 * time.Second},
		// Host is ignored for unix sockets but required to form a valid URL.
		baseURL:  "http://docker",
		selfID:   selfContainerID(),
		selfWait: defaultSelfWait(),
	}
}

// newClient is used by tests to point the client at an httptest server.
func newClient(baseURL string, hc *http.Client) *Client {
	return &Client{httpClient: hc, baseURL: baseURL, selfWait: defaultSelfWait()}
}

// allowedPath is one Docker Engine API path this Client may GET. It is a
// distinct type, constructed only by containersJSONPath and inspectPath
// below, so that get (the only thing that can issue a request) cannot be
// handed an arbitrary caller-supplied path or method — a coding discipline
// that keeps this client's surface to "list" and "inspect" as the adapter
// grows, not a privilege boundary: the mounted socket itself grants the
// full Engine API regardless of what this type restricts.
type allowedPath string

// containersJSONPath is the fixed path RunningContainers lists from.
func containersJSONPath() allowedPath { return "/containers/json" }

// inspectPath is the per-container path Inspect reads from. id is
// URL-escaped, not merely trusted, since it can originate from data this
// package itself rejected as a malformed container ID upstream of a caller
// that used it anyway.
func inspectPath(id string) allowedPath {
	return allowedPath("/containers/" + url.PathEscape(id) + "/json")
}

// get issues the one HTTP method this Client ever uses (GET) against one of
// the allowed paths and returns the decoded JSON body. A non-200 response or
// a body that doesn't decode as out is an error; the caller never sees a
// half-decoded value.
func (c *Client) get(ctx context.Context, path allowedPath, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+string(path), nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GET %s: status %s: %s", path, resp.Status, body)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// container is the subset of /containers/json we use. Names/Labels are read
// from the same response as Image/ImageID — no extra request is made — and
// are consumed entirely within this file; nothing here reaches the common
// inventory.Container model except what workloadFromLabels and
// containerName distill out of it.
type container struct {
	ID      string            `json:"Id"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Names   []string          `json:"Names"`
	Labels  map[string]string `json:"Labels"`
}

// isWorkContainer reports whether a listed container is a work container this
// tool creates: it carries the management label and has the name the work
// client gives its containers.
func isWorkContainer(ct container) bool {
	if ct.Labels[labelWork] != "1" {
		return false
	}
	for _, n := range ct.Names {
		if strings.HasPrefix(n, "/"+workNamePfx) {
			return true
		}
	}
	return false
}

// containerIDRE matches a well-formed 64-hex Docker container ID.
var containerIDRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// validContainerID reports whether id is a well-formed 64-hex Docker
// container ID. A malformed value (short, mixed case, non-hex) is never
// truncated or lower-cased into shape — the common model has no place for a
// guessed identifier, matching the ImageID boundary check's philosophy.
func validContainerID(id string) bool {
	return containerIDRE.MatchString(id)
}

// Docker Compose labels that, together, resolve a container's Workload.
const (
	composeProjectLabel = "com.docker.compose.project"
	composeServiceLabel = "com.docker.compose.service"
)

// runtimeExcludeLabel opts a container out of the runtime-usage overlay
// entirely. Unlike the compose labels above it takes exactly one literal
// value ("true"); anything else (missing, empty, "1", "True") is not
// excluded — the label is a deliberate, explicit opt-out, not a general
// truthy flag, so a near-miss value is never guessed at as meaning yes.
const runtimeExcludeLabel = "io.kestrelynx.runtime.exclude"

// validLabelValue reports whether v is safe to trust for a Workload
// association (see inventory.ValidComposeName). Anything that fails is
// treated exactly like a missing label — no truncation, no partial
// acceptance, mirroring the image identity model's "an unresolved value is
// safer than a guessed one".
func validLabelValue(v string) bool { return inventory.ValidComposeName(v) }

// workloadFromLabels resolves a Workload from Docker Compose labels. Both
// the project and service labels must be present and valid or the container
// stays WorkloadUnknown — a Workload known from only one of the two would be
// a mapping that can't actually be used, not "partially known" (mirrors the
// image identity model's ban on canonical=false-with-nonempty-ContentID
// intermediate states).
func workloadFromLabels(labels map[string]string) inventory.Workload {
	project, service := labels[composeProjectLabel], labels[composeServiceLabel]
	if !validLabelValue(project) || !validLabelValue(service) {
		return inventory.Workload{}
	}
	return inventory.Workload{Kind: inventory.WorkloadCompose, Group: project, Name: service}
}

// Labels Compose sets on the containers of a project: the files it read,
// separated by commas, and the directory of the project.
const (
	composeConfigFilesLabel = "com.docker.compose.project.config_files"
	composeWorkingDirLabel  = "com.docker.compose.project.working_dir"
	composeVersionLabel     = "com.docker.compose.version"
)

// Bounds of what is kept of those labels.
const (
	maxComposeConfigFiles = 16
	maxComposePathBytes   = 1024
)

// composeOriginFromLabels reads where the Compose project of a container was
// started from. Both labels have to be there and to hold absolute paths
// without control characters; anything else is treated as no label at all,
// never cut or repaired.
func composeOriginFromLabels(labels map[string]string) *inventory.ComposeOrigin {
	dir, list := labels[composeWorkingDirLabel], labels[composeConfigFilesLabel]
	if !validHostPath(dir) || list == "" {
		return nil
	}
	files := strings.Split(list, ",")
	if len(files) > maxComposeConfigFiles {
		return nil
	}
	for _, f := range files {
		if !validHostPath(f) {
			return nil
		}
	}
	return &inventory.ComposeOrigin{ConfigFiles: files, WorkingDir: dir, LabelsBuilds: labelsBuilds(labels[composeVersionLabel])}
}

var composeVersionRE = regexp.MustCompile(`^v?([0-9]{1,4})\.([0-9]{1,4})\.[0-9]`)

// labelsBuilds reports whether the Compose of a version puts its labels on the
// images it builds, with either of its builders: 2.12.0 and later do.
func labelsBuilds(version string) bool {
	m := composeVersionRE.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 2 || major == 2 && minor >= 12
}

func validHostPath(p string) bool {
	if p == "" || len(p) > maxComposePathBytes || !strings.HasPrefix(p, "/") || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// containerName picks the display name for a container out of Docker's
// Names array. Each element carries exactly one leading "/", stripped here;
// Docker also lists legacy container-link aliases as "/parent/alias", which
// still contain a "/" after that strip and are excluded, since they name a
// link relationship rather than the container itself. Among what remains,
// the lexicographically smallest is chosen — a decisive, deterministic pick
// rather than trusting array order, which isn't a documented contract. No
// candidate at all yields "" (not guessed).
func containerName(names []string) string {
	best, found := "", false
	for _, n := range names {
		n = strings.TrimPrefix(n, "/")
		if strings.Contains(n, "/") {
			continue
		}
		if !found || n < best {
			best, found = n, true
		}
	}
	return best
}

// RunningContainers returns every running container as observed by Docker,
// stripped down to the runtime-agnostic inventory.Container vocabulary. It
// does not de-duplicate: two containers running the same image are two
// entries, since that multiplicity is itself an observation (needed
// downstream to associate a workload with each). Callers that want the
// distinct set of images to scan use inventory.DistinctImages on the result.
// The return order is deterministic: (Image.Ref, Image.ContentID(),
// Workload.Group, Workload.Name, Container.Name), lexicographically.
//
// The first call in a process additionally waits, when this process's own
// container ID is known, until that container appears in the listing (see
// listWaitingForSelf); later calls never wait.
func (c *Client) RunningContainers(ctx context.Context) ([]inventory.Container, error) {
	if c.listed.Swap(true) || c.selfID == "" {
		return c.listContainers(ctx)
	}
	return c.listWaitingForSelf(ctx)
}

// listWaitingForSelf re-lists every selfWait.interval until the listing
// contains this process's own container, within a single overall deadline
// that also covers the API calls. dockerd marks a container running and
// refreshes its listing snapshot slightly after the process has started, so
// an early listing can omit the caller itself and make every finding of its
// own image look resolved. The listing that contains self is returned whole;
// at the limit a warning is logged and the last listing is returned as is
// (the old behaviour) — the cycle is not failed. When no listing came back
// at all within the limit, the listing error is returned.
func (c *Client) listWaitingForSelf(ctx context.Context) ([]inventory.Container, error) {
	w := c.selfWait
	start := w.now()
	wctx, cancel := context.WithTimeout(ctx, w.limit)
	defer cancel()

	var last []inventory.Container
	haveLast := false
	warn := func() ([]inventory.Container, error) {
		c.log().Warn("own container not in the running container list; continuing with the last list",
			"container", shortID(c.selfID), "waited", w.now().Sub(start).Round(time.Millisecond).String())
		return last, nil
	}
	for {
		cs, err := c.listContainers(wctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, err // the caller cancelled
			}
			if haveLast && wctx.Err() != nil {
				return warn() // the limit hit while re-listing
			}
			return nil, err
		}
		for _, ct := range cs {
			if ct.ID == c.selfID {
				return cs, nil
			}
		}
		last, haveLast = cs, true
		if err := w.sleep(wctx, w.interval); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return warn()
		}
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// listContainers is one GET /containers/json converted to the common model.
func (c *Client) listContainers(ctx context.Context) ([]inventory.Container, error) {
	var raw []container
	if err := c.get(ctx, containersJSONPath(), &raw); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}

	// The Sensor container this process keeps is created from the ID of this
	// container's image, so the daemon lists it under that ID where every
	// other container has the name it was started from. It is the same image
	// as this container's and is listed under this container's reference, so
	// that the two are one image to scan and to report.
	var self container
	if c.selfID != "" {
		for _, ct := range raw {
			if ct.ID == c.selfID {
				self = ct
			}
		}
	}

	containers := make([]inventory.Container, 0, len(raw))
	for _, ct := range raw {
		if isWorkContainer(ct) {
			// A work container of the fix plan's update stage is this tool's own
			// short-lived job, not a workload: it is never scanned, notified
			// about or observed.
			continue
		}
		if ct.Labels[labelManaged] == managedSensor && self.Image != "" && ct.ImageID != "" && ct.ImageID == self.ImageID {
			ct.Image = self.Image
		}
		img := inventory.RunningImage{Ref: ct.Image}
		if d, ok := inventory.ParseDigest(inventory.DigestConfig, ct.ImageID); ok {
			img.Config = d
		} else if ct.ImageID != "" {
			// A non-empty ImageID that fails the boundary check is never
			// normalized or guessed at — the common model has no place for
			// an unresolved raw value, so it stays a log-only diagnostic
			// (identity falls back to the reference downstream).
			c.log().Warn("image id failed content id validation",
				"ref", ct.Image, "raw_image_id", ct.ImageID)
		}
		id := ct.ID
		if id != "" && !validContainerID(id) {
			// A malformed Id is never truncated or guessed at — see
			// validContainerID — so it is dropped with a diagnostic, the
			// same treatment a malformed ImageID gets above.
			c.log().Warn("container id failed validation", "ref", ct.Image, "raw_id", ct.ID)
			id = ""
		}
		ctr := inventory.Container{
			ID:              id,
			Name:            containerName(ct.Names),
			Workload:        workloadFromLabels(ct.Labels),
			Image:           img,
			RuntimeExcluded: ct.Labels[runtimeExcludeLabel] == "true",
		}
		if ctr.Workload.Kind == inventory.WorkloadCompose {
			ctr.Compose = composeOriginFromLabels(ct.Labels)
		}
		containers = append(containers, ctr)
	}

	sort.Slice(containers, func(i, j int) bool {
		a, b := containers[i], containers[j]
		if a.Image.Ref != b.Image.Ref {
			return a.Image.Ref < b.Image.Ref
		}
		if a.Image.ContentID() != b.Image.ContentID() {
			return a.Image.ContentID() < b.Image.ContentID()
		}
		if a.Workload.Group != b.Workload.Group {
			return a.Workload.Group < b.Workload.Group
		}
		if a.Workload.Name != b.Workload.Name {
			return a.Workload.Name < b.Workload.Name
		}
		return a.Name < b.Name
	})
	return containers, nil
}

// PortBinding is one host-side binding for a published container port,
// mirroring one entry of the Docker Engine API's NetworkSettings.Ports value
// arrays.
type PortBinding struct {
	HostIP   string
	HostPort string
}

// InspectResult is the subset of GET /containers/{id}/json the main body
// needs: enough to corroborate a Sensor evidence generation against this
// container's current identity (init PID and start time) and to describe
// its exposure (network mode, privileged, published ports) once a package
// running in it is judged in use.
type InspectResult struct {
	ID          string
	Image       inventory.Digest // Kind == DigestConfig, or DigestUnknown when the field failed the boundary check
	NetworkMode string
	Privileged  bool
	// Ports is NetworkSettings.Ports verbatim: a declared-but-unpublished
	// port (exposed with no host binding) is a present key with a nil
	// slice, not a dropped key.
	Ports     map[string][]PortBinding
	StartedAt time.Time
	Pid       int
	// Start is what the container was started with, the image's settings and
	// whatever the definition of the container put over them.
	Start StartSettings
}

// StartSettings are the settings a container starts its processes with, as
// Docker resolved them: the image's own, overridden by what the container's
// definition names.
type StartSettings struct {
	Entrypoint []string
	Cmd        []string
	// Healthcheck is the test of the health check, its leading keyword
	// (CMD, CMD-SHELL, NONE) included; empty without one.
	Healthcheck []string
	WorkingDir  string
	// Env is the environment as "NAME=value" entries. It may hold secrets:
	// it is kept to resolve the names the settings above mention and is
	// never logged or sent anywhere.
	Env []string
	// EnvUnknown are the names of variables the container has whose values
	// are not known here (on Kubernetes, values taken from a Secret, a
	// ConfigMap or a field of the Pod). They are not in Env.
	EnvUnknown []string
	// EnvOpen says the container may have variables that are neither in Env
	// nor in EnvUnknown (on Kubernetes, the ones a whole ConfigMap or Secret
	// supplies): a name that is in neither is not known to be unset.
	EnvOpen bool
	// Execs are command lines the runtime runs inside the container besides
	// its main process and its health check. Docker has none; Kubernetes
	// runs the commands of exec probes and of lifecycle hooks.
	Execs [][]string
	// Oversize is set when the settings were larger than is read, or could
	// not be told; the fields above are then empty and say nothing.
	Oversize bool
}

// Bounds of the start settings that are kept.
const (
	maxStartArgs     = 256
	maxStartArgBytes = 8 << 10
	maxStartEnv      = 1024
	maxStartEnvBytes = 32 << 10
)

// inspectResponse is the wire shape of /containers/{id}/json, trimmed to the
// fields InspectResult needs.
type inspectResponse struct {
	Id         string `json:"Id"`
	Image      string `json:"Image"` // resolved ImageID at inspect time
	HostConfig struct {
		Privileged  bool   `json:"Privileged"`
		NetworkMode string `json:"NetworkMode"`
	} `json:"HostConfig"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
	State struct {
		StartedAt string `json:"StartedAt"`
		Pid       int    `json:"Pid"`
	} `json:"State"`
	Config struct {
		Entrypoint  []string `json:"Entrypoint"`
		Cmd         []string `json:"Cmd"`
		WorkingDir  string   `json:"WorkingDir"`
		Env         []string `json:"Env"`
		Healthcheck *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
}

// startSettingsOf copies the start settings of an inspect response, or marks
// them oversize when any part is larger than is kept.
func startSettingsOf(raw inspectResponse) StartSettings {
	var hc []string
	if raw.Config.Healthcheck != nil {
		hc = raw.Config.Healthcheck.Test
	}
	within := func(list []string, maxItems, maxBytes int) bool {
		if len(list) > maxItems {
			return false
		}
		for _, v := range list {
			if len(v) > maxBytes {
				return false
			}
		}
		return true
	}
	if !within(raw.Config.Entrypoint, maxStartArgs, maxStartArgBytes) || !within(raw.Config.Cmd, maxStartArgs, maxStartArgBytes) ||
		!within(hc, maxStartArgs, maxStartArgBytes) || !within(raw.Config.Env, maxStartEnv, maxStartEnvBytes) ||
		len(raw.Config.WorkingDir) > maxStartArgBytes {
		return StartSettings{Oversize: true}
	}
	return StartSettings{
		Entrypoint:  append([]string(nil), raw.Config.Entrypoint...),
		Cmd:         append([]string(nil), raw.Config.Cmd...),
		Healthcheck: append([]string(nil), hc...),
		WorkingDir:  raw.Config.WorkingDir,
		Env:         append([]string(nil), raw.Config.Env...),
	}
}

// Inspect returns one container's current identity and exposure by ID. id
// must already be a well-formed 64-hex container ID (RunningContainers'
// own boundary check produces one); a caller that passes anything else gets
// an error before any request is made, since this is the one place a
// caller-influenced value reaches a request path this client builds.
func (c *Client) Inspect(ctx context.Context, id string) (InspectResult, error) {
	if !validContainerID(id) {
		return InspectResult{}, fmt.Errorf("inspect container: malformed container id %q", id)
	}

	var raw inspectResponse
	if err := c.get(ctx, inspectPath(id), &raw); err != nil {
		return InspectResult{}, fmt.Errorf("inspect container %s: %w", id, err)
	}

	result := InspectResult{
		ID:          raw.Id,
		NetworkMode: raw.HostConfig.NetworkMode,
		Privileged:  raw.HostConfig.Privileged,
		Pid:         raw.State.Pid,
		Start:       startSettingsOf(raw),
	}
	if d, ok := inventory.ParseDigest(inventory.DigestConfig, raw.Image); ok {
		result.Image = d
	} else if raw.Image != "" {
		// Same treatment as RunningContainers' ImageID: never normalized or
		// guessed at, just logged and left at the zero value.
		c.log().Warn("inspect image id failed content id validation", "id", id, "raw_image_id", raw.Image)
	}
	if raw.State.StartedAt != "" {
		t, err := time.Parse(time.RFC3339Nano, raw.State.StartedAt)
		if err != nil {
			return InspectResult{}, fmt.Errorf("inspect container %s: parse StartedAt %q: %w", id, raw.State.StartedAt, err)
		}
		result.StartedAt = t
	}
	if raw.NetworkSettings.Ports != nil {
		result.Ports = make(map[string][]PortBinding, len(raw.NetworkSettings.Ports))
		for k, bindings := range raw.NetworkSettings.Ports {
			var converted []PortBinding
			for _, b := range bindings {
				converted = append(converted, PortBinding{HostIP: b.HostIP, HostPort: b.HostPort})
			}
			result.Ports[k] = converted
		}
	}
	return result, nil
}

// selfMountTargets are the files Docker bind-mounts from the container's own
// directory under the data root, in the order they are tried.
var selfMountTargets = []string{"/etc/hostname", "/etc/resolv.conf", "/etc/hosts"}

// selfContainerRE picks the container ID out of a mount source such as
// /var/lib/docker/containers/<id>/hostname. The data root before it is not
// assumed, since rootless and userns-remap setups place it elsewhere.
var selfContainerRE = regexp.MustCompile(`/containers/([0-9a-f]{64})/`)

// selfContainerID reads this process's own container ID from
// /proc/self/mountinfo; "" when it cannot be determined.
func selfContainerID() string {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	return parseSelfContainerID(string(data))
}

// parseSelfContainerID extracts the container ID from mountinfo text. Each
// line reads "id parent major:minor root mountpoint options ... - fstype
// source superopts"; a line such as
//
//	1234 1200 8:1 /var/lib/docker/containers/<64 hex>/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw
//
// yields <64 hex>. Lines that are malformed or whose root carries no
// container ID are skipped; "" is returned when none match.
func parseSelfContainerID(mountinfo string) string {
	byTarget := map[string]string{}
	for _, line := range strings.Split(mountinfo, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		root, target := f[3], f[4]
		m := selfContainerRE.FindStringSubmatch(root)
		if m == nil {
			continue
		}
		if _, seen := byTarget[target]; !seen {
			byTarget[target] = m[1]
		}
	}
	for _, t := range selfMountTargets {
		if id, ok := byTarget[t]; ok {
			return id
		}
	}
	return ""
}
