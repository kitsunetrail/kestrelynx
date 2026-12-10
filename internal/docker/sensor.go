package docker

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	dockerdeploy "github.com/kitsunetrail/kestrelynx/deploy/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

// Fixed settings of the Sensor container this package starts. They are
// constants on purpose: nothing a caller passes can change them.
const (
	sensorName = "kestrelynx-sensor"
	// sensorVolume holds the evidence the Sensor writes; its name is shared
	// with the Compose file that runs a Sensor by hand.
	sensorVolume      = "kestrelynx-runtime"
	sensorEvidenceDir = "/var/lib/kestrelynx-runtime"
	sensorUser        = "65532:65532"

	labelSensorExclude = "io.kestrelynx.runtime.exclude"
	labelManaged       = "io.kestrelynx.managed"
	labelSensorSpec    = "io.kestrelynx.sensor.spec"
	managedSensor      = "sensor"

	// archiveSlack is what a tar adds to its one file: the header, the padding
	// of the last block and the end marker.
	archiveSlack = 4096
)

// SensorState says who runs the Sensor container Ensure found or made.
type SensorState int

const (
	// SensorManaged is a Sensor container this client made and keeps.
	SensorManaged SensorState = iota + 1
	// SensorExternal is a container of the Sensor's name that this client did
	// not make (the user runs it by hand); it is left alone.
	SensorExternal
)

// SensorClient starts the Sensor as a container of its own through the Docker
// Engine API, from the image of the container it runs in, and reads the
// evidence the Sensor writes. Like WorkClient, it sends only requests built by
// the *Op constructors of this package.
type SensorClient struct {
	httpClient *http.Client
	baseURL    string
	selfID     string
	opTimeout  time.Duration
	log        *slog.Logger

	// id is the full ID of the Sensor container Ensure last found or made, or
	// of the one an evidence read looked up by name; "" when not known. The
	// evidence is read from that ID, so a container that takes the name over
	// later is not read in its place.
	mu sync.Mutex
	id string
}

// NewSensor returns a SensorClient that dials the Docker daemon over the given
// unix socket. log may be nil.
func NewSensor(socketPath string, log *slog.Logger) *SensorClient {
	return newSensorClient("http://docker", newUnixClient(socketPath), selfContainerID(), log)
}

// newSensorClient is used by tests to point the client at an httptest server.
func newSensorClient(baseURL string, hc *http.Client, selfID string, log *slog.Logger) *SensorClient {
	if log == nil {
		log = slog.Default()
	}
	return &SensorClient{httpClient: hc, baseURL: baseURL, selfID: selfID, opTimeout: defaultOpTimeout, log: log}
}

type sensorMount struct {
	Type   string `json:"Type"`
	Source string `json:"Source"`
	Target string `json:"Target"`
}

type sensorHostConfig struct {
	PidMode        string        `json:"PidMode"`
	CgroupnsMode   string        `json:"CgroupnsMode"`
	UsernsMode     string        `json:"UsernsMode"`
	NetworkMode    string        `json:"NetworkMode"`
	CapDrop        []string      `json:"CapDrop"`
	CapAdd         []string      `json:"CapAdd"`
	ReadonlyRootfs bool          `json:"ReadonlyRootfs"`
	Privileged     bool          `json:"Privileged"`
	SecurityOpt    []string      `json:"SecurityOpt"`
	RestartPolicy  restartPolicy `json:"RestartPolicy"`
	Mounts         []sensorMount `json:"Mounts"`
}

// sensorCreateBody is the wire shape of POST /containers/create for the
// Sensor. Its SecurityOpt is the seccomp profile alone: no-new-privileges is
// left out on purpose, as it would stop the file capability of the Sensor's
// binary from taking effect, and the Sensor sets no_new_privs on itself.
type sensorCreateBody struct {
	Image      string            `json:"Image"`
	Entrypoint []string          `json:"Entrypoint"`
	Cmd        []string          `json:"Cmd"`
	User       string            `json:"User"`
	Labels     map[string]string `json:"Labels"`
	Host       sensorHostConfig  `json:"HostConfig"`
}

// sensorSpec builds the create body for an image and the hash that identifies
// it. The hash covers everything but the label that carries it, so it changes
// with the image or with any setting this code makes.
func sensorSpec(imageID string) (body []byte, spec string, err error) {
	b := sensorCreateBody{
		Image:      imageID,
		Entrypoint: []string{"kestrelynx-sensor"},
		Cmd:        []string{"sensor", "--evidence-dir", sensorEvidenceDir},
		User:       sensorUser,
		Labels:     map[string]string{labelSensorExclude: "true", labelManaged: managedSensor},
		Host: sensorHostConfig{
			PidMode: "host", CgroupnsMode: "host", UsernsMode: "host", NetworkMode: "none",
			CapDrop:        []string{"ALL"},
			CapAdd:         []string{"SYS_PTRACE", "DAC_READ_SEARCH", "BPF", "PERFMON"},
			ReadonlyRootfs: true,
			SecurityOpt:    []string{"seccomp=" + dockerdeploy.SensorSeccomp},
			RestartPolicy:  restartPolicy{Name: "unless-stopped"},
			Mounts:         []sensorMount{{Type: "volume", Source: sensorVolume, Target: sensorEvidenceDir}},
		},
	}
	hashed, err := json.Marshal(b)
	if err != nil {
		return nil, "", fmt.Errorf("encode the sensor container: %w", err)
	}
	sum := sha256.Sum256(hashed)
	spec = hex.EncodeToString(sum[:])
	b.Labels[labelSensorSpec] = spec
	body, err = json.Marshal(b)
	if err != nil {
		return nil, "", fmt.Errorf("encode the sensor container: %w", err)
	}
	return body, spec, nil
}

// sensorInspect is the part of a container's inspect answer used here.
type sensorInspect struct {
	ID     string `json:"Id"`
	Image  string `json:"Image"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Running bool `json:"Running"`
	} `json:"State"`
}

func (c *SensorClient) setID(id string) {
	c.mu.Lock()
	c.id = id
	c.mu.Unlock()
}

// target returns the ID of the Sensor container to read from, looking the name
// up when no ID is held. found is false when there is no such container.
func (c *SensorClient) target(ctx context.Context) (id string, found bool, err error) {
	c.mu.Lock()
	id = c.id
	c.mu.Unlock()
	if id != "" {
		return id, true, nil
	}
	ins, found, err := c.inspect(ctx)
	if err != nil || !found {
		return "", false, err
	}
	if !validContainerID(ins.ID) {
		return "", false, fmt.Errorf("the sensor container has the malformed id %q", ins.ID)
	}
	c.setID(ins.ID)
	return ins.ID, true, nil
}

// Identity names the container the evidence is read from: its full ID, or ""
// when there is none or it cannot be looked up.
func (c *SensorClient) Identity(ctx context.Context) string {
	id, _, _ := c.target(ctx)
	return id
}

func (c *SensorClient) call(ctx context.Context, op workOp, out any, want ...int) error {
	ctx, cancel := context.WithTimeout(ctx, c.opTimeout)
	defer cancel()
	resp, err := sendOp(ctx, c.httpClient, c.baseURL, op)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	ok := false
	for _, w := range want {
		ok = ok || resp.StatusCode == w
	}
	if !ok {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &statusError{op: op, status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	if out == nil {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", op, err)
	}
	return nil
}

// inspect reads the Sensor container; found is false when there is none.
func (c *SensorClient) inspect(ctx context.Context) (ins sensorInspect, found bool, err error) {
	if err := c.call(ctx, containerInspectOp(sensorName), &ins, http.StatusOK); err != nil {
		if hasStatus(err, http.StatusNotFound) {
			return sensorInspect{}, false, nil
		}
		return sensorInspect{}, false, fmt.Errorf("inspect the sensor container: %w", err)
	}
	return ins, true, nil
}

// selfImage reads the ID of the image of the container this process runs in.
func (c *SensorClient) selfImage(ctx context.Context) (string, error) {
	if !validContainerID(c.selfID) {
		return "", errors.New("the container this process runs in cannot be identified, so the image of the sensor is not known")
	}
	var ins sensorInspect
	if err := c.call(ctx, containerInspectOp(c.selfID), &ins, http.StatusOK); err != nil {
		return "", fmt.Errorf("inspect this container: %w", err)
	}
	if !digestRE.MatchString(ins.Image) {
		return "", fmt.Errorf("the image of this container is reported as %q, not as an image ID", ins.Image)
	}
	return ins.Image, nil
}

func (c *SensorClient) create(ctx context.Context, body []byte) (string, error) {
	var out createResponse
	op := workOp{method: http.MethodPost, path: "/containers/create",
		query: url.Values{"name": {sensorName}}, contentType: "application/json", body: body}
	if err := c.call(ctx, op, &out, http.StatusCreated); err != nil {
		return "", fmt.Errorf("create the sensor container: %w", err)
	}
	if out.ID == "" {
		return "", errors.New("create the sensor container: the answer has no container id")
	}
	for _, w := range out.Warnings {
		c.log.Warn("the Docker daemon warns about the Sensor container", "warning", w)
	}
	return out.ID, nil
}

func (c *SensorClient) start(ctx context.Context, id string) error {
	if !validContainerID(id) {
		return fmt.Errorf("start the sensor container: the daemon gave no usable ID for it")
	}
	if err := c.call(ctx, startOp(id), nil, http.StatusNoContent, http.StatusNotModified); err != nil {
		return fmt.Errorf("start the sensor container: %w", err)
	}
	return nil
}

// removeContainer deletes the container of the given ID, the one that was
// just looked at, by force and keeps the volume.
func (c *SensorClient) removeContainer(ctx context.Context, id string) error {
	if !validContainerID(id) {
		return errors.New("remove the sensor container: its id cannot be used")
	}
	op := workOp{method: http.MethodDelete, path: containerPath(id, ""),
		query: url.Values{"force": {"true"}}}
	if err := c.call(ctx, op, nil, http.StatusNoContent, http.StatusNotFound); err != nil {
		return fmt.Errorf("remove the sensor container: %w", err)
	}
	return nil
}

// Ensure makes the Sensor container run from the image of this container: it
// creates it when there is none, starts it when it is stopped, and replaces it
// when this client made it from other settings. A container of that name this
// client did not make is left alone and reported as SensorExternal.
func (c *SensorClient) Ensure(ctx context.Context) (SensorState, error) {
	state, err := c.ensureOnce(ctx)
	if hasStatus(err, http.StatusConflict) {
		// Another process made the container between the look and the create.
		return c.ensureOnce(ctx)
	}
	return state, err
}

func (c *SensorClient) ensureOnce(ctx context.Context) (SensorState, error) {
	ins, found, err := c.inspect(ctx)
	if err != nil {
		return 0, err
	}
	if found {
		c.setID(ins.ID)
	}
	if found && ins.Config.Labels[labelManaged] != managedSensor {
		return SensorExternal, nil
	}
	image, err := c.selfImage(ctx)
	if err != nil {
		return 0, err
	}
	body, spec, err := sensorSpec(image)
	if err != nil {
		return 0, err
	}
	if found {
		if ins.Config.Labels[labelSensorSpec] == spec {
			if ins.State.Running {
				return SensorManaged, nil
			}
			return SensorManaged, c.start(ctx, ins.ID)
		}
		c.log.Info("the sensor container was made from other settings and is replaced")
		if err := c.removeContainer(ctx, ins.ID); err != nil {
			return 0, err
		}
	}
	c.setID("")
	id, err := c.create(ctx, body)
	if err != nil {
		return 0, err
	}
	c.setID(id)
	return SensorManaged, c.start(ctx, id)
}

// Remove stops and deletes the Sensor container when this client made it. The
// evidence volume stays. removed is false when there was nothing to remove.
func (c *SensorClient) Remove(ctx context.Context) (removed bool, err error) {
	ins, found, err := c.inspect(ctx)
	if err != nil || !found || ins.Config.Labels[labelManaged] != managedSensor {
		return false, err
	}
	if err := c.removeContainer(ctx, ins.ID); err != nil {
		return false, err
	}
	return true, nil
}

// Evidence returns the bytes of the evidence file in the Sensor container,
// read as a tar of that one path from the container's ID. A container without
// the file, or none, is evidence.ErrNotReporting. An archive that is not
// exactly one regular file named procfs.json, or is too large, is
// evidence.ErrInvalid.
func (c *SensorClient) Evidence(ctx context.Context) ([]byte, error) {
	id, found, err := c.target(ctx)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, evidence.ErrNotReporting
	}
	ctx, cancel := context.WithTimeout(ctx, c.opTimeout)
	defer cancel()
	op := archiveOp(id, path.Join(sensorEvidenceDir, evidence.FileName))
	resp, err := sendOp(ctx, c.httpClient, c.baseURL, op)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		// The container may be gone and its name taken by another: look the
		// name up again next time.
		c.mu.Lock()
		if c.id == id {
			c.id = ""
		}
		c.mu.Unlock()
		return nil, evidence.ErrNotReporting
	default:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, &statusError{op: op, status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	}
	tr := tar.NewReader(io.LimitReader(resp.Body, evidence.MaxFileBytes+archiveSlack))
	hdr, err := tr.Next()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: the archive of %s is empty", evidence.ErrInvalid, evidence.FileName)
		}
		return nil, fmt.Errorf("%w: read the archive of %s: %v", evidence.ErrInvalid, evidence.FileName, err)
	}
	if hdr.Typeflag != tar.TypeReg || hdr.Name != evidence.FileName {
		return nil, fmt.Errorf("%w: the archive entry is not the regular file %s", evidence.ErrInvalid, evidence.FileName)
	}
	if hdr.Size > evidence.MaxFileBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes, over the %d limit", evidence.ErrInvalid, evidence.FileName, hdr.Size, evidence.MaxFileBytes)
	}
	data, err := io.ReadAll(io.LimitReader(tr, evidence.MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", evidence.ErrInvalid, evidence.FileName, err)
	}
	if len(data) > evidence.MaxFileBytes {
		return nil, fmt.Errorf("%w: %s exceeds the %d byte limit while reading", evidence.ErrInvalid, evidence.FileName, evidence.MaxFileBytes)
	}
	if _, err := tr.Next(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the archive holds more than the one file %s", evidence.ErrInvalid, evidence.FileName)
	}
	return data, nil
}
