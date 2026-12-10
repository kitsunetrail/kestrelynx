package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	dockerdeploy "github.com/kitsunetrail/kestrelynx/deploy/docker"
	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

const (
	sensorSelfID    = "2222222222222222222222222222222222222222222222222222222222222222"
	sensorImageID   = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sensorNewID     = "3333333333333333333333333333333333333333333333333333333333333333"
	sensorStaleSpec = "stale"
)

// fakeSensorDaemon is an Engine API stand-in for the Sensor container: one
// container named kestrelynx-sensor that may or may not exist.
type fakeSensorDaemon struct {
	t  *testing.T
	mu sync.Mutex

	reqs    []string
	queries []string
	created [][]byte

	exists  bool
	labels  map[string]string
	running bool

	warnings     []string
	createStatus []int // statuses for the successive creates; 201 when empty
	archive      func(w http.ResponseWriter)
}

func (f *fakeSensorDaemon) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reqs...)
}

func (f *fakeSensorDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, r.Method+" "+r.URL.Path)
	f.queries = append(f.queries, r.URL.RawQuery)
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/containers/"+sensorSelfID+"/json":
		json.NewEncoder(w).Encode(map[string]any{"Id": sensorSelfID, "Image": sensorImageID})
	case r.Method == "GET" && p == "/containers/"+sensorName+"/json":
		if !f.exists {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"Id": sensorNewID, "Config": map[string]any{"Labels": f.labels}, "State": map[string]any{"Running": f.running}})
	case r.Method == "POST" && p == "/containers/create":
		b, _ := io.ReadAll(r.Body)
		f.created = append(f.created, b)
		status := 201
		if len(f.createStatus) > 0 {
			status, f.createStatus = f.createStatus[0], f.createStatus[1:]
		}
		if status != 201 {
			w.WriteHeader(status)
			io.WriteString(w, "name conflict")
			return
		}
		var m struct{ Labels map[string]string }
		json.Unmarshal(b, &m)
		f.exists, f.labels, f.running = true, m.Labels, false
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"Id": sensorNewID, "Warnings": f.warnings})
	case r.Method == "POST" && strings.HasSuffix(p, "/start"):
		f.running = true
		w.WriteHeader(204)
	case r.Method == "DELETE" && p == "/containers/"+sensorNewID:
		f.exists, f.running = false, false
		w.WriteHeader(204)
	case r.Method == "GET" && p == "/containers/"+sensorNewID+"/archive":
		if f.archive == nil {
			w.WriteHeader(404)
			return
		}
		f.archive(w)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
		w.WriteHeader(500)
	}
}

func newSensorFake(t *testing.T) (*fakeSensorDaemon, *SensorClient) {
	t.Helper()
	f := &fakeSensorDaemon{t: t}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := newSensorClient(srv.URL, srv.Client(), sensorSelfID, nil)
	c.opTimeout = 2 * time.Second
	return f, c
}

func wantReqs(t *testing.T, f *fakeSensorDaemon, want ...string) {
	t.Helper()
	got := f.seen()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func currentSpec(t *testing.T) string {
	t.Helper()
	_, spec, err := sensorSpec(sensorImageID)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestSensorEnsureCreatesAndStarts(t *testing.T) {
	f, c := newSensorFake(t)
	st, err := c.Ensure(context.Background())
	if err != nil || st != SensorManaged {
		t.Fatalf("Ensure = %v, %v", st, err)
	}
	wantReqs(t, f,
		"GET /containers/"+sensorName+"/json",
		"GET /containers/"+sensorSelfID+"/json",
		"POST /containers/create",
		"POST /containers/"+sensorNewID+"/start")
	if q := f.queries[2]; q != "name=kestrelynx-sensor" {
		t.Errorf("create query = %q", q)
	}
}

func TestSensorCreateBody(t *testing.T) {
	f, c := newSensorFake(t)
	if _, err := c.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(f.created[0], &m); err != nil {
		t.Fatal(err)
	}
	if m["Image"] != sensorImageID || m["User"] != "65532:65532" {
		t.Errorf("image/user = %v / %v", m["Image"], m["User"])
	}
	if j, _ := json.Marshal(m["Entrypoint"]); string(j) != `["kestrelynx-sensor"]` {
		t.Errorf("entrypoint = %s", j)
	}
	if j, _ := json.Marshal(m["Cmd"]); string(j) != `["sensor","--evidence-dir","/var/lib/kestrelynx-runtime"]` {
		t.Errorf("cmd = %s", j)
	}
	labels := m["Labels"].(map[string]any)
	if labels["io.kestrelynx.runtime.exclude"] != "true" || labels["io.kestrelynx.managed"] != "sensor" || labels["io.kestrelynx.sensor.spec"] != currentSpec(t) {
		t.Errorf("labels = %v", labels)
	}
	hc := m["HostConfig"].(map[string]any)
	for k, want := range map[string]any{
		"PidMode": "host", "CgroupnsMode": "host", "UsernsMode": "host", "NetworkMode": "none",
		"ReadonlyRootfs": true, "Privileged": false,
	} {
		if hc[k] != want {
			t.Errorf("HostConfig.%s = %v, want %v", k, hc[k], want)
		}
	}
	opts, _ := hc["SecurityOpt"].([]any)
	if len(opts) != 1 || opts[0] != "seccomp="+dockerdeploy.SensorSeccomp {
		t.Errorf("SecurityOpt = %v, want only the seccomp profile", opts)
	}
	if !strings.Contains(dockerdeploy.SensorSeccomp, `"defaultAction"`) {
		t.Errorf("the embedded seccomp profile is not the profile: %.60q", dockerdeploy.SensorSeccomp)
	}
	for _, o := range opts {
		if strings.Contains(o.(string), "no-new-privileges") && !strings.HasPrefix(o.(string), "seccomp=") {
			t.Errorf("SecurityOpt has %v", o)
		}
	}
	if j, _ := json.Marshal(hc["CapDrop"]); string(j) != `["ALL"]` {
		t.Errorf("CapDrop = %s", j)
	}
	if j, _ := json.Marshal(hc["CapAdd"]); string(j) != `["SYS_PTRACE","DAC_READ_SEARCH","BPF","PERFMON"]` {
		t.Errorf("CapAdd = %s", j)
	}
	if j, _ := json.Marshal(hc["RestartPolicy"]); string(j) != `{"Name":"unless-stopped"}` {
		t.Errorf("RestartPolicy = %s", j)
	}
	if j, _ := json.Marshal(hc["Mounts"]); string(j) != `[{"Source":"kestrelynx-runtime","Target":"/var/lib/kestrelynx-runtime","Type":"volume"}]` {
		t.Errorf("Mounts = %s", j)
	}
}

func TestSensorSpecFollowsTheSeccompProfile(t *testing.T) {
	_, a, _ := sensorSpec(sensorImageID)
	saved := dockerdeploy.SensorSeccomp
	t.Cleanup(func() { dockerdeploy.SensorSeccomp = saved })
	dockerdeploy.SensorSeccomp += " "
	_, b, _ := sensorSpec(sensorImageID)
	if a == b {
		t.Fatal("the spec hash does not change with the seccomp profile")
	}
}

func TestSensorEnsureLogsWarnings(t *testing.T) {
	f, c := newSensorFake(t)
	f.warnings = []string{"watch out"}
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, nil))
	if _, err := c.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "watch out") || !strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("log = %q", buf.String())
	}
}

func TestSensorSpecFollowsTheImage(t *testing.T) {
	_, a, _ := sensorSpec(sensorImageID)
	_, b, _ := sensorSpec("sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
	_, a2, _ := sensorSpec(sensorImageID)
	if a == b || a != a2 {
		t.Fatalf("spec hashes: %s %s %s", a, b, a2)
	}
}

func TestSensorEnsureLeavesAnExternalSensor(t *testing.T) {
	f, c := newSensorFake(t)
	f.exists, f.labels = true, map[string]string{"io.kestrelynx.runtime.exclude": "true"}
	st, err := c.Ensure(context.Background())
	if err != nil || st != SensorExternal {
		t.Fatalf("Ensure = %v, %v", st, err)
	}
	wantReqs(t, f, "GET /containers/"+sensorName+"/json")
}

func TestSensorEnsureSameSpec(t *testing.T) {
	t.Run("running", func(t *testing.T) {
		f, c := newSensorFake(t)
		f.exists, f.running = true, true
		f.labels = map[string]string{labelManaged: "sensor", labelSensorSpec: currentSpec(t)}
		if st, err := c.Ensure(context.Background()); err != nil || st != SensorManaged {
			t.Fatalf("Ensure = %v, %v", st, err)
		}
		wantReqs(t, f, "GET /containers/"+sensorName+"/json", "GET /containers/"+sensorSelfID+"/json")
	})
	t.Run("stopped", func(t *testing.T) {
		f, c := newSensorFake(t)
		f.exists = true
		f.labels = map[string]string{labelManaged: "sensor", labelSensorSpec: currentSpec(t)}
		if _, err := c.Ensure(context.Background()); err != nil {
			t.Fatal(err)
		}
		wantReqs(t, f, "GET /containers/"+sensorName+"/json", "GET /containers/"+sensorSelfID+"/json",
			"POST /containers/"+sensorNewID+"/start")
	})
}

func TestSensorEnsureReplacesAChangedSpec(t *testing.T) {
	f, c := newSensorFake(t)
	f.exists, f.running = true, true
	f.labels = map[string]string{labelManaged: "sensor", labelSensorSpec: sensorStaleSpec}
	if _, err := c.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantReqs(t, f,
		"GET /containers/"+sensorName+"/json",
		"GET /containers/"+sensorSelfID+"/json",
		"DELETE /containers/"+sensorNewID,
		"POST /containers/create",
		"POST /containers/"+sensorNewID+"/start")
	if q := f.queries[2]; q != "force=true" {
		t.Errorf("delete query = %q: it must force and must not remove volumes", q)
	}
}

func TestSensorEnsureRetriesOnceOnConflict(t *testing.T) {
	f, c := newSensorFake(t)
	f.createStatus = []int{409}
	if _, err := c.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.created) != 2 {
		t.Fatalf("%d creates, want 2", len(f.created))
	}

	f, c = newSensorFake(t)
	f.createStatus = []int{409, 409}
	_, err := c.Ensure(context.Background())
	if !hasStatus(err, 409) {
		t.Fatalf("got %v, want the 409 of the second try", err)
	}
	if len(f.created) != 2 {
		t.Fatalf("%d creates, want 2", len(f.created))
	}
}

func TestSensorEnsureNeedsItsOwnImage(t *testing.T) {
	f, c := newSensorFake(t)
	c.selfID = ""
	if _, err := c.Ensure(context.Background()); err == nil {
		t.Fatal("no error without the id of this container")
	}
	if len(f.created) != 0 {
		t.Fatal("a sensor was created without an image")
	}
}

func TestSensorRemove(t *testing.T) {
	t.Run("managed", func(t *testing.T) {
		f, c := newSensorFake(t)
		f.exists, f.labels = true, map[string]string{labelManaged: "sensor"}
		removed, err := c.Remove(context.Background())
		if err != nil || !removed {
			t.Fatalf("Remove = %v, %v", removed, err)
		}
		wantReqs(t, f, "GET /containers/"+sensorName+"/json", "DELETE /containers/"+sensorNewID)
		if q := f.queries[1]; q != "force=true" {
			t.Errorf("delete query = %q", q)
		}
	})
	t.Run("external", func(t *testing.T) {
		f, c := newSensorFake(t)
		f.exists, f.labels = true, map[string]string{}
		removed, err := c.Remove(context.Background())
		if err != nil || removed {
			t.Fatalf("Remove = %v, %v", removed, err)
		}
		wantReqs(t, f, "GET /containers/"+sensorName+"/json")
	})
	t.Run("none", func(t *testing.T) {
		f, c := newSensorFake(t)
		removed, err := c.Remove(context.Background())
		if err != nil || removed {
			t.Fatalf("Remove = %v, %v", removed, err)
		}
		wantReqs(t, f, "GET /containers/"+sensorName+"/json")
	})
}

type tarEntry struct {
	name string
	typ  byte
	size int64 // header size; the body is data
	data string
	link string
}

func tarBytes(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Size: e.size, Mode: 0o644, Linkname: e.link}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.size > 0 && int64(len(e.data)) == e.size {
			tw.Write([]byte(e.data))
		}
		if e.size > 0 && int64(len(e.data)) != e.size {
			// The header alone is enough for a test of the size check.
			break
		}
	}
	return buf.Bytes()
}

func TestSensorEvidence(t *testing.T) {
	serve := func(b []byte) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { w.Write(b) }
	}
	reg := func(name, data string) tarEntry {
		return tarEntry{name: name, typ: tar.TypeReg, size: int64(len(data)), data: data}
	}
	tests := []struct {
		name    string
		archive func(w http.ResponseWriter)
		want    string
		err     error
	}{
		{"ok", serve(tarBytes(t, reg("procfs.json", "hello"))), "hello", nil},
		{"directory prefix", serve(tarBytes(t, reg("x/procfs.json", "hello"))), "", evidence.ErrInvalid},
		{"dot prefix", serve(tarBytes(t, reg("./procfs.json", "hello"))), "", evidence.ErrInvalid},
		{"absolute", serve(tarBytes(t, reg("/procfs.json", "hello"))), "", evidence.ErrInvalid},
		{"dotdot", serve(tarBytes(t, reg("../procfs.json", "hello"))), "", evidence.ErrInvalid},
		{"hard link", serve(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeLink, link: "x"})), "", evidence.ErrInvalid},
		{"fifo", serve(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeFifo})), "", evidence.ErrInvalid},
		{"second entry", serve(tarBytes(t, reg("procfs.json", "hello"), reg("other", "x"))), "", evidence.ErrInvalid},
		{"second entry of the same name", serve(tarBytes(t, reg("procfs.json", "hello"), reg("procfs.json", "x"))), "", evidence.ErrInvalid},
		{"no such container or file", nil, "", evidence.ErrNotReporting},
		{"symlink", serve(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeSymlink, link: "/etc/passwd"})), "", evidence.ErrInvalid},
		{"directory", serve(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeDir})), "", evidence.ErrInvalid},
		{"other name", serve(tarBytes(t, reg("passwd", "hello"))), "", evidence.ErrInvalid},
		{"name only ends alike", serve(tarBytes(t, reg("notprocfs.json", "hello"))), "", evidence.ErrInvalid},
		{"too large", serve(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeReg, size: evidence.MaxFileBytes + 1, data: "x"})), "", evidence.ErrInvalid},
		{"empty tar", serve(tarBytes(t)), "", evidence.ErrInvalid},
		{"not a tar", serve([]byte("this is not a tar archive at all, it only has text in it")), "", evidence.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, c := newSensorFake(t)
			f.exists = true
			f.archive = tt.archive
			got, err := c.Evidence(context.Background())
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("got %v, want %v", err, tt.err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Fatalf("got %q, %v", got, err)
			}
			if q := f.queries[1]; q != "path=%2Fvar%2Flib%2Fkestrelynx-runtime%2Fprocfs.json" {
				t.Errorf("query = %q", q)
			}
		})
	}
}

func TestSensorEvidenceOtherStatusIsAnError(t *testing.T) {
	f, c := newSensorFake(t)
	f.exists = true
	f.archive = func(w http.ResponseWriter) { w.WriteHeader(500) }
	_, err := c.Evidence(context.Background())
	if err == nil || errors.Is(err, evidence.ErrNotReporting) || errors.Is(err, evidence.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

func TestSensorEvidenceReadsByContainerID(t *testing.T) {
	f, c := newSensorFake(t)
	f.exists = true
	f.archive = func(w http.ResponseWriter) {
		w.Write(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeReg, size: 2, data: "ok"}))
	}
	// Ensure holds the ID it found; the read goes to the ID without a lookup.
	f.labels = map[string]string{labelManaged: "sensor", labelSensorSpec: currentSpec(t)}
	f.running = true
	if _, err := c.Ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := len(f.seen())
	if _, err := c.Evidence(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantTail := "GET /containers/" + sensorNewID + "/archive"
	got := f.seen()[n:]
	if len(got) != 1 || got[0] != wantTail {
		t.Fatalf("requests after Ensure = %v, want only %s", got, wantTail)
	}
	if id := c.Identity(context.Background()); id != sensorNewID {
		t.Fatalf("Identity = %q", id)
	}
}

func TestSensorEvidenceLooksTheNameUpOnceAndAgainAfter404(t *testing.T) {
	f, c := newSensorFake(t)
	f.exists = true
	ok := true
	f.archive = func(w http.ResponseWriter) {
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Write(tarBytes(t, tarEntry{name: "procfs.json", typ: tar.TypeReg, size: 2, data: "ok"}))
	}
	for i := 0; i < 2; i++ {
		if _, err := c.Evidence(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	wantReqs(t, f, "GET /containers/"+sensorName+"/json", "GET /containers/"+sensorNewID+"/archive", "GET /containers/"+sensorNewID+"/archive")
	ok = false
	if _, err := c.Evidence(context.Background()); !errors.Is(err, evidence.ErrNotReporting) {
		t.Fatalf("got %v", err)
	}
	f.exists = false
	if _, err := c.Evidence(context.Background()); !errors.Is(err, evidence.ErrNotReporting) {
		t.Fatalf("got %v with no container", err)
	}
	if c.Identity(context.Background()) != "" {
		t.Fatal("Identity of a missing container is not empty")
	}
}

// The Sensor container this process keeps is listed under the reference of
// this process's own container: the two run one image, which is scanned and
// reported once. A container of another image, or one this process did not
// make, keeps what the daemon reports.
func TestRunningContainers_ManagedSensorTakesTheReferenceOfSelf(t *testing.T) {
	selfID := strings.Repeat("a", 64)
	managed := map[string]string{labelManaged: managedSensor}
	srv := serveContainers(t, []rawContainer{
		{Id: selfID, Image: "ghcr.io/kitsunetrail/kestrelynx:latest", ImageID: validID1, Names: []string{"/kestrelynx"}},
		{Id: strings.Repeat("b", 64), Image: validID1, ImageID: validID1, Names: []string{"/kestrelynx-sensor"}, Labels: managed},
		{Id: strings.Repeat("c", 64), Image: validID2, ImageID: validID2, Names: []string{"/older-sensor"}, Labels: managed},
		{Id: strings.Repeat("d", 64), Image: validID1, ImageID: validID1, Names: []string{"/by-hand"}},
	})
	c := newTestClient(srv)
	c.selfID = selfID
	c.listed.Store(true)
	cs, err := c.RunningContainers(context.Background())
	if err != nil {
		t.Fatalf("RunningContainers: %v", err)
	}
	got := map[string]string{}
	for _, ct := range cs {
		got[ct.Name] = ct.Image.Ref
	}
	want := map[string]string{
		"kestrelynx":        "ghcr.io/kitsunetrail/kestrelynx:latest",
		"kestrelynx-sensor": "ghcr.io/kitsunetrail/kestrelynx:latest",
		"older-sensor":      validID2,
		"by-hand":           validID1,
	}
	for name, ref := range want {
		if got[name] != ref {
			t.Errorf("%s is listed under %q, want %q", name, got[name], ref)
		}
	}
}
