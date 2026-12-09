package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testBootID = "de9b7de4-609c-4d15-bd68-302e1a69e083"
	testPodUID = "b660b6ae-7aad-497c-be5e-02e09d0042b3"
	testCID    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// testSensorCID is the container the Sensor itself runs in.
	testSensorCID = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

var formatNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func kubeSnapshot() Snapshot {
	return Snapshot{
		Schema: SchemaKubernetes,
		Sensor: SensorInfo{
			SessionID: "s1", SessionStartedAt: formatNow.Add(-time.Hour), HeartbeatAt: formatNow, IntervalSeconds: 30,
			Status: SensorOK, Events: EventsInfo{Status: EventsOK},
			Node: &NodeInfo{Name: "node-a", BootID: testBootID, PodUID: testPodUID, ContainerID: testSensorCID}, Seq: 3,
		},
		Generations: []Generation{{
			Container: ContainerRef{Runtime: RuntimeContainerd, ID: testCID, PodUID: testPodUID},
			Init:      InitProcess{PID: 10, Starttime: 100}, StartedAt: formatNow.Add(-time.Minute), LastVerifiedAt: formatNow,
			State: StateObserving, PackageDB: PackageDBInfo{Status: DBStatusOK}, EventsCoverage: CoverageSinceStart,
		}},
	}
}

func decodeAs(t *testing.T, snap Snapshot, schema int) (Snapshot, error) {
	t.Helper()
	b, err := Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	return Decode(b, formatNow, schema)
}

func TestKubernetesFormatIsValidated(t *testing.T) {
	if got, err := decodeAs(t, kubeSnapshot(), SchemaKubernetes); err != nil || got.Sensor.Node.Name != "node-a" || got.Sensor.Seq != 3 || got.Generations[0].Container.PodUID != testPodUID {
		t.Fatalf("a well formed file: %+v %v", got, err)
	}
	cases := map[string]func(*Snapshot){
		"no node":                         func(s *Snapshot) { s.Sensor.Node = nil },
		"no number":                       func(s *Snapshot) { s.Sensor.Seq = 0 },
		"no session":                      func(s *Snapshot) { s.Sensor.SessionID = "" },
		"no session start":                func(s *Snapshot) { s.Sensor.SessionStartedAt = time.Time{} },
		"a heartbeat before the start":    func(s *Snapshot) { s.Sensor.HeartbeatAt = s.Sensor.SessionStartedAt.Add(-time.Second) },
		"a node name of dots":             func(s *Snapshot) { s.Sensor.Node.Name = "a..b" },
		"a node name that starts badly":   func(s *Snapshot) { s.Sensor.Node.Name = "-node" },
		"a node name in upper case":       func(s *Snapshot) { s.Sensor.Node.Name = "Node" },
		"an empty node name":              func(s *Snapshot) { s.Sensor.Node.Name = "" },
		"a boot ID of another shape":      func(s *Snapshot) { s.Sensor.Node.BootID = "de9b7de4609c4d15bd68302e1a69e083" },
		"no Pod of the Sensor":            func(s *Snapshot) { s.Sensor.Node.PodUID = "" },
		"no container of the Sensor":      func(s *Snapshot) { s.Sensor.Node.ContainerID = "" },
		"a container ID of another shape": func(s *Snapshot) { s.Sensor.Node.ContainerID = "sensor" },
		"a container without a Pod":       func(s *Snapshot) { s.Generations[0].Container.PodUID = "" },
		"a Pod UID of another shape":      func(s *Snapshot) { s.Generations[0].Container.PodUID = "pod-1" },
		"a Docker container":              func(s *Snapshot) { s.Generations[0].Container.Runtime = RuntimeDocker },
		"a short container ID":            func(s *Snapshot) { s.Generations[0].Container.ID = testCID[:63] },
	}
	for name, mod := range cases {
		s := kubeSnapshot()
		mod(&s)
		if _, err := decodeAs(t, s, SchemaKubernetes); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want invalid", name, err)
		}
	}
	// A static Pod's UID is the hash of its definition.
	s := kubeSnapshot()
	s.Generations[0].Container.PodUID = "0123456789abcdef0123456789abcdef"
	if _, err := decodeAs(t, s, SchemaKubernetes); err != nil {
		t.Errorf("a static Pod's UID: %v", err)
	}
}

func TestAReaderTakesOnlyItsOwnFormat(t *testing.T) {
	kube := kubeSnapshot()
	if _, err := decodeAs(t, kube, Schema); !errors.Is(err, ErrInvalid) {
		t.Errorf("a Kubernetes file read as a Docker one: %v", err)
	}
	dockerSnap := kubeSnapshot()
	dockerSnap.Schema = Schema
	dockerSnap.Generations[0].Container.Runtime = RuntimeDocker
	if _, err := decodeAs(t, dockerSnap, SchemaKubernetes); !errors.Is(err, ErrInvalid) {
		t.Errorf("a Docker file read as a Kubernetes one: %v", err)
	}
	// In a Docker file the keys of the other format are keys it does not
	// have: they are ignored, as they were before the other format existed.
	got, err := decodeAs(t, dockerSnap, Schema)
	if err != nil {
		t.Fatalf("a Docker file that carries the other format's keys: %v", err)
	}
	if got.Sensor.Node != nil || got.Sensor.Seq != 0 || got.Generations[0].Container.PodUID != "" {
		t.Errorf("the other format's keys were kept: %+v", got)
	}
	// A containerd container is not a Docker file's.
	dockerSnap.Generations[0].Container.Runtime = RuntimeContainerd
	if _, err := decodeAs(t, dockerSnap, Schema); !errors.Is(err, ErrInvalid) {
		t.Errorf("a containerd container in a Docker file: %v", err)
	}
}

// The value Read falls back to when the file is caught mid-write twice must
// be of the reader's own format.
func TestReadDoesNotFallBackToAnotherFormat(t *testing.T) {
	dir := t.TempDir()
	good, err := Encode(kubeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	torn := append([]byte(nil), good...)
	torn[10] ^= 1
	if err := writeFileForTest(dir, torn); err != nil {
		t.Fatal(err)
	}
	prev := kubeSnapshot()
	r := Reader{Dir: dir, Schema: SchemaKubernetes}
	if got, err := r.Read(formatNow, &prev); err != nil || got.Sensor.Seq != 3 {
		t.Fatalf("a previous value of the reader's format: %+v %v", got, err)
	}
	other := Reader{Dir: dir}
	if _, err := other.Read(formatNow, &prev); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a previous value of another format stood in: %v", err)
	}
}

func writeFileForTest(dir string, data []byte) error {
	return os.WriteFile(filepath.Join(dir, FileName), data, 0o644)
}

// rawFile wraps a JSON body in the trailer of an evidence file.
func rawFile(body string) []byte {
	sum := sha256.Sum256([]byte(body))
	return []byte(fmt.Sprintf("%s\n%slength=%d sha256=%x\n", body, trailerPrefix, len(body), sum))
}

// A Docker file is read as it always was: keys the format does not have are
// skipped whatever they hold, and the keys it reserved keep their type.
func TestDockerFormatSkipsKeysItDoesNotHave(t *testing.T) {
	const sensor = `"sensor":{"session_id":"s","interval_seconds":30,"status":"ok","events":{"status":"ok"}`
	gen := func(container string) string {
		return `"generations":[{"container":{"runtime":"docker","id":"` + testCID + `"` + container + `},"init":{"pid":1,"starttime":1},"state":"observing","package_db":{"status":"ok"},"events_coverage":"none"}]`
	}
	accepted := map[string]string{
		"nothing extra":             `{"schema":1,` + sensor + `},` + gen("") + `}`,
		"a number that is a string": `{"schema":1,` + sensor + `,"seq":"old"},` + gen("") + `}`,
		"a node that is a list":     `{"schema":1,` + sensor + `,"node":[],"seq":{}},` + gen("") + `}`,
		"a Pod that is an object":   `{"schema":1,` + sensor + `},` + gen(`,"pod_uid":{}`) + `}`,
		"well formed keys":          `{"schema":1,` + sensor + `,"seq":7,"node":{"name":"n","boot_id":"b","pod_uid":"p"}},` + gen(`,"pod_uid":"p","namespace":"ns"`) + `}`,
		"an unknown key":            `{"schema":1,"extra":[1,2],` + sensor + `},` + gen("") + `}`,
	}
	for name, body := range accepted {
		snap, err := Decode(rawFile(body), formatNow, Schema)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if snap.Sensor.Node != nil || snap.Sensor.Seq != 0 || len(snap.Generations) != 1 || snap.Generations[0].Container.PodUID != "" || snap.Generations[0].Container.ID != testCID {
			t.Errorf("%s: read as %+v", name, snap)
		}
	}
	// The keys the format reserved for the names of Kubernetes objects were
	// strings in it, and a file that gives them another type is refused as
	// it was.
	if _, err := Decode(rawFile(`{"schema":1,`+sensor+`},`+gen(`,"namespace":{}`)+`}`), formatNow, Schema); !errors.Is(err, ErrInvalid) {
		t.Errorf("a reserved key of another type: %v", err)
	}
}

func TestKubernetesFileShapeIsBoundedBeforeItIsRead(t *testing.T) {
	sensor := `"sensor":{"session_id":"s","session_started_at":"2026-12-09T11:00:00Z","heartbeat_at":"2026-12-09T12:00:00Z","interval_seconds":30,"status":"ok","events":{"status":"ok"},"node":{"name":"n","boot_id":"` + testBootID + `","pod_uid":"` + testPodUID + `","container_id":"` + testSensorCID + `"},"seq":1}`
	many := func(n int) string { return strings.TrimSuffix(strings.Repeat("{},", n), ",") }
	cases := map[string]string{
		"too many generations":      `{"schema":2,` + sensor + `,"generations":[` + many(maxGenerations+1) + `]}`,
		"too long an array inside":  `{"schema":2,` + sensor + `,"generations":[{"os_packages":[` + many(maxEntitiesPerGeneration+1) + `]}]}`,
		"too long a nested array":   `{"schema":2,` + sensor + `,"generations":[{"x":{"y":[[` + many(maxEntitiesPerGeneration+1) + `]]}}]}`,
		"generations before sensor": `{"schema":2,"generations":[` + many(maxGenerations+1) + `],` + sensor + `}`,
	}
	for name, body := range cases {
		if err := checkShape([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: checkShape = %v, want invalid", name, err)
		}
		if _, err := Decode(rawFile(body), formatNow, SchemaKubernetes); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Decode = %v, want invalid", name, err)
		}
	}
	// A key named like the list of generations deeper down is an array like
	// any other.
	deep := `{"schema":2,` + sensor + `,"generations":[{"generations":[` + many(maxGenerations+1) + `]}]}`
	if err := checkShape([]byte(deep)); err != nil {
		t.Errorf("an inner array within its own bound: %v", err)
	}
	// Keys are matched the way the full read matches them: without regard to
	// case.
	if err := checkShape([]byte(`{"schema":2,` + sensor + `,"GENERATIONS":[` + many(maxGenerations+1) + `]}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("the list of generations under a key in upper case: %v", err)
	}
	// A number no float holds, under a key the format does not have, is a
	// value the full read skips; the walk goes on past it and still counts.
	huge := `{"schema":2,"x":1e999999,` + sensor + `,"generations":[` + many(maxGenerations+1) + `]}`
	if err := checkShape([]byte(huge)); !errors.Is(err, ErrInvalid) {
		t.Errorf("too many generations after a huge number: %v", err)
	}
	if err := checkShape([]byte(`{"schema":2,"x":1e999999,` + sensor + `,"generations":[]}`)); err != nil {
		t.Errorf("a huge number alone: %v", err)
	}
	// A kinds object holds a handful of entries, however cheap more would be.
	kinds := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"k%d":{}`, i)
		}
		return b.String()
	}
	for _, key := range []string{"kinds", "Kinds"} {
		over := `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"` + key + `":{` + kinds(maxKindsEntries+1) + `}}]}]}`
		if err := checkShape([]byte(over)); !errors.Is(err, ErrInvalid) {
			t.Errorf("a %s object with too many entries: %v", key, err)
		}
	}
	if err := checkShape([]byte(`{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"kinds":{` + kinds(maxKindsEntries) + `}}]}]}`)); err != nil {
		t.Errorf("a kinds object at its bound: %v", err)
	}
	// One record has one kinds object: a second one's entries would be added
	// to the first's when the file is read.
	for _, second := range []string{"kinds", "KINDS"} {
		twice := `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"kinds":{` + kinds(2) + `},"` + second + `":{` + kinds(2) + `}}]}]}`
		if err := checkShape([]byte(twice)); !errors.Is(err, ErrInvalid) {
			t.Errorf("a record with kinds and %s: %v", second, err)
		}
	}
	two := `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"kinds":{` + kinds(2) + `}},{"kinds":{` + kinds(2) + `}}]}]}`
	if err := checkShape([]byte(two)); err != nil {
		t.Errorf("two records with a kinds object each: %v", err)
	}
	// A list given twice is read as one list whose records are built from
	// both: each field of the format is given once.
	for name, body := range map[string]string{
		"two lists of packages":     `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"kinds":{` + kinds(maxKindsEntries) + `}}],"OS_PACKAGES":[{"kinds":{` + kinds(maxKindsEntries) + `}}]}]}`,
		"two lists of generations":  `{"schema":2,` + sensor + `,"generations":[{}],"Generations":[{}]}`,
		"two sensors":               `{"schema":2,` + sensor + `,` + sensor + `,"generations":[]}`,
		"two lists of observations": `{"schema":2,` + sensor + `,"generations":[{"executables":[{"observations":[{}],"observations":[{}]}]}]}`,
	} {
		if err := checkShape([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The full read takes the long s for "s" and the Kelvin sign for "k":
	// a list under such a spelling is the same field given again.
	for name, body := range map[string]string{
		"packages under a long s":             `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"kinds":{` + kinds(maxKindsEntries) + `}}],"oſ_packageſ":[{"kinds":{` + kinds(maxKindsEntries) + `}}]}]}`,
		"kinds under a Kelvin sign":           `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"kinds":{` + kinds(2) + `},"Kinds":{` + kinds(2) + `}}]}]}`,
		"too many kinds under a Kelvin sign":  `{"schema":2,` + sensor + `,"generations":[{"os_packages":[{"KINDS":{` + kinds(maxKindsEntries+1) + `}}]}]}`,
		"too many generations under a long s": `{"schema":2,` + sensor + `,"generationſ":[` + many(maxGenerations+1) + `]}`,
	} {
		if err := checkShape([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The spellings above are the ones the full read takes for the fields.
	var probe struct {
		Generations []struct {
			OSPackages []struct{} `json:"os_packages"`
		} `json:"generations"`
	}
	if err := json.Unmarshal([]byte(`{"generationſ":[{"oſ_packageſ":[{}]}]}`), &probe); err != nil || len(probe.Generations) != 1 || len(probe.Generations[0].OSPackages) != 1 {
		t.Fatalf("the read does not fold the long s as this test assumes: %+v %v", probe, err)
	}
	// A key the format does not have may repeat: the full read skips it.
	if err := checkShape([]byte(`{"schema":2,"x":1,"x":2,` + sensor + `,"generations":[]}`)); err != nil {
		t.Errorf("a repeated key the format does not have: %v", err)
	}
	// A walk that cannot be followed to the end refuses the file.
	if err := checkShape([]byte(`{"schema":2,"generations":[{},{}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a file that ends early: %v", err)
	}
	b, err := Encode(kubeSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkShape(b[:bytes.LastIndex(b, []byte("\n"+trailerPrefix))]); err != nil {
		t.Errorf("a well formed file: %v", err)
	}
}

func TestFormatFieldNamesCoverTheFormat(t *testing.T) {
	for _, name := range []string{"schema", "sensor", "generations", "node", "seq", "container_id", "container", "pod_uid", "os_packages", "unavailable",
		"executables", "kinds", "observations", "listeners", "package_db", "no_file_list", "parse_failed", "events", "isolation", "first_seen"} {
		if !formatFieldNames[name] {
			t.Errorf("%q is not among the names of the format's fields", name)
		}
	}
}

// What follows the trailer's marker is not looked at beyond the length a
// trailer has, and is not repeated in the error.
func TestTrailerIsAShortLine(t *testing.T) {
	long := []byte("{}\n" + trailerPrefix + strings.Repeat("a ", 1<<20))
	err := CheckFile(long)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("a trailer of a megabyte: %v", err)
	}
	if len(err.Error()) > 300 {
		t.Fatalf("the error repeats the input: %d bytes", len(err.Error()))
	}
	secret := []byte("{}\n" + trailerPrefix + "length=x sha256=token-abc")
	if err := CheckFile(secret); err == nil || strings.Contains(err.Error(), "token-abc") {
		t.Fatalf("the error of a malformed trailer: %v", err)
	}
	if err := CheckFile(rawFile(`{"schema":2}`)); err != nil {
		t.Fatalf("a well formed trailer: %v", err)
	}
}
