package nodeevidence

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

const (
	nodeUID1   = "11111111-1111-1111-1111-111111111111"
	nodeUID2   = "22222222-2222-2222-2222-222222222222"
	relayUID   = "33333333-3333-3333-3333-333333333333"
	sensorUID  = "44444444-4444-4444-4444-444444444444"
	sensorUID2 = "55555555-5555-5555-5555-555555555555"
	bootID     = "66666666-6666-6666-6666-666666666666"
	goodToken  = "0123456789abcdef0123456789abcdef"
	sensorCID  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sensorCID2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// file builds the bytes of a Kubernetes evidence file.
func file(t *testing.T, node, session string, started time.Time, seq uint64, mod ...func(*evidence.Snapshot)) []byte {
	t.Helper()
	snap := evidence.Snapshot{
		Schema: evidence.SchemaKubernetes,
		Sensor: evidence.SensorInfo{
			Version: "dev", SessionID: session, SessionStartedAt: started, HeartbeatAt: started.Add(time.Duration(seq) * time.Second),
			IntervalSeconds: 30, Status: evidence.SensorOK, Events: evidence.EventsInfo{Status: evidence.EventsOK},
			Node: &evidence.NodeInfo{Name: node, BootID: bootID, PodUID: sensorUID, ContainerID: sensorCID}, Seq: seq,
		},
	}
	for _, m := range mod {
		m(&snap)
	}
	b, err := evidence.Encode(snap)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// relay is a relay Pod stood in for by a TLS test server.
type relay struct {
	srv      *httptest.Server
	body     atomic.Value // []byte
	status   atomic.Int64
	requests atomic.Int64
	token    atomic.Value // string
	handler  func(w http.ResponseWriter, r *http.Request) bool
}

func newRelay(t *testing.T) *relay {
	t.Helper()
	r := &relay{}
	r.status.Store(http.StatusOK)
	r.token.Store(goodToken)
	r.body.Store([]byte(nil))
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.requests.Add(1)
		if r.handler != nil && r.handler(w, req) {
			return
		}
		if req.URL.Path != "/v1/evidence" {
			http.NotFound(w, req)
			return
		}
		if req.Header.Get("Authorization") != "Bearer "+r.token.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if st := int(r.status.Load()); st != http.StatusOK {
			w.WriteHeader(st)
			return
		}
		w.Write(r.body.Load().([]byte))
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *relay) port(t *testing.T) int {
	t.Helper()
	_, p, err := net.SplitHostPort(r.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// collector builds a Collector that reaches r and keeps its files in dir.
func collector(t *testing.T, r *relay, dir string, now *time.Time) *Collector {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(goodToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{StoreDir: dir, Port: r.port(t), ServerName: "example.com", CAFile: "unused", TokenFile: tokenFile, Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	c.client = func() (*http.Client, error) {
		hc := r.srv.Client()
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return hc, nil
	}
	return c
}

func oneNode() []Node {
	return []Node{{Name: "node-a", UID: nodeUID1, Relays: []Relay{{PodName: "relay-x", PodUID: relayUID, IPs: []string{"127.0.0.1"}}},
		SensorPodUIDs: []string{sensorUID}, SensorRuns: []SensorRun{{PodUID: sensorUID, ContainerID: sensorCID}}}}
}

func lister(nodes ...[]Node) func(context.Context) ([]Node, error) {
	calls := 0
	return func(context.Context) ([]Node, error) {
		i := calls
		calls++
		if i >= len(nodes) {
			i = len(nodes) - 1
		}
		return append([]Node(nil), nodes[i]...), nil
	}
}

func collect(t *testing.T, c *Collector, list func(context.Context) ([]Node, error)) []NodeEvidence {
	t.Helper()
	res, err := c.Collect(context.Background(), list)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestCollectAdoptsKeepsAndReloads(t *testing.T) {
	r := newRelay(t)
	dir := t.TempDir()
	now := t0.Add(time.Minute)
	c := collector(t, r, dir, &now)
	r.body.Store(file(t, "node-a", "s1", t0, 1))

	res := collect(t, c, lister(oneNode()))
	if len(res) != 1 || res[0].State != StateAdopted || !res[0].New || res[0].Snapshot == nil || res[0].Snapshot.Sensor.Seq != 1 {
		t.Fatalf("first collection: %+v", res)
	}
	if res[0].NodeUID != nodeUID1 || res[0].NodeName != "node-a" {
		t.Fatalf("the result names %s/%s", res[0].NodeName, res[0].NodeUID)
	}

	// The same file again is held, not new.
	res = collect(t, c, lister(oneNode()))
	if res[0].State != StateAdopted || res[0].New || res[0].Snapshot.Sensor.Seq != 1 {
		t.Fatalf("the same file again: %+v", res[0])
	}

	// A later file of the session replaces it.
	r.body.Store(file(t, "node-a", "s1", t0, 5))
	res = collect(t, c, lister(oneNode()))
	if res[0].State != StateAdopted || !res[0].New || res[0].Snapshot.Sensor.Seq != 5 {
		t.Fatalf("a later file: %+v", res[0])
	}

	// Another Collector over the same directory holds it while the relay is
	// away: what was kept outlives the process.
	r.status.Store(http.StatusBadGateway)
	c2 := collector(t, r, dir, &now)
	res = collect(t, c2, lister(oneNode()))
	if res[0].State != StateFetchFailed || res[0].New || res[0].Snapshot == nil || res[0].Snapshot.Sensor.Seq != 5 {
		t.Fatalf("after a restart with the relay failing: %+v", res[0])
	}
	// What is held from before is not what this collection fetched.
	if res[0].Current() {
		t.Fatalf("evidence held behind a failed fetch counts as current")
	}
	// The relay says the node's file is not an evidence file.
	r.status.Store(http.StatusInternalServerError)
	if res = collect(t, c2, lister(oneNode())); res[0].State != StateInvalid || res[0].Current() || res[0].Snapshot == nil {
		t.Fatalf("a relay that reports an invalid file: %+v", res[0])
	}
	// Nothing fetched is left lying in the store.
	entries, _ := os.ReadDir(filepath.Join(dir, nodeUID1))
	for _, e := range entries {
		if e.Name() != unitFileName && e.Name() != listedFileName {
			t.Errorf("%s was left in the node's directory", e.Name())
		}
	}
}

func TestCollectKeepsSinceWhenANodeIsBound(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	r.body.Store(file(t, "node-a", "s1", t0, 1))
	res := collect(t, c, lister(oneNode()))
	first := res[0].BoundSince
	if !res[0].Current() || !first.Equal(now) {
		t.Fatalf("first file: %+v", res[0])
	}
	now = now.Add(time.Hour)
	r.body.Store(file(t, "node-a", "s1", t0, 2))
	if res = collect(t, c, lister(oneNode())); !res[0].BoundSince.Equal(first) || !res[0].New {
		t.Fatalf("a later file moved the time the node was bound: %+v", res[0])
	}
	r.body.Store(file(t, "node-a", "s2", t0.Add(30*time.Minute), 1, func(s *evidence.Snapshot) { s.Sensor.HeartbeatAt = now }))
	if res = collect(t, c, lister(oneNode())); !res[0].BoundSince.Equal(first) || !res[0].New {
		t.Fatalf("a new session moved the time the node was bound: %+v", res[0])
	}
	if res = collect(t, c, lister(oneNode())); !res[0].BoundSince.Equal(first) || res[0].New || !res[0].Current() {
		t.Fatalf("the same file again: %+v", res[0])
	}
}

func TestCollectDoesNotWriteOverEvidenceItCannotRead(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	dir := t.TempDir()
	c := collector(t, r, dir, &now)
	r.body.Store(file(t, "node-a", "s1", t0, 9))
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
		t.Fatalf("setup: %+v", res[0])
	}
	path := filepath.Join(dir, nodeUID1, unitFileName)
	good, _ := os.ReadFile(path)
	// Something is there under the file's name that cannot be read as a
	// file. An older file of the session must not take its place.
	os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	r.body.Store(file(t, "node-a", "s1", t0, 3))
	res := collect(t, c, lister(oneNode()))
	if res[0].State != StateStoreFailed || res[0].Snapshot != nil {
		t.Fatalf("kept evidence that cannot be read: %+v", res[0])
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		t.Fatalf("what was kept was replaced: %v", err)
	}
	os.Remove(path)
	os.WriteFile(path, good, 0o600)
	if res = collect(t, c, lister(oneNode())); res[0].State != StateInvalid || res[0].Snapshot.Sensor.Seq != 9 {
		t.Fatalf("with the kept evidence readable again: %+v", res[0])
	}
}

func TestCollectRemovesWhatAnInterruptedCollectionLeft(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	dir := t.TempDir()
	c := collector(t, r, dir, &now)
	nodeDir := filepath.Join(dir, nodeUID1)
	os.MkdirAll(nodeDir, 0o700)
	for _, name := range []string{pendingPrefix + "123", unitFileName + ".tmp-456"} {
		os.WriteFile(filepath.Join(nodeDir, name), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(nodeDir, "other"), []byte("x"), 0o600)
	r.status.Store(http.StatusNotFound)
	collect(t, c, lister(oneNode()))
	entries, _ := os.ReadDir(nodeDir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 || names[0] != listedFileName || names[1] != "other" {
		t.Fatalf("the node's directory holds %v", names)
	}
}

func TestCollectOrdersTheFilesOfANode(t *testing.T) {
	later := t0.Add(time.Hour)
	cases := []struct {
		name     string
		next     func(t *testing.T) []byte
		state    State
		heldSeq  uint64
		heldSess string
	}{
		{"an older file of the session", func(t *testing.T) []byte { return file(t, "node-a", "s1", t0, 3) }, StateInvalid, 5, "s1"},
		{"another file under the same number", func(t *testing.T) []byte {
			return file(t, "node-a", "s1", t0, 5, func(s *evidence.Snapshot) { s.Sensor.IntervalSeconds = 60 })
		}, StateInvalid, 5, "s1"},
		{"the session described differently", func(t *testing.T) []byte { return file(t, "node-a", "s1", later, 6) }, StateInvalid, 5, "s1"},
		{"a session that started later", func(t *testing.T) []byte { return file(t, "node-a", "s2", later, 1) }, StateAdopted, 1, "s2"},
		{"a session that did not start later, of a container that does not run", func(t *testing.T) []byte {
			return file(t, "node-a", "s0", t0, 9, func(s *evidence.Snapshot) { s.Sensor.Node.ContainerID = sensorCID2 })
		}, StateUnverified, 5, "s1"},
		{"a later number with an earlier heartbeat", func(t *testing.T) []byte {
			return file(t, "node-a", "s1", t0, 6, func(s *evidence.Snapshot) { s.Sensor.HeartbeatAt = t0.Add(time.Second) })
		}, StateInvalid, 5, "s1"},
		{"a later session heard from earlier, of a container that does not run", func(t *testing.T) []byte {
			return file(t, "node-a", "s2", t0.Add(2*time.Second), 1, func(s *evidence.Snapshot) {
				s.Sensor.HeartbeatAt, s.Sensor.Node.ContainerID = t0.Add(3*time.Second), sensorCID2
			})
		}, StateUnverified, 5, "s1"},
		{"a file without a session", func(t *testing.T) []byte { return file(t, "node-a", "", later, 1) }, StateInvalid, 5, "s1"},
		{"a file of another node", func(t *testing.T) []byte { return file(t, "node-b", "s1", t0, 6) }, StateInvalid, 5, "s1"},
		{"a Sensor Pod the node does not have", func(t *testing.T) []byte {
			return file(t, "node-a", "s1", t0, 6, func(s *evidence.Snapshot) { s.Sensor.Node.PodUID = sensorUID2 })
		}, StateUnverified, 5, "s1"},
		{"a file of the Docker format", func(t *testing.T) []byte {
			return file(t, "node-a", "s1", t0, 6, func(s *evidence.Snapshot) { s.Schema, s.Sensor.Node, s.Sensor.Seq = evidence.Schema, nil, 0 })
		}, StateInvalid, 5, "s1"},
		{"bytes that are no file", func(t *testing.T) []byte { return []byte("{}") }, StateInvalid, 5, "s1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t)
			now := later.Add(time.Minute)
			c := collector(t, r, t.TempDir(), &now)
			r.body.Store(file(t, "node-a", "s1", t0, 5))
			if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
				t.Fatalf("setup: %+v", res[0])
			}
			r.body.Store(tc.next(t))
			res := collect(t, c, lister(oneNode()))
			if res[0].State != tc.state {
				t.Fatalf("state = %s (%s), want %s", res[0].State, res[0].Detail, tc.state)
			}
			if res[0].Snapshot == nil || res[0].Snapshot.Sensor.Seq != tc.heldSeq || res[0].Snapshot.Sensor.SessionID != tc.heldSess {
				t.Fatalf("held: %+v", res[0].Snapshot)
			}
			if (tc.state == StateAdopted) != res[0].New {
				t.Fatalf("New = %v for state %s", res[0].New, res[0].State)
			}
		})
	}
}

func TestCollectNeverTakesAReplacedSessionAgain(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(3 * time.Hour)
	c := collector(t, r, t.TempDir(), &now)
	for _, b := range [][]byte{file(t, "node-a", "s1", t0, 5), file(t, "node-a", "s2", t0.Add(time.Hour), 1)} {
		r.body.Store(b)
		if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
			t.Fatalf("setup: %+v", res[0])
		}
	}
	// The first session again, with a number above anything seen and a start
	// time it now claims is the latest.
	r.body.Store(file(t, "node-a", "s1", t0.Add(2*time.Hour), 99))
	res := collect(t, c, lister(oneNode()))
	if res[0].State != StateInvalid || res[0].Snapshot.Sensor.SessionID != "s2" {
		t.Fatalf("a replaced session came back: %+v", res[0])
	}
}

func TestCollectBindsAFileToTheRelayItAsked(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	dir := t.TempDir()
	c := collector(t, r, dir, &now)
	r.body.Store(file(t, "node-a", "s1", t0, 1))

	replaced := oneNode()
	replaced[0].Relays[0].PodUID = sensorUID2
	res := collect(t, c, lister(oneNode(), replaced))
	if res[0].State != StateUnverified || res[0].Snapshot != nil {
		t.Fatalf("the relay Pod was replaced while it was asked: %+v", res[0])
	}
	if _, err := os.Stat(filepath.Join(dir, nodeUID1, unitFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file of a relay that is no longer the node's was kept: %v", err)
	}

	readdressed := oneNode()
	readdressed[0].Relays[0].IPs = []string{"127.0.0.2"}
	res = collect(t, c, lister(oneNode(), readdressed))
	if res[0].State != StateUnverified || res[0].Snapshot != nil {
		t.Fatalf("the relay Pod's address changed while it was asked: %+v", res[0])
	}

	gone := []Node{}
	res = collect(t, c, lister(oneNode(), gone))
	if res[0].State != StateUnverified {
		t.Fatalf("the node was gone after the fetch: %+v", res[0])
	}

	// A Sensor Pod that appears only in the second listing still counts.
	early := oneNode()
	early[0].SensorPodUIDs = nil
	res = collect(t, c, lister(early, oneNode()))
	if res[0].State != StateAdopted {
		t.Fatalf("a Sensor Pod listed after the fetch: %+v", res[0])
	}
}

func TestCollectStatesWithoutAFile(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	c.exclude["node-x"] = true

	two := oneNode()
	two[0].Relays = append(two[0].Relays, Relay{PodUID: sensorUID2, IPs: []string{"127.0.0.1"}})
	nodes := []Node{
		{Name: "node-none", UID: nodeUID2},
		{Name: "node-two", UID: two[0].UID, Relays: two[0].Relays},
		{Name: "node-x", UID: "77777777-7777-7777-7777-777777777777", Relays: oneNode()[0].Relays},
		{Name: "node-bad", UID: "../../etc", Relays: oneNode()[0].Relays},
	}
	res := collect(t, c, lister(nodes))
	want := map[string]State{"node-none": StateNoRelay, "node-two": StateFetchFailed, "node-x": StateExcluded, "node-bad": StateFetchFailed}
	for _, e := range res {
		if e.State != want[e.NodeName] {
			t.Errorf("%s: state %s (%s), want %s", e.NodeName, e.State, e.Detail, want[e.NodeName])
		}
	}
	if n := r.requests.Load(); n != 0 {
		t.Fatalf("%d requests were sent for nodes that are not asked", n)
	}

	r.status.Store(http.StatusNotFound)
	if res := collect(t, c, lister(oneNode())); res[0].State != StateNotReporting {
		t.Fatalf("a relay without a file: %+v", res[0])
	}
}

func TestCollectRetriesABusyRelayAndARotatedToken(t *testing.T) {
	busyDelay = time.Millisecond
	r := newRelay(t)
	now := t0.Add(time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	r.body.Store(file(t, "node-a", "s1", t0, 1))

	// Busy twice, then the file.
	var n atomic.Int64
	r.handler = func(w http.ResponseWriter, _ *http.Request) bool {
		if n.Add(1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
		t.Fatalf("busy twice: %+v", res[0])
	}
	// Busy every time.
	n.Store(-1000)
	before := r.requests.Load()
	if res := collect(t, c, lister(oneNode())); res[0].State != StateFetchFailed {
		t.Fatalf("always busy: %+v", res[0])
	}
	if got := r.requests.Load() - before; got != busyAttempts {
		t.Fatalf("a busy relay was asked %d times, want %d", got, busyAttempts)
	}
	r.handler = nil

	// The relay moved to a new token; the file on disk follows while the
	// collection runs.
	const next = "fedcba9876543210fedcba9876543210"
	r.token.Store(next)
	r.handler = func(_ http.ResponseWriter, req *http.Request) bool {
		if req.Header.Get("Authorization") == "Bearer "+goodToken {
			os.WriteFile(c.cfg.TokenFile, []byte(next), 0o600)
		}
		return false
	}
	r.body.Store(file(t, "node-a", "s1", t0, 2))
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted || res[0].Snapshot.Sensor.Seq != 2 {
		t.Fatalf("a rotated token: %+v", res[0])
	}
	// A token the relay refuses and the file does not replace.
	r.handler = nil
	r.token.Store("another-token-the-main-body-has-not")
	res := collect(t, c, lister(oneNode()))
	if res[0].State != StateFetchFailed || strings.Contains(res[0].Detail, next) || strings.Contains(res[0].Detail, goodToken) {
		t.Fatalf("a refused token: %+v", res[0])
	}
}

func TestCollectFollowsNoRedirectAndReadsNoMoreThanAFile(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	other := newRelay(t)
	other.body.Store(file(t, "node-a", "s1", t0, 1))
	r.handler = func(w http.ResponseWriter, req *http.Request) bool {
		http.Redirect(w, req, other.srv.URL+"/v1/evidence", http.StatusFound)
		return true
	}
	if res := collect(t, c, lister(oneNode())); res[0].State != StateFetchFailed || other.requests.Load() != 0 {
		t.Fatalf("a redirect: %+v, %d requests reached its target", res[0], other.requests.Load())
	}

	r.handler = nil
	maxBodyBytes = 1024
	defer func() { maxBodyBytes = evidence.MaxFileBytes }()
	r.body.Store(make([]byte, 1025))
	before := r.requests.Load()
	res := collect(t, c, lister(oneNode()))
	if res[0].State != StateInvalid {
		t.Fatalf("an answer larger than a file: %+v", res[0])
	}
	if got := r.requests.Load() - before; got != 1 {
		t.Fatalf("an answer larger than a file was asked for %d times", got)
	}
}

// Evidence counts as current only when the Sensor that wrote it is the one
// that runs on the node after the fetch.
func TestCollectTiesAFileToTheSensorThatRunsNow(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	r.body.Store(file(t, "node-a", "s1", t0, 1))

	restarted := oneNode()
	restarted[0].SensorRuns = []SensorRun{{PodUID: sensorUID, ContainerID: sensorCID2}}
	stopped := oneNode()
	stopped[0].SensorRuns = nil
	replaced := oneNode()
	replaced[0].SensorPodUIDs = []string{sensorUID, sensorUID2}
	replaced[0].SensorRuns = []SensorRun{{PodUID: sensorUID2, ContainerID: sensorCID}}

	cases := []struct {
		name    string
		after   []Node
		current bool
	}{
		{"the Sensor container that wrote it runs", oneNode(), true},
		{"the Sensor's container was started again", restarted, false},
		{"the Sensor does not run", stopped, false},
		{"another Sensor Pod runs", replaced, false},
	}
	for _, tc := range cases {
		res := collect(t, c, lister(oneNode(), tc.after))
		if res[0].State != StateAdopted || res[0].Snapshot == nil {
			t.Fatalf("%s: %+v", tc.name, res[0])
		}
		if res[0].Current() != tc.current {
			t.Errorf("%s: Current = %v, want %v", tc.name, res[0].Current(), tc.current)
		}
	}
}

// The session of the Sensor container that runs now takes the place of the
// one held, whatever the clocks said when the two started.
func TestCollectTakesTheRunningSensorsSessionAfterTheClockWentBack(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(30 * time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	r.body.Store(file(t, "node-a", "s1", t0.Add(10*time.Minute), 4))
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
		t.Fatalf("setup: %+v", res[0])
	}
	// The node's clock was set back and the Sensor was started again: its
	// new session says it started before the old one did.
	next := func(s *evidence.Snapshot) { s.Sensor.Node.ContainerID = sensorCID2 }
	r.body.Store(file(t, "node-a", "s2", t0.Add(time.Minute), 1, next))
	newRun := oneNode()
	newRun[0].SensorRuns = []SensorRun{{PodUID: sensorUID, ContainerID: sensorCID2}}
	res := collect(t, c, lister(newRun))
	if res[0].State != StateAdopted || !res[0].New || !res[0].Current() || res[0].Snapshot.Sensor.SessionID != "s2" {
		t.Fatalf("the running Sensor's session: %+v", res[0])
	}
	// The old session does not come back, and a session of a container that
	// does not run is still held to the order of the start times.
	r.body.Store(file(t, "node-a", "s1", t0.Add(10*time.Minute), 9))
	if res = collect(t, c, lister(newRun)); res[0].State != StateInvalid {
		t.Fatalf("the replaced session came back: %+v", res[0])
	}
	r.body.Store(file(t, "node-a", "s3", t0, 1, func(s *evidence.Snapshot) { s.Sensor.Node.ContainerID = sensorCID }))
	if res = collect(t, c, lister(newRun)); res[0].State != StateUnverified || res[0].Snapshot.Sensor.SessionID != "s2" {
		t.Fatalf("an earlier session of a container that does not run: %+v", res[0])
	}
}

// A clock that was set back does not make the kept file, and with it the
// order of the node's files, vanish.
func TestCollectKeepsTheOrderWhenTheClockGoesBack(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(20 * time.Minute)
	c := collector(t, r, t.TempDir(), &now)
	r.body.Store(file(t, "node-a", "s1", t0, 10, func(s *evidence.Snapshot) { s.Sensor.HeartbeatAt = t0.Add(19 * time.Minute) }))
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
		t.Fatalf("setup: %+v", res[0])
	}
	now = t0.Add(2 * time.Minute)
	r.body.Store(file(t, "node-a", "s1", t0, 1))
	res := collect(t, c, lister(oneNode()))
	if res[0].State != StateInvalid || res[0].Snapshot == nil || res[0].Snapshot.Sensor.Seq != 10 {
		t.Fatalf("an older file after the clock went back: %+v", res[0])
	}
	if res[0].Current() {
		t.Fatalf("the kept file counts as current")
	}
}

func TestCollectChecksTheRelayCertificateAgainstTheConfiguredName(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	r.body.Store(file(t, "node-a", "s1", t0, 1))
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	cert := r.srv.Certificate()
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte(goodToken), 0o600)

	for name, want := range map[string]State{"example.com": StateAdopted, "relay.other.example": StateFetchFailed} {
		c, err := New(Config{StoreDir: t.TempDir(), Port: r.port(t), ServerName: name, CAFile: caFile, TokenFile: tokenFile, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if res := collect(t, c, lister(oneNode())); res[0].State != want {
			t.Fatalf("server name %s: %+v, want %s", name, res[0], want)
		}
	}
	// A CA that did not sign the relay's certificate.
	otherCA := filepath.Join(t.TempDir(), "other.crt")
	other := httptest.NewTLSServer(http.NotFoundHandler())
	defer other.Close()
	_ = x509.NewCertPool()
	os.WriteFile(otherCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mustSelfSigned(t)}), 0o600)
	c, _ := New(Config{StoreDir: t.TempDir(), Port: r.port(t), ServerName: "example.com", CAFile: otherCA, TokenFile: tokenFile, Now: func() time.Time { return now }})
	if res := collect(t, c, lister(oneNode())); res[0].State != StateFetchFailed {
		t.Fatalf("an unknown CA: %+v", res[0])
	}
}

// A CA file may hold several certificates, as while the CA of the relays is
// being replaced; the relay's certificate may chain to any of them.
func TestCollectTrustsEveryCertificateOfTheCAFile(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	r.body.Store(file(t, "node-a", "s1", t0, 1))
	unrelated := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mustSelfSigned(t)})
	relayCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.srv.Certificate().Raw})
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte(goodToken), 0o600)
	for name, bundle := range map[string][]byte{
		"the matching one last":  append(append([]byte(nil), unrelated...), relayCA...),
		"the matching one first": append(append([]byte(nil), relayCA...), unrelated...),
	} {
		caFile := filepath.Join(t.TempDir(), "ca.crt")
		if err := os.WriteFile(caFile, bundle, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := New(Config{StoreDir: t.TempDir(), Port: r.port(t), ServerName: "example.com", CAFile: caFile, TokenFile: tokenFile, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
			t.Fatalf("%s: %+v", name, res[0])
		}
	}
}

func TestStoreIgnoresWhatDoesNotCheckOut(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	dir := t.TempDir()
	c := collector(t, r, dir, &now)
	r.body.Store(file(t, "node-a", "s1", t0, 4))
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
		t.Fatalf("setup: %+v", res[0])
	}
	path := filepath.Join(dir, nodeUID1, unitFileName)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r.status.Store(http.StatusInternalServerError)

	corrupt := map[string][]byte{
		"a flipped byte of the evidence": append(append([]byte(nil), good[:len(good)-80]...), append([]byte("X"), good[len(good)-79:]...)...),
		"a record of another node":       []byte(strings.Replace(string(good), nodeUID1, nodeUID2, 1)),
		"a record with another number":   []byte(strings.Replace(string(good), `"seq":4`, `"seq":7`, 1)),
		"no record line":                 good[strings.IndexByte(string(good), '\n')+1:],
		"an empty file":                  {},
	}
	for name, content := range corrupt {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if res := collect(t, c, lister(oneNode())); res[0].Snapshot != nil {
			t.Errorf("%s: the kept file was still used", name)
		}
	}
	// A file left by a write that did not finish does not stand in.
	os.Remove(path)
	os.WriteFile(filepath.Join(dir, nodeUID1, unitFileName+".tmp-123"), good, 0o600)
	if res := collect(t, c, lister(oneNode())); res[0].Snapshot != nil {
		t.Errorf("a temporary file was used as the kept one")
	}
	os.WriteFile(path, good, 0o600)
	if res := collect(t, c, lister(oneNode())); res[0].Snapshot == nil || res[0].Snapshot.Sensor.Seq != 4 {
		t.Errorf("the intact file is not used: %+v", res[0])
	}
}

func TestSweepDropsTheEvidenceOfNodesThatAreGone(t *testing.T) {
	r := newRelay(t)
	now := t0.Add(time.Minute)
	dir := t.TempDir()
	c := collector(t, r, dir, &now)
	r.body.Store(file(t, "node-a", "s1", t0, 1))
	if res := collect(t, c, lister(oneNode())); res[0].State != StateAdopted {
		t.Fatalf("setup: %+v", res[0])
	}
	os.WriteFile(filepath.Join(dir, "not-a-node"), []byte("x"), 0o600)

	// The node comes back under the same name as a new object: it starts
	// with nothing, and the old object's evidence is not read for it.
	reborn := oneNode()
	reborn[0].UID = nodeUID2
	r.status.Store(http.StatusNotFound)
	now = now.Add(time.Hour)
	res := collect(t, c, lister(reborn))
	if res[0].Snapshot != nil || res[0].State != StateNotReporting {
		t.Fatalf("a node of the same name with another UID: %+v", res[0])
	}
	if _, err := os.Stat(filepath.Join(dir, nodeUID1, unitFileName)); err != nil {
		t.Fatalf("the evidence of a node gone for an hour was dropped: %v", err)
	}

	now = now.Add(unlistedRetention + time.Hour)
	collect(t, c, lister(reborn))
	if _, err := os.Stat(filepath.Join(dir, nodeUID1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the evidence of a node gone for longer than the retention is still kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "not-a-node")); err != nil {
		t.Fatalf("an entry that is no node's directory was removed: %v", err)
	}
}

func TestCollectFailsOnlyWhenTheNodesCannotBeListed(t *testing.T) {
	r := newRelay(t)
	now := t0
	c := collector(t, r, t.TempDir(), &now)
	_, err := c.Collect(context.Background(), func(context.Context) ([]Node, error) { return nil, errors.New("api down") })
	if err == nil {
		t.Fatal("no error when the nodes could not be listed")
	}
	// The second listing failing leaves a fetched file unverified.
	r.body.Store(file(t, "node-a", "s1", t0, 1))
	calls := 0
	res, err := c.Collect(context.Background(), func(context.Context) ([]Node, error) {
		calls++
		if calls > 1 {
			return nil, errors.New("api down")
		}
		return oneNode(), nil
	})
	if err != nil || res[0].State != StateUnverified || res[0].Snapshot != nil {
		t.Fatalf("second listing failed: %+v %v", res, err)
	}
}

func TestNewChecksTheSettings(t *testing.T) {
	ok := Config{StoreDir: "d", Port: 8443, ServerName: "n", CAFile: "c", TokenFile: "t"}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no store": func(c *Config) { c.StoreDir = "" }, "port 0": func(c *Config) { c.Port = 0 }, "port 70000": func(c *Config) { c.Port = 70000 },
		"no name": func(c *Config) { c.ServerName = "" }, "no ca": func(c *Config) { c.CAFile = "" }, "no token": func(c *Config) { c.TokenFile = "" },
	} {
		cfg := ok
		mod(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
