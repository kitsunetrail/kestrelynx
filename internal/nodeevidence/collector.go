// Package nodeevidence brings the evidence the Sensors of a Kubernetes
// cluster write to the main body: for every node it asks the relay Pod of
// the node for the node's evidence file over TLS, checks what came back as
// input nobody vouches for, decides whether it is newer than what is held,
// and keeps the bytes it accepted on the main body's own volume.
//
// Nothing a file says of itself decides where it is kept or which node it
// counts for. The node is the one whose relay was asked, as the API placed
// that relay; the file must name that node and a Sensor Pod the API places
// on it, or it is not taken.
package nodeevidence

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

// Node is one node of the cluster as the API shows it, with the Pods that
// serve and write its evidence.
type Node struct {
	Name string
	UID  string
	// Relays are the relay Pods on the node that can be asked.
	Relays []Relay
	// SensorPodUIDs are the UIDs of the Sensor Pods the API places on the
	// node, the ones being replaced included.
	SensorPodUIDs []string
	// SensorRuns are the Sensor containers running on the node now.
	SensorRuns []SensorRun
}

// SensorRun is one running Sensor container: its Pod and the ID the runtime
// gave the container when it was started.
type SensorRun struct {
	PodUID      string
	ContainerID string
}

// Relay is one relay Pod.
type Relay struct {
	PodName string
	PodUID  string
	IPs     []string
}

// State says how the collection for one node went this time.
type State string

const (
	// StateAdopted: the node's evidence was fetched and is what is held now,
	// whether it was newer than what was held or the same file again.
	StateAdopted State = "adopted"
	// StateExcluded: the settings leave the node out; nothing was asked.
	StateExcluded State = "excluded"
	// StateNoRelay: the API places no relay Pod on the node that can be asked.
	StateNoRelay State = "no_relay"
	// StateNotReporting: the relay answered that the node has no evidence
	// file yet.
	StateNotReporting State = "not_reporting"
	// StateFetchFailed: the relay could not be reached, could not be
	// authenticated or did not answer with the file.
	StateFetchFailed State = "fetch_failed"
	// StateInvalid: what came back is not a valid evidence file of this
	// node, or contradicts what is held.
	StateInvalid State = "invalid"
	// StateUnverified: the file is well formed, but who wrote it or where it
	// stands in the order of the node's files cannot be told.
	StateUnverified State = "unverified"
	// StateStoreFailed: the file was accepted but could not be kept.
	StateStoreFailed State = "store_failed"
)

// NodeEvidence is the outcome for one node: how this collection went, and the
// evidence held for the node, which may be from an earlier collection.
type NodeEvidence struct {
	NodeName string
	NodeUID  string
	State    State
	// Detail says more about a State that is not StateAdopted. It never
	// holds a token or anything read from a response body.
	Detail string
	// Snapshot is the last evidence accepted for the node; nil when none is
	// held. Its own heartbeat says how old it is: neither this collection's
	// time nor the time it was kept does.
	Snapshot *evidence.Snapshot
	// New says Snapshot was accepted by this collection and differs from
	// what was held before.
	New bool
	// BoundSince is when evidence was first accepted for this node UID. An
	// observation the evidence says began earlier began before the main body
	// could tie the evidence to this Node object.
	BoundSince time.Time
	// OfRunningSensor says the file was written by the Sensor container that
	// the API shows running on the node after the fetch: the file names that
	// Pod and that container's ID, which a container has for one run only.
	OfRunningSensor bool
}

// Current says the evidence held for the node was fetched and accepted by
// this very collection and was written by the Sensor that runs on the node
// now. Evidence held from before, behind a collection that did not end with
// it, and the last file of a Sensor that has since been started again, still
// show what was seen in use; they do not show that nothing else was.
func (e NodeEvidence) Current() bool {
	return e.State == StateAdopted && e.Snapshot != nil && e.OfRunningSensor
}

// ofRunningSensor says whether a file was written by a Sensor container that
// runs now.
func ofRunningSensor(snap *evidence.Snapshot, runs []SensorRun) bool {
	for _, r := range runs {
		if r.PodUID == snap.Sensor.Node.PodUID && r.ContainerID != "" && r.ContainerID == snap.Sensor.Node.ContainerID {
			return true
		}
	}
	return false
}

// Config sets up a Collector.
type Config struct {
	// StoreDir is the directory on the main body's own volume the accepted
	// evidence is kept under, one directory per node UID.
	StoreDir string
	// Port is the port the relays listen on.
	Port int
	// ServerName is the name the relays' certificate is checked against.
	// The relays are reached by Pod IP, so the name is never taken from the
	// address.
	ServerName string
	// CAFile holds the certificates the relays' certificate must chain to,
	// and TokenFile the bearer token they accept. Both are read again for
	// every collection.
	CAFile    string
	TokenFile string
	// ExcludeNodes are names of nodes that are left out.
	ExcludeNodes []string
	// Now replaces time.Now in tests.
	Now func() time.Time
}

const (
	evidencePath = "/v1/evidence"
	// requestTimeout bounds one request to a relay from the first byte sent
	// to the last byte read.
	requestTimeout = 60 * time.Second
	// maxParallel is how many nodes are asked at once. A slow node holds one
	// of these and no more.
	maxParallel = 4
	// busyAttempts is how often a relay that answers "try again" is asked.
	busyAttempts = 3
	// maxTokenBytes bounds the token file.
	maxTokenBytes = 4096
	// unlistedRetention is how long the evidence of a node the API no longer
	// lists is kept.
	unlistedRetention = 7 * 24 * time.Hour
)

// busyDelay is the wait before a relay that answered "try again" is asked
// once more, and maxBodyBytes the most that is read of an answer. Variables
// so tests need neither wait nor send a file of the full size.
var (
	busyDelay    = 500 * time.Millisecond
	maxBodyBytes = evidence.MaxFileBytes
)

// Collector fetches, checks and keeps the evidence of the nodes.
type Collector struct {
	cfg     Config
	exclude map[string]bool
	// client replaces the HTTP client built from the settings, in tests.
	client func() (*http.Client, error)
}

// New checks the settings and returns a Collector. Nothing is contacted.
func New(cfg Config) (*Collector, error) {
	switch {
	case cfg.StoreDir == "":
		return nil, errors.New("nodeevidence: no directory to keep the evidence in")
	case cfg.Port < 1 || cfg.Port > 65535:
		return nil, fmt.Errorf("nodeevidence: port %d is out of range", cfg.Port)
	case cfg.ServerName == "":
		return nil, errors.New("nodeevidence: no server name to check the relays' certificate against")
	case cfg.CAFile == "" || cfg.TokenFile == "":
		return nil, errors.New("nodeevidence: the CA file and the token file are required")
	}
	c := &Collector{cfg: cfg, exclude: map[string]bool{}}
	for _, n := range cfg.ExcludeNodes {
		c.exclude[n] = true
	}
	return c, nil
}

func (c *Collector) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

// Collect runs one collection. list returns the nodes as the API shows them;
// it is called before anything is fetched and once more after, and a file is
// accepted only when the relay it came from is still the node's relay the
// second time, at the address that was asked: an answer from a Pod that was
// replaced, or from an address that passed to another Pod while the request
// ran, counts for no node. The result has one entry per node of the first
// listing, ordered by node name. An error is returned only when the first
// listing fails; whatever goes wrong for one node is that node's State.
func (c *Collector) Collect(ctx context.Context, list func(context.Context) ([]Node, error)) ([]NodeEvidence, error) {
	nodes, err := list(ctx)
	if err != nil {
		return nil, fmt.Errorf("nodeevidence: list the nodes: %w", err)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	now := c.now()
	c.removeLeftovers()

	fetched := make([]fetchResult, len(nodes))
	results := make([]NodeEvidence, len(nodes))
	var client *http.Client
	var token string
	var setupErr error
	if client, setupErr = c.httpClient(); setupErr == nil {
		defer client.CloseIdleConnections()
		token, setupErr = readToken(c.cfg.TokenFile)
	}
	// What a relay sent is kept on disk between the fetch and the decision
	// to accept it, not in memory: only maxParallel answers are held at
	// once, however many nodes there are. Whatever is left of them at the
	// end is removed.
	defer func() {
		for _, f := range fetched {
			if f.pending != "" {
				os.Remove(f.pending)
			}
		}
	}()

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParallel)
	for i, n := range nodes {
		results[i] = NodeEvidence{NodeName: n.Name, NodeUID: n.UID}
		switch {
		case c.exclude[n.Name]:
			fetched[i] = fetchResult{state: StateExcluded}
		case !validNodeUID(n.UID):
			fetched[i] = fetchResult{state: StateFetchFailed, detail: "the node has no usable UID"}
		case setupErr != nil:
			fetched[i] = fetchResult{state: StateFetchFailed, detail: setupErr.Error()}
		case len(n.Relays) == 0:
			fetched[i] = fetchResult{state: StateNoRelay}
		case len(n.Relays) > 1:
			// Two relays on one node are a deployment in the middle of a
			// change or a wrong one; which of them to believe is not for
			// this code to pick.
			fetched[i] = fetchResult{state: StateFetchFailed, detail: fmt.Sprintf("the node has %d relay Pods", len(n.Relays))}
		default:
			wg.Add(1)
			go func(i int, n Node) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				fetched[i] = c.fetch(ctx, client, &token, n)
			}(i, n)
		}
	}
	wg.Wait()

	// The second listing: who the relays are now.
	var after map[string]Node
	if again, err := list(ctx); err == nil {
		after = make(map[string]Node, len(again))
		for _, n := range again {
			after[n.UID] = n
		}
	}

	listed := map[string]bool{}
	for i, n := range nodes {
		res := &results[i]
		f := fetched[i]
		res.State, res.Detail = f.state, f.detail
		if validNodeUID(n.UID) {
			listed[n.UID] = true
			c.markListed(n.UID, now)
		}
		if f.state == StateExcluded || !validNodeUID(n.UID) {
			continue
		}
		held, heldState := c.load(n.UID, now)
		if held != nil {
			res.Snapshot, res.BoundSince = &held.snap, held.meta.BoundSince
		}
		if f.snap == nil {
			continue
		}
		if heldState == heldUnreadable {
			// What is kept could not be read just now. Whether the fetched
			// file is newer than it cannot be told, and it is not written
			// over on a guess.
			res.State, res.Detail = StateStoreFailed, "the evidence kept for the node could not be read"
			continue
		}
		if after == nil {
			res.State, res.Detail = StateUnverified, "the nodes could not be listed again after the fetch"
			continue
		}
		cur, still := after[n.UID]
		if !still || cur.Name != n.Name || len(cur.Relays) != 1 || cur.Relays[0].PodUID != f.relayUID || !contains(cur.Relays[0].IPs, f.relayIP) {
			res.State, res.Detail = StateUnverified, "the relay Pod of the node, or its address, changed while it was asked"
			continue
		}
		// A Sensor Pod of either listing counts: one that wrote the file and
		// was removed in between is still the node's.
		sensors := append(append([]string(nil), n.SensorPodUIDs...), cur.SensorPodUIDs...)
		// Whether the file is of the Sensor that runs now is read from the
		// second listing alone: a Sensor that was started again while its
		// last file was being fetched has not written that file.
		running := ofRunningSensor(f.snap, cur.SensorRuns)
		state, detail, isNew, bound := c.adopt(n, f, sensors, running, held, c.now())
		res.State, res.Detail = state, detail
		if isNew {
			res.Snapshot, res.New, res.BoundSince = f.snap, true, bound
		}
		res.OfRunningSensor = state == StateAdopted && running
	}
	c.sweep(listed, now)
	return results, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// fetchResult is what asking one relay gave: the decoded file with where its
// bytes wait on disk, or the State that says why there is none.
type fetchResult struct {
	state    State
	detail   string
	relayUID string
	relayIP  string
	// snap is the file decoded and checked as an evidence file, sum the
	// SHA-256 of its bytes and pending the file the bytes were written to.
	snap    *evidence.Snapshot
	sum     string
	pending string
}

// httpClient builds the client every relay of one collection is asked with.
// It trusts the CA file alone, checks every certificate against the one
// configured name, follows no redirect, uses no proxy and keeps no
// connection for the next request: a connection belongs to the Pod that had
// the address when it was opened.
func (c *Collector) httpClient() (*http.Client, error) {
	if c.client != nil {
		return c.client()
	}
	pem, err := os.ReadFile(c.cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read the CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the CA file holds no certificate")
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{RootCAs: pool, ServerName: c.cfg.ServerName, MinVersion: tls.VersionTLS13},
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  15 * time.Second,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// readToken reads the bearer token. A token is never part of an error.
func readToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read the token file: %w", errors.Unwrap(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	if err != nil {
		return "", errors.New("read the token file")
	}
	tok := strings.TrimSpace(string(b))
	if len(b) > maxTokenBytes || tok == "" || strings.ContainsAny(tok, "\r\n") {
		return "", errors.New("the token file holds no usable token")
	}
	return tok, nil
}

// decodeMu lets one answer be decoded at a time: decoding is where an answer
// takes the most memory, and what it takes is the sender's to choose within
// the size an evidence file may have.
var decodeMu sync.Mutex

// fetch asks the relay of a node for the node's file, checks that what came
// back is an evidence file, and puts its bytes aside on disk. The first
// address of the Pod is used. A relay that says the file is being written or
// that it is busy, a connection that fails and an answer whose trailer does
// not agree with its body are each tried again a few times; a relay that
// refuses the token is asked once more when the token file holds another
// token by then.
func (c *Collector) fetch(ctx context.Context, client *http.Client, token *string, n Node) fetchResult {
	relay := n.Relays[0]
	if len(relay.IPs) == 0 {
		return fetchResult{state: StateNoRelay}
	}
	ip := relay.IPs[0]
	url := "https://" + net.JoinHostPort(ip, strconv.Itoa(c.cfg.Port)) + evidencePath
	tok := *token
	rereadToken := false
	fail := func(state State, detail string) fetchResult {
		return fetchResult{state: state, detail: detail, relayUID: relay.PodUID, relayIP: ip}
	}
	for attempt := 1; ; attempt++ {
		status, data, problem := c.get(ctx, client, url, tok)
		retry := false
		switch {
		case problem == tooLarge:
			// The relay sent more than a file may hold: that is an answer,
			// and not one of an evidence file.
			return fail(StateInvalid, problem)
		case problem != "":
			if attempt >= busyAttempts {
				return fail(StateFetchFailed, problem)
			}
			retry = true
		case status == http.StatusOK:
			// The file is held to the time it arrived at, not to the time
			// the collection began: nodes that waited for their turn would
			// otherwise find their newest heartbeat in the future.
			decodeMu.Lock()
			snap, err := evidence.Decode(data, c.now(), evidence.SchemaKubernetes)
			decodeMu.Unlock()
			if errors.Is(err, evidence.ErrTorn) && attempt < busyAttempts {
				retry = true
				break
			}
			if err != nil {
				return fail(StateInvalid, describeInvalid(err))
			}
			sum := sha256.Sum256(data)
			pending, err := c.putAside(n.UID, data)
			if err != nil {
				return fail(StateStoreFailed, "the fetched file could not be written to the store")
			}
			return fetchResult{state: StateAdopted, relayUID: relay.PodUID, relayIP: ip, snap: &snap, sum: hex.EncodeToString(sum[:]), pending: pending}
		case status == http.StatusNotFound:
			return fail(StateNotReporting, "")
		case status == http.StatusInternalServerError:
			// The relay found something under the file's name that is not
			// an evidence file.
			return fail(StateInvalid, "the relay reports that the node's file is not an evidence file")
		case status == http.StatusUnauthorized && !rereadToken:
			rereadToken = true
			fresh, terr := readToken(c.cfg.TokenFile)
			if terr != nil || fresh == tok {
				return fail(StateFetchFailed, "the relay refused the token")
			}
			tok = fresh
			continue
		case status == http.StatusServiceUnavailable && attempt < busyAttempts:
			retry = true
		case status == http.StatusUnauthorized:
			return fail(StateFetchFailed, "the relay refused the token")
		default:
			return fail(StateFetchFailed, fmt.Sprintf("the relay answered %d", status))
		}
		if retry {
			select {
			case <-ctx.Done():
				return fail(StateFetchFailed, "cancelled")
			case <-time.After(busyDelay):
			}
		}
	}
}

// get sends one request and reads the answer, never more than an evidence
// file may hold. The body of an answer that is not the file is not read.
// problem says, in fixed words, what went wrong with the connection; nothing
// the other side sent is part of it.
func (c *Collector) get(ctx context.Context, client *http.Client, url, token string) (status int, data []byte, problem string) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, "the request could not be built"
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, transportProblem(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, ""
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, int64(maxBodyBytes)+1))
	if err != nil {
		return 0, nil, "the relay's answer could not be read to its end"
	}
	if len(data) > maxBodyBytes {
		return 0, nil, tooLarge
	}
	return resp.StatusCode, data, ""
}

// tooLarge is get's word for an answer that does not end where a file must.
const tooLarge = "the relay's answer is larger than an evidence file may be"

// transportProblem words a failed request by its kind alone. The error of
// the HTTP client can carry the address that was asked and text the other
// side sent, neither of which belongs in a log.
func transportProblem(err error) string {
	var certErr *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	var unknownCA x509.UnknownAuthorityError
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "the relay did not answer in time"
	case errors.As(err, &certErr), errors.As(err, &hostErr), errors.As(err, &unknownCA):
		return "the relay's certificate was not accepted"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return "the relay could not be connected to"
	}
	return "the exchange with the relay failed"
}

// adopt decides whether the file fetched for a node is the node's evidence
// and no older than what is held, and keeps it when it is. running says the
// file is of the Sensor container that runs on the node now. It returns the
// State of the node, whether the fetched file is now the one held, and since
// when evidence has been held for the node UID.
func (c *Collector) adopt(n Node, f fetchResult, sensorPodUIDs []string, running bool, held *unit, now time.Time) (state State, detail string, isNew bool, bound time.Time) {
	snap := f.snap
	node := snap.Sensor.Node
	if node.Name != n.Name {
		return StateInvalid, "the file was written on another node", false, time.Time{}
	}
	if !contains(sensorPodUIDs, node.PodUID) {
		return StateUnverified, "the file was written by a Sensor Pod the API does not place on the node", false, time.Time{}
	}

	m := meta{
		NodeName: n.Name, NodeUID: n.UID, RelayPodUID: f.relayUID, SensorPodUID: node.PodUID,
		SessionID: snap.Sensor.SessionID, SessionStartedAt: snap.Sensor.SessionStartedAt, Seq: snap.Sensor.Seq,
		HeartbeatAt: snap.Sensor.HeartbeatAt, BootID: node.BootID, SHA256: f.sum, AdoptedAt: now, BoundSince: now,
	}
	if held != nil {
		h := held.meta
		m.Retired, m.BoundSince = h.Retired, h.BoundSince
		switch {
		case h.SessionID == m.SessionID && m.Seq == h.Seq && m.SHA256 == h.SHA256:
			// The same file again. What is held stays as it is: its own
			// heartbeat ages, and fetching it twice does not make it newer.
			return StateAdopted, "", false, h.BoundSince
		case h.SessionID == m.SessionID && m.Seq == h.Seq:
			return StateInvalid, "the file differs from the one held under the same number of the same session", false, time.Time{}
		case h.SessionID == m.SessionID && m.Seq < h.Seq:
			return StateInvalid, "the file is older than the one held of the same session", false, time.Time{}
		case h.SessionID == m.SessionID:
			if !m.SessionStartedAt.Equal(h.SessionStartedAt) || m.BootID != h.BootID || m.SensorPodUID != h.SensorPodUID {
				return StateInvalid, "the file names the session held and describes it differently", false, time.Time{}
			}
			if m.HeartbeatAt.Before(h.HeartbeatAt) {
				return StateInvalid, "the file has a later number than the one held and an earlier heartbeat", false, time.Time{}
			}
		default:
			for _, id := range h.Retired {
				if id == m.SessionID {
					return StateInvalid, "the file is of a session that was already replaced", false, time.Time{}
				}
			}
			// Another session is the later one when it is the session of the
			// Sensor container the API shows running on the node now: the
			// one held is then of a run that is over, whatever the clocks
			// said when the two started. Without that, it is taken for the
			// later one only when it says it started after the one held did
			// and has been heard from no earlier; the order of arrival says
			// nothing.
			if !running && (!m.SessionStartedAt.After(h.SessionStartedAt) || m.HeartbeatAt.Before(h.HeartbeatAt)) {
				return StateUnverified, "the file is of another session that cannot be placed after the one held", false, time.Time{}
			}
			m.Retired = append(append([]string(nil), h.Retired...), h.SessionID)
			if len(m.Retired) > maxRetired {
				m.Retired = m.Retired[len(m.Retired)-maxRetired:]
			}
		}
	}
	if err := c.store(n.UID, m, f.pending); err != nil {
		return StateStoreFailed, "the file could not be kept", false, time.Time{}
	}
	return StateAdopted, "", true, m.BoundSince
}

// describeInvalid words why bytes are not an evidence file. The words are
// fixed: an error of the decoder may quote what the file holds.
func describeInvalid(err error) string {
	if errors.Is(err, evidence.ErrTorn) {
		return "the file's trailer does not agree with its body"
	}
	return "the file failed validation"
}
