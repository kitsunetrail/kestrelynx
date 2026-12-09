package nodeevidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

// The evidence of a node is kept as one file, <store>/<node UID>/evidence:
// a line of JSON that says where the bytes came from and where they stand in
// the order of the node's files, then the bytes of the evidence file exactly
// as the relay sent them. One file, replaced by a rename, so that what is
// read back is always a whole pair: the bytes of one fetch with the record
// of that same fetch.
const (
	unitFileName   = "evidence"
	listedFileName = "listed"
	// pendingPrefix starts the name of a fetched file that waits to be
	// accepted.
	pendingPrefix = "fetched-"
	// maxMetaBytes bounds the first line of a kept file.
	maxMetaBytes = 64 << 10
	// maxRetired is how many replaced sessions a node's record remembers.
	maxRetired = 64
)

// meta is the record kept with a node's evidence.
type meta struct {
	NodeName     string `json:"node_name"`
	NodeUID      string `json:"node_uid"`
	RelayPodUID  string `json:"relay_pod_uid"`
	SensorPodUID string `json:"sensor_pod_uid"`
	// The session and number of the file held, and when the session says it
	// started: what the next file is ordered against.
	SessionID        string    `json:"session_id"`
	SessionStartedAt time.Time `json:"session_started_at"`
	Seq              uint64    `json:"seq"`
	BootID           string    `json:"boot_id"`
	// SHA256 is of the evidence bytes that follow.
	SHA256 string `json:"sha256"`
	// Retired are the sessions this node's evidence moved on from. A file of
	// one of them is never taken again.
	Retired   []string  `json:"retired,omitempty"`
	AdoptedAt time.Time `json:"adopted_at"`
	// HeartbeatAt is the heartbeat of the file held: a later file of the
	// node is not heard from earlier.
	HeartbeatAt time.Time `json:"heartbeat_at"`
	// BoundSince is when a file was first accepted for this node UID. It is
	// carried from one file to the next.
	BoundSince time.Time `json:"bound_since"`
}

// unit is a kept file read back and checked.
type unit struct {
	meta meta
	snap evidence.Snapshot
}

// validNodeUID says whether uid has the shape of an API object's UID: 36
// characters of lower case hex in five groups. A node's UID names a
// directory, so nothing else is let through.
func validNodeUID(uid string) bool {
	if len(uid) != 36 {
		return false
	}
	for i, r := range uid {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
			continue
		}
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func (c *Collector) nodeDir(uid string) string { return filepath.Join(c.cfg.StoreDir, uid) }

// putAside writes the bytes a relay sent to a file of the node's directory
// and returns its name. The file waits there until the fetch it came from is
// accepted or not; its name tells it from the evidence that is kept.
func (c *Collector) putAside(uid string, data []byte) (string, error) {
	dir := c.nodeDir(uid)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, pendingPrefix+"*")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// store keeps the bytes of an accepted file, waiting in the file pending,
// with their record, replacing what was held for the node. The pair is
// written under another name, made durable, and renamed over the old one: a
// stop at any point leaves either the old pair or the new one. An error
// means the new pair may not last, even where the rename itself was done.
func (c *Collector) store(uid string, m meta, pending string) error {
	dir := c.nodeDir(uid)
	head, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(head) > maxMetaBytes || bytes.IndexByte(head, '\n') >= 0 {
		return errors.New("the record of the file is not one line")
	}
	src, err := os.Open(pending)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(dir, unitFileName+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(append(head, '\n')); err != nil {
		return err
	}
	sum := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(src, evidence.MaxFileBytes+1)); err != nil {
		return err
	}
	// What is kept is what was checked: the bytes that were put aside, and
	// not some other content the file came to hold since.
	if hex.EncodeToString(sum.Sum(nil)) != m.SHA256 {
		return errors.New("the bytes put aside are not the ones that were checked")
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, unitFileName)); err != nil {
		return err
	}
	ok = true
	// The rename, and a directory made for a node's first file, last only
	// once their directories are written out.
	if err := syncDir(dir); err != nil {
		return err
	}
	return syncDir(c.cfg.StoreDir)
}

// syncDir writes a directory out, which is what makes a rename in it last.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// removeLeftovers removes the files a collection that was cut short left in
// the nodes' directories: fetched files that were never decided on, and
// evidence that was being written. One process collects at a time, so
// whatever carries such a name when a collection starts is nobody's.
func (c *Collector) removeLeftovers() {
	nodes, err := os.ReadDir(c.cfg.StoreDir)
	if err != nil {
		return
	}
	for _, n := range nodes {
		if !n.IsDir() || !validNodeUID(n.Name()) {
			continue
		}
		dir := c.nodeDir(n.Name())
		files, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if strings.HasPrefix(f.Name(), pendingPrefix) || strings.HasPrefix(f.Name(), unitFileName+".tmp-") {
				os.Remove(filepath.Join(dir, f.Name()))
			}
		}
	}
}

// farFuture is a time no timestamp of a file lies after.
var farFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// heldState says what reading back a node's kept evidence found.
type heldState int

const (
	// heldNone: nothing is kept, or what is kept does not check out and is
	// as good as nothing.
	heldNone heldState = iota
	heldOK
	// heldUnreadable: a file is there and could not be read. It may be
	// perfectly good, so nothing is decided against it or in its place.
	heldUnreadable
)

// load reads back what is held for a node and checks it again as it was
// checked when it was accepted: the record must be this node's, the bytes
// must be the ones the record was written for, and they must still be a
// valid evidence file that says what the record says. A file that fails any
// of it is as if nothing were held: it is not repaired and not trusted in
// part. A file that cannot be read at all is told apart from that, since it
// may be sound. Files left by a write that did not finish are ignored by
// name.
func (c *Collector) load(uid string, now time.Time) (*unit, heldState) {
	f, err := os.Open(filepath.Join(c.nodeDir(uid), unitFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, heldNone
		}
		return nil, heldUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, heldUnreadable
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxMetaBytes+1+evidence.MaxFileBytes {
		return nil, heldNone
	}
	all, err := io.ReadAll(io.LimitReader(f, maxMetaBytes+1+evidence.MaxFileBytes+1))
	if err != nil {
		return nil, heldUnreadable
	}
	nl := bytes.IndexByte(all, '\n')
	if nl < 0 || nl > maxMetaBytes {
		return nil, heldNone
	}
	var m meta
	if err := json.Unmarshal(all[:nl], &m); err != nil {
		return nil, heldNone
	}
	data := all[nl+1:]
	if m.NodeUID != uid || !sameSum(m.SHA256, data) {
		return nil, heldNone
	}
	// What is kept was held to the clock when it was accepted. Read back, it
	// is checked for being the file the record describes, whatever the clock
	// says now: a clock that was set back must not make the file, and with
	// it the place the node's files have reached, vanish. How old the file
	// is, is judged where it is used.
	snap, err := evidence.Decode(data, farFuture, evidence.SchemaKubernetes)
	if err != nil {
		return nil, heldNone
	}
	n := snap.Sensor.Node
	if n.Name != m.NodeName || n.PodUID != m.SensorPodUID || n.BootID != m.BootID ||
		snap.Sensor.SessionID != m.SessionID || snap.Sensor.Seq != m.Seq || !snap.Sensor.SessionStartedAt.Equal(m.SessionStartedAt) {
		return nil, heldNone
	}
	// The heartbeat is the file's own. A record without the time the node
	// was bound starts that time over.
	m.HeartbeatAt = snap.Sensor.HeartbeatAt
	if m.BoundSince.IsZero() || m.BoundSince.After(now) {
		m.BoundSince = now
	}
	return &unit{meta: m, snap: snap}, heldOK
}

func sameSum(want string, data []byte) bool {
	sum := sha256.Sum256(data)
	return want == hex.EncodeToString(sum[:])
}

// markListed notes that the API listed the node now. Only how long a node
// has been gone is read from it; it says nothing about the evidence.
func (c *Collector) markListed(uid string, now time.Time) {
	dir := c.nodeDir(uid)
	if _, err := os.Stat(dir); err != nil {
		return
	}
	tmp := filepath.Join(dir, listedFileName+".tmp")
	if err := os.WriteFile(tmp, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, filepath.Join(dir, listedFileName)); err != nil {
		os.Remove(tmp)
	}
}

// sweep removes what is kept for nodes the API has not listed for longer
// than unlistedRetention. A node that is gone takes its evidence with it:
// nothing of it passes to a node that later appears under the same name,
// which has another UID and another directory. Entries that are not a node's
// directory are left alone.
func (c *Collector) sweep(listed map[string]bool, now time.Time) {
	entries, err := os.ReadDir(c.cfg.StoreDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		uid := e.Name()
		if !e.IsDir() || !validNodeUID(uid) || listed[uid] {
			continue
		}
		dir := c.nodeDir(uid)
		last := time.Time{}
		if b, err := os.ReadFile(filepath.Join(dir, listedFileName)); err == nil {
			last, _ = time.Parse(time.RFC3339, string(bytes.TrimSpace(b)))
		}
		if last.IsZero() {
			// Never noted as listed (kept before a note was written, or the
			// note was lost): the wait starts now.
			c.markListed(uid, now)
			continue
		}
		if now.Sub(last) > unlistedRetention {
			os.RemoveAll(dir)
		}
	}
}
