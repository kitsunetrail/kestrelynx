package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// FileName is the one filename Read will ever open inside the evidence
// directory. There is no path assembled from anything a Sensor writes: Read
// always opens exactly this name, relative to a directory file descriptor,
// with O_NOFOLLOW, so a compromised Sensor cannot redirect the read to an
// arbitrary path by replacing that name with a symlink.
const FileName = "procfs.json"

// trailerPrefix opens the trailer line WriteTo appends and Read parses back
// out. It is deliberately not itself JSON, so a torn write can be detected
// before the JSON body is trusted at all.
const trailerPrefix = "#kestrelynx-evidence "

// ErrNotReporting means no evidence file exists yet: the Sensor has never
// written one (not started, or evidence_dir misconfigured). It is distinct
// from ErrInvalid — a missing file is "not reporting", a malformed one is
// "invalid" — because the two are shown differently to the reader.
var ErrNotReporting = errors.New("evidence: sensor not reporting")

// ErrInvalid means an evidence file exists but failed validation: wrong
// type (not a regular file, a symlink), too large, malformed JSON, or a
// value outside a range Read enforces.
var ErrInvalid = errors.New("evidence: invalid")

// errTornWrite is the one failure Read treats as retryable: the trailer's
// recorded length/checksum didn't match the body actually read, which is
// what a write caught mid-flight looks like. Every other failure is
// immediately ErrNotReporting or ErrInvalid, with no retry and no
// previous-value fallback.
var errTornWrite = errors.New("evidence: torn write")

// ErrTorn is what CheckFile and Decode return for bytes whose trailer does not
// agree with the body before it: the file was read while it was being
// written. Reading it again is worth it; nothing else about the bytes is.
var ErrTorn = errTornWrite

// Reader reads one Sensor's evidence file under a fixed contract: a fixed
// filename opened by name only, a symlink or anything but a regular file
// refused, and size/count/format limits enforced before any of the content
// is trusted.
type Reader struct {
	Dir string
	// Source, when set, supplies the bytes of the evidence file in place of
	// the file of Dir: they are checked, retried and decoded the same way.
	// Nil reads Dir with ReadFileBytes.
	Source func() ([]byte, error)
	// RetryDelay is how long Read waits before its one retry on a
	// torn-write failure. NewReader sets the production default (1s); the
	// zero value skips the wait, which is what tests want.
	RetryDelay time.Duration
	// Schema is the format Read takes; a file in any other is invalid. The
	// zero value takes Schema, the format of a Docker Sensor.
	Schema int
	// afterFirstRead, when set, runs synchronously right after the first
	// readOnce and before RetryDelay's sleep. It exists only so a test can
	// deterministically arrange what the retry will observe (e.g. fix or
	// further corrupt the file) without racing a real sleep against a
	// background writer. Production code never sets it, and Read's behavior
	// is unchanged when it is nil.
	afterFirstRead func()
}

// NewReader builds a Reader with the production retry delay.
func NewReader(dir string) Reader {
	return Reader{Dir: dir, RetryDelay: time.Second}
}

// Read returns the current, validated snapshot. On a torn-write failure it
// waits RetryDelay and reads once more. The previous-value fallback is only
// reached when that retry fails with the *same* torn-write condition: if the
// retry instead fails a different way (a schema change, a symlink swapped
// in between the two reads, and so on), that error is what Read returns —
// prev is never substituted for a failure other than a torn write persisting
// across the retry. When the retry is itself a torn-write failure, and prev
// is non-nil and its own heartbeat is still fresh as of now
// (StalenessThreshold, re-evaluated here rather than assumed), Read returns
// *prev instead of an error.
func (r Reader) Read(now time.Time, prev *Snapshot) (Snapshot, error) {
	snap, err := r.readOnce(now)
	if err == nil {
		return snap, nil
	}
	if !errors.Is(err, errTornWrite) {
		return Snapshot{}, err
	}

	if r.afterFirstRead != nil {
		r.afterFirstRead()
	}
	if r.RetryDelay > 0 {
		time.Sleep(r.RetryDelay)
	}
	snap, retryErr := r.readOnce(now)
	if retryErr == nil {
		return snap, nil
	}
	if !errors.Is(retryErr, errTornWrite) {
		return Snapshot{}, retryErr
	}
	// A previous value stands in only when it is of the format this reader
	// takes: one handed in from elsewhere is held to the same rule as the
	// file.
	if prev != nil && prev.Schema == r.schema() && !IsStale(prev.Sensor.HeartbeatAt, now, prev.Sensor.IntervalSeconds) {
		return *prev, nil
	}
	return Snapshot{}, fmt.Errorf("%w: torn write persisted after retry (%v)", ErrInvalid, retryErr)
}

// readOnce performs exactly one open-validate-parse pass.
func (r Reader) readOnce(now time.Time) (Snapshot, error) {
	read := r.Source
	if read == nil {
		read = func() ([]byte, error) { return ReadFileBytes(r.Dir) }
	}
	data, err := read()
	if err != nil {
		return Snapshot{}, err
	}
	return Decode(data, now, r.schema())
}

// schema is the format the reader takes.
func (r Reader) schema() int {
	if r.Schema == 0 {
		return Schema
	}
	return r.Schema
}

// ReadFileBytes returns the bytes of the evidence file in dir as they are,
// under the same contract every read of it follows: the fixed name alone is
// opened, by a descriptor of the directory, a symlink or anything but a
// regular file is refused, and no more than the size a file may have is read.
// Nothing of the content is looked at.
func ReadFileBytes(dir string) ([]byte, error) {
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, ErrNotReporting
		}
		return nil, fmt.Errorf("%w: open evidence dir %s: %v", ErrInvalid, dir, err)
	}
	defer syscall.Close(dirFD)

	// O_NONBLOCK keeps an open of a FIFO planted under the name from
	// hanging; the check below then refuses it.
	fd, err := syscall.Openat(dirFD, FileName, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, ErrNotReporting
		}
		return nil, fmt.Errorf("%w: open %s: %v", ErrInvalid, FileName, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir, FileName))
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("%w: stat %s: %v", ErrInvalid, FileName, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalid, FileName)
	}
	if st.Size > maxFileBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes, over the %d limit", ErrInvalid, FileName, st.Size, maxFileBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrInvalid, FileName, err)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%w: %s exceeds the %d byte limit while reading", ErrInvalid, FileName, maxFileBytes)
	}
	return data, nil
}

// MaxFileBytes is the most bytes an evidence file may have. Whatever carries
// one (a file read, a response) stops reading past it.
const MaxFileBytes = maxFileBytes

// CheckFile says whether data is a whole evidence file: a body followed by a
// trailer that states the body's length and checksum. ErrTorn is a file read
// mid-write; any other error is ErrInvalid. The body itself is not parsed.
func CheckFile(data []byte) error {
	if len(data) > maxFileBytes {
		return fmt.Errorf("%w: %d bytes, over the %d limit", ErrInvalid, len(data), maxFileBytes)
	}
	_, err := verifyTrailer(data)
	return err
}

// Decode turns the bytes of an evidence file into its validated snapshot, the
// way Read does for the file of a directory. schema is the format the caller
// takes: a file in another format is invalid, as a malformed one is.
func Decode(data []byte, now time.Time, schema int) (Snapshot, error) {
	if len(data) > maxFileBytes {
		return Snapshot{}, fmt.Errorf("%w: %d bytes, over the %d limit", ErrInvalid, len(data), maxFileBytes)
	}
	body, err := verifyTrailer(data)
	if err != nil {
		return Snapshot{}, err
	}
	// The format is read first, by itself: it decides how the rest is read.
	var head struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return Snapshot{}, fmt.Errorf("%w: parse %s: %v", ErrInvalid, FileName, err)
	}
	if head.Schema != schema {
		return Snapshot{}, fmt.Errorf("%w: schema %d where %d is read", ErrInvalid, head.Schema, schema)
	}
	// A file is the Sensor's to shape, and a Sensor is not trusted. How much
	// memory reading it takes is settled before it is read into anything:
	// the number of values it holds, not only its size.
	if err := checkShape(body); err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if schema == SchemaKubernetes {
		if err := json.Unmarshal(body, &snap); err != nil {
			return Snapshot{}, fmt.Errorf("%w: parse %s: %v", ErrInvalid, FileName, err)
		}
	} else {
		var legacy dockerSnapshot
		if err := json.Unmarshal(body, &legacy); err != nil {
			return Snapshot{}, fmt.Errorf("%w: parse %s: %v", ErrInvalid, FileName, err)
		}
		snap = legacy.snapshot()
	}
	if err := validateSnapshot(&snap, now); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// verifyTrailer locates the trailer line, checks it against the body it
// claims to describe, and returns just the body on success. A mismatch is
// errTornWrite (retryable); a missing or malformed trailer is ErrInvalid
// (not retryable — that is not what a torn write in progress looks like).
func verifyTrailer(data []byte) ([]byte, error) {
	idx := bytes.LastIndex(data, []byte("\n"+trailerPrefix))
	if idx < 0 {
		return nil, fmt.Errorf("%w: no trailer found in %s", ErrInvalid, FileName)
	}
	body := data[:idx]
	rest := bytes.TrimSuffix(data[idx+1:], []byte("\n"))
	// A trailer is one short line. Whatever follows the marker is not looked
	// at beyond the length a trailer can have, and is not repeated in an
	// error: it is as much the writer's to choose as the body is.
	if len(rest) > maxTrailerBytes {
		return nil, fmt.Errorf("%w: malformed trailer in %s: longer than a trailer is", ErrInvalid, FileName)
	}
	length, sum, err := parseTrailerLine(string(rest))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed trailer in %s: %v", ErrInvalid, FileName, err)
	}
	if length != len(body) {
		return nil, fmt.Errorf("%w: trailer length %d does not match body length %d", errTornWrite, length, len(body))
	}
	got := sha256.Sum256(body)
	if fmt.Sprintf("%x", got) != sum {
		return nil, fmt.Errorf("%w: trailer checksum does not match body", errTornWrite)
	}
	return body, nil
}

// parseTrailerLine parses "#kestrelynx-evidence length=<n> sha256=<hex>"
// without regexp/Sscanf, whose %x verb does not scan into a string the way
// this format needs.
// maxTrailerBytes is more than the marker, a length of any size a file can
// have and a SHA-256 in hex take.
const maxTrailerBytes = 160

func parseTrailerLine(line string) (length int, sum string, err error) {
	rest, ok := strings.CutPrefix(line, trailerPrefix)
	if !ok {
		return 0, "", fmt.Errorf("missing %q prefix", trailerPrefix)
	}
	fields := strings.Fields(rest)
	if len(fields) != 2 {
		return 0, "", fmt.Errorf("expected 2 fields, got %d", len(fields))
	}
	lengthStr, ok := strings.CutPrefix(fields[0], "length=")
	if !ok {
		return 0, "", fmt.Errorf("missing length= field")
	}
	sumStr, ok := strings.CutPrefix(fields[1], "sha256=")
	if !ok {
		return 0, "", fmt.Errorf("missing sha256= field")
	}
	n, err := strconv.Atoi(lengthStr)
	if err != nil {
		return 0, "", fmt.Errorf("invalid length: %w", err)
	}
	if n < 0 {
		return 0, "", fmt.Errorf("negative length")
	}
	if len(sumStr) != sha256.Size*2 {
		return 0, "", fmt.Errorf("sha256 field is %d hex chars, want %d", len(sumStr), sha256.Size*2)
	}
	for _, r := range sumStr {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return 0, "", fmt.Errorf("sha256 field is not lowercase hex")
		}
	}
	return n, sumStr, nil
}
