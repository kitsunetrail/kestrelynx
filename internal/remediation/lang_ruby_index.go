package remediation

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// GemIndex is what the remediation reads from the compact index of
// rubygems.org.
type GemIndex interface {
	// Info returns every distribution the index lists for the gem, in file
	// order, and the bytes of the file it read. ErrReleaseNotFound means the
	// index has no such gem; a file of more than limit bytes is not read to
	// its end, and the error then wraps errGemIndexOverLimit.
	Info(ctx context.Context, name string, limit int64) ([]GemIndexRow, int64, error)
	// Yanks reads the list of versions of the index, which records the
	// distributions that were withdrawn, and returns those of the named gems
	// (a gem the list has no record for has no key), and the bytes of the list
	// it read. A list of more than limit bytes is not read to its end, and the
	// error then wraps errGemIndexOverLimit.
	Yanks(ctx context.Context, names []string, limit int64) (map[string][]GemYank, int64, error)
}

// GemYank is a distribution of a gem that the list of versions records as
// withdrawn.
type GemYank struct {
	Version string
	// Platform is "" for ruby.
	Platform string
}

// errGemIndexOverLimit is an index file larger than the bytes it was asked
// within.
var errGemIndexOverLimit = errors.New("the index file is over the limit")

// GemIndexDep is a dependency a distribution declares.
type GemIndexDep struct {
	Name string
	// Reqs are the requirements that all apply, as the index writes them
	// ("&" separates them); empty for any version.
	Reqs []string
}

// GemIndexRow is one line of an index file: a distribution of a gem, which is
// one version for one platform.
type GemIndexRow struct {
	Version string
	// Platform is the platform of the distribution, "" for ruby.
	Platform string
	// ContentAddressed marks a row whose name has a content address in place
	// of a platform; its Platform is the value of its platform key. Such rows
	// are listed but not used as candidates.
	ContentAddressed bool
	Deps             []GemIndexDep
	Checksum         string   // the SHA-256 of the .gem file in hexadecimal; "" when the row has none
	Ruby             []string // the required Ruby versions, nil when there is no requirement
	RubyGems         []string // the required RubyGems versions, nil when there is no requirement
	// CreatedAt is when the distribution was published; CreatedOK is false
	// when the row has no readable time.
	CreatedAt time.Time
	CreatedOK bool

	suffix string // the part of the name after the version, for a content-addressed row
}

// GemIndexClient reads the compact index of rubygems.org.
type GemIndexClient struct {
	BaseURL string       // default "https://index.rubygems.org"
	HTTP    *http.Client // default with a timeout
}

var _ GemIndex = (*GemIndexClient)(nil)

const gemIndexURL = "https://index.rubygems.org"

// maxGemIndexBytes bounds the index file of one gem. The largest files of
// gems with long histories and many platforms are in the hundreds of
// kilobytes.
const maxGemIndexBytes = 16 << 20

// maxGemIndexLines bounds the lines of one index file.
const maxGemIndexLines = 200000

func (c *GemIndexClient) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return gemIndexURL
}

// Info implements GemIndex with GET <base>/info/<name>. The name has to be one
// gemNameRE accepts; the bytes read are bounded by limit and by
// maxGemIndexBytes, whichever is lower. Nothing is cached.
func (c *GemIndexClient) Info(ctx context.Context, name string, limit int64) ([]GemIndexRow, int64, error) {
	if limit <= 0 || limit > maxGemIndexBytes {
		limit = maxGemIndexBytes
	}
	if !gemNameRE.MatchString(name) {
		return nil, 0, fmt.Errorf("%q is not a gem name this client looks up", clip(name, 40))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+"/info/"+name, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "kestrelynx")
	hc := *boundedClient(c.HTTP)
	// The file of a gem says nothing of which gem it is of, so the URL asked
	// for is the only thing that tells: a redirect would let another gem's file
	// stand for it.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("a redirect of the index is refused")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("rubygems index request: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, 0, ErrReleaseNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, 0, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	n := int64(len(body))
	if err != nil {
		return nil, n, fmt.Errorf("read %s: %w", req.URL.Host, err)
	}
	if n > limit {
		return nil, n, fmt.Errorf("%s sent more than %d bytes: %w", req.URL.Host, limit, errGemIndexOverLimit)
	}
	rows, err := parseGemIndex(body, name)
	return rows, n, err
}

// maxGemVersionsBytes bounds the list of versions of the whole index, which is
// the file of every gem there is and some tens of megabytes long.
const maxGemVersionsBytes = 256 << 20

// maxGemVersionsLine bounds one line of the list of versions: a gem and all
// the versions it has had.
const maxGemVersionsLine = 8 << 20

// Yanks implements GemIndex with GET <base>/versions, read as a stream. The
// file starts with its own header lines and "---", and then has a line
// "<gem> <version>[,<version>...] <checksum>" for each time a gem was written to
// it: a gem may have more than one line, and a version that is withdrawn is
// written after the gem's other versions as "-<version>" and, for a platform,
// "-<version>_<platform>". Only the lines of the named gems are read; one of
// them that is not of that form refuses the whole answer. Nothing is cached.
func (c *GemIndexClient) Yanks(ctx context.Context, names []string, limit int64) (map[string][]GemYank, int64, error) {
	if limit <= 0 || limit > maxGemVersionsBytes {
		limit = maxGemVersionsBytes
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		if !gemNameRE.MatchString(n) {
			return nil, 0, fmt.Errorf("%q is not a gem name this client looks up", clip(n, 40))
		}
		want[n] = true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base()+"/versions", nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "kestrelynx")
	hc := *boundedClient(c.HTTP)
	if hc.Timeout < 5*time.Minute {
		hc.Timeout = 5 * time.Minute
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("a redirect of the index is refused")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("rubygems index request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	cr := &countingReader{r: io.LimitReader(resp.Body, limit+1)}
	out, err := parseGemVersions(cr, want, limit)
	if cr.n > limit && err == nil {
		err = fmt.Errorf("%s sent more than %d bytes: %w", req.URL.Host, limit, errGemIndexOverLimit)
	}
	if err != nil {
		return nil, cr.n, err
	}
	return out, cr.n, nil
}

// readListLine reads one line of the list of versions. A line longer than the
// buffer is read whole when keep, given its first part, says it is wanted, and
// is skipped to its end when it is not (line is then nil).
func readListLine(br *bufio.Reader, keep func(first []byte) bool) (line []byte, err error) {
	chunk, err := br.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return chunk, err
	}
	if !keep(chunk) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		return nil, err
	}
	line = append([]byte(nil), chunk...)
	for errors.Is(err, bufio.ErrBufferFull) {
		chunk, err = br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxGemVersionsLine {
			return nil, fmt.Errorf("a line of the list of versions is over %d bytes: %w", maxGemVersionsLine, errGemIndexOverLimit)
		}
	}
	return line, err
}

// parseGemVersions reads the list of versions for the gems in want. limit is
// the bytes the list may have; the reader gives one more.
func parseGemVersions(r *countingReader, want map[string]bool, limit int64) (map[string][]GemYank, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	out := map[string][]GemYank{}
	started := false
	keep := func(first []byte) bool {
		name, _, _ := bytes.Cut(first, []byte(" "))
		return !started || want[string(name)]
	}
	for lineNo := 1; ; lineNo++ {
		line, err := readListLine(br, keep)
		eof := errors.Is(err, io.EOF)
		if err != nil && !eof {
			return nil, fmt.Errorf("read the list of versions: %w", err)
		}
		if r.n > limit {
			return nil, fmt.Errorf("the list of versions is over %d bytes: %w", limit, errGemIndexOverLimit)
		}
		if line != nil {
			if len(line) == 0 {
				break
			}
			if line[len(line)-1] != '\n' {
				return nil, errors.New("the list of versions does not end with a newline")
			}
			if err := readVersionsLine(line[:len(line)-1], lineNo, &started, want, out); err != nil {
				return nil, err
			}
		}
		if eof {
			break
		}
	}
	if !started {
		return nil, errors.New("the list of versions does not have its --- line")
	}
	return out, nil
}

// readVersionsLine reads one line of the list: the header lines up to "---",
// then a gem's line, which is read only for a gem that is wanted.
func readVersionsLine(line []byte, lineNo int, started *bool, want map[string]bool, out map[string][]GemYank) error {
	if !*started {
		switch {
		case string(line) == "---":
			*started = true
		case lineNo > 16:
			return errors.New("the list of versions does not have its --- line")
		}
		return nil
	}
	name, rest, ok := bytes.Cut(line, []byte(" "))
	if !ok {
		return fmt.Errorf("line %d of the list of versions has no versions", lineNo)
	}
	if !want[string(name)] {
		return nil
	}
	versions, sum, ok := bytes.Cut(rest, []byte(" "))
	if !ok || len(sum) == 0 || bytes.ContainsAny(sum, " ,") {
		return fmt.Errorf("the line of %s in the list of versions is not a gem, versions and a checksum", clip(string(name), 40))
	}
	for _, tok := range strings.Split(string(versions), ",") {
		rec, yanked, err := parseGemVersionsToken(tok)
		if err != nil {
			return fmt.Errorf("the line of %s in the list of versions: %w", clip(string(name), 40), err)
		}
		if !yanked {
			continue
		}
		dup := false
		for _, y := range out[string(name)] {
			dup = dup || y == rec
		}
		if !dup {
			out[string(name)] = append(out[string(name)], rec)
		}
	}
	return nil
}

// parseGemVersionsToken reads one version of a line of the list of versions:
// "<version>[-<platform>]", or when it was withdrawn "-<version>[_<platform>]".
func parseGemVersionsToken(tok string) (y GemYank, yanked bool, err error) {
	body, yanked := strings.CutPrefix(tok, "-")
	version, platform := body, ""
	if yanked {
		version, platform, _ = strings.Cut(body, "_")
	} else if m := gemIndexTokenRE.FindStringSubmatch(body); m != nil {
		version, platform = m[1], m[2]
	}
	if _, ok := parseGemVersion(version); !ok {
		return GemYank{}, false, fmt.Errorf("%q is not a version", clip(tok, 60))
	}
	if platform != "" && !gemPlatformRE.MatchString(platform) {
		return GemYank{}, false, fmt.Errorf("%q is not a platform", clip(platform, 60))
	}
	if platform == "ruby" {
		return GemYank{}, false, fmt.Errorf("%q names the ruby platform, which no platform is", clip(tok, 60))
	}
	return GemYank{Version: version, Platform: platform}, yanked, nil
}

var (
	gemIndexTokenRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9A-Za-z]+)*)(?:-(.+))?$`)
	// gemIndexAddressRE is what follows the version in a row's name when the
	// row is content-addressed.
	gemIndexAddressRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.=-]{0,127}$`)
)

// parseGemIndex reads an index file for the gem name: a first line "---", then
// one line a distribution:
//
//	<version>[-<platform>] <name>:<req>[&<req>],...|<key>:<value>,...
//
// The dependencies may be empty. The keys read are checksum (64 lower-case
// hexadecimal digits), ruby and rubygems (requirements joined by "&"),
// created_at (a UTC time as 2026-11-02T03:39:38Z) and platform, which a
// content-addressed row has in place of a platform in its name. A property
// that is not one of these, one with an empty field or a space at either end,
// a version or platform that fails the forms the plan accepts, a key given
// twice, a requirement that does not parse, and a version and platform listed
// twice make the whole file unusable.
func parseGemIndex(body []byte, name string) ([]GemIndexRow, error) {
	if !bytes.HasPrefix(body, []byte("---\n")) {
		return nil, fmt.Errorf("the index file of %s does not start with ---", name)
	}
	body = body[4:]
	var out []GemIndexRow
	seen := map[string]bool{}
	for n := 2; len(body) > 0; n++ {
		if n > maxGemIndexLines {
			return nil, fmt.Errorf("the index file of %s has more than %d lines", name, maxGemIndexLines)
		}
		line := body
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			return nil, fmt.Errorf("the index file of %s does not end with a newline", name)
		}
		if len(line) == 0 {
			return nil, fmt.Errorf("line %d of the index file of %s is empty", n, name)
		}
		row, err := parseGemIndexLine(string(line))
		if err != nil {
			return nil, fmt.Errorf("line %d of the index file of %s: %w", n, name, err)
		}
		key := row.Version + "\x00" + row.Platform
		if row.ContentAddressed {
			key = row.Version + "\x00" + row.rawSuffix()
		}
		if seen[key] {
			return nil, fmt.Errorf("the index file of %s lists %s for %q twice", name, row.Version, row.Platform)
		}
		seen[key] = true
		out = append(out, row)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the index file of %s lists no distribution", name)
	}
	return out, nil
}

// rawSuffix is the part of a content-addressed row's name after the version.
func (r GemIndexRow) rawSuffix() string { return r.suffix }

func parseGemIndexLine(line string) (GemIndexRow, error) {
	for i := 0; i < len(line); i++ {
		if line[i] < 0x20 || line[i] >= 0x7f {
			return GemIndexRow{}, errors.New("a character that is not printable ASCII")
		}
	}
	head, props, ok := strings.Cut(line, "|")
	if !ok {
		return GemIndexRow{}, errors.New("no | between the dependencies and the properties")
	}
	token, deps, ok := strings.Cut(head, " ")
	if !ok {
		return GemIndexRow{}, errors.New("no space after the version")
	}
	m := gemIndexTokenRE.FindStringSubmatch(token)
	if m == nil {
		return GemIndexRow{}, fmt.Errorf("%q is not a version and platform", clip(token, 60))
	}
	if _, ok := parseGemVersion(m[1]); !ok {
		return GemIndexRow{}, fmt.Errorf("%q is not a version", clip(m[1], 60))
	}
	row := GemIndexRow{Version: m[1]}
	suffix := m[2]
	if token != m[1] && suffix == "" {
		return GemIndexRow{}, errors.New("an empty platform")
	}
	if deps != "" {
		for _, d := range strings.Split(deps, ",") {
			name, reqs, ok := strings.Cut(d, ":")
			if !ok || !gemNameRE.MatchString(name) {
				return GemIndexRow{}, fmt.Errorf("%q is not a dependency", clip(d, 60))
			}
			dep := GemIndexDep{Name: name}
			rs, err := parseIndexReqs(reqs)
			if err != nil {
				return GemIndexRow{}, err
			}
			dep.Reqs = rs
			row.Deps = append(row.Deps, dep)
		}
	}
	keys := map[string]bool{}
	var platform string
	var kvs []string
	if props != "" {
		kvs = strings.Split(props, ",")
	}
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, ":")
		if !ok || k == "" || kv != strings.TrimSpace(kv) {
			return GemIndexRow{}, fmt.Errorf("%q is not a property", clip(kv, 60))
		}
		switch k {
		case "checksum", "ruby", "rubygems", "created_at", "platform":
		default:
			return GemIndexRow{}, fmt.Errorf("the property %q is not one this version reads", clip(k, 30))
		}
		if keys[k] {
			return GemIndexRow{}, fmt.Errorf("the property %s is given twice", k)
		}
		keys[k] = true
		switch k {
		case "checksum":
			if !gemSha256RE.MatchString(v) {
				return GemIndexRow{}, fmt.Errorf("the checksum %q is not a sha256 value", clip(v, 70))
			}
			row.Checksum = v
		case "ruby", "rubygems":
			// A key that is there with nothing after it is not "no
			// requirement"; that is the key being absent.
			if v == "" {
				return GemIndexRow{}, fmt.Errorf("the property %s has no value", k)
			}
			rs, err := parseIndexReqs(v)
			if err != nil {
				return GemIndexRow{}, err
			}
			if k == "ruby" {
				row.Ruby = rs
			} else {
				row.RubyGems = rs
			}
		case "created_at":
			if t, err := time.Parse(time.RFC3339, v); err == nil && strings.HasSuffix(v, "Z") {
				row.CreatedAt, row.CreatedOK = t.UTC(), true
			}
		case "platform":
			if !gemPlatformRE.MatchString(v) {
				return GemIndexRow{}, fmt.Errorf("the platform %q is not a platform", clip(v, 60))
			}
			platform = v
			row.ContentAddressed = true
		}
	}
	switch {
	case row.ContentAddressed:
		if !gemIndexAddressRE.MatchString(suffix) {
			return GemIndexRow{}, fmt.Errorf("%q is not a content address", clip(suffix, 60))
		}
		row.Platform = platform
		row.suffix = suffix
	case suffix != "":
		if !gemPlatformRE.MatchString(suffix) {
			return GemIndexRow{}, fmt.Errorf("%q is not a platform", clip(suffix, 60))
		}
		row.Platform = suffix
	}
	return row, nil
}

// parseIndexReqs reads requirements the index joins with "&". An empty string
// is no requirement.
func parseIndexReqs(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, "&")
	if len(parts) > maxBundlerReqs {
		return nil, fmt.Errorf("a dependency has more than %d requirements", maxBundlerReqs)
	}
	for _, p := range parts {
		if _, ok := parseGemRequirement(p); !ok {
			return nil, fmt.Errorf("%q is not a requirement", clip(p, 60))
		}
	}
	return parts, nil
}
