package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// PackagistIndex is what the remediation reads from repo.packagist.org.
type PackagistIndex interface {
	// Metadata returns the tagged releases the metadata file of a package
	// lists (the branches are in another file, which is not read) and the
	// bytes of the file it read. ErrReleaseNotFound means Packagist has no
	// such package; a file of more than limit bytes is not read to its end,
	// and the error then wraps errPackagistOverLimit.
	Metadata(ctx context.Context, name string, limit int64) (*PackagistMetadata, int64, error)
	// Root returns what the root file of the repository says of the
	// repository as a whole.
	Root(ctx context.Context) (PackagistRoot, error)
	// Malware returns the versions Packagist has flagged as malware, by
	// package name. An error wrapping errPackagistNoMalwareList says the
	// repository publishes no such list.
	Malware(ctx context.Context, root PackagistRoot) (PackagistMalware, error)
}

var (
	// errPackagistOverLimit is a file larger than the bytes it was asked
	// within, or one that lists more than a file may.
	errPackagistOverLimit = errors.New("the Packagist file is over the limit")
	// errPackagistNoMalwareList is a repository that publishes no list of the
	// versions flagged as malware.
	errPackagistNoMalwareList = errors.New("the repository publishes no list of versions flagged as malware")
	// errPackagistUnreadable is a file of the repository that was received
	// and is not in the form it is read in.
	errPackagistUnreadable = errors.New("the Packagist file is not in a form that is read")
)

// PackagistRelease is one tagged release of a package as its metadata file
// describes it.
type PackagistRelease struct {
	// Version is the version as written ("v7.4.21").
	Version string
	// Require, Conflict, Replace and Provide are what the release declares,
	// ordered by name.
	Require, Conflict, Replace, Provide []composerLink
	// Source and Dist are where Composer takes the release from; nil when the
	// file has none.
	Source *composerSource
	Dist   *composerDist
	// Type is the package type, "library" when the file does not say.
	Type string
	// Published is when Packagist published the release (published-time, which
	// the author of the package cannot set); PublishedOK is false when the
	// file has no readable time.
	Published   time.Time
	PublishedOK bool

	// fields are the fields of the release after the file's abbreviation is
	// undone, as written.
	fields map[string]json.RawMessage
}

// PackagistAdvisory is one entry of the security-advisories list of a
// metadata file: the versions Composer does not resolve to by default.
type PackagistAdvisory struct {
	ID string
	// Affected is the constraint of the affected versions ("," for and, "|"
	// for or).
	Affected string
}

// PackagistMetadata is the metadata file of a package.
type PackagistMetadata struct {
	Name       string
	Releases   []PackagistRelease
	Advisories []PackagistAdvisory
}

// PackagistRoot is what packages.json says that the remediation uses.
type PackagistRoot struct {
	// NotifyBatch is the address Composer writes into each lock entry as
	// notification-url.
	NotifyBatch string
	// MalwareSummaryURL is the address of the list of versions flagged as
	// malware; "" when the repository has none or does not enable it.
	MalwareSummaryURL string
}

// PackagistMalware is the list of versions flagged as malware: for a package
// name, the versions separated by "|", or "*" for every version.
type PackagistMalware map[string]string

// PackagistClient reads repo.packagist.org.
type PackagistClient struct {
	BaseURL string       // default "https://repo.packagist.org"
	HTTP    *http.Client // default with a timeout
}

var _ PackagistIndex = (*PackagistClient)(nil)

const packagistURL = "https://repo.packagist.org"

// Bounds of what is read from Packagist. The largest metadata files (packages
// with thousands of releases) are under two megabytes.
const (
	maxPackagistBytes    = 32 << 20
	maxPackagistReleases = 50000
	// maxPackagistFields bounds the fields one release carries once the
	// abbreviation is undone.
	maxPackagistFields = 256
	// maxPackagistFieldRefs bounds the fields of all the releases of one
	// file together, once the abbreviation is undone: a release carries on
	// the fields of the one before it, so a file can describe far more than
	// its size.
	maxPackagistFieldRefs = 2000000
	maxPackagistLinks     = 2000
	maxPackagistRoot      = 1 << 20
	maxPackagistMalware   = 16 << 20
	maxMalwareNames       = 200000
	maxPackagistAdvs      = 20000
)

// packagistNameRE is the form of a package name the client looks up: the
// lower-case vendor/name Composer normalizes names to.
var packagistNameRE = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)

// maxPackagistNameLen bounds a package name.
const maxPackagistNameLen = 200

func (c *PackagistClient) base() string {
	if c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return packagistURL
}

// get reads the file at a URL of the repository within limit bytes. A
// redirect is refused: a file says little of which package it is of, so the
// address asked for is what tells.
func (c *PackagistClient) get(ctx context.Context, url string, limit int64) ([]byte, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "kestrelynx")
	hc := *boundedClient(c.HTTP)
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("a redirect of Packagist is refused")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("packagist request: %w", err)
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
		return nil, n, fmt.Errorf("%s sent more than %d bytes: %w", req.URL.Host, limit, errPackagistOverLimit)
	}
	return body, n, nil
}

// Metadata implements PackagistIndex with GET <base>/p2/<name>.json. The name
// has to be one packagistNameRE accepts; the bytes read are bounded by limit
// and by maxPackagistBytes, whichever is lower. Nothing is cached.
func (c *PackagistClient) Metadata(ctx context.Context, name string, limit int64) (*PackagistMetadata, int64, error) {
	if limit <= 0 || limit > maxPackagistBytes {
		limit = maxPackagistBytes
	}
	if len(name) > maxPackagistNameLen || !packagistNameRE.MatchString(name) {
		return nil, 0, fmt.Errorf("%q is not a package name this client looks up", clip(name, 60))
	}
	body, n, err := c.get(ctx, c.base()+"/p2/"+name+".json", limit)
	if err != nil {
		return nil, n, err
	}
	m, err := parsePackagistMetadata(body, name)
	return m, n, err
}

// Root implements PackagistIndex with GET <base>/packages.json.
func (c *PackagistClient) Root(ctx context.Context) (PackagistRoot, error) {
	body, _, err := c.get(ctx, c.base()+"/packages.json", maxPackagistRoot)
	if err != nil {
		return PackagistRoot{}, err
	}
	return parsePackagistRoot(body, c.base())
}

// Malware implements PackagistIndex with a GET of the address the root file
// gave, which parsePackagistRoot required to be under the repository.
func (c *PackagistClient) Malware(ctx context.Context, root PackagistRoot) (PackagistMalware, error) {
	if root.MalwareSummaryURL == "" {
		return nil, errPackagistNoMalwareList
	}
	if !strings.HasPrefix(root.MalwareSummaryURL, c.base()+"/") {
		return nil, fmt.Errorf("the list of flagged versions is at %q, which is not under the repository", clip(root.MalwareSummaryURL, 120))
	}
	body, _, err := c.get(ctx, root.MalwareSummaryURL, maxPackagistMalware)
	if err != nil {
		return nil, err
	}
	return parsePackagistMalware(body)
}

// parsePackagistRoot reads packages.json. The address of the list of flagged
// versions is kept only when the repository says the malware list is enabled
// and the address is under base.
func parsePackagistRoot(body []byte, base string) (PackagistRoot, error) {
	var raw struct {
		NotifyBatch string `json:"notify-batch"`
		Filter      *struct {
			Lists map[string]struct {
				Enabled bool `json:"enabled"`
			} `json:"lists"`
			SummaryURL string `json:"summary-url"`
		} `json:"filter"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return PackagistRoot{}, fmt.Errorf("the root file of Packagist is not readable: %v", clip(err.Error(), 200))
	}
	out := PackagistRoot{NotifyBatch: raw.NotifyBatch}
	if len(out.NotifyBatch) > 2048 {
		return PackagistRoot{}, errors.New("the notify-batch address of Packagist is too long")
	}
	if f := raw.Filter; f != nil && f.Lists["malware"].Enabled && f.SummaryURL != "" {
		if !strings.HasPrefix(f.SummaryURL, strings.TrimRight(base, "/")+"/") || len(f.SummaryURL) > 2048 {
			return PackagistRoot{}, fmt.Errorf("the list of flagged versions is at %q, which is not under the repository", clip(f.SummaryURL, 120))
		}
		out.MalwareSummaryURL = f.SummaryURL
	}
	return out, nil
}

// parsePackagistMalware reads the list of flagged versions:
// {"filter":{"malware":{"<name>":"<versions>"}}}.
func parsePackagistMalware(body []byte) (PackagistMalware, error) {
	var raw struct {
		Filter *struct {
			Malware map[string]string `json:"malware"`
		} `json:"filter"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("the list of flagged versions: %w: %v", errPackagistUnreadable, clip(err.Error(), 200))
	}
	if raw.Filter == nil || raw.Filter.Malware == nil {
		return nil, fmt.Errorf("the list of flagged versions has no malware list: %w", errPackagistUnreadable)
	}
	if len(raw.Filter.Malware) > maxMalwareNames {
		return nil, fmt.Errorf("the list of flagged versions names %d packages: %w", len(raw.Filter.Malware), errPackagistOverLimit)
	}
	return PackagistMalware(raw.Filter.Malware), nil
}

// flags reports whether the list flags the version of the package. known is
// false when the package's entry cannot be read (a version of a form that is
// not understood): the answer is then not "not flagged".
func (m PackagistMalware) flags(name string, v composerVersion) (flagged, known bool) {
	entry, ok := m[name]
	if !ok {
		return false, true
	}
	known = true
	for _, term := range strings.Split(entry, "|") {
		term = strings.TrimSpace(term)
		if term == "*" {
			return true, true
		}
		tv, ok := parseComposerVersion(term)
		if !ok {
			known = false
			continue
		}
		if tv.String() == v.String() {
			return true, true
		}
	}
	return false, known
}

// parsePackagistMetadata reads a metadata file of the package: the releases
// of the "packages" member under the package's own name, with the file's
// abbreviation undone (each release after the first lists only the fields
// that differ from the release before it, and "__unset" for a field the
// release before had and it has not), and the security-advisories list.
func parsePackagistMetadata(body []byte, name string) (*PackagistMetadata, error) {
	var raw struct {
		Minified   string                       `json:"minified"`
		Packages   map[string][]json.RawMessage `json:"packages"`
		Advisories []struct {
			ID       string `json:"advisoryId"`
			Affected string `json:"affectedVersions"`
		} `json:"security-advisories"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("the metadata file of %s is not readable: %v", name, clip(err.Error(), 200))
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("the metadata file of %s has data after its value", name)
	}
	if raw.Minified != "" && raw.Minified != "composer/2.0" {
		return nil, fmt.Errorf("the metadata file of %s is abbreviated as %q, which is not understood", name, clip(raw.Minified, 40))
	}
	if len(raw.Packages) != 1 {
		return nil, fmt.Errorf("the metadata file of %s describes %d packages, not the one", name, len(raw.Packages))
	}
	entries, ok := raw.Packages[name]
	if !ok {
		return nil, fmt.Errorf("the metadata file asked for %s describes another package", name)
	}
	if len(entries) > maxPackagistReleases {
		return nil, fmt.Errorf("the metadata file of %s lists %d releases: %w", name, len(entries), errPackagistOverLimit)
	}
	if len(raw.Advisories) > maxPackagistAdvs {
		return nil, fmt.Errorf("the metadata file of %s lists %d advisories: %w", name, len(raw.Advisories), errPackagistOverLimit)
	}
	out := &PackagistMetadata{Name: name}
	minified := raw.Minified != ""
	var cur map[string]json.RawMessage
	seen := map[string]bool{}
	refs := 0
	links := packagistLinkCache{}
	for i, e := range entries {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(e, &fields); err != nil {
			return nil, fmt.Errorf("release %d of the metadata file of %s is not an object", i, name)
		}
		if cur == nil || !minified {
			cur = fields
		} else {
			next := make(map[string]json.RawMessage, len(cur)+len(fields))
			for k, v := range cur {
				next[k] = v
			}
			for k, v := range fields {
				if packagistUnset(v) {
					delete(next, k)
				} else {
					next[k] = v
				}
			}
			cur = next
		}
		if len(cur) > maxPackagistFields {
			return nil, fmt.Errorf("release %d of the metadata file of %s has %d fields: %w", i, name, len(cur), errPackagistOverLimit)
		}
		if refs += len(cur); refs > maxPackagistFieldRefs {
			return nil, fmt.Errorf("the releases of the metadata file of %s carry more than %d fields together: %w", name, maxPackagistFieldRefs, errPackagistOverLimit)
		}
		r, err := packagistRelease(cur, links)
		if err != nil {
			return nil, fmt.Errorf("release %d of the metadata file of %s: %v", i, name, err)
		}
		if got := fieldString(cur, "name"); got != "" && got != name {
			return nil, fmt.Errorf("release %s of the metadata file of %s is named %q", clip(r.Version, 40), name, clip(got, 60))
		}
		key := r.Version
		if v, ok := parseComposerVersion(r.Version); ok {
			key = v.String()
		}
		if seen[key] {
			return nil, fmt.Errorf("the metadata file of %s lists %s twice", name, clip(r.Version, 40))
		}
		seen[key] = true
		out.Releases = append(out.Releases, r)
	}
	for _, a := range raw.Advisories {
		out.Advisories = append(out.Advisories, PackagistAdvisory{ID: a.ID, Affected: a.Affected})
	}
	return out, nil
}

// fieldString is a field of a release that is a string, "" otherwise.
func fieldString(fields map[string]json.RawMessage, key string) string {
	var s string
	if raw, ok := fields[key]; ok && json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// packagistUnset reports whether a field's value is the string that says the
// release does not have the field the one before it had.
func packagistUnset(v json.RawMessage) bool {
	if len(v) == 0 || v[0] != '"' {
		return false
	}
	var s string
	return json.Unmarshal(v, &s) == nil && s == "__unset"
}

// packagistLinkCache keeps what a member of a release was read as, by the
// bytes of the file it is written in: a release that carries a member on
// from the one before it shares those bytes, so the member is read once and
// what was read is shared.
type packagistLinkCache map[*byte]packagistLinksRead

type packagistLinksRead struct {
	links  []composerLink
	source *composerSource
	dist   *composerDist
	err    error
}

func (c packagistLinkCache) read(raw json.RawMessage) ([]composerLink, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	key := &raw[0]
	if r, ok := c[key]; ok {
		return r.links, r.err
	}
	links, err := packagistLinks(raw)
	c[key] = packagistLinksRead{links: links, err: err}
	return links, err
}

// packagistRelease reads the fields of one release.
func packagistRelease(fields map[string]json.RawMessage, links packagistLinkCache) (PackagistRelease, error) {
	r := PackagistRelease{fields: fields, Version: fieldString(fields, "version"), Type: fieldString(fields, "type")}
	if r.Version == "" {
		return r, errors.New("it has no version")
	}
	if len(r.Version) > maxComposerVersionLen {
		return r, errors.New("its version is too long")
	}
	if r.Type == "" {
		r.Type = "library"
	}
	var err error
	for _, l := range []struct {
		key string
		dst *[]composerLink
	}{{"require", &r.Require}, {"conflict", &r.Conflict}, {"replace", &r.Replace}, {"provide", &r.Provide}} {
		if *l.dst, err = links.read(fields[l.key]); err != nil {
			return r, fmt.Errorf("%s of %s: %v", l.key, clip(r.Version, 40), err)
		}
	}
	if raw, ok := fields["source"]; ok && len(raw) > 0 && string(raw) != "null" {
		c, seen := links[&raw[0]]
		if !seen {
			var s struct{ Type, URL, Reference string }
			if err := json.Unmarshal(raw, &s); err != nil {
				c.err = errors.New("is not an object of strings")
			} else {
				c.source = &composerSource{Type: s.Type, URL: s.URL, Reference: s.Reference}
			}
			links[&raw[0]] = c
		}
		if c.err != nil {
			return r, fmt.Errorf("source of %s %v", clip(r.Version, 40), c.err)
		}
		r.Source = c.source
	}
	if raw, ok := fields["dist"]; ok && len(raw) > 0 && string(raw) != "null" {
		c, seen := links[&raw[0]]
		if !seen {
			var d struct{ Type, URL, Reference, Shasum string }
			if err := json.Unmarshal(raw, &d); err != nil {
				c.err = errors.New("is not an object of strings")
			} else {
				c.dist = &composerDist{Type: d.Type, URL: d.URL, Reference: d.Reference, Shasum: d.Shasum}
			}
			links[&raw[0]] = c
		}
		if c.err != nil {
			return r, fmt.Errorf("dist of %s %v", clip(r.Version, 40), c.err)
		}
		r.Dist = c.dist
	}
	if s := fieldString(fields, "published-time"); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			r.Published, r.PublishedOK = t, true
		}
	}
	return r, nil
}

// packagistLinks reads a member that maps package names to constraints. A
// release with none writes nothing, or an empty array.
func packagistLinks(raw json.RawMessage) ([]composerLink, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil || len(arr) != 0 {
			return nil, errors.New("it is an array that is not empty")
		}
		return nil, nil
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("it is not an object of strings")
	}
	if len(m) > maxPackagistLinks {
		return nil, fmt.Errorf("it names %d packages", len(m))
	}
	out := make([]composerLink, 0, len(m))
	for name, c := range m {
		out = append(out, composerLink{Name: name, Constraint: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// release is the release of the version, compared as Composer normalizes
// versions, so that "v7.4.21" and "7.4.21" are one.
func (m *PackagistMetadata) release(version string) (PackagistRelease, bool) {
	want, ok := parseComposerVersion(version)
	if !ok {
		return PackagistRelease{}, false
	}
	for _, r := range m.Releases {
		if v, ok := parseComposerVersion(r.Version); ok && v.String() == want.String() {
			return r, true
		}
	}
	return PackagistRelease{}, false
}

// advisoryHits reports whether a security advisory of the file affects the
// version, which is what makes Composer leave the version out when it
// resolves. known is false when an advisory's range cannot be read: the answer
// is then not "not affected". ids are the advisories that affect it.
func (m *PackagistMetadata) advisoryHits(v composerVersion) (ids []string, known bool) {
	known = true
	for _, a := range m.Advisories {
		c, ok := parseComposerConstraint(a.Affected)
		if !ok {
			known = false
			continue
		}
		if c.matches(v) {
			ids = append(ids, a.ID)
		}
	}
	sort.Strings(ids)
	return ids, known
}
