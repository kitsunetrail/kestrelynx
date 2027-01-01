package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxInstallationListBytes  = 1 << 20
	maxAppInfoBytes           = 1 << 20
	maxInstallationTokenBytes = 64 << 10
	maxOwnerTypeBytes         = 64 << 10
	maxManifestConvertBytes   = 64 << 10
)

// manifestCodePattern is the form of the code GitHub hands back after an app
// is created from a manifest.
var manifestCodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,200}$`)

var (
	// ErrAppUnauthorized means GitHub answered 401 to a request signed as an
	// app: the signature was refused (a wrong clock, or a key that was
	// revoked).
	ErrAppUnauthorized = errors.New("github: the app's signature was refused")
	// ErrInstallationNotFound means the app is not installed on the owner, or
	// the installation no longer exists.
	ErrInstallationNotFound = errors.New("github: app installation not found")
	// ErrInstallationSuspended means the app's installation on the owner is
	// suspended.
	ErrInstallationSuspended = errors.New("github: app installation is suspended")
	// ErrAccountNotFound means GitHub has no user or organization of that
	// name.
	ErrAccountNotFound = errors.New("github: no such account")
	// ErrManifestCodeUnusable means the code of an app manifest conversion was
	// refused: it expired, was already used, or is wrong.
	ErrManifestCodeUnusable = errors.New("github: the manifest code cannot be used")
)

// InstallationToken is an installation access token. Its value prints as a
// placeholder under every fmt verb, in slog and when marshalled.
type InstallationToken struct {
	Token       Token
	ExpiresAt   time.Time
	Permissions map[string]string
}

// AppOptions configures an AppAPI. Zero values select the defaults; the
// fields mean what the same-named fields of Options mean.
type AppOptions struct {
	HTTPClient *http.Client
	Timeout    time.Duration
	Resolver   func(ctx context.Context, host string) ([]net.IP, error)
	AllowAddr  func(ip net.IP, port string) bool
}

// AppAPI makes the requests an app signs with its own JWT. It is bounded the
// way Client is (public addresses only, HTTPS to api.github.com only, no
// proxy, no redirects, a deadline and a size cap on every request), but
// requests are not counted against any budget. It is safe for concurrent use.
type AppAPI struct {
	http    *http.Client
	timeout time.Duration
	base    string // apiBase; tests point it at a local server
}

// NewAppAPI returns an AppAPI for api.github.com.
func NewAppAPI(o AppOptions) *AppAPI {
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	var hc http.Client
	if o.HTTPClient != nil {
		hc = *o.HTTPClient
	}
	// The per-request deadline is a context, so Client.Timeout stays off.
	hc.Timeout = 0
	// A redirect is not followed: the response is returned and refused.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var tr *http.Transport
	if t, ok := hc.Transport.(*http.Transport); ok {
		tr = t.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	tr.Proxy = nil
	tr.DialTLS = nil //nolint:staticcheck // deprecated, but it would bypass DialContext
	tr.DialTLSContext = nil
	resolver, allow := o.Resolver, o.AllowAddr
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialChecked(ctx, network, addr, resolver, allow)
	}
	hc.Transport = tr
	return &AppAPI{http: &hc, timeout: o.Timeout, base: apiBase}
}

// scrubAll masks every non-empty secret wherever it appears in s.
func scrubAll(s string, secrets ...string) string {
	for _, v := range secrets {
		if v != "" {
			s = strings.ReplaceAll(s, v, redacted)
		}
	}
	return s
}

// do sends one request signed with jwt and returns the response whose status
// is a success. Other statuses come back as errors and a redirect is refused.
// The text of every error has the jwt masked, as transport errors can carry
// response-supplied strings.
func (a *AppAPI) do(ctx context.Context, method, path, jwt string, limit int64) (*response, error) {
	r, err := a.doRaw(ctx, method, path, jwt, limit)
	if err != nil {
		if t := err.Error(); scrubAll(t, jwt) != t {
			err = &redactedError{err: err, text: scrubAll(t, jwt)}
		}
	}
	return r, err
}

func (a *AppAPI) doRaw(ctx context.Context, method, path, jwt string, limit int64) (*response, error) {
	if jwt == "" {
		return nil, fmt.Errorf("%w: no JWT", ErrInvalidInput)
	}
	return a.send(ctx, method, path, jwt, limit)
}

// doAnon sends one request with no Authorization header. The text of every
// error has each of secrets masked, as the URL of a request can hold one.
func (a *AppAPI) doAnon(ctx context.Context, method, path string, limit int64, secrets ...string) (*response, error) {
	r, err := a.send(ctx, method, path, "", limit)
	if err != nil {
		if t := err.Error(); scrubAll(t, secrets...) != t {
			err = &redactedError{err: err, text: scrubAll(t, secrets...)}
		}
	}
	return r, err
}

// send sends the request, signed with jwt when there is one.
func (a *AppAPI) send(ctx context.Context, method, path, jwt string, limit int64) (*response, error) {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	rawURL := a.base + path
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: the request could not be made", ErrBadResponse)
	}
	req.Header.Set("Accept", acceptJSON)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "kestrelynx")
	if jwt != "" {
		req.Header.Set("Authorization", "Bearer "+jwt)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		// url.Error carries the URL, never a header.
		return nil, fmt.Errorf("github: %s %s: %w", method, req.URL.Redacted(), err)
	}
	defer resp.Body.Close()

	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	max := limit
	if !ok {
		max = maxErrorBodyBytes
	}
	if ok && resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: response declares %d bytes (limit %d)", ErrTooLarge, resp.ContentLength, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("github: read %s: %w", req.URL.Redacted(), err)
	}
	if int64(len(body)) > max {
		if ok {
			return nil, fmt.Errorf("%w: response is over %d bytes", ErrTooLarge, limit)
		}
		body = body[:max]
	}
	r := &response{status: resp.StatusCode, header: resp.Header, body: body}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, fmt.Errorf("%w: %s answered HTTP %d, a redirect, which is not followed", ErrBadResponse, req.URL.Redacted(), resp.StatusCode)
	case !ok:
		return r, appStatusErr(r)
	}
	return r, nil
}

// appStatusErr is statusErr with a 401 reported as ErrAppUnauthorized.
func appStatusErr(r *response) error {
	if r.status == http.StatusUnauthorized {
		return ErrAppUnauthorized
	}
	return statusErr(r, time.Now())
}

// Installation returns the ID of the installation of the app that jwt signs
// for on the account owner of the given type ("User" or "Organization"). It
// reads the first page of installations only; owner matches without regard to
// case. ErrInstallationNotFound means no installation matched and
// ErrInstallationSuspended that the matching one is suspended.
func (a *AppAPI) Installation(ctx context.Context, jwt, owner, ownerType string) (int64, error) {
	r, err := a.do(ctx, http.MethodGet, "/app/installations?per_page=100", jwt, maxInstallationListBytes)
	if err != nil {
		return 0, err
	}
	var list []struct {
		ID      int64 `json:"id"`
		Account *struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
		SuspendedAt json.RawMessage `json:"suspended_at"`
	}
	if err := json.Unmarshal(r.body, &list); err != nil {
		return 0, fmt.Errorf("%w: installations: not a list of installations", ErrBadResponse)
	}
	for _, in := range list {
		if in.Account == nil || !strings.EqualFold(in.Account.Login, owner) || in.Account.Type != ownerType {
			continue
		}
		if s := strings.TrimSpace(string(in.SuspendedAt)); s != "" && s != "null" {
			return 0, ErrInstallationSuspended
		}
		if in.ID <= 0 {
			return 0, fmt.Errorf("%w: installations: no ID", ErrBadResponse)
		}
		return in.ID, nil
	}
	return 0, ErrInstallationNotFound
}

// InstallationToken creates an installation access token for the installation
// with the given ID. The 404 of a missing installation is
// ErrInstallationNotFound.
func (a *AppAPI) InstallationToken(ctx context.Context, jwt string, installationID int64) (InstallationToken, error) {
	if installationID <= 0 {
		return InstallationToken{}, fmt.Errorf("%w: installation ID", ErrInvalidInput)
	}
	path := "/app/installations/" + url.PathEscape(strconv.FormatInt(installationID, 10)) + "/access_tokens"
	r, err := a.do(ctx, http.MethodPost, path, jwt, maxInstallationTokenBytes)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return InstallationToken{}, ErrInstallationNotFound
		}
		return InstallationToken{}, err
	}
	var v struct {
		Token       string            `json:"token"`
		ExpiresAt   string            `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if r.status != http.StatusCreated || json.Unmarshal(r.body, &v) != nil {
		return InstallationToken{}, fmt.Errorf("%w: access token: unexpected response", ErrBadResponse)
	}
	exp, perr := time.Parse(time.RFC3339, v.ExpiresAt)
	if v.Token == "" || perr != nil {
		return InstallationToken{}, fmt.Errorf("%w: access token: no usable token or expiry", ErrBadResponse)
	}
	return InstallationToken{Token: Token(v.Token), ExpiresAt: exp, Permissions: v.Permissions}, nil
}

// AppInfo is what GitHub says about the app that a JWT signs for.
type AppInfo struct {
	Slug string
	// Permissions maps a permission name ("contents") to the level the app
	// is given ("read", "write" or "admin").
	Permissions map[string]string
}

// App reads the app that jwt signs for: its slug and the permissions the app
// itself is given, which an installation may not have been granted yet.
func (a *AppAPI) App(ctx context.Context, jwt string) (AppInfo, error) {
	r, err := a.do(ctx, http.MethodGet, "/app", jwt, maxAppInfoBytes)
	if err != nil {
		return AppInfo{}, err
	}
	var v struct {
		Slug        string            `json:"slug"`
		Permissions map[string]string `json:"permissions"`
	}
	if json.Unmarshal(r.body, &v) != nil || v.Slug == "" {
		return AppInfo{}, fmt.Errorf("%w: app: no slug", ErrBadResponse)
	}
	return AppInfo{Slug: v.Slug, Permissions: v.Permissions}, nil
}
