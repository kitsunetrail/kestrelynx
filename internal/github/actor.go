package github

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// maxLoginChars bounds the login a response may name.
	maxLoginChars = 100
	// maxUserBytes bounds the answer to GET /user.
	maxUserBytes = 64 << 10
)

// Logins remembers the login that each credential belongs to, keyed by a
// digest of the Authorization value so that no credential is kept. The zero
// value is ready to use and it is safe for concurrent use. Only a login that
// was read successfully is remembered.
type Logins struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte]string
}

func (l *Logins) get(auth string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v, ok := l.m[sha256.Sum256([]byte(auth))]
	return v, ok
}

func (l *Logins) put(auth, login string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[[sha256.Size]byte]string{}
	}
	l.m[sha256.Sum256([]byte(auth))] = login
}

// Actor returns the login the writes to repo (owner/name) are made as. The
// credentials answer it when they know it; otherwise it is the login of the
// token chosen for the owner, read with GET /user once per token (see
// Options.Logins). That request is not counted against the request budget,
// is never redirected, and is sent with the Authorization chosen for the
// owner of repo, which is not chosen again. An anonymous request has no
// login.
func (w *Writer) Actor(ctx context.Context, repo string) (string, error) {
	rp, err := ParseRepo(repo)
	if err != nil {
		return "", err
	}
	c := w.c
	if c.actor != nil {
		login, known, err := c.actor.Actor(rp.Owner)
		if err != nil {
			return "", c.actorErr(rp.Owner, err)
		}
		if known {
			return login, nil
		}
	}
	a, err := c.authorize(ctx, rp.Owner)
	if err != nil {
		return "", err
	}
	if a == "" {
		return "", fmt.Errorf("%w: requests to the repositories of %s are anonymous and have no login", ErrAuthRequired, rp.Owner)
	}
	logins := c.opts.Logins
	if logins == nil {
		logins = w.ownLogins
	}
	if login, ok := logins.get(a); ok {
		return login, nil
	}
	login, err := w.readLogin(ctx, a)
	if err != nil {
		return "", c.redact(err)
	}
	logins.put(a, login)
	return login, nil
}

// actorErr reports a failure of an ActorNamer: a *CredentialError as it is,
// and the text of any other error dropped, as it may hold a credential.
func (c *Client) actorErr(owner string, err error) error {
	if ce, ok := err.(*CredentialError); ok {
		return ce
	}
	return &CredentialError{Owner: owner, Reason: "the login of the credentials could not be obtained"}
}

// readLogin reads the login of the user the Authorization value belongs to
// with GET /user. The request is not counted against the request budget.
func (w *Writer) readLogin(ctx context.Context, auth string) (string, error) {
	c := w.c
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/user", nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadResponse, err)
	}
	req.Header.Set("Accept", acceptJSON)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "kestrelynx")
	req.Header.Set("Authorization", auth)
	resp, err := w.wh.Do(req)
	if err != nil {
		// url.Error carries the URL, never a header.
		return "", fmt.Errorf("github: GET %s: %w", req.URL.Redacted(), err)
	}
	defer resp.Body.Close()

	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	max := int64(maxUserBytes)
	if !ok {
		max = maxErrorBodyBytes
	}
	if ok && resp.ContentLength > max {
		return "", fmt.Errorf("%w: response declares %d bytes (limit %d)", ErrTooLarge, resp.ContentLength, max)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return "", fmt.Errorf("github: read %s: %w", req.URL.Redacted(), err)
	}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return "", fmt.Errorf("%w: GET /user answered HTTP %d, a redirect, which is not followed", ErrBadResponse, resp.StatusCode)
	case !ok:
		return "", statusErr(&response{status: resp.StatusCode, header: resp.Header}, time.Now())
	case int64(len(body)) > max:
		return "", fmt.Errorf("%w: response is over %d bytes", ErrTooLarge, max)
	}
	var v struct {
		Login string `json:"login"`
	}
	if json.Unmarshal(body, &v) != nil || v.Login == "" || !utf8.ValidString(v.Login) || utf8.RuneCountInString(v.Login) > maxLoginChars {
		return "", fmt.Errorf("%w: GET /user holds no usable login", ErrBadResponse)
	}
	return v.Login, nil
}
