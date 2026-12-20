package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testJWT      = "jwt-header.jwt-payload.jwt-signature"
	testInstTok  = "inst-token-value-0123456789"
	installsBody = `[
		{"id": 11, "account": {"login": "Other", "type": "Organization"}, "suspended_at": null},
		{"id": 12, "account": {"login": "Example", "type": "User"}, "suspended_at": null},
		{"id": 13, "account": {"login": "Example", "type": "Organization"}, "suspended_at": null},
		{"id": 14, "account": {"login": "Gone", "type": "Organization"}, "suspended_at": "2026-01-02T03:04:05Z"}
	]`
)

func newAppTest(t *testing.T, h http.Handler) (*AppAPI, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	a := NewAppAPI(AppOptions{
		HTTPClient: srv.Client(),
		AllowAddr:  func(ip net.IP, port string) bool { return ip.IsLoopback() },
	})
	a.base = srv.URL
	return a, srv
}

func TestAppInstallationSelection(t *testing.T) {
	var gotAuth, gotPath, gotMethod, gotAccept, gotVer, gotUA string
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotMethod = r.Header.Get("Authorization"), r.URL.RequestURI(), r.Method
		gotAccept, gotVer, gotUA = r.Header.Get("Accept"), r.Header.Get("X-GitHub-Api-Version"), r.Header.Get("User-Agent")
		jsonResp(w, 200, installsBody)
	}))
	ctx := context.Background()
	for _, tc := range []struct {
		owner, typ string
		want       int64
		err        error
	}{
		{"example", "User", 12, nil},
		{"EXAMPLE", "Organization", 13, nil},
		{"Example", "User", 12, nil},
		{"other", "User", 0, ErrInstallationNotFound}, // wrong type is not chosen
		{"missing", "User", 0, ErrInstallationNotFound},
		{"gone", "Organization", 0, ErrInstallationSuspended},
	} {
		id, err := a.Installation(ctx, testJWT, tc.owner, tc.typ)
		if id != tc.want || !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
			t.Errorf("Installation(%q, %q) = %d, %v; want %d, %v", tc.owner, tc.typ, id, err, tc.want, tc.err)
		}
	}
	if gotAuth != "Bearer "+testJWT {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotPath != "/app/installations?per_page=100" || gotMethod != http.MethodGet {
		t.Errorf("request = %s %s", gotMethod, gotPath)
	}
	if gotAccept != "application/vnd.github+json" || gotVer != "2022-11-28" || gotUA != "kestrelynx" {
		t.Errorf("headers = %q %q %q", gotAccept, gotVer, gotUA)
	}
}

func TestAppUnauthorized(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 401, `{"message":"echo `+testJWT+`"}`)
	}))
	_, err := a.Installation(context.Background(), testJWT, "example", "User")
	if !errors.Is(err, ErrAppUnauthorized) {
		t.Fatalf("Installation error = %v", err)
	}
	_, err = a.InstallationToken(context.Background(), testJWT, 12)
	if !errors.Is(err, ErrAppUnauthorized) {
		t.Fatalf("InstallationToken error = %v", err)
	}
	if strings.Contains(err.Error(), testJWT) {
		t.Errorf("error holds the JWT: %v", err)
	}
}

func TestAppInstallationToken(t *testing.T) {
	var gotAuth, gotPath, gotMethod string
	var gotLen int64 = -1
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotMethod, gotLen = r.Header.Get("Authorization"), r.URL.Path, r.Method, r.ContentLength
		jsonResp(w, 201, `{"token":"`+testInstTok+`","expires_at":"2026-12-20T10:00:00Z","permissions":{"contents":"write","metadata":"read"}}`)
	}))
	tok, err := a.InstallationToken(context.Background(), testJWT, 12)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Token.Value() != testInstTok {
		t.Errorf("token value wrong")
	}
	if !tok.ExpiresAt.Equal(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("ExpiresAt = %v", tok.ExpiresAt)
	}
	if tok.Permissions["contents"] != "write" || len(tok.Permissions) != 2 {
		t.Errorf("Permissions = %v", tok.Permissions)
	}
	if gotAuth != "Bearer "+testJWT || gotPath != "/app/installations/12/access_tokens" || gotMethod != http.MethodPost || gotLen > 0 {
		t.Errorf("request = %s %s auth=%q len=%d", gotMethod, gotPath, gotAuth, gotLen)
	}
}

func TestAppInstallationTokenErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		hdr    map[string]string
		check  func(error) bool
	}{
		{"not found", 404, `{"message":"Not Found"}`, nil, func(e error) bool { return errors.Is(e, ErrInstallationNotFound) }},
		{"rate limited", 403, `{}`, map[string]string{"X-RateLimit-Remaining": "0"}, func(e error) bool { return errors.Is(e, ErrRateLimited) }},
		{"server", 500, `{}`, nil, func(e error) bool {
			var se *StatusError
			return errors.As(e, &se) && se.Status == 500
		}},
		{"empty token", 201, `{"token":"","expires_at":"2026-12-20T10:00:00Z"}`, nil, func(e error) bool { return errors.Is(e, ErrBadResponse) }},
		{"bad expiry", 201, `{"token":"` + testInstTok + `","expires_at":"soon"}`, nil, func(e error) bool { return errors.Is(e, ErrBadResponse) }},
		{"no expiry", 201, `{"token":"` + testInstTok + `"}`, nil, func(e error) bool { return errors.Is(e, ErrBadResponse) }},
		{"not json", 201, `nope ` + testInstTok, nil, func(e error) bool { return errors.Is(e, ErrBadResponse) }},
		{"wrong success status", 200, `{"token":"` + testInstTok + `","expires_at":"2026-12-20T10:00:00Z"}`, nil, func(e error) bool { return errors.Is(e, ErrBadResponse) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.hdr {
					w.Header().Set(k, v)
				}
				jsonResp(w, tc.status, tc.body)
			}))
			tok, err := a.InstallationToken(context.Background(), testJWT, 12)
			if err == nil || !tc.check(err) {
				t.Fatalf("error = %v", err)
			}
			if tok.Token != "" {
				t.Errorf("a token came back with the error")
			}
			if s := err.Error(); strings.Contains(s, testJWT) || strings.Contains(s, testInstTok) {
				t.Errorf("error holds a secret: %v", err)
			}
		})
	}
}

func TestAppDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	var target *httptest.Server
	target = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		jsonResp(w, 200, `[]`)
	}))
	t.Cleanup(target.Close)
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x", http.StatusFound)
	}))
	_, err := a.Installation(context.Background(), testJWT, "example", "User")
	if !errors.Is(err, ErrBadResponse) {
		t.Fatalf("error = %v", err)
	}
	_, err = a.InstallationToken(context.Background(), testJWT, 12)
	if !errors.Is(err, ErrBadResponse) {
		t.Fatalf("error = %v", err)
	}
	if hits.Load() != 0 {
		t.Errorf("the redirect target was reached %d times", hits.Load())
	}
}

func TestAppResponseTooLarge(t *testing.T) {
	big := strings.Repeat("x", maxInstallationTokenBytes+10)
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// No Content-Length: the cap is enforced while reading.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(201)
			fl, _ := w.(http.Flusher)
			fmt.Fprint(w, `{"token":"`+big+`"}`)
			fl.Flush()
			return
		}
		jsonResp(w, 200, `[`+strings.Repeat(`{"id":1,"account":{"login":"a","type":"User"}},`, maxInstallationListBytes/10)+`{}]`)
	}))
	if _, err := a.Installation(context.Background(), testJWT, "zzz", "User"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("Installation error = %v", err)
	}
	if _, err := a.InstallationToken(context.Background(), testJWT, 12); !errors.Is(err, ErrTooLarge) {
		t.Errorf("InstallationToken error = %v", err)
	}
}

func TestAppErrorBodyIsNotInTheError(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 500, `{"message":"boom `+testJWT+` `+testInstTok+`"}`)
	}))
	_, err := a.InstallationToken(context.Background(), testJWT, 12)
	if err == nil {
		t.Fatal("no error")
	}
	if s := err.Error(); strings.Contains(s, testJWT) || strings.Contains(s, testInstTok) || strings.Contains(s, "boom") {
		t.Errorf("error holds the response body: %v", err)
	}
}

func TestAppTransportErrorMasksJWT(t *testing.T) {
	// The resolver's error text ends up in the transport error; it must come
	// out with the JWT masked.
	a := NewAppAPI(AppOptions{Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
		return nil, fmt.Errorf("lookup failed for %s", testJWT)
	}})
	_, err := a.Installation(context.Background(), testJWT, "example", "User")
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), testJWT) {
		t.Errorf("error holds the JWT: %v", err)
	}
	if !strings.Contains(err.Error(), "lookup failed") {
		t.Errorf("the error lost its cause: %v", err)
	}
}

func TestAppDoesNotUseAProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "no", http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, installsBody)
	}))
	t.Cleanup(srv.Close)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(proxyURL)
	a := NewAppAPI(AppOptions{
		HTTPClient: &http.Client{Transport: tr},
		AllowAddr:  func(ip net.IP, port string) bool { return ip.IsLoopback() },
	})
	a.base = srv.URL
	if _, err := a.Installation(context.Background(), testJWT, "example", "User"); err != nil {
		t.Fatal(err)
	}
	if proxyHits.Load() != 0 {
		t.Errorf("the proxy was contacted %d times", proxyHits.Load())
	}
}
func TestAppTimeout(t *testing.T) {
	release := make(chan struct{})
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release) })
	a.timeout = 50 * time.Millisecond
	_, err := a.Installation(context.Background(), testJWT, "example", "User")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v", err)
	}
}

func TestInstallationTokenIsNeverPrinted(t *testing.T) {
	tok := InstallationToken{Token: Token(testInstTok), ExpiresAt: time.Unix(0, 0), Permissions: map[string]string{"contents": "write"}}
	for _, v := range []any{tok, &tok, []InstallationToken{tok}, map[string]InstallationToken{"k": tok}} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
			if s := fmt.Sprintf(f, v); strings.Contains(s, testInstTok) {
				t.Errorf("%s of %T holds the token: %s", f, v, s)
			}
		}
		b, err := json.Marshal(v)
		if err != nil || strings.Contains(string(b), testInstTok) {
			t.Errorf("json of %T = %s, %v", v, b, err)
		}
	}
	var sb strings.Builder
	slog.New(slog.NewTextHandler(&sb, nil)).Info("x", "t", tok, "p", &tok)
	slog.New(slog.NewJSONHandler(&sb, nil)).Info("x", "t", tok, slog.Any("p", &tok), slog.Group("g", "t", tok.Token))
	if strings.Contains(sb.String(), testInstTok) {
		t.Errorf("slog output holds the token: %s", sb.String())
	}
}

func TestAppInfo(t *testing.T) {
	var gotAuth, gotPath, gotMethod string
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath, gotMethod = r.Header.Get("Authorization"), r.URL.RequestURI(), r.Method
		jsonResp(w, 200, `{"id": 7, "slug": "example-app", "permissions": {"contents": "write", "metadata": "read"}}`)
	}))
	info, err := a.App(context.Background(), testJWT)
	if err != nil {
		t.Fatal(err)
	}
	if info.Slug != "example-app" || info.Permissions["contents"] != "write" || info.Permissions["metadata"] != "read" || len(info.Permissions) != 2 {
		t.Errorf("info = %+v", info)
	}
	if gotAuth != "Bearer "+testJWT || gotPath != "/app" || gotMethod != http.MethodGet {
		t.Errorf("request = %s %s with %q", gotMethod, gotPath, gotAuth)
	}
}

func TestAppInfoErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   error
	}{
		"unauthorized": {401, `{"message":"echo ` + testJWT + `"}`, ErrAppUnauthorized},
		"not found":    {404, `{}`, ErrNotFound},
		"not json":     {200, `<html>`, ErrBadResponse},
		"no slug":      {200, `{"permissions": {}}`, ErrBadResponse},
	} {
		a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { jsonResp(w, tc.status, tc.body) }))
		_, err := a.App(context.Background(), testJWT)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), testJWT) {
			t.Errorf("%s: error holds the JWT: %v", name, err)
		}
	}
}

func TestAppInfoIsBoundedAndMasksTheJWT(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 200, `{"slug":"`+strings.Repeat("x", maxAppInfoBytes)+`"}`)
	}))
	if _, err := a.App(context.Background(), testJWT); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
	if _, err := a.App(context.Background(), ""); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("no JWT: err = %v", err)
	}
	b := NewAppAPI(AppOptions{Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
		return nil, fmt.Errorf("lookup failed for %s", testJWT)
	}})
	if _, err := b.App(context.Background(), testJWT); err == nil || strings.Contains(err.Error(), testJWT) {
		t.Errorf("transport error = %v", err)
	}
}
