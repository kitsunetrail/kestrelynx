package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

const (
	testManifestCode = "manifest-code-0123456789_abc"
	testPEMBody      = "pem-body-do-not-print"
	convertBody      = `{"id": 4242, "slug": "kestrelynx-example", "client_secret": "client-secret-value",
		"webhook_secret": "webhook-secret-value", "pem": "` + testPEMBody + `",
		"owner": {"login": "Example", "type": "Organization"},
		"permissions": {"contents": "write", "metadata": "read"}, "events": []}`
)

func TestAppOwnerType(t *testing.T) {
	var gotAuth, gotPath, gotMethod string
	var hasAuth bool
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasAuth = r.Header["Authorization"]
		gotAuth, gotPath, gotMethod = r.Header.Get("Authorization"), r.URL.RequestURI(), r.Method
		switch r.URL.Path {
		case "/users/example-user":
			jsonResp(w, 200, `{"login": "example-user", "type": "User"}`)
		case "/users/example-org":
			jsonResp(w, 200, `{"login": "example-org", "type": "Organization"}`)
		case "/users/a-bot":
			jsonResp(w, 200, `{"login": "a-bot", "type": "Bot"}`)
		case "/users/garbled":
			jsonResp(w, 200, `[]`)
		default:
			jsonResp(w, 404, `{"message": "Not Found"}`)
		}
	}))
	ctx := context.Background()
	for _, tc := range []struct {
		owner, want string
		err         error
	}{
		{"example-user", "User", nil},
		{"example-org", "Organization", nil},
		{"missing", "", ErrAccountNotFound},
		{"a-bot", "", ErrBadResponse},
		{"garbled", "", ErrBadResponse},
		{"bad owner", "", ErrInvalidInput},
		{"", "", ErrInvalidInput},
	} {
		got, err := a.OwnerType(ctx, tc.owner)
		if got != tc.want || !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
			t.Errorf("OwnerType(%q) = %q, %v; want %q, %v", tc.owner, got, err, tc.want, tc.err)
		}
	}
	if _, err := a.OwnerType(ctx, "example-user"); err != nil {
		t.Fatal(err)
	}
	if hasAuth || gotAuth != "" {
		t.Errorf("an Authorization header was sent: %q", gotAuth)
	}
	if gotPath != "/users/example-user" || gotMethod != http.MethodGet {
		t.Errorf("request = %s %s", gotMethod, gotPath)
	}
}

func TestAppOwnerTypeServerError(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 500, `{"message":"boom"}`)
	}))
	_, err := a.OwnerType(context.Background(), "example-user")
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 500 || errors.Is(err, ErrAccountNotFound) {
		t.Errorf("err = %v; want a 500 StatusError", err)
	}
}

func TestAppConvertManifest(t *testing.T) {
	var gotPath, gotMethod string
	var hasAuth bool
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasAuth = r.Header["Authorization"]
		gotPath, gotMethod = r.URL.EscapedPath(), r.Method
		jsonResp(w, 201, convertBody)
	}))
	app, err := a.ConvertManifest(context.Background(), testManifestCode)
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotPath != "/app-manifests/"+testManifestCode+"/conversions" {
		t.Errorf("request = %s %s", gotMethod, gotPath)
	}
	if hasAuth {
		t.Error("an Authorization header was sent")
	}
	if app.ID != 4242 || app.Slug != "kestrelynx-example" || app.OwnerLogin != "Example" || app.OwnerType != "Organization" {
		t.Errorf("app = %+v", app)
	}
	if app.Permissions["contents"] != "write" || app.Permissions["metadata"] != "read" || len(app.Permissions) != 2 || len(app.Events) != 0 {
		t.Errorf("permissions/events = %v %v", app.Permissions, app.Events)
	}
	if app.PEM.Value() != testPEMBody {
		t.Error("the key was not read")
	}
	js, _ := json.Marshal(app)
	var buf strings.Builder
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "app", app, "pem", app.PEM)
	for _, shown := range []string{
		fmt.Sprintf("%v", app), fmt.Sprintf("%+v", app), fmt.Sprintf("%#v", app), fmt.Sprintf("%s", app.PEM), string(js), buf.String(),
	} {
		if strings.Contains(shown, testPEMBody) || strings.Contains(shown, "client-secret-value") || strings.Contains(shown, "webhook-secret-value") {
			t.Errorf("a secret is shown: %q", shown)
		}
	}
}

func TestAppConvertManifestErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"not found", 404, `{"message":"Not Found"}`, ErrManifestCodeUnusable},
		{"unprocessable", 422, `{"message":"` + testManifestCode + `"}`, ErrManifestCodeUnusable},
		{"ok but not created", 200, convertBody, ErrBadResponse},
		{"not json", 201, `pem`, ErrBadResponse},
		{"no key", 201, `{"id":1,"slug":"s"}`, ErrBadResponse},
		{"no id", 201, `{"slug":"s","pem":"k"}`, ErrBadResponse},
		{"too large", 201, `{"pem":"` + strings.Repeat("a", 65<<10) + `"}`, ErrTooLarge},
		{"redirect", 302, ``, ErrBadResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 302 {
					w.Header().Set("Location", "https://example.com/"+testManifestCode)
				}
				jsonResp(w, tc.status, tc.body)
			}))
			_, err := a.ConvertManifest(context.Background(), testManifestCode)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v; want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), testManifestCode) || strings.Contains(err.Error(), testPEMBody) {
				t.Errorf("the error shows a secret: %v", err)
			}
		})
	}
}

func TestAppConvertManifestServerErrorHidesCode(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 500, `{"message":"`+testManifestCode+`"}`)
	}))
	_, err := a.ConvertManifest(context.Background(), testManifestCode)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 500 || strings.Contains(err.Error(), testManifestCode) {
		t.Errorf("err = %v", err)
	}
}

func TestAppConvertManifestTransportErrorHidesCode(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	_, err := a.ConvertManifest(context.Background(), testManifestCode)
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), testManifestCode) {
		t.Errorf("the error shows the code: %v", err)
	}
}

func TestAppConvertManifestRejectsOddCodes(t *testing.T) {
	var calls int
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		jsonResp(w, 201, convertBody)
	}))
	for _, code := range []string{"", "a/b", "a b", "a.b", "../x", strings.Repeat("a", 201)} {
		if _, err := a.ConvertManifest(context.Background(), code); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ConvertManifest(%q) err = %v", code, err)
		}
	}
	if calls != 0 {
		t.Errorf("%d requests were sent", calls)
	}
}

func TestAppConvertManifestReadsEvents(t *testing.T) {
	a, _ := newAppTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jsonResp(w, 201, strings.Replace(convertBody, `"events": []`, `"events": ["push", "issues"]`, 1))
	}))
	app, err := a.ConvertManifest(context.Background(), testManifestCode)
	if err != nil {
		t.Fatal(err)
	}
	if len(app.Events) != 2 || app.Events[0] != "push" || app.Events[1] != "issues" {
		t.Errorf("events = %v", app.Events)
	}
}
