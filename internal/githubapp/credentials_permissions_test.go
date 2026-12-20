package githubapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

func TestCredentialsPermissions(t *testing.T) {
	ctx := context.Background()
	t.Run("an unregistered owner has none and nothing is requested", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		got, err := e.c.Permissions(ctx, "other")
		if got != nil || err != nil {
			t.Errorf("Permissions = %v, %v, want nil, nil", got, err)
		}
		got, err = e.c.AppPermissions(ctx, "other")
		if got != nil || err != nil {
			t.Errorf("AppPermissions = %v, %v, want nil, nil", got, err)
		}
		if inst, tok := e.iss.counts(); inst != 0 || tok != 0 || e.iss.appN != 0 {
			t.Errorf("the issuer was asked (%d, %d, %d)", inst, tok, e.iss.appN)
		}
	})
	t.Run("a registered owner gets a copy of what the token was granted", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		e.iss.setPerms(map[string]string{"contents": "write", "metadata": "read"})
		e.c.BeginCycle()
		got, err := e.c.Permissions(ctx, "ACME")
		if err != nil || !reflect.DeepEqual(got, map[string]string{"contents": "write", "metadata": "read"}) {
			t.Fatalf("Permissions = %v, %v", got, err)
		}
		got["contents"] = "none"
		again, _ := e.c.Permissions(ctx, "acme")
		if again["contents"] != "write" {
			t.Errorf("the answer is not a copy: %v", again)
		}
		// The token is used again, not issued again, and an Authorization
		// afterwards sends the same one.
		if _, tok := e.iss.counts(); tok != 1 {
			t.Errorf("%d tokens issued, want 1", tok)
		}
		if _, err := e.auth("acme"); err != nil {
			t.Errorf("Authorization: %v", err)
		}
		if _, tok := e.iss.counts(); tok != 1 {
			t.Errorf("%d tokens issued after Authorization, want 1", tok)
		}
	})
	t.Run("a failed issuance is a credential error without secrets", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		e.iss.instErr = github.ErrInstallationNotFound
		e.c.BeginCycle()
		got, err := e.c.Permissions(ctx, "acme")
		wantCredErr(t, err, "not installed")
		if got != nil {
			t.Errorf("Permissions = %v", got)
		}
	})
	t.Run("a registration that cannot be read is the error", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		e.c.BeginCycle()
		corruptRegistration(t, e.store, "acme")
		e.c.BeginCycle()
		if _, err := e.c.Permissions(ctx, "acme"); err == nil {
			t.Error("no error")
		}
		if _, err := e.c.AppPermissions(ctx, "acme"); err == nil {
			t.Error("no error from AppPermissions")
		}
	})
}

func TestCredentialsAppPermissions(t *testing.T) {
	ctx := context.Background()
	e := newCredEnv(t, fallbackCreds())
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.app = github.AppInfo{Slug: "kestrelynx-test", Permissions: map[string]string{"contents": "read"}}
	e.c.BeginCycle()
	got, err := e.c.AppPermissions(ctx, "acme")
	if err != nil || !reflect.DeepEqual(got, map[string]string{"contents": "read"}) {
		t.Fatalf("AppPermissions = %v, %v", got, err)
	}
	if inst, tok := e.iss.counts(); inst != 0 || tok != 0 {
		t.Errorf("no installation token is needed, the issuer was asked (%d, %d)", inst, tok)
	}
	if len(e.iss.appJWTs) != 1 || e.iss.appJWTs[0] == "" {
		t.Fatalf("JWTs sent: %v", e.iss.appJWTs)
	}
	jwt := e.iss.appJWTs[0]
	found := false
	for _, v := range e.c.Secrets() {
		if v == jwt {
			found = true
		}
	}
	if !found {
		t.Error("the JWT is not among the secrets to mask")
	}
	// Not remembered: asking again asks GitHub again.
	if _, err := e.c.AppPermissions(ctx, "acme"); err != nil || e.iss.appN != 2 {
		t.Errorf("err = %v, App calls = %d, want 2", err, e.iss.appN)
	}
	e.iss.appErr = github.ErrAppUnauthorized
	_, err = e.c.AppPermissions(ctx, "acme")
	ce := wantCredErr(t, err, "refused the app's signature")
	if strings.Contains(ce.Error(), jwt) {
		t.Error("the error holds the JWT")
	}
	e.iss.appErr = errors.New("transport says " + jwt)
	_, err = e.c.AppPermissions(ctx, "acme")
	ce = wantCredErr(t, err, "could not be read")
	if strings.Contains(ce.Error(), "transport says") {
		t.Errorf("the reason quotes the cause: %v", ce)
	}
}

func TestCredentialsRenew(t *testing.T) {
	ctx := context.Background()
	e := newCredEnv(t, fallbackCreds())
	credRegister(t, e.store, "acme", 7, 0)
	e.iss.setPerms(map[string]string{"contents": "read"})
	e.c.BeginCycle()
	if got, err := e.c.Permissions(ctx, "acme"); err != nil || got["contents"] != "read" {
		t.Fatalf("Permissions = %v, %v", got, err)
	}
	e.iss.setPerms(map[string]string{"contents": "write"})
	// Without Renew the token in use is kept for as long as it lasts.
	if got, _ := e.c.Permissions(ctx, "acme"); got["contents"] != "read" {
		t.Fatalf("the token was not kept: %v", got)
	}
	e.c.Renew("ACME")
	got, err := e.c.Permissions(ctx, "acme")
	if err != nil || got["contents"] != "write" {
		t.Fatalf("after Renew: %v, %v", got, err)
	}
	// The installation's ID was kept: it was looked up once.
	if inst, tok := e.iss.counts(); inst != 1 || tok != 2 {
		t.Errorf("installation lookups = %d, tokens = %d, want 1 and 2", inst, tok)
	}
	e.c.Renew("nobody")
	if e.c.ownerCount() != 1 {
		t.Errorf("Renew made state for an owner with none: %d", e.c.ownerCount())
	}
}

func corruptRegistration(t *testing.T, s Store, owner string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.Dir, owner, "app.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
}
