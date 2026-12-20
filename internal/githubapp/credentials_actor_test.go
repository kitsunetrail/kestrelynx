package githubapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// namingFallback is a fallback that also knows the login of its writes.
type namingFallback struct {
	github.Credentials
	login string
	known bool
	err   error
}

func (n namingFallback) Actor(string) (string, bool, error) { return n.login, n.known, n.err }

func TestCredentialsActor(t *testing.T) {
	t.Run("registered owner is the bot of the app", func(t *testing.T) {
		e := newCredEnv(t, namingFallback{Credentials: fallbackCreds(), login: "fb-user", known: true})
		credRegister(t, e.store, "acme", 7, 0)
		e.c.BeginCycle()
		for _, owner := range []string{"acme", "ACME"} {
			if got, known, err := e.c.Actor(owner); got != "kestrelynx-test[bot]" || !known || err != nil {
				t.Errorf("Actor(%s) = %q, %v, %v", owner, got, known, err)
			}
		}
		if inst, tok := e.iss.counts(); inst != 0 || tok != 0 {
			t.Errorf("the issuer was asked (%d, %d), want not", inst, tok)
		}
	})
	t.Run("unregistered owner asks a fallback that names its actor", func(t *testing.T) {
		e := newCredEnv(t, namingFallback{Credentials: fallbackCreds(), login: "fb-user", known: true})
		if got, known, err := e.c.Actor("other"); got != "fb-user" || !known || err != nil {
			t.Errorf("Actor = %q, %v, %v", got, known, err)
		}
		boom := errors.New("boom")
		e = newCredEnv(t, namingFallback{Credentials: fallbackCreds(), err: boom})
		if _, _, err := e.c.Actor("other"); err != boom {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("unregistered owner is not known without such a fallback", func(t *testing.T) {
		for name, fb := range map[string]github.Credentials{"static": fallbackCreds(), "none": nil} {
			e := newCredEnv(t, fb)
			if got, known, err := e.c.Actor("other"); got != "" || known || err != nil {
				t.Errorf("%s: Actor = %q, %v, %v", name, got, known, err)
			}
		}
	})
	t.Run("a registration that cannot be read is the error", func(t *testing.T) {
		e := newCredEnv(t, namingFallback{Credentials: fallbackCreds(), login: "fb-user", known: true})
		credRegister(t, e.store, "acme", 7, 0)
		e.c.BeginCycle()
		if err := os.WriteFile(filepath.Join(e.store.Dir, "acme", "app.json"), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, known, err := e.c.Actor("acme"); got != "" || known || err == nil {
			t.Errorf("Actor = %q, %v, %v", got, known, err)
		}
	})
	t.Run("a malformed owner is an error", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		if _, known, err := e.c.Actor("bad owner!"); known || err == nil {
			t.Errorf("known %v, err %v", known, err)
		}
	})
	t.Run("a Writer takes the actor from it", func(t *testing.T) {
		e := newCredEnv(t, fallbackCreds())
		credRegister(t, e.store, "acme", 7, 0)
		e.c.BeginCycle()
		w := github.NewWriter(github.Options{Credentials: e.c})
		if got, err := w.Actor(context.Background(), "acme/app"); err != nil || got != "kestrelynx-test[bot]" {
			t.Errorf("Writer.Actor = %q, %v", got, err)
		}
	})
}

func TestCredentialsPerOwnerHoldsForTheCycle(t *testing.T) {
	perOwnerFallback := github.StaticCredentials("fb", []github.OwnerToken{{Owner: "other", Token: "t"}})
	for name, tc := range map[string]struct {
		fallback github.Credentials
		want     bool
	}{
		"no registration, one token":        {fallbackCreds(), false},
		"no registration, no fallback":      {nil, false},
		"no registration, tokens of owners": {perOwnerFallback, true},
	} {
		e := newCredEnv(t, tc.fallback)
		e.c.BeginCycle()
		if got := e.c.PerOwner(); got != tc.want {
			t.Errorf("%s: PerOwner = %v, want %v", name, got, tc.want)
		}
	}

	e := newCredEnv(t, fallbackCreds())
	e.c.BeginCycle()
	credRegister(t, e.store, "acme", 7, 0)
	if e.c.PerOwner() {
		t.Error("PerOwner changed inside the cycle")
	}
	e.c.BeginCycle()
	if !e.c.PerOwner() {
		t.Error("PerOwner is false in the cycle after a registration")
	}
	if got := NewCredentials(CredentialsOptions{Fallback: fallbackCreds()}).PerOwner(); !got {
		t.Error("a store that cannot be looked at gives PerOwner false")
	}
}
