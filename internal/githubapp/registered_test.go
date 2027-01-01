package githubapp

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func registeredOwners(t *testing.T, s Store) ([]string, error) {
	t.Helper()
	regs, err := s.Registered()
	var out []string
	for _, r := range regs {
		out = append(out, r.Owner)
	}
	return out, err
}

func TestStoreRegistered(t *testing.T) {
	want := func(t *testing.T, s Store, owners []string, wantErr bool) {
		t.Helper()
		got, err := registeredOwners(t, s)
		if (err != nil) != wantErr {
			t.Fatalf("Registered: err = %v, want an error: %v", err, wantErr)
		}
		if fmt.Sprint(got) != fmt.Sprint(owners) {
			t.Errorf("Registered = %v, want %v", got, owners)
		}
	}
	t.Run("no directory", func(t *testing.T) {
		want(t, newStore(t), nil, false)
	})
	t.Run("not a directory", func(t *testing.T) {
		s := newStore(t)
		writeT(t, s.Dir, []byte("x"), 0o600)
		want(t, s, nil, false)
	})
	t.Run("a registration waiting only", func(t *testing.T) {
		s := newStore(t)
		mustSave(t, s, testReg("acme"))
		want(t, s, nil, false)
	})
	t.Run("registrations, by name, as GitHub spells the owner", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("Zeta"))
		mustRegister(t, s, testReg("acme"))
		mustSave(t, s, testReg("waiting"))
		want(t, s, []string{"acme", "Zeta"}, false)
		// The lock of the listing is given back: a registration after it
		// goes through, and the next listing has it.
		mustRegister(t, s, testReg("later"))
		want(t, s, []string{"acme", "later", "Zeta"}, false)
	})
	t.Run("a file named like an owner is an error", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("acme"))
		writeT(t, filepath.Join(s.Dir, "beta"), []byte("x"), 0o600)
		want(t, s, nil, true)
	})
	t.Run("a registration that cannot be read is an error, not an app", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("acme"))
		mustRegister(t, s, testReg("beta"))
		removeT(t, filepath.Join(s.Dir, "beta", "app.json"))
		want(t, s, nil, true)
	})
	t.Run("a symbolic link named like an owner is an error", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("acme"))
		if err := os.Symlink(filepath.Join(s.Dir, "acme"), filepath.Join(s.Dir, "beta")); err != nil {
			t.Fatal(err)
		}
		want(t, s, nil, true)
	})
	t.Run("too many entries are an error", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("acme"))
		for i := 0; i <= maxAnyEntries; i++ {
			writeT(t, filepath.Join(s.Dir, fmt.Sprintf("x-%d.tmp", i)), nil, 0o600)
		}
		want(t, s, nil, true)
	})
	t.Run("after the registration was removed", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("acme"))
		if removed, err := s.Remove("acme"); err != nil || !removed {
			t.Fatalf("Remove = %v, %v", removed, err)
		}
		want(t, s, nil, false)
	})
}
