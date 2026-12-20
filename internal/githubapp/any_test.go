package githubapp

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreAny(t *testing.T) {
	want := func(t *testing.T, s Store, wantAny, wantErr bool) {
		t.Helper()
		got, err := s.Any()
		if got != wantAny || (err != nil) != wantErr {
			t.Errorf("Any = %v, %v; want %v, error %v", got, err, wantAny, wantErr)
		}
	}
	t.Run("no directory", func(t *testing.T) {
		want(t, credStore(t), false, false)
	})
	t.Run("not a directory", func(t *testing.T) {
		s := credStore(t)
		if err := os.WriteFile(s.Dir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, s, false, false)
	})
	t.Run("empty directory", func(t *testing.T) {
		s := credStore(t)
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		want(t, s, false, false)
	})
	t.Run("a registration waiting only", func(t *testing.T) {
		s := credStore(t)
		reg := Registration{AppID: 7, Slug: "app", Owner: "acme", OwnerType: OwnerTypeOrganization}
		if err := s.SavePending(reg, credPEM(credKey(0))); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(s.Dir, "acme.pending")); err != nil {
			t.Fatal(err)
		}
		want(t, s, false, false)
	})
	t.Run("a registration", func(t *testing.T) {
		s := credStore(t)
		credRegister(t, s, "Acme", 7, 0)
		want(t, s, true, false)
	})
	t.Run("a registration after one was removed", func(t *testing.T) {
		s := credStore(t)
		credRegister(t, s, "acme", 7, 0)
		if err := os.RemoveAll(filepath.Join(s.Dir, "acme")); err != nil {
			t.Fatal(err)
		}
		want(t, s, false, false)
	})
	t.Run("files that are not owners are not counted", func(t *testing.T) {
		s := credStore(t)
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{".tmp-1", "has space"} {
			if err := os.Mkdir(filepath.Join(s.Dir, n), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(s.Dir, "acme"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, s, false, false)
	})
	t.Run("the base directory is a link", func(t *testing.T) {
		s := credStore(t)
		credRegister(t, s, "acme", 7, 0)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(s.Dir, link); err != nil {
			t.Skipf("no symbolic links: %v", err)
		}
		want(t, Store{Dir: link}, false, true)
	})
	t.Run("an owner entry that is a link", func(t *testing.T) {
		s := credStore(t)
		if err := os.Mkdir(s.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), filepath.Join(s.Dir, "acme")); err != nil {
			t.Skipf("no symbolic links: %v", err)
		}
		want(t, s, true, false)
	})
	t.Run("no directory name", func(t *testing.T) {
		want(t, Store{}, false, true)
	})
	for _, tc := range []struct {
		name string
		n    int
		want bool
	}{{"as many entries as are looked through", maxAnyEntries, false}, {"one more", maxAnyEntries + 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s := credStore(t)
			if err := os.Mkdir(s.Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < tc.n; i++ {
				if err := os.WriteFile(filepath.Join(s.Dir, fmt.Sprintf(".f%d", i)), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want(t, s, tc.want, false)
		})
	}
	t.Run("writes nothing", func(t *testing.T) {
		s := credStore(t)
		if _, err := s.Any(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(s.Dir); !os.IsNotExist(err) {
			t.Errorf("Any created %s", s.Dir)
		}
	})
}
