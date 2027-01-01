package githubapp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

var (
	keyOnce  sync.Once
	testRSA  *rsa.PrivateKey
	key2Once sync.Once
	testRSA2 *rsa.PrivateKey
)

func genKey() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}

func testKey(testing.TB) *rsa.PrivateKey {
	keyOnce.Do(func() { testRSA = genKey() })
	return testRSA
}

func testKey2(testing.TB) *rsa.PrivateKey {
	key2Once.Do(func() { testRSA2 = genKey() })
	return testRSA2
}

func encodePKCS1(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func pkcs1PEM(t testing.TB) []byte { return encodePKCS1(testKey(t)) }

func pkcs8PEM(t testing.TB) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func ecPEM(t testing.TB) []byte {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func testReg(owner string) Registration {
	return Registration{AppID: 4242, Slug: "kestrelynx-test", Owner: owner, OwnerType: OwnerTypeUser}
}

func newStore(t *testing.T) Store { return Store{Dir: filepath.Join(t.TempDir(), "github-apps")} }

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustSave(t *testing.T, s Store, reg Registration) {
	t.Helper()
	must(t, s.SavePending(reg, pkcs1PEM(t)))
}

// mustRegister saves and promotes a registration.
func mustRegister(t *testing.T, s Store, reg Registration) {
	t.Helper()
	mustSave(t, s, reg)
	must(t, s.Promote(reg))
}

func writeT(t testing.TB, path string, data []byte, perm os.FileMode) {
	t.Helper()
	must(t, os.WriteFile(path, data, perm))
}

func removeT(t testing.TB, path string) {
	t.Helper()
	must(t, os.Remove(path))
}

func chmodT(t testing.TB, path string, perm os.FileMode) {
	t.Helper()
	must(t, os.Chmod(path, perm))
}

// present reports whether something is at path; any error other than "not
// there" stops the test.
func present(t testing.TB, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true
	case errors.Is(err, fs.ErrNotExist):
		return false
	}
	t.Fatal(err)
	return false
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	must(t, err)
	return fi.Mode().Perm()
}

func TestLifecycle(t *testing.T) {
	s := newStore(t)
	reg := testReg("example-user")
	mustSave(t, s, reg)

	got, key, pending, err := s.Pending("example-user")
	if err != nil || !pending {
		t.Fatalf("Pending = %v, %v", pending, err)
	}
	if got != reg || !key.RSA().Equal(testKey(t)) {
		t.Fatalf("Pending returned %+v", got)
	}
	if _, _, ok, err := s.Lookup("example-user"); err != nil || ok {
		t.Fatalf("Lookup before Promote = %v, %v", ok, err)
	}
	must(t, s.Promote(reg))
	got, key, ok, err := s.Lookup("example-user")
	if err != nil || !ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	if got != reg || !key.RSA().Equal(testKey(t)) {
		t.Fatalf("Lookup returned %+v", got)
	}
	if _, _, pending, err := s.Pending("example-user"); err != nil || pending {
		t.Fatalf("Pending after Promote = %v, %v", pending, err)
	}
}

func TestPKCS8Accepted(t *testing.T) {
	s := newStore(t)
	must(t, s.SavePending(testReg("alice"), pkcs8PEM(t)))
	_, key, ok, err := s.Pending("alice")
	if err != nil || !ok || !key.RSA().Equal(testKey(t)) {
		t.Fatalf("Pending = %v, %v", ok, err)
	}
}

func TestModes(t *testing.T) {
	for _, mask := range []int{0, 0o077, 0o777} {
		t.Run(fmt.Sprintf("umask-%04o", mask), func(t *testing.T) {
			s := newStore(t)
			old := syscall.Umask(mask)
			defer syscall.Umask(old)
			mustSave(t, s, testReg("alice"))
			check := func(p string, want os.FileMode) {
				t.Helper()
				if got := mode(t, p); got != want {
					t.Errorf("%s mode = %o, want %o", p, got, want)
				}
			}
			check(s.Dir, 0o700)
			check(filepath.Join(s.Dir, ".lock"), 0o600)
			pend := filepath.Join(s.Dir, "alice.pending")
			check(pend, 0o700)
			check(filepath.Join(pend, "app.json"), 0o600)
			check(filepath.Join(pend, "private-key.pem"), 0o600)
			must(t, s.Promote(testReg("alice")))
			final := filepath.Join(s.Dir, "alice")
			check(final, 0o700)
			check(filepath.Join(final, "app.json"), 0o600)
			check(filepath.Join(final, "private-key.pem"), 0o600)
			if _, _, ok, err := s.Lookup("alice"); err != nil || !ok {
				t.Fatalf("Lookup = %v, %v", ok, err)
			}
		})
	}
}

func TestExistingDirModeFixed(t *testing.T) {
	s := newStore(t)
	must(t, os.Mkdir(s.Dir, 0o755))
	chmodT(t, s.Dir, 0o755)
	mustSave(t, s, testReg("alice"))
	if got := mode(t, s.Dir); got != 0o700 {
		t.Fatalf("mode = %o", got)
	}
}

func TestLookupLeavesModesAlone(t *testing.T) {
	s := newStore(t)
	must(t, os.Mkdir(s.Dir, 0o755))
	chmodT(t, s.Dir, 0o755)
	if _, _, ok, err := s.Lookup("alice"); err != nil || ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	if got := mode(t, s.Dir); got != 0o755 {
		t.Fatalf("Lookup changed the mode to %o", got)
	}
}

func TestInterruptedRunRecovered(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
	s := newStore(t)
	mustSave(t, s, testReg("bob"))
	_, err := s.Remove("bob")
	must(t, err)
	// What a run stopped after creating things under a strict umask leaves.
	chmodT(t, filepath.Join(s.Dir, ".lock"), 0)
	stale := filepath.Join(s.Dir, ".tmp-dead")
	must(t, os.Mkdir(stale, 0o700))
	writeT(t, filepath.Join(stale, "app.json"), []byte("{}"), 0o600)
	chmodT(t, stale, 0)
	chmodT(t, s.Dir, 0)
	mustSave(t, s, testReg("alice"))
	if present(t, stale) {
		t.Fatal("stale directory remains")
	}
	if got := mode(t, s.Dir); got != 0o700 {
		t.Fatalf("dir mode = %o", got)
	}
	if got := mode(t, filepath.Join(s.Dir, ".lock")); got != 0o600 {
		t.Fatalf("lock mode = %o", got)
	}
}

func TestOwnerCase(t *testing.T) {
	s := newStore(t)
	reg := testReg("Example-User")
	mustSave(t, s, reg)
	must(t, s.Promote(reg))
	if !present(t, filepath.Join(s.Dir, "example-user")) {
		t.Fatal("lower-case directory missing")
	}
	for _, name := range []string{"example-user", "EXAMPLE-USER", "Example-User"} {
		got, _, ok, err := s.Lookup(name)
		if err != nil || !ok {
			t.Fatalf("Lookup(%q) = %v, %v", name, ok, err)
		}
		if got.Owner != "Example-User" {
			t.Errorf("Owner = %q", got.Owner)
		}
	}
}

func TestLookupWritesNothing(t *testing.T) {
	t.Run("no directory", func(t *testing.T) {
		s := newStore(t)
		if _, _, ok, err := s.Lookup("alice"); err != nil || ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
		if present(t, s.Dir) {
			t.Fatal("Lookup created the directory")
		}
	})
	t.Run("no lock file", func(t *testing.T) {
		s := newStore(t)
		must(t, os.Mkdir(s.Dir, 0o700))
		if _, _, ok, err := s.Lookup("alice"); err != nil || ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
		if present(t, filepath.Join(s.Dir, ".lock")) {
			t.Fatal("Lookup created .lock")
		}
	})
	t.Run("read-only tree", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores file modes")
		}
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		var paths []string
		must(t, filepath.Walk(s.Dir, func(p string, _ os.FileInfo, err error) error {
			if err == nil {
				paths = append(paths, p)
			}
			return err
		}))
		t.Cleanup(func() {
			for _, p := range paths {
				_ = os.Chmod(p, 0o700)
			}
		})
		for _, p := range paths {
			fi, err := os.Lstat(p)
			must(t, err)
			m := os.FileMode(0o400)
			if fi.IsDir() {
				m = 0o500
			}
			chmodT(t, p, m)
		}
		if _, _, ok, err := s.Lookup("alice"); err != nil || !ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
	})
}

func TestDirIsRegularFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file")
	writeT(t, p, []byte("x"), 0o600)
	if _, _, ok, err := (Store{Dir: p}).Lookup("alice"); err != nil || ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	if err := (Store{Dir: p}).SavePending(testReg("alice"), pkcs1PEM(t)); err == nil {
		t.Fatal("SavePending into a regular file succeeded")
	}
}

func TestOwnerPathIsRegularFile(t *testing.T) {
	s := newStore(t)
	mustRegister(t, s, testReg("bob"))
	writeT(t, filepath.Join(s.Dir, "alice"), []byte("x"), 0o600)
	if _, _, ok, err := s.Lookup("alice"); err == nil || ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
}

func TestPendingOnlyIsUnregistered(t *testing.T) {
	s := newStore(t)
	mustSave(t, s, testReg("alice"))
	if _, _, ok, err := s.Lookup("alice"); err != nil || ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
}

// brokenEntry registers alice and lets alter damage the directory.
func brokenEntry(t *testing.T, alter func(dir string)) Store {
	t.Helper()
	s := newStore(t)
	mustRegister(t, s, testReg("alice"))
	alter(filepath.Join(s.Dir, "alice"))
	return s
}

func rewriteApp(t *testing.T, dir string, edit func(m map[string]any)) {
	t.Helper()
	p := filepath.Join(dir, "app.json")
	data, err := os.ReadFile(p)
	must(t, err)
	m := map[string]any{}
	must(t, json.Unmarshal(data, &m))
	edit(m)
	out, err := json.Marshal(m)
	must(t, err)
	writeT(t, p, out, 0o600)
}

func TestLookupBrokenEntries(t *testing.T) {
	body := strings.Split(string(pkcs1PEM(t)), "\n")[1]
	cases := map[string]func(dir string){
		"no app.json": func(d string) { removeT(t, filepath.Join(d, "app.json")) },
		"no key":      func(d string) { removeT(t, filepath.Join(d, "private-key.pem")) },
		"broken JSON": func(d string) {
			writeT(t, filepath.Join(d, "app.json"), []byte(`{"app_id": 1, "slug": "secretslug`), 0o600)
		},
		"other owner":    func(d string) { rewriteApp(t, d, func(m map[string]any) { m["owner"] = "mallory" }) },
		"app id zero":    func(d string) { rewriteApp(t, d, func(m map[string]any) { m["app_id"] = 0 }) },
		"bad owner type": func(d string) { rewriteApp(t, d, func(m map[string]any) { m["owner_type"] = "Bot-secret" }) },
		"bad slug":       func(d string) { rewriteApp(t, d, func(m map[string]any) { m["slug"] = "Bad_Slug" }) },
		"long slug": func(d string) {
			rewriteApp(t, d, func(m map[string]any) { m["slug"] = strings.Repeat("a", maxSlugLen+1) })
		},
		"broken key": func(d string) {
			writeT(t, filepath.Join(d, "private-key.pem"), []byte("-----BEGIN RSA PRIVATE KEY-----\n"+body+"\n-----END RSA PRIVATE KEY-----\n"), 0o600)
		},
		"EC key": func(d string) { writeT(t, filepath.Join(d, "private-key.pem"), ecPEM(t), 0o600) },
		"huge key": func(d string) {
			writeT(t, filepath.Join(d, "private-key.pem"), bytes.Repeat([]byte("a"), maxFileSize+1), 0o600)
		},
		"huge app.json": func(d string) {
			writeT(t, filepath.Join(d, "app.json"), bytes.Repeat([]byte(" "), maxFileSize+1), 0o600)
		},
	}
	for name, alter := range cases {
		t.Run(name, func(t *testing.T) {
			s := brokenEntry(t, alter)
			_, _, ok, err := s.Lookup("alice")
			if err == nil || ok {
				t.Fatalf("Lookup = %v, %v; want an error", ok, err)
			}
			for i, leak := range []string{body, "secretslug", "Bot-secret", "mallory", "Bad_Slug"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error of case %q contains file content (item #%d)", name, i)
				}
			}
		})
	}
}

// padTo returns data followed by filler up to exactly size bytes.
func padTo(t *testing.T, data []byte, filler byte, size int) []byte {
	t.Helper()
	if len(data) > size {
		t.Fatalf("data is %d bytes, more than %d", len(data), size)
	}
	return append(append([]byte{}, data...), bytes.Repeat([]byte{filler}, size-len(data))...)
}

func TestFileSizeLimit(t *testing.T) {
	appJSON := func(t *testing.T, dir string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, "app.json"))
		must(t, err)
		return bytes.TrimSpace(data)
	}
	for _, file := range []string{"app.json", "private-key.pem"} {
		for _, extra := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s+%d", file, extra), func(t *testing.T) {
				s := brokenEntry(t, func(string) {})
				dir := filepath.Join(s.Dir, "alice")
				var content []byte
				var filler byte
				if file == "app.json" {
					content, filler = appJSON(t, dir), ' '
				} else {
					content, filler = pkcs1PEM(t), '\n'
				}
				writeT(t, filepath.Join(dir, file), padTo(t, content, filler, maxFileSize+extra), 0o600)
				_, _, ok, err := s.Lookup("alice")
				if extra == 0 {
					if err != nil || !ok {
						t.Fatalf("a file of exactly %d bytes: %v, %v", maxFileSize, ok, err)
					}
					return
				}
				if err == nil || ok {
					t.Fatalf("Lookup = %v, %v; want an error", ok, err)
				}
				if !strings.Contains(err.Error(), "larger than") {
					t.Fatalf("error is not about the size: %v", err)
				}
			})
		}
	}
	t.Run("SavePending key", func(t *testing.T) {
		s := newStore(t)
		must(t, s.SavePending(testReg("alice"), padTo(t, pkcs1PEM(t), '\n', maxFileSize)))
		err := s.SavePending(testReg("bob"), padTo(t, pkcs1PEM(t), '\n', maxFileSize+1))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "larger than") {
			t.Fatalf("err = %v", err)
		}
		noTemp(t, s)
	})
}

func TestLookupSymlinks(t *testing.T) {
	t.Run("owner directory", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		other := filepath.Join(t.TempDir(), "elsewhere")
		must(t, os.Rename(filepath.Join(s.Dir, "alice"), other))
		must(t, os.Symlink(other, filepath.Join(s.Dir, "alice")))
		if _, _, ok, err := s.Lookup("alice"); err == nil || ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
	})
	t.Run("key file", func(t *testing.T) {
		s := brokenEntry(t, func(d string) {
			target := filepath.Join(t.TempDir(), "key.pem")
			writeT(t, target, pkcs1PEM(t), 0o600)
			removeT(t, filepath.Join(d, "private-key.pem"))
			must(t, os.Symlink(target, filepath.Join(d, "private-key.pem")))
		})
		if _, _, ok, err := s.Lookup("alice"); err == nil || ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
	})
	t.Run("app file is a directory", func(t *testing.T) {
		s := brokenEntry(t, func(d string) {
			removeT(t, filepath.Join(d, "app.json"))
			must(t, os.Mkdir(filepath.Join(d, "app.json"), 0o700))
		})
		if _, _, ok, err := s.Lookup("alice"); err == nil || ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
	})
	t.Run("lock file", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		target := filepath.Join(t.TempDir(), "lock")
		writeT(t, target, nil, 0o600)
		removeT(t, filepath.Join(s.Dir, ".lock"))
		must(t, os.Symlink(target, filepath.Join(s.Dir, ".lock")))
		if _, _, ok, err := s.Lookup("alice"); err == nil || ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
		if err := s.SavePending(testReg("bob"), pkcs1PEM(t)); err == nil {
			t.Fatal("SavePending through a linked lock file succeeded")
		}
	})
	for _, suffix := range []string{"", "/"} {
		t.Run("base directory"+suffix, func(t *testing.T) {
			s := newStore(t)
			mustRegister(t, s, testReg("alice"))
			link := filepath.Join(t.TempDir(), "link")
			must(t, os.Symlink(s.Dir, link))
			l := Store{Dir: link + suffix}
			if _, _, ok, err := l.Lookup("alice"); err == nil || ok {
				t.Fatalf("Lookup = %v, %v", ok, err)
			}
			if err := l.SavePending(testReg("bob"), pkcs1PEM(t)); err == nil {
				t.Fatal("SavePending through a symbolic link succeeded")
			}
			if _, err := l.Remove("alice"); err == nil {
				t.Fatal("Remove through a symbolic link succeeded")
			}
		})
	}
	t.Run("link above the base directory is allowed", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		link := filepath.Join(t.TempDir(), "link")
		must(t, os.Symlink(filepath.Dir(s.Dir), link))
		l := Store{Dir: filepath.Join(link, filepath.Base(s.Dir))}
		if _, _, ok, err := l.Lookup("alice"); err != nil || !ok {
			t.Fatalf("Lookup = %v, %v", ok, err)
		}
	})
}

func TestSavePendingRefusals(t *testing.T) {
	t.Run("registered", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		if err := s.SavePending(testReg("Alice"), pkcs1PEM(t)); !errors.Is(err, ErrRegistered) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("pending", func(t *testing.T) {
		s := newStore(t)
		mustSave(t, s, testReg("alice"))
		if err := s.SavePending(testReg("alice"), pkcs1PEM(t)); !errors.Is(err, ErrPending) {
			t.Fatalf("err = %v", err)
		}
	})
	bad := map[string]func(r *Registration){
		"owner with dot": func(r *Registration) { r.Owner = "a.pending" },
		"empty owner":    func(r *Registration) { r.Owner = "" },
		"bad slug":       func(r *Registration) { r.Slug = "Bad Slug" },
		"empty slug":     func(r *Registration) { r.Slug = "" },
		"long slug":      func(r *Registration) { r.Slug = strings.Repeat("a", maxSlugLen+1) },
		"app id":         func(r *Registration) { r.AppID = 0 },
		"owner type":     func(r *Registration) { r.OwnerType = "Bot" },
	}
	for name, edit := range bad {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			reg := testReg("alice")
			edit(&reg)
			if err := s.SavePending(reg, pkcs1PEM(t)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
			noTemp(t, s)
		})
	}
	t.Run("longest slug", func(t *testing.T) {
		s := newStore(t)
		reg := testReg("alice")
		reg.Slug = strings.Repeat("a", maxSlugLen)
		must(t, s.SavePending(reg, pkcs1PEM(t)))
	})
	for name, data := range map[string][]byte{"garbage": []byte("nope"), "EC key": ecPEM(t)} {
		t.Run("key "+name, func(t *testing.T) {
			s := newStore(t)
			if err := s.SavePending(testReg("alice"), data); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
			noTemp(t, s)
		})
	}
}

func noTemp(t *testing.T, s Store) {
	t.Helper()
	entries, err := os.ReadDir(s.Dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("left %s", e.Name())
		}
	}
}

func TestStaleTempRemoved(t *testing.T) {
	s := newStore(t)
	stale := filepath.Join(s.Dir, ".tmp-abcd")
	must(t, os.MkdirAll(stale, 0o700))
	writeT(t, filepath.Join(stale, "app.json"), []byte("{}"), 0o600)
	mustSave(t, s, testReg("alice"))
	if present(t, stale) {
		t.Fatal("stale directory remains")
	}
	noTemp(t, s)
}

func TestPromoteRefusals(t *testing.T) {
	s := newStore(t)
	if err := s.Promote(testReg("alice")); !errors.Is(err, ErrNotPending) {
		t.Fatalf("err = %v", err)
	}
	mustSave(t, s, testReg("alice"))
	must(t, os.Mkdir(filepath.Join(s.Dir, "alice"), 0o700))
	if err := s.Promote(testReg("alice")); !errors.Is(err, ErrRegistered) {
		t.Fatalf("err = %v", err)
	}
	if !present(t, filepath.Join(s.Dir, "alice.pending")) {
		t.Fatal("pending entry was touched")
	}
}

func TestPromoteBrokenPending(t *testing.T) {
	for name, alter := range map[string]func(dir string){
		"no app.json": func(d string) { removeT(t, filepath.Join(d, "app.json")) },
		"EC key":      func(d string) { writeT(t, filepath.Join(d, "private-key.pem"), ecPEM(t), 0o600) },
		"other owner": func(d string) { rewriteApp(t, d, func(m map[string]any) { m["owner"] = "mallory" }) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			mustSave(t, s, testReg("alice"))
			alter(filepath.Join(s.Dir, "alice.pending"))
			if err := s.Promote(testReg("alice")); err == nil {
				t.Fatal("Promote of a damaged registration succeeded")
			}
			if present(t, filepath.Join(s.Dir, "alice")) {
				t.Fatal("damaged registration was promoted")
			}
		})
	}
}

func TestPromoteRejectsUnsafeModes(t *testing.T) {
	for name, alter := range map[string]func(dir string){
		"directory mode": func(d string) { chmodT(t, d, 0o755) },
		"app.json mode":  func(d string) { chmodT(t, filepath.Join(d, "app.json"), 0o644) },
		"key mode":       func(d string) { chmodT(t, filepath.Join(d, "private-key.pem"), 0o640) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			mustSave(t, s, testReg("alice"))
			alter(filepath.Join(s.Dir, "alice.pending"))
			if err := s.Promote(testReg("alice")); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v", err)
			}
			if present(t, filepath.Join(s.Dir, "alice")) {
				t.Fatal("registration was promoted")
			}
		})
	}
}

func TestRemove(t *testing.T) {
	t.Run("registered only", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		if ok, err := s.Remove("Alice"); err != nil || !ok {
			t.Fatalf("Remove = %v, %v", ok, err)
		}
		if present(t, filepath.Join(s.Dir, "alice")) || !present(t, filepath.Join(s.Dir, ".lock")) {
			t.Fatal("unexpected state")
		}
	})
	t.Run("pending only", func(t *testing.T) {
		s := newStore(t)
		mustSave(t, s, testReg("alice"))
		if ok, err := s.Remove("alice"); err != nil || !ok {
			t.Fatalf("Remove = %v, %v", ok, err)
		}
		if present(t, filepath.Join(s.Dir, "alice.pending")) {
			t.Fatal("pending remains")
		}
	})
	t.Run("both", func(t *testing.T) {
		s := newStore(t)
		mustRegister(t, s, testReg("alice"))
		must(t, os.CopyFS(filepath.Join(s.Dir, "alice.pending"), os.DirFS(filepath.Join(s.Dir, "alice"))))
		if ok, err := s.Remove("alice"); err != nil || !ok {
			t.Fatalf("Remove = %v, %v", ok, err)
		}
		if present(t, filepath.Join(s.Dir, "alice")) || present(t, filepath.Join(s.Dir, "alice.pending")) {
			t.Fatal("entries remain")
		}
	})
	t.Run("neither", func(t *testing.T) {
		s := newStore(t)
		if ok, err := s.Remove("alice"); err != nil || ok {
			t.Fatalf("Remove = %v, %v", ok, err)
		}
		if !present(t, filepath.Join(s.Dir, ".lock")) {
			t.Fatal("lock file missing")
		}
	})
	t.Run("broken directory", func(t *testing.T) {
		s := brokenEntry(t, func(d string) { removeT(t, filepath.Join(d, "app.json")) })
		if ok, err := s.Remove("alice"); err != nil || !ok {
			t.Fatalf("Remove = %v, %v", ok, err)
		}
		if present(t, filepath.Join(s.Dir, "alice")) || !present(t, filepath.Join(s.Dir, ".lock")) {
			t.Fatal("unexpected state")
		}
	})
}

func TestConcurrentSavePending(t *testing.T) {
	s := newStore(t)
	pemData := pkcs1PEM(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var ok, registered, pending atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			switch err := s.SavePending(testReg("alice"), pemData); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrPending):
				pending.Add(1)
			case errors.Is(err, ErrRegistered):
				registered.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok.Load() != 1 || pending.Load() != 15 {
		t.Fatalf("ok=%d pending=%d registered=%d", ok.Load(), pending.Load(), registered.Load())
	}
}

// TestLookupFollowsTransitions has the reader look after every step of the
// writer, in lockstep, so each state is seen for certain.
func TestLookupFollowsTransitions(t *testing.T) {
	s := newStore(t)
	reg := testReg("alice")
	pemData := pkcs1PEM(t)
	look := make(chan bool)    // wanted result of the next Lookup
	result := make(chan error) // nil when the Lookup matched
	go func() {
		for want := range look {
			got, key, ok, err := s.Lookup("alice")
			switch {
			case err != nil:
				result <- err
			case ok != want:
				result <- fmt.Errorf("registered = %v, want %v", ok, want)
			case ok && (got != reg || !key.RSA().Equal(testKey(t))):
				result <- errors.New("registration does not match")
			default:
				result <- nil
			}
		}
	}()
	defer close(look)
	expect := func(step string, want bool) {
		t.Helper()
		look <- want
		if err := <-result; err != nil {
			t.Fatalf("after %s: %v", step, err)
		}
	}
	expect("start", false)
	for i := 0; i < 5; i++ {
		must(t, s.SavePending(reg, pemData))
		expect("save", false)
		must(t, s.Promote(reg))
		expect("promote", true)
		_, err := s.Remove("alice")
		must(t, err)
		expect("remove", false)
	}
}

// TestLookupChurnNeverMixes alternates two registrations of one owner (A and
// B, different app ids and keys). First a reader looks after each step of the
// writer, in lockstep, so both registrations are certainly seen and checked.
// Then readers look while the writer keeps swapping; they see nothing, all of
// A or all of B, and never an error. The second part starts without a lock
// file, so the first writer step races with the readers too.
func TestLookupChurnNeverMixes(t *testing.T) {
	const (
		readers   = 3
		lookupsPE = 150
	)
	regA := Registration{AppID: 1, Slug: "app-a", Owner: "alice", OwnerType: OwnerTypeUser}
	regB := Registration{AppID: 2, Slug: "app-b", Owner: "alice", OwnerType: OwnerTypeOrganization}
	pemA, pemB := encodePKCS1(testKey(t)), encodePKCS1(testKey2(t))
	var checkedA, checkedB atomic.Int64
	// observe checks one Lookup result and counts the registration it matched.
	observe := func(reg Registration, key Key, ok bool, err error) error {
		switch {
		case err != nil:
			return fmt.Errorf("Lookup: %w", err)
		case !ok:
			return nil
		case reg == regA && key.RSA().Equal(testKey(t)):
			checkedA.Add(1)
		case reg == regB && key.RSA().Equal(testKey2(t)):
			checkedB.Add(1)
		default:
			return fmt.Errorf("Lookup returned a mixed registration: %+v", reg)
		}
		return nil
	}

	t.Run("lockstep", func(t *testing.T) {
		s := newStore(t)
		look := make(chan struct{})
		result := make(chan error)
		go func() {
			for range look {
				result <- observe(s.Lookup("alice"))
			}
		}()
		defer close(look)
		step := func(name string) {
			t.Helper()
			look <- struct{}{}
			if err := <-result; err != nil {
				t.Fatalf("after %s: %v", name, err)
			}
		}
		for _, c := range []struct {
			reg Registration
			pem []byte
		}{{regA, pemA}, {regB, pemB}} {
			must(t, s.SavePending(c.reg, c.pem))
			step("save")
			must(t, s.Promote(c.reg))
			step("promote")
			_, err := s.Remove("alice")
			must(t, err)
			step("remove")
		}
		if checkedA.Load() == 0 || checkedB.Load() == 0 {
			t.Fatalf("registrations checked: A=%d B=%d", checkedA.Load(), checkedB.Load())
		}
	})

	t.Run("load", func(t *testing.T) {
		s := newStore(t)
		must(t, os.Mkdir(s.Dir, 0o700))
		var finished atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < readers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer finished.Add(1)
				<-start
				for n := 0; n < lookupsPE; n++ {
					if err := observe(s.Lookup("alice")); err != nil {
						t.Error(err)
						return
					}
					runtime.Gosched()
				}
			}()
		}
		close(start)
		deadline := time.After(60 * time.Second)
		for i := 0; finished.Load() < readers; i++ {
			select {
			case <-deadline:
				t.Fatal("readers did not finish before the deadline")
			default:
			}
			reg, pemData := regA, pemA
			if i%2 == 1 {
				reg, pemData = regB, pemB
			}
			must(t, s.SavePending(reg, pemData))
			runtime.Gosched()
			must(t, s.Promote(reg))
			runtime.Gosched()
			_, err := s.Remove("alice")
			must(t, err)
			runtime.Gosched()
		}
		wg.Wait()
	})
}

// TestLookupRereadsWhenLockAppears makes a writer act between the read made
// without a lock file and the final look for one.
func TestLookupRereadsWhenLockAppears(t *testing.T) {
	s := newStore(t)
	regA := testReg("alice")
	mustRegister(t, s, regA)
	removeT(t, filepath.Join(s.Dir, ".lock"))

	regB := Registration{AppID: 2, Slug: "app-b", Owner: "alice", OwnerType: OwnerTypeUser}
	calls := 0
	afterUnlockedRead = func() {
		calls++
		afterUnlockedRead = nil
		_, err := s.Remove("alice")
		must(t, err)
		must(t, s.SavePending(regB, encodePKCS1(testKey2(t))))
		must(t, s.Promote(regB))
	}
	t.Cleanup(func() { afterUnlockedRead = nil })

	reg, key, ok, err := s.Lookup("alice")
	if err != nil || !ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	if calls != 1 {
		t.Fatalf("hook ran %d times", calls)
	}
	if reg != regB || !key.RSA().Equal(testKey2(t)) {
		t.Fatalf("Lookup returned %+v, not the registration made meanwhile", reg)
	}
}

func TestKeyDoesNotPrint(t *testing.T) {
	k := testKey(t)
	key := newKey(k)
	secrets := []string{k.D.String(), k.Primes[0].String(), k.N.String(), fmt.Sprintf("%x", k.Primes[0]), "BEGIN"}
	type holder struct {
		K Key
		P *Key
	}
	type hidden struct {
		k Key
		p *Key
	}
	type out struct{ label, text string }
	var outs []out
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		outs = append(outs,
			out{verb + " Key", fmt.Sprintf(verb, key)},
			out{verb + " *Key", fmt.Sprintf(verb, &key)},
			out{verb + " struct", fmt.Sprintf(verb, holder{K: key, P: &key})},
			out{verb + " unexported field", fmt.Sprintf(verb, hidden{k: key, p: &key})},
			out{verb + " pointer to struct", fmt.Sprintf(verb, &hidden{k: key, p: &key})},
		)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "key", key, "hidden", hidden{k: key})
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "key", key)
	outs = append(outs, out{"slog", buf.String()})
	j, err := json.Marshal(holder{K: key, P: &key})
	must(t, err)
	txt, err := key.MarshalText()
	must(t, err)
	outs = append(outs, out{"json", string(j)}, out{"text", string(txt)})
	for _, o := range outs {
		for i, secret := range secrets {
			if strings.Contains(o.text, secret) {
				t.Errorf("%s shows key material (secret #%d)", o.label, i)
			}
		}
	}
	if !strings.Contains(outs[0].text, "redacted") {
		t.Errorf("placeholder missing from %s", outs[0].label)
	}
	if (Key{}).RSA() != nil {
		t.Error("zero Key has a key")
	}
}

func TestValidOwnerHasNoDot(t *testing.T) {
	for _, name := range []string{"a.pending", ".lock", ".tmp-x", "a.b", "."} {
		if github.ValidOwner(name) {
			t.Errorf("ValidOwner(%q) = true", name)
		}
		if _, _, _, err := (Store{Dir: t.TempDir()}).Lookup(name); !errors.Is(err, ErrInvalid) {
			t.Errorf("Lookup(%q) err = %v", name, err)
		}
	}
}

func TestPromoteRefusesAnotherApp(t *testing.T) {
	s := newStore(t)
	a := testReg("alice")
	mustSave(t, s, a)
	// The owner was unregistered and registered again with another app.
	_, err := s.Remove("alice")
	must(t, err)
	b := a
	b.AppID, b.Slug = 7, "app-b"
	mustSave(t, s, b)
	if err := s.Promote(a); !errors.Is(err, ErrPendingChanged) {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok, err := s.Lookup("alice"); err != nil || ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	got, _, ok, err := s.Pending("alice")
	if err != nil || !ok || got != b {
		t.Fatalf("Pending = %+v, %v, %v", got, ok, err)
	}
	must(t, s.Promote(b))
	if _, _, ok, err := s.Lookup("alice"); err != nil || !ok {
		t.Fatalf("Lookup after = %v, %v", ok, err)
	}
}
