// Package githubapp keeps the registration of a GitHub App (its identity and
// private key) in a directory on the host. A separate command writes it; the
// long-running process only reads it.
//
// Layout under the base directory (mode 0700):
//
//	.lock                 empty file taking the lock between readers and writers
//	<owner>.pending/      a registration waiting for the installation check
//	<owner>/              a registered app
//	    app.json
//	    private-key.pem
//
// <owner> is the account login in lower case. A login cannot contain '.', so
// it never collides with ".lock", ".tmp-*" or the ".pending" suffix.
package githubapp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

const (
	appFile       = "app.json"
	keyFile       = "private-key.pem"
	lockName      = ".lock"
	tmpPrefix     = ".tmp-"
	pendingSuffix = ".pending"
	maxFileSize   = 64 << 10
	maxSlugLen    = 100

	// OwnerTypeUser and OwnerTypeOrganization are the two kinds of account an
	// app can be registered on.
	OwnerTypeUser         = "User"
	OwnerTypeOrganization = "Organization"
)

var (
	// ErrInvalid is wrapped by errors about a registration or an owner that is
	// not acceptable.
	ErrInvalid = errors.New("invalid GitHub App registration")
	// ErrRegistered means an app is already registered for the owner.
	ErrRegistered = errors.New("a GitHub App is already registered for this owner")
	// ErrPending means a registration for the owner is already waiting.
	ErrPending = errors.New("a GitHub App registration is already pending for this owner")
	// ErrPendingChanged means the pending registration is of another app than
	// the one that was to be made final.
	ErrPendingChanged = errors.New("the pending GitHub App registration is of another app")
	// ErrNotPending means no registration is waiting for the owner.
	ErrNotPending = errors.New("no GitHub App registration is pending for this owner")
)

// afterUnlockedRead is a test hook called between a read made without the
// lock and the check that the lock file is still absent.
var afterUnlockedRead func()

// Registration is what identifies a registered app. It holds no secret.
type Registration struct {
	AppID     int64
	Slug      string
	Owner     string // login as GitHub spells it
	OwnerType string // "User" or "Organization"
}

type appRecord struct {
	AppID     int64  `json:"app_id"`
	Slug      string `json:"slug"`
	Owner     string `json:"owner"`
	OwnerType string `json:"owner_type"`
}

func validSlug(s string) bool {
	if s == "" || len(s) > maxSlugLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
			return false
		}
	}
	return true
}

func (r Registration) validate() error {
	switch {
	case r.AppID <= 0:
		return fmt.Errorf("%w: app id must be positive", ErrInvalid)
	case !validSlug(r.Slug):
		return fmt.Errorf("%w: slug must be 1 to %d lower-case letters, digits and hyphens", ErrInvalid, maxSlugLen)
	case !github.ValidOwner(r.Owner):
		return fmt.Errorf("%w: owner is not a valid account name", ErrInvalid)
	case r.OwnerType != OwnerTypeUser && r.OwnerType != OwnerTypeOrganization:
		return fmt.Errorf("%w: owner type must be User or Organization", ErrInvalid)
	}
	return nil
}

// Store is the registration directory. Dir is cleaned before use.
//
// Symbolic links are refused at Dir itself and everywhere below it (the owner
// directories, the two files in them and the lock file); names below Dir are
// resolved relative to the opened directory, so a link swapped in later is
// not followed either. The path above Dir is not checked: it is a place the
// configuration chooses, and an administrator may make any part of it a link.
//
// Under a umask that clears the owner's own permission bits (0277, 0777), a
// Lookup made while the very first save is creating the directory can fail
// for a moment; creating one after another works whatever the umask, as long
// as the parent of Dir already exists.
type Store struct{ Dir string }

func checkOwner(owner string) (string, error) {
	if !github.ValidOwner(owner) {
		return "", fmt.Errorf("%w: owner is not a valid account name", ErrInvalid)
	}
	return strings.ToLower(owner), nil
}

func (s Store) path() (string, error) {
	if s.Dir == "" {
		return "", fmt.Errorf("%w: no directory", ErrInvalid)
	}
	return filepath.Clean(s.Dir), nil
}

// lstatDir reports whether path is a directory. Nothing there (or a parent
// that is not a directory) and a file of another kind both give false; a
// symbolic link and any failure to look are errors.
func lstatDir(path string) (bool, error) {
	fi, err := os.Lstat(path)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return false, nil
	default:
		return false, fmt.Errorf("inspect %s: %w", path, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return false, fmt.Errorf("%s is a symbolic link", path)
	}
	return fi.IsDir(), nil
}

// Lookup reads the registered app of owner. It creates and writes nothing.
// When the base directory is missing or is not a directory, or the owner has
// no directory in it, registered is false and err is nil. Anything that
// exists but cannot be read as a whole registration is an error: a symbolic
// link or a regular file where the owner directory should be, a missing,
// oversized or malformed file inside it, a key that is not RSA.
func (s Store) Lookup(owner string) (reg Registration, key Key, registered bool, err error) {
	return s.read(owner, "")
}

// maxAnyEntries is how many entries Any looks through; one more is read to
// tell that there are more.
const maxAnyEntries = 4096

// Any reports whether at least one app is registered: an entry named like an
// owner, in lower case or not, with no suffix. A registration waiting for the
// installation check does not count. It reads the names only, never a file,
// takes the lock as Lookup does and writes nothing. A missing base directory,
// or one that is not a directory, holds none. A directory with more entries
// than maxAnyEntries is taken to hold one.
func (s Store) Any() (bool, error) {
	dir, err := s.path()
	if err != nil {
		return false, err
	}
	if isDir, err := lstatDir(dir); err != nil || !isDir {
		return false, err
	}
	base, err := openDir(nil, dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open %s: %w", dir, err)
	}
	defer base.Close()

	lockPath := filepath.Join(dir, lockName)
	lf, err := openRead(base, lockName)
	switch {
	case err == nil:
		defer lf.Close()
		if err := flock(lf, false); err != nil {
			return false, fmt.Errorf("lock %s: %w", lockPath, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return false, fmt.Errorf("open %s: %w", lockPath, err)
	}
	// A registration appears by one rename, so a listing made while a writer
	// works sees it whole or not at all.
	entries, err := base.ReadDir(maxAnyEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read %s: %w", dir, err)
	}
	for _, e := range entries {
		if github.ValidOwner(e.Name()) && (e.IsDir() || e.Type()&fs.ModeSymlink != 0) {
			return true, nil
		}
	}
	return len(entries) > maxAnyEntries, nil
}

// Registered returns the registered apps, by owner name. Unlike Any it reads
// every registration, and it answers only what it could read: a directory
// that cannot be listed, one with more entries than maxAnyEntries, an entry
// named like an owner that is a symbolic link, and a registration that
// cannot be read are errors, never an app. A registration waiting for the
// installation check is not returned. A missing base directory holds none.
//
// The lock Lookup takes is held from the listing to the last registration
// read, so the answer is the state of one moment: a registration or a removal
// that runs meanwhile is seen whole or not at all.
func (s Store) Registered() ([]Registration, error) {
	dir, err := s.path()
	if err != nil {
		return nil, err
	}
	if isDir, err := lstatDir(dir); err != nil || !isDir {
		return nil, err
	}
	names, release, err := s.ownerNames(dir)
	if err != nil {
		return nil, err
	}
	defer release()
	var out []Registration
	for _, name := range names {
		reg, _, ok, err := s.Lookup(name)
		if err != nil {
			return nil, fmt.Errorf("registration of %s: %w", name, err)
		}
		if !ok {
			// Lookup found no registration under the name.
			continue
		}
		out = append(out, reg)
	}
	return out, nil
}

// ownerNames lists the entries of dir named like an owner, in order, under
// the lock Lookup takes; release gives the lock back. An entry named like an
// owner that is not a directory is an error: Lookup does not read it as a
// registration either.
func (s Store) ownerNames(dir string) (names []string, release func(), err error) {
	base, err := openDir(nil, dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, func() {}, nil
		}
		return nil, nil, fmt.Errorf("open %s: %w", dir, err)
	}
	defer base.Close()

	release = func() {}
	lockPath := filepath.Join(dir, lockName)
	lf, err := openRead(base, lockName)
	switch {
	case err == nil:
		if err := flock(lf, false); err != nil {
			lf.Close()
			return nil, nil, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		// Closing the file gives the lock back.
		release = func() { lf.Close() }
	case !errors.Is(err, fs.ErrNotExist):
		return nil, nil, fmt.Errorf("open %s: %w", lockPath, err)
	}
	entries, err := base.ReadDir(maxAnyEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		release()
		return nil, nil, fmt.Errorf("read %s: %w", dir, err)
	}
	if len(entries) > maxAnyEntries {
		release()
		return nil, nil, fmt.Errorf("%s holds more than %d entries", dir, maxAnyEntries)
	}
	for _, e := range entries {
		if !github.ValidOwner(e.Name()) {
			continue
		}
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			release()
			return nil, nil, fmt.Errorf("%s is a symbolic link", filepath.Join(dir, e.Name()))
		case !e.IsDir():
			release()
			return nil, nil, fmt.Errorf("%s is not a directory", filepath.Join(dir, e.Name()))
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, release, nil
}

// Pending reads the registration of owner waiting for the installation check,
// with the same checks as Lookup.
func (s Store) Pending(owner string) (reg Registration, key Key, pending bool, err error) {
	return s.read(owner, pendingSuffix)
}

func (s Store) read(owner, suffix string) (Registration, Key, bool, error) {
	name, err := checkOwner(owner)
	if err != nil {
		return Registration{}, Key{}, false, err
	}
	dir, err := s.path()
	if err != nil {
		return Registration{}, Key{}, false, err
	}
	if isDir, err := lstatDir(dir); err != nil || !isDir {
		return Registration{}, Key{}, false, err
	}
	base, err := openDir(nil, dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Registration{}, Key{}, false, nil
		}
		return Registration{}, Key{}, false, fmt.Errorf("open %s: %w", dir, err)
	}
	defer base.Close()

	lockPath := filepath.Join(dir, lockName)
	lf, err := openRead(base, lockName)
	switch {
	case err == nil:
		defer lf.Close()
		if err := flock(lf, false); err != nil {
			return Registration{}, Key{}, false, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		return load(base, dir, name, suffix, owner)
	case !errors.Is(err, fs.ErrNotExist):
		return Registration{}, Key{}, false, fmt.Errorf("open %s: %w", lockPath, err)
	}

	// No lock file yet: read without the lock, then look again. A writer
	// creates the lock file before it changes anything, so if it is still
	// absent no writer has started; if it appeared meanwhile the first read
	// may have seen a half-made change, so read again under the lock.
	reg, key, ok, readErr := load(base, dir, name, suffix, owner)
	if afterUnlockedRead != nil {
		afterUnlockedRead()
	}
	lf, err = openRead(base, lockName)
	switch {
	case err == nil:
		defer lf.Close()
		if err := flock(lf, false); err != nil {
			return Registration{}, Key{}, false, fmt.Errorf("lock %s: %w", lockPath, err)
		}
		return load(base, dir, name, suffix, owner)
	case errors.Is(err, fs.ErrNotExist):
		return reg, key, ok, readErr
	}
	return Registration{}, Key{}, false, fmt.Errorf("open %s: %w", lockPath, err)
}

// load reads the entry <name><suffix> of the base directory.
func load(base *os.File, dir, name, suffix, owner string) (Registration, Key, bool, error) {
	entry := name + suffix
	entryPath := filepath.Join(dir, entry)
	d, err := openDir(base, entry)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Registration{}, Key{}, false, nil
		}
		return Registration{}, Key{}, false, fmt.Errorf("open %s: %w", entryPath, err)
	}
	defer d.Close()
	reg, key, err := readEntry(d, entryPath, owner)
	if err != nil {
		return Registration{}, Key{}, false, err
	}
	return reg, key, true, nil
}

// readFile reads the regular file name of d, which must be at most
// maxFileSize bytes. It never follows a symbolic link.
func readFile(d *os.File, path, name string) ([]byte, error) {
	f, err := openRead(d, name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	tooLarge := fmt.Errorf("%s is larger than %d bytes", path, maxFileSize)
	if fi.Size() > maxFileSize {
		return nil, tooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	// The file may have grown while it was read.
	after, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if after.Size() > maxFileSize {
		return nil, tooLarge
	}
	return data, nil
}

// readEntry reads and checks the two files in d, the directory at dirPath.
// wantOwner is compared without regard to case. Errors name paths and short
// fixed reasons, never the contents.
func readEntry(d *os.File, dirPath, wantOwner string) (Registration, Key, error) {
	appPath := filepath.Join(dirPath, appFile)
	data, err := readFile(d, appPath, appFile)
	if err != nil {
		return Registration{}, Key{}, err
	}
	var rec appRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return Registration{}, Key{}, fmt.Errorf("%s is not valid JSON of the expected shape", appPath)
	}
	reg := Registration{AppID: rec.AppID, Slug: rec.Slug, Owner: rec.Owner, OwnerType: rec.OwnerType}
	if err := reg.validate(); err != nil {
		return Registration{}, Key{}, fmt.Errorf("%s: %w", appPath, err)
	}
	if !strings.EqualFold(reg.Owner, wantOwner) {
		return Registration{}, Key{}, fmt.Errorf("%s: owner does not match the directory", appPath)
	}
	keyPath := filepath.Join(dirPath, keyFile)
	pemData, err := readFile(d, keyPath, keyFile)
	if err != nil {
		return Registration{}, Key{}, err
	}
	k, err := parseKey(pemData)
	if err != nil {
		return Registration{}, Key{}, fmt.Errorf("%s: %s", keyPath, err)
	}
	return reg, newKey(k), nil
}

// session is the base directory opened for writing, with the exclusive lock
// held.
type session struct {
	dir  string
	base *os.File
	lock *os.File
}

func (ses *session) close() {
	ses.lock.Close()
	ses.base.Close()
}

func (ses *session) exists(name string) (bool, error) {
	p := filepath.Join(ses.dir, name)
	_, err := os.Lstat(p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, fmt.Errorf("inspect %s: %w", p, err)
}

// checkOwned checks that fi describes a file of the wanted kind that belongs
// to the effective user, and returns an error naming path otherwise.
func checkOwned(path string, fi fs.FileInfo, wantDir bool) error {
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link", path)
	case wantDir && !fi.IsDir():
		return fmt.Errorf("%s is not a directory", path)
	case !wantDir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	case !ownedBySelf(fi):
		return fmt.Errorf("%s is owned by another user", path)
	}
	return nil
}

func syncPath(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s to sync: %w", path, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", path, err)
	}
	return nil
}

// open prepares the base directory (created with mode 0700 when missing, its
// mode set to 0700 when it has another one) and the lock file (mode 0600),
// then takes the exclusive lock. Both are set before they are opened, so a
// run that stopped right after creating one with a restrictive umask does not
// leave something no later run can open.
func (s Store) open() (*session, error) {
	dir, err := s.path()
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	created := false
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		parent := filepath.Dir(dir)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return nil, fmt.Errorf("create %s: %w", parent, err)
		}
		if err := mkdir(nil, dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create %s: %w", dir, err)
		}
		created = true
		if fi, err = os.Lstat(dir); err != nil {
			return nil, fmt.Errorf("inspect %s: %w", dir, err)
		}
	default:
		return nil, fmt.Errorf("inspect %s: %w", dir, err)
	}
	if err := checkOwned(dir, fi, true); err != nil {
		return nil, err
	}
	if fi.Mode().Perm() != 0o700 {
		if err := chmod(nil, dir, 0o700); err != nil {
			return nil, fmt.Errorf("set mode of %s: %w", dir, err)
		}
	}
	if created {
		if err := syncPath(filepath.Dir(dir)); err != nil {
			return nil, err
		}
	}
	base, err := openDir(nil, dir)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dir, err)
	}
	if bi, err := base.Stat(); err != nil || !os.SameFile(fi, bi) {
		base.Close()
		return nil, fmt.Errorf("%s changed while it was opened", dir)
	}

	lockPath := filepath.Join(dir, lockName)
	switch lfi, err := os.Lstat(lockPath); {
	case err == nil:
		if err := checkOwned(lockPath, lfi, false); err != nil {
			base.Close()
			return nil, err
		}
		if lfi.Mode().Perm() != 0o600 {
			if err := chmod(base, lockName, 0o600); err != nil {
				base.Close()
				return nil, fmt.Errorf("set mode of %s: %w", lockPath, err)
			}
		}
	case !errors.Is(err, fs.ErrNotExist):
		base.Close()
		return nil, fmt.Errorf("inspect %s: %w", lockPath, err)
	}
	lf, err := openLock(base, lockName)
	if err != nil {
		base.Close()
		return nil, fmt.Errorf("open %s: %w", lockPath, err)
	}
	if err := lf.Chmod(0o600); err != nil {
		lf.Close()
		base.Close()
		return nil, fmt.Errorf("set mode of %s: %w", lockPath, err)
	}
	if err := flock(lf, true); err != nil {
		lf.Close()
		base.Close()
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}
	return &session{dir: dir, base: base, lock: lf}, nil
}

// writeFile creates the file name in d with mode 0600 (whatever the umask)
// and syncs it.
func writeFile(d *os.File, path, name string, data []byte) error {
	f, err := createFile(d, name)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("set mode of %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

// removeStaleTemp deletes the .tmp-* directories an interrupted SavePending
// left behind.
func (ses *session) removeStaleTemp() error {
	names, err := ses.base.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("read %s: %w", ses.dir, err)
	}
	for _, n := range names {
		if !strings.HasPrefix(n, tmpPrefix) {
			continue
		}
		if err := removeAll(ses.base, n); err != nil {
			return fmt.Errorf("remove %s: %w", filepath.Join(ses.dir, n), err)
		}
	}
	return nil
}

// SavePending stores a registration waiting for the installation check. It
// refuses to replace a registered or pending entry of the same owner
// (ErrRegistered, ErrPending).
func (s Store) SavePending(reg Registration, pemData []byte) error {
	if err := reg.validate(); err != nil {
		return err
	}
	if len(pemData) > maxFileSize {
		return fmt.Errorf("%w: private key is larger than %d bytes", ErrInvalid, maxFileSize)
	}
	if _, err := parseKey(pemData); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	record, err := json.Marshal(appRecord{AppID: reg.AppID, Slug: reg.Slug, Owner: reg.Owner, OwnerType: reg.OwnerType})
	if err != nil {
		return fmt.Errorf("encode registration: %w", err)
	}
	if len(record) > maxFileSize {
		return fmt.Errorf("%w: registration is larger than %d bytes", ErrInvalid, maxFileSize)
	}
	name := strings.ToLower(reg.Owner)

	ses, err := s.open()
	if err != nil {
		return err
	}
	defer ses.close()
	if err := ses.removeStaleTemp(); err != nil {
		return err
	}
	if ok, err := ses.exists(name); err != nil {
		return err
	} else if ok {
		return ErrRegistered
	}
	pendingName := name + pendingSuffix
	if ok, err := ses.exists(pendingName); err != nil {
		return err
	} else if ok {
		return ErrPending
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate temporary name: %w", err)
	}
	tmpName := tmpPrefix + hex.EncodeToString(rnd[:])
	tmpPath := filepath.Join(ses.dir, tmpName)
	if err := mkdir(ses.base, tmpName, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", tmpPath, err)
	}
	done := false
	defer func() {
		if !done {
			_ = removeAll(ses.base, tmpName)
		}
	}()
	if err := chmod(ses.base, tmpName, 0o700); err != nil {
		return fmt.Errorf("set mode of %s: %w", tmpPath, err)
	}
	td, err := openDir(ses.base, tmpName)
	if err != nil {
		return fmt.Errorf("open %s: %w", tmpPath, err)
	}
	defer td.Close()
	if err := writeFile(td, filepath.Join(tmpPath, appFile), appFile, record); err != nil {
		return err
	}
	if err := writeFile(td, filepath.Join(tmpPath, keyFile), keyFile, pemData); err != nil {
		return err
	}
	if err := td.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmpPath, err)
	}
	if err := rename(ses.base, tmpName, pendingName); err != nil {
		return fmt.Errorf("move %s into place: %w", tmpPath, err)
	}
	done = true
	if err := ses.base.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", ses.dir, err)
	}
	return nil
}

// Promote turns the pending registration of reg.Owner into a registered one,
// when the pending registration is the app reg names: it holds the lock while
// it reads the pending files, and a pending entry of another app (the owner
// was unregistered and registered again meanwhile) is refused with
// ErrPendingChanged. The pending files are checked as Lookup checks them
// first, so a damaged one is not registered.
func (s Store) Promote(reg Registration) error {
	owner := reg.Owner
	name, err := checkOwner(owner)
	if err != nil {
		return err
	}
	ses, err := s.open()
	if err != nil {
		return err
	}
	defer ses.close()
	pendingName := name + pendingSuffix
	if ok, err := ses.exists(pendingName); err != nil {
		return err
	} else if !ok {
		return ErrNotPending
	}
	if ok, err := ses.exists(name); err != nil {
		return err
	} else if ok {
		return ErrRegistered
	}
	pendingPath := filepath.Join(ses.dir, pendingName)
	d, err := openDir(ses.base, pendingName)
	if err != nil {
		return fmt.Errorf("open %s: %w", pendingPath, err)
	}
	var pending Registration
	err = checkEntryModes(d, pendingPath)
	if err == nil {
		pending, _, err = readEntry(d, pendingPath, owner)
	}
	d.Close()
	if err != nil {
		return err
	}
	if pending.AppID != reg.AppID {
		return ErrPendingChanged
	}
	if err := rename(ses.base, pendingName, name); err != nil {
		return fmt.Errorf("register %s: %w", pendingPath, err)
	}
	if err := ses.base.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", ses.dir, err)
	}
	return nil
}

// checkEntryModes checks that the directory d (at dirPath) and the two files
// in it belong to the effective user and have the modes a save gives them
// (0700 and 0600).
func checkEntryModes(d *os.File, dirPath string) error {
	di, err := d.Stat()
	if err != nil {
		return fmt.Errorf("inspect %s: %w", dirPath, err)
	}
	if err := checkOwned(dirPath, di, true); err != nil {
		return fmt.Errorf("%w: %s", ErrInvalid, err)
	}
	if di.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: %s must have mode 0700", ErrInvalid, dirPath)
	}
	for _, name := range []string{appFile, keyFile} {
		p := filepath.Join(dirPath, name)
		f, err := openRead(d, name)
		if err != nil {
			return fmt.Errorf("open %s: %w", p, err)
		}
		fi, err := f.Stat()
		f.Close()
		if err != nil {
			return fmt.Errorf("inspect %s: %w", p, err)
		}
		if err := checkOwned(p, fi, false); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, err)
		}
		if fi.Mode().Perm() != 0o600 {
			return fmt.Errorf("%w: %s must have mode 0600", ErrInvalid, p)
		}
	}
	return nil
}

// Remove deletes the registered and the pending entry of owner, whatever
// their contents. The lock file and the base directory stay.
func (s Store) Remove(owner string) (removed bool, err error) {
	name, err := checkOwner(owner)
	if err != nil {
		return false, err
	}
	ses, err := s.open()
	if err != nil {
		return false, err
	}
	defer ses.close()
	for _, n := range []string{name, name + pendingSuffix} {
		ok, err := ses.exists(n)
		if err != nil {
			return removed, err
		}
		if !ok {
			continue
		}
		if err := removeAll(ses.base, n); err != nil {
			return removed, fmt.Errorf("remove %s: %w", filepath.Join(ses.dir, n), err)
		}
		removed = true
	}
	if removed {
		if err := ses.base.Sync(); err != nil {
			return removed, fmt.Errorf("sync %s: %w", ses.dir, err)
		}
	}
	return removed, nil
}
