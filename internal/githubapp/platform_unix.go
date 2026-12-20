//go:build unix

package githubapp

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// Every function here takes the directory it works in as an open file, so a
// name is resolved inside that directory and a symbolic link swapped in for
// it is refused rather than followed. A nil parent means the current
// directory, which makes the name an ordinary path (its last component is
// still not followed).

func atFD(parent *os.File) int {
	if parent == nil {
		return unix.AT_FDCWD
	}
	return int(parent.Fd())
}

func retry(f func() error) error {
	for {
		if err := f(); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func openat(parent *os.File, name string, flags int, perm uint32) (*os.File, error) {
	var fd int
	err := retry(func() (err error) {
		fd, err = unix.Openat(atFD(parent), name, flags|unix.O_CLOEXEC, perm)
		return err
	})
	runtime.KeepAlive(parent)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// openDir opens a directory; a symbolic link or any other kind of file is an
// error.
func openDir(parent *os.File, name string) (*os.File, error) {
	return openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
}

// openRead opens a file for reading without blocking on a FIFO.
func openRead(parent *os.File, name string) (*os.File, error) {
	return openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

// createFile creates a new file for writing; it must not exist.
func createFile(parent *os.File, name string) (*os.File, error) {
	return openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
}

// openLock opens the lock file for locking, creating it when missing.
func openLock(parent *os.File, name string) (*os.File, error) {
	return openat(parent, name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW, 0o600)
}

func mkdir(parent *os.File, name string, perm uint32) error {
	err := retry(func() error { return unix.Mkdirat(atFD(parent), name, perm) })
	runtime.KeepAlive(parent)
	return err
}

// chmod changes the mode of name. Fchmodat is called with no flags, so it
// follows a symbolic link at name; callers have checked with Lstat that name
// is a plain file or directory, and only someone who can write to the
// parent of the base directory could swap a link in between, which is
// trusted.
func chmod(parent *os.File, name string, perm uint32) error {
	err := retry(func() error { return unix.Fchmodat(atFD(parent), name, perm, 0) })
	runtime.KeepAlive(parent)
	return err
}

func rename(parent *os.File, oldName, newName string) error {
	err := retry(func() error { return unix.Renameat(atFD(parent), oldName, atFD(parent), newName) })
	runtime.KeepAlive(parent)
	return err
}

// removeAll deletes name and everything under it without following links.
// A directory an interrupted run left without access permission is made
// accessible first. A name that is already gone is not an error.
func removeAll(parent *os.File, name string) error {
	pfd := atFD(parent)
	defer runtime.KeepAlive(parent)
	var st unix.Stat_t
	err := retry(func() error { return unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) })
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		err := retry(func() error { return unix.Unlinkat(pfd, name, 0) })
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	_ = chmod(parent, name, 0o700)
	d, err := openDir(parent, name)
	if err != nil {
		return err
	}
	names, err := d.Readdirnames(-1)
	if err != nil {
		d.Close()
		return err
	}
	for _, n := range names {
		if err := removeAll(d, n); err != nil {
			d.Close()
			return err
		}
	}
	d.Close()
	return retry(func() error { return unix.Unlinkat(pfd, name, unix.AT_REMOVEDIR) })
}

// flock takes a shared or exclusive flock on f, waiting for it. The lock is
// tied to the open file, so closing f (or exiting) releases it.
func flock(f *os.File, exclusive bool) error {
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	return retry(func() error { return unix.Flock(int(f.Fd()), how) })
}

// ownedBySelf reports whether the file belongs to the effective user.
func ownedBySelf(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
