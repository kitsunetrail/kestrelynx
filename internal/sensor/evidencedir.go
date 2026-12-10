package sensor

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/kitsunetrail/kestrelynx/internal/evidence"
)

// lockFileName is the file in the evidence directory a Kubernetes Sensor
// locks for as long as it runs. It is never removed or replaced: a lock on a
// new file of the same name would not keep out the holder of the old one.
const lockFileName = "sensor.lock"

// minEvidenceFreeBytes is the room the evidence directory's file system must
// have for a Kubernetes Sensor to start: a Sensor that cannot write what it
// sees would report nothing while looking as if it ran.
const minEvidenceFreeBytes = 16 << 20

// openDockerEvidence opens the evidence file of a Docker Sensor, creating its
// directory and the file when they are absent.
func openDockerEvidence(dir string) (int, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return -1, fmt.Errorf("sensor: create evidence dir: %w", err)
	}
	evidencePath := dir + "/" + evidence.FileName
	// 0644 (world-readable), not merely group-readable: the main body's own
	// container is not given a coordinated UID or GID with this one (its own
	// compose service sets no `user:` at all, so it runs as whatever its
	// image's default is), and the shared volume is mounted only into the
	// Sensor and, opt-in, the main body — nothing else. Given that, 0644
	// lets the main body read regardless of which UID it runs as, and the
	// volume's own mount list is what actually bounds who else can reach the
	// file, not its mode. The file is still only writable by the Sensor's
	// own UID, and it carries nothing secret the way config.yml's token
	// does.
	// Whatever stands under the file's name is not followed and not waited
	// on: a link is refused by the open, and anything but a regular file
	// with this one name is refused right after it.
	fd, err := unix.Open(evidencePath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o644)
	if err != nil {
		return -1, fmt.Errorf("sensor: open evidence file: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("sensor: stat evidence file: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		unix.Close(fd)
		return -1, fmt.Errorf("sensor: %s is not a regular file with one name", evidencePath)
	}
	return fd, nil
}

// openNodeEvidence opens the evidence file of a Kubernetes Sensor in dir, a
// directory of the node that outlives the Pod, and takes the lock that makes
// this process the only Sensor of the node. The directory is not created: it
// is prepared on the node, owned by the user the Sensor runs as and writable
// by no one else, and a Sensor that finds anything else does not start. The
// directory itself must not be a symlink; the directories above it are the
// node's and are taken as they are. The
// lock is taken before the evidence is read or written and before any
// process is observed; it is released when the process ends.
func openNodeEvidence(dir string) (fd, lockFD int, err error) {
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, -1, fmt.Errorf("sensor: open the evidence directory %s (it is prepared on the node before the Sensor starts): %w", dir, err)
	}
	defer unix.Close(dirFD)
	var st unix.Stat_t
	if err := unix.Fstat(dirFD, &st); err != nil {
		return -1, -1, fmt.Errorf("sensor: stat the evidence directory: %w", err)
	}
	// Owned by this user and group, writable by this user alone, and open to
	// the group, which is how the relay reaches the file in it.
	if int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() || st.Mode&0o7777 != 0o750 {
		return -1, -1, fmt.Errorf("sensor: the evidence directory %s is owned by %d:%d with mode %#o; it must be owned by %d:%d with mode 0750", dir, st.Uid, st.Gid, st.Mode&0o7777, os.Geteuid(), os.Getegid())
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(dirFD, &fs); err != nil {
		return -1, -1, fmt.Errorf("sensor: statfs the evidence directory: %w", err)
	}
	if free := uint64(fs.Bavail) * uint64(fs.Bsize); free < minEvidenceFreeBytes {
		return -1, -1, fmt.Errorf("sensor: the evidence directory %s has %d bytes free, fewer than the %d a Sensor starts with", dir, free, minEvidenceFreeBytes)
	}

	lockFD, err = openRegularAt(dirFD, lockFileName, 0o600)
	if err != nil {
		return -1, -1, fmt.Errorf("sensor: open the lock file: %w", err)
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(lockFD)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return -1, -1, fmt.Errorf("sensor: another Sensor holds the lock of %s; one Sensor observes a node", dir)
		}
		return -1, -1, fmt.Errorf("sensor: lock the evidence directory: %w", err)
	}
	// Readable by the group: the relay that hands the file on runs as
	// another user of the same group, and nothing else is given the
	// directory.
	fd, err = openRegularAt(dirFD, evidence.FileName, 0o640)
	if err != nil {
		unix.Close(lockFD)
		return -1, -1, fmt.Errorf("sensor: open the evidence file: %w", err)
	}
	return fd, lockFD, nil
}

// openRegularAt opens name in the directory for reading and writing, creating
// it when absent, and refuses a symlink, anything that is not a regular file,
// a file of another owner or group, and a file whose mode is not mode: the
// mode and the group decide who else reads it. A file that is wrong is
// reported and left as it is; whoever prepared the directory puts it right.
func openRegularAt(dirFD int, name string, mode uint32) (int, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, mode)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return -1, fmt.Errorf("%s is not a regular file", name)
	}
	if int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() || st.Nlink != 1 || st.Mode&0o7777 != mode {
		unix.Close(fd)
		return -1, fmt.Errorf("%s is owned by %d:%d with mode %#o and %d names; it must be owned by %d:%d with mode %#o and have one name (remove it, and the Sensor makes it again)",
			name, st.Uid, st.Gid, st.Mode&0o7777, st.Nlink, os.Geteuid(), os.Getegid(), mode)
	}
	return fd, nil
}

// readBootID reads the ID the kernel gave the current boot.
func readBootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", fmt.Errorf("sensor: read the boot ID: %w", err)
	}
	id := strings.TrimSpace(string(b))
	if len(id) != 36 {
		return "", fmt.Errorf("sensor: unexpected boot ID %q", id)
	}
	return id, nil
}

// requireCgroup2 checks that root is a mount of the cgroup v2 hierarchy.
func requireCgroup2(root string) error {
	var stfs unix.Statfs_t
	if err := unix.Statfs(root, &stfs); err != nil {
		return fmt.Errorf("sensor: statfs %s (the host's cgroup hierarchy is mounted there for the Sensor): %w", root, err)
	}
	if int64(stfs.Type) != int64(unix.CGROUP2_SUPER_MAGIC) {
		return fmt.Errorf("sensor: %s is not a cgroup v2 hierarchy (statfs type %#x)", root, stfs.Type)
	}
	return nil
}
