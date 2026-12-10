// Package evidencedir puts the node directory the Sensor writes its evidence
// to into the shape the Sensor requires when it starts: owned by the user and
// group the Sensor runs as, with mode 0750.
package evidencedir

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const (
	// SensorUID and SensorGID are the user and group the Sensor runs as.
	SensorUID = 65532
	SensorGID = 65532
	// Mode is the mode of the directory: writable by the Sensor alone and open
	// to its group, which is how the relay reaches the evidence file.
	Mode os.FileMode = 0o750
)

// Prepare makes dir owned by uid:gid with mode Mode and returns a one-line
// account of what it did. dir must be a directory and not a symlink. What the
// directory holds is not touched. The change is made through a descriptor
// opened without following links, so a path replaced after the check is not
// changed.
//
// The descriptor only names the directory (O_PATH): the caller is root with
// the capabilities to change an owner and a mode and no others, and may
// neither read nor search a directory that already belongs to the Sensor.
func Prepare(dir string, uid, gid int) (string, error) {
	if dir == "" {
		return "", errors.New("evidencedir: the path is empty")
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		// O_NOFOLLOW with O_DIRECTORY answers a symlink with ENOTDIR, the
		// same as any other thing that is not a directory.
		if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) {
			return "", fmt.Errorf("evidencedir: %s is not a directory (a symbolic link is not followed)", dir)
		}
		return "", fmt.Errorf("evidencedir: open %s: %w", dir, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", fmt.Errorf("evidencedir: stat %s: %w", dir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", fmt.Errorf("evidencedir: %s is not a directory", dir)
	}
	var did []string
	if int(st.Uid) != uid || int(st.Gid) != gid {
		if err := unix.Fchownat(fd, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
			return "", fmt.Errorf("evidencedir: change the owner of %s: %w", dir, err)
		}
		did = append(did, fmt.Sprintf("owner %d:%d -> %d:%d", st.Uid, st.Gid, uid, gid))
	}
	if st.Mode&0o7777 != uint32(Mode) {
		// A descriptor that only names a file takes no fchmod; the link the
		// kernel keeps for it under /proc leads to the same directory,
		// whatever its path has become.
		if err := unix.Chmod(fmt.Sprintf("/proc/self/fd/%d", fd), uint32(Mode)); err != nil {
			return "", fmt.Errorf("evidencedir: change the mode of %s: %w", dir, err)
		}
		did = append(did, fmt.Sprintf("mode %#o -> %#o", st.Mode&0o7777, uint32(Mode)))
	}
	if len(did) == 0 {
		return fmt.Sprintf("%s already owned by %d:%d with mode %#o", dir, uid, gid, uint32(Mode)), nil
	}
	return fmt.Sprintf("%s changed: %s", dir, join(did)), nil
}

func join(parts []string) string {
	s := parts[0]
	for _, p := range parts[1:] {
		s += ", " + p
	}
	return s
}
