//go:build linux

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// inputHider returns a function that turns off the echo of what is typed on
// f and returns the function that restores it, or nil when f is not a
// terminal.
func inputHider(f *os.File) func() (restore func(), err error) {
	fd := int(f.Fd())
	if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
		return nil
	}
	return func() (func(), error) {
		old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			return nil, err
		}
		quiet := *old
		quiet.Lflag &^= unix.ECHO
		if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
			return nil, err
		}
		return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, old) }, nil
	}
}
