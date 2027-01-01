//go:build !linux

package main

import (
	"errors"
	"os"
)

// inputHider returns, for a terminal, a function that says the echo cannot be
// turned off on this system, and nil for anything else (a pipe or a file).
func inputHider(f *os.File) func() (restore func(), err error) {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	return func() (func(), error) { return nil, errors.New("not supported on this system") }
}
