//go:build unix

package runner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// The files of a Bundler job's working tree. Bundler keeps the lockfile of a
// Gemfile next to it, named after it with ".lock" added, so the Gemfile of the
// pins writes Gemfile.pin.lock.
const (
	bundlerLockName    = "Gemfile.lock"
	bundlerPinFileName = "Gemfile.pin"
	bundlerPinLockName = "Gemfile.pin.lock"
	bundlerGemfileName = "Gemfile"
)

// bundlerPin is a bundler.pin step in progress: the lockfile of the Gemfile
// with the pins is a copy of Gemfile.lock for the step, and is moved back over
// Gemfile.lock after it. Bundler has no option that reads and writes
// Gemfile.lock for another Gemfile in every release the program runs
// (--lockfile only chooses where the result is written, and BUNDLE_LOCKFILE is
// not read by the older releases), hence the copy.
type bundlerPin struct{ tree string }

// beginBundlerStep points the Bundler command of the step at its Gemfile and,
// for the step that pins, puts the copy of the lockfile in place. It returns
// nil for the step that does not.
func beginBundlerStep(cfg *Config, step worker.Step, tree string) (*bundlerPin, error) {
	if step.Op != worker.OpBundlerPin {
		cfg.bundleGemfile = filepath.Join(tree, bundlerGemfileName)
		return nil, nil
	}
	cfg.bundleGemfile = filepath.Join(tree, bundlerPinFileName)
	if _, _, err := copyFile(filepath.Join(tree, bundlerLockName), filepath.Join(tree, bundlerPinLockName), worker.MaxInputFileBytes); err != nil {
		return nil, fmt.Errorf("copy %s for the pins: %w", bundlerLockName, err)
	}
	return &bundlerPin{tree: tree}, nil
}

// finish ends the step: after one that succeeded the lockfile Bundler wrote
// takes the place of Gemfile.lock; after one that failed it is removed and
// Gemfile.lock stays as it was. Either way no Gemfile.pin.lock is left.
func (p *bundlerPin) finish(ok bool) error {
	pinLock := filepath.Join(p.tree, bundlerPinLockName)
	if !ok {
		if err := os.Remove(pinLock); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", bundlerPinLockName, err)
		}
		return nil
	}
	li, err := os.Lstat(pinLock)
	if err != nil {
		return fmt.Errorf("the pins left no %s: %w", bundlerPinLockName, err)
	}
	if !li.Mode().IsRegular() {
		os.RemoveAll(pinLock)
		return fmt.Errorf("%s is not a regular file", bundlerPinLockName)
	}
	if err := os.Rename(pinLock, filepath.Join(p.tree, bundlerLockName)); err != nil {
		os.Remove(pinLock)
		return fmt.Errorf("put %s back as %s: %w", bundlerPinLockName, bundlerLockName, err)
	}
	return nil
}
