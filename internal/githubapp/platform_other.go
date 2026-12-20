//go:build !unix

package githubapp

import (
	"errors"
	"io/fs"
	"os"
)

// Registrations need flock and name resolution relative to an open
// directory, which are not available on this system.
var errUnsupported = errors.New("GitHub App registrations are not supported on this system")

func openDir(*os.File, string) (*os.File, error)  { return nil, errUnsupported }
func openRead(*os.File, string) (*os.File, error) { return nil, errUnsupported }
func createFile(*os.File, string) (*os.File, error) {
	return nil, errUnsupported
}
func openLock(*os.File, string) (*os.File, error) { return nil, errUnsupported }
func mkdir(*os.File, string, uint32) error        { return errUnsupported }
func chmod(*os.File, string, uint32) error        { return errUnsupported }
func rename(*os.File, string, string) error       { return errUnsupported }
func removeAll(*os.File, string) error            { return errUnsupported }
func flock(*os.File, bool) error                  { return errUnsupported }
func ownedBySelf(fs.FileInfo) bool                { return false }
