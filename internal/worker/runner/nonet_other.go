//go:build unix && !linux

package runner

import "errors"

// denyNetwork is the Linux filter; nothing takes its place elsewhere.
func denyNetwork() error {
	return errors.New("the network cannot be denied to a process on this system")
}
