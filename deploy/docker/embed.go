// Package dockerdeploy carries the files of deploy/docker that the program
// itself needs.
package dockerdeploy

import _ "embed"

// SensorSeccomp is the seccomp profile of the Sensor container, as the JSON
// text the Docker Engine API takes in a "seccomp=" security option.
//
//go:embed sensor-seccomp.json
var SensorSeccomp string
