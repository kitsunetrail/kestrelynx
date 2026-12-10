package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/kitsunetrail/kestrelynx/internal/evidencedir"
)

const sensorEvidenceDirUsage = `Usage: kestrelynx sensor-evidence-dir [--path <dir>]

Makes the Sensor's evidence directory owned by the user and group the Sensor
runs as, with mode 0750. It runs as root in the init container of the Sensor.
The directory's contents are not touched.

`

// runSensorEvidenceDirCommand handles `kestrelynx sensor-evidence-dir <args...>`.
func runSensorEvidenceDirCommand(args []string) {
	fs := flag.NewFlagSet("kestrelynx sensor-evidence-dir", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), sensorEvidenceDirUsage)
		fs.PrintDefaults()
	}
	path := fs.String("path", "/var/lib/kestrelynx-runtime", "the evidence directory")
	fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}
	msg, err := evidencedir.Prepare(*path, evidencedir.SensorUID, evidencedir.SensorGID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kestrelynx sensor-evidence-dir: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "kestrelynx sensor-evidence-dir: %s\n", msg)
}
