package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kitsunetrail/kestrelynx/internal/evidencerelay"
)

const sensorRelayUsage = `Usage: kestrelynx sensor-relay --tls-cert-file <file> --tls-key-file <file> --token-file <file> [flags]

Serves the Sensor's evidence file over HTTPS to a client that presents the
bearer token. It never observes containers and never writes the evidence.

`

// runSensorRelayCommand handles `kestrelynx sensor-relay <args...>`.
func runSensorRelayCommand(args []string) {
	fs := flag.NewFlagSet("kestrelynx sensor-relay", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), sensorRelayUsage)
		fs.PrintDefaults()
	}

	evidenceDir := fs.String("evidence-dir", "/var/lib/kestrelynx-runtime", "directory holding the evidence file (procfs.json); only read")
	listen := fs.String("listen", ":8443", "address to serve HTTPS on")
	certFile := fs.String("tls-cert-file", "", "PEM server certificate (required); loaded again when the file changes")
	keyFile := fs.String("tls-key-file", "", "PEM private key of the server certificate (required)")
	tokenFile := fs.String("token-file", "", "file holding the bearer token that is accepted (required); read on every request")
	previousTokenFile := fs.String("previous-token-file", "", "file holding the previous bearer token, still accepted while it exists (optional)")
	fs.Parse(args)

	if fs.NArg() > 0 || *certFile == "" || *keyFile == "" || *tokenFile == "" {
		fs.Usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := evidencerelay.Run(ctx, evidencerelay.Config{
		EvidenceDir:       *evidenceDir,
		Listen:            *listen,
		CertFile:          *certFile,
		KeyFile:           *keyFile,
		TokenFile:         *tokenFile,
		PreviousTokenFile: *previousTokenFile,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "kestrelynx sensor-relay: %v\n", err)
		stop()
		os.Exit(1)
	}
}
