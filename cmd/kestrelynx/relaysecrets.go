package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/relaysecrets"
)

const sensorRelaySecretsUsage = `Usage: kestrelynx sensor-relay-secrets [flags]

Keeps the Secrets the evidence relay and the KestreLynx Pod share: a CA that
is stored and reused, the relay's certificate it signs, and the bearer token.
Each part is made again only when it is missing, no longer fits the others or
is about to expire. Secrets that are fine are left alone. It runs in the cluster with
the service account of the Job that is applied with the Sensor.

`

// runSensorRelaySecretsCommand handles `kestrelynx sensor-relay-secrets <args...>`.
func runSensorRelaySecretsCommand(args []string) {
	fs := flag.NewFlagSet("kestrelynx sensor-relay-secrets", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), sensorRelaySecretsUsage)
		fs.PrintDefaults()
	}
	runtimeNS := fs.String("runtime-namespace", "kestrelynx-runtime", "namespace of the Sensor and the relay")
	mainNS := fs.String("main-namespace", "kestrelynx", "namespace of the KestreLynx Pod")
	serverName := fs.String("server-name", "kestrelynx-relay", "DNS name the relay's certificate is made for")
	validity := fs.Int("validity", 825, "days a new certificate is valid")
	caValidity := fs.Int("ca-validity", 3650, "days a new CA is valid")
	renewBefore := fs.Int("renew-before", 30, "days before the end of its validity the certificate is replaced")
	fs.Parse(args)
	if fs.NArg() > 0 {
		fs.Usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	day := 24 * time.Hour
	err := relaysecrets.Run(ctx, relaysecrets.Options{
		RuntimeNamespace: *runtimeNS,
		MainNamespace:    *mainNS,
		ServerName:       *serverName,
		Validity:         time.Duration(*validity) * day,
		RenewBefore:      time.Duration(*renewBefore) * day,
		CAValidity:       time.Duration(*caValidity) * day,
		Out:              os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "kestrelynx sensor-relay-secrets: %v\n", err)
		stop()
		os.Exit(1)
	}
}
