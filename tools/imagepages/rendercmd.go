package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"

	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/render"
)

const renderUsage = "usage: imagepages render --state DIR --site DIR [flags]"

// runRender writes the pages into a built site and returns the exit code.
func runRender(args []string, stdout, stderr io.Writer) int {
	var path, state, site string
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&path, "config", "tools/imagepages/images.yml", "configuration file")
	fs.StringVar(&state, "state", "", "state directory of the scan (required)")
	fs.StringVar(&site, "site", "", "root of the built site (required)")
	if err := fs.Parse(args); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, err)
		}
		return 2
	}
	switch {
	case fs.NArg() > 0:
		fmt.Fprintf(stderr, "unexpected argument %q\n%s\n", fs.Arg(0), renderUsage)
		return 2
	case state == "" || site == "":
		fmt.Fprintf(stderr, "--state and --site are required\n%s\n", renderUsage)
		return 2
	}
	cfg, err := config.Load(path)
	if err == nil {
		err = render.Run(render.Options{
			State: state, Site: site, Config: cfg,
			Log: slog.New(slog.NewTextHandler(stdout, nil)),
		})
	}
	if err != nil {
		fmt.Fprintln(stderr, "imagepages render:", err)
		return 1
	}
	return 0
}
