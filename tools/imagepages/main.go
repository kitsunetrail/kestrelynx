// Command imagepages produces the website's image comparison pages: scan
// collects their data and render writes the pages into the built site.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/intel"
	"github.com/kitsunetrail/kestrelynx/internal/javacore"
	"github.com/kitsunetrail/kestrelynx/internal/nodecore"
	"github.com/kitsunetrail/kestrelynx/internal/pycore"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/config"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/evaluate"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/scan"
	"github.com/kitsunetrail/kestrelynx/tools/imagepages/trivy"
)

const usage = "usage: imagepages scan --state DIR [flags]\n       imagepages render --state DIR --site DIR [flags]"

// maxTagPages allows for repositories with many more tags than a registry
// returns in one page.
const maxTagPages = 200

// A run stops storing new contents after fetchTime and leaves the rest to the
// next run; runTime ends a run that hangs.
const (
	fetchTime = 3 * time.Hour
	runTime   = 5 * time.Hour
)

// tagPageSize is the largest page Amazon ECR Public accepts; it refuses a
// larger one with a status the registry client does not fall back from.
const tagPageSize = 1000

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "render" {
		return runRender(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "scan" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	opts, err := parseScanFlags(args[1:], stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, err)
		}
		return 2
	}
	if err := runScan(ctx, opts, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, "imagepages scan:", err)
		return 1
	}
	return 0
}

type scanOptions struct {
	config, state, trivy string
	stage                int
	only                 []string
	newDigests           int // -1: the config value
}

func parseScanFlags(args []string, stderr io.Writer) (scanOptions, error) {
	var o scanOptions
	var only string
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.config, "config", "tools/imagepages/images.yml", "configuration file")
	fs.StringVar(&o.state, "state", "", "state directory (required)")
	fs.IntVar(&o.stage, "stage", 10, "process images whose stage is at most this")
	fs.StringVar(&only, "only", "", "comma-separated image names to restrict the run to")
	fs.IntVar(&o.newDigests, "new-digests", -1, "image contents to fetch for the first time (default: the config value)")
	fs.StringVar(&o.trivy, "trivy", "trivy", "trivy executable")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), usage)
	}
	if o.state == "" {
		return o, fmt.Errorf("--state is required\n%s", usage)
	}
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == "new-digests" })
	if set && o.newDigests < 0 {
		return o, errors.New("--new-digests must not be negative")
	}
	if only != "" {
		o.only = strings.Split(only, ",")
	}
	return o, nil
}

// pickImages returns the images with stage <= stage, restricted to the names
// of only when it is not empty. A name of only that is not configured is an
// error.
func pickImages(images []config.Image, stage int, only []string) ([]config.Image, error) {
	for _, name := range only {
		if !slices.ContainsFunc(images, func(i config.Image) bool { return i.Name == name }) {
			return nil, fmt.Errorf("--only: no image named %q", name)
		}
	}
	var out []config.Image
	for _, img := range images {
		if img.Stage <= stage && (len(only) == 0 || slices.Contains(only, img.Name)) {
			out = append(out, img)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no image to process")
	}
	return out, nil
}

func runScan(ctx context.Context, o scanOptions, stdout, stderr io.Writer) error {
	cfg, err := config.Load(o.config)
	if err != nil {
		return err
	}
	images, err := pickImages(cfg.Images, o.stage, o.only)
	if err != nil {
		return err
	}
	newDigests := cfg.NewDigestsPerRun
	if o.newDigests >= 0 {
		newDigests = o.newDigests
	}
	// Trivy runs in a directory of its own, so its paths must be absolute.
	state, err := filepath.Abs(o.state)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath(o.trivy)
	if err != nil {
		return fmt.Errorf("trivy: %w", err)
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return err
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	cache := filepath.Join(state, "cache")
	node := &nodecore.Advisor{}
	python := &pycore.Advisor{}
	java := &javacore.Advisor{Log: log}

	r := &scan.Runner{
		Config:   cfg,
		State:    state,
		Registry: scan.RetryRateLimited(registry.New(registry.Options{MaxTagPages: maxTagPages, TagPageSize: tagPageSize})),
		Library:  scan.FetchLibrary(nil),
		Select:   scan.SelectTags,
		Trivy:    trivy.CLI{Bin: bin, CacheDir: filepath.Join(cache, "trivy"), TmpDir: filepath.Join(cache, "tmp")},
		Intel:    &intel.Source{CacheDir: filepath.Join(cache, "intel"), Log: log},
		Refreshers: map[string]scan.Refresher{
			"nodejs": nodecore.Refresher{Source: &nodecore.Source{CacheDir: filepath.Join(cache, "nodejs"), Log: log}, Advisor: node},
			"python": pycore.Refresher{Source: &pycore.Source{CacheDir: filepath.Join(cache, "python"), Log: log}, Advisor: python},
			"java":   javacore.Refresher{Source: &javacore.Source{CacheDir: filepath.Join(cache, "java"), Log: log}, Advisor: java},
		},
		Runtimes: []evaluate.Runtime{
			{SourceID: "nodejs", Advisor: node},
			{SourceID: "python", Advisor: python},
			{SourceID: "openjdk", Advisor: java},
		},
		Now:       time.Now,
		FetchTime: fetchTime,
		Log:       log,
		Out:       stdout,
	}
	var keep []string
	for _, img := range cfg.Images {
		if img.Stage <= o.stage {
			keep = append(keep, img.Name)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, runTime)
	defer cancel()
	return r.Run(ctx, images, keep, newDigests)
}
