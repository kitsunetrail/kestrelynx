//go:build unix

package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// The empty directories of a Composer job, in the tmpfs of the home: Composer's
// home (settings, credentials) and its cache. The image's own COMPOSER_HOME is
// never read.
const (
	composerHomeName  = "composer-home"
	composerCacheName = "composer-cache"
)

func (c *Config) composerDir(name string) string { return filepath.Join(c.HomeDir, name) }

// prepareComposerDirs creates the directories of a Composer job, empty when it
// starts.
func (c *Config) prepareComposerDirs() error {
	for _, name := range []string{composerHomeName, composerCacheName} {
		if err := prepareEmptyDir(c.composerDir(name), "the directory "+name); err != nil {
			return err
		}
	}
	return nil
}

// composerProbeScript is what the program has the image's php run to check
// the runtime: the version of PHP and, from the constants of the Composer
// file (the file is loaded as a phar and its autoloader is required; no
// command of Composer runs), the version of Composer and its plugin and
// runtime API versions. The path of the Composer file is the first argument.
const composerProbeScript = `Phar::loadPhar($argv[1], "composer.phar");
require "phar://composer.phar/vendor/autoload.php";
echo "php=", PHP_VERSION, "\n";
echo "composer=", Composer\Composer::VERSION, "\n";
echo "plugin_api=", Composer\Plugin\PluginInterface::PLUGIN_API_VERSION, "\n";
echo "runtime_api=", Composer\Composer::RUNTIME_API_VERSION, "\n";
`

// ComposerProbeScript returns the script the program has the image's php run
// to check its runtime, for tests that run it against a real image.
func ComposerProbeScript() string { return composerProbeScript }

// composerProbe is what composerProbeScript printed.
type composerProbe struct{ php, composer, pluginAPI, runtimeAPI string }

// parseComposerProbe reads the output of composerProbeScript: each of the four
// keys, once, with a value.
func parseComposerProbe(out string) (composerProbe, error) {
	var p composerProbe
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok || val == "" {
			return p, fmt.Errorf("the check of php printed %q", clipVersion(line))
		}
		var dst *string
		switch key {
		case "php":
			dst = &p.php
		case "composer":
			dst = &p.composer
		case "plugin_api":
			dst = &p.pluginAPI
		case "runtime_api":
			dst = &p.runtimeAPI
		default:
			return p, fmt.Errorf("the check of php printed %q", clipVersion(line))
		}
		if seen[key] {
			return p, fmt.Errorf("the check of php printed %s twice", key)
		}
		seen[key] = true
		*dst = val
	}
	for _, key := range []string{"php", "composer", "plugin_api", "runtime_api"} {
		if !seen[key] {
			return p, fmt.Errorf("the check of php did not print %s", key)
		}
	}
	return p, nil
}

// composerVersionLineRE picks the version out of the line "Composer version
// 2.11.3 2026-11-24 10:14:18" of "composer --version".
var composerVersionLineRE = regexp.MustCompile(`(?m)^Composer version (\S+) `)

// checkComposer requires the php and the Composer file of the image to be
// there as regular files the job user cannot write, and to report exactly the
// versions the job names: the PHP and the Composer, and the plugin and runtime
// API versions of that Composer.
func (c *Config) checkComposer(spec worker.RuntimeSpec, job *worker.Job, timeout time.Duration) error {
	uid := c.Environment.SelfCheck.UID
	for _, p := range []string{worker.ComposerPHPPath, worker.ComposerPath} {
		if err := checkNotWritableByJobUser(p, uid); err != nil {
			return fmt.Errorf("the %s program %s: %w", spec.Label(), p, err)
		}
	}
	run := func(args ...string) (procResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		pr := runExe(ctx, c, job.Manager, worker.ComposerPHPPath, append([]string{filepath.Base(worker.ComposerPHPPath)}, args...), c.TmpDir, 0)
		if pr.err != nil || pr.timedOut || pr.exitCode != 0 || pr.truncated {
			return pr, fmt.Errorf("php did not report its environment (exit %d)", pr.exitCode)
		}
		return pr, nil
	}
	pr, err := run("-r", composerProbeScript, worker.ComposerPath)
	if err != nil {
		return err
	}
	probe, err := parseComposerProbe(pr.stdout)
	if err != nil {
		return err
	}
	if probe.php != job.Runtime.PHP {
		return fmt.Errorf("php reports %q, the job asks for %s", clipVersion(probe.php), job.Runtime.PHP)
	}
	if probe.composer != job.Runtime.Version {
		return fmt.Errorf("%s reports %q, the job asks for %s", spec.Label(), clipVersion(probe.composer), job.Runtime.Version)
	}
	if probe.pluginAPI != job.Runtime.ComposerPluginAPI {
		return fmt.Errorf("the plugin API of %s is %q, the job asks for %s", spec.Label(), clipVersion(probe.pluginAPI), job.Runtime.ComposerPluginAPI)
	}
	if probe.runtimeAPI != job.Runtime.ComposerRuntimeAPI {
		return fmt.Errorf("the runtime API of %s is %q, the job asks for %s", spec.Label(), clipVersion(probe.runtimeAPI), job.Runtime.ComposerRuntimeAPI)
	}
	// What the command itself reports.
	pr, err = run(worker.ComposerPath, "--version", "--no-ansi")
	if err != nil {
		return fmt.Errorf("composer --version: %w", err)
	}
	m := composerVersionLineRE.FindAllStringSubmatch(pr.stdout, -1)
	if len(m) != 1 || m[0][1] != job.Runtime.Version {
		return fmt.Errorf("composer --version reports %q, the job asks for %s", clipVersion(strings.TrimSpace(pr.stdout)), job.Runtime.Version)
	}
	return nil
}

// checkNotWritableByJobUser requires path to be a regular file (not a link)
// that the job user, uid, cannot write: it does not own it, it is not writable
// by everyone and it is not writable by the group of the job user.
func checkNotWritableByJobUser(path string, uid uint32) error {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("is not there as a regular file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("owner cannot be read")
	}
	switch {
	case st.Uid == uid:
		return fmt.Errorf("is owned by the job user")
	case fi.Mode().Perm()&0o002 != 0:
		return fmt.Errorf("is writable by everyone")
	case fi.Mode().Perm()&0o020 != 0 && st.Gid == worker.GID:
		return fmt.Errorf("is writable by the group of the job user")
	}
	return nil
}
