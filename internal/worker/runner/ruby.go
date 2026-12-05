//go:build unix

package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// rubyProbeScript is what the program has the image's ruby print to check the
// runtime: the versions of Ruby and RubyGems, the directories RubyGems reads
// gems from, where its system-wide gemrc is, and every RubyGems plugin it
// would load, from the gems of each of those directories and from the plugin
// directory of each. Nothing of the job or the project reaches it.
const rubyProbeScript = `require "etc"
puts "ruby=#{RUBY_VERSION}"
puts "rubygems=#{Gem::VERSION}"
puts "gem_home=#{Gem.dir}"
puts "default_dir=#{Gem.default_dir}"
Gem.path.each { |d| puts "gem_path=#{d}" }
puts "sysconfdir=#{Etc.sysconfdir}"
Gem.find_files("rubygems_plugin", true).each { |f| puts "plugin=#{f}" }
Gem.path.each { |d| Dir.glob(File.join(Gem.plugindir(d), "*")).sort.each { |f| puts "plugin=#{f}" } }
`

// RubyProbeScript returns the script the program has the image's ruby run to
// check its runtime, for tests that run it against a real image.
func RubyProbeScript() string { return rubyProbeScript }

// bundlerVersionScript is what the program has the image's ruby print to check
// the Bundler it unpacked, with that gem's lib directory first on the load
// path: the version Bundler reports and the file it loaded that version from.
const bundlerVersionScript = `require "bundler"
puts "version=#{Bundler::VERSION}"
$LOADED_FEATURES.grep(%r{/bundler/version\.rb\z}).each { |f| puts "loaded=#{f}" }
`

// rubyProbe is what rubyProbeScript printed.
type rubyProbe struct {
	ruby, rubygems, gemHome, defaultDir, sysconfDir string
	gemPath, plugins                                []string
}

// parseRubyProbe reads the output of rubyProbeScript. Every line is one of the
// known keys with a value, and each key that is single is there once.
func parseRubyProbe(out string) (rubyProbe, error) {
	var p rubyProbe
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok || val == "" {
			return p, fmt.Errorf("the check of ruby printed %q", clipVersion(line))
		}
		var dst *string
		switch key {
		case "ruby":
			dst = &p.ruby
		case "rubygems":
			dst = &p.rubygems
		case "gem_home":
			dst = &p.gemHome
		case "default_dir":
			dst = &p.defaultDir
		case "sysconfdir":
			dst = &p.sysconfDir
		case "gem_path":
			p.gemPath = append(p.gemPath, val)
			continue
		case "plugin":
			p.plugins = append(p.plugins, val)
			continue
		default:
			return p, fmt.Errorf("the check of ruby printed %q", clipVersion(line))
		}
		if seen[key] {
			return p, fmt.Errorf("the check of ruby printed %s twice", key)
		}
		seen[key] = true
		*dst = val
	}
	for _, key := range []string{"ruby", "rubygems", "gem_home", "default_dir", "sysconfdir"} {
		if !seen[key] {
			return p, fmt.Errorf("the check of ruby did not print %s", key)
		}
	}
	return p, nil
}

// checkRuby requires the ruby of the image to be the one the job names: the
// versions of Ruby and RubyGems, the gem directories RubyGems reads (the empty
// one of the job and the default gems of the image's Ruby, no others), the
// system-wide gemrc the row records or none, and no RubyGems plugin outside the
// image's default gem directory (its gems/ and plugins/ hold the image's own,
// on a read-only root). Bundler is started through the ruby executable, which
// does not load plugins; the check keeps a plugin that was added to the job's
// gem directory, or to any other directory RubyGems reads, from being there at
// all.
func (c *Config) checkRuby(spec worker.RuntimeSpec, job *worker.Job, interp string, timeout time.Duration) error {
	if st, err := os.Stat(interp); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("the %s executable %s is not there", spec.Label(), interp)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pr := runExe(ctx, c, job.Manager, interp, []string{filepath.Base(interp), "-e", rubyProbeScript}, c.TmpDir, 0)
	if pr.err != nil || pr.timedOut || pr.exitCode != 0 || pr.truncated {
		return fmt.Errorf("ruby did not report its environment (exit %d)", pr.exitCode)
	}
	probe, err := parseRubyProbe(pr.stdout)
	if err != nil {
		return err
	}
	if err := c.checkRubyProbe(spec, job, probe); err != nil {
		return err
	}
	// The directory of the default gems is not only a name RubyGems reports.
	stat := c.Environment.Stat
	if stat == nil {
		stat = os.Stat
	}
	if st, err := stat(probe.defaultDir); err != nil || !st.IsDir() {
		return fmt.Errorf("the default gems of %s are not in %s", spec.Label(), probe.defaultDir)
	}
	return nil
}

// checkRubyProbe compares what ruby reported with the job.
func (c *Config) checkRubyProbe(spec worker.RuntimeSpec, job *worker.Job, p rubyProbe) error {
	if p.ruby != job.Runtime.Version {
		return fmt.Errorf("%s reports %q, the job asks for %s", spec.Label(), clipVersion(p.ruby), job.Runtime.Version)
	}
	if p.rubygems != job.Runtime.RubyGems {
		return fmt.Errorf("RubyGems reports %q, the job asks for %s", clipVersion(p.rubygems), job.Runtime.RubyGems)
	}
	defaultDir := worker.RubyDefaultGemDir(spec.Series)
	if p.defaultDir != defaultDir || p.defaultDir != c.rubyGemDir {
		return fmt.Errorf("the default gems of %s are in %q, not in %s", spec.Label(), clipVersion(p.defaultDir), defaultDir)
	}
	gemHome := c.rubyDir(rubyGemHomeName)
	if p.gemHome != gemHome || len(p.gemPath) != 2 || p.gemPath[0] != gemHome || p.gemPath[1] != defaultDir {
		return fmt.Errorf("RubyGems reads gems from %q (home %q), not from %s and %s", p.gemPath, p.gemHome, gemHome, defaultDir)
	}
	if err := checkGemrc(p.sysconfDir, job.Runtime.GemrcSHA256); err != nil {
		return err
	}
	for _, plugin := range p.plugins {
		// Everything below the default gem directory is the image's own, on a
		// read-only root; a plugin anywhere else is one the job could write
		// or the image does not own.
		if !strings.HasPrefix(plugin, defaultDir+"/") {
			return fmt.Errorf("RubyGems would load the plugin %s", clipVersion(plugin))
		}
	}
	return nil
}

// checkGemrc requires the system-wide gemrc of RubyGems (gemrc in its
// sysconfdir) to be the file of the hash the row records, or to be absent when
// the row records none.
func checkGemrc(sysconfdir, want string) error {
	if !filepath.IsAbs(sysconfdir) || filepath.Clean(sysconfdir) != sysconfdir {
		return fmt.Errorf("RubyGems has its system settings in %q", clipVersion(sysconfdir))
	}
	name := filepath.Join(sysconfdir, "gemrc")
	if want == "" {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("RubyGems would read %s, which the runtime does not have", name)
		}
		return nil
	}
	_, sum, err := hashFile(name, worker.MaxInputFileBytes)
	if err != nil {
		return fmt.Errorf("RubyGems system settings %s: %w", name, err)
	}
	if sum != want {
		return fmt.Errorf("%s is not the file of the runtime", name)
	}
	return nil
}

// checkBundler requires the Bundler unpacked into root to report exactly the
// version of the job's tool and to have loaded that version from the lib
// directory of the unpacked gem, not from the Bundler the image carries.
func (c *Config) checkBundler(job *worker.Job, root string, timeout time.Duration) error {
	spec, _ := worker.RuntimeFromID(job.Runtime.ID)
	interp := c.Environment.interpreter(spec)
	lib := filepath.Join(root, "lib")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pr := runExe(ctx, c, job.Manager, interp, []string{filepath.Base(interp), "-I", lib, "-e", bundlerVersionScript}, c.TmpDir, 0)
	if pr.err != nil || pr.timedOut || pr.exitCode != 0 || pr.truncated {
		return fmt.Errorf("tool %s did not report its version (exit %d)", job.Tool.Name, pr.exitCode)
	}
	return checkBundlerReport(pr.stdout, job.Tool.Version, lib)
}

// checkBundlerReport checks the output of bundlerVersionScript: the version is
// the one asked for, and it was loaded from a file below lib.
func checkBundlerReport(out, version, lib string) error {
	var versions, loaded []string
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		switch key, val, _ := strings.Cut(line, "="); key {
		case "version":
			versions = append(versions, val)
		case "loaded":
			loaded = append(loaded, val)
		default:
			return fmt.Errorf("the check of Bundler printed %q", clipVersion(line))
		}
	}
	if len(versions) != 1 || len(loaded) != 1 {
		return fmt.Errorf("the check of Bundler printed %d versions and %d files", len(versions), len(loaded))
	}
	if versions[0] != version {
		return fmt.Errorf("tool bundler reports %q, the job asks for %s", clipVersion(versions[0]), version)
	}
	if !underDir(loaded[0], lib) {
		return fmt.Errorf("bundler was loaded from %q, not from the unpacked gem", clipVersion(loaded[0]))
	}
	return nil
}

// underDir reports whether name is a path below dir, either as written or
// with the links in dir resolved.
func underDir(name, dir string) bool {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return false
	}
	dirs := []string{filepath.Clean(dir)}
	if real, err := filepath.EvalSymlinks(dir); err == nil && real != dirs[0] {
		dirs = append(dirs, real)
	}
	for _, d := range dirs {
		if strings.HasPrefix(name, d+"/") {
			return true
		}
	}
	return false
}
