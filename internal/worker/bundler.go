package worker

import (
	"fmt"
	"regexp"
	"strings"
)

// BundlerEntry is the executable of the Bundler gem, relative to the directory
// the gem is unpacked into.
const BundlerEntry = "exe/bundle"

// BundlerDir is where the program unpacks the Bundler gem of a job. The
// program starts Bundler by the files below it, with the ruby of the image
// (RuntimeSpec.Interpreter), and never through the gem command. It is a
// variable only so that tests of the program can point it at a directory they
// made.
var BundlerDir = ToolsRoot + "/bundler"

// rubyGemsDir is where the official ruby image keeps the gems of the Ruby
// itself, below which each series has a directory named by its ABI version.
const rubyGemsDir = "/usr/local/lib/ruby/gems"

// RubyDefaultGemDir returns the directory of the default gems of the official
// ruby image of the series ("3.4" is "/usr/local/lib/ruby/gems/3.4.0"). It is
// what Gem.default_dir reports there.
func RubyDefaultGemDir(series string) string { return rubyGemsDir + "/" + series + ".0" }

var (
	// gem names as RubyGems accepts them in a Gemfile.lock, without a leading
	// punctuation mark.
	gemNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// gem versions: a number and dot-separated segments of letters and digits
	// (1.2.3, 7.1.3.4, 2.0.0.rc1).
	gemVersionRe = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)
	// RubyGems versions of the official image: three numbers.
	rubyGemsVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	// the number of a directory of stand-in gemspecs, without leading zeros.
	stubNumberRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})$`)
)

// ValidGemName reports whether s is the name of a gem as a Bundler job takes
// it: ASCII letters, digits and "._-", starting with a letter or a digit, of at
// most 100 bytes.
func ValidGemName(s string) bool { return len(s) <= 100 && gemNameRe.MatchString(s) }

// ValidGemVersion reports whether s is the version of a gem as a Bundler job
// takes it: numbers and dot-separated segments of letters and digits, of at
// most 64 bytes.
func ValidGemVersion(s string) bool { return len(s) <= 64 && gemVersionRe.MatchString(s) }

// ValidRubyGemsVersion reports whether s is a version of RubyGems as the
// official ruby image has it: three numbers.
func ValidRubyGemsVersion(s string) bool { return len(s) <= 32 && rubyGemsVersionRe.MatchString(s) }

// bundlerRootRoles are the files of a Bundler job at its root, with the role
// each has.
var bundlerRootRoles = map[string]string{
	"Gemfile.lock": RoleLockfile,
	"Gemfile":      RoleGemfile,
	"Gemfile.pin":  RoleGemfilePin,
}

// BundlerInputRole returns the role a file of a Bundler job at the path has:
// the three files at the root, and a stand-in gemspec at
// kl-stubs/<n>/<name>.gemspec, where n is a decimal number without leading
// zeros and name a gem name. It is an error for any other path.
func BundlerInputRole(p string) (string, error) {
	if err := ValidEntry(p); err != nil {
		return "", err
	}
	if role, ok := bundlerRootRoles[p]; ok {
		return role, nil
	}
	elems := strings.Split(p, "/")
	if len(elems) == 3 && elems[0] == BundlerStubsDir && stubNumberRe.MatchString(elems[1]) {
		if name, ok := strings.CutSuffix(elems[2], ".gemspec"); ok && ValidGemName(name) {
			return RoleStubGemspec, nil
		}
	}
	return "", fmt.Errorf("%q is not a file a Bundler job carries", p)
}

// validateBundlerInputs checks the declared inputs of a Bundler job: the path
// and the role of each, the sizes and hashes and the totals, and that the
// Gemfile.lock, the Gemfile and the Gemfile.pin are each there once.
func (j *Job) validateBundlerInputs() error {
	if len(j.Inputs) > MaxBundlerInputs {
		return fmt.Errorf("%d inputs exceed %d", len(j.Inputs), MaxBundlerInputs)
	}
	var total int64
	seen := make(map[string]bool, len(j.Inputs))
	for _, in := range j.Inputs {
		role, err := BundlerInputRole(in.Path)
		if err != nil {
			return fmt.Errorf("input: %w", err)
		}
		if in.Role != role {
			return fmt.Errorf("input %q has the role %q, not %q", in.Path, in.Role, role)
		}
		if seen[in.Path] {
			return fmt.Errorf("duplicate input %q", in.Path)
		}
		seen[in.Path] = true
		if len(SrcDirName)+1+len(in.Path) > MaxInputPathBytes {
			return fmt.Errorf("input %q is too long for the archive of the input", in.Path)
		}
		if in.Size < 0 || in.Size > MaxInputFileBytes {
			return fmt.Errorf("input %q size %d is outside 0..%d", in.Path, in.Size, MaxInputFileBytes)
		}
		total += in.Size
		if !ValidSHA256(in.SHA256) {
			return fmt.Errorf("input %q has no valid sha256", in.Path)
		}
	}
	if total > MaxInputTotalBytes {
		return fmt.Errorf("inputs total %d bytes, over %d", total, MaxInputTotalBytes)
	}
	for _, name := range inputNames[ManagerBundler] {
		if !seen[name] {
			return fmt.Errorf("input %q is missing", name)
		}
	}
	return nil
}

// validateBundlerSteps requires the two steps of a Bundler job, in their
// order: the pin of the gems, then the lock without the pins.
func (j *Job) validateBundlerSteps() error {
	if len(j.Steps) != 2 || j.Steps[0].Op != OpBundlerPin || j.Steps[1].Op != OpBundlerRelock {
		return fmt.Errorf("a %s job has exactly the steps %s and %s, in that order", ManagerBundler, OpBundlerPin, OpBundlerRelock)
	}
	return nil
}

// validateBundlerPackage checks a gem of a bundler.pin step: its name, the
// version Gemfile.lock has (From) and the version it is pinned to (Version),
// which are different. It takes no lowest version.
func validateBundlerPackage(p Package) error {
	if !ValidGemName(p.Name) {
		return fmt.Errorf("invalid gem name %q", p.Name)
	}
	if p.AtLeast != "" {
		return fmt.Errorf("%s takes no lowest version", OpBundlerPin)
	}
	for _, v := range []struct{ what, val string }{{"current version", p.From}, {"version", p.Version}} {
		if !ValidGemVersion(v.val) {
			return fmt.Errorf("invalid %s %q for %q", v.what, v.val, p.Name)
		}
	}
	if p.From == p.Version {
		return fmt.Errorf("gem %q is already at %s", p.Name, p.Version)
	}
	return nil
}

// bundlerArgv returns the command line of a Bundler step: the ruby of the
// image, started by its absolute path, runs the bundle executable of the
// unpacked gem with that gem's lib first on the load path. Gem names are
// separate arguments.
func bundlerArgv(ruby string, s Step) []string {
	a := []string{ruby, "-I", BundlerDir + "/lib", BundlerDir + "/" + BundlerEntry, "lock"}
	if s.Op == OpBundlerPin {
		a = append(a, "--update")
		for _, p := range s.Packages {
			a = append(a, p.Name)
		}
		a = append(a, "--conservative")
	}
	return a
}
