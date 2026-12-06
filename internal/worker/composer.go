package worker

import (
	"fmt"
	"regexp"
)

// The files of a Composer job.
const (
	// ComposerManifestName is the composer.json the main process wrote for the
	// job, and ComposerLockName the composer.lock the one step rewrites.
	ComposerManifestName = "composer.json"
	ComposerLockName     = "composer.lock"
)

// The programs of the official composer image. The program starts PHP, which
// runs the Composer file directly: the entrypoint script of the image is not
// used. They are variables only so that tests of the program can point them at
// programs they made, like BundlerDir.
var (
	ComposerPHPPath = "/usr/local/bin/php"
	ComposerPath    = "/usr/bin/composer"
)

var (
	// package names as Packagist accepts them: vendor/name, in lower case, with
	// single separators ("_", ".", "-") and "--" allowed in the name.
	composerNameRe = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	// package versions: numbers separated by dots, up to four, with an optional
	// leading v (1.2.3, v1.27.0, 2.0.0.1).
	composerVersionRe = regexp.MustCompile(`^[vV]?[0-9]+(\.[0-9]+){0,3}$`)
	// Composer plugin and runtime API versions: three numbers.
	composerAPIVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// maxComposerNumberDigits is the most digits a number of a version has.
const maxComposerNumberDigits = 18

// ValidComposerName reports whether s is the name of a Packagist package as a
// Composer job takes it: lower case vendor/name of at most 200 bytes.
func ValidComposerName(s string) bool { return len(s) <= 200 && composerNameRe.MatchString(s) }

// ValidComposerVersion reports whether s is the exact version of a package as a
// Composer job takes it: one to four numbers separated by dots, each of at most
// 18 digits, with an optional leading v, of at most 64 bytes.
func ValidComposerVersion(s string) bool {
	if len(s) > 64 || !composerVersionRe.MatchString(s) {
		return false
	}
	digits := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] >= '0' && s[i] <= '9' {
			digits++
			continue
		}
		if digits > maxComposerNumberDigits {
			return false
		}
		digits = 0
	}
	return true
}

// ValidComposerAPIVersion reports whether s is a plugin API or runtime API
// version of Composer: three numbers.
func ValidComposerAPIVersion(s string) bool {
	return len(s) <= 32 && composerAPIVersionRe.MatchString(s)
}

// ValidPHPVersion reports whether s is the version of the PHP of a Composer
// image: three numbers.
func ValidPHPVersion(s string) bool { return len(s) <= 32 && composerAPIVersionRe.MatchString(s) }

// ComposerInputRole returns the role a file of a Composer job at the path has:
// composer.json is RoleManifest and composer.lock is RoleLockfile. It is an
// error for any other path.
func ComposerInputRole(p string) (string, error) {
	switch p {
	case ComposerManifestName:
		return RoleManifest, nil
	case ComposerLockName:
		return RoleLockfile, nil
	}
	return "", fmt.Errorf("%q is not a file a Composer job carries", p)
}

// validateComposerInputs checks the declared inputs of a Composer job: exactly
// composer.json and composer.lock, each once, with their roles, sizes and
// hashes.
func (j *Job) validateComposerInputs() error {
	if len(j.Inputs) > len(inputNames[ManagerComposer]) {
		return fmt.Errorf("%d inputs exceed the %d of a %s job", len(j.Inputs), len(inputNames[ManagerComposer]), ManagerComposer)
	}
	var total int64
	seen := make(map[string]bool, len(j.Inputs))
	for _, in := range j.Inputs {
		role, err := ComposerInputRole(in.Path)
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
	for _, name := range inputNames[ManagerComposer] {
		if !seen[name] {
			return fmt.Errorf("input %q is missing", name)
		}
	}
	return nil
}

// validateComposerSteps requires the one step of a Composer job: a
// composer.update.
func (j *Job) validateComposerSteps() error {
	if len(j.Steps) != 1 || j.Steps[0].Op != OpComposerUpdate {
		return fmt.Errorf("a %s job has exactly one step, %s", ManagerComposer, OpComposerUpdate)
	}
	return nil
}

// validateComposerOutputs requires a Composer job to return both of its
// inputs, which Job.Validate has already checked are declared inputs and not
// repeated.
func (j *Job) validateComposerOutputs() error {
	if len(j.Outputs) != len(inputNames[ManagerComposer]) {
		return fmt.Errorf("a %s job returns exactly %s and %s", ManagerComposer, ComposerLockName, ComposerManifestName)
	}
	return nil
}

// validateComposerPackage checks a package of a composer.update step: its name
// and the exact version it moves to. It takes no current version and no lowest
// version.
func validateComposerPackage(p Package) error {
	if !ValidComposerName(p.Name) {
		return fmt.Errorf("invalid package name %q", p.Name)
	}
	if !ValidComposerVersion(p.Version) {
		return fmt.Errorf("invalid version %q for %q", p.Version, p.Name)
	}
	if p.From != "" {
		return fmt.Errorf("%s takes no current version", OpComposerUpdate)
	}
	if p.AtLeast != "" {
		return fmt.Errorf("%s takes no lowest version", OpComposerUpdate)
	}
	return nil
}

// composerArgv returns the command line of a composer.update step: the PHP of
// the image runs the Composer file by its absolute path, with the packages
// named name:version, one argument each. The step names at least one package: a
// composer update without names updates everything.
func composerArgv(s Step) ([]string, error) {
	if len(s.Packages) == 0 {
		return nil, fmt.Errorf("%s needs packages", OpComposerUpdate)
	}
	a := []string{ComposerPHPPath, ComposerPath, "update"}
	for _, p := range s.Packages {
		a = append(a, p.Name+":"+p.Version)
	}
	return append(a,
		"--with-dependencies", "--minimal-changes", "--no-install", "--no-scripts", "--no-plugins",
		"--no-interaction", "--no-audit", "--no-progress", "--ignore-platform-req=ext-*"), nil
}
