package worker

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// The files and the program of an apk job. The job names the installed and
// world files of an image's apk database as inputs; the program puts them into
// empty roots of its own and asks the apk of the official alpine image what an
// addition or a removal would do, in simulation mode.
const (
	ApkInstalledName = "installed"
	ApkWorldName     = "world"
	ApkWorldDelName  = "world_del"

	// ApkStdoutName and ApkStderrName are the files of the directory of a step
	// that hold the whole of what apk printed to its standard output and its
	// standard error.
	ApkStdoutName = "apk-stdout.txt"
	ApkStderrName = "apk-stderr.txt"

	// ApkRootDirName is the directory of the temporary directory that holds the
	// two roots, and ApkRootAddName and ApkRootDelName their names in it.
	ApkRootDirName = "kestrelynx-apk"
	ApkRootAddName = "add"
	ApkRootDelName = "del"
)

// ApkPath is the apk of the official alpine image, started by its absolute
// path and never through PATH. It is a variable only so that tests of the
// program can point it at a program they made.
var ApkPath = "/sbin/apk"

// apkNameRe is the form of a package name an apk step takes: letters, digits
// and "+._-" after a leading letter or digit.
var apkNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)

// ValidApkName reports whether s may be written into the command line of an
// apk step: at most MaxApkNameBytes bytes of letters, digits and "+._-" after a
// leading letter or digit, and no ".apk" anywhere, which older releases of apk
// take for the name of a package file.
func ValidApkName(s string) bool {
	return len(s) <= MaxApkNameBytes && apkNameRe.MatchString(s) && !strings.Contains(s, ".apk")
}

// ApkRoot is the root the step of op runs on, below the temporary directory
// tmp: the addition on the files of the image, the removal on the files with
// the names to keep added.
func ApkRoot(tmp string, op Op) string {
	name := ApkRootDelName
	if op == OpApkSimulateAdd {
		name = ApkRootAddName
	}
	return path.Join(tmp, ApkRootDirName, name)
}

// ApkInputRole returns the role a file of an apk job has. It is an error for
// any path that is not one of the three files.
func ApkInputRole(p string) (string, error) {
	switch p {
	case ApkInstalledName:
		return RoleApkInstalled, nil
	case ApkWorldName:
		return RoleApkWorld, nil
	case ApkWorldDelName:
		return RoleApkWorldDel, nil
	}
	return "", fmt.Errorf("%q is not a file an apk job carries", p)
}

// apkWorldFor is the name of the world file an apk op reads.
func apkWorldFor(op Op) string {
	if op == OpApkSimulateAdd {
		return ApkWorldName
	}
	return ApkWorldDelName
}

// validateApkInputs checks the declared inputs of an apk job: installed, and
// exactly the world files its steps need (world for an addition, world_del for
// a removal), each once with its role, size and hash.
func (j *Job) validateApkInputs() error {
	need := map[string]bool{ApkInstalledName: true}
	for _, s := range j.Steps {
		if s.Op == OpApkSimulateAdd || s.Op == OpApkSimulateDel {
			need[apkWorldFor(s.Op)] = true
		}
	}
	seen := make(map[string]bool, len(j.Inputs))
	for _, in := range j.Inputs {
		role, err := ApkInputRole(in.Path)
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
		if !need[in.Path] {
			return fmt.Errorf("input %q is not used by a step of the job", in.Path)
		}
		limit := int64(MaxApkWorldBytes)
		if in.Path == ApkInstalledName {
			limit = MaxApkInstalledBytes
		}
		if in.Size < 0 || in.Size > limit {
			return fmt.Errorf("input %q size %d is outside 0..%d", in.Path, in.Size, limit)
		}
		if !ValidSHA256(in.SHA256) {
			return fmt.Errorf("input %q has no valid sha256", in.Path)
		}
	}
	for name := range need {
		if !seen[name] {
			return fmt.Errorf("input %q is missing", name)
		}
	}
	return nil
}

// validateApkSteps requires an apk job to hold steps of the two apk ops only,
// and no output: the job returns what apk printed, never a file of a tree.
func (j *Job) validateApkSteps() error {
	for _, s := range j.Steps {
		if s.Op != OpApkSimulateAdd && s.Op != OpApkSimulateDel {
			return fmt.Errorf("a %s job holds only %s and %s steps", ManagerApk, OpApkSimulateAdd, OpApkSimulateDel)
		}
	}
	if len(j.Outputs) != 0 {
		return fmt.Errorf("a %s job returns no file", ManagerApk)
	}
	return nil
}

// validateApkStep checks the shape of an apk step: at least one name, at most
// MaxApkNames, and not a scratch step (it has no working tree to copy).
func validateApkStep(s Step) error {
	if len(s.Packages) == 0 {
		return fmt.Errorf("%s needs names", s.Op)
	}
	if len(s.Packages) > MaxApkNames {
		return fmt.Errorf("%s takes at most %d names, not %d", s.Op, MaxApkNames, len(s.Packages))
	}
	if s.Scratch {
		return fmt.Errorf("%s has no working tree and is not a scratch step", s.Op)
	}
	return nil
}

// validateApkPackage checks one name of an apk step: the name alone, no version.
func validateApkPackage(op Op, p Package) error {
	if !ValidApkName(p.Name) {
		return fmt.Errorf("invalid package name %q", p.Name)
	}
	if p.Version != "" || p.From != "" || p.AtLeast != "" {
		return fmt.Errorf("%s takes names without versions", op)
	}
	return nil
}

// ApkArgv returns the command line of an apk step run on root: the apk of the
// image by its absolute path, in simulation mode, with no network, and the
// names as separate arguments.
func ApkArgv(root string, s Step) ([]string, error) {
	var verb string
	switch s.Op {
	case OpApkSimulateAdd:
		verb = "add"
	case OpApkSimulateDel:
		verb = "del"
	default:
		return nil, fmt.Errorf("%s is not an apk op", s.Op)
	}
	if len(s.Packages) == 0 {
		return nil, fmt.Errorf("%s needs names", s.Op)
	}
	a := []string{ApkPath, "--root", root, "--no-network", "--simulate", verb}
	for _, p := range s.Packages {
		a = append(a, p.Name)
	}
	return a, nil
}

// ApkRuntime returns the row of the table in use for the apk-tools series
// major (2 or 3) that has an image. The main process picks the row by the
// first number of the version of the apk-tools of the image it reads.
func ApkRuntime(specs []RuntimeSpec, major int) (RuntimeSpec, bool) {
	for _, r := range specs {
		if r.Kind == KindApk && r.HasImage() && r.Series == fmt.Sprint(major) {
			return r.clone(), true
		}
	}
	return RuntimeSpec{}, false
}
