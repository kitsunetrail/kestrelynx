// Package worker defines the job protocol between the main process and the
// program that runs inside a disposable work container. The main process
// writes /work/job.json (and the input files it names) before the container
// starts; the program in the container validates the job, runs a fixed list of
// package-manager operations and prints the result on its standard output.
// /work is read-only to it, and nothing is exchanged while the container runs. Both sides import this package, so the file names, the
// operation set and the validation rules cannot drift apart.
package worker

// ProtocolVersion is the version of the job and result formats. The program
// that runs in the container is shipped with the main process that starts it,
// built from the same source, and checks the version of every job and result.
const ProtocolVersion = 7

// Paths inside the work container. The program only reads /work.
const (
	WorkDir    = "/work"
	JobFile    = "/work/job.json"
	SrcDirName = "src"
	// ReplaceDirName is the directory of /work that holds the replacement
	// files (see Job.Replacements).
	ReplaceDirName = "replace"
	// ToolsDirName is the directory of /work that holds the package manager
	// archive, and ProgramPath is where the program itself is placed.
	ToolsDirName = "tools"
	ProgramPath  = "/work/bin/kestrelynx-worker"
	// ProgramInputPath is ProgramPath relative to /work, as an input file.
	ProgramInputPath = "bin/kestrelynx-worker"
	// ToolsRoot is the tmpfs the archive is unpacked into, and ToolsBinDir the
	// directory of it that holds the links the children find their programs
	// by: the interpreter and the package manager.
	ToolsRoot   = "/opt/kestrelynx-tools"
	ToolsBinDir = "/opt/kestrelynx-tools/bin"
	// HomeDir and TmpDir are the tmpfs mounts of the container.
	HomeDir = "/home/worker"
	TmpDir  = "/tmp"
	// ResultName, StepsDir and FinalDir are paths in the result tar.
	ResultName = "result.json"
	StepsDir   = "steps"
	FinalDir   = "final"
	// UID and GID the container runs as. /work is owned by root, so the job
	// can read it and cannot write it.
	UID = 10001
	GID = 10001
	// ReceiverUID is the user of the init container that unpacks the input in a
	// work Pod; the input and the tool archive belong to it, not to the job
	// user.
	ReceiverUID = 10002
	// TerminationDir is the directory, unreachable to both users, in which the
	// kubelet is told to keep the termination message files of a work Pod.
	TerminationDir = "/root/.kestrelynx-termination"
)

// Manager is the package manager a job is for.
type Manager string

const (
	ManagerNpm  Manager = "npm"
	ManagerPnpm Manager = "pnpm"
	ManagerUv   Manager = "uv"
	ManagerPip  Manager = "pip"
	ManagerGo   Manager = "go"
	// ManagerGradle updates the dependency locks of a Gradle project with the
	// gradle command of the image the job runs in.
	ManagerGradle Manager = "gradle"
	// ManagerCargo updates Cargo.lock with the cargo of the image the job runs
	// in.
	ManagerCargo Manager = "cargo"
	// ManagerBundler updates Gemfile.lock with the Bundler release of the
	// job's tool, run by the ruby of the image the job runs in. The Gemfile it
	// reads is one the main process wrote, never the project's.
	ManagerBundler Manager = "bundler"
	// ManagerComposer updates composer.lock with the Composer of the image the
	// job runs in. The composer.json it reads is one the main process wrote,
	// never the project's.
	ManagerComposer Manager = "composer"
	// ManagerApk runs apk of the official alpine image in simulation mode on
	// an apk database the main process wrote into an empty root: it prints what
	// a removal or an addition would do and changes nothing. It returns the
	// whole of what apk printed.
	ManagerApk Manager = "apk"
)

// Op is one fixed operation. The program turns it into a command line itself;
// a job never carries a command.
type Op string

const (
	OpNpmRelock  Op = "npm.relock"
	OpPnpmFrozen Op = "pnpm.frozen_check"
	OpPnpmRelock Op = "pnpm.relock"
	OpUvCheck    Op = "uv.check"
	OpUvUpgrade  Op = "uv.upgrade"
	// OpUvUpgradeChain is uv.upgrade for an update that also lets uv move the
	// packages that require a pinned one: a package is given an exact version, a
	// lowest version, or neither (uv then picks the newest it can).
	OpUvUpgradeChain Op = "uv.upgrade_chain"
	OpPipDryRun      Op = "pip.dry_run"
	// OpGoGet is one go get of every module of the step, each at an exact
	// version.
	OpGoGet Op = "go.get"
	// OpGradleUpdateLocks is one gradle run that rewrites gradle.lockfile for
	// the dependencies of the step, each named group:artifact. The versions
	// they move to come from the project's own declarations.
	OpGradleUpdateLocks Op = "gradle.update_locks"
	// OpCargoUpdate is one cargo update of a single crate to an exact version,
	// which rewrites Cargo.lock and nothing else.
	OpCargoUpdate Op = "cargo.update"
	// OpCargoUnlock is one cargo update of the crates of the step, each named
	// with the version it has, and no target version: Cargo resolves them
	// again within what Cargo.toml allows. It rewrites Cargo.lock and nothing
	// else.
	OpCargoUnlock Op = "cargo.unlock"
	// OpBundlerPin is one bundle lock --update of the gems of the step with
	// --conservative, run with the Gemfile that pins each of them to the
	// version of the step (RoleGemfilePin). It rewrites Gemfile.lock and
	// nothing else.
	OpBundlerPin Op = "bundler.pin"
	// OpBundlerRelock is one bundle lock, without --update, run with the
	// Gemfile without the pins (RoleGemfile), which puts the DEPENDENCIES of
	// Gemfile.lock back as they were. It rewrites Gemfile.lock and nothing
	// else.
	OpBundlerRelock Op = "bundler.relock"
	// OpComposerUpdate is one composer update of the packages of the step,
	// each at an exact version. It rewrites composer.lock and nothing else.
	OpComposerUpdate Op = "composer.update"
	// OpApkSimulateAdd is one apk add --simulate of the names of the step, on
	// the root made of the image's own installed and world files (RoleApkInstalled
	// and RoleApkWorld).
	OpApkSimulateAdd Op = "apk.simulate_add"
	// OpApkSimulateDel is one apk del --simulate of the names of the step, on
	// the root made of the image's installed file and the world file the main
	// process wrote (RoleApkInstalled and RoleApkWorldDel).
	OpApkSimulateDel Op = "apk.simulate_del"
)

// PipReportName is the file pip.dry_run writes its install report to, in the
// working tree.
const PipReportName = "pip-report.json"

// GradleReportName is the output of a gradle.update_locks step that holds what
// the gradle run printed: the dependencies task's report of every
// configuration, the dependency tree of each. It is not a file of the working
// tree; the program keeps the standard output, from its start and up to
// MaxGradleReportBytes, and returns it as one of the step's outputs.
const GradleReportName = "gradle-dependencies.txt"

// MaxGradleReportBytes bounds the report a gradle.update_locks step returns.
const MaxGradleReportBytes = 8 << 20

// StepReports are the outputs a step of op returns that the program makes
// from what the step printed, not files of the working tree.
func StepReports(op Op) []string {
	if op == OpGradleUpdateLocks {
		return []string{GradleReportName}
	}
	return nil
}

// Limits on the size of the job and of what it carries.
const (
	MaxJobBytes = 1 << 20
	MaxInputs   = 8
	// MaxCargoInputs is the most files a Cargo job carries: its manifests and
	// the empty files that stand for the build targets, at any relative path.
	// The other managers take MaxInputs.
	MaxCargoInputs = 512
	// MaxCargoPathElements is the most elements a path of a Cargo job's input
	// has.
	MaxCargoPathElements = 8
	// MaxBundlerInputs is the most files a Bundler job carries: Gemfile,
	// Gemfile.pin, Gemfile.lock and one stand-in gemspec for each gem of a
	// GIT or PATH section.
	MaxBundlerInputs = 128
	// MaxBundlerPin is the most gems one bundler.pin step names.
	MaxBundlerPin = 64
	// MaxComposerUpdate is the most packages one composer.update step names.
	MaxComposerUpdate = 64
	// MaxApkNames is the most package names one apk step names, and
	// MaxApkNameBytes the longest name.
	MaxApkNames     = 64
	MaxApkNameBytes = 128
	// MaxApkInstalledBytes and MaxApkWorldBytes bound the files of an apk job.
	MaxApkInstalledBytes = 8 << 20
	MaxApkWorldBytes     = 64 << 10
	// MaxApkStdoutBytes and MaxApkStderrBytes bound what an apk step returns of
	// what apk printed. The whole of it is returned, never a tail: a step that
	// printed more fails with ReasonOutputOverLimit.
	MaxApkStdoutBytes = 1 << 20
	MaxApkStderrBytes = 64 << 10
	// MaxInputPathBytes bounds a path in the archive of the input, which
	// starts with the directory of the inputs.
	MaxInputPathBytes  = 256
	MaxInputFileBytes  = 32 << 20
	MaxInputTotalBytes = 64 << 20
	MaxSteps           = 64
	MaxPackages        = 256
	// MaxCargoUnlock is the most crates one cargo.unlock step names.
	MaxCargoUnlock     = 64
	MaxTargetList      = 32
	MaxDeadlineSeconds = 3600
	// MaxOutputFileBytes bounds one file copied to the result.
	MaxOutputFileBytes = 32 << 20
	// MaxStreamTail is how much of each of a step's stdout and stderr the
	// result keeps (the end of the stream).
	MaxStreamTail = 8 << 10
	// MaxResultBytes is the largest result.json the program writes.
	MaxResultBytes = 4 << 20
	// MaxOutTotalBytes bounds the collected copies in steps/ and final/
	// together. They are held in memory until the result is printed.
	MaxOutTotalBytes = 64 << 20
	// ChildMaxFileBytes is the largest single file a child process may
	// write (RLIMIT_FSIZE). It is well above any file a job collects, so a
	// large cached download still fits, while one runaway write cannot fill
	// a disk.
	ChildMaxFileBytes = 256 << 20
)

// Tool formats.
const (
	FormatNpmTgz = "npm-tgz"
	FormatWheel  = "wheel"
	// FormatGem is a .gem file of rubygems.org: a tar that holds the gem's
	// files in data.tar.gz.
	FormatGem = "gem"
)

// Limits on the package manager archive the program unpacks.
const (
	MaxToolArchiveBytes  = 64 << 20
	MaxToolUnpackedBytes = 160 << 20
	MaxToolFiles         = 5000
)

// Tool is the package manager release a job runs. The main process fetched
// and checked the archive; it is placed at Path (relative to /work) and the
// program checks Size, SHA256 and SHA512 again before it unpacks it.
type Tool struct {
	// Name is the manager the tool is the release of.
	Name    Manager `json:"name"`
	Version string  `json:"version"`
	// Format is FormatNpmTgz, FormatWheel or FormatGem.
	Format string `json:"format"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	SHA512 string `json:"sha512"`
	// Entry is the executable inside the unpacked archive, relative to the
	// unpacked root (after the leading "package/" of an npm archive is
	// dropped). RunWithNode says it is a JavaScript file started by node.
	Entry       string `json:"entry"`
	RunWithNode bool   `json:"run_with_node,omitempty"`
}

// Runtime is the runtime a job runs in: an id of the runtime table and the
// exact versions of the language and, for Python, of its pip. The program
// checks them against the executables it finds before it runs a step.
type Runtime struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Pip     string `json:"pip,omitempty"`
	// RubyGems is the version of the RubyGems of a Ruby image, and
	// GemrcSHA256 the SHA-256 of the image's system-wide gemrc, or "" when
	// the image has none (Ruby only).
	RubyGems    string `json:"rubygems,omitempty"`
	GemrcSHA256 string `json:"gemrc_sha256,omitempty"`
	// PHP is the version of the PHP of a Composer image, ComposerPluginAPI the
	// plugin API version of its Composer (the one it writes as
	// plugin-api-version in a lock, not the version of Composer) and
	// ComposerRuntimeAPI its runtime API version (Composer only). Version is
	// the version of Composer.
	PHP                string `json:"php,omitempty"`
	ComposerPluginAPI  string `json:"composer_plugin_api,omitempty"`
	ComposerRuntimeAPI string `json:"composer_runtime_api,omitempty"`
}

// Job is /work/job.json.
type Job struct {
	Protocol int     `json:"protocol"`
	Manager  Manager `json:"manager"`
	Runtime  Runtime `json:"runtime"`
	// Tool is the package manager release; pip and go have none, because they
	// are the ones of the Python and Go images.
	Tool *Tool `json:"tool,omitempty"`
	// Inputs are the files under /work/src, by name, with the size and
	// SHA-256 the main process computed. No other file may be present.
	Inputs []Input `json:"inputs"`
	// Replacements are files under /work/replace that take the place of the
	// working tree's file of the same name just before the first step that
	// is not a scratch step runs: the steps before it (the checks of the
	// original input) see the inputs, the ones from it on see the
	// replacements. Only the lockfile of npm or pnpm can be replaced.
	Replacements []Input `json:"replacements,omitempty"`
	Steps        []Step  `json:"steps"`
	// Outputs names the files copied after each step and into final/. Only
	// names the manager may produce are accepted; for Cargo, any of the
	// declared inputs.
	Outputs []string `json:"outputs"`
	// DeadlineSeconds is the limit for the whole job and StepTimeoutSeconds
	// for one step (0 means the whole-job limit only).
	DeadlineSeconds    int `json:"deadline_seconds"`
	StepTimeoutSeconds int `json:"step_timeout_seconds,omitempty"`
}

// Roles of the input files of a Cargo or Composer job. A Bundler job's
// Gemfile.lock has RoleLockfile too.
const (
	// RoleLockfile is the lockfile at the root, the one file a step changes:
	// Cargo.lock, Gemfile.lock or composer.lock.
	RoleLockfile = "lockfile"
	// RoleManifest is a Cargo.toml, at the root or of a workspace member, or the
	// composer.json of a Composer job.
	RoleManifest = "manifest"
	// RoleEmpty is a file of no content that stands for a build target (a
	// manifest without one is not read).
	RoleEmpty = "empty"
)

// Roles of the input files of an apk job. The job carries installed, and the
// world files its steps need: world for apk.simulate_add and world_del for
// apk.simulate_del.
const (
	// RoleApkInstalled is the installed file of the image's apk database
	// (lib/apk/db/installed), as the image has it.
	RoleApkInstalled = "installed"
	// RoleApkWorld is the world file of the image (etc/apk/world), as the
	// image has it.
	RoleApkWorld = "world"
	// RoleApkWorldDel is the world file the removal is simulated on: the one of
	// the image with the names to keep added, written by the main process.
	RoleApkWorldDel = "world_del"
)

// Roles of the input files of a Bundler job. Gemfile.lock at the root has
// RoleLockfile.
const (
	// RoleGemfile is the Gemfile at the root, which bundler.relock reads.
	RoleGemfile = "gemfile"
	// RoleGemfilePin is Gemfile.pin at the root, the Gemfile with the pins,
	// which bundler.pin reads.
	RoleGemfilePin = "gemfile_pin"
	// RoleStubGemspec is the gemspec of a stand-in gem, at
	// kl-stubs/<n>/<name>.gemspec: a gem of no files that declares the
	// dependencies a gem of a GIT or PATH section has in Gemfile.lock.
	RoleStubGemspec = "stub_gemspec"
)

// BundlerStubsDir is the directory of a Bundler job that holds the stand-in
// gems, one directory for each GIT or PATH section.
const BundlerStubsDir = "kl-stubs"

// EmptySHA256 is the SHA-256 of a file of no content.
const EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// Input is one declared input file.
type Input struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// Role says what the file is to a Cargo, Bundler or Composer job (the Role
	// constants) and is empty for the other managers.
	Role string `json:"role,omitempty"`
}

// Step is one operation. Scratch steps run in a copy of the current working
// tree and leave it unchanged; other steps change the working tree that the
// next step and final/ see.
type Step struct {
	ID      string `json:"id"`
	Op      Op     `json:"op"`
	Scratch bool   `json:"scratch,omitempty"`
	// Packages are the update targets of uv.upgrade and uv.upgrade_chain, each
	// a name and a version (uv.upgrade_chain: a version, a lowest version or
	// neither), the modules of go.get, each a module path and a version, and
	// the one crate of cargo.update, with the version it has and the one it
	// moves to, and the crates of cargo.unlock, each with the version it has,
	// and the gems of bundler.pin, each with the version it has (From) and the
	// one it is pinned to (Version), and the packages of composer.update, each
	// with the exact version it moves to (From and AtLeast stay empty).
	Packages []Package `json:"packages,omitempty"`
	// RequireHashes and Target are for pip.dry_run.
	RequireHashes bool    `json:"require_hashes,omitempty"`
	Target        *Target `json:"target,omitempty"`
}

// Package is a package name and, for the operations that pin one, a version.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// AtLeast is a lowest version, for uv.upgrade_chain: the package may be
	// moved to any version from it up.
	AtLeast string `json:"at_least,omitempty"`
	// From is the version of the crate Cargo.lock has now, for cargo.update
	// and cargo.unlock, which name the crate as name@from because the
	// lockfile may hold more than one version of it.
	From string `json:"from,omitempty"`
}

// Target is the environment pip resolves for.
type Target struct {
	PythonVersion  string   `json:"python_version,omitempty"`
	Platforms      []string `json:"platforms,omitempty"`
	Implementation string   `json:"implementation,omitempty"`
	ABIs           []string `json:"abis,omitempty"`
}

// Status is the overall outcome in result.json.
type Status string

const (
	StatusCompleted     Status = "completed"
	StatusInputRejected Status = "input_rejected"
	// StatusEnvironmentRejected: the container is not one the program runs
	// in (it is writable where it may not be, or the runtime is not the one
	// the job names).
	StatusEnvironmentRejected Status = "environment_rejected"
	StatusStepFailed          Status = "step_failed"
	StatusTimedOut            Status = "timed_out"
)

// Reason codes a step can carry besides its exit code.
const (
	// ReasonUnexpectedFiles: the step left entries in the working tree other
	// than the job's input and output files.
	ReasonUnexpectedFiles = "unexpected_files"
	// ReasonInputModified: the step changed an input file that is not one of
	// the job's outputs (a settings file the manager only reads).
	ReasonInputModified = "input_modified"
	// ReasonReleaseAgeViolation: the manager refused a package version
	// because it was published too recently (a string match on its error).
	ReasonReleaseAgeViolation = "release_age_violation"
	// ReasonOutputOverLimit: an apk step printed more to its standard output or
	// error than MaxApkStdoutBytes or MaxApkStderrBytes, and nothing of it is
	// returned.
	ReasonOutputOverLimit = "output_over_limit"
)

// Limits on the list of unexpected paths a step reports.
const (
	MaxUnexpectedPaths   = 32
	MaxUnexpectedPathLen = 128
)

// Result is result.json in the result tar. The main process treats it, like every
// other file in the result, as untrusted output.
type Result struct {
	Protocol   int          `json:"protocol"`
	Status     Status       `json:"status"`
	Manager    Manager      `json:"manager,omitempty"`
	Error      string       `json:"error,omitempty"`
	DurationMS int64        `json:"duration_ms"`
	Steps      []StepResult `json:"steps"`
	// Final lists the files in final/.
	Final []OutputFile `json:"final,omitempty"`
	// ToolVersion is the first line of what the tool of the image printed for
	// --version, for a manager that runs a tool of the image whose version the
	// job does not pin (apk).
	ToolVersion string `json:"tool_version,omitempty"`
}

// StepResult records one step that was started.
type StepResult struct {
	ID         string   `json:"id"`
	Op         Op       `json:"op"`
	Scratch    bool     `json:"scratch,omitempty"`
	Argv       []string `json:"argv"`
	ExitCode   int      `json:"exit_code"`
	DurationMS int64    `json:"duration_ms"`
	TimedOut   bool     `json:"timed_out,omitempty"`
	Error      string   `json:"error,omitempty"`
	Stdout     string   `json:"stdout,omitempty"`
	Stderr     string   `json:"stderr,omitempty"`
	// OutputTruncated is set when stdout or stderr was longer than the tail kept.
	OutputTruncated bool `json:"output_truncated,omitempty"`
	// Reason is a machine-readable cause (the Reason constants), set when the
	// step failed for one of them.
	Reason string `json:"reason,omitempty"`
	// UnexpectedPaths lists, for ReasonUnexpectedFiles, up to
	// MaxUnexpectedPaths of the entries found; UnexpectedCount is how many
	// there were in all.
	UnexpectedPaths []string     `json:"unexpected_paths,omitempty"`
	UnexpectedCount int          `json:"unexpected_count,omitempty"`
	Outputs         []OutputFile `json:"outputs,omitempty"`
}

// OutputFile is a file written under the result, by its name relative to the
// step or final directory.
type OutputFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}
