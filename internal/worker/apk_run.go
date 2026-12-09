//go:build !kestrelynx_worker

package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/workexec"
)

// ApkFiles are the files of the apk database of an image: Installed and World
// as the image has them, and WorldDel, the world file a removal is simulated
// on (World with the names to keep added). A file a job's steps do not read may
// be nil.
type ApkFiles struct {
	Installed []byte
	World     []byte
	WorldDel  []byte
}

// ApkStep is one simulation: the op and the package names it takes. The ID
// names the step in the result.
type ApkStep struct {
	ID    string
	Op    Op
	Names []string
}

// ApkRun is one apk job.
type ApkRun struct {
	// Runtime is the row of the table for the apk-tools series of the image
	// (ApkRuntime).
	Runtime RuntimeSpec
	Files   ApkFiles
	Steps   []ApkStep
	// Program is the work program, placed into the container.
	Program []byte
	// JobID names the container; Timeout bounds the job as a whole.
	JobID     string
	Timeout   time.Duration
	Resources workexec.Resources
}

// ApkWorkRunner runs a job in a work container (the executor of Docker).
type ApkWorkRunner interface {
	RunJob(ctx context.Context, spec workexec.JobSpec) (workexec.JobResult, error)
}

// ApkStepOutput is what one apk step returned. Stdout and Stderr are the whole
// of what apk printed, never a tail, and are nil when the step returned none
// (Truncated, or the step did not start).
type ApkStepOutput struct {
	ID       string
	Op       Op
	Argv     []string
	ExitCode int
	TimedOut bool
	// Error is set when apk could not be started for the step at all: what
	// the work program says went wrong. Nothing apk said is returned then.
	Error string
	// Truncated says apk printed more than MaxApkStdoutBytes to its standard
	// output or MaxApkStderrBytes to its standard error. Nothing of what it
	// printed is returned then.
	Truncated bool
	Stdout    []byte
	Stderr    []byte
}

// ApkResult is the decoded result of an apk job. Everything in it came from the
// container and is untrusted; its form has been checked against the job.
type ApkResult struct {
	Status Status
	Error  string
	// ToolVersion is the first line of what the apk of the image printed for
	// --version.
	ToolVersion string
	// Steps are the steps that were started, in order.
	Steps []ApkStepOutput
}

// Complete reports whether the job ran every step to its end: the job
// completed, and no step failed, timed out or was cut at the limit of its
// output.
func (r *ApkResult) Complete(steps int) bool {
	if r.Status != StatusCompleted || len(r.Steps) != steps {
		return false
	}
	for _, s := range r.Steps {
		if s.ExitCode != 0 || s.TimedOut || s.Truncated {
			return false
		}
	}
	return true
}

// NewApkJob builds the job of run: its inputs with their sizes, hashes and
// roles, and its steps. The deadline is the one of the whole job.
func NewApkJob(run ApkRun, deadlineSeconds int) (Job, map[string][]byte, error) {
	if run.Runtime.Kind != KindApk || !run.Runtime.HasImage() {
		return Job{}, nil, fmt.Errorf("the runtime %q is not an apk runtime with an image", run.Runtime.ID)
	}
	job := Job{
		Protocol: ProtocolVersion, Manager: ManagerApk, Runtime: run.Runtime.JobRuntime(),
		DeadlineSeconds: deadlineSeconds, StepTimeoutSeconds: deadlineSeconds,
	}
	files := map[string][]byte{}
	add := func(name string, content []byte, needed bool) error {
		if !needed {
			return nil
		}
		if content == nil {
			return fmt.Errorf("the job needs %s and has none", name)
		}
		role, _ := ApkInputRole(name)
		sum := sha256.Sum256(content)
		job.Inputs = append(job.Inputs, Input{Path: name, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:]), Role: role})
		files[name] = content
		return nil
	}
	var needAdd, needDel bool
	for _, s := range run.Steps {
		step := Step{ID: s.ID, Op: s.Op}
		for _, n := range s.Names {
			step.Packages = append(step.Packages, Package{Name: n})
		}
		job.Steps = append(job.Steps, step)
		needAdd = needAdd || s.Op == OpApkSimulateAdd
		needDel = needDel || s.Op == OpApkSimulateDel
	}
	for _, f := range []struct {
		name    string
		content []byte
		needed  bool
	}{
		{ApkInstalledName, run.Files.Installed, true},
		{ApkWorldName, run.Files.World, needAdd},
		{ApkWorldDelName, run.Files.WorldDel, needDel},
	} {
		if err := add(f.name, f.content, f.needed); err != nil {
			return Job{}, nil, err
		}
	}
	return job, files, nil
}

// RunApk runs the steps of run in a work container and returns what apk
// printed. An error of the executor (workexec.Unavailable, ErrJobTimeout,
// ErrImageUnavailable, ErrCleanup with a result, and the others) is returned
// as it came; a result that is not one the job could have produced is an error
// wrapping workexec.ErrResultInvalid. A result of a job whose step failed is
// returned without an error, with what the failed step printed.
func RunApk(ctx context.Context, work ApkWorkRunner, run ApkRun) (*ApkResult, error) {
	if len(run.Program) == 0 {
		return nil, errors.New("no work program to run")
	}
	deadline := int(run.Timeout / time.Second)
	if deadline > 30 {
		// The client needs time to collect the result before its own limit.
		deadline -= 30
	}
	job, files, err := NewApkJob(run, deadline)
	if err != nil {
		return nil, err
	}
	if err := job.Validate(); err != nil {
		return nil, fmt.Errorf("the apk job is not valid: %w", err)
	}
	if err := CheckJobRuntime(job); err != nil {
		return nil, fmt.Errorf("the apk job is not valid: %w", err)
	}
	jobJSON, err := json.Marshal(job)
	if err != nil {
		return nil, fmt.Errorf("encode the apk job: %w", err)
	}
	spec := workexec.JobSpec{
		JobID: run.JobID, Runtime: job.Runtime.ID, Timeout: run.Timeout, Resources: run.Resources,
		Inputs: []workexec.InputFile{
			{Path: "job.json", Content: jobJSON},
			{Path: ProgramInputPath, Content: run.Program, Kind: workexec.KindProgram, Executable: true},
		},
	}
	for _, in := range job.Inputs {
		spec.Inputs = append(spec.Inputs, workexec.InputFile{Path: SrcDirName + "/" + in.Path, Content: files[in.Path]})
	}
	res, err := work.RunJob(ctx, spec)
	if err != nil && !(errors.Is(err, workexec.ErrCleanup) && res.Stdout != nil) {
		return nil, err
	}
	cleanup := err
	if res.ExitCode != 0 {
		return nil, errors.Join(fmt.Errorf("the job program exited with code %d", res.ExitCode), cleanup)
	}
	out, derr := DecodeApkResult(job, res.Stdout)
	if derr != nil {
		return nil, errors.Join(fmt.Errorf("%w: %v", workexec.ErrResultInvalid, derr), cleanup)
	}
	// The result is good; a failure to delete the container is reported next to
	// it, as the executor reports it.
	return out, cleanup
}

// DecodeApkResult reads the block a container of an apk job printed, which is
// untrusted: the result must describe the steps of the job, and the files must
// be exactly the ones its steps declare, with the sizes and hashes declared and
// within the limits of the output.
func DecodeApkResult(job Job, stdout []byte) (*ApkResult, error) {
	files, err := DecodeResult(stdout, DefaultResultLimits())
	if err != nil {
		return nil, err
	}
	raw, ok := files[ResultName]
	if !ok {
		return nil, errors.New("the result has no result.json")
	}
	var r Result
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("decode result.json: %w", err)
	}
	if r.Protocol != ProtocolVersion {
		return nil, fmt.Errorf("the result has protocol %d, not %d", r.Protocol, ProtocolVersion)
	}
	if len(r.Steps) > len(job.Steps) {
		return nil, fmt.Errorf("the result has %d steps, the job %d", len(r.Steps), len(job.Steps))
	}
	if r.Status == StatusCompleted && len(r.Steps) != len(job.Steps) {
		return nil, errors.New("the job completed but not every step ran")
	}
	if len(r.Final) != 0 {
		return nil, errors.New("an apk job returns no final file")
	}
	if len(r.ToolVersion) > 200 {
		return nil, errors.New("the tool version is too long")
	}
	out := &ApkResult{Status: r.Status, Error: r.Error, ToolVersion: r.ToolVersion}
	wanted := map[string]bool{ResultName: true}
	for i, sr := range r.Steps {
		js := job.Steps[i]
		if sr.ID != js.ID || sr.Op != js.Op {
			return nil, fmt.Errorf("step %d of the result is %q (%s), the job's is %q (%s)", i, sr.ID, sr.Op, js.ID, js.Op)
		}
		wantArgv, err := Argv(job, js)
		if err != nil {
			return nil, fmt.Errorf("step %q: %w", js.ID, err)
		}
		if !slices.Equal(sr.Argv, wantArgv) {
			return nil, fmt.Errorf("step %q ran another command line than the job's", sr.ID)
		}
		so := ApkStepOutput{ID: sr.ID, Op: sr.Op, Argv: sr.Argv, ExitCode: sr.ExitCode, TimedOut: sr.TimedOut, Truncated: sr.OutputTruncated, Error: sr.Error}
		dir := StepsDir + "/" + sr.ID + "/"
		switch {
		case len(sr.Outputs) == 0:
			// A step that returned no output: it was cut at the limit, or it
			// did not start.
			if !sr.OutputTruncated && sr.Error == "" && !sr.TimedOut {
				return nil, fmt.Errorf("step %q returned no output", sr.ID)
			}
		default:
			if len(sr.Outputs) != 2 || sr.Outputs[0].Path != ApkStdoutName || sr.Outputs[1].Path != ApkStderrName || sr.OutputTruncated {
				return nil, fmt.Errorf("step %q does not list its two outputs", sr.ID)
			}
			for k, limit := range []int{MaxApkStdoutBytes, MaxApkStderrBytes} {
				of := sr.Outputs[k]
				content, ok := files[dir+of.Path]
				if !ok {
					return nil, fmt.Errorf("the output %s of step %q is missing", of.Path, sr.ID)
				}
				sum := sha256.Sum256(content)
				if int64(len(content)) != of.Size || hex.EncodeToString(sum[:]) != of.SHA256 {
					return nil, fmt.Errorf("the output %s of step %q does not match its record", of.Path, sr.ID)
				}
				if len(content) > limit {
					return nil, fmt.Errorf("the output %s of step %q is over %d bytes", of.Path, sr.ID, limit)
				}
				wanted[dir+of.Path] = true
				if k == 0 {
					so.Stdout = content
				} else {
					so.Stderr = content
				}
			}
		}
		out.Steps = append(out.Steps, so)
	}
	for name := range files {
		if !wanted[name] {
			return nil, fmt.Errorf("the result holds %s, which no step declared", name)
		}
	}
	return out, nil
}

// ApkJobTimeout bounds one apk job: two runs of apk over two small files.
const ApkJobTimeout = 3 * time.Minute

// ApkResources are the limits of the container of an apk job.
func ApkResources() workexec.Resources {
	return workexec.Resources{
		MemoryBytes: 256 << 20, NanoCPUs: 1_000_000_000, PidsLimit: 64, NofileLimit: 1024,
		ShmSizeBytes: 16 << 20, TmpSizeBytes: 128 << 20, HomeSizeBytes: 16 << 20, ToolsSizeBytes: 16 << 20,
	}
}
