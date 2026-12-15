package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxWorkflowFileBytes = 255
	maxDispatchInputs    = 25
	maxInputNameBytes    = 100
	maxInputValueBytes   = 1024
)

// ValidWorkflowFile reports whether name is the file name of a workflow
// directly under .github/workflows: 1 to 255 bytes of letters, digits, ".",
// "_" and "-", not starting with "." or "-", ending in ".yml" or ".yaml".
func ValidWorkflowFile(name string) bool {
	if name == "" || len(name) > maxWorkflowFileBytes || name[0] == '.' || name[0] == '-' {
		return false
	}
	if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '.', b == '_', b == '-':
		default:
			return false
		}
	}
	return true
}

// validInputName reports whether s matches [A-Za-z_][A-Za-z0-9_-]* within
// the length limit.
func validInputName(s string) bool {
	if s == "" || len(s) > maxInputNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b == '_':
		case i > 0 && (b >= '0' && b <= '9' || b == '-'):
		default:
			return false
		}
	}
	return true
}

// hasControl reports whether s holds a control character.
func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// runPageURL is the address of the page of a workflow run. It is made from
// the repository the request named and the run's number, not taken from an
// answer: an answer is not trusted to hold an address worth showing.
func runPageURL(rp Repo, id int64) string {
	if id <= 0 {
		return ""
	}
	return "https://github.com/" + rp.Owner + "/" + rp.Name + "/actions/runs/" + strconv.FormatInt(id, 10)
}

func (c *Client) workflowURL(rp Repo, workflow, suffix string) string {
	return c.repoURL(rp, "/actions/workflows/"+url.PathEscape(workflow)+suffix)
}

// WorkflowDispatch is what GitHub answered to an accepted dispatch. RunID and
// URL are zero when the answer carried no run details.
type WorkflowDispatch struct {
	RunID int64
	URL   string // the page of the run on github.com
}

// DispatchWorkflow starts the workflow file (a name under .github/workflows)
// of repo (owner/name) on ref, a branch, with the given inputs. It sends one
// request and never retries.
//
// Any 2xx answer means GitHub accepted the dispatch and the error is nil; the
// result is zero unless the answer carried the run's details. A refusal is a
// *StatusError (a workflow without a workflow_dispatch trigger, an undeclared
// input or a missing ref answer 422 with GitHub's message), a missing
// workflow file is ErrNotFound. A 5xx or a transport failure after the
// request went out is ErrOutcomeUnknown.
func (w *Writer) DispatchWorkflow(ctx context.Context, repo, workflow, ref string, inputs map[string]string) (WorkflowDispatch, error) {
	rp, err := ParseRepo(repo)
	if err != nil {
		return WorkflowDispatch{}, err
	}
	if !ValidWorkflowFile(workflow) {
		return WorkflowDispatch{}, fmt.Errorf("%w: workflow file %q", ErrInvalidInput, workflow)
	}
	if !ValidBranch(ref) {
		return WorkflowDispatch{}, fmt.Errorf("%w: ref %q", ErrInvalidInput, ref)
	}
	if len(inputs) > maxDispatchInputs {
		return WorkflowDispatch{}, fmt.Errorf("%w: %d workflow inputs (at most %d)", ErrInvalidInput, len(inputs), maxDispatchInputs)
	}
	for k, v := range inputs {
		if !validInputName(k) {
			return WorkflowDispatch{}, fmt.Errorf("%w: workflow input name %q", ErrInvalidInput, k)
		}
		if len(v) > maxInputValueBytes || !utf8.ValidString(v) || hasControl(v) {
			return WorkflowDispatch{}, fmt.Errorf("%w: value of workflow input %q", ErrInvalidInput, k)
		}
	}
	payload := map[string]any{"ref": ref, "return_run_details": true}
	if len(inputs) > 0 {
		payload["inputs"] = inputs
	}
	r, bodyErr, err := w.sendRaw(ctx, http.MethodPost, w.c.workflowURL(rp, workflow, "/dispatches"), payload)
	if err != nil {
		return WorkflowDispatch{}, w.c.redact(err)
	}
	// The status was read, so the dispatch is accepted whatever the body
	// holds; a body that could not be read in full, or is not the expected
	// object, only means the details are missing.
	var d WorkflowDispatch
	if bodyErr != nil {
		return d, nil
	}
	var raw struct {
		RunID int64 `json:"workflow_run_id"`
	}
	if r.status != http.StatusOK || json.Unmarshal(r.body, &raw) != nil {
		return d, nil
	}
	if raw.RunID > 0 {
		d.RunID = raw.RunID
		d.URL = runPageURL(rp, raw.RunID)
	}
	return d, nil
}

// WorkflowFile reads the workflow file (a name under .github/workflows) of
// repo (owner/name) as it is at the commit sha. found is false, with a nil
// error, when the commit holds no such file that can be read as one: no file
// of that name, something else in its place, or a file over the size cap. Any
// other failure is an error: whether the file is there is then not known.
func (w *Writer) WorkflowFile(ctx context.Context, repo, sha, workflow string) (content []byte, found bool, err error) {
	if !ValidWorkflowFile(workflow) {
		return nil, false, fmt.Errorf("%w: workflow file %q", ErrInvalidInput, workflow)
	}
	f, err := w.c.ReadFile(ctx, repo, sha, ".github/workflows/"+workflow)
	var irregular *NotRegularFileError
	switch {
	case err == nil:
		return f.Content, true, nil
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrLFSPointer), errors.Is(err, ErrTooLarge), errors.As(err, &irregular):
		return nil, false, nil
	}
	return nil, false, err
}

// WorkflowRun is a run of a workflow as GitHub reports it. A field GitHub
// left out, or filled with something that is not what the field holds, is
// empty.
type WorkflowRun struct {
	ID int64
	// Status is how far the run got (queued, in_progress, completed, ...) and
	// Conclusion how a completed run ended (success, failure, cancelled, ...).
	Status     string
	Conclusion string
	// Event is what started the run, HeadBranch and HeadSHA what it ran on,
	// Path the workflow file and Actor the login of the account that started
	// it.
	Event      string
	HeadBranch string
	HeadSHA    string
	Path       string
	Actor      string
	// Attempt counts the times the run was run; a run that is run again keeps
	// its ID.
	Attempt int
}

const (
	maxRunWordBytes = 40
	maxRunPathBytes = 512
	maxActorBytes   = 100
)

// runWord keeps a status or conclusion as GitHub writes them: lower-case
// letters and underscores.
func runWord(s string) string {
	if s == "" || len(s) > maxRunWordBytes {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if b := s[i]; !(b >= 'a' && b <= 'z' || b == '_') {
			return ""
		}
	}
	return s
}

// runActor keeps a login: the characters of an account name, and the brackets
// of an app's ("github-actions[bot]").
func runActor(s string) string {
	if s == "" || len(s) > maxActorBytes {
		return ""
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '[' || b == ']') {
			return ""
		}
	}
	return s
}

// WorkflowRun reads the run with the given ID of repo (owner/name). It sends
// one request. A run GitHub does not have, or does not show to the token, is
// ErrNotFound.
func (w *Writer) WorkflowRun(ctx context.Context, repo string, id int64) (WorkflowRun, error) {
	rp, err := ParseRepo(repo)
	if err != nil {
		return WorkflowRun{}, err
	}
	if id <= 0 {
		return WorkflowRun{}, fmt.Errorf("%w: workflow run %d", ErrInvalidInput, id)
	}
	r, err := w.get(ctx, w.c.repoURL(rp, "/actions/runs/"+strconv.FormatInt(id, 10)), acceptJSON, w.c.opts.MaxListBytes)
	if err != nil {
		return WorkflowRun{}, err
	}
	var raw struct {
		ID         int64  `json:"id"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
		Event      string `json:"event"`
		HeadBranch string `json:"head_branch"`
		HeadSHA    string `json:"head_sha"`
		Path       string `json:"path"`
		Attempt    int    `json:"run_attempt"`
		Actor      struct {
			Login string `json:"login"`
		} `json:"actor"`
	}
	if err := json.Unmarshal(r.body, &raw); err != nil {
		return WorkflowRun{}, fmt.Errorf("%w: workflow run response is not a JSON object", ErrBadResponse)
	}
	if raw.ID != id {
		return WorkflowRun{}, fmt.Errorf("%w: workflow run response does not match the request", ErrBadResponse)
	}
	run := WorkflowRun{ID: raw.ID, Status: runWord(raw.Status), Conclusion: runWord(raw.Conclusion), Event: runWord(raw.Event), Actor: runActor(raw.Actor.Login)}
	if run.Status == "" {
		return WorkflowRun{}, fmt.Errorf("%w: workflow run response holds no status", ErrBadResponse)
	}
	if ValidBranch(raw.HeadBranch) {
		run.HeadBranch = raw.HeadBranch
	}
	if validSHA(raw.HeadSHA) {
		run.HeadSHA = raw.HeadSHA
	}
	if len(raw.Path) <= maxRunPathBytes && utf8.ValidString(raw.Path) && !hasControl(raw.Path) {
		run.Path = raw.Path
	}
	if raw.Attempt > 0 {
		run.Attempt = raw.Attempt
	}
	return run, nil
}
