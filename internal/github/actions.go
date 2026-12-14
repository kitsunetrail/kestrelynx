package github

import (
	"context"
	"encoding/json"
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
