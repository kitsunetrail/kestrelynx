package github

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const dispatchPath = repoPath + "/actions/workflows/rebuild.yml/dispatches"

func TestValidWorkflowFile(t *testing.T) {
	for _, ok := range []string{"a.yml", "rebuild.yaml", "Build_1-2.yml", strings.Repeat("a", 251) + ".yml"} {
		if !ValidWorkflowFile(ok) {
			t.Errorf("ValidWorkflowFile(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", ".yml", "-a.yml", ".hidden.yml", "a.txt", "a", "a/b.yml", `a\b.yml`, "a b.yml", "a.yml\n",
		"../a.yml", "é.yml", strings.Repeat("a", 252) + ".yml"} {
		if ValidWorkflowFile(bad) {
			t.Errorf("ValidWorkflowFile(%q) = true", bad)
		}
	}
}

func TestDispatchWorkflowAcceptedWithoutDetails(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(204, "", &got), tok)
	d, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	if err != nil || d != (WorkflowDispatch{}) {
		t.Fatalf("d = %+v, err = %v", d, err)
	}
	if len(got) != 1 {
		t.Fatalf("requests = %d, want 1", len(got))
	}
	checkHeaders(t, got[0], http.MethodPost, dispatchPath)
	m := jsonBody(t, got[0])
	if m["ref"] != "main" || m["return_run_details"] != true {
		t.Errorf("body = %s", got[0].body)
	}
	if _, has := m["inputs"]; has {
		t.Errorf("inputs sent although none were given: %s", got[0].body)
	}
}

func TestDispatchWorkflowSendsInputs(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(204, "", &got), tok)
	_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "release/1", map[string]string{"target": "web", "n": "1"})
	if err != nil {
		t.Fatal(err)
	}
	m := jsonBody(t, got[0])
	in, _ := m["inputs"].(map[string]any)
	if m["ref"] != "release/1" || len(in) != 2 || in["target"] != "web" || in["n"] != "1" {
		t.Errorf("body = %s", got[0].body)
	}
}

func TestDispatchWorkflowWithDetails(t *testing.T) {
	var got []recorded
	body := `{"workflow_run_id":4242,"run_url":"https://api.github.com/repos/example/app/actions/runs/4242","html_url":"https://github.com/example/app/actions/runs/4242"}`
	w := newWriterTest(t, recorder(200, body, &got), tok)
	d, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.RunID != 4242 || d.URL != "https://github.com/example/app/actions/runs/4242" {
		t.Errorf("d = %+v", d)
	}
}

// The address of the run is made from the repository of the request and the
// run's number, whatever address the answer holds.
func TestDispatchWorkflowDoesNotTakeTheAddressFromTheAnswer(t *testing.T) {
	for _, u := range []string{"http://github.com/x", "https://evil.example/x", "https://github.com.evil.example/x", "/relative", "https://github.com/x\n",
		"https://github.com/other/repo/actions/runs/7", "https://github.com/example/app/actions/runs/7?value=" + token} {
		var got []recorded
		body := `{"workflow_run_id":7,"html_url":` + jsonString(u) + `}`
		w := newWriterTest(t, recorder(200, body, &got), tok)
		d, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
		if err != nil || d.RunID != 7 || d.URL != "https://github.com/example/app/actions/runs/7" {
			t.Errorf("url %q: d = %+v, err = %v", u, d, err)
		}
	}
	// Without the run's number there is no address.
	var got []recorded
	w := newWriterTest(t, recorder(200, `{"html_url":"https://github.com/example/app/actions/runs/7"}`, &got), tok)
	if d, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil); err != nil || d.RunID != 0 || d.URL != "" {
		t.Errorf("no run number: d = %+v, err = %v", d, err)
	}
}

func jsonString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

func TestDispatchWorkflowUnusableSuccessBodyIsStillAccepted(t *testing.T) {
	big := `{"workflow_run_id":1,"pad":"` + strings.Repeat("x", 300) + `"}`
	for name, tc := range map[string]struct {
		status int
		body   string
		o      Options
	}{
		"not JSON":      {200, "<html>ok</html>", tok},
		"empty 200":     {200, "", tok},
		"JSON array":    {200, "[1]", tok},
		"202":           {202, `{"workflow_run_id":5}`, tok},
		"over the cap":  {200, big, Options{Token: tok.Token, MaxListBytes: 100}},
		"negative id":   {200, `{"workflow_run_id":-3}`, tok},
		"string id":     {200, `{"workflow_run_id":"5"}`, tok},
		"empty details": {200, `{}`, tok},
	} {
		var got []recorded
		w := newWriterTest(t, recorder(tc.status, tc.body, &got), tc.o)
		d, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
		if err != nil || d != (WorkflowDispatch{}) {
			t.Errorf("%s: d = %+v, err = %v", name, d, err)
		}
		if len(got) != 1 {
			t.Errorf("%s: requests = %d", name, len(got))
		}
	}
}

func TestDispatchWorkflowTruncatedBodyIsStillAccepted(t *testing.T) {
	w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Length", "100")
		rw.WriteHeader(200)
		_, _ = rw.Write([]byte(`{"workflow_run_id":9`))
		// The handler returns with the declared length unmet, so the body read fails.
	}), tok)
	d, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	if err != nil || d != (WorkflowDispatch{}) {
		t.Errorf("d = %+v, err = %v", d, err)
	}
}

func TestDispatchWorkflowRefusals(t *testing.T) {
	const msg = "Workflow does not have 'workflow_dispatch' trigger"
	var got []recorded
	w := newWriterTest(t, recorder(422, `{"message":"`+msg+`"}`, &got), tok)
	_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 422 || se.Message != msg {
		t.Fatalf("err = %v, want StatusError 422 with the message", err)
	}
	if errors.Is(err, ErrOutcomeUnknown) {
		t.Error("a 422 must not be an unknown outcome")
	}

	for status, want := range map[int]error{404: ErrNotFound, 401: ErrAuthRequired, 403: ErrForbidden} {
		var g []recorded
		w := newWriterTest(t, recorder(status, `{"message":"nope"}`, &g), tok)
		_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
		if !errors.Is(err, want) {
			t.Errorf("status %d: err = %v, want %v", status, err, want)
		}
		if len(g) != 1 {
			t.Errorf("status %d: requests = %d", status, len(g))
		}
	}
}

func TestDispatchWorkflowRateLimited(t *testing.T) {
	w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("X-RateLimit-Remaining", "0")
		jsonResp(rw, 403, `{"message":"API rate limit exceeded"}`)
	}), tok)
	_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	var rl *RateLimitedError
	if !errors.As(err, &rl) || !errors.Is(err, ErrRateLimited) {
		t.Errorf("err = %v", err)
	}
}

func TestDispatchWorkflowServerErrorIsUnknownAndSentOnce(t *testing.T) {
	var hits atomic.Int32
	w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		jsonResp(rw, 500, `{"message":"boom"}`)
	}), tok)
	_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Errorf("err = %v, want ErrOutcomeUnknown", err)
	}
	if hits.Load() != 1 {
		t.Errorf("server hit %d times, want 1", hits.Load())
	}
}

func TestDispatchWorkflowTransportFailureAfterSendIsUnknown(t *testing.T) {
	w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hj, ok := rw.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		conn, _, _ := hj.Hijack()
		_ = conn.Close()
	}), tok)
	_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Errorf("err = %v, want ErrOutcomeUnknown", err)
	}
}

func TestDispatchWorkflowBudgetExhausted(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(204, "", &got), Options{Token: tok.Token, Budget: NewBudget(0)})
	_, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", nil)
	if !errors.Is(err, ErrBudgetExhausted) || len(got) != 0 {
		t.Errorf("err = %v, requests = %d", err, len(got))
	}
}

func TestDispatchWorkflowInvalidInputSendsNothing(t *testing.T) {
	many := map[string]string{}
	for i := 0; i < 26; i++ {
		many["k"+string(rune('a'+i))] = "v"
	}
	cases := map[string]struct {
		repo, workflow, ref string
		inputs              map[string]string
	}{
		"repo":           {"nope", "rebuild.yml", "main", nil},
		"workflow slash": {"example/app", "../x.yml", "main", nil},
		"workflow ext":   {"example/app", "rebuild.sh", "main", nil},
		"ref":            {"example/app", "rebuild.yml", "a..b", nil},
		"empty ref":      {"example/app", "rebuild.yml", "", nil},
		"too many":       {"example/app", "rebuild.yml", "main", many},
		"name digit":     {"example/app", "rebuild.yml", "main", map[string]string{"1a": "x"}},
		"name space":     {"example/app", "rebuild.yml", "main", map[string]string{"a b": "x"}},
		"name empty":     {"example/app", "rebuild.yml", "main", map[string]string{"": "x"}},
		"name long":      {"example/app", "rebuild.yml", "main", map[string]string{strings.Repeat("a", 101): "x"}},
		"value control":  {"example/app", "rebuild.yml", "main", map[string]string{"a": "x\ny"}},
		"value utf8":     {"example/app", "rebuild.yml", "main", map[string]string{"a": "\xff"}},
		"value long":     {"example/app", "rebuild.yml", "main", map[string]string{"a": strings.Repeat("a", 1025)}},
	}
	for name, tc := range cases {
		var got []recorded
		w := newWriterTest(t, recorder(204, "", &got), tok)
		_, err := w.DispatchWorkflow(context.Background(), tc.repo, tc.workflow, tc.ref, tc.inputs)
		if !errors.Is(err, ErrInvalidInput) || len(got) != 0 {
			t.Errorf("%s: err = %v, requests = %d", name, err, len(got))
		}
	}
	// The limits themselves are accepted.
	var got []recorded
	w := newWriterTest(t, recorder(204, "", &got), tok)
	edge := map[string]string{strings.Repeat("a", 100): strings.Repeat("é", 512)}
	if _, err := w.DispatchWorkflow(context.Background(), "example/app", "rebuild.yml", "main", edge); err != nil || len(got) != 1 {
		t.Errorf("edge inputs: err = %v, requests = %d", err, len(got))
	}
}
