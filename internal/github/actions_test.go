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

const runPath = repoPath + "/actions/runs/4242"

const fullRunBody = `{"id":4242,"status":"completed","conclusion":"success","event":"workflow_dispatch","head_branch":"main",` +
	`"head_sha":"0123456789abcdef0123456789abcdef01234567","path":".github/workflows/rebuild.yml","run_attempt":2,"actor":{"login":"octo-user"}}`

func TestWorkflowRunReadsTheRun(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(200, fullRunBody, &got), tok)
	run, err := w.WorkflowRun(context.Background(), "example/app", 4242)
	if err != nil {
		t.Fatal(err)
	}
	want := WorkflowRun{ID: 4242, Status: "completed", Conclusion: "success", Event: "workflow_dispatch", HeadBranch: "main",
		HeadSHA: "0123456789abcdef0123456789abcdef01234567", Path: ".github/workflows/rebuild.yml", Actor: "octo-user", Attempt: 2}
	if run != want {
		t.Errorf("run = %+v, want %+v", run, want)
	}
	if len(got) != 1 {
		t.Fatalf("requests = %d, want 1", len(got))
	}
	checkHeaders(t, got[0], http.MethodGet, runPath)
}

func TestWorkflowRunOfARunThatHasNotEnded(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(200, `{"id":4242,"status":"in_progress","conclusion":null}`, &got), tok)
	run, err := w.WorkflowRun(context.Background(), "example/app", 4242)
	if err != nil || run != (WorkflowRun{ID: 4242, Status: "in_progress"}) {
		t.Errorf("run = %+v, err = %v", run, err)
	}
}

func TestWorkflowRunBadAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"another run":       `{"id":7,"status":"completed"}`,
		"no id":             `{"status":"completed"}`,
		"not JSON":          `<html>no</html>`,
		"JSON array":        `[1]`,
		"empty":             ``,
		"no status":         `{"id":4242}`,
		"empty status":      `{"id":4242,"status":""}`,
		"upper case status": `{"id":4242,"status":"COMPLETED"}`,
		"status with space": `{"id":4242,"status":"in progress"}`,
		"status with digit": `{"id":4242,"status":"queued2"}`,
		"status too long":   `{"id":4242,"status":"` + strings.Repeat("a", 41) + `"}`,
		"status not text":   `{"id":4242,"status":5}`,
	} {
		var got []recorded
		w := newWriterTest(t, recorder(200, body, &got), tok)
		_, err := w.WorkflowRun(context.Background(), "example/app", 4242)
		if !errors.Is(err, ErrBadResponse) {
			t.Errorf("%s: err = %v, want ErrBadResponse", name, err)
		}
		if len(got) != 1 {
			t.Errorf("%s: requests = %d", name, len(got))
		}
	}
}

func TestWorkflowRunNotFound(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(404, `{"message":"Not Found"}`, &got), tok)
	_, err := w.WorkflowRun(context.Background(), "example/app", 4242)
	if !errors.Is(err, ErrNotFound) || len(got) != 1 {
		t.Errorf("err = %v, requests = %d", err, len(got))
	}
}

func TestWorkflowRunInvalidInputSendsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		repo string
		id   int64
	}{
		"zero id":     {"example/app", 0},
		"negative id": {"example/app", -4},
		"bad repo":    {"nope", 4242},
		"empty repo":  {"", 4242},
		"path repo":   {"example/../app", 4242},
	} {
		var got []recorded
		w := newWriterTest(t, recorder(200, fullRunBody, &got), tok)
		_, err := w.WorkflowRun(context.Background(), tc.repo, tc.id)
		if !errors.Is(err, ErrInvalidInput) || len(got) != 0 {
			t.Errorf("%s: err = %v, requests = %d", name, err, len(got))
		}
	}
}

func TestWorkflowRunBudgetExhausted(t *testing.T) {
	var got []recorded
	w := newWriterTest(t, recorder(200, fullRunBody, &got), Options{Token: tok.Token, Budget: NewBudget(0)})
	_, err := w.WorkflowRun(context.Background(), "example/app", 4242)
	if !errors.Is(err, ErrBudgetExhausted) || len(got) != 0 {
		t.Errorf("err = %v, requests = %d", err, len(got))
	}
}

// A field that is not what it should hold is left empty, and the rest of the
// run is still returned.
func TestWorkflowRunKeepsWhatIsUsable(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	run := func(field, value string) string {
		m := map[string]string{
			"conclusion": `"success"`, "event": `"push"`, "head_branch": `"main"`, "head_sha": `"` + sha + `"`,
			"path": `".github/workflows/a.yml"`, "login": `"octo"`,
		}
		m[field] = value
		return `{"id":4242,"status":"completed","conclusion":` + m["conclusion"] + `,"event":` + m["event"] +
			`,"head_branch":` + m["head_branch"] + `,"head_sha":` + m["head_sha"] + `,"path":` + m["path"] +
			`,"run_attempt":1,"actor":{"login":` + m["login"] + `}}`
	}
	good := WorkflowRun{ID: 4242, Status: "completed", Conclusion: "success", Event: "push", HeadBranch: "main", HeadSHA: sha,
		Path: ".github/workflows/a.yml", Actor: "octo", Attempt: 1}
	for name, tc := range map[string]struct {
		field, value string
		clear        func(r *WorkflowRun)
	}{
		"conclusion upper case": {"conclusion", `"Success"`, func(r *WorkflowRun) { r.Conclusion = "" }},
		"conclusion with space": {"conclusion", `"timed out"`, func(r *WorkflowRun) { r.Conclusion = "" }},
		"conclusion with dash":  {"conclusion", `"timed-out"`, func(r *WorkflowRun) { r.Conclusion = "" }},
		"conclusion null":       {"conclusion", `null`, func(r *WorkflowRun) { r.Conclusion = "" }},
		"event upper case":      {"event", `"Push"`, func(r *WorkflowRun) { r.Event = "" }},
		"event with a dot":      {"event", `"a.b"`, func(r *WorkflowRun) { r.Event = "" }},
		"short sha":             {"head_sha", `"0123abc"`, func(r *WorkflowRun) { r.HeadSHA = "" }},
		"upper case sha":        {"head_sha", `"` + strings.ToUpper(sha) + `"`, func(r *WorkflowRun) { r.HeadSHA = "" }},
		"sha not hex":           {"head_sha", `"` + strings.Repeat("g", 40) + `"`, func(r *WorkflowRun) { r.HeadSHA = "" }},
		"branch with ..":        {"head_branch", `"a..b"`, func(r *WorkflowRun) { r.HeadBranch = "" }},
		"branch with space":     {"head_branch", `"a b"`, func(r *WorkflowRun) { r.HeadBranch = "" }},
		"empty branch":          {"head_branch", `""`, func(r *WorkflowRun) { r.HeadBranch = "" }},
		"path with a newline":   {"path", `"a\nb.yml"`, func(r *WorkflowRun) { r.Path = "" }},
		"path with a NUL":       {"path", `"a\u0000b.yml"`, func(r *WorkflowRun) { r.Path = "" }},
		"path over 512 bytes":   {"path", `"` + strings.Repeat("a", 513) + `"`, func(r *WorkflowRun) { r.Path = "" }},
		"actor with a space":    {"login", `"octo cat"`, func(r *WorkflowRun) { r.Actor = "" }},
		"actor with a slash":    {"login", `"octo/cat"`, func(r *WorkflowRun) { r.Actor = "" }},
		"empty actor":           {"login", `""`, func(r *WorkflowRun) { r.Actor = "" }},
	} {
		var got []recorded
		w := newWriterTest(t, recorder(200, run(tc.field, tc.value), &got), tok)
		r, err := w.WorkflowRun(context.Background(), "example/app", 4242)
		want := good
		tc.clear(&want)
		if err != nil || r != want {
			t.Errorf("%s: run = %+v, err = %v, want %+v", name, r, err, want)
		}
	}

	// The limits themselves are kept, and so is the actor of an app.
	var got []recorded
	body := run("path", `"`+strings.Repeat("a", 512)+`"`)
	w := newWriterTest(t, recorder(200, body, &got), tok)
	if r, err := w.WorkflowRun(context.Background(), "example/app", 4242); err != nil || len(r.Path) != 512 {
		t.Errorf("path of 512 bytes: run = %+v, err = %v", r, err)
	}
	w = newWriterTest(t, recorder(200, run("login", `"github-actions[bot]"`), &got), tok)
	if r, err := w.WorkflowRun(context.Background(), "example/app", 4242); err != nil || r.Actor != "github-actions[bot]" {
		t.Errorf("app actor: run = %+v, err = %v", r, err)
	}
}

// A run that was never run again, or a number that is not one, leaves the
// attempt empty.
func TestWorkflowRunAttempt(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"absent":   {`{"id":4242,"status":"queued"}`, 0},
		"negative": {`{"id":4242,"status":"queued","run_attempt":-1}`, 0},
		"third":    {`{"id":4242,"status":"queued","run_attempt":3}`, 3},
	} {
		var got []recorded
		w := newWriterTest(t, recorder(200, tc.body, &got), tok)
		r, err := w.WorkflowRun(context.Background(), "example/app", 4242)
		if err != nil || r.Attempt != tc.want {
			t.Errorf("%s: run = %+v, err = %v", name, r, err)
		}
	}
}

func TestWorkflowRunErrorsDoNotHoldTheToken(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"not found":        {404, `{"message":"Not Found ` + token + `"}`},
		"server error":     {500, `{"message":"boom ` + token + `"}`},
		"forbidden":        {403, `{"message":"no ` + token + `"}`},
		"unauthorized":     {401, `{"message":"` + token + `"}`},
		"other run":        {200, `{"id":1,"status":"completed","note":"` + token + `"}`},
		"not JSON":         {200, `nope ` + token},
		"status with echo": {200, `{"id":4242,"status":"` + token + `"}`},
	} {
		var got []recorded
		w := newWriterTest(t, recorder(tc.status, tc.body, &got), tok)
		_, err := w.WorkflowRun(context.Background(), "example/app", 4242)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), token) {
			t.Errorf("%s: the error text holds the token", name)
		}
	}
}

const workflowSource = "name: build\non:\n  workflow_dispatch:\n    inputs:\n      no_cache:\n        type: boolean\n"

func TestWorkflowFile(t *testing.T) {
	f := newFakeGH()
	f.addFile(".github/workflows/build.yml", []byte(workflowSource))
	f.addDir(".github/workflows/dir.yml")
	f.addSymlink(".github/workflows/link.yml", "build.yml")
	f.addFile("build.yml", []byte("not under .github/workflows"))
	f.seal()
	w := newWriterTest(t, f, tok)
	ctx := context.Background()

	content, found, err := w.WorkflowFile(ctx, "example/app", sha40, "build.yml")
	if err != nil || !found || string(content) != workflowSource {
		t.Fatalf("found %v, err %v, content %q", found, err, content)
	}

	// A file that is not there, one that is another kind of entry (a directory
	// or a link) and a file of another folder are all a file that is not found.
	for _, name := range []string{"other.yml", "dir.yml", "link.yml", "deploy.yaml"} {
		content, found, err := w.WorkflowFile(ctx, "example/app", sha40, name)
		if err != nil || found || content != nil {
			t.Errorf("%s: found %v, err %v, content %q", name, found, err, content)
		}
	}
}

func TestWorkflowFileOverTheSizeCapIsNotFound(t *testing.T) {
	f := newFakeGH()
	f.addFile(".github/workflows/big.yml", []byte(strings.Repeat("a", 200)))
	f.addFile(".github/workflows/lfs.yml", []byte("version https://git-lfs.github.com/spec/v1\noid sha256:"+strings.Repeat("a", 64)+"\nsize 12345\n"))
	f.seal()
	opts := tok
	opts.MaxFileBytes = 100
	w := newWriterTest(t, f, opts)
	for _, name := range []string{"big.yml", "lfs.yml"} {
		if content, found, err := w.WorkflowFile(context.Background(), "example/app", sha40, name); err != nil || found || content != nil {
			t.Errorf("%s: found %v, err %v, content %q", name, found, err, content)
		}
	}
}

func TestWorkflowFileServerErrorIsAnError(t *testing.T) {
	for _, status := range []int{500, 502, 403} {
		var hits atomic.Int32
		w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			jsonResp(rw, status, `{"message":"no"}`)
		}), tok)
		content, found, err := w.WorkflowFile(context.Background(), "example/app", sha40, "build.yml")
		if err == nil || found || content != nil || errors.Is(err, ErrNotFound) {
			t.Errorf("status %d: found %v, err %v, content %q", status, found, err, content)
		}
		if hits.Load() == 0 {
			t.Errorf("status %d: the server was not asked", status)
		}
	}
}

func TestWorkflowFileInvalidNameNeverReachesTheNetwork(t *testing.T) {
	var hits atomic.Int32
	w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { hits.Add(1) }), tok)
	for _, name := range []string{"", "../build.yml", "a/b.yml", "build.txt", ".yml", "build.yml\n"} {
		content, found, err := w.WorkflowFile(context.Background(), "example/app", sha40, name)
		if !errors.Is(err, ErrInvalidInput) || found || content != nil {
			t.Errorf("%q: found %v, err %v", name, found, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("server hit %d times", hits.Load())
	}
}
