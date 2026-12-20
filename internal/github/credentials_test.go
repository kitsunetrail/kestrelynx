package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const (
	credDefault = "cred-default-value-1"
	credOwner   = "cred-owner-value-2"
)

func TestStaticCredentialsChoice(t *testing.T) {
	ctx := context.Background()
	creds := StaticCredentials(Token(credDefault), []OwnerToken{
		{Owner: "Kitsune-Trail", Token: Token(credOwner)},
		{Owner: "empty", Token: ""},
	})
	for _, c := range []struct{ owner, want string }{
		{"kitsune-trail", "Bearer " + credOwner},
		{"KITSUNE-TRAIL", "Bearer " + credOwner},
		{"example", "Bearer " + credDefault},
		{"empty", "Bearer " + credDefault},
		{"", "Bearer " + credDefault},
	} {
		got, err := creds.Authorization(ctx, c.owner)
		if err != nil || got != c.want {
			t.Errorf("Authorization(%q) = %q, %v; want %q", c.owner, got, err, c.want)
		}
	}
	if !creds.PerOwner() {
		t.Error("PerOwner = false, want true")
	}
	if s := creds.Secrets(); len(s) != 2 || s[0] != credDefault || s[1] != credOwner {
		t.Errorf("Secrets has %d values, want the default and the owner's", len(s))
	}
}

func TestStaticCredentialsAnonymous(t *testing.T) {
	ctx := context.Background()
	creds := StaticCredentials("", []OwnerToken{{Owner: "x", Token: ""}})
	if got, err := creds.Authorization(ctx, "x"); got != "" || err != nil {
		t.Errorf("Authorization = %q, %v; want anonymous", got, err)
	}
	if creds.PerOwner() {
		t.Error("PerOwner = true with only empty owner tokens")
	}
	if len(creds.Secrets()) != 0 {
		t.Error("Secrets is not empty")
	}

	// An owner's token alone leaves other owners anonymous.
	creds = StaticCredentials("", []OwnerToken{{Owner: "x", Token: Token(credOwner)}})
	if got, _ := creds.Authorization(ctx, "x"); got != "Bearer "+credOwner {
		t.Errorf("Authorization(x) = %q", got)
	}
	if got, _ := creds.Authorization(ctx, "y"); got != "" {
		t.Errorf("Authorization(y) = %q, want anonymous", got)
	}
}

func TestStaticCredentialsAreNeverPrinted(t *testing.T) {
	creds := StaticCredentials(Token(credDefault), []OwnerToken{{Owner: "x", Token: Token(credOwner)}})
	c := New(Options{Credentials: creds})
	w := NewWriter(Options{Credentials: creds})
	for _, v := range []any{creds, c, w} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%!", "%z"} {
			out := fmt.Sprintf(verb, v)
			if strings.Contains(out, credDefault) || strings.Contains(out, credOwner) {
				t.Errorf("%s prints a credential: %.200s", verb, out)
			}
		}
		out := fmt.Sprintf("%+v %#v %v", v, v, v)
		if strings.Contains(out, credDefault) || strings.Contains(out, credOwner) {
			t.Errorf("credential printed: %.200s", out)
		}
	}
}

// fakeCreds is a Credentials that records the owners it is asked about.
type fakeCreds struct {
	mu       sync.Mutex
	owners   []string
	fn       func(n int, owner string) (string, error)
	secrets  func() []string
	perOwner bool
}

func (f *fakeCreds) Authorization(_ context.Context, owner string) (string, error) {
	f.mu.Lock()
	f.owners = append(f.owners, owner)
	n := len(f.owners)
	f.mu.Unlock()
	return f.fn(n, owner)
}

func (f *fakeCreds) Secrets() []string {
	if f.secrets == nil {
		return nil
	}
	return f.secrets()
}

func (f *fakeCreds) PerOwner() bool { return f.perOwner }

func (f *fakeCreds) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.owners...)
}

const branchBody = `{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + sha40 + `"}}`

func TestCustomCredentialsAreAskedPerRequest(t *testing.T) {
	var mu sync.Mutex
	var got []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("Authorization"))
		mu.Unlock()
		jsonResp(w, 200, branchBody)
	})
	creds := &fakeCreds{fn: func(n int, owner string) (string, error) {
		return fmt.Sprintf("Bearer %s-%d", owner, n), nil
	}}
	c, _ := newTest(t, h, Options{Credentials: creds, Token: Token(token)})
	for _, repo := range []string{"alpha/app", "beta/app", "alpha/app"} {
		if _, err := c.ResolveBranch(context.Background(), repo, "main"); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"Bearer alpha-1", "Bearer beta-2", "Bearer alpha-3"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("Authorization = %q, want %q (Token must not be used)", got, want)
	}
	if a := creds.asked(); strings.Join(a, ",") != "alpha,beta,alpha" {
		t.Errorf("asked for owners %q", a)
	}
}

func TestCustomCredentialsForWrites(t *testing.T) {
	var mu sync.Mutex
	var got []string
	w := newWriterTest(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("Authorization"))
		mu.Unlock()
		jsonResp(rw, 201, `{"id":1}`)
	}), Options{Credentials: &fakeCreds{fn: func(n int, owner string) (string, error) {
		return fmt.Sprintf("Bearer %s-%d", owner, n), nil
	}}})
	for _, repo := range []string{"alpha/app", "beta/app"} {
		if err := w.CreateIssueComment(context.Background(), repo, 1, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(got, ",") != "Bearer alpha-1,Bearer beta-2" {
		t.Errorf("Authorization = %q", got)
	}
}

func TestCredentialErrorSendsNothing(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		jsonResp(rw, 201, `{"id":1}`)
	})
	cause := errors.New("signing failed with " + credOwner)
	creds := &fakeCreds{
		fn:      func(int, string) (string, error) { return "", cause },
		secrets: func() []string { return []string{credOwner} },
	}

	budget := NewBudget(5)
	c, _ := newTest(t, h, Options{Credentials: creds, Budget: budget})
	_, err := c.ResolveBranch(context.Background(), "alpha/app", "main")
	if !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("read error = %v, want ErrAuthRequired", err)
	}
	if errors.Is(err, cause) {
		t.Error("the cause is reachable from the read error")
	}
	if strings.Contains(err.Error(), credOwner) {
		t.Errorf("error text holds the credential: %v", err)
	}
	if budget.Used() != 0 {
		t.Errorf("read used %d requests, want 0", budget.Used())
	}

	wbudget := NewBudget(5)
	w := newWriterTest(t, h, Options{Credentials: creds, Budget: wbudget})
	err = w.CreateIssueComment(context.Background(), "alpha/app", 1, "x")
	if !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("write error = %v, want ErrAuthRequired", err)
	}
	if errors.Is(err, ErrOutcomeUnknown) {
		t.Error("a request that was never sent is reported as an unknown outcome")
	}
	if errors.Is(err, cause) || strings.Contains(err.Error(), credOwner) {
		t.Errorf("write error exposes the cause: %v", err)
	}
	if wbudget.Used() != 0 {
		t.Errorf("write used %d requests, want 0", wbudget.Used())
	}

	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("the server saw %d requests, want 0", hits)
	}
}

func TestCredentialErrorKeepsItsOwner(t *testing.T) {
	want := &CredentialError{Owner: "alpha", Reason: "no installation"}
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request sent")
	}), Options{Credentials: &fakeCreds{fn: func(int, string) (string, error) { return "", want }}})
	_, err := c.ResolveBranch(context.Background(), "alpha/app", "main")
	var ce *CredentialError
	if !errors.As(err, &ce) || ce.Owner != "alpha" || ce.Reason != "no installation" {
		t.Errorf("err = %v, want the CredentialError as returned", err)
	}
}

func TestCredentialErrorMatchesOnlyAuthRequired(t *testing.T) {
	inner := errors.New("inner")
	e := fmt.Errorf("wrapped: %w", &CredentialError{Owner: "alpha", Reason: "r"})
	if !errors.Is(e, ErrAuthRequired) {
		t.Error("does not match ErrAuthRequired")
	}
	for name, other := range map[string]error{
		"ErrNotFound":            ErrNotFound,
		"ErrForbidden":           ErrForbidden,
		"ErrRateLimited":         ErrRateLimited,
		"ErrTooLarge":            ErrTooLarge,
		"ErrByteBudgetExhausted": ErrByteBudgetExhausted,
		"ErrBudgetExhausted":     ErrBudgetExhausted,
		"ErrLFSPointer":          ErrLFSPointer,
		"ErrNotRegularFile":      ErrNotRegularFile,
		"ErrNotDirectory":        ErrNotDirectory,
		"ErrHashMismatch":        ErrHashMismatch,
		"ErrBadResponse":         ErrBadResponse,
		"ErrForbiddenAddress":    ErrForbiddenAddress,
		"ErrInvalidInput":        ErrInvalidInput,
		"ErrRefExists":           ErrRefExists,
		"ErrOutcomeUnknown":      ErrOutcomeUnknown,
	} {
		if errors.Is(e, other) {
			t.Errorf("matches %s", name)
		}
	}
	if errors.Unwrap(&CredentialError{Owner: "a", Reason: inner.Error()}) != nil {
		t.Error("CredentialError unwraps")
	}
	msg := (&CredentialError{Owner: "alpha", Reason: "no installation"}).Error()
	if !strings.Contains(msg, "alpha") || !strings.Contains(msg, "no installation") {
		t.Errorf("Error() = %q", msg)
	}
}

func TestRedirectAsksCredentialsForTheNewOwner(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	creds := &fakeCreds{perOwner: true, fn: func(n int, owner string) (string, error) {
		return "Bearer for-" + owner, nil
	}}
	c, _ := newTest(t, redirectingServer("old", "/repos/new/app/git/ref/heads/main", got, &mu), Options{Credentials: creds})
	if _, err := c.ResolveBranch(context.Background(), "old/app", "main"); err != nil {
		t.Fatal(err)
	}
	if got["/repos/old/app/git/ref/heads/main"] != "Bearer for-old" || got["/repos/new/app/git/ref/heads/main"] != "Bearer for-new" {
		t.Errorf("Authorization by path = %q", got)
	}
	if a := creds.asked(); strings.Join(a, ",") != "old,new" {
		t.Errorf("asked for owners %q", a)
	}
}

func TestRedirectCredentialErrorStopsTheRequest(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	creds := &fakeCreds{perOwner: true, fn: func(n int, owner string) (string, error) {
		if owner == "new" {
			return "", errors.New("no installation for " + credOwner)
		}
		return "Bearer for-" + owner, nil
	}, secrets: func() []string { return []string{credOwner} }}
	c, _ := newTest(t, redirectingServer("old", "/repos/new/app/git/ref/heads/main", got, &mu), Options{Credentials: creds})
	_, err := c.ResolveBranch(context.Background(), "old/app", "main")
	if !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("err = %v, want ErrAuthRequired", err)
	}
	if strings.Contains(err.Error(), credOwner) {
		t.Errorf("error text holds the credential: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := got["/repos/new/app/git/ref/heads/main"]; ok {
		t.Error("the redirected request was sent")
	}
}

func TestCustomSecretsMaskErrorsAtThatMoment(t *testing.T) {
	var mu sync.Mutex
	current := "cred-first-value-3"
	creds := &fakeCreds{
		fn: func(int, string) (string, error) {
			mu.Lock()
			defer mu.Unlock()
			return "Bearer " + current, nil
		},
		secrets: func() []string {
			mu.Lock()
			defer mu.Unlock()
			return []string{current}
		},
	}
	var sent []string
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, r.Header.Get("Authorization"))
		mu.Unlock()
		jsonResp(rw, 422, `{"message":"bad credentials `+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+`"}`)
	})
	w := newWriterTest(t, h, Options{Credentials: creds})
	for i, v := range []string{"cred-first-value-3", "cred-second-value-4"} {
		mu.Lock()
		current = v
		mu.Unlock()
		err := w.CreateIssueComment(context.Background(), "alpha/app", 1, "x")
		if err == nil {
			t.Fatal("no error")
		}
		mu.Lock()
		if len(sent) != i+1 || sent[i] != "Bearer "+v {
			t.Errorf("round %d: the server saw Authorization %q, want %q", i, sent, "Bearer "+v)
		}
		mu.Unlock()
		var se *StatusError
		if !errors.As(err, &se) {
			t.Fatalf("round %d: err = %v, want a *StatusError", i, err)
		}
		if se.Status != 422 || se.Message != "bad credentials "+redacted {
			t.Errorf("round %d: status %d, message %q", i, se.Status, se.Message)
		}
		if strings.Contains(err.Error(), v) {
			t.Errorf("error holds %q: %v", v, err)
		}
	}
}

func TestCredentialsErrorOfAnotherTypeIsNotQuoted(t *testing.T) {
	const secret = "cred-leaky-value-5"
	creds := &fakeCreds{fn: func(int, string) (string, error) {
		return "", errors.New("exchange failed for " + secret)
	}}
	c, _ := newTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request sent")
	}), Options{Credentials: creds})
	_, err := c.ResolveBranch(context.Background(), "alpha/app", "main")
	if !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("err = %v, want ErrAuthRequired", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error text holds the cause: %v", err)
	}
	var ce *CredentialError
	if !errors.As(err, &ce) || ce.Owner != "alpha" {
		t.Errorf("err = %v, want a *CredentialError for alpha", err)
	}
}

func TestRedirectToUnownedURLAsksCredentialsAgainWhenNotPerOwner(t *testing.T) {
	const target = "/repositories/42/git/ref/heads/main"

	// A failure on the second ask stops the redirect before it is sent.
	var mu sync.Mutex
	got := map[string]string{}
	creds := &fakeCreds{fn: func(n int, owner string) (string, error) {
		if n >= 2 {
			return "", errors.New("exchange failed")
		}
		return "Bearer first", nil
	}}
	budget := NewBudget(5)
	c, _ := newTest(t, redirectingServer("old", target, got, &mu), Options{Credentials: creds, Budget: budget})
	_, err := c.ResolveBranch(context.Background(), "old/app", "main")
	if !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("err = %v, want ErrAuthRequired", err)
	}
	mu.Lock()
	if len(got) != 1 {
		t.Errorf("the server saw requests for %v, want one", got)
	}
	mu.Unlock()
	if budget.Used() != 1 {
		t.Errorf("Used = %d, want 1", budget.Used())
	}

	// The value of the second ask is the one the redirected request carries.
	got = map[string]string{}
	creds = &fakeCreds{fn: func(n int, owner string) (string, error) {
		return fmt.Sprintf("Bearer value-%d", n), nil
	}}
	c, _ = newTest(t, redirectingServer("old", target, got, &mu), Options{Credentials: creds})
	if _, err := c.ResolveBranch(context.Background(), "old/app", "main"); err != nil {
		t.Fatal(err)
	}
	if got["/repos/old/app/git/ref/heads/main"] != "Bearer value-1" || got[target] != "Bearer value-2" {
		t.Errorf("Authorization by path = %q", got)
	}
}
