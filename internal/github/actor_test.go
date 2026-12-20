package github

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// userServer answers GET /user with the login of the token in the request, and
// counts the requests.
func userServer(logins map[string]string, calls *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/user" || r.Method != http.MethodGet {
			jsonResp(w, 404, `{"message":"Not Found"}`)
			return
		}
		login, ok := logins[r.Header.Get("Authorization")]
		if !ok {
			jsonResp(w, 401, `{"message":"Bad credentials"}`)
			return
		}
		jsonResp(w, 200, `{"login":"`+login+`","id":1}`)
	})
}

// namedCredentials are Credentials that also know the login of their writes.
type namedCredentials struct {
	Credentials
	login string
	known bool
	err   error
	asked atomic.Int32
}

func (n *namedCredentials) Actor(string) (string, bool, error) {
	n.asked.Add(1)
	return n.login, n.known, n.err
}

func TestActorNamerThatKnowsDoesNotAskGitHub(t *testing.T) {
	var calls atomic.Int32
	n := &namedCredentials{Credentials: StaticCredentials(Token(token), nil), login: "kestrelynx[bot]", known: true}
	w := newWriterTest(t, userServer(nil, &calls), Options{Credentials: n})
	got, err := w.Actor(context.Background(), "example/app")
	if err != nil || got != "kestrelynx[bot]" {
		t.Fatalf("Actor = %q, %v", got, err)
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests, want none", calls.Load())
	}
}

func TestActorNamerThatDoesNotKnowFallsBackToTheToken(t *testing.T) {
	var calls atomic.Int32
	n := &namedCredentials{Credentials: StaticCredentials(Token(token), nil)}
	w := newWriterTest(t, userServer(map[string]string{"Bearer " + token: "octo"}, &calls), Options{Credentials: n})
	got, err := w.Actor(context.Background(), "example/app")
	if err != nil || got != "octo" {
		t.Fatalf("Actor = %q, %v", got, err)
	}
	if n.asked.Load() != 1 || calls.Load() != 1 {
		t.Errorf("asked %d, requests %d", n.asked.Load(), calls.Load())
	}
}

func TestActorNamerErrorIsReportedWithoutItsText(t *testing.T) {
	var calls atomic.Int32
	n := &namedCredentials{Credentials: StaticCredentials(Token(token), nil), err: errors.New("broke " + token)}
	w := newWriterTest(t, userServer(nil, &calls), Options{Credentials: n})
	_, err := w.Actor(context.Background(), "example/app")
	var ce *CredentialError
	if !errors.As(err, &ce) || strings.Contains(err.Error(), token) {
		t.Fatalf("err = %v, want a CredentialError without the token", err)
	}
	// A CredentialError of the namer is returned as it is.
	n.err = &CredentialError{Owner: "example", Reason: "no installation"}
	if _, err := w.Actor(context.Background(), "example/app"); !errors.As(err, &ce) || ce.Reason != "no installation" {
		t.Errorf("err = %v", err)
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests, want none", calls.Load())
	}
}

func TestActorReadsTheLoginOfTheTokenOncePerLogins(t *testing.T) {
	var calls atomic.Int32
	h := userServer(map[string]string{"Bearer " + token: "octo"}, &calls)
	logins := &Logins{}
	for i := 0; i < 3; i++ {
		w := newWriterTest(t, h, Options{Token: Token(token), Logins: logins})
		got, err := w.Actor(context.Background(), "example/app")
		if err != nil || got != "octo" {
			t.Fatalf("Actor = %q, %v", got, err)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("%d requests, want 1 for the three Writers", calls.Load())
	}
}

func TestActorWithoutLoginsRemembersWithinTheWriter(t *testing.T) {
	var calls atomic.Int32
	w := newWriterTest(t, userServer(map[string]string{"Bearer " + token: "octo"}, &calls), Options{Token: Token(token)})
	for i := 0; i < 3; i++ {
		if got, err := w.Actor(context.Background(), "example/app"); err != nil || got != "octo" {
			t.Fatalf("Actor = %q, %v", got, err)
		}
	}
	if calls.Load() != 1 {
		t.Errorf("%d requests, want 1", calls.Load())
	}
}

func TestActorReadsWithTheTokenOfTheOwner(t *testing.T) {
	var calls atomic.Int32
	h := userServer(map[string]string{"Bearer " + token: "default-user", "Bearer " + ownerToken: "owner-user"}, &calls)
	w := newWriterTest(t, h, Options{Token: Token(token), OwnerTokens: []OwnerToken{{Owner: "Kitsunetrail", Token: Token(ownerToken)}}, Logins: &Logins{}})
	for repo, want := range map[string]string{"kitsunetrail/app": "owner-user", "example/app": "default-user"} {
		if got, err := w.Actor(context.Background(), repo); err != nil || got != want {
			t.Errorf("Actor(%s) = %q, %v, want %q", repo, got, err, want)
		}
	}
	if calls.Load() != 2 {
		t.Errorf("%d requests, want 2", calls.Load())
	}
}

func TestActorOfAnAnonymousRequestIsAnError(t *testing.T) {
	var calls atomic.Int32
	w := newWriterTest(t, userServer(nil, &calls), Options{})
	if _, err := w.Actor(context.Background(), "example/app"); !errors.Is(err, ErrAuthRequired) {
		t.Errorf("err = %v, want ErrAuthRequired", err)
	}
	if calls.Load() != 0 {
		t.Errorf("%d requests, want none", calls.Load())
	}
}

func TestActorFailuresAreNotRemembered(t *testing.T) {
	long := strings.Repeat("a", maxLoginChars+1)
	cases := map[string]struct {
		handler func(w http.ResponseWriter, r *http.Request)
		want    error
	}{
		"unauthorized": {func(w http.ResponseWriter, r *http.Request) { jsonResp(w, 401, `{"message":"Bad credentials"}`) }, ErrAuthRequired},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://example.invalid/user?t="+token)
			jsonResp(w, 302, `{}`)
		}, ErrBadResponse},
		"too large": {func(w http.ResponseWriter, r *http.Request) {
			jsonResp(w, 200, `{"login":"x","pad":"`+strings.Repeat("p", maxUserBytes)+`"}`)
		}, ErrTooLarge},
		"empty login":   {func(w http.ResponseWriter, r *http.Request) { jsonResp(w, 200, `{"login":""}`) }, ErrBadResponse},
		"long login":    {func(w http.ResponseWriter, r *http.Request) { jsonResp(w, 200, `{"login":"`+long+`"}`) }, ErrBadResponse},
		"not an object": {func(w http.ResponseWriter, r *http.Request) { jsonResp(w, 200, `[]`) }, ErrBadResponse},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			failing := true
			var calls atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				mu.Lock()
				f := failing
				mu.Unlock()
				if f {
					tc.handler(w, r)
					return
				}
				jsonResp(w, 200, `{"login":"octo"}`)
			})
			w := newWriterTest(t, h, Options{Token: Token(token), Logins: &Logins{}})
			_, err := w.Actor(context.Background(), "example/app")
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), token) {
				t.Errorf("the error holds the token: %v", err)
			}
			// The next call reads again, and succeeds.
			mu.Lock()
			failing = false
			mu.Unlock()
			got, err := w.Actor(context.Background(), "example/app")
			if err != nil || got != "octo" {
				t.Fatalf("after the failure: Actor = %q, %v", got, err)
			}
			if calls.Load() != 2 {
				t.Errorf("%d requests, want 2", calls.Load())
			}
		})
	}
}

func TestActorDoesNotUseTheRequestBudget(t *testing.T) {
	var calls atomic.Int32
	b := NewBudget(5)
	w := newWriterTest(t, userServer(map[string]string{"Bearer " + token: "octo"}, &calls), Options{Token: Token(token), Budget: b})
	if _, err := w.Actor(context.Background(), "example/app"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || b.Used() != 0 || b.Remaining() != 5 {
		t.Errorf("requests %d, budget used %d remaining %d", calls.Load(), b.Used(), b.Remaining())
	}
	// An exhausted budget does not stop the read either.
	w = newWriterTest(t, userServer(map[string]string{"Bearer " + token: "octo"}, &calls), Options{Token: Token(token), Budget: NewBudget(0)})
	if got, err := w.Actor(context.Background(), "example/app"); err != nil || got != "octo" {
		t.Errorf("Actor = %q, %v", got, err)
	}
}

func TestActorRejectsAnInvalidRepository(t *testing.T) {
	w := newWriterTest(t, http.NotFoundHandler(), Options{Token: Token(token)})
	if _, err := w.Actor(context.Background(), "nope"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("err = %v, want ErrInvalidInput", err)
	}
}

func TestLoginsIsSafeForConcurrentUse(t *testing.T) {
	var l Logins
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.put("Bearer a", "x")
			if v, ok := l.get("Bearer a"); !ok || v != "x" {
				t.Errorf("get = %q, %v", v, ok)
			}
			if _, ok := l.get("Bearer b"); ok {
				t.Error("an unknown credential has a login")
			}
		}()
	}
	wg.Wait()
}

func TestActorDoesNotFollowARedirectInsideTheHost(t *testing.T) {
	var user, elsewhere atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" {
			user.Add(1)
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		elsewhere.Add(1)
		jsonResp(w, 200, `{"login":"octo"}`)
	})
	w := newWriterTest(t, h, Options{Token: Token(token), Logins: &Logins{}})
	_, err := w.Actor(context.Background(), "example/app")
	if !errors.Is(err, ErrBadResponse) {
		t.Errorf("err = %v, want ErrBadResponse", err)
	}
	if user.Load() != 1 || elsewhere.Load() != 0 {
		t.Errorf("/user %d times, the redirect target %d times, want 1 and 0", user.Load(), elsewhere.Load())
	}
}

// A transport error can carry text that came from elsewhere; the token is
// masked in it.
func TestActorErrorsMaskTheToken(t *testing.T) {
	w := newWriterTest(t, http.NotFoundHandler(), Options{
		Token: Token(token),
		Resolver: func(context.Context, string) ([]net.IP, error) {
			return nil, errors.New("lookup failed for " + token)
		},
	})
	w.c.setBase("https://gh.invalid")
	_, err := w.Actor(context.Background(), "example/app")
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), token) {
		t.Errorf("the error holds the token: %v", err)
	}
	if !strings.Contains(err.Error(), "lookup failed") {
		t.Errorf("the error is not the resolver's, so the test checks nothing: %v", err)
	}
}
