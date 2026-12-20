package github

import (
	"context"
	"fmt"
	"strings"
)

// Credentials chooses what a request to an owner's repositories is sent with.
//
// Implementations are safe for concurrent use. PerOwner returns the same
// value for the whole of a cycle; a Client reads it when it is made and uses
// that value for its life, so a Client is made in the cycle it serves. When Authorization wants to say why
// it failed, it returns a *CredentialError whose Reason holds no secret; the
// text of any other error is dropped.
type Credentials interface {
	// Authorization returns the Authorization header value for a request to a
	// repository of owner, or "" for an anonymous request. An error means no
	// request may be sent for this owner.
	Authorization(ctx context.Context, owner string) (string, error)
	// Secrets returns every credential value that may have been sent, for masking.
	Secrets() []string
	// PerOwner reports whether the choice depends on the owner, now.
	PerOwner() bool
}

// ActorNamer is implemented by credentials that know, without asking GitHub,
// the login their writes to an owner's repositories are made as.
type ActorNamer interface {
	Actor(owner string) (login string, known bool, err error)
}

// CredentialError reports that no credential could be obtained for an owner,
// so the request was not sent. It matches ErrAuthRequired.
type CredentialError struct {
	Owner  string
	Reason string // already free of secrets
}

func (e *CredentialError) Error() string {
	return fmt.Sprintf("github: no credential for %q: %s", e.Owner, e.Reason)
}

// Is reports a match with ErrAuthRequired. The error deliberately has no
// Unwrap: the error that caused it may carry credential material.
func (e *CredentialError) Is(target error) bool { return target == ErrAuthRequired }

// staticCredentials holds its values only in closures: fmt prints unexported
// fields without calling their methods (a bad verb even prints a pointer's
// target), but it prints a func only as an address, so the values stay out of
// anything printed.
type staticCredentials struct {
	auth     func(owner string) string
	secrets  func() []string
	perOwner bool
}

// StaticCredentials returns the credentials of fixed tokens: the owner's own
// token when one is listed (owners compare case-insensitively, as GitHub names
// do), otherwise def, which may be empty for anonymous access. A listed token
// that is empty is ignored.
func StaticCredentials(def Token, owners []OwnerToken) Credentials {
	byOwner := map[string]string{}
	var all []string
	if def != "" {
		all = append(all, def.Value())
	}
	perOwner := false
	for _, o := range owners {
		if o.Token == "" {
			continue
		}
		perOwner = true
		byOwner[strings.ToLower(o.Owner)] = "Bearer " + o.Token.Value()
		all = append(all, o.Token.Value())
	}
	fallback := ""
	if def != "" {
		fallback = "Bearer " + def.Value()
	}
	return &staticCredentials{
		auth: func(owner string) string {
			if v, ok := byOwner[strings.ToLower(owner)]; ok && owner != "" {
				return v
			}
			return fallback
		},
		secrets:  func() []string { return append([]string(nil), all...) },
		perOwner: perOwner,
	}
}

func (s *staticCredentials) Authorization(_ context.Context, owner string) (string, error) {
	return s.auth(owner), nil
}

func (s *staticCredentials) Secrets() []string { return s.secrets() }

func (s *staticCredentials) PerOwner() bool { return s.perOwner }
