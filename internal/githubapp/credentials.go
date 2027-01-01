package githubapp

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// gateWaitHook is a test hook called when a request finds an issuance for its
// owner already running and is about to wait for it.
var gateWaitHook func()

// tokenRefreshMargin is how long before an installation access token expires
// a new one is requested instead of using it again.
const tokenRefreshMargin = 5 * time.Minute

// Issuer makes the requests that turn an app's JWT into an installation
// access token. *github.AppAPI is one.
type Issuer interface {
	Installation(ctx context.Context, jwt, owner, ownerType string) (int64, error)
	InstallationToken(ctx context.Context, jwt string, id int64) (github.InstallationToken, error)
	App(ctx context.Context, jwt string) (github.AppInfo, error)
}

// CredentialsOptions configures NewCredentials.
type CredentialsOptions struct {
	// Store holds the app registrations.
	Store Store
	// Fallback is what an owner without a registration is sent with. Nil means
	// anonymous requests.
	Fallback github.Credentials
	// Issuer requests installation access tokens.
	Issuer Issuer
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Credentials implements github.Credentials with installation access tokens
// for the owners that have a registered app, and Fallback for the others.
//
// The registrations are read once per cycle (see BeginCycle) and the result,
// an error included, holds until the next one. An owner with a registration
// is never sent with Fallback or anonymously, so a failure to obtain a token
// stops the requests for that owner instead of widening what they are sent
// with. After a failed issuance the same answer is given for the rest of the
// cycle, and the next cycle starts again from the installation lookup.
//
// All state sits behind closures: fmt prints unexported fields without
// calling their methods, but prints a func only as an address, so no token,
// JWT or key is reachable by printing a *Credentials.
type Credentials struct {
	authorization func(ctx context.Context, owner string) (string, error)
	secrets       func() []string
	beginCycle    func()
	registration  func(owner string) (Registration, bool, error)
	actor         func(owner string) (string, bool, error)
	perOwner      func() bool
	ownerCount    func() int // for tests: how many owners have state
	permissions   func(ctx context.Context, owner string) (map[string]string, error)
	appPerms      func(ctx context.Context, owner string) (map[string]string, error)
	renew         func(owner string)
}

// NewCredentials returns Credentials over o.
func NewCredentials(o CredentialsOptions) *Credentials {
	s := &credState{
		store:    o.Store,
		fallback: o.Fallback,
		issuer:   o.Issuer,
		now:      o.Now,
		cycle:    1,
		owners:   map[string]*ownerState{},
	}
	if s.now == nil {
		s.now = time.Now
	}
	return &Credentials{
		authorization: s.authorization,
		secrets:       s.secretValues,
		beginCycle:    s.begin,
		registration:  s.lookupRegistration,
		actor:         s.actor,
		perOwner:      s.perOwnerNow,
		ownerCount:    s.countOwners,
		permissions:   s.tokenPermissions,
		appPerms:      s.appPermissions,
		renew:         s.renewToken,
	}
}

// Authorization implements github.Credentials.
func (c *Credentials) Authorization(ctx context.Context, owner string) (string, error) {
	return c.authorization(ctx, owner)
}

// Secrets implements github.Credentials. It returns the values of Fallback
// and every token and JWT issued that may still be in use, as a copy.
func (c *Credentials) Secrets() []string { return c.secrets() }

// PerOwner implements github.Credentials. The choice depends on the owner
// whenever any app is registered, or the registrations could not be looked
// at. When none is registered the choice is Fallback's, so a request to a
// URL that names no owner is sent as it was before apps existed. The answer
// holds for the cycle it is given in.
func (c *Credentials) PerOwner() bool { return c.perOwner() }

// BeginCycle starts a new cycle: the registrations are read again on the next
// request, whether any exists is looked at again, and issued values that
// have expired are no longer reported by Secrets.
func (c *Credentials) BeginCycle() { c.beginCycle() }

// Permissions returns the permissions the installation access token of owner
// was granted, as a copy, obtaining a token first when there is none in use
// (as Authorization does). It returns nil, nil for an owner with no
// registered app. A failure to obtain the token is a *github.CredentialError.
// The request it may make is not counted against any budget.
func (c *Credentials) Permissions(ctx context.Context, owner string) (map[string]string, error) {
	return c.permissions(ctx, owner)
}

// AppPermissions returns the permissions the registered app of owner is
// given, as GitHub's description of the app says, which an installation may
// not have been granted yet. It returns nil, nil for an owner with no
// registered app. The answer is not remembered. A failure is a
// *github.CredentialError.
func (c *Credentials) AppPermissions(ctx context.Context, owner string) (map[string]string, error) {
	return c.appPerms(ctx, owner)
}

// Renew throws away the installation access token held for owner, so that
// the next request obtains a new one with the permissions the installation
// has by then. The installation's ID is kept.
func (c *Credentials) Renew(owner string) { c.renew(owner) }

// Registration returns the registration of owner as read in this cycle,
// reading it first when it has not been read yet. The bool is false when the
// owner has none. A registration that could not be read is the error.
func (c *Credentials) Registration(owner string) (Registration, bool, error) {
	return c.registration(owner)
}

// Actor implements github.ActorNamer. The writes to the repositories of an
// owner with a registered app are made as the app's bot account, whose login
// is the app's slug followed by "[bot]". For any other owner Fallback is
// asked when it can tell; otherwise the login is not known. A registration
// that could not be read is the error.
func (c *Credentials) Actor(owner string) (string, bool, error) { return c.actor(owner) }

var _ github.ActorNamer = (*Credentials)(nil)

type issuedSecret struct {
	value string
	until time.Time
}

// ownerState is what is known about one owner. Fields after look and gate are
// guarded by credState.mu.
type ownerState struct {
	look sync.Mutex    // serializes reading the registration (a short file read)
	gate chan struct{} // holds one token while an issuance for this owner runs

	lookedCycle uint64
	reg         Registration
	key         *rsa.PrivateKey
	registered  bool
	lookErr     error

	// The identity the installation ID and the token belong to; identGen
	// changes when they are thrown away.
	haveIdent bool
	identApp  int64
	identType string
	identPub  *rsa.PublicKey
	identGen  uint64

	instID  int64
	token   string
	expires time.Time
	perms   map[string]string // what the token was granted

	failCycle uint64
	failErr   *github.CredentialError
}

// forget throws away what was obtained for the registration the owner had.
// The caller holds credState.mu.
func (st *ownerState) forget() {
	st.haveIdent, st.identApp, st.identType, st.identPub = false, 0, "", nil
	st.identGen++
	st.instID, st.token, st.expires, st.perms = 0, "", time.Time{}, nil
	st.failCycle, st.failErr = 0, nil
}

type credState struct {
	store    Store
	fallback github.Credentials
	issuer   Issuer
	now      func() time.Time

	mu     sync.Mutex
	cycle  uint64
	owners map[string]*ownerState
	issued []issuedSecret

	// Whether the store holds any registration, as looked at in anyCycle.
	anyCycle uint64
	anyReg   bool
	// foundCycle is the cycle in which the look at an owner found a
	// registration; it differs from the current cycle until one is found.
	foundCycle uint64
}

func (s *credState) ownerState(name string) *ownerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.owners[name]
	if st == nil {
		st = &ownerState{gate: make(chan struct{}, 1)}
		s.owners[name] = st
	}
	return st
}

// begin starts a new cycle and looks at whether any registration exists.
func (s *credState) begin() {
	s.startCycle()
	s.hasRegistrations()
}

func (s *credState) startCycle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cycle++
	now := s.now()
	kept := s.issued[:0]
	for _, v := range s.issued {
		if !v.until.Before(now) {
			kept = append(kept, v)
		}
	}
	for i := len(kept); i < len(s.issued); i++ {
		s.issued[i] = issuedSecret{}
	}
	s.issued = kept
	// Drop what an owner no longer needs: an expired token, and the whole
	// state of an owner that has neither a token nor an installation ID and
	// is not being worked on. This keeps the keys of owners touched once (a
	// redirect target, say) from being held for good.
	for name, st := range s.owners {
		if st.token != "" && !now.Before(st.expires) {
			st.token, st.expires, st.perms = "", time.Time{}, nil
		}
		if st.token != "" || st.instID != 0 || len(st.gate) != 0 {
			continue
		}
		if !st.look.TryLock() {
			continue
		}
		st.look.Unlock()
		delete(s.owners, name)
	}
}

// hasRegistrations reports whether any app is registered, looked at once per
// cycle. A store that cannot be looked at counts as having registrations, so
// that the choice stays per owner and no request is widened.
func (s *credState) hasRegistrations() bool {
	s.mu.Lock()
	if s.anyCycle == s.cycle {
		v := s.anyReg
		s.mu.Unlock()
		return v
	}
	cyc := s.cycle
	s.mu.Unlock()
	has, err := s.store.Any()
	if err != nil {
		has = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cycle == cyc {
		s.anyCycle, s.anyReg = cyc, has
	}
	return has
}

func (s *credState) perOwnerNow() bool {
	if s.hasRegistrations() {
		return true
	}
	return s.fallback != nil && s.fallback.PerOwner()
}

func (s *credState) countOwners() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.owners)
}

func (s *credState) secretValues() []string {
	var out []string
	if s.fallback != nil {
		out = append(out, s.fallback.Secrets()...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.issued {
		out = append(out, v.value)
	}
	return out
}

// addSecret records a value to mask until the given time. The caller holds
// credState.mu.
func (s *credState) addSecret(value string, until time.Time) {
	for i := range s.issued {
		if s.issued[i].value == value {
			if until.After(s.issued[i].until) {
				s.issued[i].until = until
			}
			return
		}
	}
	s.issued = append(s.issued, issuedSecret{value, until})
}

// ensureLooked reads the registration of name when it has not been read in
// this cycle.
func (s *credState) ensureLooked(st *ownerState, name string) {
	st.look.Lock()
	defer st.look.Unlock()
	s.mu.Lock()
	cyc := s.cycle
	done := st.lookedCycle == cyc
	s.mu.Unlock()
	if done {
		return
	}
	reg, key, ok, err := s.store.Lookup(name)
	rk := key.RSA()
	if err == nil && ok && rk == nil {
		err = errors.New("registration has no key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st.lookedCycle, st.lookErr = cyc, err
	st.registered, st.reg, st.key = false, Registration{}, nil
	if err != nil {
		return
	}
	if !ok {
		st.forget()
		return
	}
	st.registered, st.reg, st.key = true, reg, rk
	if st.haveIdent && (st.identApp != reg.AppID || st.identType != reg.OwnerType || !st.identPub.Equal(&rk.PublicKey)) {
		st.forget()
	}
	s.foundCycle = cyc
	st.haveIdent, st.identApp, st.identType, st.identPub = true, reg.AppID, reg.OwnerType, &rk.PublicKey
}

func invalidOwnerError(owner string) *github.CredentialError {
	return &github.CredentialError{Owner: owner, Reason: "the owner name is not a valid account name"}
}

func (s *credState) lookupRegistration(owner string) (Registration, bool, error) {
	if owner == "" {
		return Registration{}, false, nil
	}
	if !github.ValidOwner(owner) {
		return Registration{}, false, invalidOwnerError(owner)
	}
	name := strings.ToLower(owner)
	st := s.ownerState(name)
	s.ensureLooked(st, name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.lookErr != nil {
		return Registration{}, false, st.lookErr
	}
	return st.reg, st.registered, nil
}

func (s *credState) actor(owner string) (string, bool, error) {
	reg, ok, err := s.lookupRegistration(owner)
	if err != nil {
		return "", false, err
	}
	if ok {
		return reg.Slug + "[bot]", true, nil
	}
	if an, isNamer := s.fallback.(github.ActorNamer); isNamer {
		return an.Actor(owner)
	}
	return "", false, nil
}

func copyPerms(p map[string]string) map[string]string {
	out := make(map[string]string, len(p))
	for k, v := range p {
		out[k] = v
	}
	return out
}

func (s *credState) tokenPermissions(ctx context.Context, owner string) (map[string]string, error) {
	_, registered, err := s.lookupRegistration(owner)
	if err != nil {
		return nil, err
	}
	if !registered {
		return nil, nil
	}
	if _, err := s.authorization(ctx, owner); err != nil {
		return nil, err
	}
	st := s.ownerState(strings.ToLower(owner))
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.token == "" {
		// The token was dropped between the two steps.
		return nil, &github.CredentialError{Owner: owner, Reason: "the installation access token is no longer held"}
	}
	return copyPerms(st.perms), nil
}

func (s *credState) appPermissions(ctx context.Context, owner string) (map[string]string, error) {
	reg, registered, err := s.lookupRegistration(owner)
	if err != nil {
		return nil, err
	}
	if !registered {
		return nil, nil
	}
	st := s.ownerState(strings.ToLower(owner))
	s.mu.Lock()
	key := st.key
	s.mu.Unlock()
	fail := func(err error) (map[string]string, error) {
		return nil, &github.CredentialError{Owner: owner, Reason: appInfoReason(err)}
	}
	jwt, jwtExp, err := signJWT(reg.AppID, key, s.now())
	if err != nil {
		return fail(errSign)
	}
	s.mu.Lock()
	s.addSecret(jwt, jwtExp)
	s.mu.Unlock()
	info, err := s.issuer.App(ctx, jwt)
	if err != nil {
		return fail(err)
	}
	return copyPerms(info.Permissions), nil
}

func (s *credState) renewToken(owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.owners[strings.ToLower(owner)]; st != nil {
		st.token, st.expires, st.perms = "", time.Time{}, nil
	}
}

func (s *credState) fallbackAuthorization(ctx context.Context, owner string) (string, error) {
	if s.fallback == nil {
		return "", nil
	}
	return s.fallback.Authorization(ctx, owner)
}

type outcome int

const (
	undecided outcome = iota
	useFallback
	answered
)

// decide answers from what is known in this cycle, without any request. The
// caller holds credState.mu.
func (s *credState) decide(st *ownerState, owner string) (outcome, string, error) {
	if st.lookedCycle != s.cycle {
		return undecided, "", nil
	}
	switch {
	case st.lookErr != nil:
		return answered, "", &github.CredentialError{Owner: owner, Reason: fmt.Sprintf(
			"the app registration of this owner could not be read; run \"kestrelynx github unregister %s\" and register again", strings.ToLower(owner))}
	case !st.registered:
		return useFallback, "", nil
	case st.failCycle == s.cycle && st.failErr != nil:
		e := *st.failErr
		return answered, "", &e
	case st.token != "" && s.now().Before(st.expires.Add(-tokenRefreshMargin)):
		return answered, "Bearer " + st.token, nil
	}
	return undecided, "", nil
}

func (s *credState) authorization(ctx context.Context, owner string) (string, error) {
	if owner == "" {
		// No owner to choose for. With no app registered the request is the
		// fallback's, as it was before apps existed. A registration found
		// since the cycle began means the request may be one that was sent
		// as an app, and a destination with no owner gets no credential.
		if s.hasRegistrations() {
			return "", nil
		}
		s.mu.Lock()
		found := s.foundCycle == s.cycle
		s.mu.Unlock()
		if found {
			return "", &github.CredentialError{Owner: owner, Reason: "no credential can be chosen for a destination whose owner is not known"}
		}
		return s.fallbackAuthorization(ctx, "")
	}
	if !github.ValidOwner(owner) {
		return "", invalidOwnerError(owner)
	}
	name := strings.ToLower(owner)
	st := s.ownerState(name)

	if out, a, err := s.decideLocked(st, owner); out != undecided {
		return s.finish(ctx, owner, out, a, err)
	}
	s.ensureLooked(st, name)
	if out, a, err := s.decideLocked(st, owner); out != undecided {
		return s.finish(ctx, owner, out, a, err)
	}

	// Issue, one owner at a time; others do not wait for this owner.
	select {
	case st.gate <- struct{}{}:
	default:
		if gateWaitHook != nil {
			gateWaitHook()
		}
		select {
		case st.gate <- struct{}{}:
		case <-ctx.Done():
			// Nothing was started, so nothing is remembered.
			return "", &github.CredentialError{Owner: owner, Reason: "the request ended before an installation access token was obtained"}
		}
	}
	defer func() { <-st.gate }()
	s.ensureLooked(st, name)
	if out, a, err := s.decideLocked(st, owner); out != undecided {
		return s.finish(ctx, owner, out, a, err)
	}
	return s.issue(ctx, st, owner)
}

func (s *credState) decideLocked(st *ownerState, owner string) (outcome, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.decide(st, owner)
}

func (s *credState) finish(ctx context.Context, owner string, out outcome, a string, err error) (string, error) {
	if out == useFallback {
		return s.fallbackAuthorization(ctx, owner)
	}
	return a, err
}

// issue obtains a new installation access token. The caller holds st.gate.
func (s *credState) issue(ctx context.Context, st *ownerState, owner string) (string, error) {
	s.mu.Lock()
	reg, key, instID, gen, cyc := st.reg, st.key, st.instID, st.identGen, st.lookedCycle
	s.mu.Unlock()

	fail := func(err error) (string, error) {
		ce := &github.CredentialError{Owner: owner, Reason: issueReason(err)}
		s.mu.Lock()
		defer s.mu.Unlock()
		if st.identGen == gen {
			st.instID, st.token, st.expires, st.perms = 0, "", time.Time{}, nil
			st.failCycle, st.failErr = cyc, ce
		}
		e := *ce
		return "", &e
	}

	now := s.now()
	jwt, jwtExp, err := signJWT(reg.AppID, key, now)
	if err != nil {
		return fail(errSign)
	}
	s.mu.Lock()
	s.addSecret(jwt, jwtExp)
	s.mu.Unlock()

	if instID == 0 {
		if instID, err = s.issuer.Installation(ctx, jwt, reg.Owner, reg.OwnerType); err != nil {
			return fail(err)
		}
	}
	tok, err := s.issuer.InstallationToken(ctx, jwt, instID)
	if err != nil {
		return fail(err)
	}
	value := tok.Token.Value()
	if value == "" {
		return fail(github.ErrBadResponse)
	}
	s.mu.Lock()
	s.addSecret(value, tok.ExpiresAt)
	s.mu.Unlock()
	if !tok.ExpiresAt.After(s.now().Add(tokenRefreshMargin)) {
		return fail(errShortLived)
	}
	s.mu.Lock()
	if st.identGen == gen {
		st.instID, st.token, st.expires, st.perms = instID, value, tok.ExpiresAt, copyPerms(tok.Permissions)
	}
	s.mu.Unlock()
	return "Bearer " + value, nil
}

var (
	errSign       = errors.New("sign")
	errShortLived = errors.New("short lived")
)

// issueReason is the text of a CredentialError for a failed issuance. It is
// chosen by the kind of err and never quotes it. An issuance may ask GitHub
// for the installation first, so no text says which request failed.
func issueReason(err error) string {
	var se *github.StatusError
	switch {
	case errors.Is(err, errSign):
		return "the app's JWT could not be signed with its private key; run \"kestrelynx github unregister <owner>\" and register again"
	case errors.Is(err, errShortLived):
		return "GitHub issued an installation access token that is about to expire"
	case errors.Is(err, github.ErrAppUnauthorized):
		return "GitHub refused the app's signature; check that the clock of this host is right and that the app's private key has not been revoked"
	case errors.Is(err, github.ErrInstallationNotFound):
		return "the app is not installed on this owner"
	case errors.Is(err, github.ErrInstallationSuspended):
		return "the app's installation on this owner is suspended"
	case errors.Is(err, github.ErrRateLimited):
		return "GitHub is rate limiting; no installation access token could be obtained"
	case errors.Is(err, github.ErrForbidden):
		return "GitHub answered HTTP 403 while an installation access token was being obtained"
	case errors.As(err, &se):
		return fmt.Sprintf("GitHub answered HTTP %d while an installation access token was being obtained", se.Status)
	case errors.Is(err, github.ErrBadResponse), errors.Is(err, github.ErrTooLarge):
		return "an answer of GitHub could not be used while an installation access token was being obtained"
	case errors.Is(err, github.ErrForbiddenAddress):
		return "the connection to GitHub was refused because its address is not a public one"
	}
	return "no installation access token could be obtained from GitHub"
}

// appInfoReason is the text of a CredentialError for a failed read of the
// app's own description. It is chosen by the kind of err and never quotes it.
func appInfoReason(err error) string {
	var se *github.StatusError
	switch {
	case errors.Is(err, errSign):
		return "the app's JWT could not be signed with its private key; run \"kestrelynx github unregister <owner>\" and register again"
	case errors.Is(err, github.ErrAppUnauthorized):
		return "GitHub refused the app's signature; check that the clock of this host is right and that the app's private key has not been revoked"
	case errors.Is(err, github.ErrRateLimited):
		return "GitHub is rate limiting; the app's permissions could not be read"
	case errors.Is(err, github.ErrForbidden):
		return "GitHub answered HTTP 403 when the app's permissions were read"
	case errors.As(err, &se):
		return fmt.Sprintf("GitHub answered HTTP %d when the app's permissions were read", se.Status)
	case errors.Is(err, github.ErrBadResponse), errors.Is(err, github.ErrTooLarge):
		return "GitHub's description of the app could not be used"
	case errors.Is(err, github.ErrForbiddenAddress):
		return "the connection to GitHub was refused because its address is not a public one"
	}
	return "the app's permissions could not be read from GitHub"
}
