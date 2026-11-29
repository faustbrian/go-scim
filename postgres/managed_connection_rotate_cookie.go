package scimpostgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// ManagedConnectionCookieRotator selects cookie-session synchronizer authority
// for the existing server-owned managed rotation. It shares canonical target
// identity with bearer rotation but cannot recover that transport's intent.
// It borrows the service and immutable keys, starts no goroutines and is safe
// for concurrent bounded calls. HTTP origin, HTTPS and cookie policy remain
// the transport owner's responsibility. Zero is invalid.
type ManagedConnectionCookieRotator struct {
	service *ManagedConnectionService
	keys    []session.CSRFKey
}

// NewManagedConnectionCookieRotator validates and snapshots 1..64 retained
// dedicated CSRF keys with unique positive versions without IO. Only the exact
// version named by the current stored session can authorize either method.
// Constructing this wrapper leaves every existing bearer operation unchanged.
func NewManagedConnectionCookieRotator(service *ManagedConnectionService, keys []session.CSRFKey) (*ManagedConnectionCookieRotator, error) {
	retained, err := snapshotManagedCookieKeys(service, keys)
	if err != nil {
		return nil, err
	}
	return &ManagedConnectionCookieRotator{service: service, keys: retained}, nil
}

// PrepareConnectionRotateCookie checks the actual native cookie session and
// its named stored synchronizer before canonical admission or replay. It
// retains only the original nonsecret input, returns no bearer and does not
// accept a client retry key. Retries cannot renew original authority.
func (r *ManagedConnectionCookieRotator) PrepareConnectionRotateCookie(ctx context.Context, request ConnectionRotatePreparationRequest, token session.CSRFToken) (identity.Command, error) {
	if r == nil || r.service == nil || ctx == nil {
		return identity.Command{}, ErrInvalidConfiguration
	}
	return r.service.prepareConnectionRotate(ctx, request, &managedCookieAuthority{token: token, keys: r.keys})
}

// ConnectionRotateCookie requires the exact cookie-prepared server command
// plus current native cookie and stored synchronizer authority. Apply and final
// commit fence its original session within the same native Work. Only a newly
// committed invocation reveals its successor; retry and uncertain recovery
// return metadata only. Token and key custody are never persisted or audited.
func (r *ManagedConnectionCookieRotator) ConnectionRotateCookie(ctx context.Context, request ConnectionRotateRequest, token session.CSRFToken) (ConnectionRotateResult, error) {
	if r == nil || r.service == nil || ctx == nil {
		return ConnectionRotateResult{}, ErrInvalidConfiguration
	}
	return r.service.connectionRotate(ctx, request, &managedCookieAuthority{token: token, keys: r.keys})
}

// ConnectionRotateCookieRateActor resolves only the current cookie actor after
// freshness and named-key synchronizer admission. It performs no target or
// journal IO, grants no organization permission and does not reserve anything.
// Preparation and mutation independently repeat all their authority checks.
func (r *ManagedConnectionCookieRotator) ConnectionRotateCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	if r == nil || r.service == nil || ctx == nil {
		return "", ErrInvalidConfiguration
	}
	return managedCookieRateActor(ctx, r.service, r.keys, auth, token)
}

func (p *managedRotatePhase) requireCookieOriginalSession(input managedRotateInput) error {
	if p.cookie == nil {
		return nil
	}
	fingerprint, err := managedCreateSessionFingerprint(p.admin.session.Session)
	if err != nil || fingerprint != input.Authority.SessionFingerprint {
		return identity.ForbiddenError{}
	}
	return requireManagedTokenRevokeFreshness(p.admin, time.Now().UTC())
}

func (p *managedRotatePhase) recheckAdmin(ctx context.Context) error {
	kind := session.CredentialBearer
	if p.cookie != nil {
		kind = session.CredentialCookie
	}
	if err := p.service.recheckManagedAdminTransport(ctx, p.request.Authentication, p.admin, p.view, "org:scim-write", kind); err != nil {
		return err
	}
	if p.cookie != nil {
		return requireManagedTokenRevokeFreshness(p.admin, time.Now().UTC())
	}
	return nil
}

// Format prevents traversal of retained synchronizer custody.
func (ManagedConnectionCookieRotator) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.ManagedConnectionCookieRotator(redacted)"))
}

// MarshalJSON rejects implicit runtime composition and key export.
func (ManagedConnectionCookieRotator) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
