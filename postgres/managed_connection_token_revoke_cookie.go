package scimpostgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// ManagedConnectionCookieTokenRevoker opts only named managed token revocation
// into native cookie-session and stored synchronizer authority. It borrows the
// service and snapshots immutable keys for concurrent bounded calls, starting
// no goroutines. HTTP origin, HTTPS and cookie policy remain transport-owned.
// Zero is invalid. Construction leaves existing bearer operations unchanged.
type ManagedConnectionCookieTokenRevoker struct {
	service *ManagedConnectionService
	keys    []session.CSRFKey
}

// NewManagedConnectionCookieTokenRevoker snapshots 1..64 uniquely versioned,
// dedicated synchronizer keys without IO. Only the exact version named by the
// stored session can authorize a call; retain keys for those sessions' lifetime.
func NewManagedConnectionCookieTokenRevoker(service *ManagedConnectionService, keys []session.CSRFKey) (*ManagedConnectionCookieTokenRevoker, error) {
	retained, err := snapshotManagedCookieKeys(service, keys)
	if err != nil {
		return nil, err
	}
	return &ManagedConnectionCookieTokenRevoker{service: service, keys: retained}, nil
}

// PrepareConnectionTokenRevokeCookie requires the current native cookie and
// its stored synchronizer before preparing or recovering one original command.
// It returns no credential or client retry key and cannot renew authority.
func (r *ManagedConnectionCookieTokenRevoker) PrepareConnectionTokenRevokeCookie(ctx context.Context, request ConnectionTokenRevokePreparationRequest, token session.CSRFToken) (identity.Command, error) {
	if r == nil || r.service == nil || ctx == nil {
		return identity.Command{}, ErrInvalidConfiguration
	}
	return r.service.prepareConnectionTokenRevoke(ctx, request, &managedCookieAuthority{token: token, keys: r.keys})
}

// ConnectionTokenRevokeCookie withdraws only the named original bearer, with
// fresh credential-policy permission and native cookie synchronizer fences in
// the same Work. Exact retries return the original no-secret propagation result
// only under current original-session authority. It never issues a successor.
func (r *ManagedConnectionCookieTokenRevoker) ConnectionTokenRevokeCookie(ctx context.Context, request ConnectionTokenRevokeRequest, token session.CSRFToken) (ConnectionTokenRevokeResult, error) {
	if r == nil || r.service == nil || ctx == nil {
		return ConnectionTokenRevokeResult{}, ErrInvalidConfiguration
	}
	return r.service.connectionTokenRevoke(ctx, request, &managedCookieAuthority{token: token, keys: r.keys})
}

// ConnectionTokenRevokeCookieRateActor resolves only the current native cookie
// actor after freshness and synchronizer checks. It grants no organization
// permission and performs no target, journal, reservation or mutation work.
func (r *ManagedConnectionCookieTokenRevoker) ConnectionTokenRevokeCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	if r == nil || r.service == nil || ctx == nil {
		return "", ErrInvalidConfiguration
	}
	return managedCookieRateActor(ctx, r.service, r.keys, auth, token)
}

func (p *managedTokenRevokePhase) requireCookieOriginalSession(input managedTokenRevokeInput) error {
	if p.cookie == nil {
		return nil
	}
	fingerprint, err := managedCreateSessionFingerprint(p.admin.session.Session)
	if err != nil || fingerprint != input.Authority.SessionFingerprint {
		return identity.ForbiddenError{}
	}
	return requireManagedTokenRevokeFreshness(p.admin, time.Now().UTC())
}

// Format prevents diagnostic traversal of retained synchronizer custody.
func (ManagedConnectionCookieTokenRevoker) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimpostgres.ManagedConnectionCookieTokenRevoker(redacted)"))
}

// MarshalJSON rejects exporting runtime composition and synchronizer keys.
func (ManagedConnectionCookieTokenRevoker) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
