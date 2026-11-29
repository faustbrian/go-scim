package scimpostgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// ManagedConnectionCookieDeleter opts managed deletion into native cookie
// sessions with a stored synchronizer. It borrows the service for concurrent,
// bounded calls. HTTP origin, HTTPS, and cookie policy remain transport-owned.
// A zero value is invalid. Construction does not change bearer operations.
type ManagedConnectionCookieDeleter struct {
	service *ManagedConnectionService
	keys    []session.CSRFKey
}

// NewManagedConnectionCookieDeleter snapshots 1..64 uniquely versioned,
// dedicated synchronizer keys without IO. Retain each key for the lifetime of
// the sessions that name its version. No alternate key version is tried.
func NewManagedConnectionCookieDeleter(service *ManagedConnectionService, keys []session.CSRFKey) (*ManagedConnectionCookieDeleter, error) {
	retained, err := snapshotManagedCookieKeys(service, keys)
	if err != nil {
		return nil, err
	}
	return &ManagedConnectionCookieDeleter{service: service, keys: retained}, nil
}

// ConnectionDeleteCookie checks the native cookie session and named stored
// synchronizer before admission or recovery. Apply, final Work and disclosure
// require the original session. A confirmed result represents local denial
// and the original cascade, not completed cleanup. Raw credentials are not
// retained in command intent, sealed input, audit or lifecycle evidence.
func (d *ManagedConnectionCookieDeleter) ConnectionDeleteCookie(ctx context.Context, request ConnectionDeleteRequest, token session.CSRFToken) (scim.ConnectionDeleteResult, error) {
	if d == nil || d.service == nil || ctx == nil {
		return scim.ConnectionDeleteResult{}, ErrInvalidConfiguration
	}
	return d.service.connectionDelete(ctx, request, &managedCookieAuthority{token: token, keys: d.keys})
}

// ConnectionDeleteCookieRateActor returns only the current authenticated actor
// after cookie-mode freshness and synchronizer checks. It grants no deletion
// authority and does not access a target, command journal or mutation.
func (d *ManagedConnectionCookieDeleter) ConnectionDeleteCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	if d == nil || d.service == nil || ctx == nil {
		return "", ErrInvalidConfiguration
	}
	return managedCookieRateActor(ctx, d.service, d.keys, auth, token)
}

// Format redacts retained synchronizer keys.
func (ManagedConnectionCookieDeleter) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimpostgres.ManagedConnectionCookieDeleter(redacted)"))
}

// MarshalJSON rejects exporting runtime composition and key custody.
func (ManagedConnectionCookieDeleter) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
