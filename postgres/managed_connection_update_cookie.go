package scimpostgres

import (
	"context"
	"fmt"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// ManagedConnectionCookieUpdater opts only managed mapping updates into native
// cookie-session and synchronizer authority. The service, primary pool and
// immutable keys are borrowed for each bounded call; it starts no goroutines.
// HTTP origin, host, HTTPS and cookie policy remain the transport owner's job.
// Zero is invalid. Existing bearer operations are not changed by construction.
type ManagedConnectionCookieUpdater struct {
	service *ManagedConnectionService
	keys    []session.CSRFKey
}

// NewManagedConnectionCookieUpdater snapshots 1..64 retained, uniquely versioned
// dedicated synchronizer keys without IO. Only the current stored state's named
// version can be used; keys must outlive every session issued under that version.
func NewManagedConnectionCookieUpdater(service *ManagedConnectionService, keys []session.CSRFKey) (*ManagedConnectionCookieUpdater, error) {
	retained, err := snapshotManagedCookieKeys(service, keys)
	if err != nil {
		return nil, err
	}
	return &ManagedConnectionCookieUpdater{service: service, keys: retained}, nil
}

func snapshotManagedCookieKeys(service *ManagedConnectionService, keys []session.CSRFKey) ([]session.CSRFKey, error) {
	if service == nil || service.writer == nil || len(keys) < 1 || len(keys) > 64 {
		return nil, ErrInvalidConfiguration
	}
	for i, key := range keys {
		if key.Version() == 0 {
			return nil, ErrInvalidConfiguration
		}
		for _, previous := range keys[:i] {
			if previous.Version() == key.Version() {
				return nil, ErrInvalidConfiguration
			}
		}
	}
	return slices.Clone(keys), nil
}

// ConnectionUpdateCookie uses current native cookie authority and the exact
// synchronizer before keyed admission or recovery. It retains ConnectionUpdate's
// atomic mapping-only effect and redacted result. The same Work fences the
// command-frozen original session at Apply and final commit; raw synchronizer
// custody never enters the request intent, sealed input, audit or lifecycle.
func (u *ManagedConnectionCookieUpdater) ConnectionUpdateCookie(ctx context.Context, request ConnectionUpdateRequest, token session.CSRFToken) (ConnectionUpdateResult, error) {
	if u == nil || u.service == nil || ctx == nil {
		return ConnectionUpdateResult{}, ErrInvalidConfiguration
	}
	return u.service.connectionUpdate(ctx, request, &managedUpdateCookieAuthority{token: token, keys: u.keys})
}

// ConnectionUpdateCookieRateActor returns only the current authenticated actor
// after cookie-mode native lookup, freshness and named-key synchronizer checks.
// It grants no organization permission and performs no target, journal or write
// operation. The mutation independently repeats all applicable authority checks.
func (u *ManagedConnectionCookieUpdater) ConnectionUpdateCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	if u == nil || u.service == nil || ctx == nil {
		return "", ErrInvalidConfiguration
	}
	return managedCookieRateActor(ctx, u.service, u.keys, auth, token)
}

func managedCookieRateActor(ctx context.Context, service *ManagedConnectionService, keys []session.CSRFKey, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	ctx, cancel := context.WithTimeout(ctx, service.config.MaximumDuration)
	defer cancel()
	admin, err := service.authenticateManagedAdminTransport(ctx, auth, session.CredentialCookie)
	if err != nil {
		return "", err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return "", err
	}
	authority := managedCookieAuthority{token: token, keys: keys}
	if err := authority.requireCurrent(admin); err != nil {
		return "", err
	}
	return admin.user, nil
}

type managedUpdateCookieAuthority = managedCookieAuthority

type managedCookieAuthority struct {
	token session.CSRFToken
	keys  []session.CSRFKey
	key   session.CSRFKey
}

func (a *managedCookieAuthority) requireCurrent(admin managedAdmin) error {
	state, err := admin.session.Session.CSRFState().Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	binding := session.CSRFBinding{TenantID: admin.tenant, SessionID: admin.spec.SessionID, SessionVersion: admin.spec.Version}
	for _, key := range a.keys {
		if key.Version() != state.KeyVersion {
			continue
		}
		if admin.session.Session.CSRFState().Check(binding, a.token, key) != nil {
			return identity.ForbiddenError{}
		}
		a.key = key
		return nil
	}
	return identity.ForbiddenError{}
}

// Format prevents diagnostic traversal of retained synchronizer keys.
func (ManagedConnectionCookieUpdater) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.ManagedConnectionCookieUpdater(redacted)"))
}

// MarshalJSON rejects implicit export of runtime composition and key custody.
func (ManagedConnectionCookieUpdater) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
