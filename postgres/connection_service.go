package scimpostgres

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// ConnectionService adapts the closed root lifecycle to existing native owners.
// It borrows one transport request's actual administrator authentication; it
// caches no authorization. Construct it anew for each transport request/retry
// and do not retain it afterward. The native owners remain concurrency-safe and
// independently enforce current authority, original custody and deadlines.
type ConnectionService struct {
	native         *ManagedConnectionService
	authentication organization.Authentication
	reconciliation *ConnectionServiceCookieReconciliation
}

var _ scim.ConnectionService = (*ConnectionService)(nil)

// ConnectionServiceCookieReconciliation selects the existing cookie reconciler
// for one request's actual cookie, stored synchronizer and original retry key.
// Owner must borrow the same native service as the bearer methods, and both
// authentication bindings must name the same tenant. Neither binding conveys
// cached permission. The reconciler independently validates current authority.
type ConnectionServiceCookieReconciliation struct {
	Owner          *ManagedConnectionCookieReconciler
	Authentication organization.Authentication
	CSRFToken      session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
}

// NewConnectionService binds seven existing bearer operations without IO.
// Reconciliation is unavailable unless its explicit cookie binding is selected.
func NewConnectionService(native *ManagedConnectionService, auth organization.Authentication) (*ConnectionService, error) {
	if native == nil || native.pool == nil || native.pool.Raw() == nil || auth.Bearer.Token() == "" {
		return nil, ErrInvalidConfiguration
	}
	if _, err := identity.ParseSubjectID(string(auth.TenantID)); err != nil {
		return nil, ErrInvalidConfiguration
	}
	return &ConnectionService{native: native, authentication: auth}, nil
}

// NewConnectionServiceWithCookieReconciliation adds only the separately selected
// native cookie operation, retaining the exact existing selector and key. It
// copies the binding, performs no IO, and never substitutes bearer authority.
func NewConnectionServiceWithCookieReconciliation(native *ManagedConnectionService, auth organization.Authentication, binding ConnectionServiceCookieReconciliation) (*ConnectionService, error) {
	s, err := NewConnectionService(native, auth)
	if err != nil {
		return nil, err
	}
	if binding.Owner == nil || binding.Owner.service != native || binding.Authentication.TenantID != auth.TenantID ||
		binding.Authentication.Bearer.Token() == "" || binding.IdempotencyKey == (identity.IdempotencyKey{}) {
		return nil, ErrInvalidConfiguration
	}
	s.reconciliation = &binding
	return s, nil
}

func (s *ConnectionService) ready(ctx context.Context) bool {
	return s != nil && s.native != nil && ctx != nil
}

// ConnectionCreate delegates original keyed creation and reveal-once issuance.
func (s *ConnectionService) ConnectionCreate(ctx context.Context, r scim.ConnectionCreateRequest) (scim.ConnectionCreateResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionCreateResult{}, ErrInvalidConfiguration
	}
	out, err := s.native.ConnectionCreate(ctx, ConnectionCreateRequest{Authentication: s.authentication,
		OrganizationID: r.OrganizationID, ProviderID: r.ProviderID, Mappings: r.Mappings, IdempotencyKey: r.IdempotencyKey})
	if err != nil {
		return scim.ConnectionCreateResult{}, err
	}
	return scim.ConnectionCreateResult{Connection: out.Connection, Bearer: out.Bearer, TokenID: out.TokenID()}, nil
}

// ConnectionDelete delegates disable-first admission and original cascade read.
func (s *ConnectionService) ConnectionDelete(ctx context.Context, r scim.ConnectionDeleteRequest) (scim.ConnectionDeleteResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionDeleteResult{}, ErrInvalidConfiguration
	}
	return s.native.ConnectionDelete(ctx, ConnectionDeleteRequest{Authentication: s.authentication, Selector: r})
}

// ConnectionGet delegates the native current-authority administrative read.
func (s *ConnectionService) ConnectionGet(ctx context.Context, r scim.ConnectionGetRequest) (scim.ConnectionGetResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionGetResult{}, ErrInvalidConfiguration
	}
	out, err := s.native.ConnectionGet(ctx, ConnectionGetRequest{Authentication: s.authentication, ConnectionID: r.ConnectionID})
	if err != nil {
		return scim.ConnectionGetResult{}, err
	}
	return scim.ConnectionGetResult{Connection: out}, nil
}

// ConnectionList delegates scoped live pagination and its original cursor.
func (s *ConnectionService) ConnectionList(ctx context.Context, r scim.ConnectionListRequest) (scim.ConnectionListResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionListResult{}, ErrInvalidConfiguration
	}
	out, err := s.native.ConnectionList(ctx, ConnectionListRequest{Authentication: s.authentication,
		OrganizationID: r.OrganizationID, Cursor: r.Cursor, Limit: r.Limit})
	if err != nil {
		return scim.ConnectionListResult{}, err
	}
	return scim.ConnectionListResult{Connections: out.Connections, NextCursor: out.NextCursor}, nil
}

// ConnectionReconcile delegates only the selected native cookie profile. An
// absent selection rejects without invoking any native bearer or repair path.
func (s *ConnectionService) ConnectionReconcile(ctx context.Context, r scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error) {
	if !s.ready(ctx) || s.reconciliation == nil {
		return scim.ConnectionReconcileResult{}, ErrInvalidConfiguration
	}
	binding := s.reconciliation
	return binding.Owner.ConnectionReconcileCookie(ctx, binding.Authentication, binding.CSRFToken, binding.IdempotencyKey, r)
}

// ConnectionRotate executes only the exact existing server-prepared original.
func (s *ConnectionService) ConnectionRotate(ctx context.Context, r scim.ConnectionRotateRequest) (scim.ConnectionRotateResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionRotateResult{}, ErrInvalidConfiguration
	}
	out, err := s.native.ConnectionRotate(ctx, ConnectionRotateRequest{Authentication: s.authentication,
		ConnectionID: r.ConnectionID, ExpectedVersion: r.ExpectedVersion, Command: r.Command})
	if err != nil {
		return scim.ConnectionRotateResult{}, err
	}
	return scim.ConnectionRotateResult{Connection: out.Connection, Bearer: out.Bearer, TokenID: out.TokenID(),
		PreviousCredentialID: out.PreviousCredentialID, PreviousBearerDisposition: scim.PreviousBearerDisposition(out.PreviousBearerDisposition)}, nil
}

// ConnectionTokenRevoke delegates the exact original named-token withdrawal.
func (s *ConnectionService) ConnectionTokenRevoke(ctx context.Context, r scim.ConnectionTokenRevokeRequest) (scim.ConnectionTokenRevokeResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionTokenRevokeResult{}, ErrInvalidConfiguration
	}
	out, err := s.native.ConnectionTokenRevoke(ctx, ConnectionTokenRevokeRequest{Authentication: s.authentication,
		ConnectionID: r.ConnectionID, ExpectedVersion: r.ExpectedVersion, TokenID: r.TokenID, Command: r.Command})
	if err != nil {
		return scim.ConnectionTokenRevokeResult{}, err
	}
	return scim.ConnectionTokenRevokeResult{Propagation: out.Propagation}, nil
}

// ConnectionUpdate delegates keyed mapping/policy replacement and replay.
func (s *ConnectionService) ConnectionUpdate(ctx context.Context, r scim.ConnectionUpdateRequest) (scim.ConnectionUpdateResult, error) {
	if !s.ready(ctx) {
		return scim.ConnectionUpdateResult{}, ErrInvalidConfiguration
	}
	return s.native.ConnectionUpdate(ctx, ConnectionUpdateRequest{Authentication: s.authentication,
		OrganizationID: r.OrganizationID, ProviderID: r.ProviderID, ConnectionID: r.ConnectionID,
		ExpectedVersion: r.ExpectedVersion, Mappings: r.Mappings, DeprovisionPolicy: r.DeprovisionPolicy, IdempotencyKey: r.IdempotencyKey})
}

// Format prevents diagnostics from traversing borrowed credential custody.
func (ConnectionService) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimpostgres.ConnectionService(redacted)")
}

// MarshalJSON refuses implicit request-bound service serialization.
func (ConnectionService) MarshalJSON() ([]byte, error) { return nil, ErrInvalidConfiguration }

// Format prevents diagnostics from traversing the selected cookie binding.
func (ConnectionServiceCookieReconciliation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "scimpostgres.ConnectionServiceCookieReconciliation(redacted)")
}

// MarshalJSON refuses implicit selected-cookie custody export.
func (ConnectionServiceCookieReconciliation) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidConfiguration
}
