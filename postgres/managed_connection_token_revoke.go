package scimpostgres

import (
	"context"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// ConnectionTokenRevokePreparationRequest selects one exact current managed
// token and connection version. Preparation does not withdraw the bearer.
type ConnectionTokenRevokePreparationRequest struct {
	Authentication  organization.Authentication
	ConnectionID    scim.ConnectionID
	ExpectedVersion uint64
	TokenID         scim.TokenID
}

// ConnectionTokenRevokeRequest executes an original server-prepared command.
// Command carries recovery identity, not authentication or current permission.
type ConnectionTokenRevokeRequest struct {
	Authentication  organization.Authentication
	ConnectionID    scim.ConnectionID
	ExpectedVersion uint64
	TokenID         scim.TokenID
	Command         identity.Command
}

// ConnectionTokenRevokeResult contains only original committed propagation.
// The selected native profile returns Revoked on both commit and exact replay.
type ConnectionTokenRevokeResult struct {
	Propagation scim.TokenRevocation
}

// PrepareConnectionTokenRevoke retains one exact original in the existing
// canonical POST coordinator. Current native authentication must still be fresh
// and explicitly allow org:scim-credentials. No caller key or bearer is returned;
// retry cannot renew the original authority deadline or change its target.
func (s *ManagedConnectionService) PrepareConnectionTokenRevoke(ctx context.Context, request ConnectionTokenRevokePreparationRequest) (identity.Command, error) {
	return s.prepareConnectionTokenRevoke(ctx, request, nil)
}

func (s *ManagedConnectionService) prepareConnectionTokenRevoke(ctx context.Context, request ConnectionTokenRevokePreparationRequest, cookie *managedCookieAuthority) (identity.Command, error) {
	if s == nil || s.writer == nil || ctx == nil {
		return identity.Command{}, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, coordinator, scope, selector, intent, err := s.prepareManagedTokenRevokeCall(ctx, request, cookie)
	if err != nil {
		return identity.Command{}, err
	}
	b, wire, err := coordinator.ResolvePreparedCanonicalRequest(ctx, scope, selector, nil, intent, p.caller("identity.request-admission", managedTokenRevokeAction), p.registration(), p)
	defer clear(wire)
	if err != nil {
		if p.preparationErr != nil {
			err = p.preparationErr
		}
		return identity.Command{}, err
	}
	input, err := p.openInput(ctx, b, wire)
	if err != nil {
		return identity.Command{}, err
	}
	if err := p.requireCookieOriginalSession(input); err != nil {
		return identity.Command{}, err
	}
	command, err := p.originalCommand(input)
	if err != nil {
		return identity.Command{}, err
	}
	if err := p.recheckAdmin(ctx); err != nil {
		return identity.Command{}, err
	}
	return command, nil
}

// ConnectionTokenRevoke atomically withdraws only the selected current managed
// bearer and advances its connection version under the existing writer lock.
// The original command, protected audit and lifecycle event share one Work.
// An exact committed retry returns the original no-secret Revoked result, never
// a result inferred from another revocation or a successor token. Unknown commits
// remain unresolved errors until the existing journal establishes the outcome.
// Current/final fresh administrator permission is mandatory even on replay.
// Directory resources, contributions, mappings and sibling grants are untouched.
func (s *ManagedConnectionService) ConnectionTokenRevoke(ctx context.Context, request ConnectionTokenRevokeRequest) (ConnectionTokenRevokeResult, error) {
	return s.connectionTokenRevoke(ctx, request, nil)
}

func (s *ManagedConnectionService) connectionTokenRevoke(ctx context.Context, request ConnectionTokenRevokeRequest, cookie *managedCookieAuthority) (ConnectionTokenRevokeResult, error) {
	if s == nil || s.writer == nil || ctx == nil {
		return ConnectionTokenRevokeResult{}, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if request.Command == (identity.Command{}) {
		return ConnectionTokenRevokeResult{}, identity.InvalidInputError{Field: "command"}
	}
	preparation := ConnectionTokenRevokePreparationRequest{Authentication: request.Authentication, ConnectionID: request.ConnectionID, ExpectedVersion: request.ExpectedVersion, TokenID: request.TokenID}
	p, coordinator, scope, selector, intent, err := s.prepareManagedTokenRevokeCall(ctx, preparation, cookie)
	if err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	b, wire, found, err := coordinator.ReadPreparedCanonicalRequest(ctx, scope, selector, nil, intent, p.caller("identity.request-admission", managedTokenRevokeAction), p.registration(), p)
	defer clear(wire)
	if err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	if !found {
		return ConnectionTokenRevokeResult{}, identity.ConflictError{}
	}
	input, err := p.openInput(ctx, b, wire)
	if err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	if err := p.requireCookieOriginalSession(input); err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	if err := p.acceptCommand(input, request.Command); err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	if err := p.execute(ctx, coordinator); err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	if err := p.recheckAdmin(ctx); err != nil {
		return ConnectionTokenRevokeResult{}, err
	}
	return ConnectionTokenRevokeResult{Propagation: scim.Revoked}, nil
}

func (s *ManagedConnectionService) managedTokenRevokeAdmin(ctx context.Context, request ConnectionTokenRevokePreparationRequest, cookie *managedCookieAuthority) (managedAdmin, organization.View, error) {
	if _, err := scim.ParseConnectionID(string(request.ConnectionID)); err != nil || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 {
		return managedAdmin{}, organization.View{}, identity.InvalidInputError{Field: "connection_version"}
	}
	if _, err := scim.ParseTokenID(string(request.TokenID)); err != nil {
		return managedAdmin{}, organization.View{}, identity.InvalidInputError{Field: "token_id"}
	}
	kind := session.CredentialBearer
	if cookie != nil {
		kind = session.CredentialCookie
	}
	admin, err := s.authenticateManagedAdminTransport(ctx, request.Authentication, kind)
	if err != nil {
		return managedAdmin{}, organization.View{}, err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return managedAdmin{}, organization.View{}, err
	}
	if cookie != nil {
		if err := cookie.requireCurrent(admin); err != nil {
			return managedAdmin{}, organization.View{}, err
		}
	}
	var org organization.ID
	if err := s.pool.Raw().QueryRow(ctx, managedConnectionOrganizationSQL, string(admin.tenant), string(request.ConnectionID)).Scan(&org); err != nil {
		return managedAdmin{}, organization.View{}, managedConnectionReadError(ctx, err)
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, org, "org:scim-credentials")
	return admin, view, err
}

func requireManagedTokenRevokeFreshness(admin managedAdmin, now time.Time) error {
	lifetime, err := admin.session.Session.Lifetime(now)
	if err != nil || !lifetime.Fresh || admin.session.ValidateAt(now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedTokenRevokePhase) recheckAdmin(ctx context.Context) error {
	kind := session.CredentialBearer
	if p.cookie != nil {
		kind = session.CredentialCookie
	}
	if err := p.service.recheckManagedAdminTransport(ctx, p.request.Authentication, p.admin, p.view, "org:scim-credentials", kind); err != nil {
		return err
	}
	return requireManagedTokenRevokeFreshness(p.admin, time.Now().UTC())
}
