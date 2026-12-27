package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// ConnectionDeleteRequest selects a managed connection revision for the
// currently authenticated administrator. It accepts no caller retry key,
// cascade ID, tenant override or authorization assertion.
type ConnectionDeleteRequest struct {
	Authentication organization.Authentication
	Selector       scim.ConnectionDeleteRequest
}

// ConnectionDelete starts deletion of one exact managed connection revision
// using a native administrator session bearer.
// It denies local bearer and provisioning authority in the same Work as
// pending admission, protected audit and the deletion-requested event. An
// exact authorized repeat recovers the original cascade through the existing
// command journal. An unknown commit cannot disclose a successful result.
// It does not complete cleanup or remove identities, resources or grants.
func (s *ManagedConnectionService) ConnectionDelete(ctx context.Context, r ConnectionDeleteRequest) (scim.ConnectionDeleteResult, error) {
	return s.connectionDelete(ctx, r, nil)
}

func (s *ManagedConnectionService) connectionDelete(ctx context.Context, r ConnectionDeleteRequest, cookie *managedCookieAuthority) (scim.ConnectionDeleteResult, error) {
	var zero scim.ConnectionDeleteResult
	if s == nil || s.writer == nil || ctx == nil {
		return zero, ErrInvalidConfiguration
	}
	if err := r.Selector.Validate(); err != nil {
		return zero, identity.InvalidInputError{Field: "connection_version"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	kind := session.CredentialBearer
	if cookie != nil {
		kind = session.CredentialCookie
	}
	admin, err := s.authenticateManagedAdminTransport(ctx, r.Authentication, kind)
	if err != nil {
		return zero, err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return zero, err
	}
	if cookie != nil {
		if err := cookie.requireCurrent(admin); err != nil {
			return zero, err
		}
	}
	var org organization.ID
	if err := s.pool.Raw().QueryRow(ctx, managedConnectionOrganizationSQL, string(admin.tenant), string(r.Selector.ConnectionID)).Scan(&org); err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, org, managedDeletePermission)
	if err != nil {
		return zero, err
	}
	p := &managedDeletePhase{service: s, writer: s.writer(), selector: r.Selector, admin: admin, view: view, cookie: cookie,
		actor: managedDeletionActor{service: s, writer: s.writer(), admin: admin, view: view}, organization: view.Organization.ID}
	return s.admitConnectionDeletion(ctx, p, cookie, func(ctx context.Context) error {
		if err := s.recheckManagedAdminTransport(ctx, r.Authentication, admin, view, managedDeletePermission, kind); err != nil {
			return err
		}
		return requireManagedTokenRevokeFreshness(admin, time.Now().UTC())
	})
}

// admitConnectionDeletion runs the admission phase p for its principal and
// rechecks that principal before disclosing the original result.
func (s *ManagedConnectionService) admitConnectionDeletion(ctx context.Context, p *managedDeletePhase, cookie *managedCookieAuthority, recheck func(context.Context) error) (scim.ConnectionDeleteResult, error) {
	var zero scim.ConnectionDeleteResult
	p.keys = p.writer.keys
	namespace := sha256.Sum256([]byte("scim-managed-connection-delete-v1\x00" + p.keys.Namespace))
	p.keys.Namespace = "scim-connection-delete-" + base64.RawURLEncoding.EncodeToString(namespace[:])
	coordinator, err := p.compose()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	fields := []identity.FeatureField{
		{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.selector.ConnectionID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.selector.ExpectedVersion}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.writer.config.Provisioning.ConfigurationID}},
	}
	// Keep one canonical selector across transports so changing channels
	// conflicts with the original instead of admitting a second command.
	if cookie != nil {
		fields = append(fields, identity.FeatureField{Name: "transport", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "cookie"}})
	}
	var canonicalSelector any = p.selector
	if p.organizationDeletion() {
		// A connection ID is unique only within its organization and provider,
		// so the service actor's request key names the exact connection: a
		// same-ID connection elsewhere is a different request, never a replay.
		fields = append(fields,
			identity.FeatureField{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.organization)}},
			identity.FeatureField{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.provider)}})
		canonicalSelector = struct {
			OrganizationID  organization.ID
			ProviderID      scim.ProviderID
			ConnectionID    scim.ConnectionID
			ExpectedVersion uint64
		}{p.organization, p.provider, p.selector.ConnectionID, p.selector.ExpectedVersion}
	}
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return zero, err
	}
	selectorBytes, err := json.Marshal(canonicalSelector)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	selector, err := kernel.NewCanonicalRequestKey(selectorBytes)
	clear(selectorBytes)
	if err != nil {
		return zero, err
	}
	b, wire, err := coordinator.ResolvePreparedCanonicalRequest(ctx, p.requestScope(), selector, nil, intent, p.caller("identity.request-admission", p.operation().OperationID), p.registration(), p)
	defer clear(wire)
	if err != nil {
		if p.preparationErr != nil {
			return zero, p.preparationErr
		}
		return zero, err
	}
	if err := p.restoreOriginal(ctx, b, wire); err != nil {
		return zero, err
	}
	if err := p.execute(ctx, coordinator); err != nil {
		return zero, err
	}
	result, err := p.readOriginalResult(ctx)
	if err != nil {
		return zero, err
	}
	if err := recheck(ctx); err != nil {
		return zero, err
	}
	return result, nil
}
