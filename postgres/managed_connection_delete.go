package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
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

// ConnectionDelete starts deletion of one exact managed connection revision.
// It denies local bearer and provisioning authority in the same Work as
// pending admission, protected audit and the deletion-requested event. An
// exact authorized repeat recovers the original cascade through the existing
// command journal. An unknown commit cannot disclose a successful result.
// It does not complete cleanup or remove identities, resources or grants.
func (s *ManagedConnectionService) ConnectionDelete(ctx context.Context, r ConnectionDeleteRequest) (scim.ConnectionDeleteResult, error) {
	var zero scim.ConnectionDeleteResult
	if s == nil || s.writer == nil || ctx == nil {
		return zero, ErrInvalidConfiguration
	}
	if err := r.Selector.Validate(); err != nil {
		return zero, identity.InvalidInputError{Field: "connection_version"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admin, err := s.authenticateManagedAdmin(ctx, r.Authentication)
	if err != nil {
		return zero, err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return zero, err
	}
	var org organization.ID
	if err := s.pool.Raw().QueryRow(ctx, managedConnectionOrganizationSQL, string(admin.tenant), string(r.Selector.ConnectionID)).Scan(&org); err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, org, managedDeletePermission)
	if err != nil {
		return zero, err
	}
	p := &managedDeletePhase{service: s, writer: s.writer(), selector: r.Selector, admin: admin, view: view}
	p.keys = p.writer.keys
	namespace := sha256.Sum256([]byte("scim-managed-connection-delete-v1\x00" + p.keys.Namespace))
	p.keys.Namespace = "scim-connection-delete-" + base64.RawURLEncoding.EncodeToString(namespace[:])
	coordinator, err := p.compose()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Selector.ConnectionID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: r.Selector.ExpectedVersion}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.writer.config.Provisioning.ConfigurationID}},
	})
	if err != nil {
		return zero, err
	}
	selectorBytes, err := json.Marshal(r.Selector)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	selector, err := kernel.NewCanonicalRequestKey(selectorBytes)
	clear(selectorBytes)
	if err != nil {
		return zero, err
	}
	b, wire, err := coordinator.ResolvePreparedCanonicalRequest(ctx, p.requestScope(), selector, nil, intent, p.caller("identity.request-admission", managedDeleteAction), p.registration(), p)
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
	if err := s.recheckManagedAdmin(ctx, r.Authentication, admin, view, managedDeletePermission); err != nil {
		return zero, err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return zero, err
	}
	return result, nil
}
