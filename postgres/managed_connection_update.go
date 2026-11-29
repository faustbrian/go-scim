package scimpostgres

import (
	"context"
	"crypto/sha256"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// ConnectionUpdateRequest replaces the selected managed mapping profile under
// an exact ownership scope and version. This profile supports required userName,
// optional displayName and RemoveMembership only. A required IdempotencyKey
// binds the normalized mappings and complete scope/precondition, not permission.
type ConnectionUpdateRequest struct {
	Authentication    organization.Authentication
	OrganizationID    organization.ID
	ProviderID        scim.ProviderID
	ConnectionID      scim.ConnectionID
	ExpectedVersion   uint64
	Mappings          scim.MappingSet
	DeprovisionPolicy scim.DeprovisionPolicy
	IdempotencyKey    identity.IdempotencyKey
}

// ConnectionUpdateResult is a redacted original committed successor, including
// on replay. It does not reveal, rotate or renew the existing bearer.
type ConnectionUpdateResult = scim.ConnectionUpdateResult

// ConnectionUpdate atomically installs the next mapping and native provisioning
// profile with the existing keyed command, protected audit and lifecycle owners.
// Fresh exact org:scim-write administrator authority is required before admission,
// within Work and before disclosure. Unknown outcomes remain reserved; retries
// recover the original result without repeating the update. Current directory
// identities, membership contributions, tokens and sibling connections are not
// changed. The pool and authentication are borrowed for this bounded call.
func (s *ManagedConnectionService) ConnectionUpdate(ctx context.Context, request ConnectionUpdateRequest) (ConnectionUpdateResult, error) {
	return s.connectionUpdate(ctx, request, nil)
}

func (s *ManagedConnectionService) connectionUpdate(ctx context.Context, request ConnectionUpdateRequest, cookie *managedUpdateCookieAuthority) (ConnectionUpdateResult, error) {
	if s == nil || s.writer == nil || ctx == nil {
		return ConnectionUpdateResult{}, ErrInvalidConfiguration
	}
	if _, err := identity.ParseSubjectID(string(request.OrganizationID)); err != nil || !configuredID(string(request.ProviderID)) {
		return ConnectionUpdateResult{}, identity.InvalidInputError{Field: "connection_scope"}
	}
	if _, err := scim.ParseConnectionID(string(request.ConnectionID)); err != nil || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 {
		return ConnectionUpdateResult{}, identity.InvalidInputError{Field: "connection_version"}
	}
	if request.DeprovisionPolicy != scim.RemoveMembership {
		return ConnectionUpdateResult{}, identity.InvalidInputError{Field: "deprovision_policy"}
	}
	// Mapping order does not change this closed scalar profile. Canonicalize it
	// before key admission so equivalent orderings retain the same original.
	entries := request.Mappings.Entries()
	slices.SortFunc(entries, func(a, b scim.Mapping) int { return strings.Compare(a.Source.String(), b.Source.String()) })
	var err error
	request.Mappings, err = scim.NewMappingSet(entries)
	if err != nil {
		return ConnectionUpdateResult{}, identity.InvalidInputError{Field: "mappings"}
	}
	writer := s.writer()
	mappings, err := writer.encodeSelectedMappings(request.Mappings)
	if err != nil {
		return ConnectionUpdateResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	kind := session.CredentialBearer
	if cookie != nil {
		kind = session.CredentialCookie
	}
	admin, err := s.authenticateManagedAdminTransport(ctx, request.Authentication, kind)
	if err != nil {
		return ConnectionUpdateResult{}, err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return ConnectionUpdateResult{}, err
	}
	if cookie != nil {
		if err := cookie.requireCurrent(admin); err != nil {
			return ConnectionUpdateResult{}, err
		}
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, request.OrganizationID, "org:scim-write")
	if err != nil {
		return ConnectionUpdateResult{}, err
	}
	p := &managedUpdatePhase{service: s, writer: writer, request: request, admin: admin, view: view, mappings: mappings, cookie: cookie}
	coordinator, err := p.compose()
	if err != nil {
		return ConnectionUpdateResult{}, identity.UnavailableError{}
	}
	intent, err := p.intent()
	if err != nil {
		return ConnectionUpdateResult{}, err
	}
	scope := kernel.RequestKeyScope{TenantID: admin.tenant, ActorID: identity.ActorID(admin.user), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: managedUpdateAction}
	b, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, request.IdempotencyKey, intent, p.caller("identity.request-admission", managedUpdateAction), p.registration(), p)
	defer clear(wire)
	if err != nil {
		if p.preparationErr != nil {
			err = p.preparationErr
		}
		return ConnectionUpdateResult{}, err
	}
	x, err := p.openInput(ctx, b, wire)
	if err != nil {
		return ConnectionUpdateResult{}, err
	}
	if err := p.acceptInput(x); err != nil {
		return ConnectionUpdateResult{}, err
	}
	if err := p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return ConnectionUpdateResult{}, err
	}
	winner := p.prepared == x.CommandID
	if winner {
		err = p.execute(ctx, coordinator)
	} else {
		binding := p.binding(x)
		query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
		var result identity.CommandResult
		result, err = coordinator.RecoverPreparedFeatureCommand(ctx, query, p.caller("identity.user", string(binding.UserID)), p.registration(), p)
		if err == nil && result.Outcome != identity.CommitOutcomeCommitted {
			err = identity.UnknownCommitError{CommandID: binding.CommandID}
		}
	}
	if err != nil {
		return ConnectionUpdateResult{}, err
	}
	if err := s.recheckManagedAdminTransport(ctx, request.Authentication, admin, view, "org:scim-write", kind); err != nil {
		return ConnectionUpdateResult{}, err
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return ConnectionUpdateResult{}, err
	}
	if err := p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return ConnectionUpdateResult{}, err
	}
	record, err := scim.NewConnectionRecord(x.Scope, request.Mappings, scim.RemoveMembership, x.ExpectedVersion+1)
	if err != nil {
		return ConnectionUpdateResult{}, identity.UnavailableError{}
	}
	return ConnectionUpdateResult{Connection: record}, nil
}

func (p *managedUpdatePhase) intent() (identity.RequestIntent, error) {
	digest := sha256.Sum256(p.mappings)
	fields := []identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.request.OrganizationID)}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.request.ProviderID)}},
		{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.request.ConnectionID)}},
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.request.ExpectedVersion}},
		{Name: "mapping", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "deprovision-policy", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: managedRemoveMembership}},
		{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.writer.config.Provisioning.ConfigurationID}},
	}
	// Absence preserves the existing bearer intent's exact canonical bytes.
	// Cookie custody must not recover an original admitted over bearer transport.
	if p.cookie != nil {
		fields = append(fields, identity.FeatureField{Name: "transport", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "cookie"}})
	}
	return identity.NewRequestIntent(fields)
}
