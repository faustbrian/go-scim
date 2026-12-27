package scimpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

// OrganizationDeletion names the organization owner's admitted deletion a
// service actor drives a connection's deletion for. The connection's tenant
// and organization come from each step's scope.
type OrganizationDeletion struct {
	CascadeID  organization.CascadeID
	Generation uint64
}

// OrganizationDeletionConnectionCascade drives a deleted organization's SCIM
// connection deletion as the deployment's organization deletion service
// actor, through exactly the steps an administrator runs. The organization
// owner has archived the organization, which ends every administrator's
// authority, so each step instead requires the actor's authorization for
// OrganizationDeletionConnectionDeleteAction on the organization and the
// owner's pending deletion fence: the organization archived with exactly
// that cascade generation admitted and unclosed. A step that erases or
// finally retires connection data, or records the connection's hold as
// clear, runs only while the organization's legal hold is decided unheld;
// otherwise it returns ErrOrganizationDeletionHeld and changes nothing. Each
// step runs as its identity.SCIMConnectionOrganizationDeletionOperations
// record operation against the connection, with no user.
type OrganizationDeletionConnectionCascade struct {
	service *ManagedConnectionService
	actor   identity.ActorID
	policy  authorization.Service
}

// WithOrganizationDeletionActor selects the organization deletion service
// actor and the policy that authorizes it for
// OrganizationDeletionConnectionDeleteAction. The steps' own material and
// hold policies (the verifier, mapping, external-ID, bulk preparation,
// standalone preparation and hold decision policies) decide for the same
// service account as subject, at the service's policy version, so a
// deployment must grant the actor there too. It performs no IO.
func (s *ManagedConnectionService) WithOrganizationDeletionActor(actor identity.ActorID, policy authorization.Service) (*OrganizationDeletionConnectionCascade, error) {
	if s == nil || s.pool == nil || s.organizations == nil || policy == nil || !configuredID(string(actor)) {
		return nil, ErrInvalidConfiguration
	}
	return &OrganizationDeletionConnectionCascade{service: s, actor: actor, policy: policy}, nil
}

// organizationDeletionCaller is the service actor calling one step for one
// pending organization deletion.
type organizationDeletionCaller struct {
	cascade  *OrganizationDeletionConnectionCascade
	deletion OrganizationDeletion
}

func (c organizationDeletionCaller) worker(_ context.Context, s *ManagedConnectionService, scope ConnectionDeletionBulkProgressScope) (*managedBulkProgressWorker, error) {
	target := scope.Inventory.Connection
	query := organizationpg.DeletionPendingQuery{TenantID: target.TenantID, OrganizationID: target.OrganizationID, CascadeID: c.deletion.CascadeID, Generation: c.deletion.Generation}
	if c.cascade == nil || s != c.cascade.service || c.deletion.Generation == 0 {
		return nil, ErrInvalidConfiguration
	}
	if _, err := organization.ParseCascadeID(string(c.deletion.CascadeID)); err != nil {
		return nil, identity.InvalidInputError{Field: "scim_organization_deletion"}
	}
	principal := &organizationDeletionPrincipal{service: s, actor: c.cascade.actor, policy: c.cascade.policy, query: query}
	worker := &managedBulkProgressWorker{actor: principal, service: s, writer: s.writer(), scope: scope}
	principal.erases = worker.erasesConnectionData
	return worker, nil
}

func (c organizationDeletionCaller) recheck(ctx context.Context, p *managedBulkProgressWorker) error {
	return p.actor.recheck(ctx, organization.Authentication{})
}

func (c *OrganizationDeletionConnectionCascade) caller(deletion OrganizationDeletion) organizationDeletionCaller {
	return organizationDeletionCaller{cascade: c, deletion: deletion}
}

// RecordHoldClear records the connection's hold as clear for the
// organization deletion. Only ConnectionDeletionHoldClear is accepted: a
// placed organization hold is the owner's, and the step then returns
// ErrOrganizationDeletionHeld.
func (c *OrganizationDeletionConnectionCascade) RecordHoldClear(ctx context.Context, deletion OrganizationDeletion, request ConnectionDeletionHoldRequest, key identity.IdempotencyKey) (ConnectionDeletionHoldResult, error) {
	if c == nil {
		return ConnectionDeletionHoldResult{}, ErrInvalidConfiguration
	}
	if request.State != ConnectionDeletionHoldClear {
		return ConnectionDeletionHoldResult{}, identity.InvalidInputError{Field: "scim_organization_deletion_hold"}
	}
	return c.service.recordConnectionDeletionHold(ctx, c.caller(deletion), request, key)
}

// RunBulkProgress is RunConnectionDeletionBulkProgress for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) RunBulkProgress(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionBulkProgressScope, key identity.IdempotencyKey) (ConnectionDeletionBulkProgress, error) {
	if c == nil {
		return ConnectionDeletionBulkProgress{}, ErrInvalidConfiguration
	}
	return c.service.runConnectionDeletionBulkProgress(ctx, c.caller(deletion), scope, key)
}

// SettleUnstartedBulkChild is SettleConnectionDeletionUnstartedBulkChild for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) SettleUnstartedBulkChild(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionUnstartedBulkChildScope, key identity.IdempotencyKey) (ConnectionDeletionUnstartedBulkChildSettlement, error) {
	if c == nil {
		return ConnectionDeletionUnstartedBulkChildSettlement{}, ErrInvalidConfiguration
	}
	return c.service.settleConnectionDeletionBulkChild(ctx, c.caller(deletion), scope, key, settleUnstartedChild)
}

// SettleAbortedBulkChild is SettleConnectionDeletionAbortedBulkChild for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) SettleAbortedBulkChild(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionAbortedBulkChildScope, key identity.IdempotencyKey) (ConnectionDeletionAbortedBulkChildSettlement, error) {
	if c == nil {
		return ConnectionDeletionAbortedBulkChildSettlement{}, ErrInvalidConfiguration
	}
	result, err := c.service.settleConnectionDeletionBulkChild(ctx, c.caller(deletion), ConnectionDeletionUnstartedBulkChildScope(scope), key, settleAbortedChild)
	return ConnectionDeletionAbortedBulkChildSettlement(result), err
}

// RecoverAndSettleBulkGroupCreate is RecoverAndSettleConnectionDeletionBulkGroupCreate for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) RecoverAndSettleBulkGroupCreate(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionAbortedBulkChildScope, key identity.IdempotencyKey) (ConnectionDeletionAbortedBulkChildSettlement, error) {
	if c == nil {
		return ConnectionDeletionAbortedBulkChildSettlement{}, ErrInvalidConfiguration
	}
	result, err := c.service.settleConnectionDeletionBulkChild(ctx, c.caller(deletion), ConnectionDeletionUnstartedBulkChildScope(scope), key, recoverAndSettleExpiredGroup)
	return ConnectionDeletionAbortedBulkChildSettlement(result), err
}

// DisposeMappings is DisposeConnectionDeletionMappings for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) DisposeMappings(ctx context.Context, deletion OrganizationDeletion, request ConnectionDeletionMappingDispositionRequest, key identity.IdempotencyKey) (ConnectionDeletionMappingDispositionResult, error) {
	if c == nil {
		return ConnectionDeletionMappingDispositionResult{}, ErrInvalidConfiguration
	}
	return c.service.disposeConnectionDeletionMappings(ctx, c.caller(deletion), request, key)
}

// DisposeExternalIDs is DisposeConnectionDeletionExternalIDs for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) DisposeExternalIDs(ctx context.Context, deletion OrganizationDeletion, request ConnectionDeletionExternalIDDispositionRequest, key identity.IdempotencyKey) (ConnectionDeletionExternalIDDispositionResult, error) {
	if c == nil {
		return ConnectionDeletionExternalIDDispositionResult{}, ErrInvalidConfiguration
	}
	return c.service.disposeConnectionDeletionExternalIDs(ctx, c.caller(deletion), request, key)
}

// DisposeBulkPreparations is DisposeConnectionDeletionBulkPreparations for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) DisposeBulkPreparations(ctx context.Context, deletion OrganizationDeletion, request ConnectionDeletionBulkPreparationDispositionRequest, key identity.IdempotencyKey) (ConnectionDeletionBulkPreparationDispositionResult, error) {
	if c == nil {
		return ConnectionDeletionBulkPreparationDispositionResult{}, ErrInvalidConfiguration
	}
	return c.service.disposeConnectionDeletionBulkPreparations(ctx, c.caller(deletion), request, key)
}

// DisposeStandalonePreparation is DisposeConnectionDeletionStandalonePreparation for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) DisposeStandalonePreparation(ctx context.Context, deletion OrganizationDeletion, request ConnectionDeletionStandalonePreparationRequest, key identity.IdempotencyKey) (ConnectionDeletionStandalonePreparationResult, error) {
	if c == nil {
		return ConnectionDeletionStandalonePreparationResult{}, ErrInvalidConfiguration
	}
	return c.service.disposeConnectionDeletionStandalonePreparation(ctx, c.caller(deletion), request, key)
}

// DisposeVerifier is DisposeConnectionDeletionVerifier for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) DisposeVerifier(ctx context.Context, deletion OrganizationDeletion, request ConnectionDeletionVerifierDispositionRequest, key identity.IdempotencyKey) (ConnectionDeletionVerifierDispositionResult, error) {
	if c == nil {
		return ConnectionDeletionVerifierDispositionResult{}, ErrInvalidConfiguration
	}
	return c.service.disposeConnectionDeletionVerifier(ctx, c.caller(deletion), request, key)
}

// AcknowledgeSCIM is AcknowledgeConnectionDeletionSCIM for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) AcknowledgeSCIM(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey) (ConnectionDeletionSCIMAcknowledgement, error) {
	if c == nil {
		return ConnectionDeletionSCIMAcknowledgement{}, ErrInvalidConfiguration
	}
	return c.service.acknowledgeConnectionDeletionSCIM(ctx, c.caller(deletion), scope, key)
}

// ApplySSOAcknowledgement is ApplyConnectionDeletionSSOAcknowledgement for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) ApplySSOAcknowledgement(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionBulkScope, acknowledgement identity.LifecycleAcknowledgementV1, key identity.IdempotencyKey) (ConnectionDeletionSSOAcknowledgement, error) {
	if c == nil {
		return ConnectionDeletionSSOAcknowledgement{}, ErrInvalidConfiguration
	}
	return c.service.applyConnectionDeletionSSOAcknowledgement(ctx, c.caller(deletion), scope, acknowledgement, key)
}

// AcknowledgeOrganization is AcknowledgeConnectionDeletionOrganization for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) AcknowledgeOrganization(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionBulkScope, key identity.IdempotencyKey) (ConnectionDeletionOrganizationAcknowledgement, error) {
	if c == nil {
		return ConnectionDeletionOrganizationAcknowledgement{}, ErrInvalidConfiguration
	}
	return c.service.acknowledgeConnectionDeletionOrganization(ctx, c.caller(deletion), scope, key)
}

// AcknowledgeAudit is AcknowledgeConnectionDeletionAudit for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) AcknowledgeAudit(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionAuditScope, key identity.IdempotencyKey) (ConnectionDeletionAuditAcknowledgement, error) {
	if c == nil {
		return ConnectionDeletionAuditAcknowledgement{}, ErrInvalidConfiguration
	}
	return c.service.acknowledgeConnectionDeletionAudit(ctx, c.caller(deletion), scope, key)
}

// Settle is SettleConnectionDeletion for the organization deletion.
func (c *OrganizationDeletionConnectionCascade) Settle(ctx context.Context, deletion OrganizationDeletion, scope ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey) (ConnectionDeletionSettlementResult, error) {
	if c == nil {
		return ConnectionDeletionSettlementResult{}, ErrInvalidConfiguration
	}
	return c.service.settleConnectionDeletion(ctx, c.caller(deletion), scope, key)
}

// AdmitConnection admits a deleted organization's SCIM connection deletion
// as the organization deletion service actor: ConnectionDelete for the exact
// connection scope at expectedVersion, admitted under the actor's authorization and the
// owner's pending deletion fence instead of an administrator's session. It
// disables the connection and records its deletion request exactly as the
// administrator's admission does, as the service actor's admission record
// operation; the cascade's steps then follow through this cascade.
//
// The scope is exact because a connection ID is unique only within its
// organization and provider: bootstrap credentials may share an ID across
// provider scopes.
func (c *OrganizationDeletionConnectionCascade) AdmitConnection(ctx context.Context, deletion OrganizationDeletion, connection scim.ConnectionScope, expectedVersion uint64) (scim.ConnectionDeleteResult, error) {
	var zero scim.ConnectionDeleteResult
	if c == nil || ctx == nil || c.service.writer == nil {
		return zero, ErrInvalidConfiguration
	}
	s := c.service
	selector := scim.ConnectionDeleteRequest{ConnectionID: connection.ProviderConnectionID, ExpectedVersion: expectedVersion}
	if err := selector.Validate(); err != nil || !configuredID(string(connection.TenantID)) || !configuredID(string(connection.OrganizationID)) ||
		!configuredID(string(connection.ProviderID)) || deletion.Generation == 0 {
		return zero, identity.InvalidInputError{Field: "connection_version"}
	}
	if _, err := organization.ParseCascadeID(string(deletion.CascadeID)); err != nil {
		return zero, identity.InvalidInputError{Field: "scim_organization_deletion"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	query := organizationpg.DeletionPendingQuery{TenantID: connection.TenantID, OrganizationID: connection.OrganizationID, CascadeID: deletion.CascadeID, Generation: deletion.Generation}
	principal := &organizationDeletionPrincipal{service: s, actor: c.actor, policy: c.policy, query: query, erases: func() bool { return false }}
	p := &managedDeletePhase{service: s, writer: s.writer(), selector: selector, actor: principal, organization: connection.OrganizationID, provider: connection.ProviderID}
	return s.admitConnectionDeletion(ctx, p, nil, func(ctx context.Context) error { return principal.recheck(ctx, organization.Authentication{}) })
}
