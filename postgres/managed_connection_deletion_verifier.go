package scimpostgres

import (
	"context"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionVerifierDispositionPermission is the separately selected
// retention-policy action for removing the revoked connection verifier.
const ConnectionDeletionVerifierDispositionPermission authorization.Action = "scim:dispose-connection-verifier"

// ConnectionDeletionVerifierDispositionRequest specifies one pending deletion
// and its exact current explicit clear hold revision. Zero is not clear.
type ConnectionDeletionVerifierDispositionRequest struct {
	Scope        ConnectionDeletionBulkScope
	HoldRevision uint64
}

// ConnectionDeletionVerifierDispositionResult is a historical checkpoint, not
// a hold observation, a consumer acknowledgement, or aggregate completion.
type ConnectionDeletionVerifierDispositionResult struct {
	CommandID    identity.CommandID
	HoldRevision uint64
}

// WithConnectionDeletionVerifierDisposition opts in on a copy after both
// ConnectionDeletionVerifierDispositionMigrationSource steps are installed.
// The trusted retention policy must make the dedicated decision for the exact
// resource, material, and hold revision at this service's policy revision.
// Advance the same kernel actor authorization version when effective retention
// permission changes. The policy is never called under database locks.
func (s *ManagedConnectionService) WithConnectionDeletionVerifierDisposition(policy authorization.Service) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || policy == nil {
		return nil, ErrInvalidConfiguration
	}
	copy := *s
	copy.deletionVerifierPolicy = policy
	return &copy, nil
}

// DisposeConnectionDeletionVerifier removes only the stored bearer verifier.
// It requires fresh managed administration, separate retention permission,
// an exact current clear hold, and native audit, SSO, organization and Bulk
// checkpoints for the same pending deletion. It keeps the disabled connection
// and its original command, mappings, and directory resources. It neither
// purges retained backup copies nor completes the cascade.
//
// Retry an uncertain outcome with the original currently authorized session,
// request and key. Exact replay returns the historical result, including after
// a later hold; it does not remove more data. Use a new key after noncommit.
func (s *ManagedConnectionService) DisposeConnectionDeletionVerifier(ctx context.Context, auth organization.Authentication,
	request ConnectionDeletionVerifierDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionVerifierDispositionResult, error) {
	return s.disposeConnectionDeletionVerifier(ctx, adminDeletionCaller{auth: auth}, request, key)
}

func (s *ManagedConnectionService) disposeConnectionDeletionVerifier(ctx context.Context, caller deletionCaller,
	request ConnectionDeletionVerifierDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionVerifierDispositionResult, error) {
	var zero ConnectionDeletionVerifierDispositionResult
	if ctx == nil || s == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if s.deletionVerifierPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !request.Scope.valid() || request.HoldRevision == 0 || request.HoldRevision > math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_verifier"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{
		Inventory: request.Scope, ExpectedRevision: request.HoldRevision,
	})
	if err != nil {
		return zero, err
	}
	p.verifierDisposition = true
	command, err := p.runDeletionDisposition(ctx, key)
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionVerifierCheckpointSQL, request.Scope.args()...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	result, err := readDeletionDispositionCheckpoint(ctx, rows, nil)
	if err != nil || result.CommandID != command.CommandID || result.HoldRevision != request.HoldRevision {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	if err := p.authorizeDeletionDisposition(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

func (p *managedBulkProgressWorker) runDeletionDisposition(ctx context.Context, key identity.IdempotencyKey) (identity.CommandBinding, error) {
	if err := p.authorizeDeletionDisposition(ctx); err != nil {
		return identity.CommandBinding{}, err
	}
	fields := append(p.scope.Inventory.featureFields(), identity.FeatureField{Name: "connection-deletion.hold-revision",
		Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.scope.ExpectedRevision}})
	if request := p.externalIDDisposition; request != nil {
		fields = append(fields, identity.FeatureField{Name: "connection-deletion.external-id-revision",
			Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: request.ExpectedRevision}})
	} else if request := p.bulkPreparationDisposition; request != nil {
		fields = append(fields, identity.FeatureField{Name: "connection-deletion.bulk-preparation-revision",
			Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: request.ExpectedRevision}})
	} else if request := p.standalonePreparationDisposition; request != nil {
		fields = append(fields, identity.FeatureField{Name: "connection-deletion.original-patch-command",
			Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(request.OriginalCommandID)}})
	}
	return p.run(ctx, key, fields)
}

func (p *managedBulkProgressWorker) authorizeDeletionDisposition(ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	now := time.Now().UTC()
	if err := p.actor.fresh(now); err != nil {
		return err
	}
	version, err := p.actor.authorizationVersion()
	if err != nil {
		return err
	}
	_, actor, kind := p.actor.subject()
	scope := p.scope.Inventory
	revision := authorization.Revision(p.service.config.PolicyVersion)
	policy, action, material := p.service.deletionVerifierPolicy, ConnectionDeletionVerifierDispositionPermission, "credential-verifier"
	if p.mappingDisposition {
		policy, action, material = p.service.deletionMappingPolicy, ConnectionDeletionMappingDispositionPermission, "provisioning-mappings"
	} else if p.externalIDDisposition != nil {
		policy, action, material = p.service.deletionExternalIDPolicy, ConnectionDeletionExternalIDDispositionPermission, "current-external-ids"
	} else if p.bulkPreparationDisposition != nil {
		policy, action, material = p.service.deletionBulkPreparationPolicy, ConnectionDeletionBulkPreparationDispositionPermission, "bulk-mutation-preparations"
	} else if p.standalonePreparationDisposition != nil {
		policy, action, material = p.service.deletionStandalonePreparationPolicy, ConnectionDeletionStandalonePreparationDispositionPermission, "standalone-patch-preparation"
	}
	decision, err := policy.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: revision,
		Request: authorization.Request{
			Action:  action,
			Tenant:  authorization.TenantID(p.actor.tenant()),
			Subject: authorization.Subject{Kind: kind, ID: authorization.SubjectID(actor)},
			Resource: authorization.Resource{Type: "scim_connection", ID: authorization.ResourceID(scope.Connection.ProviderConnectionID),
				Attributes: authorization.Attributes{
					"scim.organization":      authorization.StringValue(string(scope.Connection.OrganizationID)),
					"scim.provider":          authorization.StringValue(string(scope.Connection.ProviderID)),
					"scim.cascade-id":        authorization.StringValue(string(scope.CascadeID)),
					"scim.generation":        authorization.StringValue(strconv.FormatUint(scope.Generation, 10)),
					"scim.aggregate-version": authorization.StringValue(strconv.FormatUint(scope.AggregateVersion, 10)),
					"scim.trigger-event":     authorization.StringValue(scope.TriggerEventID),
					"scim.hold-revision":     authorization.StringValue(strconv.FormatUint(p.scope.ExpectedRevision, 10)),
					"scim.material":          authorization.StringValue(material),
				}},
			Attributes: authorization.Attributes{
				"scim.actor-authorization-version": authorization.StringValue(strconv.FormatUint(version, 10)),
			},
			Environment: authorization.Environment{Time: now},
		},
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != revision {
		return identity.ForbiddenError{}
	}
	return p.actor.fresh(time.Now().UTC())
}

func connectionDeletionVerifierOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.dispose-verifier",
		SchemaID: "scim-connection-delete-verifier-disposition-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

// These checkpoints are established by the native consumers, not request
// assertions. The organization row binds the exact accepted Bulk revision.
const connectionDeletionVerifierPrerequisitesSQL = `SELECT EXISTS (SELECT 1 FROM scim.connection_delete_cascades d
 JOIN scim.connection_delete_organization_acknowledgements o USING(cascade_id,generation)
 JOIN scim.connection_delete_sso_acknowledgements s USING(cascade_id,generation)
 JOIN scim.connection_delete_audit_acknowledgements a USING(cascade_id,generation)
 JOIN scim.connection_delete_bulk_progress b ON b.cascade_id=d.cascade_id AND b.generation=d.generation AND b.revision=o.bulk_revision` + connectionDeletionHoldAdmissionWhere + ` AND b.exhausted)`

const connectionDeletionVerifierRemoveSQL = `UPDATE scim.connections c SET credential_digest=NULL FROM scim.connection_delete_cascades d` + connectionDeletionHoldAdmissionWhere + `
 AND c.tenant_id=d.tenant_id AND c.organization_id=d.organization_id AND c.provider_id=d.provider_id AND c.connection_id=d.connection_id
 AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND c.credential_digest IS NOT NULL`

const connectionDeletionVerifierInsertSQL = `INSERT INTO scim.connection_delete_verifier_dispositions
 (cascade_id,generation,hold_revision,command_id,disposed_at) VALUES($1,$2::numeric,$3,$4,$5)
 ON CONFLICT(cascade_id,generation) DO NOTHING`

const connectionDeletionVerifierCheckpointSQL = `SELECT v.hold_revision,v.command_id,c.credential_digest IS NULL
 FROM scim.connection_delete_cascades d
 JOIN scim.connection_delete_verifier_dispositions v USING(cascade_id,generation)
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere

func readDeletionDispositionCheckpoint(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionVerifierDispositionResult, error) {
	var zero ConnectionDeletionVerifierDispositionResult
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, rows.Err()
	}
	var revision int64
	var command string
	var removed bool
	if err := rows.Scan(&revision, &command, &removed); err != nil || rows.Next() || rows.Err() != nil || revision <= 0 || !removed {
		return zero, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	return ConnectionDeletionVerifierDispositionResult{CommandID: id, HoldRevision: uint64(revision)}, nil
}

func (p *managedBulkProgressWorker) requireDeletionDispositionAdmission(ctx context.Context, w kernel.Work) error {
	if _, err := p.lockDeletionHold(ctx, w); err != nil {
		return err
	}
	// The separate statement sees the latest revision after any lock wait.
	rows, err := w.Query(ctx, connectionDeletionHoldReadSQL, p.latestDeletionHoldReadArgs()...)
	hold, err := readConnectionDeletionHold(ctx, rows, err)
	if err != nil {
		return err
	}
	if hold.result.Revision != p.scope.ExpectedRevision || hold.result.State != ConnectionDeletionHoldClear {
		return identity.ConflictError{}
	}
	rows, err = w.Query(ctx, connectionDeletionVerifierPrerequisitesSQL, p.scope.Inventory.args()...)
	var complete bool
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&complete) })
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	if !complete {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) applyVerifierDisposition(ctx context.Context, w kernel.Work) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	scope := p.scope.Inventory
	n, err := w.Exec(ctx, connectionDeletionVerifierRemoveSQL, scope.args()...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	revision, err := bigintArgument(p.scope.ExpectedRevision)
	if err != nil {
		return err
	}
	n, err = w.Exec(ctx, connectionDeletionVerifierInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		revision, string(p.input.CommandID), at)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) checkDeletionDisposition(ctx context.Context, w kernel.Work, checkpointSQL string) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, checkpointSQL, p.scope.Inventory.args()...)
	checkpoint, err := readDeletionDispositionCheckpoint(ctx, rows, err)
	if err != nil {
		return err
	}
	if checkpoint.CommandID != p.input.CommandID || checkpoint.HoldRevision != p.scope.ExpectedRevision {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverDeletionDisposition(ctx context.Context, w kernel.RecoveryWork, checkpointSQL string) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, checkpointSQL, p.scope.Inventory.args()...)
	result, err := readDeletionDispositionCheckpoint(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if result.CommandID != binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	if result.HoldRevision != p.scope.ExpectedRevision {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
