package scimpostgres

import (
	"context"
	"math"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionMappingDispositionPermission is the dedicated retention
// policy action for removing the retired connection's provisioner mappings.
const ConnectionDeletionMappingDispositionPermission authorization.Action = "scim:dispose-connection-mappings"

// ConnectionDeletionMappingDispositionRequest names the exact pending
// deletion and its current explicit clear hold revision.
type ConnectionDeletionMappingDispositionRequest struct {
	Scope        ConnectionDeletionBulkScope
	HoldRevision uint64
}

// ConnectionDeletionMappingDispositionResult is a historical command receipt.
// It is not a current hold observation, acknowledgement, or deletion result.
type ConnectionDeletionMappingDispositionResult struct {
	CommandID    identity.CommandID
	HoldRevision uint64
}

// WithConnectionDeletionMappingDisposition selects a trusted exact-material
// retention policy on a copy. Upgrade all managed readers sharing the tables
// before enabling disposition, and install the optional migration before use.
// Advance the same kernel actor authorization version when effective
// permission changes. Policy callbacks run outside database locks.
func (s *ManagedConnectionService) WithConnectionDeletionMappingDisposition(policy authorization.Service) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || policy == nil {
		return nil, ErrInvalidConfiguration
	}
	copy := *s
	copy.deletionMappingPolicy = policy
	return &copy, nil
}

// DisposeConnectionDeletionMappings removes only the selected pending
// connection's managed provisioning mappings. It requires a fresh managed
// administrator, separate retention permission, the exact current clear hold,
// and native audit, SSO, organization and Bulk checkpoints. The disabled
// connection remains readable without mappings; its original deletion and the
// local directory are unchanged. This does not remove historical backups,
// acknowledge the SCIM consumer, or close the deletion.
//
// After an unknown outcome retry with the original still-authorized session,
// request and key. Replay returns the historical result, even if a later hold
// has been recorded. Use a new key after a known noncommit.
func (s *ManagedConnectionService) DisposeConnectionDeletionMappings(ctx context.Context, auth organization.Authentication,
	request ConnectionDeletionMappingDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionMappingDispositionResult, error) {
	return s.disposeConnectionDeletionMappings(ctx, adminDeletionCaller{auth: auth}, request, key)
}

func (s *ManagedConnectionService) disposeConnectionDeletionMappings(ctx context.Context, caller deletionCaller,
	request ConnectionDeletionMappingDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionMappingDispositionResult, error) {
	var zero ConnectionDeletionMappingDispositionResult
	if ctx == nil || s == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if s.deletionMappingPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !request.Scope.valid() || request.HoldRevision == 0 || request.HoldRevision > math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_mappings"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{
		Inventory: request.Scope, ExpectedRevision: request.HoldRevision,
	})
	if err != nil {
		return zero, err
	}
	p.mappingDisposition = true
	command, err := p.runDeletionDisposition(ctx, key)
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionMappingCheckpointSQL, request.Scope.args()...)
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
	return ConnectionDeletionMappingDispositionResult(result), nil
}

func connectionDeletionMappingOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.dispose-mappings",
		SchemaID: "scim-connection-delete-mapping-disposition-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

const connectionDeletionMappingRemoveSQL = `UPDATE scim.managed_connections m SET mappings=NULL
 FROM scim.connection_delete_cascades d JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere + `
 AND m.tenant_id=d.tenant_id AND m.organization_id=d.organization_id AND m.provider_id=d.provider_id AND m.connection_id=d.connection_id
 AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND m.mappings IS NOT NULL`

const connectionDeletionMappingInsertSQL = `INSERT INTO scim.connection_delete_mapping_dispositions
 (cascade_id,generation,hold_revision,command_id,disposed_at) VALUES($1,$2::numeric,$3,$4,$5)
 ON CONFLICT(cascade_id,generation) DO NOTHING`

const connectionDeletionMappingCheckpointSQL = `SELECT v.hold_revision,v.command_id,m.mappings IS NULL
 FROM scim.connection_delete_cascades d
 JOIN scim.connection_delete_mapping_dispositions v USING(cascade_id,generation)
 LEFT JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere

func (p *managedBulkProgressWorker) applyMappingDisposition(ctx context.Context, w kernel.Work) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	revision, err := bigintArgument(p.scope.ExpectedRevision)
	if err != nil {
		return err
	}
	scope := p.scope.Inventory
	// The storage guard requires the exact checkpoint before writing NULL. Both
	// statements remain in the same native Work and roll back together.
	n, err := w.Exec(ctx, connectionDeletionMappingInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		revision, string(p.input.CommandID), at)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	n, err = w.Exec(ctx, connectionDeletionMappingRemoveSQL, scope.args()...)
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	// A bootstrap connection, which only the organization deletion service
	// actor admits, has no managed mappings to dispose: the checkpoint alone
	// records the disposition.
	var managed bool
	rows, err := w.Query(ctx, connectionDeletionMappingManagedSQL, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID))
	if err != nil {
		return err
	}
	if rows.Next() {
		err = rows.Scan(&managed)
	}
	if rows.Close(); err == nil {
		err = rows.Err()
	}
	if err != nil {
		return err
	}
	if n != 0 || managed || !p.actor.organizationDeletion() {
		return identity.ConflictError{}
	}
	return nil
}

const connectionDeletionMappingManagedSQL = `SELECT EXISTS(SELECT 1 FROM scim.managed_connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4)`
