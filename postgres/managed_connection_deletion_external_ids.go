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

// ConnectionDeletionExternalIDDispositionPermission is separate from ordinary
// administration and from disposing any other material.
const ConnectionDeletionExternalIDDispositionPermission authorization.Action = "scim:dispose-connection-external-ids"

// ConnectionDeletionExternalIDDispositionRequest binds a batch to one exact
// pending deletion, explicit clear hold, and expected revision (initially 0).
// The storage owner selects the cursor; there is no caller-selected offset.
type ConnectionDeletionExternalIDDispositionRequest struct {
	Scope            ConnectionDeletionBulkScope
	HoldRevision     uint64
	ExpectedRevision uint64
}

// ConnectionDeletionExternalIDDispositionResult describes one stored batch.
// Exhausted covers current User/Group projections only, not old command
// payloads, backups or deletion completion.
type ConnectionDeletionExternalIDDispositionResult struct {
	CommandID    identity.CommandID
	Revision     uint64
	HoldRevision uint64
	Processed    uint16
	Changed      uint16
	Exhausted    bool
}

// WithConnectionDeletionExternalIDDisposition selects a trusted exact
// retention policy on a copy. Install the additive migration before use.
// Advance the same kernel actor authorization version when effective
// permission changes. Policy callbacks run outside database locks.
func (s *ManagedConnectionService) WithConnectionDeletionExternalIDDisposition(policy authorization.Service) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || policy == nil {
		return nil, ErrInvalidConfiguration
	}
	copy := *s
	copy.deletionExternalIDPolicy = policy
	return &copy, nil
}

// DisposeConnectionDeletionExternalIDs examines at most 16 ordered projection
// rows at a time, Users before Groups. Advance ExpectedRevision using the
// returned revision, under a new key, until Exhausted. Repeat an unknown
// outcome with the same still-authorized session, input and key. Historical
// replay does not handle a fresh page or expose original identifiers.
func (s *ManagedConnectionService) DisposeConnectionDeletionExternalIDs(ctx context.Context, auth organization.Authentication,
	request ConnectionDeletionExternalIDDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionExternalIDDispositionResult, error) {
	return s.disposeConnectionDeletionExternalIDs(ctx, adminDeletionCaller{auth: auth}, request, key)
}

func (s *ManagedConnectionService) disposeConnectionDeletionExternalIDs(ctx context.Context, caller deletionCaller,
	request ConnectionDeletionExternalIDDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionExternalIDDispositionResult, error) {
	var zero ConnectionDeletionExternalIDDispositionResult
	if ctx == nil || s == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if s.deletionExternalIDPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !request.Scope.valid() || request.HoldRevision == 0 || request.HoldRevision > math.MaxInt64 || request.ExpectedRevision >= math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_external_ids"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{
		Inventory: request.Scope, ExpectedRevision: request.HoldRevision,
	})
	if err != nil {
		return zero, err
	}
	p.externalIDDisposition = &request
	command, err := p.runDeletionDisposition(ctx, key)
	if err != nil {
		return zero, err
	}
	args, err := p.externalIDCheckpointArgs(request.ExpectedRevision + 1)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionExternalIDProgressSQL, args...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	checkpoint, err := readExternalIDProgress(ctx, rows, nil)
	if err != nil || !p.matchesExternalIDReceipt(checkpoint, command.CommandID) {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	if err := p.authorizeDeletionDisposition(ctx); err != nil {
		return zero, err
	}
	return checkpoint.result, nil
}

func connectionDeletionExternalIDOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.dispose-external-ids",
		SchemaID: "scim-connection-delete-external-id-disposition-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

const (
	externalIDBatchSize = 16
	externalIDChunkSize = 4
)

const (
	externalIDUsers int16 = iota
	externalIDGroups
	externalIDComplete
)

type externalIDProgress struct {
	result ConnectionDeletionExternalIDDispositionResult
	phase  int16
	after  string
}

const connectionDeletionExternalIDProgressSQL = `WITH admission AS MATERIALIZED (
 SELECT d.cascade_id,d.generation FROM scim.connection_delete_cascades d` + connectionDeletionHoldAdmissionWhere + `
)
 SELECT p.revision,p.command_id,p.hold_revision,p.next_phase,p.after_resource_id,p.processed,p.changed
 FROM admission d CROSS JOIN LATERAL (
  SELECT revision,command_id,hold_revision,next_phase,after_resource_id,processed,changed
  FROM scim.connection_delete_external_id_progress p WHERE p.cascade_id=d.cascade_id AND p.generation=d.generation
   AND p.revision<=$9 ORDER BY p.revision DESC LIMIT 1
 ) p`

const connectionDeletionExternalIDInsertSQL = `INSERT INTO scim.connection_delete_external_id_progress
 (cascade_id,generation,revision,command_id,hold_revision,next_phase,after_resource_id,processed,changed,processed_at)
 VALUES($1,$2::numeric,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(cascade_id,generation,revision) DO NOTHING`

const externalIDProjectionScopeSQL = ` WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`
const externalIDProjectionCursorSQL = externalIDProjectionScopeSQL + ` AND resource_id>$5::text`
const externalIDPageTailSQL = externalIDProjectionCursorSQL + ` ORDER BY resource_id LIMIT 4 FOR UPDATE`
const connectionDeletionExternalIDUserPageSQL = `SELECT resource_id,external_id,resource,deleted_at IS NOT NULL FROM scim.users` + externalIDPageTailSQL
const connectionDeletionExternalIDGroupPageSQL = `SELECT resource_id,''::text,resource,deleted_at IS NOT NULL FROM scim.groups` + externalIDPageTailSQL

// An ordered scalar subquery retains the indexed cursor seek. PostgreSQL can
// discard ordering inside EXISTS and choose a sequential scan for dense scopes.
const externalIDLookaheadTailSQL = externalIDProjectionCursorSQL + ` ORDER BY resource_id LIMIT 1),false)`
const connectionDeletionExternalIDUserMoreSQL = `SELECT COALESCE((SELECT true FROM scim.users` + externalIDLookaheadTailSQL
const connectionDeletionExternalIDGroupMoreSQL = `SELECT COALESCE((SELECT true FROM scim.groups` + externalIDLookaheadTailSQL

const externalIDProjectionUpdateTailSQL = `
 FROM (VALUES ($5::text,$6::bytea),($7::text,$8::bytea),($9::text,$10::bytea),($11::text,$12::bytea)) AS x(resource_id,resource)
 WHERE original.tenant_id=$1 AND original.organization_id=$2 AND original.provider_id=$3 AND original.connection_id=$4
 AND original.resource_id=x.resource_id`
const connectionDeletionExternalIDUserUpdateSQL = `UPDATE scim.users original SET external_id='',resource=x.resource` + externalIDProjectionUpdateTailSQL
const connectionDeletionExternalIDGroupUpdateSQL = `UPDATE scim.groups original SET resource=x.resource` + externalIDProjectionUpdateTailSQL

func (p *managedBulkProgressWorker) latestExternalIDCheckpointArgs() []any {
	return append(p.scope.Inventory.args(), int64(math.MaxInt64))
}

func (p *managedBulkProgressWorker) externalIDCheckpointArgs(revision uint64) ([]any, error) {
	bound, err := bigintArgument(revision)
	if err != nil {
		return nil, err
	}
	return append(p.scope.Inventory.args(), bound), nil
}

func readExternalIDProgress(ctx context.Context, rows connectionInventoryRows, err error) (externalIDProgress, error) {
	var checkpoint externalIDProgress
	if err != nil {
		return checkpoint, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return checkpoint, rows.Err()
	}
	var revision, hold int64
	var command string
	var processed, changed int16
	if rows.Scan(&revision, &command, &hold, &checkpoint.phase, &checkpoint.after, &processed, &changed) != nil ||
		rows.Next() || rows.Err() != nil || revision <= 0 || hold <= 0 || checkpoint.phase < externalIDUsers ||
		checkpoint.phase > externalIDComplete || processed < 0 || processed > externalIDBatchSize || changed < 0 || changed > processed ||
		checkpoint.phase == externalIDComplete && checkpoint.after != "" || checkpoint.phase == externalIDUsers && checkpoint.after == "" {
		return externalIDProgress{}, identity.UnavailableError{}
	}
	if checkpoint.after != "" {
		if _, err := identity.ParseSubjectID(checkpoint.after); err != nil || processed != externalIDBatchSize {
			return externalIDProgress{}, identity.UnavailableError{}
		}
	}
	id, err := identity.ParseCommandID(command)
	if err != nil {
		return externalIDProgress{}, identity.UnavailableError{}
	}
	checkpoint.result = ConnectionDeletionExternalIDDispositionResult{
		CommandID: id, Revision: uint64(revision), HoldRevision: uint64(hold), Processed: uint16(processed),
		Changed: uint16(changed), Exhausted: checkpoint.phase == externalIDComplete,
	}
	return checkpoint, nil
}

func (p *managedBulkProgressWorker) matchesExternalIDReceipt(checkpoint externalIDProgress, id identity.CommandID) bool {
	return id != "" && checkpoint.result.CommandID == id && checkpoint.result.HoldRevision == p.scope.ExpectedRevision &&
		checkpoint.result.Revision == p.externalIDDisposition.ExpectedRevision+1
}

func (p *managedBulkProgressWorker) applyExternalIDDisposition(ctx context.Context, w kernel.Work) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionExternalIDProgressSQL, p.latestExternalIDCheckpointArgs()...)
	before, err := readExternalIDProgress(ctx, rows, err)
	if err != nil {
		return err
	}
	if before.result.Revision != p.externalIDDisposition.ExpectedRevision || before.result.Exhausted {
		return identity.ConflictError{}
	}
	next, err := p.disposeExternalIDPage(ctx, w, before)
	if err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	revision, err := bigintArgument(next.result.Revision)
	if err != nil {
		return err
	}
	hold, err := bigintArgument(next.result.HoldRevision)
	if err != nil {
		return err
	}
	processed, err := smallintArgument(next.result.Processed)
	if err != nil {
		return err
	}
	changed, err := smallintArgument(next.result.Changed)
	if err != nil {
		return err
	}
	scope := p.scope.Inventory
	n, err := w.Exec(ctx, connectionDeletionExternalIDInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		revision, string(next.result.CommandID), hold, next.phase, next.after, processed, changed, at)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	p.externalIDResult = next
	return nil
}

func (p *managedBulkProgressWorker) disposeExternalIDPage(ctx context.Context, w kernel.Work, before externalIDProgress) (externalIDProgress, error) {
	phase := before.phase
	readSQL, updateSQL, moreSQL := connectionDeletionExternalIDUserPageSQL, connectionDeletionExternalIDUserUpdateSQL, connectionDeletionExternalIDUserMoreSQL
	if phase == externalIDGroups {
		readSQL, updateSQL, moreSQL = connectionDeletionExternalIDGroupPageSQL, connectionDeletionExternalIDGroupUpdateSQL, connectionDeletionExternalIDGroupMoreSQL
	}
	scope := p.scope.Inventory.Connection
	args := [4]any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)}
	next := externalIDProgress{phase: phase, after: before.after, result: ConnectionDeletionExternalIDDispositionResult{
		CommandID: p.input.CommandID, Revision: before.result.Revision + 1, HoldRevision: p.scope.ExpectedRevision,
	}}
	// Four maximum-size User rows fit below Work's 1 MiB response cap.
	// Fixed scalar slots also keep each update beneath its parameter cap.
	for next.result.Processed < externalIDBatchSize {
		processed, err := disposeExternalIDChunk(ctx, w, readSQL, updateSQL, args, &next)
		if err != nil {
			return externalIDProgress{}, err
		}
		if processed < externalIDChunkSize {
			next.finishExternalIDPhase()
			return next, nil
		}
	}
	rows, err := w.Query(ctx, moreSQL, append(args[:], next.after)...)
	var more bool
	if err := readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&more) }); err != nil {
		return externalIDProgress{}, err
	}
	if !more {
		next.finishExternalIDPhase()
	}
	return next, nil
}

func (p *externalIDProgress) finishExternalIDPhase() {
	p.phase++
	p.after = ""
	p.result.Exhausted = p.phase == externalIDComplete
}

func disposeExternalIDChunk(ctx context.Context, w kernel.Work, readSQL, updateSQL string, args [4]any, next *externalIDProgress) (int, error) {
	rows, err := w.Query(ctx, readSQL, append(args[:], next.after)...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var updates [4 + externalIDChunkSize*2]any
	copy(updates[:], args[:])
	processed, changes := 0, 0
	defer func() {
		for i := range changes {
			clear(updates[5+i*2].([]byte))
		}
	}()
	for rows.Next() {
		if processed == externalIDChunkSize {
			return 0, identity.UnavailableError{}
		}
		var id, stored string
		var wire []byte
		var deleted bool
		if err := rows.Scan(&id, &stored, &wire, &deleted); err != nil {
			clear(wire)
			return 0, identity.UnavailableError{}
		}
		if _, err := identity.ParseSubjectID(id); err != nil || id <= next.after {
			clear(wire)
			return 0, identity.UnavailableError{}
		}
		var column *string
		if next.phase == externalIDUsers {
			column = &stored
		}
		resource, changed, err := redactRetiredExternalID(wire, deleted, column)
		clear(wire)
		if err != nil {
			return 0, err
		}
		if changed {
			updates[4+changes*2], updates[5+changes*2] = id, resource
			changes++
		}
		next.after = id
		processed++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if changes != 0 {
		n, err := w.Exec(ctx, updateSQL, updates[:]...)
		if err != nil {
			return 0, err
		}
		if n != int64(changes) {
			return 0, identity.ConflictError{}
		}
	}
	processedCount, err := boundedUint16(processed)
	if err != nil {
		return 0, err
	}
	changedCount, err := boundedUint16(changes)
	if err != nil {
		return 0, err
	}
	next.result.Processed += processedCount
	next.result.Changed += changedCount
	return processed, nil
}

func (p *managedBulkProgressWorker) checkExternalIDDisposition(ctx context.Context, w kernel.Work) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionExternalIDProgressSQL, p.latestExternalIDCheckpointArgs()...)
	checkpoint, err := readExternalIDProgress(ctx, rows, err)
	if err != nil {
		return err
	}
	if !p.matchesExternalIDReceipt(checkpoint, p.input.CommandID) || checkpoint != p.externalIDResult {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverExternalIDDisposition(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	args, err := p.externalIDCheckpointArgs(p.externalIDDisposition.ExpectedRevision + 1)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, connectionDeletionExternalIDProgressSQL, args...)
	checkpoint, err := readExternalIDProgress(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if checkpoint.result.CommandID != binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	if !p.matchesExternalIDReceipt(checkpoint, binding.CommandID) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
