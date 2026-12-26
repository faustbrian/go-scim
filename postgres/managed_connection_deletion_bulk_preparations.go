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

// ConnectionDeletionBulkPreparationDispositionPermission independently
// authorizes removing encrypted mutation preparations, not Bulk results.
const ConnectionDeletionBulkPreparationDispositionPermission authorization.Action = "scim:dispose-bulk-preparations"

// ConnectionDeletionBulkPreparationDispositionRequest binds one page to the
// original pending deletion, its current clear hold, and an expected
// disposition revision (initially zero). The owner selects the next parent.
type ConnectionDeletionBulkPreparationDispositionRequest struct {
	Scope            ConnectionDeletionBulkScope
	HoldRevision     uint64
	ExpectedRevision uint64
}

// ConnectionDeletionBulkPreparationDispositionResult is a durable receipt
// for one parent. ParentID is empty only for an empty exhausted scan.
// Exhausted covers this material only and does not complete deletion.
type ConnectionDeletionBulkPreparationDispositionResult struct {
	CommandID    identity.CommandID
	Revision     uint64
	HoldRevision uint64
	ParentID     identity.CommandID
	Disposed     uint16
	Exhausted    bool
}

// WithConnectionDeletionBulkPreparationDisposition selects an exact retention
// policy on a copy. Install the optional migration before use. Update the
// kernel actor authorization version when effective permission changes.
// Policy callbacks execute outside database locks.
func (s *ManagedConnectionService) WithConnectionDeletionBulkPreparationDisposition(policy authorization.Service) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || policy == nil {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	selected.deletionBulkPreparationPolicy = policy
	return &selected, nil
}

// DisposeConnectionDeletionBulkPreparations clears only encrypted preparation
// bytes in one fully terminal parent, preserving its graph and native result
// custody. Continue under new keys with the returned revision until Exhausted.
// After an unknown outcome retry the same key, input and still-authorized
// session; replay returns the original receipt without processing a new page.
func (s *ManagedConnectionService) DisposeConnectionDeletionBulkPreparations(ctx context.Context, auth organization.Authentication,
	request ConnectionDeletionBulkPreparationDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionBulkPreparationDispositionResult, error) {
	return s.disposeConnectionDeletionBulkPreparations(ctx, adminDeletionCaller{auth: auth}, request, key)
}

func (s *ManagedConnectionService) disposeConnectionDeletionBulkPreparations(ctx context.Context, caller deletionCaller,
	request ConnectionDeletionBulkPreparationDispositionRequest, key identity.IdempotencyKey,
) (ConnectionDeletionBulkPreparationDispositionResult, error) {
	var zero ConnectionDeletionBulkPreparationDispositionResult
	if ctx == nil || s == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if s.deletionBulkPreparationPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !request.Scope.valid() || request.HoldRevision == 0 || request.HoldRevision > math.MaxInt64 || request.ExpectedRevision >= math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_bulk_preparations"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{
		Inventory: request.Scope, ExpectedRevision: request.HoldRevision,
	})
	if err != nil {
		return zero, err
	}
	p.bulkPreparationDisposition = &request
	command, err := p.runDeletionDisposition(ctx, key)
	if err != nil {
		return zero, err
	}
	args, err := p.bulkPreparationProgressArgs(request.ExpectedRevision + 1)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionBulkPreparationProgressSQL, args...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	result, err := readBulkPreparationDispositionResult(ctx, rows, nil)
	if err != nil || !p.matchesBulkPreparationDisposition(result, command.CommandID) {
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

func connectionDeletionBulkPreparationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.dispose-bulk-preparations",
		SchemaID: "scim-connection-delete-bulk-preparation-disposition-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

// Select one indexed parent. The inventory has checked that the whole graph
// is present and terminal; the statement also declines any open child and
// touches only non-empty preparations. It returns no original payloads.
const connectionDeletionBulkPreparationDisposeSQL = `WITH selected AS MATERIALIZED (
 SELECT p.parent_id FROM scim.bulk_requests p
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.connection_id=$4 AND p.parent_id=$5
), target AS MATERIALIZED (
 SELECT p.parent_id FROM selected p
 WHERE NOT COALESCE((SELECT true FROM scim.bulk_children c WHERE c.parent_id=p.parent_id
  AND c.status NOT IN ('succeeded','failed','skipped') ORDER BY c.ordinal LIMIT 1),false)
), disposed AS (
 UPDATE scim.bulk_children SET group_mutation_input=NULL
 WHERE parent_id=$5 AND EXISTS(SELECT 1 FROM target) AND group_mutation_input IS NOT NULL
 AND status IN ('succeeded','failed','skipped') RETURNING 1
)
SELECT EXISTS(SELECT 1 FROM target), count(*) FROM disposed`

const connectionDeletionBulkPreparationProgressSQL = `WITH admission AS MATERIALIZED (
 SELECT d.cascade_id,d.generation FROM scim.connection_delete_cascades d` + connectionDeletionHoldAdmissionWhere + `
)
 SELECT p.revision,p.command_id,p.hold_revision,p.parent_id,p.disposed,p.exhausted
 FROM admission d CROSS JOIN LATERAL (
  SELECT revision,command_id,hold_revision,parent_id,disposed,exhausted
  FROM scim.connection_delete_bulk_preparation_progress p WHERE p.cascade_id=d.cascade_id AND p.generation=d.generation
   AND p.revision<=$9 ORDER BY p.revision DESC LIMIT 1
 ) p`

const connectionDeletionBulkPreparationInsertSQL = `INSERT INTO scim.connection_delete_bulk_preparation_progress
 (cascade_id,generation,revision,command_id,hold_revision,parent_id,disposed,exhausted,processed_at)
 VALUES($1,$2::numeric,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(cascade_id,generation,revision) DO NOTHING`

func (p *managedBulkProgressWorker) latestBulkPreparationProgressArgs() []any {
	return append(p.scope.Inventory.args(), int64(math.MaxInt64))
}

func (p *managedBulkProgressWorker) bulkPreparationProgressArgs(revision uint64) ([]any, error) {
	bound, err := bigintArgument(revision)
	if err != nil {
		return nil, err
	}
	return append(p.scope.Inventory.args(), bound), nil
}

func readBulkPreparationDispositionResult(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionBulkPreparationDispositionResult, error) {
	var zero ConnectionDeletionBulkPreparationDispositionResult
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil || ctx.Err() != nil {
			return zero, identity.UnavailableError{}
		}
		return zero, nil
	}
	var rev, hold int64
	var command, parent string
	var disposed int16
	var exhausted bool
	if rows.Scan(&rev, &command, &hold, &parent, &disposed, &exhausted) != nil || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
		return zero, identity.UnavailableError{}
	}
	revision, revisionErr := storedRevision(rev)
	holdRevision, holdErr := storedRevision(hold)
	disposedCount, disposedErr := storedSmallint(disposed)
	if revisionErr != nil || holdErr != nil || disposedErr != nil {
		return zero, identity.UnavailableError{}
	}
	result := ConnectionDeletionBulkPreparationDispositionResult{CommandID: identity.CommandID(command), Revision: revision,
		HoldRevision: holdRevision, ParentID: identity.CommandID(parent), Disposed: disposedCount, Exhausted: exhausted}
	if !validBulkPreparationDispositionResult(result) {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}

func validBulkPreparationDispositionResult(result ConnectionDeletionBulkPreparationDispositionResult) bool {
	if result.Revision == 0 || result.Revision > math.MaxInt64 || result.HoldRevision == 0 || result.HoldRevision > math.MaxInt64 || result.Disposed > 1000 {
		return false
	}
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
		return false
	}
	if result.ParentID == "" {
		return result.Exhausted && result.Disposed == 0
	}
	_, err := identity.ParseCommandID(string(result.ParentID))
	return err == nil && result.ParentID != result.CommandID
}

func (p *managedBulkProgressWorker) matchesBulkPreparationDisposition(result ConnectionDeletionBulkPreparationDispositionResult, id identity.CommandID) bool {
	return id != "" && result.CommandID == id && result.HoldRevision == p.scope.ExpectedRevision &&
		result.Revision == p.bulkPreparationDisposition.ExpectedRevision+1
}

func (p *managedBulkProgressWorker) applyBulkPreparationDisposition(ctx context.Context, w kernel.Work) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionBulkPreparationProgressSQL, p.latestBulkPreparationProgressArgs()...)
	before, err := readBulkPreparationDispositionResult(ctx, rows, err)
	if err != nil {
		return err
	}
	if before.Revision != p.bulkPreparationDisposition.ExpectedRevision || before.Exhausted {
		return identity.ConflictError{}
	}
	next, err := p.disposeBulkPreparationPage(ctx, w, before)
	if err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	revision, err := bigintArgument(next.Revision)
	if err != nil {
		return err
	}
	hold, err := bigintArgument(next.HoldRevision)
	if err != nil {
		return err
	}
	disposed, err := smallintArgument(next.Disposed)
	if err != nil {
		return err
	}
	scope := p.scope.Inventory
	n, err := w.Exec(ctx, connectionDeletionBulkPreparationInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		revision, string(next.CommandID), hold, string(next.ParentID), disposed, next.Exhausted, at)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	p.bulkPreparationResult = next
	return nil
}

func (p *managedBulkProgressWorker) disposeBulkPreparationPage(ctx context.Context, w kernel.Work, before ConnectionDeletionBulkPreparationDispositionResult) (ConnectionDeletionBulkPreparationDispositionResult, error) {
	var zero ConnectionDeletionBulkPreparationDispositionResult
	scope := p.scope.Inventory
	args := scope.args()
	rows, err := w.Query(ctx, observeConnectionDeletionBulkSQL, append(args, string(before.ParentID), int64(2))...)
	page, err := readConnectionDeletionBulkPage(ctx, rows, err, before.ParentID, 1)
	if err != nil {
		return zero, err
	}
	next := ConnectionDeletionBulkPreparationDispositionResult{CommandID: p.input.CommandID, Revision: before.Revision + 1,
		HoldRevision: p.scope.ExpectedRevision, Exhausted: page.NextAfter == ""}
	if len(page.Parents) == 0 {
		if before.Revision != 0 {
			// The previous page proved another parent existed and no legal
			// writer can remove it from this pending generation.
			return zero, identity.UnavailableError{}
		}
		return next, nil
	}
	parent := page.Parents[0]
	if parent.Incomplete {
		return zero, identity.ConflictError{}
	}
	rows, err = w.Query(ctx, connectionDeletionBulkPreparationDisposeSQL, append(args[:4:4], string(parent.CommandID))...)
	var found bool
	var disposed int64
	if err := readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&found, &disposed) }); err != nil {
		return zero, err
	}
	if !found || disposed < 0 || disposed > 1000 {
		return zero, identity.ConflictError{}
	}
	next.ParentID, next.Disposed = parent.CommandID, uint16(disposed)
	return next, nil
}

func (p *managedBulkProgressWorker) checkBulkPreparationDisposition(ctx context.Context, w kernel.Work) error {
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionBulkPreparationProgressSQL, p.latestBulkPreparationProgressArgs()...)
	result, err := readBulkPreparationDispositionResult(ctx, rows, err)
	if err != nil {
		return err
	}
	if !p.matchesBulkPreparationDisposition(result, p.input.CommandID) || result != p.bulkPreparationResult {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverBulkPreparationDisposition(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	args, err := p.bulkPreparationProgressArgs(p.bulkPreparationDisposition.ExpectedRevision + 1)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, connectionDeletionBulkPreparationProgressSQL, args...)
	result, err := readBulkPreparationDispositionResult(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if result.CommandID != binding.CommandID {
		return kernel.RecoveryNotCommitted, nil
	}
	if !p.matchesBulkPreparationDisposition(result, binding.CommandID) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
