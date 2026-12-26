package scimpostgres

import (
	"context"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionSettlementResult is retained terminal custody for the
// original admitted source. It identifies the distinct owner command and its
// canonical terminal event, successor connection version and historical clear
// hold. It grants no provisioning authority or permission to erase identities.
type ConnectionDeletionSettlementResult struct {
	CommandID    identity.CommandID
	EventID      string
	Version      uint64
	HoldRevision uint64
	SettledAt    time.Time
}

// WithConnectionDeletionSettlement selects the native terminal owner on a copy
// without IO or authority changes. Install all four phases of
// ConnectionDeletionSettlementMigrationSource before use. The execution also
// requires the independently selected four consumer key histories and material
// read prerequisites; no other producer or default writer is selected here.
func (s *ManagedConnectionService) WithConnectionDeletionSettlement() (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	selected.deletionSettlement = true
	return &selected, nil
}

// SettleConnectionDeletion atomically advances one exact pending managed
// connection and cascade to deleted with a protected receipt, audit and one
// scim_connection.deleted.v1 event. The native transaction locks current
// authority and the original source, authenticates all four retained consumer
// approvals and checks the latest clear hold and actual material custody. Its
// final commit callback rechecks the exact provisional terminal state and the
// same authority, hold, consumer and custody inputs; it cannot bind a new event.
// Reporting deadline expiry never prevents otherwise valid recovery.
//
// A fresh current org:scim-write administrator is required. Select the same
// provenance, unstarted retirement and material policy configuration as for
// ObserveConnectionDeletionMaterialReady and retain the independent scim,
// scim/organization, sso and audit evidence keys. Missing, held, incomplete or
// stale inputs return no terminal result; a detached observation is not proof.
// No identities, memberships, resources, consumer proofs or original admission
// fields are erased or changed. The service bounds IO by MaximumDuration.
//
// Retry an unknown outcome with the original scope, key and currently
// authorized original session. Exact retries recover the original terminal
// command, event, version, hold and time through the native journal without
// reopening deletion or repeating effects. A known noncommit requires a new key;
// a fresh key cannot create a second terminal event. Unknown outcomes disclose
// no successful terminal result.
func (s *ManagedConnectionService) SettleConnectionDeletion(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey,
) (ConnectionDeletionSettlementResult, error) {
	return s.settleConnectionDeletion(ctx, adminDeletionCaller{auth: auth}, scope, key)
}

func (s *ManagedConnectionService) settleConnectionDeletion(ctx context.Context, caller deletionCaller,
	scope ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey,
) (ConnectionDeletionSettlementResult, error) {
	var zero ConnectionDeletionSettlementResult
	if ctx == nil || s == nil || s.pool == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	writer := s.writer()
	if !s.deletionSettlement || s.deletionSCIM == nil || s.deletionOrganization == nil || s.deletionSSO == nil || s.deletionAudit == nil ||
		writer == nil || !writer.standalonePatchPreparationProvenance || !writer.unstartedStandalonePatchRetirement ||
		s.deletionStandalonePreparationPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !scope.Inventory.valid() || scope.Inventory.Generation != 1 || scope.Inventory.AggregateVersion == math.MaxUint64 ||
		scope.HoldRevision == 0 || scope.HoldRevision > math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_settlement"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{
		Inventory: scope.Inventory, ExpectedRevision: scope.HoldRevision,
	})
	if err != nil {
		return zero, err
	}
	var original string
	if err := s.pool.Raw().QueryRow(ctx, connectionDeletionSettlementOriginalSQL, scope.Inventory.args()...).Scan(&original); err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	id, err := identity.ParseCommandID(original)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	p.settlement = &managedDeletionSettlement{original: id}
	fields := append(scope.Inventory.featureFields(),
		identity.FeatureField{Name: "connection-deletion.hold-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.HoldRevision}},
		identity.FeatureField{Name: "connection-deletion.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: original}},
		identity.FeatureField{Name: "connection-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.Inventory.Connection.ProviderConnectionID)}},
		identity.FeatureField{Name: "cascade-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(scope.Inventory.CascadeID)}},
		identity.FeatureField{Name: "generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.Inventory.Generation}},
		identity.FeatureField{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.Inventory.AggregateVersion}})
	command, err := p.run(ctx, key, fields)
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionSettlementResultSQL, scope.Inventory.args()...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	stored, err := p.readDeletionSettlementResult(ctx, rows, nil)
	if err != nil || stored.CommandID != command.CommandID || stored.HoldRevision != scope.HoldRevision {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	return stored, nil
}

type managedDeletionSettlement struct {
	original       identity.CommandID
	previousEffect [32]byte
	approvals      deletionSettlementApprovals
	staged         ConnectionDeletionSettlementResult
}
