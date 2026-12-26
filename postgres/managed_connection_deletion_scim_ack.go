package scimpostgres

import (
	"context"
	"maps"
	"math"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionSCIMAcknowledgement is the original independently signed
// local material checkpoint. It does not acknowledge another consumer or close
// the connection deletion. HoldRevision identifies its historical clear hold,
// not the current hold state.
type ConnectionDeletionSCIMAcknowledgement struct {
	CommandID       identity.CommandID
	Acknowledgement identity.LifecycleAcknowledgementV1
	HoldRevision    uint64
}

type managedDeletionSCIMKeys struct {
	current uint32
	keys    map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// WithConnectionDeletionSCIMAcknowledgements selects a copy with dedicated
// local SCIM signing keys. Retain historical keys for exact retries. Install
// ConnectionDeletionSCIMAcknowledgementMigrationSource and the material read
// prerequisites before calling AcknowledgeConnectionDeletionSCIM. Selection
// performs no IO, grants no authority and changes no default writer behavior.
func (s *ManagedConnectionService) WithConnectionDeletionSCIMAcknowledgements(current uint32,
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || current == 0 || len(keys) > 16 || keys[current] == (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return nil, ErrInvalidConfiguration
	}
	for version, key := range keys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, ErrInvalidConfiguration
		}
	}
	selected := *s
	selected.deletionSCIM = &managedDeletionSCIMKeys{current: current, keys: maps.Clone(keys)}
	return &selected, nil
}

// AcknowledgeConnectionDeletionSCIM commits one immutable signed local material
// acknowledgement for an admitted pending deletion. A fresh org:scim-write
// administrator, exact original scope, latest explicit clear hold and actual
// native material checkpoints are required. The same Work checks installed
// cutover/guards and known-scoped and tenant-ambiguous legacy preparation
// absence both during Apply and immediately before commit. No detached
// observation is accepted as mutation authority.
//
// Select provenance, unstarted retirement and the standalone preparation policy
// as for ObserveConnectionDeletionMaterialReady, plus dedicated SCIM signing
// keys. This operation never invokes that erasure policy, erases material,
// reactivates a credential, acknowledges other consumers or closes a cascade.
// Missing storage prerequisites are Unavailable; held, stale or incomplete
// admission denies without proof. The service bounds IO by MaximumDuration.
//
// Retry an unknown outcome with the original scope, key and currently authorized
// original session. Committed retries return the original command, signed bytes,
// time and retained signing key even after a later hold, without readmitting a
// fresh mutation. A known noncommit requires a new key. Current authority is
// rechecked before disclosure; an unknown outcome returns no acknowledgement.
func (s *ManagedConnectionService) AcknowledgeConnectionDeletionSCIM(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey,
) (ConnectionDeletionSCIMAcknowledgement, error) {
	return s.acknowledgeConnectionDeletionSCIM(ctx, adminDeletionCaller{auth: auth}, scope, key)
}

func (s *ManagedConnectionService) acknowledgeConnectionDeletionSCIM(ctx context.Context, caller deletionCaller,
	scope ConnectionDeletionStandalonePreparationInventoryScope, key identity.IdempotencyKey,
) (ConnectionDeletionSCIMAcknowledgement, error) {
	var zero ConnectionDeletionSCIMAcknowledgement
	if ctx == nil || s == nil || s.pool == nil || s.writer == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	writer := s.writer()
	if s.deletionSCIM == nil || writer == nil || !writer.standalonePatchPreparationProvenance ||
		!writer.unstartedStandalonePatchRetirement || s.deletionStandalonePreparationPolicy == nil {
		return zero, identity.ForbiddenError{}
	}
	if !scope.Inventory.valid() || scope.HoldRevision == 0 || scope.HoldRevision > math.MaxInt64 {
		return zero, identity.InvalidInputError{Field: "scim_deletion_scim_ack"}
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
	if err := s.pool.Raw().QueryRow(ctx, connectionDeletionSCIMOriginalSQL, scope.Inventory.args()...).Scan(&original); err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	id, err := identity.ParseCommandID(original)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	p.scimAck = &managedDeletionSCIMAck{original: id}
	fields := append(scope.Inventory.featureFields(),
		identity.FeatureField{Name: "connection-deletion.hold-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: scope.HoldRevision}},
		identity.FeatureField{Name: "connection-deletion.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: original}})
	command, err := p.run(ctx, key, fields)
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionSCIMCheckpointSQL, scope.Inventory.args()...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	stored, err := p.readDeletionSCIMCheckpoint(ctx, rows, nil)
	if err != nil || stored.CommandID != command.CommandID || stored.HoldRevision != scope.HoldRevision {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	return stored, nil
}

type managedDeletionSCIMAck struct {
	original identity.CommandID
	staged   ConnectionDeletionSCIMAcknowledgement
}
