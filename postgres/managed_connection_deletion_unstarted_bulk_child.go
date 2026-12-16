package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionUnstartedBulkChildScope selects an exact original child
// of a retained Bulk parent under an admitted pending connection deletion.
type ConnectionDeletionUnstartedBulkChildScope struct {
	Inventory ConnectionDeletionBulkScope
	ParentID  identity.CommandID
	Ordinal   int
	ChildID   identity.CommandID
}

// ConnectionDeletionUnstartedBulkChildSettlement names the child that was
// marked failed/503 and the distinct cleanup command that owns the result.
type ConnectionDeletionUnstartedBulkChildSettlement struct {
	ChildID   identity.CommandID
	CommandID identity.CommandID
}

type deletionBulkSettlementMode uint8

const (
	settleUnstartedChild deletionBulkSettlementMode = iota
	settleAbortedChild
	recoverAndSettleExpiredGroup
)

// SettleConnectionDeletionUnstartedBulkChild definitively fails one ready,
// acyclic child whose original command was never claimed. Install the
// settlement expansion before using this opt-in operation. The exact
// administrator and idempotency key protect a single attempt; on uncertainty
// retry with the same key and original current session. No claimed child is
// settled, no provisioning authority is restored, and no cascade is closed.
func (s *ManagedConnectionService) SettleConnectionDeletionUnstartedBulkChild(ctx context.Context,
	auth organization.Authentication, scope ConnectionDeletionUnstartedBulkChildScope,
	key identity.IdempotencyKey) (ConnectionDeletionUnstartedBulkChildSettlement, error) {
	return s.settleConnectionDeletionBulkChild(ctx, auth, scope, key, settleUnstartedChild)
}

func (s *ManagedConnectionService) settleConnectionDeletionBulkChild(ctx context.Context,
	auth organization.Authentication, scope ConnectionDeletionUnstartedBulkChildScope,
	key identity.IdempotencyKey, mode deletionBulkSettlementMode) (ConnectionDeletionUnstartedBulkChildSettlement, error) {
	var zero ConnectionDeletionUnstartedBulkChildSettlement
	if ctx == nil || s == nil || s.writer == nil {
		return zero, ErrInvalidConfiguration
	}
	fields, err := scope.fields()
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := s.newManagedBulkCleanupWorker(ctx, auth, ConnectionDeletionBulkProgressScope{Inventory: scope.Inventory})
	if err != nil {
		return zero, err
	}
	p.child, p.abortedChild, p.recoverGroup = &scope, mode != settleUnstartedChild, mode == recoverAndSettleExpiredGroup
	if p.recoverGroup {
		fields = append(fields, identity.FeatureField{Name: "scim.bulk.recover-expired-group-create",
			Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
	}
	original, err := p.run(ctx, key, fields)
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionUnstartedChildReadSQL, scope.args()...)
	stored, err := readUnstartedBulkChild(ctx, rows, err)
	if err != nil || !stored.settledBy(original.CommandID) {
		return zero, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	if err := p.recheckDisclosure(ctx, auth); err != nil {
		return zero, err
	}
	return ConnectionDeletionUnstartedBulkChildSettlement{ChildID: scope.ChildID, CommandID: original.CommandID}, nil
}

func (s ConnectionDeletionUnstartedBulkChildScope) fields() ([]identity.FeatureField, error) {
	invalid := identity.InvalidInputError{Field: "scim_deletion_bulk_child"}
	if !s.Inventory.valid() || s.Ordinal < 0 || s.Ordinal >= 1000 || s.ParentID == s.ChildID {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(string(s.ParentID)); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(string(s.ChildID)); err != nil {
		return nil, invalid
	}
	return append(s.Inventory.featureFields(),
		identity.FeatureField{Name: "scim.bulk.parent", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.ParentID)}},
		identity.FeatureField{Name: "scim.bulk.ordinal", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(s.Ordinal)}},
		identity.FeatureField{Name: "scim.bulk.original-child", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.ChildID)}},
	), nil
}

func (s ConnectionDeletionUnstartedBulkChildScope) recordID() string {
	deletion := (ConnectionDeletionBulkProgressScope{Inventory: s.Inventory}).RecordID()
	input := strings.Join([]string{"scim-delete-unstarted-bulk-child-v1", deletion,
		string(s.ParentID), strconv.Itoa(s.Ordinal), string(s.ChildID)}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return hex.EncodeToString(digest[:])
}

func (s ConnectionDeletionUnstartedBulkChildScope) args() []any {
	return append(s.Inventory.args(), string(s.ParentID), s.sqlOrdinal(), string(s.ChildID))
}

// sqlOrdinal returns the ordinal as its smallint column value. An ordinal
// outside the column's 0..999 CHECK maps to -1, which matches no row.
func (s ConnectionDeletionUnstartedBulkChildScope) sqlOrdinal() int16 {
	if s.Ordinal < 0 || s.Ordinal >= 1000 {
		return -1
	}
	return int16(s.Ordinal)
}

type unstartedBulkChildEvidence struct {
	status            string
	code              int
	owner             identity.CommandID
	ready             bool
	allocatedRecordID string
}

func (e unstartedBulkChildEvidence) settledBy(id identity.CommandID) bool {
	return e.status == "failed" && e.code == 503 && e.owner == id
}

func readUnstartedBulkChild(ctx context.Context, rows connectionInventoryRows, err error) (unstartedBulkChildEvidence, error) {
	var evidence unstartedBulkChildEvidence
	var owner string
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		return row.Scan(&evidence.status, &evidence.code, &owner, &evidence.ready, &evidence.allocatedRecordID)
	})
	if err != nil {
		return unstartedBulkChildEvidence{}, managedConnectionReadError(ctx, err)
	}
	if owner != "" {
		id, err := identity.ParseCommandID(owner)
		if err != nil || evidence.status != "failed" || evidence.code != 503 {
			return unstartedBulkChildEvidence{}, identity.UnavailableError{}
		}
		evidence.owner = id
	}
	return evidence, nil
}

func (p *managedBulkProgressWorker) settleChild(ctx context.Context, w kernel.Work, command identity.Command) error {
	scope := p.child
	// The original provisioning writer uses this connection row's UPDATE
	// fence. A new claim alone cannot resurrect child execution once pending.
	rows, err := w.Query(ctx, connectionDeletionUnstartedChildLockSQL, scope.args()...)
	current, err := readUnstartedBulkChild(ctx, rows, err)
	if err != nil {
		return err
	}
	if (current.status != "admitted" && current.status != "dependency-blocked") || !current.ready ||
		current.owner != "" || current.code != 0 {
		return identity.ConflictError{}
	}
	if p.recoverGroup {
		if err := p.recoverPendingBulkGroupCreate(ctx, w, command, current.allocatedRecordID); err != nil {
			return err
		}
	}
	if err := p.requireOriginalChildOutcome(ctx, w, command, current.allocatedRecordID); err != nil {
		return err
	}
	count, err := w.Exec(ctx, connectionDeletionUnstartedChildSettleSQL, string(scope.ParentID),
		scope.sqlOrdinal(), string(scope.ChildID), string(p.input.CommandID))
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) requireChildSettlement(ctx context.Context, w kernel.Work, command identity.Command) error {
	rows, err := w.Query(ctx, connectionDeletionUnstartedChildReadSQL, p.child.args()...)
	current, err := readUnstartedBulkChild(ctx, rows, err)
	if err != nil {
		return err
	}
	if !current.settledBy(p.input.CommandID) {
		return identity.ConflictError{}
	}
	return p.requireOriginalChildOutcome(ctx, w, command, current.allocatedRecordID)
}

func (p *managedBulkProgressWorker) requireOriginalChildOutcome(ctx context.Context, w kernel.Work, command identity.Command, recordID string) error {
	if p.abortedChild {
		return w.RequireSCIMDeletionAbortedBulkChild(ctx, p, command, p.child.ParentID, p.child.ChildID, recordID)
	}
	return w.RequireSCIMDeletionUnstartedBulkChild(ctx, p, command, p.child.ChildID)
}

func (p *managedBulkProgressWorker) recoverChildSettlement(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, feature, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || feature != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, connectionDeletionUnstartedChildReadSQL, p.child.args()...)
	stored, err := readUnstartedBulkChild(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if stored.settledBy(binding.CommandID) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

// Keep the existing predecessor semantics, but maintain one exact child-key
// lookup per declared dependency. A plain anti-join can scan the entire
// retained parent even when the selected child has only one dependency.
const connectionDeletionUnstartedChildReadySQL = bulkPriorComponentsReady + `
 AND NOT EXISTS (
  SELECT 1 FROM unnest(child.dependency_ids) AS dependency(id)
  LEFT JOIN LATERAL (
   SELECT true AS succeeded FROM scim.bulk_children predecessor
   WHERE predecessor.command_id=dependency.id AND predecessor.parent_id=child.parent_id AND predecessor.status='succeeded'
   LIMIT 1
  ) observed ON true
  WHERE observed.succeeded IS NULL
 )`

const connectionDeletionUnstartedChildProjectionSQL = `)
 SELECT child.status,COALESCE(child.result_code,0),COALESCE(child.deletion_settlement_command_id,''),
        (NOT child.cyclic AND ` + connectionDeletionUnstartedChildReadySQL + `),child.resource_id
 FROM target t JOIN scim.bulk_requests parent ON parent.parent_id=$9
 JOIN scim.bulk_children child ON child.parent_id=parent.parent_id AND child.ordinal=$10::smallint AND child.command_id=$11
 WHERE parent.tenant_id=$1 AND parent.organization_id=$2 AND parent.provider_id=$3 AND parent.connection_id=$4`

const connectionDeletionUnstartedChildReadSQL = connectionDeletionBulkProgressTargetSQL + connectionDeletionUnstartedChildProjectionSQL
const connectionDeletionUnstartedChildLockSQL = connectionDeletionBulkProgressTargetSQL + " FOR UPDATE OF c FOR SHARE OF d" +
	connectionDeletionUnstartedChildProjectionSQL + " FOR UPDATE OF parent,child"

const connectionDeletionUnstartedChildSettleSQL = `WITH settled AS (
 UPDATE scim.bulk_children child SET status='failed',result_code=503,deletion_settlement_command_id=$4
 FROM scim.bulk_requests parent WHERE parent.parent_id=$1 AND child.parent_id=parent.parent_id AND child.ordinal=$2::smallint
 AND child.command_id=$3 AND child.status IN ('admitted','dependency-blocked') AND NOT child.cyclic
 AND child.result_code IS NULL AND child.deletion_settlement_command_id IS NULL AND ` + connectionDeletionUnstartedChildReadySQL + `
 RETURNING child.parent_id
 )
 UPDATE scim.bulk_requests parent SET failed_count=parent.failed_count+1,
 cutoff_active=(parent.fail_on_errors>0 AND parent.failed_count+1>=parent.fail_on_errors)
 FROM settled WHERE parent.parent_id=settled.parent_id`
