package scimpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
)

type connectionDeletionSettlementMaterialReader func(context.Context, string, ...any) (connectionInventoryRows, error)

// connectionDeletionSettlementMaterialReady borrows the caller's bounded
// transaction reader. It proves only native local retained-material readiness;
// it grants no authority and does not acknowledge or settle any consumer.
// The caller owns the connection/hold fences and the surrounding transaction.
func connectionDeletionSettlementMaterialReady(ctx context.Context, reader connectionDeletionSettlementMaterialReader,
	scope ConnectionDeletionBulkScope, expectedHoldRevision uint64,
) (bool, error) {
	if ctx == nil || reader == nil {
		return false, ErrInvalidConfiguration
	}
	if !scope.valid() || expectedHoldRevision == 0 || expectedHoldRevision > math.MaxInt64 {
		return false, identity.InvalidInputError{Field: "scim_deletion_settlement_material"}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	args := append(scope.args(), int64(expectedHoldRevision))
	rows, err := reader(ctx, connectionDeletionSettlementMaterialReadySQL, args...)
	var ready bool
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		return row.Scan(&ready)
	})
	if err != nil {
		return false, managedConnectionReadError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return ready, nil
}

// LIFECYCLE_CASCADES.md's SCIM deletion row requires declared material
// disposition before closure. Empty inventories are not historical checkpoints.
// Resolve the exact admission first, then seek each latest cursor on its native
// (cascade_id,generation,revision) key. Do not cap the latest hold/cursor reads:
// that would hide a superseding hold or unfinished continuation. Irreversible
// dispositions may predate a later clear hold, but may never come from its future.
const connectionDeletionSettlementMaterialReadySQL = `WITH admission AS MATERIALIZED (
 SELECT d.cascade_id,d.generation
 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 LEFT JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionHoldAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending'
 AND c.version=d.aggregate_version AND c.command_id=d.command_id
 AND c.credential_digest IS NULL AND m.mappings IS NULL
)
SELECT COALESCE((
 SELECT h.revision=$9::bigint AND h.state='clear'
  AND v.hold_revision<=$9::bigint AND m.hold_revision<=$9::bigint
  AND b.hold_revision<=$9::bigint AND b.exhausted
  AND e.hold_revision<=$9::bigint AND e.next_phase=2 AND e.after_resource_id=''
 FROM admission d
 JOIN scim.connection_delete_verifier_dispositions v USING(cascade_id,generation)
 JOIN scim.connection_delete_mapping_dispositions m USING(cascade_id,generation)
 CROSS JOIN LATERAL (
  SELECT revision,state FROM scim.connection_delete_hold_decisions
  WHERE cascade_id=d.cascade_id AND generation=d.generation ORDER BY revision DESC LIMIT 1
 ) h
 CROSS JOIN LATERAL (
  SELECT hold_revision,exhausted FROM scim.connection_delete_bulk_preparation_progress
  WHERE cascade_id=d.cascade_id AND generation=d.generation ORDER BY revision DESC LIMIT 1
 ) b
 CROSS JOIN LATERAL (
  SELECT hold_revision,next_phase,after_resource_id FROM scim.connection_delete_external_id_progress
  WHERE cascade_id=d.cascade_id AND generation=d.generation ORDER BY revision DESC LIMIT 1
 ) e
),false)`
