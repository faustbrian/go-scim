package scimpostgres

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Terminal custody survives ordinary outbox payload pruning. The native journal
// and immutable outbox binding establish the committed owner command/effect;
// neither a present terminal row alone nor a missing payload proves an outcome.
// Return inconsistent terminal rows as errors, not apparent pending absence.
const connectionDeletionSettlementResultSQL = `SELECT d.terminal_command_id,d.terminal_event_id,d.terminal_version::text,
 d.terminal_at,d.settled_hold_revision,c.effect_digest,
 c.state='deleted' AND c.version=d.terminal_version AND c.command_id=d.terminal_command_id
 AND c.credential_digest IS NULL AND m.mappings IS NULL
 AND EXISTS(SELECT 1 FROM identity.commands j WHERE j.tenant_id=d.tenant_id
  AND j.command_id=decode(translate(d.terminal_command_id,'-_','+/')||'==','base64')
  AND j.state='committed' AND j.purpose IN('identity.scim.connection-delete.settle','identity.scim.connection-delete.organization-deletion.settle') AND j.result IS NOT NULL)
 AND EXISTS(SELECT 1 FROM public.identity_outbox_bindings o WHERE o.tenant_id=d.tenant_id
  AND o.command_id=decode(translate(d.terminal_command_id,'-_','+/')||'==','base64')
  AND o.effect_id=d.terminal_event_id AND o.event_index=0),d.command_id
 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 LEFT JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionSettlementAdmissionWhere + ` AND d.state='deleted'`

func (p *managedBulkProgressWorker) readDeletionSettlementResult(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionSettlementResult, error) {
	var zero ConnectionDeletionSettlementResult
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, rows.Err()
	}
	var command, event, version, original string
	var at time.Time
	var revision int64
	var effect []byte
	var consistent bool
	if rows.Scan(&command, &event, &version, &at, &revision, &effect, &consistent, &original) != nil || rows.Next() || rows.Err() != nil ||
		!consistent || revision <= 0 || at.IsZero() || at.Nanosecond()%1000 != 0 || len(event) != 64 || strings.Trim(event, "0123456789abcdef") != "" {
		return zero, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	if err != nil || id == p.settlement.original || original != string(p.settlement.original) {
		return zero, identity.UnavailableError{}
	}
	successor, err := strconv.ParseUint(version, 10, 64)
	if err != nil || successor != p.scope.Inventory.AggregateVersion+1 {
		return zero, identity.UnavailableError{}
	}
	expected, err := p.settlementEffect()
	if err != nil || !bytes.Equal(effect, expected[:]) {
		return zero, identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return ConnectionDeletionSettlementResult{CommandID: id, EventID: event, Version: successor,
		HoldRevision: uint64(revision), SettledAt: at.UTC()}, nil
}

func (p *managedBulkProgressWorker) recoverDeletionSettlement(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, connectionDeletionSettlementResultSQL, p.scope.Inventory.args()...)
	stored, err := p.readDeletionSettlementResult(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if stored.CommandID == "" {
		return kernel.RecoveryNotCommitted, nil
	}
	if stored.CommandID != binding.CommandID || stored.HoldRevision != p.scope.ExpectedRevision {
		return kernel.RecoveryUnknown, identity.ConflictError{}
	}
	return kernel.RecoveryCommitted, nil
}
