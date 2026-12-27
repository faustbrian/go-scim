package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func connectionDeletionSettlementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.settle",
		SchemaID: "scim-connection-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
}

// LIFECYCLE_CONSUMERS.md's v1 SCIM deletion profile is exactly these four
// semantic owners. Unknown additions need a new admitted profile, not silent
// closure using the subset this implementation understands.
const connectionDeletionSettlementAdmissionWhere = connectionDeletionHoldAdmissionWhere + `
 AND d.required_consumers='{"scim":1,"scim/organization":1,"sso":1,"audit":1}'::jsonb`

const connectionDeletionSettlementOriginalSQL = `SELECT d.command_id FROM scim.connection_delete_cascades d` + connectionDeletionSettlementAdmissionWhere

const connectionDeletionSettlementLockSQL = `SELECT d.command_id,c.effect_digest
 FROM scim.connection_delete_cascades d JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionSettlementAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 FOR UPDATE OF c FOR SHARE OF d`

const connectionDeletionSettlementOriginalEventSQL = `SELECT d.command_id,e.payload,o.canonical_sha256
 FROM scim.connection_delete_cascades d
 JOIN identity.commands j ON j.tenant_id=d.tenant_id AND j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND j.state='committed' AND j.purpose IN('identity.scim.connection-delete','identity.scim.connection-delete.organization-deletion.admit')
 JOIN public.identity_outbox_bindings o ON o.tenant_id=d.tenant_id AND o.command_id=j.command_id AND o.effect_id=d.trigger_event_id AND o.event_index=0
 JOIN public.outbox_messages e ON e.id=o.effect_id AND e.topic='scim_connection.deletion_requested.v1' AND e.payload_version=1` + connectionDeletionSettlementAdmissionWhere

// Signatures establish the independent consumer identities. Their immutable
// native rows must also belong to actual committed owner commands, including
// the exact Bulk revision accepted by the organization bridge.
const connectionDeletionSettlementProducerCommandsSQL = `SELECT EXISTS(SELECT 1
 FROM scim.connection_delete_cascades d
 JOIN scim.connection_delete_scim_acknowledgements s USING(cascade_id,generation)
 JOIN scim.connection_delete_organization_acknowledgements o USING(cascade_id,generation)
 JOIN scim.connection_delete_sso_acknowledgements x USING(cascade_id,generation)
 JOIN scim.connection_delete_audit_acknowledgements a USING(cascade_id,generation)
 JOIN scim.connection_delete_bulk_progress b ON b.cascade_id=d.cascade_id AND b.generation=d.generation AND b.revision=o.bulk_revision AND b.exhausted
 JOIN identity.commands js ON js.tenant_id=d.tenant_id AND js.command_id=decode(translate(s.applied_command_id,'-_','+/')||'==','base64') AND js.state='committed' AND js.purpose IN('identity.scim.connection-delete.scim-ack','identity.scim.connection-delete.organization-deletion.scim-ack')
 JOIN identity.commands jo ON jo.tenant_id=d.tenant_id AND jo.command_id=decode(translate(o.applied_command_id,'-_','+/')||'==','base64') AND jo.state='committed' AND jo.purpose IN('identity.scim.connection-delete.organization-ack','identity.scim.connection-delete.organization-deletion.organization-ack')
 JOIN identity.commands jx ON jx.tenant_id=d.tenant_id AND jx.command_id=decode(translate(x.applied_command_id,'-_','+/')||'==','base64') AND jx.state='committed' AND jx.purpose IN('identity.scim.connection-delete.sso-ack','identity.scim.connection-delete.organization-deletion.sso-ack')
 JOIN identity.commands ja ON ja.tenant_id=d.tenant_id AND ja.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64') AND ja.state='committed' AND ja.purpose IN('identity.scim.connection-delete.audit-ack','identity.scim.connection-delete.organization-deletion.audit-ack')` + connectionDeletionSettlementAdmissionWhere + `)`

const connectionDeletionSettlementConnectionUpdateSQL = `UPDATE scim.connections SET state='deleted',version=$5::numeric,command_id=$6,effect_digest=$7
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND version=$8::numeric
 AND state='deletion-pending' AND command_id=$9 AND effect_digest=$10 AND credential_digest IS NULL`

const connectionDeletionSettlementCascadeUpdateSQL = `UPDATE scim.connection_delete_cascades d SET state='deleted',terminal_command_id=$10,
 terminal_event_id=$11,terminal_version=$12::numeric,terminal_at=$13,settled_hold_revision=$9
 FROM scim.connections c` + connectionDeletionSettlementAdmissionWhere + ` AND d.state='pending'
 AND c.tenant_id=d.tenant_id AND c.organization_id=d.organization_id AND c.provider_id=d.provider_id AND c.connection_id=d.connection_id
 AND c.state='deleted' AND c.version=$12::numeric AND c.command_id=$10 AND c.effect_digest=$14`

// The final callback is read-only and sees this Work's provisional terminal
// state. Pending-only inventory intentionally cannot admit it. Revalidate that
// inventory's unchanged catalog guards separately, then use its exact scoped
// partial-index predicate for a first-retained point seek, not enumeration.
const connectionDeletionSettlementKnownPreparationSQL = `SELECT COALESCE((SELECT true FROM identity.request_key_mappings
 WHERE tenant_id=$1 AND scim_preparation_organization_id=$2 AND scim_preparation_provider_id=$3 AND scim_preparation_connection_id=$4
 AND scim_preparation_profile IS NOT NULL AND request_preparation_ciphertext IS NOT NULL
 ORDER BY command_id LIMIT 1),false)`

const connectionDeletionSettlementTerminalMaterialSQL = `WITH admission AS MATERIALIZED (
 SELECT d.cascade_id,d.generation FROM scim.connection_delete_cascades d` + connectionDeletionSettlementAdmissionWhere + `
 AND d.state='deleted' AND d.terminal_command_id=$10 AND d.terminal_event_id=$11 AND d.terminal_version=$12::numeric
)
SELECT COALESCE((SELECT h.revision=$9::bigint AND h.state='clear'
 AND v.hold_revision<=$9::bigint AND m.hold_revision<=$9::bigint
 AND b.hold_revision<=$9::bigint AND b.exhausted
 AND e.hold_revision<=$9::bigint AND e.next_phase=2 AND e.after_resource_id=''
 FROM admission d
 JOIN scim.connection_delete_verifier_dispositions v USING(cascade_id,generation)
 JOIN scim.connection_delete_mapping_dispositions m USING(cascade_id,generation)
 CROSS JOIN LATERAL (SELECT revision,state FROM scim.connection_delete_hold_decisions
  WHERE cascade_id=d.cascade_id AND generation=d.generation ORDER BY revision DESC LIMIT 1) h
 CROSS JOIN LATERAL (SELECT hold_revision,exhausted FROM scim.connection_delete_bulk_preparation_progress
  WHERE cascade_id=d.cascade_id AND generation=d.generation ORDER BY revision DESC LIMIT 1) b
 CROSS JOIN LATERAL (SELECT hold_revision,next_phase,after_resource_id FROM scim.connection_delete_external_id_progress
  WHERE cascade_id=d.cascade_id AND generation=d.generation ORDER BY revision DESC LIMIT 1) e),false)`

type deletionSettlementApprovals struct {
	commands                 [4]identity.CommandID
	records                  [4]identity.LifecycleAcknowledgementRecordV1
	organizationBulkRevision uint64
	scimHoldRevision         uint64
}

func (p *managedBulkProgressWorker) settlementEffect() ([32]byte, error) {
	plain, err := json.Marshal(p.input)
	defer clear(plain)
	if err != nil {
		return [32]byte{}, identity.UnavailableError{}
	}
	return sha256.Sum256(plain), nil
}

func (p *managedBulkProgressWorker) requireSettlementOriginalEvent(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, connectionDeletionSettlementOriginalEventSQL, p.scope.Inventory.args()...)
	original, err := readDeletionSSOOriginal(ctx, rows, err, p.scope.Inventory)
	if err != nil {
		return err
	}
	if original != p.settlement.original {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) readSettlementApprovals(ctx context.Context, w kernel.Work) (deletionSettlementApprovals, error) {
	var zero deletionSettlementApprovals
	// These copies borrow only existing typed checkpoint readers. The real
	// coordinator participant remains p; no reader receives invocation authority.
	reader := *p
	reader.scimAck = &managedDeletionSCIMAck{original: p.settlement.original}
	reader.organizationAck = &managedDeletionOrganizationAck{original: p.settlement.original}
	reader.auditAck = &managedDeletionAuditAck{original: kernel.SCIMConnectionDeletionOriginalAuditScope{
		OriginalCommandID: p.settlement.original, ConnectionID: string(p.scope.Inventory.Connection.ProviderConnectionID),
		CascadeID: identity.CascadeID(p.scope.Inventory.CascadeID), Generation: p.scope.Inventory.Generation,
		AggregateVersion: p.scope.Inventory.AggregateVersion, TriggerEventID: p.scope.Inventory.TriggerEventID,
	}}
	rows, err := w.Query(ctx, connectionDeletionSCIMCheckpointSQL, p.scope.Inventory.args()...)
	scim, err := reader.readDeletionSCIMCheckpoint(ctx, rows, err)
	if err != nil {
		return zero, err
	}
	rows, err = w.Query(ctx, connectionDeletionOrganizationCheckpointSQL, p.scope.Inventory.args()...)
	organization, err := reader.readDeletionOrganizationCheckpoint(ctx, rows, err)
	if err != nil {
		return zero, err
	}
	sso, err := p.readSettlementSSOCheckpoint(ctx, w)
	if err != nil {
		return zero, err
	}
	rows, err = w.Query(ctx, connectionDeletionAuditCheckpointSQL, p.scope.Inventory.args()...)
	audit, present, err := reader.readDeletionAuditCheckpoint(ctx, rows, err)
	if err != nil {
		return zero, err
	}
	if !present || scim.CommandID == "" || organization.result.CommandID == "" ||
		organization.prerequisites.ssoCommand != sso.CommandID || scim.HoldRevision > p.scope.ExpectedRevision {
		return zero, identity.ConflictError{}
	}
	actual, err := settlementReadBool(ctx, w, connectionDeletionSettlementProducerCommandsSQL, p.scope.Inventory.args()...)
	if err != nil {
		return zero, err
	}
	if !actual {
		return zero, identity.ConflictError{}
	}
	result := deletionSettlementApprovals{
		commands: [4]identity.CommandID{scim.CommandID, organization.result.CommandID, sso.CommandID, audit.CommandID},
		records: [4]identity.LifecycleAcknowledgementRecordV1{scim.Acknowledgement.Record(), organization.result.Acknowledgement.Record(),
			sso.Acknowledgement.Record(), audit.Acknowledgement.Record()},
		organizationBulkRevision: organization.prerequisites.bulkRevision, scimHoldRevision: scim.HoldRevision,
	}
	for i, command := range result.commands {
		if command == p.input.CommandID || command == p.settlement.original {
			return zero, identity.UnavailableError{}
		}
		for _, earlier := range result.commands[:i] {
			if command == earlier {
				return zero, identity.UnavailableError{}
			}
		}
	}
	return result, nil
}

func (p *managedBulkProgressWorker) readSettlementSSOCheckpoint(ctx context.Context, w kernel.Work) (ConnectionDeletionSSOAcknowledgement, error) {
	var zero ConnectionDeletionSSOAcknowledgement
	rows, err := w.Query(ctx, connectionDeletionSSOCheckpointSQL, p.scope.Inventory.args()...)
	var command string
	var wire []byte
	var version int64
	var at time.Time
	defer func() { clear(wire) }()
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&command, &wire, &version, &at) })
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	id, err := identity.ParseCommandID(command)
	if err != nil || id == p.settlement.original || version <= 0 || version > math.MaxUint32 {
		return zero, identity.UnavailableError{}
	}
	proof, err := (&managedDeletionSSOAck{wire: wire}).verify(p.scope.Inventory, p.service.deletionSSO)
	if err != nil || proof.Record().EvidenceKeyVersion != uint32(version) || proof.Record().OccurredAtMicroseconds != at.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ConnectionDeletionSSOAcknowledgement{CommandID: id, Acknowledgement: proof}, nil
}

func (p *managedBulkProgressWorker) applyDeletionSettlement(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return err
	}
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionSettlementLockSQL, p.scope.Inventory.args()...)
	var original string
	var previous []byte
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&original, &previous) })
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	if original != string(p.settlement.original) || len(previous) != sha256.Size {
		return identity.ConflictError{}
	}
	p.settlement.previousEffect = [32]byte(previous)
	if err := p.requireSettlementOriginalEvent(ctx, w); err != nil {
		return err
	}
	approvals, err := p.readSettlementApprovals(ctx, w)
	if err != nil {
		return err
	}
	reader := func(ctx context.Context, query string, args ...any) (connectionInventoryRows, error) {
		return w.Query(ctx, query, args...)
	}
	legacy := func(ctx context.Context) (bool, error) {
		return w.ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, p, command)
	}
	ready, err := readConnectionDeletionMaterialReadyUsing(ctx, reader, legacy,
		ConnectionDeletionStandalonePreparationInventoryScope{Inventory: p.scope.Inventory, HoldRevision: p.scope.ExpectedRevision})
	if err != nil {
		return err
	}
	if !ready {
		return identity.ConflictError{}
	}
	scope := p.scope.Inventory
	eventID, err := w.StageSCIMConnectionDeletionSettlement(ctx, p, command, identity.CascadeID(scope.CascadeID), scope.Generation)
	if err != nil {
		return err
	}
	effect, err := p.settlementEffect()
	if err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, connectionDeletionSettlementConnectionUpdateSQL,
		append(scope.args()[:4], strconv.FormatUint(scope.AggregateVersion+1, 10), string(p.input.CommandID), effect[:],
			strconv.FormatUint(scope.AggregateVersion, 10), string(p.settlement.original), p.settlement.previousEffect[:])...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	revision, err := bigintArgument(p.scope.ExpectedRevision)
	if err != nil {
		return err
	}
	n, err = w.Exec(ctx, connectionDeletionSettlementCascadeUpdateSQL,
		append(scope.args(), revision, string(p.input.CommandID), eventID,
			strconv.FormatUint(scope.AggregateVersion+1, 10), at, effect[:])...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	p.settlement.approvals = approvals
	p.settlement.staged = ConnectionDeletionSettlementResult{CommandID: p.input.CommandID, EventID: eventID,
		Version: scope.AggregateVersion + 1, HoldRevision: p.scope.ExpectedRevision, SettledAt: at}
	return nil
}

func (p *managedBulkProgressWorker) requireDeletionSettlement(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionSettlementResultSQL, p.scope.Inventory.args()...)
	stored, err := p.readDeletionSettlementResult(ctx, rows, err)
	if err != nil {
		return err
	}
	staged := p.settlement.staged
	if stored.CommandID != p.input.CommandID || stored.CommandID != staged.CommandID || stored.EventID != staged.EventID ||
		stored.Version != staged.Version || stored.HoldRevision != p.scope.ExpectedRevision || !stored.SettledAt.Equal(staged.SettledAt) {
		return identity.ConflictError{}
	}
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		return identity.UnavailableError{}
	}
	event := events[0]
	// Coordinator.ApplyFeature samples the canonical lifecycle instant before
	// invoking native Apply. It is not the later terminal_at observation; compare
	// exact lifecycle identity here, not their incidental read ordering.
	if event.ID != staged.EventID || event.CommandID != p.input.CommandID || event.EventType != "scim_connection.deleted.v1" ||
		event.CascadeID != identity.CascadeID(p.scope.Inventory.CascadeID) || event.CascadeGeneration != p.scope.Inventory.Generation ||
		event.BeforeVersion != p.scope.Inventory.AggregateVersion || event.AfterVersion != staged.Version {
		return identity.ConflictError{}
	}
	rows, err = w.Query(ctx, connectionDeletionHoldReadSQL, p.latestDeletionHoldReadArgs()...)
	hold, err := readConnectionDeletionHold(ctx, rows, err)
	if err != nil {
		return err
	}
	if hold.result.Revision != p.scope.ExpectedRevision || hold.result.State != ConnectionDeletionHoldClear {
		return identity.ConflictError{}
	}
	if err := p.requireSettlementOriginalEvent(ctx, w); err != nil {
		return err
	}
	approvals, err := p.readSettlementApprovals(ctx, w)
	if err != nil {
		return err
	}
	if approvals != p.settlement.approvals {
		return identity.ConflictError{}
	}
	return p.requireSettlementTerminalMaterial(ctx, w, command)
}

func (p *managedBulkProgressWorker) requireSettlementTerminalMaterial(ctx context.Context, w kernel.Work, command identity.Command) error {
	cutover, err := settlementReadBool(ctx, w, connectionDeletionMaterialCutoverReadySQL, managedConnectionStandalonePreparationCutoverSQL)
	if err != nil {
		return err
	}
	if !cutover {
		return identity.UnavailableError{}
	}
	revision, err := bigintArgument(p.scope.ExpectedRevision)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, observeConnectionDeletionStandalonePreparationsSQL,
		append(p.scope.Inventory.args(), revision, []byte{}, int64(2), managedConnectionStandalonePreparationGuardSQL)...)
	var usable, admitted bool
	var original []byte
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&usable, &admitted, &original) })
	if err != nil {
		return managedConnectionReadError(ctx, err)
	}
	if !usable {
		return identity.UnavailableError{}
	}
	if admitted || original != nil {
		return identity.ConflictError{}
	}
	known, err := settlementReadBool(ctx, w, connectionDeletionSettlementKnownPreparationSQL, p.scope.Inventory.args()[:4]...)
	if err != nil {
		return err
	}
	legacy, err := w.ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, p, command)
	if err != nil {
		return err
	}
	staged := p.settlement.staged
	material, err := settlementReadBool(ctx, w, connectionDeletionSettlementTerminalMaterialSQL,
		append(p.scope.Inventory.args(), revision, string(p.input.CommandID), staged.EventID, strconv.FormatUint(staged.Version, 10))...)
	if err != nil {
		return err
	}
	if known || legacy || !material {
		return identity.ConflictError{}
	}
	return nil
}

func settlementReadBool(ctx context.Context, w kernel.Work, sql string, args ...any) (bool, error) {
	rows, err := w.Query(ctx, sql, args...)
	var value bool
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&value) })
	if err != nil {
		return false, managedConnectionReadError(ctx, err)
	}
	return value, nil
}
