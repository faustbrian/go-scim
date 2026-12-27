package scimpostgres

import (
	"context"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func connectionDeletionSCIMOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.scim-ack",
		SchemaID: "scim-connection-deletion-scim-ack-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

// The immutable admission supplies tenant/organization/provider/connection
// binding, which the portable signed consumer proof deliberately does not repeat.
const connectionDeletionSCIMOriginalSQL = `SELECT d.command_id FROM scim.connection_delete_cascades d` + connectionDeletionHoldAdmissionWhere

// Match the existing provisioning/deletion lock order and authenticate the
// original lifecycle envelope only for a new mutation. Exact committed replay
// reads the original admission and checkpoint, not a possibly pruned payload.
const connectionDeletionSCIMPendingSQL = `SELECT d.command_id,e.payload,o.canonical_sha256 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN identity.commands j ON j.tenant_id=d.tenant_id AND j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND j.state='committed' AND j.purpose IN('identity.scim.connection-delete','identity.scim.connection-delete.organization-deletion.admit')
 JOIN public.identity_outbox_bindings o ON o.tenant_id=d.tenant_id AND o.command_id=j.command_id AND o.effect_id=d.trigger_event_id AND o.event_index=0
 JOIN public.outbox_messages e ON e.id=o.effect_id AND e.topic='scim_connection.deletion_requested.v1' AND e.payload_version=1` + connectionDeletionHoldAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 FOR UPDATE OF c FOR SHARE OF d`

const connectionDeletionSCIMCheckpointSQL = `SELECT a.applied_command_id,a.acknowledgement,a.key_version,a.occurred_at,a.hold_revision
 FROM scim.connection_delete_scim_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation)` + connectionDeletionHoldAdmissionWhere

const connectionDeletionSCIMInsertSQL = `INSERT INTO scim.connection_delete_scim_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,hold_revision)
 VALUES($1,$2::numeric,$3,$4,$5,$6,$7) ON CONFLICT(cascade_id,generation) DO NOTHING`

func (p *managedBulkProgressWorker) requireDeletionSCIMAdmission(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionSCIMPendingSQL, p.scope.Inventory.args()...)
	original, err := readDeletionSSOOriginal(ctx, rows, err, p.scope.Inventory)
	if err != nil {
		return err
	}
	if original != p.scimAck.original {
		return identity.ConflictError{}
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
	return nil
}

func (p *managedBulkProgressWorker) applyDeletionSCIM(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.requireDeletionSCIMAdmission(ctx, w, command); err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	scope, version := p.scope.Inventory, p.input.SCIMKeyVersion
	proof, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation,
		ConsumerID: "scim", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: scope.TriggerEventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro(),
	}, p.service.deletionSCIM.keys[version])
	if err != nil || proof.Record().EvidenceKeyVersion != version {
		return identity.UnavailableError{}
	}
	wire, err := proof.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	revision, err := bigintArgument(p.scope.ExpectedRevision)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, connectionDeletionSCIMInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(p.input.CommandID), wire, int64(version), time.UnixMicro(at.UnixMicro()).UTC(), revision)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	p.scimAck.staged = ConnectionDeletionSCIMAcknowledgement{
		CommandID: p.input.CommandID, Acknowledgement: proof, HoldRevision: p.scope.ExpectedRevision,
	}
	return nil
}

func (p *managedBulkProgressWorker) requireDeletionSCIM(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.requireDeletionSCIMAdmission(ctx, w, command); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionSCIMCheckpointSQL, p.scope.Inventory.args()...)
	stored, err := p.readDeletionSCIMCheckpoint(ctx, rows, err)
	if err != nil {
		return err
	}
	staged := p.scimAck.staged
	if stored.CommandID != p.input.CommandID || stored.HoldRevision != p.scope.ExpectedRevision ||
		stored.CommandID != staged.CommandID || stored.HoldRevision != staged.HoldRevision ||
		stored.Acknowledgement.Record() != staged.Acknowledgement.Record() {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverDeletionSCIM(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || binding != p.binding(p.input.CommandID) || registration != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, connectionDeletionSCIMCheckpointSQL, p.scope.Inventory.args()...)
	stored, err := p.readDeletionSCIMCheckpoint(ctx, rows, err)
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

func (p *managedBulkProgressWorker) readDeletionSCIMCheckpoint(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionSCIMAcknowledgement, error) {
	var zero ConnectionDeletionSCIMAcknowledgement
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, rows.Err()
	}
	var command string
	var wire []byte
	var version, revision int64
	var at time.Time
	defer func() { clear(wire) }()
	if rows.Scan(&command, &wire, &version, &at, &revision) != nil || rows.Next() || rows.Err() != nil ||
		version <= 0 || version > math.MaxUint32 || revision <= 0 || at.IsZero() {
		return zero, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	if err != nil || id == p.scimAck.original {
		return zero, identity.UnavailableError{}
	}
	proof, err := identity.ParseLifecycleAcknowledgementV1(wire, p.service.deletionSCIM.keys[uint32(version)])
	if err != nil || !matchesDeletionSCIMProof(p.scope.Inventory, proof.Record()) ||
		proof.Record().EvidenceKeyVersion != uint32(version) || proof.Record().OccurredAtMicroseconds != at.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return ConnectionDeletionSCIMAcknowledgement{CommandID: id, Acknowledgement: proof, HoldRevision: uint64(revision)}, nil
}

func matchesDeletionSCIMProof(scope ConnectionDeletionBulkScope, record identity.LifecycleAcknowledgementRecordV1) bool {
	return record.CascadeID == identity.CascadeID(scope.CascadeID) && record.Generation == scope.Generation && record.EventID == scope.TriggerEventID &&
		record.ConsumerID == "scim" && record.ContractVersion == 1 && record.EventProfile == identity.LifecycleEventKernelLifecycleSHA256V1 &&
		record.EventSchemaMajor == 1 && record.EventSchemaMinor == 0 && record.CheckpointVersion == 1 && record.MutationVersion == 1 &&
		record.Status == identity.LifecycleAcknowledgementApplied && record.LimitationCode == ""
}
