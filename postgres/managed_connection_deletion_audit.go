package scimpostgres

import (
	"context"
	"maps"
	"math"
	"strconv"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ConnectionDeletionAuditScope is the exact original managed deletion and its
// immutable audit trigger. Selection is neither authentication nor evidence.
type ConnectionDeletionAuditScope ConnectionDeletionBulkScope

// ConnectionDeletionAuditAcknowledgement is the signed checkpoint and the
// distinct native command that persisted it. It does not close the cascade.
type ConnectionDeletionAuditAcknowledgement struct {
	CommandID       identity.CommandID
	Acknowledgement identity.LifecycleAcknowledgementV1
}

type managedDeletionAuditKeys struct {
	current uint32
	keys    map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// WithConnectionDeletionAuditAcknowledgements explicitly selects this native
// consumer and freezes its dedicated current and retained signing keys. Keep
// old keys for retained exact retries. Install the optional checkpoint migration
// before enabling the consumer. No handler, worker, or admission is started.
func (s *ManagedConnectionService) WithConnectionDeletionAuditAcknowledgements(current uint32,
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
	copy := *s
	copy.deletionAudit = &managedDeletionAuditKeys{current: current, keys: maps.Clone(keys)}
	return &copy, nil
}

// AcknowledgeConnectionDeletionAudit proves the actual retained original audit
// and commits one signed checkpoint under a fresh managed administrator. An
// exact retry uses the same key and original current session. Missing or
// inconclusive evidence does not acknowledge; no source is reactivated, no
// audit data is erased, and no other consumer or cascade is completed.
func (s *ManagedConnectionService) AcknowledgeConnectionDeletionAudit(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionAuditScope, key identity.IdempotencyKey,
) (ConnectionDeletionAuditAcknowledgement, error) {
	return s.acknowledgeConnectionDeletionAudit(ctx, adminDeletionCaller{auth: auth}, scope, key)
}

func (s *ManagedConnectionService) acknowledgeConnectionDeletionAudit(ctx context.Context, caller deletionCaller,
	scope ConnectionDeletionAuditScope, key identity.IdempotencyKey,
) (ConnectionDeletionAuditAcknowledgement, error) {
	var zero ConnectionDeletionAuditAcknowledgement
	if s == nil || ctx == nil || s.deletionAudit == nil {
		return zero, ErrInvalidConfiguration
	}
	inventory := ConnectionDeletionBulkScope(scope)
	if !inventory.valid() {
		return zero, identity.InvalidInputError{Field: "scim_deletion_audit"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{Inventory: inventory})
	if err != nil {
		return zero, err
	}
	var original string
	if err := s.pool.Raw().QueryRow(ctx, connectionDeletionAuditOriginalSQL, inventory.args()...).Scan(&original); err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	originalID, err := identity.ParseCommandID(original)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	p.auditAck = &managedDeletionAuditAck{original: kernel.SCIMConnectionDeletionOriginalAuditScope{
		OriginalCommandID: originalID, ConnectionID: string(scope.Connection.ProviderConnectionID), CascadeID: identity.CascadeID(scope.CascadeID),
		Generation: scope.Generation, AggregateVersion: scope.AggregateVersion, TriggerEventID: scope.TriggerEventID,
	}}
	command, err := p.run(ctx, key, p.auditAck.fields(inventory))
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionAuditCheckpointSQL, inventory.args()...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	stored, present, err := p.readDeletionAuditCheckpoint(ctx, rows, nil)
	if err != nil || !present || stored.CommandID != command.CommandID {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	return stored, nil
}

type managedDeletionAuditAck struct {
	original kernel.SCIMConnectionDeletionOriginalAuditScope
	signer   *auditpg.IdentityContributor
	result   identity.LifecycleAcknowledgementV1
}

func (a *managedDeletionAuditAck) fields(s ConnectionDeletionBulkScope) []identity.FeatureField {
	o := a.original
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: "scim.connection-deletion." + name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: "scim.connection-deletion." + name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{text("tenant", string(s.Connection.TenantID)), text("organization", string(s.Connection.OrganizationID)),
		text("provider", string(s.Connection.ProviderID)), text("original-command", string(o.OriginalCommandID)), text("connection", o.ConnectionID),
		text("cascade", string(o.CascadeID)), number("generation", o.Generation), number("aggregate-version", o.AggregateVersion), text("trigger-event", o.TriggerEventID)}
}

const connectionDeletionAuditAdmissionWhere = ` WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=$6::numeric AND d.aggregate_version=$7::numeric AND d.trigger_event_id=$8
 AND d.trigger_schema_version=1 AND d.manifest_version='identity-lifecycle-consumers-v1' AND d.required_consumers->'audit'='1'::jsonb`

const connectionDeletionAuditOriginalSQL = `SELECT d.command_id FROM scim.connection_delete_cascades d` + connectionDeletionAuditAdmissionWhere
const connectionDeletionAuditPendingSQL = `SELECT d.command_id FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)` + connectionDeletionAuditAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 FOR UPDATE OF c FOR SHARE OF d`
const connectionDeletionAuditCheckpointSQL = `SELECT a.applied_command_id,a.acknowledgement,a.key_version,a.occurred_at
 FROM scim.connection_delete_audit_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation)` + connectionDeletionAuditAdmissionWhere
const connectionDeletionAuditInsertSQL = `INSERT INTO scim.connection_delete_audit_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at) VALUES($1,$2::numeric,$3,$4,$5,$6)
 ON CONFLICT(cascade_id,generation) DO NOTHING`

func (p *managedBulkProgressWorker) lockDeletionAuditAdmission(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, connectionDeletionAuditPendingSQL, p.scope.Inventory.args()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var original string
	if !rows.Next() || rows.Scan(&original) != nil || rows.Next() || rows.Err() != nil || original != string(p.auditAck.original.OriginalCommandID) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) applyDeletionAudit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.lockDeletionAuditAdmission(ctx, w); err != nil {
		return err
	}
	a := p.auditAck
	version := p.input.AuditKeyVersion
	ack, err := a.signer.SealSCIMConnectionDeletionAcknowledgement(ctx, w, p, command, a.original, p.service.deletionAudit.keys[version])
	if err != nil {
		return err
	}
	r := ack.Record()
	if !a.matches(r) || r.EvidenceKeyVersion != version {
		return identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	scope := p.scope.Inventory
	n, err := w.Exec(ctx, connectionDeletionAuditInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(p.input.CommandID), wire,
		int64(version), time.UnixMicro(r.OccurredAtMicroseconds).UTC())
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	a.result = ack
	return nil
}

func (p *managedBulkProgressWorker) requireDeletionAudit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.lockDeletionAuditAdmission(ctx, w); err != nil {
		return err
	}
	a := p.auditAck
	if err := a.signer.RequireSCIMConnectionDeletionRetainedAudit(ctx, w, p, command, a.original); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionAuditCheckpointSQL, p.scope.Inventory.args()...)
	stored, present, err := p.readDeletionAuditCheckpoint(ctx, rows, err)
	if err != nil {
		return err
	}
	if !present || stored.CommandID != p.input.CommandID || stored.Acknowledgement.Record() != a.result.Record() {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverDeletionAudit(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || b != p.binding(p.input.CommandID) || f != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, connectionDeletionAuditCheckpointSQL, p.scope.Inventory.args()...)
	stored, present, err := p.readDeletionAuditCheckpoint(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !present {
		return kernel.RecoveryNotCommitted, nil
	}
	if stored.CommandID != b.CommandID {
		return kernel.RecoveryUnknown, identity.ConflictError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (p *managedBulkProgressWorker) readDeletionAuditCheckpoint(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionAuditAcknowledgement, bool, error) {
	var zero ConnectionDeletionAuditAcknowledgement
	if err != nil {
		return zero, false, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, false, rows.Err()
	}
	var command string
	var wire []byte
	var version int64
	var at time.Time
	defer func() { clear(wire) }()
	if err := rows.Scan(&command, &wire, &version, &at); err != nil || rows.Next() || rows.Err() != nil || version <= 0 || version > math.MaxUint32 {
		return zero, false, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	if err != nil || id == p.auditAck.original.OriginalCommandID {
		return zero, false, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, p.service.deletionAudit.keys[uint32(version)])
	r := ack.Record()
	if err != nil || !p.auditAck.matches(r) || r.EvidenceKeyVersion != uint32(version) || r.OccurredAtMicroseconds != at.UnixMicro() {
		return zero, false, identity.UnavailableError{}
	}
	return ConnectionDeletionAuditAcknowledgement{CommandID: id, Acknowledgement: ack}, true, nil
}

func (a *managedDeletionAuditAck) matches(r identity.LifecycleAcknowledgementRecordV1) bool {
	o := a.original
	return r.CascadeID == o.CascadeID && r.Generation == o.Generation && r.EventID == o.TriggerEventID && r.ConsumerID == "audit" && r.ContractVersion == 1 &&
		r.EventProfile == identity.LifecycleEventKernelLifecycleSHA256V1 && r.EventSchemaMajor == 1 && r.EventSchemaMinor == 0 &&
		r.CheckpointVersion == 1 && r.MutationVersion == 1 && r.Status == identity.LifecycleAcknowledgementApplied && r.LimitationCode == ""
}
