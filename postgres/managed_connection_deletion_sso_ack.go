package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

// ConnectionDeletionSSOAcknowledgement retains the producer's original proof
// and the distinct SCIM command that accepted it. It does not close deletion.
type ConnectionDeletionSSOAcknowledgement struct {
	CommandID       identity.CommandID
	Acknowledgement identity.LifecycleAcknowledgementV1
}

type managedDeletionSSOKeys struct {
	keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// WithConnectionDeletionSSOAcknowledgements freezes dedicated retained SSO
// verifier keys in a selected copy. These must be the producer's evidence keys,
// not audit-consumer keys. Install the optional checkpoint migration first.
// Selection neither authenticates a caller nor acknowledges any deletion.
func (s *ManagedConnectionService) WithConnectionDeletionSSOAcknowledgements(keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || len(keys) == 0 || len(keys) > 64 {
		return nil, ErrInvalidConfiguration
	}
	for version, key := range keys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, ErrInvalidConfiguration
		}
	}
	selected := *s
	selected.deletionSSO = &managedDeletionSSOKeys{keys: maps.Clone(keys)}
	return &selected, nil
}

// ApplyConnectionDeletionSSOAcknowledgement verifies and retains one original
// signed SSO retirement proof against the exact pending managed deletion and
// admitted native trigger. A fresh SCIM administrator with org:scim-write is
// required before mutation, at commit and before disclosure, including replay.
// Retry an uncertain outcome with the same key, scope, proof and original
// session. Original proof bytes/time/key are retained without resealing; unknown
// outcomes disclose no success. No other consumer or aggregate is completed.
func (s *ManagedConnectionService) ApplyConnectionDeletionSSOAcknowledgement(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionBulkScope, acknowledgement identity.LifecycleAcknowledgementV1, key identity.IdempotencyKey,
) (ConnectionDeletionSSOAcknowledgement, error) {
	return s.applyConnectionDeletionSSOAcknowledgement(ctx, adminDeletionCaller{auth: auth}, scope, acknowledgement, key)
}

func (s *ManagedConnectionService) applyConnectionDeletionSSOAcknowledgement(ctx context.Context, caller deletionCaller,
	scope ConnectionDeletionBulkScope, acknowledgement identity.LifecycleAcknowledgementV1, key identity.IdempotencyKey,
) (ConnectionDeletionSSOAcknowledgement, error) {
	var zero ConnectionDeletionSSOAcknowledgement
	if ctx == nil || s == nil || s.deletionSSO == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if !scope.valid() {
		return zero, identity.InvalidInputError{Field: "scim_deletion_sso_ack"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{Inventory: scope})
	if err != nil {
		return zero, err
	}
	wire, err := acknowledgement.MarshalBinary()
	if err != nil {
		return zero, identity.InvalidInputError{Field: "scim_deletion_sso_ack"}
	}
	defer clear(wire)
	a := &managedDeletionSSOAck{wire: wire}
	if _, err := a.verify(scope, s.deletionSSO); err != nil {
		return zero, err
	}
	var original string
	err = s.pool.Raw().QueryRow(ctx, connectionDeletionSSOOriginalSQL, scope.args()...).Scan(&original)
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	a.original, err = identity.ParseCommandID(original)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	p.ssoAck = a
	command, err := p.run(ctx, key, a.fields(scope))
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionSSOCheckpointSQL, scope.args()...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	stored, present, err := p.readDeletionSSOCheckpoint(ctx, rows, nil)
	if err != nil || !present || stored.CommandID != command.CommandID {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	return stored, nil
}

type managedDeletionSSOAck struct {
	original identity.CommandID
	wire     []byte
}

func (a *managedDeletionSSOAck) verify(s ConnectionDeletionBulkScope, keys *managedDeletionSSOKeys) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if keys == nil || len(a.wire) == 0 || len(a.wire) > 1024 {
		return zero, identity.ForbiddenError{}
	}
	// The typed value alone may have been sealed under an unrelated consumer's
	// key. Only this selected dedicated retained SSO key set establishes trust.
	for version, key := range keys.keys {
		ack, err := identity.ParseLifecycleAcknowledgementV1(a.wire, key)
		if err != nil {
			continue
		}
		r := ack.Record()
		if r.EvidenceKeyVersion == version && r.CascadeID == identity.CascadeID(s.CascadeID) && r.Generation == s.Generation &&
			r.ConsumerID == "sso" && r.ContractVersion == 1 && r.EventProfile == identity.LifecycleEventKernelLifecycleSHA256V1 &&
			r.EventID == s.TriggerEventID && r.EventSchemaMajor == 1 && r.EventSchemaMinor == 0 && r.CheckpointVersion == 1 && r.MutationVersion == 1 &&
			r.Status == identity.LifecycleAcknowledgementApplied && r.LimitationCode == "" {
			return ack, nil
		}
		return zero, identity.ForbiddenError{}
	}
	return zero, identity.ForbiddenError{}
}

func (a *managedDeletionSSOAck) fields(s ConnectionDeletionBulkScope) []identity.FeatureField {
	original := managedDeletionAuditAck{original: kernel.SCIMConnectionDeletionOriginalAuditScope{
		OriginalCommandID: a.original, ConnectionID: string(s.Connection.ProviderConnectionID), CascadeID: identity.CascadeID(s.CascadeID),
		Generation: s.Generation, AggregateVersion: s.AggregateVersion, TriggerEventID: s.TriggerEventID,
	}}
	digest := sha256.Sum256(a.wire)
	return append(original.fields(s), identity.FeatureField{Name: "scim.connection-deletion.sso-proof", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
}

func connectionDeletionSSOOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.sso-ack",
		SchemaID: "scim-connection-delete-sso-ack-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

// The original immutable admission owns tenant/organization/provider/connection
// identity, which the portable SSO proof intentionally does not duplicate.
const connectionDeletionSSOAdmissionWhere = ` WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=$6::numeric AND d.aggregate_version=$7::numeric AND d.trigger_event_id=$8
 AND d.trigger_schema_version=1 AND d.manifest_version='identity-lifecycle-consumers-v1' AND d.required_consumers->'sso'='1'::jsonb`

// Historical keyed replay belongs to the existing committed journal and
// immutable accepted proof. Native outbox payloads may have been pruned; only
// a new mutation's locked Apply/commit fences require the full original event.
const connectionDeletionSSOOriginalSQL = `SELECT d.command_id FROM scim.connection_delete_cascades d` + connectionDeletionSSOAdmissionWhere

const connectionDeletionSSOPendingSQL = `SELECT d.command_id,e.payload,o.canonical_sha256 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN identity.commands j ON j.tenant_id=d.tenant_id AND j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND j.state='committed' AND j.purpose IN('identity.scim.connection-delete','identity.scim.connection-delete.organization-deletion.admit')
 JOIN public.identity_outbox_bindings o ON o.tenant_id=d.tenant_id AND o.command_id=j.command_id AND o.effect_id=d.trigger_event_id AND o.event_index=0
 JOIN public.outbox_messages e ON e.id=o.effect_id AND e.topic='scim_connection.deletion_requested.v1' AND e.payload_version=1` + connectionDeletionSSOAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 FOR UPDATE OF c FOR SHARE OF d`

const connectionDeletionSSOCheckpointSQL = `SELECT a.applied_command_id,a.acknowledgement,a.key_version,a.occurred_at
 FROM scim.connection_delete_sso_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation)` + connectionDeletionSSOAdmissionWhere

const connectionDeletionSSOInsertSQL = `INSERT INTO scim.connection_delete_sso_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at) VALUES($1,$2::numeric,$3,$4,$5,$6)
 ON CONFLICT(cascade_id,generation) DO NOTHING`

// This is the existing outbox/identity lifecycleEnvelope projection, not the
// differently shaped kernel staging value. Source: e03d6969b19b/persistence.go.
// Keep its exact canonical field order and decimal-string version encoding.
type connectionDeletionSSOTrigger struct {
	Profile       string             `json:"profile"`
	ID            string             `json:"id"`
	CommandID     identity.CommandID `json:"command_id"`
	TenantID      identity.TenantID  `json:"tenant_id"`
	UserID        identity.UserID    `json:"user_id"`
	OperationID   string             `json:"operation_id"`
	EventType     string             `json:"event_type"`
	EventIndex    uint16             `json:"event_index"`
	SubjectType   string             `json:"subject_type"`
	SubjectID     string             `json:"subject_id"`
	BeforeVersion string             `json:"before_version"`
	AfterVersion  string             `json:"after_version"`
	OccurredAt    string             `json:"occurred_at"`
	CascadeID     identity.CascadeID `json:"cascade_id,omitempty"`
	Generation    string             `json:"cascade_generation,omitempty"`
}

func readDeletionSSOOriginal(ctx context.Context, rows connectionInventoryRows, err error, scope ConnectionDeletionBulkScope) (identity.CommandID, error) {
	if err != nil {
		return "", managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	var original string
	var wire []byte
	var digest []byte
	defer func() { clear(wire) }()
	if !rows.Next() || rows.Scan(&original, &wire, &digest) != nil || rows.Next() || rows.Err() != nil {
		return "", identity.ForbiddenError{}
	}
	id, err := identity.ParseCommandID(original)
	var event connectionDeletionSSOTrigger
	if err != nil || len(wire) == 0 || len(wire) > 4096 || json.Unmarshal(wire, &event) != nil {
		return "", identity.UnavailableError{}
	}
	canonical, err := json.Marshal(event)
	if err != nil || !bytes.Equal(canonical, wire) || event.Profile != "identity-lifecycle-v1" || event.ID != scope.TriggerEventID || event.CommandID != id ||
		event.TenantID != scope.Connection.TenantID || !connectionDeletionTriggerLineage(event) || event.EventType != managedDeleteEvent ||
		event.EventIndex != 0 || event.SubjectType != "scim_connection" || event.SubjectID != string(scope.Connection.ProviderConnectionID) ||
		event.BeforeVersion != strconv.FormatUint(scope.AggregateVersion-1, 10) || event.AfterVersion != strconv.FormatUint(scope.AggregateVersion, 10) || event.CascadeID != identity.CascadeID(scope.CascadeID) ||
		event.Generation != strconv.FormatUint(scope.Generation, 10) {
		return "", identity.UnavailableError{}
	}
	at, err := time.Parse(time.RFC3339Nano, event.OccurredAt)
	if err != nil || at.IsZero() || at.Location() != time.UTC || at.Nanosecond()%1000 != 0 {
		return "", identity.UnavailableError{}
	}
	// Compare the retained outbox-owned immutable envelope commitment rather
	// than trusting a mutable delivery payload with matching selector fields.
	ordering, err := json.Marshal([4]string{"identity-ordering-v1", string(event.TenantID), event.SubjectType, event.SubjectID})
	if err != nil {
		return "", identity.UnavailableError{}
	}
	orderingDigest := sha256.Sum256(ordering)
	envelope := outbox.Envelope{ID: event.ID, Topic: event.EventType, Payload: wire, PayloadVersion: 1,
		Metadata:    map[string]string{"identity.tenant_id": string(event.TenantID), "identity.command_id": string(id)},
		OrderingKey: hex.EncodeToString(orderingDigest[:]), IdempotencyKey: event.ID, AvailableAt: at, CreatedAt: at}
	wantDigest := sha256.Sum256(envelope.CanonicalJSON())
	if !bytes.Equal(digest, wantDigest[:]) {
		return "", identity.UnavailableError{}
	}
	return id, nil
}

func (p *managedBulkProgressWorker) lockDeletionSSOAdmission(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, connectionDeletionSSOPendingSQL, p.scope.Inventory.args()...)
	original, err := readDeletionSSOOriginal(ctx, rows, err, p.scope.Inventory)
	if err != nil {
		return err
	}
	if original != p.ssoAck.original {
		return identity.ForbiddenError{}
	}
	_, err = p.ssoAck.verify(p.scope.Inventory, p.service.deletionSSO)
	return err
}

func (p *managedBulkProgressWorker) applyDeletionSSO(ctx context.Context, w kernel.Work) error {
	if err := p.lockDeletionSSOAdmission(ctx, w); err != nil {
		return err
	}
	ack, err := p.ssoAck.verify(p.scope.Inventory, p.service.deletionSSO)
	if err != nil {
		return err
	}
	r, s := ack.Record(), p.scope.Inventory
	n, err := w.Exec(ctx, connectionDeletionSSOInsertSQL, string(s.CascadeID), strconv.FormatUint(s.Generation, 10), string(p.input.CommandID),
		p.ssoAck.wire, int64(r.EvidenceKeyVersion), time.UnixMicro(r.OccurredAtMicroseconds).UTC())
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) requireDeletionSSO(ctx context.Context, w kernel.Work) error {
	if err := p.lockDeletionSSOAdmission(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionSSOCheckpointSQL, p.scope.Inventory.args()...)
	stored, present, err := p.readDeletionSSOCheckpoint(ctx, rows, err)
	if err != nil {
		return err
	}
	if !present || stored.CommandID != p.input.CommandID {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverDeletionSSO(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || b != p.binding(p.input.CommandID) || f != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, connectionDeletionSSOCheckpointSQL, p.scope.Inventory.args()...)
	stored, present, err := p.readDeletionSSOCheckpoint(ctx, rows, err)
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

func (p *managedBulkProgressWorker) readDeletionSSOCheckpoint(ctx context.Context, rows connectionInventoryRows, err error) (ConnectionDeletionSSOAcknowledgement, bool, error) {
	var zero ConnectionDeletionSSOAcknowledgement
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
	if rows.Scan(&command, &wire, &version, &at) != nil || rows.Next() || rows.Err() != nil || version <= 0 || version > math.MaxUint32 || !bytes.Equal(wire, p.ssoAck.wire) {
		return zero, false, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	if err != nil || id == p.ssoAck.original {
		return zero, false, identity.UnavailableError{}
	}
	ack, err := (&managedDeletionSSOAck{wire: wire}).verify(p.scope.Inventory, p.service.deletionSSO)
	if err != nil || ack.Record().EvidenceKeyVersion != uint32(version) || ack.Record().OccurredAtMicroseconds != at.UnixMicro() {
		return zero, false, identity.UnavailableError{}
	}
	return ConnectionDeletionSSOAcknowledgement{CommandID: id, Acknowledgement: ack}, true, nil
}

// connectionDeletionTriggerLineage reports whether the deletion request was
// recorded by the administrator's managed deletion, naming its user, or by
// the organization deletion service actor's admission, naming no user.
func connectionDeletionTriggerLineage(event connectionDeletionSSOTrigger) bool {
	switch event.OperationID {
	case managedDeleteAction:
		return event.UserID != ""
	case organizationDeletionStepOperation("admit").OperationID:
		return event.UserID == ""
	}
	return false
}
