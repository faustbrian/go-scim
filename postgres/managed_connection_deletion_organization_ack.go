package scimpostgres

import (
	"context"
	"maps"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const deletionOrganizationConsumer = "scim/organization"

// ConnectionDeletionOrganizationAcknowledgement is the original signed local
// preservation checkpoint and the native command that committed it. It does
// not acknowledge SCIM-local disposal or close the deletion cascade.
type ConnectionDeletionOrganizationAcknowledgement struct {
	CommandID       identity.CommandID
	Acknowledgement identity.LifecycleAcknowledgementV1
}

type managedDeletionOrganizationKeys struct {
	current uint32
	keys    map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// WithConnectionDeletionOrganizationAcknowledgements selects a copy with
// dedicated signing keys for the SCIM organization bridge. Retain historical
// keys for exact retries. Install the optional checkpoint migration and
// select SSO acknowledgement verification before calling the operation.
func (s *ManagedConnectionService) WithConnectionDeletionOrganizationAcknowledgements(current uint32,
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
	selected.deletionOrganization = &managedDeletionOrganizationKeys{current: current, keys: maps.Clone(keys)}
	return &selected, nil
}

// AcknowledgeConnectionDeletionOrganization records that this exact retired
// source has finished organization reconciliation, preserving its local
// identities, memberships, teams, roles and attribution. New commands require
// the accepted SSO retirement proof and an exhausted native Bulk checkpoint
// under the original managed connection fence. Neither prerequisite alone
// constitutes an organization acknowledgement.
//
// Use a fresh native org:scim-write administrator. Retry unknown outcomes
// with the original current session, scope and key; a known noncommit needs a
// new key. Replays return original bytes and never repeat organization effects.
// There is no erasure, authority grant or cascade terminalization.
func (s *ManagedConnectionService) AcknowledgeConnectionDeletionOrganization(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionBulkScope, key identity.IdempotencyKey,
) (ConnectionDeletionOrganizationAcknowledgement, error) {
	return s.acknowledgeConnectionDeletionOrganization(ctx, adminDeletionCaller{auth: auth}, scope, key)
}

func (s *ManagedConnectionService) acknowledgeConnectionDeletionOrganization(ctx context.Context, caller deletionCaller,
	scope ConnectionDeletionBulkScope, key identity.IdempotencyKey,
) (ConnectionDeletionOrganizationAcknowledgement, error) {
	var zero ConnectionDeletionOrganizationAcknowledgement
	if s == nil || ctx == nil || s.deletionOrganization == nil || s.deletionSSO == nil || key == (identity.IdempotencyKey{}) {
		return zero, ErrInvalidConfiguration
	}
	if !scope.valid() {
		return zero, identity.InvalidInputError{Field: "scim_deletion_organization"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, ConnectionDeletionBulkProgressScope{Inventory: scope})
	if err != nil {
		return zero, err
	}
	var original string
	if err := s.pool.Raw().QueryRow(ctx, connectionDeletionOrganizationOriginalSQL, scope.args()...).Scan(&original); err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	id, err := identity.ParseCommandID(original)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	p.organizationAck = &managedDeletionOrganizationAck{original: id}
	fields := append(scope.featureFields(), identity.FeatureField{
		Name: "connection-deletion.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: original},
	})
	command, err := p.run(ctx, key, fields)
	if err != nil {
		return zero, err
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionOrganizationCheckpointSQL, scope.args()...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	defer rows.Close()
	stored, err := p.readDeletionOrganizationCheckpoint(ctx, rows, nil)
	if err != nil || stored.result.CommandID != command.CommandID {
		return zero, identity.UnknownCommitError{CommandID: command.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	return stored.result, nil
}

type managedDeletionOrganizationAck struct {
	original identity.CommandID
	staged   deletionOrganizationCheckpoint
}

type deletionOrganizationPrerequisites struct {
	ssoCommand   identity.CommandID
	bulkRevision uint64
}

type deletionOrganizationCheckpoint struct {
	result        ConnectionDeletionOrganizationAcknowledgement
	prerequisites deletionOrganizationPrerequisites
}

func connectionDeletionOrganizationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.organization-ack",
		SchemaID: "scim-connection-delete-organization-ack-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
		RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
}

const connectionDeletionOrganizationAdmissionWhere = ` WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=$6::numeric AND d.aggregate_version=$7::numeric AND d.trigger_event_id=$8
 AND d.trigger_schema_version=1 AND d.manifest_version='identity-lifecycle-consumers-v1'
 AND d.required_consumers->'scim/organization'='1'::jsonb AND d.required_consumers->'sso'='1'::jsonb`

const connectionDeletionOrganizationOriginalSQL = `SELECT d.command_id FROM scim.connection_delete_cascades d` + connectionDeletionOrganizationAdmissionWhere

// Reuse the deletion/provisioning lock order. This fence excludes live SCIM
// writers; the two immutable prerequisites settle retained Bulk and the SSO
// reconciliation paths that can outlive that admission.
const connectionDeletionOrganizationPendingSQL = `SELECT d.command_id,a.applied_command_id,a.acknowledgement,a.key_version,a.occurred_at
 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.connection_delete_sso_acknowledgements a USING(cascade_id,generation)` + connectionDeletionOrganizationAdmissionWhere + `
 AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 FOR UPDATE OF c FOR SHARE OF d`

const connectionDeletionOrganizationCheckpointSQL = `SELECT a.applied_command_id,a.acknowledgement,a.key_version,a.occurred_at,s.applied_command_id,a.bulk_revision
 FROM scim.connection_delete_organization_acknowledgements a JOIN scim.connection_delete_cascades d USING(cascade_id,generation)
 JOIN scim.connection_delete_sso_acknowledgements s USING(cascade_id,generation)` + connectionDeletionOrganizationAdmissionWhere

const connectionDeletionOrganizationInsertSQL = `INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 VALUES($1,$2::numeric,$3,$4,$5,$6,$7) ON CONFLICT(cascade_id,generation) DO NOTHING`

func (p *managedBulkProgressWorker) lockDeletionOrganizationPrerequisites(ctx context.Context, w kernel.Work) (deletionOrganizationPrerequisites, error) {
	var zero deletionOrganizationPrerequisites
	scope := p.scope.Inventory
	rows, err := w.Query(ctx, connectionDeletionOrganizationPendingSQL, scope.args()...)
	var original, ssoCommand string
	var wire []byte
	var version int64
	var at time.Time
	defer func() { clear(wire) }()
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error {
		return row.Scan(&original, &ssoCommand, &wire, &version, &at)
	})
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	id, err := identity.ParseCommandID(ssoCommand)
	if err != nil || id == p.organizationAck.original || original != string(p.organizationAck.original) || version <= 0 || version > math.MaxUint32 {
		return zero, identity.UnavailableError{}
	}
	proof, err := (&managedDeletionSSOAck{wire: wire}).verify(scope, p.service.deletionSSO)
	if err != nil {
		return zero, err
	}
	record := proof.Record()
	if record.EvidenceKeyVersion != uint32(version) || record.OccurredAtMicroseconds != at.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	rows, err = w.Query(ctx, connectionDeletionBulkProgressReadSQL, append(scope.args(), int64(math.MaxInt64))...)
	progress, err := readConnectionDeletionBulkProgress(ctx, rows, err)
	if err != nil {
		return zero, err
	}
	if !progress.Exhausted {
		return zero, identity.ConflictError{}
	}
	return deletionOrganizationPrerequisites{ssoCommand: id, bulkRevision: progress.Revision}, nil
}

func (p *managedBulkProgressWorker) applyDeletionOrganization(ctx context.Context, w kernel.Work) error {
	requirements, err := p.lockDeletionOrganizationPrerequisites(ctx, w)
	if err != nil {
		return err
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	scope := p.scope.Inventory
	version := p.input.OrganizationKeyVersion
	proof, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation,
		ConsumerID: deletionOrganizationConsumer, ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: at.UnixMicro(),
	}, p.service.deletionOrganization.keys[version])
	if err != nil || proof.Record().EvidenceKeyVersion != version {
		return identity.UnavailableError{}
	}
	wire, err := proof.MarshalBinary()
	defer clear(wire)
	if err != nil {
		return identity.UnavailableError{}
	}
	bulkRevision, err := bigintArgument(requirements.bulkRevision)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, connectionDeletionOrganizationInsertSQL, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		string(p.input.CommandID), wire, int64(version), time.UnixMicro(at.UnixMicro()).UTC(), bulkRevision)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	p.organizationAck.staged = deletionOrganizationCheckpoint{
		result:        ConnectionDeletionOrganizationAcknowledgement{CommandID: p.input.CommandID, Acknowledgement: proof},
		prerequisites: requirements,
	}
	return nil
}

func (p *managedBulkProgressWorker) requireDeletionOrganization(ctx context.Context, w kernel.Work) error {
	prerequisites, err := p.lockDeletionOrganizationPrerequisites(ctx, w)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, connectionDeletionOrganizationCheckpointSQL, p.scope.Inventory.args()...)
	stored, err := p.readDeletionOrganizationCheckpoint(ctx, rows, err)
	if err != nil {
		return err
	}
	staged := p.organizationAck.staged
	if stored.result.CommandID != p.input.CommandID || stored.prerequisites != prerequisites || staged.prerequisites != prerequisites ||
		stored.result.Acknowledgement.Record() != staged.result.Acknowledgement.Record() {
		return identity.ConflictError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) recoverDeletionOrganization(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, f, transition, err := w.FeatureScope(p)
	_, expected := p.lifecycle()
	if err != nil || b != p.binding(p.input.CommandID) || f != p.registration() || transition != expected {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, connectionDeletionOrganizationCheckpointSQL, p.scope.Inventory.args()...)
	stored, err := p.readDeletionOrganizationCheckpoint(ctx, rows, err)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if stored.result.CommandID == "" {
		return kernel.RecoveryNotCommitted, nil
	}
	if stored.result.CommandID != b.CommandID {
		return kernel.RecoveryUnknown, identity.ConflictError{}
	}
	return kernel.RecoveryCommitted, nil
}

func (p *managedBulkProgressWorker) readDeletionOrganizationCheckpoint(ctx context.Context, rows connectionInventoryRows, err error) (deletionOrganizationCheckpoint, error) {
	var zero deletionOrganizationCheckpoint
	if err != nil {
		return zero, managedConnectionReadError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, rows.Err()
	}
	var command, ssoCommand string
	var wire []byte
	var version, revision int64
	var at time.Time
	defer func() { clear(wire) }()
	if rows.Scan(&command, &wire, &version, &at, &ssoCommand, &revision) != nil || rows.Next() || rows.Err() != nil ||
		version <= 0 || version > math.MaxUint32 || revision <= 0 {
		return zero, identity.UnavailableError{}
	}
	id, err := identity.ParseCommandID(command)
	ssoID, ssoErr := identity.ParseCommandID(ssoCommand)
	if err != nil || ssoErr != nil || id == ssoID || id == p.organizationAck.original || ssoID == p.organizationAck.original {
		return zero, identity.UnavailableError{}
	}
	proof, err := identity.ParseLifecycleAcknowledgementV1(wire, p.service.deletionOrganization.keys[uint32(version)])
	if err != nil || !matchesDeletionOrganizationProof(p.scope.Inventory, proof.Record()) ||
		proof.Record().EvidenceKeyVersion != uint32(version) || proof.Record().OccurredAtMicroseconds != at.UnixMicro() {
		return zero, identity.UnavailableError{}
	}
	return deletionOrganizationCheckpoint{
		result:        ConnectionDeletionOrganizationAcknowledgement{CommandID: id, Acknowledgement: proof},
		prerequisites: deletionOrganizationPrerequisites{ssoCommand: ssoID, bulkRevision: uint64(revision)},
	}, nil
}

func matchesDeletionOrganizationProof(scope ConnectionDeletionBulkScope, r identity.LifecycleAcknowledgementRecordV1) bool {
	return r.CascadeID == identity.CascadeID(scope.CascadeID) && r.Generation == scope.Generation && r.EventID == scope.TriggerEventID &&
		r.ConsumerID == deletionOrganizationConsumer && r.ContractVersion == 1 && r.EventProfile == identity.LifecycleEventKernelLifecycleSHA256V1 &&
		r.EventSchemaMajor == 1 && r.EventSchemaMinor == 0 && r.CheckpointVersion == 1 && r.MutationVersion == 1 &&
		r.Status == identity.LifecycleAcknowledgementApplied && r.LimitationCode == ""
}
