package scimpostgres

import (
	"bytes"
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func (p *managedDeletePhase) execute(ctx context.Context, c *kernel.Coordinator) error {
	plan, err := p.plan(c)
	if err != nil {
		return err
	}
	reservation, result, err := c.ReserveCommand(ctx, p.binding(p.input), p.command, plan)
	if err != nil {
		return err
	}
	if reservation == (kernel.Reservation{}) {
		return p.requireKnownCommit(result)
	}
	work, err := c.Begin(ctx, reservation)
	if err != nil {
		return err
	}
	defer func() { _, _ = c.Abort(work, identity.UnavailableError{}) }()
	result, err = c.ApplyFeature(ctx, work, p.command)
	if err != nil {
		_, err = c.Abort(work, err)
		return err
	}
	result, err = c.Commit(work, result)
	if err != nil {
		return err
	}
	return p.requireKnownCommit(result)
}

func (p *managedDeletePhase) requireKnownCommit(result identity.CommandResult) error {
	if result.Binding != p.binding(p.input) || result.Validate() != nil {
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	switch result.Outcome {
	case identity.CommitOutcomeNotCommitted:
		return identity.NotCommittedError{CommandID: p.input.CommandID}
	case identity.CommitOutcomeConflict:
		return identity.ConflictError{CommandID: p.input.CommandID}
	case identity.CommitOutcomeInProgress:
		return identity.InProgressError{CommandID: p.input.CommandID, RetryAfter: result.RetryAfter}
	case identity.CommitOutcomeCommitted:
	default:
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	want := identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}
	if result.Feature == nil || *result.Feature != want {
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	return nil
}

const managedDeleteReadEvidenceSQL = `SELECT c.version::text,c.state,c.command_id,c.effect_digest,
 COALESCE(d.cascade_id,''),COALESCE(d.generation::text,''),COALESCE(d.aggregate_version::text,''),
 COALESCE(d.command_id,''),COALESCE(d.trigger_event_id,''),COALESCE(d.state,'')
 FROM scim.connections c JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 LEFT JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`

// The exact binding row is also the existing final fence for provisioning and
// rotation. Its version is the connection-specific authority generation; do
// not advance the provisioning actor's namespace, which can cover siblings.
const managedDeleteReadEvidenceForUpdateSQL = managedDeleteReadEvidenceSQL + " FOR UPDATE OF c FOR SHARE OF m"

// organizationDeletionReadEvidenceSQL is the admission evidence the
// organization deletion service actor reads: any SCIM connection of the
// deleted organization, managed or bootstrap, since its deletion is not an
// administrator's managed-connection action. Its update form share-locks a
// managed row separately when one exists.
const organizationDeletionReadEvidenceSQL = `SELECT c.version::text,c.state,c.command_id,c.effect_digest,
 COALESCE(d.cascade_id,''),COALESCE(d.generation::text,''),COALESCE(d.aggregate_version::text,''),
 COALESCE(d.command_id,''),COALESCE(d.trigger_event_id,''),COALESCE(d.state,'')
 FROM scim.connections c
 LEFT JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`

const organizationDeletionReadEvidenceForUpdateSQL = organizationDeletionReadEvidenceSQL + " FOR UPDATE OF c"

const organizationDeletionManagedShareSQL = `SELECT 1 FROM scim.managed_connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 FOR SHARE`

// evidenceSQL is the admission evidence read for the admitting principal, in
// its locking form when lock.
func (p *managedDeletePhase) evidenceSQL(lock bool) string {
	switch {
	case p.organizationDeletion() && lock:
		return organizationDeletionReadEvidenceForUpdateSQL
	case p.organizationDeletion():
		return organizationDeletionReadEvidenceSQL
	case lock:
		return managedDeleteReadEvidenceForUpdateSQL
	}
	return managedDeleteReadEvidenceSQL
}

const managedDeleteFenceUpdateSQL = `UPDATE scim.connections SET state='deletion-pending',version=$5::numeric,command_id=$6,effect_digest=$7
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND version=$8::numeric
 AND state=$9 AND command_id=$10 AND effect_digest=$11`

const managedDeleteInsertAdmissionSQL = `INSERT INTO scim.connection_delete_cascades
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,aggregate_version,
 manifest_version,required_consumers,trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,state)
 VALUES($1,$2,$3,$4,$5,1,$6,$7::numeric,'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',
 $8,1,$9,$10,NULL,'pending')`

type managedDeleteEvidence struct {
	version, state, lastCommand           string
	effect                                []byte
	cascade, generation, cascadeVersion   string
	cascadeCommand, eventID, cascadeState string
}

func (e *managedDeleteEvidence) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&e.version, &e.state, &e.lastCommand, &e.effect, &e.cascade, &e.generation, &e.cascadeVersion,
		&e.cascadeCommand, &e.eventID, &e.cascadeState)
}

func (p *managedDeletePhase) scopeArguments() []any {
	x := p.input.Scope
	return []any{string(x.TenantID), string(x.OrganizationID), string(x.ProviderID), string(x.ProviderConnectionID)}
}

func (p *managedDeletePhase) matchesPredecessor(e managedDeleteEvidence) bool {
	x := p.input
	return e.version == strconv.FormatUint(x.ExpectedVersion, 10) && e.state == x.PreviousState &&
		e.lastCommand == string(x.PreviousCommand) && bytes.Equal(e.effect, x.PreviousEffect[:]) && e.cascade == ""
}

func (p *managedDeletePhase) matchesAdmission(e managedDeleteEvidence) bool {
	x := p.input
	successor := strconv.FormatUint(x.ExpectedVersion+1, 10)
	return e.version == successor && e.state == "deletion-pending" && e.lastCommand == string(x.CommandID) && bytes.Equal(e.effect, p.effect[:]) &&
		e.cascade == string(x.CascadeID) && e.generation == "1" && e.cascadeVersion == successor &&
		e.cascadeCommand == string(x.CommandID) && len(e.eventID) == 64 && e.cascadeState == "pending" && (p.eventID == "" || e.eventID == p.eventID)
}

func (p *managedDeletePhase) matchesSettledAdmission(e managedDeleteEvidence) bool {
	x := p.input
	return x.ExpectedVersion < ^uint64(0)-1 && e.state == "deleted" && e.cascadeState == "deleted" &&
		e.version == strconv.FormatUint(x.ExpectedVersion+2, 10) && e.cascade == string(x.CascadeID) &&
		e.generation == "1" && e.cascadeVersion == strconv.FormatUint(x.ExpectedVersion+1, 10) &&
		e.cascadeCommand == string(x.CommandID) && len(e.eventID) == 64 && (p.eventID == "" || e.eventID == p.eventID)
}

// ConnectionDelete promises the original admission on exact authorized repeat.
// Settlement preserves that admission but advances the live fence. Consult its
// retained native effects only in historical reads; Apply and final checks must
// still require matchesAdmission. Delivery payloads are intentionally excluded:
// pruning an outbox or audit payload does not erase its immutable effect binding.
// record_identities' PK uses the database-default collation; align the binding
// operand so this exact canonical-ID/digest join retains its indexed point read.
const managedDeleteReadSettledAdmissionSQL = `SELECT d.terminal_command_id,d.terminal_event_id,
 k.safe_fields,k.fingerprint,k.fingerprint_key_version,j.command_plan,j.result,j.state,j.terminal_class,j.result_version,
 a.event_id,a.event_index,a.binding_digest,a.retention_policy_version::text,a.canonical_sha256,ai.canonical_sha256,
 terminal.effect_id,terminal.event_index,terminal.canonical_sha256
 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 LEFT JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN identity.commands j ON j.tenant_id=d.tenant_id
  AND j.command_id=decode(translate(d.terminal_command_id,'-_','+/')||'==','base64')
  AND j.purpose IN('identity.scim.connection-delete.settle','identity.scim.connection-delete.organization-deletion.settle') AND j.state='committed'
  AND j.terminal_class='committed' AND j.result_version=1 AND j.result IS NOT NULL AND j.command_plan IS NOT NULL
 JOIN identity.identity_command_id_claims k ON k.command_id=j.command_id AND k.tenant_id=j.tenant_id
  AND k.purpose=j.purpose AND NOT k.retired AND octet_length(k.fingerprint)=32 AND k.fingerprint_key_version>0
 JOIN public.identity_outbox_bindings terminal ON terminal.command_id=j.command_id AND terminal.tenant_id=d.tenant_id
  AND terminal.effect_id=d.terminal_event_id AND terminal.event_index=0
 JOIN public.identity_outbox_bindings original ON original.tenant_id=d.tenant_id
  AND original.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
  AND original.effect_id=d.trigger_event_id AND original.event_index=0
 JOIN audit.identity_command_bindings a ON a.tenant_id=d.tenant_id AND a.command_id=j.command_id AND a.event_index=0
 JOIN audit.record_identities ai ON ai.record_id=a.event_id COLLATE pg_catalog."default" AND ai.canonical_sha256=a.canonical_sha256
 WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3 AND d.connection_id=$4
 AND d.cascade_id=$5 AND d.generation=1 AND d.aggregate_version=$6::numeric AND d.command_id=$7 AND d.trigger_event_id=$8
 AND d.state='deleted' AND c.state='deleted' AND c.version=d.terminal_version AND c.version=d.aggregate_version+1
 AND c.command_id=d.terminal_command_id AND d.terminal_command_id<>d.command_id
 AND d.terminal_event_id<>d.trigger_event_id AND c.credential_digest IS NULL AND m.mappings IS NULL
 AND d.settled_hold_revision>0 AND isfinite(d.terminal_at) AND d.terminal_at>=d.requested_at`

func (p *managedDeletePhase) settledAdmissionArguments(e managedDeleteEvidence) []any {
	return append(p.scopeArguments(), string(p.input.CascadeID), strconv.FormatUint(p.input.ExpectedVersion+1, 10),
		string(p.input.CommandID), e.eventID)
}

func (p *managedDeletePhase) readSettledAdmission(rows connectionInventoryRows, err error) error {
	if err != nil {
		return identity.UnavailableError{}
	}
	defer rows.Close()
	var evidence kernel.SCIMConnectionDeletionSettlementEvidence
	defer func() {
		clear(evidence.Scope)
		clear(evidence.Fingerprint)
		clear(evidence.Plan)
		clear(evidence.Result)
	}()
	var command, eventID, retentionVersion string
	var auditIndex, outboxIndex int64
	if !rows.Next() || rows.Scan(&command, &eventID, &evidence.Scope, &evidence.Fingerprint, &evidence.FingerprintKeyVersion,
		&evidence.Plan, &evidence.Result, &evidence.State, &evidence.TerminalClass, &evidence.ResultVersion,
		&evidence.AuditEventID, &auditIndex, &evidence.AuditBindingDigest, &retentionVersion,
		&evidence.AuditCanonicalSHA256, &evidence.AuditIdentitySHA256, &evidence.OutboxEventID,
		&outboxIndex, &evidence.OutboxCanonicalSHA256) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	retention, err := strconv.ParseUint(retentionVersion, 10, 64)
	if err != nil || auditIndex < 0 || auditIndex > 65535 || outboxIndex < 0 || outboxIndex > 65535 {
		return identity.UnavailableError{}
	}
	evidence.AuditEventIndex = uint16(auditIndex)
	evidence.OutboxEventIndex = uint16(outboxIndex)
	evidence.AuditRetentionPolicyVersion = retention
	return kernel.ValidateSCIMConnectionDeletionSettlementEvidence(kernel.SCIMConnectionDeletionSettlementExpectation{
		TenantID: p.input.Scope.TenantID, ConnectionID: string(p.input.Scope.ProviderConnectionID),
		CommandID: identity.CommandID(command), CascadeID: p.input.CascadeID, Generation: 1,
		BeforeVersion: p.input.ExpectedVersion + 1, AfterVersion: p.input.ExpectedVersion + 2, TerminalEventID: eventID,
	}, evidence)
}

func (p *managedDeletePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return zero, err
	}
	if p.eventID != "" {
		return zero, identity.ForbiddenError{}
	}
	if err := p.checkOriginal(ctx, w); err != nil {
		return zero, err
	}
	x := p.input
	eventID, err := w.StageSCIMConnectionDeletionCascade(ctx, p, command, x.CascadeID)
	if err != nil {
		return zero, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	next := strconv.FormatUint(x.ExpectedVersion+1, 10)
	args := append(p.scopeArguments(), next, string(x.CommandID), p.effect[:], strconv.FormatUint(x.ExpectedVersion, 10), x.PreviousState, string(x.PreviousCommand), x.PreviousEffect[:])
	count, err := w.Exec(ctx, managedDeleteFenceUpdateSQL, args...)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	// Admission is non-erasing. Record the unassessed hold explicitly rather
	// than inferring an active or inactive legal hold from missing authority.
	args = append(p.scopeArguments(), string(x.CascadeID), string(x.CommandID), next, eventID, now, now.Add(24*time.Hour))
	count, err = w.Exec(ctx, managedDeleteInsertAdmissionSQL, args...)
	if err != nil || count != 1 {
		return zero, identity.UnavailableError{}
	}
	p.eventID = eventID
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: x.ExpectedVersion, AfterVersion: x.ExpectedVersion + 1}, nil
}

func (p *managedDeletePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command || p.eventID == "" {
		return identity.ForbiddenError{}
	}
	return p.checkOriginal(ctx, w)
}

func (p *managedDeletePhase) checkOriginal(ctx context.Context, w kernel.Work) error {
	if err := p.requireAuthority(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, p.evidenceSQL(true), p.scopeArguments()...)
	if err != nil {
		return identity.UnavailableError{}
	}
	var observed managedDeleteEvidence
	ok := rows.Next() && observed.scan(rows) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if ok && p.organizationDeletion() {
		// A managed connection's binding row is the provisioning fence; hold it
		// as the administrator's admission does. A bootstrap connection has none.
		managed, err := w.Query(ctx, organizationDeletionManagedShareSQL, p.scopeArguments()...)
		if err != nil {
			return identity.UnavailableError{}
		}
		for managed.Next() {
		}
		err = managed.Err()
		managed.Close()
		if err != nil {
			return identity.UnavailableError{}
		}
	}
	if !ok || (p.eventID == "" && !p.matchesPredecessor(observed)) || (p.eventID != "" && !p.matchesAdmission(observed)) {
		return identity.ConflictError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.input.Authority.ValidUntil) {
		return identity.ForbiddenError{}
	}
	return p.actor.fresh(now)
}

func (p *managedDeletePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding(p.input) || feature != p.registration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, p.evidenceSQL(false), p.scopeArguments()...)
	if err != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	var observed managedDeleteEvidence
	if !rows.Next() || observed.scan(rows) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return kernel.RecoveryUnknown, nil
	}
	rows.Close()
	if p.matchesAdmission(observed) {
		return kernel.RecoveryCommitted, nil
	}
	if p.matchesPredecessor(observed) {
		return kernel.RecoveryNotCommitted, nil
	}
	if p.matchesSettledAdmission(observed) {
		rows, err := w.Query(ctx, managedDeleteReadSettledAdmissionSQL, p.settledAdmissionArguments(observed)...)
		if err != nil {
			return kernel.RecoveryUnknown, identity.UnavailableError{}
		}
		if err := p.readSettledAdmission(rows, err); err == nil {
			return kernel.RecoveryCommitted, nil
		}
	}
	return kernel.RecoveryUnknown, nil
}

func (p *managedDeletePhase) readOriginalResult(ctx context.Context) (scim.ConnectionDeleteResult, error) {
	var observed managedDeleteEvidence
	if err := observed.scan(p.service.pool.Raw().QueryRow(ctx, p.evidenceSQL(false), p.scopeArguments()...)); err != nil {
		return scim.ConnectionDeleteResult{}, identity.UnavailableError{}
	}
	if !p.matchesAdmission(observed) {
		if !p.matchesSettledAdmission(observed) {
			return scim.ConnectionDeleteResult{}, identity.UnavailableError{}
		}
		rows, err := p.service.pool.Raw().Query(ctx, managedDeleteReadSettledAdmissionSQL, p.settledAdmissionArguments(observed)...)
		if err := p.readSettledAdmission(rows, err); err != nil {
			return scim.ConnectionDeleteResult{}, identity.UnavailableError{}
		}
	}
	result := scim.ConnectionDeleteResult{Deletion: scim.ConnectionDeletion{LocalAuthorityDenied: true, Cascade: organization.LifecycleCascadeResult{
		CascadeID: organization.CascadeID(p.input.CascadeID), Generation: 1, Status: organization.CascadeDeletionPending,
	}}}
	if result.Validate() != nil {
		return scim.ConnectionDeleteResult{}, identity.UnavailableError{}
	}
	return result, nil
}
