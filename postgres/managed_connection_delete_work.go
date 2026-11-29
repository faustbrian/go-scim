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
	want := identity.FeatureReceipt{Operation: managedConnectionDeleteOperation(), BeforeVersion: p.input.ExpectedVersion, AfterVersion: p.input.ExpectedVersion + 1}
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
	return identity.FeatureReceipt{Operation: managedConnectionDeleteOperation(), BeforeVersion: x.ExpectedVersion, AfterVersion: x.ExpectedVersion + 1}, nil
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
	rows, err := w.Query(ctx, managedDeleteReadEvidenceForUpdateSQL, p.scopeArguments()...)
	if err != nil {
		return identity.UnavailableError{}
	}
	var observed managedDeleteEvidence
	ok := rows.Next() && observed.scan(rows) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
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
	return requireManagedTokenRevokeFreshness(p.admin, now)
}

func (p *managedDeletePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || binding != p.binding(p.input) || feature != p.registration() || lifecycle != p.lifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, managedDeleteReadEvidenceSQL, p.scopeArguments()...)
	if err != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	defer rows.Close()
	var observed managedDeleteEvidence
	if !rows.Next() || observed.scan(rows) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, nil
	}
	if p.matchesAdmission(observed) {
		return kernel.RecoveryCommitted, nil
	}
	if p.matchesPredecessor(observed) {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

func (p *managedDeletePhase) readOriginalResult(ctx context.Context) (scim.ConnectionDeleteResult, error) {
	var observed managedDeleteEvidence
	if err := observed.scan(p.service.pool.Raw().QueryRow(ctx, managedDeleteReadEvidenceSQL, p.scopeArguments()...)); err != nil || !p.matchesAdmission(observed) {
		return scim.ConnectionDeleteResult{}, identity.UnavailableError{}
	}
	result := scim.ConnectionDeleteResult{Deletion: scim.ConnectionDeletion{LocalAuthorityDenied: true, Cascade: organization.LifecycleCascadeResult{
		CascadeID: organization.CascadeID(p.input.CascadeID), Generation: 1, Status: organization.CascadeDeletionPending,
	}}}
	if result.Validate() != nil {
		return scim.ConnectionDeleteResult{}, identity.UnavailableError{}
	}
	return result, nil
}
