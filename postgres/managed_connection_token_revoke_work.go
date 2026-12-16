package scimpostgres

import (
	"bytes"
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func (p *managedTokenRevokePhase) execute(ctx context.Context, coordinator *kernel.Coordinator) error {
	plan, err := p.plan(coordinator)
	if err != nil {
		return err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, p.binding(p.input), p.command, plan)
	if err != nil {
		return err
	}
	if reservation == (kernel.Reservation{}) {
		if result.Outcome == identity.CommitOutcomeCommitted {
			return nil
		}
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return err
	}
	defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
	result, err = coordinator.ApplyFeature(ctx, work, p.command)
	if err != nil {
		_, err = coordinator.Abort(work, err)
		return err
	}
	result, err = coordinator.Commit(work, result)
	if err != nil {
		return err
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	return nil
}

// The existing connection lock serializes rotation, bearer admission and
// resource writers. Revocation changes no credential material or directory rows.
const managedTokenRevokeFenceSQL = `SELECT c.version::text,c.credential_id,c.credential_digest,c.configuration_digest,c.expires_at,c.authority_version::text,c.organization_credential_version::text,c.command_id,c.effect_digest,m.mappings,m.deprovision_policy,c.state
 FROM scim.connections c JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4
 FOR UPDATE OF c FOR SHARE OF m`

// #nosec G101 -- SQL statement naming credential columns, not a credential.
const managedTokenRevokeUpdateSQL = `UPDATE scim.connections SET state='revoked',version=$5::numeric,command_id=$6,effect_digest=$7
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND version=$8::numeric AND credential_id=$9 AND credential_digest=$10 AND configuration_digest=$11 AND state='active'`

func (p *managedTokenRevokePhase) ApplyFeature(ctx context.Context, work kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := work.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.applied {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.CheckFeatureCommit(ctx, work, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	x := p.input
	args := append(scopeArgs(p.source.config().Scope), strconv.FormatUint(x.ExpectedVersion+1, 10), string(x.CommandID), p.effect[:], strconv.FormatUint(x.ExpectedVersion, 10), string(x.Previous.Credential), x.Previous.Digest[:], x.Previous.Profile[:])
	count, err := work.Exec(ctx, managedTokenRevokeUpdateSQL, args...)
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: managedTokenRevokeOperation(), BeforeVersion: x.ExpectedVersion, AfterVersion: x.ExpectedVersion + 1}, nil
}

func (p *managedTokenRevokePhase) CheckFeatureCommit(ctx context.Context, work kernel.Work, command identity.Command) error {
	if command != p.command || p.source == nil {
		return identity.ForbiddenError{}
	}
	// Reuse the actual identity/session/organization owners in their existing
	// lock order. Neither the current call nor final check replaces the sealed
	// original authority or extends its <=20-second deadline.
	if err := requireManagedCreateAuthority(ctx, work, p, p.source, p.writer.config.SessionStorage, p.input.Authority, p.admin); err != nil {
		return err
	}
	if p.cookie != nil {
		// The original session fingerprint and native owner locks are already
		// fenced above; the synchronizer check shares that exact Work/session.
		if err := sessionpg.RequireCSRF(ctx, work, p.writer.config.SessionStorage, p.admin.session.Session, p.cookie.token, p.cookie.key); err != nil {
			return err
		}
	}
	rows, err := work.Query(ctx, managedTokenRevokeFenceSQL, scopeArgs(p.source.config().Scope)...)
	if err != nil {
		return identity.UnavailableError{}
	}
	var version, credential, epoch, orgCredential, commandID, policy, state string
	var digest, profile, effect, mappings []byte
	var expiry time.Time
	if !rows.Next() || rows.Scan(&version, &credential, &digest, &profile, &expiry, &epoch, &orgCredential, &commandID, &effect, &mappings, &policy, &state) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.ConflictError{}
	}
	rows.Close()
	expected := p.input.Previous
	generation, wantedState := p.input.ExpectedVersion, "active"
	if p.applied {
		expected.CommandID, expected.Effect = p.input.CommandID, p.effect
		generation, wantedState = generation+1, "revoked"
	}
	if version != strconv.FormatUint(generation, 10) || credential != string(expected.Credential) || !bytes.Equal(digest, expected.Digest[:]) || !bytes.Equal(profile, expected.Profile[:]) || !expiry.Equal(expected.Expiry) || epoch != strconv.FormatUint(expected.ProvisioningEpoch, 10) || orgCredential != strconv.FormatUint(expected.OrganizationCredentialVersion, 10) || commandID != string(expected.CommandID) || !bytes.Equal(effect, expected.Effect[:]) || !bytes.Equal(mappings, p.input.Mappings) || policy != managedRemoveMembership || state != wantedState {
		return identity.ConflictError{}
	}
	// This time read follows the potentially waiting source lock, including at
	// final commit. The original real session, not a new proof, owns freshness.
	now, err := work.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if now.Before(p.input.At) || !now.Before(p.input.Authority.ValidUntil) {
		return identity.ForbiddenError{}
	}
	return requireManagedTokenRevokeFreshness(p.admin, now)
}

func (p *managedTokenRevokePhase) RecoverParticipant(ctx context.Context, work kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := work.FeatureScope(p)
	if err != nil || feature != p.registration() || lifecycle != p.lifecycle() || b != p.binding(p.input) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := work.Query(ctx, managedTokenRevokeRecoverySQL, scopeArgs(p.source.config().Scope)...)
	if err != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	defer rows.Close()
	var version, command, token, state string
	var effect []byte
	if !rows.Next() || rows.Scan(&version, &command, &effect, &token, &state) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, nil
	}
	if token != string(p.input.Previous.Credential) {
		return kernel.RecoveryUnknown, nil
	}
	if version == strconv.FormatUint(p.input.ExpectedVersion, 10) && command == string(p.input.Previous.CommandID) && bytes.Equal(effect, p.input.Previous.Effect[:]) && state == "active" {
		return kernel.RecoveryNotCommitted, nil
	}
	if version == strconv.FormatUint(p.input.ExpectedVersion+1, 10) && command == string(p.input.CommandID) && bytes.Equal(effect, p.effect[:]) && state == "revoked" {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

const managedTokenRevokeRecoverySQL = `SELECT version::text,command_id,effect_digest,credential_id,state FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`
