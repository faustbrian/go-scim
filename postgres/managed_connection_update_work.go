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

func (p *managedUpdatePhase) execute(ctx context.Context, coordinator *kernel.Coordinator) error {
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

// Only the provisioning profile and command/version markers change. In
// particular, mapping updates cannot renew or replace bearer custody.
const managedUpdateBindingSQL = `UPDATE scim.connections SET configuration_digest=$5,version=$6::numeric,command_id=$7,effect_digest=$8
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND version=$9::numeric AND credential_id=$10 AND credential_digest=$11 AND configuration_digest=$12 AND state='active'`

const managedUpdateMappingsSQL = `UPDATE scim.managed_connections SET mappings=$5
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND mappings=$6 AND deprovision_policy='remove-membership'`

func (p *managedUpdatePhase) ApplyFeature(ctx context.Context, work kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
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
	keys := scopeArgs(p.source.config().Scope)
	args := append(keys, x.SuccessorProfile[:], strconv.FormatUint(x.ExpectedVersion+1, 10), string(x.CommandID), p.effect[:], strconv.FormatUint(x.ExpectedVersion, 10), string(x.Previous.Credential), x.Previous.Digest[:], x.Previous.Profile[:])
	count, err := work.Exec(ctx, managedUpdateBindingSQL, args...)
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	count, err = work.Exec(ctx, managedUpdateMappingsSQL, append(keys, p.mappings, x.Mappings)...)
	if err != nil {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: managedUpdateOperation(), BeforeVersion: x.ExpectedVersion, AfterVersion: x.ExpectedVersion + 1}, nil
}

func (p *managedUpdatePhase) CheckFeatureCommit(ctx context.Context, work kernel.Work, command identity.Command) error {
	if command != p.command || p.source == nil || p.successor == nil {
		return identity.ForbiddenError{}
	}
	if err := requireManagedCreateAuthority(ctx, work, p, p.source, p.writer.config.SessionStorage, p.input.Authority, p.admin); err != nil {
		return err
	}
	if p.cookie != nil {
		// The original fingerprint has just been checked and the existing native
		// directory/user/session/organization locks are already held by this Work.
		// Rechecking the same session introduces no new lock-order edge and never
		// substitutes a retry's newer record for the command-frozen original.
		if err := sessionpg.RequireCSRF(ctx, work, p.writer.config.SessionStorage, p.admin.session.Session, p.cookie.token, p.cookie.key); err != nil {
			return err
		}
	}
	// This is the existing rotation/revocation lock order: the native owners
	// above, then the connection, then its mapping projection. Provisioning
	// writers share that connection lock and cannot straddle the profile change.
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
	generation, wantedMappings := p.input.ExpectedVersion, p.input.Mappings
	if p.applied {
		expected.Profile, expected.CommandID, expected.Effect = p.input.SuccessorProfile, p.input.CommandID, p.effect
		generation, wantedMappings = generation+1, p.mappings
	}
	if version != strconv.FormatUint(generation, 10) || credential != string(expected.Credential) || !bytes.Equal(digest, expected.Digest[:]) || !bytes.Equal(profile, expected.Profile[:]) || !expiry.Equal(expected.Expiry) || epoch != strconv.FormatUint(expected.ProvisioningEpoch, 10) || orgCredential != strconv.FormatUint(expected.OrganizationCredentialVersion, 10) || commandID != string(expected.CommandID) || !bytes.Equal(effect, expected.Effect[:]) || !bytes.Equal(mappings, wantedMappings) || policy != managedRemoveMembership || state != "active" {
		return identity.ConflictError{}
	}
	// Check time after the potentially waiting connection lock, including the
	// final commit check. Current calls never extend the sealed original lease.
	now, err := work.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if now.Before(p.input.At) || !now.Before(p.input.Authority.ValidUntil) || !now.Before(expiry) {
		return identity.ForbiddenError{}
	}
	return requireManagedTokenRevokeFreshness(p.admin, now)
}

func (p *managedUpdatePhase) requireOriginalDisclosureAuthority(ctx context.Context) error {
	// A committed result outlives the short execution lease, but not withdrawn
	// native session/directory/organization authority. Reobserve those existing
	// owners without replacing the original authority used by Work.
	current, err := captureManagedCreateAuthority(ctx, p.source, p.admin, p.view)
	if err != nil {
		return err
	}
	original := p.input.Authority
	if current.SessionFingerprint != original.SessionFingerprint || current.Directory != original.Directory || current.Credential != original.Credential || current.ActorPolicyVersion != original.ActorPolicyVersion || current.ProvisioningEpoch != original.ProvisioningEpoch || current.Organization.Version != original.Organization.Version || current.Organization.CredentialVersion != original.Organization.CredentialVersion || current.Organization.Actor != original.Organization.Actor {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedUpdatePhase) RecoverParticipant(ctx context.Context, work kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := work.FeatureScope(p)
	if err != nil || feature != p.registration() || lifecycle != p.lifecycle() || b != p.binding(p.input) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := work.Query(ctx, managedUpdateRecoverySQL, scopeArgs(p.source.config().Scope)...)
	if err != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	defer rows.Close()
	var version, command, credential, state, policy string
	var effect, digest, profile, mappings []byte
	var expiry time.Time
	if !rows.Next() || rows.Scan(&version, &command, &effect, &credential, &digest, &profile, &expiry, &state, &mappings, &policy) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, nil
	}
	x := p.input
	if credential != string(x.Previous.Credential) || !bytes.Equal(digest, x.Previous.Digest[:]) || !expiry.Equal(x.Previous.Expiry) || state != "active" || policy != managedRemoveMembership {
		return kernel.RecoveryUnknown, nil
	}
	if version == strconv.FormatUint(x.ExpectedVersion, 10) && command == string(x.Previous.CommandID) && bytes.Equal(effect, x.Previous.Effect[:]) && bytes.Equal(profile, x.Previous.Profile[:]) && bytes.Equal(mappings, x.Mappings) {
		return kernel.RecoveryNotCommitted, nil
	}
	if version == strconv.FormatUint(x.ExpectedVersion+1, 10) && command == string(x.CommandID) && bytes.Equal(effect, p.effect[:]) && bytes.Equal(profile, x.SuccessorProfile[:]) && bytes.Equal(mappings, p.mappings) {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

const managedUpdateRecoverySQL = `SELECT c.version::text,c.command_id,c.effect_digest,c.credential_id,c.credential_digest,c.configuration_digest,c.expires_at,c.state,m.mappings,m.deprovision_policy
 FROM scim.connections c JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`
