package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"
	"time"

	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func (p *managedReconcileWithdrawalPhase) sessionAuthority(now time.Time) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, [32]byte, error) {
	// The native child subject remains the target. Session admission belongs to
	// the human ActorID, unlike the dry-run parent whose subject is that actor.
	b := p.binding()
	b.UserID = p.parent.admin.user
	return managedWriteSessionAuthority(p.parent.source.config(), p.parent.admin, b, now)
}

func (p *managedReconcileWithdrawalPhase) requireDirectory(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	directory, _, _, _, err := p.sessionAuthority(now)
	if err != nil {
		return err
	}
	return w.RequireActiveDirectoryAuthority(ctx, p, directory)
}

func (p *managedReconcileWithdrawalPhase) requireAuthority(ctx context.Context, w kernel.Work, after bool) error {
	parent, x := p.parent, p.input
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	expected := x.Authority
	if now.Before(x.At) || now.Before(expected.ReadStartedAt) || !now.Before(expected.ValidUntil) ||
		expected.ValidUntil.After(expected.ReadStartedAt.Add(20*time.Second)) || expected.ValidUntil.After(expected.SessionValidUntil) || expected.ValidUntil.After(expected.Organization.ValidUntil) ||
		expected.Scope != parent.source.config().Scope || expected.Profile != parent.source.profile || expected.ProvisioningEpoch == 0 {
		return identity.ForbiddenError{}
	}
	directory, credential, policy, fingerprint, err := p.sessionAuthority(now)
	if err != nil {
		return err
	}
	if fingerprint != expected.SessionFingerprint || expected.ActorID != parent.admin.user || expected.ActorPolicyVersion != policy.Version ||
		expected.Directory != (managedCreateDirectoryAuthority{directory.Query.GlobalAuthorityID, directory.Query.TenantID, directory.GlobalVersion, directory.TenantVersion}) ||
		expected.Credential != (managedCreateCredentialAuthority{credential.Credential, credential.UserAuthorityVersion, credential.IdentifierAuthorityVersion, credential.CredentialAuthorityVersion}) {
		return identity.ForbiddenError{}
	}
	if err = w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err = w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err = w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err = sessionpg.RequireSession(ctx, w, parent.writer.config.SessionStorage, parent.admin.session.Session); err != nil {
		return err
	}
	if err = sessionpg.RequireCSRF(ctx, w, parent.writer.config.SessionStorage, parent.admin.session.Session, parent.cookie.token, parent.cookie.key); err != nil {
		return err
	}
	if after {
		if err = parent.service.organizations.RequireDirectoryMembershipSourceOwner(ctx, w, p, p.command, x.source(), expected.Organization, p.effect); err != nil {
			return err
		}
	} else if err = parent.service.organizations.RequireCredentialAuthority(ctx, w, p, expected.Organization); err != nil {
		return err
	}
	c := parent.source.config()
	if err = authoritypg.RequireAuthority(ctx, w, c.authorityScope(), expected.ProvisioningEpoch, c.MaximumDuration); err != nil {
		return err
	}
	if err = p.requireConnection(ctx, w); err != nil {
		return err
	}
	return requireManagedTokenRevokeFreshness(parent.admin, now)
}

func (p *managedReconcileWithdrawalPhase) requireConnection(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, managedTokenRevokeFenceSQL, scopeArgs(p.parent.source.config().Scope)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var version, credential, epoch, orgCredential, commandID, policy, state string
	var digest, profile, effect, mappings []byte
	var expiry time.Time
	if !rows.Next() || rows.Scan(&version, &credential, &digest, &profile, &expiry, &epoch, &orgCredential, &commandID, &effect, &mappings, &policy, &state) != nil || rows.Next() || rows.Err() != nil {
		return identity.ConflictError{}
	}
	x := p.input.Previous
	if version != strconv.FormatUint(p.input.ConnectionVersion, 10) || credential != string(x.Credential) || !bytes.Equal(digest, x.Digest[:]) || !bytes.Equal(profile, x.Profile[:]) || !expiry.Equal(x.Expiry) ||
		epoch != strconv.FormatUint(x.ProvisioningEpoch, 10) || orgCredential != strconv.FormatUint(x.OrganizationCredentialVersion, 10) || commandID != string(x.CommandID) || !bytes.Equal(effect, x.Effect[:]) ||
		!bytes.Equal(mappings, p.input.Mappings) || policy != managedRemoveMembership || state != "active" {
		return identity.ConflictError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(expiry) || !now.Before(p.input.Authority.ValidUntil) {
		return identity.ForbiddenError{}
	}
	return nil
}

const managedReconcileWithdrawalProjectionSQL = `SELECT generation,user_id,command_id,deleted_at IS NOT NULL,CASE WHEN octet_length(resource)<=131072 THEN resource END FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5 FOR UPDATE`

func (p *managedReconcileWithdrawalPhase) requireProjection(ctx context.Context, w kernel.Work) error {
	x := p.input
	args := append(scopeArgs(p.parent.source.config().Scope), x.ResourceID)
	rows, err := w.Query(ctx, managedReconcileWithdrawalProjectionSQL, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var generation int64
	var user, command string
	var deleted bool
	var wire []byte
	if !rows.Next() || rows.Scan(&generation, &user, &command, &deleted, &wire) != nil || rows.Next() || rows.Err() != nil {
		return identity.ConflictError{}
	}
	if generation != x.Generation || user != string(x.UserID) || command != string(x.ProjectionCommand) || deleted != x.Deleted || sha256.Sum256(wire) != x.ProjectionDigest {
		return identity.ConflictError{}
	}
	state, err := classifyDirectoryUser(DirectoryUserTarget{ResourceID: x.ResourceID, UserID: x.UserID}, true, deleted, user, command, wire)
	if err != nil {
		return err
	}
	if (deleted && state.State != DirectoryMembershipUserDeleted) || (!deleted && state.State != DirectoryMembershipUserInactive) {
		return identity.ForbiddenError{}
	}
	return nil
}
