package scimpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

// Retain only expected native authority and the original deadline, not the
// session credential. Disabling a connection does not require that its
// provisioning actor or attached directory provider still be usable.
type managedDeleteAuthority struct {
	SessionFingerprint [32]byte
	Directory          managedCreateDirectoryAuthority
	Credential         managedCreateCredentialAuthority
	ActorPolicyVersion uint64
	Organization       organization.CredentialAuthorityObservation
	ReadStartedAt      time.Time
	SessionValidUntil  time.Time
	ValidUntil         time.Time
}

func (p *managedDeletePhase) organizationQuery() organization.CredentialAuthorityQuery {
	return organization.CredentialAuthorityQuery{TenantID: p.admin.tenant, OrganizationID: p.view.Organization.ID, ActorID: p.admin.user}
}

func (p *managedDeletePhase) captureAuthority(ctx context.Context) (managedDeleteAuthority, error) {
	started := time.Now().UTC()
	binding := p.binding(managedDeleteInput{Scope: p.currentScope()})
	directory, credential, policy, fingerprint, err := managedWriteSessionAuthority(p.writer.config.Provisioning, p.admin, binding, started)
	if err != nil {
		return managedDeleteAuthority{}, err
	}
	observedDirectory, err := p.writer.directory.GetDirectoryAuthority(ctx, directory.Query)
	if err != nil {
		return managedDeleteAuthority{}, managedCreateAuthorityError(ctx, err)
	}
	if !observedDirectory.Enabled || observedDirectory.Query != directory.Query || observedDirectory.GlobalVersion != directory.GlobalVersion || observedDirectory.TenantVersion != directory.TenantVersion {
		return managedDeleteAuthority{}, identity.ForbiddenError{}
	}
	query := p.organizationQuery()
	org, err := p.service.organizations.ObserveCredentialAuthority(ctx, query)
	if err != nil {
		return managedDeleteAuthority{}, managedCreateAuthorityError(ctx, err)
	}
	sessionUntil := p.admin.session.ValidUntil()
	until := earliestManagedDeleteTime(started.Add(20*time.Second), sessionUntil, org.ValidUntil)
	now := time.Now().UTC()
	if org.Version != p.view.Organization.Version || org.Actor != p.view.Actor || org.Validate(query, now) != nil || !now.Before(until) {
		return managedDeleteAuthority{}, identity.ForbiddenError{}
	}
	return managedDeleteAuthority{SessionFingerprint: fingerprint,
		Directory:          managedCreateDirectoryAuthority{directory.Query.GlobalAuthorityID, directory.Query.TenantID, directory.GlobalVersion, directory.TenantVersion},
		Credential:         managedCreateCredentialAuthority{credential.Credential, credential.UserAuthorityVersion, credential.IdentifierAuthorityVersion, credential.CredentialAuthorityVersion},
		ActorPolicyVersion: policy.Version, Organization: org, ReadStartedAt: started, SessionValidUntil: sessionUntil, ValidUntil: until}, nil
}

func (p *managedDeletePhase) requireAuthority(ctx context.Context, w kernel.Work) error {
	binding, _, _, err := w.FeatureScope(p)
	if err != nil || binding != p.binding(p.input) {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	x := p.input.Authority
	if x.ReadStartedAt.IsZero() || now.Before(x.ReadStartedAt) || now.Before(p.input.At) || !now.Before(x.ValidUntil) ||
		x.ValidUntil.After(earliestManagedDeleteTime(x.ReadStartedAt.Add(20*time.Second), x.SessionValidUntil, x.Organization.ValidUntil)) {
		return identity.ForbiddenError{}
	}
	directory, credential, policy, fingerprint, err := managedWriteSessionAuthority(p.writer.config.Provisioning, p.admin, binding, now)
	if err != nil {
		return err
	}
	currentDirectory := managedCreateDirectoryAuthority{directory.Query.GlobalAuthorityID, directory.Query.TenantID, directory.GlobalVersion, directory.TenantVersion}
	currentCredential := managedCreateCredentialAuthority{credential.Credential, credential.UserAuthorityVersion, credential.IdentifierAuthorityVersion, credential.CredentialAuthorityVersion}
	if fingerprint != x.SessionFingerprint || currentDirectory != x.Directory || currentCredential != x.Credential || policy.Version != x.ActorPolicyVersion ||
		x.Organization.Version != p.view.Organization.Version || x.Organization.Actor != p.view.Actor || x.Organization.Validate(p.organizationQuery(), now) != nil {
		return identity.ForbiddenError{}
	}
	// Lock identity, policy, session and organization in the order used by
	// the other managed writes. The connection lock is acquired afterwards.
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if p.cookie != nil {
		// RequireCSRF also fences the session row and family in this Work; it
		// replaces, rather than repeats, the bearer path's storage check.
		err = sessionpg.RequireCSRF(ctx, w, p.writer.config.SessionStorage, p.admin.session.Session, p.cookie.token, p.cookie.key)
	} else {
		err = sessionpg.RequireSession(ctx, w, p.writer.config.SessionStorage, p.admin.session.Session)
	}
	if err != nil {
		return err
	}
	return p.service.organizations.RequireCredentialAuthority(ctx, w, p, x.Organization)
}

func earliestManagedDeleteTime(first, second, third time.Time) time.Time {
	if second.Before(first) {
		first = second
	}
	if third.Before(first) {
		first = third
	}
	return first
}
