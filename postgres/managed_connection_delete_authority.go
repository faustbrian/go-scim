package scimpostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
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
	// OrganizationDeletion is the organization owner's pending deletion an
	// organization deletion service actor runs under; nil for an
	// administrator, whose retained authority it leaves unchanged.
	OrganizationDeletion *organizationpg.DeletionPendingObservation `json:",omitempty"`
}

type managedDeletionActor struct {
	service *ManagedConnectionService
	writer  *managedConnectionWriter
	admin   managedAdmin
	view    organization.View
}

func (a managedDeletionActor) organizationQuery() organization.CredentialAuthorityQuery {
	return organization.CredentialAuthorityQuery{TenantID: a.admin.tenant, OrganizationID: a.view.Organization.ID, ActorID: a.admin.user}
}

func (p *managedDeletePhase) captureAuthority(ctx context.Context) (managedDeleteAuthority, error) {
	a := managedDeletionActor{service: p.service, writer: p.writer, admin: p.admin, view: p.view}
	return a.captureAuthority(ctx, p.binding(managedDeleteInput{Scope: p.currentScope()}))
}

func (a managedDeletionActor) captureAuthority(ctx context.Context, binding identity.CommandBinding) (managedDeleteAuthority, error) {
	started := time.Now().UTC()
	directory, credential, policy, fingerprint, err := managedWriteSessionAuthority(a.writer.config.Provisioning, a.admin, binding, started)
	if err != nil {
		return managedDeleteAuthority{}, err
	}
	observedDirectory, err := a.writer.directory.GetDirectoryAuthority(ctx, directory.Query)
	if err != nil {
		return managedDeleteAuthority{}, managedCreateAuthorityError(ctx, err)
	}
	if !observedDirectory.Enabled || observedDirectory.Query != directory.Query || observedDirectory.GlobalVersion != directory.GlobalVersion || observedDirectory.TenantVersion != directory.TenantVersion {
		return managedDeleteAuthority{}, identity.ForbiddenError{}
	}
	query := a.organizationQuery()
	org, err := a.service.organizations.ObserveCredentialAuthority(ctx, query)
	if err != nil {
		return managedDeleteAuthority{}, managedCreateAuthorityError(ctx, err)
	}
	sessionUntil := a.admin.session.ValidUntil()
	until := earliestManagedDeleteTime(started.Add(20*time.Second), sessionUntil, org.ValidUntil)
	now := time.Now().UTC()
	if org.Version != a.view.Organization.Version || org.Actor != a.view.Actor || org.Validate(query, now) != nil || !now.Before(until) {
		return managedDeleteAuthority{}, identity.ForbiddenError{}
	}
	return managedDeleteAuthority{SessionFingerprint: fingerprint,
		Directory:          managedCreateDirectoryAuthority{directory.Query.GlobalAuthorityID, directory.Query.TenantID, directory.GlobalVersion, directory.TenantVersion},
		Credential:         managedCreateCredentialAuthority{credential.Credential, credential.UserAuthorityVersion, credential.IdentifierAuthorityVersion, credential.CredentialAuthorityVersion},
		ActorPolicyVersion: policy.Version, Organization: org, ReadStartedAt: started, SessionValidUntil: sessionUntil, ValidUntil: until}, nil
}

func (p *managedDeletePhase) requireAuthority(ctx context.Context, w kernel.Work) error {
	a := managedDeletionActor{service: p.service, writer: p.writer, admin: p.admin, view: p.view}
	return a.requireAuthority(ctx, w, p, p.binding(p.input), p.input.At, p.input.Authority, p.cookie)
}

func (a managedDeletionActor) requireAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	expected identity.CommandBinding, at time.Time, x managedDeleteAuthority, cookie *managedCookieAuthority) error {
	binding, _, _, err := w.FeatureScope(owner)
	if err != nil || binding != expected {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if x.ReadStartedAt.IsZero() || now.Before(x.ReadStartedAt) || now.Before(at) || !now.Before(x.ValidUntil) ||
		x.ValidUntil.After(earliestManagedDeleteTime(x.ReadStartedAt.Add(20*time.Second), x.SessionValidUntil, x.Organization.ValidUntil)) {
		return identity.ForbiddenError{}
	}
	directory, credential, policy, fingerprint, err := managedWriteSessionAuthority(a.writer.config.Provisioning, a.admin, binding, now)
	if err != nil {
		return err
	}
	currentDirectory := managedCreateDirectoryAuthority{directory.Query.GlobalAuthorityID, directory.Query.TenantID, directory.GlobalVersion, directory.TenantVersion}
	currentCredential := managedCreateCredentialAuthority{credential.Credential, credential.UserAuthorityVersion, credential.IdentifierAuthorityVersion, credential.CredentialAuthorityVersion}
	if fingerprint != x.SessionFingerprint || currentDirectory != x.Directory || currentCredential != x.Credential || policy.Version != x.ActorPolicyVersion ||
		x.Organization.Version != a.view.Organization.Version || x.Organization.Actor != a.view.Actor || x.Organization.Validate(a.organizationQuery(), now) != nil {
		return identity.ForbiddenError{}
	}
	// Lock identity, policy, session and organization in the order used by
	// the other managed writes. The connection lock is acquired afterwards.
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, owner, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, owner, policy); err != nil {
		return err
	}
	if cookie != nil {
		// RequireCSRF also fences the session row and family in this Work; it
		// replaces, rather than repeats, the bearer path's storage check.
		err = sessionpg.RequireCSRF(ctx, w, a.writer.config.SessionStorage, a.admin.session.Session, cookie.token, cookie.key)
	} else {
		err = sessionpg.RequireSession(ctx, w, a.writer.config.SessionStorage, a.admin.session.Session)
	}
	if err != nil {
		return err
	}
	return a.service.organizations.RequireCredentialAuthority(ctx, w, owner, x.Organization)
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
