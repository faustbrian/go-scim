package scimpostgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// OrganizationDeletionConnectionDeleteAction is the action the organization
// deletion service actor is authorized for, on resource organization, to
// drive a deleted organization's SCIM connection deletion.
const OrganizationDeletionConnectionDeleteAction authorization.Action = "identity.scim.connection-delete.organization-deletion"

// ErrOrganizationDeletionHeld reports that the deleted organization's legal
// hold is placed or not yet decided, so a step that erases data did not run.
// The organization deletion stays pending; nothing changed.
var ErrOrganizationDeletionHeld = errors.New("scim: organization deletion is held")

// organizationDeletionPrincipal is the deployment's organization deletion
// service actor running a connection deletion step for one pending
// organization deletion. It holds no session: its authority is the actor's
// authorization and the organization owner's pending deletion fence.
type organizationDeletionPrincipal struct {
	service *ManagedConnectionService
	actor   identity.ActorID
	policy  authorization.Service
	query   organizationpg.DeletionPendingQuery
	// erases reports whether the worker's step erases connection data and so
	// needs an unheld organization; it reads the step the worker runs.
	erases func() bool
}

var _ connectionDeletionPrincipal = (*organizationDeletionPrincipal)(nil)

func (*organizationDeletionPrincipal) organizationDeletion() bool { return true }

func (a *organizationDeletionPrincipal) tenant() identity.TenantID { return a.query.TenantID }

func (a *organizationDeletionPrincipal) subject() (identity.UserID, identity.ActorID, authorization.SubjectKind) {
	return "", a.actor, authorization.SubjectServiceAccount
}

// fresh has nothing to check: a service actor has no authentication age.
func (*organizationDeletionPrincipal) fresh(time.Time) error { return nil }

// authorizationVersion is the deployment policy version the service actor is
// authorized under; the per-material disposition policies cite it.
func (a *organizationDeletionPrincipal) authorizationVersion() (uint64, error) {
	if a.service == nil || a.service.config.PolicyVersion == 0 {
		return 0, identity.ForbiddenError{}
	}
	return a.service.config.PolicyVersion, nil
}

func (a *organizationDeletionPrincipal) authorize(ctx context.Context, now time.Time) error {
	revision := authorization.Revision(a.service.config.PolicyVersion)
	decision, err := a.policy.Decide(ctx, authorization.DecisionContext{PolicyRevision: revision, Request: authorization.Request{
		Subject:  authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(a.actor)},
		Tenant:   authorization.TenantID(a.query.TenantID),
		Action:   OrganizationDeletionConnectionDeleteAction,
		Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(a.query.OrganizationID)},
		Attributes: authorization.Attributes{
			"organization.deletion.cascade-id": authorization.StringValue(string(a.query.CascadeID)),
			"organization.deletion.generation": authorization.StringValue(strconv.FormatUint(a.query.Generation, 10)),
		},
		Environment: authorization.Environment{Time: now},
	}})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != revision {
		return identity.ForbiddenError{}
	}
	return nil
}

func (a *organizationDeletionPrincipal) captureAuthority(ctx context.Context, _ identity.CommandBinding) (managedDeleteAuthority, error) {
	started := time.Now().UTC()
	if err := a.authorize(ctx, started); err != nil {
		return managedDeleteAuthority{}, err
	}
	observed, err := a.service.organizations.ObserveDeletionPending(ctx, a.query)
	if err != nil {
		return managedDeleteAuthority{}, organizationDeletionFenceError(ctx, err)
	}
	if a.erases() && !observed.Unheld {
		return managedDeleteAuthority{}, ErrOrganizationDeletionHeld
	}
	return managedDeleteAuthority{OrganizationDeletion: &observed, ReadStartedAt: started, ValidUntil: started.Add(20 * time.Second)}, nil
}

func (a *organizationDeletionPrincipal) retained(x managedDeleteAuthority) error {
	if x.OrganizationDeletion == nil || x.OrganizationDeletion.Query != a.query || x.SessionFingerprint != ([32]byte{}) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (a *organizationDeletionPrincipal) requireAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	expected identity.CommandBinding, at time.Time, x managedDeleteAuthority, _ *managedCookieAuthority) error {
	binding, _, _, err := w.FeatureScope(owner)
	if err != nil || binding != expected || a.retained(x) != nil {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if x.ReadStartedAt.IsZero() || now.Before(x.ReadStartedAt) || now.Before(at) || !now.Before(x.ValidUntil) || x.ValidUntil.After(x.ReadStartedAt.Add(20*time.Second)) {
		return identity.ForbiddenError{}
	}
	if err := a.authorize(ctx, now); err != nil {
		return err
	}
	current, err := a.service.organizations.RequireDeletionPending(ctx, w, owner, a.query)
	if err != nil {
		return organizationDeletionFenceError(ctx, err)
	}
	if current.CredentialVersion != x.OrganizationDeletion.CredentialVersion {
		return identity.ForbiddenError{}
	}
	if a.erases() && !current.Unheld {
		return ErrOrganizationDeletionHeld
	}
	return nil
}

func (a *organizationDeletionPrincipal) recheck(ctx context.Context, _ organization.Authentication) error {
	if _, err := a.service.organizations.ObserveDeletionPending(ctx, a.query); err != nil {
		return organizationDeletionFenceError(ctx, err)
	}
	return nil
}

func organizationDeletionFenceError(ctx context.Context, err error) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	switch {
	case errors.Is(err, organization.ErrForbidden):
		return identity.ForbiddenError{}
	case errors.Is(err, organization.ErrInvalidInput):
		return identity.InvalidInputError{Field: "scim_organization_deletion"}
	}
	return identity.UnavailableError{}
}
