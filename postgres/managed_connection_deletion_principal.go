package scimpostgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// connectionDeletionPrincipal is the actor a connection deletion step runs
// as. It names the command's subject, captures the authority a step retains
// in its sealed input and fences that authority again in the step's Work.
type connectionDeletionPrincipal interface {
	// tenant is the principal's tenant; a step refuses another tenant's
	// connection.
	tenant() identity.TenantID
	// subject is the command's user, actor and actor kind.
	subject() (identity.UserID, identity.ActorID, authorization.SubjectKind)
	// fresh refuses a principal whose authentication is too old at now.
	fresh(now time.Time) error
	// authorizationVersion is the principal's current authorization binding
	// version, cited by the per-material disposition policies.
	authorizationVersion() (uint64, error)
	// captureAuthority observes the authority a step retains.
	captureAuthority(ctx context.Context, binding identity.CommandBinding) (managedDeleteAuthority, error)
	// retained refuses retained authority captured by another principal.
	retained(x managedDeleteAuthority) error
	// requireAuthority fences the retained authority in the step's Work.
	requireAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, expected identity.CommandBinding, at time.Time, x managedDeleteAuthority, cookie *managedCookieAuthority) error
	// recheck confirms after the commit that the caller still holds the
	// authority it started with.
	recheck(ctx context.Context, auth organization.Authentication) error
	// organizationDeletion reports an organization deletion service actor,
	// whose steps run as its record operations against the connection.
	organizationDeletion() bool
}

var _ connectionDeletionPrincipal = managedDeletionActor{}

func (a managedDeletionActor) tenant() identity.TenantID { return a.admin.tenant }

func (managedDeletionActor) organizationDeletion() bool { return false }

func (a managedDeletionActor) subject() (identity.UserID, identity.ActorID, authorization.SubjectKind) {
	return a.admin.user, identity.ActorID(a.admin.user), authorization.SubjectUser
}

func (a managedDeletionActor) fresh(now time.Time) error {
	return requireManagedTokenRevokeFreshness(a.admin, now)
}

func (a managedDeletionActor) authorizationVersion() (uint64, error) {
	versions, err := a.admin.spec.Authority.Bindings()
	if err != nil || versions.Authorization.Version == 0 {
		return 0, identity.ForbiddenError{}
	}
	return versions.Authorization.Version, nil
}

func (a managedDeletionActor) retained(x managedDeleteAuthority) error {
	fingerprint, err := managedCreateSessionFingerprint(a.admin.session.Session)
	if err != nil || fingerprint != x.SessionFingerprint {
		return identity.ForbiddenError{}
	}
	return nil
}

func (a managedDeletionActor) recheck(ctx context.Context, auth organization.Authentication) error {
	if err := a.service.recheckManagedAdmin(ctx, auth, a.admin, a.view, managedDeletePermission); err != nil {
		return err
	}
	return requireManagedTokenRevokeFreshness(a.admin, time.Now().UTC())
}

// deletionCaller is who calls a connection deletion step: it builds the
// step's worker for its principal and confirms that principal again before
// disclosing the result.
type deletionCaller interface {
	worker(ctx context.Context, s *ManagedConnectionService, scope ConnectionDeletionBulkProgressScope) (*managedBulkProgressWorker, error)
	recheck(ctx context.Context, p *managedBulkProgressWorker) error
}

// adminDeletionCaller is a native managed administrator calling a step with
// a fresh session bearer.
type adminDeletionCaller struct{ auth organization.Authentication }

func (c adminDeletionCaller) worker(ctx context.Context, s *ManagedConnectionService, scope ConnectionDeletionBulkProgressScope) (*managedBulkProgressWorker, error) {
	return s.newManagedBulkCleanupWorker(ctx, c.auth, scope)
}

func (c adminDeletionCaller) recheck(ctx context.Context, p *managedBulkProgressWorker) error {
	return p.recheckDisclosure(ctx, c.auth)
}
