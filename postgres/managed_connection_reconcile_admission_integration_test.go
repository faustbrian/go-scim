//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedReconcileAdminUsesCurrentFreshNativeOwnerAndExactPermission(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "reconcile-admission", "reconcile-admission-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := managedReconcileAdmissionRequest(t)
	request.auth, request.selector.ConnectionID = f.admin, created.Connection.Scope().ProviderConnectionID
	for _, mode := range []scim.ConnectionReconcileMode{scim.ConnectionReconcileDryRun, scim.ConnectionReconcileApply} {
		request.selector.Mode = mode
		admin, view, err := service.managedReconcileAdmin(f.ctx, request)
		if err != nil || admin.tenant != f.tenant || admin.user != f.actor || view.Organization.ID != f.organization {
			t.Fatal("current native administrator did not retain exact tenant/organization ownership", err)
		}
	}
	policy := service.config.Authorization
	selected := *service
	selected.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-reconcile" {
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	if admin, _, err := selected.managedReconcileAdmin(f.ctx, request); !isManagedReadForbidden(err) || admin.user != "" {
		t.Fatal("other SCIM permissions substituted for org:scim-reconcile", err)
	}
	for _, change := range []func(*managedReconcileRequest){
		func(r *managedReconcileRequest) { r.auth.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" },
		func(r *managedReconcileRequest) { r.selector.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAQ" },
	} {
		changed := request
		change(&changed)
		if admin, _, err := service.managedReconcileAdmin(f.ctx, changed); !isManagedReadForbidden(err) || admin.user != "" {
			t.Fatal("foreign or missing connection disclosed native administrator custody", err)
		}
	}
	ageManagedTokenRevokeSession(t, f, service, 16*time.Minute)
	if admin, _, err := service.managedReconcileAdmin(f.ctx, request); !isManagedReadForbidden(err) || admin.user != "" {
		t.Fatal("stale native session retained reconciliation authority", err)
	}
}

func TestManagedReconcileAdminRechecksAuthorityBeforeReturningPrivateCustody(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "reconcile-recheck", "reconcile-recheck-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := managedReconcileAdmissionRequest(t)
	request.auth, request.selector.ConnectionID = f.admin, created.Connection.Scope().ProviderConnectionID
	policy := service.config.Authorization
	demote := true
	service.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		decision, err := policy.Decide(ctx, d)
		if demote && d.Request.Action == "org:scim-reconcile" {
			demote = false
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
				t.Fatal(err)
			}
		}
		return decision, err
	})
	if admin, _, err := service.managedReconcileAdmin(f.ctx, request); !isManagedReadForbidden(err) || admin.user != "" {
		t.Fatal("demotion during initial policy admission returned private authority", err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if admin, _, err := service.managedReconcileAdmin(ctx, request); !errors.Is(err, context.Canceled) || admin.user != "" {
		t.Fatal("canceled authentication returned native authority", err)
	}
	request.key = identity.IdempotencyKey{}
	if admin, _, err := service.managedReconcileAdmin(f.ctx, request); err == nil || admin.user != "" {
		t.Fatal("zero retry key reached native authority", err)
	}
}
