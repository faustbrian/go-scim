//go:build integration

package scimpostgres

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionSSODeletionFenceDeniesBeforeRetirement(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	base, _ := newManagedConnectionWriteFixture(t, f)
	service, err := base.WithSSOProviderDeletionFence()
	if err != nil || service == base {
		t.Fatal("select the detached provider-deletion-aware management profile", err)
	}
	for _, source := range []migrations.Source{
		organizationpg.DynamicRoleMigrationSource{Version: 55},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 56},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 57},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 58, ValidationVersion: 59},
	} {
		installSource(t, f.ctx, f.pool, source)
	}
	const targetProvider = "selected-provider"
	create := managedConnectionCreateRequest(t, f, targetProvider, "create-selected-provider")
	target, err := service.ConnectionCreate(f.ctx, create)
	if err != nil || target.Bearer.Token() == "" {
		t.Fatal("issue the original managed connection", err)
	}
	other, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "unrelated-provider", "create-unrelated-provider"))
	if err != nil || other.Bearer.Token() == "" {
		t.Fatal("issue a separate provider connection in the same organization", err)
	}
	pendingRotation := prepareManagedRotation(t, f, service, target.Connection)
	loadUserList := func(result ConnectionCreateResult) (scim.Response, error) {
		return service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: result.Bearer})
	}
	if out, err := loadUserList(target); err != nil || out.Status != 200 {
		t.Fatal("original provider connection is not usable before deletion", err)
	}
	cascade := bytes.Repeat([]byte{0x67}, 16)
	if _, err := f.pool.Raw().Exec(f.ctx, "SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)",
		string(f.tenant), string(f.organization), targetProvider, cascade); err != nil {
		t.Fatal("commit the actual SSO deletion projection and organization epoch", err)
	}
	out, authErr := loadUserList(target)
	assertManagedReadDenial(t, out, authErr, 401)
	if out, err := service.ConnectionRotate(f.ctx, pendingRotation); !errors.As(err, new(identity.ForbiddenError)) ||
		out.Bearer.Token() != "" || out.Connection.Version() != 0 {
		t.Fatal("a prepared rotation used the retired provider or disclosed a successor", err)
	}
	rotationPrep := ConnectionRotatePreparationRequest{Authentication: f.admin, ConnectionID: pendingRotation.ConnectionID, ExpectedVersion: pendingRotation.ExpectedVersion}
	if _, err := service.PrepareConnectionRotate(f.ctx, rotationPrep); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("a newly prepared rotation used the retired provider", err)
	}
	if out, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, targetProvider, "after-deletion")); !errors.As(err, new(identity.ForbiddenError)) ||
		out.Bearer.Token() != "" || out.Connection.Version() != 0 {
		t.Fatal("a new connection was created for the deleted provider", err)
	}
	if out, err := loadUserList(other); err != nil || out.Status != 200 {
		t.Fatal("the organization policy advance denied an unrelated provider", err)
	}
	var stillActive bool
	if err := f.pool.Raw().QueryRow(f.ctx, "SELECT state='active' AND version=1 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2",
		string(f.tenant), string(target.Connection.Scope().ProviderConnectionID)).Scan(&stillActive); err != nil || !stillActive {
		t.Fatal("the immediate fence changed connection data rather than enforcing the source tombstone", err)
	}
}
