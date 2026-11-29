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

func TestSSOProviderConnectionInventoryFindsUnretiredExactConnections(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	base, _ := newManagedConnectionWriteFixture(t, f)
	selected, err := base.WithSSOProviderDeletionFence()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []migrations.Source{
		organizationpg.DynamicRoleMigrationSource{Version: 55},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 56},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 57},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 58, ValidationVersion: 59},
	} {
		installSource(t, f.ctx, f.pool, source)
	}
	scope := SSOProviderConnectionInventoryScope{TenantID: f.tenant, OrganizationID: f.organization, ProviderID: "inventory-provider"}
	target, err := selected.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, scope.ProviderID, "inventory-managed"))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := selected.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "inventory-other", "inventory-other"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, "", 1); out != nil || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("live provider disclosed a retirement inventory", err)
	}
	cmd, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,'!configured-connection',credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,$3,effect_digest
 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(target.Connection.Scope().ProviderConnectionID), string(cmd)); err != nil {
		t.Fatal("insert the exact provider's configured legacy connection", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`,
		string(f.tenant), string(f.organization), string(scope.ProviderID), bytes.Repeat([]byte{0x64}, 16)); err != nil {
		t.Fatal("commit the original provider tombstone", err)
	}
	if out, err := base.ListSSOProviderConnectionInventory(f.ctx, scope, "", 1); out != nil || err == nil {
		t.Fatal("an unselected service opened provider inventory", err)
	}
	other := scope
	other.ProviderID = foreign.Connection.Scope().ProviderID
	if out, err := selected.ListSSOProviderConnectionInventory(f.ctx, other, "", 1); out != nil || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("foreign live provider was listed", err)
	}
	one, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, "", 1)
	if err != nil || len(one) != 1 || one[0] != (SSOProviderConnectionInventoryTarget{ConnectionID: "!configured-connection", Version: 1, Active: true}) {
		t.Fatalf("unsupported active configured connection must remain visible: %+v, %v", one, err)
	}
	managed := SSOProviderConnectionInventoryTarget{ConnectionID: string(target.Connection.Scope().ProviderConnectionID), Version: 1, Active: true, Managed: true}
	next, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, one[0].ConnectionID, 1)
	if err != nil || len(next) != 1 || next[0] != managed {
		t.Fatalf("exact active managed target must follow configured target: %+v, %v", next, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		string(f.tenant), string(f.organization), string(scope.ProviderID)); err != nil {
		t.Fatal(err)
	}
	retained, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, "", 64)
	if err != nil || len(retained) != 2 || retained[0].ConnectionID != one[0].ConnectionID ||
		retained[1].ConnectionID != next[0].ConnectionID || retained[0].Active || retained[1].Active {
		t.Fatal("retired rows lost their stable addresses or were reported active", err)
	}
	if out, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, next[0].ConnectionID, 64); err != nil || len(out) != 0 {
		t.Fatal("scope's ordered traversal did not reach the end", err)
	}
	if out, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, "", 65); out != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("oversized inventory was not rejected", err)
	}
	configured := f.config.Scope
	legacy := SSOProviderConnectionInventoryScope{TenantID: configured.TenantID, OrganizationID: configured.OrganizationID, ProviderID: scim.ProviderID(configured.ProviderID)}
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`,
		string(legacy.TenantID), string(legacy.OrganizationID), string(legacy.ProviderID), bytes.Repeat([]byte{0x65}, 16)); err != nil {
		t.Fatal("commit a deletion of an existing configured provider scope", err)
	}
	if out, err := selected.ListSSOProviderConnectionInventory(f.ctx, legacy, "", 1); err != nil || len(out) != 1 ||
		out[0].ConnectionID != configured.ConnectionID || !out[0].Active || out[0].Managed {
		t.Fatal("preserve configured non-managed provider identities in inventory", err)
	}
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	deleted, err := selected.ConnectionDelete(f.ctx, ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: target.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1,
	}})
	if err != nil || !deleted.Deletion.LocalAuthorityDenied {
		t.Fatal("admit actual SCIM deletion for the retired managed connection", err)
	}
	pending, err := selected.ListSSOProviderConnectionInventory(f.ctx, scope, "", 64)
	if err != nil || len(pending) != 2 || pending[0] != retained[0] ||
		pending[1] != (SSOProviderConnectionInventoryTarget{ConnectionID: managed.ConnectionID, Version: 2, Active: true, Managed: true}) {
		t.Fatal("SCIM deletion-pending target must retain its exact unresolved inventory position", err)
	}
	prefix, err := settledSSOProviderConnectionPrefix(SSOProviderConnectionSettlementProgress{}, pending, 64, cmd)
	if err != nil || prefix.SettledCount != 1 || prefix.After != pending[0].ConnectionID || prefix.Exhausted {
		t.Fatal("provider settlement must keep the proved prefix without settling pending SCIM cleanup", err)
	}
}
