//go:build integration

package scimpostgres

import (
	"encoding/base64"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestSSOProviderConnectionSettlementObservesOnlyFencedOriginalSource(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	selected, _ := newManagedConnectionWriteFixture(t, f)
	installSSOProviderConnectionAdmissionFenceFixture(t, f.nativeFixture)
	installSource(t, f.ctx, f.pool, SSOProviderConnectionSettlementMigrationSource{Version: 61})
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := SSOProviderConnectionSettlementScope{
		Inventory: SSOProviderConnectionInventoryScope{TenantID: f.tenant, OrganizationID: f.organization, ProviderID: "settlement-observation"},
		CascadeID: cascade, Generation: 1, Limit: 1,
	}
	connection, err := selected.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, scope.Inventory.ProviderID, "settlement-observation"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := selected.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "settlement-foreign", "settlement-foreign")); err != nil {
		t.Fatal(err)
	}
	if out, err := selected.ObserveSSOProviderConnectionSettlement(f.ctx, scope); !errors.As(err, new(identity.ForbiddenError)) || len(out.Targets) != 0 {
		t.Fatal("a live provider disclosed settlement targets", err)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`,
		string(f.tenant), string(f.organization), string(scope.Inventory.ProviderID), decoded); err != nil {
		t.Fatal("admit the original native provider tombstone", err)
	}
	foreign := scope
	foreign.CascadeID, err = identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := selected.ObserveSSOProviderConnectionSettlement(f.ctx, foreign); !errors.As(err, new(identity.ForbiddenError)) || len(out.Targets) != 0 {
		t.Fatal("a different cascade disclosed original settlement targets", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.connections DISABLE TRIGGER scim_provider_connection_admission_fence`); err != nil {
		t.Fatal(err)
	}
	if out, err := selected.ObserveSSOProviderConnectionSettlement(f.ctx, scope); !errors.As(err, new(identity.UnavailableError)) || len(out.Targets) != 0 {
		t.Fatal("an unfenced store disclosed apparently stable progress", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.connections ENABLE TRIGGER scim_provider_connection_admission_fence`); err != nil {
		t.Fatal(err)
	}
	observed, err := selected.ObserveSSOProviderConnectionSettlement(f.ctx, scope)
	if err != nil || observed.Progress != (SSOProviderConnectionSettlementProgress{}) || len(observed.Targets) != 1 ||
		observed.Targets[0] != (SSOProviderConnectionInventoryTarget{
			ConnectionID: string(connection.Connection.Scope().ProviderConnectionID), Version: 1, Active: true, Managed: true,
		}) {
		t.Fatal("the exact stabilized initial page did not contain its unresolved connection", err)
	}
	stale := scope
	stale.ExpectedRevision = 1
	if out, err := selected.ObserveSSOProviderConnectionSettlement(f.ctx, stale); !errors.As(err, new(identity.ConflictError)) ||
		out.Progress != observed.Progress || len(out.Targets) != 0 {
		t.Fatal("a stale caller could operate from a fabricated revision", err)
	}
}
