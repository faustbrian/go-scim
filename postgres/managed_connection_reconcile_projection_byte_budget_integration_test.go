//go:build integration

package scimpostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestManagedReconcileProjectionEnforcesExactRowAndAggregateByteBudget(t *testing.T) {
	f, service, record := newManagedReconcileProjectionFixture(t)
	actor, view := managedReconcileProjectionAdmin(t, f, service)
	scope := record.Scope()
	for _, kind := range []string{"User", "Group"} {
		t.Run(kind, func(t *testing.T) {
			const first = "AAAAAAAAAAAAAAAAAAAABA"
			const second = "AAAAAAAAAAAAAAAAAAAABQ"
			local := []string{"local-byte-budget-one", "local-byte-budget-two"}
			if kind == "Group" {
				local = []string{"", ""}
			}
			seedManagedReconcileProjection(t, f, scope, kind, first, identity.UserID(local[0]), false)
			seedManagedReconcileProjection(t, f, scope, kind, second, identity.UserID(local[1]), false)
			table := "scim.users"
			if kind == "Group" {
				table = "scim.groups"
			}
			var firstBytes, totalBytes, largest int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sum(octet_length(resource))::bigint,max(octet_length(resource)) FROM `+table+` WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)).Scan(&totalBytes, &largest); err != nil {
				t.Fatal(err)
			}
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT octet_length(resource) FROM `+table+` WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), first).Scan(&firstBytes); err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct {
				name          string
				budget, limit int
				wantError     bool
				count         int
				after         string
			}{
				{"single-row-over-budget", firstBytes - 1, 2, true, 0, ""},
				{"aggregate-over-budget", totalBytes - 1, 2, true, 0, ""},
				{"exact-aggregate-budget", totalBytes, 2, false, 2, ""},
				{"bounded-next-page", largest, 1, false, 1, first},
			} {
				t.Run(test.name, func(t *testing.T) {
					limited := *service
					limited.config.Limits.SnapshotBytes = test.budget
					page, err := limited.readManagedReconcileProjectionPage(f.ctx, f.admin, actor, view, record, kind, "", test.limit)
					if test.wantError {
						if err == nil || len(page.resources) != 0 || page.after != "" {
							t.Fatal("byte-budget failure disclosed a successful prefix")
						}
						return
					}
					if err != nil || len(page.resources) != test.count || page.after != test.after {
						t.Fatal("byte-budget boundary changed exact keyset pagination", err)
					}
				})
			}
		})
	}
}
