package scimpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"

	scim "github.com/faustbrian/go-scim"
)

func TestObserveSSOProviderDeletionManagedMembershipTargetRejectsMissingService(t *testing.T) {
	scope := SSOProviderDeletionManagedMembershipTargetScope{
		Scope: scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg",
			ProviderID: "provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAABA"},
		CascadeID: identity.CascadeID("AAAAAAAAAAAAAAAAAAAAAw"), ResourceID: "retained-resource", UserID: "retained-user",
	}
	var service *ManagedConnectionService
	target, err := service.ObserveSSOProviderDeletionManagedMembershipTarget(context.Background(), scope)
	if !errors.Is(err, ErrInvalidConfiguration) || target != (SSOProviderDeletionManagedMembershipTarget{}) {
		t.Fatal("missing service must return no retained native versions", err)
	}
}

func TestSSOProviderDeletionManagedMembershipTargetScopeRejectsInvalidExactBindings(t *testing.T) {
	scope := SSOProviderDeletionManagedMembershipTargetScope{
		Scope: scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg",
			ProviderID: "provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAABA"},
		CascadeID: identity.CascadeID("AAAAAAAAAAAAAAAAAAAAAw"), ResourceID: "retained-resource", UserID: "retained-user",
	}
	if !scope.valid() {
		t.Fatal("the exact native binding must be accepted for preparation")
	}
	for _, field := range []string{"tenant", "organization", "provider", "connection", "cascade", "resource", "user"} {
		t.Run(field, func(t *testing.T) {
			invalid := scope
			switch field {
			case "tenant":
				invalid.Scope.TenantID = "not-canonical"
			case "organization":
				invalid.Scope.OrganizationID = "not-canonical"
			case "provider":
				invalid.Scope.ProviderID = ""
			case "connection":
				invalid.Scope.ProviderConnectionID = "not-canonical"
			case "cascade":
				invalid.CascadeID = "not-canonical"
			case "resource":
				invalid.ResourceID = ""
			case "user":
				invalid.UserID = ""
			}
			if invalid.valid() {
				t.Fatal("incomplete or malformed binding must not read retained native generations")
			}
		})
	}
}
