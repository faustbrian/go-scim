package scimpostgres

import (
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestSSOProviderDeletionManagedMembershipRemovalPolicyBindsRetainedSource(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := SSOProviderDeletionManagedMembershipRemovalScope{
		Scope: scim.ConnectionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg",
			ProviderID: "provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAABA"},
		CascadeID: cascade, CascadeGeneration: 1, ResourceID: "existing-resource", UserID: "directory-user",
		ConnectionVersion: 2, ResourceVersion: 3, MemberVersion: 4, ContributionVersion: 5,
	}
	fields, err := scope.Fields()
	if err != nil || scope.RecordID() == "" || scope.Transition().BeforeVersion != 5 || scope.Transition().AfterVersion != 6 {
		t.Fatal("the original source facts must bind a contribution transition", err)
	}
	newVersion := scope
	newVersion.ConnectionVersion++
	newVersion.ResourceVersion++
	newVersion.ContributionVersion++
	next, err := newVersion.Fields()
	if err != nil || reflect.DeepEqual(fields, next) || newVersion.RecordID() != scope.RecordID() {
		t.Fatal("source revisions belong in the intent without changing its incarnation stream", err)
	}
	newIncarnation := scope
	newIncarnation.MemberVersion++
	if newIncarnation.RecordID() == scope.RecordID() {
		t.Fatal("distinct member incarnations would share a lifecycle stream")
	}
	foreign := scope
	foreign.UserID = "different-user"
	if foreign.RecordID() == scope.RecordID() {
		t.Fatal("distinct bound subjects would share a lifecycle stream")
	}
	invalid := scope
	invalid.ResourceVersion = 0
	if got, err := invalid.Fields(); err == nil || got != nil || invalid.RecordID() != "" || invalid.Transition() != (kernel.LifecyclePlan{}) {
		t.Fatal("an unversioned resource must not supply native command custody", err)
	}
}
