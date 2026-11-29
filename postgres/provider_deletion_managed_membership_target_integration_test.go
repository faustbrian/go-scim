//go:build integration

package scimpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestObserveSSOProviderDeletionManagedMembershipTargetNativeRetainedGenerations(t *testing.T) {
	f, removal := managedMembershipRemovalPolicyFixture(t, true)
	scope := SSOProviderDeletionManagedMembershipTargetScope{
		Scope: removal.scope.Scope, CascadeID: removal.scope.CascadeID,
		ResourceID: removal.scope.ResourceID, UserID: removal.scope.UserID,
	}
	want := SSOProviderDeletionManagedMembershipTarget{
		ConnectionVersion: removal.scope.ConnectionVersion, ResourceVersion: removal.scope.ResourceVersion,
	}
	before := managedMembershipRemovalPolicyRetainedState(t, f)
	observed, err := removal.service.ObserveSSOProviderDeletionManagedMembershipTarget(f.ctx, scope)
	if err != nil || observed != want || managedMembershipRemovalPolicyRetainedState(t, f) != before {
		t.Fatal("exact retained native generations must be observed without effects", err)
	}

	for _, field := range []string{"tenant", "organization", "provider", "connection", "resource", "user", "cascade"} {
		t.Run("foreign "+field, func(t *testing.T) {
			foreign := scope
			switch field {
			case "tenant":
				foreign.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAABw"
			case "organization":
				foreign.Scope.OrganizationID = "AAAAAAAAAAAAAAAAAAAABw"
			case "provider":
				foreign.Scope.ProviderID = "foreign-provider"
			case "connection":
				foreign.Scope.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAABw"
			case "resource":
				foreign.ResourceID = "missing-native-resource"
			case "user":
				foreign.UserID = f.actor
			case "cascade":
				var err error
				foreign.CascadeID, err = identity.NewCascadeID()
				if err != nil {
					t.Fatal(err)
				}
			}
			observed, err := removal.service.ObserveSSOProviderDeletionManagedMembershipTarget(f.ctx, foreign)
			if !errors.As(err, new(identity.ForbiddenError)) || observed != (SSOProviderDeletionManagedMembershipTarget{}) || managedMembershipRemovalPolicyRetainedState(t, f) != before {
				t.Fatal("a foreign or missing native binding must not yield generations or mutate history", err)
			}
		})
	}

	args := []any{string(scope.Scope.TenantID), string(scope.Scope.OrganizationID), string(scope.Scope.ProviderID), string(scope.Scope.ProviderConnectionID), scope.ResourceID}
	execFixture := func(query string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, query, args...); err != nil {
			t.Fatal("prepare retained native target fixture", err)
		}
	}
	execFixture(`UPDATE scim.connections SET state='active'
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, args[:4]...)
	before = managedMembershipRemovalPolicyRetainedState(t, f)
	observed, err = removal.service.ObserveSSOProviderDeletionManagedMembershipTarget(f.ctx, scope)
	if !errors.As(err, new(identity.ForbiddenError)) || observed != (SSOProviderDeletionManagedMembershipTarget{}) || managedMembershipRemovalPolicyRetainedState(t, f) != before {
		t.Fatal("active native connection must not supply a deletion target", err)
	}
	execFixture(`UPDATE scim.connections SET state='revoked',version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, args[:4]...)
	execFixture(`UPDATE scim.users SET deleted_at=CURRENT_TIMESTAMP,resource=convert_to('null','UTF8'),generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, args...)
	want.ConnectionVersion++
	want.ResourceVersion++
	before = managedMembershipRemovalPolicyRetainedState(t, f)
	observed, err = removal.service.ObserveSSOProviderDeletionManagedMembershipTarget(f.ctx, scope)
	if err != nil || observed != want || managedMembershipRemovalPolicyRetainedState(t, f) != before {
		t.Fatal("exact tombstoned User must retain its current native generations without reading its erased payload", err)
	}

	for _, generation := range []int64{0, -1} {
		execFixture(`UPDATE scim.users SET generation=$6
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(args, generation)...)
		before = managedMembershipRemovalPolicyRetainedState(t, f)
		observed, err = removal.service.ObserveSSOProviderDeletionManagedMembershipTarget(f.ctx, scope)
		if !errors.As(err, new(identity.UnavailableError)) || observed != (SSOProviderDeletionManagedMembershipTarget{}) || managedMembershipRemovalPolicyRetainedState(t, f) != before {
			t.Fatal("non-positive retained User generation must fail closed without returning a partial target", err)
		}
	}
	execFixture(`UPDATE scim.users SET generation=$6
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(args, int64(want.ResourceVersion))...)

	execFixture(`DELETE FROM scim.managed_connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, args[:4]...)
	before = managedMembershipRemovalPolicyRetainedState(t, f)
	observed, err = removal.service.ObserveSSOProviderDeletionManagedMembershipTarget(f.ctx, scope)
	if !errors.As(err, new(identity.ForbiddenError)) || observed != (SSOProviderDeletionManagedMembershipTarget{}) || managedMembershipRemovalPolicyRetainedState(t, f) != before {
		t.Fatal("configured connection without retained managed policy must remain unacknowledged", err)
	}
}
