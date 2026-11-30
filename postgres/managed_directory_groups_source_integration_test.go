//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedDirectoryGroupsSourceRequiresExactLiveManagedConnection(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-groups-source-provider", "managed-groups-source-create"))
	if err != nil || created.Bearer.Token() == "" {
		t.Fatal("create an actual managed connection for the directory source", err)
	}
	connectionScope := created.Connection.Scope()
	scope := scim.Scope{
		TenantID: connectionScope.TenantID, OrganizationID: connectionScope.OrganizationID,
		ProviderID: string(connectionScope.ProviderID), ConnectionID: string(connectionScope.ProviderConnectionID),
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-groups-sibling-provider", "managed-groups-sibling-create"))
	if err != nil || sibling.Bearer.Token() == "" {
		t.Fatal("create the independently live managed sibling", err)
	}
	siblingConnectionScope := sibling.Connection.Scope()
	siblingScope := scim.Scope{
		TenantID: siblingConnectionScope.TenantID, OrganizationID: siblingConnectionScope.OrganizationID,
		ProviderID: string(siblingConnectionScope.ProviderID), ConnectionID: string(siblingConnectionScope.ProviderConnectionID),
	}
	user, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "managed-groups-source-user",
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-groups-source-member","active":true}`),
	})
	if err != nil || user.Status != 201 {
		t.Fatal("create the real managed User projection", err)
	}
	userResourceID := parseNativeUser(t, user).ID
	var localUser string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(scope), userResourceID)...).Scan(&localUser); err != nil {
		t.Fatal("read the User projection's actual local identity mapping", err)
	}
	group, err := service.ExecuteManagedAdmittedGroupCreate(f.ctx, f.tenant, scim.Request{
		Operation: scim.GroupCreate, Credential: created.Bearer, IdempotencyKey: "managed-groups-source-group",
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed directory source","members":[{"value":"` + userResourceID + `","type":"User"}]}`),
	}, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
	if err != nil || group.Status != 201 {
		t.Fatal("create the actual managed Group to User edge through protocol admission", err)
	}
	edges := []DirectoryGroupRoleEdge{{GroupID: groupID(t, group), MemberResourceID: userResourceID, UserID: identity.UserID(localUser)}}
	before := managedGroupCreateState(t, f)
	readStarted := time.Now().UTC()
	source, err := service.DirectoryGroupsSource(f.ctx, scope)
	if err != nil || source == nil {
		t.Fatal("select a bearerless Groups source for the installed exact live scope", err)
	}
	if _, err := json.Marshal(source); err == nil {
		t.Fatal("the directory-only Groups handle serialized its borrowed source custody")
	}
	observation, err := source.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal("obtain genuine primary proof without provisioning bearer admission", err)
	}
	bindings, err := observation.Bindings()
	if err != nil || bindings.Scope != scope || bindings.ActorID != f.config.ActorID ||
		bindings.ConnectionVersion != created.Connection.Version() || bindings.ReadStartedAt.Before(readStarted) ||
		bindings.ReadStartedAt.After(time.Now().UTC()) || !bindings.ValidUntil.After(bindings.ReadStartedAt) ||
		bindings.ValidUntil.After(bindings.ReadStartedAt.Add(20*time.Second)) {
		t.Fatal("directory proof lost its exact source, principal, version or original freshness", err)
	}
	if _, err := observation.Field(); err != nil {
		t.Fatal("the managed Groups source did not issue the genuine directory dependency proof", err)
	}
	states, err := source.ReadDirectoryGroupEdgeStates(f.ctx, observation, edges)
	if err != nil || len(states) != 1 || states[0] != DirectoryGroupEdgePresent {
		t.Fatal("the bearerless managed source did not prove the actual Group to User edge", states, err)
	}

	for _, request := range []scim.Request{
		{Operation: scim.GroupGet, Credential: created.Bearer, ResourceID: edges[0].GroupID},
		{Operation: scim.GroupCreate, Credential: created.Bearer, IdempotencyKey: "directory-only-denied-create", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Must not be provisioned"}`)},
	} {
		if response, err := source.Execute(f.ctx, request); err == nil || response.Status != 0 || len(response.Body) != 0 {
			t.Fatal("the directory-only handle executed protocol using a genuinely valid issued bearer", err)
		}
	}
	if bulk, err := NewGroupBulkService(source, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy()); err == nil || bulk != nil {
		t.Fatal("directory-only source selected Group Bulk protocol with valid policies", err)
	}
	if bulk, err := NewBulkService(source, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy()); err == nil || bulk != nil {
		t.Fatal("directory-only source selected mixed Bulk protocol with valid policies", err)
	}
	if managedGroupCreateState(t, f) != before {
		t.Fatal("directory source selection, observation, edge read or denied protocol changed protected state")
	}

	for _, tc := range []struct {
		name   string
		change func(*scim.Scope)
	}{
		{"foreign tenant", func(s *scim.Scope) { s.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"foreign organization", func(s *scim.Scope) { s.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"foreign provider", func(s *scim.Scope) { s.ProviderID = siblingScope.ProviderID }},
		{"foreign connection", func(s *scim.Scope) { s.ConnectionID = siblingScope.ConnectionID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			foreign := scope
			tc.change(&foreign)
			if selected, err := service.DirectoryGroupsSource(f.ctx, foreign); err == nil || selected != nil {
				t.Fatal("a mismatched scope selected an installed managed directory source", err)
			}
			denied, err := source.ObserveDirectorySource(f.ctx, foreign)
			if err == nil {
				t.Fatal("the existing handle observed another source scope")
			}
			if projected, err := denied.Bindings(); err == nil || projected != (DirectorySourceBindings{}) {
				t.Fatal("a denied foreign observation retained usable proof", err)
			}
		})
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	for _, ctx := range []context.Context{nil, canceled} {
		if selected, err := service.DirectoryGroupsSource(ctx, scope); err == nil || selected != nil {
			t.Fatal("an absent or canceled context selected a managed directory source", err)
		}
	}
	siblingSource, err := service.DirectoryGroupsSource(f.ctx, siblingScope)
	if err != nil || siblingSource == nil {
		t.Fatal("select the live sibling before deleting only the original source", err)
	}
	deleted, err := service.ConnectionDelete(f.ctx, ConnectionDeleteRequest{
		Authentication: f.admin,
		Selector: scim.ConnectionDeleteRequest{
			ConnectionID: connectionScope.ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
		},
	})
	if err != nil || deleted.Validate() != nil || !deleted.Deletion.LocalAuthorityDenied ||
		deleted.Deletion.Cascade.Status != organization.CascadeDeletionPending {
		t.Fatal("admit the actual pending deletion after the real directory edge observation", err)
	}
	if denied, err := source.ObserveDirectorySource(f.ctx, scope); err == nil {
		t.Fatal("the retained Groups handle observed the deletion-pending source", denied)
	}
	if states, err := source.ReadDirectoryGroupEdgeStates(f.ctx, observation, edges); err == nil || states != nil {
		t.Fatal("the retained pre-delete observation proved an edge after local authority closed", states, err)
	}
	if selected, err := service.DirectoryGroupsSource(f.ctx, scope); err == nil || selected != nil {
		t.Fatal("a fresh directory handle reopened the deletion-pending managed connection", err)
	}
	siblingObservation, err := siblingSource.ObserveDirectorySource(f.ctx, siblingScope)
	if err != nil {
		t.Fatal("deleting the original source denied the independently live sibling", err)
	}
	siblingBindings, err := siblingObservation.Bindings()
	if err != nil || siblingBindings.Scope != siblingScope || siblingBindings.ConnectionVersion != sibling.Connection.Version() {
		t.Fatal("the sibling lost its exact source scope or unchanged connection version", err)
	}
	if selected, err := service.DirectoryGroupsSource(f.ctx, siblingScope); err != nil || selected == nil {
		t.Fatal("deleting the original source prevented fresh selection of the live sibling", err)
	}
}
