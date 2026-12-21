//go:build integration

package scimpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
	sso "github.com/faustbrian/go-sso"
)

func TestManagedConnectionGroupReconciliationObservesExactSourceAndRetainsOriginal(t *testing.T) {
	proveManagedConnectionGroupReconciliation(t, nil)
}

type managedReconcileInactiveGroupCase struct {
	attributedGrant bool
	tombstonedGroup bool
}

func TestManagedConnectionGroupReconciliationInactiveUserCannotProveAbsence(t *testing.T) {
	for _, test := range []struct {
		name    string
		profile managedReconcileInactiveGroupCase
	}{
		{"absent-edge/attributed-grant", managedReconcileInactiveGroupCase{attributedGrant: true}},
		{"absent-edge/no-grant", managedReconcileInactiveGroupCase{}},
		{"tombstoned-group/attributed-grant", managedReconcileInactiveGroupCase{attributedGrant: true, tombstonedGroup: true}},
		{"tombstoned-group/no-grant", managedReconcileInactiveGroupCase{tombstonedGroup: true}},
	} {
		t.Run(test.name, func(t *testing.T) { proveManagedConnectionGroupReconciliation(t, &test.profile) })
	}
}

func proveManagedConnectionGroupReconciliation(t *testing.T, inactive *managedReconcileInactiveGroupCase) {
	t.Helper()
	f, native := managedGroupCreateFixture(t)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	installSource(t, f.ctx, f.pool, organizationpg.TeamMigrationSource{Version: 53})
	installSource(t, f.ctx, f.pool, organizationpg.TeamLifecycleMigrationSource{Version: 54})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryTeamGrantMigrationSource{Version: 55})
	if _, err := f.pool.Raw().Exec(f.ctx, managedConnectionReconcileResultsSQL); err != nil {
		t.Fatal(err)
	}
	created, err := native.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "mapped-group-reconcile", "mapped-group-reconcile-create"))
	if err != nil {
		t.Fatal(err)
	}
	user, err := native.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "mapped-group-user", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"mapped-group-user","active":true}`)})
	if err != nil || user.Status != 201 {
		t.Fatal("create actual Group source User", err)
	}
	resource := parseNativeUser(t, user).ID
	var localUser string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND connection_id=$2 AND resource_id=$3`, string(f.tenant), string(created.Connection.Scope().ProviderConnectionID), resource).Scan(&localUser); err != nil {
		t.Fatal(err)
	}
	seedManagedWithdrawalMember(t, f, localUser)
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		if ctx.Err() != nil || client.TenantID != f.tenant || client.ID != f.config.ActorID {
			return scim.NewError(403, "")
		}
		return nil
	}
	group, err := native.ExecuteManagedAdmittedGroupCreate(f.ctx, f.tenant, scim.Request{Operation: scim.GroupCreate, Credential: created.Bearer, IdempotencyKey: "mapped-group-create", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Mapped","members":[{"value":"` + resource + `","type":"User"}]}`)}, 1, admit)
	if err != nil || group.Status != 201 {
		t.Fatal("create actual native mapped Group", err)
	}
	groupResource := groupID(t, group)
	scope := created.Connection.Scope()
	// Retained source and independent local grants are fixture state, not effects
	// of the read-only reconciliation command being tested.
	for _, fixture := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES($1,$2,'mapped-team','Mapped',1)`, []any{string(f.tenant), string(f.organization)}},
		{`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) VALUES($1,$2,'mapped-team',$3,'active',1,1)`, []any{string(f.tenant), string(f.organization), localUser}},
		{`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) VALUES($1,$2,$4,$5,$6,'mapped-team',$3,1,1,true)`, []any{string(f.tenant), string(f.organization), localUser, string(scope.ProviderID), string(scope.ProviderConnectionID), groupResource}},
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, fixture.sql, fixture.args...); err != nil {
			t.Fatal("seed exact retained organization source", err)
		}
	}
	configuration := scimorganization.DirectoryMappingConfig{TenantID: f.tenant, OrganizationID: f.organization, ProviderID: sso.ProviderID(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID), MappingVersion: 7,
		Groups: []scimorganization.DirectoryGroupTeamMapping{{GroupID: groupResource, TeamID: "mapped-team"}}, Members: []scimorganization.DirectoryMemberUserMapping{{MemberID: resource, UserID: identity.UserID(localUser)}}}
	auth, token, key := issueManagedUpdateCookie(t, f)
	selected, err := NewManagedConnectionCookieGroupMembershipReconciler(native, []session.CSRFKey{key}, configuration)
	if err != nil {
		t.Fatal(err)
	}
	requestKey := func(raw string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	selector := scim.ConnectionReconcileRequest{ConnectionID: scope.ProviderConnectionID, ExpectedVersion: 1, Mode: scim.ConnectionReconcileDryRun, Limit: 1}
	first, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, requestKey("mapped-reconcile-user-page"), selector)
	if err != nil || first.Examined != 1 || first.NextCursor == "" {
		t.Fatal("selected profile lost original User-page continuation", err)
	}
	selector.Cursor = first.NextCursor
	originalKey := requestKey("mapped-reconcile-group-page")
	original, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, selector)
	if err != nil || original.Examined != 1 || original.Counts != (scim.ConnectionReconcileCounts{}) || original.NextCursor != "" {
		t.Fatal("genuine mapped Group and exact attributed source were not in sync", err)
	}
	patch, err := native.ExecuteManagedAdmittedGroupPatch(f.ctx, f.tenant, scim.Request{Operation: scim.GroupPatch, Credential: created.Bearer, ResourceID: groupResource, IfMatch: group.ETag, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members"}]}`)}, 1, admit)
	if err != nil || patch.Status != 200 {
		t.Fatal("change actual mapped Group source", err)
	}
	if got, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, selector); err != nil || got != original {
		t.Fatal("changed source reinterpreted original observation", err)
	}
	changed, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, requestKey("mapped-reconcile-changed-source"), selector)
	if err != nil || changed.Examined != 1 || changed.Counts != (scim.ConnectionReconcileCounts{Remove: 1}) {
		t.Fatal("changed Group source did not report only its exact attributed contribution", err)
	}
	if inactive != nil {
		response, err := native.ExecuteManagedAdmittedPatch(f.ctx, f.tenant, scim.Request{Operation: scim.UserPatch, Credential: created.Bearer,
			ResourceID: resource, IfMatch: user.ETag, ContentType: "application/scim+json",
			Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)}, admit)
		if err != nil || response.Status != 200 {
			t.Fatal("establish genuine inactive source User", err)
		}
		if inactive.tombstonedGroup {
			response, err := native.ExecuteManagedAdmittedGroupDelete(f.ctx, f.tenant, scim.Request{Operation: scim.GroupDelete, Credential: created.Bearer,
				ResourceID: groupResource, IfMatch: patch.ETag}, 1, admit)
			if err != nil || response.Status != 204 {
				t.Fatal("establish genuine Group tombstone", err)
			}
		}
		if !inactive.attributedGrant {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5`, string(f.tenant), string(f.organization), string(scope.ProviderID), string(scope.ProviderConnectionID), groupResource); err != nil {
				t.Fatal(err)
			}
		}
		got, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, requestKey("mapped-reconcile-inactive-absent"), selector)
		if err != nil || got.Examined != 1 || got.Counts != (scim.ConnectionReconcileCounts{Conflict: 1}) {
			t.Fatal("inactive User plus absent Group edge was not a conflict", got.Counts, err)
		}
		var local, source bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.state='active',g.active FROM organization.team_memberships m JOIN organization.directory_team_grants g USING(tenant_id,organization_id,team_id,user_id) WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id=$3`, string(f.tenant), string(f.organization), localUser).Scan(&local, &source); err != nil || !local || source != inactive.attributedGrant {
			t.Fatal("inactive source inspection changed independent grants", err)
		}
		return
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id=$3 WHERE tenant_id=$1 AND resource_id=$2`, string(f.tenant), resource, string(f.actor)); err != nil {
		t.Fatal(err)
	}
	stale, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, requestKey("mapped-reconcile-rebound-source"), selector)
	if err != nil || stale.Counts != (scim.ConnectionReconcileCounts{Conflict: 1}) {
		t.Fatal("rebound User link was treated as safe source absence", err)
	}
	configuration.MappingVersion++
	other, err := NewManagedConnectionCookieGroupMembershipReconciler(native, []session.CSRFKey{key}, configuration)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("changed mapping reused original intent or cursor")
	}
	selector.Mode = scim.ConnectionReconcileApply
	if got, err := selected.ConnectionReconcileCookie(f.ctx, auth, token, requestKey("mapped-reconcile-apply-denied"), selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("read-only Group selection opened an unregistered Apply writer")
	}
	var local, source bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.state='active',g.active FROM organization.team_memberships m JOIN organization.directory_team_grants g USING(tenant_id,organization_id,team_id,user_id) WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id=$3`, string(f.tenant), string(f.organization), localUser).Scan(&local, &source); err != nil || !local || !source {
		t.Fatal("dry-run changed independent local or source grant", err)
	}
}
