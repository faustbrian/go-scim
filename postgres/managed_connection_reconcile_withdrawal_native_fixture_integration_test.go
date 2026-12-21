//go:build integration

package scimpostgres

import (
	"context"
	"fmt"
	"sort"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

type managedReconcileWithdrawalNativeFixture struct {
	f              *managedConnectionAdminFixture
	service        *ManagedConnectionService
	connection     ConnectionCreateResult
	resource, user string
	nextResource   string
	otherSource    bool
	request        managedReconcileRequest
	cookie         *managedCookieAuthority
	protected      string
}

// Only the initial stale source discrepancy and survivor records use existing
// membership fixture seeds. Resources and inactivity/tombstones come from real
// native commands; no expected withdrawal effect, audit or success is seeded.
func newManagedReconcileWithdrawalNativeFixture(t *testing.T, deleted, otherSource bool) managedReconcileWithdrawalNativeFixture {
	return newManagedReconcileWithdrawalNativeFixturePages(t, deleted, otherSource, false)
}

func newManagedReconcileWithdrawalNativeFixturePages(t *testing.T, deleted, otherSource, deleteNext bool) managedReconcileWithdrawalNativeFixture {
	t.Helper()
	f, service := managedGroupCreateFixture(t)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 83})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 84})
	installSource(t, f.ctx, f.pool, organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 85})
	installSource(t, f.ctx, f.pool, organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86})
	installSource(t, f.ctx, f.pool, organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 87})
	installSource(t, f.ctx, f.pool, organizationpg.ManagedSCIMReconcileWithdrawalEffectMigrationSource{Version: 88})
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "native-textual-provider", "withdraw-native-connection"))
	if err != nil {
		t.Fatal("create actual managed source connection", err)
	}
	create := func(connection ConnectionCreateResult, name string) scim.Response {
		t.Helper()
		body := []byte(fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q}`, name))
		if !deleted {
			body = []byte(fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q,"active":true}`, name))
		}
		out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, IdempotencyKey: name, ContentType: "application/scim+json", Body: body})
		if err != nil || out.Status != 201 {
			t.Fatal("create actual managed fixture User", name, err)
		}
		return out
	}
	type projected struct {
		resource string
		response scim.Response
	}
	users := make([]projected, 3)
	for i := range users {
		out := create(connection, fmt.Sprintf("withdraw-native-user-%d", i))
		users[i] = projected{resource: parseNativeUser(t, out).ID, response: out}
	}
	// Select the genuinely first resource in the bounded parent page, without
	// changing any generated resource ID to manufacture selection order.
	sort.Slice(users, func(i, j int) bool { return users[i].resource < users[j].resource })
	selected := users[0]
	operation := scim.UserPatch
	body := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
	content := "application/scim+json"
	if deleted {
		operation = scim.UserDelete
		body = nil
		content = ""
	}
	stateRequest := scim.Request{Operation: operation, Credential: connection.Bearer, IdempotencyKey: "withdraw-native-selected-state", ResourceID: selected.resource, IfMatch: selected.response.ETag, ContentType: content, Body: body}
	var out scim.Response
	var inactiveMemberUser string
	if deleted {
		out, err = service.ExecuteManagedProvisioning(f.ctx, f.tenant, stateRequest)
	} else {
		// Match the existing native deactivation fixture: an explicit active
		// projection, its original strong If-Match, a local member with no
		// source yet, and no caller key. The conditional ingress owns its key.
		scope := connection.Connection.Scope()
		if err = f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(f.tenant), string(f.organization), string(scope.ProviderID), string(scope.ProviderConnectionID), selected.resource).Scan(&inactiveMemberUser); err != nil {
			t.Fatal("resolve real inactive fixture member", err)
		}
		seedManagedWithdrawalMember(t, f, inactiveMemberUser)
		stateRequest.IdempotencyKey = ""
		admissions := 0
		out, err = service.ExecuteManagedAdmittedPatch(f.ctx, f.tenant, stateRequest, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			admissions++
			if ctx.Err() != nil || client.ID != f.config.ActorID || client.TenantID != f.tenant {
				t.Error("deactivation admission lost the original configured principal or exact tenant")
				return scim.NewError(503, "")
			}
			return nil
		})
		if admissions != 1 {
			t.Fatal("native inactive fixture did not pass exactly one genuine managed Patch admission", admissions, out.Status, err)
		}
	}
	if err != nil || (deleted && out.Status != 204) || (!deleted && out.Status != 200) {
		t.Fatal("establish exact native inactive/tombstone state before source fixture", out.Status, err)
	}
	if !deleted {
		inactive := parseNativeUser(t, out)
		if inactive.ID != selected.resource || inactive.Active == nil || *inactive.Active || out.ETag == selected.response.ETag || out.Location != selected.response.Location {
			t.Fatal("native admitted Patch did not retain the exact resource and advance its inactive representation")
		}
	}
	if deleteNext {
		if !deleted {
			t.Fatal("additional page fixture requires native tombstone profile")
		}
		extra := users[1]
		out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserDelete, Credential: connection.Bearer, IdempotencyKey: "withdraw-native-next-state", ResourceID: extra.resource, IfMatch: extra.response.ETag})
		if err != nil || out.Status != 204 {
			t.Fatal("establish next actual native tombstone before stale source seed", out.Status, err)
		}
	}
	scope := connection.Connection.Scope()
	userFor := func(resource string) string {
		t.Helper()
		var user string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(f.tenant), string(f.organization), string(scope.ProviderID), string(scope.ProviderConnectionID), resource).Scan(&user); err != nil {
			t.Fatal(err)
		}
		return user
	}
	selectedUser := userFor(selected.resource)
	if deleted {
		seedManagedWithdrawalMember(t, f, selectedUser)
	} else if selectedUser != inactiveMemberUser {
		t.Fatal("native inactive setup replaced the original target user")
	}
	seedManagedWithdrawalGrant(t, f, selectedUser, string(scope.ProviderID), string(scope.ProviderConnectionID), selected.resource)
	siblingUser, localUser := userFor(users[1].resource), userFor(users[2].resource)
	seedManagedWithdrawalMember(t, f, siblingUser)
	seedManagedWithdrawalGrant(t, f, siblingUser, string(scope.ProviderID), string(scope.ProviderConnectionID), users[1].resource)
	seedManagedWithdrawalMember(t, f, localUser)
	otherConnection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "other-native-textual-provider", "withdraw-native-other-connection"))
	if err != nil {
		t.Fatal(err)
	}
	other := create(otherConnection, "withdraw-native-other-user")
	var otherUser string
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND connection_id=$2 AND resource_id=$3`, string(f.tenant), string(otherConnection.Connection.Scope().ProviderConnectionID), parseNativeUser(t, other).ID).Scan(&otherUser); err != nil {
		t.Fatal(err)
	}
	seedManagedWithdrawalMember(t, f, otherUser)
	seedManagedWithdrawalGrant(t, f, otherUser, string(otherConnection.Connection.Scope().ProviderID), string(otherConnection.Connection.Scope().ProviderConnectionID), parseNativeUser(t, other).ID)
	if otherSource {
		otherResource, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		seedManagedWithdrawalGrant(t, f, selectedUser, string(otherConnection.Connection.Scope().ProviderID), string(otherConnection.Connection.Scope().ProviderConnectionID), string(otherResource))
		if deleteNext {
			otherResource, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			seedManagedWithdrawalGrant(t, f, siblingUser, string(otherConnection.Connection.Scope().ProviderID), string(otherConnection.Connection.Scope().ProviderConnectionID), string(otherResource))
		}
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	originalKey, err := identity.NewIdempotencyKey([]byte("withdraw-native-original-parent"))
	if err != nil {
		t.Fatal(err)
	}
	v := managedReconcileWithdrawalNativeFixture{f: f, service: service, connection: connection, resource: selected.resource, user: selectedUser, nextResource: users[1].resource, otherSource: otherSource,
		request: managedReconcileRequest{auth: auth, key: originalKey, selector: scim.ConnectionReconcileRequest{ConnectionID: scope.ProviderConnectionID, ExpectedVersion: 1, Mode: scim.ConnectionReconcileApply, Limit: 1}},
		cookie:  &managedCookieAuthority{token: token, keys: []session.CSRFKey{key}}}
	v.protected = v.protectedSnapshot(t)
	return v
}

func (v managedReconcileWithdrawalNativeFixture) protectedSnapshot(t *testing.T) string {
	t.Helper()
	var snapshot string
	scope := v.connection.Connection.Scope()
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT jsonb_build_object(
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'projections',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,organization_id,provider_id,connection_id,resource_id) FROM scim.users u),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c),
 'survivor_members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m WHERE NOT(m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id=$3)),
 'survivor_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id) FROM organization.directory_membership_grants g WHERE NOT(g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6)))::text`, string(v.f.tenant), string(v.f.organization), v.user, string(scope.ProviderID), string(scope.ProviderConnectionID), v.resource).Scan(&snapshot); err != nil {
		t.Fatal("snapshot exact protected identities, projections and source/local survivors", err)
	}
	return snapshot
}

func (v managedReconcileWithdrawalNativeFixture) prepare(t *testing.T) (managedReconcileApplyPreparation, managedReconcileWithdrawalInput) {
	t.Helper()
	prepared, err := v.service.prepareOriginalWithdrawalCookie(v.f.ctx, v.request, v.cookie)
	if err != nil {
		t.Fatal("real protected parent preparation must commit before child execution", err)
	}
	original, err := prepared.withdrawalOriginal()
	if err != nil {
		t.Fatal("real parent did not expose its original authenticated sole child", err)
	}
	if original.ResourceID != v.resource || string(original.UserID) != v.user || original.ParentID == original.CommandID || original.ParentFingerprint == ([32]byte{}) {
		t.Fatal("parent did not select the exact original native source")
	}
	if v.protectedSnapshot(t) != v.protected {
		t.Fatal("protected preparation mutated identities, projections or controls")
	}
	return prepared, original
}

func (v managedReconcileWithdrawalNativeFixture) requireCommitted(t *testing.T, x managedReconcileWithdrawalInput) string {
	t.Helper()
	var active, memberActive bool
	var version, memberAuthority string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT g.active,g.version::text,m.state='active',m.authorization_version::text FROM organization.directory_membership_grants g JOIN organization.memberships m USING(tenant_id,organization_id,user_id) WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.member_version=1 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6`, string(x.Scope.TenantID), string(x.Scope.OrganizationID), string(x.UserID), string(x.Scope.ProviderID), string(x.Scope.ProviderConnectionID), x.ResourceID).Scan(&active, &version, &memberActive, &memberAuthority); err != nil || active || version != "2" || memberActive != v.otherSource {
		t.Fatal("real child did not retire only its exact active contribution once", err)
	}
	wantAuthority := "2"
	if v.otherSource {
		wantAuthority = "1"
	}
	if memberAuthority != wantAuthority {
		t.Fatal("source withdrawal changed member authority outside the last-source case", memberAuthority)
	}
	if v.protectedSnapshot(t) != v.protected {
		t.Fatal("child changed identity/projection bytes or local, sibling, or other-source survivor")
	}
	var command, audits, effects, events int
	var snapshot string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=decode(translate($3,'-_','+/')||'==','base64') AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=decode(translate($3,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM organization.command_effects WHERE command_id=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=decode(translate($3,'-_','+/')||'==','base64')),
 jsonb_build_object('grant',(SELECT to_jsonb(g) FROM organization.directory_membership_grants g WHERE tenant_id=$1 AND organization_id=$4 AND user_id=$5 AND provider_id=$6 AND connection_id=$7 AND resource_id=$8),'command',(SELECT to_jsonb(c) FROM identity.commands c WHERE tenant_id=$1 AND purpose=$2 AND command_id=decode(translate($3,'-_','+/')||'==','base64')),'effect',(SELECT to_jsonb(e) FROM organization.command_effects e WHERE command_id=$3))::text`, string(x.Scope.TenantID), managedReconcileWithdrawalRegistration().Operation.OperationID, string(x.CommandID), string(x.Scope.OrganizationID), string(x.UserID), string(x.Scope.ProviderID), string(x.Scope.ProviderConnectionID), x.ResourceID).Scan(&command, &audits, &effects, &events, &snapshot); err != nil || command != 1 || audits != 1 || effects != 1 || events != 0 {
		t.Fatal("child lacks its one native committed command/audit/effect or emitted a projection lifecycle", command, audits, effects, events, err)
	}
	return snapshot
}
