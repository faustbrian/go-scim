//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"

	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionBulkUserCreateNativePostgres(t *testing.T) {
	v := newManagedDeletionBulkPreparationFixture(t)
	f, service := v.f, v.service
	connection, err := service.ConnectionCreate(f.ctx,
		managedConnectionCreateRequest(t, f, "managed-bulk-user-create", "managed-bulk-user-create-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed bearer with its persisted username-only mapping", err)
	}
	scope := connection.Connection.Scope()
	key, err := identity.NewIdempotencyKey([]byte("managed-bulk-user-create-original"))
	if err != nil {
		t.Fatal(err)
	}
	request := scim.BulkRequest{Credential: connection.Bearer, IdempotencyKey: &key, Body: []byte(
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[` +
			`{"method":"POST","path":"/Groups","bulkId":"new-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed forward User member","members":[{"type":"User","value":"bulkId:new-user"}]}},` +
			`{"method":"POST","path":"/Users","bulkId":"new-user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedBulkPerson","displayName":"Projection-only display","active":false,"externalId":"managed-original-external","name":{"givenName":"Projection-only name"},"emails":[{"value":"projection@example.test","primary":true}]}}]}`),
	}
	groupPolicy := ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	policy := ManagedBulkPolicy{Group: groupPolicy, UserCreate: true, UserDelete: false}
	snapshot := func() string {
		t.Helper()
		return managedGroupCreateState(t, f) + snapshotManagedDeletionBulkPreparationCustody(t, v) +
			managedBulkUserCreateOwnerState(t, f)
	}
	expectedState := snapshot()
	calls := 0
	var denial *scim.Error
	gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		calls++
		assertManagedGroupCreateClient(t, f, ctx, client)
		invocation, err := currentInvocation(ctx)
		if err != nil || !liveConnection(ctx, invocation.connection) ||
			invocation.connection.Scope != (scim.Scope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID)}) ||
			invocation.connection.CredentialID != string(connection.TokenID()) || invocation.connection.Version != connection.Connection.Version() {
			t.Error("Bulk User Create admission lost the current issued bearer and exact managed connection")
			return scim.NewError(503, "")
		}
		if snapshot() != expectedState {
			t.Error("Bulk User Create changed native state or custody before admission")
			return scim.NewError(503, "")
		}
		return denial
	}
	assertDenied := func(wire []byte, err error, status, wantCalls int) {
		t.Helper()
		if len(wire) != 0 || protocolStatus(err) != status || calls != wantCalls || snapshot() != expectedState {
			t.Fatal("unselected or unadmitted User Create disclosed a result or changed original protected state", status, calls, err)
		}
	}

	wire, err := service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, groupPolicy, gate)
	assertDenied(wire, err, 501, 1)
	wire, err = service.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, groupPolicy, gate)
	assertDenied(wire, err, 501, 2)
	unselected := policy
	unselected.UserCreate = false
	wire, err = service.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, unselected, gate)
	assertDenied(wire, err, 501, 3)
	wire, err = service.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, policy, nil)
	assertDenied(wire, err, 503, 3)
	denial = scim.NewRateLimitedError(time.Second)
	wire, err = service.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	assertDenied(wire, err, 429, 4)

	denial = nil
	first, err := service.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	if err != nil || len(first) == 0 || calls != 5 {
		t.Fatal("admitted original key did not execute managed User POST and its forward-dependent Group", err)
	}
	var response struct {
		Schemas    []string
		Operations []struct {
			Method, BulkID, Status, Location string
			Version                          scim.Version
			Response                         json.RawMessage
		}
	}
	if err := json.Unmarshal(first, &response); err != nil || len(response.Schemas) != 1 ||
		response.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:BulkResponse" || len(response.Operations) != 2 {
		t.Fatal("managed mixed create lost its original ordered Bulk response", err)
	}
	var parentID string
	var children, parents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT parent_id,child_count,
 (SELECT count(*) FROM scim.bulk_requests WHERE tenant_id=$1 AND connection_id=$2)
 FROM scim.bulk_requests WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(scope.ProviderConnectionID)).Scan(&parentID, &children, &parents); err != nil || children != 2 || parents != 1 {
		t.Fatal("managed mixed create did not retain exactly one original two-child graph", err)
	}
	parent := BulkAdmission{CommandID: identity.CommandID(parentID), ChildCount: children}
	group := originalBulkChild(t, f.nativeFixture, parent, 0)
	user := originalBulkChild(t, f.nativeFixture, parent, 1)
	if group.command == user.command || group.resource == user.resource {
		t.Fatal("managed children did not retain independent native command and resource allocations")
	}
	results := []scim.BulkChildResult{
		{Status: scim.BulkChildSucceeded, Code: 201, ResourceID: group.resource, Version: response.Operations[0].Version},
		{Status: scim.BulkChildSucceeded, Code: 201, ResourceID: user.resource, Version: response.Operations[1].Version},
	}
	for ordinal, want := range []struct{ bulkID, route string }{{"new-group", "/Groups/"}, {"new-user", "/Users/"}} {
		got, result := response.Operations[ordinal], results[ordinal]
		if got.Method != "POST" || got.BulkID != want.bulkID || got.Status != "201" ||
			got.Location != f.config.BaseURL+want.route+result.ResourceID || !nativeVersion(got.Version) || len(got.Response) != 0 {
			t.Fatal("managed mixed create response changed declaration order, native resource identity or real version", ordinal)
		}
	}
	var acyclicChildren, resolvedEdge int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.bulk_children WHERE parent_id=$1 AND NOT cyclic AND status='succeeded'),
 (SELECT count(*) FROM scim.bulk_children g JOIN scim.bulk_children u ON u.parent_id=g.parent_id AND u.ordinal=1
  WHERE g.parent_id=$1 AND g.ordinal=0 AND g.component_order>u.component_order
  AND g.dependency_ids=ARRAY[u.command_id] AND cardinality(u.dependency_ids)=0)`, parentID).Scan(&acyclicChildren, &resolvedEdge); err != nil || acyclicChildren != 2 || resolvedEdge != 1 {
		t.Fatal("managed forward reference lost its persisted acyclic predecessor graph", err)
	}
	requireMixedUserMutationEffects(t, f.nativeFixture, parent, results)
	projection := requireCommittedBulkChild(t, f.nativeFixture, parent, 0, group, results[0])
	members, ok := projection.Attributes["members"].([]any)
	if !ok || len(members) != 1 {
		t.Fatal("managed Group did not retain exactly one resolved User member")
	}
	member, ok := members[0].(map[string]any)
	if !ok || member["type"] != "User" || member["value"] != user.resource {
		t.Fatal("managed Group reference did not bind the exact newly committed User")
	}
	read, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: user.resource})
	if err != nil || read.Status != 200 || read.ETag != results[1].Version || read.Location != response.Operations[1].Location {
		t.Fatal("ordinary managed User read lost the actual Bulk-created resource/version", err)
	}
	document := parseNativeUser(t, read)
	if document.ID != user.resource || document.UserName != "ManagedBulkPerson" || document.DisplayName != "Projection-only display" || document.Active == nil || *document.Active {
		t.Fatal("managed Bulk create discarded accepted core User projection fields")
	}
	var core struct {
		Schemas    []string
		ExternalID string
		Name       struct{ GivenName string }
		Emails     []struct {
			Value   string
			Primary bool
		}
	}
	if err := json.Unmarshal(read.Body, &core); err != nil || len(core.Schemas) != 1 || core.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:User" ||
		core.ExternalID != "managed-original-external" || core.Name.GivenName != "Projection-only name" || len(core.Emails) != 1 || core.Emails[0].Value != "projection@example.test" || !core.Emails[0].Primary {
		t.Fatal("managed Bulk create changed the selected User schema or projected external ID, name or email", err)
	}
	reader, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second,
		AttributeSchemas: []identity.AttributeSchema{f.config.FieldSchema},
		ProfileSchema:    kernel.ProfileSchemaRef{ID: f.config.FieldSchema.ID, Version: f.config.FieldSchema.Version}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := reader.GetProfile(f.ctx, identity.ProfileQuery{TenantID: f.tenant, UserID: identity.UserID(user.resource)})
	if err != nil || len(profile.Profile.AdditionalFields) != 1 {
		t.Fatal("managed Bulk create did not preserve the persisted username-only mapping policy", err)
	}
	field := profile.Profile.AdditionalFields[0]
	if field.Name != f.config.UserNameField || field.Value.Kind != identity.AttributeString || field.Value.Scalar.Kind != identity.AttributeString || field.Value.Scalar.String != "ManagedBulkPerson" {
		t.Fatal("managed Bulk create changed the selected native schema/field value")
	}
	var nativeUsers, attributes, projections, memberships, contributions, identifiers int
	var generation int64
	var active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT s.generation,i.status='active',
 (SELECT count(*) FROM identity.users WHERE tenant_id=s.tenant_id AND user_id=s.user_id),
 (SELECT count(*) FROM identity.user_attributes WHERE tenant_id=s.tenant_id AND user_id=s.user_id),
 (SELECT count(*) FROM scim.users WHERE tenant_id=s.tenant_id AND resource_id=s.resource_id),
 (SELECT count(*) FROM organization.memberships WHERE tenant_id=s.tenant_id AND user_id=s.user_id),
 (SELECT count(*) FROM organization.directory_membership_grants WHERE tenant_id=s.tenant_id AND user_id=s.user_id),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=s.tenant_id AND user_id=s.user_id)
 FROM scim.users s JOIN identity.users i USING(tenant_id,user_id)
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3 AND s.connection_id=$4 AND s.resource_id=$5
 AND s.command_id=$6 AND s.deleted_at IS NULL`, string(f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), user.resource, user.command).Scan(
		&generation, &active, &nativeUsers, &attributes, &projections, &memberships, &contributions, &identifiers); err != nil || generation != 1 || !active || nativeUsers != 1 || attributes != 1 || projections != 1 || memberships != 0 || contributions != 0 || identifiers != 0 {
		t.Fatal("managed Bulk User create duplicated native state, promoted an email, provisioned membership or globally deactivated identity", err)
	}

	expectedState = snapshot()
	configuration, writes := service.config, service.writer().config
	configuration.Writes = &writes
	restarted, err := NewManagedConnectionService(f.pool, configuration)
	if err != nil {
		t.Fatal("reconstruct actual managed runtime for original-key replay", err)
	}
	for range 2 {
		beforeCalls := calls
		replayed, err := restarted.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, policy, gate)
		if err != nil || !bytes.Equal(replayed, first) || calls != beforeCalls+1 || snapshot() != expectedState {
			t.Fatal("restarted original-key retry changed terminal bytes, command/key custody or repeated native effects", err)
		}
	}
	changed := request
	changed.Body = bytes.Replace(request.Body, []byte("ManagedBulkPerson"), []byte("ChangedSameKey"), 1)
	beforeCalls := calls
	wire, err = restarted.ExecuteManagedBulkProtocol(f.ctx, f.tenant, changed, policy, gate)
	assertDenied(wire, err, 409, beforeCalls+1)

	for _, method := range []string{"PUT", "PATCH", "DELETE"} {
		candidate := request
		candidate.IdempotencyKey = nil
		operation := map[string]any{"method": method, "path": "/Users/" + user.resource, "version": results[1].Version}
		data := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"Unselected replacement"}`
		if method == "PATCH" {
			data = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Unselected patch"}]}`
		}
		if method != "DELETE" {
			operation["data"] = json.RawMessage(data)
		}
		candidate.Body, err = json.Marshal(map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
			"Operations": []map[string]any{operation},
		})
		if err != nil {
			t.Fatal("encode valid but unselected User mutation", err)
		}
		beforeCalls := calls
		wire, err = restarted.ExecuteManagedBulkProtocol(f.ctx, f.tenant, candidate, policy, gate)
		assertDenied(wire, err, 501, beforeCalls+1)
	}
	requireMixedUserMutationEffects(t, f.nativeFixture, parent, results)
}

func managedBulkUserCreateOwnerState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,user_id) FROM identity.user_attributes a),
 'request_mappings',(SELECT jsonb_agg(to_jsonb(k) ORDER BY to_jsonb(k)::text) FROM identity.request_key_mappings k),
 'identifiers',(SELECT count(*) FROM identity.identifiers),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'contributions',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,user_id,provider_id,connection_id) FROM organization.directory_membership_grants g),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot actual native attributes, identity identifiers and organization authority", err)
	}
	return state
}
