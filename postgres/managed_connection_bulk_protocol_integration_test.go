//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionBulkProtocolCommitsAndReplaysOnlyWithCurrentAdmission(t *testing.T) {
	v := newManagedDeletionBulkPreparationFixture(t)
	f, service := v.f, v.service
	connection, err := service.ConnectionCreate(f.ctx,
		managedConnectionCreateRequest(t, f, "managed-bulk-protocol", "managed-bulk-protocol-create"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed bearer for public Bulk execution", err)
	}
	seed, err := service.ExecuteManagedAdmittedGroupCreate(f.ctx, f.tenant, scim.Request{
		Operation: scim.GroupCreate, Credential: connection.Bearer, IdempotencyKey: "managed-bulk-protocol-target",
		ContentType: "application/scim+json",
		Body:        []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Before managed Bulk"}`),
	}, 32, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
	if err != nil || seed.Status != 201 {
		t.Fatal("create genuine managed Group target through its public admitted operation", err)
	}
	id := groupID(t, seed)
	body, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{{
			"method": "PATCH", "path": "/Groups/" + id, "version": seed.ETag,
			"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Changed by managed Bulk"}]}`),
		}},
	})
	if err != nil {
		t.Fatal("encode one supported acyclic managed mutation", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("managed-bulk-protocol-original"))
	if err != nil {
		t.Fatal(err)
	}
	request := scim.BulkRequest{Credential: connection.Bearer, Body: body, IdempotencyKey: &key}
	policy := ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	scope := connection.Connection.Scope()
	expectedScope := scim.Scope{
		TenantID: scope.TenantID, OrganizationID: scope.OrganizationID,
		ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID),
	}
	snapshot := func() string {
		return managedGroupCreateState(t, f) + snapshotManagedDeletionBulkPreparationCustody(t, v)
	}
	expectedState := snapshot()
	calls := 0
	var denial *scim.Error
	gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		calls++
		invocation, err := currentInvocation(ctx)
		deadline, bounded := ctx.Deadline()
		if err != nil || !liveConnection(ctx, invocation.connection) || invocation.connection.Scope != expectedScope ||
			invocation.connection.CredentialID != string(connection.TokenID()) || invocation.connection.Version != connection.Connection.Version() ||
			!bounded || !deadline.After(time.Now()) || time.Until(deadline) > f.config.MaximumDuration ||
			client.ID != f.config.ActorID || client.TenantID != f.tenant {
			t.Error("Bulk admission did not follow the actual current managed bearer and exact native client binding")
			return scim.NewError(503, "")
		}
		if snapshot() != expectedState {
			t.Error("Bulk planning, admission, mutation or retained-result disclosure preceded the explicit gate")
			return scim.NewError(503, "")
		}
		return denial
	}
	assertDenied := func(wire []byte, err error, status, wantCalls int) {
		t.Helper()
		if len(wire) != 0 || protocolStatus(err) != status || calls != wantCalls || snapshot() != expectedState {
			t.Fatal("denied managed Bulk disclosed bytes, reached admission unexpectedly or changed durable effects", status, calls, err)
		}
	}

	foreign, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := service.ExecuteManagedGroupBulkProtocol(f.ctx, identity.TenantID(foreign), request, policy, gate)
	assertDenied(wire, err, 401, 0)
	invalid := request
	invalid.Credential = authentication.NewBearerCredential("not-an-issued-managed-bulk-bearer")
	wire, err = service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, invalid, policy, gate)
	assertDenied(wire, err, 401, 0)
	wire, err = service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, nil)
	assertDenied(wire, err, 503, 0)
	f.deny.Store(true)
	wire, err = service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	f.deny.Store(false)
	assertDenied(wire, err, 403, 0)
	denial = scim.NewError(403, "")
	wire, err = service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	assertDenied(wire, err, 403, 1)

	denial = nil
	first, err := service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	if err != nil || len(first) == 0 || calls != 2 {
		t.Fatal("explicitly admitted managed Bulk did not commit a terminal response", calls, err)
	}
	var response struct {
		Schemas    []string
		Operations []struct {
			Method, Status, Location string
			Version                  scim.Version
		}
	}
	if err := json.Unmarshal(first, &response); err != nil || len(response.Schemas) != 1 ||
		response.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:BulkResponse" || len(response.Operations) != 1 {
		t.Fatal("managed Bulk did not expose exactly its actual processed child", err)
	}
	result := response.Operations[0]
	if result.Method != "PATCH" || result.Status != "200" || result.Location != f.config.BaseURL+"/Groups/"+id ||
		!nativeVersion(result.Version) || result.Version == seed.ETag {
		t.Fatal("managed Bulk response lost the original conditional Group mutation result")
	}
	read, err := service.ExecuteManagedAdmittedGroupRead(f.ctx, f.tenant, scim.Request{
		Operation: scim.GroupGet, Credential: connection.Bearer, ResourceID: id,
	}, 32, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
	if err != nil || read.Status != 200 || read.ETag != result.Version || !bytes.Contains(read.Body, []byte(`"Changed by managed Bulk"`)) {
		t.Fatal("ordinary admitted managed Group read did not expose the committed Bulk mutation", err)
	}
	var parentID, childStatus, resourceID, version string
	var parents, children, ordinal, component, componentOrder, dependencies, preparationBytes int
	var cyclic bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.parent_id,p.child_count,b.ordinal,b.status,
 b.result_resource_id,b.result_version,b.component_id,b.component_order,b.cyclic,cardinality(b.dependency_ids),
 COALESCE(octet_length(b.group_mutation_input),0),
 (SELECT count(*) FROM scim.bulk_requests s WHERE s.tenant_id=p.tenant_id AND s.connection_id=p.connection_id)
 FROM scim.bulk_requests p JOIN scim.bulk_children b USING(parent_id)
 WHERE p.tenant_id=$1 AND p.connection_id=$2`, string(f.tenant), string(scope.ProviderConnectionID)).Scan(
		&parentID, &children, &ordinal, &childStatus, &resourceID, &version, &component, &componentOrder, &cyclic, &dependencies, &preparationBytes, &parents); err != nil || parents != 1 || children != 1 || ordinal != 0 || childStatus != "succeeded" || resourceID != id ||
		version != string(result.Version) || component != 0 || componentOrder != 0 || cyclic || dependencies != 0 || preparationBytes == 0 {
		t.Fatal("public managed Bulk did not persist one genuine acyclic terminal mutation and its preparation", err)
	}
	parent := BulkAdmission{CommandID: identity.CommandID(parentID), ChildCount: children}
	checkpoint := scim.BulkChildResult{Status: scim.BulkChildSucceeded, Code: 200, ResourceID: id, Version: result.Version}
	requireMixedUserMutationEffects(t, f.nativeFixture, parent, []scim.BulkChildResult{checkpoint})
	expectedState = snapshot()
	configuration, writes := service.config, service.writer().config
	configuration.Writes = &writes
	restarted, err := NewManagedConnectionService(f.pool, configuration)
	if err != nil {
		t.Fatal("reconstruct the public managed runtime without request-local authority", err)
	}
	replayed, err := restarted.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	if err != nil || !bytes.Equal(replayed, first) || calls != 3 || snapshot() != expectedState {
		t.Fatal("committed managed Bulk retry changed original bytes or repeated native effects", calls, err)
	}
	denial = scim.NewError(403, "")
	wire, err = restarted.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	assertDenied(wire, err, 403, 4)
	wire, err = restarted.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, nil)
	assertDenied(wire, err, 503, 4)
	wire, err = restarted.ExecuteManagedGroupBulkProtocol(f.ctx, identity.TenantID(foreign), request, policy, gate)
	assertDenied(wire, err, 401, 4)

	user, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, IdempotencyKey: "managed-bulk-user-target",
		ContentType: "application/scim+json",
		Body:        []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-bulk-preserved-user"}`),
	})
	if err != nil || user.Status != 201 {
		t.Fatal("create a managed User through its public operation", err)
	}
	userID := parseNativeUser(t, user).ID
	userBulk, err := json.Marshal(map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{{"method": "DELETE", "path": "/Users/" + userID, "version": user.ETag}},
	})
	if err != nil {
		t.Fatal("encode a valid but unselected User child", err)
	}
	expectedState = snapshot()
	denial = nil
	wire, err = restarted.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, scim.BulkRequest{Credential: connection.Bearer, Body: userBulk}, policy, gate)
	assertDenied(wire, err, 501, 5)
	preserved, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: userID})
	if err != nil || preserved.Status != 200 || preserved.ETag != user.ETag {
		t.Fatal("unselected User Bulk changed the managed User", err)
	}

	finishManagedDeletionBulkScope(t, f, service, connection)
	expectedState = snapshot()
	denial = nil
	wire, err = restarted.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate)
	assertDenied(wire, err, 401, 5)
	requireMixedUserMutationEffects(t, f.nativeFixture, parent, []scim.BulkChildResult{checkpoint})
}
