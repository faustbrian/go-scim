//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionBulkUserDeleteWithdrawsExactSourceAndReplaysAfterRestart(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		selected     bool
		other        bool
		memberActive bool
	}{
		{name: "last-source", selected: true},
		{name: "other-source", selected: true, other: true, memberActive: true},
		{name: "local-only", memberActive: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t)
			f, service := v.f, v.service
			scope := connection.Connection.Scope()
			seedManagedWithdrawalMember(t, f, userID)
			if scenario.selected {
				seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
			}
			if scenario.other {
				seedManagedWithdrawalGrant(t, f, userID, "other-provider", "other-connection", "other-resource")
			}
			request := managedBulkUserDeleteRequest(t, connection, created, resourceID, true)
			policy := ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
			calls := 0
			gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
				calls++
				assertManagedGroupCreateClient(t, f, ctx, client)
				return nil
			}
			snapshot := func() string {
				return managedGroupCreateState(t, f) + snapshotManagedDeletionBulkPreparationCustody(t, v) +
					managedBulkUserDeleteState(t, f, resourceID, userID)
			}
			before := snapshot()
			if wire, err := service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy, gate); protocolStatus(err) != 501 || len(wire) != 0 || calls != 1 || snapshot() != before {
				t.Fatal("existing Group-only selection admitted User deletion or changed its original state", err)
			}

			first, err := service.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, policy, gate)
			if err != nil || len(first) == 0 || calls != 2 {
				t.Fatal("issued managed bearer did not commit selected Group and acyclic User DELETE", err)
			}
			var response struct {
				Schemas    []string
				Operations []struct {
					Method, Status, Location string
					Version                  scim.Version
					Response                 json.RawMessage
				}
			}
			if err := json.Unmarshal(first, &response); err != nil || len(response.Schemas) != 1 || response.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:BulkResponse" || len(response.Operations) != 2 {
				t.Fatal("managed mixed Bulk lost its ordered original child results", err)
			}
			group, deleted := response.Operations[0], response.Operations[1]
			if group.Method != "POST" || group.Status != "201" || !nativeVersion(group.Version) || len(group.Response) != 0 ||
				deleted.Method != "DELETE" || deleted.Status != "204" || deleted.Location != f.config.BaseURL+"/Users/"+resourceID || deleted.Version != "" || len(deleted.Response) != 0 {
				t.Fatal("selected Bulk did not return the actual Group creation and empty conditional User deletion result")
			}
			var parentID, groupID, deleteCommand string
			var children, ordinal, component, componentOrder, dependencies int
			var cyclic, tombstoned, emptyProjection, identityActive bool
			var generation int64
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.parent_id,p.child_count,b.ordinal,b.command_id,
 b.component_id,b.component_order,b.cyclic,cardinality(b.dependency_ids),
 u.generation,u.deleted_at IS NOT NULL,u.resource=convert_to('null','UTF8'),
 (SELECT status='active' FROM identity.users WHERE tenant_id=u.tenant_id AND user_id=u.user_id),
 (SELECT result_resource_id FROM scim.bulk_children WHERE parent_id=p.parent_id AND ordinal=0)
 FROM scim.bulk_requests p JOIN scim.bulk_children b USING(parent_id)
 JOIN scim.users u ON u.tenant_id=p.tenant_id AND u.organization_id=p.organization_id
  AND u.provider_id=p.provider_id AND u.connection_id=p.connection_id AND u.resource_id=$3
 WHERE p.tenant_id=$1 AND p.connection_id=$2 AND b.ordinal=1`, string(f.tenant), string(scope.ProviderConnectionID), resourceID).Scan(
				&parentID, &children, &ordinal, &deleteCommand, &component, &componentOrder, &cyclic, &dependencies,
				&generation, &tombstoned, &emptyProjection, &identityActive, &groupID); err != nil || children != 2 || ordinal != 1 || component != 1 || componentOrder != 1 || cyclic || dependencies != 0 || generation != 2 || !tombstoned || !emptyProjection || !identityActive {
				t.Fatal("managed User child lost its acyclic checkpoint, exact tombstone or active global identity", err)
			}
			if group.Location != f.config.BaseURL+"/Groups/"+groupID {
				t.Fatal("managed Group result does not identify its original committed resource")
			}
			currentGroup, err := service.ExecuteManagedAdmittedGroupRead(f.ctx, f.tenant, scim.Request{
				Operation: scim.GroupGet, Credential: connection.Bearer, ResourceID: groupID,
			}, 32, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
			if err != nil || currentGroup.Status != 200 || currentGroup.ETag != group.Version || !bytes.Contains(currentGroup.Body, []byte(`"Managed deletion sibling"`)) {
				t.Fatal("ordinary managed Group read did not expose the selected mixed Bulk creation", err)
			}
			var originalCommand string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id FROM scim.users WHERE tenant_id=$1 AND resource_id=$2`, string(f.tenant), resourceID).Scan(&originalCommand); err != nil || originalCommand != deleteCommand {
				t.Fatal("User tombstone did not retain the original Bulk child command", err)
			}
			checkpoints := []scim.BulkChildResult{
				{Status: scim.BulkChildSucceeded, Code: 201, ResourceID: groupID, Version: group.Version},
				{Status: scim.BulkChildSucceeded, Code: 204, ResourceID: resourceID},
			}
			parent := BulkAdmission{CommandID: identity.CommandID(parentID), ChildCount: children}
			requireMixedUserMutationEffects(t, f.nativeFixture, parent, checkpoints)
			var memberActive bool
			var authorizationVersion string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state='active',authorization_version::text FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), userID).Scan(&memberActive, &authorizationVersion); err != nil || memberActive != scenario.memberActive {
				t.Fatal("managed Bulk did not preserve the current membership of the exact selected source", err)
			}
			wantVersion := "1"
			if !scenario.memberActive {
				wantVersion = "2"
			}
			if authorizationVersion != wantVersion {
				t.Fatal("managed Bulk advanced membership authority outside the last-source transition", authorizationVersion)
			}
			if scenario.selected {
				var active bool
				var version string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND provider_id=$4 AND connection_id=$5 AND resource_id=$6`, string(f.tenant), string(f.organization), userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID).Scan(&active, &version); err != nil || active || version != "2" {
					t.Fatal("managed Bulk did not retire exactly its original directory contribution once", err)
				}
			}
			if scenario.other {
				var active bool
				var version string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND provider_id='other-provider' AND connection_id='other-connection' AND resource_id='other-resource'`, string(f.tenant), string(f.organization), userID).Scan(&active, &version); err != nil || !active || version != "1" {
					t.Fatal("managed Bulk changed another directory's original contribution", err)
				}
			}
			read, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: resourceID})
			assertManagedReadDenial(t, read, err, 404)
			configuration, writes := service.config, service.writer().config
			configuration.Writes = &writes
			restarted, err := NewManagedConnectionService(f.pool, configuration)
			if err != nil {
				t.Fatal("reconstruct actual managed service without request-local state", err)
			}
			committed := snapshot()
			for index := range 2 {
				replayed, err := restarted.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, policy, gate)
				if err != nil || !bytes.Equal(replayed, first) || calls != index+3 || snapshot() != committed {
					t.Fatal("reconstructed exact Bulk retry changed bytes or repeated membership, tombstone, checkpoint, audit or outbox effects", err)
				}
			}
			requireMixedUserMutationEffects(t, f.nativeFixture, parent, checkpoints)
			groupRequest := scim.BulkRequest{Credential: connection.Bearer, Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Groups","bulkId":"group-only","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Preserved Group-only selection"}}]}`)}
			wire, err := restarted.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, groupRequest, policy, gate)
			if err != nil || json.Unmarshal(wire, &response) != nil || len(response.Operations) != 1 || response.Operations[0].Method != "POST" || response.Operations[0].Status != "201" {
				t.Fatal("the independent existing Group-only selection stopped committing Group children", err)
			}
		})
	}
}

func TestManagedConnectionBulkUserDeleteOutboxFailureRollsBackWithdrawalAndTombstone(t *testing.T) {
	v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t)
	f := v.f
	scope := connection.Connection.Scope()
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
	before := managedBulkUserDeleteState(t, f, resourceID, userID)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_managed_bulk_delete_outbox_fault() RETURNS trigger LANGUAGE plpgsql AS $f$
 BEGIN
  IF EXISTS (SELECT 1 FROM scim.users u JOIN organization.directory_membership_grants g
   ON g.tenant_id=u.tenant_id AND g.organization_id=u.organization_id AND g.user_id=u.user_id
    AND g.provider_id=u.provider_id AND g.connection_id=u.connection_id AND g.resource_id=u.resource_id
   WHERE u.deleted_at IS NOT NULL AND NOT g.active AND g.version=2) THEN
   RAISE EXCEPTION 'owned managed Bulk User deletion outbox fault';
  END IF;
  RETURN NEW;
 END $f$;
 CREATE TRIGGER fixture_managed_bulk_delete_outbox_fault BEFORE INSERT ON public.outbox_messages
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_managed_bulk_delete_outbox_fault()`); err != nil {
		t.Fatal("install mandatory outbox failure after both provisional exact-source effects", err)
	}
	request := managedBulkUserDeleteRequest(t, connection, created, resourceID, false)
	policy := ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	wire, err := v.service.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, policy, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
	if protocolStatus(err) != 503 || len(wire) != 0 || managedBulkUserDeleteState(t, f, resourceID, userID) != before {
		t.Fatal("mandatory outbox failure exposed success or retained a partial withdrawal/tombstone", err)
	}
	var succeeded int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM scim.bulk_children b JOIN scim.bulk_requests p USING(parent_id) WHERE p.tenant_id=$1 AND p.connection_id=$2 AND b.status='succeeded'`, string(f.tenant), string(scope.ProviderConnectionID)).Scan(&succeeded); err != nil || succeeded != 0 {
		t.Fatal("rolled-back managed deletion retained a successful original child checkpoint", err)
	}
}

func TestManagedConnectionBulkUserDeleteResumesGroupAfterCommittedWithdrawal(t *testing.T) {
	v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t)
	f := v.f
	scope := connection.Connection.Scope()
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
	request := managedBulkUserDeleteRequest(t, connection, created, resourceID, true)
	var body struct {
		Schemas    []string
		Operations []json.RawMessage
	}
	if err := json.Unmarshal(request.Body, &body); err != nil {
		t.Fatal(err)
	}
	body.Operations[0], body.Operations[1] = body.Operations[1], body.Operations[0]
	var err error
	request.Body, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	policy := ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	native, err := v.service.loadManagedProvisioning(f.ctx, f.tenant, connection.Bearer)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, policy.MaximumMembers)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := NewGroupBulkService(groups, policy.Request, policy.Response)
	if err != nil {
		t.Fatal(err)
	}
	graph.managedUserDelete = true
	prepared, err := graph.prepareBulkGraph(f.ctx, BulkAdmissionRequest(request), nil, admit)
	if err != nil {
		t.Fatal(err)
	}
	if err := graph.commitBulkGraph(f.ctx, prepared, request.IdempotencyKey); err != nil {
		t.Fatal(err)
	}
	parent := prepared.phase
	rows, err := parent.bulk.childRows()
	if err != nil {
		t.Fatal(err)
	}
	deletion, err := graph.executeAdmittedBulkChild(f.ctx, BulkAdmissionRequest(request), parent, prepared.plan, rows, 0)
	if err != nil || deletion.Status != scim.BulkChildSucceeded || deletion.Code != 204 ||
		parent.admission.organization.Version != parent.original.Admission.OrganizationVersion+1 {
		t.Fatal("original admitted User child did not commit one last-source advance", err)
	}
	checkpoints, err := parent.readBulkCheckpoints(f.ctx)
	if !errors.Is(err, scim.ErrBulkIncomplete) || len(checkpoints) != 2 || checkpoints[0] != deletion || checkpoints[1] != (scim.BulkChildResult{}) {
		t.Fatal("the neighboring Group must still be admitted at the restart boundary", err)
	}
	configuration, writes := v.service.config, v.service.writer().config
	configuration.Writes = &writes
	restarted, err := NewManagedConnectionService(f.pool, configuration)
	if err != nil {
		t.Fatal(err)
	}
	beforeResume := managedBulkUserDeleteState(t, f, resourceID, userID)
	wire, err := restarted.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, policy, admit)
	if err != nil || len(wire) == 0 || managedBulkUserDeleteState(t, f, resourceID, userID) != beforeResume {
		t.Fatal("restart could not settle the admitted Group through the original exact withdrawal without repeating it", err)
	}
	var response struct {
		Operations []struct{ Method, Status string }
	}
	if err := json.Unmarshal(wire, &response); err != nil || len(response.Operations) != 2 ||
		response.Operations[0].Method != "DELETE" || response.Operations[0].Status != "204" ||
		response.Operations[1].Method != "POST" || response.Operations[1].Status != "201" {
		t.Fatal("restarted graph lost the two original ordered results", err)
	}
}

func managedBulkUserDeleteFixture(t *testing.T, extraSources ...migrations.Source) (*managedDeletionVerifierFixture, ConnectionCreateResult, scim.Response, string, string) {
	t.Helper()
	v := newManagedDeletionBulkPreparationFixture(t)
	f := v.f
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 83})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 84})
	installSource(t, f.ctx, f.pool, organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 85})
	for _, source := range extraSources {
		installSource(t, f.ctx, f.pool, source)
	}
	connection, err := v.service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-bulk-user-delete", "managed-bulk-user-delete-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed bearer for native Bulk User deletion", err)
	}
	created, err := v.service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, IdempotencyKey: "managed-bulk-user-delete-person", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"managed-bulk-user-delete-person"}`),
	})
	if err != nil || created.Status != 201 {
		t.Fatal("provision actual native User in the issued managed connection scope", err)
	}
	resourceID := parseNativeUser(t, created).ID
	scope := connection.Connection.Scope()
	var userID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(f.tenant), string(f.organization), string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID).Scan(&userID); err != nil {
		t.Fatal("read exact managed resource-to-identity binding", err)
	}
	return v, connection, created, resourceID, userID
}

func managedBulkUserDeleteRequest(t *testing.T, connection ConnectionCreateResult, created scim.Response, resourceID string, includeGroup bool) scim.BulkRequest {
	t.Helper()
	operations := []map[string]any{}
	if includeGroup {
		operations = append(operations, map[string]any{"method": "POST", "path": "/Groups", "bulkId": "managed-delete-group", "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed deletion sibling"}`)})
	}
	operations = append(operations, map[string]any{"method": "DELETE", "path": "/Users/" + resourceID, "version": created.ETag})
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"}, "Operations": operations})
	if err != nil {
		t.Fatal("encode original Group and conditional User deletion children", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("managed-bulk-user-delete-original"))
	if err != nil {
		t.Fatal(err)
	}
	return scim.BulkRequest{Credential: connection.Bearer, Body: body, IdempotencyKey: &key}
}

func managedBulkUserDeleteState(t *testing.T, f *managedConnectionAdminFixture, resourceID, userID string) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'projection',(SELECT to_jsonb(s) FROM scim.users s WHERE tenant_id=$1 AND resource_id=$2),
 'identity',(SELECT to_jsonb(u) FROM identity.users u WHERE tenant_id=$1 AND user_id=$3),
 'membership',(SELECT to_jsonb(m) FROM organization.memberships m WHERE tenant_id=$1 AND organization_id=$4 AND user_id=$3),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY provider_id,connection_id,resource_id) FROM organization.directory_membership_grants g WHERE tenant_id=$1 AND organization_id=$4 AND user_id=$3),
 'organization',(SELECT to_jsonb(o) FROM organization.organizations o WHERE tenant_id=$1 AND organization_id=$4))::text`, string(f.tenant), resourceID, userID, string(f.organization)).Scan(&state); err != nil {
		t.Fatal("snapshot exact native User, identity, membership and directory contributions", err)
	}
	return state
}
