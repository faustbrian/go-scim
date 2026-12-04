//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionBulkUserReplaceResumesGroupAfterCommittedWithdrawal(t *testing.T) {
	v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t, organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86})
	f := v.f
	scope := connection.Connection.Scope()
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
	request := managedBulkUserReplaceRequest(t, connection, created.ETag, resourceID,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedBulkReplacedPerson","active":false}`, true)
	policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}}
	calls := 0
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		calls++
		assertManagedGroupCreateClient(t, f, ctx, client)
		return nil
	}
	snapshot := func() string {
		return managedGroupCreateState(t, f) + snapshotManagedDeletionBulkPreparationCustody(t, v) +
			managedBulkUserDeleteState(t, f, resourceID, userID)
	}
	before := snapshot()
	for _, selection := range []struct {
		name string
		run  func() ([]byte, error)
	}{
		{name: "Group-only", run: func() ([]byte, error) {
			return v.service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy.Group, admit)
		}},
		{name: "Group-and-DELETE", run: func() ([]byte, error) {
			return v.service.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, policy.Group, admit)
		}},
		{name: "explicit-POST-and-DELETE", run: func() ([]byte, error) {
			legacy := policy
			legacy.UserCreate, legacy.UserDelete = true, true
			return v.service.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, legacy, admit)
		}},
	} {
		beforeCalls := calls
		wire, err := selection.run()
		if protocolStatus(err) != 501 || len(wire) != 0 || calls != beforeCalls+1 || snapshot() != before {
			t.Fatal("existing managed Bulk selection must stay closed to PUT without retaining effects", selection.name, err)
		}
	}

	native, err := v.service.loadManagedProvisioning(f.ctx, f.tenant, connection.Bearer)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, policy.Group.MaximumMembers)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := NewGroupBulkService(groups, policy.Group.Request, policy.Group.Response)
	if err != nil {
		t.Fatal(err)
	}
	graph.managedUserReplace = true
	prepared, err := graph.prepareBulkGraph(f.ctx, BulkAdmissionRequest(request), nil, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
	if err != nil {
		t.Fatal("prepare the genuine ordered PUT then Group graph", err)
	}
	if err := graph.commitBulkGraph(f.ctx, prepared, request.IdempotencyKey); err != nil {
		t.Fatal("admit the original graph without executing its children", err)
	}
	parent := prepared.phase
	rows, err := parent.bulk.childRows()
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := graph.executeAdmittedBulkChild(f.ctx, BulkAdmissionRequest(request), parent, prepared.plan, rows, 0)
	if err != nil || replaced.Status != scim.BulkChildSucceeded || replaced.Code != 200 || replaced.ResourceID != resourceID || !nativeVersion(replaced.Version) || replaced.Version == created.ETag ||
		parent.admission.organization.Version != parent.original.Admission.OrganizationVersion+1 {
		t.Fatal("original inactive PUT child must commit one exact last-source withdrawal and acknowledge its organization successor", err)
	}
	checkpoints, err := parent.readBulkCheckpoints(f.ctx)
	if !errors.Is(err, scim.ErrBulkIncomplete) || len(checkpoints) != 2 || checkpoints[0] != replaced || checkpoints[1] != (scim.BulkChildResult{}) {
		t.Fatal("the later Group must remain admitted at the deliberate restart boundary", err)
	}
	var sourceActive, memberActive, identityActive bool
	var sourceVersion, authorityVersion, effectCount int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.active,g.version,m.state='active',m.authorization_version,i.status='active',
 (SELECT count(*) FROM organization.command_effects e WHERE e.command_id=$7 AND e.tenant_id=g.tenant_id AND e.organization_id=g.organization_id
  AND e.user_id=g.user_id AND e.operation=$8 AND e.directory_org_before=$9 AND e.directory_org_after=$10)
 FROM organization.directory_membership_grants g
 JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
 JOIN identity.users i USING(tenant_id,user_id)
 WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6`,
		string(f.tenant), string(scope.OrganizationID), userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID,
		string(rows[0].Command), string(scim.UserReplace), parent.original.Admission.OrganizationVersion, parent.admission.organization.Version).Scan(
		&sourceActive, &sourceVersion, &memberActive, &authorityVersion, &identityActive, &effectCount); err != nil || sourceActive || sourceVersion != 2 || memberActive || authorityVersion != 2 || !identityActive || effectCount != 1 {
		t.Fatal("the original PUT must retain exactly one source-bound organization effect, retire its last grant and preserve global identity", err)
	}
	read, err := v.service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: resourceID})
	if err != nil || read.Status != 200 || read.ETag != replaced.Version {
		t.Fatal("the committed inactive PUT must remain readable at its exact child version", err)
	}
	projection := parseNativeUser(t, read)
	if projection.Active == nil || *projection.Active || projection.UserName != "ManagedBulkReplacedPerson" || projection.Meta.Created != parseNativeUser(t, created).Meta.Created {
		t.Fatal("the original child must retain the full inactive replacement and creation metadata")
	}

	configuration, writes := v.service.config, v.service.writer().config
	configuration.Writes = &writes
	restarted, err := NewManagedConnectionService(f.pool, configuration)
	if err != nil {
		t.Fatal("reconstruct actual managed service without request-local successor state", err)
	}
	beforeResume := managedBulkUserDeleteState(t, f, resourceID, userID)
	first, err := restarted.ExecuteManagedBulkWithUserReplaceProtocol(f.ctx, f.tenant, request, policy, admit)
	if err != nil || len(first) == 0 || managedBulkUserDeleteState(t, f, resourceID, userID) != beforeResume {
		t.Fatal("restart must recover the committed PUT successor and execute the later Group without another withdrawal", err)
	}
	var response struct {
		Operations []struct {
			Method, Status, Location string
			Version                  scim.Version
		}
	}
	if err := json.Unmarshal(first, &response); err != nil || len(response.Operations) != 2 ||
		response.Operations[0].Method != "PUT" || response.Operations[0].Status != "200" || response.Operations[0].Version != replaced.Version || response.Operations[0].Location != f.config.BaseURL+"/Users/"+resourceID ||
		response.Operations[1].Method != "POST" || response.Operations[1].Status != "201" || !nativeVersion(response.Operations[1].Version) {
		t.Fatal("the resumed response must preserve original PUT then Group order and exact child versions", err)
	}
	var groupID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result_resource_id FROM scim.bulk_children WHERE parent_id=$1 AND ordinal=1 AND status='succeeded'`, string(parent.original.Command)).Scan(&groupID); err != nil || response.Operations[1].Location != f.config.BaseURL+"/Groups/"+groupID {
		t.Fatal("the later Group must retain its originally admitted resource", err)
	}
	results := []scim.BulkChildResult{replaced, {Status: scim.BulkChildSucceeded, Code: 201, ResourceID: groupID, Version: response.Operations[1].Version}}
	requireMixedUserMutationEffects(t, f.nativeFixture, BulkAdmission{CommandID: parent.original.Command, ChildCount: 2}, results)
	settled := snapshot()
	for range 2 {
		beforeCalls := calls
		replay, err := restarted.ExecuteManagedBulkWithUserReplaceProtocol(f.ctx, f.tenant, request, policy, admit)
		if err != nil || !bytes.Equal(replay, first) || calls != beforeCalls+1 || snapshot() != settled {
			t.Fatal("settled exact retry must return original ordered bytes without another projection, withdrawal, command, checkpoint, audit or event", err)
		}
	}
}

func TestManagedConnectionBulkUserReplaceActiveOmittedAndStaleDoNotWithdraw(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		active string
		stale  bool
		status string
	}{
		{name: "active", active: `,"active":true`, status: "200"},
		{name: "omitted", status: "200"},
		{name: "stale-inactive", active: `,"active":false`, stale: true, status: "412"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t, organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86})
			f, scope := v.f, connection.Connection.Scope()
			seedManagedWithdrawalMember(t, f, userID)
			seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
			version := created.ETag
			if scenario.stale {
				unrelated, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				version = scim.Version(`"` + string(unrelated) + `"`)
			}
			request := managedBulkUserReplaceRequest(t, connection, version, resourceID,
				`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedBulkReplacedPerson"`+scenario.active+`}`, false)
			policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}}
			before := managedBulkUserDeleteState(t, f, resourceID, userID)
			wire, err := v.service.ExecuteManagedBulkWithUserReplaceProtocol(f.ctx, f.tenant, request, policy, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
				assertManagedGroupCreateClient(t, f, ctx, client)
				return nil
			})
			var response struct {
				Operations []struct{ Method, Status string }
			}
			if err != nil || json.Unmarshal(wire, &response) != nil || len(response.Operations) != 1 || response.Operations[0].Method != "PUT" || response.Operations[0].Status != scenario.status {
				t.Fatal("ordinary active, omitted and stale replacement must retain their exact child result", err)
			}
			var active, memberActive bool
			var grantVersion, authorityVersion, effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.active,g.version,m.state='active',m.authorization_version,
 (SELECT count(*) FROM organization.command_effects e WHERE e.tenant_id=g.tenant_id AND e.organization_id=g.organization_id AND e.user_id=g.user_id AND e.operation=$7)
 FROM organization.directory_membership_grants g JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
 WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6`,
				string(f.tenant), string(scope.OrganizationID), userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID, string(scim.UserReplace)).Scan(
				&active, &grantVersion, &memberActive, &authorityVersion, &effects); err != nil || !active || grantVersion != 1 || !memberActive || authorityVersion != 1 || effects != 0 {
				t.Fatal("active, omitted or stale PUT must not withdraw its source or record a withdrawal successor", err)
			}
			if scenario.stale && managedBulkUserDeleteState(t, f, resourceID, userID) != before {
				t.Fatal("failed stale PUT must retain its original projection and every membership owner state")
			}
			read, err := v.service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: resourceID})
			if err != nil || read.Status != 200 {
				t.Fatal("the ordinary managed User must remain readable", err)
			}
			projection := parseNativeUser(t, read)
			if !scenario.stale {
				if projection.UserName != "ManagedBulkReplacedPerson" {
					t.Fatal("successful PUT must retain its replacement username")
				}
				if scenario.name == "active" && (projection.Active == nil || !*projection.Active) {
					t.Fatal("full PUT must retain explicit active:true")
				}
				if scenario.name == "omitted" && projection.Active != nil {
					t.Fatal("full PUT must keep omitted active absent rather than inferring false")
				}
			}
		})
	}
}

func managedBulkUserReplaceRequest(t *testing.T, connection ConnectionCreateResult, version scim.Version, resourceID, replacement string, includeGroup bool) scim.BulkRequest {
	t.Helper()
	operations := []map[string]any{{"method": "PUT", "path": "/Users/" + resourceID, "version": version, "data": json.RawMessage(replacement)}}
	if includeGroup {
		operations = append(operations, map[string]any{"method": "POST", "path": "/Groups", "bulkId": "managed-replace-group", "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed replacement sibling"}`)})
	}
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"}, "Operations": operations})
	if err != nil {
		t.Fatal("encode original conditional PUT and later Group children", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("managed-bulk-user-replace-original"))
	if err != nil {
		t.Fatal(err)
	}
	return scim.BulkRequest{Credential: connection.Bearer, Body: body, IdempotencyKey: &key}
}
