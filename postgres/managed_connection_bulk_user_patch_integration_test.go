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

func TestManagedConnectionBulkUserPatchResumesGroupAfterCommittedWithdrawal(t *testing.T) {
	v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t,
		organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86},
		organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 87})
	f, scope := v.f, connection.Connection.Scope()
	seedManagedWithdrawalMember(t, f, userID)
	seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
	request := managedBulkUserPatchRequest(t, connection, created.ETag, resourceID,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"ManagedBulkPatchedPerson"},{"op":"add","path":"externalId","value":"bulk-patch-original"},{"op":"replace","path":"active","value":false}]}`, true)
	policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}}
	calls := 0
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		calls++
		assertManagedGroupCreateClient(t, f, ctx, client)
		return nil
	}
	snapshot := func() string {
		return managedGroupCreateState(t, f) + snapshotManagedDeletionBulkPreparationCustody(t, v) + managedBulkUserDeleteState(t, f, resourceID, userID)
	}
	before := snapshot()
	for _, selection := range []struct {
		name string
		run  func() ([]byte, error)
	}{
		{"Group-only", func() ([]byte, error) {
			return v.service.ExecuteManagedGroupBulkProtocol(f.ctx, f.tenant, request, policy.Group, admit)
		}},
		{"Group-and-DELETE", func() ([]byte, error) {
			return v.service.ExecuteManagedGroupAndUserDeleteBulkProtocol(f.ctx, f.tenant, request, policy.Group, admit)
		}},
		{"POST-and-DELETE", func() ([]byte, error) {
			return v.service.ExecuteManagedBulkProtocol(f.ctx, f.tenant, request, ManagedBulkPolicy{Group: policy.Group, UserCreate: true, UserDelete: true}, admit)
		}},
		{"PUT-only", func() ([]byte, error) {
			return v.service.ExecuteManagedBulkWithUserReplaceProtocol(f.ctx, f.tenant, request, policy, admit)
		}},
		{"typed-PUT-only", func() ([]byte, error) {
			return v.service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Replace: true}, admit)
		}},
	} {
		priorCalls := calls
		if wire, err := selection.run(); protocolStatus(err) != 501 || len(wire) != 0 || calls != priorCalls+1 || snapshot() != before {
			t.Fatal("a selection without PATCH must stay closed without retaining effects", selection.name, err)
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
	graph.managedUserPatch = true
	prepareCtx, cancel := context.WithTimeout(f.ctx, native.config().MaximumDuration)
	prepared, err := graph.prepareBulkGraph(prepareCtx, BulkAdmissionRequest(request), nil, admit)
	cancel()
	if err != nil {
		t.Fatal("prepare genuine selected PATCH and later Group", err)
	}
	if err := graph.commitBulkGraph(f.ctx, prepared, request.IdempotencyKey); err != nil {
		t.Fatal("admit original graph without executing children", err)
	}
	parent := prepared.phase
	admitted := parent.original
	rows, err := parent.bulk.childRows()
	if err != nil {
		t.Fatal(err)
	}
	patched, err := graph.executeAdmittedBulkChild(f.ctx, BulkAdmissionRequest(request), parent, prepared.plan, rows, 0)
	if err != nil || patched.Status != scim.BulkChildSucceeded || patched.Code != 200 || patched.ResourceID != resourceID || !nativeVersion(patched.Version) || patched.Version == created.ETag || parent.admission.organization.Version != admitted.Admission.OrganizationVersion+1 || parent.original != admitted {
		t.Fatal("original inactive PATCH must retire its last source without renewing parent authority", err)
	}
	checkpoints, err := parent.readBulkCheckpoints(f.ctx)
	if !errors.Is(err, scim.ErrBulkIncomplete) || len(checkpoints) != 2 || checkpoints[0] != patched || checkpoints[1] != (scim.BulkChildResult{}) {
		t.Fatal("later Group must remain admitted at deliberate restart boundary", err)
	}
	var sourceActive, memberActive, identityActive bool
	var sourceVersion, authorityVersion, effects, standaloneKeys int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.active,g.version,m.state='active',m.authorization_version,i.status='active',
 (SELECT count(*) FROM organization.command_effects e WHERE e.command_id=$7 AND e.tenant_id=g.tenant_id AND e.organization_id=g.organization_id
  AND e.user_id=g.user_id AND e.operation=$8 AND e.directory_org_before=$9 AND e.directory_org_after=$10),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=g.tenant_id AND route_id=$8)
 FROM organization.directory_membership_grants g
 JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
 JOIN identity.users i USING(tenant_id,user_id)
 WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.member_version=1 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6`,
		string(f.tenant), string(scope.OrganizationID), userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID,
		string(rows[0].Command), string(scim.UserPatch), admitted.Admission.OrganizationVersion, parent.admission.organization.Version).Scan(
		&sourceActive, &sourceVersion, &memberActive, &authorityVersion, &identityActive, &effects, &standaloneKeys); err != nil || sourceActive || sourceVersion != 2 || memberActive || authorityVersion != 2 || !identityActive || effects != 1 || standaloneKeys != 0 {
		t.Fatal("PATCH must retain one exact source effect and preserve global identity without standalone retry custody", err)
	}
	read, err := v.service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: resourceID})
	if err != nil || read.Status != 200 || read.ETag != patched.Version {
		t.Fatal("committed inactive PATCH must retain its exact readable projection", err)
	}
	projection := parseNativeUser(t, read)
	var external struct {
		ExternalID string `json:"externalId"`
	}
	if json.Unmarshal(read.Body, &external) != nil || projection.Active == nil || *projection.Active || projection.UserName != "ManagedBulkPatchedPerson" || external.ExternalID != "bulk-patch-original" || projection.Meta.Created != parseNativeUser(t, created).Meta.Created {
		t.Fatal("PATCH must carry its complete intent and retain creation metadata")
	}
	child := parent.bulk.childExecution(admitted, rows[0], parent.bulk.children[0], parent.bulk.createTargets(), scim.UserPatch, resourceID, 0)
	retained, err := parent.readManagedBulkMutationPhase(f.ctx, child)
	if err != nil || retained.original.Admission != admitted.Admission || retained.original.ManagedWithdrawal == nil {
		t.Fatal("PATCH preparation must retain the original credentials, timestamps and deadline", err)
	}
	configuration, writes := v.service.config, v.service.writer().config
	configuration.Writes = &writes
	restarted, err := NewManagedConnectionService(f.pool, configuration)
	if err != nil {
		t.Fatal("reconstruct actual managed service without local successor state", err)
	}
	beforeResume := managedBulkUserDeleteState(t, f, resourceID, userID)
	first, err := restarted.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true}, admit)
	if err != nil || len(first) == 0 || managedBulkUserDeleteState(t, f, resourceID, userID) != beforeResume {
		t.Fatal("restart must authenticate the exact PATCH successor and execute the later Group once", err)
	}
	var response struct {
		Operations []struct {
			Method, Status, Location string
			Version                  scim.Version
		}
	}
	if err := json.Unmarshal(first, &response); err != nil || len(response.Operations) != 2 || response.Operations[0].Method != "PATCH" || response.Operations[0].Status != "200" || response.Operations[0].Version != patched.Version || response.Operations[0].Location != f.config.BaseURL+"/Users/"+resourceID || response.Operations[1].Method != "POST" || response.Operations[1].Status != "201" || !nativeVersion(response.Operations[1].Version) {
		t.Fatal("resumed response must preserve original PATCH and later Group order and exact versions", err)
	}
	var groupID string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT result_resource_id FROM scim.bulk_children WHERE parent_id=$1 AND ordinal=1 AND status='succeeded'`, string(admitted.Command)).Scan(&groupID); err != nil || response.Operations[1].Location != f.config.BaseURL+"/Groups/"+groupID {
		t.Fatal("later Group must retain its original admitted resource", err)
	}
	requireMixedUserMutationEffects(t, f.nativeFixture, BulkAdmission{CommandID: admitted.Command, ChildCount: 2}, []scim.BulkChildResult{patched, {Status: scim.BulkChildSucceeded, Code: 201, ResourceID: groupID, Version: response.Operations[1].Version}})
	settled := snapshot()
	for range 2 {
		priorCalls := calls
		replay, err := restarted.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true, Replace: true}, admit)
		if err != nil || !bytes.Equal(replay, first) || calls != priorCalls+1 || snapshot() != settled {
			t.Fatal("exact retry must retain original bytes and one projection, withdrawal, command, checkpoint, audit and event", err)
		}
	}
}

func TestManagedConnectionBulkUserPatchSelectionPreservesExistingOriginalRequests(t *testing.T) {
	v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t,
		organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86},
		organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 87})
	f := v.f
	policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}, UserCreate: true, UserDelete: true}
	gate := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	for _, operation := range []string{"group", "create", "replace", "delete"} {
		t.Run(operation, func(t *testing.T) {
			request := scim.BulkRequest{Credential: connection.Bearer}
			execute := v.service.ExecuteManagedBulkProtocol
			switch operation {
			case "group":
				request.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Groups","bulkId":"original-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Original PATCH selection Group"}}]}`)
			case "create":
				request.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"original-user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedPatchSelectionOriginal"}}]}`)
			case "replace":
				request = managedBulkUserReplaceRequest(t, connection, created.ETag, resourceID, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"ManagedPatchSelectionReplaced"}`, false)
				execute = v.service.ExecuteManagedBulkWithUserReplaceProtocol
			case "delete":
				request = managedBulkUserDeleteRequest(t, connection, created, resourceID, false)
			}
			original, err := execute(f.ctx, f.tenant, request, policy, gate)
			if err != nil || len(original) == 0 {
				t.Fatal("execute original request through existing operation selection", err)
			}
			settled := snapshotManagedDeletionBulkPreparationCustody(t, v) + managedBulkUserDeleteState(t, f, resourceID, userID)
			replay, err := v.service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Replace: true, Patch: true}, gate)
			if err != nil || !bytes.Equal(replay, original) || settled != snapshotManagedDeletionBulkPreparationCustody(t, v)+managedBulkUserDeleteState(t, f, resourceID, userID) {
				t.Fatal("enabling PATCH changed an existing request identity or repeated its effects", err)
			}
			if operation == "replace" {
				created, err = v.service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: resourceID})
				if err != nil || created.Status != 200 {
					t.Fatal("read strong original version for subsequent DELETE profile", err)
				}
			}
		})
	}
}

func TestManagedConnectionBulkUserPatchPreservesOrdinaryAndInactiveSemantics(t *testing.T) {
	for _, scenario := range []struct {
		name, operations string
		stale, inactive  bool
	}{
		{name: "ordinary", operations: `{"op":"replace","path":"userName","value":"ManagedBulkPatchedPerson"}`},
		{name: "active", operations: `{"op":"replace","path":"active","value":true}`},
		{name: "no-op", operations: `{"op":"replace","path":"userName","value":"managed-bulk-user-delete-person"}`},
		{name: "stale-inactive", operations: `{"op":"replace","path":"active","value":false}`, stale: true},
		{name: "already-inactive", operations: `{"op":"replace","path":"active","value":false},{"op":"replace","path":"userName","value":"ManagedBulkPatchedPerson"}`, inactive: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t,
				organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86},
				organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 87})
			f, scope := v.f, connection.Connection.Scope()
			gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
				assertManagedGroupCreateClient(t, f, ctx, client)
				return nil
			}
			if scenario.inactive {
				var err error
				created, err = v.service.ExecuteManagedAdmittedPatch(f.ctx, f.tenant, scim.Request{Operation: scim.UserPatch, Credential: connection.Bearer, ResourceID: resourceID, IfMatch: created.ETag, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)}, gate)
				if err != nil || created.Status != 200 {
					t.Fatal("prepare already-inactive projection through ordinary standalone PATCH", err)
				}
			}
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
			request := managedBulkUserPatchRequest(t, connection, version, resourceID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+scenario.operations+`]}`, true)
			policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}}
			before := managedBulkUserDeleteState(t, f, resourceID, userID)
			wire, err := v.service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true}, gate)
			var response struct {
				Operations []struct {
					Method, Status string
					Version        scim.Version
				}
			}
			wantStatus := "200"
			if scenario.stale {
				wantStatus = "412"
			}
			if err != nil || json.Unmarshal(wire, &response) != nil || len(response.Operations) != 2 || response.Operations[0].Method != "PATCH" || response.Operations[0].Status != wantStatus || response.Operations[1].Status != "201" {
				t.Fatal("ordinary, unchanged and stale PATCH must retain their exact outcome and allow the later Group", err)
			}
			var sourceActive, memberActive bool
			var sourceVersion, authorityVersion, effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.active,g.version,m.state='active',m.authorization_version,
 (SELECT count(*) FROM organization.command_effects e WHERE e.tenant_id=g.tenant_id AND e.organization_id=g.organization_id AND e.user_id=g.user_id AND e.operation=$7)
 FROM organization.directory_membership_grants g JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
 WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.member_version=1 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6`, string(f.tenant), string(scope.OrganizationID), userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID, string(scim.UserPatch)).Scan(&sourceActive, &sourceVersion, &memberActive, &authorityVersion, &effects); err != nil || !sourceActive || sourceVersion != 1 || !memberActive || authorityVersion != 1 || effects != 0 {
				t.Fatal("ordinary, unchanged, stale or already-inactive PATCH must retain its source without a successor", err)
			}
			if (scenario.stale || scenario.name == "no-op") && managedBulkUserDeleteState(t, f, resourceID, userID) != before {
				t.Fatal("stale or unchanged PATCH changed original projection or membership state")
			}
			if !scenario.stale && (response.Operations[0].Version == created.ETag) != (scenario.name == "no-op") {
				t.Fatal("only an unchanged PATCH may retain its original ETag")
			}
			settled := snapshotManagedDeletionBulkPreparationCustody(t, v) + managedBulkUserDeleteState(t, f, resourceID, userID)
			replay, err := v.service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true}, gate)
			if err != nil || !bytes.Equal(replay, wire) || settled != snapshotManagedDeletionBulkPreparationCustody(t, v)+managedBulkUserDeleteState(t, f, resourceID, userID) {
				t.Fatal("ordinary PATCH retry must return original bytes without another effect", err)
			}
		})
	}
}

func TestManagedConnectionBulkUserPatchPreservesIndependentMembership(t *testing.T) {
	for _, otherSource := range []bool{false, true} {
		name := "local-only"
		if otherSource {
			name = "other-source"
		}
		t.Run(name, func(t *testing.T) {
			v, connection, created, resourceID, userID := managedBulkUserDeleteFixture(t,
				organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 86},
				organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 87})
			f, scope := v.f, connection.Connection.Scope()
			seedManagedWithdrawalMember(t, f, userID)
			if otherSource {
				seedManagedWithdrawalGrant(t, f, userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID)
				seedManagedWithdrawalGrant(t, f, userID, "other-provider", "other-connection", "other-resource")
			}
			request := managedBulkUserPatchRequest(t, connection, created.ETag, resourceID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`, true)
			policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}}
			wire, err := v.service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true}, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
			if err != nil || len(wire) == 0 {
				t.Fatal("deactivating PATCH must preserve independent membership and execute later Group", err)
			}
			var memberActive, identityActive bool
			var authorityVersion, effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.state='active',m.authorization_version,i.status='active',
 (SELECT count(*) FROM organization.command_effects e WHERE e.tenant_id=m.tenant_id AND e.organization_id=m.organization_id AND e.user_id=m.user_id AND e.operation=$4 AND e.directory_org_before=e.directory_org_after)
 FROM organization.memberships m JOIN identity.users i USING(tenant_id,user_id) WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id=$3`, string(f.tenant), string(scope.OrganizationID), userID, string(scim.UserPatch)).Scan(&memberActive, &authorityVersion, &identityActive, &effects); err != nil || !memberActive || authorityVersion != 1 || !identityActive || effects != 1 {
				t.Fatal("PATCH must retain independent membership and one non-advancing organization effect", err)
			}
			if otherSource {
				var active bool
				var version int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=1 AND provider_id=$4 AND connection_id=$5 AND resource_id=$6`, string(f.tenant), string(scope.OrganizationID), userID, string(scope.ProviderID), string(scope.ProviderConnectionID), resourceID).Scan(&active, &version); err != nil || active || version != 2 {
					t.Fatal("PATCH must retire only its exact source once", err)
				}
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=1 AND provider_id='other-provider' AND connection_id='other-connection' AND resource_id='other-resource'`, string(f.tenant), string(scope.OrganizationID), userID).Scan(&active, &version); err != nil || !active || version != 1 {
					t.Fatal("PATCH changed another retained membership contribution", err)
				}
			}
		})
	}
}

func managedBulkUserPatchRequest(t *testing.T, connection ConnectionCreateResult, version scim.Version, resourceID, patch string, includeGroup bool) scim.BulkRequest {
	t.Helper()
	operations := []map[string]any{{"method": "PATCH", "path": "/Users/" + resourceID, "version": version, "data": json.RawMessage(patch)}}
	if includeGroup {
		operations = append(operations, map[string]any{"method": "POST", "path": "/Groups", "bulkId": "managed-patch-group", "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Managed PATCH sibling"}`)})
	}
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"}, "Operations": operations})
	if err != nil {
		t.Fatal("encode original conditional PATCH and later Group children", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("managed-bulk-user-patch-original"))
	if err != nil {
		t.Fatal(err)
	}
	return scim.BulkRequest{Credential: connection.Bearer, Body: body, IdempotencyKey: &key}
}
