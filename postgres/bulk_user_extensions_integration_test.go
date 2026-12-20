//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func bulkUserExtensionFixture(t *testing.T, selections ...[]scim.Schema) (*nativeFixture, *BulkService, *GroupsService) {
	t.Helper()
	f, _, _ := mixedUserMutationFixture(t)
	c := f.config
	c.Scope.ConnectionID = "bulk-user-extension"
	c.Extensions = nativeUserExtension()
	if len(selections) != 0 {
		c.Extensions = selections[0]
	}
	originalConfig := c
	originalConfig.Extensions = cloneUserExtensions(c.Extensions)
	native, err := NewService(f.pool, c, f.keys)
	if err != nil {
		t.Fatal("select current immutable User extension descriptors", err)
	}
	c.Extensions[0].ID = "urn:example:mutated-after-construction"
	c.Extensions[0].Attributes[0].Name = "changed"
	if _, err := native.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal("bootstrap the exact extension connection", err)
	}
	f.service, f.config = native, originalConfig
	groups, err := NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	bulk, err := NewBulkService(groups, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	return f, bulk, groups
}

func createBulkExtensionUser(t *testing.T, f *nativeFixture) scim.Response {
	t.Helper()
	created, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", IdempotencyKey: "bulk-extension-user", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"BulkEnterprisePerson","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"Emp-42"}}`)})
	if err != nil || created.Status != 201 {
		t.Fatal("create the configured extension target through the native owner", err)
	}
	assertNativeEmployeeNumber(t, created, "Emp-42")
	return created
}

func TestNativeBulkSelectedUserExtensionPatch(t *testing.T) {
	f, bulk, _ := bulkUserExtensionFixture(t)
	created := createBulkExtensionUser(t, f)
	id := parseNativeUser(t, created).ID
	request := mixedUserMutationRequest(t, f, []map[string]any{{
		"method": "PATCH", "path": "/Users/" + id, "version": created.ETag,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"Emp-43"}]}`),
	}})
	parent, err := bulk.Admit(f.ctx, request)
	if err != nil || parent.ChildCount != 1 {
		t.Fatal("admit the selected User extension PATCH", err)
	}
	before := readMixedMutationUser(t, f, id)
	if before.ETag != created.ETag || !bytes.Equal(before.Body, created.Body) {
		t.Fatal("Bulk preflight changed the target before child execution")
	}
	result, err := bulk.ExecuteChild(f.ctx, request, 0)
	if err != nil || result.Status != scim.BulkChildSucceeded || result.Code != 200 || result.ResourceID != id || result.Version == created.ETag || !nativeVersion(result.Version) {
		t.Fatal("configured extension PATCH was rejected before native mutation", result, err)
	}
	updated := readMixedMutationUser(t, f, id)
	assertNativeEmployeeNumber(t, updated, "Emp-43")
	if updated.ETag != result.Version {
		t.Fatal("Bulk child result lost the committed extension version")
	}
	wire, err := bulk.ReadResult(f.ctx, request)
	if err != nil || len(wire) == 0 {
		t.Fatal("read the exact completed extension response", err)
	}
	restarted, err := NewBulkService(groupsOnPool(t, f, f.pool), scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if original, err := restarted.Admit(f.ctx, request); err != nil || original != parent {
		t.Fatal("reconstructed request changed its original parent", err)
	}
	if replay, err := restarted.ExecuteChild(f.ctx, request, 0); err != nil || replay != result {
		t.Fatal("reconstructed request repeated its child", replay, err)
	}
	if replay, err := restarted.ReadResult(f.ctx, request); err != nil || !bytes.Equal(replay, wire) {
		t.Fatal("reconstructed response lost its exact original bytes", err)
	}
	requireMixedUserMutationEffects(t, f, parent, []scim.BulkChildResult{result})
	after := readMixedMutationUser(t, f, id)
	if after.ETag != updated.ETag || !bytes.Equal(after.Body, updated.Body) {
		t.Fatal("exact retry changed the committed extension projection")
	}
}

func TestNativeBulkSelectedUserExtensionDenialsRetainCutoff(t *testing.T) {
	for _, scenario := range []string{"unknown User schema", "User schema on Group", "core-only User"} {
		t.Run(scenario, func(t *testing.T) {
			var f *nativeFixture
			var bulk *BulkService
			var groups *GroupsService
			var created scim.Response
			if scenario == "core-only User" {
				f, bulk, _ = mixedUserMutationFixture(t)
				id := createNativeNamed(t, f, "CoreOnlyBulkPerson", "Unchanged display")
				created = readMixedMutationUser(t, f, id)
			} else {
				f, bulk, groups = bulkUserExtensionFixture(t)
				created = createBulkExtensionUser(t, f)
			}
			expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
			bulk = bulk.WithTypedValidation()
			id := parseNativeUser(t, created).ID
			target, version := "/Users/"+id, created.ETag
			attribute := nativeEnterpriseUserSchema + ":employeeNumber"
			var group scim.Response
			if scenario == "unknown User schema" {
				attribute = "urn:example:unselected:employeeNumber"
			}
			if scenario == "User schema on Group" {
				var err error
				group, err = groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "extension-denial-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Unchanged Group"}`))
				if err != nil {
					t.Fatal(err)
				}
				target, version = "/Groups/"+groupID(t, group), group.ETag
			}
			patch, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{{"op": "replace", "path": attribute, "value": "Must not apply"}}})
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"}, "failOnErrors": 1, "Operations": []map[string]any{
				{"method": "PATCH", "path": target, "version": version, "data": json.RawMessage(patch)},
				{"method": "PATCH", "path": "/Users/" + id, "version": created.ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Must be skipped"}]}`)},
			}})
			if err != nil {
				t.Fatal(err)
			}
			request := BulkAdmissionRequest{Credential: f.bearer, Body: body}
			wire, err := bulk.ExecuteBulk(f.ctx, request)
			if err != nil {
				t.Fatal("retain the resource-specific invalidPath without rejecting its parent", err)
			}
			requirePlannerPathFailureWire(t, wire, 1, 0, 400, "invalidPath", f.config.BaseURL+target)
			if skipped, err := bulk.ExecuteChild(f.ctx, request, 1); err != nil || skipped.Status != scim.BulkChildSkipped || skipped.SkipReason != scim.BulkSkipFailOnErrors {
				t.Fatal("the failed extension child did not preserve failOnErrors", skipped, err)
			}
			if replay, err := bulk.ReadResult(f.ctx, request); err != nil || !bytes.Equal(replay, wire) {
				t.Fatal("resource-specific denial lost its retained original response", err)
			}
			after := readMixedMutationUser(t, f, id)
			if after.ETag != created.ETag || !bytes.Equal(after.Body, created.Body) {
				t.Fatal("invalid extension or skipped sibling changed the User")
			}
			if scenario == "User schema on Group" {
				after, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, groupID(t, group), "", "", ""))
				if err != nil || after.ETag != group.ETag || !bytes.Equal(after.Body, group.Body) {
					t.Fatal("User descriptors widened the Group protocol", err)
				}
			}
		})
	}
}

func TestManagedBulkSelectedUserExtensionPatch(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	f.config.Extensions = nativeUserExtension()
	service, _ := newManagedConnectionWriteFixture(t, f)
	f.config.Extensions[0].ID = "urn:example:changed-managed-template"
	aliases, err := (kernel.CanonicalSCIMBulkRequestMigrationSource{Base: kernel.CanonicalSAMLStartRequestMigrationSource{Base: nativeCanonicalFixtureHistory(f.tenant), Version: 15}, Version: 17}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range aliases {
		if step.Version() >= 15 {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the existing canonical Bulk alias history", err)
			}
		}
	}
	history, err := (BulkGroupMutationMigrationSource{Base: BulkChildExecutionMigrationSource{Base: BulkAdmissionMigrationSource{Base: GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}, Version: 43}, Version: 44}, Version: 45}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 42 {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the existing native Bulk owner history", err)
			}
		}
	}
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "bulk-extension-provider", "bulk-extension-connection"))
	if err != nil {
		t.Fatal("issue the exact managed extension connection", err)
	}
	created, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"ManagedBulkEnterprisePerson","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"Emp-42"}}`)})
	if err != nil || created.Status != 201 {
		t.Fatal("create the managed extension User", err)
	}
	id := parseNativeUser(t, created).ID
	body, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"}, "Operations": []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": created.ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"Emp-43"}]}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("managed-bulk-extension-original"))
	if err != nil {
		t.Fatal(err)
	}
	request := scim.BulkRequest{Credential: connection.Bearer, Body: body, IdempotencyKey: &key}
	policy := ManagedBulkPolicy{Group: ManagedGroupBulkPolicy{MaximumMembers: 32, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}}
	gate := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	if wire, err := service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{}, gate); protocolStatus(err) != 501 || len(wire) != 0 {
		t.Fatal("an unselected managed PATCH acquired execution authority", err)
	}
	if wire, err := service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, "foreign-tenant", request, policy, ManagedBulkUserMutations{Patch: true}, gate); protocolStatus(err) != 401 || len(wire) != 0 {
		t.Fatal("foreign tenant acquired the managed connection", err)
	}
	wire, err := service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true}, gate)
	if err != nil || len(wire) == 0 {
		t.Fatal("execute the explicitly selected managed extension PATCH", err)
	}
	read, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: id})
	if err != nil || read.ETag == created.ETag {
		t.Fatal("managed extension child did not change its exact target", err)
	}
	assertNativeEmployeeNumber(t, read, "Emp-43")
	if replay, err := service.ExecuteManagedBulkWithUserMutationsProtocol(f.ctx, f.tenant, request, policy, ManagedBulkUserMutations{Patch: true}, gate); err != nil || !bytes.Equal(replay, wire) {
		t.Fatal("managed extension replay changed its original response", err)
	}
	after, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: id})
	if err != nil || after.ETag != read.ETag || !bytes.Equal(after.Body, read.Body) {
		t.Fatal("managed replay repeated the extension write", err)
	}
}
