//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

const userCycleExtension = "urn:example:bulk:user-cycle"

const userCycleBulk = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[` +
	`{"method":"POST","path":"/Groups","bulkId":"group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Cyclic team","members":[{"type":"User","value":"bulkId:user"}]}},` +
	`{"method":"POST","path":"/Users","bulkId":"user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:example:bulk:user-cycle"],"userName":"MixedBulkUser","displayName":"Original mixed User","active":true,"urn:example:bulk:user-cycle":{"team":"bulkId:group"}}}]}`

func userCycleFixture(t *testing.T) (*nativeFixture, *BulkService) {
	t.Helper()
	extensions := []scim.Schema{{ID: userCycleExtension, Name: "UserCycle", Attributes: []scim.Attribute{{Name: "team", Type: "reference", Mutability: "readWrite", Returned: "default", Uniqueness: "none"}}}}
	f, bulk, _ := bulkUserExtensionFixture(t, extensions)
	request := BulkAdmissionRequest{Credential: f.bearer, Body: []byte(userCycleBulk)}
	if _, err := bulk.Admit(f.ctx, request); protocolStatus(err) != 501 {
		t.Fatal("ordinary Bulk must not select User cycles", err)
	}
	return f, bulk.WithUserCreateCycles()
}

func TestNativeUserGroupBulkCycleMalformedUserFailedExternalPreservesOriginalCommand(t *testing.T) {
	f, bulk := userCycleFixture(t)
	missing, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(userCycleBulk), &document); err != nil {
		t.Fatal(err)
	}
	operations := document["Operations"].([]any)
	group := operations[0].(map[string]any)["data"].(map[string]any)
	group["members"] = append(group["members"].([]any), map[string]any{"type": "Group", "value": "bulkId:prior"})
	delete(operations[1].(map[string]any)["data"].(map[string]any), "userName")
	prior := map[string]any{"method": "POST", "path": "/Groups", "bulkId": "prior", "data": map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "Denied prior", "members": []any{map[string]any{"type": "User", "value": string(missing)}}}}
	document["Operations"] = append([]any{prior}, operations...)
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: f.bearer, Body: body}
	admitted, err := bulk.Admit(f.ctx, request)
	if err != nil {
		t.Fatal("admit the malformed User cycle with a typed external dependency", err)
	}
	if result, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || result.Code != 400 || result.Status != scim.BulkChildFailed {
		t.Fatal("retain the genuine failed external predecessor", result, err)
	}

	// Inspect the exact prepared fallback before it reserves a command, so the
	// original operation, schema and lifecycle cannot silently change together.
	graph := bulk.executor()
	parent, plan, err := graph.admitGraph(f.ctx, request, nil)
	if err != nil {
		t.Fatal(err)
	}
	parent.original = parent.bulkExecutionOriginal()
	rows, err := parent.bulk.childRows()
	if err != nil {
		t.Fatal(err)
	}
	members := []*bulkChildExecution{newBulkChildExecution(parent.original, rows[1], scim.GroupCreate, rows[1].Resource, ""), newBulkChildExecution(parent.original, rows[2], scim.UserCreate, rows[2].Resource, "")}
	cycle, err := newBulkCycleDependency(members)
	if err != nil || cycle == nil {
		t.Fatal("retain the exact failed predecessor cycle", err)
	}
	child := members[1]
	child.cycle = &groupCreateCycleMember{externalFailure: cycle}
	allocated := map[int]string{0: rows[0].Resource, 1: rows[1].Resource, 2: rows[2].Resource}
	resolved, err := plan.ResolveOperation(2, allocated)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(resolved.Data)
	prepared, err := graph.prepareGroupCycleChild(f.ctx, request, parent, child, resolved)
	if err != nil {
		t.Fatal("prepare the malformed User's no-effect dependency settlement", err)
	}
	spec, ok := prepared.command.Feature()
	if !ok || spec.Operation != userOperation() || spec.Binding.OperationID != string(scim.UserCreate) || spec.Binding.SchemaID != userOperation().SchemaID || spec.Binding.CommandID != child.original.Command || prepared.lifecycle().EventType != "identity.scim.user_created.v1" {
		t.Fatal("rejected User was relabeled as another operation, schema or lifecycle")
	}

	for _, ordinal := range []int{2, 1, 2} {
		if result, err := bulk.ExecuteChild(f.ctx, request, ordinal); err != nil || result.Status != scim.BulkChildFailed || result.Code != 424 {
			t.Fatal("settle and replay the whole failed component", ordinal, result, err)
		}
	}
	var purpose string
	var users, groups, committed, lifecycle int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT purpose FROM identity.commands c JOIN scim.bulk_children b ON c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64') WHERE b.parent_id=$1 AND b.ordinal=2 AND c.state='aborted'),
 (SELECT count(*) FROM identity.users),(SELECT count(*) FROM scim.groups),
 (SELECT count(*) FROM identity.commands c JOIN scim.bulk_children b ON c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64') WHERE b.parent_id=$1 AND c.state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN scim.bulk_children b ON o.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64') WHERE b.parent_id=$1)`, string(admitted.CommandID)).Scan(&purpose, &users, &groups, &committed, &lifecycle); err != nil || purpose != string(scim.UserCreate) || users != 0 || groups != 0 || committed != 0 || lifecycle != 0 {
		t.Fatal("dependency settlement changed original User custody or leaked effects", purpose, users, groups, committed, lifecycle, err)
	}
}

func TestNativeUserGroupBulkCycleCommitsTogetherAndReplays(t *testing.T) {
	for _, ordinal := range []int{0, 1} {
		t.Run(string(rune('0'+ordinal)), func(t *testing.T) {
			f, bulk := userCycleFixture(t)
			request := BulkAdmissionRequest{Credential: f.bearer, Body: []byte(userCycleBulk)}
			parent, err := bulk.Admit(f.ctx, request)
			if err != nil || parent.ChildCount != 2 {
				t.Fatal("admit the User-containing cyclic SCC", err)
			}
			group, user := originalBulkChild(t, f, parent, 0), originalBulkChild(t, f, parent, 1)
			if result, err := bulk.ExecuteChild(f.ctx, request, ordinal); err != nil || result.Status != scim.BulkChildSucceeded {
				t.Fatal("one invocation must commit the complete User/Group SCC", result, err)
			}
			var succeeded, users, groups int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.bulk_children WHERE parent_id=$1 AND cyclic AND status='succeeded'),(SELECT count(*) FROM scim.users),(SELECT count(*) FROM scim.groups)`, string(parent.CommandID)).Scan(&succeeded, &users, &groups); err != nil || succeeded != 2 || users != 1 || groups != 1 {
				t.Fatal("projections and checkpoints must become visible together", succeeded, users, groups, err)
			}
			groupResult, err := bulk.ExecuteChild(f.ctx, request, 0)
			if err != nil {
				t.Fatal(err)
			}
			projection := requireCommittedBulkChild(t, f, parent, 0, group, groupResult)
			members := projection.Attributes["members"].([]any)
			if members[0].(map[string]any)["value"] != user.resource {
				t.Fatal("Group lost its preallocated User reference")
			}
			userResult, err := bulk.ExecuteChild(f.ctx, request, 1)
			if err != nil {
				t.Fatal(err)
			}
			requireCommittedMixedBulkUser(t, f, parent, user, userResult)
			var wire []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT resource FROM scim.users WHERE resource_id=$1`, user.resource).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var resource scim.Resource
			if json.Unmarshal(wire, &resource) != nil || resource.Attributes[userCycleExtension].(map[string]any)["team"] != "Groups/"+group.resource {
				t.Fatal("User extension lost its resolved Group reference")
			}
			before, err := bulk.ReadResult(f.ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			for index, expected := range []scim.BulkChildResult{groupResult, userResult} {
				if replay, err := bulk.ExecuteChild(f.ctx, request, index); err != nil || replay != expected {
					t.Fatal("exact replay changed the original result", replay, err)
				}
			}
			if after, err := bulk.ReadResult(f.ctx, request); err != nil || !bytes.Equal(before, after) {
				t.Fatal("exact replay changed the terminal wire result", err)
			}
			requireCommittedBulkChild(t, f, parent, 0, group, groupResult)
			requireCommittedMixedBulkUser(t, f, parent, user, userResult)
		})
	}
}

func TestNativeUserGroupBulkCycleMemberDenialRollsBackWholeSCC(t *testing.T) {
	f, bulk := userCycleFixture(t)
	missing, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(userCycleBulk, `"value":"bulkId:user"}`, `"value":"bulkId:user"},{"type":"User","value":"`+string(missing)+`"}`, 1)
	// Put the User first so the Group's denial must discard an already staged
	// authoritative User and projection, rather than merely prevent their write.
	var document map[string]any
	if err := json.Unmarshal([]byte(body), &document); err != nil {
		t.Fatal(err)
	}
	operations := document["Operations"].([]any)
	operations[0], operations[1] = operations[1], operations[0]
	wire, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: f.bearer, Body: wire}
	parent, err := bulk.Admit(f.ctx, request)
	if err != nil {
		t.Fatal("admit the exact cyclic graph before member existence validation", err)
	}
	user := originalBulkChild(t, f, parent, 0)
	for _, ordinal := range []int{1, 0, 1} {
		if result, err := bulk.ExecuteChild(f.ctx, request, ordinal); err != nil || result.Status != scim.BulkChildFailed || result.Code != 424 {
			t.Fatal("retain the complete failed SCC without partial effects", result, err)
		}
	}
	var users, groups, failures, failedCount int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.users),(SELECT count(*) FROM scim.groups),(SELECT count(*) FROM scim.bulk_children WHERE parent_id=$1 AND status='failed' AND result_code=424),(SELECT failed_count FROM scim.bulk_requests WHERE parent_id=$1)`, string(parent.CommandID)).Scan(&users, &groups, &failures, &failedCount); err != nil || users != 0 || groups != 0 || failures != 2 || failedCount != 2 {
		t.Fatal("denied SCC leaked projections or miscounted original failures", users, groups, failures, failedCount, err)
	}
	var authoritative, attributes, committed, lifecycle int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.user_attributes WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.commands c JOIN scim.bulk_children b ON c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64') WHERE b.parent_id=$3 AND c.state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN scim.bulk_children b ON o.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64') WHERE b.parent_id=$3)`, string(f.config.Scope.TenantID), user.resource, string(parent.CommandID)).Scan(&authoritative, &attributes, &committed, &lifecycle); err != nil || authoritative != 0 || attributes != 0 || committed != 0 || lifecycle != 0 {
		t.Fatal("denied SCC leaked authoritative User data or committed child effects", authoritative, attributes, committed, lifecycle, err)
	}
}
