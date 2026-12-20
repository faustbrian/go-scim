//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func createBulkEmploymentTarget(t *testing.T, f *nativeFixture, name string) scim.Response {
	t.Helper()
	body := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q,"title":"Engineer","userType":"Contractor","addresses":[{"country":"FI","locality":"Espoo"}]}`, name)
	out, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", Body: []byte(body)})
	if err != nil || out.Status != 201 {
		t.Fatal("seed genuine ordinary employment target", err)
	}
	return out
}

func TestNativeBulkUserEmploymentSelectedMutationAndRestart(t *testing.T) {
	f, original, _ := mixedUserMutationFixture(t)
	bulk := original.WithUserEmployment()
	seeds := make([]scim.Response, 3)
	ids := make([]string, len(seeds))
	for i := range seeds {
		seeds[i] = createBulkEmploymentTarget(t, f, fmt.Sprintf("EmploymentTarget%d", i))
		ids[i] = parseNativeUser(t, seeds[i]).ID
	}
	request := mixedUserMutationRequest(t, f, []map[string]any{
		{"method": "POST", "path": "/Users", "bulkId": "employment-create", "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"EmploymentCreated","title":"Engineer","userType":"Employee","addresses":[{"country":"FI"}]}`)},
		{"method": "PUT", "path": "/Users/" + ids[0], "version": seeds[0].ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"EmploymentReplaced","title":"Consultant"}`)},
		{"method": "PATCH", "path": "/Users/" + ids[1], "version": seeds[1].ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Principal Engineer"},{"op":"replace","path":"userType","value":"Employee"}]}`)},
		{"method": "DELETE", "path": "/Users/" + ids[2], "version": seeds[2].ETag},
	})
	parent, err := bulk.Admit(f.ctx, request)
	if err != nil || parent.ChildCount != 4 {
		t.Fatal("admit explicit employment-aware Bulk without executing children", err)
	}
	commitment, ciphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
	for i, id := range ids {
		if got := readMixedMutationUser(t, f, id); got.ETag != seeds[i].ETag || !bytes.Equal(got.Body, seeds[i].Body) {
			t.Fatal("admission executed an employment child")
		}
	}
	results := make([]scim.BulkChildResult, 4)
	for ordinal, code := range []int{201, 200, 200, 204} {
		result, err := bulk.ExecuteChild(f.ctx, request, ordinal)
		if err != nil || result.Status != scim.BulkChildSucceeded || result.Code != code || result.ResourceID == "" {
			t.Fatal("selected employment child failed", ordinal, result, err)
		}
		results[ordinal] = result
	}
	created := readMixedMutationUser(t, f, results[0].ResourceID)
	replaced := readMixedMutationUser(t, f, ids[0])
	patched := readMixedMutationUser(t, f, ids[1])
	if !bytes.Contains(created.Body, []byte(`"title":"Engineer"`)) || !bytes.Contains(created.Body, []byte(`"userType":"Employee"`)) ||
		!bytes.Contains(replaced.Body, []byte(`"title":"Consultant"`)) || bytes.Contains(replaced.Body, []byte(`"userType"`)) ||
		!bytes.Contains(patched.Body, []byte(`"title":"Principal Engineer"`)) || !bytes.Contains(patched.Body, []byte(`"userType":"Employee"`)) {
		t.Fatal("ordinary reads lost employment Bulk state or replacement omission")
	}
	if out, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: f.bearer, ResourceID: ids[2]}); protocolStatus(err) != 404 || len(out.Body) != 0 {
		t.Fatal("selected delete did not retire the employment projection", err)
	}
	wire, err := bulk.ReadResult(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	for _, unselected := range []*BulkService{original, original.WithUserAddresses()} {
		if out, err := unselected.ExecuteBulk(f.ctx, request); protocolStatus(err) != 503 || len(out) != 0 {
			t.Fatal("unselected reader reinterpreted Schema5 custody", err)
		}
	}
	restarted, err := NewBulkService(groupsOnPool(t, f, f.pool), scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	restarted = restarted.WithUserEmployment()
	if replay, err := restarted.ExecuteBulk(f.ctx, request); err != nil || !bytes.Equal(replay, wire) {
		t.Fatal("selected restart changed original terminal response", err)
	}
	for ordinal, want := range results {
		if got, err := restarted.ExecuteChild(f.ctx, request, ordinal); err != nil || got != want {
			t.Fatal("selected restart changed or repeated an original child", ordinal, got, err)
		}
	}
	afterCommitment, afterCiphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
	if !bytes.Equal(commitment, afterCommitment) || !bytes.Equal(ciphertext, afterCiphertext) {
		t.Fatal("selected restart replaced original preparation")
	}
	requireMixedUserMutationEffects(t, f, parent, results)
}

func TestNativeBulkUserEmploymentRetainsFrozenPreparations(t *testing.T) {
	for _, schema := range []uint8{bulkPreparationLegacy, bulkPreparationAuditAdmit, bulkPreparationResourceSchemas, bulkPreparationUserAddresses} {
		for _, checkpoint := range []string{"prepared", "terminal"} {
			t.Run(fmt.Sprintf("schema%d/%s", schema, checkpoint), func(t *testing.T) {
				f, base, _ := mixedUserMutationFixture(t)
				expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
				base = base.WithTypedValidation()
				id := createNativeNamed(t, f, "RetainedEmploymentDenial", "Unchanged")
				before := readMixedMutationUser(t, f, id)
				request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": before.ETag,
					"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"title","value":"Must remain denied"}]}`)}})
				legacy, binding, sealed, fields := retainBulkUpgradePreparation(t, f, base.executor(), request, schema)
				legacy.bulk.retainTypedValidation = true
				if schema == bulkPreparationResourceSchemas {
					legacy.bulk.planner = bulkPlannerResourceSchemas
				} else if schema == bulkPreparationUserAddresses {
					// title is invalid in both historical cores; the complete graph
					// and response bound are identical for this original request.
					legacy.bulk.planner = bulkPlannerUserAddresses
				}
				if err := legacy.restoreBulkRequest(f.ctx, binding, sealed, fields); err != nil {
					t.Fatal("restore genuine original sealed preparation", err)
				}
				parent := BulkAdmission{CommandID: legacy.original.Command, ChildCount: 1, ResponseMaximumBytes: legacy.bulk.maximum}
				commitment, ciphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
				want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidPath"}
				if checkpoint == "terminal" {
					if receipt, err := legacy.execute(f.ctx); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal(err)
					}
					plan, err := scim.ParseBulk(request.Body, nil, scim.DefaultBulkPolicy(), f.config.Limits)
					if err != nil {
						t.Fatal(err)
					}
					rows, err := legacy.bulk.childRows()
					if err != nil {
						t.Fatal(err)
					}
					if result, err := base.executor().executeAdmittedBulkChild(f.ctx, request, legacy, plan, rows, 0); err != nil || result != want {
						t.Fatal("retain the genuine original invalidPath result", result, err)
					}
				}
				selected := base.WithUserEmployment()
				for range 2 {
					if got, err := selected.Admit(f.ctx, request); err != nil || got != parent {
						t.Fatal("employment selector changed retained parent or response bound", err)
					}
					if got, err := selected.ExecuteChild(f.ctx, request, 0); err != nil || got != want {
						t.Fatal("employment selector reinterpreted an original invalid path", got, err)
					}
				}
				afterCommitment, afterCiphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
				if !bytes.Equal(commitment, afterCommitment) || !bytes.Equal(ciphertext, afterCiphertext) {
					t.Fatal("employment selector replaced historical preparation")
				}
				if after := readMixedMutationUser(t, f, id); after.ETag != before.ETag || !bytes.Equal(after.Body, before.Body) {
					t.Fatal("historically invalid employment child changed its target")
				}
			})
		}
	}
}

func TestNativeBulkUserEmploymentDenialsPreserveOrdinaryTarget(t *testing.T) {
	f, base, _ := mixedUserMutationFixture(t)
	expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
	bulk := base.WithTypedValidation().WithUserEmployment()
	seed := createBulkEmploymentTarget(t, f, "DeniedEmploymentTarget")
	id := parseNativeUser(t, seed).ID
	request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": seed.ETag,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Must roll back"},{"op":"replace","path":"userType","value":false}]}`)}})
	foreign := request
	foreign.Credential = authentication.NewBearerCredential("not-the-configured-employment-bearer")
	if out, err := bulk.ExecuteBulk(f.ctx, foreign); protocolStatus(err) != 401 || len(out) != 0 {
		t.Fatal("selected employment Bulk disclosed to another credential", err)
	}
	f.deny.Store(true)
	if out, err := bulk.ExecuteBulk(f.ctx, request); protocolStatus(err) != 403 || len(out) != 0 {
		t.Fatal("selected employment Bulk bypassed current policy", err)
	}
	f.deny.Store(false)
	want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidValue"}
	if result, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || result != want {
		t.Fatal("malformed employment child did not retain typed atomic denial", result, err)
	}
	if after := readMixedMutationUser(t, f, id); after.ETag != seed.ETag || !bytes.Equal(after.Body, seed.Body) {
		t.Fatal("denied employment child changed ordinary data or version")
	}
}

func TestNativeBulkUserEmploymentRecoversAddressCustodyBeforeCurrentOverflow(t *testing.T) {
	f, _, _ := mixedUserMutationFixture(t)
	expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
	responsePolicy := scim.DefaultBulkResponsePolicy()
	responsePolicy.MaxBytes = 16384
	base, err := NewBulkService(groupsOnPool(t, f, f.pool), scim.DefaultBulkPolicy(), responsePolicy)
	if err != nil {
		t.Fatal(err)
	}
	base = base.WithTypedValidation().WithUserAddresses()
	id := createNativeNamed(t, f, "EmploymentOverflowTarget", "Unchanged")
	before := readMixedMutationUser(t, f, id)
	operations := make([]map[string]any, 12)
	for i := range operations {
		operations[i] = map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": before.ETag,
			"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"title","value":"Engineer"}]}`)}
	}
	request := mixedUserMutationRequest(t, f, operations)
	parent, err := base.Admit(f.ctx, request)
	if err != nil {
		t.Fatal("retain the genuine Schema4 error-only parent", err)
	}
	selected := base.WithUserEmployment()
	prepared, err := selected.executor().prepareBulkGraph(f.ctx, request, nil, nil)
	if err != nil || protocolStatus(prepared.denial) != 413 {
		t.Fatal("fixture did not reach new employment success-bound overflow", err)
	}
	if got, err := selected.Admit(f.ctx, request); err != nil || got != parent {
		t.Fatal("new overflow displaced original address-only admission", err)
	}
	if wire, err := selected.ExecuteBulk(f.ctx, request); err != nil || len(wire) == 0 {
		t.Fatal("new overflow could not resume original error-only parent", err)
	}
	var beforeMappings, afterMappings int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&beforeMappings); err != nil {
		t.Fatal(err)
	}
	fresh := request
	fresh.Body = bytes.ReplaceAll(request.Body, []byte("Engineer"), []byte("Consultant"))
	if got, err := selected.Admit(f.ctx, fresh); protocolStatus(err) != 413 || got != (BulkAdmission{}) {
		t.Fatal("fresh overflow acquired fallback custody", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&afterMappings); err != nil || afterMappings != beforeMappings {
		t.Fatal("fresh overflow allocated canonical request custody", err)
	}
	if after := readMixedMutationUser(t, f, id); after.ETag != before.ETag || !bytes.Equal(after.Body, before.Body) {
		t.Fatal("overflow recovery executed formerly invalid employment data")
	}
}
