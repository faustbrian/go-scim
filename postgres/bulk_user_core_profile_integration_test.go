//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestNativeBulkCoreProfileKeepsNewAddressDataUnselected(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH"} {
		t.Run(method, func(t *testing.T) {
			f, bulk, _ := mixedUserMutationFixture(t)
			expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
			bulk = bulk.WithTypedValidation()
			id := createNativeNamed(t, f, "BulkCoreAddressTarget", "Unchanged")
			before := readMixedMutationUser(t, f, id)
			operation := map[string]any{"method": method, "path": "/Users/" + id, "version": before.ETag,
				"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"BulkCoreAddressTarget","addresses":[{"country":"FI"}]}`)}
			kind := "invalidValue"
			if method == "POST" {
				operation["path"], operation["bulkId"] = "/Users", "new-address"
				delete(operation, "version")
				operation["data"] = json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"MustNotCreateBulkAddress","addresses":[{"country":"FI"}]}`)
			}
			if method == "PATCH" {
				operation["data"] = json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","value":{"addresses":[{"country":"FI"}]}}]}`)
				kind = "invalidPath"
			}
			request := mixedUserMutationRequest(t, f, []map[string]any{operation})
			parent, err := bulk.Admit(f.ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: kind}
			for range 2 {
				if result, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || result != want {
					t.Fatal("existing Bulk profile silently enabled new addresses data", result, err)
				}
			}
			if state := readDependencyCutoffChild(t, f, parent, 0); state.status != "failed" || state.receipts != 1 || state.audits != 1 || state.committed != 0 || state.outbox != 0 {
				t.Fatal("unselected address data retained mutation effects", state)
			}
			if after := readMixedMutationUser(t, f, id); after.ETag != before.ETag || !bytes.Equal(after.Body, before.Body) {
				t.Fatal("unselected Bulk data changed the original User")
			}
		})
	}
}

func TestNativeBulkCoreProfileRetainsHistoricalAddressPathResults(t *testing.T) {
	for _, schema := range []uint8{bulkPreparationLegacy, bulkPreparationAuditAdmit, bulkPreparationResourceSchemas} {
		for _, terminal := range []bool{false, true} {
			t.Run(fmt.Sprintf("schema%d/terminal=%t", schema, terminal), func(t *testing.T) {
				f, bulk, _ := mixedUserMutationFixture(t)
				expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
				bulk = bulk.WithTypedValidation()
				id := createNativeNamed(t, f, "HistoricalAddressTarget", "Unchanged")
				before := readMixedMutationUser(t, f, id)
				request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": before.ETag,
					"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"addresses","value":[{"country":"FI"}]}]}`)}})
				plan, err := scim.ParseBulk(request.Body, nil, scim.DefaultBulkPolicy(), f.config.Limits)
				if err != nil || plan.Operations()[0].Error == nil || plan.Operations()[0].Error.SCIMType() != "invalidPath" {
					t.Fatal("historical address child must retain its exact invalidPath plan", err)
				}
				legacy, binding, wire, fields := retainBulkUpgradePreparation(t, f, bulk.executor(), request, schema)
				legacy.bulk.retainTypedValidation = true
				if schema == bulkPreparationResourceSchemas {
					legacy.bulk.planner = bulkPlannerResourceSchemas
				}
				if err := legacy.restoreBulkRequest(f.ctx, binding, wire, fields); err != nil {
					t.Fatal("restore authentic original core-only preparation", err)
				}
				original := BulkAdmission{CommandID: legacy.original.Command, ChildCount: 1, ResponseMaximumBytes: legacy.bulk.maximum}
				allocations := slices.Clone(legacy.bulk.allocation)
				commitment, ciphertext := readLegacyBulkPreparation(t, f, original.CommandID)
				if result, err := legacy.execute(f.ctx); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("retain original parent through the real native owner", err)
				}
				want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidPath"}
				if terminal {
					rows, err := legacy.bulk.childRows()
					if err != nil {
						t.Fatal(err)
					}
					if result, err := bulk.executor().executeAdmittedBulkChild(f.ctx, request, legacy, plan, rows, 0); err != nil || result != want {
						t.Fatal("retain original typed address denial", result, err)
					}
				}
				var originalResponse []byte
				for range 2 {
					if admitted, err := bulk.Admit(f.ctx, request); err != nil || admitted != original {
						t.Fatal("ordinary addresses changed retained Bulk admission/bound", err)
					}
					if result, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || result != want {
						t.Fatal("ordinary addresses reinterpreted a formerly invalid Bulk child", result, err)
					}
					response, err := bulk.ReadResult(f.ctx, request)
					if err != nil || len(response) == 0 {
						t.Fatal(err)
					}
					if originalResponse == nil {
						originalResponse = response
					} else if !bytes.Equal(response, originalResponse) {
						t.Fatal("historical Bulk address denial response changed")
					}
					identityAfter, ciphertextAfter := readLegacyBulkPreparation(t, f, original.CommandID)
					if !bytes.Equal(commitment, identityAfter) || !bytes.Equal(ciphertext, ciphertextAfter) {
						t.Fatal("historical preparation was replaced")
					}
					requireLegacyBulkAllocations(t, f, original.CommandID, allocations)
					if after := readMixedMutationUser(t, f, id); after.ETag != before.ETag || !bytes.Equal(after.Body, before.Body) {
						t.Fatal("historical address denial changed ordinary User state")
					}
				}
			})
		}
	}
}
