//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestNativeBulkSelectedUserExtensionUpgradeRetainsOriginalPlanning(t *testing.T) {
	for _, checkpoint := range []string{"preparation-only", "admitted", "terminal"} {
		t.Run(checkpoint, func(t *testing.T) {
			f, bulk, _ := bulkUserExtensionFixture(t)
			expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
			bulk = bulk.WithTypedValidation()
			created := createBulkExtensionUser(t, f)
			id := parseNativeUser(t, created).ID
			request := mixedUserMutationRequest(t, f, []map[string]any{{
				"method": "PATCH", "path": "/Users/" + id, "version": created.ETag,
				"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"Must remain denied"}]}`),
			}})
			originalKey, err := identity.NewIdempotencyKey([]byte("legacy-extension-original"))
			if err != nil {
				t.Fatal(err)
			}
			request.IdempotencyKey = &originalKey
			legacy, binding, wire, fields := retainBulkUpgradePreparation(t, f, bulk.executor(), request, bulkPreparationAuditAdmit)
			legacy.bulk.retainTypedValidation = true
			if err := legacy.restoreBulkRequest(f.ctx, binding, wire, fields); err != nil {
				t.Fatal("restore genuine authenticated original nil-descriptor preparation", err)
			}
			original := BulkAdmission{CommandID: legacy.original.Command, ChildCount: len(legacy.bulk.children), ResponseMaximumBytes: legacy.bulk.maximum}
			allocations := slices.Clone(legacy.bulk.allocation)
			commitment, ciphertext := readLegacyBulkPreparation(t, f, original.CommandID)
			plan, err := scim.ParseBulk(request.Body, nil, scim.DefaultBulkPolicy(), f.config.Limits)
			if err != nil || len(plan.Operations()) != 1 || plan.Operations()[0].Error == nil || plan.Operations()[0].Error.SCIMType() != "invalidPath" {
				t.Fatal("historical owner must retain the actual original invalidPath graph", err)
			}
			response, err := scim.PreflightBulkResponse(plan, f.config.BaseURL, scim.DefaultBulkResponsePolicy())
			if err != nil || response.MaximumBytes() != original.ResponseMaximumBytes {
				t.Fatal("historical owner must retain its exact error-only response maximum", err)
			}
			current, err := bulk.executor().prepareBulkGraph(f.ctx, request, nil, nil)
			if err != nil || current.plan.Operations()[0].Error != nil || current.response.MaximumBytes() == original.ResponseMaximumBytes {
				t.Fatal("fixture must exercise distinct current valid and historical invalid plans", err)
			}
			if checkpoint != "preparation-only" {
				receipt, err := legacy.execute(f.ctx)
				if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("commit genuine original legacy parent through native owner", err)
				}
			}
			want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidPath"}
			var originalWire []byte
			if checkpoint == "terminal" {
				rows, err := legacy.bulk.childRows()
				if err != nil {
					t.Fatal(err)
				}
				if result, err := bulk.executor().executeAdmittedBulkChild(f.ctx, request, legacy, plan, rows, 0); err != nil || result != want {
					t.Fatal("retain genuine historical typed denial before upgrade replay", result, err)
				}
				var expected bytes.Buffer
				if err := response.Write(&expected, []scim.BulkChildResult{want}); err != nil {
					t.Fatal(err)
				}
				originalWire = expected.Bytes()
			}
			for range 2 {
				if admitted, err := bulk.Admit(f.ctx, request); err != nil || admitted != original {
					t.Fatal("upgrade must retain original parent, allocations and response bound", admitted, err)
				}
				if result, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || result != want {
					t.Fatal("upgrade must never execute a formerly invalid selected extension child", result, err)
				}
				actualWire, err := bulk.ReadResult(f.ctx, request)
				if err != nil || len(actualWire) == 0 {
					t.Fatal("upgrade must read retained legacy typed terminal result", err)
				}
				if originalWire == nil {
					originalWire = actualWire
				} else if !bytes.Equal(actualWire, originalWire) {
					t.Fatal("upgrade rewrote historical response bytes")
				}
				if replay, err := bulk.ExecuteBulk(f.ctx, request); err != nil || !bytes.Equal(replay, originalWire) {
					t.Fatal("whole request replay must retain historical response", err)
				}
				identityAfter, ciphertextAfter := readLegacyBulkPreparation(t, f, original.CommandID)
				if !bytes.Equal(commitment, identityAfter) || !bytes.Equal(ciphertext, ciphertextAfter) {
					t.Fatal("upgrade replaced original authenticated preparation")
				}
				requireLegacyBulkAllocations(t, f, original.CommandID, allocations)
				wantRetained := dependencyCutoffChild{status: "failed", reason: "none", code: 400, failed: 1, hasResource: true,
					receipts: 1, audits: 1, applyAudits: 1, boundApplyAudits: 1}
				if readDependencyCutoffChild(t, f, original, 0) != wantRetained {
					t.Fatal("retain exactly one original denial and no mutation effects")
				}
				if actual := readMixedMutationUser(t, f, id); actual.ETag != created.ETag || !bytes.Equal(actual.Body, created.Body) {
					t.Fatal("historically invalid child changed User projection or version")
				}
			}
			fresh := request
			fresh.Body = bytes.Replace(request.Body, []byte("Must remain denied"), []byte("Fresh selected value"), 1)
			freshKey, err := identity.NewIdempotencyKey([]byte("fresh-extension-original"))
			if err != nil {
				t.Fatal(err)
			}
			fresh.IdempotencyKey = &freshKey
			freshParent, err := bulk.Admit(f.ctx, fresh)
			if err != nil || freshParent.CommandID == original.CommandID || freshParent.ResponseMaximumBytes != current.response.MaximumBytes() {
				t.Fatal("new original must use selected descriptors and its own success-capable bound", err)
			}
			result, err := bulk.ExecuteChild(f.ctx, fresh, 0)
			if err != nil || result.Status != scim.BulkChildSucceeded || result.Code != 200 {
				t.Fatal("new original must execute its independently selected extension PATCH", result, err)
			}
			updated := readMixedMutationUser(t, f, id)
			assertNativeEmployeeNumber(t, updated, "Fresh selected value")
			if replay, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || replay != want {
				t.Fatal("later fresh mutation must not reclassify historical denial", replay, err)
			}
			if replay, err := bulk.ExecuteChild(f.ctx, fresh, 0); err != nil || replay != result {
				t.Fatal("new selected mutation must retain its own exact child result", replay, err)
			}
			requireMixedUserMutationEffects(t, f, freshParent, []scim.BulkChildResult{result})
			if actual := readMixedMutationUser(t, f, id); actual.ETag != updated.ETag || !bytes.Equal(actual.Body, updated.Body) {
				t.Fatal("old or fresh replay duplicated the selected child mutation")
			}
		})
	}
}

func TestNativeBulkSelectedUserExtensionUpgradeRejectsUnknownPlanner(t *testing.T) {
	f, bulk, _ := bulkUserExtensionFixture(t)
	request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "DELETE", "path": "/Users/missing"}})
	legacy, binding, _, fields := retainBulkUpgradePreparation(t, f, bulk.executor(), request, bulkPreparationAuditAdmit)
	commitment, ciphertext := readLegacyBulkPreparation(t, f, binding.Admission.CommandID)
	unknown, err := legacy.prepareBulkRequestVersion(f.ctx, binding, 255)
	if err != nil {
		t.Fatal("seal authenticated unknown planner through the real original owner", err)
	}
	defer clear(unknown)
	current, err := bulk.executor().prepareBulkGraph(f.ctx, request, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := current.phase.restoreBulkRequest(f.ctx, binding, unknown, fields); err == nil || current.phase.original.Command != "" {
		t.Fatal("unknown authenticated planner must not restore or execute original custody", err)
	}
	var commands, parents int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose=$1), (SELECT count(*) FROM scim.bulk_requests)`, string(scim.Bulk)).Scan(&commands, &parents); err != nil || commands != 0 || parents != 0 {
		t.Fatal("unknown planner reached parent command reservation", commands, parents, err)
	}
	identityAfter, ciphertextAfter := readLegacyBulkPreparation(t, f, binding.Admission.CommandID)
	if !bytes.Equal(commitment, identityAfter) || !bytes.Equal(ciphertext, ciphertextAfter) {
		t.Fatal("unknown planner changed retained original preparation")
	}
}

func TestNativeBulkSelectedUserExtensionUpgradeBindsClosedPlannerSchema(t *testing.T) {
	f, bulk, _ := bulkUserExtensionFixture(t)
	request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "DELETE", "path": "/Users/missing"}})
	prepared, err := bulk.executor().prepareBulkGraph(f.ctx, request, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	canonical := prepared.plan.CanonicalRequest()
	defer clear(canonical)
	if err := prepared.loadOriginal(f.ctx, canonical, nil, bulkAdmitCustody); err != nil {
		t.Fatal("restore new authenticated selected-planner preparation", err)
	}
	if prepared.phase.bulk.preparationSchema != 3 || prepared.phase.bulk.planner != bulkPlannerResourceSchemas || prepared.phase.auditAction() != "identity.scim.bulk_admit" {
		t.Fatal("selected planner must use a closed new preparation schema without changing audit meaning")
	}
	// This is the exact closed schema gate in the pre-extension native reader.
	// Even when both graph bounds are equal, it rejects the authenticated v3
	// preparation before interpreting any newly selected child plan.
	legacyAcceptsSchema := prepared.phase.bulk.preparationSchema == bulkPreparationLegacy || prepared.phase.bulk.preparationSchema == bulkPreparationAuditAdmit
	if legacyAcceptsSchema {
		t.Fatal("pre-extension reader would reinterpret selected-planner preparation")
	}
}

func TestNativeBulkSelectedUserExtensionUpgradeRecoversBeforeCurrentPlanningDenial(t *testing.T) {
	for _, scenario := range []string{"reference error", "response overflow"} {
		for _, checkpoint := range []string{"admitted", "terminal"} {
			t.Run(scenario+"/"+checkpoint, func(t *testing.T) {
				extensions := nativeUserExtension()
				extensions[0].Attributes = append(extensions[0].Attributes, scim.Attribute{Name: "manager", Type: "reference", Mutability: "readWrite", Returned: "default", Uniqueness: "none"})
				f, bulk, groups := bulkUserExtensionFixture(t, extensions)
				expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
				policy := scim.DefaultBulkResponsePolicy()
				if scenario == "response overflow" {
					policy = scim.BulkResponsePolicy{MaxBytes: 16384, ErrorDetailBytes: 0}
					var err error
					bulk, err = NewBulkService(groups, scim.DefaultBulkPolicy(), policy)
					if err != nil {
						t.Fatal(err)
					}
				}
				bulk = bulk.WithTypedValidation()
				created := createBulkExtensionUser(t, f)
				id := parseNativeUser(t, created).ID
				attribute, value, count, code := "manager", "bulkId:missing", 1, 400
				if scenario == "response overflow" {
					attribute, value, count, code = "employeeNumber", "never apply", 12, 413
				}
				patch, err := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": []map[string]any{{"op": "replace", "path": nativeEnterpriseUserSchema + ":" + attribute, "value": value}}})
				if err != nil {
					t.Fatal(err)
				}
				operations := make([]map[string]any, count)
				for i := range operations {
					operations[i] = map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": created.ETag, "data": json.RawMessage(patch)}
				}
				request := mixedUserMutationRequest(t, f, operations)
				current, err := scim.ParseBulkWithSchemas(request.Body, scim.BulkSchemaConfig{UserExtensions: f.config.Extensions}, scim.DefaultBulkPolicy(), f.config.Limits)
				if err == nil {
					_, err = scim.PreflightBulkResponse(current, f.config.BaseURL, policy)
				}
				if protocolStatus(err) != code {
					t.Fatal("fixture must fail current planning before retained-custody restoration", err)
				}
				legacy, binding, wire, fields := retainBulkUpgradePreparation(t, f, bulk.executor(), request, bulkPreparationAuditAdmit)
				legacy.bulk.retainTypedValidation = true
				if err := legacy.restoreBulkRequest(f.ctx, binding, wire, fields); err != nil {
					t.Fatal(err)
				}
				original := BulkAdmission{CommandID: legacy.original.Command, ChildCount: count, ResponseMaximumBytes: legacy.bulk.maximum}
				if receipt, err := legacy.execute(f.ctx); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("retain actual legacy parent before planning behavior changed", err)
				}
				plan, err := scim.ParseBulk(request.Body, nil, scim.DefaultBulkPolicy(), f.config.Limits)
				if err != nil {
					t.Fatal(err)
				}
				response, err := scim.PreflightBulkResponse(plan, f.config.BaseURL, policy)
				if err != nil {
					t.Fatal(err)
				}
				results := make([]scim.BulkChildResult, count)
				for i := range results {
					results[i] = scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidPath"}
				}
				if checkpoint == "terminal" {
					rows, err := legacy.bulk.childRows()
					if err != nil {
						t.Fatal(err)
					}
					for i, want := range results {
						if result, err := bulk.executor().executeAdmittedBulkChild(f.ctx, request, legacy, plan, rows, i); err != nil || result != want {
							t.Fatal("retain genuine historical typed denial", i, result, err)
						}
					}
				}
				var expected bytes.Buffer
				if err := response.Write(&expected, results); err != nil {
					t.Fatal(err)
				}
				read, err := bulk.ReadResult(f.ctx, request)
				if checkpoint == "terminal" {
					if err != nil || !bytes.Equal(read, expected.Bytes()) {
						t.Fatal("current planning rejection must not block exact historical terminal read", err)
					}
				} else if !errors.Is(err, scim.ErrBulkIncomplete) || len(read) != 0 {
					t.Fatal("current planning rejection must retain admitted incomplete read semantics", err)
				}
				if replay, err := bulk.Admit(f.ctx, request); err != nil || replay != original {
					t.Fatal("current planning rejection must not replace the historical parent or bound", err)
				}
				if replay, err := bulk.ExecuteBulk(f.ctx, request); err != nil || !bytes.Equal(replay, expected.Bytes()) {
					t.Fatal("current planning rejection must resume only historical denials", err)
				}
				selectedWire, err := legacy.prepareBulkRequestVersion(f.ctx, binding, bulkPreparationResourceSchemas)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(selectedWire)
				deniedCurrent, err := bulk.executor().prepareBulkGraph(f.ctx, request, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := deniedCurrent.phase.restoreBulkRequest(f.ctx, binding, selectedWire, fields); err == nil || deniedCurrent.phase.original.Command != "" {
					t.Fatal("rejected current planner must never recover through legacy fallback", err)
				}
				var mappingsBefore int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&mappingsBefore); err != nil {
					t.Fatal(err)
				}
				fresh := request
				fresh.Body = []byte(strings.ReplaceAll(string(request.Body), value, value+"-fresh"))
				if parent, err := bulk.Admit(f.ctx, fresh); protocolStatus(err) != code || parent != (BulkAdmission{}) {
					t.Fatal("fresh rejected plan must not allocate a legacy fallback parent", err)
				}
				var parents, mappingsAfter int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.bulk_requests), (SELECT count(*) FROM identity.request_key_mappings)`).Scan(&parents, &mappingsAfter); err != nil || parents != 1 || mappingsAfter != mappingsBefore {
					t.Fatal("recovery allocated an additional parent or request mapping", parents, mappingsAfter, err)
				}
				if actual := readMixedMutationUser(t, f, id); actual.ETag != created.ETag || !bytes.Equal(actual.Body, created.Body) {
					t.Fatal("legacy recovery or fresh planning rejection changed User data")
				}
			})
		}
	}
}
