//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func createBulkAddressTarget(t *testing.T, f *nativeFixture, name string) scim.Response {
	t.Helper()
	body := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q,"displayName":"Original address target","addresses":[{"type":"work","locality":"Espoo","country":"FI"}]}`, name)
	response, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", Body: []byte(body)})
	if err != nil || response.Status != 201 {
		t.Fatal("seed ordinary address target", err)
	}
	return response
}

func TestNativeBulkUserAddressesFreshSelectedProfileAndRestart(t *testing.T) {
	f, original, _ := mixedUserMutationFixture(t)
	bulk := original.WithUserAddresses()
	seeds := make([]scim.Response, 3)
	ids := make([]string, len(seeds))
	for i := range seeds {
		seeds[i] = createBulkAddressTarget(t, f, fmt.Sprintf("SelectedAddressTarget%d", i))
		ids[i] = parseNativeUser(t, seeds[i]).ID
	}
	request := mixedUserMutationRequest(t, f, []map[string]any{
		{"method": "POST", "path": "/Users", "bulkId": "address-create", "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"SelectedAddressCreate","displayName":"Created address","addresses":[{"country":"FI","locality":"Helsinki"}]}`)},
		{"method": "PUT", "path": "/Users/" + ids[0], "version": seeds[0].ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"SelectedAddressReplaced","displayName":"Replaced address","addresses":[{"country":"DE","locality":"Berlin"}]}`)},
		{"method": "PATCH", "path": "/Users/" + ids[1], "version": seeds[1].ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"addresses[type eq \"work\"].locality","value":"Tampere"}]}`)},
		{"method": "PATCH", "path": "/Users/" + ids[2], "version": seeds[2].ETag, "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"addresses":[{"country":"SE","locality":"Stockholm"}]}}]}`)},
	})
	parent, err := bulk.Admit(f.ctx, request)
	if err != nil || parent.ChildCount != 4 {
		t.Fatal("admit selected address-aware graph", err)
	}
	for i, id := range ids {
		if got := readMixedMutationUser(t, f, id); got.ETag != seeds[i].ETag || !bytes.Equal(got.Body, seeds[i].Body) {
			t.Fatal("admission executed an address child")
		}
	}
	results := make([]scim.BulkChildResult, 4)
	for ordinal := range results {
		result, err := bulk.ExecuteChild(f.ctx, request, ordinal)
		code := 200
		if ordinal == 0 {
			code = 201
		}
		if err != nil || result.Status != scim.BulkChildSucceeded || result.Code != code || !nativeVersion(result.Version) {
			t.Fatal("fresh selected Bulk rejected address create/replace/PATCH/pathless", ordinal, result, err)
		}
		results[ordinal] = result
	}
	wire, err := bulk.ReadResult(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	commitment, ciphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
	for _, locality := range []struct{ id, expected string }{
		{results[0].ResourceID, "Helsinki"}, {ids[0], "Berlin"}, {ids[1], "Tampere"}, {ids[2], "Stockholm"},
	} {
		if got := readMixedMutationUser(t, f, locality.id); !bytes.Contains(got.Body, []byte(`"locality":"`+locality.expected+`"`)) {
			t.Fatal("ordinary read lost the exact Bulk address mutation")
		}
	}
	restarted, err := NewBulkService(groupsOnPool(t, f, f.pool), scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Admit(f.ctx, request); protocolStatus(err) != 503 || got != (BulkAdmission{}) {
		t.Fatal("unselected reader interpreted new Schema4 custody", err)
	}
	restarted = restarted.WithUserAddresses()
	if got, err := restarted.Admit(f.ctx, request); err != nil || got != parent {
		t.Fatal("restart replaced selected parent or response bound", err)
	}
	for ordinal, want := range results {
		if got, err := restarted.ExecuteChild(f.ctx, request, ordinal); err != nil || got != want {
			t.Fatal("restart repeated or changed a selected child", ordinal, got, err)
		}
		if got := readMixedMutationUser(t, f, want.ResourceID); got.ETag != want.Version {
			t.Fatal("restart duplicated an address mutation")
		}
	}
	if got, err := restarted.ExecuteBulk(f.ctx, request); err != nil || !bytes.Equal(got, wire) {
		t.Fatal("restart changed exact terminal response bytes", err)
	}
	afterCommitment, afterCiphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
	if !bytes.Equal(afterCommitment, commitment) || !bytes.Equal(afterCiphertext, ciphertext) {
		t.Fatal("restart rewrote selected original preparation")
	}
	requireMixedUserMutationEffects(t, f, parent, results)
}

func TestNativeBulkUserAddressesRetainsHistoricalInvalidPath(t *testing.T) {
	for _, schema := range []uint8{bulkPreparationLegacy, bulkPreparationAuditAdmit, bulkPreparationResourceSchemas} {
		for _, checkpoint := range []string{"preparation-only", "pending", "terminal"} {
			t.Run(fmt.Sprintf("schema%d/%s", schema, checkpoint), func(t *testing.T) {
				f, bulk, _ := mixedUserMutationFixture(t)
				expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
				bulk = bulk.WithTypedValidation()
				id := createNativeNamed(t, f, "HistoricalSelectedAddress", "Unchanged")
				before := readMixedMutationUser(t, f, id)
				request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": before.ETag,
					"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"addresses","value":[{"country":"FI"}]}]}`)}})
				legacy, binding, sealed, fields := retainBulkUpgradePreparation(t, f, bulk.executor(), request, schema)
				legacy.bulk.retainTypedValidation = true
				if schema == bulkPreparationResourceSchemas {
					legacy.bulk.planner = bulkPlannerResourceSchemas
				}
				if err := legacy.restoreBulkRequest(f.ctx, binding, sealed, fields); err != nil {
					t.Fatal(err)
				}
				parent := BulkAdmission{CommandID: legacy.original.Command, ChildCount: 1, ResponseMaximumBytes: legacy.bulk.maximum}
				allocations := slices.Clone(legacy.bulk.allocation)
				commitment, ciphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
				want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidPath"}
				if checkpoint != "preparation-only" {
					if receipt, err := legacy.execute(f.ctx); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal(err)
					}
					if checkpoint == "terminal" {
						plan, err := scim.ParseBulk(request.Body, nil, scim.DefaultBulkPolicy(), f.config.Limits)
						if err != nil {
							t.Fatal(err)
						}
						rows, err := legacy.bulk.childRows()
						if err != nil {
							t.Fatal(err)
						}
						if result, err := bulk.executor().executeAdmittedBulkChild(f.ctx, request, legacy, plan, rows, 0); err != nil || result != want {
							t.Fatal("retain genuine original denial", result, err)
						}
					}
				}
				selected := bulk.WithUserAddresses()
				var original []byte
				for range 2 {
					if got, err := selected.Admit(f.ctx, request); err != nil || got != parent {
						t.Fatal("selected upgrade changed original parent or error-only bound", err)
					}
					if got, err := selected.ExecuteChild(f.ctx, request, 0); err != nil || got != want {
						t.Fatal("selected upgrade executed formerly invalid address child", got, err)
					}
					wire, err := selected.ReadResult(f.ctx, request)
					if err != nil || len(wire) == 0 || original != nil && !bytes.Equal(wire, original) {
						t.Fatal("historical terminal response changed", err)
					}
					original = wire
				}
				afterCommitment, afterCiphertext := readLegacyBulkPreparation(t, f, parent.CommandID)
				if !bytes.Equal(commitment, afterCommitment) || !bytes.Equal(ciphertext, afterCiphertext) {
					t.Fatal("selected upgrade rewrote historical preparation")
				}
				requireLegacyBulkAllocations(t, f, parent.CommandID, allocations)
				if got := readMixedMutationUser(t, f, id); got.ETag != before.ETag || !bytes.Equal(got.Body, before.Body) {
					t.Fatal("historical denial changed ordinary target")
				}
				if state := readDependencyCutoffChild(t, f, parent, 0); state.status != "failed" || state.receipts != 1 || state.audits != 1 || state.committed != 0 || state.outbox != 0 {
					t.Fatal("historical replay duplicated its failure or mutation effects", state)
				}
			})
		}
	}
}

func TestNativeBulkUserAddressesFailedChildRemainsAtomic(t *testing.T) {
	f, base, _ := mixedUserMutationFixture(t)
	expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
	bulk := base.WithTypedValidation().WithUserAddresses()
	seed := createBulkAddressTarget(t, f, "AtomicSelectedAddress")
	id := parseNativeUser(t, seed).ID
	request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": seed.ETag,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Must roll back"},{"op":"replace","path":"addresses[type eq \"work\"].country","value":"USA"}]}`)}})
	parent, err := bulk.Admit(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: "invalidValue"}
	for range 2 {
		if got, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || got != want {
			t.Fatal("invalid address child lost its retained atomic denial", got, err)
		}
	}
	if got := readMixedMutationUser(t, f, id); got.ETag != seed.ETag || !bytes.Equal(got.Body, seed.Body) {
		t.Fatal("invalid country committed the preceding patch operation")
	}
	state := readDependencyCutoffChild(t, f, parent, 0)
	if state != (dependencyCutoffChild{status: "failed", reason: "none", code: 400, failed: 1, hasResource: true, receipts: 1, audits: 1, applyAudits: 1, boundApplyAudits: 1}) {
		t.Fatal("retain exactly one typed target denial without successful mutation effects", state)
	}
}

func TestNativeBulkUserAddressesRetainsHistoricalDocumentInterpretation(t *testing.T) {
	for _, method := range []string{"POST", "PUT", "PATCH"} {
		t.Run(method, func(t *testing.T) {
			f, base, _ := mixedUserMutationFixture(t)
			expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
			base = base.WithTypedValidation()
			id := createNativeNamed(t, f, "HistoricalAddressDocument", "Unchanged")
			before := readMixedMutationUser(t, f, id)
			operation := map[string]any{"method": method, "path": "/Users/" + id, "version": before.ETag,
				"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"HistoricalDocumentReplacement","addresses":[{"country":"FI"}]}`)}
			kind := "invalidValue"
			if method == "POST" {
				operation["path"], operation["bulkId"] = "/Users", "historical-create"
				delete(operation, "version")
			} else if method == "PATCH" {
				operation["data"] = json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","value":{"addresses":[{"country":"FI"}]}}]}`)
				kind = "invalidPath"
			}
			request := mixedUserMutationRequest(t, f, []map[string]any{operation})
			parent, err := base.Admit(f.ctx, request)
			if err != nil {
				t.Fatal(err)
			}
			selected := base.WithUserAddresses()
			want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 400, SCIMType: kind}
			for range 2 {
				if got, err := selected.ExecuteChild(f.ctx, request, 0); err != nil || got != want {
					t.Fatal("selected upgrade changed pending old document interpretation", got, err)
				}
			}
			if got, err := selected.Admit(f.ctx, request); err != nil || got != parent {
				t.Fatal("selected upgrade replaced historical document admission", err)
			}
			if got := readMixedMutationUser(t, f, id); got.ETag != before.ETag || !bytes.Equal(got.Body, before.Body) {
				t.Fatal("historical document executed under the new core")
			}
		})
	}
}

func TestNativeBulkUserAddressesRecoversHistoricalBeforeCurrentOverflow(t *testing.T) {
	f, _, _ := mixedUserMutationFixture(t)
	expandBulkTypedValidation(t, f, BulkGroupMutationMigrationSource{Base: bulkTypedValidationTestBase(), Version: 45})
	policy := scim.BulkResponsePolicy{MaxBytes: 16384, ErrorDetailBytes: 0}
	base, err := NewBulkService(groupsOnPool(t, f, f.pool), scim.DefaultBulkPolicy(), policy)
	if err != nil {
		t.Fatal(err)
	}
	base = base.WithTypedValidation()
	id := createNativeNamed(t, f, "HistoricalOverflowAddress", "Unchanged")
	before := readMixedMutationUser(t, f, id)
	operations := make([]map[string]any, 12)
	for i := range operations {
		operations[i] = map[string]any{"method": "PATCH", "path": "/Users/" + id, "version": before.ETag,
			"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"addresses","value":[{"country":"FI"}]}]}`)}
	}
	request := mixedUserMutationRequest(t, f, operations)
	legacy, binding, sealed, fields := retainBulkUpgradePreparation(t, f, base.executor(), request, bulkPreparationResourceSchemas)
	legacy.bulk.planner, legacy.bulk.retainTypedValidation = bulkPlannerResourceSchemas, true
	if err := legacy.restoreBulkRequest(f.ctx, binding, sealed, fields); err != nil {
		t.Fatal(err)
	}
	parent := BulkAdmission{CommandID: legacy.original.Command, ChildCount: 12, ResponseMaximumBytes: legacy.bulk.maximum}
	if receipt, err := legacy.execute(f.ctx); err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal(err)
	}
	selected := base.WithUserAddresses()
	prepared, err := selected.executor().prepareBulkGraph(f.ctx, request, nil, nil)
	if err != nil || protocolStatus(prepared.denial) != 413 {
		t.Fatal("fixture must exercise current success-bound overflow before restore", err)
	}
	if wire, err := selected.ReadResult(f.ctx, request); !errors.Is(err, scim.ErrBulkIncomplete) || len(wire) != 0 {
		t.Fatal("current overflow replaced historical incomplete read", err)
	}
	if got, err := selected.Admit(f.ctx, request); err != nil || got != parent {
		t.Fatal("current overflow rejected original authenticated Schema3 admission", err)
	}
	wire, err := selected.ExecuteBulk(f.ctx, request)
	if err != nil || len(wire) == 0 {
		t.Fatal("historical error-only plan could not resume after current overflow", err)
	}
	if got, err := selected.ReadResult(f.ctx, request); err != nil || !bytes.Equal(got, wire) {
		t.Fatal("terminal historical response was replaced by current overflow", err)
	}
	fresh := request
	fresh.Body = bytes.ReplaceAll(request.Body, []byte(`"country":"FI"`), []byte(`"country":"DE"`))
	var beforeMappings, afterMappings int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&beforeMappings); err != nil {
		t.Fatal(err)
	}
	if got, err := selected.Admit(f.ctx, fresh); protocolStatus(err) != 413 || got != (BulkAdmission{}) {
		t.Fatal("fresh overflow allocated older fallback custody", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings`).Scan(&afterMappings); err != nil || afterMappings != beforeMappings {
		t.Fatal("fresh overflow changed canonical request mappings", err)
	}
	if got := readMixedMutationUser(t, f, id); got.ETag != before.ETag || !bytes.Equal(got.Body, before.Body) {
		t.Fatal("overflow recovery executed formerly invalid historical addresses")
	}
}

func TestNativeBulkUserAddressesCheckpointFailureRollsBackActualProjection(t *testing.T) {
	f, base, _ := mixedUserMutationFixture(t)
	bulk := base.WithUserAddresses()
	seed := createBulkAddressTarget(t, f, "CheckpointSelectedAddress")
	id := parseNativeUser(t, seed).ID
	request := mixedUserMutationRequest(t, f, []map[string]any{{"method": "PATCH", "path": "/Users/" + id, "version": seed.ETag,
		"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"addresses[type eq \"work\"].locality","value":"Must roll back"}]}`)}})
	parent, err := bulk.Admit(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	reached := new(atomic.Bool)
	faulted := bulkOnFixturePool(t, f, func(c *database.PoolConfig) {
		c.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		c.ConnConfig.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
			if n.Code == "PZ004" {
				reached.Store(true)
			}
		}
	})
	selected, err := NewBulkService(groupsOnPool(t, f, faulted.native.pool), scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	selected = selected.WithUserAddresses()
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_address_checkpoint_failure() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
 IF EXISTS (SELECT 1 FROM scim.users WHERE resource_id=NEW.result_resource_id AND generation=2) THEN
  RAISE NOTICE USING ERRCODE='PZ004',MESSAGE='owned provisional address projection reached checkpoint';
 END IF;
 RAISE EXCEPTION 'owned address checkpoint failure';
END $f$;
CREATE TRIGGER fixture_address_checkpoint_failure BEFORE UPDATE ON scim.bulk_children
FOR EACH ROW WHEN (NEW.status='succeeded') EXECUTE FUNCTION scim.fixture_address_checkpoint_failure()`); err != nil {
		t.Fatal(err)
	}
	want := scim.BulkChildResult{Status: scim.BulkChildFailed, Code: 503}
	if got, err := selected.ExecuteChild(f.ctx, request, 0); err != nil || got != want || !reached.Load() {
		t.Fatal("failed checkpoint did not roll back an actual provisional address mutation", got, reached.Load(), err)
	}
	if got := readMixedMutationUser(t, f, id); got.ETag != seed.ETag || !bytes.Equal(got.Body, seed.Body) {
		t.Fatal("failed checkpoint left provisional address data or version")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER fixture_address_checkpoint_failure ON scim.bulk_children`); err != nil {
		t.Fatal(err)
	}
	if got, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil || got != want {
		t.Fatal("retry reexecuted an originally failed checkpoint", got, err)
	}
	requireMixedUserMutationEffects(t, f, parent, []scim.BulkChildResult{want})
}
