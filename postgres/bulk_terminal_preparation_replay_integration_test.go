//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestNativeBulkTerminalReplayDoesNotRequireMutationPreimage(t *testing.T) {
	for selectedOrdinal, resourceType := range []string{"User", "Group"} {
		t.Run(resourceType, func(t *testing.T) {
			f, service, _ := mixedUserMutationFixture(t)
			groups := groupsOnPool(t, f, f.pool)
			userID := createNativeNamed(t, f, "TerminalPreparationUser", "Before Bulk")
			userSeed := readMixedMutationUser(t, f, userID)
			groupSeed, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "terminal-preparation-group",
				`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Before Bulk"}`))
			if err != nil || groupSeed.Status != 201 {
				t.Fatal("seed the real Group mutation target", err)
			}
			groupTarget := groupID(t, groupSeed)
			patch := json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Changed by Bulk"}]}`)
			request := mixedUserMutationRequest(t, f, []map[string]any{
				{"method": "PATCH", "path": "/Users/" + userID, "version": userSeed.ETag, "data": patch},
				{"method": "PATCH", "path": "/Groups/" + groupTarget, "version": groupSeed.ETag, "data": patch},
			})
			parent, err := service.Admit(f.ctx, request)
			if err != nil || parent.ChildCount != 2 {
				t.Fatal("admit the two original conditional mutations", err)
			}
			var childCommands [2]string
			for ordinal := range childCommands {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT command_id FROM scim.bulk_children
 WHERE parent_id=$1 AND ordinal=$2`, string(parent.CommandID), ordinal).Scan(&childCommands[ordinal]); err != nil {
					t.Fatal("read original mutation command allocation", ordinal, err)
				}
				if id, err := identity.ParseCommandID(childCommands[ordinal]); err != nil || id == parent.CommandID {
					t.Fatal("original mutation must have an independent command", ordinal, err)
				}
			}
			if childCommands[0] == childCommands[1] {
				t.Fatal("two distinct mutations shared a command allocation")
			}
			wire, err := service.ExecuteBulk(f.ctx, request)
			if err != nil {
				t.Fatal("commit both mutations through the public Bulk executor", err)
			}
			results := make([]scim.BulkChildResult, 2)
			for ordinal := range results {
				result, err := service.ExecuteChild(f.ctx, request, ordinal)
				if err != nil || result.Status != scim.BulkChildSucceeded || result.Code != 200 || !nativeVersion(result.Version) {
					t.Fatal("capture the genuine terminal child result", ordinal, err)
				}
				results[ordinal] = result
			}
			if results[0].ResourceID != userID || results[1].ResourceID != groupTarget ||
				results[0].Version == userSeed.ETag || results[1].Version == groupSeed.ETag {
				t.Fatal("both terminal children must materially mutate their original targets")
			}
			requireMixedUserMutationEffects(t, f, parent, results)
			userAfter := readMixedMutationUser(t, f, userID)
			assertNativeMappedFields(t, f, userID, "TerminalPreparationUser", "Changed by Bulk")
			groupAfter, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, groupTarget, "", "", ""))
			var groupDocument struct{ DisplayName string }
			if err != nil || groupAfter.Status != 200 || json.Unmarshal(groupAfter.Body, &groupDocument) != nil ||
				groupDocument.DisplayName != "Changed by Bulk" || groupAfter.ETag != results[1].Version || userAfter.ETag != results[0].Version {
				t.Fatal("ordinary reads must expose both committed mutations", err)
			}

			readPreparation := func(ordinal int) []byte {
				t.Helper()
				var preparation []byte
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT group_mutation_input FROM scim.bulk_children
 WHERE parent_id=$1 AND ordinal=$2 AND command_id=$3`, string(parent.CommandID), ordinal, childCommands[ordinal]).Scan(&preparation); err != nil {
					t.Fatal("read the exact original child pre-image", ordinal, err)
				}
				return preparation
			}
			preparations := [][]byte{readPreparation(0), readPreparation(1)}
			if len(preparations[0]) == 0 || len(preparations[1]) == 0 {
				t.Fatal("real terminal mutations must have retained their sealed preparation pre-images")
			}
			var committedReceipts int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands c
 JOIN identity.identity_command_id_claims k USING(command_id,tenant_id,purpose)
 WHERE c.state='committed' AND c.result IS NOT NULL AND
 (c.command_id=decode(translate($1,'-_','+/')||'==','base64') OR EXISTS
  (SELECT 1 FROM scim.bulk_children b WHERE b.parent_id=$1 AND c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64')))`,
				string(parent.CommandID)).Scan(&committedReceipts); err != nil || committedReceipts != 3 {
				t.Fatal("both children and their parent must retain real terminal receipts and command claims", err)
			}
			terminalCustody := func() string {
				t.Helper()
				var state string
				if err := f.pool.Raw().QueryRow(f.ctx, `WITH selected_commands AS (
 SELECT decode(translate($1,'-_','+/')||'==','base64') AS command_id
 UNION SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.bulk_children WHERE parent_id=$1
 ) SELECT jsonb_build_object(
 'parent',(SELECT to_jsonb(p) FROM scim.bulk_requests p WHERE parent_id=$1),
 'children',(SELECT jsonb_agg(to_jsonb(b)-'group_mutation_input' ORDER BY ordinal) FROM scim.bulk_children b WHERE parent_id=$1),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c JOIN selected_commands s USING(command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c JOIN selected_commands s USING(command_id)),
 'audits',(SELECT jsonb_agg(to_jsonb(a)||jsonb_build_object('record',to_jsonb(r)) ORDER BY a.command_id,r.record_id)
  FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id JOIN selected_commands s ON s.command_id=a.command_id),
 'outbox',(SELECT jsonb_agg(to_jsonb(o)||jsonb_build_object('message',to_jsonb(m)) ORDER BY o.command_id,o.effect_id)
  FROM public.identity_outbox_bindings o JOIN public.outbox_messages m ON m.id=o.effect_id JOIN selected_commands s ON s.command_id=o.command_id),
 'user',(SELECT to_jsonb(u) FROM scim.users u WHERE resource_id=$2),
 'group',(SELECT to_jsonb(g) FROM scim.groups g WHERE resource_id=$3))::text`, string(parent.CommandID), userID, groupTarget).Scan(&state); err != nil {
					t.Fatal("snapshot original terminal results, command receipts, claims and observable effects", err)
				}
				return state
			}
			before := terminalCustody()
			// This disposable fixture removes only redundant preparation storage;
			// it does not invoke or model a product erasure or retention command.
			removed, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET group_mutation_input=NULL
 WHERE parent_id=$1 AND ordinal=$2 AND command_id=$3 AND status='succeeded' AND group_mutation_input IS NOT NULL`,
				string(parent.CommandID), selectedOrdinal, childCommands[selectedOrdinal])
			if err != nil || removed.RowsAffected() != 1 {
				t.Fatal("remove only the selected real terminal child pre-image", err)
			}
			if readPreparation(selectedOrdinal) != nil || !bytes.Equal(readPreparation(1-selectedOrdinal), preparations[1-selectedOrdinal]) || terminalCustody() != before {
				t.Fatal("pre-image removal changed terminal custody, effects or the untreated sibling")
			}

			f.deny.Store(true)
			denied, denial := service.ExecuteBulk(f.ctx, request)
			f.deny.Store(false)
			if protocolStatus(denial) != 403 || len(denied) != 0 {
				t.Fatal("removing preparation must not bypass current replay authority", denial)
			}
			for range 2 {
				if replayed, err := service.ExecuteBulk(f.ctx, request); err != nil || !bytes.Equal(replayed, wire) {
					t.Fatal("authorized public Bulk retry must retain the exact terminal response without its pre-image", err)
				}
				if replayed, err := service.Admit(f.ctx, request); err != nil || replayed != parent {
					t.Fatal("retry must retain the original parent allocation", err)
				}
				for ordinal, original := range results {
					if replayed, err := service.ExecuteChild(f.ctx, request, ordinal); err != nil || replayed != original {
						t.Fatal("child replay must return its exact original terminal result before preparation", ordinal, err)
					}
				}
				if replayed, err := service.ReadResult(f.ctx, request); err != nil || !bytes.Equal(replayed, wire) {
					t.Fatal("terminal read must preserve the original response bytes", err)
				}
			}
			currentUser := readMixedMutationUser(t, f, userID)
			currentGroup, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupGet, groupTarget, "", "", ""))
			if err != nil || currentGroup.Status != 200 || currentGroup.ETag != groupAfter.ETag || !bytes.Equal(currentGroup.Body, groupAfter.Body) ||
				currentUser.ETag != userAfter.ETag || !bytes.Equal(currentUser.Body, userAfter.Body) {
				t.Fatal("terminal replay must not repeat either native mutation", err)
			}
			if readPreparation(selectedOrdinal) != nil || !bytes.Equal(readPreparation(1-selectedOrdinal), preparations[1-selectedOrdinal]) || terminalCustody() != before {
				t.Fatal("replay recreated preparation, touched the sibling or changed terminal receipts, claims, generations or effects")
			}
			requireMixedUserMutationEffects(t, f, parent, results)
		})
	}
}
