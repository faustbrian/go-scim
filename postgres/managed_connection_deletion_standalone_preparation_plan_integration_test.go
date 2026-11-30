//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestManagedConnectionDeletionStandalonePreparationRepresentativePlans(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	history, err := (kernel.SCIMStandalonePreparationDispositionMigrationSource{
		Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
	}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load standalone preparation storage", err)
	}
	for _, step := range history[len(history)-2:] {
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install standalone preparation storage", err)
		}
	}
	target, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "standalone-plan", "standalone-plan-target"))
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "standalone-plan", "standalone-plan-sibling"))
	if err != nil {
		t.Fatal(err)
	}
	patch := commitManagedDeletionStandalonePatch(t, v, target, "plan-target")
	siblingPatch := commitManagedDeletionStandalonePatch(t, v, sibling, "plan-sibling")
	retireManagedDeletionBulkPreparationScope(t, v, target)
	acquired, err := v.f.pool.Raw().Acquire(v.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(v.f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, v.f, connection, v.scope)
	original, err := base64.RawURLEncoding.DecodeString(string(patch.command))
	if err != nil {
		t.Fatal(err)
	}
	// Distractors have no preparation or terminal disposition; they cannot
	// manufacture native erasure truth for the measured receipt.
	if tag, err := connection.Exec(v.f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,sha256(convert_to('standalone-plan-key-'||n,'UTF8')),
 decode(md5('standalone-plan-command-'||n),'hex'),fingerprint,fingerprint_key_version,safe_fields
 FROM identity.request_key_mappings CROSS JOIN generate_series(1,2000) n WHERE command_id=$1`, original); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("seed representative nonterminal correlation distractors", err)
	}
	if _, err := connection.Exec(v.f.ctx, `ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal(err)
	}
	var profile []byte
	var namespace, engine, metadata string
	if err := connection.QueryRow(v.f.ctx, `SELECT configuration_digest FROM scim.connections WHERE connection_id=$1`,
		string(v.scope.Connection.ProviderConnectionID)).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	if err := connection.QueryRow(v.f.ctx, `SELECT namespace FROM identity.request_key_mappings WHERE command_id=$1`, original).Scan(&namespace); err != nil {
		t.Fatal(err)
	}
	if err := connection.QueryRow(v.f.ctx, `SELECT version(),jsonb_agg(jsonb_build_array(c.oid::regclass::text,
 (SELECT jsonb_agg(jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod))) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid)) FROM pg_index i WHERE i.indrelid=c.oid AND i.indisvalid AND i.indisready)))::text
 FROM pg_class c WHERE c.oid IN ('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,'identity.request_key_mappings'::regclass)`).Scan(&engine, &metadata); err != nil {
		t.Fatal("capture actual engine, columns and usable indexes", err)
	}
	t.Logf("%s; 2000 synthetic same-provider admissions and 2000 nonterminal correlation distractors plus real target/sibling PATCHes; fresh statistics, normal planner; schema=%s", engine, metadata)
	scopeOIDs := []uint32{25, 25, 25, 25, 25, 1700, 1700, 25}
	prepareManagedPointQuery(t, v.f.nativeFixture, connection, "standalone-profile", standalonePreparationProfileSQL, scopeOIDs)
	prepareManagedPointQuery(t, v.f.nativeFixture, connection, "standalone-receipt", standalonePreparationReceiptSQL, append(scopeOIDs, 17, 17, 25))
	for _, position := range []int{-1, 0, 3, 4, 5, 6, 7} {
		t.Run("profile-binding-"+strconv.Itoa(position), func(t *testing.T) {
			args, want := v.scope.args(), 1
			if position >= 0 {
				args[position], want = "AAAAAAAAAAAAAAAAAAAABQ", 0
				if position == 5 || position == 6 {
					args[position] = "999"
				} else if position == 7 {
					args[position] = "0000000000000000000000000000000000000000000000000000000000000000"
				}
			}
			measureManagedPointQuery(t, v.f.nativeFixture, connection, "standalone-profile", standalonePreparationProfileSQL, args, want, 1,
				[]string{"connections", "connection_delete_cascades"}, func(row []any) bool {
					if len(row) != 1 {
						return false
					}
					actual, ok := row[0].([]byte)
					return ok && bytes.Equal(actual, profile)
				})
		})
	}
	for _, selected := range []struct{ name, command string }{{"retained-target", string(patch.command)}, {"retained-sibling", string(siblingPatch.command)}, {"absent", string(managedDeletionBulkCommand(62000))}} {
		t.Run(selected.name, func(t *testing.T) {
			raw, err := base64.RawURLEncoding.DecodeString(selected.command)
			if err != nil {
				t.Fatal(err)
			}
			args := append(v.scope.args(), raw, bytes.Repeat([]byte{0x62}, 16), namespace)
			measureManagedPointQuery(t, v.f.nativeFixture, connection, "standalone-receipt", standalonePreparationReceiptSQL, args, 1, 1,
				[]string{"connection_delete_cascades", "request_key_mappings"}, func(row []any) bool { return len(row) == 1 && row[0] == false })
		})
	}
	t.Log("incremental SELECT cost only; unique point keys bound each relation to <=1 examined row; warm serial statement samples exclude fixture setup, authorization, cryptography and full disposal latency. No synthetic erasure marker: true committed receipt, cold I/O, contention and production latency remain unmeasured")
}
