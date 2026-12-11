//go:build integration

package scimpostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestManagedConnectionStandalonePreparationGuardRepresentativePlans(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	var err error
	v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select native standalone preparation provenance", err)
	}
	target, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "guard-plan", "guard-plan-target"))
	if err != nil {
		t.Fatal(err)
	}
	patch := commitManagedDeletionStandalonePatch(t, v, target, "guard-plan")
	original, err := base64.RawURLEncoding.DecodeString(string(patch.command))
	if err != nil {
		t.Fatal(err)
	}
	acquired, err := v.f.pool.Raw().Acquire(v.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(v.f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated guard measurements", err)
	}
	scope := target.Connection.Scope()
	scopeArgs := []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID)}
	// These active storage-only distractors add no retirement, command,
	// preparation custody, protected journal or disposal/authority receipts.
	if tag, err := connection.Exec(v.f.ctx, `WITH added AS (
 INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT c.tenant_id,c.organization_id,c.provider_id,
 translate(rtrim(encode(decode(md5('guard-plan-connection-'||n),'hex'),'base64'),'='),'+/','-_'),
 c.credential_id,c.credential_digest,c.configuration_digest,c.version,'active',c.expires_at,
 c.authority_version,c.organization_credential_version,
 translate(rtrim(encode(decode(md5('guard-plan-command-'||n),'hex'),'base64'),'='),'+/','-_'),c.effect_digest
 FROM scim.connections c CROSS JOIN generate_series(1,2000) n
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4
 RETURNING tenant_id,organization_id,provider_id,connection_id
 ) INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT a.tenant_id,a.organization_id,a.provider_id,a.connection_id,m.mappings,m.deprovision_policy
 FROM added a JOIN scim.managed_connections m
 ON m.tenant_id=$1 AND m.organization_id=$2 AND m.provider_id=$3 AND m.connection_id=$4`, scopeArgs...); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("seed populated same-scope active connection projections", err)
	}
	if tag, err := connection.Exec(v.f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields)
 SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,sha256(convert_to('guard-plan-key-'||n,'UTF8')),
 decode(md5('guard-plan-mapping-'||n),'hex'),fingerprint,fingerprint_key_version,safe_fields
 FROM identity.request_key_mappings CROSS JOIN generate_series(1,2000) n WHERE command_id=$1`, original); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("seed same-prefix correlation keys without preparation or terminal disposition", err)
	}
	if _, err := connection.Exec(v.f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections; ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal(err)
	}
	var namespace, tenant, actor, kind, method, route string
	var key, profile []byte
	if err := connection.QueryRow(v.f.ctx, `SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,scim_preparation_profile
 FROM identity.request_key_mappings WHERE command_id=$1`, original).Scan(&namespace, &tenant, &actor, &kind, &method, &route, &key, &profile); err != nil || len(profile) != 32 {
		t.Fatal("select actual guarded PATCH scope and full mapping primary key", err)
	}
	var engine, metadata string
	var bindings, managed, mappings int
	if err := connection.QueryRow(v.f.ctx, `SELECT version(),jsonb_agg(jsonb_build_array(c.oid::regclass::text,
 (SELECT jsonb_agg(jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod))) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid)) FROM pg_index i WHERE i.indrelid=c.oid AND i.indisvalid AND i.indisready)))::text,
 (SELECT count(*) FROM scim.connections),(SELECT count(*) FROM scim.managed_connections),(SELECT count(*) FROM identity.request_key_mappings)
 FROM pg_class c WHERE c.oid IN ('scim.connections'::regclass,'scim.managed_connections'::regclass,'identity.request_key_mappings'::regclass)`).Scan(&engine, &metadata, &bindings, &managed, &mappings); err != nil {
		t.Fatal("capture actual guard engine, columns, indexes and table volumes", err)
	}
	if bindings < 2001 || managed < 2001 || mappings < 2001 {
		t.Fatal("guard measurement lost populated relation scale", bindings, managed, mappings)
	}
	t.Logf("%s; bindings=%d managed=%d mappings=%d; 2000 same-tenant/org/provider active projections and 2000 same-prefix mapping distractors plus real admitted target PATCH; fresh statistics, normal planner; schema=%s", engine, bindings, managed, mappings, metadata)

	// Derive the statements from the installed trigger, retaining its join,
	// predicates and row-lock clause. Only trigger NEW fields become parameters.
	_, remaining, found := strings.Cut(managedConnectionStandalonePreparationGuardSQL, "IF EXISTS (")
	replayBody, _, ended := strings.Cut(remaining, ") THEN")
	if !found || !ended || strings.Count(managedConnectionStandalonePreparationGuardSQL, "IF EXISTS ("+replayBody+") THEN") != 2 {
		t.Fatal("guard replay branches no longer share the measured exact query")
	}
	replaySQL := "SELECT EXISTS (" + strings.NewReplacer(
		"NEW.namespace", "$1", "NEW.tenant_id", "$2", "NEW.actor_id", "$3", "NEW.actor_kind", "$4",
		"NEW.method", "$5", "NEW.route_id", "$6", "NEW.key_digest", "$7",
	).Replace(replayBody) + ")"
	_, remaining, found = strings.Cut(managedConnectionStandalonePreparationGuardSQL, "PERFORM 1 FROM scim.connections c")
	activeBody, _, ended := strings.Cut(remaining, ";")
	if !found || !ended || !strings.Contains(activeBody, "FOR SHARE OF c") {
		t.Fatal("guard current-connection branch no longer exposes the measured locking query")
	}
	activeSQL := "SELECT 1 FROM scim.connections c" + strings.NewReplacer(
		"NEW.tenant_id", "$1", "NEW.scim_preparation_organization_id", "$2", "NEW.scim_preparation_provider_id", "$3",
		"NEW.scim_preparation_connection_id", "$4", "NEW.scim_preparation_profile", "$5",
	).Replace(activeBody)
	if strings.Contains(replaySQL+activeSQL, "NEW.") {
		t.Fatal("guard query gained an unmeasured trigger binding")
	}
	prepareManagedPointQuery(t, v.f.nativeFixture, connection, "preparation-guard-active", activeSQL, []uint32{25, 25, 25, 25, 17})
	prepareManagedPointQuery(t, v.f.nativeFixture, connection, "preparation-guard-replay", replaySQL, []uint32{25, 25, 25, 25, 25, 25, 17})
	for _, selected := range []struct {
		name     string
		position int
		absent   any
	}{
		{"matched", -1, nil},
		{"absent-tenant", 0, "AAAAAAAAAAAAAAAAAAAABQ"},
		{"absent-organization", 1, "AAAAAAAAAAAAAAAAAAAABQ"},
		{"absent-provider", 2, "guard-plan-absent"},
		{"absent-connection", 3, "AAAAAAAAAAAAAAAAAAAABQ"},
		{"different-profile", 4, bytes.Repeat([]byte{0x71}, 32)},
	} {
		t.Run("active/"+selected.name, func(t *testing.T) {
			args := append(append([]any(nil), scopeArgs...), profile)
			want := 1
			if selected.position >= 0 {
				args[selected.position], want = selected.absent, 0
			}
			measureManagedPointQuery(t, v.f.nativeFixture, connection, "preparation-guard-active", activeSQL, args, want, 1,
				[]string{"connections", "managed_connections"}, func(row []any) bool { return len(row) == 1 && row[0] == int32(1) })
		})
	}
	for _, selected := range []struct {
		name     string
		position int
		absent   any
	}{
		{"matched", -1, nil},
		{"absent-namespace", 0, "guard-plan-absent"},
		{"absent-tenant", 1, "AAAAAAAAAAAAAAAAAAAABQ"},
		{"absent-actor", 2, "AAAAAAAAAAAAAAAAAAAABQ"},
		{"different-actor-kind", 3, "user"},
		{"different-method", 4, "POST"},
		{"absent-route", 5, "guard-plan-absent"},
		{"absent-key", 6, bytes.Repeat([]byte{0x72}, 32)},
	} {
		t.Run("replay/"+selected.name, func(t *testing.T) {
			args := []any{namespace, tenant, actor, kind, method, route, key}
			want := selected.position < 0
			if selected.position >= 0 {
				args[selected.position] = selected.absent
			}
			measureManagedPointQuery(t, v.f.nativeFixture, connection, "preparation-guard-replay", replaySQL, args, 1, 1,
				[]string{"request_key_mappings"}, func(row []any) bool { return len(row) == 1 && row[0] == want })
		})
	}
	measureManagedPreparationGuardInsertion(t, v.f.nativeFixture, connection, original)
	t.Log("each nested statement examines <=1 row per relation; new custody checks replay then current connection, with at most one retry replay check. Isolated warm samples exclude fixture setup, pool acquisition, authorization, complete PATCH latency, cold I/O and contention")
}

func measureManagedPreparationGuardInsertion(t *testing.T, f *nativeFixture, connection *pgx.Conn, original []byte) {
	t.Helper()
	fixtureKey := sha256.Sum256([]byte("guard-plan-transaction-fixture"))
	for _, item := range []struct {
		name         string
		key, command []byte
		inserted     int64
	}{
		{"new", fixtureKey[:], fixtureKey[:16], 1},
		{"existing", nil, nil, 0},
	} {
		args := []any{original, item.key, item.command, nil}
		var plan []byte
		for sample := range 4 {
			tx, err := connection.Begin(f.ctx)
			if err != nil {
				t.Fatal("begin measured fixture insert", err)
			}
			if sample == 0 {
				err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+guardFixtureCorrelationInsert, args...).Scan(&plan)
			} else {
				before := time.Now()
				tag, insertErr := tx.Exec(f.ctx, guardFixtureCorrelationInsert, args...)
				t.Logf("managed guard %s-key insert sample %d: client=%v rows=%d", item.name, sample, time.Since(before), tag.RowsAffected())
				err = insertErr
				if err == nil && tag.RowsAffected() != item.inserted {
					_ = tx.Rollback(f.ctx)
					t.Fatal("measured statement changed insert or dedup behavior")
				}
			}
			if rollbackErr := tx.Rollback(f.ctx); err != nil || rollbackErr != nil {
				t.Fatal("measure and roll back guarded fixture insert", err, rollbackErr)
			}
		}
		var explained []struct {
			Triggers []struct {
				Name  string  `json:"Trigger Name"`
				Time  float64 `json:"Time"`
				Calls int     `json:"Calls"`
			}
		}
		if json.Unmarshal(plan, &explained) != nil || len(explained) != 1 {
			t.Fatal("inspect the rolled-back INSERT plan")
		}
		found := false
		for _, trigger := range explained[0].Triggers {
			if trigger.Name == "scim_managed_standalone_preparation_connection_guard" && trigger.Calls == 1 {
				found = true
				t.Logf("managed guard %s-key INSERT trigger: server instrumentation=%gms (one invocation)", item.name, trigger.Time)
			}
		}
		if !found {
			t.Fatal("the measured INSERT did not execute the selected SCIM guard")
		}
	}
}
