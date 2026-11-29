//go:build integration

package scimpostgres

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

type rootSnapshotPlanNode struct {
	Node      string                 `json:"Node Type"`
	Relation  string                 `json:"Relation Name"`
	Alias     string                 `json:"Alias"`
	Index     string                 `json:"Index Name"`
	Condition string                 `json:"Index Cond"`
	Rows      float64                `json:"Actual Rows"`
	Loops     float64                `json:"Actual Loops"`
	Filtered  float64                `json:"Rows Removed by Filter"`
	Rechecked float64                `json:"Rows Removed by Index Recheck"`
	Plans     []rootSnapshotPlanNode `json:"Plans"`
}

func (p rootSnapshotPlanNode) resourceWork(relation string) (float64, bool, bool) {
	var examined float64
	indexed, sequential := false, false
	if p.Relation == relation && p.Alias != "u" {
		examined = (p.Rows + p.Filtered + p.Rechecked) * p.Loops
		sequential = p.Node == "Seq Scan"
	}
	if p.Index != "" {
		indexed = true
		for _, dimension := range []string{"tenant_id", "organization_id", "provider_id", "connection_id"} {
			indexed = indexed && strings.Contains(p.Condition, dimension)
		}
	}
	for _, child := range p.Plans {
		n, hit, scan := child.resourceWork(relation)
		examined += n
		indexed, sequential = indexed || hit, sequential || scan
	}
	return examined, indexed, sequential
}

// These are warm, sequential synthetic measurements of unchanged statements
// reused by the mixed snapshot, not production latency or concurrency evidence.
func TestNativeRootSnapshotRepresentativeScopedPlans(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	user := createNativeNamed(t, f, "SnapshotPlanUser", "Snapshot plan identity")
	created, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "snapshot-plan-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Snapshot plan Group"}`))
	if err != nil {
		t.Fatal("seed native Group template", err)
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE root_snapshot_plan_seed AS
 SELECT n,CASE WHEN n<=10000 THEN 'snapshot-overfull' WHEN n<=10512 THEN 'snapshot-admitted' ELSE 'snapshot-sparse' END::text AS connection_id,
 translate(rtrim(encode(decode(md5('snapshot-plan-user-'||n),'hex'),'base64'),'='),'+/','-_') AS user_id,
 translate(rtrim(encode(decode(md5('snapshot-plan-group-'||n),'hex'),'base64'),'='),'+/','-_') AS group_id,
 translate(rtrim(encode(decode(md5('snapshot-plan-user-command-'||n),'hex'),'base64'),'='),'+/','-_') AS user_command,
 translate(rtrim(encode(decode(md5('snapshot-plan-group-command-'||n),'hex'),'base64'),'='),'+/','-_') AS group_command
 FROM generate_series(1,10515) n`); err != nil {
		t.Fatal("seed bounded representative scope distribution", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT c.tenant_id,c.organization_id,c.provider_id,p.connection_id,c.credential_id,c.credential_digest,c.configuration_digest,c.version,c.state,c.expires_at,c.authority_version,c.organization_credential_version,
 translate(rtrim(encode(decode(md5('snapshot-plan-connection-'||p.connection_id),'hex'),'base64'),'='),'+/','-_'),c.effect_digest
 FROM scim.connections c CROSS JOIN (SELECT DISTINCT connection_id FROM root_snapshot_plan_seed) p
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4`, scopeArgs(f.config.Scope)...); err != nil {
		t.Fatal("seed synthetic connection owners", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT $1,user_id,'active',1 FROM root_snapshot_plan_seed`, string(f.config.Scope.TenantID)); err != nil {
		t.Fatal("seed representative native identities", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest)
 SELECT s.tenant_id,s.organization_id,s.provider_id,p.connection_id,p.user_id,p.user_id,
 'snapshot-plan-'||p.n,sha256(convert_to('snapshot-plan-'||p.n,'UTF8')),'',
 convert_to(jsonb_set(convert_from(s.resource,'UTF8')::jsonb,'{ID}',to_jsonb(p.user_id))::text,'UTF8'),p.user_command,s.effect_digest
 FROM scim.users s CROSS JOIN root_snapshot_plan_seed p WHERE s.resource_id=$1`, user); err != nil {
		t.Fatal("seed representative User partitions", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.groups
 (tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,effect_digest)
 SELECT s.tenant_id,s.organization_id,s.provider_id,p.connection_id,p.group_id,
 convert_to(jsonb_set(convert_from(s.resource,'UTF8')::jsonb,'{ID}',to_jsonb(p.group_id))::text,'UTF8'),p.group_command,s.effect_digest
 FROM scim.groups s CROSS JOIN root_snapshot_plan_seed p WHERE s.resource_id=$1`, groupID(t, created)); err != nil {
		t.Fatal("seed representative Group partitions", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.users; ANALYZE scim.groups; ANALYZE identity.users`); err != nil {
		t.Fatal(err)
	}
	var version string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; each projection table=10516 rows; overfull scope=10000/type, admitted scope=512/type, sparse scope=3/type, original scope=1/type; normal planner, fresh statistics, warm cache, sequential client, no concurrent writer; excludes authentication/policy and production workload", version)
	for _, metadata := range []string{
		`SELECT c.relname||'.'||a.attname||'='||format_type(a.atttypid,a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE a.attrelid IN ('scim.users'::regclass,'scim.groups'::regclass,'identity.users'::regclass) AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum`,
		`SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid IN ('scim.users'::regclass,'scim.groups'::regclass,'identity.users'::regclass) AND indisvalid AND indisready ORDER BY indexrelid`,
	} {
		rows, err := connection.Query(f.ctx, metadata)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			t.Log(value)
		}
		rows.Close()
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
	}
	for _, query := range []struct {
		name, sql, relation string
		preflight           bool
	}{
		{"User preflight", nativeUserSnapshotPreflight, "users", true},
		{"Group preflight", nativeGroupSnapshotPreflight, "groups", true},
		{"User read", nativeUserSnapshotRead, "users", false},
		{"Group read", nativeGroupSnapshotRead, "groups", false},
	} {
		oids := []uint32{25, 25, 25, 25}
		if query.preflight {
			oids = append(oids, 20)
		}
		for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
			description, err := connection.Conn().Prepare(f.ctx, "", prefix+query.sql)
			if err != nil {
				t.Fatal("prepare actual snapshot statement", err)
			}
			if !slices.Equal(description.ParamOIDs, oids) {
				t.Fatalf("%s changed native binding OIDs: %v", query.name, description.ParamOIDs)
			}
			t.Logf("%s SQL=%s; ParamOIDs=%v", query.name, prefix+query.sql, description.ParamOIDs)
		}
		for _, tc := range []struct {
			name, connection string
			rows, maximum    int
		}{
			{"no match", "snapshot-missing", 0, 8},
			{"sparse", "snapshot-sparse", 3, 8},
			{"admitted dense", "snapshot-admitted", 512, 1024},
			{"overfull sentinel", "snapshot-overfull", 10000, 16},
		} {
			// The owning adapter never executes a payload read after failed
			// aggregate admission; do not benchmark that unreachable workload.
			if !query.preflight && tc.rows > tc.maximum {
				continue
			}
			scope := f.config.Scope
			scope.ConnectionID = tc.connection
			args := scopeArgs(scope)
			want := tc.rows
			if query.preflight {
				maximum := tc.maximum
				if query.relation == "groups" && tc.rows <= maximum {
					maximum -= tc.rows
				}
				args = append(args, maximum+1)
				want = min(want, maximum+1)
				t.Logf("%s/%s native bindings: tenant=%q (%T), organization=%q (%T), provider=%q (%T), connection=%q (%T), limit=%v (%T)", query.name, tc.name, args[0], args[0], args[1], args[1], args[2], args[2], args[3], args[3], args[4], args[4])
			} else {
				t.Logf("%s/%s native bindings: tenant=%q (%T), organization=%q (%T), provider=%q (%T), connection=%q (%T)", query.name, tc.name, args[0], args[0], args[1], args[1], args[2], args[2], args[3], args[3])
			}
			var wire []byte
			if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, args...).Scan(&wire); err != nil {
				t.Fatal("measure actual scoped snapshot plan", err)
			}
			var plan []struct {
				Plan rootSnapshotPlanNode
				MS   float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
				t.Fatal("decode measured snapshot plan", err)
			}
			examined, indexed, sequential := plan[0].Plan.resourceWork(query.relation)
			if !indexed || sequential || examined > float64(want) {
				t.Fatalf("%s/%s scanned beyond its indexed scope/bound: %s", query.name, tc.name, wire)
			}
			var elapsed [3]time.Duration
			for sample := range elapsed {
				start := time.Now()
				if query.preflight {
					var count, bytes int64
					if err := connection.QueryRow(f.ctx, query.sql, args...).Scan(&count, &bytes); err != nil || count != int64(want) || bytes < 0 {
						t.Fatal("preflight returned unexpected bounded aggregate", err, count, bytes)
					}
				} else {
					rows, err := connection.Query(f.ctx, query.sql, args...)
					if err != nil {
						t.Fatal(err)
					}
					count := 0
					for rows.Next() {
						if _, err := rows.Values(); err != nil {
							rows.Close()
							t.Fatal(err)
						}
						count++
					}
					rows.Close()
					if rows.Err() != nil || count != want {
						t.Fatal("actual snapshot read returned unexpected rows", rows.Err(), count)
					}
				}
				elapsed[sample] = time.Since(start)
			}
			t.Logf("%s/%s returned=%d projection rows examined=%.0f indexed scope=%t server=%.3fms native client samples=%v; full plan/buffers=%s", query.name, tc.name, want, examined, indexed, plan[0].MS, elapsed, wire)
		}
	}
	for _, tc := range []struct {
		name          string
		rows, maximum int
	}{
		{"snapshot-missing", 0, 8}, {"snapshot-sparse", 3, 8}, {"snapshot-admitted", 512, 1024}, {"snapshot-overfull", 10000, 16},
	} {
		var elapsed [3]time.Duration
		for sample := range elapsed {
			scope := f.config.Scope
			scope.ConnectionID = tc.name
			start := time.Now()
			tx, err := connection.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			result, readErr := readNativeRootSnapshot(f.ctx, tx, scope, scim.SnapshotBudget{Resources: tc.maximum, Bytes: f.config.Limits.SnapshotBytes})
			commitErr := tx.Commit(f.ctx)
			elapsed[sample] = time.Since(start)
			if readErr != nil || commitErr != nil {
				t.Fatal("measure owning mixed snapshot", readErr, commitErr)
			}
			if result.Scope != scope || result.Complete != (2*tc.rows <= tc.maximum) || result.Complete && len(result.Resources) != 2*tc.rows || !result.Complete && len(result.Resources) != 0 {
				t.Fatal("owning snapshot lost scope, aggregate admission or exact resource count")
			}
		}
		t.Logf("owning native mixed snapshot scope=%s per-type=%d aggregate cap=%d transaction/client samples=%v; four statements when admitted, User preflight only when overfull", tc.name, tc.rows, tc.maximum, elapsed)
	}
}
