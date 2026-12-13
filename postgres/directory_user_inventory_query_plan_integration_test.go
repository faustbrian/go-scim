//go:build integration

package scimpostgres

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

// Measure the actual scoped inventory statements under retained User density.
// These isolated warm query measurements are not production latency evidence.
func TestDirectoryUserInventoryRepresentativePlans(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	user := createNativeNamed(t, f, "UserInventoryPlan", "Inventory synthetic source")
	sources := map[string]*GroupsService{"overfull": groups}
	for _, name := range []string{"sparse", "admitted", "empty"} {
		cfg := f.config
		cfg.Scope.ConnectionID = "inventory-plan-" + name
		native, err := NewService(f.pool, cfg, f.keys)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := native.InitializeConfiguredConnection(f.ctx); err != nil {
			t.Fatal(err)
		}
		sources[name], err = NewGroupsService(native, scim.DefaultGroupMembers)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `WITH source AS (SELECT * FROM scim.users WHERE resource_id=$1),
 seeds AS (SELECT n,translate(rtrim(encode(decode(md5('inventory-plan-user-'||n),'hex'),'base64'),'='),'+/','-_') AS id,
 translate(rtrim(encode(decode(md5('inventory-plan-command-'||n),'hex'),'base64'),'='),'+/','-_') AS command
 FROM generate_series(1,4131) n),
 users AS (INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT source.tenant_id,seeds.id,'active',1 FROM source CROSS JOIN seeds RETURNING user_id)
 INSERT INTO scim.users(tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest)
 SELECT source.tenant_id,source.organization_id,source.provider_id,
 CASE WHEN seeds.n<=4000 THEN source.connection_id WHEN seeds.n<=4128 THEN 'inventory-plan-admitted' ELSE 'inventory-plan-sparse' END,
 seeds.id,seeds.id,'inventory-plan-name-'||seeds.n,sha256(convert_to('inventory-plan-name-'||seeds.n,'UTF8')),'',
 convert_to(jsonb_set(convert_from(source.resource,'UTF8')::jsonb,'{ID}',to_jsonb(seeds.id))::text,'UTF8'),seeds.command,source.effect_digest
 FROM source CROSS JOIN seeds JOIN users ON users.user_id=seeds.id`, user); err != nil {
		t.Fatal("seed retained users across independent connections", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE scim.users; ANALYZE scim.connections`); err != nil {
		t.Fatal(err)
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s, retained User rows=4132: overfull=4001, admitted=128, sparse=3, empty=0; fresh statistics", engine)
	logDirectoryUserObservationSchema(t, f, connection.Conn())
	for _, query := range []struct{ name, sql string }{{"inventory-preflight", directoryUserInventoryPreflightSQL}, {"inventory-read", directoryUserInventoryReadSQL}} {
		description, err := connection.Conn().Prepare(f.ctx, query.name, query.sql)
		if err != nil || len(description.ParamOIDs) != 13 || description.ParamOIDs[12] != 20 {
			t.Fatalf("%s did not bind the actual typed native limit: %v", query.name, err)
		}
		t.Logf("%s actual parameter OIDs=%v; SQL=%s", query.name, description.ParamOIDs, query.sql)
	}
	for _, test := range []struct {
		name, source     string
		budget, examined int
	}{{"over-limit", "overfull", 16, 17}, {"exact-limit", "admitted", 128, 128}, {"short", "sparse", 16, 3}, {"empty", "empty", 16, 0}, {"stale-source", "overfull", 16, 0}} {
		t.Run(test.name, func(t *testing.T) {
			selected := sources[test.source]
			observed, err := selected.ObserveDirectorySource(f.ctx, selected.native.config().Scope)
			if err != nil {
				t.Fatal(err)
			}
			bindings, err := observed.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			args := directorySourceReadArguments(selected.native, bindings, observed.admission)
			stale := test.name == "stale-source"
			if stale {
				args[4] = strconv.FormatUint(bindings.ConnectionVersion+1, 10)
			}
			measure := func(sql string, bind []any, rootRows int) {
				t.Helper()
				before := time.Now()
				var wire []byte
				if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+sql, bind...).Scan(&wire); err != nil {
					t.Fatal("measure actual native inventory statement", err)
				}
				var parsed []struct{ Plan rootSnapshotPlanNode }
				if err := json.Unmarshal(wire, &parsed); err != nil || len(parsed) != 1 || parsed[0].Plan.Rows != float64(rootRows) {
					t.Fatal("unexpected inventory plan row count", err)
				}
				requireDirectoryUserInventoryRange(t, parsed[0].Plan, test.examined, stale)
				t.Logf("examined=%d client_explain=%s plan=%s", test.examined, time.Since(before), parseBulkQueryPlan(t, wire).sanitized(t))
			}
			var elapsed [3]time.Duration
			for sample := range elapsed {
				start := time.Now()
				var admitted bool
				var size snapshotSize
				if err := connection.QueryRow(f.ctx, directoryUserInventoryPreflightSQL, append(args, test.budget+1)...).Scan(&admitted, &size.count, &size.bytes); err != nil || admitted == stale || size.count != int64(test.examined) || (size.bytes > 0) != (test.examined > 0) {
					t.Fatal("actual inventory preflight changed authority or population", err)
				}
				if !stale && test.examined <= test.budget {
					rows, err := connection.Query(f.ctx, directoryUserInventoryReadSQL, append(args, test.examined+1)...)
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
					if rows.Err() != nil || count != test.examined {
						t.Fatal("actual inventory SQL did not transfer bounded records", count, rows.Err())
					}
				}
				elapsed[sample] = time.Since(start)
			}
			measure(directoryUserInventoryPreflightSQL, append(args, test.budget+1), 1)
			if test.examined <= test.budget {
				measure(directoryUserInventoryReadSQL, append(args, test.examined+1), test.examined)
			}
			t.Logf("complete SQL client samples=%v; excludes fixture, snapshot transaction setup, classification and owner recheck", elapsed)
		})
	}
}

func requireDirectoryUserInventoryRange(t *testing.T, root rootSnapshotPlanNode, expected int, stale bool) {
	t.Helper()
	var rows float64
	indexed := false
	var walk func(rootSnapshotPlanNode)
	walk = func(node rootSnapshotPlanNode) {
		if node.Relation == "users" && node.Loops > 0 {
			if stale || node.Index != "users_pkey" || node.Loops != 1 || node.Filtered != 0 || node.Rechecked != 0 {
				t.Fatal("inventory accessed non-authoritative or unbounded User rows", node.Node, node.Index)
			}
			for _, key := range []string{"tenant_id", "organization_id", "provider_id", "connection_id"} {
				if !strings.Contains(node.Condition, key) {
					t.Fatal("inventory omitted a native connection key dimension", key)
				}
			}
			rows += node.Rows
			indexed = true
		}
		for _, child := range node.Plans {
			walk(child)
		}
	}
	walk(root)
	if indexed == stale || rows != float64(expected) {
		t.Fatal("inventory SQL did not use the bounded current connection range", indexed, rows, expected)
	}
}
