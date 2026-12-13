//go:build integration

package scimpostgres

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// Measure the actual new statements and owning operation on bounded native
// values. This isolated warm fixture is not production or contention evidence.
func TestDirectoryUsersByResourceIDsRepresentativePointPlans(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	template, _ := createDirectoryObservedUser(t, f, "SelectivePlanTemplate")
	sparseConfig := f.config
	sparseConfig.Scope.ConnectionID = "selective-plan-sparse"
	sparseNative, err := NewService(f.pool, sparseConfig, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sparseNative.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal(err)
	}
	sparse, err := NewGroupsService(sparseNative, 0)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s';
 CREATE TEMP TABLE selective_user_plan_rows AS
 SELECT n,CASE WHEN n<=8192 THEN 'connection-a' ELSE 'selective-plan-sparse' END::text AS connection_id,
 translate(rtrim(encode(decode(md5('selective-plan-resource-'||n),'hex'),'base64'),'='),'+/','-_') AS resource_id,
 translate(rtrim(encode(decode(md5('selective-plan-command-'||n),'hex'),'base64'),'='),'+/','-_') AS command_id
 FROM generate_series(1,8200) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT $1,resource_id,'active',1 FROM selective_user_plan_rows`, string(f.config.Scope.TenantID)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,generation,deleted_at,command_id,effect_digest)
 SELECT s.tenant_id,s.organization_id,s.provider_id,p.connection_id,p.resource_id,p.resource_id,
 'selective-plan-'||p.n,sha256(convert_to('selective-plan-'||p.n,'UTF8')),'',
 CASE WHEN mod(p.n,11)=0 THEN convert_to('null','UTF8') ELSE
 convert_to(jsonb_set(convert_from(s.resource,'UTF8')::jsonb,'{ID}',to_jsonb(p.resource_id))::text,'UTF8') END,
 CASE WHEN mod(p.n,11)=0 THEN 2 ELSE 1 END,
 CASE WHEN mod(p.n,11)=0 THEN now() END,p.command_id,s.effect_digest
 FROM scim.users s CROSS JOIN selective_user_plan_rows p WHERE s.resource_id=$1`, template.ResourceID); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.users; ANALYZE scim.connections`); err != nil {
		t.Fatal(err)
	}
	installDirectorySourceEpoch(t, f)
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	logDirectoryUserObservationSchema(t, f, connection.Conn())
	rows, err := connection.Query(f.ctx, `SELECT resource_id FROM selective_user_plan_rows WHERE n<=128 ORDER BY n`)
	if err != nil {
		t.Fatal(err)
	}
	var dense []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			rows.Close()
			t.Fatal("read bounded representative IDs")
		}
		dense = append(dense, id)
	}
	rows.Close()
	if rows.Err() != nil || len(dense) != 128 {
		t.Fatal("representative maximum selection unavailable", rows.Err())
	}
	missing := make([]string, len(dense))
	for i := range missing {
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		missing[i] = string(id)
	}
	mostlyMissing := append([]string(nil), missing...)
	mostlyMissing[64] = dense[64]
	queries := []struct{ name, sql string }{{"selective-preflight", directoryUserSelectivePreflightSQL}, {"selective-read", directoryUserSelectiveReadSQL}}
	for _, query := range queries {
		prepared, err := connection.Conn().Prepare(f.ctx, query.name, query.sql)
		if err != nil || len(prepared.ParamOIDs) != 14 || prepared.ParamOIDs[12] != 1700 || prepared.ParamOIDs[13] != 1009 {
			t.Fatal("native epoch/text-array binding types changed", err)
		}
		t.Logf("%s actual parameter OIDs=%v; SQL=%s", query.name, prepared.ParamOIDs, query.sql)
	}
	t.Logf("PostgreSQL %s; 8201 retained Users, dense source=8193/sparse source=8; native bounded payloads with exact IDs and every eleventh generated row a canonical tombstone; normal planner/fresh statistics; warm sequential samples, no concurrent writer; no production-scale claim", engine)
	for _, test := range []struct {
		name    string
		owner   *GroupsService
		ids     []string
		found   int
		changed bool
	}{
		{"one requested hit", groups, dense[127:], 1, false},
		{"maximum dense list", groups, dense, 128, false},
		{"maximum missing list", groups, missing, 0, false},
		{"one hit among missing", groups, mostlyMissing, 1, false},
		{"same IDs foreign connection", sparse, dense, 0, false},
		{"changed original epoch", groups, dense, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			observation, err := test.owner.ObserveDirectorySource(f.ctx, test.owner.native.config().Scope)
			if err != nil {
				t.Fatal(err)
			}
			bindings, err := observation.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			epoch, err := test.owner.ReadDirectorySourceEpoch(f.ctx, observation)
			if err != nil {
				t.Fatal(err)
			}
			if test.changed {
				epoch.Revision++
			}
			args := append(directorySourceReadArguments(test.owner.native, bindings, observation.admission), strconv.FormatUint(epoch.Revision, 10), test.ids)
			for _, query := range queries {
				var samples [3]time.Duration
				for sample := range samples {
					start := time.Now()
					if query.name == "selective-preflight" {
						var admitted bool
						var size snapshotSize
						if err := connection.QueryRow(f.ctx, query.sql, args...).Scan(&admitted, &size.count, &size.bytes); err != nil || admitted == test.changed || size.count != int64(test.found) {
							t.Fatal("actual selective preflight changed authority or population", err)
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
						if rows.Err() != nil || count != test.found {
							t.Fatal("selective read changed bounded result cardinality", rows.Err(), count)
						}
					}
					samples[sample] = time.Since(start)
				}
				var wire []byte
				if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query.sql, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var plan []struct{ Plan rootSnapshotPlanNode }
				if json.Unmarshal(wire, &plan) != nil || len(plan) != 1 {
					t.Fatal("invalid selective statement plan")
				}
				requireDirectoryUsersByResourceIDsPointPlan(t, plan[0].Plan, len(test.ids), test.changed)
				t.Logf("%s targets=%d returned=%d raw pgx client samples=%v; sanitized plan=%s", query.name, len(test.ids), test.found, samples, parseBulkQueryPlan(t, wire).sanitized(t))
			}
			if !test.changed {
				var samples [3]time.Duration
				for sample := range samples {
					start := time.Now()
					got, err := test.owner.ReadDirectoryUsersByResourceIDs(f.ctx, observation, epoch, test.ids, scim.SnapshotBudget{Resources: len(test.ids), Bytes: f.config.Limits.SnapshotBytes})
					if err != nil || !got.Complete || len(got.Users) != test.found {
						t.Fatal("owning selective operation changed native results", err)
					}
					samples[sample] = time.Since(start)
				}
				t.Logf("owning operation full client samples=%v including snapshot, classification, existing owner and final epoch checks; no per-ID statement amplification", samples)
			}
		})
	}
}

func requireDirectoryUsersByResourceIDsPointPlan(t *testing.T, root rootSnapshotPlanNode, requested int, stale bool) {
	t.Helper()
	var examined float64
	var walk func(rootSnapshotPlanNode)
	walk = func(node rootSnapshotPlanNode) {
		if node.Relation == "users" {
			if node.Index != "users_pkey" || node.Loops > float64(requested) || node.Filtered != 0 || node.Rechecked != 0 || stale && node.Loops > 0 {
				t.Fatal("selective query did not retain bounded exact primary-key probes", node.Node, node.Index, node.Loops)
			}
			for _, key := range []string{"tenant_id", "organization_id", "provider_id", "connection_id", "resource_id"} {
				if !strings.Contains(node.Condition, key) {
					t.Fatal("selective User lookup omitted a primary-key dimension", key)
				}
			}
			examined += node.Rows * node.Loops
		}
		for _, child := range node.Plans {
			walk(child)
		}
	}
	walk(root)
	if examined > float64(requested) {
		t.Fatal("selective read examined unrelated User rows", examined, requested)
	}
}
