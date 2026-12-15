//go:build integration

package scimpostgres

import (
	"strings"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

// Measure only the new projection statement. Existing primary connection,
// native session and organization authority reads retain their own gates.
func TestManagedReconcileProjectionRepresentativePlans(t *testing.T) {
	f, _, record := newManagedReconcileProjectionFixture(t)
	scope := record.Scope()
	sparse := scope
	sparse.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAACw"
	seedManagedReconcileProjectionConnection(t, f, sparse)
	foreign := scope
	foreign.ProviderID = "other-provider"
	seedManagedReconcileProjectionConnection(t, f, foreign)
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE reconcile_projection_plan_fixture AS
 SELECT n,$1::text AS tenant_id,$2::text AS organization_id,
 CASE WHEN n<=8003 THEN $3::text ELSE $5::text END AS provider_id,
 CASE WHEN n BETWEEN 8001 AND 8003 THEN $6::text ELSE $4::text END AS connection_id,
 translate(rtrim(encode(decode(md5('reconcile-resource-'||n),'hex'),'base64'),'='),'+/','-_') AS resource_id,
 translate(rtrim(encode(decode(md5('reconcile-command-'||n),'hex'),'base64'),'='),'+/','-_') AS command_id,
 translate(rtrim(encode(decode(md5('reconcile-version-'||n),'hex'),'base64'),'='),'+/','-_') AS version_id,
 'reconcile-local-'||n AS user_id
 FROM generate_series(1,10003) n`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), string(foreign.ProviderID), string(sparse.ProviderConnectionID)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT tenant_id,user_id,'active',1 FROM reconcile_projection_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.users(tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest,generation,deleted_at)
 SELECT tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,resource_id,sha256(convert_to(resource_id,'UTF8')),'',
 convert_to(CASE WHEN n%10=0 THEN 'null' ELSE jsonb_build_object('ID',resource_id,'Version',chr(34)||version_id||chr(34),'Attributes',jsonb_build_object('syntheticPadding',repeat('x',CASE WHEN n%100=1 THEN 130900 ELSE 4096 END)) || CASE WHEN n%3=0 THEN jsonb_build_object('active',true) WHEN n%3=1 THEN jsonb_build_object('active',false) ELSE '{}'::jsonb END)::text END,'UTF8'),
 command_id,sha256('synthetic effect'),1,CASE WHEN n%10=0 THEN clock_timestamp() END
 FROM reconcile_projection_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.groups(tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,effect_digest,generation,deleted_at)
 SELECT tenant_id,organization_id,provider_id,connection_id,resource_id,
 convert_to(CASE WHEN n%10=0 THEN 'null' ELSE jsonb_build_object('ID',resource_id,'Version',chr(34)||version_id||chr(34),'Attributes',jsonb_build_object('syntheticPadding',repeat('x',CASE WHEN n%100=1 THEN 130900 ELSE 4096 END)) || CASE WHEN n%3=0 THEN jsonb_build_object('active',true) WHEN n%3=1 THEN jsonb_build_object('active',false) ELSE '{}'::jsonb END)::text END,'UTF8'),
 command_id,sha256('synthetic effect'),1,CASE WHEN n%10=0 THEN clock_timestamp() END
 FROM reconcile_projection_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.users; ANALYZE scim.groups`); err != nil {
		t.Fatal(err)
	}
	var server string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&server); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; each projection=10003, selected exact partition=8000 (800 tombstones), sparse sibling connection=3, foreign provider=2000; live Versions distinct from commands and activity cycles true/false/missing; synthetic 4 KiB payloads and 1%% near row-size ceiling, not protocol-conformance fixtures; normal planner; fresh statistics; warm sequential isolated client; no concurrent writer", server)
	columns, err := connection.Query(f.ctx, `SELECT c.relname,a.attname,format_type(a.atttypid,a.atttypmod)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.users'::regclass,'scim.groups'::regclass) AND a.attnum>0 AND NOT a.attisdropped
 AND a.attname IN('tenant_id','organization_id','provider_id','connection_id','resource_id','user_id','command_id','deleted_at','resource') ORDER BY c.relname,a.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for columns.Next() {
		var table, column, kind string
		if err := columns.Scan(&table, &column, &kind); err != nil {
			columns.Close()
			t.Fatal(err)
		}
		t.Logf("actual column %s.%s=%s", table, column, kind)
	}
	columns.Close()
	if columns.Err() != nil {
		t.Fatal(columns.Err())
	}
	rows, err := connection.Query(f.ctx, `SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid IN('scim.users'::regclass,'scim.groups'::regclass) AND indisvalid AND indisready ORDER BY indexrelid`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var definition string
		if err := rows.Scan(&definition); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		t.Logf("usable index=%s", definition)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	for _, query := range []struct{ kind, sql, table string }{
		{"User", managedReconcileUserProjectionSQL, "users"},
		{"Group", managedReconcileGroupProjectionSQL, "groups"},
	} {
		description, err := connection.Conn().Prepare(f.ctx, "reconcile-projection-"+query.table, query.sql)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s SQL=%s; native pgx parameter OIDs=%v; actual bindings=string,string,string,string,string,int,int", query.kind, query.sql, description.ParamOIDs)
		idAt := func(offset int) string {
			t.Helper()
			var id string
			if err := connection.QueryRow(f.ctx, `SELECT resource_id FROM reconcile_projection_plan_fixture WHERE n<=8000 ORDER BY resource_id OFFSET $1 LIMIT 1`, offset).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		}
		for _, test := range []struct {
			name  string
			scope scim.ConnectionScope
			after string
			limit int
		}{
			{"dense-first-minimum", scope, "", 1},
			{"dense-first-maximum", scope, "", 128},
			{"dense-middle", scope, idAt(4000), 128},
			{"dense-tail", scope, idAt(7997), 128},
			{"dense-exhausted", scope, idAt(7999), 128},
			{"sparse-sibling", sparse, "", 128},
			{"missing-connection", scim.ConnectionScope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: scope.ProviderID, ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAACQ"}, "", 128},
		} {
			t.Run(query.kind+"/"+test.name, func(t *testing.T) {
				args := []any{string(test.scope.TenantID), string(test.scope.OrganizationID), string(test.scope.ProviderID), string(test.scope.ProviderConnectionID), test.after, test.limit + 1}
				expectedRows, err := connection.Query(f.ctx, `SELECT resource_id,CASE WHEN n%10=0 THEN '' ELSE chr(34)||version_id||chr(34) END,
 CASE WHEN n%10=0 THEN command_id ELSE '' END,n%10=0,
 CASE WHEN n%10=0 OR n%3=2 THEN 0 WHEN n%3=0 THEN 1 ELSE 2 END::smallint
 FROM reconcile_projection_plan_fixture WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id>$5 ORDER BY resource_id LIMIT $6`, args...)
				if err != nil {
					t.Fatal(err)
				}
				type expectedProjection struct {
					id, version, deletionCommand string
					deleted                      bool
					userActivity                 int16
				}
				var expected []expectedProjection
				for expectedRows.Next() {
					var resource expectedProjection
					if err := expectedRows.Scan(&resource.id, &resource.version, &resource.deletionCommand, &resource.deleted, &resource.userActivity); err != nil {
						expectedRows.Close()
						t.Fatal(err)
					}
					expected = append(expected, resource)
				}
				expectedRows.Close()
				if expectedRows.Err() != nil {
					t.Fatal(expectedRows.Err())
				}
				args = append(args, scim.DefaultLimits().SnapshotBytes)
				var wire []byte
				if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query.sql, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				plan := parseBulkQueryPlan(t, wire)
				var examined float64
				var inspect func(bulkQueryPlanNode)
				inspect = func(node bulkQueryPlanNode) {
					if node.Relation == query.table && node.Loops > 0 {
						if !strings.Contains(node.NodeType, "Index") || node.Index != query.table+"_pkey" {
							t.Fatalf("projection lost the existing partitioned primary-key access path: %s", plan.sanitized(t))
						}
						examined += (node.Rows + node.Filtered) * node.Loops
					}
					for _, child := range node.Plans {
						inspect(child)
					}
				}
				inspect(plan.Plan)
				if plan.Plan.Rows != float64(len(expected)) || examined > float64(test.limit+1) {
					t.Fatalf("page returned wrong count or examined more than limit+1 projection rows: %s", plan.sanitized(t))
				}
				var samples [3]time.Duration
				for sample := range samples {
					start := time.Now()
					rows, err := connection.Query(f.ctx, query.sql, args...)
					if err != nil {
						t.Fatal(err)
					}
					index := 0
					for rows.Next() {
						var id, local, version, deletionCommand string
						var deleted bool
						var userActivity int16
						var resourceBytes int64
						if err := rows.Scan(&id, &local, &version, &deleted, &deletionCommand, &userActivity, &resourceBytes); err != nil || index >= len(expected) || resourceBytes < 1 {
							rows.Close()
							t.Fatal("exact native driver read lost ordered projection metadata", err)
						}
						wanted := expected[index]
						if query.kind == "Group" {
							wanted.userActivity = 0
						}
						if id != wanted.id || version != wanted.version || deletionCommand != wanted.deletionCommand || deleted != wanted.deleted {
							rows.Close()
							t.Fatal("native metadata substituted a command for an ETag or lost the exact tombstone command")
						}
						if query.kind == "Group" && local != "" || query.kind == "User" && local == "" {
							rows.Close()
							t.Fatal("native metadata changed resource-local linkage")
						}
						if userActivity != wanted.userActivity {
							rows.Close()
							t.Fatal("native metadata inferred or lost exact stored User activity")
						}
						index++
					}
					rows.Close()
					samples[sample] = time.Since(start)
					if rows.Err() != nil || index != len(expected) {
						t.Fatal("native projection page incomplete", rows.Err())
					}
				}
				t.Logf("returned=%d examined=%.0f budget=%d; sanitized plan=%s; complete pgx client samples=%v (one statement/sample, includes transfer, excludes acquisition/setup/admin authority reads)", len(expected), examined, test.limit+1, plan.sanitized(t), samples)
			})
		}
	}
}
