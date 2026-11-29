//go:build integration

package scimpostgres

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// These measurements exercise the new inventory statement, not deletion or
// cleanup throughput. Retained parents and child checkpoints are synthetic;
// the managed connections and their deletion admissions use the real service.
func TestManagedConnectionDeletionBulkRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "bulk-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "bulk-plan-empty")
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated inventory measurement", err)
	}
	// The helper ordinarily installs the index on an empty fixture. Rebuild
	// it here from the published migration against a populated Bulk table.
	if _, err := connection.Exec(f.ctx, `DROP INDEX scim.bulk_requests_connection_deletion_idx`); err != nil {
		t.Fatal("prepare the isolated pre-index fixture", err)
	}
	seedManagedDeletionBulkPlanRows(t, f, connection, dense, sparse)
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	steps, err := (ConnectionDeletionBulkInventoryMigrationSource{Version: 62}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the exact forward index build", err)
	}
	// The outer fixture deadline and session lock timeout still apply; the
	// statement timeout for read plans must not abort a concurrent build.
	if _, err := connection.Exec(f.ctx, `SET statement_timeout=0`); err != nil {
		t.Fatal("select dedicated concurrent-build timeout policy", err)
	}
	buildStarted := time.Now()
	if _, err := connection.Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("build exact inventory index on retained Bulk parents", err)
	}
	t.Logf("populated isolated concurrent build=%v; no concurrent writers or deployment-size claim", time.Since(buildStarted))
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'`); err != nil {
		t.Fatal("restore bounded inventory measurement", err)
	}
	logManagedDeletionBulkPlanContext(t, f, connection)

	description, err := connection.Prepare(f.ctx, "managed-deletion-bulk-plan", observeConnectionDeletionBulkSQL)
	wantOIDs := []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 25, 20}
	if err != nil || description == nil || !slices.Equal(description.ParamOIDs, wantOIDs) {
		t.Fatal("actual inventory bindings must retain string decimal casts and int64 lookahead", description, err)
	}
	t.Logf("inventory SQL=%s; actual pgx parameter OIDs=%v; Go bindings=string*9,int64; primary connection; one statement per page", observeConnectionDeletionBulkSQL, description.ParamOIDs)

	idAt := func(scope ConnectionDeletionBulkScope, offset int) string {
		t.Helper()
		var parent string
		if err := connection.QueryRow(f.ctx, `SELECT parent_id FROM deletion_bulk_plan_fixture
 WHERE connection_id=$1 ORDER BY parent_id OFFSET $2 LIMIT 1`, string(scope.Connection.ProviderConnectionID), offset).Scan(&parent); err != nil {
			t.Fatal("select synthetic ordered cursor", err)
		}
		return parent
	}
	for _, test := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		after string
		limit int
	}{
		{"dense-first-minimum", dense, "", 1},
		{"dense-first-maximum", dense, "", 32},
		{"dense-middle-seek", dense, idAt(dense, 4000), 32},
		{"dense-deep-last-page", dense, idAt(dense, 7996), 32},
		{"dense-exhausted", dense, idAt(dense, 7999), 32},
		{"sparse-first", sparse, "", 32},
		{"sparse-seek", sparse, idAt(sparse, 0), 1},
		{"admitted-no-parents", empty, "", 32},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := managedDeletionBulkPlanArgs(test.scope, test.after, test.limit)
			expected := expectedManagedDeletionBulkPlanRows(t, f, connection, test.scope, test.after, test.limit+1)
			measureManagedDeletionBulkPlan(t, f, connection, args, expected, test.after)
			var operation [3]time.Duration
			for sample := range 4 {
				start := time.Now()
				page, err := service.ObserveConnectionDeletionBulk(f.ctx, test.scope, identity.CommandID(test.after), uint16(test.limit))
				if sample > 0 {
					operation[sample-1] = time.Since(start)
				}
				wantCount := min(test.limit, len(expected))
				var next identity.CommandID
				if len(expected) > test.limit {
					next = identity.CommandID(expected[test.limit-1].parent)
				}
				if err != nil || len(page.Parents) != wantCount || page.NextAfter != next {
					t.Fatal("real inventory operation changed the bounded page or continuation", err)
				}
				for ordinal, parent := range page.Parents {
					want := expected[ordinal]
					if string(parent.CommandID) != want.parent || parent.Incomplete != (want.terminal != want.children) {
						t.Fatal("real inventory operation changed retained completion facts")
					}
				}
			}
			t.Logf("complete inventory operation client samples=%v; one primary statement/call; includes pool acquisition, decoding and page validation", operation)
		})
	}
	t.Log("isolated new-query cost only: no predecessor inventory query exists; one primary statement/page with at most limit+1 parent probes and 1000 child rows per returned/lookahead parent; direct statement samples exclude pool acquisition; all warm serial measurements exclude fixture setup, administrator admission, deletion, cleanup, concurrent writers, cold I/O and production cardinality; no production latency or rollout-cost claim")
}

func seedManagedDeletionBulkPlanAdmissions(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, scope ConnectionDeletionBulkScope) {
	t.Helper()
	// Retained connection/admission history must not leave the two initial
	// authority joins artificially cheap compared with the paged Bulk read.
	const seed = `WITH added AS (
 INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,
    configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT c.tenant_id,c.organization_id,c.provider_id,
   translate(rtrim(encode(decode(md5('bulk-drain-connection-'||n),'hex'),'base64'),'='),'+/','-_'),
   c.credential_id,c.credential_digest,c.configuration_digest,2,'deletion-pending',c.expires_at,c.authority_version,c.organization_credential_version,
   translate(rtrim(encode(decode(md5('bulk-drain-command-'||n),'hex'),'base64'),'='),'+/','-_'),c.effect_digest
 FROM scim.connections c CROSS JOIN generate_series(1,2000) n WHERE c.connection_id=$1
 RETURNING tenant_id,organization_id,provider_id,connection_id,command_id,version
)
INSERT INTO scim.connection_delete_cascades(tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,
 aggregate_version,manifest_version,required_consumers,trigger_event_id,trigger_schema_version,requested_at,deadline,state)
SELECT tenant_id,organization_id,provider_id,connection_id,
 translate(rtrim(encode(decode(md5('bulk-drain-cascade-'||connection_id),'hex'),'base64'),'='),'+/','-_'),
 1,command_id,version,'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',
 encode(sha256(convert_to('bulk-drain-event-'||connection_id,'UTF8')),'hex'),1,statement_timestamp(),statement_timestamp()+interval '1 day','pending'
FROM added`
	if tag, err := connection.Exec(f.ctx, seed, string(scope.Connection.ProviderConnectionID)); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("seed representative connection and cascade history", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades`); err != nil {
		t.Fatal("collect scoped admission plan statistics", err)
	}
	t.Log("2,000 unrelated synthetic connections and pending cascades supplement the real target, sparse, and empty admissions")
}

func seedManagedDeletionBulkPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse ConnectionDeletionBulkScope) {
	t.Helper()
	args := []any{string(dense.Connection.TenantID), string(dense.Connection.OrganizationID), string(dense.Connection.ProviderID), string(dense.Connection.ProviderConnectionID),
		string(sparse.Connection.TenantID), string(sparse.Connection.OrganizationID), string(sparse.Connection.ProviderID), string(sparse.Connection.ProviderConnectionID),
		string(f.config.Scope.TenantID), string(f.config.Scope.OrganizationID), f.config.Scope.ProviderID, f.config.Scope.ConnectionID}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE deletion_bulk_plan_fixture AS
 SELECT n,
 CASE WHEN n<=8000 THEN $1::text WHEN n<=8003 THEN $5::text ELSE $9::text END tenant_id,
 CASE WHEN n<=8000 THEN $2::text WHEN n<=8003 THEN $6::text ELSE $10::text END organization_id,
 CASE WHEN n<=8000 THEN $3::text WHEN n<=8003 THEN $7::text ELSE $11::text END provider_id,
 CASE WHEN n<=8000 THEN $4::text WHEN n<=8003 THEN $8::text ELSE $12::text END connection_id,
 translate(rtrim(encode(decode(md5('deletion-bulk-parent-'||n),'hex'),'base64'),'='),'+/','-_') COLLATE "C" parent_id,
 1::integer child_count FROM generate_series(1,10003) n`, args...); err != nil {
		t.Fatal("seed 10003 representative retained parent scopes", err)
	}
	// The first maximum page and its lookahead carry the full 1000-child
	// contract. Other pages retain shallow rows, keeping this test bounded.
	if _, err := connection.Exec(f.ctx, `UPDATE deletion_bulk_plan_fixture SET child_count=1000
 WHERE parent_id IN (SELECT parent_id FROM deletion_bulk_plan_fixture WHERE n<=8000 ORDER BY parent_id LIMIT 33);
 UPDATE deletion_bulk_plan_fixture SET child_count=32 WHERE n=8002;
 UPDATE deletion_bulk_plan_fixture SET child_count=1000 WHERE n=8003;
 INSERT INTO scim.bulk_requests
 (parent_id,tenant_id,organization_id,provider_id,connection_id,intent_digest,configuration_digest,response_bytes,child_count,fail_on_errors,created_at)
 SELECT p.parent_id,p.tenant_id,p.organization_id,p.provider_id,p.connection_id,
 sha256('synthetic retained intent'),c.configuration_digest,1048576,p.child_count,0,clock_timestamp()
 FROM deletion_bulk_plan_fixture p JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id);
 INSERT INTO scim.bulk_children
 (parent_id,ordinal,command_id,bulk_id,request_fingerprint,resource_id,component_id,component_order,cyclic,dependency_ids,status,result_code,result_resource_id)
 SELECT parent_id,ordinal,
 translate(rtrim(encode(decode(md5('deletion-bulk-child-'||parent_id||'-'||ordinal),'hex'),'base64'),'='),'+/','-_'),
 ''::bytea,sha256('synthetic retained child'),'',ordinal,ordinal,false,ARRAY[]::text[],
 CASE WHEN ordinal%2=0 THEN 'succeeded' ELSE 'admitted' END,
 CASE WHEN ordinal%2=0 THEN 204 ELSE NULL END,
 CASE WHEN ordinal%2=0 THEN parent_id ELSE NULL END
 FROM deletion_bulk_plan_fixture CROSS JOIN LATERAL generate_series(0,child_count-1) ordinal;
 ANALYZE scim.bulk_requests; ANALYZE scim.bulk_children;
 ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades`); err != nil {
		t.Fatal("seed bounded full-width parents and terminal/incomplete checkpoints", err)
	}
	var parents, children int
	if err := connection.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.bulk_requests),(SELECT count(*) FROM scim.bulk_children)`).Scan(&parents, &children); err != nil || parents != 10003 || children != 44000 {
		t.Fatal("representative fixture lost retained parent or child scale", parents, children, err)
	}
}

func logManagedDeletionBulkPlanContext(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn) {
	t.Helper()
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 10003 retained parents: dense=8000, sparse=3, unrelated organization/provider/connection=2000; 44000 retained children; first dense 33 parents have 1000 children each; sparse child counts=1,32,1000; fresh ANALYZE; normal planner, warm serial samples, no concurrent writer", engine)
	rows, err := connection.Query(f.ctx, `SELECT c.relname,a.attname,format_type(a.atttypid,a.atttypmod)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN ('scim.bulk_requests'::regclass,'scim.bulk_children'::regclass,'scim.connection_delete_cascades'::regclass)
 AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table, column, kind string
		if err := rows.Scan(&table, &column, &kind); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		t.Logf("actual column %s.%s=%s", table, column, kind)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	rows, err = connection.Query(f.ctx, `SELECT pg_get_indexdef(indexrelid),indisvalid,indisready,pg_relation_size(indexrelid)
 FROM pg_index WHERE indrelid IN ('scim.bulk_requests'::regclass,'scim.bulk_children'::regclass)
 ORDER BY indexrelid::regclass::text`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var definition string
		var valid, ready bool
		var bytes int64
		if err := rows.Scan(&definition, &valid, &ready, &bytes); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if !valid || !ready {
			rows.Close()
			t.Fatal("representative fixture has an unusable retained Bulk index", definition)
		}
		t.Logf("actual usable index=%s; isolated bytes=%d", definition, bytes)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	var indexBytes, retainedTableBytes int64
	if err := connection.QueryRow(f.ctx, `SELECT pg_relation_size('scim.bulk_requests_connection_deletion_idx'::regclass),pg_total_relation_size('scim.bulk_requests'::regclass)`).Scan(&indexBytes, &retainedTableBytes); err != nil || indexBytes <= 0 || retainedTableBytes <= 0 {
		t.Fatal("measure scoped index storage", err)
	}
	t.Logf("isolated scoped index bytes=%d, %.2f bytes/retained parent; %.2f%% of measured parent heap+all-index bytes=%d; not an estimate of production growth, WAL, insert maintenance or concurrent-build headroom", indexBytes, float64(indexBytes)/10003, 100*float64(indexBytes)/float64(retainedTableBytes), retainedTableBytes)
}

func managedDeletionBulkPlanArgs(scope ConnectionDeletionBulkScope, after string, limit int) []any {
	return []any{string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID),
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), strconv.FormatUint(scope.AggregateVersion, 10), scope.TriggerEventID, after, int64(limit + 1)}
}

type managedDeletionBulkExpectedRow struct {
	parent   string
	children int64
	terminal int64
}

func expectedManagedDeletionBulkPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, scope ConnectionDeletionBulkScope, after string, lookahead int) []managedDeletionBulkExpectedRow {
	t.Helper()
	rows, err := connection.Query(f.ctx, `SELECT parent_id,child_count::bigint,((child_count+1)/2)::bigint
 FROM deletion_bulk_plan_fixture WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND parent_id>$5 ORDER BY parent_id LIMIT $6`, string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID), after, lookahead)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var expected []managedDeletionBulkExpectedRow
	for rows.Next() {
		var row managedDeletionBulkExpectedRow
		if err := rows.Scan(&row.parent, &row.children, &row.terminal); err != nil {
			t.Fatal(err)
		}
		expected = append(expected, row)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return expected
}

func measureManagedDeletionBulkPlan(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, args []any, expected []managedDeletionBulkExpectedRow, after string) {
	t.Helper()
	read := func() {
		t.Helper()
		rows, err := connection.Query(f.ctx, "managed-deletion-bulk-plan", args...)
		if err != nil {
			t.Fatal("execute actual prepared inventory and typed bindings", err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var ready, admitted bool
			var parent *string
			var declared, observed, terminal *int64
			var ordinals *bool
			if err := rows.Scan(&ready, &admitted, &parent, &declared, &observed, &terminal, &ordinals); err != nil {
				t.Fatal("decode actual seven-column inventory projection", err)
			}
			if !ready || !admitted {
				t.Fatal("real admitted deletion or installed inventory index was not recognized")
			}
			if len(expected) == 0 {
				if parent != nil || count != 0 {
					t.Fatal("authorized empty page returned an unrelated parent")
				}
			} else if count >= len(expected) || parent == nil || declared == nil || observed == nil || terminal == nil || ordinals == nil ||
				*parent != expected[count].parent || *declared != expected[count].children || *observed != expected[count].children || *terminal != expected[count].terminal || !*ordinals {
				t.Fatal("inventory changed ordered retained parent or child facts")
			}
			count++
		}
		wantRows := max(1, len(expected))
		if rows.Err() != nil || count != wantRows {
			t.Fatal("inventory returned the wrong bounded result count", count, wantRows, rows.Err())
		}
	}
	read()
	var client [3]time.Duration
	var databaseMS [3]float64
	var childBound int64
	for _, row := range expected {
		childBound += row.children
	}
	for sample := range client {
		start := time.Now()
		read()
		client[sample] = time.Since(start)
		var wire []byte
		if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+observeConnectionDeletionBulkSQL, args...).Scan(&wire); err != nil {
			t.Fatal("measure actual inventory SQL with native binding types", err)
		}
		plan := parseBulkQueryPlan(t, wire)
		requireManagedDeletionBulkPlanBounds(t, wire, plan, len(expected), childBound, after)
		databaseMS[sample] = plan.ExecutionMS
		if sample == 0 {
			t.Logf("sanitized inventory plan=%s", plan.sanitized(t))
		}
	}
	t.Logf("returned parents=%d including lookahead; examined parent bound=%d, child bound=%d; warm complete client samples=%v; instrumented DB execution ms=%v; excludes setup and acquisition", len(expected), len(expected), childBound, client, databaseMS)
}

func requireManagedDeletionBulkPlanBounds(t *testing.T, wire []byte, plan bulkQueryPlan, parents int, childBound int64, after string) {
	t.Helper()
	var raw []struct{ Plan map[string]any }
	if err := json.Unmarshal(wire, &raw); err != nil || len(raw) != 1 {
		t.Fatal("decode inventory access-path predicates", err)
	}
	var parentWork, childWork, childLoops float64
	var scopedIndex bool
	var childIndexAccess func(map[string]any) bool
	childIndexAccess = func(node map[string]any) bool {
		index, _ := node["Index Name"].(string)
		condition, _ := node["Index Cond"].(string)
		if index != "" && strings.Contains(condition, "parent_id") {
			return true
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok && childIndexAccess(nested) {
				return true
			}
		}
		return false
	}
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		relation, _ := node["Relation Name"].(string)
		index, _ := node["Index Name"].(string)
		loops, _ := node["Actual Loops"].(float64)
		rows, _ := node["Actual Rows"].(float64)
		filtered, _ := node["Rows Removed by Filter"].(float64)
		rechecked, _ := node["Rows Removed by Index Recheck"].(float64)
		if relation == "bulk_requests" && loops > 0 {
			parentWork += (rows + filtered + rechecked) * loops
			if loops > 1 || index == "" {
				t.Fatal("inventory traversed retained global parents without bounded indexed access", plan.sanitized(t))
			}
			if index == connectionDeletionBulkInventoryIndex {
				condition, _ := node["Index Cond"].(string)
				for _, key := range []string{"tenant_id", "organization_id", "provider_id", "connection_id"} {
					if !strings.Contains(condition, key) {
						t.Fatal("inventory scope was a post-index filter rather than an index boundary", key, plan.sanitized(t))
					}
				}
				if after != "" && !strings.Contains(condition, "parent_id") {
					t.Fatal("deep cursor did not become a parent index seek", plan.sanitized(t))
				}
				scopedIndex = true
			}
		}
		if relation == "bulk_children" && loops > 0 {
			childWork += (rows + filtered + rechecked) * loops
			childLoops += loops
			if !childIndexAccess(node) {
				t.Fatal("inventory aggregated unrelated retained child checkpoints", plan.sanitized(t))
			}
		}
		if (relation == "connections" || relation == "connection_delete_cascades") && loops > 0 &&
			(index == "" || (rows+filtered+rechecked)*loops > 1) {
			t.Fatal("inventory traversed unrelated connection or cascade history", plan.sanitized(t))
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok {
				visit(nested)
			}
		}
	}
	visit(raw[0].Plan)
	// EXPLAIN rounds per-loop row averages; allow less than half a row per
	// child probe rather than treating rounded averages as exact row counts.
	childRounding := childLoops / 2
	// The authorized empty projection may perform one zero-row NULL-key
	// child probe before its LEFT JOIN condition is applied.
	probeBound := max(1, parents)
	if parentWork > float64(parents) || childWork > float64(childBound)+childRounding || childLoops > float64(probeBound) || !scopedIndex {
		t.Fatalf("inventory lost scoped work bound: parents=%g<=%d children=%g<=%d (rounding=%g) child loops=%g<=%d: %s", parentWork, parents, childWork, childBound, childRounding, childLoops, probeBound, plan.sanitized(t))
	}
	if plan.Plan.Rows != float64(max(1, parents)) {
		t.Fatalf("inventory plan returned %g rows, expected %d: %s", plan.Plan.Rows, max(1, parents), plan.sanitized(t))
	}
}
