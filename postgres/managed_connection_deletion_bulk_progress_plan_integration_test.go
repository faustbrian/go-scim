//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This measures the added progress statements, not the unchanged Bulk page
// query or cleanup throughput. Admissions use the real service; retained
// checkpoint histories are synthetic and bound to those exact admissions.
func TestManagedConnectionDeletionBulkProgressRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "bulk-progress-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "bulk-progress-plan-empty")
	steps, err := (ConnectionDeletionBulkProgressMigrationSource{Version: 63}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load isolated progress history", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install isolated progress history", err)
	}
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated progress measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	seedManagedDeletionBulkProgressPlanRows(t, f, connection, dense, sparse)
	logManagedDeletionBulkProgressPlanContext(t, f, connection)

	for _, statement := range []struct {
		name string
		sql  string
		oids []uint32
	}{
		{"progress-read-plan", connectionDeletionBulkProgressReadSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20}},
		{"progress-lock-plan", connectionDeletionBulkProgressLockSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20}},
		{"progress-insert-plan", connectionDeletionBulkProgressInsertSQL, []uint32{25, 1700, 20, 20, 25, 25, 16, 25}},
	} {
		description, err := connection.Prepare(f.ctx, statement.name, statement.sql)
		if err != nil || description == nil || !slices.Equal(description.ParamOIDs, statement.oids) {
			t.Fatal("actual progress parameter types changed", statement.name, err)
		}
		t.Logf("%s SQL=%s; actual pgx parameter OIDs=%v; identifiers and canonical decimal versions bind as strings, revisions as int64, exhaustion as bool", statement.name, statement.sql, description.ParamOIDs)
	}

	denseLatest := expectedManagedDeletionBulkProgressPlanRow(t, f, connection, dense, 512)
	denseRecovery := expectedManagedDeletionBulkProgressPlanRow(t, f, connection, dense, 2)
	sparseLatest := expectedManagedDeletionBulkProgressPlanRow(t, f, connection, sparse, 3)
	sparseRecovery := expectedManagedDeletionBulkProgressPlanRow(t, f, connection, sparse, 1)
	zero := managedDeletionBulkProgressPlanRow{}
	missing := dense
	missing.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAQ"
	for _, test := range []struct {
		name     string
		scope    ConnectionDeletionBulkScope
		maximum  int64
		expected *managedDeletionBulkProgressPlanRow
	}{
		{"dense-latest", dense, math.MaxInt64, &denseLatest},
		{"dense-early-exact-recovery", dense, 2, &denseRecovery},
		{"dense-before-first-revision", dense, 0, &zero},
		{"sparse-latest", sparse, math.MaxInt64, &sparseLatest},
		{"sparse-exact-recovery", sparse, 1, &sparseRecovery},
		{"admitted-no-progress", empty, math.MaxInt64, &zero},
		{"unmatched-admission", missing, math.MaxInt64, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := managedDeletionBulkProgressPlanArgs(test.scope, test.maximum)
			measureManagedDeletionBulkProgressRead(t, f, connection, connectionDeletionBulkProgressReadSQL, args, test.expected)
			t.Run("transactional-lock", func(t *testing.T) {
				tx, err := connection.Begin(f.ctx)
				if err != nil {
					t.Fatal("begin real progress-lock transaction", err)
				}
				defer func() {
					if err := tx.Rollback(f.ctx); err != nil {
						t.Error("release progress admission locks", err)
					}
				}()
				measureManagedDeletionBulkProgressRead(t, f, tx, connectionDeletionBulkProgressLockSQL, args, test.expected)
			})
		})
	}

	for _, test := range []struct {
		name     string
		scope    ConnectionDeletionBulkScope
		expected int64
		next     int64
		current  managedDeletionBulkProgressPlanRow
		proposed managedDeletionBulkProgressPlanRow
		affected int64
	}{
		{"dense-next-revision", dense, 512, 513, denseLatest, denseLatest, 1},
		{"dense-stale-revision", dense, 511, 512, denseLatest, denseLatest, 0},
		{"dense-skipped-revision", dense, 512, 514, denseLatest, denseLatest, 0},
		{"sparse-stale-revision", sparse, 2, 3, sparseLatest, sparseLatest, 0},
		{"admitted-first-revision", empty, 0, 1, zero, managedDeletionBulkProgressPlanRow{exhausted: true}, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			args := []any{string(test.scope.CascadeID), strconv.FormatUint(test.scope.Generation, 10), test.expected, test.next,
				test.proposed.after, test.proposed.blocker, test.proposed.exhausted, string(managedDeletionBulkCommand(60000))}
			measureManagedDeletionBulkProgressInsert(t, f, connection, args, test.affected)
			readManagedDeletionBulkProgressPlan(t, f, connection, connectionDeletionBulkProgressReadSQL,
				managedDeletionBulkProgressPlanArgs(test.scope, math.MaxInt64), &test.current)
		})
	}
	t.Log("new progress statements only; no predecessor query exists; normal planner, one warm-up plus three warm serial samples; transactional lock plans include row-lock work but exclude begin/rollback; insert samples include scoped uniqueness/FK/guard work and always roll back; no complete consumer-operation, concurrent-writer, cold-I/O, production-latency or rollout-cost claim; unchanged retained Bulk page query is not measured here")
}

func seedManagedDeletionBulkProgressPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse ConnectionDeletionBulkScope) {
	t.Helper()
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE deletion_bulk_progress_plan_fixture AS
 SELECT row_number() OVER (ORDER BY parent_id COLLATE "C")::bigint revision,parent_id FROM (
 SELECT translate(rtrim(encode(decode(md5('bulk-progress-parent-'||n),'hex'),'base64'),'='),'+/','-_') parent_id
 FROM generate_series(1,513) n) parents`); err != nil {
		t.Fatal("seed controlled canonical ordered progress cursors", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT $1, $2::numeric, p.revision,p.parent_id,
 CASE WHEN p.revision=512 THEN (SELECT parent_id FROM deletion_bulk_progress_plan_fixture WHERE revision=513) ELSE '' END,false,
 translate(rtrim(encode(decode(md5('bulk-progress-dense-command-'||p.revision),'hex'),'base64'),'='),'+/','-_')
 FROM deletion_bulk_progress_plan_fixture p WHERE p.revision<=512
 UNION ALL
 SELECT $3,$4::numeric,p.revision,p.parent_id,'',p.revision=3,
 translate(rtrim(encode(decode(md5('bulk-progress-sparse-command-'||p.revision),'hex'),'base64'),'='),'+/','-_')
 FROM deletion_bulk_progress_plan_fixture p WHERE p.revision<=3`,
		string(dense.CascadeID), strconv.FormatUint(dense.Generation, 10), string(sparse.CascadeID), strconv.FormatUint(sparse.Generation, 10)); err != nil {
		t.Fatal("seed compact exact-admission dense and sparse histories", err)
	}
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT d.cascade_id,d.generation,1,'','',true,
 translate(rtrim(encode(decode(md5('bulk-progress-unrelated-command-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_')
 FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3
 AND d.cascade_id<>$4`, string(dense.Connection.TenantID), string(dense.Connection.OrganizationID), string(dense.Connection.ProviderID), string(dense.CascadeID)); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("seed 2,000 unrelated admitted progress histories", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connection_delete_bulk_progress`); err != nil {
		t.Fatal("collect representative progress statistics", err)
	}
	var count int64
	if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_bulk_progress`).Scan(&count); err != nil || count != 2515 {
		t.Fatal("progress fixture lost dense, sparse or unrelated histories", count, err)
	}
}

func expectedManagedDeletionBulkProgressPlanRow(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, scope ConnectionDeletionBulkScope, revision int64) managedDeletionBulkProgressPlanRow {
	t.Helper()
	var row managedDeletionBulkProgressPlanRow
	if err := connection.QueryRow(f.ctx, `SELECT revision,after_parent_id,blocked_parent_id,exhausted,command_id
 FROM scim.connection_delete_bulk_progress WHERE cascade_id=$1 AND generation=$2::numeric AND revision=$3`,
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), revision).Scan(&row.revision, &row.after, &row.blocker, &row.exhausted, &row.command); err != nil {
		t.Fatal("read exact seeded progress oracle", err)
	}
	return row
}

func logManagedDeletionBulkProgressPlanContext(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn) {
	t.Helper()
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; real dense/sparse/empty pending admissions plus 2,000 unrelated admitted connections; 2,515 progress rows: dense=512, sparse=3, unrelated=2,000; canonical C-ordered cursor history; fresh ANALYZE; normal planner; no concurrent writers", engine)
	rows, err := connection.Query(f.ctx, `SELECT attname,format_type(atttypid,atttypmod)
 FROM pg_attribute WHERE attrelid='scim.connection_delete_bulk_progress'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var column, kind string
		if err := rows.Scan(&column, &kind); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		t.Logf("actual progress column %s=%s", column, kind)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	rows, err = connection.Query(f.ctx, `SELECT pg_get_indexdef(indexrelid),indisvalid,indisready,pg_relation_size(indexrelid)
 FROM pg_index WHERE indrelid='scim.connection_delete_bulk_progress'::regclass ORDER BY indexrelid::regclass::text`)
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
		if !valid || !ready || bytes <= 0 {
			rows.Close()
			t.Fatal("progress fixture has an unusable retained index")
		}
		t.Logf("actual usable progress index=%s; isolated bytes=%d; not a production storage estimate", definition, bytes)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
}

type managedDeletionBulkProgressPlanRow struct {
	revision  int64
	after     string
	blocker   string
	exhausted bool
	command   string
}

type managedDeletionBulkProgressPlanReader interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

type managedDeletionBulkProgressPlanAccess struct {
	revisionSeek bool
	requireKey   bool
}

func managedDeletionBulkProgressPlanArgs(scope ConnectionDeletionBulkScope, maximumRevision int64) []any {
	return []any{string(scope.Connection.TenantID), string(scope.Connection.OrganizationID), string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID),
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), strconv.FormatUint(scope.AggregateVersion, 10), scope.TriggerEventID, maximumRevision}
}

func readManagedDeletionBulkProgressPlan(t *testing.T, f *managedConnectionAdminFixture, reader managedDeletionBulkProgressPlanReader, statement string, args []any, expected *managedDeletionBulkProgressPlanRow) {
	t.Helper()
	rows, err := reader.Query(f.ctx, statement, args...)
	if err != nil {
		t.Fatal("execute actual progress SQL and native bindings", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var row managedDeletionBulkProgressPlanRow
		if err := rows.Scan(&row.revision, &row.after, &row.blocker, &row.exhausted, &row.command); err != nil {
			t.Fatal("decode actual five-column progress projection", err)
		}
		if expected == nil || count != 0 || row != *expected {
			t.Fatal("progress changed exact revision, cursor, blocker, exhaustion or command facts")
		}
		count++
	}
	wantCount := 0
	if expected != nil {
		wantCount = 1
	}
	if rows.Err() != nil || count != wantCount {
		t.Fatal("progress returned the wrong authorized result count", count, wantCount, rows.Err())
	}
}

func measureManagedDeletionBulkProgressRead(t *testing.T, f *managedConnectionAdminFixture, reader managedDeletionBulkProgressPlanReader, statement string, args []any, expected *managedDeletionBulkProgressPlanRow) {
	t.Helper()
	readManagedDeletionBulkProgressPlan(t, f, reader, statement, args, expected)
	var client [3]time.Duration
	var databaseMS [3]float64
	for sample := range client {
		start := time.Now()
		readManagedDeletionBulkProgressPlan(t, f, reader, statement, args, expected)
		client[sample] = time.Since(start)
		var wire []byte
		if err := reader.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+statement, args...).Scan(&wire); err != nil {
			t.Fatal("measure actual progress statement with native binding types", err)
		}
		plan := parseBulkQueryPlan(t, wire)
		requireManagedDeletionBulkProgressKeyBounds(t, wire, plan, managedDeletionBulkProgressPlanAccess{revisionSeek: true, requireKey: true})
		wantRows := float64(0)
		if expected != nil {
			wantRows = 1
		}
		if plan.Plan.Rows != wantRows {
			t.Fatal("progress plan changed authorized result cardinality", plan.sanitized(t))
		}
		databaseMS[sample] = plan.ExecutionMS
		if sample == 0 {
			t.Logf("sanitized progress plan=%s", plan.sanitized(t))
		}
	}
	t.Logf("warm serial progress client samples=%v; instrumented DB execution ms=%v; one statement/sample, at most one progress row examined; excludes setup, pool acquisition, transaction begin/rollback and owning operation's remaining statements", client, databaseMS)
}

func measureManagedDeletionBulkProgressInsert(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, args []any, expectedAffected int64) {
	t.Helper()
	write := func() time.Duration {
		t.Helper()
		tx, err := connection.Begin(f.ctx)
		if err != nil {
			t.Fatal("begin disposable progress insert measurement", err)
		}
		defer func() {
			if err := tx.Rollback(f.ctx); err != nil {
				t.Error("roll back measured progress insert", err)
			}
		}()
		start := time.Now()
		tag, err := tx.Exec(f.ctx, connectionDeletionBulkProgressInsertSQL, args...)
		elapsed := time.Since(start)
		if err != nil || tag.RowsAffected() != expectedAffected {
			t.Fatal("progress INSERT changed sequential CAS affected-row contract", tag.RowsAffected(), expectedAffected, err)
		}
		return elapsed
	}
	write()
	var client [3]time.Duration
	var databaseMS [3]float64
	for sample := range client {
		client[sample] = write()
		// EXPLAIN ANALYZE executes this INSERT. It is deliberately a different
		// rollback-only transaction from the normal affected-row measurement.
		func() {
			tx, err := connection.Begin(f.ctx)
			if err != nil {
				t.Fatal("begin disposable progress insert plan", err)
			}
			defer func() {
				if err := tx.Rollback(f.ctx); err != nil {
					t.Error("roll back explained progress insert", err)
				}
			}()
			var wire []byte
			if err := tx.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionBulkProgressInsertSQL, args...).Scan(&wire); err != nil {
				t.Fatal("measure actual progress INSERT with native binding types", err)
			}
			plan := parseBulkQueryPlan(t, wire)
			requireManagedDeletionBulkProgressKeyBounds(t, wire, plan, managedDeletionBulkProgressPlanAccess{requireKey: expectedAffected > 0})
			databaseMS[sample] = plan.ExecutionMS
			if sample == 0 {
				t.Logf("sanitized rollback-only progress insert plan=%s", plan.sanitized(t))
			}
		}()
	}
	t.Logf("INSERT affected rows=%d; warm serial statement client samples=%v; instrumented DB execution ms=%v; each execution rolls back; excludes begin/rollback, acquisition, admission lock, retained Bulk page query and owner validation", expectedAffected, client, databaseMS)
}

func requireManagedDeletionBulkProgressKeyBounds(t *testing.T, wire []byte, plan bulkQueryPlan, access managedDeletionBulkProgressPlanAccess) {
	t.Helper()
	var raw []struct{ Plan map[string]any }
	if err := json.Unmarshal(wire, &raw); err != nil || len(raw) != 1 {
		t.Fatal("decode progress access-path predicates", err)
	}
	var progressWork, progressProbes float64
	var progressKey bool
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		name, _ := node["Relation Name"].(string)
		nodeType, _ := node["Node Type"].(string)
		index, _ := node["Index Name"].(string)
		loops, _ := node["Actual Loops"].(float64)
		rows, _ := node["Actual Rows"].(float64)
		filtered, _ := node["Rows Removed by Filter"].(float64)
		rechecked, _ := node["Rows Removed by Index Recheck"].(float64)
		if name == "connection_delete_bulk_progress" && index != "" {
			condition, _ := node["Index Cond"].(string)
			if index != "connection_delete_bulk_progress_pkey" || !strings.Contains(condition, "cascade_id") || !strings.Contains(condition, "generation") ||
				(access.revisionSeek && !strings.Contains(condition, "revision")) {
				t.Fatal("progress selector was not a scope/revision key seek", plan.sanitized(t))
			}
			progressKey = true
		}
		if name == "connection_delete_bulk_progress" && nodeType != "ModifyTable" && loops > 0 {
			if index == "" || (rows+filtered+rechecked)*loops > 1 {
				t.Fatal("progress traversed unrelated histories or an ordered revision prefix", plan.sanitized(t))
			}
			progressWork += (rows + filtered + rechecked) * loops
			progressProbes += loops
		}
		if (name == "connections" || name == "connection_delete_cascades") && loops > 0 &&
			(index == "" || (rows+filtered+rechecked)*loops > 1) {
			t.Fatal("progress traversed unrelated connection or cascade admission history", plan.sanitized(t))
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok {
				visit(nested)
			}
		}
	}
	visit(raw[0].Plan)
	probeBound := float64(3)
	if access.revisionSeek {
		probeBound = 1
	}
	// A custom plan may eliminate a rejected nonsequential INSERT before any
	// history lookup. That is bounded zero work, not a missing access path.
	if (access.requireKey && !progressKey) || progressWork > probeBound || progressProbes > probeBound {
		t.Fatal("progress lost bounded named-key access", plan.sanitized(t))
	}
}
