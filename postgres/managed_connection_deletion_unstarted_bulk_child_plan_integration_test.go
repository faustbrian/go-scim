//go:build integration

package scimpostgres

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Admissions use the real service; the populated retained Bulk rows are
// synthetic. Every measured settlement and case-specific change rolls back.
func TestManagedConnectionDeletionUnstartedBulkChildRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "unstarted-plan-sparse")
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkChildSettlementMigrationSource{Version: 64})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated unstarted-child measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	seedManagedDeletionBulkPlanRows(t, f, connection, dense, sparse)
	logManagedDeletionBulkPlanContext(t, f, connection)

	var denseParent, sparseParent string
	if err := connection.QueryRow(f.ctx, `SELECT parent_id FROM deletion_bulk_plan_fixture
 WHERE connection_id=$1 AND child_count=1000 ORDER BY parent_id LIMIT 1`, string(dense.Connection.ProviderConnectionID)).Scan(&denseParent); err != nil {
		t.Fatal("select populated maximum-width parent", err)
	}
	if err := connection.QueryRow(f.ctx, `SELECT parent_id FROM deletion_bulk_plan_fixture WHERE n=8001`).Scan(&sparseParent); err != nil {
		t.Fatal("select sparse singleton parent", err)
	}
	if _, err := connection.Exec(f.ctx, `UPDATE scim.bulk_children SET status='succeeded',result_code=204,result_resource_id=command_id
 WHERE parent_id=$1`, denseParent); err != nil {
		t.Fatal("retain a completed prefix for deep readiness probes", err)
	}

	for _, statement := range []struct {
		name string
		sql  string
		oids []uint32
	}{
		{"unstarted-read-plan", connectionDeletionUnstartedChildReadSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 25, 21, 25}},
		{"unstarted-lock-plan", connectionDeletionUnstartedChildLockSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 25, 21, 25}},
		{"unstarted-settle-plan", connectionDeletionUnstartedChildSettleSQL, []uint32{25, 21, 25, 25}},
	} {
		description, err := connection.Prepare(f.ctx, statement.name, statement.sql)
		if err != nil || description == nil || !slices.Equal(description.ParamOIDs, statement.oids) {
			t.Fatal("actual unstarted-child parameter types changed", statement.name, description, err)
		}
		t.Logf("%s SQL=%s; actual pgx parameter OIDs=%v; admission identifiers and canonical decimal versions bind as strings, parent/child/cleanup commands as strings, ordinal as int16", statement.name, statement.sql, description.ParamOIDs)
	}

	marker := string(managedDeletionBulkCommand(61000))
	for _, test := range []struct {
		name         string
		scope        ConnectionDeletionBulkScope
		parent       string
		ordinal      int16
		setup        string
		setupCount   int
		change       func([]any)
		want         *managedDeletionUnstartedPlanRow
		settle       bool
		affected     int64
		wantCutoff   bool
		dependencies int
	}{
		{name: "sparse-first-ready", scope: sparse, parent: sparseParent, want: &managedDeletionUnstartedPlanRow{status: "admitted", ready: true}, settle: true, affected: 1},
		{name: "dense-first-ready", scope: dense, parent: denseParent, want: &managedDeletionUnstartedPlanRow{status: "admitted", ready: true}, settle: true, affected: 1},
		{name: "dense-last-ready", scope: dense, parent: denseParent, ordinal: 999, want: &managedDeletionUnstartedPlanRow{status: "admitted", ready: true}, settle: true, affected: 1},
		{name: "dependency-blocked-now-ready", scope: dense, parent: denseParent, ordinal: 999,
			setup:      `UPDATE scim.bulk_children SET status='dependency-blocked' WHERE parent_id=$1 AND ordinal=$2`,
			setupCount: 2, want: &managedDeletionUnstartedPlanRow{status: "dependency-blocked", ready: true}, settle: true, affected: 1},
		{name: "failure-activates-cutoff", scope: dense, parent: denseParent, ordinal: 999,
			setup: `UPDATE scim.bulk_requests SET fail_on_errors=1 WHERE parent_id=$1`,
			want:  &managedDeletionUnstartedPlanRow{status: "admitted", ready: true}, settle: true, affected: 1, wantCutoff: true},
		{name: "dense-previous-blocked", scope: dense, parent: denseParent, ordinal: 999,
			setup: `UPDATE scim.bulk_children SET status='admitted',result_code=NULL,result_resource_id=NULL WHERE parent_id=$1 AND ordinal=998`,
			want:  &managedDeletionUnstartedPlanRow{status: "admitted"}, settle: true},
		{name: "dense-maximum-dependencies-ready", scope: dense, parent: denseParent, ordinal: 999,
			setup:      `UPDATE scim.bulk_children SET dependency_ids=ARRAY(SELECT command_id FROM scim.bulk_children WHERE parent_id=$1 AND ordinal<999 ORDER BY ordinal) WHERE parent_id=$1 AND ordinal=$2`,
			setupCount: 2, want: &managedDeletionUnstartedPlanRow{status: "admitted", ready: true}, settle: true, affected: 1, dependencies: 999},
		{name: "dense-dependency-blocked", scope: dense, parent: denseParent, ordinal: 999,
			setup: `WITH blocked AS (UPDATE scim.bulk_children SET status='admitted',result_code=NULL,result_resource_id=NULL WHERE parent_id=$1 AND ordinal=0 RETURNING command_id)
 UPDATE scim.bulk_children SET dependency_ids=ARRAY(SELECT command_id FROM blocked) WHERE parent_id=$1 AND ordinal=$2`,
			setupCount: 2, want: &managedDeletionUnstartedPlanRow{status: "admitted"}, settle: true, dependencies: 1},
		{name: "running-original", scope: dense, parent: denseParent, ordinal: 999,
			setup:      `UPDATE scim.bulk_children SET status='running' WHERE parent_id=$1 AND ordinal=$2`,
			setupCount: 2, want: &managedDeletionUnstartedPlanRow{status: "running", ready: true}, settle: true},
		{name: "cyclic-child", scope: dense, parent: denseParent, ordinal: 999,
			setup:      `UPDATE scim.bulk_children SET cyclic=true WHERE parent_id=$1 AND ordinal=$2`,
			setupCount: 2, want: &managedDeletionUnstartedPlanRow{status: "admitted"}, settle: true},
		{name: "settled-marker", scope: dense, parent: denseParent, ordinal: 999,
			setup:      `UPDATE scim.bulk_children SET status='failed',result_code=503,deletion_settlement_command_id=$3 WHERE parent_id=$1 AND ordinal=$2`,
			setupCount: 3, want: &managedDeletionUnstartedPlanRow{status: "failed", code: 503, marker: marker, ready: true}, settle: true},
		{name: "cutoff-active", scope: dense, parent: denseParent, ordinal: 999,
			setup: `UPDATE scim.bulk_requests SET fail_on_errors=1,failed_count=1,cutoff_active=true WHERE parent_id=$1`,
			want:  &managedDeletionUnstartedPlanRow{status: "admitted"}, settle: true},
		{name: "stale-child", scope: dense, parent: denseParent, ordinal: 999,
			change: func(args []any) { args[10] = string(managedDeletionBulkCommand(61001)) }, settle: true},
		{name: "foreign-parent-child-pair", scope: dense, parent: denseParent, ordinal: 999,
			change: func(args []any) { args[8] = sparseParent }, settle: true},
		{name: "stale-admission", scope: dense, parent: denseParent, ordinal: 999,
			change: func(args []any) { args[5] = "2" }},
		{name: "active-connection", scope: dense, parent: denseParent, ordinal: 999,
			setup: `UPDATE scim.connections SET state='active' WHERE connection_id=(SELECT connection_id FROM scim.bulk_requests WHERE parent_id=$1)`},
		{name: "retired-connection", scope: dense, parent: denseParent, ordinal: 999,
			setup: `UPDATE scim.connections SET state='deleted' WHERE connection_id=(SELECT connection_id FROM scim.bulk_requests WHERE parent_id=$1)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var child string
			if err := connection.QueryRow(f.ctx, `SELECT command_id FROM scim.bulk_children WHERE parent_id=$1 AND ordinal=$2`, test.parent, test.ordinal).Scan(&child); err != nil {
				t.Fatal("read exact retained child identity", err)
			}
			args := append(test.scope.args(), test.parent, test.ordinal, child)
			if test.change != nil {
				test.change(args)
			}
			setup := func(tx pgx.Tx) {
				t.Helper()
				if _, err := tx.Exec(f.ctx, `UPDATE scim.bulk_children SET status='admitted',result_code=NULL,result_resource_id=NULL
 WHERE parent_id=$1 AND ordinal=$2`, test.parent, test.ordinal); err != nil {
					t.Fatal("prepare rollback-only selected child", err)
				}
				if test.setup != "" {
					bindings := []any{test.parent, test.ordinal, marker}
					if _, err := tx.Exec(f.ctx, test.setup, bindings[:max(1, test.setupCount)]...); err != nil {
						t.Fatal("prepare rollback-only readiness partition", err)
					}
				}
			}
			for _, statement := range []string{connectionDeletionUnstartedChildReadSQL, connectionDeletionUnstartedChildLockSQL} {
				withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
					setup(tx)
					measureManagedDeletionUnstartedRead(t, f, tx, statement, args, test.want, test.dependencies)
				})
			}
			if test.settle {
				settleArgs := []any{args[8], args[9], args[10], marker}
				var client [3]time.Duration
				var databaseMS [3]float64
				for sample := range 4 {
					withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
						setup(tx)
						start := time.Now()
						tag, err := tx.Exec(f.ctx, connectionDeletionUnstartedChildSettleSQL, settleArgs...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != test.affected {
							t.Fatal("settlement changed exact ready-child affected-row contract", tag.RowsAffected(), test.affected, err)
						}
						if sample > 0 {
							client[sample-1] = elapsed
						}
						if test.affected == 1 {
							var status, storedMarker string
							var code, failures int
							var cutoff bool
							if err := tx.QueryRow(f.ctx, `SELECT child.status,child.result_code,child.deletion_settlement_command_id,parent.failed_count,parent.cutoff_active
 FROM scim.bulk_children child JOIN scim.bulk_requests parent USING(parent_id) WHERE child.parent_id=$1 AND child.ordinal=$2`, test.parent, test.ordinal).Scan(&status, &code, &storedMarker, &failures, &cutoff); err != nil || status != "failed" || code != 503 || storedMarker != marker || failures != 1 || cutoff != test.wantCutoff {
								t.Fatal("settlement lost terminal failure, cleanup marker, single parent increment or cutoff", err)
							}
						}
					})
					if sample > 0 {
						withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
							setup(tx)
							plan := explainManagedDeletionUnstarted(t, f, tx, connectionDeletionUnstartedChildSettleSQL, settleArgs, test.dependencies)
							databaseMS[sample-1] = plan.ExecutionMS
							if sample == 1 {
								t.Logf("sanitized rollback-only settlement plan=%s", plan.sanitized(t))
							}
						})
					}
				}
				t.Logf("settlement affected rows=%d; warm serial statement client samples=%v; instrumented DB execution ms=%v; each write rolls back", test.affected, client, databaseMS)
			}
		})
	}
	var markers, failures int
	if err := connection.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.bulk_children WHERE deletion_settlement_command_id IS NOT NULL),
 (SELECT sum(failed_count) FROM scim.bulk_requests)`).Scan(&markers, &failures); err != nil || markers != 0 || failures != 0 {
		t.Fatal("a measured child settlement or parent increment escaped rollback", markers, failures, err)
	}
	t.Log("incremental new SQL cost only; existing indexes, normal planner, one warm-up plus three warm serial samples; selected child cardinality is zero or one; ready probes cover first/deep singleton components and 999 explicit dependencies; statement timings exclude setup, pool acquisition and begin/rollback; no complete owner-operation, original-command custody, concurrent-writer, cold-I/O, production-latency or rollout-cost claim")
}

type managedDeletionUnstartedPlanRow struct {
	status string
	code   int
	marker string
	ready  bool
}

func measureManagedDeletionUnstartedRead(t *testing.T, f *managedConnectionAdminFixture, tx pgx.Tx, statement string, args []any, want *managedDeletionUnstartedPlanRow, dependencies int) {
	t.Helper()
	var client [3]time.Duration
	var databaseMS [3]float64
	for sample := range 4 {
		start := time.Now()
		var got managedDeletionUnstartedPlanRow
		err := tx.QueryRow(f.ctx, statement, args...).Scan(&got.status, &got.code, &got.marker, &got.ready, nil)
		elapsed := time.Since(start)
		if want == nil {
			if err != pgx.ErrNoRows {
				t.Fatal("unmatched admission or child disclosed a checkpoint", got, err)
			}
		} else if err != nil || got != *want {
			t.Fatal("unstarted checkpoint changed status, code, settlement marker or readiness", got, want, err)
		}
		if sample > 0 {
			client[sample-1] = elapsed
			plan := explainManagedDeletionUnstarted(t, f, tx, statement, args, dependencies)
			wantRows := float64(0)
			if want != nil {
				wantRows = 1
			}
			if plan.Plan.Rows != wantRows {
				t.Fatal("unstarted-child plan changed exact-match cardinality", plan.sanitized(t))
			}
			databaseMS[sample-1] = plan.ExecutionMS
			if sample == 1 {
				t.Logf("sanitized checkpoint plan=%s", plan.sanitized(t))
			}
		}
	}
	t.Logf("read/lock warm serial statement client samples=%v; instrumented DB execution ms=%v; excludes transaction begin/rollback and owner validation", client, databaseMS)
}

func explainManagedDeletionUnstarted(t *testing.T, f *managedConnectionAdminFixture, tx pgx.Tx, statement string, args []any, dependencies int) bulkQueryPlan {
	t.Helper()
	var wire []byte
	if err := tx.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+statement, args...).Scan(&wire); err != nil {
		t.Fatal("measure actual unstarted-child SQL with native bindings", err)
	}
	plan := parseBulkQueryPlan(t, wire)
	var childWork, parentWork, connectionWork, admissionWork float64
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if node.Loops > 0 && node.NodeType != "ModifyTable" {
			work := (node.Rows + node.Filtered) * node.Loops
			switch node.Relation {
			case "bulk_children":
				if node.Index != "bulk_children_pkey" && node.Index != "bulk_children_command_id_key" && node.Index != "bulk_children_component_idx" {
					t.Fatal("child work did not use an existing exact/component key", plan.sanitized(t))
				}
				childWork += work
			case "bulk_requests":
				if node.Index != "bulk_requests_pkey" {
					t.Fatal("parent work did not use its exact primary key", plan.sanitized(t))
				}
				parentWork += work
			case "connections":
				if node.Index == "" {
					t.Fatal("connection admission scanned retained history", plan.sanitized(t))
				}
				connectionWork += work
			case "connection_delete_cascades":
				if node.Index == "" {
					t.Fatal("deletion admission scanned retained history", plan.sanitized(t))
				}
				admissionWork += work
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	// A ready singleton examines its exact tuple, immediate predecessor and
	// explicit dependencies, never the 999-row completed component prefix.
	if childWork > float64(8+dependencies) || parentWork > 3 || connectionWork > 1 || admissionWork > 1 {
		t.Fatal("unstarted settlement traversed unrelated history or completed components", childWork, parentWork, connectionWork, admissionWork, plan.sanitized(t))
	}
	return plan
}
