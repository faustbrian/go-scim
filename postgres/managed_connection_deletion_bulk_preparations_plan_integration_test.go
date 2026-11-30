//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Admissions use the real service. Retained graphs, ciphertext and predecessor
// receipts are storage-only fixtures, not an authorization or complete Work test.
func TestManagedConnectionDeletionBulkPreparationsRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "bulk-preparation-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "bulk-preparation-plan-empty")
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 82})
	if _, err := f.pool.Raw().Exec(f.ctx, bulkGroupMutationInputSQL); err != nil {
		t.Fatal("install retained child preparation expansion", err)
	}
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkPreparationDispositionMigrationSource{Version: 87})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated Bulk preparation measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	seedManagedDeletionBulkPlanRows(t, f, connection, dense, sparse)
	at := time.Now().UTC().Truncate(time.Microsecond)
	seedManagedDeletionBulkPreparationPlanRows(t, f, connection, dense, sparse, empty, at)
	logManagedDeletionBulkPreparationPlanContext(t, f, connection)
	before := snapshotManagedDeletionBulkPreparationPlanRows(t, f, connection)

	prepareManagedPointQuery(t, f.nativeFixture, connection, "bulk-preparation-page", observeConnectionDeletionBulkSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 25, 20})
	prepareManagedPointQuery(t, f.nativeFixture, connection, "bulk-preparation-dispose", connectionDeletionBulkPreparationDisposeSQL, []uint32{25, 25, 25, 25, 25})
	prepareManagedPointQuery(t, f.nativeFixture, connection, "bulk-preparation-progress", connectionDeletionBulkPreparationProgressSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20})
	prepareManagedPointQuery(t, f.nativeFixture, connection, "bulk-preparation-insert", connectionDeletionBulkPreparationInsertSQL, []uint32{25, 1700, 20, 25, 20, 25, 21, 16, 1184})
	if _, err := connection.Prepare(f.ctx, "managed-deletion-bulk-plan", observeConnectionDeletionBulkSQL); err != nil {
		t.Fatal("prepare retained inventory measurement helper", err)
	}

	idAt := func(n int) string {
		t.Helper()
		var parent string
		if err := connection.QueryRow(f.ctx, `SELECT parent_id FROM deletion_bulk_plan_fixture WHERE n=$1`, n).Scan(&parent); err != nil {
			t.Fatal("select controlled retained parent", err)
		}
		return parent
	}
	var first, penultimate, last string
	if err := connection.QueryRow(f.ctx, `SELECT min(parent_id),
 (SELECT parent_id FROM deletion_bulk_plan_fixture WHERE n<=8000 ORDER BY parent_id OFFSET 7998 LIMIT 1),max(parent_id)
 FROM deletion_bulk_plan_fixture WHERE n<=8000`).Scan(&first, &penultimate, &last); err != nil {
		t.Fatal("select first and deep retained-parent cursors", err)
	}
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		after string
	}{
		{"dense-first-two", dense, ""}, {"dense-deep-tail", dense, penultimate}, {"dense-exhausted", dense, last},
		{"sparse", sparse, ""}, {"no-parent", empty, ""},
	} {
		t.Run("inventory/"+selected.name, func(t *testing.T) {
			expected := expectedManagedDeletionBulkPlanRows(t, f, connection, selected.scope, selected.after, 2)
			for i := range expected {
				if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.bulk_children
 WHERE parent_id=$1 AND status IN('succeeded','failed','skipped')`, expected[i].parent).Scan(&expected[i].terminal); err != nil {
					t.Fatal("read terminal-count oracle after preparation density setup", err)
				}
			}
			measureManagedDeletionBulkPlan(t, f, connection, managedDeletionBulkPlanArgs(selected.scope, selected.after, 1), expected, selected.after)
		})
	}
	for _, selected := range []struct {
		name     string
		scope    ConnectionDeletionBulkScope
		parent   string
		found    bool
		disposed int64
	}{
		{"dense-1000-ciphertexts", dense, first, true, 1000},
		{"sparse-one-ciphertext", sparse, idAt(8001), true, 1},
		{"terminal-zero-ciphertexts", sparse, idAt(8002), true, 0},
		{"mixed-parent-preserves-terminal-siblings", sparse, idAt(8003), false, 0},
		{"foreign-parent", dense, idAt(8004), false, 0},
		{"absent-parent", dense, "AAAAAAAAAAAAAAAAAAAABQ", false, 0},
	} {
		t.Run("dispose/"+selected.name, func(t *testing.T) {
			args := append(selected.scope.args()[:4], selected.parent)
			measureManagedDeletionBulkPreparationDispose(t, f, connection, args, selected.found, selected.disposed)
		})
	}
	for position := range 4 {
		t.Run("dispose/wrong-scope-"+strconv.Itoa(position), func(t *testing.T) {
			args := append(dense.args()[:4], first)
			args[position] = "AAAAAAAAAAAAAAAAAAAABQ"
			measureManagedDeletionBulkPreparationDispose(t, f, connection, args, false, 0)
		})
	}
	measureManagedDeletionBulkPreparationProgress(t, f, connection, dense, sparse, empty, idAt(8001), at)
	if after := snapshotManagedDeletionBulkPreparationPlanRows(t, f, connection); after != before {
		t.Fatal("rollback-only measurements changed parent metadata, child custody or immutable progress")
	}
	t.Log("incremental storage statements only: existing inventory binds eight exact scope strings, after string and int64(2); at most two indexed parent probes and 1000 children per parent; one selected terminal parent UPDATE, at most 1000 dispositions; no ciphertext projection. Synthetic storage-only history, fresh statistics, normal planner, warm serial isolated samples; no cold-I/O, contention, production latency, authorization or complete native Work/admission claim")
}

func seedManagedDeletionBulkPreparationPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse, empty ConnectionDeletionBulkScope, at time.Time) {
	t.Helper()
	if _, err := connection.Exec(f.ctx, `UPDATE scim.bulk_children c SET
 status='succeeded',result_code=204,result_resource_id=c.parent_id,
 group_mutation_input=CASE WHEN p.n=8002 THEN NULL ELSE decode(repeat('a5',512),'hex') END
 FROM deletion_bulk_plan_fixture p WHERE p.parent_id=c.parent_id;
 UPDATE scim.bulk_children c SET status='admitted',result_code=NULL,result_resource_id=NULL
 FROM deletion_bulk_plan_fixture p WHERE p.n=8003 AND c.parent_id=p.parent_id AND c.ordinal=999`); err != nil {
		t.Fatal("seed terminal preparation density, empty ciphertexts and one mixed parent", err)
	}
	for _, table := range []string{"audit", "sso"} {
		if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_`+table+`_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT cascade_id,generation,translate(rtrim(encode(decode(md5($1||cascade_id),'hex'),'base64'),'='),'+/','-_'),$2,7,$3
 FROM scim.connection_delete_cascades`, "bulk-preparation-plan-"+table, bytes.Repeat([]byte{0xa5}, 512), at); err != nil {
			t.Fatal("seed storage-only predecessor acknowledgements", err)
		}
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT cascade_id,generation,1,'','',true,translate(rtrim(encode(decode(md5('bulk-preparation-plan-bulk-'||cascade_id),'hex'),'base64'),'='),'+/','-_')
 FROM scim.connection_delete_cascades`); err != nil {
		t.Fatal("seed storage-only exhausted Bulk predecessors", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 SELECT cascade_id,generation,translate(rtrim(encode(decode(md5('bulk-preparation-plan-org-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),decode(repeat('5a',512),'hex'),7,$1,1
 FROM scim.connection_delete_cascades`, at); err != nil {
		t.Fatal("seed storage-only organization predecessors", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT cascade_id,generation,1,translate(rtrim(encode(decode(md5('bulk-preparation-plan-hold-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),
 'clear',decode(repeat('5a',32),'hex'),'storage-only',$1 FROM scim.connection_delete_cascades`, at); err != nil {
		t.Fatal("seed exact storage-only Bulk, organization and clear-hold predecessors", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_preparation_progress
 (cascade_id,generation,revision,command_id,hold_revision,parent_id,disposed,exhausted,processed_at)
 SELECT d.cascade_id,d.generation,r,
 translate(rtrim(encode(decode(md5('bulk-preparation-plan-progress-'||d.cascade_id||'-'||r),'hex'),'base64'),'='),'+/','-_'),1,
 CASE WHEN d.cascade_id=$2 AND r<2000 THEN (SELECT min(parent_id) FROM deletion_bulk_plan_fixture WHERE n<=8000)
  WHEN d.cascade_id=$3 THEN (SELECT parent_id FROM deletion_bulk_plan_fixture WHERE n=8001) ELSE '' END,
 CASE WHEN d.cascade_id=$2 AND r<2000 THEN 1000 WHEN d.cascade_id=$3 THEN 1 ELSE 0 END,
 NOT(d.cascade_id=$2 AND r<2000 OR d.cascade_id=$3),$1
 FROM scim.connection_delete_cascades d
 CROSS JOIN LATERAL generate_series(1,CASE WHEN d.cascade_id=$2 THEN 2000 ELSE 1 END) r
 WHERE d.cascade_id<>$4`, at, string(dense.CascadeID), string(sparse.CascadeID), string(empty.CascadeID)); err != nil {
		t.Fatal("seed dense historic/latest, sparse and absent disposition receipts", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.bulk_requests; ANALYZE scim.bulk_children;
 ANALYZE scim.connection_delete_cascades; ANALYZE scim.connection_delete_bulk_preparation_progress;
 ANALYZE scim.connection_delete_hold_decisions; ANALYZE scim.connection_delete_organization_acknowledgements;
 ANALYZE scim.connection_delete_audit_acknowledgements`); err != nil {
		t.Fatal("collect representative preparation statistics", err)
	}
}

func logManagedDeletionBulkPreparationPlanContext(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn) {
	t.Helper()
	var engine, columns, indexes string
	var parents, children, receipts, cascades int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.bulk_requests'::regclass,'scim.bulk_children'::regclass,'scim.connection_delete_bulk_preparation_progress'::regclass,'scim.connection_delete_cascades'::regclass)
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.bulk_requests'::regclass,'scim.bulk_children'::regclass,'scim.connection_delete_bulk_preparation_progress'::regclass,'scim.connection_delete_cascades'::regclass)
 AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.bulk_requests),(SELECT count(*) FROM scim.bulk_children),
 (SELECT count(*) FROM scim.connection_delete_bulk_preparation_progress),(SELECT count(*) FROM scim.connection_delete_cascades)`).Scan(
		&engine, &columns, &indexes, &parents, &children, &receipts, &cascades); err != nil {
		t.Fatal("capture actual preparation engine, schema, indexes and scale", err)
	}
	if parents != 10003 || children != 44000 || receipts != 4001 || cascades != 2003 {
		t.Fatal("representative preparation fixture lost scoped populations", parents, children, receipts, cascades)
	}
	t.Logf("%s; parents=10003 (dense=8000,sparse=3,foreign=2000), children=44000; first 33 dense parents retain 1000 ciphertexts, sparse parents retain 1/0/1000 ciphertexts with the last parent mixed; synthetic 512-byte ciphertexts; 2003 admissions, 4001 receipts, dense history=2000; actual columns=%s; usable indexes=%s", engine, columns, indexes)
}

func snapshotManagedDeletionBulkPreparationPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn) [3]string {
	t.Helper()
	var snapshot [3]string
	for i, table := range []string{"bulk_requests", "bulk_children", "connection_delete_bulk_preparation_progress"} {
		if err := connection.QueryRow(f.ctx, `SELECT md5(string_agg(row_digest,'' ORDER BY row_digest))
 FROM (SELECT md5(to_jsonb(p)::text) row_digest FROM scim.`+table+` p) rows`).Scan(&snapshot[i]); err != nil {
			t.Fatal("snapshot exact parent, child ciphertext and immutable progress custody", err)
		}
	}
	return snapshot
}

func measureManagedDeletionBulkPreparationDispose(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, args []any, found bool, disposed int64) {
	t.Helper()
	withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
		for sample := range 4 {
			savepoint, err := tx.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			var before int64
			if err := savepoint.QueryRow(f.ctx, `SELECT count(*) FROM scim.bulk_children WHERE parent_id=$1 AND group_mutation_input IS NOT NULL`, args[4]).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if sample == 0 {
				var wire []byte
				if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionBulkPreparationDisposeSQL, args...).Scan(&wire); err != nil {
					t.Fatal("explain exact rollback-only preparation disposition", err)
				}
				requireManagedDeletionBulkPreparationDisposePlan(t, wire)
			} else {
				start := time.Now()
				var actualFound bool
				var actualDisposed int64
				if err := savepoint.QueryRow(f.ctx, connectionDeletionBulkPreparationDisposeSQL, args...).Scan(&actualFound, &actualDisposed); err != nil || actualFound != found || actualDisposed != disposed {
					t.Fatal("disposition changed exact-parent terminal guard or ciphertext count", actualFound, actualDisposed, err)
				}
				t.Logf("warm preparation disposition sample=%d found=%t disposed=%d client=%s; Go bindings=five strings; one two-scalar result, no ciphertext transfer", sample, found, disposed, time.Since(start))
			}
			var remaining int64
			if err := savepoint.QueryRow(f.ctx, `SELECT count(*) FROM scim.bulk_children WHERE parent_id=$1 AND group_mutation_input IS NOT NULL`, args[4]).Scan(&remaining); err != nil || remaining != before-disposed {
				t.Fatal("disposition did not remove exactly the expected selected-parent ciphertexts", before, remaining, disposed, err)
			}
			var widened int64
			if err := savepoint.QueryRow(f.ctx, `SELECT count(*) FROM scim.bulk_children c JOIN deletion_bulk_plan_fixture p USING(parent_id)
 WHERE p.n<>8002 AND c.parent_id<>$1 AND c.group_mutation_input IS NULL`, args[4]).Scan(&widened); err != nil || widened != 0 {
				t.Fatal("disposition changed ciphertexts outside the selected parent", widened, err)
			}
			if err := savepoint.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func requireManagedDeletionBulkPreparationDisposePlan(t *testing.T, wire []byte) {
	t.Helper()
	plan := parseBulkQueryPlan(t, wire)
	var raw []struct{ Plan map[string]any }
	if err := json.Unmarshal(wire, &raw); err != nil || len(raw) != 1 {
		t.Fatal("decode preparation disposition access paths", err)
	}
	work := make(map[string]float64)
	var indexedParent bool
	var parentIndexAccess func(map[string]any) bool
	parentIndexAccess = func(node map[string]any) bool {
		index, _ := node["Index Name"].(string)
		condition, _ := node["Index Cond"].(string)
		if index != "" && strings.Contains(condition, "parent_id") {
			return true
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok && parentIndexAccess(nested) {
				return true
			}
		}
		return false
	}
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		relation, _ := node["Relation Name"].(string)
		kind, _ := node["Node Type"].(string)
		loops, _ := node["Actual Loops"].(float64)
		if strings.Contains(kind, "Scan") && (relation == "bulk_requests" || relation == "bulk_children") && loops > 0 {
			rows, _ := node["Actual Rows"].(float64)
			filtered, _ := node["Rows Removed by Filter"].(float64)
			rechecked, _ := node["Rows Removed by Index Recheck"].(float64)
			if !parentIndexAccess(node) {
				t.Fatal("preparation disposition lost an exact indexed parent boundary", plan.sanitized(t))
			}
			work[relation] += (rows + filtered + rechecked) * loops
			indexedParent = indexedParent || relation == "bulk_requests"
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok {
				visit(nested)
			}
		}
	}
	visit(raw[0].Plan)
	// One bounded terminal-status probe and one UPDATE may each visit the
	// selected parent's 1000 children. Neither may traverse global history.
	if !indexedParent || work["bulk_requests"] > 1 || work["bulk_children"] > 2000 || plan.Plan.Rows != 1 {
		t.Fatal("preparation disposition exceeded one parent and two bounded child passes", work, plan.sanitized(t))
	}
	t.Logf("rollback-only disposition examined=%v; parent bound=1 child bound=2000; sanitized plan=%s", work, plan.sanitized(t))
}

func measureManagedDeletionBulkPreparationProgress(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse, empty ConnectionDeletionBulkScope, sparseParent string, at time.Time) {
	t.Helper()
	for _, selected := range []struct {
		name              string
		scope             ConnectionDeletionBulkScope
		ceiling, revision int64
	}{
		{"dense-historic", dense, 1, 1}, {"dense-middle", dense, 1000, 1000}, {"dense-latest", dense, 9999, 2000},
		{"sparse", sparse, 9999, 1}, {"no-disposition", empty, 9999, 0}, {"before-first", dense, 0, 0},
	} {
		var expected []any
		if selected.revision > 0 {
			rows, err := connection.Query(f.ctx, `SELECT revision,command_id,hold_revision,parent_id,disposed,exhausted
 FROM scim.connection_delete_bulk_preparation_progress WHERE cascade_id=$1 AND generation=$2::numeric AND revision=$3`,
				string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10), selected.revision)
			if err != nil {
				t.Fatal(err)
			}
			if !rows.Next() {
				rows.Close()
				t.Fatal("missing seeded preparation progress oracle")
			}
			expected, err = rows.Values()
			rows.Close()
			if err != nil || rows.Err() != nil {
				t.Fatal("decode seeded preparation progress oracle", err, rows.Err())
			}
		}
		for mismatch := -1; mismatch < 8; mismatch++ {
			t.Run("progress/"+selected.name+"/binding-"+strconv.Itoa(mismatch), func(t *testing.T) {
				args := append(selected.scope.args(), selected.ceiling)
				wantRows := 0
				if selected.revision > 0 && mismatch < 0 {
					wantRows = 1
				}
				if mismatch >= 0 {
					args[mismatch] = "AAAAAAAAAAAAAAAAAAAABQ"
					if mismatch == 5 || mismatch == 6 {
						args[mismatch] = "999"
					} else if mismatch == 7 {
						args[mismatch] = strings.Repeat("0", 64)
					}
				}
				measureManagedPointQuery(t, f.nativeFixture, connection, "bounded exact preparation receipt", connectionDeletionBulkPreparationProgressSQL, args, wantRows, 1,
					[]string{"connection_delete_cascades", "connection_delete_bulk_preparation_progress"}, func(row []any) bool {
						return slices.Equal(row, expected)
					})
			})
		}
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []struct {
		name     string
		scope    ConnectionDeletionBulkScope
		revision int64
		parent   string
		disposed int16
		inserted int64
	}{
		{"first-empty-exhausted", empty, 1, "", 0, 1},
		{"next-nonempty-parent", sparse, 2, sparseParent, 1, 1},
		{"immutable-conflict", sparse, 1, "", 0, 0},
	} {
		t.Run("progress-insert/"+selected.name, func(t *testing.T) {
			args := []any{string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10), selected.revision, string(command), int64(1), selected.parent, selected.disposed, selected.parent == "", at}
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					var original string
					if selected.inserted == 0 {
						if err := savepoint.QueryRow(f.ctx, `SELECT to_jsonb(p)::text FROM scim.connection_delete_bulk_preparation_progress p
 WHERE cascade_id=$1 AND generation=$2::numeric AND revision=$3`, args[:3]...).Scan(&original); err != nil {
							t.Fatal(err)
						}
					}
					if sample == 0 {
						var wire []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionBulkPreparationInsertSQL, args...).Scan(&wire); err != nil {
							t.Fatal("explain rollback-only immutable preparation progress INSERT", err)
						}
						requireManagedDeletionBulkPreparationInsertPlan(t, wire, selected.inserted)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionBulkPreparationInsertSQL, args...)
						if err != nil || tag.RowsAffected() != selected.inserted {
							t.Fatal("preparation progress INSERT affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm preparation progress INSERT sample=%d affected=%d client=%s; Go bindings=string,string,int64,string,int64,string,int16,bool,time.Time", sample, selected.inserted, time.Since(start))
					}
					var retained, expected string
					if err := savepoint.QueryRow(f.ctx, `SELECT to_jsonb(p)::text,
 jsonb_build_object('cascade_id',$1::text,'generation',$2::numeric,'revision',$3::bigint,'command_id',$4::text,'hold_revision',$5::bigint,
 'parent_id',$6::text,'disposed',$7::smallint,'exhausted',$8::boolean,'processed_at',$9::timestamptz)::text
 FROM scim.connection_delete_bulk_preparation_progress p WHERE cascade_id=$1 AND generation=$2::numeric AND revision=$3`, args...).Scan(&retained, &expected); err != nil {
						t.Fatal("read exact immutable preparation receipt after INSERT", err)
					}
					if selected.inserted == 0 {
						expected = original
					}
					if retained != expected {
						t.Fatal("preparation INSERT changed retained historical values or new receipt")
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

func requireManagedDeletionBulkPreparationInsertPlan(t *testing.T, wire []byte, inserted int64) {
	t.Helper()
	var plans []struct {
		Plan struct {
			Inserted  int64    `json:"Tuples Inserted"`
			Conflicts int64    `json:"Conflicting Tuples"`
			Arbiters  []string `json:"Conflict Arbiter Indexes"`
		}
		Triggers []struct {
			Name       string `json:"Trigger Name"`
			Constraint string `json:"Constraint Name"`
			Calls      int64
		}
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode preparation progress INSERT effects", err)
	}
	var foreignKeys int64
	for _, trigger := range plans[0].Triggers {
		if trigger.Constraint != "" && strings.HasPrefix(trigger.Name, "RI_ConstraintTrigger_") {
			foreignKeys += trigger.Calls
		}
	}
	plan := plans[0].Plan
	if plan.Inserted != inserted || plan.Conflicts != 1-inserted || foreignKeys != 3*inserted || !slices.Contains(plan.Arbiters, "connection_delete_bulk_preparation_progress_pkey") {
		t.Fatal("preparation INSERT lost immutable unique conflict or three scoped foreign-key checks")
	}
	t.Logf("rollback-only preparation progress INSERT inserted=%d conflicts=%d foreign-key calls=%d; plan=%s", plan.Inserted, plan.Conflicts, foreignKeys, parseBulkQueryPlan(t, wire).sanitized(t))
}
