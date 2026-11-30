//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestManagedConnectionDeletionHoldDecisionRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "hold-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "hold-plan-empty")
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 81})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated hold measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	// These synthetic decisions test storage and access paths only. Native
	// command tests establish privacy authority and sequential transitions.
	digest := bytes.Repeat([]byte{0xa5}, 32)
	at := time.Now().UTC().Truncate(time.Microsecond)
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT d.cascade_id,d.generation,r.revision,
 translate(rtrim(encode(decode(md5('hold-plan-'||d.cascade_id||'-'||r.revision),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN r.revision%2=1 THEN 'held' ELSE 'clear' END,$4,'storage-only',$5
 FROM scim.connection_delete_cascades d
 CROSS JOIN LATERAL generate_series(1,CASE WHEN d.cascade_id=$1 THEN 512 WHEN d.cascade_id=$2 THEN 3 ELSE 1 END) r(revision)
 WHERE d.cascade_id<>$3`, string(dense.CascadeID), string(sparse.CascadeID), string(empty.CascadeID), digest, at); err != nil || tag.RowsAffected() != 2515 {
		t.Fatal("seed dense, sparse and unrelated synthetic hold histories", tag.RowsAffected(), err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades;
 ANALYZE scim.connection_delete_hold_decisions`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var admissions, decisions int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,
 'scim.connection_delete_hold_decisions'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,
 'scim.connection_delete_hold_decisions'::regclass) AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.connection_delete_cascades),(SELECT count(*) FROM scim.connection_delete_hold_decisions)`).Scan(&engine, &columns, &indexes, &admissions, &decisions); err != nil {
		t.Fatal("capture actual hold query context", err)
	}
	if admissions != 2003 || decisions != 2515 {
		t.Fatal("hold plan fixture lost representative retained rows", admissions, decisions)
	}
	t.Logf("%s; admissions=%d hold-decisions=%d; dense provider=2001 admissions, two sparse providers=1 each; target histories dense=512 sparse=3 empty=0 unrelated=2000; storage-only decisions, not authorization evidence; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; actual columns=%s; usable indexes=%s", engine, admissions, decisions, columns, indexes)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "hold-lock", connectionDeletionHoldLockSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25})
	prepareManagedPointQuery(t, f.nativeFixture, connection, "hold-read", connectionDeletionHoldReadSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20})
	prepareManagedPointQuery(t, f.nativeFixture, connection, "hold-insert", connectionDeletionHoldInsertSQL, []uint32{25, 1700, 20, 25, 25, 17, 25, 1184})

	for _, selected := range []struct {
		name     string
		scope    ConnectionDeletionBulkScope
		bound    int64
		revision int64
	}{
		{"dense-latest", dense, math.MaxInt64, 512},
		{"dense-historical", dense, 2, 2},
		{"dense-before-first", dense, 0, 0},
		{"sparse-latest", sparse, math.MaxInt64, 3},
		{"sparse-historical", sparse, 1, 1},
		{"admitted-no-decision", empty, math.MaxInt64, 0},
	} {
		expected := managedDeletionHoldPlanRow{}
		if selected.revision > 0 {
			expected = expectedManagedDeletionHoldPlanRow(t, f, connection, selected.scope, selected.revision)
		}
		var originallyHeld bool
		if err := connection.QueryRow(f.ctx, `SELECT legal_hold IS TRUE FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2::numeric`,
			string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10)).Scan(&originallyHeld); err != nil {
			t.Fatal("read original admitted hold oracle", err)
		}
		modes := []string{"exact"}
		if selected.name == "dense-latest" {
			modes = append(modes, "tenant", "organization", "provider", "connection", "cascade", "generation", "aggregate-version", "trigger")
		}
		for _, mode := range modes {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				args := selected.scope.args()
				positions := map[string]int{"tenant": 0, "organization": 1, "provider": 2, "connection": 3, "cascade": 4, "generation": 5, "aggregate-version": 6, "trigger": 7}
				if position, changed := positions[mode]; changed {
					args[position] = "AAAAAAAAAAAAAAAAAAAABQ"
					if position == 5 || position == 6 {
						args[position] = "999"
					}
					if position == 7 {
						args[position] = strings.Repeat("0", 64)
					}
				}
				t.Logf("actual synthetic scope bindings=%v; strings including canonical decimal generation/version; revision bound=%d int64", args, selected.bound)
				wantLock, wantRead := 0, 0
				if mode == "exact" {
					wantLock = 1
					if selected.revision > 0 {
						wantRead = 1
					}
				}
				withBulkMutationPlanTransaction(t, f.ctx, connection, func(pgx.Tx) {
					measureManagedPointQuery(t, f.nativeFixture, connection, "hold-lock", connectionDeletionHoldLockSQL, args, wantLock, 1,
						[]string{"connections", "connection_delete_cascades"}, func(row []any) bool {
							return len(row) == 1 && row[0] == originallyHeld
						})
				})
				readArgs := append(args, selected.bound)
				measureManagedPointQuery(t, f.nativeFixture, connection, "hold-read", connectionDeletionHoldReadSQL, readArgs, wantRead, 1,
					[]string{"connection_delete_cascades", "connection_delete_hold_decisions"}, expected.matches)
				requireManagedDeletionHoldRevisionSeek(t, f, connection, readArgs)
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
		want     int64
	}{
		{"first-revision", empty, 1, 1},
		{"dense-next-revision", dense, 513, 1},
		{"retained-revision-conflict", dense, 512, 0},
	} {
		t.Run(selected.name, func(t *testing.T) {
			args := []any{string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10), selected.revision,
				string(command), "held", digest, "storage-only", at}
			expected := managedDeletionHoldPlanRow{revision: selected.revision, command: string(command), state: "held", digest: digest, reason: "storage-only"}
			if selected.want == 0 {
				expected = expectedManagedDeletionHoldPlanRow(t, f, connection, selected.scope, selected.revision)
			}
			t.Logf("actual INSERT bindings=string,string,int64,string,string,[]byte(len=32),string,time.Time; cascade=%s generation=%d revision=%d; storage-only synthetic decision", selected.scope.CascadeID, selected.scope.Generation, selected.revision)
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var explained []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionHoldInsertSQL, args...).Scan(&explained); err != nil {
							t.Fatal("explain actual rollback-only hold INSERT", err)
						}
						var plans []struct {
							Plan struct {
								Inserted  int64    `json:"Tuples Inserted"`
								Conflicts int64    `json:"Conflicting Tuples"`
								Arbiters  []string `json:"Conflict Arbiter Indexes"`
							}
							Triggers []struct {
								Constraint string `json:"Constraint Name"`
								Calls      int64
							}
						}
						if err := json.Unmarshal(explained, &plans); err != nil || len(plans) != 1 {
							t.Fatal("decode hold INSERT effects", err)
						}
						var foreignKeyCalls int64
						for _, trigger := range plans[0].Triggers {
							if strings.HasSuffix(trigger.Constraint, "_fkey") {
								foreignKeyCalls += trigger.Calls
							}
						}
						plan := plans[0].Plan
						if plan.Inserted != selected.want || plan.Conflicts != 1-selected.want || foreignKeyCalls != selected.want || !slices.Contains(plan.Arbiters, "connection_delete_hold_decisions_pkey") {
							t.Fatal("hold INSERT lost FK or unique conflict effects", string(explained))
						}
						t.Logf("actual rollback-only hold INSERT plan=%s", explained)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionHoldInsertSQL, args...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != selected.want {
							t.Fatal("hold INSERT changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm rollback-only hold INSERT sample=%d affected=%d elapsed=%s", sample, selected.want, elapsed)
					}
					var retained managedDeletionHoldPlanRow
					if err := savepoint.QueryRow(f.ctx, connectionDeletionHoldReadSQL, append(selected.scope.args(), selected.revision)...).
						Scan(&retained.revision, &retained.command, &retained.state, &retained.digest, &retained.reason); err != nil || !expected.matches([]any{retained.revision, retained.command, retained.state, retained.digest, retained.reason}) {
						t.Fatal("hold INSERT or conflict changed exact retained decision", err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard hold INSERT measurement", err)
					}
				}
			})
		})
	}
	var retained int64
	if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_hold_decisions`).Scan(&retained); err != nil || retained != decisions {
		t.Fatal("rollback-only measurements changed retained hold history", retained, err)
	}
	t.Log("incremental new SQL only: exact admission lock, latest/historical revision seek, one-FK/unique immutable INSERT. No predecessor query exists. One hold command adds lock + latest-read + INSERT + exact-revision recheck and postcommit exact-revision read; replay/recovery uses bounded historical reads. Serial warm statement samples exclude fixture setup, acquisition, begin/rollback, native kernel authorization/audit, privacy policy and complete command latency; no production, cold-I/O or contention claim")
}

type managedDeletionHoldPlanRow struct {
	revision int64
	command  string
	state    string
	digest   []byte
	reason   string
}

func (expected managedDeletionHoldPlanRow) matches(row []any) bool {
	if len(row) != 5 || row[0] != expected.revision || row[1] != expected.command || row[2] != expected.state || row[4] != expected.reason {
		return false
	}
	digest, ok := row[3].([]byte)
	return ok && bytes.Equal(digest, expected.digest)
}

func expectedManagedDeletionHoldPlanRow(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, scope ConnectionDeletionBulkScope, revision int64) managedDeletionHoldPlanRow {
	t.Helper()
	var row managedDeletionHoldPlanRow
	if err := connection.QueryRow(f.ctx, `SELECT revision,command_id,state,authority_digest,reason_code
 FROM scim.connection_delete_hold_decisions WHERE cascade_id=$1 AND generation=$2::numeric AND revision=$3`,
		string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), revision).
		Scan(&row.revision, &row.command, &row.state, &row.digest, &row.reason); err != nil {
		t.Fatal("read exact seeded hold oracle", err)
	}
	return row
}

func requireManagedDeletionHoldRevisionSeek(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, args []any) {
	t.Helper()
	var wire []byte
	if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionHoldReadSQL, args...).Scan(&wire); err != nil {
		t.Fatal("inspect exact bounded hold revision access", err)
	}
	var plans []struct{ Plan map[string]any }
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode hold revision access predicates", err)
	}
	var revisionSeek bool
	var visit func(map[string]any)
	visit = func(node map[string]any) {
		if node["Relation Name"] == "connection_delete_hold_decisions" {
			condition, _ := node["Index Cond"].(string)
			if node["Index Name"] != "connection_delete_hold_decisions_pkey" || !strings.Contains(condition, "cascade_id") ||
				!strings.Contains(condition, "generation") || !strings.Contains(condition, "revision") {
				t.Fatal("hold LIMIT traversed a revision prefix rather than seeking the bound", string(wire))
			}
			revisionSeek = true
		}
		children, _ := node["Plans"].([]any)
		for _, child := range children {
			if nested, ok := child.(map[string]any); ok {
				visit(nested)
			}
		}
	}
	visit(plans[0].Plan)
	if !revisionSeek {
		t.Fatal("hold read lost revision-bounded primary key access", string(wire))
	}
}
