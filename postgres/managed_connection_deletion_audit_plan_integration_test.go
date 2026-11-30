//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestManagedConnectionDeletionAuditRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "audit-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "audit-plan-empty")
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated audit checkpoint measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	// These bytes exercise the bounded storage projection, not signature
	// authentication; the consumer tests use actual signed acknowledgements.
	wire := bytes.Repeat([]byte{0xa5}, 512)
	at := time.Now().UTC().Truncate(time.Microsecond)
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_audit_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT d.cascade_id,d.generation,
 translate(rtrim(encode(decode(md5('audit-plan-applied-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2
 FROM scim.connection_delete_cascades d WHERE d.cascade_id<>$3`, wire, at, string(empty.CascadeID)); err != nil || tag.RowsAffected() != 2002 {
		t.Fatal("seed one synthetic immutable checkpoint per retained admitted generation", tag.RowsAffected(), err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades; ANALYZE scim.connection_delete_audit_acknowledgements`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var admissions, checkpoints int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,'scim.connection_delete_audit_acknowledgements'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,'scim.connection_delete_audit_acknowledgements'::regclass) AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.connection_delete_cascades),(SELECT count(*) FROM scim.connection_delete_audit_acknowledgements)`).Scan(&engine, &columns, &indexes, &admissions, &checkpoints); err != nil {
		t.Fatal("capture actual checkpoint query context", err)
	}
	if admissions != 2003 || checkpoints != 2002 {
		t.Fatal("audit plan fixture lost unrelated physical rows", admissions, checkpoints)
	}
	t.Logf("%s; admissions=%d checkpoints=%d; dense provider=2001 admissions, sparse provider=1, admitted-empty provider=1; retained payloads=512 synthetic bytes, not authenticated signatures; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; actual columns=%s; usable indexes=%s", engine, admissions, checkpoints, columns, indexes)
	reads := []struct {
		name, sql string
		relations []string
	}{
		{"audit-original", connectionDeletionAuditOriginalSQL, []string{"connection_delete_cascades"}},
		{"audit-pending", connectionDeletionAuditPendingSQL, []string{"connection_delete_cascades", "connections"}},
		{"audit-checkpoint", connectionDeletionAuditCheckpointSQL, []string{"connection_delete_cascades", "connection_delete_audit_acknowledgements"}},
	}
	for _, read := range reads {
		prepareManagedPointQuery(t, f.nativeFixture, connection, read.name, read.sql, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25})
	}
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		has   bool
	}{{"dense", dense, true}, {"sparse", sparse, true}, {"admitted-no-checkpoint", empty, false}} {
		var original, applied string
		if err := connection.QueryRow(f.ctx, connectionDeletionAuditOriginalSQL, selected.scope.args()...).Scan(&original); err != nil {
			t.Fatal("read expected original command for the real admission", err)
		}
		if selected.has {
			if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_audit_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, string(selected.scope.CascadeID), "1").Scan(&applied); err != nil {
				t.Fatal(err)
			}
		}
		modes := []string{"exact"}
		if selected.name == "dense" {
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
				t.Logf("actual synthetic scope bindings=%v; all Go strings, including decimal generation/version", args)
				for _, read := range reads {
					want := 1
					if mode != "exact" || read.name == "audit-checkpoint" && !selected.has {
						want = 0
					}
					valid := func(row []any) bool { return len(row) == 1 && row[0] == original }
					if read.name == "audit-checkpoint" {
						valid = func(row []any) bool {
							if len(row) != 4 || row[0] != applied || row[2] != int64(7) {
								return false
							}
							payload, payloadOK := row[1].([]byte)
							occurred, timeOK := row[3].(time.Time)
							return payloadOK && bytes.Equal(payload, wire) && timeOK && occurred.Equal(at)
						}
					}
					measure := func() {
						measureManagedPointQuery(t, f.nativeFixture, connection, read.name, read.sql, args, want, 1, read.relations, valid)
					}
					if read.name == "audit-pending" {
						withBulkMutationPlanTransaction(t, f.ctx, connection, func(pgx.Tx) { measure() })
					} else {
						measure()
					}
				}
			})
		}
	}
	prepareManagedPointQuery(t, f.nativeFixture, connection, "audit-insert", connectionDeletionAuditInsertSQL, []uint32{25, 1700, 25, 17, 20, 1184})
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		want  int64
	}{{"new-exact-generation", empty, 1}, {"retained-generation-conflict", dense, 0}} {
		t.Run(selected.name, func(t *testing.T) {
			args := []any{string(selected.scope.CascadeID), "1", string(command), wire, int64(7), at}
			expectedApplied := string(command)
			if selected.want == 0 {
				if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_audit_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, args[:2]...).Scan(&expectedApplied); err != nil {
					t.Fatal("read immutable conflict predecessor", err)
				}
			}
			t.Logf("actual INSERT bindings=string,string,string,[]byte(len=%d),int64,time.Time; cascade=%s generation=1 applied-command=%s key=7 occurred=%s", len(wire), selected.scope.CascadeID, command, at.Format(time.RFC3339Nano))
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var explained []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionAuditInsertSQL, args...).Scan(&explained); err != nil {
							t.Fatal("explain actual rollback-only checkpoint INSERT", err)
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
							t.Fatal("decode checkpoint insert effects", err)
						}
						plan := plans[0]
						var foreignKeyCalls int64
						for _, trigger := range plan.Triggers {
							if strings.HasSuffix(trigger.Constraint, "_fkey") {
								foreignKeyCalls += trigger.Calls
							}
						}
						if plan.Plan.Inserted != selected.want || plan.Plan.Conflicts != 1-selected.want || foreignKeyCalls != selected.want || !slices.Contains(plan.Plan.Arbiters, "connection_delete_audit_acknowledgements_pkey") {
							t.Fatal("checkpoint INSERT lost exact FK/unique conflict effects", string(explained))
						}
						t.Logf("actual INSERT plan=%s", explained)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionAuditInsertSQL, args...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != selected.want {
							t.Fatal("checkpoint INSERT changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm rollback-only checkpoint INSERT sample=%d affected=%d elapsed=%s", sample, selected.want, elapsed)
					}
					var retainedApplied string
					var retainedWire []byte
					var retainedKey int64
					var retainedAt time.Time
					if err := savepoint.QueryRow(f.ctx, connectionDeletionAuditCheckpointSQL, selected.scope.args()...).Scan(&retainedApplied, &retainedWire, &retainedKey, &retainedAt); err != nil || retainedApplied != expectedApplied || !bytes.Equal(retainedWire, wire) || retainedKey != 7 || !retainedAt.Equal(at) {
						t.Fatal("checkpoint INSERT or conflict changed exact retained output", err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard checkpoint measurement", err)
					}
				}
			})
		})
	}
	var retained int64
	if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_audit_acknowledgements`).Scan(&retained); err != nil || retained != checkpoints {
		t.Fatal("rollback-only measurements changed retained checkpoint population", retained, err)
	}
	t.Log("incremental new SQL only: original point read; locked pending point read; immutable checkpoint point read; FK/unique checkpoint INSERT. No predecessor query exists. Warm serial samples exclude fixture setup, acquisition, transaction begin/rollback, native command, audit authentication/signing, and complete consumer latency; no production or contention claim")
}
