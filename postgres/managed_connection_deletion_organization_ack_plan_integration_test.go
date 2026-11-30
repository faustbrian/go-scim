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

func TestManagedConnectionDeletionOrganizationAcknowledgementRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "organization-ack-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "organization-ack-plan-empty")
	noSSO := admitManagedDeletionBulkScope(t, f, service, "organization-ack-plan-no-sso")
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated organization acknowledgement measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	// Synthetic receipts and payloads exercise storage and joins only. The
	// consumer tests establish exhaustion and authenticate signed proofs.
	wire := bytes.Repeat([]byte{0xa5}, 512)
	ssoWire := bytes.Repeat([]byte{0x5a}, 512)
	at := time.Now().UTC().Truncate(time.Microsecond)
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT d.cascade_id,d.generation,1,'','',true,
 translate(rtrim(encode(decode(md5('organization-plan-bulk-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_')
 FROM scim.connection_delete_cascades d`); err != nil || tag.RowsAffected() != 2004 {
		t.Fatal("seed synthetic exhausted Bulk receipts", tag.RowsAffected(), err)
	}
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_sso_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT d.cascade_id,d.generation,
 translate(rtrim(encode(decode(md5('organization-plan-sso-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2
 FROM scim.connection_delete_cascades d WHERE d.cascade_id<>$3`, ssoWire, at, string(noSSO.CascadeID)); err != nil || tag.RowsAffected() != 2003 {
		t.Fatal("seed synthetic SSO prerequisites", tag.RowsAffected(), err)
	}
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 SELECT s.cascade_id,s.generation,
 translate(rtrim(encode(decode(md5('organization-plan-applied-'||s.cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2,1
 FROM scim.connection_delete_sso_acknowledgements s WHERE s.cascade_id<>$3`, wire, at, string(empty.CascadeID)); err != nil || tag.RowsAffected() != 2002 {
		t.Fatal("seed synthetic organization checkpoints", tag.RowsAffected(), err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades;
 ANALYZE scim.connection_delete_bulk_progress; ANALYZE scim.connection_delete_sso_acknowledgements;
 ANALYZE scim.connection_delete_organization_acknowledgements`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var admissions, receipts, prerequisites, checkpoints int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,
 'scim.connection_delete_bulk_progress'::regclass,'scim.connection_delete_sso_acknowledgements'::regclass,
 'scim.connection_delete_organization_acknowledgements'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,
 'scim.connection_delete_bulk_progress'::regclass,'scim.connection_delete_sso_acknowledgements'::regclass,
 'scim.connection_delete_organization_acknowledgements'::regclass) AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.connection_delete_cascades),(SELECT count(*) FROM scim.connection_delete_bulk_progress),
 (SELECT count(*) FROM scim.connection_delete_sso_acknowledgements),(SELECT count(*) FROM scim.connection_delete_organization_acknowledgements)`).Scan(&engine, &columns, &indexes, &admissions, &receipts, &prerequisites, &checkpoints); err != nil {
		t.Fatal("capture actual organization checkpoint query context", err)
	}
	if admissions != 2004 || receipts != 2004 || prerequisites != 2003 || checkpoints != 2002 {
		t.Fatal("organization plan fixture lost representative retained rows", admissions, receipts, prerequisites, checkpoints)
	}
	t.Logf("%s; admissions=%d Bulk-receipts=%d SSO-prerequisites=%d organization-checkpoints=%d; dense provider=2001 admissions, three sparse providers=1 each; 512-byte synthetic storage-only proofs, not authenticated signatures; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; actual columns=%s; usable indexes=%s", engine, admissions, receipts, prerequisites, checkpoints, columns, indexes)
	reads := []struct {
		name, sql string
		relations []string
	}{
		{"organization-original", connectionDeletionOrganizationOriginalSQL, []string{"connection_delete_cascades"}},
		{"organization-pending", connectionDeletionOrganizationPendingSQL, []string{"connection_delete_cascades", "connections", "connection_delete_sso_acknowledgements"}},
		{"organization-checkpoint", connectionDeletionOrganizationCheckpointSQL, []string{"connection_delete_cascades", "connection_delete_sso_acknowledgements", "connection_delete_organization_acknowledgements"}},
	}
	for _, read := range reads {
		prepareManagedPointQuery(t, f.nativeFixture, connection, read.name, read.sql, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25})
	}
	for _, selected := range []struct {
		name       string
		scope      ConnectionDeletionBulkScope
		hasSSO     bool
		checkpoint bool
	}{{"dense", dense, true, true}, {"sparse", sparse, true, true}, {"admitted-no-checkpoint", empty, true, false}, {"absent-sso-prerequisite", noSSO, false, false}} {
		var original, ssoCommand, applied string
		if err := connection.QueryRow(f.ctx, connectionDeletionOrganizationOriginalSQL, selected.scope.args()...).Scan(&original); err != nil {
			t.Fatal("read original command for real admission", err)
		}
		if selected.hasSSO {
			if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_sso_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, string(selected.scope.CascadeID), "1").Scan(&ssoCommand); err != nil {
				t.Fatal(err)
			}
		}
		if selected.checkpoint {
			if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_organization_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, string(selected.scope.CascadeID), "1").Scan(&applied); err != nil {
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
					if mode != "exact" || read.name == "organization-pending" && !selected.hasSSO || read.name == "organization-checkpoint" && !selected.checkpoint {
						want = 0
					}
					valid := func(row []any) bool {
						if read.name == "organization-original" {
							return len(row) == 1 && row[0] == original
						}
						expectedWire := wire
						if read.name == "organization-pending" {
							if len(row) != 5 || row[0] != original || row[1] != ssoCommand {
								return false
							}
							row, expectedWire = row[1:], ssoWire
						} else if len(row) != 6 || row[0] != applied || row[4] != ssoCommand || row[5] != int64(1) {
							return false
						}
						payload, payloadOK := row[1].([]byte)
						occurred, timeOK := row[3].(time.Time)
						return row[2] == int64(7) && payloadOK && bytes.Equal(payload, expectedWire) && timeOK && occurred.Equal(at)
					}
					measure := func() {
						measureManagedPointQuery(t, f.nativeFixture, connection, read.name, read.sql, args, want, 1, read.relations, valid)
					}
					if read.name == "organization-pending" {
						withBulkMutationPlanTransaction(t, f.ctx, connection, func(pgx.Tx) { measure() })
					} else {
						measure()
					}
				}
			})
		}
	}
	prepareManagedPointQuery(t, f.nativeFixture, connection, "organization-insert", connectionDeletionOrganizationInsertSQL, []uint32{25, 1700, 25, 17, 20, 1184, 20})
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
			args := []any{string(selected.scope.CascadeID), "1", string(command), wire, int64(7), at, int64(1)}
			expectedApplied := string(command)
			if selected.want == 0 {
				if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_organization_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, args[:2]...).Scan(&expectedApplied); err != nil {
					t.Fatal("read immutable conflict predecessor", err)
				}
			}
			var expectedSSO string
			if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_sso_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, args[:2]...).Scan(&expectedSSO); err != nil {
				t.Fatal(err)
			}
			t.Logf("actual INSERT bindings=string,string,string,[]byte(len=%d),int64,time.Time,int64; cascade=%s generation=1 applied-command=%s key=7 occurred=%s bulk-revision=1", len(wire), selected.scope.CascadeID, command, at.Format(time.RFC3339Nano))
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var explained []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionOrganizationInsertSQL, args...).Scan(&explained); err != nil {
							t.Fatal("explain actual rollback-only organization INSERT", err)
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
							t.Fatal("decode organization INSERT effects", err)
						}
						plan := plans[0]
						var foreignKeyCalls int64
						for _, trigger := range plan.Triggers {
							if strings.HasSuffix(trigger.Constraint, "_fkey") {
								foreignKeyCalls += trigger.Calls
							}
						}
						if plan.Plan.Inserted != selected.want || plan.Plan.Conflicts != 1-selected.want || foreignKeyCalls != 2*selected.want || !slices.Contains(plan.Plan.Arbiters, "connection_delete_organization_acknowledgements_pkey") {
							t.Fatal("organization INSERT lost both FK or unique conflict effects", string(explained))
						}
						t.Logf("actual INSERT plan=%s", explained)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionOrganizationInsertSQL, args...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != selected.want {
							t.Fatal("organization INSERT changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm rollback-only organization INSERT sample=%d affected=%d elapsed=%s", sample, selected.want, elapsed)
					}
					var retainedApplied, retainedSSO string
					var retainedWire []byte
					var retainedKey, retainedRevision int64
					var retainedAt time.Time
					if err := savepoint.QueryRow(f.ctx, connectionDeletionOrganizationCheckpointSQL, selected.scope.args()...).Scan(&retainedApplied, &retainedWire, &retainedKey, &retainedAt, &retainedSSO, &retainedRevision); err != nil || retainedApplied != expectedApplied || !bytes.Equal(retainedWire, wire) || retainedKey != 7 || !retainedAt.Equal(at) || retainedSSO != expectedSSO || retainedRevision != 1 {
						t.Fatal("organization INSERT or conflict changed exact retained output", err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard organization checkpoint measurement", err)
					}
				}
			})
		})
	}
	var retained int64
	if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_organization_acknowledgements`).Scan(&retained); err != nil || retained != checkpoints {
		t.Fatal("rollback-only measurements changed retained checkpoint population", retained, err)
	}
	t.Log("incremental new SQL only: original point read; locked SSO-prerequisite point read; immutable organization checkpoint point read; two-FK/unique checkpoint INSERT. No predecessor query exists. Unchanged Bulk progress read retains its adjacent representative proof. Warm serial samples exclude fixture setup, acquisition, transaction begin/rollback, native command, proof authentication/signing, and complete consumer latency; no production or contention claim")
}
