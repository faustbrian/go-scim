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

func TestManagedConnectionDeletionSSOAcknowledgementRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "sso-ack-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "sso-ack-plan-empty")
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated SSO acknowledgement measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	seedManagedDeletionSSOAcknowledgementPlanHistory(t, f, connection, dense, sparse, empty)
	// Storage/query measurements intentionally do not replace authentication of
	// signed producer evidence in the receiver's behavioral integration tests.
	wire := bytes.Repeat([]byte{0xa5}, 512)
	at := time.Now().UTC().Truncate(time.Microsecond)
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_sso_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT d.cascade_id,d.generation,
 translate(rtrim(encode(decode(md5('sso-ack-plan-applied-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2
 FROM scim.connection_delete_cascades d WHERE d.cascade_id<>$3`, wire, at, string(empty.CascadeID)); err != nil || tag.RowsAffected() != 2002 {
		t.Fatal("seed representative immutable SSO checkpoint population", tag.RowsAffected(), err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades;
 ANALYZE identity.commands; ANALYZE public.identity_outbox_bindings; ANALYZE public.outbox_messages;
 ANALYZE scim.connection_delete_sso_acknowledgements`); err != nil {
		t.Fatal("collect normal-planner SSO acknowledgement statistics", err)
	}
	var engine, columns, indexes string
	var admissions, checkpoints, journals, bindings, events int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,'identity.commands'::regclass,
 'public.identity_outbox_bindings'::regclass,'public.outbox_messages'::regclass,'scim.connection_delete_sso_acknowledgements'::regclass)
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass,'identity.commands'::regclass,
 'public.identity_outbox_bindings'::regclass,'public.outbox_messages'::regclass,'scim.connection_delete_sso_acknowledgements'::regclass)
 AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.connection_delete_cascades),(SELECT count(*) FROM scim.connection_delete_sso_acknowledgements),
 (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM public.identity_outbox_bindings),(SELECT count(*) FROM public.outbox_messages)`).
		Scan(&engine, &columns, &indexes, &admissions, &checkpoints, &journals, &bindings, &events); err != nil {
		t.Fatal("capture actual SSO acknowledgement query context", err)
	}
	if admissions != 2003 || checkpoints != 2002 || journals < 10006 || bindings < 10006 || events < 10006 {
		t.Fatal("SSO acknowledgement plans lost representative joined populations", admissions, checkpoints, journals, bindings, events)
	}
	t.Logf("%s; admissions=%d checkpoints=%d journals=%d bindings=%d events=%d; dense provider=2001 admissions, sparse provider=1, admitted-no-checkpoint provider=1; 10000 synthetic committed journals and native outbox joins in the target tenant, including every synthetic admission; payload sizes cloned from the real lifecycle event, checkpoint=512 synthetic bytes; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; actual columns=%s; usable indexes=%s", engine, admissions, checkpoints, journals, bindings, events, columns, indexes)
	reads := []struct {
		name, sql string
		relations []string
	}{
		{"sso-ack-original", connectionDeletionSSOOriginalSQL, []string{"connection_delete_cascades"}},
		{"sso-ack-pending", connectionDeletionSSOPendingSQL, []string{"connection_delete_cascades", "connections", "commands", "identity_outbox_bindings", "outbox_messages"}},
		{"sso-ack-checkpoint", connectionDeletionSSOCheckpointSQL, []string{"connection_delete_cascades", "connection_delete_sso_acknowledgements"}},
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
		var payload, canonicalDigest []byte
		if err := connection.QueryRow(f.ctx, `SELECT d.command_id,e.payload,o.canonical_sha256
 FROM scim.connection_delete_cascades d JOIN public.outbox_messages e ON e.id=d.trigger_event_id
 JOIN public.identity_outbox_bindings o ON o.effect_id=d.trigger_event_id
 WHERE d.cascade_id=$1 AND d.generation=$2::numeric`, string(selected.scope.CascadeID), "1").Scan(&original, &payload, &canonicalDigest); err != nil {
			t.Fatal("retain exact real admitted command and original lifecycle payload", err)
		}
		if selected.has {
			if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_sso_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, string(selected.scope.CascadeID), "1").Scan(&applied); err != nil {
				t.Fatal(err)
			}
		}
		modes := []string{"exact"}
		if selected.name == "dense" {
			modes = append(modes, "wrong-tenant", "wrong-trigger", "stale-generation")
		}
		for _, mode := range modes {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				args := selected.scope.args()
				switch mode {
				case "wrong-tenant":
					args[0] = "sso-ack-plan-foreign-tenant"
				case "wrong-trigger":
					args[7] = strings.Repeat("0", 64)
				case "stale-generation":
					args[5] = "999"
				}
				t.Logf("actual synthetic scope bindings=%v; all Go strings, including decimal generation/version", args)
				for _, read := range reads {
					want := 1
					if mode != "exact" || read.name == "sso-ack-checkpoint" && !selected.has {
						want = 0
					}
					valid := func(row []any) bool {
						if read.name == "sso-ack-original" {
							return len(row) == 1 && row[0] == original
						}
						if len(row) != 3 || row[0] != original {
							return false
						}
						actual, ok := row[1].([]byte)
						digest, digestOK := row[2].([]byte)
						return ok && bytes.Equal(actual, payload) && digestOK && bytes.Equal(digest, canonicalDigest)
					}
					if read.name == "sso-ack-checkpoint" {
						valid = func(row []any) bool {
							if len(row) != 4 || row[0] != applied || row[2] != int64(7) {
								return false
							}
							actual, payloadOK := row[1].([]byte)
							occurred, timeOK := row[3].(time.Time)
							return payloadOK && bytes.Equal(actual, wire) && timeOK && occurred.Equal(at)
						}
					}
					measure := func() {
						measureManagedPointQuery(t, f.nativeFixture, connection, read.name, read.sql, args, want, 1, read.relations, valid)
					}
					if read.name == "sso-ack-pending" {
						withBulkMutationPlanTransaction(t, f.ctx, connection, func(pgx.Tx) { measure() })
					} else {
						measure()
					}
				}
			})
		}
	}
	prepareManagedPointQuery(t, f.nativeFixture, connection, "sso-ack-insert", connectionDeletionSSOInsertSQL, []uint32{25, 1700, 25, 17, 20, 1184})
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
				if err := connection.QueryRow(f.ctx, `SELECT applied_command_id FROM scim.connection_delete_sso_acknowledgements WHERE cascade_id=$1 AND generation=$2::numeric`, args[:2]...).Scan(&expectedApplied); err != nil {
					t.Fatal("read immutable SSO conflict predecessor", err)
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
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionSSOInsertSQL, args...).Scan(&explained); err != nil {
							t.Fatal("explain actual rollback-only SSO checkpoint INSERT", err)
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
							t.Fatal("decode SSO checkpoint insert effects", err)
						}
						plan := plans[0]
						var foreignKeyCalls int64
						for _, trigger := range plan.Triggers {
							if strings.HasSuffix(trigger.Constraint, "_fkey") {
								foreignKeyCalls += trigger.Calls
							}
						}
						if plan.Plan.Inserted != selected.want || plan.Plan.Conflicts != 1-selected.want || foreignKeyCalls != selected.want || !slices.Contains(plan.Plan.Arbiters, "connection_delete_sso_acknowledgements_pkey") {
							t.Fatal("SSO checkpoint INSERT lost exact FK/unique conflict effects", string(explained))
						}
						t.Logf("actual INSERT plan=%s", explained)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionSSOInsertSQL, args...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != selected.want {
							t.Fatal("SSO checkpoint INSERT changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm rollback-only SSO checkpoint INSERT sample=%d affected=%d elapsed=%s", sample, selected.want, elapsed)
					}
					var retainedApplied string
					var retainedWire []byte
					var retainedKey int64
					var retainedAt time.Time
					if err := savepoint.QueryRow(f.ctx, connectionDeletionSSOCheckpointSQL, selected.scope.args()...).Scan(&retainedApplied, &retainedWire, &retainedKey, &retainedAt); err != nil || retainedApplied != expectedApplied || !bytes.Equal(retainedWire, wire) || retainedKey != 7 || !retainedAt.Equal(at) {
						t.Fatal("SSO checkpoint INSERT or conflict changed exact retained output", err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard SSO checkpoint measurement", err)
					}
				}
			})
		})
	}
	var retained int64
	if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_sso_acknowledgements`).Scan(&retained); err != nil || retained != checkpoints {
		t.Fatal("rollback-only measurements changed retained SSO checkpoint population", retained, err)
	}
	t.Log("incremental new SQL only: original retained-admission point read, locked pending journal/lifecycle point read, immutable SSO checkpoint point read and FK/unique INSERT; no predecessor query. Three warm serial samples per read/insert exclude fixture setup, acquisition, transaction begin/rollback, native command, signature authentication and complete receiver latency; no production or contention claim")
}

func seedManagedDeletionSSOAcknowledgementPlanHistory(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse, empty ConnectionDeletionBulkScope) {
	t.Helper()
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE sso_ack_plan_history AS
 SELECT d.tenant_id,d.command_id,d.trigger_event_id AS effect_id
 FROM scim.connection_delete_cascades d WHERE d.cascade_id NOT IN($1,$2,$3)
 UNION ALL
 SELECT d.tenant_id,
 translate(rtrim(encode(decode(md5('sso-ack-plan-journal-'||n),'hex'),'base64'),'='),'+/','-_'),
 encode(sha256(convert_to('sso-ack-plan-event-'||n,'UTF8')),'hex')
 FROM scim.connection_delete_cascades d CROSS JOIN generate_series(1,8000) n WHERE d.cascade_id=$1`, string(dense.CascadeID), string(sparse.CascadeID), string(empty.CascadeID)); err != nil {
		t.Fatal("declare 2000 admission-linked and 8000 unrelated dense-tenant journal/event rows", err)
	}
	statements := []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields,retired)
 SELECT decode(translate(h.command_id,'-_','+/')||'==','base64'),h.tenant_id,j.purpose,j.fingerprint,j.fingerprint_key_version,j.safe_fields,false
 FROM sso_ack_plan_history h CROSS JOIN identity.identity_command_id_claims j
 WHERE j.command_id=(SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.connection_delete_cascades WHERE cascade_id=$1)`,
		`INSERT INTO identity.commands
 (command_id,tenant_id,purpose,command_plan,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,terminal_at,terminal_class,result_version,result)
 SELECT decode(translate(h.command_id,'-_','+/')||'==','base64'),h.tenant_id,j.purpose,j.command_plan,j.state,j.generation,j.attempt,
 j.lease_owner,j.lease_until,j.heartbeat_at,j.created_at,j.updated_at,j.terminal_at,j.terminal_class,j.result_version,j.result
 FROM sso_ack_plan_history h CROSS JOIN identity.commands j
 WHERE j.tenant_id=$2 AND j.purpose='identity.scim.connection-delete'
 AND j.command_id=(SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.connection_delete_cascades WHERE cascade_id=$1)`,
		`INSERT INTO public.outbox_messages(id,topic,payload,payload_version,metadata,available_at,created_at,updated_at)
 SELECT h.effect_id,e.topic,e.payload,e.payload_version,e.metadata,e.available_at,e.created_at,e.updated_at
 FROM sso_ack_plan_history h CROSS JOIN public.outbox_messages e
 WHERE e.id=(SELECT trigger_event_id FROM scim.connection_delete_cascades WHERE cascade_id=$1)`,
		`INSERT INTO public.identity_outbox_bindings(effect_id,tenant_id,command_id,event_index,canonical_sha256)
 SELECT h.effect_id,h.tenant_id,decode(translate(h.command_id,'-_','+/')||'==','base64'),0,sha256(e.payload)
 FROM sso_ack_plan_history h JOIN public.outbox_messages e ON e.id=h.effect_id
 WHERE EXISTS(SELECT 1 FROM scim.connection_delete_cascades WHERE cascade_id=$1)`,
	}
	for index, statement := range statements {
		args := []any{string(dense.CascadeID)}
		if index == 1 {
			args = append(args, string(dense.Connection.TenantID))
		}
		if tag, err := connection.Exec(f.ctx, statement, args...); err != nil || tag.RowsAffected() != 10000 {
			t.Fatal("seed representative synthetic retained journal/lifecycle join", index, tag.RowsAffected(), err)
		}
	}
	t.Log("synthetic history clones the real journal metadata and event payload width, not valid independent command outcomes or canonical event identities; all three real admission/journal/binding/event targets remain unchanged")
}
