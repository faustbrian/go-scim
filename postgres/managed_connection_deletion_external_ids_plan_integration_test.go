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

func TestManagedConnectionDeletionExternalIDsRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	groupsHistory, err := (GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}).Load(f.ctx)
	if err != nil || len(groupsHistory) == 0 || groupsHistory[len(groupsHistory)-1].Version() != 42 {
		t.Fatal("load optional Group projection history", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, groupsHistory[len(groupsHistory)-1].UpSQL()); err != nil {
		t.Fatal("install only the optional Group step after the existing User history", err)
	}
	sparse := admitManagedDeletionBulkScope(t, f, service, "external-id-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "external-id-plan-empty")
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 82})
	installSource(t, f.ctx, f.pool, ConnectionDeletionExternalIDDispositionMigrationSource{Version: 86})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	seedManagedDeletionExternalIDPlanRows(t, f, connection, dense, sparse)
	at := time.Now().UTC().Truncate(time.Microsecond)
	seedManagedDeletionExternalIDPlanHistory(t, f, connection, dense, empty, at)
	logManagedDeletionExternalIDPlanContext(t, f, connection)
	before := snapshotManagedDeletionExternalIDPlanRows(t, f, connection)

	projectionOIDs := []uint32{25, 25, 25, 25, 25}
	updateOIDs := []uint32{25, 25, 25, 25, 25, 17, 25, 17, 25, 17, 25, 17}
	for _, projection := range []struct {
		table, page, more, update string
	}{
		{"users", connectionDeletionExternalIDUserPageSQL, connectionDeletionExternalIDUserMoreSQL, connectionDeletionExternalIDUserUpdateSQL},
		{"groups", connectionDeletionExternalIDGroupPageSQL, connectionDeletionExternalIDGroupMoreSQL, connectionDeletionExternalIDGroupUpdateSQL},
	} {
		prepareManagedPointQuery(t, f.nativeFixture, connection, "external-id-"+projection.table+"-page", projection.page, projectionOIDs)
		prepareManagedPointQuery(t, f.nativeFixture, connection, "external-id-"+projection.table+"-more", projection.more, projectionOIDs)
		prepareManagedPointQuery(t, f.nativeFixture, connection, "external-id-"+projection.table+"-update", projection.update, updateOIDs)
		idAt := func(offset int) string {
			t.Helper()
			var id string
			if err := connection.QueryRow(f.ctx, `SELECT resource_id FROM external_id_plan_fixture WHERE n<=4000 ORDER BY resource_id OFFSET $1 LIMIT 1`, offset).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return id
		}
		for _, selected := range []struct {
			name  string
			scope ConnectionDeletionBulkScope
			after string
			want  int
		}{
			{"dense-first", dense, "", 4}, {"dense-middle", dense, idAt(2000), 4},
			{"dense-tail", dense, idAt(3997), 2}, {"dense-exhausted", dense, idAt(3999), 0},
			{"sparse", sparse, "", 3}, {"absent", empty, "", 0},
		} {
			t.Run(projection.table+"/"+selected.name, func(t *testing.T) {
				args := append(selected.scope.args()[:4], selected.after)
				var expected []string
				rows, err := connection.Query(f.ctx, `SELECT resource_id FROM scim.`+projection.table+externalIDProjectionCursorSQL+` ORDER BY resource_id LIMIT 4`, args...)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					var id string
					if err := rows.Scan(&id); err != nil {
						t.Fatal(err)
					}
					expected = append(expected, id)
				}
				rows.Close()
				if rows.Err() != nil || len(expected) != selected.want {
					t.Fatal("representative projection page cardinality", rows.Err(), len(expected))
				}
				ordinal := 0
				measureManagedPointQuery(t, f.nativeFixture, connection, "four-row "+projection.table+" page", projection.page, args, selected.want, 4, []string{projection.table}, func(row []any) bool {
					valid := len(expected) > 0 && len(row) == 4 && row[0] == expected[ordinal%len(expected)] && len(row[2].([]byte)) >= 512
					ordinal++
					return valid
				})
				measureManagedPointQuery(t, f.nativeFixture, connection, "one-row "+projection.table+" sentinel", projection.more, args, 1, 1, []string{projection.table}, func(row []any) bool {
					return len(row) == 1 && row[0] == (selected.want > 0)
				})
			})
		}
		for _, slots := range []int{0, 1, 4} {
			t.Run(projection.table+"/fixed-slots-"+strconv.Itoa(slots), func(t *testing.T) {
				args := append(dense.args()[:4], make([]any, 8)...)
				cleared := []byte(`{"externalId":"","padding":"` + strings.Repeat("x", 512) + `"}`)
				for i := range slots {
					args[4+2*i], args[5+2*i] = idAt(i), cleared
				}
				withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
					for sample := range 4 {
						savepoint, err := tx.Begin(f.ctx)
						if err != nil {
							t.Fatal(err)
						}
						if sample == 0 {
							var wire []byte
							if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+projection.update, args...).Scan(&wire); err != nil {
								t.Fatal(err)
							}
							requireManagedDeletionExternalIDUpdatePlan(t, wire, projection.table, slots)
						} else {
							start := time.Now()
							tag, err := savepoint.Exec(f.ctx, projection.update, args...)
							if err != nil || tag.RowsAffected() != int64(slots) {
								t.Fatal("fixed scalar update affected-row contract", tag.RowsAffected(), err)
							}
							t.Logf("warm %s UPDATE slots=%d sample=%d elapsed=%s; Go bindings=four strings, four string/[]byte pairs with nil padding", projection.table, slots, sample, time.Since(start))
						}
						var changed, exact int
						if err := savepoint.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4)
 FROM scim.`+projection.table+` WHERE resource=$5`, append(dense.args()[:4], cleared)...).Scan(&changed, &exact); err != nil || changed != slots || exact != slots {
							t.Fatal("fixed update widened to a sibling with the same resource IDs", changed, exact, err)
						}
						if projection.table == "users" {
							var removed int
							if err := savepoint.QueryRow(f.ctx, `SELECT count(*) FROM scim.users WHERE external_id=''`).Scan(&removed); err != nil || removed != slots {
								t.Fatal("User scalar external-ID removal widened its scope", removed, err)
							}
						}
						if err := savepoint.Rollback(f.ctx); err != nil {
							t.Fatal(err)
						}
					}
				})
			})
		}
	}
	measureManagedDeletionExternalIDPlanProgress(t, f, connection, dense, sparse, empty, at)
	if after := snapshotManagedDeletionExternalIDPlanRows(t, f, connection); after != before {
		t.Fatal("rollback-only measurements changed projection bytes, metadata or durable cursor history")
	}
	t.Log("incremental exact eight new SQL statements only; up to four chunks plus a sentinel per 16-row phase, not complete native Work/admission latency. Synthetic storage-only predecessors, fresh statistics, normal planner, warm serial samples; no cold-I/O, contention, production latency, authorization or complete consumer claim")
}

func seedManagedDeletionExternalIDPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse ConnectionDeletionBulkScope) {
	t.Helper()
	args := append(dense.args()[:4], sparse.args()[:4]...)
	var sibling string
	if err := connection.QueryRow(f.ctx, `SELECT connection_id FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id<>$4 ORDER BY connection_id LIMIT 1`, dense.args()[:4]...).Scan(&sibling); err != nil {
		t.Fatal("select a same-tenant, organization and provider sibling connection", err)
	}
	args = append(args, string(dense.Connection.TenantID), string(dense.Connection.OrganizationID), string(dense.Connection.ProviderID), sibling)
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE external_id_plan_fixture AS
 SELECT n,CASE WHEN n<=4000 THEN $1::text WHEN n<=4003 THEN $5::text ELSE $9::text END tenant_id,
 CASE WHEN n<=4000 THEN $2::text WHEN n<=4003 THEN $6::text ELSE $10::text END organization_id,
 CASE WHEN n<=4000 THEN $3::text WHEN n<=4003 THEN $7::text ELSE $11::text END provider_id,
 CASE WHEN n<=4000 THEN $4::text WHEN n<=4003 THEN $8::text ELSE $12::text END connection_id,
 translate(rtrim(encode(decode(md5('external-id-plan-resource-'||(CASE WHEN n<=4000 THEN n WHEN n<=4003 THEN n-4000 ELSE n-4003 END)),'hex'),'base64'),'='),'+/','-_') COLLATE "C" resource_id
 FROM generate_series(1,8003) n`, args...); err != nil {
		t.Fatal("seed representative projection scopes and shared-resource-ID siblings", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT DISTINCT tenant_id,resource_id,'active',1 FROM external_id_plan_fixture ON CONFLICT DO NOTHING;
 INSERT INTO scim.users(tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest,deleted_at)
 SELECT tenant_id,organization_id,provider_id,connection_id,resource_id,resource_id,'plan-'||resource_id,sha256(convert_to('plan-'||resource_id,'UTF8')),
 'external-'||resource_id,convert_to(json_build_object('externalId','external-'||resource_id,'padding',repeat('x',512))::text,'UTF8'),
 translate(rtrim(encode(decode(md5('external-id-plan-user-'||n),'hex'),'base64'),'='),'+/','-_'),sha256('plan user effect'),
 CASE WHEN n%5=0 THEN statement_timestamp() ELSE NULL END FROM external_id_plan_fixture;
 INSERT INTO scim.groups(tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,effect_digest,deleted_at)
 SELECT tenant_id,organization_id,provider_id,connection_id,resource_id,
 convert_to(json_build_object('externalId','external-'||resource_id,'padding',repeat('x',512))::text,'UTF8'),
 translate(rtrim(encode(decode(md5('external-id-plan-group-'||n),'hex'),'base64'),'='),'+/','-_'),sha256('plan group effect'),
 CASE WHEN n%5=0 THEN statement_timestamp() ELSE NULL END FROM external_id_plan_fixture`); err != nil {
		t.Fatal("seed representative projections and shared-resource-ID siblings", err)
	}
}

func seedManagedDeletionExternalIDPlanHistory(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, empty ConnectionDeletionBulkScope, at time.Time) {
	t.Helper()
	for _, table := range []string{"audit", "sso"} {
		if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_`+table+`_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT cascade_id,generation,translate(rtrim(encode(decode(md5($1||cascade_id),'hex'),'base64'),'='),'+/','-_'),$2,7,$3
 FROM scim.connection_delete_cascades`, "external-id-plan-"+table, bytes.Repeat([]byte{0xa5}, 512), at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT cascade_id,generation,1,'','',true,translate(rtrim(encode(decode(md5('external-id-plan-bulk-'||cascade_id),'hex'),'base64'),'='),'+/','-_') FROM scim.connection_delete_cascades`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 SELECT cascade_id,generation,translate(rtrim(encode(decode(md5('external-id-plan-org-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2,1 FROM scim.connection_delete_cascades`, bytes.Repeat([]byte{0x5a}, 512), at); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_hold_decisions(cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT cascade_id,generation,1,translate(rtrim(encode(decode(md5('external-id-plan-hold-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),'clear',$1,'storage-only',$2 FROM scim.connection_delete_cascades`, bytes.Repeat([]byte{0x5a}, 32), at); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_external_id_progress(cascade_id,generation,revision,command_id,hold_revision,next_phase,after_resource_id,processed,changed,processed_at)
 SELECT cascade_id,generation,r,translate(rtrim(encode(decode(md5('external-id-plan-progress-'||cascade_id||'-'||r),'hex'),'base64'),'='),'+/','-_'),1,1,'',16,16,$1
 FROM scim.connection_delete_cascades CROSS JOIN LATERAL generate_series(1,CASE WHEN cascade_id=$2 THEN 2000 ELSE 1 END) r WHERE cascade_id<>$3`, at, string(dense.CascadeID), string(empty.CascadeID)); err != nil {
		t.Fatal("seed immutable exact cursor history with storage-only predecessors", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.users; ANALYZE scim.groups; ANALYZE scim.connection_delete_external_id_progress; ANALYZE scim.connection_delete_cascades;
 ANALYZE scim.connection_delete_hold_decisions; ANALYZE scim.connection_delete_organization_acknowledgements; ANALYZE scim.connection_delete_audit_acknowledgements`); err != nil {
		t.Fatal(err)
	}
}

func logManagedDeletionExternalIDPlanContext(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn) {
	t.Helper()
	var engine, columns, indexes string
	var users, groups, cursors, cascades int
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE a.attrelid IN('scim.users'::regclass,'scim.groups'::regclass,'scim.connection_delete_external_id_progress'::regclass,'scim.connection_delete_cascades'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index WHERE indrelid IN('scim.users'::regclass,'scim.groups'::regclass,'scim.connection_delete_external_id_progress'::regclass,'scim.connection_delete_cascades'::regclass) AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.users),(SELECT count(*) FROM scim.groups),(SELECT count(*) FROM scim.connection_delete_external_id_progress),(SELECT count(*) FROM scim.connection_delete_cascades)`).Scan(&engine, &columns, &indexes, &users, &groups, &cursors, &cascades); err != nil {
		t.Fatal(err)
	}
	if users != 8003 || groups != 8003 || cursors != 4001 || cascades != 2003 {
		t.Fatal("representative external-ID populations changed", users, groups, cursors, cascades)
	}
	t.Logf("%s; each projection: dense=4000 sparse=3 same-provider sibling connection=4000 sharing every resource ID, 512-byte payload padding, every fifth row tombstoned; 2003 admissions, 4001 cursor rows, dense history=2000; real columns=%s; usable indexes=%s", engine, columns, indexes)
}

func snapshotManagedDeletionExternalIDPlanRows(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn) [3]string {
	t.Helper()
	var snapshot [3]string
	for i, table := range []string{"users", "groups", "connection_delete_external_id_progress"} {
		if err := connection.QueryRow(f.ctx, `SELECT md5(string_agg(row_digest,'' ORDER BY row_digest)) FROM (SELECT md5(to_jsonb(p)::text) row_digest FROM scim.`+table+` p) rows`).Scan(&snapshot[i]); err != nil {
			t.Fatal("snapshot exact projection and immutable progress rows", err)
		}
	}
	return snapshot
}

func requireManagedDeletionExternalIDUpdatePlan(t *testing.T, wire []byte, table string, slots int) {
	t.Helper()
	plan := parseBulkQueryPlan(t, wire)
	var examined float64
	var found bool
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if node.Relation == table && strings.Contains(node.NodeType, "Scan") {
			found = true
			examined += (node.Rows + node.Filtered) * node.Loops
			if node.Loops > 0 && (!strings.Contains(node.NodeType, "Index") || node.Index == "") {
				t.Fatal("fixed update lost indexed projection probes", plan.sanitized(t))
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if (slots > 0 && !found) || examined > float64(slots) {
		t.Fatal("fixed update examined more than supplied non-null IDs", examined, slots, plan.sanitized(t))
	}
	t.Logf("rollback-only %s fixed four-slot update examined=%g; plan=%s", table, examined, plan.sanitized(t))
}

func measureManagedDeletionExternalIDPlanProgress(t *testing.T, f *managedConnectionAdminFixture, connection *pgx.Conn, dense, sparse, empty ConnectionDeletionBulkScope, at time.Time) {
	t.Helper()
	prepareManagedPointQuery(t, f.nativeFixture, connection, "external-id-progress", connectionDeletionExternalIDProgressSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20})
	prepareManagedPointQuery(t, f.nativeFixture, connection, "external-id-insert", connectionDeletionExternalIDInsertSQL, []uint32{25, 1700, 20, 25, 20, 21, 25, 21, 21, 1184})
	for _, selected := range []struct {
		name              string
		scope             ConnectionDeletionBulkScope
		ceiling, revision int64
	}{
		{"dense-old", dense, 1, 1}, {"dense-middle", dense, 1000, 1000}, {"dense-latest", dense, 9999, 2000},
		{"sparse", sparse, 9999, 1}, {"absent", empty, 9999, 0}, {"before-first", dense, 0, 0},
	} {
		for _, mismatch := range []int{-1, 0, 4, 5, 6, 7} {
			t.Run("cursor/"+selected.name+"/binding-"+strconv.Itoa(mismatch), func(t *testing.T) {
				args := append(selected.scope.args(), selected.ceiling)
				want := selected.revision
				if mismatch >= 0 {
					args[mismatch], want = "AAAAAAAAAAAAAAAAAAAABQ", 0
					if mismatch == 5 || mismatch == 6 {
						args[mismatch] = "999"
					} else if mismatch == 7 {
						args[mismatch] = strings.Repeat("0", 64)
					}
				}
				rows := 0
				if want > 0 {
					rows = 1
				}
				measureManagedPointQuery(t, f.nativeFixture, connection, "bounded exact durable cursor", connectionDeletionExternalIDProgressSQL, args, rows, 1,
					[]string{"connection_delete_cascades", "connection_delete_external_id_progress"}, func(row []any) bool {
						return len(row) == 7 && row[0] == want && row[2] == int64(1) && row[3] == int16(1) && row[4] == "" && row[5] == int16(16) && row[6] == int16(16)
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
		inserted int64
	}{{"new", empty, 1}, {"immutable-conflict", sparse, 0}} {
		t.Run("cursor-insert/"+selected.name, func(t *testing.T) {
			args := []any{string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10), int64(1), string(command), int64(1), int16(2), "", int16(0), int16(0), at}
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var wire []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionExternalIDInsertSQL, args...).Scan(&wire); err != nil {
							t.Fatal(err)
						}
						requireManagedDeletionExternalIDInsertPlan(t, wire, selected.inserted)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionExternalIDInsertSQL, args...)
						if err != nil || tag.RowsAffected() != selected.inserted {
							t.Fatal("immutable cursor INSERT affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm cursor INSERT affected=%d sample=%d elapsed=%s; bindings=string,string,int64,string,int64,int16,string,int16,int16,time.Time", selected.inserted, sample, time.Since(start))
					}
					var retainedCommand string
					var phase, processed, changed int16
					var hold int64
					var after string
					var recordedAt time.Time
					if err := savepoint.QueryRow(f.ctx, `SELECT command_id,hold_revision,next_phase,after_resource_id,processed,changed,processed_at FROM scim.connection_delete_external_id_progress WHERE cascade_id=$1 AND generation=$2::numeric AND revision=$3`, args[:3]...).Scan(
						&retainedCommand, &hold, &phase, &after, &processed, &changed, &recordedAt); err != nil {
						t.Fatal("read retained immutable cursor INSERT result", err)
					}
					wantPhase, wantProcessed := int16(2), int16(0)
					if selected.inserted == 0 {
						wantPhase, wantProcessed = 1, 16
					}
					commandMatches := retainedCommand == string(command)
					if commandMatches != (selected.inserted == 1) || hold != 1 || phase != wantPhase || after != "" || processed != wantProcessed || changed != wantProcessed || !recordedAt.Equal(at) {
						t.Fatal("cursor INSERT replaced immutable historical values or changed the new receipt")
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
				}
			})
		})
	}
}

func requireManagedDeletionExternalIDInsertPlan(t *testing.T, wire []byte, inserted int64) {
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
		t.Fatal("decode external-ID cursor INSERT effects", err)
	}
	var foreignKeys int64
	for _, trigger := range plans[0].Triggers {
		if trigger.Constraint != "" && strings.HasPrefix(trigger.Name, "RI_ConstraintTrigger_") {
			foreignKeys += trigger.Calls
		}
	}
	plan := plans[0].Plan
	if plan.Inserted != inserted || plan.Conflicts != 1-inserted || foreignKeys != 3*inserted || !slices.Contains(plan.Arbiters, "connection_delete_external_id_progress_pkey") {
		t.Fatal("cursor INSERT lost immutable unique conflict or three foreign-key checks")
	}
	t.Logf("rollback-only cursor INSERT inserted=%d conflicts=%d foreign-key calls=%d; plan=%s", plan.Inserted, plan.Conflicts, foreignKeys, parseBulkQueryPlan(t, wire).sanitized(t))
}
