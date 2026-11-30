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

func TestManagedConnectionDeletionMappingsRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "mapping-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "mapping-plan-empty")
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 82})
	installSource(t, f.ctx, f.pool, ConnectionDeletionVerifierDispositionMigrationSource{Version: 83, ValidationVersion: 84})
	installSource(t, f.ctx, f.pool, ConnectionDeletionMappingDispositionMigrationSource{Version: 85})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated mapping measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	at := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(query string, want int64, args ...any) {
		t.Helper()
		if tag, err := connection.Exec(f.ctx, query, args...); err != nil || tag.RowsAffected() != want {
			t.Fatal("seed representative storage-only mapping population", tag.RowsAffected(), want, err)
		}
	}
	seed(`INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT d.tenant_id,d.organization_id,d.provider_id,d.connection_id,m.mappings,m.deprovision_policy
 FROM scim.connection_delete_cascades d CROSS JOIN scim.managed_connections m
 WHERE m.tenant_id=$1 AND m.connection_id=$2 ON CONFLICT DO NOTHING`, 2000,
		string(dense.Connection.TenantID), string(dense.Connection.ProviderConnectionID))
	seed(`INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT cascade_id,generation,1,'','',true,
 translate(rtrim(encode(decode(md5('mapping-plan-bulk-'||cascade_id),'hex'),'base64'),'='),'+/','-_')
 FROM scim.connection_delete_cascades`, 2003)
	for _, table := range []string{"audit", "sso"} {
		seed(`INSERT INTO scim.connection_delete_`+table+`_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT cascade_id,generation,
 translate(rtrim(encode(decode(md5($1||cascade_id),'hex'),'base64'),'='),'+/','-_'),$2,7,$3
 FROM scim.connection_delete_cascades`, 2003, "mapping-plan-"+table+"-", bytes.Repeat([]byte{0xa5}, 512), at)
	}
	seed(`INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 SELECT cascade_id,generation,
 translate(rtrim(encode(decode(md5('mapping-plan-organization-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2,1
 FROM scim.connection_delete_cascades`, 2003, bytes.Repeat([]byte{0x5a}, 512), at)
	seed(`INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT cascade_id,generation,1,
 translate(rtrim(encode(decode(md5('mapping-plan-hold-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),
 'clear',$1,'storage-only',$2 FROM scim.connection_delete_cascades`, 2003, bytes.Repeat([]byte{0x5a}, 32), at)
	seed(`INSERT INTO scim.connection_delete_mapping_dispositions
 (cascade_id,generation,hold_revision,command_id,disposed_at)
 SELECT cascade_id,generation,1,
 translate(rtrim(encode(decode(md5('mapping-plan-checkpoint-'||cascade_id),'hex'),'base64'),'='),'+/','-_'),$1
 FROM scim.connection_delete_cascades WHERE cascade_id<>$2`, 2002, at, string(empty.CascadeID))
	seed(`UPDATE scim.managed_connections m SET mappings=NULL
 FROM scim.connection_delete_cascades d JOIN scim.connection_delete_mapping_dispositions v USING(cascade_id,generation)
 WHERE (m.tenant_id,m.organization_id,m.provider_id,m.connection_id)=
 (d.tenant_id,d.organization_id,d.provider_id,d.connection_id)`, 2002)
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections;
 ANALYZE scim.connection_delete_cascades; ANALYZE scim.connection_delete_mapping_dispositions;
 ANALYZE scim.connection_delete_hold_decisions; ANALYZE scim.connection_delete_organization_acknowledgements;
 ANALYZE scim.connection_delete_audit_acknowledgements`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='scim' AND (c.relname IN('connections','managed_connections') OR c.relname LIKE 'connection_delete_%')
 AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid)::text FROM pg_index i
 JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='scim' AND (c.relname IN('connections','managed_connections') OR c.relname LIKE 'connection_delete_%')
 AND i.indisvalid AND i.indisready)`).Scan(&engine, &columns, &indexes); err != nil {
		t.Fatal("capture mapping query engine, column and usable-index context", err)
	}
	population := func() [6]int64 {
		t.Helper()
		var counts [6]int64
		if err := connection.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.connections),
 (SELECT count(*) FROM scim.connection_delete_cascades),(SELECT count(*) FROM scim.managed_connections),
 (SELECT count(*) FROM scim.connection_delete_mapping_dispositions),
 (SELECT count(*) FROM scim.connections WHERE credential_digest IS NOT NULL),
 (SELECT count(*) FROM scim.managed_connections WHERE mappings IS NULL)`).Scan(
			&counts[0], &counts[1], &counts[2], &counts[3], &counts[4], &counts[5]); err != nil {
			t.Fatal("read retained mapping and source cardinalities", err)
		}
		return counts
	}
	before := population()
	if before[1] != 2003 || before[2] < 2003 || before[3] != 2002 || before[5] != 2002 {
		t.Fatal("mapping plan fixture lost representative source populations", before)
	}
	t.Logf("%s; connections/admissions/managed/checkpoints/verifiers/NULL-mappings=%v; dense provider=2001 admissions, two sparse providers=1 each; synthetic storage-only predecessors, not native authorization; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; columns=%s; usable indexes=%s", engine, before, columns, indexes)
	scopeOIDs := []uint32{25, 25, 25, 25, 25, 1700, 1700, 25}
	prepareManagedPointQuery(t, f.nativeFixture, connection, "mapping-checkpoint", connectionDeletionMappingCheckpointSQL, scopeOIDs)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "mapping-remove", connectionDeletionMappingRemoveSQL, scopeOIDs)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "mapping-insert", connectionDeletionMappingInsertSQL, []uint32{25, 1700, 20, 25, 1184})
	checkpointCommands := make(map[string]string)
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		want  int
	}{{"dense", dense, 1}, {"sparse", sparse, 1}, {"no-checkpoint", empty, 0}} {
		var command string
		if selected.want == 1 {
			if err := connection.QueryRow(f.ctx, `SELECT command_id FROM scim.connection_delete_mapping_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`, string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10)).Scan(&command); err != nil {
				t.Fatal(err)
			}
			checkpointCommands[string(selected.scope.CascadeID)] = command
		}
		for _, position := range []int{-1, 0, 6, 7} {
			t.Run(selected.name+"/binding-"+strconv.Itoa(position), func(t *testing.T) {
				args, want := selected.scope.args(), selected.want
				if position >= 0 {
					args[position], want = "AAAAAAAAAAAAAAAAAAAABQ", 0
					if position == 6 {
						args[position] = "999"
					} else if position == 7 {
						args[position] = strings.Repeat("0", 64)
					}
				}
				measureManagedPointQuery(t, f.nativeFixture, connection, "mapping-checkpoint", connectionDeletionMappingCheckpointSQL, args, want, 1,
					[]string{"connection_delete_cascades", "connection_delete_mapping_dispositions", "managed_connections"},
					func(row []any) bool {
						return len(row) == 3 && row[0] == int64(1) && row[1] == command && row[2] == true
					})
			})
		}
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []struct {
		name           string
		scope          ConnectionDeletionBulkScope
		wrongTenant    bool
		insert, remove int64
	}{{"exact-live-mappings", empty, false, 1, 1}, {"immutable-conflict-already-absent", dense, false, 0, 0}, {"wrong-tenant-preserves-mappings", empty, true, 1, 0}} {
		t.Run(selected.name, func(t *testing.T) {
			insertArgs := []any{string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10), int64(1), string(command), at}
			expectedCommand := string(command)
			if selected.insert == 0 {
				expectedCommand = checkpointCommands[string(selected.scope.CascadeID)]
			}
			removeArgs := selected.scope.args()
			if selected.wrongTenant {
				removeArgs[0] = "AAAAAAAAAAAAAAAAAAAABQ"
			}
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var wire []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionMappingInsertSQL, insertArgs...).Scan(&wire); err != nil {
							t.Fatal("explain rollback-only mapping checkpoint INSERT", err)
						}
						requireManagedDeletionMappingInsertPlan(t, wire, selected.insert)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionMappingInsertSQL, insertArgs...)
						if err != nil || tag.RowsAffected() != selected.insert {
							t.Fatal("mapping INSERT changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm mapping INSERT sample=%d affected=%d elapsed=%s; Go bindings=string,string,int64,string,time.Time", sample, selected.insert, time.Since(start))
					}
					var revision int64
					var retainedCommand string
					var absent bool
					if err := savepoint.QueryRow(f.ctx, connectionDeletionMappingCheckpointSQL, selected.scope.args()...).Scan(&revision, &retainedCommand, &absent); err != nil || revision != 1 || retainedCommand != expectedCommand || absent != (selected.insert == 0) {
						t.Fatal("mapping checkpoint INSERT removed mappings or replaced the retained receipt", err)
					}
					if sample == 0 {
						var wire []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionMappingRemoveSQL, removeArgs...).Scan(&wire); err != nil {
							t.Fatal("explain rollback-only mapping removal after checkpoint", err)
						}
						requireManagedDeletionMappingRemovalPlan(t, wire, selected.remove)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionMappingRemoveSQL, removeArgs...)
						if err != nil || tag.RowsAffected() != selected.remove {
							t.Fatal("mapping removal changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm mapping removal sample=%d affected=%d elapsed=%s; Go bindings=eight strings", sample, selected.remove, time.Since(start))
					}
					if err := savepoint.QueryRow(f.ctx, connectionDeletionMappingCheckpointSQL, selected.scope.args()...).Scan(&revision, &retainedCommand, &absent); err != nil || revision != 1 || retainedCommand != expectedCommand || absent != (selected.remove == 1 || selected.insert == 0) {
						t.Fatal("mapping mutation changed exact checkpoint or mapping absence", revision, absent, err)
					}
					var disposedAt time.Time
					if err := savepoint.QueryRow(f.ctx, `SELECT disposed_at FROM scim.connection_delete_mapping_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`, insertArgs[:2]...).Scan(&disposedAt); err != nil || !disposedAt.Equal(at) {
						t.Fatal("mapping INSERT or conflict changed retained disposal time", err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard mapping mutation sample", err)
					}
				}
			})
		})
	}
	if after := population(); after != before {
		t.Fatal("rollback-only mapping samples changed source, verifier or retained mapping cardinalities", before, after)
	}
	t.Log("incremental exact new SQL only: checkpoint read, three-FK/unique INSERT, guarded exact mapping UPDATE; no predecessor query. Warm rollback-only samples exclude setup, acquisition, transaction boundaries, native authorization/audit and complete consumer latency; no production, cold-I/O or contention claim")
}

func requireManagedDeletionMappingInsertPlan(t *testing.T, wire []byte, inserted int64) {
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
		t.Fatal("decode mapping INSERT effects", err)
	}
	var foreignKeyCalls int64
	for _, trigger := range plans[0].Triggers {
		if trigger.Constraint != "" && strings.HasPrefix(trigger.Name, "RI_ConstraintTrigger_") {
			foreignKeyCalls += trigger.Calls
		}
	}
	plan := plans[0].Plan
	if plan.Inserted != inserted || plan.Conflicts != 1-inserted || foreignKeyCalls != 3*inserted || !slices.Contains(plan.Arbiters, "connection_delete_mapping_dispositions_pkey") {
		t.Fatal("mapping INSERT lost three-FK or immutable unique-conflict effects", string(wire))
	}
	t.Logf("actual rollback-only mapping INSERT plan=%s", wire)
}

func requireManagedDeletionMappingRemovalPlan(t *testing.T, wire []byte, removed int64) {
	t.Helper()
	plan := parseBulkQueryPlan(t, wire)
	work := make(map[string]float64)
	relations := []string{"managed_connections", "connection_delete_cascades", "connections"}
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if slices.Contains(relations, node.Relation) && strings.Contains(node.NodeType, "Scan") {
			work[node.Relation] += (node.Rows + node.Filtered) * node.Loops
			if node.Loops > 0 && (!strings.Contains(node.NodeType, "Index") || node.Index == "") {
				t.Fatal("mapping removal lost indexed exact-scope access", plan.sanitized(t))
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	for _, relation := range relations {
		if examined, found := work[relation]; !found || examined > 1 {
			t.Fatal("mapping removal exceeded one examined row per relation", relation, work, plan.sanitized(t))
		}
	}
	var effects []struct {
		Triggers []struct {
			Name  string `json:"Trigger Name"`
			Calls int64
		}
	}
	if err := json.Unmarshal(wire, &effects); err != nil || len(effects) != 1 {
		t.Fatal("decode mapping removal storage guard effects", err)
	}
	var calls int64
	for _, trigger := range effects[0].Triggers {
		if trigger.Name == "scim_managed_connection_mappings_disposition_guard" {
			calls += trigger.Calls
		}
	}
	if calls != removed {
		t.Fatal("mapping removal bypassed exact pending checkpoint storage guard", string(wire))
	}
	t.Logf("rollback-only mapping removal examined=%v guard-calls=%d; actual plan=%s", work, calls, plan.sanitized(t))
}
