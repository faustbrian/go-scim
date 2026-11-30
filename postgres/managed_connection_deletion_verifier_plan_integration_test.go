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

func TestManagedConnectionDeletionVerifierRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "verifier-plan-sparse")
	empty := admitManagedDeletionBulkScope(t, f, service, "verifier-plan-empty")
	noAudit := admitManagedDeletionBulkScope(t, f, service, "verifier-plan-no-audit")
	noSSO := admitManagedDeletionBulkScope(t, f, service, "verifier-plan-no-sso")
	noOrganization := admitManagedDeletionBulkScope(t, f, service, "verifier-plan-no-organization")
	wrongBulkRevision := admitManagedDeletionBulkScope(t, f, service, "verifier-plan-wrong-bulk-revision")
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 82})
	installSource(t, f.ctx, f.pool, ConnectionDeletionVerifierDispositionMigrationSource{Version: 83, ValidationVersion: 84})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated verifier measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	// Synthetic predecessor receipts and dispositions establish storage/access
	// paths only; native consumer tests establish authority and real disposal.
	wire := bytes.Repeat([]byte{0xa5}, 512)
	digest := bytes.Repeat([]byte{0x5a}, 32)
	at := time.Now().UTC().Truncate(time.Microsecond)
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 SELECT d.cascade_id,d.generation,1,CASE WHEN d.cascade_id=$1 THEN $2 ELSE '' END,'',d.cascade_id<>$1,
 translate(rtrim(encode(decode(md5('verifier-plan-bulk-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_')
 FROM scim.connection_delete_cascades d`, string(wrongBulkRevision.CascadeID), string(managedDeletionBulkCommand(9002))); err != nil || tag.RowsAffected() != 2007 {
		t.Fatal("seed exact exhausted and unexhausted Bulk predecessors", tag.RowsAffected(), err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_bulk_progress
 (cascade_id,generation,revision,after_parent_id,blocked_parent_id,exhausted,command_id)
 VALUES($1,1,2,'','',true,$2)`, string(wrongBulkRevision.CascadeID), string(managedDeletionBulkCommand(9001))); err != nil {
		t.Fatal("seed exhausted sibling revision, not the organization receipt's revision", err)
	}
	for _, receipt := range []struct {
		table, prefix string
		missing       ConnectionDeletionBulkScope
	}{
		{"scim.connection_delete_audit_acknowledgements", "audit", noAudit},
		{"scim.connection_delete_sso_acknowledgements", "sso", noSSO},
	} {
		query := `INSERT INTO ` + receipt.table + `
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at)
 SELECT d.cascade_id,d.generation,
 translate(rtrim(encode(decode(md5($1||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),$2,7,$3
 FROM scim.connection_delete_cascades d WHERE d.cascade_id<>$4`
		if tag, err := connection.Exec(f.ctx, query, "verifier-plan-"+receipt.prefix+"-", wire, at, string(receipt.missing.CascadeID)); err != nil || tag.RowsAffected() != 2006 {
			t.Fatal("seed synthetic "+receipt.prefix+" predecessors", tag.RowsAffected(), err)
		}
	}
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_organization_acknowledgements
 (cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 SELECT s.cascade_id,s.generation,
 translate(rtrim(encode(decode(md5('verifier-plan-organization-'||s.cascade_id),'hex'),'base64'),'='),'+/','-_'),$1,7,$2,1
 FROM scim.connection_delete_sso_acknowledgements s WHERE s.cascade_id<>$3`, wire, at, string(noOrganization.CascadeID)); err != nil || tag.RowsAffected() != 2005 {
		t.Fatal("seed synthetic organization predecessors", tag.RowsAffected(), err)
	}
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT d.cascade_id,d.generation,1,
 translate(rtrim(encode(decode(md5('verifier-plan-hold-'||d.cascade_id),'hex'),'base64'),'='),'+/','-_'),
 'clear',$1,'storage-only',$2 FROM scim.connection_delete_cascades d`, digest, at); err != nil || tag.RowsAffected() != 2007 {
		t.Fatal("seed synthetic clear hold predecessors", tag.RowsAffected(), err)
	}
	if tag, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_verifier_dispositions
 (cascade_id,generation,hold_revision,command_id,disposed_at)
 SELECT o.cascade_id,o.generation,1,
 translate(rtrim(encode(decode(md5('verifier-plan-disposition-'||o.cascade_id),'hex'),'base64'),'='),'+/','-_'),$1
 FROM scim.connection_delete_organization_acknowledgements o
 JOIN scim.connection_delete_audit_acknowledgements a USING(cascade_id,generation)
 WHERE o.cascade_id NOT IN($2,$3)`, at, string(empty.CascadeID), string(wrongBulkRevision.CascadeID)); err != nil || tag.RowsAffected() != 2002 {
		t.Fatal("seed synthetic retained verifier dispositions", tag.RowsAffected(), err)
	}
	if tag, err := connection.Exec(f.ctx, `UPDATE scim.connections c SET credential_digest=NULL
 FROM scim.connection_delete_cascades d JOIN scim.connection_delete_verifier_dispositions v USING(cascade_id,generation)
 WHERE (c.tenant_id,c.organization_id,c.provider_id,c.connection_id)=(d.tenant_id,d.organization_id,d.provider_id,d.connection_id)`); err != nil || tag.RowsAffected() != 2002 {
		t.Fatal("seed storage-only disposed binding shape", tag.RowsAffected(), err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.connection_delete_cascades;
 ANALYZE scim.connection_delete_bulk_progress; ANALYZE scim.connection_delete_audit_acknowledgements;
 ANALYZE scim.connection_delete_sso_acknowledgements; ANALYZE scim.connection_delete_organization_acknowledgements;
 ANALYZE scim.connection_delete_hold_decisions; ANALYZE scim.connection_delete_verifier_dispositions`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var admissions, dispositions, verifiers int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='scim' AND (c.relname='connections' OR c.relname LIKE 'connection_delete_%') AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid)::text FROM pg_index i
 JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='scim' AND (c.relname='connections' OR c.relname LIKE 'connection_delete_%') AND i.indisvalid AND i.indisready),
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM scim.connection_delete_verifier_dispositions),
 (SELECT count(*) FROM scim.connections WHERE credential_digest IS NOT NULL)`).Scan(&engine, &columns, &indexes, &admissions, &dispositions, &verifiers); err != nil {
		t.Fatal("capture actual verifier query context", err)
	}
	if admissions != 2007 || dispositions != 2002 {
		t.Fatal("verifier plan fixture lost representative retained rows", admissions, dispositions)
	}
	t.Logf("%s; admissions=%d dispositions=%d; dense provider=2001 admissions, six sparse providers=1 each; synthetic 512-byte predecessor proofs and storage-only dispositions, not authorization evidence; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; actual columns=%s; usable indexes=%s", engine, admissions, dispositions, columns, indexes)
	scopeOIDs := []uint32{25, 25, 25, 25, 25, 1700, 1700, 25}
	prepareManagedPointQuery(t, f.nativeFixture, connection, "verifier-prerequisites", connectionDeletionVerifierPrerequisitesSQL, scopeOIDs)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "verifier-checkpoint", connectionDeletionVerifierCheckpointSQL, scopeOIDs)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "verifier-remove", connectionDeletionVerifierRemoveSQL, scopeOIDs)
	prepareManagedPointQuery(t, f.nativeFixture, connection, "verifier-insert", connectionDeletionVerifierInsertSQL, []uint32{25, 1700, 20, 25, 1184})
	for _, selected := range []struct {
		name          string
		scope         ConnectionDeletionBulkScope
		prerequisites bool
		checkpoint    bool
	}{
		{"dense", dense, true, true}, {"sparse", sparse, true, true}, {"no-disposition", empty, true, false},
		{"missing-audit", noAudit, false, false}, {"missing-sso", noSSO, false, false},
		{"missing-organization", noOrganization, false, false}, {"wrong-exhausted-bulk-revision", wrongBulkRevision, false, false},
	} {
		var expectedCommand string
		if selected.checkpoint {
			if err := connection.QueryRow(f.ctx, `SELECT command_id FROM scim.connection_delete_verifier_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`, string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10)).Scan(&expectedCommand); err != nil {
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
				wantPrerequisites := mode == "exact" && selected.prerequisites
				measureManagedPointQuery(t, f.nativeFixture, connection, "verifier-prerequisites", connectionDeletionVerifierPrerequisitesSQL, args, 1, 1,
					[]string{"connection_delete_cascades", "connection_delete_sso_acknowledgements", "connection_delete_organization_acknowledgements", "connection_delete_audit_acknowledgements", "connection_delete_bulk_progress"},
					func(row []any) bool { return len(row) == 1 && row[0] == wantPrerequisites })
				wantCheckpoint := 0
				if mode == "exact" && selected.checkpoint {
					wantCheckpoint = 1
				}
				measureManagedPointQuery(t, f.nativeFixture, connection, "verifier-checkpoint", connectionDeletionVerifierCheckpointSQL, args, wantCheckpoint, 1,
					[]string{"connection_delete_cascades", "connection_delete_verifier_dispositions", "connections"},
					func(row []any) bool {
						return len(row) == 3 && row[0] == int64(1) && row[1] == expectedCommand && row[2] == true
					})
			})
		}
	}
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		wrong bool
		want  int64
	}{{"remove-exact-live-verifier", empty, false, 1}, {"remove-already-absent", dense, false, 0}, {"remove-wrong-tenant", empty, true, 0}} {
		t.Run(selected.name, func(t *testing.T) {
			args := selected.scope.args()
			if selected.wrong {
				args[0] = "AAAAAAAAAAAAAAAAAAAABQ"
			}
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var explained []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionVerifierRemoveSQL, args...).Scan(&explained); err != nil {
							t.Fatal("explain rollback-only verifier removal", err)
						}
						requireManagedDeletionVerifierRemovalPlan(t, explained)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionVerifierRemoveSQL, args...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != selected.want {
							t.Fatal("verifier removal changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm rollback-only verifier removal sample=%d affected=%d elapsed=%s", sample, selected.want, elapsed)
					}
					var absent bool
					if err := savepoint.QueryRow(f.ctx, `SELECT credential_digest IS NULL FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, selected.scope.args()[:4]...).Scan(&absent); err != nil || absent != (selected.want == 1 || selected.scope.CascadeID == dense.CascadeID) {
						t.Fatal("verifier removal changed exact binding outcome", absent, err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard verifier removal sample", err)
					}
				}
			})
		})
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
		want  int64
	}{{"insert-exact-disposition", empty, 1}, {"retained-disposition-conflict", dense, 0}} {
		t.Run(selected.name, func(t *testing.T) {
			args := []any{string(selected.scope.CascadeID), strconv.FormatUint(selected.scope.Generation, 10), int64(1), string(command), at}
			expectedCommand := string(command)
			if selected.want == 0 {
				if err := connection.QueryRow(f.ctx, `SELECT command_id FROM scim.connection_delete_verifier_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`, args[:2]...).Scan(&expectedCommand); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("actual INSERT bindings=string,string,int64,string,time.Time; cascade=%s generation=%d hold-revision=1 command=%s disposed=%s", selected.scope.CascadeID, selected.scope.Generation, command, at.Format(time.RFC3339Nano))
			withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
				if _, err := tx.Exec(f.ctx, connectionDeletionVerifierRemoveSQL, selected.scope.args()...); err != nil {
					t.Fatal("prepare rollback-only absent-verifier binding", err)
				}
				for sample := range 4 {
					savepoint, err := tx.Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					if sample == 0 {
						var explained []byte
						if err := savepoint.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+connectionDeletionVerifierInsertSQL, args...).Scan(&explained); err != nil {
							t.Fatal("explain rollback-only verifier disposition INSERT", err)
						}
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
						if err := json.Unmarshal(explained, &plans); err != nil || len(plans) != 1 {
							t.Fatal("decode verifier disposition INSERT effects", err)
						}
						var foreignKeyCalls int64
						for _, trigger := range plans[0].Triggers {
							// PostgreSQL may append a number to a generated constraint name.
							if trigger.Constraint != "" && strings.HasPrefix(trigger.Name, "RI_ConstraintTrigger_") {
								foreignKeyCalls += trigger.Calls
							}
						}
						plan := plans[0].Plan
						if plan.Inserted != selected.want || plan.Conflicts != 1-selected.want || foreignKeyCalls != 3*selected.want || !slices.Contains(plan.Arbiters, "connection_delete_verifier_dispositions_pkey") {
							t.Fatal("verifier INSERT lost three-FK or unique conflict effects", string(explained))
						}
						t.Logf("actual rollback-only verifier INSERT plan=%s", explained)
					} else {
						start := time.Now()
						tag, err := savepoint.Exec(f.ctx, connectionDeletionVerifierInsertSQL, args...)
						elapsed := time.Since(start)
						if err != nil || tag.RowsAffected() != selected.want {
							t.Fatal("verifier INSERT changed affected-row contract", tag.RowsAffected(), err)
						}
						t.Logf("warm rollback-only verifier INSERT sample=%d affected=%d elapsed=%s", sample, selected.want, elapsed)
					}
					var revision int64
					var retainedCommand string
					var absent bool
					if err := savepoint.QueryRow(f.ctx, connectionDeletionVerifierCheckpointSQL, selected.scope.args()...).Scan(&revision, &retainedCommand, &absent); err != nil || revision != 1 || retainedCommand != expectedCommand || !absent {
						t.Fatal("verifier INSERT or conflict changed exact checkpoint", err)
					}
					var disposedAt time.Time
					if err := savepoint.QueryRow(f.ctx, `SELECT disposed_at FROM scim.connection_delete_verifier_dispositions WHERE cascade_id=$1 AND generation=$2::numeric`, args[:2]...).Scan(&disposedAt); err != nil || !disposedAt.Equal(at) {
						t.Fatal("verifier INSERT or conflict changed retained disposal time", err)
					}
					if err := savepoint.Rollback(f.ctx); err != nil {
						t.Fatal("discard verifier disposition sample", err)
					}
				}
			})
		})
	}
	var retainedDispositions, retainedVerifiers int64
	if err := connection.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scim.connection_delete_verifier_dispositions),
 (SELECT count(*) FROM scim.connections WHERE credential_digest IS NOT NULL)`).Scan(&retainedDispositions, &retainedVerifiers); err != nil || retainedDispositions != dispositions || retainedVerifiers != verifiers {
		t.Fatal("rollback-only samples changed retained disposition or verifier population", retainedDispositions, retainedVerifiers, err)
	}
	t.Log("incremental new SQL only: exact prerequisite EXISTS, exact binding verifier UPDATE, three-FK/unique immutable INSERT and exact checkpoint read. No predecessor query exists. Warm serial samples exclude fixture setup, acquisition, transaction begin/rollback, native authorization/audit and complete consumer latency; synthetic storage/access-path evidence only, no real disposal, production, cold-I/O or contention claim")
}

func requireManagedDeletionVerifierRemovalPlan(t *testing.T, wire []byte) {
	t.Helper()
	plan := parseBulkQueryPlan(t, wire)
	work := make(map[string]float64)
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if node.Relation == "connections" || node.Relation == "connection_delete_cascades" {
			// ModifyTable names its target relation but performs no scan itself.
			if strings.Contains(node.NodeType, "Scan") {
				work[node.Relation] += (node.Rows + node.Filtered) * node.Loops
				if node.Loops > 0 && (!strings.Contains(node.NodeType, "Index") || node.Index == "") {
					t.Fatal("verifier removal lost indexed exact-binding access", plan.sanitized(t))
				}
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	for _, relation := range []string{"connections", "connection_delete_cascades"} {
		if examined, found := work[relation]; !found || examined > 1 {
			t.Fatal("verifier removal exceeded one examined row per relation", relation, work, plan.sanitized(t))
		}
	}
	t.Logf("rollback-only verifier removal examined=%v; actual plan=%s", work, plan.sanitized(t))
}
