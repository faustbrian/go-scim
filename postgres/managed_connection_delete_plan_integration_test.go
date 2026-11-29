//go:build integration

package scimpostgres

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestManagedConnectionDeleteRepresentativePlans(t *testing.T) {
	const tenant, foreign = "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAADA"
	const dense, sparse = "AAAAAAAAAAAAAAAAAAAACQ", "AAAAAAAAAAAAAAAAAAAACg"
	f := newNativeFixture(t, identity.TenantID(tenant), identity.TenantID(foreign))
	installManagedConnectionFixtureMigration(t, f)
	installManagedDeletionAdmissionFixture(t, f)
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated deletion measurements", err)
	}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE deletion_plan_fixture AS
 SELECT n,CASE WHEN n<=8003 THEN $1 ELSE $2 END::text tenant_id,
 CASE WHEN n<=8000 THEN $3 WHEN n<=8003 THEN $4 ELSE translate(rtrim(encode(decode(md5('deletion-org-'||(n%40)),'hex'),'base64'),'='),'+/','-_') END::text organization_id,
 translate(rtrim(encode(decode(md5('deletion-connection-'||n),'hex'),'base64'),'='),'+/','-_') connection_id,
 translate(rtrim(encode(decode(md5('deletion-command-'||n),'hex'),'base64'),'='),'+/','-_') command_id,
 translate(rtrim(encode(decode(md5('deletion-cascade-'||n),'hex'),'base64'),'='),'+/','-_') cascade_id
 FROM generate_series(1,10003) n`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal("seed representative deletion scopes", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 SELECT DISTINCT tenant_id,organization_id,'deletion-'||md5(organization_id),'Deletion plan','active',1,1,1,1 FROM deletion_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,'deletion-plan-provider',connection_id,connection_id,sha256('deletion credential'),sha256('deletion profile'),
 CASE WHEN n BETWEEN 2 AND 6001 OR n IN(8002,8003) THEN 2 ELSE 1 END,
 CASE WHEN n BETWEEN 2 AND 6001 OR n IN(8002,8003) THEN 'deletion-pending' ELSE 'active' END,
 $1,1,1,command_id,sha256('deletion effect') FROM deletion_plan_fixture`, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.managed_connections(tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,'deletion-plan-provider',connection_id,$1,'remove-membership' FROM deletion_plan_fixture`, []byte(`[{"source":"userName","target":"scim_user_name","writable":true}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connection_delete_cascades
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,aggregate_version,
 manifest_version,required_consumers,trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,state)
 SELECT tenant_id,organization_id,'deletion-plan-provider',connection_id,cascade_id,1,command_id,2,
 'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',
 md5('deletion-event-a-'||n)||md5('deletion-event-b-'||n),1,$1,$2,true,'pending'
 FROM deletion_plan_fixture WHERE n BETWEEN 2 AND 6001 OR n IN(8002,8003)`, at, at.Add(24*time.Hour)); err != nil {
		t.Fatal("seed retained unrelated admissions", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections; ANALYZE scim.connection_delete_cascades`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 10003 managed bindings plus configured v1; dense organization=8000, sparse=3, unrelated tenant=2000; 6002 retained admissions; freshly analyzed; warm serial normal-planner samples; exact point operation with existing indexes; no production-scale or contention qualification", engine)
	rows, err := connection.Query(f.ctx, `SELECT c.relname,a.attname,format_type(a.atttypid,a.atttypmod)
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.managed_connections'::regclass,'scim.connection_delete_cascades'::regclass)
 AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table, column, kind string
		if err := rows.Scan(&table, &column, &kind); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		t.Logf("actual column %s.%s %s", table, column, kind)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	rows, err = connection.Query(f.ctx, `SELECT pg_get_indexdef(indexrelid),indisvalid,indisready
 FROM pg_index WHERE indrelid IN('scim.connections'::regclass,'scim.managed_connections'::regclass,'scim.connection_delete_cascades'::regclass)
 ORDER BY indexrelid::regclass::text`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var definition string
		var valid, ready bool
		if err := rows.Scan(&definition, &valid, &ready); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		if !valid || !ready {
			rows.Close()
			t.Fatal("representative fixture has an unusable index", definition)
		}
		t.Logf("actual usable index %s", definition)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}

	prepareManagedPointQuery(t, f, connection, "delete-preparation", managedDeletePredecessorSQL, []uint32{25, 25, 25, 1700})
	prepareManagedPointQuery(t, f, connection, "delete-fence", managedDeleteReadEvidenceForUpdateSQL, []uint32{25, 25, 25, 25})
	prepareManagedPointQuery(t, f, connection, "delete-recovery", managedDeleteReadEvidenceSQL, []uint32{25, 25, 25, 25})
	previousEffect := sha256.Sum256([]byte("deletion effect"))
	for _, selected := range []struct {
		name, org string
		n         int
	}{{"dense", dense, 1}, {"sparse", sparse, 8001}} {
		var id, previousCommand string
		if err := connection.QueryRow(f.ctx, `SELECT connection_id,command_id FROM deletion_plan_fixture WHERE n=$1`, selected.n).Scan(&id, &previousCommand); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"hit", "missing", "foreign-tenant", "foreign-organization", "foreign-provider", "stale-version"} {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				preparation := []any{tenant, selected.org, id, "1"}
				keys := []any{tenant, selected.org, "deletion-plan-provider", id}
				wantPreparation, wantEvidence := 1, 1
				switch mode {
				case "missing":
					preparation[2], keys[3] = "AAAAAAAAAAAAAAAAAAAABQ", "AAAAAAAAAAAAAAAAAAAABQ"
					wantPreparation, wantEvidence = 0, 0
				case "foreign-tenant":
					preparation[0], keys[0] = foreign, foreign
					wantPreparation, wantEvidence = 0, 0
				case "foreign-organization":
					preparation[1], keys[1] = "AAAAAAAAAAAAAAAAAAAACw", "AAAAAAAAAAAAAAAAAAAACw"
					wantPreparation, wantEvidence = 0, 0
				case "foreign-provider":
					keys[2], wantEvidence = "different-provider", 0
				case "stale-version":
					preparation[3], wantPreparation = "2", 0
				}
				measureManagedPointQuery(t, f, connection, "delete-preparation", managedDeletePredecessorSQL, preparation, wantPreparation, 1, []string{"managed_connections", "connections"}, func(row []any) bool {
					return len(row) == 4 && row[0] == "deletion-plan-provider" && row[1] == "active" && row[2] == previousCommand && bytes.Equal(row[3].([]byte), previousEffect[:])
				})
				for _, query := range []struct{ name, sql string }{{"delete-fence", managedDeleteReadEvidenceForUpdateSQL}, {"delete-recovery", managedDeleteReadEvidenceSQL}} {
					measureManagedPointQuery(t, f, connection, query.name, query.sql, keys, wantEvidence, 1, []string{"connections", "managed_connections", "connection_delete_cascades"}, func(row []any) bool {
						return len(row) == 10 && row[0] == "1" && row[1] == "active" && row[2] == previousCommand && bytes.Equal(row[3].([]byte), previousEffect[:]) && row[4] == "" && row[5] == "" && row[6] == "" && row[7] == "" && row[8] == "" && row[9] == ""
					})
				}
				measureManagedDeletionWrites(t, f, connection, keys, previousCommand, mode)
			})
		}
	}
	t.Log("incremental ConnectionDelete adapter path: one predecessor preparation SELECT; one native reservation/Work; exact evidence fence before admission and again at finalization, one CAS UPDATE, one admission INSERT, and one detached original-result SELECT; recovery reuses detached evidence SQL; three per-statement client samples exclude pool acquisition, authority/session/kernel/audit/outbox work and are not total native call latency; no predecessor query exists for this new deletion operation")
}

func measureManagedDeletionWrites(t *testing.T, f *nativeFixture, connection *pgx.Conn, keys []any, previousCommand, mode string) {
	t.Helper()
	previousEffect := sha256.Sum256([]byte("deletion effect"))
	effect := sha256.Sum256([]byte("deletion successor"))
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	event := fmt.Sprintf("%x", sha256.Sum256([]byte(string(command))))
	at := time.Now().UTC().Truncate(time.Microsecond)
	updateArgs := append(slices.Clone(keys), "2", string(command), effect[:], "1", "active", previousCommand, previousEffect[:])
	if mode == "stale-version" {
		updateArgs[7] = "2"
	}
	insertArgs := append(slices.Clone(keys), string(cascade), string(command), "2", event, at, at.Add(24*time.Hour))
	writes := []struct {
		name, sql string
		oids      []uint32
		args      []any
	}{
		{"delete-CAS", managedDeleteFenceUpdateSQL, []uint32{25, 25, 25, 25, 25, 25, 17, 25, 25, 25, 17}, updateArgs},
		{"delete-admission", managedDeleteInsertAdmissionSQL, []uint32{25, 25, 25, 25, 25, 25, 25, 25, 1184, 1184}, insertArgs},
	}
	withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
		for _, write := range writes {
			// Failed CAS paths do not reach admission in ApplyFeature.
			if write.name == "delete-admission" && mode != "hit" {
				continue
			}
			for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
				description, err := connection.PgConn().Prepare(f.ctx, "", prefix+write.sql, write.oids)
				if err != nil || !slices.Equal(description.ParamOIDs, write.oids) {
					t.Fatal("prepare actual deletion Work binding OIDs", write.name, err)
				}
			}
			values, formats := make([][]byte, len(write.args)), make([]int16, len(write.args))
			types := make([]string, len(write.args))
			for i, value := range write.args {
				formats[i], types[i] = pgtype.BinaryFormatCode, fmt.Sprintf("%T", value)
				values[i], err = connection.TypeMap().Encode(write.oids[i], formats[i], value, nil)
				if err != nil {
					t.Fatal("encode actual deletion Work primitive", write.name, i, err)
				}
			}
			for sample := range 4 {
				savepoint, err := tx.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if write.name == "delete-admission" {
					if changed, err := connection.Exec(f.ctx, managedDeleteFenceUpdateSQL, append([]any{pgx.QueryExecModeExec}, updateArgs...)...); err != nil || changed.RowsAffected() != 1 {
						t.Fatal("retain actual CAS predecessor before admission sample", err)
					}
				}
				query := write.sql
				if sample == 0 {
					query = "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + query
				}
				start := time.Now()
				result := connection.PgConn().ExecParams(f.ctx, query, values, write.oids, formats, nil).Read()
				elapsed := time.Since(start)
				if result.Err != nil {
					t.Fatal("execute actual deletion Work SQL", write.name, result.Err)
				}
				if sample == 0 {
					if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
						t.Fatal("missing deletion mutation plan", write.name)
					}
					plan := parseBulkQueryPlan(t, result.Rows[0][0])
					if write.name == "delete-CAS" {
						requireManagedDeletionCASPlan(t, plan)
					}
					t.Logf("%s mode=%s native Work OIDs=%v sanitized plan=%s", write.name, mode, write.oids, plan.sanitized(t))
				} else {
					want := int64(0)
					if mode == "hit" {
						want = 1
					}
					if result.CommandTag.RowsAffected() != want {
						t.Fatal("deletion mutation changed unexpected row count", write.name, result.CommandTag)
					}
					t.Logf("%s mode=%s sample=%d affected=%d client elapsed=%s", write.name, mode, sample, want, elapsed)
				}
				if write.name == "delete-admission" && sample == 0 {
					for _, read := range []struct{ name, sql string }{{"delete-admitted-fence", managedDeleteReadEvidenceForUpdateSQL}, {"delete-admitted-replay", managedDeleteReadEvidenceSQL}} {
						measureManagedPointQuery(t, f, connection, read.name, read.sql, keys, 1, 1, []string{"connections", "managed_connections", "connection_delete_cascades"}, func(row []any) bool {
							return len(row) == 10 && row[0] == "2" && row[1] == "deletion-pending" && row[2] == string(command) && bytes.Equal(row[3].([]byte), effect[:]) && row[4] == string(cascade) && row[5] == "1" && row[6] == "2" && row[7] == string(command) && row[8] == event && row[9] == "pending"
						})
					}
				}
				if err := savepoint.Rollback(f.ctx); err != nil {
					t.Fatal("rollback deletion measurement sample", err)
				}
			}
			t.Logf("actual %s SQL=%s; native Work binding types=%s; rollback-only isolated samples", write.name, write.sql, strings.Join(types, ","))
		}
	})
}

func requireManagedDeletionCASPlan(t *testing.T, plan bulkQueryPlan) {
	t.Helper()
	var examined float64
	var indexed bool
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if node.Relation == "connections" && node.NodeType != "ModifyTable" {
			if !strings.Contains(node.NodeType, "Index") || node.Index == "" {
				t.Fatal("deletion CAS lost indexed exact predecessor", plan.sanitized(t))
			}
			indexed = true
			examined += (node.Rows + node.Filtered) * node.Loops
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if !indexed || examined > 1 {
		t.Fatal("deletion CAS exceeded one exact predecessor", plan.sanitized(t))
	}
}
