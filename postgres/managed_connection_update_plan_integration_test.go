//go:build integration

package scimpostgres

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestManagedConnectionUpdateRepresentativePlans(t *testing.T) {
	const tenant, foreign = "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAADA"
	const dense, sparse = "AAAAAAAAAAAAAAAAAAAACQ", "AAAAAAAAAAAAAAAAAAAACg"
	f := newNativeFixture(t, identity.TenantID(tenant), identity.TenantID(foreign))
	installManagedConnectionFixtureMigration(t, f)
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE update_plan_fixture AS
 SELECT n,CASE WHEN n<=8003 THEN $1 ELSE $2 END::text tenant_id,
 CASE WHEN n<=8000 THEN $3 WHEN n<=8003 THEN $4 ELSE translate(rtrim(encode(decode(md5('update-org-'||(n%40)),'hex'),'base64'),'='),'+/','-_') END::text organization_id,
 translate(rtrim(encode(decode(md5('update-connection-'||n),'hex'),'base64'),'='),'+/','-_') connection_id,
 translate(rtrim(encode(decode(md5('update-command-'||n),'hex'),'base64'),'='),'+/','-_') command_id
 FROM generate_series(1,10003) n`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 SELECT DISTINCT tenant_id,organization_id,'update-'||md5(organization_id),'Update plan','active',1,1,1,1 FROM update_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour)
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,'update-plan-provider',connection_id,connection_id,sha256('update credential'),sha256('update profile'),1,'active',$1,1,1,command_id,sha256('update effect') FROM update_plan_fixture`, expiry); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.managed_connections(tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,'update-plan-provider',connection_id,$1,'remove-membership' FROM update_plan_fixture`, []byte(`[{"source":"userName","target":"scim_user_name","writable":true}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 10003 managed rows plus configured v1; dense organization=8000, sparse=3, unrelated tenant=2000; warm serial normal-planner samples and fresh statistics; exact point operation, no new index; no production or contention qualification", engine)
	rows, err := connection.Query(f.ctx, `SELECT c.relname,a.attname,format_type(a.atttypid,a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE a.attrelid IN('scim.connections'::regclass,'scim.managed_connections'::regclass) AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table, column, kind string
		if err := rows.Scan(&table, &column, &kind); err != nil {
			t.Fatal(err)
		}
		t.Logf("actual column %s.%s %s", table, column, kind)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	rows, err = connection.Query(f.ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='scim' AND tablename IN('connections','managed_connections') ORDER BY indexname`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var definition string
		if err := rows.Scan(&definition); err != nil {
			t.Fatal(err)
		}
		t.Log("actual index", definition)
	}
	rows.Close()
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}

	prepareManagedPointQuery(t, f, connection, "update-recovery", managedUpdateRecoverySQL, []uint32{25, 25, 25, 25})
	for _, selected := range []struct {
		name, org string
		n         int
	}{{"dense", dense, 1}, {"sparse", sparse, 8001}} {
		var id string
		if err := connection.QueryRow(f.ctx, `SELECT connection_id FROM update_plan_fixture WHERE n=$1`, selected.n).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"hit", "missing", "foreign-tenant", "foreign-organization", "foreign-provider", "stale-version", "changed-mapping"} {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				keys := []any{tenant, selected.org, "update-plan-provider", id}
				want := 1
				switch mode {
				case "missing":
					keys[3], want = "AAAAAAAAAAAAAAAAAAAABQ", 0
				case "foreign-tenant":
					keys[0], want = foreign, 0
				case "foreign-organization":
					keys[1], want = "AAAAAAAAAAAAAAAAAAAACw", 0
				case "foreign-provider":
					keys[2], want = "other-provider", 0
				}
				measureManagedPointQuery(t, f, connection, "update-recovery", managedUpdateRecoverySQL, keys, want, 1, []string{"managed_connections", "connections"}, func(row []any) bool {
					return len(row) == 10 && row[0] == "1" && row[3] == id && row[7] == "active" && row[9] == managedRemoveMembership
				})
				measureManagedUpdateStatements(t, f, connection, keys, id, mode)
			})
		}
	}
	t.Log("incremental operation: existing keyed admission and owner authority; connection fence shared with provisioning; two single-row UPDATEs plus protected audit/outbox in one Work; no directory scans or new index; samples exclude shared owner overhead and production contention")
}

func measureManagedUpdateStatements(t *testing.T, f *nativeFixture, connection *pgx.Conn, keys []any, token, mode string) {
	t.Helper()
	digest, profile := sha256.Sum256([]byte("update credential")), sha256.Sum256([]byte("update profile"))
	successor := sha256.Sum256([]byte("update successor profile"))
	effect := sha256.Sum256([]byte("update successor effect"))
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	before := []byte(`[{"source":"userName","target":"scim_user_name","writable":true}]`)
	after := []byte(`[{"source":"displayName","target":"scim_display_name","writable":true},{"source":"userName","target":"scim_user_name","writable":true}]`)
	bindingArgs := append(slices.Clone(keys), successor[:], "2", string(command), effect[:], "1", token, digest[:], profile[:])
	mappingArgs := append(slices.Clone(keys), after, before)
	if mode == "stale-version" {
		bindingArgs[8] = "2"
	}
	if mode == "changed-mapping" {
		mappingArgs[5] = after
	}
	for _, query := range []struct {
		name, sql, relation string
		oids                []uint32
		args                []any
	}{
		{"binding", managedUpdateBindingSQL, "connections", []uint32{25, 25, 25, 25, 17, 25, 25, 17, 25, 25, 17, 17}, bindingArgs},
		{"mapping", managedUpdateMappingsSQL, "managed_connections", []uint32{25, 25, 25, 25, 17, 17}, mappingArgs},
	} {
		for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
			description, err := connection.PgConn().Prepare(f.ctx, "", prefix+query.sql, query.oids)
			if err != nil || !slices.Equal(description.ParamOIDs, query.oids) {
				t.Fatal("prepare actual mapping-update Work bindings", query.name, err)
			}
		}
		want := int64(0)
		if mode == "hit" || query.name == "mapping" && mode == "stale-version" || query.name == "binding" && mode == "changed-mapping" {
			want = 1
		}
		codecs := pgtype.NewMap()
		values, formats := make([][]byte, len(query.args)), make([]int16, len(query.args))
		for i, value := range query.args {
			formats[i] = pgtype.BinaryFormatCode
			values[i], err = codecs.Encode(query.oids[i], formats[i], value, nil)
			if err != nil {
				t.Fatal("encode actual mapping-update Work primitive", i, err)
			}
		}
		withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
			for sample := range 4 {
				savepoint, err := tx.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				sql := query.sql
				if sample == 0 {
					sql = "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + sql
				}
				start := time.Now()
				result := connection.PgConn().ExecParams(f.ctx, sql, values, query.oids, formats, nil).Read()
				elapsed := time.Since(start)
				if result.Err != nil {
					t.Fatal("execute actual mapping-update statement", query.name, result.Err)
				}
				if sample == 0 {
					if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
						t.Fatal("missing mapping-update plan")
					}
					plan := parseBulkQueryPlan(t, result.Rows[0][0])
					examined := float64(0)
					var visit func(bulkQueryPlanNode)
					visit = func(node bulkQueryPlanNode) {
						if node.Relation == query.relation && node.NodeType != "ModifyTable" {
							if !strings.Contains(node.NodeType, "Index") {
								t.Fatal("mapping-update lost indexed point boundary", plan.sanitized(t))
							}
							examined += (node.Rows + node.Filtered) * node.Loops
						}
						for _, child := range node.Plans {
							visit(child)
						}
					}
					visit(plan.Plan)
					if examined > 1 {
						t.Fatal("mapping-update examined more than selected row", plan.sanitized(t))
					}
					t.Logf("update %s mode=%s native Work OIDs=%v examined<=1 plan=%s", query.name, mode, query.oids, plan.sanitized(t))
				} else {
					if result.CommandTag.RowsAffected() != want {
						t.Fatal("mapping-update changed unexpected count", query.name, result.CommandTag)
					}
					t.Logf("update %s mode=%s sample=%d affected=%d client elapsed=%s", query.name, mode, sample, want, elapsed)
				}
				if err := savepoint.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
		})
		t.Logf("actual SQL=%s; native Work Go bindings use string/[]uint8 with numeric version strings; rollback-only isolated samples", query.sql)
	}
}
