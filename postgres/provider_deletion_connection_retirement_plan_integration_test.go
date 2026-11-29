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
	"github.com/jackc/pgx/v5/pgtype"
)

func TestSSOProviderConnectionRetirementRepresentativePlans(t *testing.T) {
	const tenant = "AAAAAAAAAAAAAAAAAAAACA"
	const foreign = "AAAAAAAAAAAAAAAAAAAADA"
	const dense = "AAAAAAAAAAAAAAAAAAAACQ"
	const sparse = "AAAAAAAAAAAAAAAAAAAACg"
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
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE retirement_plan_fixture AS
 SELECT n,CASE WHEN n<=8003 THEN $1 ELSE $2 END::text tenant_id,
 CASE WHEN n<=8000 THEN $3 WHEN n<=8003 THEN $4 ELSE translate(rtrim(encode(decode(md5('retirement-org-'||(n%40)),'hex'),'base64'),'='),'+/','-_') END::text organization_id,
 translate(rtrim(encode(decode(md5('retirement-connection-'||n),'hex'),'base64'),'='),'+/','-_') connection_id,
 translate(rtrim(encode(decode(md5('retirement-command-'||n),'hex'),'base64'),'='),'+/','-_') command_id
 FROM generate_series(1,10003) n`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal("seed populated exact-scope distribution", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 SELECT DISTINCT tenant_id,organization_id,'retirement-'||md5(organization_id),'Retirement plan','active',1,1,1,1 FROM retirement_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,'retirement-plan-provider',connection_id,'retirement-plan-credential',sha256('synthetic credential'),sha256('synthetic profile'),1,CASE WHEN n=2 THEN 'revoked' ELSE 'active' END,clock_timestamp()+interval '1 hour',1,1,command_id,sha256('synthetic effect') FROM retirement_plan_fixture`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.managed_connections(tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,'retirement-plan-provider',connection_id,$1,'remove-membership' FROM retirement_plan_fixture`, []byte(`[{"source":"userName","target":"scim_user_name","writable":true}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.connections; ANALYZE scim.managed_connections`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 10003 managed rows, dense org=8000, sparse=3, foreign tenant=2000; actual existing PK indexes, fresh stats, warm sequential normal planner; synthetic local approximation, no production/concurrent load claim", engine)
	metadata, err := connection.Query(f.ctx, `SELECT c.relname,a.attname,format_type(a.atttypid,a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid WHERE a.attrelid IN('scim.connections'::regclass,'scim.managed_connections'::regclass) AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum`)
	if err != nil {
		t.Fatal(err)
	}
	for metadata.Next() {
		var table, column, kind string
		if err := metadata.Scan(&table, &column, &kind); err != nil {
			t.Fatal(err)
		}
		t.Logf("actual column %s.%s %s", table, column, kind)
	}
	metadata.Close()
	if metadata.Err() != nil {
		t.Fatal(metadata.Err())
	}
	indexes, err := connection.Query(f.ctx, `SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid IN('scim.connections'::regclass,'scim.managed_connections'::regclass) AND indisvalid AND indisready ORDER BY indexrelid`)
	if err != nil {
		t.Fatal(err)
	}
	for indexes.Next() {
		var definition string
		if err := indexes.Scan(&definition); err != nil {
			t.Fatal(err)
		}
		t.Log("actual usable index", definition)
	}
	indexes.Close()
	if indexes.Err() != nil {
		t.Fatal(indexes.Err())
	}
	prepareManagedPointQuery(t, f, connection, "retirement-lock", lockSSOProviderRetirementConnectionSQL, []uint32{25, 25, 25, 25})
	for _, selected := range []struct {
		name, org string
		n         int
	}{{"dense", dense, 1}, {"sparse", sparse, 8001}, {"already-revoked", dense, 2}} {
		var id string
		if err := connection.QueryRow(f.ctx, `SELECT connection_id FROM retirement_plan_fixture WHERE n=$1`, selected.n).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"hit", "missing", "foreign-tenant", "foreign-organization", "foreign-provider", "stale-version"} {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				args := []any{tenant, selected.org, "retirement-plan-provider", id, "1"}
				want := 1
				switch mode {
				case "missing":
					args[3] = "AAAAAAAAAAAAAAAAAAAABQ"
					want = 0
				case "foreign-tenant":
					args[0] = foreign
					want = 0
				case "foreign-organization":
					args[1] = "AAAAAAAAAAAAAAAAAAAACw"
					want = 0
				case "foreign-provider":
					args[2] = "unrelated-provider"
					want = 0
				case "stale-version":
					args[4] = "2"
				}
				state := "active"
				if selected.n == 2 {
					state = "revoked"
				}
				measureManagedPointQuery(t, f, connection, "retirement-lock", lockSSOProviderRetirementConnectionSQL, args[:4], want, 1, []string{"connections", "managed_connections"}, func(row []any) bool { return len(row) == 2 && row[0] == "1" && row[1] == state })
				if mode == "stale-version" || selected.n == 2 {
					want = 0
				}
				measureSSOProviderRetirementUpdate(t, f, connection, args, int64(want))
			})
		}
	}
	t.Log("incremental adapter work per command: exact connection lock before mutation and at final check, one conditional UPDATE, and two existing organization/member authority fences; original-command replay uses kernel journal without connection mutation; no new index, scan or fanout")

	t.Run("inventory", func(t *testing.T) {
		list := listSSOProviderConnectionInventorySQL
		prepareManagedPointQuery(t, f, connection, "retirement-inventory", list, []uint32{25, 25, 25, 25, 20})
		valid := func(row []any) bool {
			return len(row) == 4 && row[0] != "" && row[1] == "1" && (row[2] == "active" || row[2] == "revoked") && row[3] == true
		}
		for _, tc := range []struct {
			name, org, provider string
			want                int
		}{
			{"dense", dense, "retirement-plan-provider", 64},
			{"sparse", sparse, "retirement-plan-provider", 3},
			{"foreign-provider", dense, "another-provider", 0},
		} {
			args := []any{tenant, tc.org, tc.provider, "", int64(64)}
			measureManagedPointQuery(t, f, connection, tc.name, list, args, tc.want, 64, []string{"connections", "managed_connections"}, valid)
		}
		if _, err := connection.Exec(f.ctx, `UPDATE scim.connections SET state='revoked'
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='retirement-plan-provider'`, tenant, dense); err != nil {
			t.Fatal("populate dense retired-only history", err)
		}
		args := []any{tenant, dense, "retirement-plan-provider", "", int64(64)}
		measureManagedPointQuery(t, f, connection, "retired-dense-first-page", list, args, 64, 64, []string{"connections", "managed_connections"}, func(row []any) bool {
			return valid(row) && row[2] == "revoked"
		})
		// Check physical buffer work immediately after the retired-state
		// transition. An active-only index returned zero rows but still hit
		// more than eight thousand blocks in this same partition.
		var tail string
		if err := connection.QueryRow(f.ctx, `SELECT max(connection_id) FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='retirement-plan-provider'`, tenant, dense).Scan(&tail); err != nil {
			t.Fatal("locate the populated fixture's final retained connection", err)
		}
		args[3] = tail
		measureManagedPointQuery(t, f, connection, "empty-dense-history", list, args, 0, 64, []string{"connections", "managed_connections"}, valid)
		var wire []byte
		if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+list, args...).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		plan := parseBulkQueryPlan(t, wire)
		if !strings.Contains(string(wire), "connections_pkey") || plan.Plan.SharedHits+plan.Plan.SharedRead > 32 {
			t.Fatalf("completed keyset traversed retired history: %s", plan.sanitized(t))
		}
		t.Logf("inventory cost: indexed organization tombstone and at-most-64-row primary-key page. Populated empty physical plan: %s", plan.sanitized(t))
	})

	t.Run("admission-fence", func(t *testing.T) {
		measureSSOProviderConnectionAdmissionFence(t, f, connection, tenant, foreign, dense, sparse)
	})
}

func measureSSOProviderConnectionAdmissionFence(t *testing.T, f *nativeFixture, connection *pgx.Conn, tenant, foreign, dense, sparse string) {
	t.Helper()
	targets := []struct{ name, organization, provider string }{
		{"dense", dense, "retirement-plan-provider"},
		{"sparse", sparse, "retirement-plan-provider"},
	}
	for _, target := range targets {
		measureSSOProviderConnectionInsert(t, f, connection, target.name+"/baseline", tenant, target.organization, target.provider, false, false)
	}
	installSSOProviderConnectionAdmissionFenceFixture(t, f)
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 SELECT $1,'admission-org-'||i,'admission-org-'||i,'Admission plan','active',1,1,1,1 FROM generate_series(1,2000) i`, foreign); err != nil {
		t.Fatal("populate organization lock index", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'admission-provider-'||i,1,1,true FROM generate_series(1,8000) i
 UNION ALL SELECT $3,'admission-org-'||i,'retirement-plan-provider',1,1,true FROM generate_series(1,2000) i
 UNION ALL SELECT $1,$2,'retirement-plan-provider',1,1,true`, tenant, dense, foreign); err != nil {
		t.Fatal("populate provider-source index", err)
	}
	if _, err := connection.Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`,
		tenant, dense, "admission-deleted-provider", bytes.Repeat([]byte{0x63}, 16)); err != nil {
		t.Fatal("insert the exact deleted source using native projection", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE organization.organizations; ANALYZE organization.provider_role_sources`); err != nil {
		t.Fatal(err)
	}
	t.Log("guard corpus adds 2,000 organizations and 10,002 provider sources; warm independent statement cost, with contention verified separately")
	// Substitute positional bindings for the trigger's NEW fields, retaining
	// the same predicates, locking and column types on the nested statements.
	const ownerLock = `SELECT 1 FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2 FOR SHARE`
	prepareManagedPointQuery(t, f, connection, "admission-owner-lock", ownerLock, []uint32{25, 25})
	one := func(row []any) bool { return len(row) == 1 && row[0] == int32(1) }
	for _, target := range targets {
		measureManagedPointQuery(t, f, connection, target.name+"-owner", ownerLock, []any{tenant, target.organization}, 1, 1, []string{"organizations"}, one)
		measureSSOProviderAdmissionTombstone(t, f, connection, target.name+"-not-deleted", []any{tenant, target.organization, target.provider}, false)
		measureSSOProviderConnectionInsert(t, f, connection, target.name+"/guarded", tenant, target.organization, target.provider, true, false)
	}
	measureSSOProviderAdmissionTombstone(t, f, connection, "deleted", []any{tenant, dense, "admission-deleted-provider"}, true)
	measureSSOProviderConnectionInsert(t, f, connection, "dense/deleted", tenant, dense, "admission-deleted-provider", true, true)
}

func measureSSOProviderAdmissionTombstone(t *testing.T, f *nativeFixture, connection *pgx.Conn, name string, args []any, deleted bool) {
	t.Helper()
	const query = `SELECT EXISTS (SELECT FROM organization.provider_role_sources
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND deletion_cascade_id IS NOT NULL)`
	prepareManagedPointQuery(t, f, connection, "admission-tombstone-"+name, query, []uint32{25, 25, 25})
	var wire []byte
	if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query, args...).Scan(&wire); err != nil {
		t.Fatal("explain exact source tombstone lookup", err)
	}
	plan := parseBulkQueryPlan(t, wire)
	var indexed bool
	var examined float64
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		if node.Index == "provider_role_sources_pkey" {
			indexed = true
			examined += (node.Rows + node.Filtered) * node.Loops
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if !indexed || examined > 1 || plan.Plan.SharedHits+plan.Plan.SharedRead > 12 {
		t.Fatal("tombstone check exceeded one indexed source row", plan.sanitized(t))
	}
	var samples [3]time.Duration
	for sample := range samples {
		var got bool
		start := time.Now()
		if err := connection.QueryRow(f.ctx, query, args...).Scan(&got); err != nil || got != deleted {
			t.Fatal("tombstone check returned the wrong disposition", err)
		}
		samples[sample] = time.Since(start)
	}
	t.Logf("%s tombstone=%t examined=%.0f plan=%s client samples=%v", name, deleted, examined, plan.sanitized(t), samples)
}

func measureSSOProviderConnectionInsert(t *testing.T, f *nativeFixture, connection *pgx.Conn, name, tenant, organization, provider string, guarded, denied bool) {
	t.Helper()
	syntheticDigest := bytes.Repeat([]byte{0x64}, 32)
	args := []any{tenant, organization, provider, "AAAAAAAAAAAAAAAAAAAABQ", "retirement-plan-credential",
		syntheticDigest, syntheticDigest, time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond), "1", "1", "AAAAAAAAAAAAAAAAAAAABg", syntheticDigest}
	const explain = `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `
	oids := []uint32{25, 25, 25, 25, 25, 17, 17, 1184, 25, 25, 25, 17}
	for _, prefix := range []string{"", explain} {
		description, err := connection.PgConn().Prepare(f.ctx, "", prefix+managedCreateBindingSQL, oids)
		if err != nil || !slices.Equal(description.ParamOIDs, oids) {
			t.Fatal("prepare actual native Work bindings for managed INSERT", err)
		}
	}
	codecs := pgtype.NewMap()
	values, formats := make([][]byte, len(args)), make([]int16, len(args))
	for i, value := range args {
		formats[i] = pgtype.BinaryFormatCode
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], value, nil)
		if err != nil {
			t.Fatal("encode actual Work binding", i, err)
		}
	}
	t.Logf("%s managed INSERT exact SQL=%s; Work parameter OIDs=%v", name, managedCreateBindingSQL, oids)
	withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
		for sample := range 5 {
			savepoint, err := tx.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if sample == 0 && !denied {
				result := connection.PgConn().ExecParams(f.ctx, explain+managedCreateBindingSQL, values, oids, formats, nil).Read()
				if result.Err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("explain managed binding INSERT", result.Err)
				}
				var entries []struct {
					bulkQueryPlan
					Triggers []struct {
						Name  string `json:"Trigger Name"`
						Time  float64
						Calls uint64
					}
				}
				if err := json.Unmarshal(result.Rows[0][0], &entries); err != nil || len(entries) != 1 {
					t.Fatal("decode managed binding INSERT plan", err)
				}
				var calls uint64
				var triggerMS float64
				for _, trigger := range entries[0].Triggers {
					if trigger.Name == "scim_provider_connection_admission_fence" {
						calls, triggerMS = trigger.Calls, trigger.Time
					}
				}
				if (guarded && calls != 1) || (!guarded && calls != 0) {
					t.Fatalf("%s unexpected guard calls: %d", name, calls)
				}
				t.Logf("%s managed INSERT trigger calls=%d time=%.3fms plan=%s", name, calls, triggerMS, entries[0].sanitized(t))
			} else {
				result := connection.PgConn().ExecParams(f.ctx, managedCreateBindingSQL, values, oids, formats, nil).Read()
				elapsed := time.Since(start)
				if denied && !managedMigrationSQLState(result.Err, "23514") || !denied && (result.Err != nil || result.CommandTag.RowsAffected() != 1) {
					t.Fatal("unexpected scoped INSERT result", result.CommandTag, result.Err)
				}
				t.Logf("%s managed INSERT sample=%d elapsed=%s denied=%t", name, sample, elapsed, denied)
			}
			if err := savepoint.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func measureSSOProviderRetirementUpdate(t *testing.T, f *nativeFixture, connection *pgx.Conn, args []any, want int64) {
	t.Helper()
	oids := []uint32{25, 25, 25, 25, 25}
	for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
		description, err := connection.PgConn().Prepare(f.ctx, "", prefix+retireSSOProviderConnectionSQL, oids)
		if err != nil || !slices.Equal(description.ParamOIDs, oids) {
			t.Fatal("prepare actual native Work scalar bindings", err)
		}
	}
	codecs := pgtype.NewMap()
	values, formats := make([][]byte, len(args)), make([]int16, len(args))
	for i, value := range args {
		formats[i] = pgtype.BinaryFormatCode
		var err error
		values[i], err = codecs.Encode(oids[i], formats[i], value, nil)
		if err != nil {
			t.Fatal("encode actual Work string binding", i, err)
		}
	}
	withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
		for sample := range 4 {
			savepoint, err := tx.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			query := retireSSOProviderConnectionSQL
			if sample == 0 {
				query = "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + query
			}
			start := time.Now()
			result := connection.PgConn().ExecParams(f.ctx, query, values, oids, formats, nil).Read()
			elapsed := time.Since(start)
			if result.Err != nil {
				t.Fatal("measure actual retirement UPDATE", result.Err)
			}
			if sample == 0 {
				if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("missing changed-query plan")
				}
				plan := parseBulkQueryPlan(t, result.Rows[0][0])
				examined := float64(0)
				var visit func(bulkQueryPlanNode)
				visit = func(node bulkQueryPlanNode) {
					if node.Relation == "connections" && node.NodeType != "ModifyTable" {
						if !strings.Contains(node.NodeType, "Index") {
							t.Fatal("retirement UPDATE lost exact indexed access", plan.sanitized(t))
						}
						examined += (node.Rows + node.Filtered) * node.Loops
					}
					for _, child := range node.Plans {
						visit(child)
					}
				}
				visit(plan.Plan)
				if examined > 1 {
					t.Fatal("retirement UPDATE exceeded one exact row", plan.sanitized(t))
				}
				t.Logf("retirement UPDATE OIDs=%v Go bindings=string,string,string,string,string examined<=1 plan=%s", oids, plan.sanitized(t))
			} else {
				if result.CommandTag.RowsAffected() != want {
					t.Fatal("changed UPDATE affected unexpected rows", result.CommandTag)
				}
				t.Logf("retirement UPDATE sample=%d affected=%d client elapsed=%s", sample, want, elapsed)
			}
			if err := savepoint.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Logf("actual changed SQL=%s; all writes rolled back", retireSSOProviderConnectionSQL)
}
