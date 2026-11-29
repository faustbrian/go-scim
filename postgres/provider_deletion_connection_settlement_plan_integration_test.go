//go:build integration

package scimpostgres

import (
	"bytes"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// These are incremental native SQL costs on synthetic retained history, not a
// production, contention or coordinator benchmark. The unchanged inventory SQL
// retains the dense/sparse/retired keyset measurements in
// TestSSOProviderConnectionRetirementRepresentativePlans.
func TestSSOProviderConnectionSettlementRepresentativePlans(t *testing.T) {
	const tenant = "AAAAAAAAAAAAAAAAAAAACA"
	const foreign = "AAAAAAAAAAAAAAAAAAAADA"
	const dense = "AAAAAAAAAAAAAAAAAAAACQ"
	const sparse = "AAAAAAAAAAAAAAAAAAAACg"
	f := newNativeFixture(t, identity.TenantID(tenant), identity.TenantID(foreign))
	installSSOProviderConnectionAdmissionFenceFixture(t, f)
	installSource(t, f.ctx, f.pool, SSOProviderConnectionSettlementMigrationSource{Version: 61})
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 VALUES($1,$3,'settlement-dense','Settlement dense','active',1,1,1,1),
 ($1,$4,'settlement-sparse','Settlement sparse','active',1,1,1,1),
 ($2,$3,'settlement-foreign','Settlement foreign','active',1,1,1,1)`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal("settlement organization fixture", err)
	}
	if _, err := connection.Exec(f.ctx, `CREATE TEMP TABLE settlement_plan_fixture AS
 SELECT n,CASE WHEN n<=8320 THEN $1 ELSE $2 END::text tenant_id,
 CASE WHEN n BETWEEN 8193 AND 8320 THEN $4 ELSE $3 END::text organization_id,
 CASE WHEN n BETWEEN 8193 AND 8320 THEN 'sparse-'||(n-8192) ELSE 'dense-provider' END::text provider_id,
 CASE WHEN n<=8192 THEN n WHEN n<=8320 THEN 1 ELSE n-8320 END::bigint revision,
 translate(rtrim(encode(decode(md5('settlement-command-'||n),'hex'),'base64'),'='),'+/','-_') command_id,
 translate(rtrim(encode(decode(md5('settlement-connection-'||n),'hex'),'base64'),'='),'+/','-_') connection_id
 FROM generate_series(1,10368) n`, tenant, foreign, dense, sparse); err != nil {
		t.Fatal("representative retained settlement keys", err)
	}
	cascade := bytes.Repeat([]byte{0x51}, 16)
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.sso_provider_connection_settlement
 (tenant_id,organization_id,provider_id,cascade_id,generation,revision,after_connection_id,settled_count,exhausted,command_id)
 SELECT tenant_id,organization_id,provider_id,$1,1,revision,connection_id,revision,n=8320,command_id FROM settlement_plan_fixture`, cascade); err != nil {
		t.Fatal("populate retained progress without changing old revisions", err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO organization.provider_role_sources
 (tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'noise-'||n,1,1,true FROM generate_series(1,2048) n`, tenant, dense); err != nil {
		t.Fatal("populate unrelated admission sources", err)
	}
	for _, target := range []struct{ org, provider string }{{dense, "dense-provider"}, {sparse, "sparse-1"}} {
		if _, err := connection.Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`, tenant, target.org, target.provider, cascade); err != nil {
			t.Fatal("admit exact point tombstone", err)
		}
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.sso_provider_connection_settlement; ANALYZE organization.provider_role_sources`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var retained, sources int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_schema||'.'||table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_schema,table_name,ordinal_position)
 FROM information_schema.columns WHERE (table_schema='scim' AND table_name='sso_provider_connection_settlement') OR (table_schema='organization' AND table_name='provider_role_sources')),
 (SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE (schemaname='scim' AND tablename='sso_provider_connection_settlement') OR (schemaname='organization' AND tablename='provider_role_sources')),
 (SELECT count(*) FROM scim.sso_provider_connection_settlement),(SELECT count(*) FROM organization.provider_role_sources)`).Scan(&engine, &columns, &indexes, &retained, &sources); err != nil {
		t.Fatal("native settlement context", err)
	}
	if retained != 10368 || sources != 2050 {
		t.Fatalf("unexpected distribution: progress=%d sources=%d", retained, sources)
	}
	t.Logf("isolated %s; 8192 dense revisions, 128 sparse streams, 2048 foreign-tenant revisions; 2048 unrelated sources and two exact tombstones; normal planner, fresh statistics, warm serial samples, no concurrent load; columns=%s; indexes=%s", engine, columns, indexes)
	idAt := func(n int) (string, string) {
		t.Helper()
		var command, cursor string
		if err := connection.QueryRow(f.ctx, `SELECT command_id,connection_id FROM settlement_plan_fixture WHERE n=$1`, n).Scan(&command, &cursor); err != nil {
			t.Fatal(err)
		}
		return command, cursor
	}
	firstCommand, firstCursor := idAt(1)
	lastCommand, lastCursor := idAt(8192)
	sparseCommand, sparseCursor := idAt(8193)
	foreignCommand, _ := idAt(8321)
	foreignLastCommand, foreignLastCursor := idAt(10368)
	fresh, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	denseArgs := []any{tenant, dense, "dense-provider", cascade, "1"}
	sparseArgs := []any{tenant, sparse, "sparse-1", cascade, "1"}
	foreignArgs := []any{foreign, dense, "dense-provider", cascade, "1"}
	missingArgs := []any{tenant, dense, "missing-provider", cascade, "1"}
	with := func(args []any, tail ...any) []any { return append(slices.Clone(args), tail...) }
	execute := func(t *testing.T, tx pgx.Tx, query string, args []any) *pgconn.Result {
		t.Helper()
		values := make([][]byte, len(args))
		oids := make([]uint32, len(args))
		formats := make([]int16, len(args))
		codecs := pgtype.NewMap()
		for i, arg := range args {
			switch arg.(type) {
			case string:
				oids[i] = pgtype.TextOID
			case []byte:
				oids[i] = pgtype.ByteaOID
			case int64:
				oids[i] = pgtype.Int8OID
			case bool:
				oids[i] = pgtype.BoolOID
			default:
				t.Fatalf("unexpected Work binding %d: %T", i+1, arg)
			}
			formats[i] = pgtype.BinaryFormatCode
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
			if err != nil {
				t.Fatal("encode exact Work scalar", err)
			}
		}
		result := tx.Conn().PgConn().ExecParams(f.ctx, query, values, oids, formats, nil).Read()
		if result.Err != nil {
			t.Fatal("execute exact settlement SQL", result.Err)
		}
		return result
	}
	checkRows := func(t *testing.T, result *pgconn.Result, want [][]string) {
		t.Helper()
		var got [][]string
		for _, row := range result.Rows {
			var fields []string
			for _, field := range row {
				fields = append(fields, string(field))
			}
			got = append(got, fields)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("native settlement rows=%v; want %v", got, want)
		}
	}
	boolText := func(value bool) string {
		if value {
			return "t"
		}
		return "f"
	}
	measure := func(t *testing.T, query string, args []any, want [][]string, affected int64, disableFence bool) {
		t.Helper()
		var samples [3]time.Duration
		for sample := range samples {
			tx, err := connection.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
			if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
				t.Fatal(err)
			}
			if disableFence {
				if _, err := tx.Exec(f.ctx, `ALTER TABLE scim.connections DISABLE TRIGGER scim_provider_connection_admission_fence`); err != nil {
					t.Fatal(err)
				}
			}
			if sample == 0 {
				if _, err := tx.Exec(f.ctx, `SAVEPOINT settlement_plan`); err != nil {
					t.Fatal(err)
				}
				result := execute(t, tx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args)
				if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
					t.Fatal("missing native settlement plan")
				}
				assertSSOProviderSettlementPlan(t, result.Rows[0][0], query == ssoProviderSettlementFenceSQL)
				if _, err := tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT settlement_plan; RELEASE SAVEPOINT settlement_plan`); err != nil {
					t.Fatal(err)
				}
				t.Logf("exact SQL=%s; Go scalar OIDs: string=25 (generation remains text), []byte=17, int64=20, bool=16; binary formats; bindings=%v", query, args)
			}
			started := time.Now()
			result := execute(t, tx, query, args)
			samples[sample] = time.Since(started)
			checkRows(t, result, want)
			if affected >= 0 && result.CommandTag.RowsAffected() != affected {
				t.Fatalf("CAS appended %d rows; want %d", result.CommandTag.RowsAffected(), affected)
			}
			if affected == 1 {
				originalArgs := with(args[:5], args[6], args[10])
				exhausted := "f"
				if args[9].(bool) {
					exhausted = "t"
				}
				checkRows(t, execute(t, tx, ssoProviderSettlementOriginalSQL, originalArgs), [][]string{{strconv.FormatInt(args[6].(int64), 10), args[7].(string), strconv.FormatInt(args[8].(int64), 10), exhausted, args[10].(string)}})
				if replay := execute(t, tx, query, args); replay.CommandTag.RowsAffected() != 0 {
					t.Fatal("preceding-revision CAS appended twice")
				}
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(samples[:])
		t.Logf("three warm native round trips p50=%s max=%s; encoding/transfer included; acquisition/begin/rollback/explain/assertions excluded", samples[1], samples[2])
	}
	for _, tc := range []struct {
		name, org, provider string
		cascade             []byte
		tombstone, disabled bool
	}{
		{"dense-hit", dense, "dense-provider", cascade, true, false},
		{"sparse-hit", sparse, "sparse-1", cascade, true, false},
		{"missing", dense, "missing-provider", cascade, false, false},
		{"active", dense, "noise-1", cascade, false, false},
		{"foreign-cascade", dense, "dense-provider", bytes.Repeat([]byte{0x52}, 16), false, false},
		{"disabled-catalog-fence", dense, "dense-provider", cascade, true, true},
	} {
		t.Run("fence/"+tc.name, func(t *testing.T) {
			measure(t, ssoProviderSettlementFenceSQL, []any{tenant, tc.org, tc.provider, tc.cascade}, [][]string{{boolText(tc.tombstone), boolText(!tc.disabled)}}, -1, tc.disabled)
		})
	}
	for _, tc := range []struct {
		name string
		args []any
		want [][]string
	}{
		{"dense", denseArgs, [][]string{{"8192", lastCursor, "8192", "f", lastCommand}}},
		{"sparse", sparseArgs, [][]string{{"1", sparseCursor, "1", "f", sparseCommand}}},
		{"foreign-current", foreignArgs, [][]string{{"2048", foreignLastCursor, "2048", "f", foreignLastCommand}}},
		{"missing", missingArgs, nil},
		{"generation-miss", []any{tenant, dense, "dense-provider", cascade, "2"}, nil},
		{"cascade-miss", []any{tenant, dense, "dense-provider", bytes.Repeat([]byte{0x52}, 16), "1"}, nil},
	} {
		t.Run("latest/"+tc.name, func(t *testing.T) { measure(t, ssoProviderSettlementLatestSQL, tc.args, tc.want, -1, false) })
	}
	for _, tc := range []struct {
		name string
		args []any
		want [][]string
	}{
		{"retained-first", with(denseArgs, int64(1), firstCommand), [][]string{{"1", firstCursor, "1", "f", firstCommand}}},
		{"retained-last", with(denseArgs, int64(8192), lastCommand), [][]string{{"8192", lastCursor, "8192", "f", lastCommand}}},
		{"sparse", with(sparseArgs, int64(1), sparseCommand), [][]string{{"1", sparseCursor, "1", "f", sparseCommand}}},
		{"wrong-command", with(denseArgs, int64(1), string(fresh)), nil},
		{"foreign-command", with(denseArgs, int64(1), foreignCommand), nil},
		{"wrong-revision", with(denseArgs, int64(8192), firstCommand), nil},
	} {
		t.Run("original/"+tc.name, func(t *testing.T) { measure(t, ssoProviderSettlementOriginalSQL, tc.args, tc.want, -1, false) })
	}
	for _, tc := range []struct {
		name      string
		args      []any
		unchanged bool
	}{
		{"current", with(denseArgs, int64(8192), string(fresh)), true},
		{"stale", with(denseArgs, int64(8191), string(fresh)), false},
		{"original-command-exists", with(denseArgs, int64(8192), firstCommand), false},
		{"foreign-command-exists", with(denseArgs, int64(8192), foreignCommand), false},
		{"foreign-current", with(foreignArgs, int64(2048), string(fresh)), true},
		{"initial", with(missingArgs, int64(0), string(fresh)), true},
		{"absent-stale", with(missingArgs, int64(1), string(fresh)), false},
		{"absent-foreign-command", with(missingArgs, int64(0), foreignCommand), false},
		{"exhausted", with([]any{tenant, sparse, "sparse-128", cascade, "1"}, int64(1), string(fresh)), false},
	} {
		t.Run("unchanged/"+tc.name, func(t *testing.T) {
			measure(t, ssoProviderSettlementUnchangedSQL, tc.args, [][]string{{boolText(tc.unchanged)}}, -1, false)
		})
	}
	for _, tc := range []struct {
		name     string
		args     []any
		expected int64
		count    int64
		command  string
		affected int64
	}{
		{"dense-next", denseArgs, 8192, 8193, string(fresh), 1},
		{"dense-stale", denseArgs, 8191, 8192, string(fresh), 0},
		{"sparse-next", sparseArgs, 1, 2, string(fresh), 1},
		{"initial", missingArgs, 0, 1, string(fresh), 1},
		{"absent-stale", missingArgs, 1, 2, string(fresh), 0},
		{"foreign-next", foreignArgs, 2048, 2049, string(fresh), 1},
		{"foreign-command-conflict", denseArgs, 8192, 8193, foreignCommand, 0},
	} {
		t.Run("append/"+tc.name, func(t *testing.T) {
			args := with(tc.args, tc.expected, tc.expected+1, "settlement-next-cursor", tc.count, false, tc.command)
			measure(t, insertSSOProviderSettlementProgressSQL, args, nil, tc.affected, false)
		})
	}
	var after int64
	if err := connection.QueryRow(f.ctx, `SELECT count(*) FROM scim.sso_provider_connection_settlement`).Scan(&after); err != nil || after != retained {
		t.Fatal("measurement did not roll back appended progress", after, err)
	}
	t.Log("incremental native settlement work: exact fence, latest revision, existing bounded inventory, one append CAS, and final authority/fence/latest recheck; recovery uses exact original and optional unchanged/foreign-command probes; timings exclude owner policy, kernel journal and existing inventory work")
}

func assertSSOProviderSettlementPlan(t *testing.T, wire []byte, fence bool) {
	t.Helper()
	plan := parseBulkQueryPlan(t, wire)
	var history, sources, catalog float64
	var indexedHistory, indexedSource bool
	var visit func(bulkQueryPlanNode)
	visit = func(node bulkQueryPlanNode) {
		isScan := strings.Contains(node.NodeType, "Scan")
		if isScan && node.Relation == "sso_provider_connection_settlement" {
			history += (node.Rows + node.Filtered) * node.Loops
			indexedHistory = indexedHistory || strings.HasPrefix(node.Index, "sso_provider_connection_settlement_")
			if node.NodeType == "Seq Scan" {
				t.Fatal("settlement traversed retained history", string(wire))
			}
		}
		if isScan && node.Relation == "provider_role_sources" {
			sources += (node.Rows + node.Filtered) * node.Loops
			indexedSource = indexedSource || node.Index == "provider_role_sources_pkey"
		}
		if isScan && node.Relation == "pg_trigger" {
			catalog += (node.Rows + node.Filtered) * node.Loops
		}
		if node.NodeType == "Sort" || node.NodeType == "Incremental Sort" {
			t.Fatal("latest settlement sorted retained history", string(wire))
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(plan.Plan)
	if fence {
		if !indexedSource || sources > 1 || catalog > 1024 || plan.Plan.SharedHits+plan.Plan.SharedRead > 256 {
			t.Fatal("fence exceeded exact source and small catalog work", string(wire))
		}
	} else if !indexedHistory || history > 2 || plan.Plan.SharedHits+plan.Plan.SharedRead > 64 {
		t.Fatal("progress query exceeded bounded indexed history work", string(wire))
	}
	t.Logf("examined history=%.0f source=%.0f catalog=%.0f; server=%.3fms; plan=%s", history, sources, catalog, plan.ExecutionMS, wire)
}
