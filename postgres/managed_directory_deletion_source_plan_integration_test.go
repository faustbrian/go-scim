//go:build integration

package scimpostgres

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestManagedDirectorySyncPendingDeletionRepresentativePlans(t *testing.T) {
	f, service, dense := managedDeletionBulkFixture(t)
	sparse := admitManagedDeletionBulkScope(t, f, service, "directory-deletion-source-sparse")
	acquired, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound isolated directory deletion source measurements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, f, connection, dense)
	var engine, columns, indexes string
	var bindings, admissions int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,a.attname,format_type(a.atttypid,a.atttypmod)) ORDER BY c.relname,a.attnum)::text
 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
 WHERE a.attrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass) AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(indexrelid) ORDER BY indexrelid)::text FROM pg_index
 WHERE indrelid IN('scim.connections'::regclass,'scim.connection_delete_cascades'::regclass) AND indisvalid AND indisready),
 (SELECT count(*) FROM scim.connections),(SELECT count(*) FROM scim.connection_delete_cascades)`).Scan(&engine, &columns, &indexes, &bindings, &admissions); err != nil {
		t.Fatal("capture actual directory deletion source plan context", err)
	}
	if admissions != 2002 || bindings < admissions {
		t.Fatal("directory deletion source fixture lost representative authority rows", bindings, admissions)
	}
	t.Logf("%s; connections=%d admissions=%d; dense provider=2001 pending admissions, sparse provider=1; two real native target admissions plus 2000 synthetic unrelated pending admissions; fresh statistics, normal planner, warm serial isolated fixture, no concurrent writer; actual columns=%s; usable indexes=%s", engine, bindings, admissions, columns, indexes)
	// The pinned identity/postgres Work encodes every scope argument as binary
	// text, including decimal strings cast to numeric by this exact SQL.
	oids := []uint32{25, 25, 25, 25, 25, 25, 25, 25}
	for _, prefix := range []string{"", "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "} {
		description, err := connection.PgConn().Prepare(f.ctx, "", prefix+directorySyncPendingDeletionSQL, oids)
		if err != nil || description == nil || !slices.Equal(description.ParamOIDs, oids) {
			t.Fatal("prepare exact directory deletion source Work parameter types", err)
		}
	}
	t.Logf("directory deletion source exact SQL=%s; explicit Work parameter OIDs=%v; parameter formats=1 (binary), result formats=nil (text)", directorySyncPendingDeletionSQL, oids)
	for _, selected := range []struct {
		name  string
		scope ConnectionDeletionBulkScope
	}{{"dense", dense}, {"sparse", sparse}} {
		modes := []string{"exact"}
		if selected.name == "dense" {
			modes = append(modes, "tenant", "organization", "provider", "connection", "cascade", "generation", "aggregate-version", "trigger")
		}
		for _, mode := range modes {
			t.Run(selected.name+"/"+mode, func(t *testing.T) {
				args := selected.scope.args()
				want := 1
				positions := map[string]int{"tenant": 0, "organization": 1, "provider": 2, "connection": 3, "cascade": 4, "generation": 5, "aggregate-version": 6, "trigger": 7}
				if position, changed := positions[mode]; changed {
					args[position], want = "AAAAAAAAAAAAAAAAAAAABQ", 0
					if position == 5 || position == 6 {
						args[position] = "999"
					}
					if position == 7 {
						args[position] = strings.Repeat("0", 64)
					}
				}
				t.Logf("directory deletion source actual synthetic scope bindings=%v; all Go strings, including decimal generation/version", args)
				codecs := pgtype.NewMap()
				values, formats := make([][]byte, len(args)), make([]int16, len(args))
				for index, value := range args {
					if _, ok := value.(string); !ok {
						t.Fatal("directory deletion source Work scope argument is not a string", index)
					}
					formats[index] = pgtype.BinaryFormatCode
					values[index], err = codecs.Encode(oids[index], formats[index], value, make([]byte, 0))
					if err != nil {
						t.Fatal("encode exact directory deletion source Work primitive", index, err)
					}
				}
				withBulkMutationPlanTransaction(t, f.ctx, connection, func(tx pgx.Tx) {
					var samples [3]time.Duration
					for sample := range 4 {
						query := directorySyncPendingDeletionSQL
						if sample == 0 {
							query = "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + query
						}
						start := time.Now()
						reader := tx.Conn().PgConn().ExecParams(f.ctx, query, values, oids, formats, nil)
						// Read copies column descriptions only if there is a data row.
						// The Describe reply is available on the reader for misses too.
						fields := reader.FieldDescriptions()
						result := reader.Read()
						elapsed := time.Since(start)
						if result.Err != nil {
							t.Fatal("execute exact directory deletion source Work wire", result.Err)
						}
						if len(fields) != 1 || fields[0].Format != pgtype.TextFormatCode {
							t.Fatal("directory deletion source changed the Work text-result format")
						}
						if sample > 0 {
							samples[sample-1] = elapsed
							if fields[0].DataTypeOID != pgtype.BoolOID || len(result.Rows) != want {
								t.Fatal("directory deletion source changed the exact boolean hit/miss outcome", len(result.Rows), want)
							}
							for _, row := range result.Rows {
								if len(row) != 1 || string(row[0]) != "t" {
									t.Fatal("directory deletion source disclosed an unexpected result")
								}
							}
							continue
						}
						if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
							t.Fatal("missing exact directory deletion source plan")
						}
						plan := parseBulkQueryPlan(t, result.Rows[0][0])
						work := make(map[string]float64)
						lockNodes := 0
						var visit func(bulkQueryPlanNode)
						visit = func(node bulkQueryPlanNode) {
							if node.Relation == "connections" || node.Relation == "connection_delete_cascades" {
								work[node.Relation] += (node.Rows + node.Filtered) * node.Loops
								if node.Loops > 0 && (!strings.Contains(node.NodeType, "Index") || node.Index == "") {
									t.Fatalf("pending source lost indexed exact authority access: %s", plan.sanitized(t))
								}
							}
							if node.NodeType == "LockRows" {
								lockNodes++
								if node.Rows*node.Loops > 1 {
									t.Fatalf("pending source row locks exceeded one exact admission: %s", plan.sanitized(t))
								}
							}
							for _, child := range node.Plans {
								visit(child)
							}
						}
						visit(plan.Plan)
						for _, relation := range []string{"connections", "connection_delete_cascades"} {
							if examined, found := work[relation]; !found || examined > 1 {
								t.Fatalf("pending source lost examined-row bound <=1 on %s: %s", relation, plan.sanitized(t))
							}
						}
						if lockNodes == 0 || plan.Plan.Rows != float64(want) {
							t.Fatalf("pending source lost exact hit/miss or authoritative row locking: %s", plan.sanitized(t))
						}
						t.Logf("directory deletion source returned=%d examined=%v; sanitized Work plan=%s", want, work, plan.sanitized(t))
					}
					t.Logf("directory deletion source complete ExecParams client samples=%v; one exact SQL/sample, includes result transfer, excludes parameter encoding and begin/rollback", samples)
				})
			})
		}
	}
	t.Log("incremental new directory deletion source cost only: one locked exact SELECT/call, at most one examined row per authority relation and one target row locked; EXPLAIN warm-up plus three warm complete ExecParams client samples per case; all eight Work parameters use binary text OID 25 and nil result formats; all measured locks roll back; samples exclude pool acquisition, parameter encoding, fixture setup, begin/rollback, SSO cleanup and complete consumer latency; no predecessor query, concurrent-writer, cold-I/O, production-latency or rollout-cost claim")
}
