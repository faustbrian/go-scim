//go:build integration

package scimpostgres

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestManagedConnectionDeletionStandalonePreparationInventoryRepresentativePlans(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	var err error
	v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select native preparation provenance", err)
	}
	create := func(name string) ConnectionCreateResult {
		t.Helper()
		created, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "inventory-plan", name))
		if err != nil {
			t.Fatal("create native inventory-plan connection", err)
		}
		return created
	}
	target, sibling := create("inventory-plan-target"), create("inventory-plan-sibling")
	targetPatch := commitManagedDeletionStandalonePatch(t, v, target, "inventory-plan-target")
	siblingPatch := commitManagedDeletionStandalonePatch(t, v, sibling, "inventory-plan-sibling")
	seedManagedStandalonePreparationInventoryPlanRows(t, v, targetPatch.command, siblingPatch.command)
	retireManagedDeletionBulkPreparationScope(t, v, target)
	v.finishPrerequisites(t)
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "inventory-plan-held")
	clear := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "inventory-plan-clear")
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clear.Revision}
	selected, err := v.base.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal(err)
	}
	selected, err = selected.WithUnstartedStandalonePatchPreparationRetirement()
	if err != nil {
		t.Fatal(err)
	}
	selected, err = selected.WithConnectionDeletionStandalonePreparationDisposition(managedHistoricalStandalonePreparationPolicy(v, clear))
	if err != nil {
		t.Fatal(err)
	}

	acquired, err := v.f.pool.Raw().Acquire(v.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer acquired.Release()
	connection := acquired.Conn()
	if _, err := connection.Exec(v.f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal("bound inventory-plan statements", err)
	}
	seedManagedDeletionBulkPlanAdmissions(t, v.f, connection, v.scope)
	if tag, err := connection.Exec(v.f.ctx, `INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT c.tenant_id,c.organization_id,c.provider_id,c.connection_id,m.mappings,m.deprovision_policy
 FROM scim.managed_connections m JOIN scim.connections c USING(tenant_id,organization_id,provider_id)
 JOIN generate_series(1,2000) fixture(n) ON c.connection_id=translate(rtrim(encode(
  decode(md5('bulk-drain-connection-'||fixture.n),'hex'),'base64'),'='),'+/','-_')
 WHERE m.connection_id=$1`, string(v.scope.Connection.ProviderConnectionID)); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("populate storage-only sibling managed projections without admission receipts", err)
	}
	if tag, err := connection.Exec(v.f.ctx, `INSERT INTO scim.connection_delete_hold_decisions
 (cascade_id,generation,revision,command_id,state,authority_digest,reason_code,recorded_at)
 SELECT d.cascade_id,d.generation,1,translate(rtrim(encode(
  decode(md5('standalone-inventory-plan-hold-'||fixture.n),'hex'),'base64'),'='),'+/','-_'),
 'held',sha256(convert_to('isolated-hold-plan-distractor','UTF8')),'fixture-hold',statement_timestamp()
 FROM scim.connection_delete_cascades d
 JOIN generate_series(1,2000) fixture(n) ON d.connection_id=translate(rtrim(encode(
  decode(md5('bulk-drain-connection-'||fixture.n),'hex'),'base64'),'='),'+/','-_')
 WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.provider_id=$3`, string(v.scope.Connection.TenantID),
		string(v.scope.Connection.OrganizationID), string(v.scope.Connection.ProviderID)); err != nil || tag.RowsAffected() != 2000 {
		t.Fatal("populate unrelated held-only history for the latest-hold seek", err)
	}
	if _, err := connection.Exec(v.f.ctx, `ANALYZE identity.request_key_mappings; ANALYZE scim.managed_connections;
 ANALYZE scim.connection_delete_hold_decisions`); err != nil {
		t.Fatal("collect inventory-plan statistics", err)
	}
	logManagedStandalonePreparationInventoryPlanContext(t, v, connection)
	prepareManagedPointQuery(t, v.f.nativeFixture, connection, "standalone-preparation-inventory",
		observeConnectionDeletionStandalonePreparationsSQL, []uint32{25, 25, 25, 25, 25, 1700, 1700, 25, 20, 17, 20, 25})
	ordered := managedStandalonePreparationInventoryPlanCommands(t, v, connection)
	if len(ordered) != 4001 {
		t.Fatal("representative inventory lost native original or annotated target density", len(ordered))
	}
	before := snapshotManagedStandalonePreparationInventoryPlanRows(t, v, connection)
	for _, item := range []struct {
		name  string
		after identity.CommandID
		limit uint16
		start int
	}{
		{"first-minimum", "", 1, 0},
		{"first-maximum", "", 32, 0},
		{"deep-maximum", ordered[len(ordered)-35], 32, len(ordered) - 34},
		{"sparse-tail", ordered[len(ordered)-2], 32, len(ordered) - 1},
		{"exhausted-minimum", ordered[len(ordered)-1], 1, len(ordered)},
		{"exhausted-maximum", ordered[len(ordered)-1], 32, len(ordered)},
	} {
		t.Run(item.name, func(t *testing.T) {
			end := min(item.start+int(item.limit)+1, len(ordered))
			measureManagedStandalonePreparationInventoryPlan(t, v, connection, selected, scope, item.after, item.limit,
				standalonePreparationInventoryPlanArgs(scope, item.after, item.limit), ordered[item.start:end], true)
		})
	}
	for position := range 9 {
		t.Run("stale-scope-binding-"+strconv.Itoa(position), func(t *testing.T) {
			args := standalonePreparationInventoryPlanArgs(scope, "", 32)
			args[position] = "AAAAAAAAAAAAAAAAAAAABQ"
			if position == 5 || position == 6 {
				args[position] = "999"
			} else if position == 7 {
				args[position] = strings.Repeat("0", 64)
			} else if position == 8 {
				args[position] = int64(held.Revision)
			}
			measureManagedStandalonePreparationInventoryPlan(t, v, connection, nil, scope, "", 32, args, nil, false)
		})
	}
	stale := scope
	stale.HoldRevision = held.Revision
	if page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, stale, "", 32); !errors.As(err, new(identity.ForbiddenError)) || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
		t.Fatal("stale real held revision appeared as a successful empty inventory", err)
	}
	for _, limit := range []uint16{0, 33} {
		if page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, scope, "", limit); !errors.As(err, new(identity.InvalidInputError)) || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
			t.Fatal("invalid page limit reached inventory or appeared exhausted", err)
		}
	}
	if after := snapshotManagedStandalonePreparationInventoryPlanRows(t, v, connection); after != before {
		t.Fatal("inventory measurements changed retained custody, journals, admissions or holds")
	}
	t.Log("new query, no predecessor: incremental one-statement cost and full public observation measured separately; annotated storage-only mappings carry opaque 512-byte input and no command/disposition/cleanup authority; fresh statistics, normal planner, warm sequential isolated samples. Cold I/O, concurrent load, production skew/latency and complete dispatch/disposal cost remain unmeasured")
}

func seedManagedStandalonePreparationInventoryPlanRows(t *testing.T, v *managedDeletionVerifierFixture, target, sibling identity.CommandID) {
	t.Helper()
	// The native guard requires an active connection for new annotated custody.
	// Seed before retirement; never disable it or rewrite immutable provenance.
	for _, command := range []identity.CommandID{target, sibling} {
		raw, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal(err)
		}
		if tag, err := v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO identity.request_key_mappings
 (namespace,tenant_id,actor_id,actor_kind,method,route_id,key_digest,command_id,fingerprint,fingerprint_key_version,safe_fields,
 request_preparation_identity,request_preparation_ciphertext,scim_preparation_organization_id,scim_preparation_provider_id,
 scim_preparation_connection_id,scim_preparation_profile,scim_preparation_policy_version)
 SELECT namespace,tenant_id,actor_id,actor_kind,method,route_id,
 sha256(convert_to('inventory-plan-key-'||encode(command_id,'hex')||'-'||n,'UTF8')),
 decode(md5('inventory-plan-command-'||encode(command_id,'hex')||'-'||n),'hex'),
 fingerprint,fingerprint_key_version,safe_fields,request_preparation_identity,decode(repeat('a5',512),'hex'),
 scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
 scim_preparation_profile,scim_preparation_policy_version
 FROM identity.request_key_mappings CROSS JOIN generate_series(1,4000) n WHERE command_id=$1`, raw); err != nil || tag.RowsAffected() != 4000 {
			t.Fatal("seed opaque storage-only scoped inputs under the installed native guard", err)
		}
	}
}

func standalonePreparationInventoryPlanArgs(scope ConnectionDeletionStandalonePreparationInventoryScope, after identity.CommandID, limit uint16) []any {
	cursor := []byte{}
	if after != "" {
		cursor, _ = base64.RawURLEncoding.DecodeString(string(after))
	}
	return append(scope.Inventory.args(), int64(scope.HoldRevision), cursor, int64(limit)+1, managedConnectionStandalonePreparationGuardSQL)
}

func managedStandalonePreparationInventoryPlanCommands(t *testing.T, v *managedDeletionVerifierFixture, connection *pgx.Conn) []identity.CommandID {
	t.Helper()
	rows, err := connection.Query(v.f.ctx, `SELECT command_id FROM identity.request_key_mappings
 WHERE tenant_id=$1 AND scim_preparation_organization_id=$2 AND scim_preparation_provider_id=$3
 AND scim_preparation_connection_id=$4 AND scim_preparation_profile IS NOT NULL
 AND request_preparation_ciphertext IS NOT NULL ORDER BY command_id`, v.scope.args()[:4]...)
	if err != nil {
		t.Fatal("read independently scoped inventory-order oracle", err)
	}
	defer rows.Close()
	var ordered []identity.CommandID
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatal("invalid storage-only command fixture", err)
		}
		ordered = append(ordered, command)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return ordered
}

func logManagedStandalonePreparationInventoryPlanContext(t *testing.T, v *managedDeletionVerifierFixture, connection *pgx.Conn) {
	t.Helper()
	var engine, metadata string
	var total, target, sibling, commands int64
	if err := connection.QueryRow(v.f.ctx, `SELECT version(),
 (SELECT jsonb_agg(jsonb_build_array(c.oid::regclass::text,
 (SELECT jsonb_agg(jsonb_build_array(a.attname,format_type(a.atttypid,a.atttypmod))) FROM pg_attribute a
 WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped),
 (SELECT jsonb_agg(pg_get_indexdef(i.indexrelid)) FROM pg_index i WHERE i.indrelid=c.oid AND i.indisvalid AND i.indisready)))::text
 FROM pg_class c WHERE c.oid IN('identity.request_key_mappings'::regclass,'scim.connections'::regclass,
 'scim.managed_connections'::regclass,'scim.connection_delete_cascades'::regclass,'scim.connection_delete_hold_decisions'::regclass)),
 count(*),count(*) FILTER(WHERE scim_preparation_connection_id=$1),
 count(*) FILTER(WHERE scim_preparation_connection_id<>$1),
 (SELECT count(*) FROM identity.commands)
 FROM identity.request_key_mappings`, string(v.scope.Connection.ProviderConnectionID)).Scan(&engine, &metadata, &total, &target, &sibling, &commands); err != nil {
		t.Fatal("capture actual inventory engine, column types, indexes and distribution", err)
	}
	if target != 4001 || sibling != 4001 || total < 8002 || commands >= 8000 {
		t.Fatal("representative storage fixture lost scoped skew or invented native commands", total, target, sibling, commands)
	}
	t.Logf("%s; mappings=%d annotated target=%d same-provider sibling=%d native command rows=%d; 2000 unrelated pending admissions and managed projections, two real target hold revisions; actual schema=%s", engine, total, target, sibling, commands, metadata)
}

func snapshotManagedStandalonePreparationInventoryPlanRows(t *testing.T, v *managedDeletionVerifierFixture, connection *pgx.Conn) [4]string {
	t.Helper()
	var snapshot [4]string
	for i, relation := range []string{"identity.request_key_mappings", "identity.commands", "scim.connection_delete_cascades", "scim.connection_delete_hold_decisions"} {
		if err := connection.QueryRow(v.f.ctx, `SELECT md5(string_agg(digest,'' ORDER BY digest))
 FROM (SELECT md5(to_jsonb(r)::text) digest FROM `+relation+` r) contents`).Scan(&snapshot[i]); err != nil {
			t.Fatal("snapshot retained inventory and immutable native history", err)
		}
	}
	return snapshot
}

func measureManagedStandalonePreparationInventoryPlan(t *testing.T, v *managedDeletionVerifierFixture, connection *pgx.Conn,
	selected *ManagedConnectionService, scope ConnectionDeletionStandalonePreparationInventoryScope, after identity.CommandID,
	limit uint16, args []any, expected []identity.CommandID, admitted bool,
) {
	t.Helper()
	var wire []byte
	if err := connection.QueryRow(v.f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+observeConnectionDeletionStandalonePreparationsSQL, args...).Scan(&wire); err != nil {
		t.Fatal("explain exact native inventory query", err)
	}
	requireManagedStandalonePreparationInventoryPlan(t, wire, int(limit)+1, admitted)
	var sqlSamples, operationSamples [3]time.Duration
	for sample := range sqlSamples {
		start := time.Now()
		rows, err := connection.Query(v.f.ctx, observeConnectionDeletionStandalonePreparationsSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		var actual []identity.CommandID
		count := 0
		for rows.Next() {
			var ready, allowed bool
			var raw []byte
			if err := rows.Scan(&ready, &allowed, &raw); err != nil || !ready || allowed != admitted {
				rows.Close()
				t.Fatal("inventory lost readiness/admission distinction", err, ready, allowed)
			}
			count++
			if raw != nil {
				actual = append(actual, identity.CommandID(base64.RawURLEncoding.EncodeToString(raw)))
			}
		}
		rows.Close()
		sqlSamples[sample] = time.Since(start)
		if rows.Err() != nil || count != max(1, len(expected)) || !slices.Equal(actual, expected) {
			t.Fatal("inventory changed exact known matches, exclusive order or sentinel", rows.Err(), count)
		}
		if selected != nil {
			want := expected[:min(len(expected), int(limit))]
			var next identity.CommandID
			if len(expected) > int(limit) {
				next = want[len(want)-1]
			}
			start := time.Now()
			page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, scope, after, limit)
			operationSamples[sample] = time.Since(start)
			if err != nil || !slices.Equal(page.OriginalCommandIDs, want) || page.NextAfter != next {
				t.Fatal("public inventory changed the measured query's page contract", err)
			}
		}
	}
	t.Logf("Go bindings=string,string,string,string,string,string,string,string,int64,[]byte,int64,string; returned commands=%d (lookahead included), admitted=%t; SQL client samples=%v; public observation samples=%v (zero means not invoked for mutated raw bindings); each invocation is one SELECT. SQL excludes pool acquisition; public samples include it; both exclude fixture setup", len(expected), admitted, sqlSamples, operationSamples)
}

func requireManagedStandalonePreparationInventoryPlan(t *testing.T, wire []byte, lookahead int, admitted bool) {
	t.Helper()
	var explained []struct{ Plan rootSnapshotPlanNode }
	if err := json.Unmarshal(wire, &explained); err != nil || len(explained) != 1 {
		t.Fatal("decode inventory measured access paths", err)
	}
	plan := parseBulkQueryPlan(t, wire)
	work := make(map[string]float64)
	scopedSeek := false
	var visit func(rootSnapshotPlanNode)
	visit = func(node rootSnapshotPlanNode) {
		if node.Loops > 0 && slices.Contains([]string{"request_key_mappings", "connections", "managed_connections", "connection_delete_cascades", "connection_delete_hold_decisions"}, node.Relation) {
			examined := (node.Rows + node.Filtered + node.Rechecked) * node.Loops
			work[node.Relation] += examined
			if node.Index == "" || !strings.Contains(node.Node, "Index") {
				t.Fatalf("inventory traversed %s without an index boundary: %s", node.Relation, plan.sanitized(t))
			}
			if node.Relation == "request_key_mappings" {
				if node.Index != "identity_scim_preparation_live_scope" || node.Loops != 1 ||
					!strings.Contains(node.Condition, ">") || !strings.Contains(node.Condition, "<=") {
					t.Fatalf("inventory lost exclusive seek or connection-prefix upper bound: %s", plan.sanitized(t))
				}
				for _, key := range []string{"tenant_id", "scim_preparation_organization_id", "scim_preparation_provider_id", "scim_preparation_connection_id", "command_id"} {
					if !strings.Contains(node.Condition, key) {
						t.Fatal("inventory applied a scope or cursor only after traversing the index", key, plan.sanitized(t))
					}
				}
				scopedSeek = true
			} else if examined > 1 {
				t.Fatal("inventory admission or latest-hold lookup exceeded one examined row", plan.sanitized(t))
			}
		}
		for _, child := range node.Plans {
			visit(child)
		}
	}
	visit(explained[0].Plan)
	if work["request_key_mappings"] > float64(lookahead) || admitted && !scopedSeek || !admitted && scopedSeek {
		t.Fatal("inventory result limit failed to bound examined mappings or denied scope performed custody work", work, plan.sanitized(t))
	}
	// Returned rows and examined tuples are separate: an empty admitted page
	// still needs the indexed tuple upper bound to avoid scanning siblings.
	if plan.Plan.Rows > float64(lookahead) || plan.Plan.Rows < 1 {
		t.Fatal("inventory lost bounded lookahead or denial/empty sentinel", plan.sanitized(t))
	}
	t.Logf("normal-planner examined application tuples=%v (mapping bound=%d, each admission/hold relation bound=1); sanitized plan=%s", work, lookahead, plan.sanitized(t))
}
