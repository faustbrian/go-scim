//go:build integration

package scimpostgres

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryGroupInventoryPageRepresentativeKeysetPlans(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	user, _ := createDirectoryObservedUser(t, f, "GroupPagePlanMember")
	template := createDirectoryInventoryGroup(t, f, groups, "GroupPagePlanTemplate", `,"members":[{"type":"User","value":"`+user.ResourceID+`"}]`)
	sparseConfig := f.config
	sparseConfig.Scope.ConnectionID = "group-page-plan-sparse"
	sparseNative, err := NewService(f.pool, sparseConfig, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sparseNative.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal(err)
	}
	sparse, err := NewGroupsService(sparseNative, 0)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	// Seed before epoch activation: its new baseline is not mutation history.
	// Retain the same backend for the bounded temporary seed and its insert.
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s';
 CREATE TEMP TABLE group_page_plan_rows AS
 SELECT n,CASE WHEN n<=8192 THEN 'connection-a' ELSE 'group-page-plan-sparse' END::text AS connection_id,
 translate(rtrim(encode(decode(md5('group-page-plan-resource-'||n),'hex'),'base64'),'='),'+/','-_') AS resource_id,
 translate(rtrim(encode(decode(md5('group-page-plan-command-'||n),'hex'),'base64'),'='),'+/','-_') AS command_id
 FROM generate_series(1,8200) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `INSERT INTO scim.groups
 (tenant_id,organization_id,provider_id,connection_id,resource_id,resource,generation,deleted_at,command_id,effect_digest)
 SELECT s.tenant_id,s.organization_id,s.provider_id,p.connection_id,p.resource_id,
 CASE WHEN mod(p.n,11)=0 THEN convert_to('null','UTF8') ELSE
 convert_to(jsonb_set(convert_from(s.resource,'UTF8')::jsonb,'{ID}',to_jsonb(p.resource_id))::text,'UTF8') END,
 CASE WHEN mod(p.n,11)=0 THEN 2 ELSE 1 END,
 CASE WHEN mod(p.n,11)=0 THEN now() END,p.command_id,s.effect_digest
 FROM scim.groups s CROSS JOIN group_page_plan_rows p WHERE s.resource_id=$1`, groupID(t, template)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE scim.groups; ANALYZE scim.connections`); err != nil {
		t.Fatal(err)
	}
	installDirectorySourceEpoch(t, f)
	var deep, last, engine string
	if err := connection.QueryRow(f.ctx, `SELECT resource_id FROM scim.groups WHERE connection_id=$1 ORDER BY resource_id OFFSET 7000 LIMIT 1`, f.config.Scope.ConnectionID).Scan(&deep); err != nil {
		t.Fatal(err)
	}
	if err := connection.QueryRow(f.ctx, `SELECT max(resource_id) FROM scim.groups WHERE connection_id=$1`, f.config.Scope.ConnectionID).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; 8201 retained Groups: dense source=8193, sparse source=8; direct User reference in live rows, explicit tombstones every eleventh generated row; normal planner/fresh statistics; warm sequential statement samples, no concurrent writer; excludes policy/admission, decoding and production workload", engine)
	for _, query := range []struct{ name, sql string }{{"group-page-preflight", directoryGroupInventoryPagePreflightSQL}, {"group-page-read", directoryGroupInventoryPageReadSQL}} {
		prepared, err := connection.Conn().Prepare(f.ctx, query.name, query.sql)
		if err != nil || len(prepared.ParamOIDs) != 15 || prepared.ParamOIDs[12] != 1700 || prepared.ParamOIDs[13] != 25 || prepared.ParamOIDs[14] != 20 {
			t.Fatal("native epoch/keyset/row budget binding types changed", query.name, err)
		}
		t.Logf("%s parameter OIDs=%v; actual SQL=%s", query.name, prepared.ParamOIDs, query.sql)
		for _, test := range []struct {
			name, after string
			source      *GroupsService
			changed     bool
			limit       int
		}{
			{"dense first", "", groups, false, 32},
			{"dense deep successor", deep, groups, false, 32},
			{"terminal keyset", last, groups, false, 32},
			{"one-row cap", deep, groups, false, 1},
			{"sparse source", "", sparse, false, 32},
			{"changed epoch", deep, groups, true, 32},
		} {
			observed, err := test.source.ObserveDirectorySource(f.ctx, test.source.native.config().Scope)
			if err != nil {
				t.Fatal(err)
			}
			bindings, err := observed.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			epoch, err := test.source.ReadDirectorySourceEpoch(f.ctx, observed)
			if err != nil {
				t.Fatal(err)
			}
			if test.changed {
				epoch.Revision++
			}
			args := append(directorySourceReadArguments(test.source.native, bindings, observed.admission), strconv.FormatUint(epoch.Revision, 10), test.after, test.limit)
			var elapsed time.Duration
			for range 8 {
				var wire []byte
				start := time.Now()
				if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				elapsed += time.Since(start)
				var explain []struct{ Plan rootSnapshotPlanNode }
				if json.Unmarshal(wire, &explain) != nil || len(explain) != 1 {
					t.Fatal("invalid Group page plan")
				}
				examined, indexed, sequential := explain[0].Plan.resourceWork("groups")
				if !indexed || sequential || examined > float64(test.limit) {
					t.Fatal("Group keyset scanned an earlier prefix or exceeded row budget", query.name, test.name, examined, indexed, sequential)
				}
			}
			t.Logf("%s / %s: 8 warm samples total client=%s, examined Group rows <=%d with full-scope keyset index", query.name, test.name, elapsed, test.limit)
		}
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 32, Bytes: f.config.Limits.SnapshotBytes}
	page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
	if err != nil || len(page.Groups) != 32 || page.Complete || page.Next == (DirectoryGroupInventoryPageCursor{}) {
		t.Fatal("native bounded Group page on populated source", err)
	}
	if old, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, budget); err != nil || old.Complete || old.Groups != nil {
		t.Fatal("legacy all-or-over-budget Group reader changed", err)
	}
}
