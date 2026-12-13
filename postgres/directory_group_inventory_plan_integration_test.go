//go:build integration

package scimpostgres

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

// Measure warm native SQL only. The inventory journey separately exercises
// source authority, resource/member decoding and the final owner recheck.
func TestDirectoryGroupInventoryRepresentativePlans(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	created, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", "group-inventory-plan", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Inventory plan Group"}`))
	if err != nil {
		t.Fatal(err)
	}
	sparseConfig := f.config
	sparseConfig.Scope.ConnectionID = "group-inventory-plan-sparse"
	native, err := NewService(f.pool, sparseConfig, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := native.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal(err)
	}
	sparse, err := NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT source.tenant_id,source.organization_id,source.provider_id,'inventory-plan-neighbor-'||n,source.credential_id,source.credential_digest,source.configuration_digest,
 source.version,source.state,source.expires_at,source.authority_version,source.organization_credential_version,
 translate(rtrim(encode(decode(md5('group-inventory-plan-connection-'||n),'hex'),'base64'),'='),'+/','-_'),source.effect_digest
 FROM scim.connections source CROSS JOIN generate_series(1,1000) n
 WHERE source.tenant_id=$1 AND source.organization_id=$2 AND source.provider_id=$3 AND source.connection_id=$4`, scopeArgs(f.config.Scope)...); err != nil {
		t.Fatal("seed neighboring source authority rows", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.groups
 (tenant_id,organization_id,provider_id,connection_id,resource_id,resource,generation,deleted_at,command_id,effect_digest)
 SELECT source.tenant_id,source.organization_id,source.provider_id,
 CASE WHEN n<=4000 THEN source.connection_id ELSE $2 END,
 translate(rtrim(encode(decode(md5('group-inventory-plan-resource-'||n),'hex'),'base64'),'='),'+/','-_'),
 CASE WHEN mod(n,9)=0 THEN convert_to('null','UTF8') ELSE source.resource END,
 CASE WHEN mod(n,9)=0 THEN 2 ELSE 1 END,
 CASE WHEN mod(n,9)=0 THEN now() END,
 translate(rtrim(encode(decode(md5('group-inventory-plan-command-'||n),'hex'),'base64'),'='),'+/','-_'),source.effect_digest
 FROM scim.groups source CROSS JOIN generate_series(1,4003) n WHERE source.resource_id=$1`, groupID(t, created), sparseConfig.Scope.ConnectionID); err != nil {
		t.Fatal("seed retained groups in distinct connections", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE scim.groups; ANALYZE scim.connections`); err != nil {
		t.Fatal(err)
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	if _, err := connection.Exec(f.ctx, `SET statement_timeout='5s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s, 4004 retained groups across two scoped connections with tombstones and 1000 neighboring authority rows; fresh statistics", engine)
	for _, query := range []struct{ name, sql string }{{"group-inventory-size", directoryGroupInventoryPreflightSQL}, {"group-inventory-read", directoryGroupInventoryReadSQL}} {
		desc, err := connection.Conn().Prepare(f.ctx, query.name, query.sql)
		if err != nil || len(desc.ParamOIDs) != 13 || desc.ParamOIDs[12] != 20 {
			t.Fatalf("%s did not bind the typed native cap: %v", query.name, err)
		}
		t.Logf("%s actual parameter OIDs=%v; SQL=%s", query.name, desc.ParamOIDs, query.sql)
		for _, tc := range []struct {
			name            string
			service         *GroupsService
			limit, examined int
			stale           bool
		}{{"overfull", groups, 17, 17, false}, {"short", sparse, 4, 3, false}, {"stale-source", groups, 17, 0, true}} {
			t.Run(query.name+"/"+tc.name, func(t *testing.T) {
				observed, err := tc.service.ObserveDirectorySource(f.ctx, tc.service.native.config().Scope)
				if err != nil {
					t.Fatal(err)
				}
				bindings, err := observed.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				args := append(directorySourceReadArguments(tc.service.native, bindings, observed.admission), tc.limit)
				if tc.stale {
					args[4] = "0"
				}
				var elapsed [3]time.Duration
				for i := range elapsed {
					started := time.Now()
					var raw []byte
					if err := connection.QueryRow(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) `+query.sql, args...).Scan(&raw); err != nil {
						t.Fatal(err)
					}
					elapsed[i] = time.Since(started)
					assertDirectoryGroupInventoryBound(t, raw, tc.examined, tc.stale)
					if i == 0 {
						t.Logf("examined=%d plan=%s", tc.examined, parseBulkQueryPlan(t, raw).sanitized(t))
					}
				}
				t.Logf("warm exact SQL plan client timings=%v; excludes scope and result classification", elapsed)
			})
		}
	}
}

func assertDirectoryGroupInventoryBound(t *testing.T, raw []byte, expected int, stale bool) {
	t.Helper()
	var plans []struct{ Plan rootSnapshotPlanNode }
	if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode native Group plan", err)
	}
	var rows float64
	indexed := false
	authority := false
	var visit func(rootSnapshotPlanNode)
	visit = func(n rootSnapshotPlanNode) {
		if n.Relation == "connections" && n.Loops > 0 {
			if n.Index != "connections_pkey" || n.Loops != 1 || n.Rows+n.Filtered+n.Rechecked > 1 {
				t.Fatal("Group query did not bind one exact source authority row", n.Node, n.Index)
			}
			authority = true
		}
		if n.Relation == "groups" && n.Loops > 0 {
			if stale || n.Index != "groups_pkey" || n.Loops != 1 || n.Filtered != 0 || n.Rechecked != 0 {
				t.Fatal("Group query did not use an exact active source range", n.Node, n.Index)
			}
			for _, col := range []string{"tenant_id", "organization_id", "provider_id", "connection_id"} {
				if !strings.Contains(n.Condition, col) {
					t.Fatal("Group query lost scope dimension", col)
				}
			}
			indexed, rows = true, rows+n.Rows
		}
		for _, child := range n.Plans {
			visit(child)
		}
	}
	visit(plans[0].Plan)
	if !authority || indexed == stale || rows != float64(expected) {
		t.Fatal("Group query inspected unexpected rows", indexed, rows, expected)
	}
}
