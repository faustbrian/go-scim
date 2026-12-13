//go:build integration

package scimpostgres

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDirectorySourceEpochRepresentativePointPlans(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	created := createDirectoryInventoryGroup(t, f, groups, "EpochPlanGroup", "")
	id := groupID(t, created)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT source.tenant_id,source.organization_id,source.provider_id,'epoch-plan-neighbor-'||n,source.credential_id,source.credential_digest,source.configuration_digest,
 source.version,source.state,source.expires_at,source.authority_version,source.organization_credential_version,
 translate(rtrim(encode(decode(md5('epoch-plan-connection-'||n),'hex'),'base64'),'='),'+/','-_'),source.effect_digest
 FROM scim.connections source CROSS JOIN generate_series(1,3000) n
 WHERE source.tenant_id=$1 AND source.organization_id=$2 AND source.provider_id=$3 AND source.connection_id=$4`, scopeArgs(f.config.Scope)...); err != nil {
		t.Fatal("seed neighboring source authority rows", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE scim.connections`); err != nil {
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
	// The unchanged scoped projection statement is measured before and after the
	// optional schema activation. All synthetic changes roll back per sample.
	mutation := `UPDATE scim.groups SET generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`
	arguments := append(scopeArgs(f.config.Scope), id)
	for _, activated := range []bool{false, true} {
		if activated {
			installDirectorySourceEpoch(t, f)
		}
		var elapsed time.Duration
		var triggerTime float64
		for range 8 {
			tx, err := connection.Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			// Native projection owners take this exact parent lock before writing.
			if _, err := tx.Exec(f.ctx, `SELECT 1 FROM scim.connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 FOR UPDATE`, scopeArgs(f.config.Scope)...); err != nil {
				_ = tx.Rollback(f.ctx)
				t.Fatal(err)
			}
			var wire []byte
			start := time.Now()
			err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+mutation, arguments...).Scan(&wire)
			elapsed += time.Since(start)
			rollback := tx.Rollback(f.ctx)
			if err != nil || rollback != nil {
				t.Fatal("measure rolled-back native projection statement", err, rollback)
			}
			var explain []struct {
				Triggers []struct {
					Name  string `json:"Trigger Name"`
					Time  float64
					Calls int
				}
			}
			if json.Unmarshal(wire, &explain) != nil || len(explain) != 1 {
				t.Fatal("invalid mutation plan")
			}
			calls := 0
			for _, trigger := range explain[0].Triggers {
				if trigger.Name == "scim_group_directory_source_epoch" {
					triggerTime += trigger.Time
					calls += trigger.Calls
				}
			}
			if activated && calls != 1 || !activated && calls != 0 {
				t.Fatal("projection did not execute exactly its installed source-epoch increment", activated, calls)
			}
		}
		t.Logf("epoch activated=%t: 8 warm sequential rolled-back projection statements, total client=%s, source trigger=%0.3fms; existing parent lock acquired before timing", activated, elapsed, triggerTime)
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := observed.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	args := directorySourceReadArguments(groups.native, bindings, observed.admission)
	prepared, err := connection.Conn().Prepare(f.ctx, "source-epoch-native-read", directorySourceEpochReadSQL)
	if err != nil || len(prepared.ParamOIDs) != 12 || prepared.ParamOIDs[11] != 1184 {
		t.Fatal("native source read did not preserve typed source bindings", err)
	}
	t.Logf("PostgreSQL %s; 3001 connections, one selected source; native read parameter OIDs=%v; normal planner, fresh statistics, warm sequential samples; excludes policy/admission/network and concurrent production load", engine, prepared.ParamOIDs)
	for _, mode := range []string{"exact source", "missing source", "changed connection generation"} {
		selected := append([]any(nil), args...)
		if mode == "missing source" {
			selected[3] = "epoch-no-such-source"
		} else if mode == "changed connection generation" {
			selected[4] = "2"
		}
		var elapsed time.Duration
		for range 8 {
			var wire []byte
			start := time.Now()
			if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+directorySourceEpochReadSQL, selected...).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			elapsed += time.Since(start)
			var explain []struct{ Plan rootSnapshotPlanNode }
			if json.Unmarshal(wire, &explain) != nil || len(explain) != 1 {
				t.Fatal("invalid source epoch read plan")
			}
			examined, indexed, sequential := explain[0].Plan.resourceWork("connections")
			if !indexed || sequential || examined > 2 {
				t.Fatal("source epoch read exceeded exact parent point work", mode, examined, indexed, sequential)
			}
		}
		t.Logf("%s: 8 warm point reads total client=%s; at most two indexed parent-row visits, no projection-table read", mode, elapsed)
	}
	requireDirectorySourceEpoch(t, f, groups, 1)
}
