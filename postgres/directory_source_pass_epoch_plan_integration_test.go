//go:build integration

package scimpostgres

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDirectorySourcePassEpochLockedPointPlan(t *testing.T) {
	f, _ := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT source.tenant_id,source.organization_id,source.provider_id,'pass-epoch-neighbor-'||n,source.credential_id,source.credential_digest,source.configuration_digest,
 source.version,source.state,source.expires_at,source.authority_version,source.organization_credential_version,
 translate(rtrim(encode(decode(md5('pass-epoch-command-'||n),'hex'),'base64'),'='),'+/','-_'),source.effect_digest
 FROM scim.connections source CROSS JOIN generate_series(1,3000) n
 WHERE source.tenant_id=$1 AND source.organization_id=$2 AND source.provider_id=$3 AND source.connection_id=$4`, scopeArgs(f.config.Scope)...); err != nil {
		t.Fatal("seed neighboring source connections", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE scim.connections`); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `SELECT 1 FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 FOR UPDATE`, scopeArgs(f.config.Scope)...); err != nil {
		t.Fatal("hold the existing native connection owner lock", err)
	}
	for _, mode := range []string{"exact source", "missing source"} {
		arguments := scopeArgs(f.config.Scope)
		if mode == "missing source" {
			arguments[3] = "pass-epoch-no-such-source"
		}
		var elapsed time.Duration
		for range 8 {
			var wire []byte
			start := time.Now()
			if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+directorySourcePassEpochReadSQL, arguments...).Scan(&wire); err != nil {
				t.Fatal("measure locked source epoch point read", err)
			}
			elapsed += time.Since(start)
			var explain []struct{ Plan rootSnapshotPlanNode }
			if json.Unmarshal(wire, &explain) != nil || len(explain) != 1 {
				t.Fatal("invalid epoch comparison plan")
			}
			examined, indexed, sequential := explain[0].Plan.resourceWork("connections")
			if !indexed || sequential || examined > 1 {
				t.Fatal("epoch comparison exceeded the exact locked parent point", mode, examined, indexed, sequential)
			}
		}
		t.Logf("%s: 3001 source connections; 8 warm sequential point comparisons total client=%s; at most one indexed parent row; lock already held, excludes concurrent load and source authorization", mode, elapsed)
	}
}
