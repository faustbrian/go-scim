//go:build integration

package scimpostgres

import (
	"database/sql"
	"testing"
)

func TestManagedConnectionDeletionHoldMigrationPreservesAffirmativeHoldAndAllowsUnassessed(t *testing.T) {
	f := newNativeFixture(t)
	installManagedConnectionFixtureMigration(t, f)
	seedManagedDeletionMigrationConnection(t, f)
	for _, step := range managedDeletionFixtureMigrations(t, f) {
		applyManagedDeletionFixtureMigration(t, f, step)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,'AAAAAAAAAAAAAAAAAAAACA',credential_id,credential_digest,
 configuration_digest,version,state,expires_at,authority_version,organization_credential_version,
 'AAAAAAAAAAAAAAAAAAAACQ',effect_digest FROM scim.connections
 WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND organization_id='AAAAAAAAAAAAAAAAAAAAAg'
 AND provider_id='managed-provider' AND connection_id='AAAAAAAAAAAAAAAAAAAAAw'`); err != nil {
		t.Fatal("seed separate connection for unassessed admission", err)
	}
	const admit = `INSERT INTO scim.connection_delete_cascades
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,
 aggregate_version,manifest_version,required_consumers,trigger_event_id,trigger_schema_version,
 requested_at,deadline,legal_hold,state)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','managed-provider',$1,$2,1,$3,
 7,'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',repeat($5::text,64),1,
 '2026-11-30 04:00:00+00','2026-11-30 05:00:00+00',$4::boolean,'pending')`
	if _, err := f.pool.Raw().Exec(f.ctx, admit, "AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAABA", "AAAAAAAAAAAAAAAAAAAABQ", true, "a"); err != nil {
		t.Fatal("seed existing affirmative legal hold", err)
	}
	var unassessed *bool
	_, err := f.pool.Raw().Exec(f.ctx, admit, "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAACg", "AAAAAAAAAAAAAAAAAAAACw", unassessed, "b")
	if !managedMigrationSQLState(err, "23502") {
		t.Fatal("installed schema did not reject an unassessed legal hold before revision", err)
	}

	snapshot := func() string {
		t.Helper()
		var stored string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'held',(SELECT to_jsonb(d) FROM scim.connection_delete_cascades d WHERE command_id='AAAAAAAAAAAAAAAAAAAABQ'))::text`).Scan(&stored); err != nil {
			t.Fatal("snapshot installed rows and affirmative hold", err)
		}
		return stored
	}
	before := snapshot()
	steps, err := (ManagedConnectionDeletionHoldMigrationSource{Version: 46}).Load(f.ctx)
	if err != nil || len(steps) != 1 || steps[0].Version() != 46 || steps[0].DownSQL() != "" {
		t.Fatal("load one forward-only legal hold revision", err)
	}
	applyManagedDeletionFixtureMigration(t, f, steps[0])
	if snapshot() != before {
		t.Fatal("legal hold revision changed existing affirmative hold or installed connection rows")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, admit, "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAACg", "AAAAAAAAAAAAAAAAAAAACw", unassessed, "b"); err != nil {
		t.Fatal("revised schema rejected an explicit unassessed legal hold", err)
	}
	var held, unknown sql.NullBool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT legal_hold FROM scim.connection_delete_cascades WHERE command_id='AAAAAAAAAAAAAAAAAAAABQ'),
 (SELECT legal_hold FROM scim.connection_delete_cascades WHERE command_id='AAAAAAAAAAAAAAAAAAAACw')`).Scan(&held, &unknown)
	if err != nil || !held.Valid || !held.Bool || unknown.Valid {
		t.Fatal("affirmative and unassessed holds lost their distinct persisted meanings", held, unknown, err)
	}
	if snapshot() != before {
		t.Fatal("unassessed admission changed existing affirmative hold or installed connection rows")
	}
}
