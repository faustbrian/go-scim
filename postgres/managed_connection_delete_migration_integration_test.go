//go:build integration

package scimpostgres

import (
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

func TestManagedConnectionDeletionMigrationPreservesInstalledConnections(t *testing.T) {
	f := newNativeFixture(t)
	userID := createNativeNamed(t, f, "BeforeConnectionDeletion", "Retained profile")
	installManagedConnectionFixtureMigration(t, f)
	seedManagedDeletionMigrationConnection(t, f)

	snapshot := func() string {
		t.Helper()
		var stored string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m))::text`).Scan(&stored); err != nil {
			t.Fatal("snapshot installed configured and managed connections", err)
		}
		return stored
	}
	before := snapshot()
	steps := managedDeletionFixtureMigrations(t, f)
	const pending = `UPDATE scim.connections SET state='deletion-pending'
 WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND organization_id='AAAAAAAAAAAAAAAAAAAAAg'
 AND provider_id='managed-provider' AND connection_id='AAAAAAAAAAAAAAAAAAAAAw'`
	if _, err := f.pool.Raw().Exec(f.ctx, pending); !managedMigrationSQLState(err, "23514") {
		t.Fatal("installed state check accepted deletion-pending before expansion", err)
	}

	applyManagedDeletionFixtureMigration(t, f, steps[0])
	assertEmptyAdmission := func() {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_cascades`).Scan(&count); err != nil || count != 0 {
			t.Fatal("migration enrolled an existing connection for deletion", count, err)
		}
	}
	assertEmptyAdmission()
	if _, err := f.pool.Raw().Exec(f.ctx, pending); !managedMigrationSQLState(err, "23514") {
		t.Fatal("admission phase expanded the installed state check", err)
	}
	if snapshot() != before {
		t.Fatal("admission phase changed installed credential, state, generation or managed metadata")
	}

	assertStateValidation := func(want bool) {
		t.Helper()
		var validated bool
		var count int
		err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),COALESCE(bool_and(convalidated),false)
 FROM pg_constraint WHERE conrelid='scim.connections'::regclass AND contype='c'
 AND position('deletion-pending' IN pg_get_constraintdef(oid)) > 0`).Scan(&count, &validated)
		if err != nil || count != 1 || validated != want {
			t.Fatal("connection state expansion and validation were not separate phases", count, validated, err)
		}
	}
	applyManagedDeletionFixtureMigration(t, f, steps[1])
	assertStateValidation(false)
	if snapshot() != before {
		t.Fatal("metadata-only state expansion changed existing connection rows")
	}
	if changed, err := f.pool.Raw().Exec(f.ctx, pending); err != nil || changed.RowsAffected() != 1 {
		t.Fatal("expanded state check rejected deletion-pending", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='active'
 WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND organization_id='AAAAAAAAAAAAAAAAAAAAAg'
 AND provider_id='managed-provider' AND connection_id='AAAAAAAAAAAAAAAAAAAAAw'`); err != nil {
		t.Fatal("restore active fixture connection before validation", err)
	}
	applyManagedDeletionFixtureMigration(t, f, steps[2])
	assertStateValidation(true)
	assertEmptyAdmission()
	if snapshot() != before {
		t.Fatal("validation changed installed connection or managed metadata")
	}
	response, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserGet, Credential: f.bearer, ResourceID: userID})
	if err != nil || response.Status != 200 || parseNativeUser(t, response).UserName != "BeforeConnectionDeletion" {
		t.Fatal("deletion migration changed existing configured provisioning", err)
	}
}

func TestManagedConnectionDeletionMigrationRequiresExactOriginalAdmission(t *testing.T) {
	f := newNativeFixture(t)
	installManagedConnectionFixtureMigration(t, f)
	seedManagedDeletionMigrationConnection(t, f)
	for _, step := range managedDeletionFixtureMigrations(t, f) {
		applyManagedDeletionFixtureMigration(t, f, step)
	}
	const admit = `INSERT INTO scim.connection_delete_cascades
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,
 aggregate_version,manifest_version,required_consumers,trigger_event_id,trigger_schema_version,
 requested_at,deadline,legal_hold,state)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg',$1,$2,$3,1,$4,
 7,'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',repeat($5::text,64),1,
 '2026-11-30 04:00:00+00','2026-11-30 05:00:00+00',true,'pending')`
	_, err := f.pool.Raw().Exec(f.ctx, admit, "foreign-provider", "AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAABA", "AAAAAAAAAAAAAAAAAAAABQ", "a")
	if !managedMigrationSQLState(err, "23503") {
		t.Fatal("admission accepted a connection from another exact provider scope", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, admit, "managed-provider", "AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAABA", "AAAAAAAAAAAAAAAAAAAABQ", "a"); err != nil {
		t.Fatal("exact pending original admission was rejected", err)
	}

	for _, tc := range []struct {
		name string
		set  string
	}{
		{"noncanonical cascade", `cascade_id='AAAAAAAAAAAAAAAAAAAAAB'`},
		{"zero cascade", `cascade_id=repeat('A',22)`},
		{"noncanonical command", `command_id='AAAAAAAAAAAAAAAAAAAAAB'`},
		{"zero command", `command_id=repeat('A',22)`},
		{"replacement generation", `generation=2`},
		{"invalid aggregate version", `aggregate_version=0`},
		{"unknown manifest", `manifest_version='different-manifest'`},
		{"missing required consumer", `required_consumers='{"scim":1,"scim/organization":1,"audit":1}'`},
		{"additional required consumer", `required_consumers='{"scim":1,"scim/organization":1,"sso":1,"audit":1,"other":1}'`},
		{"changed consumer version", `required_consumers='{"scim":1,"scim/organization":1,"sso":2,"audit":1}'`},
		{"noncanonical trigger digest", `trigger_event_id=repeat('A',64)`},
		{"unsupported trigger schema", `trigger_schema_version=2`},
		{"terminal admission", `state='deleted'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_delete_cascades SET `+tc.set)
			if !managedMigrationSQLState(err, "23514") {
				t.Fatal("malformed original admission was accepted", err)
			}
		})
	}

	_, err = f.pool.Raw().Exec(f.ctx, admit, "managed-provider", "AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAABg", "AAAAAAAAAAAAAAAAAAAABw", "b")
	if !managedMigrationSQLState(err, "23505") {
		t.Fatal("a second pending original was accepted for the same exact connection", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,'AAAAAAAAAAAAAAAAAAAACA',credential_id,credential_digest,
 configuration_digest,version,state,expires_at,authority_version,organization_credential_version,
 'AAAAAAAAAAAAAAAAAAAACQ',effect_digest FROM scim.connections
 WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND organization_id='AAAAAAAAAAAAAAAAAAAAAg'
 AND provider_id='managed-provider' AND connection_id='AAAAAAAAAAAAAAAAAAAAAw'`); err != nil {
		t.Fatal("seed distinct connection for original command uniqueness", err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, admit, "managed-provider", "AAAAAAAAAAAAAAAAAAAACA", "AAAAAAAAAAAAAAAAAAAACg", "AAAAAAAAAAAAAAAAAAAABQ", "c")
	if !managedMigrationSQLState(err, "23505") {
		t.Fatal("an original command was reused for another connection", err)
	}
	var retained bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)=1 AND bool_and(
 generation=1 AND aggregate_version=7 AND legal_hold AND state='pending'
 AND manifest_version='identity-lifecycle-consumers-v1'
 AND required_consumers='{"scim":1,"scim/organization":1,"sso":1,"audit":1}'::jsonb
 AND trigger_event_id=repeat('a',64) AND trigger_schema_version=1
 AND requested_at='2026-11-30 04:00:00+00'::timestamptz
 AND deadline='2026-11-30 05:00:00+00'::timestamptz)
 FROM scim.connection_delete_cascades`).Scan(&retained)
	if err != nil || !retained {
		t.Fatal("rejected admissions changed the original frozen generation or lifecycle evidence", err)
	}
}

func managedDeletionFixtureMigrations(t *testing.T, f *nativeFixture) []migrations.Migration {
	t.Helper()
	steps, err := (ManagedConnectionDeletionMigrationSource{Version: 43, StateVersion: 44, ValidationVersion: 45}).Load(f.ctx)
	if err != nil || len(steps) != 3 {
		t.Fatal("load three independently applied managed deletion phases", err)
	}
	for i, step := range steps {
		if step.Version() != migrations.Version(43+i) || step.DownSQL() != "" {
			t.Fatal("managed deletion phases must be ordered and forward-only", step.Version())
		}
	}
	return steps
}

func applyManagedDeletionFixtureMigration(t *testing.T, f *nativeFixture, step migrations.Migration) {
	t.Helper()
	if err := pgx.BeginFunc(f.ctx, f.pool.Raw(), func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, step.UpSQL())
		return err
	}); err != nil {
		t.Fatal("apply independently committed managed deletion phase", step.Version(), err)
	}
}

func installManagedDeletionAdmissionFixture(t *testing.T, f *nativeFixture) {
	t.Helper()
	for _, step := range managedDeletionFixtureMigrations(t, f) {
		applyManagedDeletionFixtureMigration(t, f, step)
	}
	steps, err := (ManagedConnectionDeletionHoldMigrationSource{Version: 46}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load unassessed hold migration", err)
	}
	applyManagedDeletionFixtureMigration(t, f, steps[0])
}

func seedManagedDeletionMigrationConnection(t *testing.T, f *nativeFixture) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations
 (tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','managed-deletion-migration','Managed deletion fixture','active',1,1,1,1);
 INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','managed-provider','AAAAAAAAAAAAAAAAAAAAAw',
 'AAAAAAAAAAAAAAAAAAAADA',sha256('credential'),sha256('configuration'),7,'active',
 '2026-12-01 04:00:00+00',3,5,'AAAAAAAAAAAAAAAAAAAADQ',sha256('effect'));
 INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','managed-provider','AAAAAAAAAAAAAAAAAAAAAw',
 convert_to('[{"source":"userName","target":"username","writable":true}]','UTF8'),'remove-membership')`); err != nil {
		t.Fatal("seed installed managed connection before deletion migration", err)
	}
}
