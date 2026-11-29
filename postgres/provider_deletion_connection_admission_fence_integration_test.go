//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestSSOProviderConnectionAdmissionFenceCoversDefaultWriters(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	managed, _ := newManagedConnectionWriteFixture(t, f)
	installSSOProviderConnectionAdmissionFenceFixture(t, f.nativeFixture)
	const target = "guarded-managed-provider"
	original, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, target, "guarded-original"))
	if err != nil || original.Connection.Version() != 1 {
		t.Fatal("the default managed writer cannot establish the existing connection", err)
	}
	configured := f.config.Scope
	for _, deletion := range []struct{ tenant, organization, provider string }{
		{string(f.tenant), string(f.organization), target},
		{string(configured.TenantID), string(configured.OrganizationID), configured.ProviderID},
	} {
		cascade := bytes.Repeat([]byte{0x61}, 16)
		if _, err := f.pool.Raw().Exec(f.ctx, "SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)",
			deletion.tenant, deletion.organization, deletion.provider, cascade); err != nil {
			t.Fatal("admit the actual permanent publisher tombstone", err)
		}
	}
	if out, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, target, "guarded-late-create")); err == nil ||
		out.Connection.Version() != 0 || out.Bearer.Token() != "" {
		t.Fatal("the default managed writer added a connection after deletion or revealed a bearer", err)
	}
	config := f.config
	config.Scope.ConnectionID = "a-behind-existing-connection"
	late, err := NewService(f.pool, config, f.keys)
	if err != nil {
		t.Fatal("compose the unchanged configured writer", err)
	}
	if _, err := late.InitializeConfiguredConnection(f.ctx); err == nil {
		t.Fatal("configured writer added an earlier address after deletion")
	}
	if out, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "guarded-other-provider", "guarded-other")); err != nil ||
		out.Connection.Version() != 1 {
		t.Fatal("the insertion fence denied an unrelated provider", err)
	}
	var managedTargets, configuredTargets int
	if err := f.pool.Raw().QueryRow(f.ctx, "SELECT (SELECT count(*) FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3),(SELECT count(*) FROM scim.connections WHERE tenant_id=$4 AND organization_id=$5 AND provider_id=$6)",
		string(f.tenant), string(f.organization), target, string(configured.TenantID), string(configured.OrganizationID), configured.ProviderID).
		Scan(&managedTargets, &configuredTargets); err != nil || managedTargets != 1 || configuredTargets != 1 {
		t.Fatal("the insertion fence changed the exact pre-existing populations", err)
	}
}

func TestSSOProviderConnectionAdmissionFenceWaitsForOriginalDeletion(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	managed, _ := newManagedConnectionWriteFixture(t, f)
	installSSOProviderConnectionAdmissionFenceFixture(t, f.nativeFixture)
	const provider = "guarded-concurrent-provider"
	original, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, provider, "guarded-concurrent-original"))
	if err != nil {
		t.Fatal(err)
	}
	scope := original.Connection.Scope()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	// Take the provider deletion's existing owner lock before its projector,
	// keeping both the new tombstone and new organization version uncommitted.
	if _, err := tx.Exec(f.ctx, `SELECT 1 FROM organization.organizations
 WHERE tenant_id=$1 AND organization_id=$2 FOR NO KEY UPDATE`, string(f.tenant), string(f.organization)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`,
		string(f.tenant), string(f.organization), provider, bytes.Repeat([]byte{0x62}, 16)); err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	pid := writer.Conn().PgConn().PID()
	ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	done := make(chan struct{})
	result := make(chan error, 1)
	defer func() {
		cancel()
		_ = tx.Rollback(f.ctx)
		<-done
		writer.Release()
	}()
	go func() {
		defer close(done)
		// Use the base schema only, as a mixed-binary writer would.
		_, err := writer.Exec(ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,'a-late-connection',credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,$3,effect_digest
 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`,
			string(scope.TenantID), string(scope.ProviderConnectionID), string(command))
		result <- err
	}()

	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
waitForDeletionLock:
	for {
		select {
		case err := <-result:
			t.Fatal("an insertion finished before the original deletion resolved", err)
		case <-ctx.Done():
			t.Fatal("insertion did not wait on the existing organization owner lock", ctx.Err())
		case <-poll.C:
			var waiting bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1::integer))>0`, int32(pid)).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break waitForDeletionLock
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the admitted original deletion", err)
	}
	select {
	case err := <-result:
		if !managedMigrationSQLState(err, "23514") {
			t.Fatal("waited writer did not recheck the newly committed, exact deletion", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func installSSOProviderConnectionAdmissionFenceFixture(t *testing.T, f *nativeFixture) {
	t.Helper()
	for _, source := range []migrations.Source{
		organizationpg.DynamicRoleMigrationSource{Version: 55},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 56},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 57},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 58, ValidationVersion: 59},
		SSOProviderConnectionAdmissionFenceMigrationSource{Version: 60},
	} {
		installSource(t, f.ctx, f.pool, source)
	}
}
