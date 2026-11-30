//go:build integration

package scimpostgres

import (
	"errors"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionMappingsRollbackAfterProvisionalRemoval(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "mapping-final-authority-clear")
	v.authorizedHoldRevision = clear.Revision
	stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `CREATE FUNCTION scim.fixture_mapping_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE organization.memberships m SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 WHERE m.tenant_id=NEW.tenant_id AND m.organization_id=NEW.organization_id AND m.user_id=$q$`+string(v.f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find the original administrator'; END IF;
 RAISE NOTICE USING ERRCODE='PZ005',MESSAGE='owned provisional mapping removal reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_mapping_authority_loss AFTER UPDATE OF mappings ON scim.managed_connections
 FOR EACH ROW WHEN (NEW.mappings IS NULL) EXECUTE FUNCTION scim.fixture_mapping_authority_loss()`); err != nil {
		t.Fatal("install same-Work authority loss after provisional mapping removal", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ005" {
				reached.Store(true)
			}
		}
		return nil
	})
	request := ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	out, err := selected.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, "mapping-final-authority-loss"))
	if !reached.Load() || !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionMappingDispositionResult{}) {
		t.Fatal("provisional mapping removal committed after final authority loss", err)
	}
	assertManagedDeletionMappingsPresent(t, v, true)
	assertManagedDeletionMappingEffects(t, v, ConnectionDeletionMappingDispositionResult{}, 0)
	if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
		t.Fatal("rollback changed mapping bytes, original retention state or membership")
	}
}

func TestManagedConnectionDeletionMappingsStorageRequiresExactCheckpointAndCannotRestore(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	live, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "mapping-storage-sibling", "mapping-storage-sibling"))
	if err != nil {
		t.Fatal("expansion broke ordinary managed configuration writes", err)
	}
	for _, id := range []string{string(v.scope.Connection.ProviderConnectionID), string(live.Connection.Scope().ProviderConnectionID)} {
		_, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE scim.managed_connections SET mappings=NULL WHERE tenant_id=$1 AND connection_id=$2`, string(v.f.tenant), id)
		assertManagedMappingStorageGuard(t, err)
	}
	assertManagedDeletionMappingsPresent(t, v, true)
	var original []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT mappings FROM scim.managed_connections WHERE tenant_id=$1 AND connection_id=$2`,
		string(v.f.tenant), string(v.scope.Connection.ProviderConnectionID)).Scan(&original); err != nil || len(original) == 0 {
		t.Fatal("migration or refused disposal lost the original mapping bytes", err)
	}
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "mapping-storage-clear")
	v.authorizedHoldRevision = clear.Revision
	out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, ConnectionDeletionMappingDispositionRequest{
		Scope: v.scope, HoldRevision: clear.Revision,
	}, managedDeletionAuditRequestKey(t, "mapping-storage-dispose"))
	if err != nil || out.CommandID == "" {
		t.Fatal("exact admitted command could not dispose mappings", err)
	}
	_, err = v.f.pool.Raw().Exec(v.f.ctx, `UPDATE scim.managed_connections SET mappings=$3 WHERE tenant_id=$1 AND connection_id=$2`,
		string(v.f.tenant), string(v.scope.Connection.ProviderConnectionID), original)
	assertManagedMappingStorageGuard(t, err)
	assertManagedDeletionMappingsPresent(t, v, false)
	assertManagedDeletionMappingEffects(t, v, out, 1)
}

func assertManagedMappingStorageGuard(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "scim_managed_connection_mappings_disposition_guard" {
		t.Fatal("storage did not reject unowned mapping mutation", err)
	}
}
