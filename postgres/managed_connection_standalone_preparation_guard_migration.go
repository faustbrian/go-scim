package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ManagedConnectionStandalonePreparationGuardMigrationSource fences new native
// managed standalone PATCH custody against connection retirement and profile
// changes. Install it on the same primary after managed connection and kernel
// standalone preparation provenance histories, before selecting provenance.
// Version must be an unused later positive signed-ledger version.
//
// Existing mappings, including unknown legacy provenance and historical
// ciphertext, are unchanged. Existing request-key replay keeps its immutable
// correlation; the kernel still checks the retained intent and provenance.
// This does not grant execution, retention or current authorization.
//
// The migration takes bounded metadata locks without scanning stored custody.
// It is forward-only: keep the guard installed on application rollback. The
// installer requires TRIGGER on identity.request_key_mappings and permission
// to create the SCIM function. Runtime uses the native writer's own privileges:
// schema usage, SELECT on the exact mapping and managed connection rows, and
// SELECT plus UPDATE on at least one scim.connections column for FOR SHARE.
// No grants or privilege escalation are installed.
type ManagedConnectionStandalonePreparationGuardMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ManagedConnectionStandalonePreparationGuardMigrationSource{}

// Load declares one deterministic transactional guard without I/O. Invalid
// input or cancellation returns no history; the caller owns installation.
func (s ManagedConnectionStandalonePreparationGuardMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_managed_connection_standalone_preparation_guard",
		migrations.TransactionModeDefault, managedConnectionStandalonePreparationGuardSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// Preparation correlation holds no native owner row locks before this insert
// (identity/postgres request_key.go). Rotation, mapping update and retirement
// serialize on connections before managed rows. FOR SHARE OF c conflicts with
// their non-key state/profile updates without locking the mapping projection
// or adding a reverse owner-lock edge. KEY SHARE would not fence those updates.
// The full primary-key replay checks match the kernel's ON CONFLICT target;
// BEFORE INSERT also runs when that INSERT will deduplicate an existing key.
const managedConnectionStandalonePreparationGuardSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
DO $prerequisite$
BEGIN
 PERFORM scim_preparation_organization_id,scim_preparation_provider_id,scim_preparation_connection_id,
         scim_preparation_profile,scim_preparation_policy_version
 FROM identity.request_key_mappings WHERE FALSE;
 PERFORM c.state,c.configuration_digest FROM scim.connections c
 JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id) WHERE FALSE;
END;
$prerequisite$;
CREATE FUNCTION scim.require_current_standalone_preparation_connection() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF EXISTS (SELECT 1 FROM identity.request_key_mappings r
  WHERE r.namespace=NEW.namespace AND r.tenant_id=NEW.tenant_id AND r.actor_id=NEW.actor_id
    AND r.actor_kind=NEW.actor_kind AND r.method=NEW.method AND r.route_id=NEW.route_id AND r.key_digest=NEW.key_digest) THEN
  RETURN NEW;
 END IF;

 PERFORM 1 FROM scim.connections c
 JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=NEW.tenant_id AND c.organization_id=NEW.scim_preparation_organization_id
   AND c.provider_id=NEW.scim_preparation_provider_id AND c.connection_id=NEW.scim_preparation_connection_id
   AND c.state='active' AND c.configuration_digest=NEW.scim_preparation_profile
 FOR SHARE OF c;
 IF FOUND THEN RETURN NEW; END IF;

 -- A concurrent original may have committed while this insert waited for
 -- retirement or rotation. That exact key still belongs to the kernel replay
 -- path; no new custody will be inserted by its ON CONFLICT DO NOTHING.
 IF EXISTS (SELECT 1 FROM identity.request_key_mappings r
  WHERE r.namespace=NEW.namespace AND r.tenant_id=NEW.tenant_id AND r.actor_id=NEW.actor_id
    AND r.actor_kind=NEW.actor_kind AND r.method=NEW.method AND r.route_id=NEW.route_id AND r.key_digest=NEW.key_digest) THEN
  RETURN NEW;
 END IF;
 RAISE EXCEPTION 'managed standalone preparation requires current connection'
  USING ERRCODE='23514',CONSTRAINT='scim_managed_standalone_preparation_connection_guard';
END;
$guard$;
CREATE TRIGGER scim_managed_standalone_preparation_connection_guard
BEFORE INSERT ON identity.request_key_mappings FOR EACH ROW
WHEN (NEW.scim_preparation_profile IS NOT NULL AND NEW.actor_kind='service-account'
 AND NEW.method='PATCH' AND NEW.route_id='identity.scim.user-patch'
 AND NEW.namespace ~ '^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$')
EXECUTE FUNCTION scim.require_current_standalone_preparation_connection();`
