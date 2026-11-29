package scimpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SSOProviderConnectionAdmissionFenceMigrationSource installs the optional
// shared-database guard after SCIM's base and organization's provider-source
// deletion histories. It prevents both current and older native connection
// writers from adding an address to a permanently deleted provider.
//
// Existing connections, bindings, and payloads are untouched. Retirement
// and unrelated providers retain their existing behavior. Keep the guard
// installed when rolling back application code.
type SSOProviderConnectionAdmissionFenceMigrationSource struct {
	// Version is one unused migration version after the prerequisite histories.
	Version migrations.Version
}

// Load returns a forward-only transactional schema change, without I/O.
func (s SSOProviderConnectionAdmissionFenceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_sso_provider_connection_admission_fence",
		migrations.TransactionModeDefault, ssoProviderConnectionAdmissionFenceSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{step}, nil
}

// This lock shares the existing owner-first order. Provider deletion holds
// NO KEY UPDATE on the same organization until its tombstone commits, so an
// insert cannot establish an earlier address after the tombstone. Do not lock
// an optional source row to represent absence or add another source registry.
const ssoProviderConnectionAdmissionFenceSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
DO $prerequisite$
BEGIN
 PERFORM deletion_cascade_id FROM organization.provider_role_sources WHERE FALSE;
END;
$prerequisite$;
CREATE FUNCTION scim.require_provider_admitting_connections() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $fence$
BEGIN
 PERFORM 1 FROM organization.organizations
 WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id FOR SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'managed connection owner is unavailable' USING ERRCODE='23503';
 END IF;
 IF EXISTS (SELECT FROM organization.provider_role_sources
  WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id
    AND deletion_cascade_id IS NOT NULL) THEN
  RAISE EXCEPTION 'deleted provider cannot admit a connection' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$fence$;
CREATE TRIGGER scim_provider_connection_admission_fence
BEFORE INSERT ON scim.connections
FOR EACH ROW EXECUTE FUNCTION scim.require_provider_admitting_connections();`
