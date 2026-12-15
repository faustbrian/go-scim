package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ManagedConnectionReconcileResultMigrationSource installs the immutable
// bounded dry-run side result after managed connections and identity command
// custody. Version must be an unused positive signed-64-bit migration version.
// Installation creates an empty table with bounded metadata locks; it neither
// backfills originals nor creates another command journal or repair authority.
// Reverting application code retains this table; no destructive down is given.
// Before selecting the native executor, also install the existing Groups and
// organization directory-membership migrations used by its bounded observations.
type ManagedConnectionReconcileResultMigrationSource struct{ Version migrations.Version }

// Load returns one detached forward-only declaration without IO. The caller's
// existing migration runner owns installation, transaction and lock lifetime.
func (s ManagedConnectionReconcileResultMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_reconcile_results", migrations.TransactionModeDefault, managedConnectionReconcileResultsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const managedConnectionReconcileResultsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_reconcile_results (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 provider_id identity.directory_id NOT NULL,
 connection_id identity.directory_id NOT NULL,
 purpose text COLLATE "C" NOT NULL CHECK(purpose='identity.scim.connection-reconcile'),
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16),
 fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 generation identity.version NOT NULL,
 result_wire bytea NOT NULL CHECK(octet_length(result_wire) BETWEEN 1 AND 4096),
 PRIMARY KEY(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,purpose,command_id) REFERENCES identity.commands(tenant_id,purpose,command_id),
 FOREIGN KEY(tenant_id,organization_id,provider_id,connection_id) REFERENCES scim.connections(tenant_id,organization_id,provider_id,connection_id)
);
CREATE FUNCTION scim.keep_connection_reconcile_results() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection reconciliation result is immutable'
  USING ERRCODE='23514',CONSTRAINT='scim_connection_reconcile_results_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_reconcile_results_guard BEFORE UPDATE OR DELETE ON scim.connection_reconcile_results
 FOR EACH ROW EXECUTE FUNCTION scim.keep_connection_reconcile_results();
CREATE TRIGGER scim_connection_reconcile_results_truncate_guard BEFORE TRUNCATE ON scim.connection_reconcile_results
 FOR EACH STATEMENT EXECUTE FUNCTION scim.keep_connection_reconcile_results();`
