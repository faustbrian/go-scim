package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionBulkPreparationDispositionMigrationSource creates only
// empty immutable progress storage. Install after Bulk mutation preparation,
// hold, organization, and audit histories and before enabling disposition.
type ConnectionDeletionBulkPreparationDispositionMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionBulkPreparationDispositionMigrationSource{}

// Load returns an additive, forward-only migration. Rolling back the caller
// keeps receipts and never restores removed preparation bytes.
func (s ConnectionDeletionBulkPreparationDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_bulk_preparation_progress",
		migrations.TransactionModeDefault, connectionDeletionBulkPreparationMigrationSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// The empty SELECT validates the installed preparation column without reading
// any rows. Only the new tablespace objects are populated by the migration.
const connectionDeletionBulkPreparationMigrationSQL = `SET LOCAL lock_timeout='5s';
SELECT group_mutation_input FROM scim.bulk_children LIMIT 0;
CREATE TABLE scim.connection_delete_bulk_preparation_progress (
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>repeat('A',22)),
 hold_revision bigint NOT NULL CHECK(hold_revision>0),
 parent_id text COLLATE "C" NOT NULL CHECK(parent_id='' OR
  (parent_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND parent_id<>repeat('A',22))),
 disposed smallint NOT NULL CHECK(disposed BETWEEN 0 AND 1000),
 exhausted boolean NOT NULL,
 processed_at timestamptz NOT NULL CHECK(isfinite(processed_at)),
 PRIMARY KEY(cascade_id,generation,revision),
 CHECK(parent_id<>command_id),
 CHECK(parent_id<>'' OR (exhausted AND disposed=0)),
 FOREIGN KEY(cascade_id,generation,hold_revision) REFERENCES scim.connection_delete_hold_decisions(cascade_id,generation,revision),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_organization_acknowledgements(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_audit_acknowledgements(cascade_id,generation)
);
CREATE FUNCTION scim.keep_connection_delete_bulk_preparation_progress() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion Bulk preparation progress is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_bulk_preparation_progress_immutable';
END;
$guard$;
CREATE TRIGGER scim_bulk_preparation_progress_immutable
 BEFORE UPDATE OR DELETE ON scim.connection_delete_bulk_preparation_progress FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_bulk_preparation_progress();
CREATE TRIGGER scim_bulk_preparation_progress_no_truncate
 BEFORE TRUNCATE ON scim.connection_delete_bulk_preparation_progress FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_bulk_preparation_progress();`
