package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionExternalIDDispositionMigrationSource creates immutable
// progress for the optional retired-source operation. Install after the User,
// Group, hold, organization and audit histories and before enabling the
// operation. The additive schema does not scan or modify projections.
type ConnectionDeletionExternalIDDispositionMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionExternalIDDispositionMigrationSource{}

// Load returns the forward-only declaration. Rolling the application back
// must retain recorded progress and must not restore removed identifiers.
func (s ConnectionDeletionExternalIDDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_external_id_progress",
		migrations.TransactionModeDefault, connectionDeletionExternalIDProgressMigrationSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionExternalIDProgressMigrationSQL = `SET LOCAL lock_timeout='5s';
LOCK TABLE scim.users, scim.groups IN ACCESS SHARE MODE;
CREATE TABLE scim.connection_delete_external_id_progress (
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>repeat('A',22)),
 hold_revision bigint NOT NULL CHECK(hold_revision>0),
 next_phase smallint NOT NULL CHECK(next_phase BETWEEN 0 AND 2),
 after_resource_id text COLLATE "C" NOT NULL CHECK(after_resource_id='' OR
  (after_resource_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND after_resource_id<>repeat('A',22))),
 processed smallint NOT NULL CHECK(processed BETWEEN 0 AND 16),
 changed smallint NOT NULL CHECK(changed BETWEEN 0 AND processed),
 processed_at timestamptz NOT NULL CHECK(isfinite(processed_at)),
 PRIMARY KEY(cascade_id,generation,revision),
 CHECK(next_phase<>0 OR after_resource_id<>''),
 CHECK(next_phase<>2 OR after_resource_id=''),
 CHECK(after_resource_id='' OR processed=16),
 FOREIGN KEY(cascade_id,generation,hold_revision) REFERENCES scim.connection_delete_hold_decisions(cascade_id,generation,revision),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_organization_acknowledgements(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_audit_acknowledgements(cascade_id,generation)
);
CREATE FUNCTION scim.keep_connection_delete_external_id_progress() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion external ID progress is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_external_id_progress_immutable';
END;
$guard$;
CREATE TRIGGER scim_external_id_progress_immutable
 BEFORE UPDATE OR DELETE ON scim.connection_delete_external_id_progress FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_external_id_progress();
CREATE TRIGGER scim_external_id_progress_no_truncate
 BEFORE TRUNCATE ON scim.connection_delete_external_id_progress FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_external_id_progress();`
