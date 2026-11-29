package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionBulkProgressMigrationSource installs immutable, command-bound
// Bulk progress for an admitted managed connection deletion. Apply Version after
// the native managed deletion history and before enabling progress writes.
// Version must be an unused positive migration version in the signed 64-bit range.
//
// Installation creates an empty table and retention guards, without backfilling
// progress or changing admitted cascades. An absent history means revision zero,
// an empty cursor and blocker, and not exhausted. Retained progress supports
// original-command replay; it is not a consumer acknowledgement or authority to
// terminalize a connection deletion.
//
// The transactional expansion takes bounded metadata locks, including on its
// referenced cascade table, without rewriting existing history. Reverting
// application code must retain this table and its guards; no down is provided.
type ConnectionDeletionBulkProgressMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionBulkProgressMigrationSource{}

// Load returns one detached forward-only transactional declaration without I/O.
// Nil context, an invalid version or cancellation returns no partial history.
// The caller owns execution and transaction lifetime through its migration runner;
// pre-existing objects are installation errors, never silently adopted.
func (s ConnectionDeletionBulkProgressMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_deletion_bulk_progress",
		migrations.TransactionModeDefault, connectionDeletionBulkProgressSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// The primary key supports the exact generation's latest revision; command
// uniqueness preserves original replay independently of later progress. Empty
// cursor and blocker values are sentinels, not IDs. A retained blocker must lie
// beyond the cursor and prevents exhaustion; an empty nonterminal scan retains
// no useful evidence and cannot create a revision.
const connectionDeletionBulkProgressSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE scim.connection_delete_bulk_progress (
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id<>repeat('A',22)),
 generation identity.version NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 after_parent_id text COLLATE "C" NOT NULL CHECK(after_parent_id='' OR
  (after_parent_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND after_parent_id<>repeat('A',22))),
 blocked_parent_id text COLLATE "C" NOT NULL CHECK(blocked_parent_id='' OR
  (blocked_parent_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND blocked_parent_id<>repeat('A',22))),
 exhausted boolean NOT NULL,
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>repeat('A',22)),
 checkpointed_at timestamptz NOT NULL DEFAULT statement_timestamp() CHECK(isfinite(checkpointed_at)),
 PRIMARY KEY(cascade_id,generation,revision),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_cascades(cascade_id,generation),
 CHECK(blocked_parent_id='' OR (blocked_parent_id>after_parent_id AND NOT exhausted)),
 CHECK(after_parent_id<>'' OR blocked_parent_id<>'' OR exhausted)
);
CREATE FUNCTION scim.keep_connection_delete_bulk_progress() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion Bulk progress history is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_bulk_progress_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_bulk_progress_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_bulk_progress FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_bulk_progress();
CREATE TRIGGER scim_connection_delete_bulk_progress_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_bulk_progress FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_bulk_progress();`
