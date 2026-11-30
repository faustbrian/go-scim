package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionHoldDecisionMigrationSource adds empty immutable revision
// history after managed deletion and the nullable admission hold migration.
// Install it before selecting hold decisions. It takes bounded metadata locks,
// performs no backfill, and leaves the original admission values untouched.
// Keep its decisions on application rollback.
type ConnectionDeletionHoldDecisionMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionHoldDecisionMigrationSource{}

// Load declares one forward-only transactional migration. The caller owns
// execution. Cancellation or invalid version returns no partial declaration.
func (s ConnectionDeletionHoldDecisionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_hold_decisions", migrations.TransactionModeDefault, connectionDeletionHoldDecisionsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionHoldDecisionsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_hold_decisions (
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>repeat('A',22)),
 state text COLLATE "C" NOT NULL CHECK(state IN('held','clear')),
 authority_digest bytea NOT NULL CHECK(octet_length(authority_digest)=32),
 reason_code text COLLATE "C" NOT NULL CHECK(reason_code ~ '^[A-Za-z0-9_.:/-]{1,64}$'),
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 PRIMARY KEY(cascade_id,generation,revision),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_cascades(cascade_id,generation)
);
CREATE FUNCTION scim.keep_connection_delete_hold_decisions() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion hold decision is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_hold_decisions_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_hold_decisions_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_hold_decisions FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_hold_decisions();
CREATE TRIGGER scim_connection_delete_hold_decisions_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_hold_decisions FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_hold_decisions();`
