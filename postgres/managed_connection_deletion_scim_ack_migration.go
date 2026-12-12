package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionSCIMAcknowledgementMigrationSource adds an empty immutable
// local SCIM checkpoint table after managed deletion and explicit hold history.
// Apply it before enabling the native SCIM acknowledgement operation. Its short
// metadata locks touch only referenced tables; it neither backfills nor changes
// retained custody or deletion state. Keep it on application rollback.
type ConnectionDeletionSCIMAcknowledgementMigrationSource struct {
	Version migrations.Version
}

// Load returns one forward-only transactional declaration without IO. Invalid
// version, nil context or cancellation returns no partial history. The caller
// owns execution and its bounded migration budget.
func (s ConnectionDeletionSCIMAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_scim_ack", migrations.TransactionModeDefault,
		connectionDeletionSCIMAcknowledgementsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionSCIMAcknowledgementsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_scim_acknowledgements (
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 applied_command_id text COLLATE "C" NOT NULL UNIQUE CHECK(applied_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND applied_command_id<>repeat('A',22)),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 hold_revision bigint NOT NULL CHECK(hold_revision>0),
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation,hold_revision) REFERENCES scim.connection_delete_hold_decisions(cascade_id,generation,revision)
);
CREATE FUNCTION scim.keep_connection_delete_scim_ack() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion local SCIM acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_scim_ack_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_scim_ack_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_scim_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_scim_ack();
CREATE TRIGGER scim_connection_delete_scim_ack_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_scim_acknowledgements FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_scim_ack();`
