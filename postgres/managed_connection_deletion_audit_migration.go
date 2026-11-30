package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionAuditAcknowledgementMigrationSource installs the optional
// immutable audit acknowledgement checkpoint for managed connection deletion.
// Apply Version after ManagedConnectionDeletionMigrationSource and before
// enabling the standalone audit consumer. Version must be an unused positive
// migration version in the signed 64-bit range.
//
// Installation creates an empty table and retention guards, without backfilling
// or rewriting admitted cascades. Identity comes from the exact admitted cascade
// generation; this checkpoint is neither a second command journal nor an SSO
// provider-deletion acknowledgement. The consumer must persist its signed
// acknowledgement atomically with its audit work.
//
// The transactional expansion takes bounded metadata locks, including on the
// referenced cascade table. Reverting application code must retain this table
// and its guards; no destructive down is provided.
type ConnectionDeletionAuditAcknowledgementMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionAuditAcknowledgementMigrationSource{}

// Load returns one detached forward-only transactional declaration without I/O.
// Nil context, an invalid version or cancellation returns no partial history.
// The caller owns execution and transaction lifetime through its migration runner;
// pre-existing objects are installation errors, never silently adopted.
func (s ConnectionDeletionAuditAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_deletion_audit_acknowledgements",
		migrations.TransactionModeDefault, connectionDeletionAuditAcknowledgementsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// The exact cascade generation owns one retained acknowledgement; globally
// unique applied command IDs prevent reuse across checkpoints. Admission remains
// the sole owner of tenant, organization, provider and connection identity.
const connectionDeletionAuditAcknowledgementsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_audit_acknowledgements (
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id<>repeat('A',22)),
 generation identity.version NOT NULL,
 applied_command_id text COLLATE "C" NOT NULL UNIQUE CHECK(applied_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND applied_command_id<>repeat('A',22)),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 4096),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_cascades(cascade_id,generation)
);
CREATE FUNCTION scim.keep_connection_delete_audit_acknowledgements() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion audit acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_audit_acknowledgements_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_audit_acknowledgements_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_audit_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_audit_acknowledgements();
CREATE TRIGGER scim_connection_delete_audit_acknowledgements_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_audit_acknowledgements FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_audit_acknowledgements();`
