package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionBulkChildSettlementMigrationSource adds optional command
// lineage to deletion-settled Bulk child results. Apply an unused positive
// Version in the signed 64-bit range after the native Bulk child results and
// managed connection deletion histories, before enabling settlement writes.
// Loading this source does not activate settlement or change any existing row.
//
// Expansion adds a nullable column without a default and a NOT VALID constraint
// in one metadata-only ALTER, with short transaction-local lock and statement
// timeouts. A narrow update guard makes a recorded command immutable. Validate
// the constraint separately with
// ConnectionDeletionBulkChildSettlementValidationMigrationSource. There is no
// backfill; null means no deletion-settlement lineage. Reverting application
// code must retain the column, constraint and guard; no down is provided.
type ConnectionDeletionBulkChildSettlementMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionBulkChildSettlementMigrationSource{}

// Load returns one detached forward-only transactional declaration without I/O.
// Nil context, an invalid version or cancellation returns no partial history.
// The migration runner owns execution and transaction lifetime; pre-existing
// objects are installation errors, never silently adopted.
func (s ConnectionDeletionBulkChildSettlementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_deletion_bulk_child_settlement",
		migrations.TransactionModeDefault, connectionDeletionBulkChildSettlementSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// ConnectionDeletionBulkChildSettlementValidationMigrationSource separately
// validates the optional Bulk child settlement constraint after its expansion
// has been applied. Version must be an unused positive migration version in the
// signed 64-bit range after the expansion. Validation scans existing children
// under PostgreSQL's validation lock, which permits ordinary reads and writes;
// it has a short lock timeout but no fixed scan timeout. It neither backfills
// lineage nor enables settlement, and provides no destructive down.
type ConnectionDeletionBulkChildSettlementValidationMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionBulkChildSettlementValidationMigrationSource{}

// Load returns one detached forward-only transactional validation without I/O.
// Nil context, an invalid version or cancellation returns no partial history.
// The caller owns execution and transaction lifetime through its migration runner.
func (s ConnectionDeletionBulkChildSettlementValidationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_deletion_bulk_child_settlement_validate",
		migrations.TransactionModeDefault, connectionDeletionBulkChildSettlementValidationSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// A marker identifies the native settlement command, not either Bulk command.
// SQL's NULL-safe result comparison prevents a null result code from satisfying
// the CHECK. Only the marker is guarded against replacement or removal; this
// migration introduces no second journal or terminalization authority.
const connectionDeletionBulkChildSettlementSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE scim.bulk_children
 ADD COLUMN deletion_settlement_command_id text COLLATE "C",
 ADD CONSTRAINT bulk_child_deletion_settlement_shape CHECK (
  deletion_settlement_command_id IS NULL OR (
   deletion_settlement_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'
   AND deletion_settlement_command_id<>repeat('A',22)
   AND deletion_settlement_command_id<>parent_id
   AND deletion_settlement_command_id<>command_id
   AND status='failed' AND result_code IS NOT DISTINCT FROM 503
  )
 ) NOT VALID;
CREATE FUNCTION scim.keep_bulk_child_deletion_settlement_command() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF OLD.deletion_settlement_command_id IS NOT NULL
  AND NEW.deletion_settlement_command_id IS DISTINCT FROM OLD.deletion_settlement_command_id THEN
  RAISE EXCEPTION 'Bulk child deletion settlement command is immutable'
   USING ERRCODE='23514', CONSTRAINT='scim_bulk_child_deletion_settlement_command_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER scim_bulk_child_deletion_settlement_command_guard
 BEFORE UPDATE OF deletion_settlement_command_id ON scim.bulk_children FOR EACH ROW
 EXECUTE FUNCTION scim.keep_bulk_child_deletion_settlement_command();`

const connectionDeletionBulkChildSettlementValidationSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE scim.bulk_children VALIDATE CONSTRAINT bulk_child_deletion_settlement_shape;`
