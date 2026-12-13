package scimpostgres

import (
	"context"
	"math"
	"slices"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// DirectorySourceEpochMigrationSource adds an optional connection-local change
// epoch after GroupsMigrationSource. Install before ReadDirectorySourceEpoch.
// Existing readers and writers need no configuration change. Epoch 1 establishes
// the installation baseline, not a reconstruction of earlier mutations.
//
// The constant-default column and triggers require bounded metadata locks but no
// resource scan, payload copy or backfill. The range check is NOT VALID to avoid
// scanning existing connections; the constant baseline already satisfies it.
// This expansion is forward-only. Reverting application code retains the epoch
// and its triggers so older native writers still advance the same source owner.
type DirectorySourceEpochMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s DirectorySourceEpochMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilMigrationSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, ErrInvalidConfiguration
	}
	for _, step := range history {
		if step.Version() >= s.Version {
			return nil, ErrInvalidConfiguration
		}
	}
	step, err := migrations.NewMigration(s.Version, "scim_directory_source_epoch", migrations.TransactionModeDefault, directorySourceEpochSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return append(slices.Clone(history), step), nil
}

// Native User/Group and Bulk projection writers already hold this exact
// connection FOR UPDATE (nativePhase.requireConnection). Keeping the increment
// on the projection tables also covers older native binaries without changing
// their command, receipt, no-op or rollback semantics. The epoch is not indexed.
const directorySourceEpochSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE scim.connections ADD COLUMN inventory_epoch numeric(20,0) NOT NULL DEFAULT 1;
ALTER TABLE scim.connections ADD CONSTRAINT scim_directory_source_epoch_range
 CHECK(inventory_epoch BETWEEN 1 AND 18446744073709551615) NOT VALID;
CREATE FUNCTION scim.advance_directory_source_epoch() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $epoch$
DECLARE
 source_row record;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF ROW(NEW.tenant_id,NEW.organization_id,NEW.provider_id,NEW.connection_id)
    IS DISTINCT FROM ROW(OLD.tenant_id,OLD.organization_id,OLD.provider_id,OLD.connection_id) THEN
   RAISE EXCEPTION 'SCIM source scope is immutable' USING ERRCODE='23514';
  END IF;
  IF ROW(NEW.resource_id,NEW.resource,NEW.generation,NEW.deleted_at,NEW.command_id)
    IS NOT DISTINCT FROM ROW(OLD.resource_id,OLD.resource,OLD.generation,OLD.deleted_at,OLD.command_id) THEN
   IF TG_TABLE_NAME='groups' THEN
    RETURN NEW;
   ELSIF NEW.user_id IS NOT DISTINCT FROM OLD.user_id THEN
    RETURN NEW;
   END IF;
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN
  source_row=OLD;
 ELSE
  source_row=NEW;
 END IF;
 UPDATE scim.connections SET inventory_epoch=inventory_epoch+1
 WHERE tenant_id=source_row.tenant_id AND organization_id=source_row.organization_id
  AND provider_id=source_row.provider_id AND connection_id=source_row.connection_id
  AND inventory_epoch<18446744073709551615;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'SCIM source epoch cannot advance' USING ERRCODE='22003';
 END IF;
 RETURN source_row;
END;
$epoch$;
CREATE TRIGGER scim_user_directory_source_epoch
 AFTER INSERT OR UPDATE OR DELETE ON scim.users FOR EACH ROW
 EXECUTE FUNCTION scim.advance_directory_source_epoch();
CREATE TRIGGER scim_group_directory_source_epoch
 AFTER INSERT OR UPDATE OR DELETE ON scim.groups FOR EACH ROW
 EXECUTE FUNCTION scim.advance_directory_source_epoch();`
