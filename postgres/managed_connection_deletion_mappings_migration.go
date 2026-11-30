package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionMappingDispositionMigrationSource adds the empty retained
// checkpoint and permits removal only for its exact pending managed row. Apply
// it after the hold and organization/audit receipt migrations. This expansion
// removes no data. Enable writes only after all managed readers are upgraded.
type ConnectionDeletionMappingDispositionMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionMappingDispositionMigrationSource{}

// Load declares one forward-only transactional migration. Application
// rollback must preserve the checkpoint and disposed row shape.
func (s ConnectionDeletionMappingDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_mapping_dispositions", migrations.TransactionModeDefault, connectionDeletionMappingDispositionsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionMappingDispositionsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_mapping_dispositions (
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 hold_revision bigint NOT NULL CHECK(hold_revision>0),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>repeat('A',22)),
 disposed_at timestamptz NOT NULL CHECK(isfinite(disposed_at)),
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation,hold_revision) REFERENCES scim.connection_delete_hold_decisions(cascade_id,generation,revision),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_organization_acknowledgements(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_audit_acknowledgements(cascade_id,generation)
);
CREATE FUNCTION scim.keep_connection_delete_mapping_dispositions() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion mapping disposition is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_mapping_dispositions_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_mapping_dispositions_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_mapping_dispositions FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_mapping_dispositions();
CREATE TRIGGER scim_connection_delete_mapping_dispositions_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_mapping_dispositions FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_mapping_dispositions();
CREATE FUNCTION scim.require_connection_mapping_disposition() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF OLD.mappings IS NULL AND NEW.mappings IS NOT NULL THEN
   RAISE EXCEPTION 'disposed connection mappings cannot be restored'
    USING ERRCODE='23514', CONSTRAINT='scim_managed_connection_mappings_disposition_guard';
  END IF;
 END IF;
 IF NEW.mappings IS NOT NULL THEN RETURN NEW; END IF;
 IF TG_OP<>'UPDATE' OR NOT EXISTS (
  SELECT 1 FROM scim.connection_delete_cascades d
  JOIN scim.connection_delete_mapping_dispositions v USING(cascade_id,generation)
  JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
  WHERE d.tenant_id=NEW.tenant_id AND d.organization_id=NEW.organization_id
    AND d.provider_id=NEW.provider_id AND d.connection_id=NEW.connection_id
    AND d.state='pending' AND c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id
 ) THEN
  RAISE EXCEPTION 'connection mappings require an exact pending disposition'
   USING ERRCODE='23514', CONSTRAINT='scim_managed_connection_mappings_disposition_guard';
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER scim_managed_connection_mappings_disposition_guard
 BEFORE INSERT OR UPDATE OF mappings ON scim.managed_connections FOR EACH ROW
 EXECUTE FUNCTION scim.require_connection_mapping_disposition();
ALTER TABLE scim.managed_connections ALTER COLUMN mappings DROP NOT NULL;`
