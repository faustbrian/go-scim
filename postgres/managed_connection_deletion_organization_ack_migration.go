package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionOrganizationAcknowledgementMigrationSource adds an empty
// immutable checkpoint table after managed deletion, SSO receipt and Bulk
// progress migrations. Apply it before selecting the organization consumer.
// Its short metadata locks touch only the referenced tables; it performs no
// backfill or live organization mutation. Keep it on application rollback.
type ConnectionDeletionOrganizationAcknowledgementMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionOrganizationAcknowledgementMigrationSource{}

// Load declares one forward-only transactional migration. The caller owns
// execution. Cancellation or invalid version returns no partial declaration.
func (s ConnectionDeletionOrganizationAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_organization_ack", migrations.TransactionModeDefault, connectionDeletionOrganizationAcknowledgementsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionOrganizationAcknowledgementsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_organization_acknowledgements (
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 applied_command_id text COLLATE "C" NOT NULL UNIQUE CHECK(applied_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND applied_command_id<>repeat('A',22)),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 bulk_revision bigint NOT NULL CHECK(bulk_revision>0),
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_sso_acknowledgements(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation,bulk_revision) REFERENCES scim.connection_delete_bulk_progress(cascade_id,generation,revision)
);
CREATE FUNCTION scim.keep_connection_delete_organization_ack() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion organization acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_organization_ack_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_organization_ack_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_organization_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_organization_ack();
CREATE TRIGGER scim_connection_delete_organization_ack_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_organization_acknowledgements FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_organization_ack();`
