package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionSSOAcknowledgementMigrationSource adds an empty immutable
// checkpoint table after managed deletion admission and before selecting the SSO
// acknowledgement receiver. Version must be positive, unused and signed-64-bit.
// Installation grants no authority and rewrites no admission. The bounded
// metadata lock includes the referenced cascade table; reverting application
// code must retain these proofs and guards. There is no destructive down.
type ConnectionDeletionSSOAcknowledgementMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = ConnectionDeletionSSOAcknowledgementMigrationSource{}

// Load returns one detached, forward-only transactional migration without IO.
// Cancellation or invalid input returns no partial declaration. The caller owns
// migration execution and must install it before enabling receiver calls.
func (s ConnectionDeletionSSOAcknowledgementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_deletion_sso_acknowledgements", migrations.TransactionModeDefault, connectionDeletionSSOAcknowledgementsSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionSSOAcknowledgementsSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_sso_acknowledgements (
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id<>repeat('A',22)),
 generation identity.version NOT NULL,
 applied_command_id text COLLATE "C" NOT NULL UNIQUE CHECK(applied_command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND applied_command_id<>repeat('A',22)),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 PRIMARY KEY(cascade_id,generation),
 FOREIGN KEY(cascade_id,generation) REFERENCES scim.connection_delete_cascades(cascade_id,generation)
);
CREATE FUNCTION scim.keep_connection_delete_sso_acknowledgements() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion SSO acknowledgement is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_sso_acknowledgements_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_sso_acknowledgements_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_sso_acknowledgements FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_sso_acknowledgements();
CREATE TRIGGER scim_connection_delete_sso_acknowledgements_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_sso_acknowledgements FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_sso_acknowledgements();`
