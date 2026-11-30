package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionVerifierDispositionMigrationSource expands only the
// disabled connection shape and installs empty immutable checkpoint storage.
// Install it after managed deletion, hold history and the audit, SSO and
// organization acknowledgements, and before enabling verifier disposition.
// Keep the expanded shape and checkpoint on application rollback.
type ConnectionDeletionVerifierDispositionMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

var _ migrations.Source = ConnectionDeletionVerifierDispositionMigrationSource{}

// Load declares a forward-only metadata expansion and a separately locked
// constraint validation. Neither step removes a stored verifier.
func (s ConnectionDeletionVerifierDispositionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "scim_connection_delete_verifier_expand", migrations.TransactionModeDefault, connectionDeletionVerifierExpandSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "scim_connection_delete_verifier_validate", migrations.TransactionModeDefault, connectionDeletionVerifierValidateSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{expand, validate}, nil
}

const connectionDeletionVerifierExpandSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_verifier_dispositions (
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
CREATE FUNCTION scim.keep_connection_delete_verifier_dispositions() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'connection deletion verifier disposition is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_connection_delete_verifier_dispositions_guard';
END;
$guard$;
CREATE TRIGGER scim_connection_delete_verifier_dispositions_guard
 BEFORE UPDATE OR DELETE ON scim.connection_delete_verifier_dispositions FOR EACH ROW
 EXECUTE FUNCTION scim.keep_connection_delete_verifier_dispositions();
CREATE TRIGGER scim_connection_delete_verifier_dispositions_truncate_guard
 BEFORE TRUNCATE ON scim.connection_delete_verifier_dispositions FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_connection_delete_verifier_dispositions();
ALTER TABLE scim.connections ALTER COLUMN credential_digest DROP NOT NULL,
 ADD CONSTRAINT connections_verifier_required_check
 CHECK (credential_digest IS NOT NULL OR state IN('deletion-pending','deleted')) NOT VALID;`

const connectionDeletionVerifierValidateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE scim.connections VALIDATE CONSTRAINT connections_verifier_required_check;`
