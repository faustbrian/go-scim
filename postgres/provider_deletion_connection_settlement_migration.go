package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// SSOProviderConnectionSettlementMigrationSource installs immutable, command-bound
// provider-deletion connection settlement history. Apply Version after SCIM's
// base connection history and before enabling settlement. Provider admission
// fencing is a separately adopted optional history, not installed by this source.
// Version must be an unused positive migration version in the signed 64-bit range.
//
// Installation creates only an empty history table and its retention guards. An
// absent history means revision zero, an empty cursor, zero settled connections
// and not exhausted; it does not backfill a starting row. Each later revision is
// retained for original-command replay. This history is neither a second command
// journal nor a provider acknowledgement or terminalization authority.
//
// The schema expansion takes only bounded metadata locks on newly created
// objects, without scanning or rewriting connections. Reverting application
// code must retain the table and its guards; no destructive down is provided.
type SSOProviderConnectionSettlementMigrationSource struct {
	Version migrations.Version
}

var _ migrations.Source = SSOProviderConnectionSettlementMigrationSource{}

// Load returns one detached forward-only transactional declaration without I/O.
// Nil context, an invalid version or cancellation returns no partial history.
// The caller owns execution and transaction lifetime through its migration runner;
// pre-existing objects are installation errors, never silently adopted.
func (s SSOProviderConnectionSettlementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_sso_provider_connection_settlement",
		migrations.TransactionModeDefault, ssoProviderConnectionSettlementSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

// The primary key supports a backward latest-revision scan for an exact
// provider/cascade generation; command uniqueness preserves original replay
// independently of later revisions. Configured connection IDs need not have
// managed IDs' canonical encoding, so the cursor retains their byte-length bound.
// A zero count exists only for an empty terminal scan; nonempty progress always
// retains its last connection ID. No external owner row controls this retention.
const ssoProviderConnectionSettlementSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE scim.sso_provider_connection_settlement (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 provider_id identity.directory_id NOT NULL,
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 generation identity.version NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 after_connection_id text COLLATE "C" NOT NULL,
 settled_count bigint NOT NULL CHECK(settled_count>=0),
 exhausted boolean NOT NULL,
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id<>repeat('A',22)),
 PRIMARY KEY(tenant_id,organization_id,provider_id,cascade_id,generation,revision),
 CHECK((after_connection_id='' AND exhausted AND settled_count=0) OR
  (octet_length(after_connection_id) BETWEEN 1 AND 128 AND settled_count>0))
);
CREATE FUNCTION scim.keep_sso_provider_connection_settlement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION 'provider connection settlement history is immutable'
  USING ERRCODE='23514', CONSTRAINT='scim_sso_provider_connection_settlement_guard';
END;
$guard$;
CREATE TRIGGER scim_sso_provider_connection_settlement_guard
 BEFORE UPDATE OR DELETE ON scim.sso_provider_connection_settlement FOR EACH ROW
 EXECUTE FUNCTION scim.keep_sso_provider_connection_settlement();
CREATE TRIGGER scim_sso_provider_connection_settlement_truncate_guard
 BEFORE TRUNCATE ON scim.sso_provider_connection_settlement FOR EACH STATEMENT
 EXECUTE FUNCTION scim.keep_sso_provider_connection_settlement();`
