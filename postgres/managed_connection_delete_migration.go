package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ManagedConnectionDeletionMigrationSource adds the opt-in managed connection
// deletion history after ManagedConnectionsMigrationSource. Use unused and
// strictly increasing versions. Apply all entries before enabling the deletion
// writer; a rollback of code retains any already-denied connections and their
// admitted cascade records. No entry admits a deletion or backfills data.
type ManagedConnectionDeletionMigrationSource struct {
	Version           migrations.Version
	StateVersion      migrations.Version
	ValidationVersion migrations.Version
}

// Load returns an empty-table admission step, a metadata-only state expansion,
// and a separate validation, without opening a connection or making a schema
// change. The migration runner applies each entry in its own transaction.
func (s ManagedConnectionDeletionMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.StateVersion <= s.Version || s.ValidationVersion <= s.StateVersion || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	steps := []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "scim_connection_delete_admission", managedConnectionDeletionAdmissionSQL},
		{s.StateVersion, "scim_connection_delete_state", managedConnectionDeletionStateSQL},
		{s.ValidationVersion, "scim_connection_delete_validate", managedConnectionDeletionValidationSQL},
	}
	out := make([]migrations.Migration, 0, len(steps))
	for _, step := range steps {
		migration, err := migrations.NewMigration(step.version, step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			return nil, ErrInvalidConfiguration
		}
		out = append(out, migration)
	}
	return out, nil
}

// This table stores the admitted generation, not an execution journal or
// consumer acknowledgement. Neither direct bearer revocation nor an SSO
// provider retirement creates one of these records.
const managedConnectionDeletionAdmissionSQL = `SET LOCAL lock_timeout='5s';
CREATE TABLE scim.connection_delete_cascades (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 provider_id identity.directory_id NOT NULL,
 connection_id identity.directory_id NOT NULL CHECK(connection_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND connection_id <> repeat('A',22)),
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id <> repeat('A',22)),
 generation identity.version NOT NULL CHECK(generation=1),
 command_id text COLLATE "C" NOT NULL UNIQUE CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND command_id <> repeat('A',22)),
 aggregate_version identity.version NOT NULL CHECK(aggregate_version>1),
 manifest_version text COLLATE "C" NOT NULL CHECK(manifest_version='identity-lifecycle-consumers-v1'),
 required_consumers jsonb NOT NULL CHECK(required_consumers='{"scim":1,"scim/organization":1,"sso":1,"audit":1}'::jsonb),
 trigger_event_id text COLLATE "C" NOT NULL UNIQUE CHECK(trigger_event_id ~ '^[0-9a-f]{64}$'),
 trigger_schema_version smallint NOT NULL CHECK(trigger_schema_version=1),
 requested_at timestamptz NOT NULL CHECK(isfinite(requested_at)),
 deadline timestamptz NOT NULL CHECK(isfinite(deadline) AND deadline>requested_at),
 legal_hold boolean NOT NULL,
 state text COLLATE "C" NOT NULL CHECK(state='pending'),
 PRIMARY KEY(cascade_id,generation),
 UNIQUE(tenant_id,organization_id,provider_id,connection_id),
 FOREIGN KEY(tenant_id,organization_id,provider_id,connection_id)
   REFERENCES scim.connections(tenant_id,organization_id,provider_id,connection_id)
);`

// The replacement preserves every installed value and, unlike an immediate
// validated CHECK, avoids scanning rows under the exclusive metadata lock.
const managedConnectionDeletionStateSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE scim.connections DROP CONSTRAINT connections_state_check,
 ADD CONSTRAINT connections_deletion_state_check CHECK(state IN('active','revoked','deletion-pending','deleted')) NOT VALID;`

const managedConnectionDeletionValidationSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE scim.connections VALIDATE CONSTRAINT connections_deletion_state_check;`
