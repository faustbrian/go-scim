package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ManagedConnectionDeletionHoldMigrationSource distinguishes an unassessed
// hold from an authoritative active or inactive legal hold. Apply it after the
// managed deletion migrations and before enabling ConnectionDelete. Existing
// explicit observations are retained; NULL must never authorize erasure.
type ManagedConnectionDeletionHoldMigrationSource struct{ Version migrations.Version }

// Load returns one forward-only metadata change. It requires no table rewrite
// or backfill. The migration runner applies it under a bounded lock wait.
func (s ManagedConnectionDeletionHoldMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_delete_hold_observation", migrations.TransactionModeDefault, managedConnectionDeletionHoldSQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const managedConnectionDeletionHoldSQL = `SET LOCAL lock_timeout='5s';
ALTER TABLE scim.connection_delete_cascades ALTER COLUMN legal_hold DROP NOT NULL;`
