package scimpostgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// ConnectionDeletionBulkInventoryMigrationSource adds a forward-only access
// path for connection-scoped retained Bulk pages. Use an unused version after
// the native Bulk graph and managed deletion histories. The index does not
// change existing rows or enable a cleanup consumer.
//
// Run the single statement outside a transaction on a dedicated migration
// connection with a short lock_timeout, restoring that setting afterwards.
// An interrupted concurrent build can leave an invalid index; inspect and
// explicitly remove that exact invalid index before retry. Do not down-migrate
// the Bulk graph or deletion evidence to disable the reader.
type ConnectionDeletionBulkInventoryMigrationSource struct {
	Version migrations.Version
}

// Load returns one online index operation, without I/O or side effects.
func (s ConnectionDeletionBulkInventoryMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "scim_connection_deletion_bulk_inventory",
		migrations.TransactionModeNone, connectionDeletionBulkInventorySQL, "")
	if err != nil {
		return nil, ErrInvalidConfiguration
	}
	return []migrations.Migration{step}, nil
}

const connectionDeletionBulkInventoryIndex = "bulk_requests_connection_deletion_idx"

const connectionDeletionBulkInventorySQL = `CREATE INDEX CONCURRENTLY ` + connectionDeletionBulkInventoryIndex + `
 ON scim.bulk_requests (tenant_id,organization_id,provider_id,connection_id,parent_id);`
