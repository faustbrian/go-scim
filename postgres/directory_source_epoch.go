package scimpostgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

// DirectorySourceEpoch identifies one connection's retained User/Group inventory
// baseline and subsequent committed projection changes. Revision begins at 1 on
// installation and increases once for each changed projection row, including
// Group member changes and retained tombstones. It is not a historical mutation
// count, snapshot, continuation, SSO generation or authorization. Compare only
// values with the same exact Scope and ConnectionVersion. No-op PATCH, reads,
// rollback and exact command replay do not advance it.
type DirectorySourceEpoch struct {
	Scope             scim.Scope
	ConnectionVersion uint64
	Revision          uint64
}

// ReadDirectorySourceEpoch reads the optional native epoch under the existing
// original source authority. Install DirectorySourceEpochMigrationSource first;
// an absent expansion fails as Unavailable without affecting existing readers.
// The original source deadline and MaximumDuration bound all IO. Missing,
// foreign, changed or expired authority returns Forbidden, and every error
// returns zero. This does not read resources, renew authority or lock writers.
// The result is a point observation; a later bounded inventory read must fence
// the same epoch in its own snapshot before relying on it.
func (s *GroupsService) ReadDirectorySourceEpoch(ctx context.Context, observation DirectorySourceObservation) (DirectorySourceEpoch, error) {
	var zero DirectorySourceEpoch
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || observation.source != s.native {
		return zero, identity.ForbiddenError{}
	}
	native := s.native
	c := native.config()
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	bindings, err := observation.bindings(ctx)
	if err != nil {
		return zero, err
	}
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	original := observation.admission
	var revision string
	err = native.pool.Raw().QueryRow(ctx, directorySourceEpochReadSQL, directorySourceReadArguments(native, bindings, original)...).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	value, err := strconv.ParseUint(revision, 10, 64)
	if err != nil || value == 0 {
		return zero, identity.UnavailableError{}
	}
	if err := native.recheckRead(ctx, &original); err != nil {
		return zero, err
	}
	if !liveConnection(ctx, original.connection) {
		return zero, identity.ForbiddenError{}
	}
	return DirectorySourceEpoch{Scope: bindings.Scope, ConnectionVersion: bindings.ConnectionVersion, Revision: value}, nil
}

const directorySourceEpochReadSQL = directorySourceReadCTE + `SELECT c.inventory_epoch::text
 FROM admitted a JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)`

func (DirectorySourceEpoch) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectorySourceEpoch(redacted)"))
}

func (DirectorySourceEpoch) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
