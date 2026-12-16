package scimpostgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireDirectorySyncStartInventory fences an initial User inventory selector
// inside the exact human-admin SSO Start Work. The owner must bind both the
// original observation.Field and DirectorySourcePassEpochField before reserving
// Work, authorize the administrator independently, propagate errors, and invoke
// this guard in both Apply and CheckFeatureCommit. It retains the original
// epoch and deadline without reading resources, renewing authority or creating
// a generation. Install DirectorySourceEpochMigrationSource first. Missing,
// foreign, changed or expired custody denies; storage failures are Unavailable.
func (s *GroupsService) RequireDirectorySyncStartInventory(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, start DirectoryUserInventoryStart) error {
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || ctx.Err() != nil {
		return identity.ForbiddenError{}
	}
	original, err := start.restore(s.native)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	if !ok {
		return identity.ForbiddenError{}
	}
	if err := requireDirectorySourcePassEpochField(spec.Fields, start.source.epoch); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, start.source.admission.ValidUntil)
	defer finish()
	if err := s.native.requireDirectorySyncStartSource(ctx, w, owner, command, original); err != nil {
		return err
	}
	// The existing Start source fence acquires directory, organization,
	// authorization and connection locks in native order. Its connection lock
	// also serializes inventory-epoch triggers through this Work's commit.
	rows, err := w.Query(ctx, directorySourcePassEpochReadSQL, scopeArgs(start.source.epoch.Scope)...)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return identity.UnavailableError{}
		}
		return identity.ForbiddenError{}
	}
	var revision string
	if rows.Scan(&revision) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	value, err := strconv.ParseUint(revision, 10, 64)
	if err != nil || value == 0 {
		return identity.UnavailableError{}
	}
	if value != start.source.epoch.Revision || !liveConnection(ctx, original.admission.connection) {
		return identity.ForbiddenError{}
	}
	return nil
}
