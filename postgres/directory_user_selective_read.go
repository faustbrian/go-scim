package scimpostgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

// ValidateDirectoryUserInventoryBudget checks both positive budget fields
// against the native service's frozen configured snapshot limits. It performs
// no IO or authority checks and grants no permission to read or apply results.
// A nil or unconfigured owner returns Forbidden; an invalid budget returns
// InvalidInput with the same field as the native inventory readers.
func (s *GroupsService) ValidateDirectoryUserInventoryBudget(budget scim.SnapshotBudget) error {
	if s == nil || s.native == nil || s.native.config == nil {
		return identity.ForbiddenError{}
	}
	if !validNativeSnapshotBudget(s.native.config().Limits, budget) {
		return identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}
	return nil
}

// ReadDirectoryUsersByResourceIDs reads only 1..128 distinct canonical User
// resource IDs under the exact original source and expected connection epoch.
// Install DirectorySourceEpochMigrationSource first. Found entries retain input
// order, native local identities, activity/tombstone state and revisions. Missing
// IDs remain unproven and are omitted, never inferred to be deleted.
//
// Complete means exhaustive only for the explicit requested list, not the whole
// connection. Both positive budget fields must fit configured limits; Resources
// bounds requested IDs and Bytes bounds found stored Resource JSON before
// decoding. Overflow returns zero inventory and nil error, never a prefix, after
// the same current authority/epoch recheck. Invalid selections/budgets return
// InvalidInput; changed, foreign or expired authority/epoch returns Forbidden;
// malformed storage/read failures return Unavailable. Errors return zero.
//
// This borrows the primary in a read-only repeatable-read transaction, preserves
// the original deadline and MaximumDuration, rechecks owners before its final
// epoch sample, and performs no writes. No result conveys withdrawal authority.
// Do not mutate ids during the call or cache the detached result.
func (s *GroupsService) ReadDirectoryUsersByResourceIDs(ctx context.Context, observation DirectorySourceObservation, expectedEpoch DirectorySourceEpoch, ids []string, budget scim.SnapshotBudget) (DirectoryUserInventory, error) {
	var zero DirectoryUserInventory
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
	if expectedEpoch.Scope != bindings.Scope || expectedEpoch.ConnectionVersion != bindings.ConnectionVersion || expectedEpoch.Revision == 0 {
		return zero, identity.ForbiddenError{}
	}
	if !validNativeSnapshotBudget(c.Limits, budget) {
		return zero, identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}
	if len(ids) == 0 || len(ids) > maximumDirectoryGroupRoleEdges {
		return zero, identity.InvalidInputError{Field: "scim_user_resource_ids"}
	}
	selection := make([]string, len(ids))
	seen := make(map[string]bool, len(ids))
	for i, id := range ids {
		if _, err := identity.ParseSubjectID(id); err != nil || seen[id] {
			return zero, identity.InvalidInputError{Field: "scim_user_resource_ids"}
		}
		seen[id] = true
		selection[i] = id
	}

	tx, err := native.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), c.MaximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	arguments := directorySourceReadArguments(native, bindings, observation.admission)
	var revision string
	err = tx.QueryRow(ctx, directorySourceEpochReadSQL, arguments...).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if revision != strconv.FormatUint(expectedEpoch.Revision, 10) {
		return zero, identity.ForbiddenError{}
	}
	result := zero
	if len(selection) <= budget.Resources {
		selectedArguments := append(arguments, revision, selection)
		var admitted bool
		var size snapshotSize
		err = tx.QueryRow(ctx, directoryUserSelectivePreflightSQL, selectedArguments...).Scan(&admitted, &size.count, &size.bytes)
		if err != nil || size.count < 0 || size.count > int64(len(selection)) || size.bytes < 0 {
			return zero, identity.UnavailableError{}
		}
		if !admitted {
			return zero, identity.ForbiddenError{}
		}
		if size.fits(budget) {
			result.Users, err = readDirectoryUsersByResourceIDs(ctx, tx, selectedArguments, selection, int(size.count), size.bytes)
			if err != nil {
				return zero, err
			}
			result.Complete = true
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, identity.UnavailableError{}
	}
	if err := recheckDirectoryUserInventoryPage(ctx, native, observation, arguments, revision); err != nil {
		return zero, err
	}
	return result, nil
}

func readDirectoryUsersByResourceIDs(ctx context.Context, tx pgx.Tx, arguments []any, ids []string, count int, remaining int64) ([]DirectoryUserInventoryEntry, error) {
	rows, err := tx.Query(ctx, directoryUserSelectiveReadSQL, arguments...)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer rows.Close()
	users := make([]DirectoryUserInventoryEntry, 0, count)
	var previous int64
	for rows.Next() {
		var ordinal, generation int64
		var resource, user, command string
		var deleted bool
		var wire []byte
		if rows.Scan(&ordinal, &resource, &user, &command, &generation, &deleted, &wire) != nil || len(users) >= count || ordinal <= previous || ordinal > int64(len(ids)) || int64(len(wire)) > remaining {
			clear(wire)
			return nil, identity.UnavailableError{}
		}
		if resource != ids[ordinal-1] {
			clear(wire)
			return nil, identity.UnavailableError{}
		}
		remaining -= int64(len(wire))
		entry, err := classifyDirectoryInventoryUser(resource, user, command, generation, deleted, wire)
		if err != nil {
			return nil, err
		}
		users = append(users, entry)
		previous = ordinal
	}
	if rows.Err() != nil || len(users) != count || remaining != 0 {
		return nil, identity.UnavailableError{}
	}
	return users, nil
}

// The existing page-source CTE fences the original epoch. Each explicit ID uses
// the full native primary key, so unrelated retained Users consume no budget.
// Preflight transfers only lengths; payloads are read only after the sum fits.
const directoryUserSelectivePreflightSQL = directoryUserInventoryPageSourceCTE + `SELECT EXISTS(SELECT 1 FROM page_source),count(*),COALESCE(sum(u.bytes),0)::bigint
 FROM page_source c CROSS JOIN unnest($14::text[]) AS t(resource_id)
 CROSS JOIN LATERAL (
 SELECT octet_length(resource) AS bytes FROM scim.users
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id
 AND connection_id=c.connection_id AND resource_id=t.resource_id LIMIT 1
 ) u`

const directoryUserSelectiveReadSQL = directoryUserInventoryPageSourceCTE + `SELECT t.ordinal,u.resource_id,u.user_id,u.command_id,u.generation,u.deleted,u.wire
 FROM page_source c CROSS JOIN unnest($14::text[]) WITH ORDINALITY AS t(resource_id,ordinal)
 CROSS JOIN LATERAL (
 SELECT resource_id,user_id,command_id,generation,deleted_at IS NOT NULL AS deleted,
 CASE WHEN octet_length(resource)<=131072 THEN resource END AS wire FROM scim.users
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id
 AND connection_id=c.connection_id AND resource_id=t.resource_id LIMIT 1
 ) u ORDER BY t.ordinal`
