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

// DirectoryUserInventoryPage contains one resource-ID-ordered page of retained
// Users, including explicit tombstones and the exact persisted local links.
// Epoch binds the whole traversal, not a permission or deprovisioning policy.
// Complete means this page exhausted that epoch's remaining keyset. Otherwise
// Next retains original source custody. A full-capacity last page may require
// one final empty read: no unbudgeted lookahead resource is examined.
// Terminal retains only an exhausted page's original source for an explicit
// sealed transition to Groups. It is zero on non-final pages and all failures;
// it grants no mutation authority and does not finish an SSO generation.
//
// Byte overflow returns the zero page with no prefix, epoch or successor; retry
// the original selection with a larger valid budget. Errors also return zero.
// Neither exhaustion nor an omitted User establishes withdrawal authority.
type DirectoryUserInventoryPage struct {
	Users    []DirectoryUserInventoryEntry
	Epoch    DirectorySourceEpoch
	Next     DirectoryUserInventoryPageCursor
	Complete bool
	Terminal DirectoryUserInventoryTerminal
}

// ReadDirectoryUserInventoryPage starts an opt-in bounded traversal under this
// service's exact original DirectorySourceObservation. Install the existing
// DirectorySourceEpochMigrationSource first. Each call examines at most
// budget.Resources rows and decodes at most budget.Bytes stored Resource JSON
// bytes; both positive values must fit the configured snapshot limits.
//
// A repeatable-read snapshot binds the original authority, epoch, keyset and
// byte preflight to the returned page. A final live owner and epoch recheck
// rejects changes without a prefix or successor. No observation is renewed,
// writer locked, worker started, snapshot materialized or local access changed.
// Existing complete-or-over-budget readers are unchanged.
func (s *GroupsService) ReadDirectoryUserInventoryPage(ctx context.Context, observation DirectorySourceObservation, budget scim.SnapshotBudget) (DirectoryUserInventoryPage, error) {
	var zero DirectoryUserInventoryPage
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || observation.source != s.native {
		return zero, identity.ForbiddenError{}
	}
	bindings, err := observation.bindings(ctx)
	if err != nil {
		return zero, err
	}
	admission, err := s.native.captureAdmission(ctx, observation.admission)
	if err != nil {
		return zero, err
	}
	cursor := DirectoryUserInventoryPageCursor{profile: s.native.profile, providerDeletionFence: s.native.fenceSSOProviderDeletion, admission: admission,
		epoch: DirectorySourceEpoch{Scope: bindings.Scope, ConnectionVersion: bindings.ConnectionVersion}}
	return s.readDirectoryUserInventoryPage(ctx, observation, cursor, budget)
}

// ContinueDirectoryUserInventoryPage reads only the successor selected by a
// previously issued typed cursor. The identically configured owner may be
// reconstructed, but source authority and its deadline remain original. Missing,
// foreign, changed or expired source/epoch returns Forbidden with no page or
// successor. A cursor confers no permission and cannot refresh the observation.
func (s *GroupsService) ContinueDirectoryUserInventoryPage(ctx context.Context, cursor DirectoryUserInventoryPageCursor, budget scim.SnapshotBudget) (DirectoryUserInventoryPage, error) {
	if s == nil || s.native == nil || ctx == nil {
		return DirectoryUserInventoryPage{}, identity.ForbiddenError{}
	}
	observation, err := cursor.restore(s.native)
	if err != nil {
		return DirectoryUserInventoryPage{}, err
	}
	return s.readDirectoryUserInventoryPage(ctx, observation, cursor, budget)
}

func (s *GroupsService) readDirectoryUserInventoryPage(ctx context.Context, observation DirectorySourceObservation, cursor DirectoryUserInventoryPageCursor, budget scim.SnapshotBudget) (DirectoryUserInventoryPage, error) {
	var zero DirectoryUserInventoryPage
	native := s.native
	c := native.config()
	if !validNativeSnapshotBudget(c.Limits, budget) {
		return zero, identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	bindings, err := observation.bindings(ctx)
	if err != nil {
		return zero, err
	}
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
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
	epoch, err := strconv.ParseUint(revision, 10, 64)
	if err != nil || epoch == 0 {
		return zero, identity.UnavailableError{}
	}
	if cursor.epoch.Revision != 0 && cursor.epoch.Revision != epoch {
		return zero, identity.ForbiddenError{}
	}
	cursor.epoch.Revision = epoch
	arguments = append(arguments, revision, cursor.after, budget.Resources)
	var admitted bool
	var size snapshotSize
	err = tx.QueryRow(ctx, directoryUserInventoryPagePreflightSQL, arguments...).Scan(&admitted, &size.count, &size.bytes)
	if err != nil || size.count < 0 || size.count > int64(budget.Resources) || size.bytes < 0 {
		return zero, identity.UnavailableError{}
	}
	if !admitted {
		return zero, identity.ForbiddenError{}
	}
	result := zero
	if size.fits(budget) {
		users, err := readDirectoryUserInventoryPage(ctx, tx, arguments, int(size.count), size.bytes, cursor.after)
		if err != nil {
			return zero, err
		}
		result.Users, result.Epoch = users, cursor.epoch
		result.Complete = len(users) < budget.Resources
		if !result.Complete {
			cursor.after = users[len(users)-1].ResourceID
			result.Next = cursor
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, identity.UnavailableError{}
	}
	if err := recheckDirectoryUserInventoryPage(ctx, native, observation, arguments[:12], revision); err != nil {
		return zero, err
	}
	if result.Complete {
		// Groups must start from their own empty keyset, never the last User ID.
		// Only this successfully rechecked final page can mint terminal custody.
		cursor.after = ""
		result.Terminal = DirectoryUserInventoryTerminal{source: cursor}
	}
	return result, nil
}

func recheckDirectoryUserInventoryPage(ctx context.Context, native *Service, observation DirectorySourceObservation, arguments []any, revision string) error {
	original := observation.admission
	if err := native.recheckRead(ctx, &original); err != nil {
		return err
	}
	// Read the epoch after the owner recheck, not before it: a projection
	// committed during those observations must invalidate the entire page.
	var current string
	err := native.pool.Raw().QueryRow(ctx, directorySourceEpochReadSQL, arguments...).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if current != revision || !liveConnection(ctx, original.connection) {
		return identity.ForbiddenError{}
	}
	return nil
}

func readDirectoryUserInventoryPage(ctx context.Context, tx pgx.Tx, arguments []any, count int, remaining int64, after string) ([]DirectoryUserInventoryEntry, error) {
	rows, err := tx.Query(ctx, directoryUserInventoryPageReadSQL, arguments...)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer rows.Close()
	users := make([]DirectoryUserInventoryEntry, 0, count)
	for rows.Next() {
		var resource, user, command string
		var generation int64
		var deleted bool
		var wire []byte
		if rows.Scan(&resource, &user, &command, &generation, &deleted, &wire) != nil || len(users) >= count || int64(len(wire)) > remaining || resource <= after {
			clear(wire)
			return nil, identity.UnavailableError{}
		}
		remaining -= int64(len(wire))
		entry, err := classifyDirectoryInventoryUser(resource, user, command, generation, deleted, wire)
		if err != nil {
			return nil, err
		}
		users = append(users, entry)
		after = resource
	}
	if rows.Err() != nil || len(users) != count || remaining != 0 {
		return nil, identity.UnavailableError{}
	}
	return users, nil
}

const directoryUserInventoryPageSourceCTE = directorySourceReadCTE + `, page_source AS MATERIALIZED (
 SELECT a.* FROM admitted a JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.inventory_epoch=$13::numeric
)
`

// The first empty keyset is a text sentinel below every canonical resource ID.
// Later keysets use the unchanged native ID, not a mutable username or offset.
const directoryUserInventoryPagePreflightSQL = directoryUserInventoryPageSourceCTE + `SELECT EXISTS(SELECT 1 FROM page_source),count(*),COALESCE(sum(bounded_snapshot.bytes),0)::bigint
 FROM page_source c CROSS JOIN LATERAL (
 SELECT octet_length(resource) AS bytes FROM scim.users
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 AND resource_id>$14::text ORDER BY resource_id LIMIT $15
 ) AS bounded_snapshot`

const directoryUserInventoryPageReadSQL = directoryUserInventoryPageSourceCTE + `SELECT u.resource_id,u.user_id,u.command_id,u.generation,u.deleted,u.wire
 FROM page_source c CROSS JOIN LATERAL (
 SELECT resource_id,user_id,command_id,generation,deleted_at IS NOT NULL AS deleted,
 CASE WHEN octet_length(resource)<=131072 THEN resource END AS wire FROM scim.users
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 AND resource_id>$14::text ORDER BY resource_id LIMIT $15
 ) u ORDER BY u.resource_id`

func (DirectoryUserInventoryPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventoryPage(redacted)"))
}

func (DirectoryUserInventoryPage) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (DirectoryUserInventoryPage) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
