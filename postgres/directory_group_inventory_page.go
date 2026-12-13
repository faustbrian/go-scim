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

// DirectoryGroupInventoryPage contains one resource-ID-ordered page of retained
// Groups, exact native revisions and validated direct User/Group references.
// Deleted identifies an explicit tombstone, never omission. Nested references
// are not expanded and local linking still requires the existing edge reader.
// Epoch binds the traversal without granting permission or repair authority.
// Complete means this page exhausted that epoch's remaining keyset; a full last
// page may need a final empty read to avoid unbudgeted lookahead. Otherwise Next
// retains the original source custody. Byte overflow and errors return zero,
// without a partial prefix, epoch or successor. Retry an overflow using the
// original selection and a larger valid budget.
type DirectoryGroupInventoryPage struct {
	Groups   []DirectoryGroupInventoryEntry
	Epoch    DirectorySourceEpoch
	Next     DirectoryGroupInventoryPageCursor
	Complete bool
}

// ReadDirectoryGroupInventoryPage starts an opt-in bounded Group traversal under
// the exact original native source. Install DirectorySourceEpochMigrationSource
// first. Both positive SnapshotBudget values must fit configured limits. Each
// call examines at most Resources rows and decodes at most Bytes stored Resource
// JSON bytes. The existing per-Group scim.DefaultGroupMembers bound additionally
// limits direct-reference validation and allocation; nested Groups are not read.
//
// The original authority, epoch, keyset and byte preflight share one primary
// repeatable-read snapshot. Fresh original authority and epoch checks reject
// concurrent changes without a prefix or successor. This neither renews source
// freshness, locks writers, materializes a directory nor changes local access.
// Existing complete-or-over-budget Group readers are unchanged.
func (s *GroupsService) ReadDirectoryGroupInventoryPage(ctx context.Context, observation DirectorySourceObservation, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, error) {
	var zero DirectoryGroupInventoryPage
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
	return s.readDirectoryGroupInventoryPage(ctx, observation, cursor, budget)
}

// ContinueDirectoryGroupInventoryPage uses only the opaque Group successor's
// original native source lens. The identically configured owner may be
// reconstructed, but its original admission, deadline and epoch are not renewed.
// Missing, foreign, changed or expired source/epoch returns Forbidden with no
// page or successor. This grants no authority to read another resource profile.
func (s *GroupsService) ContinueDirectoryGroupInventoryPage(ctx context.Context, cursor DirectoryGroupInventoryPageCursor, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, error) {
	if s == nil || s.native == nil || ctx == nil {
		return DirectoryGroupInventoryPage{}, identity.ForbiddenError{}
	}
	observation, err := cursor.source.restore(s.native)
	if err != nil {
		return DirectoryGroupInventoryPage{}, err
	}
	return s.readDirectoryGroupInventoryPage(ctx, observation, cursor.source, budget)
}

func (s *GroupsService) readDirectoryGroupInventoryPage(ctx context.Context, observation DirectorySourceObservation, cursor DirectoryUserInventoryPageCursor, budget scim.SnapshotBudget) (DirectoryGroupInventoryPage, error) {
	var zero DirectoryGroupInventoryPage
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
	err = tx.QueryRow(ctx, directoryGroupInventoryPagePreflightSQL, arguments...).Scan(&admitted, &size.count, &size.bytes)
	if err != nil || size.count < 0 || size.count > int64(budget.Resources) || size.bytes < 0 {
		return zero, identity.UnavailableError{}
	}
	if !admitted {
		return zero, identity.ForbiddenError{}
	}
	result := zero
	if size.fits(budget) {
		groups, err := readDirectoryGroupInventoryPage(ctx, tx, arguments, int(size.count), size.bytes, cursor.after, c.BaseURL)
		if err != nil {
			return zero, err
		}
		result.Groups, result.Epoch = groups, cursor.epoch
		result.Complete = len(groups) < budget.Resources
		if !result.Complete {
			cursor.after = groups[len(groups)-1].ResourceID
			result.Next = DirectoryGroupInventoryPageCursor{source: cursor}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, identity.UnavailableError{}
	}
	// This is the same native source check used by User pages, not an
	// independent authority or a new interpretation of source freshness.
	if err := recheckDirectoryUserInventoryPage(ctx, native, observation, arguments[:12], revision); err != nil {
		return zero, err
	}
	return result, nil
}

func readDirectoryGroupInventoryPage(ctx context.Context, tx pgx.Tx, arguments []any, count int, remaining int64, after, baseURL string) ([]DirectoryGroupInventoryEntry, error) {
	rows, err := tx.Query(ctx, directoryGroupInventoryPageReadSQL, arguments...)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer rows.Close()
	groups := make([]DirectoryGroupInventoryEntry, 0, count)
	for rows.Next() {
		var resource, command string
		var generation int64
		var deleted bool
		var wire []byte
		if rows.Scan(&resource, &command, &generation, &deleted, &wire) != nil || len(groups) >= count || int64(len(wire)) > remaining || resource <= after {
			clear(wire)
			return nil, identity.UnavailableError{}
		}
		remaining -= int64(len(wire))
		entry, err := classifyDirectoryInventoryGroup(resource, command, generation, deleted, wire, baseURL)
		if err != nil {
			return nil, err
		}
		groups = append(groups, entry)
		after = resource
	}
	if rows.Err() != nil || len(groups) != count || remaining != 0 {
		return nil, identity.UnavailableError{}
	}
	return groups, nil
}

const directoryGroupInventoryPagePreflightSQL = directoryUserInventoryPageSourceCTE + `SELECT EXISTS(SELECT 1 FROM page_source),count(*),COALESCE(sum(bounded_snapshot.bytes),0)::bigint
 FROM page_source c CROSS JOIN LATERAL (
 SELECT octet_length(resource) AS bytes FROM scim.groups
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 AND resource_id>$14::text ORDER BY resource_id LIMIT $15
 ) AS bounded_snapshot`

const directoryGroupInventoryPageReadSQL = directoryUserInventoryPageSourceCTE + `SELECT g.resource_id,g.command_id,g.generation,g.deleted,g.wire
 FROM page_source c CROSS JOIN LATERAL (
 SELECT resource_id,command_id,generation,deleted_at IS NOT NULL AS deleted,
 CASE WHEN octet_length(resource)<=131072 THEN resource END AS wire FROM scim.groups
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 AND resource_id>$14::text ORDER BY resource_id LIMIT $15
 ) g ORDER BY g.resource_id`

func (DirectoryGroupInventoryPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryGroupInventoryPage(redacted)"))
}
func (DirectoryGroupInventoryPage) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (DirectoryGroupInventoryPage) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
