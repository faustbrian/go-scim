package scimpostgres

import (
	"bytes"
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

// DirectoryGroupMemberReference is a direct source resource reference, never a
// local identity or an effective grant. Type is exactly "User" or "Group".
// Nested Groups are not expanded. The detached value has no authority.
type DirectoryGroupMemberReference struct {
	ResourceID string
	Type       string
}

func (DirectoryGroupMemberReference) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryGroupMemberReference(redacted)"))
}

// MarshalJSON prevents accidental disclosure of private source identifiers.
func (DirectoryGroupMemberReference) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// DirectoryGroupInventoryEntry is one retained source Group. Deleted means an
// explicit canonical retained tombstone, not omission. Revision is the live
// canonical ETag or the quoted exact delete command. Generation and CommandID
// are native resource metadata, not a collection revision. Members contains
// only validated direct references; local linking and current live membership
// still require ReadDirectoryGroupEdgeStates. No value authorizes an effect.
type DirectoryGroupInventoryEntry struct {
	ResourceID string
	Deleted    bool
	Revision   scim.Version
	Generation uint64
	CommandID  identity.CommandID
	Members    []DirectoryGroupMemberReference
}

func (DirectoryGroupInventoryEntry) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryGroupInventoryEntry(redacted)"))
}

// MarshalJSON prevents accidental disclosure of private source identifiers.
func (DirectoryGroupInventoryEntry) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// DirectoryGroupInventory is a bounded complete snapshot of the configured
// source's retained Groups in resource-ID order. Complete=false has nil Groups
// and means budget excess, never an empty source or removal authority. Even a
// complete result establishes no collection revision or permission. Do not cache.
type DirectoryGroupInventory struct {
	Groups   []DirectoryGroupInventoryEntry
	Complete bool
}

func (DirectoryGroupInventory) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryGroupInventory(redacted)"))
}

// MarshalJSON prevents accidental disclosure of private source identifiers.
func (DirectoryGroupInventory) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// ReadDirectoryGroupInventory discovers retained Groups without prior IDs under
// this service's original DirectorySourceObservation. A primary repeatable-read
// count+1/raw-byte preflight bounds reads before decoding. Both positive budget
// fields must fit the configured snapshot limits. Resources counts retained
// rows including tombstones; Bytes counts their raw stored Resource JSON bytes.
// Metadata and member allocations are additionally bounded by native row and
// per-Group member limits. Budget excess returns Complete=false with no prefix.
//
// Complete and over-budget results both require the existing fresh owner recheck
// without renewing the original deadline. Cancellation, MaximumDuration and that
// deadline bound IO. Invalid budgets return InvalidInput; missing, foreign, stale
// or expired authority returns Forbidden; read/storage failures return Unavailable.
// Every error returns a zero inventory. The read performs no writes and confers
// no permission, nested membership, collection revision or removal authority.
func (s *GroupsService) ReadDirectoryGroupInventory(ctx context.Context, observation DirectorySourceObservation, budget scim.SnapshotBudget) (DirectoryGroupInventory, error) {
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || observation.source != s.native {
		return DirectoryGroupInventory{}, identity.ForbiddenError{}
	}
	native := s.native
	c := native.config()
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	bindings, err := observation.bindings(ctx)
	if err != nil {
		return DirectoryGroupInventory{}, err
	}
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	if !validNativeSnapshotBudget(c.Limits, budget) {
		return DirectoryGroupInventory{}, identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}

	tx, err := native.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return DirectoryGroupInventory{}, identity.UnavailableError{}
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), c.MaximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	original := observation.admission
	arguments := directorySourceReadArguments(native, bindings, original)
	var admitted bool
	var size snapshotSize
	err = tx.QueryRow(ctx, directoryGroupInventoryPreflightSQL, append(arguments, budget.Resources+1)...).Scan(&admitted, &size.count, &size.bytes)
	if err != nil || size.count < 0 || size.bytes < 0 {
		return DirectoryGroupInventory{}, identity.UnavailableError{}
	}
	if !admitted {
		return DirectoryGroupInventory{}, identity.ForbiddenError{}
	}
	result := DirectoryGroupInventory{}
	if size.fits(budget) {
		result.Groups, err = readDirectoryGroupInventory(ctx, tx, arguments, int(size.count), size.bytes, c.BaseURL)
		if err != nil {
			return DirectoryGroupInventory{}, err
		}
		result.Complete = true
	}
	if err := tx.Commit(ctx); err != nil {
		return DirectoryGroupInventory{}, identity.UnavailableError{}
	}
	if err := native.recheckRead(ctx, &original); err != nil {
		return DirectoryGroupInventory{}, err
	}
	if !liveConnection(ctx, original.connection) {
		return DirectoryGroupInventory{}, identity.ForbiddenError{}
	}
	return result, nil
}

func readDirectoryGroupInventory(ctx context.Context, tx pgx.Tx, arguments []any, count int, remaining int64, baseURL string) ([]DirectoryGroupInventoryEntry, error) {
	rows, err := tx.Query(ctx, directoryGroupInventoryReadSQL, append(arguments, count+1)...)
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
		if rows.Scan(&resource, &command, &generation, &deleted, &wire) != nil || len(groups) >= count || int64(len(wire)) > remaining {
			clear(wire)
			return nil, identity.UnavailableError{}
		}
		remaining -= int64(len(wire))
		entry, err := classifyDirectoryInventoryGroup(resource, command, generation, deleted, wire, baseURL)
		if err != nil {
			return nil, err
		}
		groups = append(groups, entry)
	}
	if rows.Err() != nil || len(groups) != count || remaining != 0 {
		return nil, identity.UnavailableError{}
	}
	return groups, nil
}

func classifyDirectoryInventoryGroup(resource, command string, generation int64, deleted bool, wire []byte, baseURL string) (DirectoryGroupInventoryEntry, error) {
	defer clear(wire)
	if _, err := identity.ParseSubjectID(resource); err != nil || generation < 1 {
		return DirectoryGroupInventoryEntry{}, identity.UnavailableError{}
	}
	commandID, err := identity.ParseCommandID(command)
	if err != nil {
		return DirectoryGroupInventoryEntry{}, identity.UnavailableError{}
	}
	entry := DirectoryGroupInventoryEntry{ResourceID: resource, Deleted: deleted, Generation: uint64(generation), CommandID: commandID}
	if deleted {
		if !bytes.Equal(wire, []byte("null")) {
			return DirectoryGroupInventoryEntry{}, identity.UnavailableError{}
		}
		entry.Revision = scim.Version(`"` + command + `"`)
		return entry, nil
	}
	group, err := directoryGroupEdgeResource(wire, resource, "Group")
	if err != nil || !nativeVersion(group.Version) {
		return DirectoryGroupInventoryEntry{}, identity.UnavailableError{}
	}
	entry.Members, err = directoryGroupEdgeMembers(group, baseURL)
	if err != nil {
		return DirectoryGroupInventoryEntry{}, identity.UnavailableError{}
	}
	entry.Revision = group.Version
	return entry, nil
}

// The primary-key prefix includes live and retained deleted Groups. Only a
// count+1 ordered prefix contributes raw lengths before any payload is returned.
// Both statements bind the same original authority in one repeatable-read
// snapshot; missing admission is not a complete empty inventory.
const directoryGroupInventoryPreflightSQL = directorySourceReadCTE + `SELECT EXISTS(SELECT 1 FROM admitted),count(*),COALESCE(sum(bounded_snapshot.bytes),0)::bigint
FROM admitted c
CROSS JOIN LATERAL (
 SELECT octet_length(resource) AS bytes FROM scim.groups
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 ORDER BY resource_id LIMIT $13
) AS bounded_snapshot`

const directoryGroupInventoryReadSQL = directorySourceReadCTE + `SELECT g.resource_id,g.command_id,g.generation,g.deleted,g.wire
FROM admitted c
CROSS JOIN LATERAL (
 SELECT resource_id,command_id,generation,deleted_at IS NOT NULL AS deleted,
 CASE WHEN octet_length(resource)<=131072 THEN resource END AS wire
 FROM scim.groups
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 ORDER BY resource_id LIMIT $13
) g
ORDER BY g.resource_id`
