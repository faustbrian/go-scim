package scimpostgres

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

// DirectoryUserInventoryEntry identifies one retained source User and its exact
// persisted local identity. State zero is unproven, not a deletion instruction.
// Revision has the same semantics as DirectoryUserObservation: the live ETag
// for explicit activity, the quoted delete command for a canonical tombstone,
// or empty for unproven activity. Generation and CommandID are the actual
// retained resource generation and last command, not a collection revision.
// The detached entry conveys neither source authority nor permission to apply.
type DirectoryUserInventoryEntry struct {
	ResourceID string
	UserID     identity.UserID
	State      DirectoryUserMembershipState
	Revision   scim.Version
	Generation uint64
	CommandID  identity.CommandID
}

func (DirectoryUserInventoryEntry) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventoryEntry(redacted)"))
}

// DirectoryUserInventory contains a bounded read of retained Users, including
// canonical tombstones. Complete exhausts the originating reader's selection:
// the whole configured connection for ReadDirectoryUserInventory, or only the
// explicit ID list for ReadDirectoryUsersByResourceIDs. Complete=false always
// has nil Users and means the budget was exceeded, not an empty source.
// Even a complete inventory does not make absence a deprovisioning instruction,
// establish a collection revision or authorize synchronization. Do not cache it.
type DirectoryUserInventory struct {
	Users    []DirectoryUserInventoryEntry
	Complete bool
}

func (DirectoryUserInventory) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("scimpostgres.DirectoryUserInventory(redacted)"))
}

// ReadDirectoryUserInventory discovers retained User identities without prior
// resource IDs. Only this service's original DirectorySourceObservation admits
// the read. It uses a primary repeatable-read snapshot and a fresh owner recheck
// without extending that observation's deadline. Cancellation, MaximumDuration
// and the original source deadline bound all IO. It performs no writes.
//
// Both SnapshotBudget fields must be positive and within configured limits.
// Resources counts all retained User rows, including tombstones. Bytes counts
// their stored Resource JSON bytes before decoding, as in the native snapshot
// adapter; metadata and result allocation are independently bounded by the row
// limit. Over-budget returns Complete=false with no prefix, only after the same
// fresh authority recheck. Invalid budgets return InvalidInput; missing, changed
// or expired authority returns Forbidden; read/storage failures return
// Unavailable. Every error returns a zero inventory.
func (s *GroupsService) ReadDirectoryUserInventory(ctx context.Context, observation DirectorySourceObservation, budget scim.SnapshotBudget) (DirectoryUserInventory, error) {
	if s == nil || s.native == nil || s.native.config == nil || ctx == nil || observation.source != s.native {
		return DirectoryUserInventory{}, identity.ForbiddenError{}
	}
	native := s.native
	c := native.config()
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	bindings, err := observation.bindings(ctx)
	if err != nil {
		return DirectoryUserInventory{}, err
	}
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	if !validNativeSnapshotBudget(c.Limits, budget) {
		return DirectoryUserInventory{}, identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}

	tx, err := native.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return DirectoryUserInventory{}, identity.UnavailableError{}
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
	err = tx.QueryRow(ctx, directoryUserInventoryPreflightSQL, append(arguments, budget.Resources+1)...).Scan(&admitted, &size.count, &size.bytes)
	if err != nil || size.count < 0 || size.bytes < 0 {
		return DirectoryUserInventory{}, identity.UnavailableError{}
	}
	if !admitted {
		return DirectoryUserInventory{}, identity.ForbiddenError{}
	}
	result := DirectoryUserInventory{}
	if size.fits(budget) {
		result.Users, err = readDirectoryUserInventory(ctx, tx, arguments, int(size.count), size.bytes)
		if err != nil {
			return DirectoryUserInventory{}, err
		}
		result.Complete = true
	}
	if err := tx.Commit(ctx); err != nil {
		return DirectoryUserInventory{}, identity.UnavailableError{}
	}
	if err := native.recheckRead(ctx, &original); err != nil {
		return DirectoryUserInventory{}, err
	}
	if !liveConnection(ctx, original.connection) {
		return DirectoryUserInventory{}, identity.ForbiddenError{}
	}
	return result, nil
}

func readDirectoryUserInventory(ctx context.Context, tx pgx.Tx, arguments []any, count int, remaining int64) ([]DirectoryUserInventoryEntry, error) {
	rows, err := tx.Query(ctx, directoryUserInventoryReadSQL, append(arguments, count+1)...)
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
		if rows.Scan(&resource, &user, &command, &generation, &deleted, &wire) != nil || len(users) >= count || int64(len(wire)) > remaining {
			clear(wire)
			return nil, identity.UnavailableError{}
		}
		remaining -= int64(len(wire))
		entry, err := classifyDirectoryInventoryUser(resource, user, command, generation, deleted, wire)
		if err != nil {
			return nil, err
		}
		users = append(users, entry)
	}
	if rows.Err() != nil || len(users) != count || remaining != 0 {
		return nil, identity.UnavailableError{}
	}
	return users, nil
}

func classifyDirectoryInventoryUser(resource, user, command string, generation int64, deleted bool, wire []byte) (DirectoryUserInventoryEntry, error) {
	defer clear(wire)
	if _, err := identity.ParseSubjectID(resource); err != nil || !directoryGroupRoleLocalID(user) || generation < 1 {
		return DirectoryUserInventoryEntry{}, identity.UnavailableError{}
	}
	commandID, err := identity.ParseCommandID(command)
	if err != nil {
		return DirectoryUserInventoryEntry{}, identity.UnavailableError{}
	}
	target := DirectoryUserTarget{ResourceID: resource, UserID: identity.UserID(user)}
	observed, err := classifyDirectoryUser(target, true, deleted, user, command, wire)
	if err != nil {
		return DirectoryUserInventoryEntry{}, err
	}
	return DirectoryUserInventoryEntry{ResourceID: resource, UserID: target.UserID, State: observed.State, Revision: observed.Revision, Generation: uint64(generation), CommandID: commandID}, nil
}

// The ordered primary-key prefix includes live, inactive and retained deleted
// Users. The limit+1 preflight measures at most that many candidate lengths
// without returning payloads. Both statements bind the same original authority
// in one repeatable-read snapshot; a missing admission cannot look like empty.
const directoryUserInventoryPreflightSQL = directorySourceReadCTE + `SELECT EXISTS(SELECT 1 FROM admitted),count(*),COALESCE(sum(bounded_snapshot.bytes),0)::bigint
FROM admitted c
CROSS JOIN LATERAL (
 SELECT octet_length(resource) AS bytes FROM scim.users
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 ORDER BY resource_id LIMIT $13
) AS bounded_snapshot`

const directoryUserInventoryReadSQL = directorySourceReadCTE + `SELECT u.resource_id,u.user_id,u.command_id,u.generation,u.deleted,u.wire
FROM admitted c
CROSS JOIN LATERAL (
 SELECT resource_id,user_id,command_id,generation,deleted_at IS NOT NULL AS deleted,
 CASE WHEN octet_length(resource)<=131072 THEN resource END AS wire
 FROM scim.users
 WHERE tenant_id=c.tenant_id AND organization_id=c.organization_id AND provider_id=c.provider_id AND connection_id=c.connection_id
 ORDER BY resource_id LIMIT $13
) u
ORDER BY u.resource_id`
