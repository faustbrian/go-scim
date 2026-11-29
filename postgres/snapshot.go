package scimpostgres

import (
	"context"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

// Snapshot deliberately leaves filter/sort/projection semantics with the public
// SCIM owner. PostgreSQL provides one bounded complete connection snapshot; a
// preflight over at most limit+1 rows rejects excess before resource decoding.
// Repeatable read keeps that admission and all returned values on one snapshot,
// so concurrent writers cannot turn a complete result into a partial count.
func (b *protocolBridge) Snapshot(ctx context.Context, scope scim.Scope, budget scim.SnapshotBudget) (scim.Snapshot, error) {
	i, err := currentInvocation(ctx)
	if err != nil || scope != i.connection.Scope || !liveConnection(ctx, i.connection) {
		return scim.Snapshot{}, identity.ForbiddenError{}
	}
	s := b.service
	if !validNativeSnapshotBudget(s.config().Limits, budget) {
		return scim.Snapshot{}, identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}
	tx, err := s.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return scim.Snapshot{}, identity.UnavailableError{}
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.config().MaximumDuration)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	partition := nativeSnapshotPartition(b.groups)
	size, err := partition.preflight(ctx, tx, scope, budget.Resources)
	if err != nil {
		return scim.Snapshot{}, err
	}
	if !size.fits(budget) {
		if err := tx.Commit(ctx); err != nil {
			return scim.Snapshot{}, identity.UnavailableError{}
		}
		if err := s.recheckRead(ctx, i); err != nil {
			return scim.Snapshot{}, err
		}
		return scim.Snapshot{Complete: false}, nil
	}
	resources, err := partition.read(ctx, tx, scope, int(size.count), int64(budget.Bytes))
	if err != nil {
		return scim.Snapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return scim.Snapshot{}, identity.UnavailableError{}
	}
	if err := s.recheckRead(ctx, i); err != nil {
		return scim.Snapshot{}, err
	}
	return scim.Snapshot{Resources: resources, Complete: true}, nil
}

func validNativeSnapshotBudget(limits scim.Limits, budget scim.SnapshotBudget) bool {
	return budget.Resources >= 1 && budget.Resources <= limits.SnapshotResources &&
		budget.Bytes >= 1 && budget.Bytes <= limits.SnapshotBytes
}

const nativeUserSnapshotPreflight = `SELECT count(*),COALESCE(sum(octet_length(resource)),0)::bigint FROM (
 SELECT resource FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND deleted_at IS NULL ORDER BY resource_id LIMIT $5
) AS bounded_snapshot`

const nativeGroupSnapshotPreflight = `SELECT count(*),COALESCE(sum(octet_length(resource)),0)::bigint FROM (
 SELECT resource FROM scim.groups WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND deleted_at IS NULL ORDER BY resource_id LIMIT $5
) AS bounded_snapshot`

const nativeUserSnapshotRead = `SELECT s.resource_id,s.user_id,s.resource,u.status FROM scim.users s
 JOIN identity.users u ON u.tenant_id=s.tenant_id AND u.user_id=s.user_id
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3 AND s.connection_id=$4 AND s.deleted_at IS NULL ORDER BY s.resource_id`

const nativeGroupSnapshotRead = `SELECT resource_id,''::text,resource,''::text FROM scim.groups WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND deleted_at IS NULL ORDER BY resource_id`

type snapshotPartition struct {
	groups                bool
	preflightSQL, readSQL string
}

func nativeSnapshotPartition(groups bool) snapshotPartition {
	if groups {
		return snapshotPartition{groups: true, preflightSQL: nativeGroupSnapshotPreflight, readSQL: nativeGroupSnapshotRead}
	}
	return snapshotPartition{preflightSQL: nativeUserSnapshotPreflight, readSQL: nativeUserSnapshotRead}
}

type snapshotSize struct{ count, bytes int64 }

func (s snapshotSize) fits(budget scim.SnapshotBudget) bool {
	return s.count <= int64(budget.Resources) && s.bytes <= int64(budget.Bytes)
}

func (p snapshotPartition) preflight(ctx context.Context, tx pgx.Tx, scope scim.Scope, maximum int) (snapshotSize, error) {
	var size snapshotSize
	args := append(scopeArgs(scope), maximum+1)
	err := tx.QueryRow(ctx, p.preflightSQL, args...).Scan(&size.count, &size.bytes)
	if err != nil || size.count < 0 || size.bytes < 0 {
		return snapshotSize{}, identity.UnavailableError{}
	}
	return size, nil
}

func (p snapshotPartition) read(ctx context.Context, tx pgx.Tx, scope scim.Scope, count int, remaining int64) ([]scim.Resource, error) {
	rows, err := tx.Query(ctx, p.readSQL, scopeArgs(scope)...)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer rows.Close()
	resources := make([]scim.Resource, 0, count)
	for rows.Next() {
		var id, user, status string
		var wire []byte
		if rows.Scan(&id, &user, &wire, &status) != nil || len(resources) >= count || len(wire) > 131072 || int64(len(wire)) > remaining {
			return nil, identity.UnavailableError{}
		}
		if _, err := identity.ParseSubjectID(id); err != nil || !p.groups && (user != id || status != string(identity.StatusActive)) {
			return nil, identity.ForbiddenError{}
		}
		var resource scim.Resource
		if json.Unmarshal(wire, &resource) != nil || resource.ID != id {
			return nil, identity.UnavailableError{}
		}
		remaining -= int64(len(wire))
		resources = append(resources, resource)
	}
	if rows.Err() != nil || len(resources) != count {
		return nil, identity.UnavailableError{}
	}
	return resources, nil
}
