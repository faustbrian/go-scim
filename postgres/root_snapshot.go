package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

func (b managedRootSearchBridge) SnapshotRoot(ctx context.Context, connection scim.Connection, budget scim.SnapshotBudget) (scim.RootSnapshot, error) {
	i, err := currentInvocation(ctx)
	if err != nil || connection != i.connection || !liveConnection(ctx, connection) {
		return scim.RootSnapshot{}, identity.ForbiddenError{}
	}
	s := b.service
	if !validNativeSnapshotBudget(s.config().Limits, budget) {
		return scim.RootSnapshot{}, identity.InvalidInputError{Field: "scim_snapshot_budget"}
	}
	tx, err := s.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return scim.RootSnapshot{}, identity.UnavailableError{}
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.config().MaximumDuration)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	result, err := readNativeRootSnapshot(ctx, tx, connection.Scope, budget)
	if err != nil {
		return scim.RootSnapshot{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return scim.RootSnapshot{}, identity.UnavailableError{}
	}
	if err := s.recheckRead(ctx, i); err != nil {
		return scim.RootSnapshot{}, err
	}
	return result, nil
}

func readNativeRootSnapshot(ctx context.Context, tx pgx.Tx, scope scim.Scope, budget scim.SnapshotBudget) (scim.RootSnapshot, error) {
	result := scim.RootSnapshot{Scope: scope}
	users, groups := nativeSnapshotPartition(false), nativeSnapshotPartition(true)
	userSize, err := users.preflight(ctx, tx, scope, budget.Resources)
	if err != nil {
		return scim.RootSnapshot{}, err
	}
	if !userSize.fits(budget) {
		return result, nil
	}
	remaining := scim.SnapshotBudget{Resources: budget.Resources - int(userSize.count), Bytes: budget.Bytes - int(userSize.bytes)}
	groupSize, err := groups.preflight(ctx, tx, scope, remaining.Resources)
	if err != nil {
		return scim.RootSnapshot{}, err
	}
	if !groupSize.fits(remaining) {
		return result, nil
	}
	// No resource body enters the adapter until the combined raw bytes and
	// count fit. Both partitions use the same transaction snapshot.
	userValues, err := users.read(ctx, tx, scope, int(userSize.count), userSize.bytes)
	if err != nil {
		return scim.RootSnapshot{}, err
	}
	groupValues, err := groups.read(ctx, tx, scope, int(groupSize.count), groupSize.bytes)
	if err != nil {
		return scim.RootSnapshot{}, err
	}
	result.Resources = make([]scim.RootResource, 0, len(userValues)+len(groupValues))
	for _, resource := range userValues {
		result.Resources = append(result.Resources, scim.RootResource{Type: scim.RootUser, Resource: resource})
	}
	for _, resource := range groupValues {
		result.Resources = append(result.Resources, scim.RootResource{Type: scim.RootGroup, Resource: resource})
	}
	result.Complete = true
	return result, nil
}
