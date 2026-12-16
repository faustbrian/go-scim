package scimpostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ObserveConnectionDeletionMaterialReady observes native retained-material
// readiness for an already-authorized trusted deletion dispatcher. It uses
// one bounded, read-only repeatable-read transaction on the borrowed primary
// pool. The exact pending deletion and latest explicit clear hold must match.
// Select provenance, unstarted retirement and the standalone disposition policy
// as for ObserveConnectionDeletionStandalonePreparations; this observation
// neither invokes nor grants that policy or any dispatch/erasure authority.
//
// Install all native material disposition histories, known preparation
// inventory prerequisites, ManagedConnectionStandalonePreparationCutoverMigrationSource
// and the kernel SCIMStandalonePreparationLegacyPresenceMigrationSource first.
// Missing or incompatible required guards/access paths return Unavailable,
// never successful absence. Missing, stale or held admission is Forbidden.
//
// True means the existing native material checkpoints are complete, no known
// retained standalone PATCH input belongs to the selected connection and no
// unannotated native PATCH custody remains anywhere in its tenant, all in this
// snapshot. Legacy custody cannot be attributed to a connection, so even a
// sibling's legacy input conservatively prevents readiness. Known siblings
// do not. False means not ready; it does not assert that unknown history is
// clean. Neither result settles or closes a cascade, acknowledges consumers,
// authorizes action, guarantees a later snapshot or changes any stored state.
func (s *ManagedConnectionService) ObserveConnectionDeletionMaterialReady(ctx context.Context,
	scope ConnectionDeletionStandalonePreparationInventoryScope,
) (bool, error) {
	if ctx == nil || s == nil || s.pool == nil || s.writer == nil {
		return false, ErrInvalidConfiguration
	}
	writer := s.writer()
	if writer == nil || !writer.standalonePatchPreparationProvenance || !writer.unstartedStandalonePatchRetirement ||
		s.deletionStandalonePreparationPolicy == nil {
		return false, identity.ForbiddenError{}
	}
	if !scope.Inventory.valid() || scope.HoldRevision == 0 || scope.HoldRevision > math.MaxInt64 {
		return false, identity.InvalidInputError{Field: "scim_deletion_material_observation"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	tx, err := s.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return false, managedConnectionReadError(ctx, err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), s.config.MaximumDuration)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	ready, err := readConnectionDeletionMaterialReady(ctx, tx, scope)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, managedConnectionReadError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return ready, nil
}

// The caller owns validation, the bounded context and transaction snapshot.
// Check every prerequisite even when another material category is unfinished;
// an unavailable historical read must never become successful absence.
func readConnectionDeletionMaterialReady(ctx context.Context, tx pgx.Tx,
	scope ConnectionDeletionStandalonePreparationInventoryScope,
) (bool, error) {
	reader := func(ctx context.Context, query string, args ...any) (connectionInventoryRows, error) {
		return tx.Query(ctx, query, args...)
	}
	legacy := func(ctx context.Context) (bool, error) {
		return kernel.ReadSCIMStandalonePatchLegacyPreparationPresence(ctx, tx, scope.Inventory.Connection.TenantID)
	}
	return readConnectionDeletionMaterialReadyUsing(ctx, reader, legacy, scope)
}

// Reuse the same catalog-gated SQL for detached observation and protected Work.
// The native mutation supplies its exact invocation-bound legacy reader and
// holds its authority/connection fences; this helper does not establish them.
func readConnectionDeletionMaterialReadyUsing(ctx context.Context, reader connectionDeletionSettlementMaterialReader,
	readLegacy func(context.Context) (bool, error), scope ConnectionDeletionStandalonePreparationInventoryScope,
) (bool, error) {
	var cutover bool
	rows, err := reader(ctx, connectionDeletionMaterialCutoverReadySQL, managedConnectionStandalonePreparationCutoverSQL)
	err = readSingleSSOProviderSettlementRow(rows, err, func(row settlementRow) error { return row.Scan(&cutover) })
	if err != nil {
		return false, managedConnectionReadError(ctx, err)
	}
	if !cutover {
		return false, identity.UnavailableError{}
	}
	hold, err := bigintArgument(scope.HoldRevision)
	if err != nil {
		return false, err
	}
	args := append(scope.Inventory.args(), hold, []byte{}, int64(2), managedConnectionStandalonePreparationGuardSQL)
	rows, err = reader(ctx, observeConnectionDeletionStandalonePreparationsSQL, args...)
	known, err := readConnectionDeletionStandalonePreparationPage(ctx, rows, err, nil, 1)
	if err != nil {
		return false, err
	}
	legacy, err := readLegacy(ctx)
	if err != nil {
		return false, err
	}
	material, err := connectionDeletionSettlementMaterialReady(ctx, reader, scope.Inventory, scope.HoldRevision)
	if err != nil {
		return false, err
	}
	return material && !legacy && len(known.OriginalCommandIDs) == 0, nil
}

// The existing inventory proves the predecessor guard, native provenance and
// scoped live-custody index. Also require the exact separately selected cutover
// and the kernel's DELETE/TRUNCATE immutability. Checking installation alone
// cannot establish either tenant legacy absence or completed material cleanup.
const connectionDeletionMaterialCutoverReadySQL = `SELECT EXISTS(
 SELECT 1 FROM pg_catalog.pg_trigger t
 JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE t.tgrelid='identity.request_key_mappings'::regclass
 AND t.tgname='scim_managed_standalone_preparation_cutover_guard'
 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=7 AND t.tgnargs=0
 AND NOT t.tgdeferrable AND NOT t.tginitdeferred AND t.tgconstraint=0
 AND t.tgfoid=pg_catalog.to_regprocedure('scim.require_proven_standalone_preparation()')
 AND NOT p.prosecdef AND p.provolatile='v' AND l.lanname='plpgsql' AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND p.prosrc=split_part($1::text,'$cutover$',2)
 AND regexp_replace(pg_catalog.pg_get_triggerdef(t.oid),'[[:space:]()]|::text','','g')=
 'CREATETRIGGERscim_managed_standalone_preparation_cutover_guardBEFOREINSERTONidentity.request_key_mappingsFOREACHROWWHENnew.request_preparation_ciphertextISNOTNULLANDnew.scim_preparation_profileISNULLANDnew.actor_kind=''service-account''ANDnew.method=''PATCH''ANDnew.route_id=''identity.scim.user-patch''ANDnew.namespace~''^scim-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]-managed-patch-v1$''EXECUTEFUNCTIONscim.require_proven_standalone_preparation'
) AND EXISTS(
 SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid='identity.request_key_mappings'::regclass AND t.tgname='request_key_mapping_immutable'
 AND t.tgfoid=pg_catalog.to_regprocedure('identity.request_key_immutable()') AND t.tgtype=42
 AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgqual IS NULL AND t.tgnargs=0
)`
