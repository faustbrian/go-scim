//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestManagedConnectionDeletionMaterialObservationKnownCustodyAndSnapshot(t *testing.T) {
	v := newManagedDeletionMaterialObservationFixture(t)
	selectManagedDeletionMaterialObservationWriters(t, v)
	target := createManagedDeletionMaterialObservationConnection(t, v, "known-target")
	siblingConnection := createManagedDeletionMaterialObservationConnection(t, v, "known-sibling")
	committed := commitManagedDeletionStandalonePatch(t, v, target, "material-observe-committed")
	unstarted := retainManagedDeletionUnstartedStandalonePatch(t, v, target)
	sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "material-observe-sibling")
	installManagedStandalonePreparationCutoverFixture(t, v)
	installManagedDeletionMaterialLegacyPresence(t, v)
	retireManagedDeletionMaterialObservationConnection(t, v, target)
	v.finishPrerequisites(t)
	clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-observe-clear")
	selected := selectStandalonePreparationInventory(t, v, clearHold)
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clearHold.Revision}
	assertManagedDeletionMaterialObservation(t, v, selected, scope, committed.command, sibling.command, false)
	finishManagedDeletionSettlementMaterial(t, v, clearHold.Revision)
	assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clearHold.Revision, true)
	assertManagedDeletionMaterialObservation(t, v, selected, scope, committed.command, sibling.command, false)

	dispose := func(original identity.CommandID, key string) {
		t.Helper()
		out, err := selected.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin,
			ConnectionDeletionStandalonePreparationRequest{Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: original},
			managedDeletionAuditRequestKey(t, key))
		if err != nil || out.CommandID == "" || out.OriginalCommandID != original {
			t.Fatal("the protected owner did not erase the actual selected native preparation", err)
		}
	}
	dispose(committed.command, "material-observe-dispose-committed")
	assertManagedDeletionStandalonePreparation(t, v, committed, false)
	assertManagedDeletionMaterialObservation(t, v, selected, scope, committed.command, sibling.command, false)

	ctx, cancel := context.WithTimeout(v.f.ctx, selected.config.MaximumDuration)
	defer cancel()
	tx, err := v.f.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var snapshotStarted int
	if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&snapshotStarted); err != nil || snapshotStarted != 1 {
		t.Fatal("establish the actual read-only primary snapshot before native erasure", err)
	}
	dispose(unstarted.command, "material-observe-dispose-unstarted")
	if ready, err := readManagedDeletionMaterialObservationForTest(ctx, tx, scope); err != nil || ready {
		t.Fatal("material observation escaped its original snapshot after real authorized erasure", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertManagedDeletionStandalonePreparation(t, v, unstarted, false)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
	assertManagedDeletionMaterialObservation(t, v, selected, scope, committed.command, sibling.command, true)

	held := v.recordHold(t, clearHold.Revision, ConnectionDeletionHoldHeld, "material-observe-held")
	for _, revision := range []uint64{clearHold.Revision, held.Revision} {
		blocked := scope
		blocked.HoldRevision = revision
		if ready, err := observeManagedDeletionMaterialReadyForTest(v.f.ctx, selected, blocked); ready || !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("a held deletion or stale clear hold admitted material observation", err)
		}
	}
	later := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "material-observe-later-clear")
	scope.HoldRevision = later.Revision
	assertManagedDeletionMaterialObservation(t, v, selected, scope, committed.command, sibling.command, true)
	foreign := scope
	foreign.Inventory.Generation++
	if ready, err := observeManagedDeletionMaterialReadyForTest(v.f.ctx, selected, foreign); ready || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("another deletion generation admitted material observation", err)
	}
	if ready, err := observeManagedDeletionMaterialReadyForTest(v.f.ctx, v.base, scope); ready || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an unselected dispatcher inferred material readiness", err)
	}
}

func TestManagedConnectionDeletionMaterialObservationLegacyTenantCustody(t *testing.T) {
	for _, origin := range []string{"target", "sibling"} {
		t.Run(origin, func(t *testing.T) {
			v := newManagedDeletionMaterialObservationFixture(t)
			target := createManagedDeletionMaterialObservationConnection(t, v, "legacy-target")
			siblingConnection := createManagedDeletionMaterialObservationConnection(t, v, "legacy-sibling")
			legacyConnection := target
			if origin == "sibling" {
				legacyConnection = siblingConnection
			}
			legacy := commitManagedDeletionStandalonePatch(t, v, legacyConnection, "material-observe-legacy")
			selectManagedDeletionMaterialObservationWriters(t, v)
			sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "material-observe-known-sibling")
			installManagedStandalonePreparationCutoverFixture(t, v)
			installManagedDeletionMaterialLegacyPresence(t, v)
			retireManagedDeletionMaterialObservationConnection(t, v, target)
			v.finishPrerequisites(t)
			clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-observe-legacy-clear")
			finishManagedDeletionSettlementMaterial(t, v, clearHold.Revision)
			selected := selectStandalonePreparationInventory(t, v, clearHold)
			scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clearHold.Revision}
			page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, scope, "", 1)
			if err != nil || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
				t.Fatal("the unchanged known-only inventory must remain empty for ambiguous legacy custody", err)
			}
			assertManagedDeletionSettlementMaterialReady(t, v, v.scope, clearHold.Revision, true)
			assertManagedDeletionMaterialObservation(t, v, selected, scope, legacy.command, sibling.command, false)
			assertManagedDeletionStandalonePreparation(t, v, legacy, true)
			assertManagedDeletionStandalonePreparation(t, v, sibling, true)
			if origin == "sibling" {
				return
			}
			out, err := selected.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin,
				ConnectionDeletionStandalonePreparationRequest{Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: legacy.command},
				managedDeletionAuditRequestKey(t, "material-observe-dispose-legacy"))
			if err != nil || out.CommandID == "" || out.OriginalCommandID != legacy.command {
				t.Fatal("the existing protected owner did not erase actual same-profile legacy input", err)
			}
			assertManagedDeletionStandalonePreparation(t, v, legacy, false)
			assertManagedDeletionMaterialObservation(t, v, selected, scope, legacy.command, sibling.command, true)
		})
	}
}

func TestManagedConnectionDeletionMaterialObservationRequiresInstalledBoundaries(t *testing.T) {
	v := newManagedDeletionMaterialObservationFixture(t)
	v.finishPrerequisites(t)
	clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "material-observe-boundaries-clear")
	finishManagedDeletionSettlementMaterial(t, v, clearHold.Revision)
	selected := selectStandalonePreparationInventory(t, v, clearHold)
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clearHold.Revision}
	assertUnavailable := func() {
		t.Helper()
		if ready, err := observeManagedDeletionMaterialReadyForTest(v.f.ctx, selected, scope); ready || !errors.As(err, new(identity.UnavailableError)) {
			t.Fatal("missing material observation prerequisite became successful readiness", err)
		}
	}
	assertUnavailable()
	installManagedStandalonePreparationCutoverFixture(t, v)
	assertUnavailable()
	installManagedDeletionMaterialLegacyPresence(t, v)
	if ready, err := observeManagedDeletionMaterialReadyForTest(v.f.ctx, selected, scope); err != nil || !ready {
		t.Fatal("fully installed empty actual material was not ready", err)
	}
	for _, trigger := range []string{"scim_managed_standalone_preparation_cutover_guard", "scim_managed_standalone_preparation_connection_guard"} {
		t.Run(trigger, func(t *testing.T) {
			tx, err := v.f.pool.Raw().Begin(v.f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(v.f.ctx)
			if _, err := tx.Exec(v.f.ctx, "ALTER TABLE identity.request_key_mappings DISABLE TRIGGER "+pgx.Identifier{trigger}.Sanitize()); err != nil {
				t.Fatal("prepare a rollback-only missing observation fence", err)
			}
			if ready, err := readManagedDeletionMaterialObservationForTest(v.f.ctx, tx, scope); ready || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("a lost required fence became successful material readiness", err)
			}
		})
	}
	for _, index := range []string{"identity_scim_preparation_legacy_presence", "identity_scim_preparation_live_scope"} {
		t.Run(index, func(t *testing.T) {
			tx, err := v.f.pool.Raw().Begin(v.f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(v.f.ctx)
			if _, err := tx.Exec(v.f.ctx, "DROP INDEX identity."+pgx.Identifier{index}.Sanitize()); err != nil {
				t.Fatal("prepare a rollback-only absent observation access path", err)
			}
			if ready, err := readManagedDeletionMaterialObservationForTest(v.f.ctx, tx, scope); ready || !errors.As(err, new(identity.UnavailableError)) {
				t.Fatal("a lost required index became successful material readiness", err)
			}
		})
	}
}

func newManagedDeletionMaterialObservationFixture(t *testing.T) *managedDeletionVerifierFixture {
	t.Helper()
	v := newManagedDeletionSettlementMaterialFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	return v
}

func createManagedDeletionMaterialObservationConnection(t *testing.T, v *managedDeletionVerifierFixture, name string) ConnectionCreateResult {
	t.Helper()
	created, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "material-observation", name))
	if err != nil {
		t.Fatal("create the real material observation connection", err)
	}
	return created
}

func selectManagedDeletionMaterialObservationWriters(t *testing.T, v *managedDeletionVerifierFixture) {
	t.Helper()
	var err error
	v.base, err = v.base.WithStandalonePatchPreparationProvenance()
	if err == nil {
		v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	}
	if err != nil {
		t.Fatal("select the existing annotated native writers", err)
	}
}

func retireManagedDeletionMaterialObservationConnection(t *testing.T, v *managedDeletionVerifierFixture, target ConnectionCreateResult) {
	t.Helper()
	policy := v.service.deletionVerifierPolicy
	retireManagedDeletionBulkPreparationScope(t, v, target)
	var err error
	v.service, err = v.base.WithConnectionDeletionVerifierDisposition(policy)
	if err == nil {
		v.service, err = v.service.WithConnectionDeletionMappingDisposition(policy)
	}
	if err == nil {
		v.service, err = v.service.WithConnectionDeletionBulkPreparationDisposition(policy)
	}
	if err == nil {
		v.service, err = v.service.WithConnectionDeletionExternalIDDisposition(policy)
	}
	if err != nil {
		t.Fatal("retain the genuine material owners for the new exact pending deletion", err)
	}
}

func installManagedDeletionMaterialLegacyPresence(t *testing.T, v *managedDeletionVerifierFixture) {
	t.Helper()
	history, err := (kernel.SCIMStandalonePreparationLegacyPresenceMigrationSource{
		Base: kernel.SCIMStandalonePreparationProvenanceMigrationSource{
			Base: kernel.SCIMStandalonePreparationDispositionMigrationSource{
				Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
			},
			Version: 92, ValidationVersion: 93, IndexVersion: 94,
		},
		Version: 100,
	}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load the actual optional kernel tenant legacy access path", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install the actual kernel tenant legacy access path", err)
	}
}

func assertManagedDeletionMaterialObservation(t *testing.T, v *managedDeletionVerifierFixture, selected *ManagedConnectionService,
	scope ConnectionDeletionStandalonePreparationInventoryScope, target, sibling identity.CommandID, want bool,
) {
	t.Helper()
	custody := snapshotManagedDeletionStandaloneCustody(t, v, target, sibling)
	retention := snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target, sibling, scope.HoldRevision)
	ready, err := observeManagedDeletionMaterialReadyForTest(v.f.ctx, selected, scope)
	if err != nil || ready != want {
		t.Fatalf("native product material observation = %t, want %t: %v", ready, want, err)
	}
	if snapshotManagedDeletionStandaloneCustody(t, v, target, sibling) != custody ||
		snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target, sibling, scope.HoldRevision) != retention {
		t.Fatal("read-only material observation changed original custody, sibling, directory, current hold or pending deletion")
	}
}

func observeManagedDeletionMaterialReadyForTest(ctx context.Context, selected *ManagedConnectionService,
	scope ConnectionDeletionStandalonePreparationInventoryScope,
) (bool, error) {
	return selected.ObserveConnectionDeletionMaterialReady(ctx, scope)
}

func readManagedDeletionMaterialObservationForTest(ctx context.Context, tx pgx.Tx,
	scope ConnectionDeletionStandalonePreparationInventoryScope,
) (bool, error) {
	return readConnectionDeletionMaterialReady(ctx, tx, scope)
}
