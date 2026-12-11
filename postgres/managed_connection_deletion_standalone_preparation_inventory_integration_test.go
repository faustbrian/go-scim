//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestManagedConnectionDeletionStandalonePreparationInventoryNative(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	create := func(name string) ConnectionCreateResult {
		t.Helper()
		connection, err := v.service.ConnectionCreate(v.f.ctx, managedConnectionCreateRequest(t, v.f, "standalone-inventory", name))
		if err != nil {
			t.Fatal("create native inventory connection", err)
		}
		return connection
	}
	target, sibling := create("standalone-inventory-target"), create("standalone-inventory-sibling")
	legacy := commitManagedDeletionStandalonePatch(t, v, target, "inventory-legacy")
	var err error
	if v.service, err = v.service.WithStandalonePatchPreparationProvenance(); err != nil {
		t.Fatal("select current standalone custody", err)
	}
	committed := commitManagedDeletionStandalonePatch(t, v, target, "inventory-committed")
	unstarted := retainManagedDeletionUnstartedStandalonePatch(t, v, target)
	peer := commitManagedDeletionStandalonePatch(t, v, sibling, "inventory-sibling")
	retireManagedDeletionBulkPreparationScope(t, v, target)
	v.finishPrerequisites(t)
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "standalone-inventory-held")
	clearHold := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "standalone-inventory-clear")
	pageScope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clearHold.Revision}
	if page, err := v.base.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, pageScope, "", 1); err == nil || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
		t.Fatal("unselected detached worker disclosed command identities")
	}
	selected := selectStandalonePreparationInventory(t, v, clearHold)
	ordered := []identity.CommandID{committed.command, unstarted.command}
	slices.SortFunc(ordered, func(a, b identity.CommandID) int {
		left, _ := base64.RawURLEncoding.DecodeString(string(a))
		right, _ := base64.RawURLEncoding.DecodeString(string(b))
		return bytes.Compare(left, right)
	})
	assertPage := func(after, next identity.CommandID, want ...identity.CommandID) {
		t.Helper()
		page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, pageScope, after, 1)
		if err != nil || !slices.Equal(page.OriginalCommandIDs, want) || page.NextAfter != next {
			t.Fatal("known inventory lost scope, exclusive binary order or continuation", err)
		}
	}
	stale := pageScope
	stale.HoldRevision = held.Revision
	if page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, stale, "", 1); err == nil || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
		t.Fatal("stale hold revision disclosed inventory or appeared to finish it")
	}
	assertPage("", ordered[0], ordered[0])
	assertPage(ordered[0], "", ordered[1])
	assertPage(ordered[1], "")
	for i, command := range ordered {
		request := ConnectionDeletionStandalonePreparationRequest{Scope: v.scope, HoldRevision: clearHold.Revision, OriginalCommandID: command}
		out, err := selected.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
			managedDeletionAuditRequestKey(t, "standalone-inventory-dispose-"+string(command)))
		if err != nil || out.CommandID == "" || out.OriginalCommandID != command {
			t.Fatal("protected owner did not dispose of a genuine discovered input", err)
		}
		assertPage("", "", ordered[i+1:]...)
	}
	// An empty known-only page does not mean legacy or sibling custody is gone.
	assertManagedDeletionStandalonePreparation(t, v, legacy, true)
	assertManagedDeletionStandalonePreparation(t, v, peer, true)
}

func TestManagedConnectionDeletionStandalonePreparationInventoryRequiresInstalledGuard(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-inventory-unready-clear")
	selected := selectStandalonePreparationInventory(t, v, clearHold)
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clearHold.Revision}
	page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, scope, "", 1)
	if !errors.As(err, new(identity.UnavailableError)) || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
		t.Fatal("an absent native guard looked like empty custody", err)
	}
}

func TestManagedConnectionDeletionStandalonePreparationInventoryRequiresRetirementStorage(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	clearHold := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-inventory-retirement-unready")
	selected := selectStandalonePreparationInventory(t, v, clearHold)
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clearHold.Revision}
	assertUnavailable := func() {
		t.Helper()
		page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, scope, "", 1)
		if !errors.As(err, new(identity.UnavailableError)) || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
			t.Fatal("an absent retirement prerequisite looked like empty custody", err)
		}
	}
	assertUnavailable()
	installManagedUnstartedStandalonePreparationHistory(t, v)
	page, err := selected.ObserveConnectionDeletionStandalonePreparations(v.f.ctx, scope, "", 1)
	if err != nil || len(page.OriginalCommandIDs) != 0 || page.NextAfter != "" {
		t.Fatal("fully installed empty inventory was not available", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `ALTER TABLE identity.identity_command_id_claims DISABLE TRIGGER scim_preparation_retirement_requires_erasure`); err != nil {
		t.Fatal("disable retirement trigger in isolated fixture", err)
	}
	assertUnavailable()
}

func selectStandalonePreparationInventory(t *testing.T, v *managedDeletionVerifierFixture, clearHold ConnectionDeletionHoldResult) *ManagedConnectionService {
	t.Helper()
	selected, err := v.base.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal("select inventory provenance", err)
	}
	selected, err = selected.WithUnstartedStandalonePatchPreparationRetirement()
	if err != nil {
		t.Fatal("select exact original retirement for known inventory", err)
	}
	selected, err = selected.WithConnectionDeletionStandalonePreparationDisposition(managedHistoricalStandalonePreparationPolicy(v, clearHold))
	if err != nil {
		t.Fatal("select the current standalone disposition policy", err)
	}
	return selected
}
