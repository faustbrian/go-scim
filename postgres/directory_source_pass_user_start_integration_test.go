//go:build integration

package scimpostgres

import (
	"reflect"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryUserInventoryStartSelectsFirstPageFromOriginalAfterOwnerRestart(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	for _, name := range []string{"InitialUserOne", "InitialUserTwo"} {
		createDirectoryObservedUser(t, f, name)
	}
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	before := directoryGroupInventoryState(t, f)
	selector, err := groups.PrepareDirectoryUserInventoryStart(f.ctx, original)
	if err != nil {
		t.Fatal("prepare initial selector before reading any User page", err)
	}
	if selector.source.after != "" || selector.source.epoch.Scope != bindings.Scope || selector.source.epoch.ConnectionVersion != bindings.ConnectionVersion ||
		selector.source.epoch.Revision == 0 || !selector.source.admission.ValidUntil.Equal(bindings.ValidUntil) {
		t.Fatal("initial selector did not retain the exact original scope, epoch and deadline with an empty keyset")
	}
	wire, err := groups.SealDirectoryUserInventoryStart(f.ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(wire) })
	native, err := NewService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewGroupsService(native, 0)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := restarted.openDirectoryUserInventoryStart(f.ctx, wire)
	if err != nil || restored != selector {
		t.Fatal("reconstructed native owner did not retain exact initial custody", err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	page, err := restarted.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, budget)
	if err != nil || len(page.Users) != 1 || page.Complete || page.Epoch != selector.source.epoch ||
		page.Next.after != page.Users[0].ResourceID || page.Next.admission != selector.source.admission {
		t.Fatal("retained initial selector did not select the bounded first native User page", err)
	}
	var first string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT resource_id FROM scim.users ORDER BY resource_id LIMIT 1`).Scan(&first); err != nil || page.Users[0].ResourceID != first {
		t.Fatal("initial selector skipped the first User", err)
	}
	replay, err := restarted.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, budget)
	if err != nil || !reflect.DeepEqual(replay, page) {
		t.Fatal("restart retry selected a later page or renewed original admission", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("initial selection wrote source, access, audit, command or lifecycle state")
	}
}

func TestDirectoryUserInventoryStartPinsEpochBeforeFirstPageAndRejectsSourceChanges(t *testing.T) {
	for _, changed := range []string{"User epoch", "Group epoch", "source revoked", "source authorization"} {
		t.Run(changed, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			createDirectoryObservedUser(t, f, "InitialBeforeChange")
			original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			selector, err := groups.PrepareDirectoryUserInventoryStart(f.ctx, original)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := groups.SealDirectoryUserInventoryStart(f.ctx, selector)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { clear(wire) })
			switch changed {
			case "User epoch":
				createDirectoryObservedUser(t, f, "InitialChangedUserEpoch")
			case "Group epoch":
				createDirectoryInventoryGroup(t, f, groups, "InitialChangedGroupEpoch", "")
			case "source revoked":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "source authorization":
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				scope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(f.config.Scope.TenantID),
					PolicyNamespace: f.config.AuthorityNamespace, SubjectID: authorization.SubjectID(f.config.ActorID)}
				expected := selector.source.admission.AuthorizationEpoch
				advanced, err := authoritypg.AdvanceAuthority(f.ctx, tx, scope, expected, f.config.MaximumDuration)
				if err != nil || advanced.Version != expected+1 {
					t.Fatal("advance the exact original native source authorization epoch", err)
				}
				if err := tx.Commit(f.ctx); err != nil {
					t.Fatal("commit the native source authorization change before retrying sealed custody", err)
				}
			}
			before := directoryGroupInventoryState(t, f)
			page, err := groups.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes})
			if err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
				t.Fatal("changed initial source disclosed a page, prefix or replacement epoch", err)
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("failed initial selection changed native state")
			}
		})
	}
}

func TestDirectoryUserInventoryStartEmptyInventoryProducesOnlyGenuineTerminal(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := groups.PrepareDirectoryUserInventoryStart(f.ctx, original); err == nil || got != (DirectoryUserInventoryStart{}) {
		t.Fatal("uninstalled epoch schema supplied initial source custody")
	}
	installDirectorySourceEpoch(t, f)
	selector, err := groups.PrepareDirectoryUserInventoryStart(f.ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := groups.SealDirectoryUserInventoryStart(f.ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(wire) })
	page, err := groups.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, scim.SnapshotBudget{Resources: 1, Bytes: 1})
	if err != nil || !page.Complete || len(page.Users) != 0 || page.Next != (DirectoryUserInventoryPageCursor{}) ||
		page.Epoch != selector.source.epoch || page.Terminal == (DirectoryUserInventoryTerminal{}) {
		t.Fatal("genuinely empty initial read did not return its exact terminal", err)
	}
	if page.Terminal.source.admission != selector.source.admission {
		t.Fatal("empty first-page terminal renewed the original source")
	}
}

func TestDirectoryUserInventoryStartInvalidBudgetAndOverflowRetainOriginalSelection(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	createDirectoryObservedUser(t, f, "InitialBudgetUser")
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := groups.PrepareDirectoryUserInventoryStart(f.ctx, original)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := groups.SealDirectoryUserInventoryStart(f.ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(wire) })
	unchanged := slices.Clone(wire)
	t.Cleanup(func() { clear(unchanged) })
	if got, err := groups.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err != nil || !reflect.DeepEqual(got, DirectoryUserInventoryPage{}) {
		t.Fatal("byte overflow disclosed a prefix, epoch or successor", err)
	}
	for _, invalid := range []scim.SnapshotBudget{{}, {Resources: 1}, {Bytes: 1}, {Resources: f.config.Limits.SnapshotResources + 1, Bytes: 1}} {
		if got, err := groups.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, invalid); err == nil || !reflect.DeepEqual(got, DirectoryUserInventoryPage{}) {
			t.Fatal("invalid first-page budget disclosed a result", err)
		}
	}
	page, err := groups.ReadSealedDirectoryUserInventoryStart(f.ctx, wire, scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes})
	if err != nil || len(page.Users) != 1 || !page.Complete || page.Epoch != selector.source.epoch || !slices.Equal(wire, unchanged) {
		t.Fatal("larger valid budget did not retry the same unconsumed initial selection", err)
	}
}
