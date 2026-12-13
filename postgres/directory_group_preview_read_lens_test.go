package scimpostgres

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryGroupPreviewReadLensRejectsMissingForeignAndExpiredOriginal(t *testing.T) {
	owner, cursor := directoryGroupInventoryCustodyCodec(t)
	foreign := *owner.native
	foreign.profile[0]++
	expired := cursor
	expired.source.admission.ValidUntil = time.Now().Add(-time.Second)
	for _, lens := range []DirectoryGroupPreviewReadLens{
		{}, {owner: &GroupsService{}, cursor: cursor}, {owner: owner},
		{owner: &GroupsService{native: &foreign}, cursor: cursor}, {owner: owner, cursor: expired},
	} {
		if got, err := lens.ReadUserInventory(t.Context(), scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("unusable original disclosed User inventory", err)
		}
		if got, err := lens.ReadUsersByResourceIDs(t.Context(), []string{"not-canonical"}, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("unusable original disclosed targeted User inventory", err)
		}
		if got, err := lens.ReadGroupEdgeStates(t.Context(), []DirectoryGroupRoleEdge{{}}); err == nil || got != nil {
			t.Fatal("unusable original disclosed Group edges", err)
		}
		if got, err := lens.ReadSourceEpoch(t.Context()); err == nil || got != (DirectorySourceEpoch{}) {
			t.Fatal("unusable original disclosed source epoch", err)
		}
	}
	lens := DirectoryGroupPreviewReadLens{owner: owner, cursor: cursor}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{nil, cancelled} {
		if got, err := lens.ReadUserInventory(ctx, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("unusable context disclosed User inventory", err)
		}
		if got, err := lens.ReadUsersByResourceIDs(ctx, []string{"not-canonical"}, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("unusable context disclosed targeted User inventory", err)
		}
		if got, err := lens.ReadGroupEdgeStates(ctx, []DirectoryGroupRoleEdge{{}}); err == nil || got != nil {
			t.Fatal("unusable context disclosed Group edges", err)
		}
		if got, err := lens.ReadSourceEpoch(ctx); err == nil || got != (DirectorySourceEpoch{}) {
			t.Fatal("unusable context disclosed source epoch", err)
		}
	}
}

func TestDirectoryGroupPreviewReadLensProtectsOriginalAndFailedRestoration(t *testing.T) {
	owner, cursor := directoryGroupInventoryCustodyCodec(t)
	lens := DirectoryGroupPreviewReadLens{owner: owner, cursor: cursor}
	if got := fmt.Sprintf("%#v", lens); got != "scimpostgres.DirectoryGroupPreviewReadLens(redacted)" {
		t.Fatal("preview lens formatting disclosed original source")
	}
	if _, err := lens.MarshalJSON(); err == nil {
		t.Fatal("preview lens serialized original authority")
	}
	if _, err := lens.MarshalText(); err == nil {
		t.Fatal("preview lens serialized original authority as text")
	}
	for _, retained := range [][]byte{nil, []byte("not-an-envelope")} {
		page, reads, err := owner.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(t.Context(), retained, scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) || reads != (DirectoryGroupPreviewReadLens{}) {
			t.Fatal("failed Group restoration disclosed a page or read lens", err)
		}
	}
}
