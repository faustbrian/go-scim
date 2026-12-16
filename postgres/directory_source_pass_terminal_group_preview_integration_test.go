//go:build integration

package scimpostgres

import (
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryTerminalGroupPreviewReadsCompleteFirstPage(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	member, _ := createDirectoryObservedUser(t, f, "TerminalGroupPreviewMember")
	group := createDirectoryInventoryGroup(t, f, groups, "TerminalGroupPreviewGroup", `,"members":[{"type":"User","value":"`+member.ResourceID+`"}]`)
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 128, Bytes: f.config.Limits.SnapshotBytes}
	users, err := groups.ReadDirectoryUserInventoryPage(f.ctx, original, budget)
	if err != nil || !users.Complete || len(users.Users) != 1 {
		t.Fatal("exhaust actual native Users before starting Groups", err)
	}
	retained, err := groups.SealDirectoryUserInventoryTerminal(f.ctx, users.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(retained)
	before := directoryGroupInventoryState(t, f)
	page, reads, err := groups.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, retained, budget)
	if err != nil || !page.Complete || len(page.Groups) != 1 || page.Groups[0].ResourceID != groupID(t, group) || page.Next != (DirectoryGroupInventoryPageCursor{}) || page.Epoch != users.Epoch {
		t.Fatal("complete first Group page lost its original custody or required a successor", err)
	}
	if reads.owner != groups || reads.cursor.source != users.Terminal.source {
		t.Fatal("terminal bridge renewed original authority, profile, epoch or deadline")
	}
	wantPage, err := groups.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, retained, budget)
	if err != nil || !reflect.DeepEqual(page, wantPage) {
		t.Fatal("read lens changed the incumbent terminal-to-Group selection", err)
	}
	selected := []string{member.ResourceID}
	wantUsers, err := groups.ReadDirectoryUsersByResourceIDs(f.ctx, original, users.Epoch, selected, budget)
	if err != nil {
		t.Fatal(err)
	}
	actualUsers, err := reads.ReadUsersByResourceIDs(f.ctx, selected, budget)
	if err != nil || !actualUsers.Complete || len(actualUsers.Users) != 1 || !reflect.DeepEqual(actualUsers, wantUsers) {
		t.Fatal("terminal read lens lost exact persisted native User evidence", err)
	}
	edges := []DirectoryGroupRoleEdge{{GroupID: groupID(t, group), MemberResourceID: member.ResourceID, UserID: member.UserID}}
	states, err := reads.ReadGroupEdgeStates(f.ctx, edges)
	if err != nil || !reflect.DeepEqual(states, []DirectoryGroupEdgeState{DirectoryGroupEdgePresent}) {
		t.Fatal("terminal read lens lost original positive Group edge evidence", err)
	}
	if epoch, err := reads.ReadSourceEpoch(f.ctx); err != nil || epoch != users.Epoch {
		t.Fatal("terminal read lens changed the captured source epoch", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("first-page preview or targeted evidence changed native state")
	}
	createDirectoryObservedUser(t, f, "TerminalGroupPreviewLaterUser")
	if result, err := reads.ReadUsersByResourceIDs(f.ctx, selected, budget); err == nil || !reflect.DeepEqual(result, DirectoryUserInventory{}) {
		t.Fatal("original read lens silently adopted a later source epoch", err)
	}
	if page, lens, err := groups.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, retained, budget); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) || lens != (DirectoryGroupPreviewReadLens{}) {
		t.Fatal("changed source returned a Group prefix or usable lens", err)
	}
}

func TestDirectoryTerminalGroupPreviewRejectsForeignAndExpiredOriginal(t *testing.T) {
	x := newDirectorySourcePassPhaseBridgeFixture(t, true)
	f := x.fixture
	retained, err := x.groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(retained)
	_, foreign := nativeGroupsFixture(t)
	if page, lens, err := foreign.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, retained, x.budget); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) || lens != (DirectoryGroupPreviewReadLens{}) {
		t.Fatal("foreign owner restored another source's terminal lens", err)
	}
	_, reads, err := x.groups.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, retained, x.budget)
	if err != nil {
		t.Fatal(err)
	}
	delay := time.Until(x.admission.ValidUntil) + 10*time.Millisecond
	if delay <= 0 || delay > 21*time.Second {
		t.Fatal("fixture did not retain bounded original expiry")
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		t.Fatal("fixture expired before original admission", f.ctx.Err())
	case <-timer.C:
	}
	before := directoryGroupInventoryState(t, f)
	page, lens, err := x.groups.ContinueSealedDirectoryUserInventoryToGroupsWithPreviewReads(f.ctx, retained, x.budget)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) || lens != (DirectoryGroupPreviewReadLens{}) {
		t.Fatal("expired original renewed the first Group page or read lens", err)
	}
	if epoch, err := reads.ReadSourceEpoch(f.ctx); !errors.As(err, &forbidden) || epoch != (DirectorySourceEpoch{}) {
		t.Fatal("previously issued terminal read lens renewed original expiry", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("foreign or expired terminal preview changed native state")
	}
}
