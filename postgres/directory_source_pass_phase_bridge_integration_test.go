//go:build integration

package scimpostgres

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// These tests select the not-yet-implemented native Terminal, explicit sealing,
// and same-original next-lane API. Terminal must be minted only by an actual
// final User page after its live owner/epoch recheck, including an empty source.
// No test constructs terminal evidence or changes an admission/cursor snapshot.
func TestDirectorySourcePassPhaseBridgeRetainsActualTerminalUsersForGroups(t *testing.T) {
	for _, populated := range []bool{false, true} {
		name := "initial-empty-users"
		if populated {
			name = "actual-last-user-page"
		}
		t.Run(name, func(t *testing.T) {
			x := newDirectorySourcePassPhaseBridgeFixture(t, populated)
			f, groups := x.fixture, x.groups
			before := directoryGroupInventoryState(t, f)
			retained, err := groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal)
			if err != nil || len(retained) == 0 || len(retained) > directoryUserInventoryCursorCiphertextBytes {
				t.Fatal("retain only the genuine native terminal User custody within its native bound", err)
			}
			defer clear(retained)
			fresh, err := NewGroupsService(f.service, scim.DefaultGroupMembers)
			if err != nil {
				t.Fatal("reconstruct identically configured native Groups owner without fresh observation", err)
			}
			first, err := fresh.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, retained, x.budget)
			if err != nil || first.Complete || len(first.Groups) != 1 || first.Groups[0].ResourceID != x.groupIDs[0] ||
				first.Next == (DirectoryGroupInventoryPageCursor{}) || first.Epoch != x.terminal.Epoch {
				t.Fatal("genuine terminal custody did not start the first original-epoch Groups page", err)
			}
			if first.Next.source.profile != f.service.profile || first.Next.source.providerDeletionFence != f.service.fenceSSOProviderDeletion ||
				first.Next.source.admission != x.admission || first.Next.source.epoch != x.terminal.Epoch {
				t.Fatal("phase transition changed original native profile, source admission, epoch or deadline")
			}
			if replay, err := fresh.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, retained, x.budget); err != nil || !reflect.DeepEqual(replay, first) {
				t.Fatal("exact terminal replay consumed or changed the first Groups selection", err)
			}
			second, err := fresh.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, x.budget)
			if err != nil || second.Complete || len(second.Groups) != 1 || second.Groups[0].ResourceID != x.groupIDs[1] || second.Epoch != first.Epoch ||
				second.Next.source.admission != x.admission {
				t.Fatal("ordinary subsequent Groups continuation lost original custody", err)
			}
			last, err := fresh.ContinueDirectoryGroupInventoryPage(f.ctx, second.Next, x.budget)
			if err != nil || !last.Complete || len(last.Groups) != 0 || last.Next != (DirectoryGroupInventoryPageCursor{}) || last.Epoch != first.Epoch {
				t.Fatal("bounded Groups continuation did not exhaust the exact original native inventory", err)
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("phase bridge, exact replay or ordinary continuation changed native owner state")
			}
		})
	}
}

func TestDirectorySourcePassPhaseBridgeRejectsExpiredOriginalDeadline(t *testing.T) {
	x := newDirectorySourcePassPhaseBridgeFixture(t, false)
	f := x.fixture
	retained, err := x.groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal)
	if err != nil || len(retained) == 0 {
		t.Fatal("seal genuine terminal before its original source deadline expires", err)
	}
	defer clear(retained)
	delay := time.Until(x.admission.ValidUntil) + 10*time.Millisecond
	if delay <= 0 || delay > 21*time.Second {
		t.Fatal("fixture did not retain the bounded actual native source deadline")
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		t.Fatal("fixture expired before the original native admission", f.ctx.Err())
	case <-timer.C:
	}
	before := directoryGroupInventoryState(t, f)
	page, err := x.groups.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, retained, x.budget)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("expired original terminal renewed source authority or disclosed a Groups prefix", err)
	}
	if wire, err := x.groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal); err == nil || wire != nil {
		t.Fatal("expired original terminal was sealed under renewed custody", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("expired original transition changed native owner state")
	}
}

func TestDirectorySourcePassPhaseBridgeRejectsGenuineSourceRevisionDrift(t *testing.T) {
	x := newDirectorySourcePassPhaseBridgeFixture(t, true)
	f := x.fixture
	retained, err := x.groups.SealDirectoryUserInventoryTerminal(f.ctx, x.terminal.Terminal)
	if err != nil || len(retained) == 0 {
		t.Fatal("seal actual final User page under its original epoch", err)
	}
	defer clear(retained)
	createDirectoryObservedUser(t, f, "PhaseBridgeLaterNativeUser")
	current, err := x.groups.ReadDirectorySourceEpoch(f.ctx, x.original)
	if err != nil || current.Scope != x.terminal.Epoch.Scope || current.ConnectionVersion != x.terminal.Epoch.ConnectionVersion ||
		current.Revision <= x.terminal.Epoch.Revision || !time.Now().Before(x.admission.ValidUntil) {
		t.Fatal("ordinary native write did not independently change the source epoch before original expiry", err)
	}
	before := directoryGroupInventoryState(t, f)
	page, err := x.groups.ContinueSealedDirectoryUserInventoryToGroups(f.ctx, retained, x.budget)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("changed native source epoch disclosed Groups under the exhausted original epoch", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("source-revision refusal changed native owner state")
	}
}

type directorySourcePassPhaseBridgeFixture struct {
	fixture   *nativeFixture
	groups    *GroupsService
	original  DirectorySourceObservation
	admission admissionSnapshot
	terminal  DirectoryUserInventoryPage
	groupIDs  []string
	budget    scim.SnapshotBudget
}

func newDirectorySourcePassPhaseBridgeFixture(t *testing.T, populated bool) directorySourcePassPhaseBridgeFixture {
	t.Helper()
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	if populated {
		createDirectoryObservedUser(t, f, "PhaseBridgeSelectedOriginalUser")
	}
	groupIDs := make([]string, 0, 2)
	for _, name := range []string{"PhaseBridgeFirstGroup", "PhaseBridgeSecondGroup"} {
		created := createDirectoryInventoryGroup(t, f, groups, name, "")
		groupIDs = append(groupIDs, groupID(t, created))
	}
	slices.Sort(groupIDs)
	original, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal("observe the genuine original native source once for both lanes", err)
	}
	admission, err := f.service.captureAdmission(f.ctx, original.admission)
	if err != nil {
		t.Fatal("retain original native admission for independent comparison", err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryUserInventoryPage(f.ctx, original, budget)
	if err != nil || first.Epoch.Scope != f.config.Scope || first.Epoch.ConnectionVersion != f.config.ConnectionVersion || first.Epoch.Revision == 0 {
		t.Fatal("read the real original User inventory under its exact configured scope", err)
	}
	terminal := first
	if populated {
		var zero DirectoryUserInventoryPage
		if first.Complete || len(first.Users) != 1 || first.Next == (DirectoryUserInventoryPageCursor{}) || !reflect.DeepEqual(first.Terminal, zero.Terminal) {
			t.Fatal("ordinary non-final User page changed Next semantics or minted premature terminal custody")
		}
		retained, err := groups.SealDirectoryUserInventoryPageCursor(f.ctx, first.Next)
		if err != nil || len(retained) == 0 {
			t.Fatal("seal the actual ordinary User successor", err)
		}
		defer clear(retained)
		terminal, err = groups.ContinueSealedDirectoryUserInventoryPage(f.ctx, retained, budget)
		if err != nil {
			t.Fatal("actual retained successor did not reach the final User page", err)
		}
	}
	var zero DirectoryUserInventoryPage
	if !terminal.Complete || len(terminal.Users) != 0 || terminal.Next != (DirectoryUserInventoryPageCursor{}) || terminal.Epoch != first.Epoch || reflect.DeepEqual(terminal.Terminal, zero.Terminal) {
		t.Fatal("actual final User page did not mint distinct original terminal custody")
	}
	return directorySourcePassPhaseBridgeFixture{fixture: f, groups: groups, original: original, admission: admission,
		terminal: terminal, groupIDs: groupIDs, budget: budget}
}
