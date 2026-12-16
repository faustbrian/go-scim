//go:build integration

package scimpostgres

import (
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

// At 9414950aaf29, a native final User page intentionally has no Next cursor.
// This characterization keeps that normal exhaustion contract distinct from
// the missing source-pass phase-transition custody. It does not mint terminal
// evidence by changing an in-memory cursor or serializing an observation.
func TestDirectorySourcePassPhaseBridgeTerminalPageIsNotSuccessorCustody(t *testing.T) {
	for _, populated := range []bool{false, true} {
		name := "empty-user-inventory"
		if populated {
			name = "retained-successor-reaches-final-page"
		}
		t.Run(name, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			if populated {
				createDirectoryObservedUser(t, f, "PhaseBridgeOriginalUser")
			}
			observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal("observe the genuine original native source", err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			before := directoryGroupInventoryState(t, f)
			first, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observation, budget)
			if err != nil || first.Epoch.Scope != f.config.Scope || first.Epoch.Revision == 0 {
				t.Fatal("read the real original native User inventory", err)
			}
			terminal := first
			if populated {
				if first.Complete || len(first.Users) != 1 || first.Next == (DirectoryUserInventoryPageCursor{}) {
					t.Fatal("one actual User must produce a bounded ordinary successor")
				}
				retained, err := groups.SealDirectoryUserInventoryPageCursor(f.ctx, first.Next)
				if err != nil || len(retained) == 0 {
					t.Fatal("retain the genuine original successor using native custody", err)
				}
				defer clear(retained)
				terminal, err = groups.ContinueSealedDirectoryUserInventoryPage(f.ctx, retained, budget)
				if err != nil {
					t.Fatal("recover the original successor and observe actual exhaustion", err)
				}
				if replay, err := groups.ContinueSealedDirectoryUserInventoryPage(f.ctx, retained, budget); err != nil || !reflect.DeepEqual(replay, terminal) {
					t.Fatal("exact native continuation replay changed the original final page", err)
				}
			}
			if !terminal.Complete || len(terminal.Users) != 0 || terminal.Next != (DirectoryUserInventoryPageCursor{}) || terminal.Epoch != first.Epoch {
				t.Fatal("actual final User page did not preserve original epoch and ordinary exhaustion")
			}
			if wire, err := groups.SealDirectoryUserInventoryPageCursor(f.ctx, terminal.Next); err == nil || wire != nil {
				t.Fatal("zero ordinary successor unexpectedly supplied durable terminal source custody", err)
			}
			if directoryGroupInventoryState(t, f) != before {
				t.Fatal("final-page observation or retained read replay changed native owner state")
			}
		})
	}
}
