//go:build integration

package scimpostgres

import (
	"fmt"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestManagedReconcileApplyNativeOriginalKeyCarriesOnlyCommittedChildSuccessor(t *testing.T) {
	for _, otherSource := range []bool{false, true} {
		t.Run(fmt.Sprintf("other-source=%t", otherSource), func(t *testing.T) {
			fixture := newManagedReconcileWithdrawalNativeFixture(t, false, otherSource)
			_, first := fixture.prepare(t)
			prepared, beforeChild := fixture.prepare(t)
			if !reflect.DeepEqual(first, beforeChild) {
				t.Fatal("parent retry before child changed original custody")
			}
			child, err := newManagedReconcileWithdrawalPhase(prepared.parent, beforeChild)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := child.execute(fixture.f.ctx)
			if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("real exact child did not commit", err)
			}
			committed := fixture.requireCommitted(t, beforeChild)
			after, retained := fixture.prepare(t)
			if !reflect.DeepEqual(first, retained) {
				t.Fatal("post-child parent retry refreshed or replaced original custody")
			}
			if !after.parent.committed || after.parent.fingerprint != prepared.parent.fingerprint || after.parent.generation != prepared.parent.generation {
				t.Fatal("post-child retry lost original native parent command custody")
			}
			if fixture.requireCommitted(t, retained) != committed {
				t.Fatal("parent preparation retry changed committed child effect")
			}
		})
	}
}
