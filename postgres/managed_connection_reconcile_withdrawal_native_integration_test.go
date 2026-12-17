//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

func TestManagedReconcileWithdrawalNativeWorkRetiresExactSourceAndReplaysOriginal(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		for _, other := range []bool{false, true} {
			t.Run(fmt.Sprintf("deleted=%t/other-source=%t", deleted, other), func(t *testing.T) {
				v := newManagedReconcileWithdrawalNativeFixture(t, deleted, other)
				prepared, x := v.prepare(t)
				phase, err := newManagedReconcileWithdrawalPhase(prepared.parent, x)
				if err != nil {
					t.Fatal(err)
				}
				first, err := phase.execute(v.f.ctx)
				if err != nil || first.Outcome != identity.CommitOutcomeCommitted || first.Binding.CommandID != x.CommandID || first.Binding.CorrelationID != string(x.ParentID) {
					t.Fatal("actual original native child Work did not commit", err)
				}
				committed := v.requireCommitted(t, x)
				// Recreate the participant under the genuine already acknowledged
				// parent; never inject a fabricated committed parent or child result.
				retry, err := newManagedReconcileWithdrawalPhase(prepared.parent, x)
				if err != nil {
					t.Fatal(err)
				}
				got, err := retry.execute(v.f.ctx)
				if err != nil || !reflect.DeepEqual(got, first) || v.requireCommitted(t, x) != committed {
					t.Fatal("same original child replay changed native receipt, source version, audit or effect", err)
				}
			})
		}
	}
}

// Reuse the native PostgreSQL-wire committed-outcome fault seam: observe the
// real Organization source write and drop only that Work's COMMIT reply.
type managedReconcileWithdrawalCommitFaultConn struct{ *nativeFaultConn }

func (c *managedReconcileWithdrawalCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("UPDATE organization.directory_membership_grants SET version=")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedReconcileWithdrawalNativeLostCommitAcknowledgementRecoversSameChild(t *testing.T) {
	v := newManagedReconcileWithdrawalNativeFixture(t, false, true)
	prepared, x := v.prepare(t)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &managedReconcileWithdrawalCommitFaultConn{conn.(*nativeFaultConn)}, nil
		}
		return nil
	})
	// Copy only the genuinely committed parent and original custody, borrowing
	// the faulted pool for the child's later independent native Work.
	parent := *prepared.parent
	parent.service = uncertain
	phase, err := newManagedReconcileWithdrawalPhase(&parent, x)
	if err != nil {
		t.Fatal(err)
	}
	result, err := phase.execute(v.f.ctx)
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted || !fault.hit.Load() {
		t.Fatal("lost actual child COMMIT acknowledgement was not uncertain", err)
	}
	committed := v.requireCommitted(t, x)
	retry, err := newManagedReconcileWithdrawalPhase(prepared.parent, x)
	if err != nil {
		t.Fatal(err)
	}
	got, err := retry.execute(v.f.ctx)
	if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Binding.CommandID != x.CommandID || got.Binding.CorrelationID != string(x.ParentID) || v.requireCommitted(t, x) != committed {
		t.Fatal("native recovery repeated withdrawal or changed original parent/child", err)
	}
}

func TestManagedReconcileWithdrawalNativeOriginalKeyRetryKeepsParentAndChild(t *testing.T) {
	for _, other := range []bool{false, true} {
		t.Run(fmt.Sprintf("other-source=%t", other), func(t *testing.T) {
			v := newManagedReconcileWithdrawalNativeFixture(t, false, other)
			_, first := v.prepare(t)
			// Cross the real keyed-parent recovery boundary before the child
			// effect. Missing recovery must not mint a fabricated parent.
			prepared, again := v.prepare(t)
			if !reflect.DeepEqual(first, again) {
				t.Fatal("same original parent key replaced or refreshed frozen child custody")
			}
			phase, err := newManagedReconcileWithdrawalPhase(prepared.parent, again)
			if err != nil {
				t.Fatal(err)
			}
			result, err := phase.execute(v.f.ctx)
			if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("recovered original parent could not run its exact child", err)
			}
			committed := v.requireCommitted(t, again)
			// The last-source case advances the organization. Only the exact
			// child's native successor may bridge the original parent retry.
			after, retained := v.prepare(t)
			if !reflect.DeepEqual(retained, first) {
				t.Fatal("post-effect original key changed frozen parent/child custody")
			}
			retry, err := newManagedReconcileWithdrawalPhase(after.parent, retained)
			if err != nil {
				t.Fatal(err)
			}
			got, err := retry.execute(v.f.ctx)
			if err != nil || !reflect.DeepEqual(got, result) || v.requireCommitted(t, retained) != committed {
				t.Fatal("post-effect original-key retry repeated membership effect", err)
			}
		})
	}
}
