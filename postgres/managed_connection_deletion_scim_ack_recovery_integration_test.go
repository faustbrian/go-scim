//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

type scimAcknowledgementCommitFaultConn struct{ *nativeFaultConn }

func (c *scimAcknowledgementCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_scim_acknowledgements")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionSCIMAcknowledgementRecoversLostCommit(t *testing.T) {
	v, evidenceKey := newManagedDeletionSCIMAcknowledgementFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "scim-ack-recovery-clear")
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	selected := selectManagedDeletionSCIMAcknowledgement(t, v, clear, evidenceKey)
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clear.Revision}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, selected, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &scimAcknowledgementCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "scim-ack-lost-commit")
	out, err := uncertain.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || !reflect.DeepEqual(out, ConnectionDeletionSCIMAcknowledgement{}) || !fault.hit.Load() {
		t.Fatal("lost domain COMMIT acknowledgement disclosed success or lost original command custody", err)
	}
	var original []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT acknowledgement FROM scim.connection_delete_scim_acknowledgements
 WHERE cascade_id=$1 AND generation=$2::numeric AND applied_command_id=$3`, string(v.scope.CascadeID), v.scope.Generation,
		string(unknown.CommandID)).Scan(&original); err != nil {
		t.Fatal("transport fault did not follow the actual durable native checkpoint", err)
	}
	proof, err := identity.ParseLifecycleAcknowledgementV1(original, evidenceKey)
	if err != nil {
		t.Fatal("durable original checkpoint lost its selected signature", err)
	}
	reconstructed, err := selected.WithConnectionDeletionSCIMAcknowledgements(29,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{29: evidenceKey})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		recovered, err := reconstructed.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope, key)
		if err != nil || recovered.CommandID != unknown.CommandID || recovered.HoldRevision != clear.Revision ||
			recovered.Acknowledgement.Record() != proof.Record() {
			t.Fatal("original-key recovery did not return the exact committed local checkpoint", err)
		}
		wire, err := recovered.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(wire, original) {
			t.Fatal("native recovery regenerated signed evidence", err)
		}
		assertManagedDeletionSCIMAcknowledgementEffects(t, v, 1)
	}
	assertManagedDeletionAuditPending(t, v.f, reconstructed, v.created, ConnectionDeletionAuditScope(v.scope))
}
