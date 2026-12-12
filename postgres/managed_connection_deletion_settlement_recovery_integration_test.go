//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

type managedDeletionSettlementCommitFaultConn struct{ *nativeFaultConn }

func (c *managedDeletionSettlementCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("UPDATE scim.connection_delete_cascades")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionSettlementRecoversLostCommit(t *testing.T) {
	v, selected, scope := newManagedDeletionSettlementExecutionFixture(t)
	if _, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope,
		managedDeletionAuditRequestKey(t, "settlement-recovery-local-ack")); err != nil {
		t.Fatal(err)
	}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, selected, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &managedDeletionSettlementCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	preserved := snapshotManagedDeletionSettlementPreserved(t, v)
	key := managedDeletionAuditRequestKey(t, "settlement-lost-commit")
	out, err := uncertain.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || !reflect.DeepEqual(out, ConnectionDeletionSettlementResult{}) || !fault.hit.Load() {
		t.Fatal("lost terminal COMMIT acknowledgement disclosed success or lost its native command", err)
	}
	var actual ConnectionDeletionSettlementResult
	var version string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT terminal_command_id,terminal_event_id,terminal_version::text,terminal_at,settled_hold_revision
 FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2::numeric AND state='deleted'`,
		string(v.scope.CascadeID), strconv.FormatUint(v.scope.Generation, 10)).Scan(&actual.CommandID, &actual.EventID, &version, &actual.SettledAt, &actual.HoldRevision); err != nil {
		t.Fatal("lost acknowledgement did not follow actual durable terminal custody", err)
	}
	actual.Version, err = strconv.ParseUint(version, 10, 64)
	if err != nil || actual.CommandID != unknown.CommandID {
		t.Fatal("durable terminal identity differed from the unknown native command", err)
	}
	reconstructed, err := selected.WithConnectionDeletionSettlement()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		recovered, err := reconstructed.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope, key)
		if err != nil || recovered.CommandID != actual.CommandID || recovered.EventID != actual.EventID || recovered.Version != actual.Version ||
			recovered.HoldRevision != actual.HoldRevision || !recovered.SettledAt.Equal(actual.SettledAt) {
			t.Fatal("reconstructed original-key caller did not recover exact terminal custody", err)
		}
		assertManagedDeletionSettlementTerminal(t, v, actual)
		assertManagedDeletionSettlementEffects(t, v, 1)
	}
	if snapshotManagedDeletionSettlementPreserved(t, v) != preserved {
		t.Fatal("lost-outcome recovery changed preserved identities, memberships or consumer evidence")
	}
}
