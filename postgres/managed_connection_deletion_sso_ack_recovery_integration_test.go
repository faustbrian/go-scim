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

type deletionSSOAcknowledgementCommitFaultConn struct{ *nativeFaultConn }

func (c *deletionSSOAcknowledgementCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_sso_acknowledgements")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionSSOAcknowledgementRecoversLostCommit(t *testing.T) {
	f, base, service, created, scope, proof, evidenceKey := managedDeletionSSOAcknowledgementFixture(t)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &deletionSSOAcknowledgementCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "sso-lost-native-commit")
	out, err := uncertain.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || !fault.hit.Load() {
		t.Fatal("lost actual native COMMIT acknowledgement did not retain unknown command custody without success", err)
	}
	var storedCommand string
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT applied_command_id,acknowledgement FROM scim.connection_delete_sso_acknowledgements WHERE cascade_id=$1 AND generation=$2`,
		string(scope.CascadeID), scope.Generation).Scan(&storedCommand, &wire); err != nil || storedCommand != string(unknown.CommandID) {
		t.Fatal("transport fault did not occur after the original durable acknowledgement commit", err)
	}
	wantWire, err := proof.MarshalBinary()
	if err != nil || !bytes.Equal(wire, wantWire) {
		t.Fatal("uncertain commit replaced the producer's original immutable bytes", err)
	}
	stable := snapshotManagedDeletionSSOState(t, f)
	reconstructed, err := base.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		recovered, err := reconstructed.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
		if err != nil || string(recovered.CommandID) != storedCommand || recovered.Acknowledgement.Record() != proof.Record() || snapshotManagedDeletionSSOState(t, f) != stable {
			t.Fatal("restart/keyed recovery did not return exactly the original committed proof without effects", err)
		}
	}
	assertManagedDeletionAuditPending(t, f, reconstructed, created, ConnectionDeletionAuditScope(scope))
}

func TestManagedConnectionDeletionSSOAcknowledgementCheckpointIsImmutable(t *testing.T) {
	f, _, service, _, scope, proof, _ := managedDeletionSSOAcknowledgementFixture(t)
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, managedDeletionAuditRequestKey(t, "sso-immutable-checkpoint")); err != nil {
		t.Fatal(err)
	}
	stable := snapshotManagedDeletionSSOState(t, f)
	for _, statement := range []string{
		`UPDATE scim.connection_delete_sso_acknowledgements SET occurred_at=occurred_at+interval '1 microsecond'`,
		`DELETE FROM scim.connection_delete_sso_acknowledgements`,
		`TRUNCATE scim.connection_delete_sso_acknowledgements`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); err == nil {
			t.Fatal("original accepted SSO proof could be changed or removed")
		}
		if snapshotManagedDeletionSSOState(t, f) != stable {
			t.Fatal("rejected mutation changed the retained signed checkpoint or native effects")
		}
	}
}

func TestManagedConnectionDeletionSSOAcknowledgementReplaysAfterNativePayloadPruning(t *testing.T) {
	f, base, service, created, scope, proof, evidenceKey := managedDeletionSSOAcknowledgementFixture(t)
	key := managedDeletionAuditRequestKey(t, "sso-replay-pruned-original-payload")
	original, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
	if err != nil || original.CommandID == "" {
		t.Fatal("commit the original acceptance before pruning the generic outbox payload", err)
	}
	deleted, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM public.outbox_messages WHERE id=$1`, scope.TriggerEventID)
	if err != nil || deleted.RowsAffected() != 1 {
		t.Fatal("prune exactly the original event payload while retaining its native immutable binding", err)
	}
	reconstructed, err := base.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey})
	if err != nil {
		t.Fatal(err)
	}
	stable := snapshotManagedDeletionSSOState(t, f)
	for range 2 {
		replay, err := reconstructed.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
		if err != nil || replay.CommandID != original.CommandID || replay.Acknowledgement.Record() != proof.Record() || snapshotManagedDeletionSSOState(t, f) != stable {
			t.Fatal("normal original payload pruning lost exact committed replay or repeated native effects", err)
		}
	}
	f.deny.Store(true)
	out, err := reconstructed.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
	f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || snapshotManagedDeletionSSOState(t, f) != stable {
		t.Fatal("retained checkpoint disclosed success without current authority after payload pruning", err)
	}
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
}

func TestManagedConnectionDeletionSSOAcknowledgementRejectsAbsentOrChangedNativeEvent(t *testing.T) {
	for _, test := range []struct {
		name      string
		statement string
	}{
		{"absent", `DELETE FROM public.outbox_messages WHERE id=$1`},
		{"changed", `UPDATE public.outbox_messages SET payload=convert_to(regexp_replace(convert_from(payload,'UTF8'),'"user_id":"[^"]*"','"user_id":"AAAAAAAAAAAAAAAAAAAAAQ"'),'UTF8') WHERE id=$1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _, service, created, scope, proof, _ := managedDeletionSSOAcknowledgementFixture(t)
			changed, err := f.pool.Raw().Exec(f.ctx, test.statement, scope.TriggerEventID)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("prepare exactly the isolated original event fault", err)
			}
			original := snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope))
			out, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, managedDeletionAuditRequestKey(t, "sso-native-event-"+test.name))
			if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope)) != original {
				t.Fatal("signed proof bypassed missing or changed retained original native event", err)
			}
			var checkpoints, commands, successes, events int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_sso_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.sso-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.sso-ack' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_sso.acknowledged.v1')`).Scan(&checkpoints, &commands, &successes, &events); err != nil || checkpoints != 0 || commands != 0 || successes != 0 || events != 0 {
				t.Fatal("missing or corrupt original trigger committed an acknowledgement or success effect", err)
			}
			assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
		})
	}
}
