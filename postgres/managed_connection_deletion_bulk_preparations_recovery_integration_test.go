//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

type bulkPreparationDispositionCommitFaultConn struct{ *nativeFaultConn }

func (c *bulkPreparationDispositionCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_bulk_preparation_progress")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionBulkPreparationsRecoverLostActualCommitAfterNewerHold(t *testing.T) {
	v, target, request := readyManagedDeletionBulkPreparationRecovery(t, "lost-commit")
	originals := snapshotManagedDeletionBulkPreparationCustody(t, v)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &bulkPreparationDispositionCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "preparations-lost-commit-original")
	out, err := uncertain.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || out != (ConnectionDeletionBulkPreparationDispositionResult{}) || !fault.hit.Load() {
		t.Fatal("lost actual COMMIT response disclosed success or lost original native command custody", err)
	}
	want := ConnectionDeletionBulkPreparationDispositionResult{
		CommandID: unknown.CommandID, Revision: 1, HoldRevision: request.HoldRevision,
		ParentID: target.parent.CommandID, Disposed: 1, Exhausted: true,
	}
	var stored ConnectionDeletionBulkPreparationDispositionResult
	var command, parent string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT command_id,revision,hold_revision,parent_id,disposed,exhausted
 FROM scim.connection_delete_bulk_preparation_progress
 WHERE cascade_id=$1 AND generation=$2 AND command_id=$3`,
		string(v.scope.CascadeID), v.scope.Generation, string(unknown.CommandID)).
		Scan(&command, &stored.Revision, &stored.HoldRevision, &parent, &stored.Disposed, &stored.Exhausted); err != nil {
		t.Fatal("lost acknowledgement did not follow an actual durable disposition commit", err)
	}
	stored.CommandID, stored.ParentID = identity.CommandID(command), identity.CommandID(parent)
	if stored != want {
		t.Fatal("actual durable result lost its selected terminal parent, original hold or exact exhausted page")
	}
	assertManagedDeletionBulkPreparationPresent(t, v, target, false)
	assertManagedDeletionBulkPreparationEffects(t, v, []ConnectionDeletionBulkPreparationDispositionResult{want})
	if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
		t.Fatal("unknown disposition changed original graph bytes, terminal receipts or native effects")
	}
	retainedProgress, retainedReceipt := retainedManagedDeletionBulkPreparationRecoveryResult(t, v, unknown.CommandID)
	v.recordHold(t, request.HoldRevision, ConnectionDeletionHoldHeld, "preparations-lost-commit-newer-hold")
	v.authorizedHoldRevision = request.HoldRevision
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionBulkPreparationDisposition(v.policy)
		if err != nil {
			t.Fatal(err)
		}
		recovered, err := reconstructed.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, key)
		if err != nil || recovered != want {
			t.Fatal("same-key recovery did not return the exact actually committed parent after a newer hold", err)
		}
		progress, receipt := retainedManagedDeletionBulkPreparationRecoveryResult(t, v, unknown.CommandID)
		if progress != retainedProgress || !bytes.Equal(receipt, retainedReceipt) {
			t.Fatal("recovery rewrote the original progress row or native receipt bytes")
		}
		assertManagedDeletionBulkPreparationPresent(t, v, target, false)
		assertManagedDeletionBulkPreparationEffects(t, v, []ConnectionDeletionBulkPreparationDispositionResult{want})
		if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
			t.Fatal("same-key recovery recreated preparation or changed original terminal custody and effects")
		}
	}
}

func TestManagedConnectionDeletionBulkPreparationsProgressFailureRestoresProvisionalRemoval(t *testing.T) {
	v, target, request := readyManagedDeletionBulkPreparationRecovery(t, "rollback")
	originals := snapshotManagedDeletionBulkPreparationCustody(t, v)
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `CREATE FUNCTION scim.fixture_bulk_preparation_progress_failure() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 IF NEW.parent_id<>$q$`+string(target.parent.CommandID)+`$q$ OR NOT EXISTS (
  SELECT 1 FROM scim.bulk_children b WHERE b.parent_id=NEW.parent_id AND b.ordinal=0
  AND b.status='succeeded' AND b.group_mutation_input IS NULL
 ) THEN
  RAISE EXCEPTION 'fixture did not reach the exact provisional preparation removal';
 END IF;
 RAISE NOTICE USING ERRCODE='PZ087',MESSAGE='owned provisional Bulk preparation removal reached';
 RAISE EXCEPTION 'owned Bulk preparation progress insert failure';
 END $f$;
 CREATE TRIGGER fixture_bulk_preparation_progress_failure BEFORE INSERT ON scim.connection_delete_bulk_preparation_progress
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_bulk_preparation_progress_failure()`); err != nil {
		t.Fatal("install disposable exact-parent progress insert guard", err)
	}
	reached := new(atomic.Bool)
	failing := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ087" {
				reached.Store(true)
			}
		}
		return nil
	})
	out, err := failing.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "preparations-progress-insert-rollback"))
	if err == nil || out != (ConnectionDeletionBulkPreparationDispositionResult{}) || !reached.Load() {
		t.Fatal("progress insert failure did not occur after provisional preparation removal or disclosed success", err)
	}
	assertManagedDeletionBulkPreparationPresent(t, v, target, true)
	assertManagedDeletionBulkPreparationEffects(t, v, nil)
	var progress int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT count(*) FROM scim.connection_delete_bulk_preparation_progress
 WHERE cascade_id=$1 AND generation=$2`, string(v.scope.CascadeID), v.scope.Generation).Scan(&progress); err != nil || progress != 0 {
		t.Fatal("failed same-Work insert retained a disposition checkpoint", err)
	}
	if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
		t.Fatal("rollback failed to preserve original graph bytes, terminal receipt, claims, native mutation or outbox effects")
	}
}

func readyManagedDeletionBulkPreparationRecovery(t *testing.T, suffix string) (*managedDeletionVerifierFixture, managedDeletionBulkPreparation, ConnectionDeletionBulkPreparationDispositionRequest) {
	t.Helper()
	v := newManagedDeletionBulkPreparationFixture(t)
	created, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "preparations-recovery", "preparations-recovery-create-"+suffix))
	if err != nil {
		t.Fatal("create active managed connection before its original native mutation", err)
	}
	target := commitManagedDeletionBulkPreparation(t, v, created, "recovery-"+suffix)
	retireManagedDeletionBulkPreparationScope(t, v, created)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "preparations-recovery-clear-"+suffix)
	return v, target, ConnectionDeletionBulkPreparationDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
}

func retainedManagedDeletionBulkPreparationRecoveryResult(t *testing.T, v *managedDeletionVerifierFixture, command identity.CommandID) (string, []byte) {
	t.Helper()
	var progress string
	var receipt []byte
	var committed bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT to_jsonb(p)::text,c.result,c.state='committed'
 FROM scim.connection_delete_bulk_preparation_progress p JOIN identity.commands c
 ON c.command_id=decode(translate(p.command_id,'-_','+/')||'==','base64')
 WHERE p.cascade_id=$1 AND p.generation=$2 AND p.command_id=$3`,
		string(v.scope.CascadeID), v.scope.Generation, string(command)).Scan(&progress, &receipt, &committed); err != nil || !committed || len(receipt) == 0 {
		t.Fatal("retain exact progress row with actual committed native result bytes", err)
	}
	return progress, receipt
}
