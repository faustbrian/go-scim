//go:build integration

package scimpostgres

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionPendingBulkGroupCreateRejectsContendedOriginalCustodyPromptly(t *testing.T) {
	for _, test := range []struct {
		name string
		lock string
	}{
		{"claim", `SELECT command_id FROM identity.identity_command_id_claims WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') FOR UPDATE`},
		{"journal", `SELECT command_id FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') FOR UPDATE`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, service, scope := deletionAbortedBulkChildFixture(t, nil)
			expirePendingDeletionBulkGroupLease(t, f, scope.ChildID)
			original := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
			projection := snapshotPendingDeletionBulkProjection(t, f)
			preserved := deletionAbortedBulkPreservedState(t, f)
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal("begin the separate exact-original custody holder", err)
			}
			defer tx.Rollback(f.ctx)
			var command []byte
			if err := tx.QueryRow(f.ctx, test.lock, string(scope.ChildID)).Scan(&command); err != nil || len(command) != 16 {
				t.Fatal("hold exactly the genuinely reserved original row", err)
			}
			ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
			started := time.Now()
			result, callErr := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(ctx, f.admin, scope, deletionBulkWorkerKey(t, "pending-group-held-"+test.name))
			elapsed := time.Since(started)
			cancel()
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal("release the exact original custody row", err)
			}
			if callErr == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) || elapsed >= time.Second {
				t.Fatal("contended original custody must reject promptly without a settlement projection", result, elapsed, callErr)
			}
			if deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original || snapshotPendingDeletionBulkProjection(t, f) != projection || deletionAbortedBulkPreservedState(t, f) != preserved {
				t.Fatal("contention changed the original claim, lease, audit, child, parent, directory or outbox")
			}
			settled, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "pending-group-released-"+test.name))
			if err != nil || settled.ChildID != scope.ChildID || settled.CommandID == "" || settled.CommandID == scope.ChildID {
				t.Fatal("released original custody did not permit a fresh keyed recovery and settlement", settled, err)
			}
			requireRecoveredPendingDeletionBulkGroupFailure(t, f, scope.ChildID)
		})
	}
}

func TestManagedConnectionDeletionPendingBulkGroupCreateFinalAuthorityLossRollsBackOriginalAndSettlement(t *testing.T) {
	f, service, scope := deletionAbortedBulkChildFixture(t, nil)
	expirePendingDeletionBulkGroupLease(t, f, scope.ChildID)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_pending_group_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM identity.commands c
  WHERE c.command_id=decode(translate(NEW.command_id,'-_','+/')||'==','base64')
  AND c.state='aborted' AND c.terminal_class='dependency-failure') THEN
  RAISE EXCEPTION 'fixture did not reach original terminalization before settlement';
 END IF;
 IF (SELECT count(*) FROM audit.identity_command_bindings a
  WHERE a.command_id=decode(translate(NEW.command_id,'-_','+/')||'==','base64'))<>1 THEN
  RAISE EXCEPTION 'fixture did not reach original failure audit before settlement';
 END IF;
 UPDATE organization.memberships m SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 FROM scim.bulk_requests p WHERE p.parent_id=NEW.parent_id
 AND m.tenant_id=p.tenant_id AND m.organization_id=p.organization_id AND m.user_id=$q$`+string(f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find current original administrator'; END IF;
 RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned pending Group original and settlement authority loss reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_pending_group_authority_loss AFTER UPDATE ON scim.bulk_children
 FOR EACH ROW WHEN (NEW.status='failed' AND NEW.deletion_settlement_command_id IS NOT NULL)
 EXECUTE FUNCTION scim.fixture_pending_group_authority_loss()`); err != nil {
		t.Fatal("install authority loss after the original receipt and provisional child settlement", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ001" {
				reached.Store(true)
			}
		}
		return nil
	})
	original := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
	projection := snapshotPendingDeletionBulkProjection(t, f)
	preserved := deletionAbortedBulkPreservedState(t, f)
	result, err := selected.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "pending-group-final-authority-loss"))
	if err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) || !reached.Load() {
		t.Fatal("final authority loss must reject an actually terminalized original and provisional settlement", result, reached.Load(), err)
	}
	if deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original || snapshotPendingDeletionBulkProjection(t, f) != projection || deletionAbortedBulkPreservedState(t, f) != preserved {
		t.Fatal("final denial retained an original terminal receipt, changed its lease/audit, or committed settlement/count/directory/outbox effects")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER fixture_pending_group_authority_loss ON scim.bulk_children;
 DROP FUNCTION scim.fixture_pending_group_authority_loss()`); err != nil {
		t.Fatal("remove only the owned final-authority-loss fixture", err)
	}
	settled, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "pending-group-after-authority-rollback"))
	if err != nil || settled.ChildID != scope.ChildID || settled.CommandID == "" || settled.CommandID == scope.ChildID {
		t.Fatal("rolled-back authority loss did not preserve the original administrator's fresh retry", settled, err)
	}
	requireRecoveredPendingDeletionBulkGroupFailure(t, f, scope.ChildID)
}
