//go:build integration

package scimpostgres

import (
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-audit"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionBulkWorkerFinalOrganizationAuthorityLossRollsBackProgress(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, managedDeletionBulkCommand(1), []string{"succeeded"})
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_bulk_progress_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE organization.memberships m
 SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 FROM scim.connection_delete_cascades d
 WHERE d.cascade_id=NEW.cascade_id AND d.generation=NEW.generation
 AND m.tenant_id=d.tenant_id AND m.organization_id=d.organization_id AND m.user_id=$q$`+string(f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find original administrator authority'; END IF;
 RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned final Bulk progress authority loss reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_bulk_progress_authority_loss AFTER INSERT ON scim.connection_delete_bulk_progress
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_bulk_progress_authority_loss()`); err != nil {
		t.Fatal("install same-Work authority loss after the provisional progress insert", err)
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
	history := deletionBulkProgressHistory(t, f)
	before := deletionBulkProgressRetainedState(t, f)
	result, err := selected.RunConnectionDeletionBulkProgress(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "bulk-worker-final-authority-loss"))
	if err == nil || result != (ConnectionDeletionBulkProgress{}) || !reached.Load() {
		t.Fatal("final organization-authority loss did not reject an actually appended provisional checkpoint", result, err)
	}
	if current, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || current != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("final denial retained provisional progress or changed original Bulk, authority or cascade state", current, err)
	}
	var commands, events, successful, denied int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.bulk-progress' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete.bulk-progress'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id)
  JOIN audit.records r ON r.record_id=a.event_id WHERE c.purpose='identity.scim.connection-delete.bulk-progress' AND r.outcome=$1),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id)
  JOIN audit.records r ON r.record_id=a.event_id WHERE c.purpose='identity.scim.connection-delete.bulk-progress' AND r.outcome=$2)`,
		int16(audit.OutcomeSucceeded), int16(audit.OutcomeDenied)).Scan(&commands, &events, &successful, &denied); err != nil || commands != 0 || events != 0 || successful != 0 || denied != 1 {
		t.Fatal("final authority loss must retain only the denial audit", commands, events, successful, denied, err)
	}
}
