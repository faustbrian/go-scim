//go:build integration

package scimpostgres

import (
	"encoding/json"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionDeletionPendingBulkGroupCreateRecoversOnlyExpiredOriginalAndSettlesOnce(t *testing.T) {
	f, service, scope := deletionAbortedBulkChildFixture(t, nil)
	var live, ready bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 c.state='pending' AND c.lease_until>clock_timestamp() AND c.command_plan IS NOT NULL AND c.result IS NULL,
 b.status='admitted' AND NOT b.cyclic AND cardinality(b.dependency_ids)=0
 AND b.resource_id<>'' AND b.result_code IS NULL AND b.deletion_settlement_command_id IS NULL
 FROM scim.bulk_children b JOIN identity.commands c
 ON c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64')
 WHERE b.parent_id=$1 AND b.ordinal=$2 AND b.command_id=$3`,
		string(scope.ParentID), scope.Ordinal, string(scope.ChildID)).Scan(&live, &ready); err != nil || !live || !ready {
		t.Fatal("the real ready Group CREATE must retain its native plan and genuine live original lease", live, ready, err)
	}
	progressScope := ConnectionDeletionBulkProgressScope{Inventory: scope.Inventory}
	blocked, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "pending-group-blocked"))
	if err != nil || blocked.Revision != 1 || blocked.BlockedOn != scope.ParentID || blocked.After != "" || blocked.Exhausted {
		t.Fatal("the genuinely reserved incomplete original must block deletion progress", blocked, err)
	}
	liveState := snapshotPendingDeletionBulkProjection(t, f)
	liveOriginal := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
	livePreserved := deletionAbortedBulkPreservedState(t, f)
	if result, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "pending-group-live")); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
		t.Fatal("recovery and settlement must not declare a genuinely live original lease definitive", result, err)
	}
	if snapshotPendingDeletionBulkProjection(t, f) != liveState || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != liveOriginal || deletionAbortedBulkPreservedState(t, f) != livePreserved {
		t.Fatal("live original recovery changed original custody, a checkpoint, directory state or an outbox event")
	}

	expirePendingDeletionBulkGroupLease(t, f, scope.ChildID)
	preserved := deletionAbortedBulkPreservedState(t, f)
	key := deletionBulkWorkerKey(t, "pending-group-settle")
	settled, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, key)
	if err != nil || settled.ChildID != scope.ChildID || settled.CommandID == "" || settled.CommandID == scope.ChildID || settled.CommandID == scope.ParentID {
		t.Fatal("recover and settle the expired original in one keyed administrator cleanup Work", settled, err)
	}
	requireRecoveredPendingDeletionBulkGroupFailure(t, f, scope.ChildID)
	original := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
	var terminal bool
	var failures int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 b.status='failed' AND b.result_code=503 AND b.skip_reason='none'
 AND b.result_resource_id IS NULL AND b.result_version IS NULL AND b.deletion_settlement_command_id=$3,
 p.failed_count FROM scim.bulk_children b JOIN scim.bulk_requests p USING(parent_id)
 WHERE b.parent_id=$1 AND b.command_id=$2 AND b.ordinal=0`,
		string(scope.ParentID), string(scope.ChildID), string(settled.CommandID)).Scan(&terminal, &failures); err != nil || !terminal || failures != 1 {
		t.Fatal("settlement must retain one failed503 checkpoint and one failure count", terminal, failures, err)
	}
	progressScope.ExpectedRevision = blocked.Revision
	exhausted, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "pending-group-exhausted"))
	if err != nil || exhausted.Revision != 2 || exhausted.After != scope.ParentID || exhausted.BlockedOn != "" || !exhausted.Exhausted {
		t.Fatal("settlement of the recovered original did not release its retained parent", exhausted, err)
	}
	history := snapshotManagedDeletionBulkState(t, f)
	for range 2 {
		if replay, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, key); err != nil || replay != settled {
			t.Fatal("same-key settlement replay did not return the exact original cleanup result", replay, err)
		}
	}
	if snapshotManagedDeletionBulkState(t, f) != history || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original || deletionAbortedBulkPreservedState(t, f) != preserved {
		t.Fatal("settlement or replay rewrote original evidence, counted twice, changed directory state or completed deletion")
	}
}

func TestManagedConnectionDeletionPendingBulkGroupCreateRequiresExactScopeAndCurrentAdministrator(t *testing.T) {
	f, service, scope := deletionAbortedBulkChildFixture(t, nil)
	expirePendingDeletionBulkGroupLease(t, f, scope.ChildID)
	before := snapshotPendingDeletionBulkProjection(t, f)
	original := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
	for _, test := range []struct {
		name   string
		change func(*ConnectionDeletionAbortedBulkChildScope)
	}{
		{"generation", func(s *ConnectionDeletionAbortedBulkChildScope) { s.Inventory.Generation++ }},
		{"parent", func(s *ConnectionDeletionAbortedBulkChildScope) { s.ParentID = managedDeletionBulkCommand(7) }},
		{"ordinal", func(s *ConnectionDeletionAbortedBulkChildScope) { s.Ordinal++ }},
		{"child", func(s *ConnectionDeletionAbortedBulkChildScope) { s.ChildID = managedDeletionBulkCommand(8) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := scope
			test.change(&changed)
			if result, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, changed, deletionBulkWorkerKey(t, "pending-group-wrong-"+test.name)); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
				t.Fatal("mismatched deletion or original-child scope recovered the pending original", result, err)
			}
			if snapshotPendingDeletionBulkProjection(t, f) != before || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original {
				t.Fatal("scope rejection wrote original evidence or changed deletion state")
			}
		})
	}
	if result, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, organization.Authentication{TenantID: f.tenant}, scope, deletionBulkWorkerKey(t, "pending-group-anonymous")); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
		t.Fatal("an unauthenticated caller recovered the expired original", result, err)
	}
	if snapshotPendingDeletionBulkProjection(t, f) != before || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original {
		t.Fatal("missing authentication changed original evidence or deletion state")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships
 SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`,
		string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal("remove the original administrator's current organization authority", err)
	}
	before = snapshotPendingDeletionBulkProjection(t, f)
	if result, err := service.RecoverAndSettleConnectionDeletionBulkGroupCreate(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "pending-group-former-admin")); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
		t.Fatal("a still-authenticated former administrator recovered the expired original", result, err)
	}
	if snapshotPendingDeletionBulkProjection(t, f) != before || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original {
		t.Fatal("current administrator rejection wrote original evidence or changed deletion state")
	}
}

func snapshotPendingDeletionBulkProjection(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var effect map[string]json.RawMessage
	if err := json.Unmarshal([]byte(snapshotManagedDeletionBulkState(t, f)), &effect); err != nil {
		t.Fatal("decode the protected owner snapshot", err)
	}
	// An independently admitted cleanup denial can retain its command and
	// protected failure audit. The original command's full state is checked
	// independently and must remain byte-identical.
	delete(effect, "commands")
	delete(effect, "audit")
	encoded, err := json.Marshal(effect)
	if err != nil {
		t.Fatal("encode the projection and outbox snapshot", err)
	}
	return string(encoded)
}

func expirePendingDeletionBulkGroupLease(t *testing.T, f *managedConnectionAdminFixture, child identity.CommandID) {
	t.Helper()
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands
 SET lease_until=clock_timestamp()-interval '1 second'
 WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='pending'`, string(child))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expire only the genuinely reserved original Group CREATE lease", err)
	}
}

func requireRecoveredPendingDeletionBulkGroupFailure(t *testing.T, f *managedConnectionAdminFixture, child identity.CommandID) {
	t.Helper()
	var terminal bool
	var claims, bindings, failedAudits, events int
	var body []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 c.state='aborted' AND c.terminal_class='dependency-failure' AND c.result_version=1,c.result,
 (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=c.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=c.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id
  WHERE a.command_id=c.command_id AND r.outcome=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=c.command_id)
 FROM identity.commands c WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(child), int16(audit.OutcomeFailed)).Scan(&terminal, &body, &claims, &bindings, &failedAudits, &events); err != nil || !terminal || claims != 1 || bindings != 1 || failedAudits != 1 || events != 0 {
		t.Fatal("native recovery must retain one actual untyped dependency-failure receipt, one protected failure audit and no outbox effect", terminal, claims, bindings, failedAudits, events, err)
	}
	var receipt struct {
		identity.CommandResult
		FeatureFailure kernel.FeatureFailureCode
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeNotCommitted || receipt.Binding.CommandID != child || receipt.Binding.OperationID != string(scim.GroupCreate) || receipt.Feature == nil || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 0 || receipt.FeatureFailure != 0 {
		t.Fatal("recovery did not retain the original Group CREATE's genuine NotCommitted untyped native receipt", err)
	}
}
