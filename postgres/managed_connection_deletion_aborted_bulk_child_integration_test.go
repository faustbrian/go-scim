//go:build integration

package scimpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

// The real native owner fails its connection check before starting the child.
// Its coordinator retains the actual failure audit and definitive receipt;
// neither the fixture nor the deletion worker invents a claim or journal.
func deletionAbortedBulkChildFixture(t *testing.T, cause error) (*managedConnectionAdminFixture, *ManagedConnectionService, ConnectionDeletionAbortedBulkChildScope) {
	t.Helper()
	f, service, _ := deletionBulkProgressFixture(t)
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkChildSettlementMigrationSource{Version: 64})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	if _, err := f.pool.Raw().Exec(f.ctx, groupsProjectionSQL); err != nil {
		t.Fatal("install the real Group projection", err)
	}
	saml := kernel.CanonicalSAMLStartRequestMigrationSource{Base: nativeCanonicalFixtureHistory(f.tenant), Version: 15}
	history, err := (kernel.CanonicalSCIMBulkRequestMigrationSource{Base: saml, Version: 17}).Load(f.ctx)
	if err != nil {
		t.Fatal("load canonical Bulk admission history", err)
	}
	for _, step := range history {
		if step.Version() >= 15 {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install canonical Bulk admission history", err)
			}
		}
	}
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "aborted-bulk-provider", "aborted-bulk-create"))
	if err != nil {
		t.Fatal("create the original managed connection", err)
	}
	native, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer)
	if err != nil {
		t.Fatal("load the real managed provisioning owner", err)
	}
	groups, err := NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	bulk, err := NewGroupBulkService(groups, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: created.Bearer, Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Groups","bulkId":"original","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Original"}}]}`)}
	parent, graph, err := bulk.admitGraph(f.ctx, request, nil)
	if err != nil {
		t.Fatal("admit the actual original Bulk parent", err)
	}
	rows, err := parent.bulk.childRows()
	if err != nil || len(rows) != 1 {
		t.Fatal("read the retained original child allocation", err)
	}
	child := newBulkChildExecution(parent.original, rows[0], scim.GroupCreate, "", "")
	checkpoint, ready, err := native.readBulkChild(f.ctx, child)
	if err != nil || !ready || checkpoint.Status != scim.BulkChildAdmitted {
		t.Fatal("the actual original child is not ready and incomplete", checkpoint, ready, err)
	}
	resolved, err := graph.ResolveOperation(0, map[int]string{0: rows[0].Resource})
	if err != nil {
		t.Fatal("resolve the original Group request", err)
	}
	defer clear(resolved.Data)
	admission := parent.admission
	admission.bulkChild = child
	p := &nativePhase{service: native, admission: admission, bulkChild: child, original: child.original,
		intent: scim.WriteIntent{Operation: scim.GroupCreate, CommandID: child.original.Command,
			Scope: admission.connection.Scope, Connection: admission.connection, CanonicalRequest: resolved.Data}}
	p.coordinator, p.registry, err = native.coordinator(p)
	if err != nil {
		t.Fatal("compose the actual original native coordinator", err)
	}
	if err := p.initialize(f.ctx, resolved.Data); err != nil {
		t.Fatal("initialize the original child command", err)
	}
	plan, err := p.executionPlan()
	if err != nil {
		t.Fatal("freeze the original native command plan", err)
	}
	spec, _ := p.command.Feature()
	reservation, original, err := p.coordinator.ReserveCommand(f.ctx, spec.Binding, p.command, plan)
	if err != nil || original.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("reserve the real original child claim and journal", original, err)
	}
	if cause != nil {
		work, err := p.coordinator.Begin(f.ctx, reservation)
		if err != nil {
			t.Fatal("begin the original child without applying provisioning", err)
		}
		var restore func() error
		if errors.As(cause, new(identity.UnavailableError)) {
			if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.connections RENAME TO fixture_aborted_bulk_connections`); err != nil {
				_, _ = p.coordinator.Abort(work, identity.UnavailableError{})
				t.Fatal("hide the owned connection table before original ApplyFeature", err)
			}
			restore = func() error {
				_, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.fixture_aborted_bulk_connections RENAME TO connections`)
				return err
			}
		} else {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked' WHERE connection_id=$1`, string(created.Connection.Scope().ProviderConnectionID)); err != nil {
				_, _ = p.coordinator.Abort(work, identity.UnavailableError{})
				t.Fatal("revoke the original connection before its native current check", err)
			}
			restore = func() error {
				_, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='active' WHERE connection_id=$1`, string(created.Connection.Scope().ProviderConnectionID))
				return err
			}
		}
		_, applyErr := p.coordinator.ApplyFeature(f.ctx, work, p.command)
		unexpectedSuccess := applyErr == nil
		if applyErr == nil {
			applyErr = identity.UnavailableError{}
		}
		original, err = p.coordinator.Abort(work, applyErr)
		restoreErr := restore()
		if restoreErr != nil {
			t.Fatal("restore the exact owned connection fixture after the original Abort", restoreErr)
		}
		if unexpectedSuccess || err == nil || original.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("retain the original coordinator's definitive noncommit receipt", original, err)
		}
	}
	inventory := finishManagedDeletionBulkScope(t, f, service, created)
	return f, service, ConnectionDeletionAbortedBulkChildScope{Inventory: inventory, ParentID: parent.original.Command, ChildID: child.original.Command}
}

func deletionAbortedBulkOriginalState(t *testing.T, f *managedConnectionAdminFixture, child identity.CommandID) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `WITH original AS (SELECT decode(translate($1,'-_','+/')||'==','base64') AS command_id)
 SELECT jsonb_build_object(
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c JOIN original o USING(command_id)),
 'journal',(SELECT to_jsonb(c) FROM identity.commands c JOIN original o USING(command_id)),
 'bindings',(SELECT jsonb_agg(to_jsonb(a) ORDER BY event_index) FROM audit.identity_command_bindings a JOIN original o USING(command_id)),
 'records',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.record_id) FROM audit.records r JOIN audit.identity_command_bindings a ON a.event_id=r.record_id JOIN original o USING(command_id)),
 'outbox',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b JOIN original o USING(command_id)))::text`, string(child)).Scan(&snapshot); err != nil {
		t.Fatal("snapshot the original claim, journal, receipt and protected audit", err)
	}
	return snapshot
}

func deletionAbortedBulkPreservedState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM scim.groups g),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM scim.managed_connections m),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades c))::text`).Scan(&snapshot); err != nil {
		t.Fatal("snapshot users, grants and nonterminal deletion admission", err)
	}
	return snapshot
}

func TestManagedConnectionDeletionAbortedBulkChildSettlesOriginal503OnceAndReleasesProgress(t *testing.T) {
	f, service, scope := deletionAbortedBulkChildFixture(t, identity.UnavailableError{})
	var aborted, claims, audits, events int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='aborted' AND terminal_class='dependency-failure'),
 (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64'))`, string(scope.ChildID)).Scan(&aborted, &claims, &audits, &events)
	if err != nil || aborted != 1 || claims != 1 || audits != 1 || events != 0 {
		t.Fatal("the fixture lacks a genuine original aborted dependency-failure receipt and protected failure audit", aborted, claims, audits, events, err)
	}
	original := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
	seedManagedWithdrawalGrant(t, f, string(f.actor), string(scope.Inventory.Connection.ProviderID), string(scope.Inventory.Connection.ProviderConnectionID), string(scope.ChildID))
	preserved := deletionAbortedBulkPreservedState(t, f)
	progressScope := ConnectionDeletionBulkProgressScope{Inventory: scope.Inventory}
	blocked, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "aborted-bulk-blocked"))
	if err != nil || blocked.Revision != 1 || blocked.BlockedOn != scope.ParentID || blocked.After != "" || blocked.Exhausted {
		t.Fatal("the original incomplete child did not block the real progress worker", blocked, err)
	}
	key := deletionBulkWorkerKey(t, "aborted-bulk-settle-original")
	settled, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, scope, key)
	if err != nil || settled.ChildID != scope.ChildID || settled.CommandID == "" || settled.CommandID == scope.ChildID || settled.CommandID == scope.ParentID {
		t.Fatal("the original aborted child did not receive a distinct native settlement command", settled, err)
	}
	var terminal, marker bool
	var failures, cleanupCommands, cleanupAudits, cleanupEvents int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 b.status='failed' AND b.result_code=503 AND b.skip_reason='none' AND b.result_resource_id IS NULL AND b.result_version IS NULL,
 b.deletion_settlement_command_id=$3,p.failed_count,
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($3,'-_','+/')||'==','base64') AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=decode(translate($3,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=decode(translate($3,'-_','+/')||'==','base64'))
 FROM scim.bulk_children b JOIN scim.bulk_requests p USING(parent_id)
 WHERE b.parent_id=$1 AND b.command_id=$2 AND b.ordinal=0`, string(scope.ParentID), string(scope.ChildID), string(settled.CommandID)).Scan(
		&terminal, &marker, &failures, &cleanupCommands, &cleanupAudits, &cleanupEvents)
	if err != nil || !terminal || !marker || failures != 1 || cleanupCommands != 1 || cleanupAudits != 1 || cleanupEvents != 1 {
		t.Fatal("the 503 checkpoint, shared marker and one count did not commit with native settlement evidence", terminal, marker, failures, cleanupCommands, cleanupAudits, cleanupEvents, err)
	}
	progressScope.ExpectedRevision = blocked.Revision
	exhausted, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "aborted-bulk-exhausted"))
	if err != nil || exhausted.Revision != 2 || exhausted.After != scope.ParentID || exhausted.BlockedOn != "" || !exhausted.Exhausted {
		t.Fatal("settling the original aborted child did not release the retained parent", exhausted, err)
	}
	history := snapshotManagedDeletionBulkState(t, f)
	for range 2 {
		if replay, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, scope, key); err != nil || replay != settled {
			t.Fatal("same-key replay did not return the exact native settlement", replay, err)
		}
	}
	changed := scope
	changed.ChildID = managedDeletionBulkCommand(9)
	if result, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, changed, key); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
		t.Fatal("the successful key accepted a different original child", result, err)
	}
	if snapshotManagedDeletionBulkState(t, f) != history || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original || deletionAbortedBulkPreservedState(t, f) != preserved {
		t.Fatal("settlement or replay rewrote the original receipt/audit, counted twice, changed users/grants or terminalized deletion")
	}
}

func TestManagedConnectionDeletionAbortedBulkChildDoesNotFabricatePendingOrDeniedOriginals(t *testing.T) {
	for _, test := range []struct {
		name  string
		cause error
	}{
		{name: "pending original"},
		{name: "aborted authorization denial", cause: identity.ForbiddenError{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, service, scope := deletionAbortedBulkChildFixture(t, test.cause)
			before := deletionBulkProgressRetainedState(t, f)
			original := deletionAbortedBulkOriginalState(t, f, scope.ChildID)
			result, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, scope, deletionBulkWorkerKey(t, "aborted-bulk-not-definitive"))
			if !errors.As(err, new(identity.ForbiddenError)) || result != (ConnectionDeletionAbortedBulkChildSettlement{}) || deletionBulkProgressRetainedState(t, f) != before || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original {
				t.Fatal("a pending or non-dependency original became a fabricated 503", result, err)
			}
			progress, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, ConnectionDeletionBulkProgressScope{Inventory: scope.Inventory}, deletionBulkWorkerKey(t, "aborted-bulk-still-blocked"))
			if err != nil || progress.BlockedOn != scope.ParentID || progress.Exhausted {
				t.Fatal("an unresolved original no longer blocks native progress", progress, err)
			}
		})
	}
}

func TestManagedConnectionDeletionAbortedBulkChildRequiresExactScopeAndCurrentAdministrator(t *testing.T) {
	f, service, scope := deletionAbortedBulkChildFixture(t, identity.UnavailableError{})
	before := deletionBulkProgressRetainedState(t, f)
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
			if result, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, changed, deletionBulkWorkerKey(t, "aborted-bulk-wrong-"+test.name)); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
				t.Fatal("mismatched original scope was accepted", result, err)
			}
		})
	}
	if result, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, organization.Authentication{TenantID: f.tenant}, scope, deletionBulkWorkerKey(t, "aborted-bulk-anonymous")); err == nil || result != (ConnectionDeletionAbortedBulkChildSettlement{}) {
		t.Fatal("an unauthenticated caller settled the original child", result, err)
	}
	if deletionBulkProgressRetainedState(t, f) != before || deletionAbortedBulkOriginalState(t, f, scope.ChildID) != original {
		t.Fatal("a scope mismatch or missing authority changed the original child or deletion")
	}
}

func TestManagedConnectionDeletionAbortedBulkGroupDeleteRetainsResolvedOriginalTarget(t *testing.T) {
	f, service, _ := deletionAbortedBulkChildFixture(t, nil)
	installBulkGroupMutationSchema(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "aborted-bulk-delete-provider", "aborted-bulk-delete-create"))
	if err != nil {
		t.Fatal("create the original Group DELETE connection", err)
	}
	native, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	group, err := groups.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: created.Bearer,
		IdempotencyKey: "aborted-bulk-delete-target", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Retained original target"}`)})
	if err != nil || group.Status != 201 {
		t.Fatal("create the actual native Group selected for DELETE", err)
	}
	target := groupID(t, group)
	bulk, err := NewGroupBulkService(groups, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	request := bulkGroupDeleteRequest(t, f.nativeFixture, target, group.ETag)
	request.Credential = created.Bearer
	parent, _, err := bulk.admitGraph(f.ctx, request, nil)
	if err != nil {
		t.Fatal("admit the actual one-operation Group DELETE", err)
	}
	childID := identity.CommandID(bulkGroupDeleteChildCommand(t, f.nativeFixture, BulkAdmission{CommandID: parent.original.Command}))
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_aborted_bulk_delete_start() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'owned original Group DELETE start fault'; END $f$;
 CREATE TRIGGER fixture_aborted_bulk_delete_start BEFORE UPDATE ON scim.bulk_children
 FOR EACH ROW WHEN (NEW.status='running') EXECUTE FUNCTION scim.fixture_aborted_bulk_delete_start()`); err != nil {
		t.Fatal("install the owned failure before the native child start CAS succeeds", err)
	}
	result, executeErr := bulk.ExecuteChild(f.ctx, request, 0)
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER fixture_aborted_bulk_delete_start ON scim.bulk_children;
 DROP FUNCTION scim.fixture_aborted_bulk_delete_start()`); err != nil {
		t.Fatal("remove the owned original DELETE start fault", err)
	}
	if protocolStatus(executeErr) != 503 || result != (scim.BulkChildResult{}) {
		t.Fatal("the actual DELETE did not retain an undisclosed definitive rollback", result, executeErr)
	}
	config := native.config()
	caller := native.caller(string(scim.GroupDelete), string(config.ActorID), "identity.user")
	original, err := parent.coordinator.QueryCommand(f.ctx, identity.RecoveryQuery{CommandID: childID,
		TenantID: f.tenant, UserID: identity.UserID(config.ActorID), ActorID: config.ActorID,
		ActorKind: caller.Request.Subject.Kind, OperationID: string(scim.GroupDelete), RecordID: target}, caller)
	if !errors.As(err, new(identity.UnavailableError)) || original.Outcome != identity.CommitOutcomeNotCommitted ||
		original.Binding.RecordID != target || original.Binding.CorrelationID != string(parent.original.Command) {
		t.Fatal("the actual original DELETE receipt did not bind its resolved Group target", original, err)
	}
	var incomplete, unallocated, aborted bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 b.status='admitted' AND b.result_code IS NULL AND b.deletion_settlement_command_id IS NULL,
 b.resource_id='' AND b.group_mutation_input IS NOT NULL,
 EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=decode(translate(b.command_id,'-_','+/')||'==','base64')
  AND c.state='aborted' AND c.terminal_class='dependency-failure')
 FROM scim.bulk_children b WHERE b.parent_id=$1 AND b.ordinal=0 AND b.command_id=$2`, string(parent.original.Command), string(childID)).Scan(
		&incomplete, &unallocated, &aborted); err != nil || !incomplete || !unallocated || !aborted {
		t.Fatal("the actual DELETE must retain empty create-allocation metadata and its original aborted receipt", incomplete, unallocated, aborted, err)
	}
	inventory := finishManagedDeletionBulkScope(t, f, service, created)
	scope := ConnectionDeletionAbortedBulkChildScope{Inventory: inventory, ParentID: parent.original.Command, ChildID: childID}
	originalBytes := deletionAbortedBulkOriginalState(t, f, childID)
	preserved := deletionAbortedBulkPreservedState(t, f)
	progressScope := ConnectionDeletionBulkProgressScope{Inventory: inventory}
	blocked, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "aborted-bulk-delete-blocked"))
	if err != nil || blocked.BlockedOn != scope.ParentID || blocked.Exhausted {
		t.Fatal("the real unresolved DELETE did not block deletion progress", blocked, err)
	}
	key := deletionBulkWorkerKey(t, "aborted-bulk-delete-settle")
	settled, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, scope, key)
	if err != nil || settled.ChildID != childID || settled.CommandID == "" || settled.CommandID == childID || settled.CommandID == scope.ParentID {
		t.Fatal("the aborted DELETE was rejected because its original target is not a create allocation", settled, err)
	}
	var terminal bool
	var failures int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT b.resource_id='' AND b.status='failed' AND b.result_code=503
 AND b.result_resource_id IS NULL AND b.result_version IS NULL AND b.deletion_settlement_command_id=$3,p.failed_count
 FROM scim.bulk_children b JOIN scim.bulk_requests p USING(parent_id)
 WHERE b.parent_id=$1 AND b.command_id=$2 AND b.ordinal=0`, string(scope.ParentID), string(childID), string(settled.CommandID)).Scan(&terminal, &failures); err != nil || !terminal || failures != 1 {
		t.Fatal("settlement fabricated a mutation allocation or lost the single failed503 checkpoint", terminal, failures, err)
	}
	progressScope.ExpectedRevision = blocked.Revision
	exhausted, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, progressScope, deletionBulkWorkerKey(t, "aborted-bulk-delete-exhausted"))
	if err != nil || exhausted.After != scope.ParentID || exhausted.BlockedOn != "" || !exhausted.Exhausted {
		t.Fatal("the settled original DELETE did not release its native progress blocker", exhausted, err)
	}
	history := snapshotManagedDeletionBulkState(t, f)
	if replay, err := service.SettleConnectionDeletionAbortedBulkChild(f.ctx, f.admin, scope, key); err != nil || replay != settled {
		t.Fatal("the resolved-target DELETE settlement did not replay exactly", replay, err)
	}
	if snapshotManagedDeletionBulkState(t, f) != history || deletionAbortedBulkOriginalState(t, f, childID) != originalBytes || deletionAbortedBulkPreservedState(t, f) != preserved {
		t.Fatal("settlement or replay changed the original DELETE receipt, target Group or nonterminal deletion")
	}
}
