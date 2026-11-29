//go:build integration

package scimpostgres

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionDeletionBulkInventoryObservesNativeAdmissionAfterDenial(t *testing.T) {
	f, service, _ := managedDeletionBulkFixture(t)
	saml := kernel.CanonicalSAMLStartRequestMigrationSource{Base: nativeCanonicalFixtureHistory(f.tenant), Version: 15}
	history, err := (kernel.CanonicalSCIMBulkRequestMigrationSource{Base: saml, Version: 17}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() >= 15 {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install the real Bulk canonical request history", err)
			}
		}
	}
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "native-bulk-provider", "native-bulk-create"))
	if err != nil {
		t.Fatal(err)
	}
	native, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := NewGroupsService(native, 32)
	if err != nil {
		t.Fatal(err)
	}
	bulk, err := NewGroupBulkService(groups, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: created.Bearer, Body: []byte(cyclicGroupBulkFixture)}
	admitted, err := bulk.Admit(f.ctx, request)
	if err != nil || admitted.ChildCount != 2 || admitted.CommandID == "" {
		t.Fatal("the issued live bearer did not produce a retained Bulk parent", err)
	}
	scope := finishManagedDeletionBulkScope(t, f, service, created)
	if wire, err := bulk.ReadResult(f.ctx, request); protocolStatus(err) != 401 || len(wire) != 0 {
		t.Fatal("revoked Bulk bearer must receive an authorization denial, not an incomplete result", err)
	}
	page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, "", 32)
	if err != nil || page.NextAfter != "" || !reflect.DeepEqual(page.Parents, []ConnectionDeletionBulkParent{{CommandID: admitted.CommandID, Incomplete: true}}) {
		t.Fatal("cleanup did not see the actual retained pre-deletion Bulk admission", page, err)
	}
}

func TestManagedConnectionDeletionBulkInventoryPagesExactRetainedFactsWithoutMutation(t *testing.T) {
	f, service, scope := managedDeletionBulkFixture(t)
	first := managedDeletionBulkCommand(1)
	second := managedDeletionBulkCommand(2)
	last := managedDeletionBulkCommand(3)
	seedManagedDeletionBulkParent(t, f, scope.Connection, first, []string{"admitted", "running", "dependency-blocked"})
	seedManagedDeletionBulkParent(t, f, scope.Connection, second, []string{"succeeded", "failed", "skipped"})
	seedManagedDeletionBulkParent(t, f, scope.Connection, last, []string{"succeeded"})
	sibling := admitManagedDeletionBulkScope(t, f, service, "bulk-sibling")
	seedManagedDeletionBulkParent(t, f, sibling.Connection, managedDeletionBulkCommand(4), []string{"running"})
	before := snapshotManagedDeletionBulkState(t, f)

	page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, "", 2)
	want := ConnectionDeletionBulkPage{Parents: []ConnectionDeletionBulkParent{
		{CommandID: first, Incomplete: true}, {CommandID: second, Incomplete: false},
	}, NextAfter: second}
	if err != nil || !reflect.DeepEqual(page, want) {
		t.Fatal("first page lost ordered parent facts or lookahead cursor", page, err)
	}
	page, err = service.ObserveConnectionDeletionBulk(f.ctx, scope, page.NextAfter, 2)
	want = ConnectionDeletionBulkPage{Parents: []ConnectionDeletionBulkParent{{CommandID: last, Incomplete: false}}}
	if err != nil || !reflect.DeepEqual(page, want) {
		t.Fatal("last page included the sibling or invented a continuation", page, err)
	}
	page, err = service.ObserveConnectionDeletionBulk(f.ctx, scope, last, 1)
	if err != nil || len(page.Parents) != 0 || page.NextAfter != "" {
		t.Fatal("exhausted keyset cursor did not return an empty terminal page", page, err)
	}
	page, err = service.ObserveConnectionDeletionBulk(f.ctx, sibling, "", 32)
	if err != nil || len(page.Parents) != 1 || page.Parents[0] != (ConnectionDeletionBulkParent{CommandID: managedDeletionBulkCommand(4), Incomplete: true}) || page.NextAfter != "" {
		t.Fatal("sparse sibling inventory leaked the selected connection", page, err)
	}
	if after := snapshotManagedDeletionBulkState(t, f); after != before {
		t.Fatal("observation mutated retained Bulk state, deletion admission, projections, commands, audit or outbox")
	}
}

func TestManagedConnectionDeletionBulkInventoryRejectsChangedAdmissionAndInvalidPaging(t *testing.T) {
	f, service, scope := managedDeletionBulkFixture(t)
	seedManagedDeletionBulkParent(t, f, scope.Connection, managedDeletionBulkCommand(1), []string{"admitted"})
	before := snapshotManagedDeletionBulkState(t, f)
	for _, test := range []struct {
		name   string
		change func(*ConnectionDeletionBulkScope)
	}{
		{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "bulk-other-provider" }},
		{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
		{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
		{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
		{"aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
		{"trigger event", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := scope
			test.change(&changed)
			page, err := service.ObserveConnectionDeletionBulk(f.ctx, changed, "", 1)
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) || !reflect.DeepEqual(page, ConnectionDeletionBulkPage{}) {
				t.Fatal("changed admission disclosed a parent or failed without typed forbidden", page, err)
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(*ConnectionDeletionBulkScope)
	}{
		{"missing tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "" }},
		{"missing cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "" }},
		{"zero generation", func(s *ConnectionDeletionBulkScope) { s.Generation = 0 }},
		{"zero aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion = 0 }},
		{"malformed trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = "not-an-event" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := scope
			test.change(&changed)
			page, err := service.ObserveConnectionDeletionBulk(f.ctx, changed, "", 1)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || !reflect.DeepEqual(page, ConnectionDeletionBulkPage{}) {
				t.Fatal("invalid admission disclosed a parent or failed without typed invalid input", page, err)
			}
		})
	}
	for _, test := range []struct {
		name  string
		after identity.CommandID
		limit uint16
	}{
		{"zero limit", "", 0},
		{"over maximum limit", "", 33},
		{"malformed cursor", "not-a-command", 1},
		{"noncanonical cursor", "AAAAAAAAAAAAAAAAAAAAAR", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, test.after, test.limit)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || !reflect.DeepEqual(page, ConnectionDeletionBulkPage{}) {
				t.Fatal("invalid paging disclosed a parent or failed without typed invalid input", page, err)
			}
		})
	}
	if after := snapshotManagedDeletionBulkState(t, f); after != before {
		t.Fatal("rejected observation changed protected state")
	}
}

func TestManagedConnectionDeletionBulkInventoryKeepsEachUnresolvedStatusIncomplete(t *testing.T) {
	f, service, scope := managedDeletionBulkFixture(t)
	for index, status := range []string{"admitted", "running", "dependency-blocked"} {
		seedManagedDeletionBulkParent(t, f, scope.Connection, managedDeletionBulkCommand(index+1), []string{status})
	}
	before := snapshotManagedDeletionBulkState(t, f)
	page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, "", 3)
	if err != nil || len(page.Parents) != 3 || page.NextAfter != "" {
		t.Fatal("exact full page invented lookahead or lost a retained parent", page, err)
	}
	for index, parent := range page.Parents {
		if parent.CommandID != managedDeletionBulkCommand(index+1) || !parent.Incomplete {
			t.Fatal("an unresolved child status became a terminal parent fact", parent)
		}
	}
	if after := snapshotManagedDeletionBulkState(t, f); after != before {
		t.Fatal("status inventory mutated retained checkpoints")
	}
	empty := admitManagedDeletionBulkScope(t, f, service, "bulk-empty-provider")
	before = snapshotManagedDeletionBulkState(t, f)
	page, err = service.ObserveConnectionDeletionBulk(f.ctx, empty, "", 1)
	if err != nil || len(page.Parents) != 0 || page.NextAfter != "" {
		t.Fatal("valid installed empty inventory borrowed other connection parents", page, err)
	}
	if _, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, "", 32); err != nil {
		t.Fatal("repeat complete bounded observation", err)
	}
	if after := snapshotManagedDeletionBulkState(t, f); after != before {
		t.Fatal("status observation acknowledged or changed the cascade")
	}
}

func TestManagedConnectionDeletionBulkInventoryFailsClosedWithoutInstalledPrerequisites(t *testing.T) {
	f, service, scope := managedDeletionBulkFixture(t)
	for _, test := range []struct {
		name    string
		hide    string
		restore string
	}{
		{"index", `ALTER INDEX scim.bulk_requests_connection_deletion_idx RENAME TO fixture_hidden_bulk_inventory_idx`, `ALTER INDEX scim.fixture_hidden_bulk_inventory_idx RENAME TO bulk_requests_connection_deletion_idx`},
		{"wrong index access method", `ALTER INDEX scim.bulk_requests_connection_deletion_idx RENAME TO fixture_hidden_bulk_inventory_idx;
CREATE INDEX bulk_requests_connection_deletion_idx ON scim.bulk_requests USING brin (tenant_id,organization_id,provider_id,connection_id,parent_id)`,
			`DROP INDEX scim.bulk_requests_connection_deletion_idx;
ALTER INDEX scim.fixture_hidden_bulk_inventory_idx RENAME TO bulk_requests_connection_deletion_idx`},
		{"parents table", `ALTER TABLE scim.bulk_requests RENAME TO fixture_hidden_bulk_requests`, `ALTER TABLE scim.fixture_hidden_bulk_requests RENAME TO bulk_requests`},
		{"children table", `ALTER TABLE scim.bulk_children RENAME TO fixture_hidden_bulk_children`, `ALTER TABLE scim.fixture_hidden_bulk_children RENAME TO bulk_children`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := f.pool.Raw().Exec(f.ctx, test.hide); err != nil {
				t.Fatal("hide isolated fixture prerequisite", err)
			}
			t.Cleanup(func() {
				if _, err := f.pool.Raw().Exec(f.ctx, test.restore); err != nil {
					t.Error("restore isolated fixture prerequisite", err)
				}
			})
			page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, "", 1)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || !reflect.DeepEqual(page, ConnectionDeletionBulkPage{}) {
				t.Fatal("missing prerequisite was represented as authoritative empty inventory", page, err)
			}
		})
	}
}

func TestManagedConnectionDeletionBulkInventoryRejectsIncompleteChildEvidenceWithoutPartialPage(t *testing.T) {
	f, service, scope := managedDeletionBulkFixture(t)
	seedManagedDeletionBulkParent(t, f, scope.Connection, managedDeletionBulkCommand(1), []string{"succeeded"})
	corrupt := managedDeletionBulkCommand(2)
	seedManagedDeletionBulkParent(t, f, scope.Connection, corrupt, []string{"failed"})
	for _, count := range []int{2, 1} {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_requests SET child_count=$2 WHERE parent_id=$1`, string(corrupt), count); err != nil {
			t.Fatal("set retained child count", err)
		}
		if count == 1 {
			if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM scim.bulk_children WHERE parent_id=$1`, string(corrupt)); err != nil {
				t.Fatal("simulate missing retained child evidence", err)
			}
		}
		before := snapshotManagedDeletionBulkState(t, f)
		page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, "", 2)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || !reflect.DeepEqual(page, ConnectionDeletionBulkPage{}) {
			t.Fatal("missing child evidence produced terminal facts or a partial page", page, err)
		}
		if after := snapshotManagedDeletionBulkState(t, f); after != before {
			t.Fatal("failed inventory changed the damaged retained evidence")
		}
	}
	seedManagedDeletionBulkParent(t, f, scope.Connection, managedDeletionBulkCommand(3), []string{"succeeded"})
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET ordinal=1 WHERE parent_id=$1`, string(managedDeletionBulkCommand(3))); err != nil {
		t.Fatal("simulate sparse retained ordinals", err)
	}
	page, err := service.ObserveConnectionDeletionBulk(f.ctx, scope, corrupt, 1)
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || !reflect.DeepEqual(page, ConnectionDeletionBulkPage{}) {
		t.Fatal("matching count with sparse child ordinals became a terminal fact", page, err)
	}
}

func managedDeletionBulkFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, ConnectionDeletionBulkScope) {
	t.Helper()
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	groups := GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}
	admission := BulkAdmissionMigrationSource{Base: groups, Version: 60}
	history, err := (BulkChildExecutionMigrationSource{Base: admission, Version: 61}).Load(f.ctx)
	if err != nil {
		t.Fatal("load retained Bulk history", err)
	}
	for _, step := range history {
		if step.Version() < 60 {
			continue
		}
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install retained Bulk history", err)
		}
	}
	steps, err := (ConnectionDeletionBulkInventoryMigrationSource{Version: 62}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load deletion Bulk inventory index", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install inventory index outside a transaction", err)
	}
	return f, service, admitManagedDeletionBulkScope(t, f, service, "bulk-delete-provider")
}

func admitManagedDeletionBulkScope(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, provider scim.ProviderID) ConnectionDeletionBulkScope {
	t.Helper()
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, provider, "create-"+string(provider)))
	if err != nil {
		t.Fatal("create real managed connection before deletion inventory", err)
	}
	return finishManagedDeletionBulkScope(t, f, service, created)
}

func finishManagedDeletionBulkScope(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, created ConnectionCreateResult) ConnectionDeletionBulkScope {
	t.Helper()
	result, err := service.ConnectionDelete(f.ctx, ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}})
	if err != nil || result.Validate() != nil {
		t.Fatal("admit real generation-bound connection deletion", err)
	}
	scope := ConnectionDeletionBulkScope{Connection: created.Connection.Scope(), CascadeID: result.Deletion.Cascade.CascadeID, Generation: result.Deletion.Cascade.Generation}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT aggregate_version,trigger_event_id FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2`,
		string(scope.CascadeID), scope.Generation).Scan(&scope.AggregateVersion, &scope.TriggerEventID); err != nil {
		t.Fatal("read exact real admitted generation and trigger", err)
	}
	return scope
}

func seedManagedDeletionBulkParent(t *testing.T, f *managedConnectionAdminFixture, scope scim.ConnectionScope, parent identity.CommandID, statuses []string) {
	t.Helper()
	failedCount, failOnErrors := 0, 0
	for _, status := range statuses {
		if status == "failed" {
			failedCount++
		}
		if status == "skipped" {
			failOnErrors = 1
		}
	}
	cutoff := failOnErrors > 0 && failedCount >= failOnErrors
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.bulk_requests
 (parent_id,tenant_id,organization_id,provider_id,connection_id,intent_digest,configuration_digest,response_bytes,child_count,failed_count,fail_on_errors,cutoff_active,created_at)
 SELECT $5,tenant_id,organization_id,provider_id,connection_id,sha256('inventory-intent'),configuration_digest,1048576,$6,$7,$8,$9,clock_timestamp()
 FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
		string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), string(parent), len(statuses), failedCount, failOnErrors, cutoff); err != nil {
		t.Fatal("seed exact retained parent scope", err)
	}
	for ordinal, status := range statuses {
		child, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal("allocate isolated retained child command", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.bulk_children
 (parent_id,ordinal,command_id,bulk_id,request_fingerprint,resource_id,component_id,component_order,cyclic,dependency_ids,status,skip_reason,result_code,result_resource_id,result_version)
 VALUES($1,$2,$3,''::bytea,sha256('inventory-child'),'',$2,$2,false,ARRAY[]::text[],$4,
 CASE WHEN $4='skipped' THEN 'fail-on-errors' ELSE 'none' END,
 CASE WHEN $4='succeeded' THEN 204 WHEN $4='failed' THEN 409 ELSE NULL END,
 CASE WHEN $4='succeeded' THEN $3 ELSE NULL END,NULL)`, string(parent), ordinal, string(child), status); err != nil {
			t.Fatal("seed retained child checkpoint", ordinal, status, err)
		}
	}
}

func managedDeletionBulkCommand(value int) identity.CommandID {
	var raw [16]byte
	raw[14], raw[15] = byte(value>>8), byte(value)
	return identity.CommandID(base64.RawURLEncoding.EncodeToString(raw[:]))
}

func snapshotManagedDeletionBulkState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(r) ORDER BY parent_id) FROM scim.bulk_requests r),
 'children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY parent_id,ordinal) FROM scim.bulk_children c),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM scim.managed_connections m),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM scim.users u),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM identity.commands c),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a),
 'outbox',(SELECT jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text) FROM public.outbox_messages o))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot inventory and protected owner stores", err)
	}
	return state
}
