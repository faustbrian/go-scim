//go:build integration

package scimpostgres

import (
	"context"
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
)

func installDirectorySourceEpoch(t *testing.T, f *nativeFixture) {
	t.Helper()
	history, err := (DirectorySourceEpochMigrationSource{
		Base:    GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42},
		Version: 100,
	}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install additive source epoch", err)
	}
}

func requireDirectorySourceEpoch(t *testing.T, f *nativeFixture, groups *GroupsService, want uint64) DirectorySourceEpoch {
	t.Helper()
	scope := groups.native.config().Scope
	observation, err := groups.ObserveDirectorySource(f.ctx, scope)
	if err != nil {
		t.Fatal("observe original source authority", err)
	}
	epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, observation)
	if err != nil || epoch.Scope != scope || epoch.ConnectionVersion != groups.native.config().ConnectionVersion || epoch.Revision != want {
		t.Fatalf("source epoch = %d, want %d: %v", epoch.Revision, want, err)
	}
	return epoch
}

func directoryEpochProjectionState(t *testing.T, f *nativeFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY connection_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY connection_id,resource_id) FROM scim.groups g),
 'identities',(SELECT jsonb_agg(to_jsonb(i) ORDER BY user_id) FROM identity.users i))::text`).Scan(&state); err != nil {
		t.Fatal("read protected epoch projections", err)
	}
	return state
}

func TestDirectorySourceEpochNativeUserAndGroupLifecycle(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	prior, _ := createDirectoryObservedUser(t, f, "EpochExistingBeforeInstall")
	before := directoryGroupInventoryState(t, f)
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, observation); err == nil || epoch != (DirectorySourceEpoch{}) {
		t.Fatal("uninstalled optional expansion produced an epoch", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("uninstalled epoch read changed old native state")
	}
	installDirectorySourceEpoch(t, f)
	requireDirectorySourceEpoch(t, f, groups, 1)
	if found, err := groups.ReadDirectoryUserInventory(f.ctx, observation, scim.SnapshotBudget{Resources: 1, Bytes: 131072}); err != nil || !found.Complete || len(found.Users) != 1 || found.Users[0].ResourceID != prior.ResourceID {
		t.Fatal("epoch expansion changed the existing bounded reader", err)
	}
	user, created := createDirectoryObservedUser(t, f, "EpochNativeUser")
	requireDirectorySourceEpoch(t, f, groups, 2)
	patch := scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: user.ResourceID, IfMatch: created.ETag,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)}
	inactive, err := f.service.Execute(f.ctx, patch)
	if err != nil {
		t.Fatal("native User deactivation", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 3)
	patch.IfMatch = inactive.ETag
	if noop, err := f.service.Execute(f.ctx, patch); err != nil || noop.ETag != inactive.ETag {
		t.Fatal("native no-op User PATCH", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 3)
	replaced, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserReplace, Credential: f.bearer, ResourceID: user.ResourceID, IfMatch: inactive.ETag,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"EpochNativeUser","displayName":"Replaced","active":false}`)})
	if err != nil {
		t.Fatal("native User replacement", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 4)
	group := createDirectoryInventoryGroup(t, f, groups, "EpochNativeGroup", `,"members":[{"type":"User","value":"`+user.ResourceID+`"}]`)
	id := groupID(t, group)
	requireDirectorySourceEpoch(t, f, groups, 5)
	remove := groupRequest(f, scim.GroupPatch, id, group.ETag, "epoch-remove-edge", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members"}]}`)
	removed, err := groups.Execute(f.ctx, remove)
	if err != nil {
		t.Fatal("native Group edge withdrawal", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 6)
	if replay, err := groups.Execute(f.ctx, remove); err != nil || !reflect.DeepEqual(replay, removed) {
		t.Fatal("original Group PATCH replay", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 6)
	noop := groupRequest(f, scim.GroupPatch, id, removed.ETag, "epoch-noop-group", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"EpochNativeGroup"}]}`)
	if _, err := groups.Execute(f.ctx, noop); err != nil {
		t.Fatal("native no-op Group PATCH", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 6)
	groupReplace := groupRequest(f, scim.GroupReplace, id, removed.ETag, "epoch-replace-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Replaced Group","members":[{"type":"User","value":"`+user.ResourceID+`"}]}`)
	updated, err := groups.Execute(f.ctx, groupReplace)
	if err != nil {
		t.Fatal("native Group replacement/add edge", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 7)
	if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupDelete, id, updated.ETag, "", "")); err != nil {
		t.Fatal("native Group tombstone", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 8)
	if _, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: f.bearer, ResourceID: user.ResourceID, IfMatch: replaced.ETag}); err != nil {
		t.Fatal("native User tombstone", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 9)
	before = directoryGroupInventoryState(t, f)
	if _, err := groups.ReadDirectoryGroupInventory(f.ctx, observation, scim.SnapshotBudget{Resources: 8, Bytes: 131072}); err != nil {
		t.Fatal("unchanged existing Group inventory", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("existing inventory reader changed epoch or owner state")
	}
	newNative, err := NewService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewGroupsService(newNative, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	requireDirectorySourceEpoch(t, f, restarted, 9)
}

func TestDirectorySourceEpochBulkUsesOriginalProjectionCommits(t *testing.T) {
	f, _ := bulkChildExecutionFixture(t)
	installDirectorySourceEpoch(t, f)
	groups, err := NewGroupsService(f.service, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	bulk, err := NewBulkService(groups, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: f.bearer, Body: []byte(mixedCreateBulkFixture)}
	if _, err := bulk.Admit(f.ctx, request); err != nil {
		t.Fatal(err)
	}
	requireDirectorySourceEpoch(t, f, groups, 1)
	if _, err := bulk.ExecuteChild(f.ctx, request, 0); protocolStatus(err) != 409 {
		t.Fatal("unresolved Group dependency", err)
	}
	requireDirectorySourceEpoch(t, f, groups, 1)
	for i, ordinal := range []int{1, 0} {
		if _, err := bulk.ExecuteChild(f.ctx, request, ordinal); err != nil {
			t.Fatal("native Bulk projection child", err)
		}
		requireDirectorySourceEpoch(t, f, groups, uint64(i+2))
	}
	for _, ordinal := range []int{0, 1} {
		if _, err := bulk.ExecuteChild(f.ctx, request, ordinal); err != nil {
			t.Fatal("native Bulk original replay", err)
		}
	}
	if _, err := bulk.ReadResult(f.ctx, request); err != nil {
		t.Fatal(err)
	}
	requireDirectorySourceEpoch(t, f, groups, 3)
}

func TestDirectorySourceEpochRollbackOverflowAndNoop(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	user, _ := createDirectoryObservedUser(t, f, "EpochRollbackUser")
	group := createDirectoryInventoryGroup(t, f, groups, "EpochOverflowNoop", "")
	requireDirectorySourceEpoch(t, f, groups, 3)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(f.ctx, `UPDATE scim.users SET generation=generation+1 WHERE resource_id=$1`, user.ResourceID); err != nil {
		t.Fatal("projection and epoch in the same transaction", err)
	}
	var uncommitted string
	if err := tx.QueryRow(f.ctx, `SELECT inventory_epoch::text FROM scim.connections WHERE connection_id=$1`, f.config.Scope.ConnectionID).Scan(&uncommitted); err != nil || uncommitted != "4" {
		t.Fatal("projection change did not stage exactly one epoch", uncommitted, err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	requireDirectorySourceEpoch(t, f, groups, 3)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET resource=resource WHERE resource_id=$1`, user.ResourceID); err != nil {
		t.Fatal(err)
	}
	requireDirectorySourceEpoch(t, f, groups, 3)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET inventory_epoch=18446744073709551615 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
		t.Fatal(err)
	}
	before := directoryEpochProjectionState(t, f)
	for _, request := range []scim.Request{
		{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"EpochOverflowDenied"}`)},
		groupRequest(f, scim.GroupCreate, "", "", "epoch-overflow-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Denied"}`),
	} {
		var response scim.Response
		if request.Operation == scim.UserCreate {
			response, err = f.service.Execute(f.ctx, request)
		} else {
			response, err = groups.Execute(f.ctx, request)
		}
		if err == nil || len(response.Body) != 0 {
			t.Fatal("epoch overflow exposed a committed projection", err)
		}
	}
	// Failed commands may retain native negative/preparation evidence; compare
	// the protected projections and identity rows, not their journal count.
	if directoryEpochProjectionState(t, f) != before {
		t.Fatal("overflow left a source or identity effect")
	}
	requireDirectorySourceEpoch(t, f, groups, ^uint64(0))
	noop := groupRequest(f, scim.GroupPatch, groupID(t, group), group.ETag, "epoch-max-noop", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"EpochOverflowNoop"}]}`)
	if _, err := groups.Execute(f.ctx, noop); err != nil {
		t.Fatal("overflow denied an unchanged projection", err)
	}
	requireDirectorySourceEpoch(t, f, groups, ^uint64(0))
}

func TestDirectorySourceEpochIsConnectionLocalAndAuthorityBound(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	otherConfig := f.config
	otherConfig.Scope.ConnectionID = "epoch-independent-source"
	otherNative, err := NewService(f.pool, otherConfig, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherNative.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal(err)
	}
	other, err := NewGroupsService(otherNative, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	createDirectoryInventoryGroup(t, f, other, "IndependentEpochGroup", "")
	requireDirectorySourceEpoch(t, f, groups, 1)
	requireDirectorySourceEpoch(t, f, other, 2)
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if epoch, err := other.ReadDirectorySourceEpoch(f.ctx, observed); err == nil || epoch != (DirectorySourceEpoch{}) {
		t.Fatal("foreign connection disclosed epoch", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
		t.Fatal(err)
	}
	if epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, observed); err == nil || epoch != (DirectorySourceEpoch{}) {
		t.Fatal("withdrawn original source disclosed epoch", err)
	}
	if _, err := other.ReadDirectorySourceEpoch(f.ctx, DirectorySourceObservation{}); err == nil {
		t.Fatal("zero source observation accepted")
	}
}
