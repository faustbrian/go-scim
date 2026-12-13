//go:build integration

package scimpostgres

import (
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryGroupPreviewReadLensSelectsReferencedUserWithinOneResourceBudget(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	first, _ := createDirectoryObservedUser(t, f, "SelectiveUnrelatedFirst")
	second, _ := createDirectoryObservedUser(t, f, "SelectiveReferencedSecond")
	ids := []string{first.ResourceID, second.ResourceID}
	slices.Sort(ids)
	createDirectoryInventoryGroup(t, f, groups, "SelectiveReference", `,"members":[{"type":"User","value":"`+ids[1]+`"}]`)
	createDirectoryInventoryGroup(t, f, groups, "SelectiveOtherGroup", "")
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observation, budget)
	if err != nil || page.Complete {
		t.Fatal("original bounded Group page", err)
	}
	retained, err := groups.SealDirectoryGroupInventoryPageCursor(f.ctx, page.Next)
	if err != nil {
		t.Fatal(err)
	}
	_, lens, err := groups.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(f.ctx, retained, budget)
	if err != nil {
		t.Fatal("restore original Group preview lens", err)
	}
	before := directoryGroupInventoryState(t, f)
	if whole, err := lens.ReadUserInventory(f.ctx, budget); err != nil || !reflect.DeepEqual(whole, DirectoryUserInventory{}) {
		t.Fatal("whole inventory no longer rejects unrelated User overflow", err)
	}
	selected, err := lens.ReadUsersByResourceIDs(f.ctx, []string{ids[1]}, budget)
	if err != nil || !selected.Complete || len(selected.Users) != 1 || selected.Users[0].ResourceID != ids[1] || selected.Users[0].State != DirectoryMembershipUserActive {
		t.Fatal("exact referenced second native User must fit without reading the unrelated first User", err)
	}
	want, err := groups.ReadDirectoryUserInventory(f.ctx, observation, scim.SnapshotBudget{Resources: 2, Bytes: budget.Bytes})
	if err != nil || !want.Complete || len(want.Users) != 2 || !reflect.DeepEqual(selected.Users[0], want.Users[1]) {
		t.Fatal("selective read lost native identity, revision, generation or command", err)
	}
	if got, err := groups.ReadDirectoryUsersByResourceIDs(f.ctx, observation, page.Epoch, []string{ids[1]}, budget); err != nil || !reflect.DeepEqual(got, selected) {
		t.Fatal("closed lens differs from native targeted read", err)
	}
	for _, test := range []struct {
		ids    []string
		budget scim.SnapshotBudget
	}{
		{ids, budget},
		{[]string{ids[1]}, scim.SnapshotBudget{Resources: 1, Bytes: 1}},
	} {
		if got, err := lens.ReadUsersByResourceIDs(f.ctx, test.ids, test.budget); err != nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("selective resource or byte overflow disclosed a prefix", err)
		}
	}
	for _, invalid := range [][]string{nil, {"not-canonical"}, {ids[1], ids[1]}, make([]string, maximumDirectoryGroupRoleEdges+1)} {
		if got, err := lens.ReadUsersByResourceIDs(f.ctx, invalid, budget); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("invalid resource selection disclosed inventory", err)
		}
	}
	for _, invalid := range []scim.SnapshotBudget{{}, {Resources: f.config.Limits.SnapshotResources + 1, Bytes: budget.Bytes}, {Resources: 1, Bytes: f.config.Limits.SnapshotBytes + 1}} {
		if got, err := lens.ReadUsersByResourceIDs(f.ctx, []string{ids[1]}, invalid); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("invalid configured budget disclosed inventory", err)
		}
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("selective preview changed native state, grants, audit or receipts")
	}
}

func TestDirectoryUsersByResourceIDsPreservesNativeStatesAndRequestedOrder(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	active, activeResponse := createDirectoryObservedUser(t, f, "SelectiveActive")
	inactive, inactiveResponse := createDirectoryObservedUser(t, f, "SelectiveInactive")
	deleted, deletedResponse := createDirectoryObservedUser(t, f, "SelectiveDeleted")
	inactiveResponse, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: f.bearer,
		ResourceID: inactive.ResourceID, IfMatch: inactiveResponse.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: f.bearer, ResourceID: deleted.ResourceID, IfMatch: deletedResponse.ETag}); err != nil {
		t.Fatal(err)
	}
	const local = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.config.Scope.TenantID), local); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id=$2 WHERE resource_id=$1`, deleted.ResourceID, local); err != nil {
		t.Fatal(err)
	}
	deleted.UserID = local
	missing, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, observation)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 4, Bytes: f.config.Limits.SnapshotBytes}
	whole, err := groups.ReadDirectoryUserInventory(f.ctx, observation, budget)
	if err != nil || !whole.Complete || len(whole.Users) != 3 {
		t.Fatal(err)
	}
	want := make([]DirectoryUserInventoryEntry, 0, 3)
	ids := []string{deleted.ResourceID, string(missing), active.ResourceID, inactive.ResourceID}
	for _, id := range ids {
		for _, entry := range whole.Users {
			if entry.ResourceID == id {
				want = append(want, entry)
			}
		}
	}
	before := directoryGroupInventoryState(t, f)
	got, err := groups.ReadDirectoryUsersByResourceIDs(f.ctx, observation, epoch, ids, budget)
	if err != nil || !got.Complete || !reflect.DeepEqual(got.Users, want) || got.Users[0].UserID != local || got.Users[0].State != DirectoryMembershipUserDeleted || got.Users[1].Revision != activeResponse.ETag || got.Users[2].Revision != inactiveResponse.ETag {
		t.Fatal("selective list lost native states, exact identities or input order", err)
	}
	if got, err := groups.ReadDirectoryUsersByResourceIDs(f.ctx, observation, epoch, []string{string(missing)}, budget); err != nil || !got.Complete || len(got.Users) != 0 {
		t.Fatal("missing ID fabricated a deletion or prevented explicit-list exhaustion", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("selective native state reads changed retained state")
	}
}

func TestDirectoryUsersByResourceIDsRejectsForeignEpochAndMalformedStorageWithoutPrefix(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	first, _ := createDirectoryObservedUser(t, f, "SelectiveStorageFirst")
	second, _ := createDirectoryObservedUser(t, f, "SelectiveStorageSecond")
	observation, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := groups.ReadDirectorySourceEpoch(f.ctx, observation)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes}
	foreignScope, foreignVersion, changed, zero := epoch, epoch, epoch, epoch
	foreignScope.Scope.ConnectionID = "other-selective-source"
	foreignVersion.ConnectionVersion++
	changed.Revision++
	zero.Revision = 0
	before := directoryGroupInventoryState(t, f)
	for _, invalid := range []DirectorySourceEpoch{foreignScope, foreignVersion, changed, zero} {
		if got, err := groups.ReadDirectoryUsersByResourceIDs(f.ctx, observation, invalid, []string{first.ResourceID}, budget); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("foreign or changed epoch disclosed targeted Users", err)
		}
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("denied epoch read changed retained state")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET resource=convert_to('null','UTF8') WHERE resource_id=$1`, second.ResourceID); err != nil {
		t.Fatal(err)
	}
	observation, err = groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err = groups.ReadDirectorySourceEpoch(f.ctx, observation)
	if err != nil {
		t.Fatal(err)
	}
	before = directoryGroupInventoryState(t, f)
	if got, err := groups.ReadDirectoryUsersByResourceIDs(f.ctx, observation, epoch, []string{first.ResourceID, second.ResourceID}, budget); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
		t.Fatal("malformed retained resource disclosed a classified prefix", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("malformed storage read changed retained state")
	}
}
