//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestDirectoryGroupInventoryPageTraversesNativeReferencesAndTombstone(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	user, _ := createDirectoryObservedUser(t, f, "GroupPageDirectUser")
	nestedUser, _ := createDirectoryObservedUser(t, f, "GroupPageNestedUser")
	child := createDirectoryInventoryGroup(t, f, groups, "GroupPageChild", `,"members":[{"type":"User","value":"`+nestedUser.ResourceID+`"}]`)
	childID := groupID(t, child)
	parent := createDirectoryInventoryGroup(t, f, groups, "GroupPageParent", `,"members":[{"type":"User","value":"`+user.ResourceID+`"},{"type":"Group","value":"`+childID+`"}]`)
	empty := createDirectoryInventoryGroup(t, f, groups, "GroupPageEmpty", "")
	deleted := createDirectoryInventoryGroup(t, f, groups, "GroupPageDeleted", "")
	if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupDelete, groupID(t, deleted), deleted.ETag, "", "")); err != nil {
		t.Fatal(err)
	}
	want := []DirectoryGroupInventoryEntry{
		expectedDirectoryGroupInventoryEntry(t, f, parent, false, []DirectoryGroupMemberReference{{ResourceID: user.ResourceID, Type: "User"}, {ResourceID: childID, Type: "Group"}}),
		expectedDirectoryGroupInventoryEntry(t, f, child, false, []DirectoryGroupMemberReference{{ResourceID: nestedUser.ResourceID, Type: "User"}}),
		expectedDirectoryGroupInventoryEntry(t, f, empty, false, nil),
		expectedDirectoryGroupInventoryEntry(t, f, deleted, true, nil),
	}
	slices.SortFunc(want, func(a, b DirectoryGroupInventoryEntry) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	before := directoryGroupInventoryState(t, f)
	budget := scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
	if err != nil || first.Complete || !reflect.DeepEqual(first.Groups, want[:2]) || first.Next == (DirectoryGroupInventoryPageCursor{}) {
		t.Fatal("first exact Group page", err)
	}
	native, err := NewService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewGroupsService(native, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := restarted.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, budget)
	if err != nil || second.Complete || !reflect.DeepEqual(second.Groups, want[2:]) || second.Epoch != first.Epoch || second.Next.source.admission != first.Next.source.admission {
		t.Fatal("reconstructed owner changed native order/references or original custody", err)
	}
	last, err := restarted.ContinueDirectoryGroupInventoryPage(f.ctx, second.Next, budget)
	if err != nil || !last.Complete || len(last.Groups) != 0 || last.Next != (DirectoryGroupInventoryPageCursor{}) || last.Epoch != first.Epoch {
		t.Fatal("full-capacity final Group page did not terminate", err)
	}
	if replay, err := restarted.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, budget); err != nil || !reflect.DeepEqual(replay, second) {
		t.Fatal("Group cursor replay changed original read", err)
	}
	if old, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, budget); err != nil || old.Complete || old.Groups != nil {
		t.Fatal("page selector changed legacy all-or-over-budget Group reader", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("Group pages changed source, grants, audit, identities or receipts")
	}
}

func TestDirectoryGroupInventoryPageBudgetsAndInvalidMembersReturnNoPrefix(t *testing.T) {
	for _, mode := range []string{"exact byte boundary", "malformed later member", "oversized member list"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			for _, name := range []string{"GroupPageBudgetOne", "GroupPageBudgetTwo", "GroupPageBudgetThree"} {
				createDirectoryInventoryGroup(t, f, groups, name, "")
			}
			observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "exact byte boundary" {
				var bytes int
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sum(octet_length(resource))::integer FROM (SELECT resource FROM scim.groups ORDER BY resource_id LIMIT 2) selected`).Scan(&bytes); err != nil {
					t.Fatal(err)
				}
				budget := scim.SnapshotBudget{Resources: 2, Bytes: bytes - 1}
				if page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget); err != nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
					t.Fatal("byte overflow disclosed a prefix or successor", err)
				}
				budget.Bytes = bytes
				page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
				if err != nil || len(page.Groups) != 2 || page.Complete {
					t.Fatal("exact byte-cap Group page", err)
				}
				if next, err := groups.ContinueDirectoryGroupInventoryPage(f.ctx, page.Next, scim.SnapshotBudget{Resources: 2, Bytes: 1}); err != nil || !reflect.DeepEqual(next, DirectoryGroupInventoryPage{}) {
					t.Fatal("successor overflow disclosed a prefix or replaced cursor", err)
				}
				for _, invalid := range []scim.SnapshotBudget{{}, {Resources: 1}, {Bytes: 1}, {Resources: f.config.Limits.SnapshotResources + 1, Bytes: 1}, {Resources: 1, Bytes: f.config.Limits.SnapshotBytes + 1}} {
					if got, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, invalid); err == nil || !reflect.DeepEqual(got, DirectoryGroupInventoryPage{}) {
						t.Fatal("invalid Group page budget disclosed data", err)
					}
				}
				return
			}
			var id string
			var wire []byte
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT resource_id,resource FROM scim.groups ORDER BY resource_id DESC LIMIT 1`).Scan(&id, &wire); err != nil {
				t.Fatal(err)
			}
			var resource scim.Resource
			if err := json.Unmarshal(wire, &resource); err != nil {
				t.Fatal(err)
			}
			if mode == "oversized member list" {
				resource.Attributes["members"] = make([]any, scim.DefaultGroupMembers+1)
			} else {
				resource.Attributes["members"] = []any{map[string]any{"value": id, "type": "Group", "$ref": "https://foreign.example/Groups/" + id}}
			}
			wire, err = json.Marshal(resource)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.groups SET resource=$2 WHERE resource_id=$1`, id, wire); err != nil {
				t.Fatal(err)
			}
			if page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, scim.SnapshotBudget{Resources: 3, Bytes: f.config.Limits.SnapshotBytes}); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
				t.Fatal("invalid later member disclosed a valid prefix", err)
			}
		})
	}
}

func TestDirectoryGroupInventoryPageRejectsChangedSourceEpochAndScope(t *testing.T) {
	for _, mode := range []string{"returned Group changed", "returned Group deleted", "User changed", "foreign source", "withdrawn connection", "expired original"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			user, userResponse := createDirectoryObservedUser(t, f, "GroupPageFenceUser")
			for _, name := range []string{"GroupPageFenceOne", "GroupPageFenceTwo"} {
				createDirectoryInventoryGroup(t, f, groups, name, "")
			}
			observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			first, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
			if err != nil || len(first.Groups) != 1 {
				t.Fatal("first Group page", err)
			}
			selected := groups
			switch mode {
			case "returned Group changed":
				entry := first.Groups[0]
				if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupPatch, entry.ResourceID, entry.Revision, "group-page-add-edge", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"type":"User","value":"`+user.ResourceID+`"}]}]}`)); err != nil {
					t.Fatal(err)
				}
			case "returned Group deleted":
				entry := first.Groups[0]
				if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupDelete, entry.ResourceID, entry.Revision, "", "")); err != nil {
					t.Fatal(err)
				}
			case "User changed":
				if _, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: user.ResourceID, IfMatch: userResponse.ETag, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)}); err != nil {
					t.Fatal(err)
				}
			case "foreign source":
				config := f.config
				config.Scope.ConnectionID = "group-page-foreign"
				native, err := NewService(f.pool, config, f.keys)
				if err != nil {
					t.Fatal(err)
				}
				selected, err = NewGroupsService(native, 0)
				if err != nil {
					t.Fatal(err)
				}
			case "withdrawn connection":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "expired original":
				first.Next.source.admission.ValidUntil = time.Now().Add(-time.Second)
			}
			if page, err := selected.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, budget); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
				t.Fatal("stale or foreign Group source disclosed a page or successor", err)
			}
		})
	}
}

func TestDirectoryGroupInventoryPageRejectsBulkCycleEpochChange(t *testing.T) {
	f, bulk := bulkChildExecutionFixture(t)
	installDirectorySourceEpoch(t, f)
	groups, err := NewGroupsService(f.service, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GroupPageBeforeBulkOne", "GroupPageBeforeBulkTwo"} {
		createDirectoryInventoryGroup(t, f, groups, name, "")
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: f.bearer, Body: []byte(cyclicGroupBulkFixture)}
	if _, err := bulk.Admit(f.ctx, request); err != nil {
		t.Fatal(err)
	}
	if page, err := groups.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, budget); err != nil || len(page.Groups) != 1 {
		t.Fatal("no-effect Bulk admission changed Group inventory epoch", err)
	}
	if _, err := bulk.ExecuteChild(f.ctx, request, 0); err != nil {
		t.Fatal("native cyclic Group component", err)
	}
	if page, err := groups.ContinueDirectoryGroupInventoryPage(f.ctx, first.Next, budget); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("committed Bulk component allowed a stale Group page", err)
	}
}

func TestDirectoryGroupInventoryPageEmptyAndUninstalled(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1}
	if page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget); err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryPage{}) {
		t.Fatal("uninstalled optional epoch disclosed a Group page", err)
	}
	installDirectorySourceEpoch(t, f)
	page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
	if err != nil || !page.Complete || len(page.Groups) != 0 || page.Next != (DirectoryGroupInventoryPageCursor{}) || page.Epoch.Scope != f.config.Scope || page.Epoch.Revision != 1 {
		t.Fatal("admitted empty Group epoch did not finish", err)
	}
}

func TestDirectoryGroupInventoryPageFinalRecheckRejectsConcurrentChanges(t *testing.T) {
	for _, mode := range []string{"Group insert", "overflow User insert", "authority withdrawal", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			f, ordinary := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			createDirectoryInventoryGroup(t, f, ordinary, "GroupPageConcurrentOriginal", "")
			barrier := &snapshotReadBarrier{entered: make(chan struct{}), release: make(chan struct{})}
			var once sync.Once
			unblock := func() { once.Do(func() { close(barrier.release) }) }
			defer unblock()
			pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv("SCIM_POSTGRES_TEST_DSN"), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
				c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
				c.ConnConfig.Tracer = barrier
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := pool.Close(ctx); err != nil {
					t.Error("Group page pool cleanup", err)
				}
			}()
			native, err := NewService(pool, f.config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			groups, err := NewGroupsService(native, 0)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "expiry" {
				observed.admission.connection.AuthorityValidUntil = time.Now().Add(500 * time.Millisecond)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			if mode == "overflow User insert" {
				budget.Bytes = 1
			}
			type outcome struct {
				page DirectoryGroupInventoryPage
				err  error
			}
			results := make(chan outcome, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				page, err := groups.ReadDirectoryGroupInventoryPage(f.ctx, observed, budget)
				results <- outcome{page, err}
			}()
			defer func() {
				unblock()
				select {
				case <-finished:
				case <-f.ctx.Done():
					t.Error("Group page reader did not terminate")
				}
			}()
			select {
			case <-barrier.entered:
			case got := <-results:
				t.Fatal("Group page preflight not reached", got.err)
			case <-f.ctx.Done():
				t.Fatal("Group page preflight timed out")
			}
			switch mode {
			case "Group insert":
				createDirectoryInventoryGroup(t, f, ordinary, "GroupPageConcurrentInserted", "")
			case "overflow User insert":
				createDirectoryObservedUser(t, f, "GroupPageConcurrentUser")
			case "expiry":
				select {
				case <-time.After(time.Until(observed.admission.connection.AuthorityValidUntil) + 10*time.Millisecond):
				case <-f.ctx.Done():
					t.Fatal("expiry fixture timed out")
				}
			default:
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET enabled=false,version=version+1 WHERE tenant_id='tenant-a'`); err != nil {
					t.Fatal(err)
				}
			}
			unblock()
			select {
			case got := <-results:
				if got.err == nil || !reflect.DeepEqual(got.page, DirectoryGroupInventoryPage{}) {
					t.Fatal("changed source disclosed Group page or successor", got.err)
				}
			case <-f.ctx.Done():
				t.Fatal("Group page reader did not finish")
			}
		})
	}
}
