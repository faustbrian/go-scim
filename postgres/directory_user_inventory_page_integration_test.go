//go:build integration

package scimpostgres

import (
	"context"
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

func TestDirectoryUserInventoryPageTraversesOriginalEpochAcrossOwnerRestart(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	active, activeResponse := createDirectoryObservedUser(t, f, "PageActive")
	inactive, inactiveResponse := createDirectoryObservedUser(t, f, "PageInactive")
	deleted, deletedResponse := createDirectoryObservedUser(t, f, "PageDeleted")
	unknownID := createNativeNamed(t, f, "PageUnproven", "Activity omitted")
	inactiveResponse, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: inactive.ResourceID, IfMatch: inactiveResponse.ETag,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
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
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id=$2 WHERE resource_id=$1`, active.ResourceID, local); err != nil {
		t.Fatal("retain exact imported local link", err)
	}
	active.UserID = local
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	want := []DirectoryUserInventoryEntry{
		expectedDirectoryInventoryEntry(t, f, active, DirectoryMembershipUserActive, activeResponse.ETag),
		expectedDirectoryInventoryEntry(t, f, inactive, DirectoryMembershipUserInactive, inactiveResponse.ETag),
		expectedDirectoryInventoryEntry(t, f, deleted, DirectoryMembershipUserDeleted, ""),
	}
	want[2].Revision = scim.Version(`"` + string(want[2].CommandID) + `"`)
	whole, err := groups.ReadDirectoryUserInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 4, Bytes: f.config.Limits.SnapshotBytes})
	if err != nil || !whole.Complete || len(whole.Users) != 4 {
		t.Fatal("existing full inventory", err)
	}
	for _, entry := range whole.Users {
		if entry.ResourceID == unknownID {
			if entry.State != 0 {
				t.Fatal("omitted activity became a deletion instruction")
			}
			want = append(want, entry)
		}
	}
	slices.SortFunc(want, func(a, b DirectoryUserInventoryEntry) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	before := directoryGroupInventoryState(t, f)
	budget := scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget)
	if err != nil || first.Complete || !reflect.DeepEqual(first.Users, want[:2]) || first.Next == (DirectoryUserInventoryPageCursor{}) {
		t.Fatal("first bounded page", err)
	}
	native, err := NewService(f.pool, f.config, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewGroupsService(native, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := restarted.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, budget)
	if err != nil || second.Complete || !reflect.DeepEqual(second.Users, want[2:]) || second.Epoch != first.Epoch || second.Next.admission != first.Next.admission {
		t.Fatal("reconstructed owner changed order, epoch or original authority", err)
	}
	last, err := restarted.ContinueDirectoryUserInventoryPage(f.ctx, second.Next, budget)
	if err != nil || !last.Complete || len(last.Users) != 0 || last.Next != (DirectoryUserInventoryPageCursor{}) || last.Epoch != first.Epoch {
		t.Fatal("full-capacity final page did not terminate with a bounded empty read", err)
	}
	if replay, err := restarted.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, budget); err != nil || !reflect.DeepEqual(replay, second) {
		t.Fatal("original cursor changed exact read replay", err)
	}
	if old, err := groups.ReadDirectoryUserInventory(f.ctx, observed, budget); err != nil || old.Complete || old.Users != nil {
		t.Fatal("page selector changed complete-or-over-budget semantics", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("page traversal changed source, grants, identities, audit or receipts")
	}
}

func TestDirectoryUserInventoryPageEmptyAndUninstalled(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: 1}
	if page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget); err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
		t.Fatal("uninstalled optional source epoch disclosed a page", err)
	}
	installDirectorySourceEpoch(t, f)
	page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget)
	if err != nil || !page.Complete || len(page.Users) != 0 || page.Next != (DirectoryUserInventoryPageCursor{}) || page.Epoch.Scope != f.config.Scope || page.Epoch.Revision != 1 {
		t.Fatal("admitted empty epoch did not finish with no successor", err)
	}
}

func TestDirectoryUserInventoryPageByteBudgetAndMalformedRowsExposeNoPrefix(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	installDirectorySourceEpoch(t, f)
	for _, name := range []string{"PageByteOne", "PageByteTwo", "PageByteThree"} {
		createDirectoryObservedUser(t, f, name)
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	var bytes int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sum(octet_length(resource))::integer FROM
 (SELECT resource FROM scim.users ORDER BY resource_id LIMIT 2) selected`).Scan(&bytes); err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 2, Bytes: bytes - 1}
	if page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget); err != nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
		t.Fatal("byte overflow disclosed a prefix or successor", err)
	}
	budget.Bytes = bytes
	page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget)
	if err != nil || len(page.Users) != 2 || page.Complete {
		t.Fatal("exact byte-cap page", err)
	}
	if next, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, page.Next, scim.SnapshotBudget{Resources: 2, Bytes: 1}); err != nil || !reflect.DeepEqual(next, DirectoryUserInventoryPage{}) {
		t.Fatal("later byte overflow disclosed a prefix or replacement successor", err)
	}
	for _, invalid := range []scim.SnapshotBudget{{}, {Resources: 1}, {Bytes: 1}, {Resources: f.config.Limits.SnapshotResources + 1, Bytes: 1}, {Resources: 1, Bytes: f.config.Limits.SnapshotBytes + 1}} {
		if got, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, invalid); err == nil || !reflect.DeepEqual(got, DirectoryUserInventoryPage{}) {
			t.Fatal("invalid page budget disclosed a result", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET resource=convert_to('{}','UTF8') WHERE resource_id=(SELECT max(resource_id) FROM scim.users)`); err != nil {
		t.Fatal(err)
	}
	if got, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, scim.SnapshotBudget{Resources: 3, Bytes: f.config.Limits.SnapshotBytes}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventoryPage{}) {
		t.Fatal("malformed later resource disclosed a valid prefix", err)
	}
}

func TestDirectoryUserInventoryPageRejectsChangedSourceEpochAndScope(t *testing.T) {
	for _, mode := range []string{"returned User changed", "Group changed", "connection withdrawn", "foreign connection", "expired original"} {
		t.Run(mode, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			for _, name := range []string{"PageFenceOne", "PageFenceTwo"} {
				createDirectoryObservedUser(t, f, name)
			}
			observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			first, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget)
			if err != nil || len(first.Users) != 1 {
				t.Fatal("first page", err)
			}
			selected := groups
			switch mode {
			case "returned User changed":
				entry := first.Users[0]
				if _, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: entry.ResourceID, IfMatch: entry.Revision, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)}); err != nil {
					t.Fatal(err)
				}
			case "Group changed":
				createDirectoryInventoryGroup(t, f, groups, "PageSharedEpochGroup", "")
			case "connection withdrawn":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id=$1`, f.config.Scope.ConnectionID); err != nil {
					t.Fatal(err)
				}
			case "foreign connection":
				config := f.config
				config.Scope.ConnectionID = "page-foreign"
				native, err := NewService(f.pool, config, f.keys)
				if err != nil {
					t.Fatal(err)
				}
				selected, err = NewGroupsService(native, 0)
				if err != nil {
					t.Fatal(err)
				}
			case "expired original":
				first.Next.admission.ValidUntil = time.Now().Add(-time.Second)
			}
			if page, err := selected.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, budget); err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
				t.Fatal("changed or foreign source disclosed a page or successor", err)
			}
		})
	}
}

func TestDirectoryUserInventoryPageRejectsMixedBulkEpochChange(t *testing.T) {
	f, _ := bulkChildExecutionFixture(t)
	installDirectorySourceEpoch(t, f)
	createDirectoryObservedUser(t, f, "PageBeforeBulkOne")
	createDirectoryObservedUser(t, f, "PageBeforeBulkTwo")
	groups, err := NewGroupsService(f.service, scim.DefaultGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
	first, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget)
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
	if page, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, budget); err != nil || len(page.Users) != 1 {
		t.Fatal("no-effect Bulk admission changed inventory epoch", err)
	}
	if _, err := bulk.ExecuteChild(f.ctx, request, 1); err != nil {
		t.Fatal(err)
	}
	if page, err := groups.ContinueDirectoryUserInventoryPage(f.ctx, first.Next, budget); err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryPage{}) {
		t.Fatal("committed Bulk User allowed stale source page", err)
	}
}

func TestDirectoryUserInventoryPageFinalRecheckRejectsConcurrentChanges(t *testing.T) {
	for _, mode := range []string{"source insert", "authority withdrawal", "overflow authority withdrawal", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			f, _ := nativeGroupsFixture(t)
			installDirectorySourceEpoch(t, f)
			createDirectoryObservedUser(t, f, "PageConcurrentOriginal")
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
					t.Error("page pool cleanup", err)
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
			if mode == "overflow authority withdrawal" {
				budget.Bytes = 1
			}
			type outcome struct {
				page DirectoryUserInventoryPage
				err  error
			}
			results := make(chan outcome, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				page, err := groups.ReadDirectoryUserInventoryPage(f.ctx, observed, budget)
				results <- outcome{page, err}
			}()
			defer func() {
				unblock()
				select {
				case <-finished:
				case <-f.ctx.Done():
					t.Error("page reader did not terminate")
				}
			}()
			select {
			case <-barrier.entered:
			case got := <-results:
				t.Fatal("page preflight was not reached", got.err)
			case <-f.ctx.Done():
				t.Fatal("page preflight timed out")
			}
			switch mode {
			case "source insert":
				createDirectoryObservedUser(t, f, "PageConcurrentInserted")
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
				if got.err == nil || !reflect.DeepEqual(got.page, DirectoryUserInventoryPage{}) {
					t.Fatal("changed original source disclosed a page or successor", got.err)
				}
			case <-f.ctx.Done():
				t.Fatal("page reader did not finish")
			}
		})
	}
}
