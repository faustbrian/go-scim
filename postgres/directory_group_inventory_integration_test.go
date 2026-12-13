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

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

func createDirectoryInventoryGroup(t *testing.T, f *nativeFixture, groups *GroupsService, name, members string) scim.Response {
	t.Helper()
	response, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupCreate, "", "", name, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"`+name+`"`+members+`}`))
	if err != nil {
		t.Fatal("create genuine source Group", err)
	}
	return response
}

func expectedDirectoryGroupInventoryEntry(t *testing.T, f *nativeFixture, response scim.Response, deleted bool, members []DirectoryGroupMemberReference) DirectoryGroupInventoryEntry {
	t.Helper()
	entry := DirectoryGroupInventoryEntry{ResourceID: groupID(t, response), Deleted: deleted, Revision: response.ETag, Members: members}
	var command string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT generation,command_id FROM scim.groups
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(f.config.Scope), entry.ResourceID)...).Scan(&entry.Generation, &command); err != nil {
		t.Fatal("observe retained Group generation and command", err)
	}
	parsed, err := identity.ParseCommandID(command)
	if err != nil {
		t.Fatal(err)
	}
	entry.CommandID = parsed
	if deleted {
		entry.Revision = scim.Version(`"` + command + `"`)
	}
	return entry
}

func directoryGroupInventoryState(t *testing.T, f *nativeFixture) string {
	t.Helper()
	var groups string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(g) ORDER BY connection_id,resource_id)::text,'[]') FROM scim.groups g`).Scan(&groups); err != nil {
		t.Fatal("observe native Group state", err)
	}
	return groups + directoryInventoryState(t, f)
}

func TestReadDirectoryGroupInventoryDiscoversDirectReferencesAndTombstonesWithoutMutation(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	user, _ := createDirectoryObservedUser(t, f, "GroupInventoryDirect")
	nestedUser, _ := createDirectoryObservedUser(t, f, "GroupInventoryNested")
	const local = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.config.Scope.TenantID), local); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id=$6 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(f.config.Scope), user.ResourceID, local)...); err != nil {
		t.Fatal("retain a local identity distinct from the direct source reference", err)
	}
	user.UserID = local
	child := createDirectoryInventoryGroup(t, f, groups, "InventoryChild", `,"members":[{"value":"`+nestedUser.ResourceID+`","type":"User"}]`)
	childID := groupID(t, child)
	parent := createDirectoryInventoryGroup(t, f, groups, "InventoryParent", `,"members":[{"value":"`+user.ResourceID+`","type":"User"},{"value":"`+childID+`","type":"Group"}]`)
	empty := createDirectoryInventoryGroup(t, f, groups, "InventoryEmpty", "")
	deleted := createDirectoryInventoryGroup(t, f, groups, "InventoryDeleted", "")
	if _, err := groups.Execute(f.ctx, groupRequest(f, scim.GroupDelete, groupID(t, deleted), deleted.ETag, "", "")); err != nil {
		t.Fatal("retain genuine Group deletion", err)
	}
	otherConfig := f.config
	otherConfig.Scope.ConnectionID = "group-inventory-other"
	otherNative, err := NewService(f.pool, otherConfig, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherNative.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal(err)
	}
	otherGroups, err := NewGroupsService(otherNative, 0)
	if err != nil {
		t.Fatal(err)
	}
	other := createDirectoryInventoryGroup(t, f, otherGroups, "InventoryOtherConnection", "")
	want := []DirectoryGroupInventoryEntry{
		expectedDirectoryGroupInventoryEntry(t, f, parent, false, []DirectoryGroupMemberReference{{ResourceID: user.ResourceID, Type: "User"}, {ResourceID: childID, Type: "Group"}}),
		expectedDirectoryGroupInventoryEntry(t, f, child, false, []DirectoryGroupMemberReference{{ResourceID: nestedUser.ResourceID, Type: "User"}}),
		expectedDirectoryGroupInventoryEntry(t, f, empty, false, nil),
		expectedDirectoryGroupInventoryEntry(t, f, deleted, true, nil),
	}
	slices.SortFunc(want, func(a, b DirectoryGroupInventoryEntry) int { return strings.Compare(a.ResourceID, b.ResourceID) })
	var bytes int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sum(octet_length(resource))::bigint FROM scim.groups
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, scopeArgs(f.config.Scope)...).Scan(&bytes); err != nil {
		t.Fatal(err)
	}
	f.deny.Store(true)
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := observed.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	before := directoryGroupInventoryState(t, f)
	got, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, scim.SnapshotBudget{Resources: len(want), Bytes: bytes})
	if err != nil || !got.Complete || !reflect.DeepEqual(got.Groups, want) {
		t.Fatal("complete Group inventory lost exact metadata, direct member references or retained deletion", got, err)
	}
	for _, group := range got.Groups {
		if group.ResourceID == groupID(t, other) {
			t.Fatal("inventory crossed its configured connection")
		}
	}
	for _, budget := range []scim.SnapshotBudget{{Resources: len(want) - 1, Bytes: bytes}, {Resources: len(want), Bytes: bytes - 1}} {
		got, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, budget)
		if err != nil || got.Complete || got.Groups != nil {
			t.Fatal("over-budget Group inventory disclosed a prefix", got, err)
		}
	}
	edges := []DirectoryGroupRoleEdge{
		{GroupID: groupID(t, parent), MemberResourceID: user.ResourceID, UserID: user.UserID},
		{GroupID: groupID(t, parent), MemberResourceID: user.ResourceID, UserID: identity.UserID(user.ResourceID)},
		{GroupID: groupID(t, parent), MemberResourceID: nestedUser.ResourceID, UserID: nestedUser.UserID},
		{GroupID: childID, MemberResourceID: nestedUser.ResourceID, UserID: nestedUser.UserID},
		{GroupID: groupID(t, parent), MemberResourceID: childID, UserID: user.UserID},
	}
	states, err := groups.ReadDirectoryGroupEdgeStates(f.ctx, observed, edges)
	if err != nil || !reflect.DeepEqual(states, []DirectoryGroupEdgeState{DirectoryGroupEdgePresent, DirectoryGroupEdgeUnproven, DirectoryGroupEdgeAbsent, DirectoryGroupEdgePresent, DirectoryGroupEdgeUnproven}) {
		t.Fatal("exact edge owner changed direct local identity semantics or expanded nested membership", states, err)
	}
	if again, err := observed.Bindings(); err != nil || again != bindings {
		t.Fatal("Group inventory renewed original source authority", err)
	}
	if directoryGroupInventoryState(t, f) != before {
		t.Fatal("Group inventory changed source, identity, organization, permission, command, audit or event state")
	}
}

func TestReadDirectoryGroupInventoryEmptyAndInvalidBudgets(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err != nil || !got.Complete || len(got.Groups) != 0 {
		t.Fatal("admitted empty connection was not a complete empty Group inventory", got, err)
	}
	for _, budget := range []scim.SnapshotBudget{{}, {Resources: 1}, {Bytes: 1}, {Resources: f.config.Limits.SnapshotResources + 1, Bytes: 1}, {Resources: 1, Bytes: f.config.Limits.SnapshotBytes + 1}} {
		if got, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, budget); err == nil || !reflect.DeepEqual(got, DirectoryGroupInventory{}) {
			t.Fatal("invalid Group inventory budget disclosed a result", got, err)
		}
	}
}

func TestReadDirectoryGroupInventoryRejectsChangedSourceEvenOverBudget(t *testing.T) {
	for _, test := range []struct{ name, change string }{
		{"revoked connection", `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id='connection-a'`},
		{"changed configuration", `UPDATE scim.connections SET configuration_digest=decode(repeat('00',32),'hex') WHERE connection_id='connection-a'`},
		{"withdrawn directory authority", `UPDATE identity.tenant_authorities SET enabled=false,version=version+1 WHERE tenant_id='tenant-a'`},
		{"withdrawn organization authority", `UPDATE organization.organizations SET state='archived',version=version+1 WHERE tenant_id='tenant-a' AND organization_id='organization-a'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			createDirectoryInventoryGroup(t, f, groups, "InventoryOverBudgetOne", "")
			createDirectoryInventoryGroup(t, f, groups, "InventoryOverBudgetTwo", "")
			observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, test.change); err != nil {
				t.Fatal(err)
			}
			if got, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(got, DirectoryGroupInventory{}) {
				t.Fatal("stale source disclosed a Group inventory or budget result", got, err)
			}
		})
	}
}

func TestReadDirectoryGroupInventoryRejectsMalformedStorageWithoutPrefix(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	first := createDirectoryInventoryGroup(t, f, groups, "InventoryValidPrefix", "")
	second := createDirectoryInventoryGroup(t, f, groups, "InventoryBrokenLast", "")
	last := max(groupID(t, first), groupID(t, second))
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.groups SET resource=convert_to('{}','UTF8') WHERE resource_id=$1`, last); err != nil {
		t.Fatal(err)
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes}); err == nil || !reflect.DeepEqual(got, DirectoryGroupInventory{}) {
		t.Fatal("malformed later Group disclosed a usable inventory prefix", got, err)
	}
}

func TestReadDirectoryGroupInventoryKeepsSnapshotAndRechecksConcurrentWithdrawal(t *testing.T) {
	for _, mode := range []string{"concurrent Group insert", "concurrent withdrawal", "over-budget concurrent withdrawal", "expiry after preflight"} {
		t.Run(mode, func(t *testing.T) {
			f, originalGroups := nativeGroupsFixture(t)
			response := createDirectoryInventoryGroup(t, f, originalGroups, "InventorySnapshotOriginal", "")
			want := expectedDirectoryGroupInventoryEntry(t, f, response, false, nil)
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
					t.Error("Group inventory observation pool cleanup", err)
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
			if mode == "expiry after preflight" {
				observed.admission.connection.AuthorityValidUntil = time.Now().Add(500 * time.Millisecond)
			}
			budget := scim.SnapshotBudget{Resources: 1, Bytes: f.config.Limits.SnapshotBytes}
			if mode == "over-budget concurrent withdrawal" {
				budget.Bytes = 1
			}
			type outcome struct {
				result DirectoryGroupInventory
				err    error
			}
			results := make(chan outcome, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				result, err := groups.ReadDirectoryGroupInventory(f.ctx, observed, budget)
				results <- outcome{result, err}
			}()
			defer func() {
				unblock()
				select {
				case <-finished:
				case <-f.ctx.Done():
					t.Error("Group inventory goroutine did not terminate")
				}
			}()
			select {
			case <-barrier.entered:
			case got := <-results:
				t.Fatal("actual Group preflight was not observed", got.err)
			case <-f.ctx.Done():
				t.Fatal("Group preflight did not arrive")
			}
			switch mode {
			case "concurrent Group insert":
				createDirectoryInventoryGroup(t, f, originalGroups, "InventorySnapshotLater", "")
			case "expiry after preflight":
				select {
				case <-time.After(time.Until(observed.admission.connection.AuthorityValidUntil) + 10*time.Millisecond):
				case <-f.ctx.Done():
					t.Fatal("fixture expired before original source")
				}
			default:
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET enabled=false,version=version+1 WHERE tenant_id='tenant-a'`); err != nil {
					t.Fatal("withdraw original authority after source snapshot", err)
				}
			}
			unblock()
			select {
			case got := <-results:
				if mode == "concurrent Group insert" {
					if got.err != nil || !got.result.Complete || !reflect.DeepEqual(got.result.Groups, []DirectoryGroupInventoryEntry{want}) {
						t.Fatal("Group inventory mixed a later commit into its original snapshot", got.result, got.err)
					}
				} else if got.err == nil || !reflect.DeepEqual(got.result, DirectoryGroupInventory{}) {
					t.Fatal("withdrawn or expired source disclosed a stale Group inventory or budget result", got.result, got.err)
				}
			case <-f.ctx.Done():
				t.Fatal("Group inventory did not complete")
			}
		})
	}
}
