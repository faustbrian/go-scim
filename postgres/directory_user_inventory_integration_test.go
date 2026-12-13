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

func directoryInventoryState(t *testing.T, f *nativeFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'resources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY connection_id,resource_id) FROM scim.users s),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id) FROM organization.memberships m),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY organization_id) FROM organization.organizations o),
 'commands',(SELECT count(*) FROM identity.commands),
 'audits',(SELECT count(*) FROM audit.records),
 'events',(SELECT count(*) FROM public.outbox_messages))::text`).Scan(&state); err != nil {
		t.Fatal("observe protected native state", err)
	}
	return state
}

func expectedDirectoryInventoryEntry(t *testing.T, f *nativeFixture, target DirectoryUserTarget, state DirectoryUserMembershipState, revision scim.Version) DirectoryUserInventoryEntry {
	t.Helper()
	entry := DirectoryUserInventoryEntry{ResourceID: target.ResourceID, UserID: target.UserID, State: state, Revision: revision}
	var command string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT generation,command_id FROM scim.users
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, append(scopeArgs(f.config.Scope), target.ResourceID)...).Scan(&entry.Generation, &command); err != nil {
		t.Fatal("observe actual retained resource generation and command", err)
	}
	parsed, err := identity.ParseCommandID(command)
	if err != nil {
		t.Fatal(err)
	}
	entry.CommandID = parsed
	return entry
}

func TestReadDirectoryUserInventoryDiscoversExactStatesWithoutMutation(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	active, activeResponse := createDirectoryObservedUser(t, f, "InventoryActive")
	inactive, inactiveResponse := createDirectoryObservedUser(t, f, "InventoryInactive")
	deleted, deletedResponse := createDirectoryObservedUser(t, f, "InventoryDeleted")
	omittedID := createNativeNamed(t, f, "InventoryUnproven", "Activity omitted")
	omitted := DirectoryUserTarget{ResourceID: omittedID, UserID: identity.UserID(omittedID)}
	inactiveResponse, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: inactive.ResourceID, IfMatch: inactiveResponse.ETag,
		ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)})
	if err != nil {
		t.Fatal("set genuine inactive User", err)
	}
	if _, err := f.service.Execute(f.ctx, scim.Request{Operation: scim.UserDelete, Credential: f.bearer, ResourceID: deleted.ResourceID, IfMatch: deletedResponse.ETag}); err != nil {
		t.Fatal("retain genuine deleted User", err)
	}
	const local = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(f.config.Scope.TenantID), local); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET user_id=$2 WHERE resource_id=$1`, active.ResourceID, local); err != nil {
		t.Fatal("retain distinct imported local identity", err)
	}
	active.UserID = local
	otherConfig := f.config
	otherConfig.Scope.ConnectionID = "inventory-other"
	other, err := NewService(f.pool, otherConfig, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal(err)
	}
	otherResponse, err := other.Execute(f.ctx, scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"OtherConnectionInventory","active":true}`)})
	if err != nil {
		t.Fatal("create genuine independent connection User", err)
	}
	otherID := parseNativeUser(t, otherResponse).ID
	want := []DirectoryUserInventoryEntry{
		expectedDirectoryInventoryEntry(t, f, active, DirectoryMembershipUserActive, activeResponse.ETag),
		expectedDirectoryInventoryEntry(t, f, inactive, DirectoryMembershipUserInactive, inactiveResponse.ETag),
		expectedDirectoryInventoryEntry(t, f, deleted, DirectoryMembershipUserDeleted, ""),
		expectedDirectoryInventoryEntry(t, f, omitted, 0, ""),
	}
	for i := range want {
		if want[i].State == DirectoryMembershipUserDeleted {
			want[i].Revision = scim.Version(`"` + string(want[i].CommandID) + `"`)
		}
	}
	slices.SortFunc(want, func(a, b DirectoryUserInventoryEntry) int {
		return strings.Compare(a.ResourceID, b.ResourceID)
	})
	var bytes int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT sum(octet_length(resource))::bigint FROM scim.users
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
	before := directoryInventoryState(t, f)
	got, err := groups.ReadDirectoryUserInventory(f.ctx, observed, scim.SnapshotBudget{Resources: len(want), Bytes: bytes})
	if err != nil || !got.Complete || !reflect.DeepEqual(got.Users, want) {
		t.Fatal("complete exact-cap inventory lost native/local IDs, explicit state or revisions", got, err)
	}
	for _, entry := range got.Users {
		if entry.ResourceID == otherID {
			t.Fatal("inventory crossed its configured connection")
		}
	}
	for _, budget := range []scim.SnapshotBudget{{Resources: len(want) - 1, Bytes: bytes}, {Resources: len(want), Bytes: bytes - 1}} {
		got, err := groups.ReadDirectoryUserInventory(f.ctx, observed, budget)
		if err != nil || got.Complete || got.Users != nil {
			t.Fatal("over-budget inventory disclosed a prefix", got, err)
		}
	}
	if again, err := observed.Bindings(); err != nil || again != bindings {
		t.Fatal("inventory renewed or changed original source evidence", err)
	}
	if directoryInventoryState(t, f) != before {
		t.Fatal("inventory changed projections, generations, identities, permissions, commands, audit or events")
	}
}

func TestReadDirectoryUserInventoryEmptyAndInvalidBudgets(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := groups.ReadDirectoryUserInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err != nil || !got.Complete || len(got.Users) != 0 {
		t.Fatal("admitted empty connection was not a complete empty inventory", got, err)
	}
	for _, budget := range []scim.SnapshotBudget{{}, {Resources: 1}, {Bytes: 1}, {Resources: f.config.Limits.SnapshotResources + 1, Bytes: 1}, {Resources: 1, Bytes: f.config.Limits.SnapshotBytes + 1}} {
		if got, err := groups.ReadDirectoryUserInventory(f.ctx, observed, budget); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
			t.Fatal("invalid inventory budget disclosed a result", got, err)
		}
	}
}

func TestReadDirectoryUserInventoryRejectsChangedSourceEvenOverBudget(t *testing.T) {
	for _, test := range []struct{ name, change string }{
		{"revoked connection", `UPDATE scim.connections SET state='revoked',version=version+1 WHERE connection_id='connection-a'`},
		{"changed configuration", `UPDATE scim.connections SET configuration_digest=decode(repeat('00',32),'hex') WHERE connection_id='connection-a'`},
		{"withdrawn directory authority", `UPDATE identity.tenant_authorities SET enabled=false,version=version+1 WHERE tenant_id='tenant-a'`},
		{"withdrawn organization authority", `UPDATE organization.organizations SET state='archived',version=version+1 WHERE tenant_id='tenant-a' AND organization_id='organization-a'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, groups := nativeGroupsFixture(t)
			createDirectoryObservedUser(t, f, "InventoryOverBudgetOne")
			createDirectoryObservedUser(t, f, "InventoryOverBudgetTwo")
			observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, test.change); err != nil {
				t.Fatal(err)
			}
			if got, err := groups.ReadDirectoryUserInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 1, Bytes: 1}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
				t.Fatal("stale source disclosed an inventory or its budget result", got, err)
			}
		})
	}
}

func TestReadDirectoryUserInventoryRejectsMalformedStorageWithoutPrefix(t *testing.T) {
	f, groups := nativeGroupsFixture(t)
	first, _ := createDirectoryObservedUser(t, f, "InventoryValidPrefix")
	second, _ := createDirectoryObservedUser(t, f, "InventoryBrokenLast")
	last := max(first.ResourceID, second.ResourceID)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET resource=convert_to('{}','UTF8') WHERE resource_id=$1`, last); err != nil {
		t.Fatal(err)
	}
	observed, err := groups.ObserveDirectorySource(f.ctx, f.config.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := groups.ReadDirectoryUserInventory(f.ctx, observed, scim.SnapshotBudget{Resources: 2, Bytes: f.config.Limits.SnapshotBytes}); err == nil || !reflect.DeepEqual(got, DirectoryUserInventory{}) {
		t.Fatal("malformed later resource disclosed a usable inventory prefix", got, err)
	}
}

func TestReadDirectoryUserInventoryKeepsSnapshotAndRechecksConcurrentWithdrawal(t *testing.T) {
	for _, mode := range []string{"concurrent User insert", "concurrent withdrawal", "over-budget concurrent withdrawal", "expiry after preflight"} {
		t.Run(mode, func(t *testing.T) {
			f, _ := nativeGroupsFixture(t)
			target, response := createDirectoryObservedUser(t, f, "InventorySnapshotOriginal")
			want := expectedDirectoryInventoryEntry(t, f, target, DirectoryMembershipUserActive, response.ETag)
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
					t.Error("inventory observation pool cleanup", err)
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
				result DirectoryUserInventory
				err    error
			}
			results := make(chan outcome, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				result, err := groups.ReadDirectoryUserInventory(f.ctx, observed, budget)
				results <- outcome{result, err}
			}()
			defer func() {
				unblock()
				select {
				case <-finished:
				case <-f.ctx.Done():
					t.Error("inventory read goroutine did not terminate")
				}
			}()
			select {
			case <-barrier.entered:
			case got := <-results:
				t.Fatal("actual inventory preflight was not observed", got.err)
			case <-f.ctx.Done():
				t.Fatal("inventory preflight did not arrive")
			}
			switch mode {
			case "concurrent User insert":
				createDirectoryObservedUser(t, f, "InventorySnapshotLater")
			case "expiry after preflight":
				select {
				case <-time.After(time.Until(observed.admission.connection.AuthorityValidUntil) + 10*time.Millisecond):
				case <-f.ctx.Done():
					t.Fatal("fixture expired before original source")
				}
			default:
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET enabled=false,version=version+1 WHERE tenant_id='tenant-a'`); err != nil {
					t.Fatal("withdraw original authority after its source snapshot", err)
				}
			}
			unblock()
			var got outcome
			select {
			case got = <-results:
			case <-f.ctx.Done():
				t.Fatal("inventory read did not complete")
			}
			if mode == "concurrent User insert" {
				if got.err != nil || !got.result.Complete || !reflect.DeepEqual(got.result.Users, []DirectoryUserInventoryEntry{want}) {
					t.Fatal("inventory mixed a later commit into its original admission count or resources", got.result, got.err)
				}
			} else if got.err == nil || !reflect.DeepEqual(got.result, DirectoryUserInventory{}) {
				t.Fatal("withdrawn or expired source disclosed a stale inventory or budget result", got.result, got.err)
			}
		})
	}
}
