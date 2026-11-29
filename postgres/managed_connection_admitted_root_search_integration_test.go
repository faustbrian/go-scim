//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5"
)

// Observe the real mixed read without retaining SQL arguments or bearer material.
type managedRootSearchTrace struct {
	allowed, precededGate atomic.Bool
	users, groups, begins atomic.Int64
}

func (r *managedRootSearchTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	users := strings.Contains(data.SQL, "scim.users")
	groups := strings.Contains(data.SQL, "scim.groups")
	begin := strings.HasPrefix(strings.ToLower(data.SQL), "begin")
	if users {
		r.users.Add(1)
	}
	if groups {
		r.groups.Add(1)
	}
	if begin {
		r.begins.Add(1)
	}
	if (users || groups || begin) && !r.allowed.Load() {
		r.precededGate.Store(true)
	}
	return ctx
}

func (*managedRootSearchTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (r *managedRootSearchTrace) reset() {
	r.allowed.Store(false)
	r.precededGate.Store(false)
	r.users.Store(0)
	r.groups.Store(0)
	r.begins.Store(0)
}

func TestManagedConnectionAdmittedRootSearchUsesBothPoliciesAndOneScopedSnapshot(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-root-search-provider", "managed-root-search-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed root Search bearer", err)
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-root-search-sibling-provider", "managed-root-search-sibling"))
	if err != nil || sibling.Bearer.Token() == "" {
		t.Fatal("issue independent managed root Search bearer", err)
	}
	createUser := func(bearer authentication.BearerCredential, name string) scim.Response {
		t.Helper()
		out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + strings.ReplaceAll(name, " ", "-") + `","displayName":"` + name + `","externalId":"not-projected"}`)})
		if err != nil || out.Status != 201 {
			t.Fatal("seed actual scoped native User", err)
		}
		return out
	}
	createGroup := func(bearer authentication.BearerCredential, name, key string) scim.Response {
		t.Helper()
		_, out := managedGroupReplaceSeed(t, f, service, bearer, key, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"`+name+`","externalId":"not-projected"}`)
		return out
	}
	createUser(connection.Bearer, "Selected Alpha")
	selectedUser := createUser(connection.Bearer, "Selected Charlie")
	selectedGroup := createGroup(connection.Bearer, "Selected Bravo", "root-search-bravo")
	createGroup(connection.Bearer, "Selected Delta", "root-search-delta")
	createGroup(connection.Bearer, "Other", "root-search-excluded")
	createUser(sibling.Bearer, "Selected Beta")
	createGroup(sibling.Bearer, "Selected Before", "root-search-foreign")

	trace := new(managedRootSearchTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv("SCIM_POSTGRES_TEST_DSN"), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
		c.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal("fixture-owned mixed Search observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("mixed Search observation pool cleanup", err)
		}
	})
	configuration, writes := service.config, service.writer().config
	underlying := writes.Provisioning.Authorization
	seen := make(map[authorization.ResourceType]int)
	var deniedType authorization.ResourceType
	expectedScope := scim.Scope{TenantID: f.tenant, OrganizationID: f.organization, ProviderID: string(connection.Connection.Scope().ProviderID), ConnectionID: string(connection.Connection.Scope().ProviderConnectionID)}
	writes.Provisioning.Authorization = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		kind := decision.Request.Resource.Type
		if kind == "identity.scim.user" || kind == "identity.scim.group" {
			i, err := currentInvocation(ctx)
			if err != nil || i.connection.Scope != expectedScope || decision.Request.Action != authorization.Action(scim.Search) || decision.Request.Resource.ID != "" || decision.Request.Tenant != authorization.TenantID(f.tenant) || decision.Request.Subject.Kind != authorization.SubjectServiceAccount || decision.Request.Subject.ID != authorization.SubjectID(f.config.ActorID) {
				t.Error("mixed Search policy lost exact root action, target, service principal or managed scope")
				return authorization.Decision{}, authorization.ErrDecisionUnavailable
			}
			seen[kind]++
			if deniedType == kind {
				return authorization.Decision{Outcome: authorization.Deny, Revision: decision.PolicyRevision}, nil
			}
		}
		return underlying.Decide(ctx, decision)
	})
	configuration.Writes = &writes
	observed, err := NewManagedConnectionService(pool, configuration)
	if err != nil {
		t.Fatal("compose observed native mixed Search", err)
	}
	request := scim.Request{Operation: scim.Search, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName sw \"Selected\"","sortBy":"displayName","startIndex":2,"count":2,"attributes":["displayName","meta.resourceType"]}`)}
	before := managedGroupCreateState(t, f)
	assertUnchanged := func(t *testing.T) {
		t.Helper()
		if managedGroupCreateState(t, f) != before {
			t.Fatal("root Search changed resources, commands, request mappings, audit or outbox")
		}
	}
	reset := func() {
		trace.reset()
		clear(seen)
	}
	assertGate := func(t *testing.T, ctx context.Context, client scim.ProtocolClient) {
		t.Helper()
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || !bounded || !deadline.After(time.Now()) || time.Until(deadline) > f.config.MaximumDuration || client.ID != f.config.ActorID || client.TenantID != f.tenant || seen["identity.scim.user"] != 1 || seen["identity.scim.group"] != 1 || trace.users.Load() != 0 || trace.groups.Load() != 0 || trace.begins.Load() != 0 {
			t.Fatal("root Search admission lost both native policies, original deadline or before-snapshot fence")
		}
	}

	t.Run("invalid authority or request never charges or reads resources", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			change  func(*scim.Request)
			tenant  identity.TenantID
			maximum int
			nilGate bool
			status  int
		}{
			{name: "unissued bearer", change: func(r *scim.Request) {
				r.Credential = authentication.NewBearerCredential("not-an-issued-managed-bearer")
			}, status: 401},
			{name: "foreign tenant", tenant: "AAAAAAAAAAAAAAAAAAAAAQ", status: 401},
			{name: "missing gate", nilGate: true, status: 503},
			{name: "negative member ceiling", maximum: -1, status: 503},
			{name: "oversized member ceiling", maximum: scim.DefaultGroupMembers + 1, status: 503},
			{name: "invalid envelope", change: func(r *scim.Request) { r.Body = []byte(`{"schemas":[]}`) }, status: 400},
			{name: "invalid filter", change: func(r *scim.Request) {
				r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName eq"}`)
			}, status: 400},
			{name: "invalid projection", change: func(r *scim.Request) {
				r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["notDeclared"]}`)
			}, status: 400},
			{name: "User search", change: func(r *scim.Request) { r.Operation = scim.UserSearch }, status: 501},
			{name: "Group search", change: func(r *scim.Request) { r.Operation = scim.GroupSearch }, status: 501},
			{name: "User list", change: func(r *scim.Request) { r.Operation = scim.UserList }, status: 501},
			{name: "Group list", change: func(r *scim.Request) { r.Operation = scim.GroupList }, status: 501},
			{name: "write", change: func(r *scim.Request) { r.Operation = scim.GroupCreate }, status: 501},
			{name: "discovery", change: func(r *scim.Request) { r.Operation = scim.ServiceProviderConfig }, status: 501},
		} {
			t.Run(tc.name, func(t *testing.T) {
				reset()
				candidate := request
				if tc.change != nil {
					tc.change(&candidate)
				}
				tenant, maximum := f.tenant, scim.DefaultGroupMembers
				if tc.tenant != "" {
					tenant = tc.tenant
				}
				if tc.maximum != 0 {
					maximum = tc.maximum
				}
				calls := 0
				var gate scim.ProtocolAdmission
				if !tc.nilGate {
					gate = func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil }
				}
				out, err := observed.ExecuteManagedAdmittedRootSearch(f.ctx, tenant, candidate, maximum, gate)
				assertManagedReadDenial(t, out, err, tc.status)
				if calls != 0 || trace.users.Load() != 0 || trace.groups.Load() != 0 || trace.begins.Load() != 0 {
					t.Fatal("unadmitted root Search charged or read resource partitions")
				}
				assertUnchanged(t)
			})
		}
	})
	t.Run("either native resource policy refusal precedes admission", func(t *testing.T) {
		for _, kind := range []authorization.ResourceType{"identity.scim.user", "identity.scim.group"} {
			t.Run(string(kind), func(t *testing.T) {
				reset()
				deniedType = kind
				defer func() { deniedType = "" }()
				calls := 0
				out, err := observed.ExecuteManagedAdmittedRootSearch(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
				assertManagedReadDenial(t, out, err, 403)
				if seen[kind] != 1 || calls != 0 || trace.users.Load() != 0 || trace.groups.Load() != 0 || trace.begins.Load() != 0 {
					t.Fatal("refused root resource policy reached quota or resource SQL")
				}
				assertUnchanged(t)
			})
		}
	})
	t.Run("quota denial follows both policies but precedes mixed snapshot", func(t *testing.T) {
		reset()
		calls := 0
		out, err := observed.ExecuteManagedAdmittedRootSearch(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			return scim.NewRateLimitedError(1250 * time.Millisecond)
		})
		assertManagedReadDenial(t, out, err, 429)
		var denied *scim.Error
		if !errors.As(err, &denied) || denied.RetryAfterSeconds() != 2 || denied.SCIMType() != "" || calls != 1 || trace.users.Load() != 0 || trace.groups.Load() != 0 || trace.begins.Load() != 0 {
			t.Fatal("root quota denial lost retry metadata or queried resources")
		}
		assertUnchanged(t)
	})
	t.Run("one gate yields globally filtered sorted typed page", func(t *testing.T) {
		reset()
		calls := 0
		candidate := request
		candidate.Query = scim.Query{Filter: `notDeclared pr`, Attributes: "notDeclared"}
		out, err := observed.ExecuteManagedAdmittedRootSearch(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			trace.allowed.Store(true)
			return nil
		})
		var page struct {
			TotalResults, StartIndex, ItemsPerPage int
			Resources                              []struct {
				ID, DisplayName, UserName, ExternalID string
				Schemas                               []string
				Meta                                  struct{ ResourceType, Version string }
			}
		}
		if err != nil || out.Status != 200 || json.Unmarshal(out.Body, &page) != nil || page.TotalResults != 4 || page.StartIndex != 2 || page.ItemsPerPage != 2 || len(page.Resources) != 2 || calls != 1 || trace.users.Load() == 0 || trace.groups.Load() == 0 || trace.begins.Load() != 1 || trace.precededGate.Load() {
			t.Fatal("root Search lost aggregate page, managed partition or one admitted mixed snapshot", err)
		}
		for i, want := range []struct{ id, name, kind, version string }{
			{groupID(t, selectedGroup), "Selected Bravo", "Group", string(selectedGroup.ETag)},
			{parseNativeUser(t, selectedUser).ID, "Selected Charlie", "User", string(selectedUser.ETag)},
		} {
			got := page.Resources[i]
			if got.ID != want.id || got.DisplayName != want.name || got.Meta.ResourceType != want.kind || got.Meta.Version != want.version || len(got.Schemas) != 1 || got.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:"+want.kind || got.UserName != "" || got.ExternalID != "" {
				t.Fatal("root Search lost canonical User/Group class, order, version or projection")
			}
		}
		assertUnchanged(t)
	})
	t.Run("issued sibling bearer cannot disclose the selected connection", func(t *testing.T) {
		reset()
		scope := sibling.Connection.Scope()
		expectedScope = scim.Scope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID)}
		candidate := request
		candidate.Credential = sibling.Bearer
		candidate.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"id eq \"` + parseNativeUser(t, selectedUser).ID + `\" or id eq \"` + groupID(t, selectedGroup) + `\""}`)
		calls := 0
		out, err := observed.ExecuteManagedAdmittedRootSearch(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			trace.allowed.Store(true)
			return nil
		})
		var page struct {
			TotalResults, ItemsPerPage int
			Resources                  []json.RawMessage
		}
		if err != nil || out.Status != 200 || json.Unmarshal(out.Body, &page) != nil || page.TotalResults != 0 || page.ItemsPerPage != 0 || len(page.Resources) != 0 || calls != 1 || trace.users.Load() == 0 || trace.groups.Load() == 0 || trace.begins.Load() != 1 || trace.precededGate.Load() {
			t.Fatal("root Search disclosed another managed partition", err)
		}
		assertUnchanged(t)
	})
}

func TestManagedConnectionAdmittedRootSearchAggregateBudgetDeniesCountZero(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	f.config.Limits.SnapshotResources = 1
	service, _ := newManagedConnectionWriteFixture(t, f)
	history, err := (GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 43}).Load(f.ctx)
	if err != nil {
		t.Fatal("load existing native Groups migration", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("apply existing native Groups migration", err)
	}
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "root-search-budget-provider", "root-search-budget-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue bounded mixed Search bearer", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"root-budget-user"}`)}); err != nil || out.Status != 201 {
		t.Fatal("seed one User within its individual partition budget", err)
	}
	managedGroupReplaceSeed(t, f, service, connection.Bearer, "root-budget-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Root budget Group"}`)
	before := managedGroupCreateState(t, f)
	for _, count := range []string{"0", "1"} {
		calls := 0
		request := scim.Request{Operation: scim.Search, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":` + count + `}`)}
		out, err := service.ExecuteManagedAdmittedRootSearch(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
		assertManagedReadDenial(t, out, err, 400)
		var denied *scim.Error
		if !errors.As(err, &denied) || denied.SCIMType() != "tooMany" || calls != 1 || managedGroupCreateState(t, f) != before {
			t.Fatal("combined resource budget exposed partial values, guessed count or protected effects", count)
		}
	}
}
