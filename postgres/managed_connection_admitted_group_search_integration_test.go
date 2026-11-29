//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionAdmittedGroupSearchUsesCurrentBearerAndScopedSnapshot(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	history, err := (GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 43}).Load(f.ctx)
	if err != nil {
		t.Fatal("load existing native Groups migration", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("apply existing native Groups migration", err)
	}
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-group-search-provider", "managed-group-search-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed Group search bearer", err)
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-group-search-sibling-provider", "managed-group-search-sibling-connection"))
	if err != nil || sibling.Bearer.Token() == "" {
		t.Fatal("issue sibling managed Group search bearer", err)
	}
	loadGroups := func(bearer authentication.BearerCredential) *GroupsService {
		t.Helper()
		source, err := service.loadManagedProvisioning(f.ctx, f.tenant, bearer)
		if err != nil {
			t.Fatal("load actual native provisioning authority", err)
		}
		groups, err := NewGroupsService(source, scim.DefaultGroupMembers)
		if err != nil {
			t.Fatal("compose existing native Groups store", err)
		}
		return groups
	}
	groups, siblingGroups := loadGroups(connection.Bearer), loadGroups(sibling.Bearer)
	create := func(selected *GroupsService, bearer authentication.BearerCredential, name, key, suffix string) scim.Response {
		t.Helper()
		out, err := selected.Execute(f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: bearer, IdempotencyKey: key, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"` + name + `"` + suffix + `}`)})
		if err != nil || out.Status != 201 {
			t.Fatal("seed actual scoped native Group", err)
		}
		return out
	}
	child := create(groups, connection.Bearer, "Other", "search-seed-child", "")
	selected := create(groups, connection.Bearer, "Selected Zulu", "search-seed-zulu", `,"members":[{"value":"`+groupID(t, child)+`","type":"Group"}]`)
	create(groups, connection.Bearer, "Selected Alpha", "search-seed-alpha", "")
	create(siblingGroups, sibling.Bearer, "Selected Foreign", "search-seed-foreign", "")
	request := scim.Request{Operation: scim.GroupSearch, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName sw \"Selected\"","sortBy":"displayName","startIndex":2,"count":1,"attributes":["displayName"]}`)}
	oracle, err := groups.Execute(f.ctx, request)
	if err != nil || oracle.Status != 200 {
		t.Fatal("ordinary native Group search oracle", err)
	}
	trace := new(managedGroupReadTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv("SCIM_POSTGRES_TEST_DSN"), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
		c.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal("fixture-owned native Group search observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("Group search observation pool cleanup", err)
		}
	})
	observed := *service
	observed.pool = pool
	snapshot := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT count(*) FROM identity.users),
 'user_projections',(SELECT count(*) FROM scim.users),
 'groups',(SELECT jsonb_agg(jsonb_build_array(resource_id,generation,encode(resource,'base64')) ORDER BY resource_id) FROM scim.groups),
 'commands',(SELECT count(*) FROM identity.commands),
 'request_mappings',(SELECT count(*) FROM identity.request_key_mappings),
 'audits',(SELECT count(*) FROM audit.records),
 'outbox',(SELECT count(*) FROM public.outbox_messages))::text`).Scan(&state); err != nil {
			t.Fatal("read unchanged protected-effect state", err)
		}
		return state
	}
	before := snapshot()
	assertNoEffects := func() {
		t.Helper()
		if snapshot() != before {
			t.Fatal("Group search changed projections, commands, audit or outbox")
		}
	}
	assertGate := func(ctx context.Context, client scim.ProtocolClient) {
		t.Helper()
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || !bounded || !deadline.After(time.Now()) || time.Until(deadline) > f.config.MaximumDuration || client.ID != f.config.ActorID || client.TenantID != f.tenant || trace.queries.Load() != 0 {
			t.Fatal("Group search gate lost configured client, tenant, original budget or before-read fence")
		}
	}
	t.Run("preflight never charges or reads Groups", func(t *testing.T) {
		for _, tc := range []struct {
			name                      string
			change                    func(*scim.Request)
			tenant                    identity.TenantID
			maximum                   int
			policy, nilGate, canceled bool
			status                    int
		}{
			{name: "unissued bearer", change: func(r *scim.Request) {
				r.Credential = authentication.NewBearerCredential("not-an-issued-managed-bearer")
			}, status: 401},
			{name: "foreign tenant", tenant: "AAAAAAAAAAAAAAAAAAAAAQ", status: 401},
			{name: "native policy", policy: true, status: 403},
			{name: "missing gate", nilGate: true, status: 503},
			{name: "canceled parent", canceled: true, status: 503},
			{name: "negative member ceiling", maximum: -1, status: 503},
			{name: "oversized member ceiling", maximum: scim.DefaultGroupMembers + 1, status: 503},
			{name: "invalid envelope", change: func(r *scim.Request) { r.Body = []byte(`{"schemas":[]}`) }, status: 400},
			{name: "invalid filter", change: func(r *scim.Request) {
				r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName eq"}`)
			}, status: 400},
			{name: "invalid projection", change: func(r *scim.Request) {
				r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["userName"]}`)
			}, status: 400},
			{name: "Group get", change: func(r *scim.Request) { r.Operation = scim.GroupGet }, status: 501},
			{name: "Group list", change: func(r *scim.Request) { r.Operation = scim.GroupList }, status: 501},
			{name: "Group create", change: func(r *scim.Request) { r.Operation = scim.GroupCreate }, status: 501},
			{name: "Group replace", change: func(r *scim.Request) { r.Operation = scim.GroupReplace }, status: 501},
			{name: "Group patch", change: func(r *scim.Request) { r.Operation = scim.GroupPatch }, status: 501},
			{name: "Group delete", change: func(r *scim.Request) { r.Operation = scim.GroupDelete }, status: 501},
			{name: "User search", change: func(r *scim.Request) { r.Operation = scim.UserSearch }, status: 501},
			{name: "mixed search", change: func(r *scim.Request) { r.Operation = scim.Search }, status: 501},
			{name: "discovery", change: func(r *scim.Request) { r.Operation = scim.ServiceProviderConfig }, status: 501},
		} {
			t.Run(tc.name, func(t *testing.T) {
				trace.reset()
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
				f.deny.Store(tc.policy)
				defer f.deny.Store(false)
				ctx, cancel := context.WithCancel(f.ctx)
				defer cancel()
				if tc.canceled {
					cancel()
				}
				calls := 0
				var gate scim.ProtocolAdmission
				if !tc.nilGate {
					gate = func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil }
				}
				out, err := observed.ExecuteManagedAdmittedGroupSearch(ctx, tenant, candidate, maximum, gate)
				assertManagedReadDenial(t, out, err, tc.status)
				if calls != 0 || trace.queries.Load() != 0 {
					t.Fatal("unadmitted Group search charged or queried resources")
				}
				assertNoEffects()
			})
		}
	})
	t.Run("gate denials precede native resource query", func(t *testing.T) {
		for _, denial := range []string{"quota", "policy", "unavailable", "panic", "cancellation", "reentry"} {
			t.Run(denial, func(t *testing.T) {
				trace.reset()
				ctx, cancel := context.WithCancel(f.ctx)
				defer cancel()
				calls, status := 0, 503
				out, err := observed.ExecuteManagedAdmittedGroupSearch(ctx, f.tenant, request, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
					calls++
					assertGate(ctx, client)
					switch denial {
					case "quota":
						status = 429
						return scim.NewRateLimitedError(1250 * time.Millisecond)
					case "policy":
						status = 403
						return scim.NewError(403, "")
					case "panic":
						panic("private Group search diagnostic")
					case "cancellation":
						cancel()
						return scim.NewError(403, "")
					case "reentry":
						child, stop := context.WithCancel(ctx)
						defer stop()
						inner, innerErr := groups.protocol.ExecuteAdmittedSearch(child, request, nil)
						assertManagedReadDenial(t, inner, innerErr, 503)
						return nil
					default:
						return scim.NewError(503, "")
					}
				})
				assertManagedReadDenial(t, out, err, status)
				var protocol *scim.Error
				if !errors.As(err, &protocol) || protocol.SCIMType() != "" || status == 429 && protocol.RetryAfterSeconds() != 2 || calls != 1 || trace.queries.Load() != 0 {
					t.Fatal("Group search denial lost redaction, retry or no-read fence")
				}
				assertNoEffects()
			})
		}
	})
	t.Run("allowed parsed search uses exact scoped primary snapshot", func(t *testing.T) {
		trace.reset()
		calls := 0
		candidate := request
		candidate.Query = scim.Query{Filter: `displayName eq "Other"`, Attributes: "members"}
		out, err := observed.ExecuteManagedAdmittedGroupSearch(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(ctx, client)
			trace.allowed.Store(true)
			return nil
		})
		var page struct {
			TotalResults, StartIndex, ItemsPerPage int
			Resources                              []struct {
				ID, DisplayName string
				Members         []json.RawMessage
				Meta            struct{ Version string }
			}
		}
		if err != nil || out.Status != 200 || !bytes.Equal(out.Body, oracle.Body) || json.Unmarshal(out.Body, &page) != nil || page.TotalResults != 2 || page.StartIndex != 2 || page.ItemsPerPage != 1 || len(page.Resources) != 1 || page.Resources[0].ID != groupID(t, selected) || page.Resources[0].DisplayName != "Selected Zulu" || len(page.Resources[0].Members) != 0 || page.Resources[0].Meta.Version != string(selected.ETag) || calls != 1 || trace.queries.Load() == 0 || trace.precededGate.Load() {
			t.Fatal("Group search lost body filter/sort/page/projection, native scope or once-before-read gate", err)
		}
		assertNoEffects()
	})
	t.Run("explicit zero member ceiling is not defaulted", func(t *testing.T) {
		trace.reset()
		calls := 0
		out, err := observed.ExecuteManagedAdmittedGroupSearch(f.ctx, f.tenant, request, 0, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(ctx, client)
			trace.allowed.Store(true)
			return nil
		})
		assertManagedReadDenial(t, out, err, 503)
		if calls != 1 || trace.queries.Load() == 0 || trace.precededGate.Load() {
			t.Fatal("zero member ceiling bypassed admitted native snapshot")
		}
		assertNoEffects()
	})
	t.Run("another issued bearer searches only its own connection", func(t *testing.T) {
		trace.reset()
		candidate := request
		candidate.Credential = sibling.Bearer
		candidate.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"id eq \"` + groupID(t, selected) + `\""}`)
		calls := 0
		out, err := observed.ExecuteManagedAdmittedGroupSearch(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(ctx, client)
			trace.allowed.Store(true)
			return nil
		})
		var page struct {
			TotalResults, ItemsPerPage int
			Resources                  []json.RawMessage
		}
		if err != nil || out.Status != 200 || json.Unmarshal(out.Body, &page) != nil || page.TotalResults != 0 || page.ItemsPerPage != 0 || len(page.Resources) != 0 || calls != 1 || trace.queries.Load() == 0 || trace.precededGate.Load() {
			t.Fatal("Group search disclosed another managed connection's Group", err)
		}
		assertNoEffects()
	})
	t.Run("ordinary and other admitted selections remain closed", func(t *testing.T) {
		deny := func(context.Context, scim.ProtocolClient) *scim.Error {
			t.Fatal("unselected operation invoked gate")
			return nil
		}
		out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, request)
		assertManagedReadDenial(t, out, err, 501)
		out, err = service.ExecuteManagedAdmittedGroupRead(f.ctx, f.tenant, request, scim.DefaultGroupMembers, deny)
		assertManagedReadDenial(t, out, err, 501)
		out, err = service.ExecuteManagedAdmittedUserSearch(f.ctx, f.tenant, request, deny)
		assertManagedReadDenial(t, out, err, 501)
		ordinary, err := groups.Execute(f.ctx, request)
		if err != nil || !bytes.Equal(ordinary.Body, oracle.Body) {
			t.Fatal("Group search admission changed ordinary native search", err)
		}
		assertNoEffects()
	})
	t.Run("withdrawn recorded bearer cannot charge or read", func(t *testing.T) {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked' WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(connection.Connection.Scope().ProviderConnectionID)); err != nil {
			t.Fatal("withdraw actual recorded fixture bearer", err)
		}
		trace.reset()
		calls := 0
		out, err := observed.ExecuteManagedAdmittedGroupSearch(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
		assertManagedReadDenial(t, out, err, 401)
		if calls != 0 || trace.queries.Load() != 0 {
			t.Fatal("withdrawn Group search bearer reached gate or resources")
		}
		assertNoEffects()
	})
}
