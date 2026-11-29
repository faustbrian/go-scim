//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionAdmittedServiceProviderConfigUsesExactAuthorityWithoutResourceWork(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	configuration, writes := service.config, service.writer().config
	writes.Provisioning.Limits.PageDefault, writes.Provisioning.Limits.PageMax = 7, 17
	configuration.Limits = writes.Provisioning.Limits
	configuration.Writes = &writes
	// The effective limits are part of the issued connection's stored profile.
	service, err := NewManagedConnectionService(f.pool, configuration)
	if err != nil {
		t.Fatal("compose the selected nondefault limits before issuance", err)
	}
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-capabilities-provider", "managed-capabilities-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed capability bearer", err)
	}
	created, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"capabilities-preserved-user"}`)})
	if err != nil || created.Status != 201 {
		t.Fatal("seed protected scoped User", err)
	}
	managedGroupReplaceSeed(t, f, service, connection.Bearer, "capabilities-preserved-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Capabilities preserved Group"}`)
	profile, err := scim.NewServiceProviderCapabilities(scim.UserList, scim.GroupGet)
	if err != nil {
		t.Fatal("select actual mounted resource capabilities", err)
	}
	trace := new(managedDiscoveryTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv("SCIM_POSTGRES_TEST_DSN"), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
		c.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal("fixture-owned capability observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("capability observation pool cleanup", err)
		}
	})
	underlying := writes.Provisioning.Authorization
	seen := make(map[authorization.ResourceType]int)
	var deniedType authorization.ResourceType
	var denyAfterGate bool
	var original scim.Connection
	var expectedTarget string
	scope := connection.Connection.Scope()
	expectedScope := scim.Scope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID)}
	_, credentialID, _ := parseManagedBearer(connection.Bearer)
	writes.Provisioning.Authorization = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		kind := decision.Request.Resource.Type
		if kind == "identity.scim.user" || kind == "identity.scim.group" {
			i, err := currentInvocation(ctx)
			if err != nil || i.connection.Scope != expectedScope || i.connection.CredentialID != string(credentialID) || i.connection.Version != connection.Connection.Version() || !liveConnection(ctx, i.connection) || decision.Request.Action != authorization.Action(scim.ServiceProviderConfig) || decision.Request.Resource.ID != authorization.ResourceID(expectedTarget) || decision.Request.Tenant != authorization.TenantID(f.tenant) || decision.Request.Subject.Kind != authorization.SubjectServiceAccount || decision.Request.Subject.ID != authorization.SubjectID(f.config.ActorID) {
				t.Error("capability policy lost exact managed scope, bearer, operation, target or configured principal")
				return authorization.Decision{}, authorization.ErrDecisionUnavailable
			}
			if original == (scim.Connection{}) {
				original = i.connection
			} else if original != i.connection {
				t.Error("capability disclosure renewed the original managed authority observation")
				return authorization.Decision{}, authorization.ErrDecisionUnavailable
			}
			seen[kind]++
			if deniedType == kind && (!denyAfterGate || trace.allowed.Load()) {
				return authorization.Decision{Outcome: authorization.Deny, Revision: decision.PolicyRevision}, nil
			}
		}
		return underlying.Decide(ctx, decision)
	})
	configuration.Writes = &writes
	observed, err := NewManagedConnectionService(pool, configuration)
	if err != nil {
		t.Fatal("compose actual native capability owner", err)
	}
	before := managedGroupCreateState(t, f)
	assertNoWork := func(t *testing.T) {
		t.Helper()
		if trace.users.Load() != 0 || trace.groups.Load() != 0 || trace.begins.Load() != 0 || trace.commands.Load() != 0 || managedGroupCreateState(t, f) != before {
			t.Fatal("capability disclosure read resources or commands, began a transaction, or changed protected state")
		}
	}
	reset := func(candidate scim.Request) {
		trace.reset()
		clear(seen)
		original = scim.Connection{}
		expectedTarget = candidate.ResourceID
	}
	assertGate := func(t *testing.T, ctx context.Context, client scim.ProtocolClient) {
		t.Helper()
		assertManagedGroupCreateClient(t, f, ctx, client)
		deadline, _ := ctx.Deadline()
		if seen["identity.scim.user"] != 1 || seen["identity.scim.group"] != 1 || original.AuthorityReadBeganAt.IsZero() || deadline.After(original.AuthorityValidUntil) {
			t.Fatal("capability gate preceded both current typed policies or outlived original managed authority")
		}
		assertNoWork(t)
	}
	request := scim.Request{Operation: scim.ServiceProviderConfig, Credential: connection.Bearer}

	t.Run("unissued or foreign-tenant bearer never reaches policy or gate", func(t *testing.T) {
		for _, foreignTenant := range []bool{false, true} {
			candidate, tenant := request, f.tenant
			if foreignTenant {
				tenant = identity.TenantID("AAAAAAAAAAAAAAAAAAAAAQ")
			} else {
				candidate.Credential = authentication.NewBearerCredential("not-an-issued-managed-bearer")
			}
			reset(candidate)
			calls := 0
			out, err := observed.ExecuteManagedAdmittedServiceProviderConfig(f.ctx, tenant, candidate, scim.DefaultGroupMembers, profile, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
			assertManagedReadDenial(t, out, err, 401)
			if calls != 0 || len(seen) != 0 {
				t.Fatal("untrusted managed capability request reached policy or admission")
			}
			assertNoWork(t)
		}
	})
	t.Run("malformed capability request never consumes admission", func(t *testing.T) {
		zero := 0
		for _, tc := range []struct {
			name   string
			change func(*scim.Request)
			status int
		}{
			{"target", func(r *scim.Request) { r.ResourceID = "Users" }, 400},
			{"body", func(r *scim.Request) { r.Body = []byte(`{}`); r.ContentType = "application/scim+json" }, 400},
			{"If-Match", func(r *scim.Request) { r.IfMatch = `"v1"` }, 400},
			{"request key", func(r *scim.Request) { r.IdempotencyKey = "capability-key" }, 400},
			{"filter", func(r *scim.Request) { r.Query.Filter = "userName pr" }, 400},
			{"sort path", func(r *scim.Request) { r.Query.SortBy = "id" }, 400},
			{"sort order", func(r *scim.Request) { r.Query.SortOrder = "ascending" }, 400},
			{"start index", func(r *scim.Request) { r.Query.StartIndex = 1 }, 400},
			{"explicit zero count", func(r *scim.Request) { r.Query.Count = &zero }, 400},
			{"attributes", func(r *scim.Request) { r.Query.Attributes = "id" }, 400},
			{"excluded attributes", func(r *scim.Request) { r.Query.ExcludedAttributes = "name" }, 400},
			{"encoding", func(r *scim.Request) { r.ContentEncoding = "gzip" }, 415},
		} {
			t.Run(tc.name, func(t *testing.T) {
				candidate := request
				tc.change(&candidate)
				reset(candidate)
				calls := 0
				out, err := observed.ExecuteManagedAdmittedServiceProviderConfig(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, profile, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
				assertManagedReadDenial(t, out, err, tc.status)
				if calls != 0 {
					t.Fatal("malformed native capability request reached admission")
				}
				assertNoWork(t)
			})
		}
	})
	t.Run("either typed owner can deny before or after admission", func(t *testing.T) {
		for _, afterGate := range []bool{false, true} {
			for _, kind := range []authorization.ResourceType{"identity.scim.user", "identity.scim.group"} {
				reset(request)
				deniedType, denyAfterGate = kind, afterGate
				calls := 0
				out, err := observed.ExecuteManagedAdmittedServiceProviderConfig(f.ctx, f.tenant, request, scim.DefaultGroupMembers, profile, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
					calls++
					assertGate(t, ctx, client)
					trace.allowed.Store(true)
					return nil
				})
				deniedType, denyAfterGate = "", false
				assertManagedReadDenial(t, out, err, 403)
				wantCalls := 0
				if afterGate {
					wantCalls = 1
				}
				if calls != wantCalls || seen[kind] != wantCalls+1 {
					t.Fatal("native capability policy denial escaped its original admission or disclosure boundary")
				}
				assertNoWork(t)
			}
		}
	})
	t.Run("quota denial retains retry metadata without disclosing capabilities", func(t *testing.T) {
		reset(request)
		calls := 0
		out, err := observed.ExecuteManagedAdmittedServiceProviderConfig(f.ctx, f.tenant, request, scim.DefaultGroupMembers, profile, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			return scim.NewRateLimitedError(1250 * time.Millisecond)
		})
		assertManagedReadDenial(t, out, err, 429)
		var denied *scim.Error
		if !errors.As(err, &denied) || denied.RetryAfterSeconds() != 2 || calls != 1 {
			t.Fatal("native capability quota denial lost retry metadata or charged more than once")
		}
		assertNoWork(t)
	})
	t.Run("selected literal capabilities use actual limits and both policy passes", func(t *testing.T) {
		reset(request)
		calls := 0
		out, err := observed.ExecuteManagedAdmittedServiceProviderConfig(f.ctx, f.tenant, request, scim.DefaultGroupMembers, profile, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			trace.allowed.Store(true)
			return nil
		})
		assertManagedDiscoveryDocument(t, out, err, `{
 "schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
 "patch":{"supported":false},"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},
 "filter":{"supported":true,"maxResults":17},"changePassword":{"supported":false},
 "sort":{"supported":true},"etag":{"supported":true},
 "authenticationSchemes":[{"type":"oauthbearertoken","name":"OAuth Bearer Token","description":"Scoped bearer token","specUri":"https://www.rfc-editor.org/rfc/rfc6750","primary":true}]
}`)
		if calls != 1 || seen["identity.scim.user"] != 2 || seen["identity.scim.group"] != 2 {
			t.Fatal("native capability success did not recheck both original typed policies after one gate")
		}
		assertNoWork(t)
	})
	t.Run("actual connection withdrawal during admission withholds body", func(t *testing.T) {
		reset(request)
		calls := 0
		out, err := observed.ExecuteManagedAdmittedServiceProviderConfig(f.ctx, f.tenant, request, scim.DefaultGroupMembers, profile, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			result, err := f.pool.Raw().Exec(ctx, `UPDATE scim.connections SET state='revoked' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND state='active'`, scopeArgs(expectedScope)...)
			if err != nil || result.RowsAffected() != 1 {
				t.Fatal("withdraw exactly the admitted fixture connection", err)
			}
			trace.allowed.Store(true)
			return nil
		})
		assertManagedReadDenial(t, out, err, 403)
		if calls != 1 {
			t.Fatal("native connection withdrawal did not reach the capability gate")
		}
		assertNoWork(t)
	})
}
