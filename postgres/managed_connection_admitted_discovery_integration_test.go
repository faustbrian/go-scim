//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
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

// Retain the existing native resource/transaction observation and also detect
// command reads; arguments, resource payloads and bearer material are not kept.
type managedDiscoveryTrace struct {
	managedRootSearchTrace
	commands atomic.Int64
}

func (r *managedDiscoveryTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "identity.commands") || strings.Contains(data.SQL, "identity.request_key_mappings") {
		r.commands.Add(1)
	}
	return r.managedRootSearchTrace.TraceQueryStart(ctx, conn, data)
}

func (r *managedDiscoveryTrace) reset() {
	r.managedRootSearchTrace.reset()
	r.commands.Store(0)
}

const managedDiscoveryUserSchema = `{
 "schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],
 "id":"urn:ietf:params:scim:schemas:core:2.0:User","name":"User","description":"Selected Users profile",
 "attributes":[
  {"name":"userName","type":"string","multiValued":false,"required":true,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"server"},
  {"name":"name","type":"complex","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"formatted","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"familyName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"givenName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"middleName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"honorificPrefix","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"honorificSuffix","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"displayName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"active","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"emails","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"value","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"primary","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"display","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"phoneNumbers","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
    {"name":"value","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
    {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","canonicalValues":["work","home","mobile","fax","pager","other"]},
    {"name":"primary","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
    {"name":"display","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"password","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"writeOnly","returned":"never","uniqueness":"none"},
  {"name":"addresses","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"formatted","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"streetAddress","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"locality","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"region","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"postalCode","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"country","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","canonicalValues":["work","home","other"]},
   {"name":"primary","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"title","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"userType","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}
 ]}`

const managedDiscoveryGroupSchema = `{
 "schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],
 "id":"urn:ietf:params:scim:schemas:core:2.0:Group","name":"Group","description":"Selected Groups profile",
 "attributes":[
  {"name":"displayName","type":"string","multiValued":false,"required":true,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"members","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"value","type":"string","multiValued":false,"required":true,"caseExact":false,"mutability":"immutable","returned":"default","uniqueness":"none"},
   {"name":"$ref","type":"reference","multiValued":false,"required":false,"caseExact":true,"mutability":"immutable","returned":"default","uniqueness":"none","referenceTypes":["User","Group"]},
   {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"immutable","returned":"default","uniqueness":"none","canonicalValues":["User","Group"]},
   {"name":"display","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"immutable","returned":"default","uniqueness":"none"}]}
 ]}`

const managedDiscoveryUserType = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"User","name":"User","endpoint":"/Users","schema":"urn:ietf:params:scim:schemas:core:2.0:User","schemaExtensions":[]}`
const managedDiscoveryGroupType = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"Group","name":"Group","endpoint":"/Groups","schema":"urn:ietf:params:scim:schemas:core:2.0:Group","schemaExtensions":[]}`

func assertManagedDiscoveryDocument(t *testing.T, out scim.Response, err error, want string) {
	t.Helper()
	var actual, expected any
	if err != nil || out.Status != 200 || out.ContentType != "application/scim+json" || out.ETag != "" || out.Location != "" || json.Unmarshal(out.Body, &actual) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatal("managed discovery did not return the complete literal combined catalog projection", err)
	}
}

func TestManagedConnectionAdmittedDiscoveryUsesExactManagedAuthorityWithoutResourceWork(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-discovery-provider", "managed-discovery-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed discovery bearer", err)
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "managed-discovery-sibling-provider", "managed-discovery-sibling"))
	if err != nil || sibling.Bearer.Token() == "" {
		t.Fatal("issue independent sibling managed bearer", err)
	}
	for _, bearer := range []authentication.BearerCredential{connection.Bearer, sibling.Bearer} {
		out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"discovery-preserved-user"}`)})
		if err != nil || out.Status != 201 {
			t.Fatal("seed protected scoped User", err)
		}
		managedGroupReplaceSeed(t, f, service, bearer, "discovery-preserved-group", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Discovery preserved Group"}`)
	}
	trace := new(managedDiscoveryTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: os.Getenv(integrationDSNVariable), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = f.pool.Raw().Config().ConnConfig.Database
		c.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal("fixture-owned discovery observation pool", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("discovery observation pool cleanup", err)
		}
	})
	configuration, writes := service.config, service.writer().config
	underlying := writes.Provisioning.Authorization
	seen := make(map[authorization.ResourceType]int)
	var deniedType authorization.ResourceType
	var denyAfterGate bool
	var original scim.Connection
	var expectedOperation scim.Operation
	var expectedTarget string
	scope := connection.Connection.Scope()
	expectedScope := scim.Scope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: string(scope.ProviderID), ConnectionID: string(scope.ProviderConnectionID)}
	_, credentialID, _ := parseManagedBearer(connection.Bearer)
	expectedCredential := string(credentialID)
	writes.Provisioning.Authorization = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		kind := decision.Request.Resource.Type
		if kind == "identity.scim.user" || kind == "identity.scim.group" {
			i, err := currentInvocation(ctx)
			if err != nil || i.connection.Scope != expectedScope || i.connection.CredentialID != expectedCredential || i.connection.Version != connection.Connection.Version() || !liveConnection(ctx, i.connection) || decision.Request.Action != authorization.Action(expectedOperation) || decision.Request.Resource.ID != authorization.ResourceID(expectedTarget) || decision.Request.Tenant != authorization.TenantID(f.tenant) || decision.Request.Subject.Kind != authorization.SubjectServiceAccount || decision.Request.Subject.ID != authorization.SubjectID(f.config.ActorID) {
				t.Error("discovery policy lost exact managed scope, bearer, operation, target or service principal")
				return authorization.Decision{}, authorization.ErrDecisionUnavailable
			}
			if original == (scim.Connection{}) {
				original = i.connection
			} else if original != i.connection {
				t.Error("discovery renewed the original managed authority observation")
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
		t.Fatal("compose actual native discovery owner", err)
	}
	before := managedGroupCreateState(t, f)
	assertNoWork := func(t *testing.T) {
		t.Helper()
		if trace.users.Load() != 0 || trace.groups.Load() != 0 || trace.begins.Load() != 0 || trace.commands.Load() != 0 || managedGroupCreateState(t, f) != before {
			t.Fatal("catalog discovery read resources or commands, began a transaction, or changed either scoped resource owner")
		}
	}
	reset := func(request scim.Request) {
		trace.reset()
		clear(seen)
		original = scim.Connection{}
		expectedOperation, expectedTarget = request.Operation, request.ResourceID
	}
	assertGate := func(t *testing.T, ctx context.Context, client scim.ProtocolClient) {
		t.Helper()
		assertManagedGroupCreateClient(t, f, ctx, client)
		deadline, _ := ctx.Deadline()
		if seen["identity.scim.user"] != 1 || seen["identity.scim.group"] != 1 || original.AuthorityReadBeganAt.IsZero() || deadline.After(original.AuthorityValidUntil) {
			t.Fatal("catalog quota gate preceded both current policies or outlived original managed authority")
		}
		assertNoWork(t)
	}
	request := scim.Request{Operation: scim.SchemasList, Credential: connection.Bearer}

	t.Run("unissued or wrong-tenant bearer never reaches quota", func(t *testing.T) {
		for _, foreignTenant := range []bool{false, true} {
			candidate, tenant := request, f.tenant
			if foreignTenant {
				tenant = identity.TenantID("AAAAAAAAAAAAAAAAAAAAAQ")
			} else {
				candidate.Credential = authentication.NewBearerCredential("not-an-issued-managed-bearer")
			}
			reset(candidate)
			calls := 0
			out, err := observed.ExecuteManagedAdmittedDiscovery(f.ctx, tenant, candidate, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
			assertManagedReadDenial(t, out, err, 401)
			if calls != 0 || len(seen) != 0 {
				t.Fatal("untrusted managed discovery reached policy or quota")
			}
			assertNoWork(t)
		}
	})
	t.Run("either catalog owner policy can deny before quota", func(t *testing.T) {
		for _, kind := range []authorization.ResourceType{"identity.scim.user", "identity.scim.group"} {
			reset(request)
			deniedType = kind
			calls := 0
			out, err := observed.ExecuteManagedAdmittedDiscovery(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(context.Context, scim.ProtocolClient) *scim.Error { calls++; return nil })
			deniedType = ""
			assertManagedReadDenial(t, out, err, 403)
			if calls != 0 || seen[kind] != 1 {
				t.Fatal("native catalog owner policy did not precede quota")
			}
			assertNoWork(t)
		}
	})
	t.Run("quota denial preserves typed retry without catalog disclosure", func(t *testing.T) {
		reset(request)
		calls := 0
		out, err := observed.ExecuteManagedAdmittedDiscovery(f.ctx, f.tenant, request, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			assertGate(t, ctx, client)
			return scim.NewRateLimitedError(1250 * time.Millisecond)
		})
		assertManagedReadDenial(t, out, err, 429)
		var denied *scim.Error
		if !errors.As(err, &denied) || denied.RetryAfterSeconds() != 2 || denied.SCIMType() != "" || calls != 1 {
			t.Fatal("managed catalog quota denial lost retry metadata or charged more than once")
		}
		assertNoWork(t)
	})
	t.Run("literal combined collections and documents use both current owners", func(t *testing.T) {
		for _, tc := range []struct {
			operation        scim.Operation
			target, document string
		}{
			{scim.SchemasList, "", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[` + managedDiscoveryUserSchema + `,` + managedDiscoveryGroupSchema + `],"startIndex":1,"itemsPerPage":2}`},
			{scim.ResourceTypesList, "", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[` + managedDiscoveryUserType + `,` + managedDiscoveryGroupType + `],"startIndex":1,"itemsPerPage":2}`},
			{scim.SchemaGet, "urn:ietf:params:scim:schemas:core:2.0:User", managedDiscoveryUserSchema},
			{scim.SchemaGet, "urn:ietf:params:scim:schemas:core:2.0:Group", managedDiscoveryGroupSchema},
			{scim.ResourceTypeGet, "User", managedDiscoveryUserType},
			{scim.ResourceTypeGet, "Group", managedDiscoveryGroupType},
		} {
			t.Run(string(tc.operation)+"/"+tc.target, func(t *testing.T) {
				candidate := scim.Request{Operation: tc.operation, ResourceID: tc.target, Credential: connection.Bearer}
				reset(candidate)
				calls := 0
				out, err := observed.ExecuteManagedAdmittedDiscovery(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
					calls++
					assertGate(t, ctx, client)
					trace.allowed.Store(true)
					return nil
				})
				assertManagedDiscoveryDocument(t, out, err, tc.document)
				if calls != 1 || seen["identity.scim.user"] != 2 || seen["identity.scim.group"] != 2 {
					t.Fatal("catalog success did not recheck both original policies after one quota gate")
				}
				assertNoWork(t)
			})
		}
	})
	t.Run("unknown literal target is charged and fenced before not-found", func(t *testing.T) {
		for _, tc := range []struct {
			operation scim.Operation
			target    string
		}{{scim.SchemaGet, "urn:example:unknown"}, {scim.ResourceTypeGet, "user"}} {
			for _, kind := range []authorization.ResourceType{"", "identity.scim.user", "identity.scim.group"} {
				candidate := scim.Request{Operation: tc.operation, ResourceID: tc.target, Credential: connection.Bearer}
				reset(candidate)
				deniedType, denyAfterGate = kind, true
				calls := 0
				out, err := observed.ExecuteManagedAdmittedDiscovery(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
					calls++
					assertGate(t, ctx, client)
					trace.allowed.Store(true)
					return nil
				})
				deniedType, denyAfterGate = "", false
				status := 404
				if kind != "" {
					status = 403
				}
				assertManagedReadDenial(t, out, err, status)
				if calls != 1 || (kind == "" && (seen["identity.scim.user"] != 2 || seen["identity.scim.group"] != 2)) || (kind != "" && seen[kind] != 2) {
					t.Fatal("catalog miss bypassed its original post-gate authority fence")
				}
				assertNoWork(t)
			}
		}
	})
	t.Run("reached native connection withdrawal denies known and unknown catalog targets", func(t *testing.T) {
		for _, target := range []string{"User", "Unknown"} {
			withdrawn, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, scim.ProviderID("discovery-withdrawal-"+target), "discovery-withdrawal-"+target))
			if err != nil {
				t.Fatal("issue independent withdrawal fixture bearer", err)
			}
			before = managedGroupCreateState(t, f)
			withdrawnScope := withdrawn.Connection.Scope()
			expectedScope = scim.Scope{TenantID: withdrawnScope.TenantID, OrganizationID: withdrawnScope.OrganizationID, ProviderID: string(withdrawnScope.ProviderID), ConnectionID: string(withdrawnScope.ProviderConnectionID)}
			_, id, _ := parseManagedBearer(withdrawn.Bearer)
			expectedCredential = string(id)
			candidate := scim.Request{Operation: scim.ResourceTypeGet, ResourceID: target, Credential: withdrawn.Bearer}
			reset(candidate)
			calls := 0
			out, err := observed.ExecuteManagedAdmittedDiscovery(f.ctx, f.tenant, candidate, scim.DefaultGroupMembers, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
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
				t.Fatal("connection withdrawal fixture did not reach the quota gate")
			}
			assertNoWork(t)
		}
	})
	t.Run("sibling retains ordinary provisioning and admitted read behavior", func(t *testing.T) {
		out, err := service.ExecuteManagedAdmittedRead(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: sibling.Bearer}, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			assertManagedGroupCreateClient(t, f, ctx, client)
			return nil
		})
		var page struct{ TotalResults, ItemsPerPage int }
		if err != nil || out.Status != 200 || json.Unmarshal(out.Body, &page) != nil || page.TotalResults != 1 || page.ItemsPerPage != 1 {
			t.Fatal("native catalog selection changed sibling admitted User behavior", err)
		}
		if managedGroupCreateState(t, f) != before {
			t.Fatal("sibling read changed protected native state")
		}
	})
}
