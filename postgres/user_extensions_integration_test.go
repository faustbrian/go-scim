//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

const nativeEnterpriseUserSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

func nativeUserExtension() []scim.Schema {
	return []scim.Schema{{ID: nativeEnterpriseUserSchema, Name: "EnterpriseUser", Attributes: []scim.Attribute{{
		Name: "employeeNumber", Type: "string", CaseExact: true, Mutability: "readWrite", Returned: "default", Uniqueness: "none",
	}}}}
}

func TestNativeUserExtensionConsumer(t *testing.T) {
	f := newNativeFixture(t)
	c := f.config
	c.Scope.ConnectionID = "extension-profile"
	c.Extensions = nativeUserExtension()
	service, err := NewService(f.pool, c, f.keys)
	if err != nil {
		t.Fatal("explicit User extension configuration", err)
	}
	// The native connection and protocol must keep the original descriptors,
	// not a caller-owned slice that can change after construction.
	c.Extensions[0].ID = "urn:example:changed"
	c.Extensions[0].Attributes[0].Name = "changed"
	if _, err := service.InitializeConfiguredConnection(f.ctx); err != nil {
		t.Fatal("extension-profile bootstrap", err)
	}
	request := scim.Request{Operation: scim.UserCreate, Credential: f.bearer, ContentType: "application/scim+json", IdempotencyKey: "extension-user", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"EnterprisePerson","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"Emp-42"}}`)}
	created, err := service.Execute(f.ctx, request)
	if err != nil || created.Status != 201 {
		t.Fatal("native extension create", created.Status, err)
	}
	assertNativeEmployeeNumber(t, created, "Emp-42")
	var resource struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(created.Body, &resource) != nil || resource.ID == "" {
		t.Fatal("created resource identity")
	}
	readRequest := scim.Request{Operation: scim.UserGet, Credential: f.bearer, ResourceID: resource.ID}
	read, err := service.Execute(f.ctx, readRequest)
	if err != nil || !bytes.Equal(read.Body, created.Body) {
		t.Fatal("durable native extension roundtrip", err)
	}
	discovery, err := service.Execute(f.ctx, scim.Request{Operation: scim.SchemaGet, Credential: f.bearer, ResourceID: nativeEnterpriseUserSchema})
	if err != nil || discovery.Status != 200 || !bytes.Contains(discovery.Body, []byte(`"employeeNumber"`)) {
		t.Fatal("extension descriptor not discoverable", err)
	}
	query := scim.Request{Operation: scim.UserList, Credential: f.bearer, Query: scim.Query{Filter: nativeEnterpriseUserSchema + `:employeeNumber eq "Emp-42"`}}
	listed, err := service.Execute(f.ctx, query)
	if err != nil || readNativeList(t, listed).TotalResults != 1 {
		t.Fatal("extension filter omitted native resource", err)
	}
	query.Query.Filter = nativeEnterpriseUserSchema + `:employeeNumber eq "emp-42"`
	listed, err = service.Execute(f.ctx, query)
	if err != nil || readNativeList(t, listed).TotalResults != 0 {
		t.Fatal("extension caseExact changed", err)
	}
	patch := scim.Request{Operation: scim.UserPatch, Credential: f.bearer, ResourceID: resource.ID, IfMatch: created.ETag, ContentType: "application/scim+json", IdempotencyKey: "extension-patch", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"Emp-43"}]}`)}
	updated, err := service.Execute(f.ctx, patch)
	if err != nil || updated.Status != 200 || updated.ETag == created.ETag {
		t.Fatal("conditional native extension PATCH", err)
	}
	assertNativeEmployeeNumber(t, updated, "Emp-43")
	replay, err := service.Execute(f.ctx, patch)
	if err != nil || !bytes.Equal(replay.Body, updated.Body) || replay.ETag != updated.ETag {
		t.Fatal("original extension PATCH replay", err)
	}
	f.deny.Store(true)
	denied, err := service.Execute(f.ctx, readRequest)
	if err == nil || protocolStatus(err) != 403 || len(denied.Body) != 0 {
		t.Fatal("policy denial disclosed extension resource", err)
	}
	patch.IfMatch = updated.ETag
	patch.IdempotencyKey = "extension-patch-denied"
	patch.Body = bytes.ReplaceAll(patch.Body, []byte("Emp-43"), []byte("Emp-44"))
	denied, err = service.Execute(f.ctx, patch)
	if err == nil || protocolStatus(err) != 403 || len(denied.Body) != 0 {
		t.Fatal("policy denial admitted extension mutation", err)
	}
	f.deny.Store(false)
	read, err = service.Execute(f.ctx, readRequest)
	if err != nil {
		t.Fatal("native read after denial", err)
	}
	assertNativeEmployeeNumber(t, read, "Emp-43")
	if read.ETag != updated.ETag {
		t.Fatal("denied extension mutation changed resource version")
	}
}

func TestNativeUserExtensionIsBoundToOriginalConnection(t *testing.T) {
	f := newNativeFixture(t)
	if f.service.profile != legacyNativeUserProfile(t, f.service.config()) {
		t.Fatal("core-only connection profile changed across the extension upgrade")
	}
	empty := f.config
	empty.Extensions = []scim.Schema{}
	coreOnly, err := NewService(f.pool, empty, f.keys)
	if err != nil || coreOnly.profile != f.service.profile {
		t.Fatal("empty extension selection changed original core-only profile", err)
	}
	c := f.config
	c.Extensions = nativeUserExtension()
	service, err := NewService(f.pool, c, f.keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.InitializeConfiguredConnection(f.ctx); err == nil {
		t.Fatal("existing connection silently acquired a different schema profile")
	}
	response, err := service.Execute(f.ctx, scim.Request{Operation: scim.UserList, Credential: f.bearer})
	if err == nil || protocolStatus(err) != 401 || len(response.Body) != 0 {
		t.Fatal("changed profile authenticated against original connection", err)
	}
}

func TestManagedUserExtensionConsumer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	f.config.Extensions = nativeUserExtension()
	service, _ := newManagedConnectionWriteFixture(t, f)
	// The retained provisioning template must be detached before it creates a
	// per-connection native service on a later request.
	f.config.Extensions[0].ID = "urn:example:changed-managed-template"
	f.config.Extensions[0].Attributes[0].Name = "changed"
	history, err := (GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 43}).Load(f.ctx)
	if err != nil {
		t.Fatal("load existing Groups history", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install existing Groups history", err)
	}
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "extension-provider", "extension-connection"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed extension connection", err)
	}
	created, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"ManagedEnterprisePerson","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"employeeNumber":"Emp-42"}}`)})
	if err != nil || created.Status != 201 {
		t.Fatal("managed native extension create", err)
	}
	assertNativeEmployeeNumber(t, created, "Emp-42")
	admit := func(context.Context, scim.ProtocolClient) *scim.Error { return nil }
	discovery, err := service.ExecuteManagedAdmittedDiscovery(f.ctx, f.tenant, scim.Request{Operation: scim.SchemaGet, ResourceID: nativeEnterpriseUserSchema, Credential: connection.Bearer}, 0, admit)
	if err != nil || discovery.Status != 200 || !bytes.Contains(discovery.Body, []byte(`"employeeNumber"`)) {
		t.Fatal("combined managed discovery omitted User extension", err)
	}
	searched, err := service.ExecuteManagedAdmittedRootSearch(f.ctx, f.tenant, scim.Request{Operation: scim.Search, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber eq \"Emp-42\""}`)}, 0, admit)
	if err != nil || readNativeList(t, searched).TotalResults != 1 {
		t.Fatal("combined managed search omitted User extension", err)
	}
}

// Match the exact pre-extension frame, including field order and the scoped
// request namespace, so an upgrade cannot invalidate existing core-only rows.
func legacyNativeUserProfile(t *testing.T, c Config) [32]byte {
	t.Helper()
	wire, err := json.Marshal(struct {
		Scope                                                  scim.Scope
		Version                                                uint64
		CredentialID                                           string
		CredentialDigest                                       [32]byte
		Expiry                                                 time.Time
		Actor                                                  identity.ActorID
		Policy, Configuration                                  string
		PolicyVersion                                          uint64
		Namespace, GlobalAuthority                             string
		Schema                                                 identity.AttributeSchema
		Username, Display, Comparison, RetryNamespace, BaseURL string
		Limits                                                 scim.Limits
	}{c.Scope, c.ConnectionVersion, c.Credential.id, c.Credential.expected, c.CredentialExpiresAt, c.ActorID, c.PolicyID, c.ConfigurationID, c.PolicyVersion, c.AuthorityNamespace, c.GlobalAuthorityID, c.FieldSchema, c.UserNameField, c.DisplayNameField, scim.UsernameComparisonProfile, c.RequestKeys.Namespace, c.BaseURL, c.Limits})
	if err != nil {
		t.Fatal("encode original connection profile")
	}
	defer clear(wire)
	return sha256.Sum256(wire)
}

func assertNativeEmployeeNumber(t *testing.T, response scim.Response, want string) {
	t.Helper()
	var document map[string]json.RawMessage
	var extension struct {
		EmployeeNumber string `json:"employeeNumber"`
	}
	if json.Unmarshal(response.Body, &document) != nil || json.Unmarshal(document[nativeEnterpriseUserSchema], &extension) != nil || extension.EmployeeNumber != want {
		t.Fatal("wrong native enterprise extension value")
	}
}
