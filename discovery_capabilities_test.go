package scim_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestCombinedAdmittedServiceProviderConfigDerivesSelectedCapabilities(t *testing.T) {
	for _, operations := range [][]scim.Operation{
		{scim.Bulk}, {scim.ServiceProviderConfig}, {scim.Operation("unknown")},
		{scim.UserList, scim.UserList}, {scim.SchemasList, scim.SchemasList},
	} {
		if _, err := scim.NewServiceProviderCapabilities(operations...); err == nil {
			t.Fatalf("invalid capability selection accepted: %v", operations)
		}
	}

	for _, tc := range []struct {
		name               string
		operations         []scim.Operation
		query, patch, etag bool
		root, docs         bool
	}{
		{name: "intentional empty selection"},
		{name: "catalog only", operations: []scim.Operation{scim.SchemasList, scim.SchemaGet, scim.ResourceTypesList, scim.ResourceTypeGet}},
		{name: "User create", operations: []scim.Operation{scim.UserCreate}, etag: true},
		{name: "User get", operations: []scim.Operation{scim.UserGet}, etag: true},
		{name: "User replace", operations: []scim.Operation{scim.UserReplace}, etag: true},
		{name: "User delete", operations: []scim.Operation{scim.UserDelete}, etag: true},
		{name: "User PATCH", operations: []scim.Operation{scim.UserPatch}, patch: true, etag: true},
		{name: "User list", operations: []scim.Operation{scim.UserList}, query: true, etag: true},
		{name: "User Search", operations: []scim.Operation{scim.UserSearch}, query: true, etag: true},
		{name: "Group create", operations: []scim.Operation{scim.GroupCreate}, etag: true},
		{name: "Group get", operations: []scim.Operation{scim.GroupGet}, etag: true},
		{name: "Group replace", operations: []scim.Operation{scim.GroupReplace}, etag: true},
		{name: "Group delete", operations: []scim.Operation{scim.GroupDelete}, etag: true},
		{name: "Group PATCH", operations: []scim.Operation{scim.GroupPatch}, patch: true, etag: true},
		{name: "Group list", operations: []scim.Operation{scim.GroupList}, query: true, etag: true},
		{name: "Group Search", operations: []scim.Operation{scim.GroupSearch}, query: true, etag: true},
		{name: "root Search", operations: []scim.Operation{scim.Search}, query: true, etag: true, root: true},
		{name: "mixed managed selection", operations: []scim.Operation{scim.SchemasList, scim.UserList, scim.GroupPatch}, query: true, patch: true, etag: true, docs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile, err := scim.NewServiceProviderCapabilities(tc.operations...)
			if err != nil {
				t.Fatal(err)
			}
			f := newAdmittedDiscoveryFixture(t)
			f.config.Limits.PageDefault, f.config.Limits.PageMax = 7, 17
			if tc.docs {
				f.config.DocumentationURI = "https://scim.example.test/documentation"
			}
			if tc.root {
				f.config.RootSnapshotter = rootReadFunc(func(context.Context, scim.Connection, scim.SnapshotBudget) (scim.RootSnapshot, error) {
					t.Fatal("capability disclosure read the root resource snapshot")
					return scim.RootSnapshot{}, nil
				})
			}
			f.reset(t)
			calls := 0
			out, err := f.service.ExecuteAdmittedServiceProviderConfig(context.Background(), combinedRequest(scim.Request{Operation: scim.ServiceProviderConfig}), profile, func(context.Context) *scim.Error {
				calls++
				f.assertNoResourceWork(t)
				return nil
			})
			if err != nil || out.Status != 200 || out.ContentType != "application/scim+json" || out.ETag != "" || out.Location != "" || calls != 1 {
				t.Fatal("selected capability disclosure did not complete through one gate", err)
			}
			want := map[string]any{
				"schemas":        []any{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
				"patch":          map[string]any{"supported": tc.patch},
				"bulk":           map[string]any{"supported": false, "maxOperations": float64(0), "maxPayloadSize": float64(0)},
				"filter":         map[string]any{"supported": tc.query, "maxResults": float64(17)},
				"changePassword": map[string]any{"supported": false},
				"sort":           map[string]any{"supported": tc.query},
				"etag":           map[string]any{"supported": tc.etag},
				"authenticationSchemes": []any{map[string]any{
					"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "Scoped bearer token",
					"specUri": "https://www.rfc-editor.org/rfc/rfc6750", "primary": true,
				}},
			}
			if tc.docs {
				want["documentationUri"] = f.config.DocumentationURI
			}
			if got := object(t, out.Body); !reflect.DeepEqual(got, want) {
				t.Fatalf("capability disclosure does not describe the selected managed routes: got %#v, want %#v", got, want)
			}
			f.assertNoResourceWork(t)
		})
	}
}

func TestCombinedAdmittedServiceProviderConfigRejectsBeforeAdmission(t *testing.T) {
	profile, err := scim.NewServiceProviderCapabilities(scim.UserList)
	if err != nil {
		t.Fatal(err)
	}
	rootProfile, err := scim.NewServiceProviderCapabilities(scim.Search)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	for _, tc := range []struct {
		name                                    string
		change                                  func(*scim.Request)
		deny, nilGate, zeroProfile, rootProfile bool
		status                                  int
	}{
		{name: "unknown bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unknown") }, status: 401},
		{name: "expired bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("expired") }, status: 401},
		{name: "policy denied", deny: true, status: 403},
		{name: "missing gate", nilGate: true, status: 503},
		{name: "zero profile", zeroProfile: true, status: 400},
		{name: "root Search without combined snapshot", rootProfile: true, status: 400},
		{name: "target", change: func(r *scim.Request) { r.ResourceID = "Users" }, status: 400},
		{name: "body", change: func(r *scim.Request) { r.Body = []byte(`{}`); r.ContentType = "application/scim+json" }, status: 400},
		{name: "If-Match", change: func(r *scim.Request) { r.IfMatch = `"v1"` }, status: 400},
		{name: "request key", change: func(r *scim.Request) { r.IdempotencyKey = "client-key" }, status: 400},
		{name: "filter", change: func(r *scim.Request) { r.Query.Filter = "userName pr" }, status: 400},
		{name: "sort path", change: func(r *scim.Request) { r.Query.SortBy = "id" }, status: 400},
		{name: "sort order", change: func(r *scim.Request) { r.Query.SortOrder = "ascending" }, status: 400},
		{name: "start index", change: func(r *scim.Request) { r.Query.StartIndex = 1 }, status: 400},
		{name: "explicit zero count", change: func(r *scim.Request) { r.Query.Count = &zero }, status: 400},
		{name: "attributes", change: func(r *scim.Request) { r.Query.Attributes = "id" }, status: 400},
		{name: "excluded attributes", change: func(r *scim.Request) { r.Query.ExcludedAttributes = "name" }, status: 400},
		{name: "encoding", change: func(r *scim.Request) { r.ContentEncoding = "gzip" }, status: 415},
		{name: "catalog operation", change: func(r *scim.Request) { r.Operation = scim.SchemasList }, status: 501},
		{name: "resource operation", change: func(r *scim.Request) { r.Operation = scim.UserList }, status: 501},
		{name: "Bulk operation", change: func(r *scim.Request) { r.Operation = scim.Bulk }, status: 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			if tc.deny {
				f.config.Authorizer = &protocolAuthorizer{err: errors.New("private capability policy diagnostic")}
				f.reset(t)
			}
			request := combinedRequest(scim.Request{Operation: scim.ServiceProviderConfig})
			if tc.change != nil {
				tc.change(&request)
			}
			selected := profile
			if tc.zeroProfile {
				selected = scim.ServiceProviderCapabilities{}
			}
			if tc.rootProfile {
				selected = rootProfile
			}
			calls := 0
			var gate func(context.Context) *scim.Error
			if !tc.nilGate {
				gate = func(context.Context) *scim.Error { calls++; return nil }
			}
			out, err := f.service.ExecuteAdmittedServiceProviderConfig(context.Background(), request, selected, gate)
			kind := ""
			if tc.status == 400 {
				kind = "invalidValue"
			}
			assertProtocolError(t, out, err, tc.status, kind)
			assertEmptyDiscoveryResponse(t, out)
			if calls != 0 {
				t.Fatal("invalid capability request consumed admission")
			}
			f.assertNoResourceWork(t)
		})
	}
	for _, service := range []*scim.CombinedService{nil, new(scim.CombinedService)} {
		out, err := service.ExecuteAdmittedServiceProviderConfig(context.Background(), combinedRequest(scim.Request{Operation: scim.ServiceProviderConfig}), profile, func(context.Context) *scim.Error {
			t.Fatal("inactive service invoked capability gate")
			return nil
		})
		assertProtocolError(t, out, err, 503, "")
		assertEmptyDiscoveryResponse(t, out)
	}
}

func TestCombinedAdmittedServiceProviderConfigUsesCurrentAuthorityAndOneGate(t *testing.T) {
	profile, err := scim.NewServiceProviderCapabilities(scim.GroupPatch)
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"allow", "deny", "quota", "authority expires"} {
		t.Run(outcome, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			now := fixtureNow
			f.config.Now = func() time.Time { return now }
			policyCalls, gateCalls := 0, 0
			f.config.Authorizer = admittedDiscoveryPolicy(func(ctx context.Context, connection scim.Connection, operation scim.Operation, id string) error {
				policyCalls++
				if boundedFixtureContext(ctx) != nil || connection.Scope.ConnectionID != "connection-a" || connection.Scope.OrganizationID != "org-a" || connection.CredentialID != "fixture-token" || connection.AuthorityReadBeganAt != fixtureNow || connection.AuthorityValidUntil != fixtureNow.Add(20*time.Second) || operation != scim.ServiceProviderConfig || id != "" {
					t.Fatal("capability authority lost the actual bearer, exact operation or original validity")
				}
				return nil
			})
			f.reset(t)
			out, err := f.service.ExecuteAdmittedServiceProviderConfig(context.Background(), combinedRequest(scim.Request{Operation: scim.ServiceProviderConfig}), profile, func(ctx context.Context) *scim.Error {
				gateCalls++
				if policyCalls != 1 || boundedFixtureContext(ctx) != nil {
					t.Fatal("capability gate preceded current authorization or lost the request budget")
				}
				f.assertNoResourceWork(t)
				switch outcome {
				case "deny":
					return scim.NewError(403, "")
				case "quota":
					return scim.NewRateLimitedError(1250 * time.Millisecond)
				case "authority expires":
					now = fixtureNow.Add(20 * time.Second)
				}
				return nil
			})
			if policyCalls != 1 || gateCalls != 1 {
				t.Fatal("capability read did not use one current policy evaluation and one admission")
			}
			if outcome == "allow" {
				if err != nil || out.Status != 200 || object(t, out.Body)["patch"].(map[string]any)["supported"] != true {
					t.Fatal("authorized selected capability was not disclosed", err)
				}
			} else {
				status := map[string]int{"deny": 403, "quota": 429, "authority expires": 503}[outcome]
				protocol := assertProtocolError(t, out, err, status, "")
				assertEmptyDiscoveryResponse(t, out)
				if outcome == "quota" && protocol.RetryAfterSeconds() != 2 {
					t.Fatal("capability gate lost its bounded retry metadata")
				}
			}
			f.assertNoResourceWork(t)
		})
	}
}
