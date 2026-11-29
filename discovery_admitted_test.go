package scim_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

type admittedDiscoveryPolicy func(context.Context, scim.Connection, scim.Operation, string) error

func (p admittedDiscoveryPolicy) Authorize(ctx context.Context, c scim.Connection, op scim.Operation, id string) error {
	return p(ctx, c, op, id)
}

type admittedDiscoveryFixture struct {
	service *scim.CombinedService
	config  scim.CombinedConfig
	stores  *combinedFixture
	users   *admittedReadStore
	groups  *admittedGroupReadStore
}

func newAdmittedDiscoveryFixture(t *testing.T) *admittedDiscoveryFixture {
	t.Helper()
	stores, config := newCombinedFixture(t)
	f := &admittedDiscoveryFixture{config: config, stores: stores}
	f.users = &admittedReadStore{Store: config.UserStore}
	f.groups = &admittedGroupReadStore{GroupStore: config.GroupStore}
	f.config.UserStore, f.config.GroupStore = f.users, f.groups
	shared := combinedExtension(combinedSharedExtension, "Shared")
	f.config.UserExtensions = []scim.Schema{combinedExtension(combinedUserExtension, "UserExtra"), shared}
	f.config.GroupExtensions = []scim.Schema{combinedExtension(combinedGroupExtension, "GroupExtra"), shared}
	f.reset(t)
	return f
}

func (f *admittedDiscoveryFixture) reset(t *testing.T) {
	t.Helper()
	var err error
	f.service, err = scim.NewCombinedService(f.config)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *admittedDiscoveryFixture) assertNoResourceWork(t *testing.T) {
	t.Helper()
	if f.users.gets != 0 || f.users.snapshots != 0 || f.groups.gets != 0 || f.groups.snapshots != 0 || f.stores.users.prepares != 0 || f.stores.groups.prepares != 0 {
		t.Fatal("catalog discovery reached a resource or command owner")
	}
}

func assertEmptyDiscoveryResponse(t *testing.T, out scim.Response) {
	t.Helper()
	if out.Status != 0 || len(out.Body) != 0 || out.ContentType != "" || out.ETag != "" || out.Location != "" {
		t.Fatal("failed discovery disclosed a body or response metadata")
	}
}

func FuzzCombinedAdmittedDiscoveryTarget(f *testing.F) {
	for _, id := range []string{userURN, groupURN, combinedSharedExtension, "urn:example:unknown", "", "Group", "User", "bad/id", "\xff"} {
		f.Add(id, true)
		f.Add(id, false)
	}
	f.Fuzz(func(t *testing.T, id string, schema bool) {
		if len(id) > 8192 {
			return
		}
		fixture := newAdmittedDiscoveryFixture(t)
		op := scim.ResourceTypeGet
		if schema {
			op = scim.SchemaGet
		}
		request := combinedRequest(scim.Request{Operation: op, ResourceID: id})
		calls := 0
		out, err := fixture.service.ExecuteAdmittedDiscovery(context.Background(), request, func(context.Context) *scim.Error {
			calls++
			return nil
		})
		if err != nil {
			assertEmptyDiscoveryResponse(t, out)
			var protocol *scim.Error
			if !errors.As(err, &protocol) || protocol == nil {
				t.Fatal("unexpected catalog target rejection")
			}
			switch status := protocol.StatusCode(); status {
			case 400:
				if calls != 0 {
					t.Fatal("malformed target reached admission")
				}
			case 404:
				if calls != 1 {
					t.Fatal("unknown target did not use one admission")
				}
			default:
				t.Fatalf("unexpected catalog target rejection: %d", status)
			}
		} else {
			ordinary, ordinaryErr := fixture.service.Execute(context.Background(), request)
			if calls != 1 || out.Status != 200 || ordinaryErr != nil || !bytes.Equal(out.Body, ordinary.Body) {
				t.Fatal("admitted target did not return the existing exact catalog value")
			}
		}
		fixture.assertNoResourceWork(t)
	})
}

func TestCombinedAdmittedDiscoveryUsesOriginalCombinedCatalogAfterAuthority(t *testing.T) {
	f := newAdmittedDiscoveryFixture(t)
	longURN := "urn:example:" + strings.Repeat("extension", 20)
	f.config.UserExtensions = append(f.config.UserExtensions, combinedExtension(longURN, "LongIdentity"))
	requests := []scim.Request{{Operation: scim.SchemasList}, {Operation: scim.ResourceTypesList}}
	for _, id := range []string{userURN, groupURN, combinedUserExtension, combinedGroupExtension, combinedSharedExtension, longURN} {
		requests = append(requests, scim.Request{Operation: scim.SchemaGet, ResourceID: id})
	}
	for _, id := range []string{"User", "Group"} {
		requests = append(requests, scim.Request{Operation: scim.ResourceTypeGet, ResourceID: id})
	}
	for _, request := range requests {
		t.Run(string(request.Operation)+"/"+request.ResourceID, func(t *testing.T) {
			policyCalls, gateCalls := 0, 0
			f.config.Authorizer = admittedDiscoveryPolicy(func(ctx context.Context, connection scim.Connection, op scim.Operation, id string) error {
				policyCalls++
				if boundedFixtureContext(ctx) != nil || connection.Scope.ConnectionID != "connection-a" || connection.Scope.OrganizationID != "org-a" || connection.CredentialID != "fixture-token" || connection.AuthorityReadBeganAt != fixtureNow || connection.AuthorityValidUntil != fixtureNow.Add(20*time.Second) || op != request.Operation || id != request.ResourceID {
					t.Fatal("catalog authority lost its actual bearer scope, operation or original observation")
				}
				return nil
			})
			f.reset(t)
			request = combinedRequest(request)
			oracle, err := f.service.Execute(context.Background(), request)
			if err != nil {
				t.Fatal(err)
			}
			policyCalls = 0
			out, err := f.service.ExecuteAdmittedDiscovery(context.Background(), request, func(ctx context.Context) *scim.Error {
				gateCalls++
				if policyCalls != 1 || boundedFixtureContext(ctx) != nil {
					t.Fatal("catalog gate preceded current authority or lost its bounded context")
				}
				f.assertNoResourceWork(t)
				return nil
			})
			if err != nil || out.Status != 200 || out.ContentType != "application/scim+json" || out.ETag != "" || out.Location != "" || !bytes.Equal(out.Body, oracle.Body) || gateCalls != 1 {
				t.Fatal("admitted catalog diverged from its existing combined renderer", err)
			}
			doc := object(t, out.Body)
			switch request.Operation {
			case scim.SchemaGet:
				assertSchemas(t, doc, "urn:ietf:params:scim:schemas:core:2.0:Schema")
				if doc["id"] != request.ResourceID {
					t.Fatal("Schema lookup lost its literal identifier")
				}
			case scim.ResourceTypeGet:
				assertSchemas(t, doc, "urn:ietf:params:scim:schemas:core:2.0:ResourceType")
				if doc["id"] != request.ResourceID || doc["schema"] != map[string]string{"User": userURN, "Group": groupURN}[request.ResourceID] || doc["endpoint"] != "/"+request.ResourceID+"s" {
					t.Fatal("ResourceType lookup no longer describes the selected owner")
				}
				for _, raw := range doc["schemaExtensions"].([]any) {
					extension := raw.(map[string]any)
					if len(extension) != 2 || extension["schema"] == nil || extension["required"] != false {
						t.Fatal("extension discovery lost the exact RFC object shape")
					}
				}
			default:
				assertSchemas(t, doc, "urn:ietf:params:scim:api:messages:2.0:ListResponse")
				want := 6
				if request.Operation == scim.ResourceTypesList {
					want = 2
				}
				resources := doc["Resources"].([]any)
				if doc["totalResults"] != float64(want) || doc["itemsPerPage"] != float64(want) || doc["startIndex"] != float64(1) || len(resources) != want {
					t.Fatal("catalog collection lost exact combined totals or deduplication")
				}
			}
			f.assertNoResourceWork(t)
		})
	}
}

func TestCombinedAdmittedDiscoveryRejectsBeforeGate(t *testing.T) {
	zero := 0
	for _, tc := range []struct {
		name                    string
		change                  func(*scim.Request)
		deny, canceled, nilGate bool
		status                  int
	}{
		{name: "unknown bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unknown") }, status: 401},
		{name: "invalid bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("invalid bearer") }, status: 401},
		{name: "expired bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("expired") }, status: 401},
		{name: "unowned bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unowned") }, status: 401},
		{name: "policy denied", deny: true, status: 403},
		{name: "canceled", canceled: true, status: 503},
		{name: "missing gate", nilGate: true, status: 503},
		{name: "body", change: func(r *scim.Request) { r.Body = []byte(`{}`); r.ContentType = "application/scim+json" }, status: 400},
		{name: "conditional", change: func(r *scim.Request) { r.IfMatch = "selected-version" }, status: 400},
		{name: "client key", change: func(r *scim.Request) { r.IdempotencyKey = "client-key" }, status: 400},
		{name: "filter", change: func(r *scim.Request) { r.Query.Filter = "userName pr" }, status: 400},
		{name: "sort path", change: func(r *scim.Request) { r.Query.SortBy = "id" }, status: 400},
		{name: "sort order", change: func(r *scim.Request) { r.Query.SortOrder = "ascending" }, status: 400},
		{name: "start index", change: func(r *scim.Request) { r.Query.StartIndex = 1 }, status: 400},
		{name: "explicit zero count", change: func(r *scim.Request) { r.Query.Count = &zero }, status: 400},
		{name: "attributes", change: func(r *scim.Request) { r.Query.Attributes = "id" }, status: 400},
		{name: "excluded attributes", change: func(r *scim.Request) { r.Query.ExcludedAttributes = "name" }, status: 400},
		{name: "collection target", change: func(r *scim.Request) { r.Operation = scim.SchemasList }, status: 400},
		{name: "empty document target", change: func(r *scim.Request) { r.ResourceID = "" }, status: 400},
		{name: "malformed schema target", change: func(r *scim.Request) { r.ResourceID = "not a schema" }, status: 400},
		{name: "invalid UTF8 target", change: func(r *scim.Request) { r.ResourceID = "urn:example:\xff" }, status: 400},
		{name: "oversized target", change: func(r *scim.Request) { r.ResourceID = strings.Repeat("x", scim.DefaultLimits().StringBytes+1) }, status: 400},
		{name: "unsupported encoding", change: func(r *scim.Request) { r.ContentEncoding = "gzip" }, status: 415},
		{name: "ServiceProviderConfig", change: func(r *scim.Request) { r.Operation = scim.ServiceProviderConfig }, status: 501},
		{name: "Bulk", change: func(r *scim.Request) { r.Operation = scim.Bulk }, status: 501},
		{name: "User list", change: func(r *scim.Request) { r.Operation = scim.UserList }, status: 501},
		{name: "Group get", change: func(r *scim.Request) { r.Operation = scim.GroupGet }, status: 501},
		{name: "root search", change: func(r *scim.Request) { r.Operation = scim.Search }, status: 501},
		{name: "write", change: func(r *scim.Request) { r.Operation = scim.UserCreate }, status: 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			if tc.deny {
				f.config.Authorizer = &protocolAuthorizer{err: errors.New("private discovery policy diagnostic")}
				f.reset(t)
			}
			request := combinedRequest(scim.Request{Operation: scim.SchemaGet, ResourceID: userURN})
			if tc.change != nil {
				tc.change(&request)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			calls := 0
			var gate func(context.Context) *scim.Error
			if !tc.nilGate {
				gate = func(context.Context) *scim.Error { calls++; return nil }
			}
			out, err := f.service.ExecuteAdmittedDiscovery(ctx, request, gate)
			assertProtocolError(t, out, err, tc.status, "")
			assertEmptyDiscoveryResponse(t, out)
			if calls != 0 {
				t.Fatal("rejected discovery consumed protocol admission")
			}
			f.assertNoResourceWork(t)
		})
	}
	for _, service := range []*scim.CombinedService{nil, new(scim.CombinedService)} {
		out, err := service.ExecuteAdmittedDiscovery(context.Background(), combinedRequest(scim.Request{Operation: scim.SchemasList}), func(context.Context) *scim.Error { t.Fatal("inactive service invoked gate"); return nil })
		assertProtocolError(t, out, err, 503, "")
	}
}

func TestCombinedAdmittedDiscoveryChargesUnknownLiteralIDsBeforeLookup(t *testing.T) {
	for _, request := range []scim.Request{{Operation: scim.SchemaGet, ResourceID: "urn:example:unknown"}, {Operation: scim.SchemaGet, ResourceID: strings.ToLower(userURN)}, {Operation: scim.ResourceTypeGet, ResourceID: "Unknown"}, {Operation: scim.ResourceTypeGet, ResourceID: "user"}} {
		t.Run(string(request.Operation)+"/"+request.ResourceID, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			for _, deny := range []bool{false, true} {
				calls := 0
				out, err := f.service.ExecuteAdmittedDiscovery(context.Background(), combinedRequest(request), func(context.Context) *scim.Error {
					calls++
					if deny {
						return scim.NewRateLimitedError(time.Second)
					}
					return nil
				})
				status := 404
				if deny {
					status = 429
				}
				assertProtocolError(t, out, err, status, "")
				assertEmptyDiscoveryResponse(t, out)
				if calls != 1 {
					t.Fatal("structurally valid unknown literal ID bypassed admission")
				}
			}
			f.assertNoResourceWork(t)
		})
	}
}

func TestCombinedAdmittedDiscoveryNormalizesGateDenials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gate   func(context.Context) *scim.Error
		status int
		retry  uint32
	}{
		{"policy", func(context.Context) *scim.Error { return scim.NewError(403, "") }, 403, 0},
		{"quota", func(context.Context) *scim.Error { return scim.NewRateLimitedError(1250 * time.Millisecond) }, 429, 2},
		{"quota without retry", func(context.Context) *scim.Error { return scim.NewError(429, "") }, 503, 0},
		{"unavailable", func(context.Context) *scim.Error { return scim.NewError(503, "") }, 503, 0},
		{"unsupported", func(context.Context) *scim.Error { return scim.NewError(404, "") }, 503, 0},
		{"typed error", func(context.Context) *scim.Error { return scim.NewError(400, "invalidValue") }, 503, 0},
		{"panic", func(context.Context) *scim.Error { panic("private discovery gate diagnostic") }, 503, 0},
	} {
		for _, op := range []scim.Operation{scim.SchemasList, scim.ResourceTypesList, scim.SchemaGet, scim.ResourceTypeGet} {
			t.Run(string(op)+"/"+tc.name, func(t *testing.T) {
				f := newAdmittedDiscoveryFixture(t)
				id := ""
				if op == scim.SchemaGet {
					id = userURN
				}
				if op == scim.ResourceTypeGet {
					id = "User"
				}
				calls := 0
				out, err := f.service.ExecuteAdmittedDiscovery(context.Background(), combinedRequest(scim.Request{Operation: op, ResourceID: id}), func(ctx context.Context) *scim.Error { calls++; return tc.gate(ctx) })
				denial := assertProtocolError(t, out, err, tc.status, "")
				assertEmptyDiscoveryResponse(t, out)
				if calls != 1 || denial.RetryAfterSeconds() != tc.retry || denial.SCIMType() != "" {
					t.Fatal("gate denial lost normalization or retry metadata")
				}
				f.assertNoResourceWork(t)
			})
		}
	}
}

func TestCombinedAdmittedDiscoveryRetainsOriginalBudgetAndDisclosureFence(t *testing.T) {
	for _, stage := range []string{"before gate", "gate expiry allow", "gate expiry deny", "gate expiry quota", "cancel allow", "cancel deny"} {
		t.Run(stage, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			now := fixtureNow.Add(19 * time.Second)
			f.config.Now = func() time.Time { return now }
			f.config.RequestTimeout = time.Minute
			if stage == "before gate" {
				f.config.Authorizer = combinedExpiringAuthorizer{advance: func() { now = fixtureNow.Add(20 * time.Second) }}
			}
			f.reset(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			out, err := f.service.ExecuteAdmittedDiscovery(ctx, combinedRequest(scim.Request{Operation: scim.SchemasList}), func(ctx context.Context) *scim.Error {
				calls++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > time.Second+100*time.Millisecond {
					t.Fatal("discovery gate renewed original authority")
				}
				if strings.HasPrefix(stage, "cancel") {
					cancel()
				} else {
					now = fixtureNow.Add(20 * time.Second)
				}
				if strings.HasSuffix(stage, "deny") {
					return scim.NewError(403, "")
				}
				if strings.HasSuffix(stage, "quota") {
					return scim.NewRateLimitedError(time.Second)
				}
				return nil
			})
			assertProtocolError(t, out, err, 503, "")
			assertEmptyDiscoveryResponse(t, out)
			wantCalls := 1
			if stage == "before gate" {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatal("expired authority reached the gate")
			}
			f.assertNoResourceWork(t)
		})
	}
	for _, earlier := range []string{"parent", "request"} {
		t.Run(earlier, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			bound := time.Now().Add(150 * time.Millisecond)
			ctx := context.Background()
			if earlier == "parent" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, bound)
				defer cancel()
			} else {
				f.config.RequestTimeout = 150 * time.Millisecond
				f.reset(t)
			}
			out, err := f.service.ExecuteAdmittedDiscovery(ctx, combinedRequest(scim.Request{Operation: scim.ResourceTypesList}), func(ctx context.Context) *scim.Error {
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(bound.Add(25*time.Millisecond)) {
					t.Fatal("discovery extended the earlier parent/request deadline")
				}
				return scim.NewError(403, "")
			})
			assertProtocolError(t, out, err, 403, "")
		})
	}
}

func TestCombinedAdmittedDiscoveryRejectsDescendantReentry(t *testing.T) {
	for _, nested := range []string{"ordinary", "admitted", "unselected", "missing gate", "nil service", "uninitialized service", "sibling Search"} {
		t.Run(nested, func(t *testing.T) {
			f := newAdmittedDiscoveryFixture(t)
			request := combinedRequest(scim.Request{Operation: scim.SchemasList})
			out, err := f.service.ExecuteAdmittedDiscovery(context.Background(), request, func(ctx context.Context) *scim.Error {
				child, cancel := context.WithCancel(ctx)
				defer cancel()
				gate := func(context.Context) *scim.Error { t.Fatal("nested call invoked another gate"); return nil }
				var inner scim.Response
				var innerErr error
				switch nested {
				case "ordinary":
					inner, innerErr = f.service.Execute(child, request)
				case "admitted":
					inner, innerErr = f.service.ExecuteAdmittedDiscovery(child, request, gate)
				case "unselected":
					inner, innerErr = f.service.ExecuteAdmittedDiscovery(child, combinedRequest(scim.Request{Operation: scim.ServiceProviderConfig}), gate)
				case "missing gate":
					inner, innerErr = f.service.ExecuteAdmittedDiscovery(child, request, nil)
				case "nil service":
					inner, innerErr = (*scim.CombinedService)(nil).ExecuteAdmittedDiscovery(child, request, gate)
				case "uninitialized service":
					inner, innerErr = new(scim.CombinedService).ExecuteAdmittedDiscovery(child, request, gate)
				case "sibling Search":
					inner, innerErr = f.service.ExecuteAdmittedSearch(child, combinedRequest(scim.Request{Operation: scim.Search}), gate)
				}
				assertProtocolError(t, inner, innerErr, 503, "")
				return nil
			})
			assertProtocolError(t, out, err, 503, "")
			assertEmptyDiscoveryResponse(t, out)
			f.assertNoResourceWork(t)
		})
	}
}

func TestCombinedAdmittedDiscoveryLeavesOrdinaryDiscoveryAndSiblingsUnchanged(t *testing.T) {
	f := newAdmittedDiscoveryFixture(t)
	request := combinedRequest(scim.Request{Operation: scim.SchemasList, ResourceID: "ordinary-ignored", IdempotencyKey: "ordinary-key", IfMatch: "ordinary-version", Query: scim.Query{Filter: "ordinary-ignored"}})
	before, err := f.service.Execute(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.service.ExecuteAdmittedDiscovery(context.Background(), request, func(context.Context) *scim.Error { t.Fatal("invalid profile invoked gate"); return nil })
	assertProtocolError(t, out, err, 400, "")
	after, err := f.service.Execute(context.Background(), request)
	if err != nil || !bytes.Equal(before.Body, after.Body) {
		t.Fatal("admission changed ordinary discovery", err)
	}
	config := combinedCall(t, f.service, scim.Request{Operation: scim.ServiceProviderConfig})
	if object(t, config.Body)["bulk"].(map[string]any)["supported"] != false {
		t.Fatal("catalog admission enabled Bulk discovery")
	}
	out, err = f.service.Execute(context.Background(), combinedRequest(scim.Request{Operation: scim.Bulk}))
	assertProtocolError(t, out, err, 501, "")
	f.assertNoResourceWork(t)
}
