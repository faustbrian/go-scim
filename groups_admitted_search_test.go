package scim_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func admittedGroupSearchRequest() scim.Request {
	return scim.Request{
		Operation: scim.GroupSearch, Credential: authentication.NewBearerCredential("fixture-connection"), ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName sw \"Selected\"","sortBy":"displayName","startIndex":2,"count":1,"attributes":["displayName"]}`),
	}
}

func TestGroupsAdmittedSearchUsesScopedParsedSnapshotAfterOneGate(t *testing.T) {
	f, reads, clock := newAdmittedGroupReadFixture(t)
	f.addUser("search-member", "fixture-connection")
	selected := f.call(t, scim.GroupCreate, "", "", groupBody("Selected Zulu", `,"members":[{"value":"search-member"}]`))
	f.call(t, scim.GroupCreate, "", "", groupBody("Selected Alpha", ""))
	f.call(t, scim.GroupCreate, "", "", groupBody("Other", ""))
	foreign := admittedGroupSearchRequest()
	foreign.Operation, foreign.Credential = scim.GroupCreate, authentication.NewBearerCredential("fixture-other-connection")
	foreign.Body = []byte(groupBody("Selected Foreign", ""))
	originalConnection := clock.connection
	clock.connection.Scope.ConnectionID = "connection-b"
	f.execute(t, foreign)
	clock.connection = originalConnection
	request := admittedGroupSearchRequest()
	request.Query = scim.Query{Filter: `displayName eq "Other"`, Attributes: "members"}
	oracle, err := f.service.Execute(context.Background(), request)
	if err != nil || oracle.Status != 200 {
		t.Fatal("ordinary Group SearchRequest oracle failed", err)
	}
	reads.snapshots, clock.policyCalls = 0, 0
	beforeWrites, calls := f.store.prepares, 0
	reads.beforeRead = func(ctx context.Context, scope scim.Scope) {
		if calls != 1 || scope != clock.connection.Scope || boundedFixtureContext(ctx) != nil {
			t.Fatal("Group search snapshot preceded admission or lost authenticated scope")
		}
	}
	out, err := f.service.ExecuteAdmittedSearch(context.Background(), request, func(ctx context.Context) *scim.Error {
		calls++
		if boundedFixtureContext(ctx) != nil || clock.policyCalls != 1 || reads.snapshots != 0 || reads.gets != 0 {
			t.Fatal("Group search gate preceded current authorization or followed resource IO")
		}
		return nil
	})
	if err != nil || out.Status != 200 || out.ContentType != oracle.ContentType || !bytes.Equal(out.Body, oracle.Body) || calls != 1 || reads.snapshots != 1 || reads.gets != 0 || f.store.prepares != beforeWrites {
		t.Fatal("admitted Group search diverged from existing SearchRequest snapshot", err)
	}
	doc := object(t, out.Body)
	resources := doc["Resources"].([]any)
	if doc["totalResults"] != float64(2) || doc["startIndex"] != float64(2) || doc["itemsPerPage"] != float64(1) || len(resources) != 1 {
		t.Fatal("Group search lost exact scoped filter/sort/pagination")
	}
	resource := resources[0].(map[string]any)
	if resource["id"] != object(t, selected.Body)["id"] || resource["displayName"] != "Selected Zulu" || resource["members"] != nil || resource["meta"].(map[string]any)["version"] != string(selected.ETag) {
		t.Fatal("Group search lost projection, identity or original version")
	}
	reads.beforeRead = nil
	ordinary, err := f.service.Execute(context.Background(), request)
	if err != nil || !bytes.Equal(ordinary.Body, oracle.Body) {
		t.Fatal("explicit Group search admission changed ordinary search", err)
	}
}

func TestGroupsAdmittedSearchRejectsBeforeGateAndStore(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		change                    func(*scim.Request)
		policy, canceled, nilGate bool
		status                    int
		kind                      string
	}{
		{name: "unknown bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unknown-fixture") }, status: 401},
		{name: "expired bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("expired") }, status: 401},
		{name: "unowned bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unowned") }, status: 401},
		{name: "operation denied", policy: true, status: 403},
		{name: "canceled parent", canceled: true, status: 503},
		{name: "missing gate", nilGate: true, status: 503},
		{name: "missing body", change: func(r *scim.Request) { r.Body = nil }, status: 400, kind: "invalidSyntax"},
		{name: "invalid envelope", change: func(r *scim.Request) { r.Body = []byte(`{"schemas":[]}`) }, status: 400, kind: "invalidValue"},
		{name: "duplicate fields", change: func(r *scim.Request) {
			r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":1,"Count":2}`)
		}, status: 400, kind: "invalidSyntax"},
		{name: "invalid filter", change: func(r *scim.Request) {
			r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName eq"}`)
		}, status: 400, kind: "invalidFilter"},
		{name: "User sort path", change: func(r *scim.Request) {
			r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"sortBy":"userName"}`)
		}, status: 400, kind: "invalidValue"},
		{name: "User projection path", change: func(r *scim.Request) {
			r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["userName"]}`)
		}, status: 400},
		{name: "Group get", change: func(r *scim.Request) { r.Operation = scim.GroupGet }, status: 501},
		{name: "Group list", change: func(r *scim.Request) { r.Operation = scim.GroupList }, status: 501},
		{name: "Group create", change: func(r *scim.Request) { r.Operation = scim.GroupCreate }, status: 501},
		{name: "User search", change: func(r *scim.Request) { r.Operation = scim.UserSearch }, status: 501},
		{name: "mixed search", change: func(r *scim.Request) { r.Operation = scim.Search }, status: 501},
		{name: "discovery", change: func(r *scim.Request) { r.Operation = scim.ServiceProviderConfig }, status: 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &protocolAuthorizer{}
			var reads *admittedGroupReadStore
			f := newGroupFixture(t, func(c *scim.GroupsConfig) {
				reads = &admittedGroupReadStore{GroupStore: c.Store}
				c.Store, c.Authorizer = reads, policy
			})
			request := admittedGroupSearchRequest()
			if tc.change != nil {
				tc.change(&request)
			}
			if tc.policy {
				policy.err = errors.New("private Group search policy diagnostic")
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
			out, err := f.service.ExecuteAdmittedSearch(ctx, request, gate)
			assertProtocolError(t, out, err, tc.status, tc.kind)
			if calls != 0 || reads.gets != 0 || reads.snapshots != 0 || f.store.prepares != 0 {
				t.Fatal("rejected Group search charged admission or reached resources/commands")
			}
		})
	}
	for _, service := range []*scim.GroupsService{nil, new(scim.GroupsService)} {
		out, err := service.ExecuteAdmittedSearch(context.Background(), admittedGroupSearchRequest(), func(context.Context) *scim.Error { t.Fatal("uninitialized service invoked gate"); return nil })
		assertProtocolError(t, out, err, 503, "")
	}
}

func TestGroupsAdmittedSearchRedactsDenialsBeforeSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		deny   func(context.Context) *scim.Error
		status int
		retry  uint32
	}{
		{name: "policy", deny: func(context.Context) *scim.Error { return scim.NewError(403, "") }, status: 403},
		{name: "quota", deny: func(context.Context) *scim.Error { return scim.NewRateLimitedError(1250 * time.Millisecond) }, status: 429, retry: 2},
		{name: "quota without retry", deny: func(context.Context) *scim.Error { return scim.NewError(429, "") }, status: 503},
		{name: "unsupported", deny: func(context.Context) *scim.Error { return scim.NewError(404, "") }, status: 503},
		{name: "unavailable", deny: func(context.Context) *scim.Error { return scim.NewError(503, "") }, status: 503},
		{name: "panic", deny: func(context.Context) *scim.Error { panic("private Group search gate diagnostic") }, status: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, reads, _ := newAdmittedGroupReadFixture(t)
			calls := 0
			out, err := f.service.ExecuteAdmittedSearch(context.Background(), admittedGroupSearchRequest(), func(ctx context.Context) *scim.Error { calls++; return tc.deny(ctx) })
			denied := assertProtocolError(t, out, err, tc.status, "")
			if calls != 1 || reads.gets != 0 || reads.snapshots != 0 || f.store.prepares != 0 || denied.RetryAfterSeconds() != tc.retry {
				t.Fatal("Group search gate denial reached resource IO or lost redacted retry semantics")
			}
		})
	}
}

func TestGroupsAdmittedSearchRetainsOriginalAuthorityAndDisclosureFence(t *testing.T) {
	for _, stage := range []string{"gate expiry", "gate cancellation", "late snapshot"} {
		t.Run(stage, func(t *testing.T) {
			f, reads, clock := newAdmittedGroupReadFixture(t)
			f.call(t, scim.GroupCreate, "", "", groupBody("Selected current", ""))
			clock.now = fixtureNow.Add(19 * time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage == "late snapshot" {
				reads.afterRead = func() { clock.now = clock.connection.AuthorityValidUntil }
			}
			calls := 0
			out, err := f.service.ExecuteAdmittedSearch(ctx, admittedGroupSearchRequest(), func(ctx context.Context) *scim.Error {
				calls++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > time.Second+100*time.Millisecond {
					t.Fatal("Group search renewed original authority budget")
				}
				if stage == "gate expiry" {
					clock.now = clock.connection.AuthorityValidUntil
				}
				if stage == "gate cancellation" {
					cancel()
					return scim.NewError(403, "")
				}
				return nil
			})
			assertProtocolError(t, out, err, 503, "")
			wantReads := 0
			if stage == "late snapshot" {
				wantReads = 1
			}
			if calls != 1 || reads.snapshots != wantReads || reads.gets != 0 {
				t.Fatal("expired Group search crossed its disclosure fence")
			}
		})
	}
}

func TestGroupsAdmittedSearchRejectsDescendantReentryBeforePreflight(t *testing.T) {
	for _, nested := range []string{"search", "ordinary", "unselected", "missing gate", "nil service", "uninitialized service", "sibling User"} {
		t.Run(nested, func(t *testing.T) {
			f, reads, _ := newAdmittedGroupReadFixture(t)
			users := newProtocolFixture(t)
			calls := 0
			var inner scim.Response
			var innerErr error
			out, err := f.service.ExecuteAdmittedSearch(context.Background(), admittedGroupSearchRequest(), func(ctx context.Context) *scim.Error {
				calls++
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				request := admittedGroupSearchRequest()
				switch nested {
				case "ordinary":
					inner, innerErr = f.service.Execute(ctx, request)
				case "sibling User":
					inner, innerErr = users.service.Execute(ctx, admittedReadRequest(scim.UserList))
				default:
					service := f.service
					gate := func(context.Context) *scim.Error { t.Fatal("reentry invoked nested gate"); return nil }
					if nested == "unselected" {
						request.Operation = scim.GroupList
					}
					if nested == "missing gate" {
						gate = nil
					}
					if nested == "nil service" {
						service = nil
					}
					if nested == "uninitialized service" {
						service = new(scim.GroupsService)
					}
					inner, innerErr = service.ExecuteAdmittedSearch(ctx, request, gate)
				}
				return nil
			})
			assertProtocolError(t, out, err, 503, "")
			assertProtocolError(t, inner, innerErr, 503, "")
			if calls != 1 || reads.snapshots != 0 || reads.gets != 0 || f.store.prepares != 0 {
				t.Fatal("ignored Group search reentry denial allowed resource IO")
			}
		})
	}
}
