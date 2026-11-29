package scim_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

type admittedRootSearchFixture struct {
	service    *scim.CombinedService
	config     scim.CombinedConfig
	stores     *combinedFixture
	root       *rootFixture
	users      *admittedReadStore
	groups     *admittedGroupReadStore
	snapshots  int
	beforeRead func(context.Context, scim.Connection, scim.SnapshotBudget)
	afterRead  func()
}

func newAdmittedRootSearchFixture(t *testing.T) *admittedRootSearchFixture {
	t.Helper()
	stores, config := newCombinedFixture(t)
	writer, err := scim.NewCombinedService(config)
	if err != nil {
		t.Fatal(err)
	}
	user := combinedCall(t, writer, scim.Request{Operation: scim.UserCreate, Body: []byte(fmt.Sprintf(`{"schemas":[%q],"userName":"root-admitted","displayName":"Zulu"}`, userURN))})
	userID := object(t, user.Body)["id"].(string)
	combinedCall(t, writer, scim.Request{Operation: scim.GroupCreate, Body: []byte(fmt.Sprintf(`{"schemas":[%q],"displayName":"Alpha","members":[{"value":%q}]}`, groupURN, userID))})
	foreign := combinedRequest(scim.Request{Operation: scim.UserCreate, Body: []byte(userBody("foreign-root-user", ""))})
	foreign.Credential = authentication.NewBearerCredential("fixture-other-connection")
	if _, err := writer.Execute(context.Background(), foreign); err != nil {
		t.Fatal(err)
	}
	f := &admittedRootSearchFixture{stores: stores, root: freezeRootFixture(t, stores)}
	f.users = &admittedReadStore{Store: config.UserStore}
	f.groups = &admittedGroupReadStore{GroupStore: config.GroupStore}
	config.UserStore, config.GroupStore = f.users, f.groups
	config.RootSnapshotter = rootReadFunc(func(ctx context.Context, connection scim.Connection, budget scim.SnapshotBudget) (scim.RootSnapshot, error) {
		f.snapshots++
		if f.beforeRead != nil {
			f.beforeRead(ctx, connection, budget)
		}
		snapshot, err := f.root.SnapshotRoot(ctx, connection, budget)
		if f.afterRead != nil {
			f.afterRead()
		}
		return snapshot, err
	})
	f.config = config
	f.resetService(t)
	return f
}

func (f *admittedRootSearchFixture) resetService(t *testing.T) {
	t.Helper()
	var err error
	f.service, err = scim.NewCombinedService(f.config)
	if err != nil {
		t.Fatal(err)
	}
}

func admittedRootSearchRequest(fields string) scim.Request {
	return combinedRequest(scim.Request{Operation: scim.Search, Body: rootSearchBody(fields)})
}

func (f *admittedRootSearchFixture) assertNoTypedReads(t *testing.T) {
	t.Helper()
	if f.users.gets != 0 || f.users.snapshots != 0 || f.groups.gets != 0 || f.groups.snapshots != 0 {
		t.Fatal("mixed Search composed typed resource reads")
	}
}

func TestCombinedAdmittedSearchUsesOneScopedMixedSnapshotAfterPlanning(t *testing.T) {
	f := newAdmittedRootSearchFixture(t)
	request := admittedRootSearchRequest(`"filter":"userName pr or members pr","sortBy":"displayName","startIndex":2,"count":1,"attributes":["` + userURN + `:displayName"]`)
	request.Query = scim.Query{Filter: `notDeclared pr`}
	oracle, err := f.service.Execute(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	f.snapshots = 0
	calls := 0
	f.beforeRead = func(ctx context.Context, connection scim.Connection, budget scim.SnapshotBudget) {
		if calls != 1 || boundedFixtureContext(ctx) != nil || connection.Scope != f.root.snapshot.Scope || budget.Resources != f.config.Limits.SnapshotResources || budget.Bytes != f.config.Limits.SnapshotBytes {
			t.Fatal("mixed snapshot lost original scope/budget or preceded admission")
		}
		if connection.AuthorityReadBeganAt != fixtureNow || connection.AuthorityValidUntil != fixtureNow.Add(20*time.Second) {
			t.Fatal("mixed read renewed original connection authority")
		}
	}
	out, err := f.service.ExecuteAdmittedSearch(context.Background(), request, func(ctx context.Context) *scim.Error {
		calls++
		if f.snapshots != 0 || boundedFixtureContext(ctx) != nil {
			t.Fatal("gate followed resource IO or lost its deadline")
		}
		return nil
	})
	if err != nil || out.Status != 200 || out.ContentType != oracle.ContentType || !bytes.Equal(out.Body, oracle.Body) || calls != 1 || f.snapshots != 1 {
		t.Fatal("admitted root Search diverged from ordinary mixed search", err)
	}
	f.assertNoTypedReads(t)
	doc := object(t, out.Body)
	resources := doc["Resources"].([]any)
	if doc["totalResults"] != float64(2) || doc["startIndex"] != float64(2) || doc["itemsPerPage"] != float64(1) || len(resources) != 1 {
		t.Fatal("mixed query lost global counts/page or included a foreign connection")
	}
	resource := resources[0].(map[string]any)
	if resource["displayName"] != "Zulu" || resource["userName"] != nil || resource["meta"].(map[string]any)["version"] == "" {
		t.Fatal("mixed query lost typed projection or version")
	}
	f.beforeRead = nil
	ordinary, err := f.service.Execute(context.Background(), request)
	if err != nil || !bytes.Equal(ordinary.Body, oracle.Body) || calls != 1 {
		t.Fatal("admission changed ordinary combined execution", err)
	}
}

func TestCombinedAdmittedSearchRejectsBeforeGateAndResources(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		change                            func(*scim.Request)
		policy, canceled, nilGate, noRoot bool
		status                            int
		kind                              string
	}{
		{name: "unknown bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unknown") }, status: 401},
		{name: "expired bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("expired") }, status: 401},
		{name: "unowned bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unowned") }, status: 401},
		{name: "operation denied", policy: true, status: 403},
		{name: "canceled", canceled: true, status: 503},
		{name: "missing gate", nilGate: true, status: 503},
		{name: "root not selected", noRoot: true, status: 501},
		{name: "missing body", change: func(r *scim.Request) { r.Body = nil }, status: 400, kind: "invalidSyntax"},
		{name: "invalid envelope", change: func(r *scim.Request) { r.Body = []byte(`{"schemas":[]}`) }, status: 400, kind: "invalidValue"},
		{name: "duplicate field", change: func(r *scim.Request) { r.Body = rootSearchBody(`"count":1,"Count":2`) }, status: 400, kind: "invalidSyntax"},
		{name: "invalid filter", change: func(r *scim.Request) { r.Body = rootSearchBody(`"filter":"members[value eq]"`) }, status: 400, kind: "invalidFilter"},
		{name: "invalid mixed filter path", change: func(r *scim.Request) { r.Body = rootSearchBody(`"filter":"notDeclared pr"`) }, status: 400, kind: "invalidFilter"},
		{name: "invalid sort", change: func(r *scim.Request) { r.Body = rootSearchBody(`"sortBy":"notDeclared"`) }, status: 400, kind: "invalidValue"},
		{name: "invalid projection", change: func(r *scim.Request) { r.Body = rootSearchBody(`"attributes":["notDeclared"]`) }, status: 400, kind: "invalidValue"},
		{name: "targeted root", change: func(r *scim.Request) { r.ResourceID = "selected" }, status: 400, kind: "invalidValue"},
		{name: "User search", change: func(r *scim.Request) { r.Operation = scim.UserSearch }, status: 501},
		{name: "Group search", change: func(r *scim.Request) { r.Operation = scim.GroupSearch }, status: 501},
		{name: "User list", change: func(r *scim.Request) { r.Operation = scim.UserList }, status: 501},
		{name: "Group list", change: func(r *scim.Request) { r.Operation = scim.GroupList }, status: 501},
		{name: "write", change: func(r *scim.Request) { r.Operation = scim.GroupCreate }, status: 501},
		{name: "discovery", change: func(r *scim.Request) { r.Operation = scim.ResourceTypesList }, status: 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmittedRootSearchFixture(t)
			if tc.policy {
				f.config.Authorizer = &protocolAuthorizer{err: errors.New("private root policy diagnostic")}
			}
			if tc.noRoot {
				f.config.RootSnapshotter = nil
			}
			f.resetService(t)
			request := admittedRootSearchRequest("")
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
			beforeUser, beforeGroup := f.stores.users.prepares, f.stores.groups.prepares
			out, err := f.service.ExecuteAdmittedSearch(ctx, request, gate)
			assertProtocolError(t, out, err, tc.status, tc.kind)
			if calls != 0 || f.snapshots != 0 || f.stores.users.prepares != beforeUser || f.stores.groups.prepares != beforeGroup {
				t.Fatal("rejected root search invoked admission or resource/command effects")
			}
			f.assertNoTypedReads(t)
		})
	}
	for _, service := range []*scim.CombinedService{nil, new(scim.CombinedService)} {
		out, err := service.ExecuteAdmittedSearch(context.Background(), admittedRootSearchRequest(""), func(context.Context) *scim.Error { t.Fatal("inactive service invoked gate"); return nil })
		assertProtocolError(t, out, err, 503, "")
	}
}

func TestCombinedAdmittedSearchRedactsGateDenialsWithoutSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gate   func(context.Context) *scim.Error
		status int
		retry  uint32
	}{
		{"policy", func(context.Context) *scim.Error { return scim.NewError(403, "") }, 403, 0},
		{"quota", func(context.Context) *scim.Error { return scim.NewRateLimitedError(1250 * time.Millisecond) }, 429, 2},
		{"quota without retry", func(context.Context) *scim.Error { return scim.NewError(429, "") }, 503, 0},
		{"unsupported", func(context.Context) *scim.Error { return scim.NewError(404, "") }, 503, 0},
		{"unavailable", func(context.Context) *scim.Error { return scim.NewError(503, "") }, 503, 0},
		{"panic", func(context.Context) *scim.Error { panic("private root gate diagnostic") }, 503, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmittedRootSearchFixture(t)
			calls := 0
			out, err := f.service.ExecuteAdmittedSearch(context.Background(), admittedRootSearchRequest(""), func(ctx context.Context) *scim.Error { calls++; return tc.gate(ctx) })
			denied := assertProtocolError(t, out, err, tc.status, "")
			if calls != 1 || f.snapshots != 0 || denied.RetryAfterSeconds() != tc.retry {
				t.Fatal("root gate denial reached a snapshot or lost safe retry metadata")
			}
			f.assertNoTypedReads(t)
		})
	}
}

func TestCombinedAdmittedSearchRetainsOriginalAuthorityAndDisclosureFence(t *testing.T) {
	for _, stage := range []string{"gate expiry", "gate cancellation", "late snapshot", "withdrawn policy"} {
		t.Run(stage, func(t *testing.T) {
			f := newAdmittedRootSearchFixture(t)
			now := fixtureNow.Add(19 * time.Second)
			f.config.Now = func() time.Time { return now }
			f.config.RequestTimeout = time.Minute
			policy := &protocolAuthorizer{}
			f.config.Authorizer = policy
			f.resetService(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage == "late snapshot" {
				f.afterRead = func() { now = fixtureNow.Add(20 * time.Second) }
			}
			if stage == "withdrawn policy" {
				f.afterRead = func() { policy.err = errors.New("private root policy withdrawal") }
			}
			calls := 0
			out, err := f.service.ExecuteAdmittedSearch(ctx, admittedRootSearchRequest(""), func(ctx context.Context) *scim.Error {
				calls++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > time.Second+100*time.Millisecond {
					t.Fatal("root gate renewed original authority")
				}
				if stage == "gate expiry" {
					now = fixtureNow.Add(20 * time.Second)
				}
				if stage == "gate cancellation" {
					cancel()
					return scim.NewError(403, "")
				}
				return nil
			})
			status, wantReads := 503, 0
			if stage == "late snapshot" || stage == "withdrawn policy" {
				wantReads = 1
			}
			if stage == "withdrawn policy" {
				status = 403
			}
			assertProtocolError(t, out, err, status, "")
			if calls != 1 || f.snapshots != wantReads {
				t.Fatal("expired or withdrawn root search crossed its disclosure fence")
			}
			f.assertNoTypedReads(t)
		})
	}
}

func TestCombinedAdmittedSearchRejectsDescendantReentryBeforePreflight(t *testing.T) {
	for _, nested := range []string{"search", "ordinary", "unselected", "missing gate", "nil service", "inactive service", "sibling User", "sibling Group"} {
		t.Run(nested, func(t *testing.T) {
			f := newAdmittedRootSearchFixture(t)
			users := newProtocolFixture(t)
			groups := newGroupFixture(t, nil)
			calls := 0
			var inner scim.Response
			var innerErr error
			out, err := f.service.ExecuteAdmittedSearch(context.Background(), admittedRootSearchRequest(""), func(ctx context.Context) *scim.Error {
				calls++
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				request := admittedRootSearchRequest("")
				switch nested {
				case "ordinary":
					inner, innerErr = f.service.Execute(ctx, request)
				case "sibling User":
					inner, innerErr = users.service.Execute(ctx, combinedRequest(scim.Request{Operation: scim.UserList}))
				case "sibling Group":
					inner, innerErr = groups.service.Execute(ctx, combinedRequest(scim.Request{Operation: scim.GroupList}))
				default:
					service := f.service
					gate := func(context.Context) *scim.Error { t.Fatal("nested root gate invoked"); return nil }
					if nested == "unselected" {
						request.Operation = scim.GroupList
					}
					if nested == "missing gate" {
						gate = nil
					}
					if nested == "nil service" {
						service = nil
					}
					if nested == "inactive service" {
						service = new(scim.CombinedService)
					}
					inner, innerErr = service.ExecuteAdmittedSearch(ctx, request, gate)
				}
				return nil
			})
			assertProtocolError(t, out, err, 503, "")
			assertProtocolError(t, inner, innerErr, 503, "")
			if calls != 1 || f.snapshots != 0 || len(users.store.resources) != 0 || len(groups.store.resources) != 0 {
				t.Fatal("ignored root reentry denial allowed resource IO")
			}
			f.assertNoTypedReads(t)
		})
	}
}

func TestCombinedAdmittedSearchRetainsTypedAndDiscoveryPaths(t *testing.T) {
	f := newAdmittedRootSearchFixture(t)
	calls := 0
	_, err := f.service.ExecuteAdmittedSearch(context.Background(), admittedRootSearchRequest(""), func(context.Context) *scim.Error { calls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []scim.Operation{scim.UserSearch, scim.GroupSearch, scim.ResourceTypesList} {
		request := combinedRequest(scim.Request{Operation: operation})
		wantTotal := 2
		if operation != scim.ResourceTypesList {
			request = admittedRootSearchRequest("")
			request.Operation = operation
			wantTotal = 1
		}
		out, err := f.service.Execute(context.Background(), request)
		if err != nil || out.Status != 200 || object(t, out.Body)["totalResults"] != float64(wantTotal) {
			t.Fatal("root admission changed typed search or combined discovery", err)
		}
	}
	if calls != 1 || f.snapshots != 1 || f.users.snapshots != 1 || f.groups.snapshots != 1 {
		t.Fatal("ordinary siblings used mixed root admission or storage")
	}
	users := newProtocolFixture(t)
	groups := newGroupFixture(t, nil)
	for _, operation := range []scim.Operation{scim.UserSearch, scim.GroupSearch} {
		request := admittedRootSearchRequest("")
		request.Operation = operation
		gate := func(context.Context) *scim.Error { calls++; return nil }
		var out scim.Response
		if operation == scim.UserSearch {
			out, err = users.service.ExecuteAdmittedSearch(context.Background(), request, gate)
		} else {
			out, err = groups.service.ExecuteAdmittedSearch(context.Background(), request, gate)
		}
		if err != nil || out.Status != 200 || object(t, out.Body)["totalResults"] != float64(0) {
			t.Fatal("root admission changed typed admitted search", err)
		}
	}
	if calls != 3 || f.snapshots != 1 {
		t.Fatal("typed admitted searches changed mixed gate or snapshot ownership")
	}
}
