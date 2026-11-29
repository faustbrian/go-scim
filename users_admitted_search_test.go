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

func admittedUserSearchRequest() scim.Request {
	return scim.Request{
		Operation: scim.UserSearch, Credential: authentication.NewBearerCredential("fixture-connection"), ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName sw \"search-admitted-\"","sortBy":"userName","sortOrder":"descending","startIndex":2,"count":1,"attributes":["userName"]}`),
	}
}

func TestUsersAdmittedSearchUsesParsedSearchAndReadsAfterOneGate(t *testing.T) {
	var reads *admittedReadStore
	f := configuredProtocolFixture(t, func(c *scim.Config) {
		reads = &admittedReadStore{Store: c.Store}
		c.Store = reads
	})
	for _, name := range []string{"search-admitted-charlie", "search-admitted-alpha", "search-admitted-bravo"} {
		f.call(t, scim.UserCreate, "", "", userBody(name, `,"externalId":"not-projected"`))
	}
	request := admittedUserSearchRequest()
	oracle, err := f.service.Execute(context.Background(), request)
	if err != nil || oracle.Status != 200 {
		t.Fatal("ordinary SearchRequest oracle failed", err)
	}
	reads.snapshots = 0
	beforeWrites := f.store.prepares
	calls := 0
	reads.beforeRead = func(context.Context) {
		if calls != 1 {
			t.Fatal("search snapshot did not follow exactly one allowed gate")
		}
	}
	out, err := f.service.ExecuteAdmittedSearch(context.Background(), request, func(ctx context.Context) *scim.Error {
		calls++
		if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || reads.gets != 0 || reads.snapshots != 0 {
			t.Fatal("search gate lost its original budget or followed resource IO")
		}
		return nil
	})
	if err != nil || out.Status != 200 || out.ContentType != oracle.ContentType || !bytes.Equal(out.Body, oracle.Body) || calls != 1 || reads.snapshots != 1 || reads.gets != 0 || f.store.prepares != beforeWrites {
		t.Fatal("admitted search diverged from parsed filter/sort/page/projection oracle", err)
	}
	doc := object(t, out.Body)
	resources := doc["Resources"].([]any)
	if doc["totalResults"] != float64(3) || doc["startIndex"] != float64(2) || doc["itemsPerPage"] != float64(1) || len(resources) != 1 || resources[0].(map[string]any)["userName"] != "search-admitted-bravo" || resources[0].(map[string]any)["externalId"] != nil {
		t.Fatal("admitted search ignored the SearchRequest selection")
	}
	reads.beforeRead = nil
	denied, err := f.service.ExecuteAdmittedSearch(context.Background(), request, func(context.Context) *scim.Error { return scim.NewError(403, "") })
	assertProtocolError(t, denied, err, 403, "")
	ordinary, err := f.service.Execute(context.Background(), request)
	if err != nil || !bytes.Equal(ordinary.Body, oracle.Body) {
		t.Fatal("explicit admitted search changed ordinary search", err)
	}
}

func TestUsersAdmittedSearchRejectsBeforeGateAndRead(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		change                      func(*scim.Request)
		denyPolicy, cancel, nilGate bool
		status                      int
		kind                        string
	}{
		{name: "unknown bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unknown-fixture") }, status: 401},
		{name: "expired bearer", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("expired") }, status: 401},
		{name: "unowned connection", change: func(r *scim.Request) { r.Credential = authentication.NewBearerCredential("unowned") }, status: 401},
		{name: "operation denied", denyPolicy: true, status: 403},
		{name: "canceled parent", cancel: true, status: 503},
		{name: "missing gate", nilGate: true, status: 503},
		{name: "missing body", change: func(r *scim.Request) { r.Body = nil }, status: 400, kind: "invalidSyntax"},
		{name: "bad envelope", change: func(r *scim.Request) { r.Body = []byte(`{"schemas":[],"filter":"userName pr"}`) }, status: 400, kind: "invalidValue"},
		{name: "invalid filter", change: func(r *scim.Request) {
			r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName eq"}`)
		}, status: 400, kind: "invalidFilter"},
		{name: "invalid projection", change: func(r *scim.Request) {
			r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["password"]}`)
		}, status: 400},
		{name: "list unselected", change: func(r *scim.Request) { r.Operation = scim.UserList }, status: 501},
		{name: "get unselected", change: func(r *scim.Request) { r.Operation = scim.UserGet }, status: 501},
		{name: "mixed search unselected", change: func(r *scim.Request) { r.Operation = scim.Search }, status: 501},
		{name: "group search unselected", change: func(r *scim.Request) { r.Operation = scim.GroupSearch }, status: 501},
		{name: "write unselected", change: func(r *scim.Request) { r.Operation = scim.UserCreate }, status: 501},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads *admittedReadStore
			f := configuredProtocolFixture(t, func(c *scim.Config) { reads = &admittedReadStore{Store: c.Store}; c.Store = reads })
			request := admittedUserSearchRequest()
			if tc.change != nil {
				tc.change(&request)
			}
			if tc.denyPolicy {
				f.authorizer.err = errors.New("private search authorization diagnostic")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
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
				t.Fatal("unadmitted search reached gate, resource IO or commands")
			}
		})
	}
}

func TestUsersAdmittedSearchRedactsGateDenialsBeforeRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		deny   func(context.Context) *scim.Error
		status int
		retry  uint32
	}{
		{name: "quota", deny: func(context.Context) *scim.Error { return scim.NewRateLimitedError(1250 * time.Millisecond) }, status: 429, retry: 2},
		{name: "policy", deny: func(context.Context) *scim.Error { return scim.NewError(403, "") }, status: 403},
		{name: "unavailable", deny: func(context.Context) *scim.Error { return scim.NewError(503, "") }, status: 503},
		{name: "unknown retry", deny: func(context.Context) *scim.Error { return scim.NewError(429, "") }, status: 503},
		{name: "unsupported denial", deny: func(context.Context) *scim.Error { return scim.NewError(404, "") }, status: 503},
		{name: "panic", deny: func(context.Context) *scim.Error { panic("private search gate diagnostic") }, status: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads *admittedReadStore
			f := configuredProtocolFixture(t, func(c *scim.Config) { reads = &admittedReadStore{Store: c.Store}; c.Store = reads })
			calls := 0
			out, err := f.service.ExecuteAdmittedSearch(context.Background(), admittedUserSearchRequest(), func(ctx context.Context) *scim.Error { calls++; return tc.deny(ctx) })
			denied := assertProtocolError(t, out, err, tc.status, "")
			if calls != 1 || reads.gets != 0 || reads.snapshots != 0 || f.store.prepares != 0 || denied.RetryAfterSeconds() != tc.retry {
				t.Fatal("search gate denial disclosed data, reached read or lost retry semantics")
			}
		})
	}
}

func TestUsersAdmittedSearchPreservesOriginalDeadlinesAndDisclosureFence(t *testing.T) {
	for _, stage := range []string{"gate-expiry", "snapshot-expiry", "gate-cancellation"} {
		t.Run(stage, func(t *testing.T) {
			f, clock := newFreshnessFixture(t)
			f.call(t, scim.UserCreate, "", "", userBody("search-admitted-current", ""))
			clock.visits = make(map[string]int)
			clock.now = fixtureNow.Add(19 * time.Second)
			if stage == "snapshot-expiry" {
				clock.advanceAt, clock.advanceTo = "snapshot", clock.connection.AuthorityValidUntil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			out, err := f.service.ExecuteAdmittedSearch(ctx, admittedUserSearchRequest(), func(ctx context.Context) *scim.Error {
				calls++
				deadline, bounded := ctx.Deadline()
				if !bounded || time.Until(deadline) > time.Second+100*time.Millisecond {
					t.Fatal("search gate renewed original authority budget")
				}
				if stage == "gate-expiry" {
					clock.now = clock.connection.AuthorityValidUntil
				}
				if stage == "gate-cancellation" {
					cancel()
					return scim.NewError(403, "")
				}
				return nil
			})
			assertProtocolError(t, out, err, 503, "")
			wantReads := 0
			if stage == "snapshot-expiry" {
				wantReads = 1
			}
			if calls != 1 || clock.visits["snapshot"] != wantReads || clock.visits["get"] != 0 {
				t.Fatal("expired or canceled search disclosed or crossed its read boundary")
			}
		})
	}
}
