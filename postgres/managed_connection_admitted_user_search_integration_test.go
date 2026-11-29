//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionAdmittedUserSearchUsesIssuedBearerAndScopedPrimary(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	connection, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "admitted-search-provider", "admitted-search-create"))
	if err != nil || connection.Bearer.Token() == "" {
		t.Fatal("issue actual managed search bearer", err)
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "admitted-search-sibling", "admitted-search-sibling-create"))
	if err != nil {
		t.Fatal(err)
	}
	wantID := ""
	for _, name := range []string{"admitted-search-charlie", "admitted-search-alpha", "admitted-search-bravo"} {
		created, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + name + `","externalId":"not-projected"}`)})
		if err != nil || created.Status != 201 {
			t.Fatal("create actual scoped native search user", err)
		}
		if name == "admitted-search-bravo" {
			wantID = parseNativeUser(t, created).ID
		}
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: sibling.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"admitted-search-bravo-sibling"}`)}); err != nil || out.Status != 201 {
		t.Fatal("seed foreign connection's matching search user", err)
	}
	request := scim.Request{Operation: scim.UserSearch, Credential: connection.Bearer, ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName sw \"admitted-search-\"","sortBy":"userName","sortOrder":"descending","startIndex":2,"count":1,"attributes":["userName"]}`)}
	calls := 0
	gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		calls++
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || !bounded || !deadline.After(time.Now()) || time.Until(deadline) > f.config.MaximumDuration || client.ID != f.config.ActorID || client.TenantID != f.tenant {
			t.Error("search gate did not receive bounded configured native client and tenant")
			return scim.NewError(503, "")
		}
		return nil
	}
	t.Run("invalid authority and syntax never charge", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			change func(*scim.Request)
			status int
		}{
			{name: "unknown bearer", change: func(r *scim.Request) {
				r.Credential = authentication.NewBearerCredential("not-an-issued-managed-bearer")
			}, status: 401},
			{name: "malformed envelope", change: func(r *scim.Request) { r.Body = []byte(`{"schemas":[],"filter":"userName pr"}`) }, status: 400},
			{name: "malformed filter", change: func(r *scim.Request) {
				r.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName eq"}`)
			}, status: 400},
			{name: "mixed search", change: func(r *scim.Request) { r.Operation = scim.Search }, status: 501},
			{name: "group search", change: func(r *scim.Request) { r.Operation = scim.GroupSearch }, status: 501},
			{name: "list", change: func(r *scim.Request) { r.Operation = scim.UserList }, status: 501},
		} {
			t.Run(tc.name, func(t *testing.T) {
				changed := request
				tc.change(&changed)
				out, err := service.ExecuteManagedAdmittedUserSearch(f.ctx, f.tenant, changed, gate)
				assertManagedReadDenial(t, out, err, tc.status)
				if calls != 0 {
					t.Fatal("invalid search reached quota admission")
				}
			})
		}
		out, err := service.ExecuteManagedAdmittedUserSearch(f.ctx, "AAAAAAAAAAAAAAAAAAAAAQ", request, gate)
		assertManagedReadDenial(t, out, err, 401)
		f.deny.Store(true)
		out, err = service.ExecuteManagedAdmittedUserSearch(f.ctx, f.tenant, request, gate)
		f.deny.Store(false)
		assertManagedReadDenial(t, out, err, 403)
		out, err = service.ExecuteManagedAdmittedUserSearch(f.ctx, f.tenant, request, nil)
		assertManagedReadDenial(t, out, err, 503)
		if calls != 0 {
			t.Fatal("foreign, denied or uncomposed search charged quota")
		}
	})
	t.Run("quota denial precedes actual primary resource read", func(t *testing.T) {
		locked, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer locked.Rollback(f.ctx)
		if _, err := locked.Exec(f.ctx, `LOCK TABLE scim.users IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		defer cancel()
		out, err := service.ExecuteManagedAdmittedUserSearch(ctx, f.tenant, request, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			if denied := gate(ctx, client); denied != nil {
				return denied
			}
			return scim.NewRateLimitedError(1250 * time.Millisecond)
		})
		assertManagedReadDenial(t, out, err, 429)
		var denied *scim.Error
		if !errors.As(err, &denied) || denied.RetryAfterSeconds() != 2 || calls != 1 {
			t.Fatal("quota denial blocked on resource read, lost retry delay or charged repeatedly")
		}
	})
	t.Run("allowed search uses exact scoped primary snapshot", func(t *testing.T) {
		out, err := service.ExecuteManagedAdmittedUserSearch(f.ctx, f.tenant, request, gate)
		var page struct {
			TotalResults, StartIndex, ItemsPerPage int
			Resources                              []struct {
				ID, UserName, ExternalID string
				Meta                     struct{ Version string }
			}
		}
		if err != nil || out.Status != 200 || json.Unmarshal(out.Body, &page) != nil || page.TotalResults != 3 || page.StartIndex != 2 || page.ItemsPerPage != 1 || len(page.Resources) != 1 || page.Resources[0].ID != wantID || page.Resources[0].UserName != "admitted-search-bravo" || page.Resources[0].ExternalID != "" || page.Resources[0].Meta.Version == "" || calls != 2 {
			t.Fatal("admitted search changed filter, sort, pagination, projection or connection scope", err)
		}
	})
	t.Run("gate cancellation withholds the selected denial", func(t *testing.T) {
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		out, err := service.ExecuteManagedAdmittedUserSearch(ctx, f.tenant, request, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
			if denied := gate(ctx, client); denied != nil {
				return denied
			}
			cancel()
			return scim.NewError(403, "")
		})
		assertManagedReadDenial(t, out, err, 503)
		if calls != 3 {
			t.Fatal("canceled search charged more than once")
		}
	})
	t.Run("withdrawn bearer cannot search or charge", func(t *testing.T) {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='revoked' WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(connection.Connection.Scope().ProviderConnectionID)); err != nil {
			t.Fatal(err)
		}
		out, err := service.ExecuteManagedAdmittedUserSearch(f.ctx, f.tenant, request, gate)
		assertManagedReadDenial(t, out, err, 401)
		if calls != 3 {
			t.Fatal("withdrawn bearer charged search quota")
		}
	})
}
