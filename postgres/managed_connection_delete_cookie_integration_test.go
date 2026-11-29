//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeleteCookieRequiresStoredSynchronizer(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-delete", "cookie-delete-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	for _, invalid := range [][]session.CSRFKey{nil, {{}}, {key, key}} {
		if deleter, err := NewManagedConnectionCookieDeleter(service, invalid); err == nil || deleter != nil {
			t.Fatal("invalid retained synchronizer keys were accepted")
		}
	}
	retained := []session.CSRFKey{key}
	deleter, err := NewManagedConnectionCookieDeleter(service, retained)
	if err != nil {
		t.Fatal(err)
	}
	retained[0] = session.CSRFKey{}
	request := ConnectionDeleteRequest{Authentication: auth, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := session.NewCSRFKey(key.Version(), []byte("managed-delete-cookie-wrong-named-key"))
	if err != nil {
		t.Fatal(err)
	}
	unknownKey, err := session.NewCSRFKey(key.Version()+1, []byte("managed-delete-cookie-unknown-version"))
	if err != nil {
		t.Fatal(err)
	}
	wrongNamed, err := NewManagedConnectionCookieDeleter(service, []session.CSRFKey{wrongKey, unknownKey})
	if err != nil {
		t.Fatal(err)
	}
	unknownNamed, err := NewManagedConnectionCookieDeleter(service, []session.CSRFKey{unknownKey})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		deleter *ManagedConnectionCookieDeleter
		token   session.CSRFToken
	}{
		{name: "missing synchronizer", deleter: deleter},
		{name: "wrong synchronizer", deleter: deleter, token: wrong},
		{name: "wrong named key", deleter: wrongNamed, token: token},
		{name: "unknown named key", deleter: unknownNamed, token: token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if actor, err := tc.deleter.ConnectionDeleteCookieRateActor(f.ctx, auth, tc.token); err == nil || actor != "" {
				t.Fatal("invalid synchronizer acquired deletion quota actor", err)
			}
			if out, err := tc.deleter.ConnectionDeleteCookie(f.ctx, request, tc.token); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
				t.Fatal("invalid synchronizer disclosed or admitted deletion", err)
			}
			assertManagedCookieDeleteOriginals(t, f, 0)
			if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
				t.Fatal("denied cookie deletion withdrew the managed bearer", err)
			}
		})
	}
	if actor, err := deleter.ConnectionDeleteCookieRateActor(f.ctx, auth, token); err != nil || actor != f.actor {
		t.Fatal("current stored cookie synchronizer did not resolve deletion actor", err)
	}
	assertManagedCookieDeleteOriginals(t, f, 0)
	result, err := deleter.ConnectionDeleteCookie(f.ctx, request, token)
	if err != nil || result.Validate() != nil || !result.Deletion.LocalAuthorityDenied ||
		result.Deletion.Cascade.Status != organization.CascadeDeletionPending || result.Deletion.Cascade.Generation != 1 {
		t.Fatal("issued cookie did not commit a pending deletion with immediate local denial", err)
	}
	var original bool
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(
 SELECT 1 FROM scim.connections c JOIN scim.connection_delete_cascades d
 USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.connection_id=$2 AND c.version=2 AND c.state='deletion-pending'
 AND d.cascade_id=$3 AND d.generation=1 AND d.aggregate_version=2 AND d.state='pending')`,
		string(f.tenant), string(request.Selector.ConnectionID), string(result.Deletion.Cascade.CascadeID)).Scan(&original)
	if err != nil || !original {
		t.Fatal("cookie deletion did not return its exact durable pending cascade", err)
	}
	if _, err := service.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer); err == nil {
		t.Fatal("cookie deletion retained original managed bearer authority")
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, out, err, 401)
	out, err = service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: created.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"cookie-delete-denied"}`),
	})
	assertManagedReadDenial(t, out, err, 401)
	for range 2 {
		if replayed, err := deleter.ConnectionDeleteCookie(f.ctx, request, token); err != nil || !reflect.DeepEqual(replayed, result) {
			t.Fatal("exact cookie repeat did not recover the original pending cascade", err)
		}
	}
	replacement, replacementToken, _ := issueNamedManagedUpdateCookie(t, f, "replacement-"+string(f.actor))
	if actor, err := deleter.ConnectionDeleteCookieRateActor(f.ctx, replacement, replacementToken); err != nil || actor != f.actor {
		t.Fatal("replacement cookie did not resolve as the same current actor", err)
	}
	replacementRequest := request
	replacementRequest.Authentication = replacement
	var forbidden identity.ForbiddenError
	if out, err := deleter.ConnectionDeleteCookie(f.ctx, replacementRequest, replacementToken); !errors.As(err, &forbidden) || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
		t.Fatal("replacement session recovered the original session's deletion", err)
	}
	assertManagedCookieDeleteOriginals(t, f, 1)
	for _, candidate := range []session.CSRFToken{{}, wrong} {
		if out, err := deleter.ConnectionDeleteCookie(f.ctx, request, candidate); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
			t.Fatal("invalid synchronizer disclosed the committed deletion cascade", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(f.tenant), "cookie-"+string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if actor, err := deleter.ConnectionDeleteCookieRateActor(f.ctx, auth, token); err == nil || actor != "" {
		t.Fatal("withdrawn cookie acquired deletion quota actor", err)
	}
	if out, err := deleter.ConnectionDeleteCookie(f.ctx, request, token); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
		t.Fatal("withdrawn cookie disclosed the committed deletion cascade", err)
	}
	assertManagedCookieDeleteOriginals(t, f, 1)
}

func TestManagedConnectionDeleteCookieCannotCrossRecoverCanonicalTransport(t *testing.T) {
	for _, cookieFirst := range []bool{false, true} {
		name := "bearer-first"
		if cookieFirst {
			name = "cookie-first"
		}
		t.Run(name, func(t *testing.T) {
			f := newManagedConnectionAdminFixture(t)
			service, _ := newManagedConnectionWriteFixture(t, f)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-delete-transport", "cookie-delete-transport-create"))
			if err != nil {
				t.Fatal(err)
			}
			auth, token, key := issueManagedUpdateCookie(t, f)
			deleter, err := NewManagedConnectionCookieDeleter(service, []session.CSRFKey{key})
			if err != nil {
				t.Fatal(err)
			}
			request := ConnectionDeleteRequest{Authentication: auth, Selector: scim.ConnectionDeleteRequest{
				ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
			}}
			original := service.ConnectionDelete
			other := func(ctx context.Context, request ConnectionDeleteRequest) (scim.ConnectionDeleteResult, error) {
				return deleter.ConnectionDeleteCookie(ctx, request, token)
			}
			if cookieFirst {
				original, other = other, original
			}
			result, err := original(f.ctx, request)
			if err != nil || result.Validate() != nil || result.Deletion.Cascade.Status != organization.CascadeDeletionPending {
				t.Fatal("original transport did not admit the exact pending deletion", err)
			}
			var conflict identity.ConflictError
			for range 2 {
				if out, err := other(f.ctx, request); !errors.As(err, &conflict) || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
					t.Fatal("other transport disclosed the original cascade or admitted a second deletion", err)
				}
				if out, err := original(f.ctx, request); err != nil || !reflect.DeepEqual(out, result) {
					t.Fatal("transport conflict damaged exact original deletion recovery", err)
				}
			}
			changed := request
			changed.Selector.ExpectedVersion++
			if out, err := other(f.ctx, changed); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
				t.Fatal("other transport admitted the pending successor as a new deletion", err)
			}
			assertManagedCookieDeleteOriginals(t, f, 1)
		})
	}
}

func TestManagedConnectionDeleteCookieFinalSessionChangeRollsBack(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-delete-rollback", "cookie-delete-rollback-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_cookie_delete_session_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=NEW.tenant_id AND record->>'Schema'='2';
 RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='cookie deletion session loss reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_cookie_delete_session_loss AFTER UPDATE ON scim.connections
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_cookie_delete_session_loss()`); err != nil {
		t.Fatal(err)
	}
	reached := new(atomic.Bool)
	failing := managedRotationOnPool(t, f, service, func(c *database.PoolConfig) error {
		c.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		c.ConnConfig.OnNotice = func(_ *pgconn.PgConn, n *pgconn.Notice) {
			if n.Code == "PZ001" {
				reached.Store(true)
			}
		}
		return nil
	})
	deleter, err := NewManagedConnectionCookieDeleter(failing, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	request := ConnectionDeleteRequest{Authentication: auth, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	if out, err := deleter.ConnectionDeleteCookie(f.ctx, request, token); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) || !reached.Load() {
		t.Fatal("late original-session loss was not reached or exposed provisional deletion success", err)
	}
	var version, state string
	var cascades, committed, events, audits int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state,
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed')
 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(request.Selector.ConnectionID)).
		Scan(&version, &state, &cascades, &committed, &events, &audits)
	if err != nil || version != "1" || state != "active" || cascades != 0 || committed != 0 || events != 0 || audits != 0 {
		t.Fatal("late original-session loss retained deletion state or committed effects", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("rolled-back cookie deletion withdrew the original bearer", err)
	}
}

func assertManagedCookieDeleteOriginals(t *testing.T, f *managedConnectionAdminFixture, want int) {
	t.Helper()
	var keys, cascades, commands, events, audits int
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.scim.connection-delete'),
 (SELECT count(*) FROM scim.connection_delete_cascades),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed')`).
		Scan(&keys, &cascades, &commands, &events, &audits)
	if err != nil || keys != want || cascades != want || commands != want || events != want || audits != want {
		t.Fatalf("cookie deletion originals: keys=%d cascades=%d commands=%d events=%d audits=%d want=%d: %v", keys, cascades, commands, events, audits, want, err)
	}
}
