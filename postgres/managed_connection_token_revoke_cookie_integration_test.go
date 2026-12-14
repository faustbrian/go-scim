//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionTokenRevokeCookieCommitsAndReplaysOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-revoke", "cookie-revoke-create"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "cookie-revoke-user", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"cookie-revoke-person"}`)}); err != nil || out.Status != 201 {
		t.Fatal("original named bearer could not provision its retained user", err)
	}
	sibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-revoke-sibling", "cookie-revoke-sibling-create"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object('users',(SELECT jsonb_agg(to_jsonb(u)) FROM scim.users u),'memberships',(SELECT jsonb_agg(to_jsonb(m)) FROM organization.memberships m),'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY connection_id) FROM scim.managed_connections m),'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c WHERE connection_id<>$1))::text`, string(created.Connection.Scope().ProviderConnectionID)).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := snapshot()
	auth, token, key := issueManagedUpdateCookie(t, f)
	retained := []session.CSRFKey{key}
	revoker, err := NewManagedConnectionCookieTokenRevoker(service, retained)
	if err != nil {
		t.Fatal(err)
	}
	retained[0] = session.CSRFKey{}
	if actor, err := revoker.ConnectionTokenRevokeCookieRateActor(f.ctx, auth, token); err != nil || actor != f.actor {
		t.Fatal("current native cookie did not resolve its rate actor", err)
	}
	preparation := ConnectionTokenRevokePreparationRequest{Authentication: auth, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1, TokenID: created.TokenID()}
	command, err := revoker.PrepareConnectionTokenRevokeCookie(f.ctx, preparation, token)
	if err != nil || command == (identity.Command{}) {
		t.Fatal("current native cookie could not prepare original token revocation", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("cookie preparation withdrew the named bearer", err)
	}
	request := ConnectionTokenRevokeRequest{Authentication: auth, ConnectionID: preparation.ConnectionID, ExpectedVersion: 1, TokenID: preparation.TokenID, Command: command}
	for range 3 {
		out, err := revoker.ConnectionTokenRevokeCookie(f.ctx, request, token)
		if err != nil || out.Propagation != scim.Revoked {
			t.Fatal("cookie revocation did not commit or recover original result", err)
		}
		repeated, err := revoker.PrepareConnectionTokenRevokeCookie(f.ctx, preparation, token)
		original, _ := command.Feature()
		again, ok := repeated.Feature()
		if err != nil || !ok || again.Binding != original.Binding || !bytes.Equal(again.Fields[0].Value.Bytes, original.Fields[0].Value.Bytes) {
			t.Fatal("cookie retry replaced original revocation custody", err)
		}
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, out, err, 401)
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: sibling.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("named cookie revocation withdrew sibling bearer", err)
	}
	if snapshot() != before {
		t.Fatal("named cookie revocation changed unrelated directory or sibling state")
	}
	var version, state string
	var committed, audits, events, originals int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(request.ConnectionID)).Scan(&version, &state); err != nil || version != "2" || state != "revoked" {
		t.Fatal("cookie revocation did not advance only the named connection once", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-token-revoke' AND state='committed'),(SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-token-revoke' AND c.state='committed'),(SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-token-revoke' AND c.state='committed'),(SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.scim.connection-token-revoke')`).Scan(&committed, &audits, &events, &originals); err != nil || committed != 1 || audits != 1 || events != 1 || originals != 1 {
		t.Fatal("cookie retry duplicated or lost durable revocation effects", err)
	}
}

func TestManagedConnectionTokenRevokeCookieRequiresCurrentAuthority(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-revoke-denial", "cookie-revoke-denial-create"))
	if err != nil {
		t.Fatal(err)
	}
	auth, token, key := issueManagedUpdateCookie(t, f)
	revoker, err := NewManagedConnectionCookieTokenRevoker(service, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	preparation := ConnectionTokenRevokePreparationRequest{Authentication: auth, ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1, TokenID: created.TokenID()}
	if command, err := revoker.PrepareConnectionTokenRevokeCookie(f.ctx, preparation, session.CSRFToken{}); err == nil || command != (identity.Command{}) {
		t.Fatal("missing synchronizer admitted original cookie revocation", err)
	}
	var originals int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.scim.connection-token-revoke'`).Scan(&originals); err != nil || originals != 0 {
		t.Fatal("missing synchronizer reserved original custody", err)
	}
	if actor, err := revoker.ConnectionTokenRevokeCookieRateActor(f.ctx, auth, session.CSRFToken{}); err == nil || actor != "" {
		t.Fatal("missing synchronizer acquired a quota actor", err)
	}
	command, err := revoker.PrepareConnectionTokenRevokeCookie(f.ctx, preparation, token)
	if err != nil {
		t.Fatal(err)
	}
	request := ConnectionTokenRevokeRequest{Authentication: auth, ConnectionID: preparation.ConnectionID, ExpectedVersion: 1, TokenID: preparation.TokenID, Command: command}
	if out, err := revoker.ConnectionTokenRevokeCookie(f.ctx, request, session.CSRFToken{}); err == nil || out != (ConnectionTokenRevokeResult{}) {
		t.Fatal("missing synchronizer executed original cookie revocation", err)
	}
	policy := service.config.Authorization
	denied := *service
	denied.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == "org:scim-credentials" {
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	deniedRevoker, err := NewManagedConnectionCookieTokenRevoker(&denied, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := deniedRevoker.ConnectionTokenRevokeCookie(f.ctx, request, token); err == nil || out != (ConnectionTokenRevokeResult{}) {
		t.Fatal("current credential policy denial executed revocation", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("ordinary cookie admission denial changed bearer authority", err)
	}
	if out, err := revoker.ConnectionTokenRevokeCookie(f.ctx, request, token); err != nil || out.Propagation != scim.Revoked {
		t.Fatal("denial damaged original revocation", err)
	}
	if out, err := revoker.ConnectionTokenRevokeCookie(f.ctx, request, session.CSRFToken{}); err == nil || out != (ConnectionTokenRevokeResult{}) {
		t.Fatal("missing synchronizer disclosed committed cookie revocation", err)
	}
	if out, err := deniedRevoker.ConnectionTokenRevokeCookie(f.ctx, request, token); err == nil || out != (ConnectionTokenRevokeResult{}) {
		t.Fatal("current credential policy denial disclosed committed result", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim_admin_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(f.tenant), "cookie-"+string(f.actor)); err != nil {
		t.Fatal(err)
	}
	if out, err := revoker.ConnectionTokenRevokeCookie(f.ctx, request, token); err == nil || out != (ConnectionTokenRevokeResult{}) {
		t.Fatal("withdrawn cookie session disclosed committed result", err)
	}
}
