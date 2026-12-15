//go:build integration

package scimpostgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionReconcileCookieRetainsOneOriginalDryRun(t *testing.T) {
	f, service := managedGroupCreateFixture(t)
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	if _, err := f.pool.Raw().Exec(f.ctx, managedConnectionReconcileResultsSQL); err != nil {
		t.Fatal("install native retained-result expansion", err)
	}
	created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "cookie-reconcile", "cookie-reconcile-create"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "cookie-reconcile-user", ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"synthetic-reconcile-user"}`)})
	if err != nil || response.Status != 201 {
		t.Fatal("create actual native selected User", err)
	}
	user := parseNativeUser(t, response)
	auth, token, key := issueManagedUpdateCookie(t, f)
	keys := []session.CSRFKey{key}
	reconciler, err := NewManagedConnectionCookieReconciler(service, keys)
	if err != nil {
		t.Fatal(err)
	}
	keys[0] = session.CSRFKey{}
	if actor, err := reconciler.ConnectionReconcileCookieRateActor(f.ctx, auth, token); err != nil || actor != f.actor {
		t.Fatal("native cookie actor was not preserved", err)
	}
	if actor, err := reconciler.ConnectionReconcileCookieRateActor(f.ctx, auth, session.CSRFToken{}); err == nil || actor != "" {
		t.Fatal("missing stored synchronizer acquired rate actor")
	}
	originalKey, err := identity.NewIdempotencyKey([]byte("native-cookie-reconcile-original"))
	if err != nil {
		t.Fatal(err)
	}
	selector := scim.ConnectionReconcileRequest{ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: 1, Mode: scim.ConnectionReconcileDryRun, Limit: 5}
	if got, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, session.CSRFToken{}, originalKey, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("missing synchronizer admitted original dry-run")
	}
	var originals int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.scim.connection-reconcile'`).Scan(&originals); err != nil || originals != 0 {
		t.Fatal("rejected synchronizer retained original custody", err)
	}
	original, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, selector)
	if err != nil || original.Scope != created.Connection.Scope() || original.ConnectionVersion != 1 || original.Examined != 1 || original.Counts != (scim.ConnectionReconcileCounts{Conflict: 1}) || original.NextCursor == "" || original.ReconciliationCursor != "" {
		t.Fatal("actual dry-run did not retain bounded original facts", err)
	}
	for range 2 {
		got, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, selector)
		if err != nil || got != original {
			t.Fatal("retry did not return the exact original retained observation", err)
		}
	}
	var version, state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,state FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(f.tenant), string(selector.ConnectionID)).Scan(&version, &state); err != nil || version != "1" || state != "active" {
		t.Fatal("dry-run changed its connection owner", err)
	}
	var nativeVersion string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convert_from(resource,'UTF8')::jsonb->>'Version' FROM scim.users WHERE tenant_id=$1 AND connection_id=$2 AND resource_id=$3`, string(f.tenant), string(selector.ConnectionID), user.ID).Scan(&nativeVersion); err != nil || nativeVersion != string(response.ETag) {
		t.Fatal("dry-run changed its selected User", err)
	}
	var commands, audits, events, results int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-reconcile' AND state='committed'),(SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-reconcile' AND c.state='committed'),(SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-reconcile'),(SELECT count(*) FROM scim.connection_reconcile_results)`).Scan(&commands, &audits, &events, &results); err != nil || commands != 1 || audits != 1 || events != 0 || results != 1 {
		t.Fatal("dry-run duplicated or lost native command/result/audit custody", err)
	}
	var commandID, createCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT translate(rtrim(encode(r.command_id,'base64'),'='),'+/','-_'),c.command_id
 FROM scim.connection_reconcile_results r JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.connection_id=$4`, string(f.tenant), string(original.Scope.OrganizationID), string(original.Scope.ProviderID), string(selector.ConnectionID)).Scan(&commandID, &createCommand); err != nil {
		t.Fatal("read only exact committed fixture identities", err)
	}
	readback := managedReconcilePhase{service: service, input: managedReconcileInput{
		CommandID: identity.CommandID(commandID), Scope: original.Scope, Selector: selector,
		Configuration: service.writer().config.Provisioning.ConfigurationID, Limits: service.config.Limits,
	}}
	if got, err := readback.readCommittedResult(f.ctx); err != nil || got != original {
		t.Fatal("committed native readback lost exact journal/claim/result binding", err)
	}
	missing, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*managedReconcileInput)
	}{
		{"missing-original-claim", func(x *managedReconcileInput) { x.CommandID = missing }},
		{"existing-create-claim-is-not-reconcile", func(x *managedReconcileInput) { x.CommandID = identity.CommandID(createCommand) }},
		{"wrong-tenant", func(x *managedReconcileInput) { x.Scope.TenantID = "AAAAAAAAAAAAAAAAAAAACQ" }},
		{"changed-original-selector", func(x *managedReconcileInput) { x.Selector.Limit++ }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := readback
			test.change(&changed.input)
			if got, err := changed.readCommittedResult(f.ctx); err == nil || got != (scim.ConnectionReconcileResult{}) {
				t.Fatal("missing, foreign or mismatched original disclosed retained facts")
			}
		})
	}
	nextKey, err := identity.NewIdempotencyKey([]byte("native-cookie-reconcile-next-page"))
	if err != nil {
		t.Fatal(err)
	}
	nextSelector := selector
	nextSelector.Cursor = original.NextCursor
	next, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, token, nextKey, nextSelector)
	if err != nil || next.Scope != original.Scope || next.Examined != 0 || next.Counts != (scim.ConnectionReconcileCounts{}) || next.NextCursor != "" || next.ReconciliationCursor != "" {
		t.Fatal("native next-page command did not finish the empty Group partition", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_reconcile_results`).Scan(&results); err != nil || results != 2 {
		t.Fatal("next page did not own a distinct retained native command", err)
	}
	changed := selector
	changed.Limit++
	if got, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, changed); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("changed selector reused original command")
	}
	changed = selector
	changed.Mode = scim.ConnectionReconcileApply
	if got, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, changed); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("dry-run endpoint selected apply")
	}
	if got, err := reconciler.ConnectionReconcileCookie(f.ctx, auth, session.CSRFToken{}, originalKey, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("missing synchronizer disclosed retained result")
	}
	denied := *service
	policy := service.config.Authorization
	denied.config.Authorization = configuredPolicy(func(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
		if d.Request.Action == managedReconcilePermission {
			return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
		}
		return policy.Decide(ctx, d)
	})
	deniedReconciler, err := NewManagedConnectionCookieReconciler(&denied, []session.CSRFKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := deniedReconciler.ConnectionReconcileCookie(f.ctx, auth, token, originalKey, selector); err == nil || got != (scim.ConnectionReconcileResult{}) {
		t.Fatal("current reconciliation denial disclosed retained result")
	}
	// Retained bytes are not mutable native state, even after the owning
	// command has committed. This synthetic fixture exercises its actual guard.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_reconcile_results SET result_wire=result_wire`); err == nil {
		t.Fatal("retained original result accepted an update")
	}
}
