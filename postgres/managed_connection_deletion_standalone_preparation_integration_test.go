//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionDeletionStandalonePreparationErasesOnlyExactTerminalPatch(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	source := kernel.SCIMStandalonePreparationDispositionMigrationSource{
		Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
	}
	history, err := source.Load(v.f.ctx)
	if err != nil {
		t.Fatal("load forward storage history", err)
	}
	for _, step := range history[len(history)-2:] {
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install standalone preparation disposition storage", err)
		}
	}
	targetConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-preparations", "standalone-preparations-target"))
	if err != nil || targetConnection.Bearer.Token() == "" {
		t.Fatal("issue real target managed bearer", err)
	}
	siblingConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-preparations", "standalone-preparations-sibling"))
	if err != nil || siblingConnection.Bearer.Token() == "" {
		t.Fatal("issue independent same-provider sibling bearer", err)
	}
	target := commitManagedDeletionStandalonePatch(t, v, targetConnection, "target")
	sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "sibling")
	retireManagedDeletionBulkPreparationScope(t, v, targetConnection)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "standalone-preparations-clear")
	allow := true
	policy := configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if allow && request.Action == authorization.Action("scim:dispose-standalone-preparation") &&
			request.Tenant == authorization.TenantID(v.f.tenant) && request.Subject.Kind == authorization.SubjectUser &&
			request.Subject.ID == authorization.SubjectID(v.f.actor) && request.Resource.Type == "scim_connection" &&
			request.Resource.ID == authorization.ResourceID(v.scope.Connection.ProviderConnectionID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(v.scope.CascadeID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(v.scope.Generation, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.organization", string(v.scope.Connection.OrganizationID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.provider", string(v.scope.Connection.ProviderID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.aggregate-version", strconv.FormatUint(v.scope.AggregateVersion, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.trigger-event", v.scope.TriggerEventID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(clear.Revision, 10)) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, nil
	})
	service, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(policy)
	if err != nil {
		t.Fatal("select separate exact-scope standalone retention authority", err)
	}
	request := ConnectionDeletionStandalonePreparationRequest{
		Scope: v.scope, HoldRevision: clear.Revision, OriginalCommandID: target.command,
	}
	preserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	assertRetained := func() {
		t.Helper()
		assertManagedDeletionStandalonePreparation(t, v, target, true)
		assertManagedDeletionStandalonePreparation(t, v, sibling, true)
		if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved {
			t.Fatal("refused disposition changed original custody, Users or sibling bytes")
		}
		var committed bool
		if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT EXISTS(SELECT 1 FROM identity.commands
 WHERE purpose='identity.scim.connection-delete.dispose-standalone-preparation' AND state='committed')`).Scan(&committed); err != nil || committed {
			t.Fatal("refused attempt committed a disposition", err)
		}
	}
	if out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "standalone-preparations-before-checkpoints")); err == nil || out != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("unfinished real SSO/Bulk/organization/audit prerequisites permitted disposal", err)
	}
	assertRetained()
	v.finishPrerequisites(t)
	preserved = snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	allow = false
	if out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "standalone-preparations-denied-policy")); !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("missing independent retention authority erased preparation", err)
	}
	allow = true
	assertRetained()
	wrongScope := request
	wrongScope.Scope.Generation++
	if out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, wrongScope,
		managedDeletionAuditRequestKey(t, "standalone-preparations-wrong-generation")); err == nil || out != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("another deletion generation authorized preparation disposal", err)
	}
	assertRetained()
	absent, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for index, candidate := range []identity.CommandID{absent, sibling.command} {
		changed := request
		changed.OriginalCommandID = candidate
		if out, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, changed,
			managedDeletionAuditRequestKey(t, "standalone-preparations-unselected-"+strconv.Itoa(index))); err == nil || out != (ConnectionDeletionStandalonePreparationResult{}) {
			t.Fatal("absent or sibling original command authorized target-scope disposal", err)
		}
		assertRetained()
	}
	key := managedDeletionAuditRequestKey(t, "standalone-preparations-dispose-target")
	disposed, err := service.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == target.command ||
		disposed.OriginalCommandID != target.command || disposed.HoldRevision != clear.Revision {
		t.Fatal("exact terminal standalone Patch did not receive its own durable disposition receipt", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, false)
	assertManagedDeletionStandalonePreparation(t, v, sibling, true)
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved {
		t.Fatal("disposition changed original command/correlation/audit/outbox/User or sibling bytes")
	}
	var marker bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_erased_by=decode(translate($2,'-_','+/')||'==','base64')
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(target.command), string(disposed.CommandID)).Scan(&marker); err != nil || !marker {
		t.Fatal("target erasure lost its exact operator command marker", err)
	}
	receipt := snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID)
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(policy)
		if err != nil {
			t.Fatal(err)
		}
		if replay, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key); err != nil || replay != disposed {
			t.Fatal("same operator key did not replay its exact original disposition", err)
		}
		assertManagedDeletionStandalonePreparation(t, v, target, false)
		assertManagedDeletionStandalonePreparation(t, v, sibling, true)
		if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != receipt ||
			snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved {
			t.Fatal("same-key replay rewrote custody or created another native effect")
		}
	}
	response, err := service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
	assertManagedReadDenial(t, response, err, 401)
	replayed, err := service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, sibling.request, sibling.admit)
	if err != nil || replayed.Status != sibling.response.Status || replayed.ETag != sibling.response.ETag ||
		replayed.Location != sibling.response.Location || !bytes.Equal(replayed.Body, sibling.response.Body) {
		t.Fatal("disposing target preparation broke independent sibling's actual headerless Patch replay", err)
	}
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
		snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != receipt {
		t.Fatal("retired bearer denial or sibling retry changed preserved native state")
	}
}

type managedDeletionStandalonePatch struct {
	command    identity.CommandID
	request    scim.Request
	response   scim.Response
	admit      scim.ProtocolAdmission
	identity   []byte
	ciphertext []byte
}

func commitManagedDeletionStandalonePatch(t *testing.T, v *managedDeletionVerifierFixture, connection ConnectionCreateResult, suffix string) managedDeletionStandalonePatch {
	t.Helper()
	created, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"standalone-original-` + suffix + `"}`),
	})
	if err != nil || created.Status != 201 {
		t.Fatal("create actual User before standalone conditional Patch", err)
	}
	request := scim.Request{Operation: scim.UserPatch, Credential: connection.Bearer,
		ResourceID: parseNativeUser(t, created).ID, IfMatch: created.ETag, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"standalone-patched-` + suffix + `"}]}`),
	}
	admissions := 0
	admit := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		admissions++
		if ctx.Err() != nil || client.ID != v.f.config.ActorID || client.TenantID != v.f.tenant {
			t.Error("standalone Patch admission lost its actual configured principal")
			return scim.NewError(503, "")
		}
		return nil
	}
	patched, err := v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, request, admit)
	if err != nil || patched.Status != 200 || patched.ETag == created.ETag || admissions != 1 ||
		parseNativeUser(t, patched).UserName != "standalone-patched-"+suffix {
		t.Fatal("commit actual publicly admitted conditional standalone User Patch", err)
	}
	selected := managedDeletionStandalonePatch{request: request, response: patched, admit: admit}
	scope := connection.Connection.Scope()
	var command string
	var committed bool
	var claims, audits, events int
	err = v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT s.command_id,m.request_preparation_identity,m.request_preparation_ciphertext,
 c.state='committed' AND c.result IS NOT NULL AND c.purpose=$6,
 (SELECT count(*) FROM identity.identity_command_id_claims i WHERE i.command_id=c.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id),
 (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=c.command_id)
 FROM scim.users s JOIN identity.commands c ON c.command_id=decode(translate(s.command_id,'-_','+/')||'==','base64')
 JOIN identity.request_key_mappings m ON m.command_id=c.command_id AND m.route_id=$6 AND m.method='PATCH'
 WHERE s.tenant_id=$1 AND s.organization_id=$2 AND s.provider_id=$3 AND s.connection_id=$4 AND s.resource_id=$5`,
		string(v.f.tenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), request.ResourceID, string(scim.UserPatch)).
		Scan(&command, &selected.identity, &selected.ciphertext, &committed, &claims, &audits, &events)
	if err != nil || !committed || len(selected.identity) != 32 || len(selected.ciphertext) == 0 || claims != 1 || audits != 1 || events != 1 {
		t.Fatal("real latest Patch lacks terminal native command, authenticated request custody or one protected audit/outbox", err)
	}
	selected.command = identity.CommandID(command)
	t.Cleanup(func() {
		clear(selected.identity)
		clear(selected.ciphertext)
	})
	return selected
}

func assertManagedDeletionStandalonePreparation(t *testing.T, v *managedDeletionVerifierFixture, selected managedDeletionStandalonePatch, present bool) {
	t.Helper()
	var commitment, ciphertext []byte
	err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_identity,request_preparation_ciphertext
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(selected.command)).Scan(&commitment, &ciphertext)
	defer clear(commitment)
	defer clear(ciphertext)
	if err != nil || !bytes.Equal(commitment, selected.identity) ||
		present && !bytes.Equal(ciphertext, selected.ciphertext) || !present && ciphertext != nil {
		t.Fatal("exact original preparation commitment changed, selected ciphertext survived, or sibling ciphertext changed", err)
	}
}

func snapshotManagedDeletionStandaloneCustody(t *testing.T, v *managedDeletionVerifierFixture, target, sibling identity.CommandID) string {
	t.Helper()
	var state string
	err := v.f.pool.Raw().QueryRow(v.f.ctx, `WITH originals AS (
 SELECT decode(translate($1,'-_','+/')||'==','base64') AS command_id
 UNION SELECT decode(translate($2,'-_','+/')||'==','base64')
 ) SELECT jsonb_build_object(
 'mappings',(SELECT jsonb_agg(CASE WHEN m.command_id=decode(translate($1,'-_','+/')||'==','base64')
  THEN to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'] ELSE to_jsonb(m) END ORDER BY m.command_id)
  FROM identity.request_key_mappings m WHERE m.route_id<>'identity.scim.connection-delete.dispose-standalone-preparation'),
 'aliases',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.request_key_aliases a),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c JOIN originals USING(command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c JOIN originals USING(command_id)),
 'audits',(SELECT jsonb_agg(to_jsonb(a)||jsonb_build_object('record',to_jsonb(r)) ORDER BY a.command_id,r.record_id)
  FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id JOIN originals USING(command_id)),
 'outbox',(SELECT jsonb_agg(to_jsonb(o)||jsonb_build_object('message',to_jsonb(m)) ORDER BY o.command_id,o.effect_id)
  FROM public.identity_outbox_bindings o JOIN public.outbox_messages m ON m.id=o.effect_id JOIN originals USING(command_id)),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,connection_id,resource_id) FROM scim.users u),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c))::text`, string(target), string(sibling)).Scan(&state)
	if err != nil {
		t.Fatal("snapshot original terminal custody, correlation, Users and same-provider sibling bytes", err)
	}
	return state
}

func snapshotManagedDeletionStandaloneDisposition(t *testing.T, v *managedDeletionVerifierFixture, command identity.CommandID) string {
	t.Helper()
	var state string
	var committed bool
	var claims, audits, events int
	err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT c.state='committed' AND c.result IS NOT NULL,
 (SELECT count(*) FROM identity.identity_command_id_claims i WHERE i.command_id=c.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id),
 (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=c.command_id),
 jsonb_build_object('command',to_jsonb(c),
 'commands',(SELECT count(*) FROM identity.commands),
 'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY record_id) FROM audit.records a),
 'outbox',(SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM public.outbox_messages o))::text
 FROM identity.commands c WHERE c.command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(command)).
		Scan(&committed, &claims, &audits, &events, &state)
	if err != nil || !committed || claims != 1 || audits != 1 || events != 1 {
		t.Fatal("disposition lost its committed native receipt, claim, protected audit or outbox effect", err)
	}
	return state
}
