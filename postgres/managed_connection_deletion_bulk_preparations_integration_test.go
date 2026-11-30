//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func newManagedDeletionBulkPreparationFixture(t *testing.T) *managedDeletionVerifierFixture {
	t.Helper()
	v := newManagedDeletionVerifierFixture(t)
	history, err := (GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load native Groups storage", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install native Groups storage", err)
	}
	aliases := kernel.CanonicalSCIMBulkRequestMigrationSource{
		Base: kernel.CanonicalSAMLStartRequestMigrationSource{Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 15}, Version: 17,
	}
	history, err = aliases.Load(v.f.ctx)
	if err != nil {
		t.Fatal("load native Bulk canonical input history", err)
	}
	for _, step := range history {
		if step.Version() >= 15 {
			if _, err := v.f.pool.Raw().Exec(v.f.ctx, step.UpSQL()); err != nil {
				t.Fatal("install native Bulk canonical input storage", err)
			}
		}
	}
	installBulkGroupMutationSchema(t, v.f.nativeFixture)
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionBulkPreparationDispositionMigrationSource{Version: 87})
	v.policy = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if v.allow && request.Action == ConnectionDeletionBulkPreparationDispositionPermission &&
			request.Tenant == authorization.TenantID(v.f.tenant) && request.Subject.Kind == authorization.SubjectUser &&
			request.Subject.ID == authorization.SubjectID(v.f.actor) && request.Resource.Type == "scim_connection" &&
			request.Resource.ID == authorization.ResourceID(v.scope.Connection.ProviderConnectionID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(v.scope.CascadeID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(v.scope.Generation, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.organization", string(v.scope.Connection.OrganizationID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.provider", string(v.scope.Connection.ProviderID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.aggregate-version", strconv.FormatUint(v.scope.AggregateVersion, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.trigger-event", v.scope.TriggerEventID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(v.authorizedHoldRevision, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.material", "bulk-mutation-preparations") {
			outcome = authorization.Allow
		}
		revision := decision.PolicyRevision
		if v.stale {
			revision++
		}
		return authorization.Decision{Outcome: outcome, Revision: revision}, nil
	})
	v.service, err = v.base.WithConnectionDeletionBulkPreparationDisposition(v.policy)
	if err != nil {
		t.Fatal("select independent exact Bulk-preparation retention authority", err)
	}
	return v
}

func TestManagedConnectionDeletionBulkPreparationsRetireNativeTerminalParentsAndReplayHistoricalPage(t *testing.T) {
	v := newManagedDeletionBulkPreparationFixture(t)
	created, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "preparations-retire-native", "preparations-retire-native-create"))
	if err != nil {
		t.Fatal("create a live managed connection for genuine conditional mutations", err)
	}
	first := commitManagedDeletionBulkPreparation(t, v, created, "first")
	second := commitManagedDeletionBulkPreparation(t, v, created, "second")
	live, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "preparations-live-sibling", "preparations-live-sibling-create"))
	if err != nil {
		t.Fatal("create independently usable sibling", err)
	}
	sibling := commitManagedDeletionBulkPreparation(t, v, live, "sibling")
	retireManagedDeletionBulkPreparationScope(t, v, created)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "preparations-native-clear")
	request := ConnectionDeletionBulkPreparationDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	originals := snapshotManagedDeletionBulkPreparationCustody(t, v)
	assertRefused := func(key string) {
		t.Helper()
		out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
			t.Fatal("unfinished actual cleanup permitted preparation disposal", err)
		}
		assertManagedDeletionBulkPreparationPresent(t, v, first, true)
		assertManagedDeletionBulkPreparationPresent(t, v, second, true)
		assertManagedDeletionBulkPreparationPresent(t, v, sibling, true)
		if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
			t.Fatal("missing checkpoint changed original terminal custody or local state")
		}
	}
	assertRefused("preparations-before-sso")
	if _, err := v.service.ApplyConnectionDeletionSSOAcknowledgement(v.f.ctx, v.f.admin, v.scope, v.proof,
		managedDeletionAuditRequestKey(t, "preparations-native-sso")); err != nil {
		t.Fatal("accept exact signed original-scope SSO retirement", err)
	}
	assertRefused("preparations-before-bulk")
	if progress := advanceManagedDeletionOrganizationBulk(t, v.f, v.service, v.scope); !progress.Exhausted {
		t.Fatal("actual native terminal parents did not establish scoped exhaustion")
	}
	assertRefused("preparations-before-organization")
	if _, err := v.service.AcknowledgeConnectionDeletionOrganization(v.f.ctx, v.f.admin, v.scope,
		managedDeletionAuditRequestKey(t, "preparations-native-organization")); err != nil {
		t.Fatal("checkpoint actual organization preservation", err)
	}
	assertRefused("preparations-before-audit")
	if _, err := v.service.AcknowledgeConnectionDeletionAudit(v.f.ctx, v.f.admin, ConnectionDeletionAuditScope(v.scope),
		managedDeletionAuditRequestKey(t, "preparations-native-audit")); err != nil {
		t.Fatal("checkpoint actual protected original audit", err)
	}

	var ordered []string
	rows, err := v.f.pool.Raw().Query(v.f.ctx, `SELECT parent_id FROM scim.bulk_requests
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 ORDER BY parent_id`,
		string(v.scope.Connection.TenantID), string(v.scope.Connection.OrganizationID), string(v.scope.Connection.ProviderID), string(v.scope.Connection.ProviderConnectionID))
	if err != nil {
		t.Fatal("read original exact-scope parent order", err)
	}
	for rows.Next() {
		var parent string
		if err := rows.Scan(&parent); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		ordered = append(ordered, parent)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ordered) != 2 {
		t.Fatal("fixture must contain exactly its two original native parents", err)
	}
	parents := map[string]managedDeletionBulkPreparation{string(first.parent.CommandID): first, string(second.parent.CommandID): second}
	firstKey := managedDeletionAuditRequestKey(t, "preparations-native-first-page")
	page, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, firstKey)
	assertManagedDeletionBulkPreparationPage(t, page, err, 1, clear.Revision, identity.CommandID(ordered[0]), 1, false)
	assertManagedDeletionBulkPreparationPresent(t, v, parents[ordered[0]], false)
	assertManagedDeletionBulkPreparationPresent(t, v, parents[ordered[1]], true)
	assertManagedDeletionBulkPreparationPresent(t, v, sibling, true)
	if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
		t.Fatal("first page changed original bytes, results, command claims, effects or unrelated projections")
	}
	if out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "preparations-native-stale-revision")); err == nil || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
		t.Fatal("fresh stale revision advanced the privately retained cursor", err)
	}
	request.ExpectedRevision = page.Revision
	last, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "preparations-native-last-page"))
	assertManagedDeletionBulkPreparationPage(t, last, err, 2, clear.Revision, identity.CommandID(ordered[1]), 1, true)
	assertManagedDeletionBulkPreparationPresent(t, v, first, false)
	assertManagedDeletionBulkPreparationPresent(t, v, second, false)
	assertManagedDeletionBulkPreparationPresent(t, v, sibling, true)
	assertManagedDeletionBulkPreparationEffects(t, v, []ConnectionDeletionBulkPreparationDispositionResult{page, last})
	request.ExpectedRevision = last.Revision
	if out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "preparations-native-after-exhaustion")); !errors.As(err, new(identity.ConflictError)) || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
		t.Fatal("exhausted disposition accepted another fresh command", err)
	}
	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "preparations-native-newer-hold")
	v.authorizedHoldRevision = clear.Revision
	originalRequest := ConnectionDeletionBulkPreparationDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionBulkPreparationDisposition(v.policy)
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := reconstructed.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, originalRequest, firstKey)
		if err != nil || replayed != page {
			t.Fatal("historical same-key retry adopted the current cursor or newer hold", err)
		}
		assertManagedDeletionBulkPreparationEffects(t, v, []ConnectionDeletionBulkPreparationDispositionResult{page, last})
		if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
			t.Fatal("disposition or historical replay changed retained original bytes, terminal receipts or effects")
		}
	}
	v.allow = false
	if out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, originalRequest, firstKey); !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
		t.Fatal("historical receipt disclosure bypassed current independent retention policy", err)
	}
	v.allow = true
	if wire, err := sibling.bulk.ExecuteBulk(v.f.ctx, sibling.request); err != nil || !bytes.Equal(wire, sibling.wire) {
		t.Fatal("retirement changed an unrelated live sibling's exact terminal response", err)
	}
	if result, err := sibling.bulk.ExecuteChild(v.f.ctx, sibling.request, 0); err != nil || result != sibling.result {
		t.Fatal("retirement changed an unrelated live sibling's original child result", err)
	}
	if response, err := sibling.groups.Execute(v.f.ctx, scim.Request{Operation: scim.GroupGet, Credential: live.Bearer, ResourceID: sibling.result.ResourceID}); err != nil || response.Status != 200 || response.ETag != sibling.after.ETag || !bytes.Equal(response.Body, sibling.after.Body) {
		t.Fatal("retirement or replay repeated a live sibling mutation", err)
	}
	if wire, err := first.bulk.ReadResult(v.f.ctx, first.request); protocolStatus(err) != 401 || len(wire) != 0 {
		t.Fatal("retirement restored the deleted connection's bearer authority", err)
	}
	assertManagedDeletionBulkPreparationPresent(t, v, sibling, true)
	if snapshotManagedDeletionBulkPreparationCustody(t, v) != originals {
		t.Fatal("live sibling retry changed original terminal custody or native state")
	}
}

func TestManagedConnectionDeletionBulkPreparationsRequireCurrentClearHoldAndSeparateAuthority(t *testing.T) {
	v := newManagedDeletionBulkPreparationFixture(t)
	v.finishPrerequisites(t)
	request := ConnectionDeletionBulkPreparationDispositionRequest{Scope: v.scope}
	assertRefused := func(key string) {
		t.Helper()
		out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
			t.Fatal("unknown, held or superseded clear hold permitted preparation disposal", err)
		}
		assertManagedDeletionBulkPreparationEffects(t, v, nil)
	}
	assertRefused("preparations-unknown-hold")
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "preparations-held")
	request.HoldRevision = held.Revision
	assertRefused("preparations-refuse-held")
	clear := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "preparations-first-clear")
	held = v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "preparations-renewed-held")
	request.HoldRevision = clear.Revision
	v.authorizedHoldRevision = clear.Revision
	assertRefused("preparations-refuse-superseded-clear")
	clear = v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "preparations-current-clear")
	request.HoldRevision = clear.Revision
	key := managedDeletionAuditRequestKey(t, "preparations-empty-original")
	assertDenied := func(service *ManagedConnectionService, attempt identity.IdempotencyKey) {
		t.Helper()
		out, err := service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, attempt)
		if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
			t.Fatal("missing current independent authority disposed preparation or disclosed a receipt", err)
		}
	}
	assertDenied(v.base, managedDeletionAuditRequestKey(t, "preparations-no-policy"))
	v.allow = false
	assertDenied(v.service, managedDeletionAuditRequestKey(t, "preparations-policy-denied"))
	v.allow = true
	v.stale = true
	assertDenied(v.service, managedDeletionAuditRequestKey(t, "preparations-policy-stale"))
	v.stale = false
	v.f.deny.Store(true)
	assertDenied(v.service, managedDeletionAuditRequestKey(t, "preparations-admin-denied"))
	v.f.deny.Store(false)
	changed := request
	changed.Scope.Generation++
	if out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, changed,
		managedDeletionAuditRequestKey(t, "preparations-wrong-generation")); !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionBulkPreparationDispositionResult{}) {
		t.Fatal("changed original scope disclosed or advanced preparation retention", err)
	}
	assertManagedDeletionBulkPreparationEffects(t, v, nil)
	before := snapshotManagedDeletionBulkPreparationCustody(t, v)
	out, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, key)
	assertManagedDeletionBulkPreparationPage(t, out, err, 1, clear.Revision, "", 0, true)
	assertManagedDeletionBulkPreparationEffects(t, v, []ConnectionDeletionBulkPreparationDispositionResult{out})
	for _, deny := range []func(){func() { v.allow = false }, func() { v.stale = true }, func() { v.f.deny.Store(true) }} {
		deny()
		assertDenied(v.service, key)
		v.allow, v.stale = true, false
		v.f.deny.Store(false)
	}
	if replayed, err := v.service.DisposeConnectionDeletionBulkPreparations(v.f.ctx, v.f.admin, request, key); err != nil || replayed != out {
		t.Fatal("empty exhausted source did not retain its exact original same-key result", err)
	}
	assertManagedDeletionBulkPreparationEffects(t, v, []ConnectionDeletionBulkPreparationDispositionResult{out})
	if snapshotManagedDeletionBulkPreparationCustody(t, v) != before {
		t.Fatal("empty disposition or authority denials changed original native state")
	}
}

type managedDeletionBulkPreparation struct {
	parent  BulkAdmission
	request BulkAdmissionRequest
	bulk    *BulkService
	groups  *GroupsService
	result  scim.BulkChildResult
	wire    []byte
	input   []byte
	after   scim.Response
}

func commitManagedDeletionBulkPreparation(t *testing.T, v *managedDeletionVerifierFixture, created ConnectionCreateResult, suffix string) managedDeletionBulkPreparation {
	t.Helper()
	native, err := v.service.loadManagedProvisioning(v.f.ctx, v.f.tenant, created.Bearer)
	if err != nil {
		t.Fatal("select actual managed provisioning while connection is active", err)
	}
	groups, err := NewGroupsService(native, 32)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := groups.Execute(v.f.ctx, scim.Request{Operation: scim.GroupCreate, Credential: created.Bearer,
		IdempotencyKey: "preparations-seed-" + suffix, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Before preparation retirement"}`)})
	if err != nil || seed.Status != 201 {
		t.Fatal("create actual managed Group mutation target", err)
	}
	bulk, err := NewBulkService(groups, scim.DefaultBulkPolicy(), scim.DefaultBulkResponsePolicy())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{{"method": "PATCH", "path": "/Groups/" + groupID(t, seed), "version": seed.ETag,
			"data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Changed by original Bulk"}]}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := BulkAdmissionRequest{Credential: created.Bearer, Body: body}
	parent, err := bulk.Admit(v.f.ctx, request)
	if err != nil || parent.ChildCount != 1 {
		t.Fatal("admit real native conditional Group mutation", err)
	}
	wire, err := bulk.ExecuteBulk(v.f.ctx, request)
	if err != nil {
		t.Fatal("commit original native Group mutation and terminal Bulk response", err)
	}
	result, err := bulk.ExecuteChild(v.f.ctx, request, 0)
	if err != nil || result.Status != scim.BulkChildSucceeded || result.Code != 200 || result.ResourceID != groupID(t, seed) || result.Version == seed.ETag || !nativeVersion(result.Version) {
		t.Fatal("capture genuine terminal mutation receipt", err)
	}
	requireMixedUserMutationEffects(t, v.f.nativeFixture, parent, []scim.BulkChildResult{result})
	after, err := groups.Execute(v.f.ctx, scim.Request{Operation: scim.GroupGet, Credential: created.Bearer, ResourceID: result.ResourceID})
	if err != nil || after.Status != 200 || after.ETag != result.Version || !bytes.Contains(after.Body, []byte(`"Changed by original Bulk"`)) {
		t.Fatal("ordinary Group read must expose the original committed mutation", err)
	}
	var input []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT group_mutation_input FROM scim.bulk_children
 WHERE parent_id=$1 AND ordinal=0 AND status='succeeded'`, string(parent.CommandID)).Scan(&input); err != nil || len(input) == 0 {
		t.Fatal("genuine terminal mutation did not retain its original preparation", err)
	}
	return managedDeletionBulkPreparation{parent: parent, request: request, bulk: bulk, groups: groups, result: result, wire: wire, input: input, after: after}
}

func retireManagedDeletionBulkPreparationScope(t *testing.T, v *managedDeletionVerifierFixture, created ConnectionCreateResult) {
	t.Helper()
	v.created = created
	v.scope = finishManagedDeletionBulkScope(t, v.f, v.service, created)
	base, err := v.base.WithConnectionDeletionHoldDecisions(configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		request := decision.Request
		outcome := authorization.Deny
		if request.Action == ConnectionDeletionPrivacyAdministrator && request.Tenant == authorization.TenantID(v.f.tenant) &&
			request.Subject.ID == authorization.SubjectID(v.f.actor) && request.Resource.ID == authorization.ResourceID(v.scope.Connection.ProviderConnectionID) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, ctx.Err()
	}))
	if err != nil {
		t.Fatal("reselect exact hold-decision authority for the actual native mutation owner", err)
	}
	v.base = base
	v.service, err = base.WithConnectionDeletionBulkPreparationDisposition(v.policy)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x68, 0x27, 0x91})
	if err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	v.proof, err = identity.SealLifecycleAcknowledgementV1(managedDeletionSSOProofSpec(v.scope, at), key)
	if err != nil {
		t.Fatal("sign the actual new original scope with the already configured test SSO producer", err)
	}
}

func assertManagedDeletionBulkPreparationPresent(t *testing.T, v *managedDeletionVerifierFixture, selected managedDeletionBulkPreparation, present bool) {
	t.Helper()
	var input []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT group_mutation_input FROM scim.bulk_children
 WHERE parent_id=$1 AND ordinal=0`, string(selected.parent.CommandID)).Scan(&input); err != nil {
		t.Fatal("read exact original child preparation", err)
	}
	if present && !bytes.Equal(input, selected.input) || !present && input != nil {
		t.Fatal("retirement changed an untreated preparation or failed to NULL the selected one")
	}
	requireMixedUserMutationEffects(t, v.f.nativeFixture, selected.parent, []scim.BulkChildResult{selected.result})
}

func assertManagedDeletionBulkPreparationPage(t *testing.T, out ConnectionDeletionBulkPreparationDispositionResult, err error, revision, hold uint64, parent identity.CommandID, disposed uint16, exhausted bool) {
	t.Helper()
	if err != nil || out.CommandID == "" || out.Revision != revision || out.HoldRevision != hold || out.ParentID != parent || out.Disposed != disposed || out.Exhausted != exhausted {
		t.Fatal("disposition must retain exactly one ordered parent, original hold, bounded count and cursor revision", out, err)
	}
}

func assertManagedDeletionBulkPreparationEffects(t *testing.T, v *managedDeletionVerifierFixture, results []ConnectionDeletionBulkPreparationDispositionResult) {
	t.Helper()
	var commands, audits, events int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-bulk-preparations' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-bulk-preparations' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_bulk_preparations.progressed.v1')`).
		Scan(&commands, &audits, &events); err != nil || commands != len(results) || audits != len(results) || events != len(results) {
		t.Fatal("each disposition must atomically retain exactly one native command, successful audit and outbox effect", err)
	}
	for _, result := range results {
		var claims, auditBindings, eventBindings int
		if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM identity.identity_command_id_claims WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-bulk-preparations' AND a.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_bulk_preparations.progressed.v1')`, string(result.CommandID)).
			Scan(&claims, &auditBindings, &eventBindings); err != nil || claims != 1 || auditBindings != 1 || eventBindings != 1 {
			t.Fatal("disposition receipt lost its original command claim, protected audit or outbox binding", err)
		}
	}
}

func snapshotManagedDeletionBulkPreparationCustody(t *testing.T, v *managedDeletionVerifierFixture) string {
	t.Helper()
	var state string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `WITH original_commands AS (
 SELECT decode(translate(parent_id,'-_','+/')||'==','base64') AS command_id FROM scim.bulk_requests
 UNION SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.bulk_children
 ) SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(to_jsonb(b)-'group_mutation_input' ORDER BY parent_id,ordinal) FROM scim.bulk_children b),
 'commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.commands c JOIN original_commands s USING(command_id)),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c JOIN original_commands s USING(command_id)),
 'audits',(SELECT jsonb_agg(to_jsonb(a)||jsonb_build_object('record',to_jsonb(r)) ORDER BY a.command_id,r.record_id)
  FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id JOIN original_commands s ON s.command_id=a.command_id),
 'outbox',(SELECT jsonb_agg(to_jsonb(o)||jsonb_build_object('message',to_jsonb(m)) ORDER BY o.command_id,o.effect_id)
  FROM public.identity_outbox_bindings o JOIN public.outbox_messages m ON m.id=o.effect_id JOIN original_commands s ON s.command_id=o.command_id),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,connection_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,connection_id,resource_id) FROM scim.groups g),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.managed_connections c))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot original graph bytes, terminal receipts, command claims, effects and unchanged local projections", err)
	}
	return state
}
