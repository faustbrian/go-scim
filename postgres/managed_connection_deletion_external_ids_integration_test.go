//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func newManagedDeletionExternalIDFixture(t *testing.T) *managedDeletionVerifierFixture {
	t.Helper()
	v := newManagedDeletionVerifierFixture(t)
	history, err := (GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load native Groups migration", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install native Groups storage", err)
	}
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionMappingDispositionMigrationSource{Version: 85})
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionExternalIDDispositionMigrationSource{Version: 86})
	v.policy = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if v.allow && request.Action == ConnectionDeletionExternalIDDispositionPermission &&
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
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.material", "current-external-ids") {
			outcome = authorization.Allow
		}
		revision := decision.PolicyRevision
		if v.stale {
			revision++
		}
		return authorization.Decision{Outcome: outcome, Revision: revision}, nil
	})
	v.service, err = v.base.WithConnectionDeletionExternalIDDisposition(v.policy)
	if err != nil {
		t.Fatal("select independent exact current-external-ID authority", err)
	}
	return v
}

func TestManagedConnectionDeletionExternalIDsRequireEveryNativeCheckpoint(t *testing.T) {
	v := newManagedDeletionExternalIDFixture(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "external-ids-prerequisite-clear")
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	assertRefused := func(key string) {
		t.Helper()
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		digests := snapshotManagedDeletionVerifierDigests(t, v.f)
		out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionExternalIDDispositionResult{}) {
			t.Fatal("unfinished actual cleanup permitted external-ID disposition", err)
		}
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("missing native checkpoint changed retained original state")
		}
	}
	assertRefused("external-ids-before-sso")
	if _, err := v.service.ApplyConnectionDeletionSSOAcknowledgement(v.f.ctx, v.f.admin, v.scope, v.proof,
		managedDeletionAuditRequestKey(t, "external-ids-prerequisite-sso")); err != nil {
		t.Fatal(err)
	}
	assertRefused("external-ids-before-bulk")
	if progress := advanceManagedDeletionOrganizationBulk(t, v.f, v.service, v.scope); !progress.Exhausted {
		t.Fatal("actual scoped Bulk cleanup did not exhaust")
	}
	assertRefused("external-ids-before-organization")
	if _, err := v.service.AcknowledgeConnectionDeletionOrganization(v.f.ctx, v.f.admin, v.scope,
		managedDeletionAuditRequestKey(t, "external-ids-prerequisite-organization")); err != nil {
		t.Fatal(err)
	}
	assertRefused("external-ids-before-audit")
	if _, err := v.service.AcknowledgeConnectionDeletionAudit(v.f.ctx, v.f.admin, ConnectionDeletionAuditScope(v.scope),
		managedDeletionAuditRequestKey(t, "external-ids-prerequisite-audit")); err != nil {
		t.Fatal(err)
	}
	out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-empty-users-phase"))
	if err != nil || out.CommandID == "" || out.Revision != 1 || out.HoldRevision != clear.Revision || out.Processed != 0 || out.Changed != 0 {
		t.Fatal("actual predecessors and current clear hold did not permit bounded empty-phase disposition", err)
	}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
	assertManagedDeletionMappingsPresent(t, v, true)
}

func TestManagedConnectionDeletionExternalIDsPageUsersThenGroupsAndRecoverHistoricalPage(t *testing.T) {
	v := newManagedDeletionExternalIDFixture(t)
	live, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "external-ids-live-sibling", "external-ids-live-sibling-create"))
	if err != nil {
		t.Fatal("create independently usable sibling", err)
	}
	if out, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: live.Bearer, IdempotencyKey: "external-ids-live-person", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"external-ids-live-person","externalId":"unrelated-live-id"}`),
	}); err != nil || out.Status != 201 {
		t.Fatal("provision an actual User under the live sibling", err)
	}
	list := scim.Request{Operation: scim.UserList, Credential: live.Bearer}
	liveBefore, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, list)
	if err != nil || liveBefore.Status != 200 || !bytes.Contains(liveBefore.Body, []byte(`"unrelated-live-id"`)) {
		t.Fatal("read the exact live sibling external ID before cleanup", err)
	}
	selected := seedManagedDeletionExternalIDProjections(t, v, v.scope.Connection, 2, 17, 1000)
	sibling := seedManagedDeletionExternalIDProjections(t, v, live.Connection.Scope(), 0, 1, 2000)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "external-ids-pages-clear")
	retained := snapshotManagedDeletionExternalIDRetained(t, v)
	digests := snapshotManagedDeletionVerifierDigests(t, v.f)
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	firstKey := managedDeletionAuditRequestKey(t, "external-ids-users-page")
	first, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, firstKey)
	assertManagedDeletionExternalIDPage(t, first, err, 1, clear.Revision, 2, 2, false)
	assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{first})
	assertManagedDeletionExternalIDProjections(t, v, selected, 2, 0)
	assertManagedDeletionExternalIDProjections(t, v, sibling, 0, 0)

	request.ExpectedRevision = first.Revision
	second, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-groups-first-page"))
	assertManagedDeletionExternalIDPage(t, second, err, 2, clear.Revision, 16, 16, false)
	assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{first, second})
	assertManagedDeletionExternalIDProjections(t, v, selected, 2, 16)
	assertManagedDeletionExternalIDProjections(t, v, sibling, 0, 0)

	stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	stale := request
	stale.ExpectedRevision = 0
	if out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, stale,
		managedDeletionAuditRequestKey(t, "external-ids-stale-new-key")); err == nil || out != (ConnectionDeletionExternalIDDispositionResult{}) {
		t.Fatal("stale fresh command advanced current page", err)
	}
	if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
		t.Fatal("stale revision changed original state")
	}
	assertManagedDeletionExternalIDProjections(t, v, selected, 2, 16)

	request.ExpectedRevision = second.Revision
	third, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-groups-final-page"))
	assertManagedDeletionExternalIDPage(t, third, err, 3, clear.Revision, 1, 1, true)
	request.ExpectedRevision = third.Revision
	out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "external-ids-groups-after-exhaustion"))
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || out != (ConnectionDeletionExternalIDDispositionResult{}) {
		t.Fatal("exhausted retention allowed another command", err)
	}
	assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{first, second, third})
	assertManagedDeletionExternalIDProjections(t, v, selected, 2, 17)
	assertManagedDeletionExternalIDProjections(t, v, sibling, 0, 0)
	if snapshotManagedDeletionExternalIDRetained(t, v) != retained || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
		t.Fatal("bounded external-ID removal changed original history, local identities, mappings, verifier or row metadata")
	}

	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "external-ids-newer-hold-after-pages")
	v.authorizedHoldRevision = clear.Revision
	stable = snapshotManagedDeletionExternalIDRetained(t, v)
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionExternalIDDisposition(v.policy)
		if err != nil {
			t.Fatal(err)
		}
		original := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
		replayed, err := reconstructed.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, original, firstKey)
		if err != nil || replayed != first {
			t.Fatal("same key returned the latest cursor or adopted a newer hold instead of its historical page", err)
		}
		if snapshotManagedDeletionExternalIDRetained(t, v) != stable {
			t.Fatal("historical page replay changed retained original or newer hold")
		}
		assertManagedDeletionExternalIDProjections(t, v, selected, 2, 17)
		assertManagedDeletionExternalIDProjections(t, v, sibling, 0, 0)
		assertManagedDeletionExternalIDEffects(t, v, []ConnectionDeletionExternalIDDispositionResult{first, second, third})
	}
	if response, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, list); err != nil || response.Status != 200 || !bytes.Equal(response.Body, liveBefore.Body) {
		t.Fatal("external-ID disposal changed unrelated live provisioning", err)
	}
	response, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant,
		scim.Request{Operation: scim.UserList, Credential: v.created.Bearer})
	assertManagedReadDenial(t, response, err, 401)
}

func TestManagedConnectionDeletionExternalIDsRequireCurrentHoldAndAuthorityIncludingReplay(t *testing.T) {
	v := newManagedDeletionExternalIDFixture(t)
	rows := seedManagedDeletionExternalIDProjections(t, v, v.scope.Connection, 1, 1, 3000)
	v.finishPrerequisites(t)
	request := ConnectionDeletionExternalIDDispositionRequest{Scope: v.scope}
	assertRefused := func(key string) {
		t.Helper()
		stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionExternalIDDispositionResult{}) {
			t.Fatal("unknown, held or superseded clear hold permitted external-ID disposal", err)
		}
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
			t.Fatal("refused hold observation changed retained original")
		}
		assertManagedDeletionExternalIDProjections(t, v, rows, 0, 0)
	}
	assertRefused("external-ids-unknown-hold")
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "external-ids-current-held")
	request.HoldRevision = held.Revision
	assertRefused("external-ids-refuse-held")
	clear := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "external-ids-first-clear")
	held = v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "external-ids-renewed-held")
	request.HoldRevision = clear.Revision
	v.authorizedHoldRevision = clear.Revision
	assertRefused("external-ids-refuse-stale-clear")
	clear = v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "external-ids-current-clear")
	request.HoldRevision = clear.Revision
	key := managedDeletionAuditRequestKey(t, "external-ids-authority-original")
	assertDenied := func(service *ManagedConnectionService, key identity.IdempotencyKey) {
		t.Helper()
		stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		out, err := service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, key)
		if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionExternalIDDispositionResult{}) {
			t.Fatal("missing exact current authority disposed external IDs or disclosed historical page", err)
		}
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
			t.Fatal("forbidden attempt changed retained original")
		}
	}
	assertDenied(v.base, managedDeletionAuditRequestKey(t, "external-ids-no-policy"))
	v.allow = false
	assertDenied(v.service, managedDeletionAuditRequestKey(t, "external-ids-policy-denied"))
	v.allow = true
	v.stale = true
	assertDenied(v.service, managedDeletionAuditRequestKey(t, "external-ids-policy-stale"))
	v.stale = false
	v.f.deny.Store(true)
	assertDenied(v.service, managedDeletionAuditRequestKey(t, "external-ids-actor-denied"))
	v.f.deny.Store(false)
	assertManagedDeletionExternalIDProjections(t, v, rows, 0, 0)
	out, err := v.service.DisposeConnectionDeletionExternalIDs(v.f.ctx, v.f.admin, request, key)
	assertManagedDeletionExternalIDPage(t, out, err, 1, clear.Revision, 1, 1, false)
	v.allow = false
	assertDenied(v.service, key)
	v.allow = true
	v.stale = true
	assertDenied(v.service, key)
	v.stale = false
	v.f.deny.Store(true)
	assertDenied(v.service, key)
	v.f.deny.Store(false)
	assertManagedDeletionExternalIDProjections(t, v, rows, 1, 0)
}

type managedDeletionExternalIDProjection struct {
	scope    scim.ConnectionScope
	id       string
	group    bool
	original []byte
	cleared  []byte
}

func seedManagedDeletionExternalIDProjections(t *testing.T, v *managedDeletionVerifierFixture, scope scim.ConnectionScope, users, groups, offset int) []managedDeletionExternalIDProjection {
	t.Helper()
	var projections []managedDeletionExternalIDProjection
	for index := range users + groups {
		group := index >= users
		id := string(managedDeletionBulkCommand(offset + index))
		kind := "User"
		attributes := map[string]any{"userName": "external-id-user-" + id, "displayName": "Retained local person"}
		if group {
			kind = "Group"
			attributes = map[string]any{
				"displayName": "Retained local group", "members": []any{},
				"retainedWideAttribute": strings.Repeat("w", 80*1024),
			}
		}
		resource := scim.Resource{
			ID: id, Version: scim.Version("retained-external-id-version-" + id),
			CreatedAt:    time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
			LastModified: time.Date(2026, time.February, 3, 4, 5, 6, 0, time.UTC),
			Schemas:      []string{"urn:ietf:params:scim:schemas:core:2.0:" + kind},
			ExternalID:   " byte-exact External ID/" + id + "/Å ", Attributes: attributes,
		}
		original, err := json.Marshal(resource)
		if err != nil {
			t.Fatal(err)
		}
		resource.ExternalID = ""
		cleared, err := json.Marshal(resource)
		if err != nil {
			t.Fatal(err)
		}
		args := []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), id, original}
		if group {
			_, err = v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO scim.groups
 (tenant_id,organization_id,provider_id,connection_id,resource_id,resource,command_id,effect_digest,generation)
 VALUES($1,$2,$3,$4,$5::text,$6,$5::text,sha256('retained group external-ID effect'),7)`, args...)
		} else {
			if _, err := v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES($1,$2,'active',3)`, string(scope.TenantID), id); err != nil {
				t.Fatal("seed actual local identity owner", err)
			}
			args = append(args, " byte-exact External ID/"+id+"/Å ")
			_, err = v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO scim.users
 (tenant_id,organization_id,provider_id,connection_id,resource_id,user_id,username_key,username_digest,external_id,resource,command_id,effect_digest,generation)
 VALUES($1,$2,$3,$4,$5::text,$5::text,'external-id-user-'||$5::text,sha256(convert_to('external-id-user-'||$5::text,'UTF8')),$7,$6,$5::text,sha256('retained user external-ID effect'),5)`, args...)
		}
		if err != nil {
			t.Fatal("seed valid pending or live local SCIM projection with exactly matching external IDs", err)
		}
		projections = append(projections, managedDeletionExternalIDProjection{scope: scope, id: id, group: group, original: original, cleared: cleared})
	}
	slices.SortFunc(projections, func(left, right managedDeletionExternalIDProjection) int {
		if left.group != right.group {
			if left.group {
				return 1
			}
			return -1
		}
		return strings.Compare(left.id, right.id)
	})
	return projections
}

func assertManagedDeletionExternalIDProjections(t *testing.T, v *managedDeletionVerifierFixture, projections []managedDeletionExternalIDProjection, usersCleared, groupsCleared int) {
	t.Helper()
	users, groups := 0, 0
	for _, projection := range projections {
		table, cleared := "scim.users", users < usersCleared
		if projection.group {
			table, cleared = "scim.groups", groups < groupsCleared
			groups++
		} else {
			users++
		}
		var wire []byte
		args := []any{string(projection.scope.TenantID), string(projection.scope.OrganizationID), string(projection.scope.ProviderID), string(projection.scope.ProviderConnectionID), projection.id}
		if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT resource FROM `+table+`
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, args...).Scan(&wire); err != nil {
			t.Fatal("read exact scoped projection after bounded page", err)
		}
		want := projection.original
		if cleared {
			want = projection.cleared
		}
		if !bytes.Equal(wire, want) {
			t.Fatal("wrong page order, sibling mutation, or non-external-ID payload bytes changed")
		}
		if !projection.group {
			var external string
			if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT external_id FROM scim.users
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, args...).Scan(&external); err != nil {
				t.Fatal(err)
			}
			var resource scim.Resource
			if json.Unmarshal(want, &resource) != nil || external != resource.ExternalID {
				t.Fatal("User external_id column and serialized ExternalID diverged")
			}
		}
	}
}

func assertManagedDeletionExternalIDPage(t *testing.T, out ConnectionDeletionExternalIDDispositionResult, err error, revision, hold uint64, processed, changed uint16, exhausted bool) {
	t.Helper()
	if err != nil || out.CommandID == "" || out.Revision != revision || out.HoldRevision != hold || out.Processed != processed || out.Changed != changed || out.Exhausted != exhausted {
		t.Fatal("bounded external-ID page receipt differs from exact phase, revision or counts", err)
	}
}

func assertManagedDeletionExternalIDEffects(t *testing.T, v *managedDeletionVerifierFixture, results []ConnectionDeletionExternalIDDispositionResult) {
	t.Helper()
	var commands, audits, events int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-external-ids' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-external-ids' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_external_ids.progressed.v1')`).
		Scan(&commands, &audits, &events); err != nil || commands != len(results) || audits != len(results) || events != len(results) {
		t.Fatal("each bounded page must commit exactly one native command, successful audit and progress event", err)
	}
	for _, result := range results {
		var auditBindings, eventBindings int
		if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-external-ids' AND a.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_external_ids.progressed.v1')`, string(result.CommandID)).
			Scan(&auditBindings, &eventBindings); err != nil || auditBindings != 1 || eventBindings != 1 {
			t.Fatal("page result lost its native audit and outbox command custody", err)
		}
	}
}

func snapshotManagedDeletionExternalIDRetained(t *testing.T, v *managedDeletionVerifierFixture) string {
	t.Helper()
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal([]byte(snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)), &snapshot); err != nil {
		t.Fatal(err)
	}
	delete(snapshot, "resources")
	var rows string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u)-'resource'-'external_id' ORDER BY tenant_id,connection_id,resource_id) FROM scim.users u),
 'groups',(SELECT jsonb_agg(to_jsonb(g)-'resource' ORDER BY tenant_id,connection_id,resource_id) FROM scim.groups g))::text`).Scan(&rows); err != nil {
		t.Fatal("snapshot every local SCIM projection metadata field", err)
	}
	snapshot["projection_metadata"] = json.RawMessage(rows)
	wire, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return string(wire)
}
