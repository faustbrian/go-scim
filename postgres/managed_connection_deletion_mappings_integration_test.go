//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

func newManagedDeletionMappingFixture(t *testing.T) *managedDeletionVerifierFixture {
	t.Helper()
	v := newManagedDeletionVerifierFixture(t)
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionMappingDispositionMigrationSource{Version: 85})
	v.policy = configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if v.allow && request.Action == ConnectionDeletionMappingDispositionPermission &&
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
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.material", "provisioning-mappings") {
			outcome = authorization.Allow
		}
		revision := decision.PolicyRevision
		if v.stale {
			revision++
		}
		return authorization.Decision{Outcome: outcome, Revision: revision}, nil
	})
	var err error
	v.service, err = v.base.WithConnectionDeletionMappingDisposition(v.policy)
	if err != nil {
		t.Fatal("select exact mapping-retention authority independently of verifier disposal", err)
	}
	return v
}

func TestManagedConnectionDeletionMappingsRequireEveryNativeCheckpoint(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "mappings-prerequisite-clear")
	request := ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	assertRefused := func(key string) {
		t.Helper()
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		digests := snapshotManagedDeletionVerifierDigests(t, v.f)
		out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionMappingDispositionResult{}) {
			t.Fatal("unfinished original cleanup authorized mapping disposal", err)
		}
		assertManagedDeletionMappingsPresent(t, v, true)
		assertManagedDeletionMappingEffects(t, v, ConnectionDeletionMappingDispositionResult{}, 0)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("missing native prerequisite changed original, sibling or verifier state")
		}
	}
	assertManagedDeletionMappingProjection(t, v, false)
	assertRefused("mappings-before-any-checkpoint")
	if _, err := v.service.ApplyConnectionDeletionSSOAcknowledgement(v.f.ctx, v.f.admin, v.scope, v.proof,
		managedDeletionAuditRequestKey(t, "mappings-prerequisite-sso")); err != nil {
		t.Fatal("accept actual original SSO retirement", err)
	}
	assertRefused("mappings-before-bulk-organization-audit")
	if progress := advanceManagedDeletionOrganizationBulk(t, v.f, v.service, v.scope); !progress.Exhausted {
		t.Fatal("native exact-scope Bulk checkpoint is not exhausted")
	}
	assertRefused("mappings-before-organization-audit")
	if _, err := v.service.AcknowledgeConnectionDeletionOrganization(v.f.ctx, v.f.admin, v.scope,
		managedDeletionAuditRequestKey(t, "mappings-prerequisite-organization")); err != nil {
		t.Fatal("acknowledge real local organization preservation", err)
	}
	assertRefused("mappings-before-protected-audit")
	if _, err := v.service.AcknowledgeConnectionDeletionAudit(v.f.ctx, v.f.admin, ConnectionDeletionAuditScope(v.scope),
		managedDeletionAuditRequestKey(t, "mappings-prerequisite-audit")); err != nil {
		t.Fatal("acknowledge actual original protected audit", err)
	}
	out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "mappings-all-native-checkpoints"))
	if err != nil || out.CommandID == "" || out.HoldRevision != clear.Revision {
		t.Fatal("native prerequisites and current clear hold did not permit mapping disposal without verifier disposal", err)
	}
	assertManagedDeletionMappingsPresent(t, v, false)
	assertManagedDeletionMappingProjection(t, v, true)
	assertManagedDeletionMappingEffects(t, v, out, 1)
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, ConnectionDeletionVerifierDispositionResult{}, 0)
}

func TestManagedConnectionDeletionMappingsRefuseUnknownHeldAndStaleClear(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	v.finishPrerequisites(t)
	assertRefused := func(revision uint64, key string) {
		t.Helper()
		v.authorizedHoldRevision = revision
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin,
			ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: revision}, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionMappingDispositionResult{}) {
			t.Fatal("unknown, held or superseded clear decision authorized mapping disposal", err)
		}
		assertManagedDeletionMappingsPresent(t, v, true)
		assertManagedDeletionMappingEffects(t, v, ConnectionDeletionMappingDispositionResult{}, 0)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before {
			t.Fatal("refused hold observation changed retained original state")
		}
	}
	assertRefused(0, "mappings-unknown-hold")
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "mappings-current-held")
	assertRefused(held.Revision, "mappings-dispose-current-held")
	clear := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "mappings-first-clear")
	held = v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "mappings-renewed-held")
	assertRefused(clear.Revision, "mappings-dispose-stale-clear")
	assertRefused(held.Revision, "mappings-dispose-renewed-held")
	clear = v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "mappings-current-clear")
	out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin,
		ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision},
		managedDeletionAuditRequestKey(t, "mappings-dispose-current-clear"))
	if err != nil || out.CommandID == "" || out.HoldRevision != clear.Revision {
		t.Fatal("current explicit clear decision did not permit mapping disposal", err)
	}
	assertManagedDeletionMappingsPresent(t, v, false)
	assertManagedDeletionMappingEffects(t, v, out, 1)
}

func TestManagedConnectionDeletionMappingsPreserveOriginalAndRecoverHistoricalRetry(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	sibling := admitManagedDeletionBulkScope(t, v.f, v.service, "mappings-pending-sibling")
	seedManagedDeletionBulkParent(t, v.f, sibling.Connection, managedDeletionBulkCommand(15), []string{"running"})
	live, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "mappings-live-sibling", "mappings-live-sibling-create"))
	if err != nil {
		t.Fatal("create independently usable sibling", err)
	}
	if out, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: live.Bearer, IdempotencyKey: "mappings-retained-person", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"mappings-retained-person"}`),
	}); err != nil || out.Status != 201 {
		t.Fatal("provision actual local identity and SCIM resource to preserve", err)
	}
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "mappings-preserve-clear")
	assertManagedDeletionMappingProjection(t, v, false)
	before := snapshotManagedDeletionMappingsRetained(t, v)
	digests := snapshotManagedDeletionVerifierDigests(t, v.f)
	request := ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	key := managedDeletionAuditRequestKey(t, "mappings-preserve-original")
	out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, key)
	if err != nil || out.CommandID == "" || out.HoldRevision != clear.Revision {
		t.Fatal("dispose exact retired connection mappings", err)
	}
	assertManagedDeletionMappingsPresent(t, v, false)
	assertManagedDeletionMappingProjection(t, v, true)
	assertManagedDeletionMappingEffects(t, v, out, 1)
	if snapshotManagedDeletionMappingsRetained(t, v) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
		t.Fatal("mapping disposal changed original command, verifier, local identity, Bulk, hold or sibling state")
	}
	for _, scope := range []scim.ConnectionScope{sibling.Connection, live.Connection.Scope()} {
		view, err := v.service.ConnectionGet(v.f.ctx, ConnectionGetRequest{Authentication: v.f.admin, ConnectionID: scope.ProviderConnectionID})
		if err != nil || view.Scope() != scope || view.MappingsDisposed() ||
			!reflect.DeepEqual(view.Mappings().Entries(), v.created.Connection.Mappings().Entries()) {
			t.Fatal("disposing original mappings changed pending or active sibling mappings", err)
		}
	}
	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "mappings-hold-after-disposal")
	v.authorizedHoldRevision = request.HoldRevision
	stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionMappingDisposition(v.policy)
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := reconstructed.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, key)
		if err != nil || replayed != out {
			t.Fatal("historical mapping retry adopted newer held revision or repeated disposal", err)
		}
		assertManagedDeletionMappingEffects(t, v, out, 1)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("historical retry changed retained original, newer hold or sibling state")
		}
	}
	replayedDelete, err := v.service.ConnectionDelete(v.f.ctx, ConnectionDeleteRequest{
		Authentication: v.f.admin, Selector: scim.ConnectionDeleteRequest{
			ConnectionID: v.scope.Connection.ProviderConnectionID, ExpectedVersion: v.created.Connection.Version(),
		},
	})
	if err != nil || replayedDelete.Validate() != nil || replayedDelete.Deletion.Cascade.CascadeID != v.scope.CascadeID ||
		replayedDelete.Deletion.Cascade.Generation != v.scope.Generation || snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
		t.Fatal("mapping removal broke original deletion-key recovery or repeated original effects", err)
	}
	response, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{Operation: scim.UserList, Credential: v.created.Bearer})
	assertManagedReadDenial(t, response, err, 401)
	if response, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant,
		scim.Request{Operation: scim.UserList, Credential: live.Bearer}); err != nil || response.Status != 200 {
		t.Fatal("disposing retired mappings disabled unrelated active provisioning", err)
	}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
}

func TestManagedConnectionDeletionMappingsRequireExactCurrentAuthorityIncludingReplay(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "mappings-authority-clear")
	request := ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	key := managedDeletionAuditRequestKey(t, "mappings-authority-original")
	committed, denials := false, 0
	assertDenied := func(service *ManagedConnectionService, selected ConnectionDeletionMappingDispositionRequest) {
		t.Helper()
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		digests := snapshotManagedDeletionVerifierDigests(t, v.f)
		attemptKey := key
		if !committed {
			denials++
			attemptKey = managedDeletionAuditRequestKey(t, "mappings-authority-denied-"+strconv.Itoa(denials))
		}
		out, err := service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, selected, attemptKey)
		if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionMappingDispositionResult{}) {
			t.Fatal("missing exact current authority disposed mappings or disclosed a historical result", err)
		}
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("forbidden mapping attempt changed retained original or verifier state")
		}
	}
	assertScopeDenied := func() {
		t.Helper()
		for _, test := range []struct {
			name   string
			change func(*ConnectionDeletionBulkScope)
		}{
			{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
			{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
			{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "mappings-other-provider" }},
			{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
			{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
			{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
			{"aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
			{"trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
		} {
			t.Run(test.name, func(t *testing.T) {
				changed := request
				test.change(&changed.Scope)
				assertDenied(v.service, changed)
			})
		}
	}
	assertDenied(v.base, request)
	v.allow = false
	assertDenied(v.service, request)
	v.allow = true
	v.stale = true
	assertDenied(v.service, request)
	v.stale = false
	v.f.deny.Store(true)
	assertDenied(v.service, request)
	v.f.deny.Store(false)
	assertScopeDenied()
	assertManagedDeletionMappingsPresent(t, v, true)
	assertManagedDeletionMappingEffects(t, v, ConnectionDeletionMappingDispositionResult{}, 0)
	out, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, key)
	if err != nil || out.CommandID == "" {
		t.Fatal("prior authority denials prevented authorized original disposal", err)
	}
	committed = true
	v.allow = false
	assertDenied(v.service, request)
	v.allow = true
	v.stale = true
	assertDenied(v.service, request)
	v.stale = false
	v.f.deny.Store(true)
	assertDenied(v.service, request)
	v.f.deny.Store(false)
	assertScopeDenied()
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE organization.memberships
 SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(v.f.tenant), string(v.f.organization), string(v.f.actor)); err != nil {
		t.Fatal("demote actual administrator before historical retry", err)
	}
	assertDenied(v.service, request)
	assertManagedDeletionMappingEffects(t, v, out, 1)
}

type mappingDispositionCommitFaultConn struct{ *nativeFaultConn }

func (c *mappingDispositionCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_mapping_dispositions")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionMappingsRecoverLostActualCommitAfterNewerHold(t *testing.T) {
	v := newManagedDeletionMappingFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "mappings-lost-commit-clear")
	request := ConnectionDeletionMappingDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &mappingDispositionCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "mappings-lost-commit-original")
	out, err := uncertain.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || out != (ConnectionDeletionMappingDispositionResult{}) || !fault.hit.Load() {
		t.Fatal("lost actual COMMIT disclosed success or lost native command custody", err)
	}
	want := ConnectionDeletionMappingDispositionResult{CommandID: unknown.CommandID, HoldRevision: clear.Revision}
	assertManagedDeletionMappingsPresent(t, v, false)
	assertManagedDeletionMappingProjection(t, v, true)
	assertManagedDeletionMappingEffects(t, v, want, 1)
	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "mappings-lost-commit-newer-hold")
	v.authorizedHoldRevision = request.HoldRevision
	stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	digests := snapshotManagedDeletionVerifierDigests(t, v.f)
	for range 2 {
		recovered, err := v.service.DisposeConnectionDeletionMappings(v.f.ctx, v.f.admin, request, key)
		if err != nil || recovered != want {
			t.Fatal("retry did not recover original committed mapping disposal after newer hold", err)
		}
		assertManagedDeletionMappingEffects(t, v, want, 1)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("unknown-commit recovery repeated disposal or changed retained original, verifier or newer hold")
		}
	}
}

func assertManagedDeletionMappingProjection(t *testing.T, v *managedDeletionVerifierFixture, disposed bool) {
	t.Helper()
	assertRecord := func(record scim.ConnectionRecord) {
		t.Helper()
		if record.Scope() != v.created.Connection.Scope() || record.Version() != v.scope.AggregateVersion ||
			record.DeprovisionPolicy() != v.created.Connection.DeprovisionPolicy() || record.MappingsDisposed() != disposed {
			t.Fatal("pending administrative projection lost original scope, policy, version or explicit mapping disposition")
		}
		if disposed {
			if len(record.Mappings().Entries()) != 0 {
				t.Fatal("disposed administrative projection disclosed removed mappings")
			}
		} else if !reflect.DeepEqual(record.Mappings().Entries(), v.created.Connection.Mappings().Entries()) {
			t.Fatal("pending projection fabricated mappings instead of retaining original configured mappings")
		}
	}
	view, err := v.service.ConnectionGet(v.f.ctx, ConnectionGetRequest{Authentication: v.f.admin, ConnectionID: v.scope.Connection.ProviderConnectionID})
	if err != nil {
		t.Fatal("actual managed Get cannot read pending mapping projection", err)
	}
	assertRecord(view)
	request := ConnectionListRequest{Authentication: v.f.admin, OrganizationID: v.f.organization, Limit: 1}
	seen, found := make(map[scim.ConnectionID]bool), false
	for {
		page, err := v.service.ConnectionList(v.f.ctx, request)
		if err != nil || len(page.Connections) > 1 {
			t.Fatal("actual bounded managed List cannot read pending mapping projection", err)
		}
		for _, record := range page.Connections {
			id := record.Scope().ProviderConnectionID
			if seen[id] {
				t.Fatal("managed List repeated a connection across mapping-disposition pages")
			}
			seen[id] = true
			if id == v.scope.Connection.ProviderConnectionID {
				assertRecord(record)
				found = true
			}
		}
		if page.NextCursor == "" {
			break
		}
		request.Cursor = page.NextCursor
	}
	if !found {
		t.Fatal("mapping disposition hid the original pending connection from actual List")
	}
}

func assertManagedDeletionMappingsPresent(t *testing.T, v *managedDeletionVerifierFixture, want bool) {
	t.Helper()
	var present, pending bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT m.mappings IS NOT NULL,
 c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND d.state='pending'
 FROM scim.managed_connections m JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2 AND d.tenant_id=$3 AND d.organization_id=$4 AND d.provider_id=$5 AND d.connection_id=$6`,
		string(v.scope.CascadeID), v.scope.Generation, string(v.scope.Connection.TenantID), string(v.scope.Connection.OrganizationID),
		string(v.scope.Connection.ProviderID), string(v.scope.Connection.ProviderConnectionID)).Scan(&present, &pending); err != nil || present != want || !pending {
		t.Fatal("exact original mapping bytes were not physically retained or NULL as required, or pending disabled fence changed", err)
	}
}

func assertManagedDeletionMappingEffects(t *testing.T, v *managedDeletionVerifierFixture, want ConnectionDeletionMappingDispositionResult, count int) {
	t.Helper()
	var checkpoints, commands, audits, events int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_mapping_dispositions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-mappings' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-mappings' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_mappings.disposed.v1')`).
		Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != count || commands != count || audits != count || events != count {
		t.Fatal("mapping checkpoint, committed native command, successful audit and outbox did not occur exactly once together", err)
	}
	if count == 0 {
		return
	}
	var command string
	var revision uint64
	var boundCommand, boundAudit, boundEvent, occurred bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT d.command_id,d.hold_revision,d.disposed_at IS NOT NULL,
 EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
  AND j.state='committed' AND j.purpose='identity.scim.connection-delete.dispose-mappings'),
 EXISTS(SELECT 1 FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-mappings' AND a.outcome=1),
 EXISTS(SELECT 1 FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_mappings.disposed.v1')
 FROM scim.connection_delete_mapping_dispositions d WHERE d.cascade_id=$1 AND d.generation=$2`, string(v.scope.CascadeID), v.scope.Generation).
		Scan(&command, &revision, &occurred, &boundCommand, &boundAudit, &boundEvent); err != nil || command != string(want.CommandID) ||
		revision != want.HoldRevision || !occurred || !boundCommand || !boundAudit || !boundEvent {
		t.Fatal("mapping disposition lost original hold revision, occurrence or native command/audit/outbox binding", err)
	}
}

func snapshotManagedDeletionMappingsRetained(t *testing.T, v *managedDeletionVerifierFixture) string {
	t.Helper()
	var snapshot map[string]json.RawMessage
	if err := json.Unmarshal([]byte(snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)), &snapshot); err != nil {
		t.Fatal("decode retained-state comparison", err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(snapshot["mappings"], &rows); err != nil {
		t.Fatal("decode original and sibling managed metadata", err)
	}
	for _, row := range rows {
		var tenant, connection string
		if err := json.Unmarshal(row["tenant_id"], &tenant); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(row["connection_id"], &connection); err != nil {
			t.Fatal(err)
		}
		if tenant == string(v.scope.Connection.TenantID) && connection == string(v.scope.Connection.ProviderConnectionID) {
			delete(row, "mappings")
		}
	}
	var err error
	snapshot["mappings"], err = json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return string(wire)
}
