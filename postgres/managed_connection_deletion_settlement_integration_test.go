//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func newManagedDeletionSettlementExecutionFixture(t *testing.T) (*managedDeletionVerifierFixture, *ManagedConnectionService, ConnectionDeletionStandalonePreparationInventoryScope) {
	t.Helper()
	v, evidenceKey := newManagedDeletionSCIMAcknowledgementFixture(t)
	history, err := (ConnectionDeletionSettlementMigrationSource{Version: 102, CommandIndexVersion: 103, EventIndexVersion: 104, ValidationVersion: 105}).Load(v.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		applyConnectionDeletionSettlementMigration(t, v.f.nativeFixture, step)
	}
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "settlement-first-clear")
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	selected := selectManagedDeletionSCIMAcknowledgement(t, v, clear, evidenceKey)
	selected, err = selected.WithConnectionDeletionSettlement()
	if err != nil {
		t.Fatal("select the native terminal owner without granting another consumer authority", err)
	}
	return v, selected, ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clear.Revision}
}

func TestManagedConnectionDeletionSettlementNativeTerminalAndReplay(t *testing.T) {
	v, selected, scope := newManagedDeletionSettlementExecutionFixture(t)
	assertDenied := func(request ConnectionDeletionStandalonePreparationInventoryScope, key string) {
		t.Helper()
		out, err := selected.SettleConnectionDeletion(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSettlementResult{}) {
			t.Fatal("incomplete, held, stale or foreign settlement disclosed terminal success", err)
		}
		assertManagedDeletionSettlementEffects(t, v, 0)
		assertManagedDeletionAuditPending(t, v.f, selected, v.created, ConnectionDeletionAuditScope(v.scope))
	}
	assertDenied(scope, "settlement-missing-scim-consumer")
	if _, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope,
		managedDeletionAuditRequestKey(t, "settlement-complete-local-consumer")); err != nil {
		t.Fatal("persist the fourth actual signed native consumer checkpoint", err)
	}
	held := v.recordHold(t, scope.HoldRevision, ConnectionDeletionHoldHeld, "settlement-new-hold")
	assertDenied(scope, "settlement-stale-clear")
	heldScope := scope
	heldScope.HoldRevision = held.Revision
	assertDenied(heldScope, "settlement-current-held")
	clear := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "settlement-current-clear")
	scope.HoldRevision = clear.Revision
	foreign := scope
	foreign.Inventory.Generation++
	assertDenied(foreign, "settlement-foreign-generation")
	originalRequest := ConnectionDeleteRequest{Authentication: v.f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: v.scope.Connection.ProviderConnectionID, ExpectedVersion: v.scope.AggregateVersion - 1,
	}}
	originalAdmission, err := selected.ConnectionDelete(v.f.ctx, originalRequest)
	if err != nil {
		t.Fatal("retain the original authorized admission response before settlement", err)
	}
	preserved := snapshotManagedDeletionSettlementPreserved(t, v)
	key := managedDeletionAuditRequestKey(t, "settlement-original")
	result, err := selected.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope, key)
	if err != nil || result.CommandID == "" || len(result.EventID) != 64 || result.Version != v.scope.AggregateVersion+1 ||
		result.HoldRevision != clear.Revision || result.SettledAt.IsZero() {
		t.Fatal("four actual retained signed approvals and a current clear hold did not atomically settle native deletion", err)
	}
	assertManagedDeletionSettlementTerminal(t, v, result)
	assertManagedDeletionSettlementEffects(t, v, 1)
	repeatedAdmission, err := selected.ConnectionDelete(v.f.ctx, originalRequest)
	if err != nil || !reflect.DeepEqual(repeatedAdmission, originalAdmission) {
		t.Fatal("post-settlement original ConnectionDelete repeat lost its exact original pending admission receipt", err)
	}
	assertManagedDeletionSettlementEffects(t, v, 1)
	if snapshotManagedDeletionSettlementPreserved(t, v) != preserved {
		t.Fatal("terminal settlement changed local identities, memberships, grants, managed mappings or retained consumer evidence")
	}
	reconstructed, err := selected.WithConnectionDeletionSettlement()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		replayed, err := reconstructed.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope, key)
		if err != nil || replayed.CommandID != result.CommandID || replayed.EventID != result.EventID || replayed.Version != result.Version ||
			replayed.HoldRevision != result.HoldRevision || !replayed.SettledAt.Equal(result.SettledAt) {
			t.Fatal("restart/original-key retry replaced the terminal command, event, version, hold or occurrence time", err)
		}
		assertManagedDeletionSettlementTerminal(t, v, result)
		assertManagedDeletionSettlementEffects(t, v, 1)
	}
	v.f.deny.Store(true)
	denied, err := reconstructed.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope, key)
	v.f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(denied, ConnectionDeletionSettlementResult{}) {
		t.Fatal("original terminal replay bypassed current administrator authority", err)
	}
	if out, err := selected.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope,
		managedDeletionAuditRequestKey(t, "settlement-no-second-terminal")); err == nil || !reflect.DeepEqual(out, ConnectionDeletionSettlementResult{}) {
		t.Fatal("a fresh key recreated an already terminal event", err)
	}
	assertManagedDeletionSettlementEffects(t, v, 1)
}

func assertManagedDeletionSettlementTerminal(t *testing.T, v *managedDeletionVerifierFixture, result ConnectionDeletionSettlementResult) {
	t.Helper()
	var terminal bool
	var wire []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 c.state='deleted' AND d.state='deleted' AND c.version=d.terminal_version AND c.version=$3::numeric
 AND c.command_id=d.terminal_command_id AND d.terminal_command_id=$4 AND d.terminal_event_id=$5
 AND d.terminal_at=$6 AND d.settled_hold_revision=$7 AND c.credential_digest IS NULL,
 e.payload FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN public.outbox_messages e ON e.id=d.terminal_event_id AND e.topic='scim_connection.deleted.v1'
 WHERE d.cascade_id=$1 AND d.generation=$2::numeric`, string(v.scope.CascadeID), strconv.FormatUint(v.scope.Generation, 10),
		strconv.FormatUint(result.Version, 10), string(result.CommandID), result.EventID, result.SettledAt, int64(result.HoldRevision)).
		Scan(&terminal, &wire); err != nil || !terminal {
		t.Fatal("terminal connection/cascade/effect custody did not commit as one exact native transition", err)
	}
	var event connectionDeletionSSOTrigger
	if err := json.Unmarshal(wire, &event); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(event)
	at, timeErr := time.Parse(time.RFC3339Nano, event.OccurredAt)
	if err != nil || timeErr != nil || !bytes.Equal(canonical, wire) || event.ID != result.EventID || event.CommandID != result.CommandID ||
		event.Profile != "identity-lifecycle-v1" || event.TenantID != v.scope.Connection.TenantID || event.UserID != v.f.actor ||
		event.OperationID != "identity.scim.connection-delete.settle" || event.EventType != "scim_connection.deleted.v1" ||
		event.SubjectType != "scim_connection" || event.SubjectID != string(v.scope.Connection.ProviderConnectionID) ||
		event.BeforeVersion != strconv.FormatUint(v.scope.AggregateVersion, 10) || event.AfterVersion != strconv.FormatUint(result.Version, 10) ||
		event.CascadeID != identity.CascadeID(v.scope.CascadeID) || event.Generation != strconv.FormatUint(v.scope.Generation, 10) ||
		at.IsZero() || at.Location() != time.UTC || at.Nanosecond()%1000 != 0 {
		t.Fatal("canonical terminal lifecycle event lost the exact original cascade or version transition")
	}
}

func assertManagedDeletionSettlementEffects(t *testing.T, v *managedDeletionVerifierFixture, want int) {
	t.Helper()
	var terminals, commands, audits, events int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_cascades WHERE state='deleted'),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.settle' AND state='committed' AND result IS NOT NULL),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.settle' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim_connection.deleted.v1')`).Scan(&terminals, &commands, &audits, &events); err != nil || terminals != want || commands != want || audits != want || events != want {
		t.Fatal("native terminal state, protected receipt, audit and event did not commit exactly once", terminals, commands, audits, events, err)
	}
}

func snapshotManagedDeletionSettlementPreserved(t *testing.T, v *managedDeletionVerifierFixture) string {
	t.Helper()
	var snapshot string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'scim',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_scim_acknowledgements a),
 'organization',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_organization_acknowledgements a),
 'sso',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_sso_acknowledgements a),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_audit_acknowledgements a))::text`).Scan(&snapshot); err != nil {
		t.Fatal("snapshot retained native local identities and all four original signed approvals", err)
	}
	return snapshot
}
