//go:build integration

package scimpostgres

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionDeleteTerminalReplayRejectsUnwitnessedSuccessor(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := service.ConnectionCreate(f.ctx,
		managedConnectionCreateRequest(t, f, "unwitnessed-terminal-provider", "unwitnessed-terminal-create"))
	if err != nil {
		t.Fatal(err)
	}
	request := ConnectionDeleteRequest{Authentication: f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version(),
	}}
	original, err := service.ConnectionDelete(f.ctx, request)
	if err != nil {
		t.Fatal("admit the real original deletion without the optional terminal migration", err)
	}
	if repeated, err := service.ConnectionDelete(f.ctx, request); err != nil || !reflect.DeepEqual(repeated, original) {
		t.Fatal("the optional terminal migration became a prerequisite for pending replay", err)
	}
	history, err := (ConnectionDeletionSettlementMigrationSource{
		Version: 102, CommandIndexVersion: 103, EventIndexVersion: 104, ValidationVersion: 105,
	}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		applyConnectionDeletionSettlementMigration(t, f.nativeFixture, step)
	}
	terminalCommand, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	// This deliberately controls storage only. A complete terminal row shape
	// without native committed effects must never become historical proof.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connection_delete_cascades SET
 state='deleted',terminal_command_id=$2,terminal_event_id=$3,terminal_version=aggregate_version+1,
 terminal_at=clock_timestamp(),settled_hold_revision=1 WHERE cascade_id=$1`,
		string(original.Deletion.Cascade.CascadeID), string(terminalCommand), strings.Repeat("a", 64)); err != nil {
		t.Fatal("install the schema-valid but unwitnessed terminal custody", err)
	}
	assertDenied := func() {
		t.Helper()
		if out, err := service.ConnectionDelete(f.ctx, request); err == nil || !reflect.DeepEqual(out, scim.ConnectionDeleteResult{}) {
			t.Fatal("torn or unwitnessed terminal storage disclosed original admission success", err)
		}
	}
	assertDenied()
	// This old graph has not installed verifier disposition's nullable digest
	// expansion. Retain its disabled verifier: this is a guard-only negative
	// witness, not a fully disposed terminal workflow.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='deleted',version=version+1,
 command_id=$2 WHERE connection_id=$1`, string(request.Selector.ConnectionID), string(terminalCommand)); err != nil {
		t.Fatal("match the controlled terminal connection without fabricating a native command", err)
	}
	assertDenied()
}

func TestManagedConnectionDeleteTerminalReplayPreservesOriginalAdmission(t *testing.T) {
	v, selected, scope := newManagedDeletionSettlementExecutionFixture(t)
	request := ConnectionDeleteRequest{Authentication: v.f.admin, Selector: scim.ConnectionDeleteRequest{
		ConnectionID: v.scope.Connection.ProviderConnectionID, ExpectedVersion: v.scope.AggregateVersion - 1,
	}}
	original, err := selected.ConnectionDelete(v.f.ctx, request)
	if err != nil {
		t.Fatal("read the real original admission before terminal settlement", err)
	}
	if _, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope,
		managedDeletionAuditRequestKey(t, "original-replay-scim-ack")); err != nil {
		t.Fatal("complete the actual remaining native consumer checkpoint", err)
	}
	terminal, err := selected.SettleConnectionDeletion(v.f.ctx, v.f.admin, scope,
		managedDeletionAuditRequestKey(t, "original-replay-terminal"))
	if err != nil {
		t.Fatal("settle the original deletion through its native owner", err)
	}
	assertManagedDeletionSettlementTerminal(t, v, terminal)
	before := snapshotManagedDeletionSettlementPreserved(t, v)
	for range 2 {
		repeated, err := v.base.ConnectionDelete(v.f.ctx, request)
		if err != nil || !reflect.DeepEqual(repeated, original) {
			t.Fatal("an exact authorized original request lost its immutable pending admission after settlement", err)
		}
		assertManagedDeletionSettlementTerminal(t, v, terminal)
		assertManagedDeletionSettlementEffects(t, v, 1)
		if snapshotManagedDeletionSettlementPreserved(t, v) != before {
			t.Fatal("historical admission replay changed terminal custody or surviving native state")
		}
	}
	v.f.deny.Store(true)
	denied, err := v.base.ConnectionDelete(v.f.ctx, request)
	v.f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(denied, scim.ConnectionDeleteResult{}) {
		t.Fatal("historical original replay bypassed current administrator permission", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `DELETE FROM public.outbox_messages WHERE id=$1`, terminal.EventID); err != nil {
		t.Fatal("prune the delivery-owned terminal payload while retaining its immutable binding", err)
	}
	if repeated, err := v.base.ConnectionDelete(v.f.ctx, request); err != nil || !reflect.DeepEqual(repeated, original) {
		t.Fatal("terminal delivery payload pruning destroyed immutable original admission replay", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE identity.commands terminal SET command_plan=original.command_plan
 FROM scim.connection_delete_cascades d JOIN identity.commands original
 ON original.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
 WHERE d.cascade_id=$1 AND terminal.command_id=decode(translate(d.terminal_command_id,'-_','+/')||'==','base64')`,
		string(v.scope.CascadeID)); !managedMigrationSQLState(err, "23514") {
		t.Fatal("immutable terminal journal accepted a mismatched native declaration", err)
	}
	if repeated, err := v.base.ConnectionDelete(v.f.ctx, request); err != nil || !reflect.DeepEqual(repeated, original) {
		t.Fatal("rejected terminal journal mutation changed exact original admission replay", err)
	}
}
