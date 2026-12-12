//go:build integration

package scimpostgres

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestManagedConnectionDeletionStandaloneTerminalPreconditionPreparationDisposition(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	installManagedStandalonePreparationProvenanceHistory(t, v)
	installManagedUnstartedStandalonePreparationHistory(t, v)
	installSource(t, v.f.ctx, v.f.pool, ManagedConnectionStandalonePreparationGuardMigrationSource{Version: 97})
	installManagedStandaloneTerminalPreconditionPreparationHistory(t, v)
	var err error
	v.base, err = v.base.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal(err)
	}
	v.service, err = v.service.WithStandalonePatchPreparationProvenance()
	if err != nil {
		t.Fatal(err)
	}
	connection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-terminal-precondition", "standalone-terminal-precondition-target"))
	if err != nil {
		t.Fatal("create the real target managed connection", err)
	}
	siblingConnection, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "standalone-terminal-precondition", "standalone-terminal-precondition-sibling"))
	if err != nil {
		t.Fatal("create the independent same-provider sibling", err)
	}
	target := retainManagedDeletionUnstartedStandalonePatch(t, v, connection)
	sibling := commitManagedDeletionStandalonePatch(t, v, siblingConnection, "terminal-precondition-sibling")
	source, err := v.service.loadManagedProvisioning(v.f.ctx, v.f.tenant, connection.Bearer)
	if err != nil {
		t.Fatal("retain the original writer configuration before connection retirement", err)
	}
	competing := target.request
	competing.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"standalone-terminal-precondition-winner"}]}`)
	winner, err := v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, competing, target.admit)
	if err != nil || winner.Status != 200 || winner.ETag == target.request.IfMatch ||
		parseNativeUser(t, winner).UserName != "standalone-terminal-precondition-winner" {
		t.Fatal("the real competing conditional PATCH did not commit its successor", err)
	}
	response, err := v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
	assertManagedReadDenial(t, response, err, 412)
	c := source.config()
	operation := mutationOperation(scim.UserPatch)
	// This ordinary username PATCH carries no withdrawal/deactivation subject;
	// initialize therefore binds its original resource ID as the kernel user ID.
	expected := identity.CommandBinding{
		CommandID: target.command, TenantID: c.Scope.TenantID, UserID: identity.UserID(target.request.ResourceID),
		ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID,
		PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		CorrelationID: string(target.command), RecordID: target.request.ResourceID,
	}
	originalReceipt := readManagedStandaloneTerminalPreconditionReceipt(t, v, expected)
	defer clear(originalReceipt)
	beforeReplay := snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	response, err = v.service.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
	assertManagedReadDenial(t, response, err, 412)
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != beforeReplay {
		t.Fatal("original terminal PATCH replay reopened provisioning or changed the winning successor")
	}
	current, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserGet, Credential: connection.Bearer, ResourceID: target.request.ResourceID,
	})
	if err != nil || current.Status != 200 || current.ETag != winner.ETag ||
		parseNativeUser(t, current).UserName != "standalone-terminal-precondition-winner" {
		t.Fatal("the original precondition failure changed the competing PATCH's native result", err)
	}

	retireManagedDeletionBulkPreparationScope(t, v, connection)
	v.finishPrerequisites(t)
	selectDisposition := func(hold ConnectionDeletionHoldResult) (*ManagedConnectionService, *ManagedConnectionService) {
		t.Helper()
		prior, err := v.base.WithConnectionDeletionStandalonePreparationDisposition(managedHistoricalStandalonePreparationPolicy(v, hold))
		if err == nil {
			prior, err = prior.WithUnstartedStandalonePatchPreparationRetirement()
		}
		if err != nil {
			t.Fatal("select current independent retention authority and prior retirement profile", err)
		}
		selected, err := prior.WithTerminalPreconditionStandalonePatchPreparationDisposition()
		if err != nil {
			t.Fatal("select the terminal-precondition profile on its own copy", err)
		}
		return prior, selected
	}
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "standalone-terminal-precondition-held")
	_, heldService := selectDisposition(held)
	request := ConnectionDeletionStandalonePreparationRequest{Scope: v.scope, HoldRevision: held.Revision, OriginalCommandID: target.command}
	heldCustody := snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	if out, err := heldService.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "standalone-terminal-precondition-held-dispose")); !errors.As(err, new(identity.ConflictError)) || out != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("the selected terminal profile bypassed the live held deletion", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, true)
	if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != heldCustody {
		t.Fatal("held deletion changed original terminal custody, sibling or the pending connection")
	}
	clearHold := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "standalone-terminal-precondition-clear")
	prior, selected := selectDisposition(clearHold)
	request.HoldRevision = clearHold.Revision
	preserved := snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command)
	retention := snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, sibling.command, clearHold.Revision)
	// The published schema alone does not broaden an existing service. Creating
	// the selected copy must leave its prior unstarted-only reader refusing aborts.
	if out, err := prior.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "standalone-terminal-precondition-not-selected")); !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionStandalonePreparationResult{}) {
		t.Fatal("selecting a copy changed the prior profile's terminal-abort refusal", err)
	}
	assertPreserved := func() {
		t.Helper()
		assertManagedDeletionStandalonePreparation(t, v, sibling, true)
		if snapshotManagedDeletionStandaloneCustody(t, v, target.command, sibling.command) != preserved ||
			snapshotManagedDeletionUnstartedStandaloneRetention(t, v, target.command, sibling.command, clearHold.Revision) != retention {
			t.Fatal("terminal disposition changed original claim/plan/journal, sibling, directory, current hold or pending connection")
		}
		retained := readManagedStandaloneTerminalPreconditionReceipt(t, v, expected)
		defer clear(retained)
		if !bytes.Equal(retained, originalReceipt) {
			t.Fatal("terminal disposition rewrote the original canonical typed precondition result")
		}
	}
	assertManagedDeletionStandalonePreparation(t, v, target, true)
	assertPreserved()
	key := managedDeletionAuditRequestKey(t, "standalone-terminal-precondition-dispose")
	disposed, err := selected.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key)
	if err != nil || disposed.CommandID == "" || disposed.CommandID == target.command ||
		disposed.OriginalCommandID != target.command || disposed.HoldRevision != clearHold.Revision {
		t.Fatal("explicitly selected terminal precondition could not dispose its exact preparation", err)
	}
	assertManagedDeletionStandalonePreparation(t, v, target, false)
	assertPreserved()
	var exactMarker bool
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT request_preparation_erased_by=decode(translate($2,'-_','+/')||'==','base64')
 FROM identity.request_key_mappings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`,
		string(target.command), string(disposed.CommandID)).Scan(&exactMarker); err != nil || !exactMarker {
		t.Fatal("terminal preparation erasure did not retain the exact disposal command marker", err)
	}
	dispositionReceipt := snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID)
	for range 2 {
		_, reconstructed := selectDisposition(clearHold)
		if replay, err := reconstructed.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin, request, key); err != nil || replay != disposed {
			t.Fatal("same-key native replay did not return the exact terminal preparation disposition", err)
		}
		assertManagedDeletionStandalonePreparation(t, v, target, false)
		assertPreserved()
		if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != dispositionReceipt {
			t.Fatal("same-key disposition replay repeated a native effect or rewrote its receipt")
		}
	}
	response, err = selected.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, target.request, target.admit)
	assertManagedReadDenial(t, response, err, 401)
	replayedSibling, err := selected.ExecuteManagedAdmittedPatch(v.f.ctx, v.f.tenant, sibling.request, sibling.admit)
	if err != nil || replayedSibling.Status != sibling.response.Status || replayedSibling.ETag != sibling.response.ETag ||
		replayedSibling.Location != sibling.response.Location || !bytes.Equal(replayedSibling.Body, sibling.response.Body) {
		t.Fatal("target disposition changed the live sibling's actual conditional PATCH replay", err)
	}
	assertPreserved()
	if snapshotManagedDeletionStandaloneDisposition(t, v, disposed.CommandID) != dispositionReceipt {
		t.Fatal("retired bearer denial or sibling replay changed the original native disposition")
	}
}

func installManagedStandaloneTerminalPreconditionPreparationHistory(t *testing.T, v *managedDeletionVerifierFixture) {
	t.Helper()
	history, err := (kernel.SCIMStandaloneTerminalPreconditionPreparationMigrationSource{
		Base: kernel.SCIMStandaloneUnstartedPreparationMigrationSource{
			Base: kernel.SCIMStandalonePreparationProvenanceMigrationSource{
				Base: kernel.SCIMStandalonePreparationDispositionMigrationSource{
					Base: nativeCanonicalFixtureHistory(v.f.tenant), Version: 90, ValidationVersion: 91,
				},
				Version: 92, ValidationVersion: 93, IndexVersion: 94,
			},
			Version: 95, ValidationVersion: 96,
		},
		Version: 98,
	}).Load(v.f.ctx)
	if err != nil {
		t.Fatal("load the additive terminal-precondition history after its exact native predecessor", err)
	}
	tx, err := v.f.pool.Raw().Begin(v.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(v.f.ctx)
	if _, err := tx.Exec(v.f.ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("install the additive terminal guard after the physical unstarted and managed admission guards", err)
	}
	if err := tx.Commit(v.f.ctx); err != nil {
		t.Fatal(err)
	}
}

func readManagedStandaloneTerminalPreconditionReceipt(t *testing.T, v *managedDeletionVerifierFixture, expected identity.CommandBinding) []byte {
	t.Helper()
	var terminal bool
	var claims, audits, events int
	var body []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT c.state='aborted' AND c.terminal_class='conflict' AND c.result_version=1
 AND c.command_plan IS NOT NULL AND NOT i.retired AND i.scim_preparation_retired_by IS NULL,c.result,
 (SELECT count(*) FROM identity.identity_command_id_claims k WHERE k.command_id=c.command_id),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=c.command_id),
 (SELECT count(*) FROM public.identity_outbox_bindings o WHERE o.command_id=c.command_id)
 FROM identity.commands c JOIN identity.identity_command_id_claims i USING(command_id,tenant_id,purpose)
 WHERE c.command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(expected.CommandID)).
		Scan(&terminal, &body, &claims, &audits, &events); err != nil || !terminal || claims != 1 || audits != 1 || events != 0 {
		t.Fatal("real precondition origin lost its terminal journal, live claim, failure audit or no-successor outcome", err)
	}
	// Read the actual native outcome without restoring preparation or granting
	// historical execution/disclosure authority. Full journal/claim/plan bytes are
	// compared independently; this is the writer's existing typed error mapping.
	var receipt struct {
		identity.CommandResult
		FeatureFailure kernel.FeatureFailureCode `json:",omitempty"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		t.Fatal("decode the retained native typed failure", err)
	}
	canonical, err := json.Marshal(receipt)
	defer clear(canonical)
	if err != nil || !bytes.Equal(body, canonical) || receipt.Validate() != nil || receipt.Binding != expected ||
		receipt.Outcome != identity.CommitOutcomeNotCommitted || receipt.Feature == nil ||
		receipt.Feature.Operation != mutationOperation(scim.UserPatch) || receipt.Feature.BeforeVersion != 0 || receipt.Feature.AfterVersion != 0 ||
		receipt.FeatureFailure != kernel.FeatureFailurePrecondition {
		t.Fatal("original canonical result no longer identifies the exact native precondition noncommit", err)
	}
	failure, ok := featureFailure(receipt.CommandResult, kernel.TypedFeatureFailureError{Code: receipt.FeatureFailure})
	if !ok || !errors.Is(failure, scim.ErrPreconditionFailed) {
		t.Fatal("original writer no longer maps the retained terminal failure to its original precondition result")
	}
	return body
}
