//go:build integration

package scimpostgres

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func newManagedDeletionSCIMAcknowledgementFixture(t *testing.T) (*managedDeletionVerifierFixture, identity.LifecycleAcknowledgementEvidenceKey) {
	t.Helper()
	v := newManagedDeletionMaterialObservationFixture(t)
	selectManagedDeletionMaterialObservationWriters(t, v)
	installManagedStandalonePreparationCutoverFixture(t, v)
	installManagedDeletionMaterialLegacyPresence(t, v)
	installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionSCIMAcknowledgementMigrationSource{Version: 101})
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(29, [32]byte{0x19, 0x68, 0x53})
	if err != nil {
		t.Fatal(err)
	}
	return v, key
}

func selectManagedDeletionSCIMAcknowledgement(t *testing.T, v *managedDeletionVerifierFixture, clear ConnectionDeletionHoldResult,
	key identity.LifecycleAcknowledgementEvidenceKey,
) *ManagedConnectionService {
	t.Helper()
	selected := selectStandalonePreparationInventory(t, v, clear)
	selected, err := selected.WithConnectionDeletionSCIMAcknowledgements(29, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{29: key})
	if err != nil {
		t.Fatal("select the separately keyed native SCIM consumer", err)
	}
	return selected
}

func TestManagedConnectionDeletionSCIMAcknowledgementSignsAndReplaysOriginal(t *testing.T) {
	v, evidenceKey := newManagedDeletionSCIMAcknowledgementFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "scim-ack-clear")
	selected := selectManagedDeletionSCIMAcknowledgement(t, v, clear, evidenceKey)
	scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clear.Revision}
	out, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope,
		managedDeletionAuditRequestKey(t, "scim-ack-incomplete-material"))
	if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSCIMAcknowledgement{}) {
		t.Fatal("empty inventory substituted for actual native material checkpoints", err)
	}
	assertManagedDeletionSCIMAcknowledgementEffects(t, v, 0)
	finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
	original := snapshotManagedDeletionAuditOriginal(t, v.f, ConnectionDeletionAuditScope(v.scope))
	key := managedDeletionAuditRequestKey(t, "scim-ack-original")
	result, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope, key)
	if err != nil || result.CommandID == "" || !result.Acknowledgement.Valid() {
		t.Fatal("actual completed local cleanup did not commit its signed native SCIM acknowledgement", err)
	}
	record := result.Acknowledgement.Record()
	want := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(v.scope.CascadeID), Generation: v.scope.Generation, ConsumerID: "scim", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: v.scope.TriggerEventID,
		EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		EvidenceKeyVersion: 29, OccurredAtMicroseconds: record.OccurredAtMicroseconds, Digest: record.Digest,
	}
	if record != want || record.Digest == ([32]byte{}) || record.OccurredAtMicroseconds <= 0 {
		t.Fatal("SCIM acknowledgement lost its original event, consumer, generation or dedicated signer")
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := identity.ParseLifecycleAcknowledgementV1(wire, evidenceKey)
	if err != nil || verified.Record() != record {
		t.Fatal("original SCIM proof does not authenticate under its selected independent key", err)
	}
	assertManagedDeletionSCIMAcknowledgementEffects(t, v, 1)
	if snapshotManagedDeletionAuditOriginal(t, v.f, ConnectionDeletionAuditScope(v.scope)) != original {
		t.Fatal("local acknowledgement changed the original pending connection, cascade or retained admission")
	}
	assertManagedDeletionAuditPending(t, v.f, selected, v.created, ConnectionDeletionAuditScope(v.scope))
	rotated, err := identity.NewLifecycleAcknowledgementEvidenceKey(30, [32]byte{0x72, 0x36})
	if err != nil {
		t.Fatal(err)
	}
	reconstructed, err := selected.WithConnectionDeletionSCIMAcknowledgements(30,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{29: evidenceKey, 30: rotated})
	if err != nil {
		t.Fatal(err)
	}
	held := v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "scim-ack-later-held")
	for range 2 {
		replayed, err := reconstructed.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope, key)
		if err != nil || replayed.CommandID != result.CommandID || replayed.Acknowledgement.Record() != record {
			t.Fatal("exact retry reminted proof, renewed time or readmitted a historical acknowledgement", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, wire) {
			t.Fatal("retained-key retry changed the original signed bytes", err)
		}
	}
	for _, revision := range []uint64{clear.Revision, held.Revision} {
		request := scope
		request.HoldRevision = revision
		out, err := reconstructed.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, request,
			managedDeletionAuditRequestKey(t, "scim-ack-held-fresh-"+strconv.FormatUint(revision, 10)))
		if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSCIMAcknowledgement{}) {
			t.Fatal("fresh held or stale-clear command disclosed an acknowledgement", err)
		}
	}
	v.f.deny.Store(true)
	denied, err := reconstructed.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope, key)
	v.f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(denied, ConnectionDeletionSCIMAcknowledgement{}) {
		t.Fatal("original-key replay bypassed current administrator authority", err)
	}
	assertManagedDeletionSCIMAcknowledgementEffects(t, v, 1)
}

func TestManagedConnectionDeletionSCIMAcknowledgementRequiresActualKnownAndLegacyAbsence(t *testing.T) {
	for _, origin := range []string{"known-target", "legacy-sibling"} {
		t.Run(origin, func(t *testing.T) {
			v := newManagedDeletionMaterialObservationFixture(t)
			target := createManagedDeletionMaterialObservationConnection(t, v, "scim-ack-target")
			siblingConnection := createManagedDeletionMaterialObservationConnection(t, v, "scim-ack-sibling")
			var sibling managedDeletionStandalonePatch
			if origin == "legacy-sibling" {
				sibling = commitManagedDeletionStandalonePatch(t, v, siblingConnection, "scim-ack-legacy-sibling")
			}
			selectManagedDeletionMaterialObservationWriters(t, v)
			known := commitManagedDeletionStandalonePatch(t, v, target, "scim-ack-known-target")
			if origin == "known-target" {
				sibling = commitManagedDeletionStandalonePatch(t, v, siblingConnection, "scim-ack-known-sibling")
			}
			installManagedStandalonePreparationCutoverFixture(t, v)
			installManagedDeletionMaterialLegacyPresence(t, v)
			installSource(t, v.f.ctx, v.f.pool, ConnectionDeletionSCIMAcknowledgementMigrationSource{Version: 101})
			retireManagedDeletionMaterialObservationConnection(t, v, target)
			v.finishPrerequisites(t)
			clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "scim-ack-material-clear")
			finishManagedDeletionSettlementMaterial(t, v, clear.Revision)
			evidenceKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(29, [32]byte{0x19, 0x68, 0x53})
			if err != nil {
				t.Fatal(err)
			}
			selected := selectManagedDeletionSCIMAcknowledgement(t, v, clear, evidenceKey)
			scope := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: v.scope, HoldRevision: clear.Revision}
			before := snapshotManagedDeletionSCIMPreparationCustody(t, v, known.command, sibling.command)
			out, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope,
				managedDeletionAuditRequestKey(t, "scim-ack-retained-"+origin))
			if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSCIMAcknowledgement{}) ||
				snapshotManagedDeletionSCIMPreparationCustody(t, v, known.command, sibling.command) != before {
				t.Fatal("retained local custody was erased, acknowledged or disclosed as absent", err)
			}
			assertManagedDeletionSCIMAcknowledgementEffects(t, v, 0)
			disposed, err := selected.DisposeConnectionDeletionStandalonePreparation(v.f.ctx, v.f.admin,
				ConnectionDeletionStandalonePreparationRequest{Scope: v.scope, HoldRevision: clear.Revision, OriginalCommandID: known.command},
				managedDeletionAuditRequestKey(t, "scim-ack-dispose-known"))
			if err != nil || disposed.OriginalCommandID != known.command {
				t.Fatal("dispose actual target input through its existing separately authorized owner", err)
			}
			out, err = selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope,
				managedDeletionAuditRequestKey(t, "scim-ack-after-known-"+origin))
			if origin == "legacy-sibling" {
				if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSCIMAcknowledgement{}) {
					t.Fatal("known-only absence bypassed tenant-ambiguous retained legacy custody", err)
				}
				assertManagedDeletionSCIMAcknowledgementEffects(t, v, 0)
			} else {
				if err != nil || out.CommandID == "" {
					t.Fatal("an unrelated known sibling prevented the target's actual local acknowledgement", err)
				}
				assertManagedDeletionSCIMAcknowledgementEffects(t, v, 1)
			}
			assertManagedDeletionStandalonePreparation(t, v, sibling, true)
		})
	}
}

func snapshotManagedDeletionSCIMPreparationCustody(t *testing.T, v *managedDeletionVerifierFixture, first, second identity.CommandID) string {
	t.Helper()
	var snapshot string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT jsonb_agg(to_jsonb(m) ORDER BY command_id)::text
 FROM identity.request_key_mappings m WHERE command_id IN
 (decode(translate($1,'-_','+/')||'==','base64'),decode(translate($2,'-_','+/')||'==','base64'))`,
		string(first), string(second)).Scan(&snapshot); err != nil {
		t.Fatal("snapshot exact retained target and sibling preparation bytes", err)
	}
	return snapshot
}

func assertManagedDeletionSCIMAcknowledgementEffects(t *testing.T, v *managedDeletionVerifierFixture, want int) {
	t.Helper()
	var checkpoints, committed, audits, events int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_scim_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.scim-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.scim-ack' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_scim.acknowledged.v1')`).
		Scan(&checkpoints, &committed, &audits, &events); err != nil || checkpoints != want || committed != want || audits != want || events != want {
		t.Fatal("SCIM checkpoint, native command, audit and outbox did not commit exactly once", checkpoints, committed, audits, events, err)
	}
}
