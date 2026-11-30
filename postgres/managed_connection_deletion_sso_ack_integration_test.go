//go:build integration

package scimpostgres

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionSSOAcknowledgementRetainsOriginalAndReplays(t *testing.T) {
	f, base, service, created, scope, proof, evidenceKey := managedDeletionSSOAcknowledgementFixture(t)
	original := snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope))
	key := managedDeletionAuditRequestKey(t, "apply-sso-original")
	result, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
	if err != nil || result.CommandID == "" || result.Acknowledgement.Record() != proof.Record() {
		t.Fatal("apply the exact original signed SSO retirement proof", err)
	}
	wire, err := proof.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	var command string
	var checkpoints, commands, audits, events, other int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.acknowledgement,a.applied_command_id,
 (SELECT count(*) FROM scim.connection_delete_sso_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.sso-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.sso-ack' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_sso.acknowledged.v1'),
 (SELECT count(*) FROM scim.connection_delete_audit_acknowledgements)
 FROM scim.connection_delete_sso_acknowledgements a WHERE cascade_id=$1 AND generation=$2`,
		string(scope.CascadeID), scope.Generation).Scan(&stored, &command, &checkpoints, &commands, &audits, &events, &other); err != nil ||
		!bytes.Equal(stored, wire) || command != string(result.CommandID) || checkpoints != 1 || commands != 1 || audits != 1 || events != 1 || other != 0 {
		t.Fatal("receiver did not atomically retain original proof bytes with its own command, audit and outbox only", err)
	}
	rotated, err := identity.NewLifecycleAcknowledgementEvidenceKey(8, [32]byte{0x89, 0x45})
	if err != nil {
		t.Fatal(err)
	}
	stable := snapshotManagedDeletionSSOState(t, f)
	for range 2 {
		reconstructed, err := base.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey, 8: rotated})
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := reconstructed.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
		if err != nil || replayed.CommandID != result.CommandID || replayed.Acknowledgement.Record() != proof.Record() {
			t.Fatal("exact replay changed the command, signed checkpoint, occurrence time or key", err)
		}
		if snapshotManagedDeletionSSOState(t, f) != stable {
			t.Fatal("exact retry repeated a checkpoint, command, audit or outbox effect")
		}
		assertManagedDeletionAuditPending(t, f, reconstructed, created, ConnectionDeletionAuditScope(scope))
	}
	changed, err := identity.SealLifecycleAcknowledgementV1(managedDeletionSSOProofSpec(scope, time.UnixMicro(proof.Record().OccurredAtMicroseconds+1)), evidenceKey)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, changed, key)
	if !errors.As(err, new(identity.ConflictError)) || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || snapshotManagedDeletionSSOState(t, f) != stable {
		t.Fatal("same-key different original proof did not conflict without mutation or disclosure", err)
	}
	f.deny.Store(true)
	out, err = service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, key)
	f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || snapshotManagedDeletionSSOState(t, f) != stable {
		t.Fatal("exact committed replay bypassed current administrator policy", err)
	}
	if snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope)) != original {
		t.Fatal("receiver rewrote original admission, pending projection or protected evidence")
	}
}

func TestManagedConnectionDeletionSSOAcknowledgementFreezesDedicatedRetainedKeys(t *testing.T) {
	f, base, _, _, scope, proof, evidenceKey := managedDeletionSSOAcknowledgementFixture(t)
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey}
	selected, err := base.WithConnectionDeletionSSOAcknowledgements(keys)
	if err != nil {
		t.Fatal(err)
	}
	delete(keys, 7)
	result, err := selected.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, managedDeletionAuditRequestKey(t, "sso-frozen-keys"))
	if err != nil || !result.Acknowledgement.Valid() {
		t.Fatal("caller mutation changed the selected verifier key set", err)
	}
	unrelated, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x21, 0x77})
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := base.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: unrelated})
	if err != nil {
		t.Fatal(err)
	}
	stable := snapshotManagedDeletionSSOState(t, f)
	out, err := wrongKey.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, managedDeletionAuditRequestKey(t, "sso-frozen-keys"))
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || snapshotManagedDeletionSSOState(t, f) != stable {
		t.Fatal("a typed proof authenticated outside the dedicated retained SSO keys", err)
	}
}

func TestManagedConnectionDeletionSSOAcknowledgementFinalAuthorityLossRollsBack(t *testing.T) {
	f, _, service, created, scope, proof, _ := managedDeletionSSOAcknowledgementFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_sso_ack_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE organization.memberships m SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 FROM scim.connection_delete_cascades d WHERE d.cascade_id=NEW.cascade_id AND d.generation=NEW.generation
 AND m.tenant_id=d.tenant_id AND m.organization_id=d.organization_id AND m.user_id=$q$`+string(f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find actual administrator'; END IF;
 RAISE NOTICE USING ERRCODE='PZ002',MESSAGE='owned provisional SSO checkpoint reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_sso_ack_authority_loss AFTER INSERT ON scim.connection_delete_sso_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_sso_ack_authority_loss()`); err != nil {
		t.Fatal("install same-Work authority loss after the provisional checkpoint", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ002" {
				reached.Store(true)
			}
		}
		return nil
	})
	out, err := selected.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, managedDeletionAuditRequestKey(t, "sso-final-authority-loss"))
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) || !reached.Load() {
		t.Fatal("final authority loss did not deny the actually staged checkpoint", err)
	}
	var checkpoints, commands, events, successes int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_sso_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.sso-ack' AND state='committed'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_sso.acknowledged.v1'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.sso-ack' AND outcome=1)`).
		Scan(&checkpoints, &commands, &events, &successes); err != nil || checkpoints != 0 || commands != 0 || events != 0 || successes != 0 {
		t.Fatal("authority loss retained provisional checkpoint or success effects", err)
	}
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
}

func snapshotManagedDeletionSSOState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var checkpoints string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation)::text,'[]') FROM scim.connection_delete_sso_acknowledgements a`).Scan(&checkpoints); err != nil {
		t.Fatal(err)
	}
	return checkpoints + snapshotManagedDeletionAuditState(t, f)
}

func TestManagedConnectionDeletionSSOAcknowledgementRejectsProofScopeAndAuthority(t *testing.T) {
	f, _, service, created, scope, proof, evidenceKey := managedDeletionSSOAcknowledgementFixture(t)
	spec := managedDeletionSSOProofSpec(scope, time.UnixMicro(proof.Record().OccurredAtMicroseconds))
	for _, test := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "audit" }},
		{"generation", func(s *identity.LifecycleAcknowledgementSpecV1) { s.Generation++ }},
		{"event", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.EventID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		}},
		{"contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
		{"event schema", func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventSchemaMajor++ }},
		{"checkpoint", func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion++ }},
		{"mutation", func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion++ }},
		{"not applicable", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{"unknown", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementOutcomeUnknown
			s.LimitationCode = identity.LifecycleLimitationOutcomeUnknown
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := spec
			test.change(&changed)
			bad, err := identity.SealLifecycleAcknowledgementV1(changed, evidenceKey)
			if err != nil {
				t.Fatal("seal the deliberately mismatched producer proof", err)
			}
			out, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, bad, managedDeletionAuditRequestKey(t, "sso-reject-"+strings.ReplaceAll(test.name, " ", "-")))
			if err == nil || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) {
				t.Fatal("mismatched or inconclusive proof applied or disclosed a checkpoint", err)
			}
		})
	}
	changedScope := scope
	changedScope.Connection.ProviderID = "other-sso-provider"
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, changedScope, proof, managedDeletionAuditRequestKey(t, "sso-wrong-provider")); err == nil {
		t.Fatal("exact event proof authorized a foreign provider scope")
	}
	f.deny.Store(true)
	out, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof, managedDeletionAuditRequestKey(t, "sso-policy-denied"))
	f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionSSOAcknowledgement{}) {
		t.Fatal("signed proof replaced current administrator policy", err)
	}
	var checkpoints int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM scim.connection_delete_sso_acknowledgements`).Scan(&checkpoints); err != nil || checkpoints != 0 {
		t.Fatal("rejected proof or authority wrote a checkpoint", err)
	}
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
}

func managedDeletionSSOAcknowledgementFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, *ManagedConnectionService, ConnectionCreateResult, ConnectionDeletionBulkScope, identity.LifecycleAcknowledgementV1, identity.LifecycleAcknowledgementEvidenceKey) {
	t.Helper()
	f, base, _, created, auditScope, _ := managedDeletionAuditFixture(t)
	evidenceKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x68, 0x27, 0x91})
	if err != nil {
		t.Fatal(err)
	}
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	scope := ConnectionDeletionBulkScope(auditScope)
	var at time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	proof, err := identity.SealLifecycleAcknowledgementV1(managedDeletionSSOProofSpec(scope, at), evidenceKey)
	if err != nil {
		t.Fatal(err)
	}
	service, err := base.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey})
	if err != nil {
		t.Fatal(err)
	}
	return f, base, service, created, scope, proof, evidenceKey
}

func managedDeletionSSOProofSpec(scope ConnectionDeletionBulkScope, at time.Time) identity.LifecycleAcknowledgementSpecV1 {
	return identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation,
		ConsumerID: "sso", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1,
		EventID: scope.TriggerEventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: at.UnixMicro()}
}
