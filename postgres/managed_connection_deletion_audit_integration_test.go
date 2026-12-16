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

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedConnectionDeletionAuditAcknowledgesActualOriginalOnce(t *testing.T) {
	f, base, service, created, scope, evidenceKey := managedDeletionAuditFixture(t)
	original := snapshotManagedDeletionAuditOriginal(t, f, scope)
	assertManagedDeletionAuditPending(t, f, service, created, scope)
	var before time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal("read database time before the actual audit acknowledgement", err)
	}
	key := managedDeletionAuditRequestKey(t, "acknowledge-original-delete")
	result, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, key)
	if err != nil || result.CommandID == "" || !result.Acknowledgement.Valid() {
		t.Fatal("acknowledge the retained audit of the actual standalone managed deletion", err)
	}
	var after time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		t.Fatal("read database time after the committed audit acknowledgement", err)
	}
	record := result.Acknowledgement.Record()
	want := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation, ConsumerID: "audit", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID,
		EventSchemaMajor: 1, EventSchemaMinor: 0, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, EvidenceKeyVersion: 7,
		OccurredAtMicroseconds: record.OccurredAtMicroseconds, Digest: record.Digest,
	}
	if record != want || record.Digest == ([32]byte{}) || record.OccurredAtMicroseconds < before.UnixMicro() || record.OccurredAtMicroseconds > after.UnixMicro() {
		t.Fatal("the signed metadata lost the exact original generation, trigger, frozen audit contract, key or database time")
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal("serialize the returned signed acknowledgement", err)
	}
	defer clear(wire)
	parsed, err := identity.ParseLifecycleAcknowledgementV1(wire, evidenceKey)
	if err != nil || parsed.Record() != record {
		t.Fatal("the returned bytes did not authenticate under their retained key", err)
	}
	var checkpointWire []byte
	var appliedCommand string
	var keyVersion uint32
	var occurredAt time.Time
	var committed, audits, events, checkpoints int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.applied_command_id,a.acknowledgement,a.key_version,a.occurred_at,
 (SELECT count(*) FROM identity.commands j WHERE j.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64') AND j.state='committed' AND j.purpose='identity.scim.connection-delete.audit-ack'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64') AND r.action='identity.scim.connection-delete.audit-ack' AND r.outcome=1 AND r.subject_type='scim_connection_deletion_audit'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN public.outbox_messages e ON e.id=o.effect_id
  WHERE o.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_audit.acknowledged.v1'),
 (SELECT count(*) FROM scim.connection_delete_audit_acknowledgements)
 FROM scim.connection_delete_audit_acknowledgements a WHERE a.cascade_id=$1 AND a.generation=$2`,
		string(scope.CascadeID), scope.Generation).Scan(&appliedCommand, &checkpointWire, &keyVersion, &occurredAt, &committed, &audits, &events, &checkpoints); err != nil {
		t.Fatal("read the actual durable acknowledgement and native command effects", err)
	}
	defer clear(checkpointWire)
	if appliedCommand != string(result.CommandID) || !bytes.Equal(checkpointWire, wire) || keyVersion != record.EvidenceKeyVersion ||
		occurredAt.UnixMicro() != record.OccurredAtMicroseconds || committed != 1 || audits != 1 || events != 1 || checkpoints != 1 {
		t.Fatal("the native commit did not retain exactly the returned command, signed bytes, key, time, audit and event")
	}
	if snapshotManagedDeletionAuditOriginal(t, f, scope) != original {
		t.Fatal("audit acknowledgement rewrote the original deletion, retained protected audit, event or managed connection")
	}
	assertManagedDeletionAuditPending(t, f, service, created, scope)
	stable := snapshotManagedDeletionAuditState(t, f)
	rotatedKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(8, [32]byte{0x72, 0x93, 0x24})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		reconstructed, err := base.WithConnectionDeletionAuditAcknowledgements(8, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: evidenceKey, 8: rotatedKey})
		if err != nil {
			t.Fatal("reconstruct the consumer with the original retained signing key", err)
		}
		replayed, err := reconstructed.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, key)
		if err != nil || replayed.CommandID != result.CommandID || replayed.Acknowledgement.Record() != record {
			t.Fatal("exact retry replaced the original command, checkpoint, timestamp or retained signature", err)
		}
		if snapshotManagedDeletionAuditState(t, f) != stable {
			t.Fatal("exact retry recounted or changed committed acknowledgement, command, audit or outbox effects")
		}
		assertManagedDeletionAuditPending(t, f, reconstructed, created, scope)
	}
}

func TestManagedConnectionDeletionAuditRejectsChangedScopeAndCurrentAuthority(t *testing.T) {
	f, _, service, created, scope, _ := managedDeletionAuditFixture(t)
	key := managedDeletionAuditRequestKey(t, "audit-denial-scope")
	assertScopeDenied := func() {
		t.Helper()
		before := snapshotManagedDeletionAuditState(t, f)
		for _, test := range []struct {
			name   string
			change func(*ConnectionDeletionAuditScope)
		}{
			{"tenant", func(s *ConnectionDeletionAuditScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
			{"organization", func(s *ConnectionDeletionAuditScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
			{"provider", func(s *ConnectionDeletionAuditScope) { s.Connection.ProviderID = "other-audit-provider" }},
			{"connection", func(s *ConnectionDeletionAuditScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
			{"cascade", func(s *ConnectionDeletionAuditScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
			{"generation", func(s *ConnectionDeletionAuditScope) { s.Generation++ }},
			{"aggregate version", func(s *ConnectionDeletionAuditScope) { s.AggregateVersion++ }},
			{"trigger", func(s *ConnectionDeletionAuditScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
		} {
			t.Run(test.name, func(t *testing.T) {
				changed := scope
				test.change(&changed)
				out, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, changed, key)
				var forbidden identity.ForbiddenError
				if !errors.As(err, &forbidden) || !reflect.DeepEqual(out, ConnectionDeletionAuditAcknowledgement{}) {
					t.Fatal("changed original-deletion scope created or disclosed an acknowledgement", err)
				}
			})
		}
		f.deny.Store(true)
		out, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, key)
		f.deny.Store(false)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) || !reflect.DeepEqual(out, ConnectionDeletionAuditAcknowledgement{}) {
			t.Fatal("current policy denial created or recovered a signed acknowledgement", err)
		}
		if snapshotManagedDeletionAuditState(t, f) != before {
			t.Fatal("scope or policy denial changed the original or native acknowledgement stores")
		}
		assertManagedDeletionAuditPending(t, f, service, created, scope)
	}
	assertScopeDenied()
	if out, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, key); err != nil || !out.Acknowledgement.Valid() {
		t.Fatal("denied scopes prevented the exact authorized acknowledgement", err)
	}
	assertScopeDenied()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal("demote the actual administrator after the retained acknowledgement", err)
	}
	before := snapshotManagedDeletionAuditState(t, f)
	out, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, key)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(out, ConnectionDeletionAuditAcknowledgement{}) {
		t.Fatal("retained signed evidence replaced current organization administrator authority", err)
	}
	view, err := service.ConnectionGet(f.ctx, ConnectionGetRequest{Authentication: f.admin, ConnectionID: scope.Connection.ProviderConnectionID})
	if !isManagedReadForbidden(err) || view.Version() != 0 {
		t.Fatal("a demoted administrator received the protected connection view", err)
	}
	if snapshotManagedDeletionAuditState(t, f) != before {
		t.Fatal("demoted replay changed the original or native acknowledgement stores")
	}
}

func TestManagedConnectionDeletionAuditRefusesMissingOrCorruptRetainedOriginal(t *testing.T) {
	for _, test := range []struct {
		name     string
		mutation string
	}{
		{"missing binding", `DELETE FROM audit.identity_command_bindings
 WHERE command_id=(SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)`},
		{"corrupt binding", `UPDATE audit.identity_command_bindings SET binding_digest=sha256('corrupt-owned-audit-binding')
 WHERE command_id=(SELECT decode(translate(command_id,'-_','+/')||'==','base64') FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)`},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, _, service, created, scope, _ := managedDeletionAuditFixture(t)
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			// Only the isolated, disposable fixture is corrupted; the real
			// retained-evidence routine and consumer remain unchanged.
			if _, err := tx.Exec(f.ctx, `ALTER TABLE audit.identity_command_bindings DISABLE TRIGGER identity_command_bindings_reject_change`); err != nil {
				t.Fatal("open the isolated retained-audit fault fixture", err)
			}
			changed, err := tx.Exec(f.ctx, test.mutation, string(scope.CascadeID), scope.Generation)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("corrupt exactly the actual original deletion binding", err)
			}
			// Deleting a binding queues a check for the deferred retention
			// revision foreign key, and ALTER TABLE refuses a table with pending
			// trigger events. Run deferred checks now; no revision references
			// this deletion command.
			if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
				t.Fatal("check the deferred retained-audit references", err)
			}
			if _, err := tx.Exec(f.ctx, `ALTER TABLE audit.identity_command_bindings ENABLE TRIGGER identity_command_bindings_reject_change`); err != nil {
				t.Fatal("restore the retained-audit guard before exercising the consumer", err)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal("commit the isolated retained-evidence fault", err)
			}
			original := snapshotManagedDeletionAuditOriginal(t, f, scope)
			out, err := service.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, managedDeletionAuditRequestKey(t, "missing-or-corrupt-original"))
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || !reflect.DeepEqual(out, ConnectionDeletionAuditAcknowledgement{}) {
				t.Fatal("missing or conflicting actual retained audit became a successful acknowledgement", err)
			}
			var checkpoints, commands, audits, events int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_audit_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.audit-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.audit-ack' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_audit.acknowledged.v1')`).Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != 0 || commands != 0 || audits != 0 || events != 0 {
				t.Fatal("failed retained-evidence validation committed a provisional checkpoint, native command, audit or event", err)
			}
			if snapshotManagedDeletionAuditOriginal(t, f, scope) != original {
				t.Fatal("failed acknowledgement repaired, replaced or otherwise changed the retained original")
			}
			assertManagedDeletionAuditPending(t, f, service, created, scope)
		})
	}
}

func TestManagedConnectionDeletionAuditFinalAuthorityLossRollsBackCheckpoint(t *testing.T) {
	f, _, service, created, scope, _ := managedDeletionAuditFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_audit_ack_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM scim.connection_delete_audit_acknowledgements a
  WHERE a.cascade_id=NEW.cascade_id AND a.generation=NEW.generation
  AND a.applied_command_id=NEW.applied_command_id AND a.acknowledgement=NEW.acknowledgement) THEN
  RAISE EXCEPTION 'fixture did not reach the provisional signed audit checkpoint';
 END IF;
 UPDATE organization.memberships m
 SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 FROM scim.connection_delete_cascades d
 WHERE d.cascade_id=NEW.cascade_id AND d.generation=NEW.generation
 AND m.tenant_id=d.tenant_id AND m.organization_id=d.organization_id AND m.user_id=$q$`+string(f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find original administrator authority'; END IF;
 RAISE NOTICE USING ERRCODE='PZ001',MESSAGE='owned final audit acknowledgement authority loss reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_audit_ack_authority_loss AFTER INSERT ON scim.connection_delete_audit_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_audit_ack_authority_loss()`); err != nil {
		t.Fatal("install same-Work authority loss after the actual signed checkpoint insert", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ001" {
				reached.Store(true)
			}
		}
		return nil
	})
	readAuthority := func() string {
		t.Helper()
		var membership string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_jsonb(m)::text FROM organization.memberships m
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)).Scan(&membership); err != nil {
			t.Fatal("read the actual administrator authority", err)
		}
		return membership
	}
	original := snapshotManagedDeletionAuditOriginal(t, f, scope)
	authority := readAuthority()
	result, err := selected.AcknowledgeConnectionDeletionAudit(f.ctx, f.admin, scope, managedDeletionAuditRequestKey(t, "audit-final-authority-loss"))
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || !reflect.DeepEqual(result, ConnectionDeletionAuditAcknowledgement{}) || !reached.Load() {
		t.Fatal("final authority loss did not deny an actually inserted provisional signed checkpoint", err)
	}
	if readAuthority() != authority || snapshotManagedDeletionAuditOriginal(t, f, scope) != original {
		t.Fatal("final denial retained the organization change or altered the original deletion, protected audit or pending projection")
	}
	var checkpoints, commands, events, successful, denied int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_audit_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.audit-ack' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete.audit-ack'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id)
  JOIN audit.records r ON r.record_id=a.event_id WHERE c.purpose='identity.scim.connection-delete.audit-ack' AND r.outcome=$1),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id)
  JOIN audit.records r ON r.record_id=a.event_id WHERE c.purpose='identity.scim.connection-delete.audit-ack' AND r.outcome=$2)`,
		int16(audit.OutcomeSucceeded), int16(audit.OutcomeDenied)).Scan(&checkpoints, &commands, &events, &successful, &denied); err != nil || checkpoints != 0 || commands != 0 || events != 0 || successful != 0 || denied != 1 {
		t.Fatal("final authority loss must roll back the signed checkpoint and successful effects, retaining only the denial audit", err)
	}
	assertManagedDeletionAuditPending(t, f, service, created, scope)
}

func managedDeletionAuditFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, *ManagedConnectionService, ConnectionCreateResult, ConnectionDeletionAuditScope, identity.LifecycleAcknowledgementEvidenceKey) {
	t.Helper()
	f := newManagedConnectionAdminFixture(t)
	base, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	created, err := base.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "audit-delete-provider", "audit-delete-create"))
	if err != nil {
		t.Fatal("create a real standalone managed connection", err)
	}
	scope := ConnectionDeletionAuditScope(finishManagedDeletionBulkScope(t, f, base, created))
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x84, 0x29})
	if err != nil {
		t.Fatal(err)
	}
	service, err := base.WithConnectionDeletionAuditAcknowledgements(7, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key})
	if err != nil {
		t.Fatal("select the native standalone audit consumer", err)
	}
	var exactOriginal bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT j.state='committed' AND j.purpose='identity.scim.connection-delete'
 AND d.aggregate_version=$3 AND d.trigger_event_id=$4 AND d.state='pending'
 AND a.event_index=0 AND a.retention_policy_version=1 AND a.canonical_sha256=r.canonical_sha256
 AND r.action='identity.scim.delete_connection' AND r.outcome=1 AND r.subject_type='scim_connection' AND r.subject_id=d.connection_id
 AND r.tenant_id=d.tenant_id AND r.actor_id=$5
 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'
 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}'=d.command_id
 AND e.id=d.trigger_event_id AND e.topic='scim_connection.deletion_requested.v1'
 FROM scim.connection_delete_cascades d
 JOIN identity.commands j ON j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
 JOIN audit.identity_command_bindings a ON a.command_id=j.command_id AND a.tenant_id=d.tenant_id
 JOIN audit.records r ON r.record_id=a.event_id
 JOIN public.identity_outbox_bindings o ON o.command_id=j.command_id
 JOIN public.outbox_messages e ON e.id=o.effect_id
 WHERE d.cascade_id=$1 AND d.generation=$2`, string(scope.CascadeID), scope.Generation, scope.AggregateVersion, scope.TriggerEventID, string(f.actor)).Scan(&exactOriginal); err != nil || !exactOriginal {
		t.Fatal("fixture lacks the real committed deleting command, protected original audit and exact retained trigger", err)
	}
	return f, base, service, created, scope, key
}

func managedDeletionAuditRequestKey(t *testing.T, raw string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func assertManagedDeletionAuditPending(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, created ConnectionCreateResult, scope ConnectionDeletionAuditScope) {
	t.Helper()
	var pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state='deletion-pending' AND c.version=$3 AND d.state='pending'
 AND d.aggregate_version=c.version AND d.trigger_event_id=$4 AND d.legal_hold IS NULL
 FROM scim.connection_delete_cascades d JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2`, string(scope.CascadeID), scope.Generation, scope.AggregateVersion, scope.TriggerEventID).Scan(&pending); err != nil || !pending {
		t.Fatal("audit acknowledgement settled cleanup, changed legal hold or altered the pending local denial", err)
	}
	view, err := service.ConnectionGet(f.ctx, ConnectionGetRequest{Authentication: f.admin, ConnectionID: scope.Connection.ProviderConnectionID})
	if err != nil || view.Scope() != created.Connection.Scope() || view.Version() != scope.AggregateVersion {
		t.Fatal("the current administrator lost the exact unchanged managed projection", err)
	}
	out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, out, err, 401)
}

func snapshotManagedDeletionAuditOriginal(t *testing.T, f *managedConnectionAdminFixture, scope ConnectionDeletionAuditScope) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `WITH original AS (
 SELECT command_id,decode(translate(command_id,'-_','+/')||'==','base64') AS raw_command FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)
 SELECT jsonb_build_object(
 'cascade',(SELECT to_jsonb(d) FROM scim.connection_delete_cascades d WHERE cascade_id=$1 AND generation=$2),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY connection_id) FROM scim.managed_connections m),
 'command',(SELECT to_jsonb(j) FROM identity.commands j JOIN original o ON j.command_id=o.raw_command),
 'bindings',(SELECT jsonb_agg(to_jsonb(a) ORDER BY event_index) FROM audit.identity_command_bindings a JOIN original o ON a.command_id=o.raw_command),
 'audit',(SELECT jsonb_agg(to_jsonb(r) ORDER BY record_id) FROM audit.records r WHERE r.action='identity.scim.delete_connection'),
 'outbox_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY effect_id) FROM public.identity_outbox_bindings b JOIN original o ON b.command_id=o.raw_command),
 'outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.outbox_messages e JOIN public.identity_outbox_bindings b ON b.effect_id=e.id JOIN original o ON b.command_id=o.raw_command))::text`,
		string(scope.CascadeID), scope.Generation).Scan(&state); err != nil {
		t.Fatal("snapshot the actual retained original and pending managed projection", err)
	}
	return state
}

func snapshotManagedDeletionAuditState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'acknowledgements',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_audit_acknowledgements a),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY command_id) FROM identity.commands j),
 'audit_bindings',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a),
 'audit',(SELECT jsonb_agg(to_jsonb(r) ORDER BY record_id) FROM audit.records r),
 'outbox_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY to_jsonb(b)::text) FROM public.identity_outbox_bindings b),
 'outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM public.outbox_messages e))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot native audit acknowledgements, journal and effects", err)
	}
	return state
}
