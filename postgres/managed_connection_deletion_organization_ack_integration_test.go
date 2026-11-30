//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

type organizationAcknowledgementCommitFaultConn struct{ *nativeFaultConn }

func (c *organizationAcknowledgementCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_organization_acknowledgements")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionOrganizationAcknowledgementRecoversLostCommit(t *testing.T) {
	f, service, created, scope, proof, evidenceKey := managedDeletionOrganizationAcknowledgementFixture(t)
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof,
		managedDeletionAuditRequestKey(t, "organization-recover-sso")); err != nil {
		t.Fatal("accept original SSO retirement", err)
	}
	advanceManagedDeletionOrganizationBulk(t, f, service, scope)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &organizationAcknowledgementCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "organization-lost-commit")
	out, err := uncertain.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) || !fault.hit.Load() {
		t.Fatal("lost COMMIT acknowledgement disclosed success or lost native command custody", err)
	}
	var original []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT acknowledgement FROM scim.connection_delete_organization_acknowledgements
 WHERE cascade_id=$1 AND generation=$2 AND applied_command_id=$3`, string(scope.CascadeID), scope.Generation, string(unknown.CommandID)).
		Scan(&original); err != nil {
		t.Fatal("lost acknowledgement did not follow the actual durable commit", err)
	}
	reconstructed, err := service.WithConnectionDeletionOrganizationAcknowledgements(17,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{17: evidenceKey})
	if err != nil {
		t.Fatal(err)
	}
	stable := snapshotManagedDeletionOrganizationState(t, f)
	recovered, err := reconstructed.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
	if err != nil || recovered.CommandID != unknown.CommandID {
		t.Fatal("reconstructed caller did not recover the original native command", err)
	}
	wire, err := recovered.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(wire, original) || snapshotManagedDeletionOrganizationState(t, f) != stable {
		t.Fatal("recovery changed durable proof or repeated native effects", err)
	}
	assertManagedDeletionOrganizationEffects(t, f, 1)
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
}

func TestManagedConnectionDeletionOrganizationAcknowledgementRejectsUnacceptedSSOAfterExhaustion(t *testing.T) {
	f, service, created, scope, _, _ := managedDeletionOrganizationAcknowledgementFixture(t)
	if progress := advanceManagedDeletionOrganizationBulk(t, f, service, scope); !progress.Exhausted {
		t.Fatal("fixture did not exhaust its empty original workload")
	}
	out, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope,
		managedDeletionAuditRequestKey(t, "organization-exhausted-without-sso"))
	if err == nil || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) {
		t.Fatal("exhausted Bulk inventory replaced accepted SSO retirement proof", err)
	}
	assertManagedDeletionOrganizationEffects(t, f, 0)
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
}

func TestManagedConnectionDeletionOrganizationAcknowledgementRequiresSSOAndScopedExhaustion(t *testing.T) {
	f, service, created, scope, proof, _ := managedDeletionOrganizationAcknowledgementFixture(t)
	assertNotAcknowledged := func(attempt string) {
		t.Helper()
		out, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope,
			managedDeletionAuditRequestKey(t, attempt))
		if err == nil || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) {
			t.Fatal("unfinished downstream work produced or disclosed organization preservation evidence", err)
		}
		assertManagedDeletionOrganizationEffects(t, f, 0)
		assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
	}
	assertNotAcknowledged("organization-before-both-prerequisites")
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof,
		managedDeletionAuditRequestKey(t, "organization-accept-sso")); err != nil {
		t.Fatal("accept the exact SSO retirement proof through its native receiver", err)
	}
	assertNotAcknowledged("organization-before-bulk-progress")
	blocked := managedDeletionBulkCommand(12)
	seedManagedDeletionBulkParent(t, f, scope.Connection, blocked, []string{"running"})
	progress := advanceManagedDeletionOrganizationBulk(t, f, service, scope)
	if progress.Exhausted || progress.BlockedOn != blocked {
		t.Fatal("fixture did not retain the original scope's unresolved Bulk child")
	}
	preserved := snapshotManagedDeletionOrganizationPreserved(t, f)
	assertNotAcknowledged("organization-with-bulk-blocker")
	if snapshotManagedDeletionOrganizationPreserved(t, f) != preserved {
		t.Fatal("refused acknowledgement changed local identities, organization provenance or retained Bulk work")
	}
}

func TestManagedConnectionDeletionOrganizationAcknowledgementPreservesLocalStateAndReplaysOriginal(t *testing.T) {
	f, service, created, scope, proof, evidenceKey := managedDeletionOrganizationAcknowledgementFixture(t)
	sibling := admitManagedDeletionBulkScope(t, f, service, "organization-preserve-sibling")
	seedManagedDeletionBulkParent(t, f, sibling.Connection, managedDeletionBulkCommand(13), []string{"running"})
	liveSibling, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "organization-live-sibling", "organization-live-sibling-create"))
	if err != nil {
		t.Fatal("create an independently usable sibling connection", err)
	}
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof,
		managedDeletionAuditRequestKey(t, "organization-preserve-sso")); err != nil {
		t.Fatal("accept the original scope's signed SSO retirement", err)
	}
	if progress := advanceManagedDeletionOrganizationBulk(t, f, service, scope); !progress.Exhausted || progress.BlockedOn != "" {
		t.Fatal("an unrelated sibling's unresolved child prevented empty scoped exhaustion")
	}
	original := snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope))
	preserved := snapshotManagedDeletionOrganizationPreserved(t, f)
	var before time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	key := managedDeletionAuditRequestKey(t, "organization-preserve-original")
	result, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
	if err != nil || result.CommandID == "" || !result.Acknowledgement.Valid() {
		t.Fatal("acknowledge preservation after native SSO acceptance and scoped Bulk exhaustion", err)
	}
	var after time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	record := result.Acknowledgement.Record()
	want := identity.LifecycleAcknowledgementRecordV1{
		CascadeID: identity.CascadeID(scope.CascadeID), Generation: scope.Generation, ConsumerID: "scim/organization", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID,
		EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		EvidenceKeyVersion: 17, OccurredAtMicroseconds: record.OccurredAtMicroseconds, Digest: record.Digest,
	}
	if record != want || record.Digest == ([32]byte{}) || record.OccurredAtMicroseconds < before.UnixMicro() || record.OccurredAtMicroseconds > after.UnixMicro() {
		t.Fatal("organization evidence lost its exact consumer, original generation, event, independent key or database occurrence time")
	}
	wire, err := result.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := identity.ParseLifecycleAcknowledgementV1(wire, evidenceKey)
	if err != nil || parsed.Record() != record {
		t.Fatal("returned preservation evidence did not authenticate under its independently selected signer", err)
	}
	var stored []byte
	var command string
	var committed, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT a.acknowledgement,a.applied_command_id,
 (SELECT count(*) FROM identity.commands j WHERE j.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64')
  AND j.state='committed' AND j.purpose='identity.scim.connection-delete.organization-ack'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64') AND r.action='identity.scim.connection-delete.organization-ack' AND r.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(a.applied_command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_organization.acknowledged.v1')
 FROM scim.connection_delete_organization_acknowledgements a WHERE a.cascade_id=$1 AND a.generation=$2`,
		string(scope.CascadeID), scope.Generation).Scan(&stored, &command, &committed, &audits, &events); err != nil ||
		!bytes.Equal(stored, wire) || command != string(result.CommandID) || committed != 1 || audits != 1 || events != 1 {
		t.Fatal("durable checkpoint, returned signed bytes, native command, audit and outbox are not bound together", err)
	}
	assertManagedDeletionOrganizationEffects(t, f, 1)
	rotatedKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(18, [32]byte{0x81, 0x42})
	if err != nil {
		t.Fatal(err)
	}
	reconstructed, err := service.WithConnectionDeletionOrganizationAcknowledgements(18,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{17: evidenceKey, 18: rotatedKey})
	if err != nil {
		t.Fatal(err)
	}
	stable := snapshotManagedDeletionOrganizationState(t, f)
	for range 2 {
		replayed, err := reconstructed.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
		if err != nil || replayed.CommandID != result.CommandID || replayed.Acknowledgement.Record() != record {
			t.Fatal("retry replaced the original command, occurrence time or retained signing key", err)
		}
		replayedWire, err := replayed.Acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(replayedWire, wire) || snapshotManagedDeletionOrganizationState(t, f) != stable {
			t.Fatal("retry replaced original bytes or repeated native effects", err)
		}
	}
	if snapshotManagedDeletionOrganizationPreserved(t, f) != preserved || snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope)) != original {
		t.Fatal("preservation checkpoint changed local organization/member/attribution state, sibling work or the original deletion")
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: liveSibling.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("preservation acknowledgement denied an unrelated live sibling bearer", err)
	}
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
}

func TestManagedConnectionDeletionOrganizationAcknowledgementRequiresOriginalScopeAndCurrentAdministrator(t *testing.T) {
	f, service, created, scope, proof, _ := managedDeletionOrganizationAcknowledgementFixture(t)
	if _, err := service.ApplyConnectionDeletionSSOAcknowledgement(f.ctx, f.admin, scope, proof,
		managedDeletionAuditRequestKey(t, "organization-authority-sso")); err != nil {
		t.Fatal(err)
	}
	advanceManagedDeletionOrganizationBulk(t, f, service, scope)
	key := managedDeletionAuditRequestKey(t, "organization-authority-original")
	assertScopeDenied := func() {
		t.Helper()
		for _, test := range []struct {
			name   string
			change func(*ConnectionDeletionBulkScope)
		}{
			{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
			{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
			{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "organization-other-provider" }},
			{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
			{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
			{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
			{"aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
			{"trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
		} {
			t.Run(test.name, func(t *testing.T) {
				changed := scope
				test.change(&changed)
				out, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, changed, key)
				if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) {
					t.Fatal("changed original scope produced or disclosed preservation evidence", err)
				}
			})
		}
	}
	assertScopeDenied()
	f.deny.Store(true)
	out, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
	f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) {
		t.Fatal("current policy denial produced preservation evidence", err)
	}
	assertManagedDeletionOrganizationEffects(t, f, 0)
	if _, err := service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key); err != nil {
		t.Fatal("prior denials prevented the original authorized command", err)
	}
	stable := snapshotManagedDeletionOrganizationState(t, f)
	assertScopeDenied()
	f.deny.Store(true)
	out, err = service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
	f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) {
		t.Fatal("committed replay bypassed current administrator policy", err)
	}
	if snapshotManagedDeletionOrganizationState(t, f) != stable {
		t.Fatal("denied scopes or replay changed native committed effects")
	}
	assertManagedDeletionAuditPending(t, f, service, created, ConnectionDeletionAuditScope(scope))
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal("demote the actual organization administrator", err)
	}
	stable = snapshotManagedDeletionOrganizationState(t, f)
	out, err = service.AcknowledgeConnectionDeletionOrganization(f.ctx, f.admin, scope, key)
	if !errors.As(err, new(identity.ForbiddenError)) || !reflect.DeepEqual(out, ConnectionDeletionOrganizationAcknowledgement{}) || snapshotManagedDeletionOrganizationState(t, f) != stable {
		t.Fatal("retained evidence replaced current membership authority", err)
	}
}

func managedDeletionOrganizationAcknowledgementFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, ConnectionCreateResult, ConnectionDeletionBulkScope, identity.LifecycleAcknowledgementV1, identity.LifecycleAcknowledgementEvidenceKey) {
	t.Helper()
	f, _, ssoService, created, scope, proof, _ := managedDeletionSSOAcknowledgementFixture(t)
	groups := GroupsMigrationSource{Base: UsersMigrationSource{Base: MigrationSource{Version: 40}, Version: 41}, Version: 42}
	admission := BulkAdmissionMigrationSource{Base: groups, Version: 60}
	history, err := (BulkChildExecutionMigrationSource{Base: admission, Version: 61}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if step.Version() < 60 {
			continue
		}
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install native retained Bulk storage", err)
		}
	}
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkInventoryMigrationSource{Version: 62})
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, organizationpg.DirectoryMembershipMigrationSource{Version: 52})
	seedManagedWithdrawalGrant(t, f, string(f.actor), string(scope.Connection.ProviderID), string(scope.Connection.ProviderConnectionID), string(f.actor))
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	evidenceKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(17, [32]byte{0x93, 0x24, 0x61})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{17: evidenceKey}
	service, err := ssoService.WithConnectionDeletionOrganizationAcknowledgements(17, keys)
	if err != nil {
		t.Fatal("select an organization signer independent of retained SSO verification keys", err)
	}
	delete(keys, 17)
	return f, service, created, scope, proof, evidenceKey
}

func advanceManagedDeletionOrganizationBulk(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, scope ConnectionDeletionBulkScope) ConnectionDeletionBulkProgress {
	t.Helper()
	result, err := service.RunConnectionDeletionBulkProgress(f.ctx, f.admin, ConnectionDeletionBulkProgressScope{Inventory: scope},
		managedDeletionAuditRequestKey(t, "organization-native-bulk-progress"))
	if err != nil || result.Revision != 1 || result.CommandID == "" {
		t.Fatal("checkpoint exact scoped inventory through the public native worker", err)
	}
	return result
}

func assertManagedDeletionOrganizationEffects(t *testing.T, f *managedConnectionAdminFixture, want int) {
	t.Helper()
	var checkpoints, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_organization_acknowledgements),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.organization-ack' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.organization-ack' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_organization.acknowledged.v1')`).
		Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != want || commands != want || audits != want || events != want {
		t.Fatal("organization checkpoint, committed native command, audit and event did not occur exactly once together", err)
	}
}

func snapshotManagedDeletionOrganizationPreserved(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'identity',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY parent_id,ordinal) FROM scim.bulk_children c))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot unchanged local authority, attribution and exact sibling workloads", err)
	}
	return state
}

func snapshotManagedDeletionOrganizationState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var acknowledgements string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation)::text,'[]')
 FROM scim.connection_delete_organization_acknowledgements a`).Scan(&acknowledgements); err != nil {
		t.Fatal(err)
	}
	return acknowledgements + snapshotManagedDeletionSSOState(t, f)
}
