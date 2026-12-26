//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func applySCIMOrganizationDeletion(ctx context.Context, t *testing.T, f *nativeFixture, c *OrganizationDeletionConsumer, s OrganizationDeletionScope) (OrganizationDeletionResult, error) {
	t.Helper()
	var out OrganizationDeletionResult
	err := pgx.BeginFunc(ctx, f.pool.Raw(), func(tx pgx.Tx) error {
		var err error
		out, err = c.Apply(ctx, tx, s)
		return err
	})
	return out, err
}

// The scim and scim/organization consumers name the organization's
// connections that are not yet deleted, never start a deletion, and
// acknowledge applied once the connection deletion settles; an organization
// without SCIM connections acknowledges not-applicable. Composed managed
// storage that is missing is refused.
func TestOrganizationDeletionObservesSCIMConnectionDeletion(t *testing.T) {
	f := newNativeFixture(t)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(4, [32]byte{0x53})
	if err != nil {
		t.Fatal(err)
	}
	config := func(consumer string) OrganizationDeletionConfig {
		return OrganizationDeletionConfig{Consumer: consumer, Managed: true, EvidenceKey: key, Limit: 10}
	}
	if _, err := NewOrganizationDeletionConsumer(f.ctx, f.pool, config(OrganizationDeletionOrganizationConsumerID)); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a composed managed consumer was built without managed connection storage", err)
	}
	installManagedConnectionFixtureMigration(t, f)
	seedManagedDeletionMigrationConnection(t, f)
	for _, step := range managedDeletionFixtureMigrations(t, f) {
		applyManagedDeletionFixtureMigration(t, f, step)
	}
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	installSource(t, f.ctx, f.pool, ConnectionDeletionOrganizationAcknowledgementMigrationSource{Version: 81})
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAEA','scim-deletion-empty','Empty','active',1,1,1,1)`); err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := OrganizationDeletionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", CascadeID: cascade, Generation: 1, ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
	consumers := map[string]*OrganizationDeletionConsumer{}
	for _, id := range []string{OrganizationDeletionSCIMConsumerID, OrganizationDeletionOrganizationConsumerID} {
		consumer, err := NewOrganizationDeletionConsumer(f.ctx, f.pool, config(id))
		if err != nil {
			t.Fatal(err)
		}
		consumers[id] = consumer
		if _, err := applySCIMOrganizationDeletion(f.ctx, t, f, consumer, scope); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("the consumer ran for an active organization", id, err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='archived' WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ'`); err != nil {
		t.Fatal("archive the organizations", err)
	}
	snapshot := func() string {
		t.Helper()
		var s string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object('connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c),
 'cascades',(SELECT coalesce(jsonb_agg(to_jsonb(d)),'[]') FROM scim.connection_delete_cascades d))::text`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// A second managed connection; the first one's deletion has recorded its
	// organization acknowledgement but is not yet settled. The acknowledgement
	// chain's SSO and bulk progress rows are out of scope here, so the row is
	// written with foreign keys and guards deferred to the fixture.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,organization_id,provider_id,'AAAAAAAAAAAAAAAAAAAACA',credential_id,credential_digest,
 configuration_digest,version,state,expires_at,authority_version,organization_credential_version,
 'AAAAAAAAAAAAAAAAAAAACQ',effect_digest FROM scim.connections WHERE connection_id='AAAAAAAAAAAAAAAAAAAAAw';
 INSERT INTO scim.managed_connections(tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 SELECT tenant_id,organization_id,provider_id,'AAAAAAAAAAAAAAAAAAAACA',mappings,deprovision_policy FROM scim.managed_connections WHERE connection_id='AAAAAAAAAAAAAAAAAAAAAw';
 INSERT INTO scim.connection_delete_cascades
 (tenant_id,organization_id,provider_id,connection_id,cascade_id,generation,command_id,
 aggregate_version,manifest_version,required_consumers,trigger_event_id,trigger_schema_version,
 requested_at,deadline,legal_hold,state)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','managed-provider','AAAAAAAAAAAAAAAAAAAAAw','AAAAAAAAAAAAAAAAAAAABA',1,'AAAAAAAAAAAAAAAAAAAABQ',
 7,'identity-lifecycle-consumers-v1','{"scim":1,"scim/organization":1,"sso":1,"audit":1}',repeat('a',64),1,
 '2026-11-30 04:00:00+00','2026-11-30 05:00:00+00',false,'pending')`); err != nil {
		t.Fatal("seed a second managed connection and the first one's deletion", err)
	}
	if err := pgx.BeginFunc(f.ctx, f.pool.Raw(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `INSERT INTO scim.connection_delete_organization_acknowledgements(cascade_id,generation,applied_command_id,acknowledgement,key_version,occurred_at,bulk_revision)
 VALUES('AAAAAAAAAAAAAAAAAAAABA',1,'AAAAAAAAAAAAAAAAAAAABg','\x01',1,clock_timestamp(),1)`)
		return err
	}); err != nil {
		t.Fatal("seed the first deletion's organization acknowledgement", err)
	}
	before := snapshot()
	for _, row := range []struct {
		name     string
		consumer *OrganizationDeletionConsumer
		pending  []string
	}{
		{"scim names every connection that is not deleted", consumers[OrganizationDeletionSCIMConsumerID], []string{"AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAACA"}},
		{"scim/organization skips the connection with its organization acknowledgement", consumers[OrganizationDeletionOrganizationConsumerID], []string{"AAAAAAAAAAAAAAAAAAAACA"}},
	} {
		got, err := applySCIMOrganizationDeletion(f.ctx, t, f, row.consumer, scope)
		if err != nil || !slices.Equal(got.Pending, row.pending) || got.Acknowledgement.Valid() {
			t.Fatal(row.name, got.Pending, err)
		}
	}
	limited := config(OrganizationDeletionSCIMConsumerID)
	limited.Limit = 1
	unmanaged := config(OrganizationDeletionOrganizationConsumerID)
	unmanaged.Managed = false
	for _, row := range []struct {
		name    string
		config  OrganizationDeletionConfig
		pending []string
	}{
		{"the limit truncates the named connections in order", limited, []string{"AAAAAAAAAAAAAAAAAAAAAw"}},
		{"installed managed storage is observed when managed connections are not composed", unmanaged, []string{"AAAAAAAAAAAAAAAAAAAACA"}},
	} {
		consumer, err := NewOrganizationDeletionConsumer(f.ctx, f.pool, row.config)
		if err != nil {
			t.Fatal(err)
		}
		got, err := applySCIMOrganizationDeletion(f.ctx, t, f, consumer, scope)
		if err != nil || !slices.Equal(got.Pending, row.pending) {
			t.Fatal(row.name, got.Pending, err)
		}
	}
	if snapshot() != before {
		t.Fatal("observing the organization deletion changed a connection or started a deletion")
	}
	// The connection deletion cascades settle both connections, and the
	// organization owner completes the deletion.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.connections SET state='deleted' WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='deleted' WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND organization_id='AAAAAAAAAAAAAAAAAAAAAg'`); err != nil {
		t.Fatal("delete the organization", err)
	}
	var epoch uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT credential_version FROM organization.organizations WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ' AND organization_id='AAAAAAAAAAAAAAAAAAAAAg'`).Scan(&epoch); err != nil || epoch < 2 {
		t.Fatal("read the deleted organization's epoch", epoch, err)
	}
	for id, consumer := range consumers {
		got, err := applySCIMOrganizationDeletion(f.ctx, t, f, consumer, scope)
		record := got.Acknowledgement.Record()
		if err != nil || len(got.Pending) != 0 || record.ConsumerID != id || record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != epoch {
			t.Fatal("the deleted organization's settled connections were not acknowledged applied at the epoch", id, got.Pending, record, epoch, err)
		}
		empty := scope
		empty.OrganizationID = "AAAAAAAAAAAAAAAAAAAAEA"
		none, err := applySCIMOrganizationDeletion(f.ctx, t, f, consumer, empty)
		if err != nil || none.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
			t.Fatal("an organization without SCIM connections was not acknowledged not-applicable", id, err)
		}
	}
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, err := applySCIMOrganizationDeletion(cancelled, t, f, consumers[OrganizationDeletionSCIMConsumerID], scope); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled observation was not the caller's cause", err)
	}
}

// Without managed connection storage, scim/organization has nothing to
// observe and acknowledges not-applicable, while scim names the
// organization's bootstrap connection as pending.
func TestOrganizationDeletionWithoutManagedStorageObservesBootstrapConnections(t *testing.T) {
	f := newNativeFixture(t)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(4, [32]byte{0x53})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','scim-bootstrap','Bootstrap','active',1,1,1,1);
 INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES('AAAAAAAAAAAAAAAAAAAAAQ','AAAAAAAAAAAAAAAAAAAAAg','bootstrap-provider','AAAAAAAAAAAAAAAAAAAAAw',
 'AAAAAAAAAAAAAAAAAAAADA',sha256('credential'),sha256('configuration'),1,'active',
 '2026-12-01 04:00:00+00',1,1,'AAAAAAAAAAAAAAAAAAAADQ',sha256('effect'));
 UPDATE organization.organizations SET state='archived' WHERE tenant_id='AAAAAAAAAAAAAAAAAAAAAQ'`); err != nil {
		t.Fatal("seed an archived organization with a bootstrap connection", err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	scope := OrganizationDeletionScope{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", CascadeID: cascade, Generation: 1, ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
	organizationConsumer, err := NewOrganizationDeletionConsumer(f.ctx, f.pool, OrganizationDeletionConfig{Consumer: OrganizationDeletionOrganizationConsumerID, EvidenceKey: key, Limit: 10})
	if err != nil {
		t.Fatal("an uncomposed managed consumer required managed storage", err)
	}
	got, err := applySCIMOrganizationDeletion(f.ctx, t, f, organizationConsumer, scope)
	if err != nil || len(got.Pending) != 0 || got.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("scim/organization without managed storage was not acknowledged not-applicable", got.Pending, err)
	}
	scimConsumer, err := NewOrganizationDeletionConsumer(f.ctx, f.pool, OrganizationDeletionConfig{Consumer: OrganizationDeletionSCIMConsumerID, EvidenceKey: key, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got, err = applySCIMOrganizationDeletion(f.ctx, t, f, scimConsumer, scope)
	if err != nil || !slices.Equal(got.Pending, []string{"AAAAAAAAAAAAAAAAAAAAAw"}) || got.Acknowledgement.Valid() {
		t.Fatal("scim did not name the bootstrap connection as pending", got.Pending, err)
	}
}
