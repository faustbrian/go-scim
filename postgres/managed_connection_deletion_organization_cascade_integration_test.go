//go:build integration

package scimpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
)

const organizationDeletionTestActor identity.ActorID = "organization-deletion-reconciler"

// organizationDeletionTestPolicy authorizes only the deployment's
// organization deletion service actor for the SCIM connection deletion
// action on an organization.
type organizationDeletionTestPolicy struct{ deny *bool }

func (p organizationDeletionTestPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if (p.deny == nil || !*p.deny) && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == authorization.SubjectID(organizationDeletionTestActor) &&
		c.Request.Action == OrganizationDeletionConnectionDeleteAction && c.Request.Resource.Type == "organization" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: c.PolicyRevision}, nil
}

// admitOrganizationDeletionForSCIM stands in for the organization owner's
// admitted deletion of the connection's organization (only the columns the
// pending deletion fence reads): the organization archived, its legal hold
// decided unheld and one cascade generation admitted and unclosed.
func admitOrganizationDeletionForSCIM(t *testing.T, v *managedDeletionVerifierFixture) OrganizationDeletion {
	t.Helper()
	return admitOrganizationDeletionFor(t, v.f, v.scope.Connection.TenantID, v.scope.Connection.OrganizationID)
}

func admitOrganizationDeletionFor(t *testing.T, f *managedConnectionAdminFixture, tenant identity.TenantID, org organization.ID) OrganizationDeletion {
	t.Helper()
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	c := struct {
		TenantID       identity.TenantID
		OrganizationID organization.ID
	}{tenant, org}
	v := struct {
		f *managedConnectionAdminFixture
	}{f}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `CREATE TABLE organization.deletion_cascades(tenant_id text NOT NULL,organization_id text NOT NULL,cascade_id text NOT NULL,generation numeric NOT NULL,status smallint NOT NULL);
 CREATE TABLE organization.deletion_closures(tenant_id text NOT NULL,organization_id text NOT NULL);
 ALTER TABLE organization.organizations ADD COLUMN deletion_legal_hold boolean, ADD COLUMN deletion_legal_hold_version numeric`); err != nil {
		t.Fatal("install the organization deletion stand-ins", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE organization.organizations SET state='archived',deletion_legal_hold=false,deletion_legal_hold_version=2 WHERE tenant_id=$1 AND organization_id=$2`,
		string(c.TenantID), string(c.OrganizationID)); err != nil {
		t.Fatal("archive the organization", err)
	}
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO organization.deletion_cascades VALUES($1,$2,$3,1,5)`, string(c.TenantID), string(c.OrganizationID), string(cascade)); err != nil {
		t.Fatal("admit the organization deletion", err)
	}
	return OrganizationDeletion{CascadeID: cascade, Generation: 1}
}

func setOrganizationDeletionHold(t *testing.T, v *managedDeletionVerifierFixture, held bool, version int) {
	t.Helper()
	c := v.scope.Connection
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE organization.organizations SET deletion_legal_hold=$3,deletion_legal_hold_version=$4 WHERE tenant_id=$1 AND organization_id=$2`,
		string(c.TenantID), string(c.OrganizationID), held, version); err != nil {
		t.Fatal(err)
	}
}

// Once the organization owner archives the organization for deletion, its
// administrators lose the cascade. The organization deletion service actor
// finishes the same connection deletion: its SCIM acknowledgement passes the
// standalone preparation read, settlement waits while the organization's
// legal hold is placed, and the connection settles as deleted under the
// service actor's record operation with no user. Replays return the original
// terminal; another generation and an unauthorized actor are refused.
func TestOrganizationDeletionServiceActorFinishesAnArchivedOrganizationsConnection(t *testing.T) {
	v, selected, scope := newManagedDeletionSettlementExecutionFixture(t)
	deletion := admitOrganizationDeletionForSCIM(t, v)
	if _, err := selected.AcknowledgeConnectionDeletionSCIM(v.f.ctx, v.f.admin, scope, managedDeletionAuditRequestKey(t, "archived-admin-scim")); err == nil {
		t.Fatal("an administrator ran the cascade of an archived organization")
	}
	var deny bool
	cascade, err := selected.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{deny: &deny})
	if err != nil {
		t.Fatal(err)
	}
	// The first attempt dies after its reservation commits and before its
	// Work runs, abandoning the lease; once the lease expires, the same key
	// runs the step and commits it under the reserved command.
	fault := &nativeCommitFault{reservation: true}
	dropping := managedRotationOnPool(t, v.f, selected, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = fault.dial
		return nil
	})
	abandoning, err := dropping.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{deny: &deny})
	if err != nil {
		t.Fatal(err)
	}
	ackKey := managedDeletionAuditRequestKey(t, "service-scim")
	if out, err := abandoning.AcknowledgeSCIM(v.f.ctx, deletion, scope, ackKey); err == nil || !reflect.DeepEqual(out, ConnectionDeletionSCIMAcknowledgement{}) || !fault.hit.Load() {
		t.Fatal("the abandoned SCIM acknowledgement disclosed a result", err)
	}
	var reserved string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second'
 WHERE purpose='identity.scim.connection-delete.organization-deletion.scim-ack' AND state='pending' RETURNING translate(rtrim(encode(command_id,'base64'),'='),'+/','-_')`).Scan(&reserved); err != nil {
		t.Fatal("the abandoned SCIM acknowledgement left no pending reservation", err)
	}
	var acks int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT count(*) FROM scim.connection_delete_scim_acknowledgements`).Scan(&acks); err != nil || acks != 0 {
		t.Fatal("the abandoned SCIM acknowledgement wrote its checkpoint", acks, err)
	}
	ack, err := cascade.AcknowledgeSCIM(v.f.ctx, deletion, scope, ackKey)
	if err != nil || string(ack.CommandID) != reserved {
		t.Fatal("the expired lease was not taken over by the same key and command", ack.CommandID, reserved, err)
	}
	var operation, actor, user string
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT purpose,'' ,'' FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(ack.CommandID)).Scan(&operation, &actor, &user); err != nil ||
		operation != "identity.scim.connection-delete.organization-deletion.scim-ack" {
		t.Fatal("the SCIM acknowledgement was not the service actor's record operation", operation, err)
	}
	setOrganizationDeletionHold(t, v, true, 3)
	settleKey := managedDeletionAuditRequestKey(t, "service-settle")
	if out, err := cascade.Settle(v.f.ctx, deletion, scope, settleKey); !errors.Is(err, ErrOrganizationDeletionHeld) || !reflect.DeepEqual(out, ConnectionDeletionSettlementResult{}) {
		t.Fatal("settlement erased a held organization's connection", err)
	}
	assertOrganizationDeletionSettlementEffects(t, v, 0)
	setOrganizationDeletionHold(t, v, false, 4)
	foreign := deletion
	foreign.Generation++
	if _, err := cascade.Settle(v.f.ctx, foreign, scope, managedDeletionAuditRequestKey(t, "service-foreign")); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("another organization deletion generation settled the connection", err)
	}
	deny = true
	if _, err := cascade.Settle(v.f.ctx, deletion, scope, managedDeletionAuditRequestKey(t, "service-denied")); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an unauthorized service actor settled the connection", err)
	}
	deny = false
	result, err := cascade.Settle(v.f.ctx, deletion, scope, settleKey)
	if err != nil || result.CommandID == "" || result.Version != v.scope.AggregateVersion+1 {
		t.Fatal("the service actor did not settle the archived organization's connection", err)
	}
	var terminal bool
	var wire []byte
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT c.state='deleted' AND d.state='deleted' AND d.terminal_command_id=$3,e.payload FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN public.outbox_messages e ON e.id=d.terminal_event_id AND e.topic='scim_connection.deleted.v1'
 WHERE d.cascade_id=$1 AND d.generation=$2::numeric`, string(v.scope.CascadeID), strconv.FormatUint(v.scope.Generation, 10), string(result.CommandID)).Scan(&terminal, &wire); err != nil || !terminal {
		t.Fatal("the service settlement was not the connection's terminal", err)
	}
	var event connectionDeletionSSOTrigger
	if err := json.Unmarshal(wire, &event); err != nil || event.UserID != "" || event.OperationID != "identity.scim.connection-delete.organization-deletion.settle" ||
		event.EventType != "scim_connection.deleted.v1" || event.SubjectID != string(v.scope.Connection.ProviderConnectionID) {
		t.Fatal("the deleted event did not name the service actor's settlement", event, err)
	}
	assertOrganizationDeletionSettlementEffects(t, v, 1)
	replayed, err := cascade.Settle(v.f.ctx, deletion, scope, settleKey)
	if err != nil || replayed.CommandID != result.CommandID || replayed.EventID != result.EventID || replayed.Version != result.Version {
		t.Fatal("the service settlement replay replaced its terminal", err)
	}
	assertOrganizationDeletionSettlementEffects(t, v, 1)
}

// assertOrganizationDeletionSettlementEffects counts the service actor's
// terminal: the connection's deleted cascade, its committed settlement
// command and audit and the deleted event, and no administrator settlement.
func assertOrganizationDeletionSettlementEffects(t *testing.T, v *managedDeletionVerifierFixture, want int) {
	t.Helper()
	const settle = "identity.scim.connection-delete.organization-deletion.settle"
	var terminals, commands, audits, events, human int
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_cascades WHERE state='deleted'),
 (SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed' AND result IS NOT NULL),
 (SELECT count(*) FROM audit.records WHERE action=$1 AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim_connection.deleted.v1'),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.settle')`, settle).Scan(&terminals, &commands, &audits, &events, &human); err != nil ||
		terminals != want || commands != want || audits != want || events != want || human != 0 {
		t.Fatal("the service terminal state, receipt, audit and event did not commit exactly once", terminals, commands, audits, events, human, err)
	}
}

// The organization deletion service actor admits a deleted organization's
// connection deletion itself: the administrator's admission is refused once
// the organization is archived, the service actor's admission disables the
// connection and records its deletion request as the service admission with
// no user, and its audit acknowledgement proves that retained original
// admission through the kernel's original-audit evidence.
func TestOrganizationDeletionServiceActorAdmitsAndAuditsAConnectionDeletion(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	base, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	installSource(t, f.ctx, f.pool, ConnectionDeletionAuditAcknowledgementMigrationSource{Version: 79})
	created, err := base.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "service-delete-provider", "service-delete-create"))
	if err != nil {
		t.Fatal(err)
	}
	selector := scim.ConnectionDeleteRequest{ConnectionID: created.Connection.Scope().ProviderConnectionID, ExpectedVersion: created.Connection.Version()}
	deletion := admitOrganizationDeletionFor(t, f, created.Connection.Scope().TenantID, created.Connection.Scope().OrganizationID)
	if _, err := base.ConnectionDelete(f.ctx, ConnectionDeleteRequest{Authentication: f.admin, Selector: selector}); err == nil {
		t.Fatal("an administrator admitted the deletion of an archived organization's connection")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x51, 0x84, 0x29})
	if err != nil {
		t.Fatal(err)
	}
	service, err := base.WithConnectionDeletionAuditAcknowledgements(7, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key})
	if err != nil {
		t.Fatal(err)
	}
	cascade, err := service.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := cascade.AdmitConnection(f.ctx, deletion, created.Connection.Scope(), created.Connection.Version())
	if err != nil || admitted.Validate() != nil {
		t.Fatal("the service actor did not admit the connection deletion", err)
	}
	again, err := cascade.AdmitConnection(f.ctx, deletion, created.Connection.Scope(), created.Connection.Version())
	if err != nil || !reflect.DeepEqual(again, admitted) {
		t.Fatal("the service admission replay changed", err)
	}
	scope := ConnectionDeletionBulkScope{Connection: created.Connection.Scope(), CascadeID: admitted.Deletion.Cascade.CascadeID, Generation: admitted.Deletion.Cascade.Generation}
	var purpose string
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT d.aggregate_version,d.trigger_event_id,j.purpose,e.payload FROM scim.connection_delete_cascades d
 JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN identity.commands j ON j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
 JOIN public.outbox_messages e ON e.id=d.trigger_event_id AND e.topic='scim_connection.deletion_requested.v1'
 WHERE d.cascade_id=$1 AND d.generation=$2 AND c.state='deletion-pending'`, string(scope.CascadeID), scope.Generation).Scan(&scope.AggregateVersion, &scope.TriggerEventID, &purpose, &wire); err != nil ||
		purpose != "identity.scim.connection-delete.organization-deletion.admit" {
		t.Fatal("the service admission did not disable the connection as its record operation", purpose, err)
	}
	var event connectionDeletionSSOTrigger
	if err := json.Unmarshal(wire, &event); err != nil || event.UserID != "" || event.OperationID != purpose {
		t.Fatal("the deletion request named a user or another operation", event, err)
	}
	ack, err := cascade.AcknowledgeAudit(f.ctx, deletion, ConnectionDeletionAuditScope(scope), managedDeletionAuditRequestKey(t, "service-audit"))
	if err != nil || ack.CommandID == "" || ack.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the service actor's audit acknowledgement did not prove the service admission", err)
	}
	// The SSO acknowledgement reads the service admission's deletion request
	// through the cascade's trigger reader.
	installSource(t, f.ctx, f.pool, ConnectionDeletionSSOAcknowledgementMigrationSource{Version: 80})
	ssoKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x68, 0x27, 0x91})
	if err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	proof, err := identity.SealLifecycleAcknowledgementV1(managedDeletionSSOProofSpec(scope, at), ssoKey)
	if err != nil {
		t.Fatal(err)
	}
	withSSO, err := service.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: ssoKey})
	if err != nil {
		t.Fatal(err)
	}
	ssoCascade, err := withSSO.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	sso, err := ssoCascade.ApplySSOAcknowledgement(f.ctx, deletion, scope, proof, managedDeletionAuditRequestKey(t, "service-sso"))
	if err != nil || sso.CommandID == "" {
		t.Fatal("the SSO acknowledgement did not read the service admission's deletion request", err)
	}
}

// organizationDeletionMaterialPolicy authorizes every connection deletion
// material and hold decision for the organization deletion service actor
// only, as a deployment grants it.
type organizationDeletionMaterialPolicy struct{}

func (organizationDeletionMaterialPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Subject.ID == authorization.SubjectID(organizationDeletionTestActor) && c.Request.Resource.Type == "scim_connection" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: c.PolicyRevision}, nil
}

// A bootstrap SCIM connection has no managed binding, so no administrator
// could ever delete it. The organization deletion service actor admits it
// and runs every cascade step through settlement: the managed mapping
// disposition records the disposition with nothing to remove, and the
// connection settles deleted with no user.
func TestOrganizationDeletionServiceActorDeletesABootstrapConnection(t *testing.T) {
	v, selected, _ := newManagedDeletionSettlementExecutionFixture(t)
	c := v.scope.Connection
	// Bootstrap credentials may share an ID across provider scopes: seed the
	// same connection ID in another organization, which sorts first, and
	// under another provider of the deleted organization.
	const other = "AAAAAAAAAAAAAAAAAAAAAA-other"
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO organization.organizations
 SELECT (jsonb_populate_record(o,jsonb_build_object('organization_id',$3::text,'slug',o.slug||'-other'))).* FROM organization.organizations o
 WHERE o.tenant_id=$1 AND o.organization_id=$2`, string(c.TenantID), string(c.OrganizationID), other); err != nil {
		t.Fatal("seed another organization", err)
	}
	// Seeded command IDs must be canonical 16-byte IDs: the final character
	// is one of A, Q, g or w.
	for i, row := range []struct{ organization, provider string }{
		{string(c.OrganizationID), "reference-bootstrap-provider"}, {other, "reference-bootstrap-provider"}, {string(c.OrganizationID), "reference-bootstrap-provider-2"},
	} {
		if _, err := v.f.pool.Raw().Exec(v.f.ctx, `INSERT INTO scim.connections(tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,
 version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 SELECT tenant_id,$3,$4,'AAAAAAAAAAAAAAAAAAAAAw','AAAAAAAAAAAAAAAAAAAAD'||$5,sha256(('bootstrap-credential-'||$5)::bytea),configuration_digest,
 1,'active',expires_at,authority_version,organization_credential_version,'AAAAAAAAAAAAAAAAAAAAE'||$5,sha256(('bootstrap-effect-'||$5)::bytea)
 FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2`, string(c.TenantID), string(c.ProviderConnectionID), row.organization, row.provider, "AQg"[i:i+1]); err != nil {
			t.Fatal("seed a bootstrap connection", row, err)
		}
	}
	deletion := admitOrganizationDeletionForSCIM(t, v)
	material := organizationDeletionMaterialPolicy{}
	service := selected
	var err error
	if service, err = service.WithConnectionDeletionVerifierDisposition(material); err == nil {
		if service, err = service.WithConnectionDeletionMappingDisposition(material); err == nil {
			if service, err = service.WithConnectionDeletionExternalIDDisposition(material); err == nil {
				if service, err = service.WithConnectionDeletionBulkPreparationDisposition(material); err == nil {
					if service, err = service.WithConnectionDeletionStandalonePreparationDisposition(material); err == nil {
						service, err = service.WithConnectionDeletionHoldDecisions(material)
					}
				}
			}
		}
	}
	if err != nil {
		t.Fatal("grant the service actor the deletion material policies", err)
	}
	ssoKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x68, 0x27, 0x91})
	if err != nil {
		t.Fatal(err)
	}
	if service, err = service.WithConnectionDeletionSSOAcknowledgements(map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: ssoKey}); err != nil {
		t.Fatal(err)
	}
	cascade, err := service.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	target := scim.ConnectionScope{TenantID: c.TenantID, OrganizationID: c.OrganizationID, ProviderID: "reference-bootstrap-provider", ProviderConnectionID: "AAAAAAAAAAAAAAAAAAAAAw"}
	foreign := target
	foreign.OrganizationID = other
	if _, err := cascade.AdmitConnection(v.f.ctx, deletion, foreign, 1); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("the deleted organization's cascade admitted another organization's same-ID connection", err)
	}
	admitted, err := cascade.AdmitConnection(v.f.ctx, deletion, target, 1)
	if err != nil || admitted.Validate() != nil {
		t.Fatal("the service actor did not admit the bootstrap connection's deletion", err)
	}
	scope := ConnectionDeletionBulkScope{Connection: target, CascadeID: admitted.Deletion.Cascade.CascadeID, Generation: admitted.Deletion.Cascade.Generation}
	if err := v.f.pool.Raw().QueryRow(v.f.ctx, `SELECT aggregate_version,trigger_event_id FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2`,
		string(scope.CascadeID), scope.Generation).Scan(&scope.AggregateVersion, &scope.TriggerEventID); err != nil {
		t.Fatal(err)
	}
	key := func(name string) identity.IdempotencyKey { return managedDeletionAuditRequestKey(t, "bootstrap-"+name) }
	ctx := v.f.ctx
	clear, err := cascade.RecordHoldClear(ctx, deletion, ConnectionDeletionHoldRequest{Scope: scope, State: ConnectionDeletionHoldClear, AuthorityRef: "organization-deletion", ReasonCode: "organization-deleted"}, key("hold"))
	if err != nil {
		t.Fatal("record the bootstrap connection's hold clear", err)
	}
	var at time.Time
	if err := v.f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	proof, err := identity.SealLifecycleAcknowledgementV1(managedDeletionSSOProofSpec(scope, at), ssoKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cascade.ApplySSOAcknowledgement(ctx, deletion, scope, proof, key("sso")); err != nil {
		t.Fatal("apply the SSO acknowledgement", err)
	}
	if progress, err := cascade.RunBulkProgress(ctx, deletion, ConnectionDeletionBulkProgressScope{Inventory: scope}, key("bulk")); err != nil || !progress.Exhausted {
		t.Fatal("checkpoint the bootstrap connection's empty bulk inventory", progress, err)
	}
	if _, err := cascade.AcknowledgeOrganization(ctx, deletion, scope, key("organization")); err != nil {
		t.Fatal("acknowledge the organization consumer", err)
	}
	if _, err := cascade.AcknowledgeAudit(ctx, deletion, ConnectionDeletionAuditScope(scope), key("audit")); err != nil {
		t.Fatal("acknowledge the audit consumer", err)
	}
	if _, err := cascade.DisposeVerifier(ctx, deletion, ConnectionDeletionVerifierDispositionRequest{Scope: scope, HoldRevision: clear.Revision}, key("verifier")); err != nil {
		t.Fatal("dispose the bootstrap verifier", err)
	}
	if _, err := cascade.DisposeMappings(ctx, deletion, ConnectionDeletionMappingDispositionRequest{Scope: scope, HoldRevision: clear.Revision}, key("mappings")); err != nil {
		t.Fatal("record the bootstrap connection's absent mappings", err)
	}
	if out, err := cascade.DisposeBulkPreparations(ctx, deletion, ConnectionDeletionBulkPreparationDispositionRequest{Scope: scope, HoldRevision: clear.Revision}, key("preparations")); err != nil || !out.Exhausted {
		t.Fatal("dispose the bootstrap bulk preparations", err)
	}
	external := ConnectionDeletionExternalIDDispositionRequest{Scope: scope, HoldRevision: clear.Revision}
	for page := range 2 {
		out, err := cascade.DisposeExternalIDs(ctx, deletion, external, key("external-"+strconv.Itoa(page)))
		if err != nil || out.Exhausted != (page == 1) {
			t.Fatal("dispose the bootstrap external IDs", page, err)
		}
		external.ExpectedRevision = out.Revision
	}
	inventory := ConnectionDeletionStandalonePreparationInventoryScope{Inventory: scope, HoldRevision: clear.Revision}
	if _, err := cascade.AcknowledgeSCIM(ctx, deletion, inventory, key("scim")); err != nil {
		t.Fatal("acknowledge the SCIM consumer", err)
	}
	result, err := cascade.Settle(ctx, deletion, inventory, key("settle"))
	if err != nil || result.Version != scope.AggregateVersion+1 {
		t.Fatal("settle the bootstrap connection", err)
	}
	var states []string
	if err := v.f.pool.Raw().QueryRow(ctx, `SELECT array_agg(organization_id||'/'||provider_id||'='||state ORDER BY organization_id,provider_id) FROM scim.connections
 WHERE tenant_id=$1 AND connection_id='AAAAAAAAAAAAAAAAAAAAAw'`, string(c.TenantID)).Scan(&states); err != nil {
		t.Fatal(err)
	}
	want := []string{other + "/reference-bootstrap-provider=active", string(c.OrganizationID) + "/reference-bootstrap-provider=deleted", string(c.OrganizationID) + "/reference-bootstrap-provider-2=active"}
	slices.Sort(want)
	slices.Sort(states)
	if !slices.Equal(states, want) {
		t.Fatal("only the exact bootstrap connection settles deleted", states)
	}
	// The same-ID connection under the deleted organization's other provider
	// is its own request: it gets its own cascade and command, never the
	// target's replayed admission.
	sibling := target
	sibling.ProviderID = "reference-bootstrap-provider-2"
	second, err := cascade.AdmitConnection(ctx, deletion, sibling, 1)
	if err != nil || second.Validate() != nil || second.Deletion.Cascade.CascadeID == admitted.Deletion.Cascade.CascadeID {
		t.Fatal("the sibling connection was not admitted under its own cascade", err)
	}
	var siblingState string
	if err := v.f.pool.Raw().QueryRow(ctx, `SELECT c.state FROM scim.connections c JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id='reference-bootstrap-provider-2' AND c.connection_id='AAAAAAAAAAAAAAAAAAAAAw' AND d.cascade_id=$3`,
		string(c.TenantID), string(c.OrganizationID), string(second.Deletion.Cascade.CascadeID)).Scan(&siblingState); err != nil || siblingState != "deletion-pending" {
		t.Fatal("the sibling connection was not admitted under its own cascade", siblingState, err)
	}
}
