//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

type holdDecisionCommitFaultConn struct{ *nativeFaultConn }

func (c *holdDecisionCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_hold_decisions")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionHoldDecisionRecoversLostCommit(t *testing.T) {
	f, service, request := managedHoldFaultFixture(t)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &holdDecisionCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "hold-lost-commit")
	out, err := uncertain.RecordConnectionDeletionHold(f.ctx, f.admin, request, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || out != (ConnectionDeletionHoldResult{}) || !fault.hit.Load() {
		t.Fatal("uncertain real commit disclosed success or lost command custody", err)
	}
	want := ConnectionDeletionHoldResult{CommandID: unknown.CommandID, Revision: 1, State: request.State}
	assertManagedHoldDecisionEffects(t, f, request.Scope, want, 1)
	for range 2 {
		recovered, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, request, key)
		if err != nil || recovered != want {
			t.Fatal("exact retry did not recover the original committed hold revision", err)
		}
		assertManagedHoldDecisionEffects(t, f, request.Scope, want, 1)
	}
	assertManagedHoldDecisionPending(t, f, request.Scope)
}

func TestManagedConnectionDeletionHoldDecisionFinalAuthorityLossRollsBack(t *testing.T) {
	f, service, request := managedHoldFaultFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION scim.fixture_hold_authority_loss() RETURNS trigger
 LANGUAGE plpgsql AS $f$ BEGIN
 UPDATE organization.memberships m SET role='member',version=m.version+1,authorization_version=m.authorization_version+1
 FROM scim.connection_delete_cascades d WHERE d.cascade_id=NEW.cascade_id AND d.generation=NEW.generation
 AND m.tenant_id=d.tenant_id AND m.organization_id=d.organization_id AND m.user_id=$q$`+string(f.actor)+`$q$;
 IF NOT FOUND THEN RAISE EXCEPTION 'fixture did not find original administrator'; END IF;
 RAISE NOTICE USING ERRCODE='PZ003',MESSAGE='owned provisional hold decision reached';
 RETURN NEW; END $f$;
 CREATE TRIGGER fixture_hold_authority_loss AFTER INSERT ON scim.connection_delete_hold_decisions
 FOR EACH ROW EXECUTE FUNCTION scim.fixture_hold_authority_loss()`); err != nil {
		t.Fatal("install same-Work authority loss after the provisional decision", err)
	}
	reached := new(atomic.Bool)
	selected := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.RuntimeParams["client_min_messages"] = "notice"
		config.ConnConfig.OnNotice = func(_ *pgconn.PgConn, notice *pgconn.Notice) {
			if notice.Code == "PZ003" {
				reached.Store(true)
			}
		}
		return nil
	})
	out, err := selected.RecordConnectionDeletionHold(f.ctx, f.admin, request,
		managedDeletionAuditRequestKey(t, "hold-final-authority-loss"))
	if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionHoldResult{}) || !reached.Load() {
		t.Fatal("lost managed authority allowed a provisional hold decision to commit", err)
	}
	var checkpoints, commands, events, successes int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_hold_decisions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.hold-decision' AND state='committed'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_hold.decided.v1'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.hold-decision' AND outcome=1)`).
		Scan(&checkpoints, &commands, &events, &successes); err != nil || checkpoints != 0 || commands != 0 || events != 0 || successes != 0 {
		t.Fatal("authority loss retained provisional decision or successful effects", err)
	}
	assertManagedHoldDecisionPending(t, f, request.Scope)
}

func managedHoldFaultFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, ConnectionDeletionHoldRequest) {
	t.Helper()
	f := newManagedConnectionAdminFixture(t)
	base, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 81})
	scope := admitManagedDeletionBulkScope(t, f, base, "hold-fault-provider")
	selected, err := base.WithConnectionDeletionHoldDecisions(configuredPolicy(
		func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
			outcome := authorization.Deny
			if decision.Request.Action == "privacy-administrator" && decision.Request.Tenant == authorization.TenantID(f.tenant) &&
				decision.Request.Subject.ID == authorization.SubjectID(f.actor) &&
				decision.Request.Resource.ID == authorization.ResourceID(scope.Connection.ProviderConnectionID) {
				outcome = authorization.Allow
			}
			return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, ctx.Err()
		}))
	if err != nil {
		t.Fatal(err)
	}
	return f, selected, ConnectionDeletionHoldRequest{Scope: scope, State: ConnectionDeletionHoldHeld, AuthorityRef: "case-ref-fault", ReasonCode: "legal-review"}
}

func TestManagedConnectionDeletionHoldDecisionRequiresDedicatedPrivacyAuthorityAndReplaysOriginal(t *testing.T) {
	f := newManagedConnectionAdminFixture(t)
	base, _ := newManagedConnectionWriteFixture(t, f)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 81})
	created, err := base.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "hold-decision-provider", "hold-create-provider"))
	if err != nil {
		t.Fatal("create real managed connection before explicit hold decisions", err)
	}
	provision := scim.Request{Operation: scim.UserCreate, Credential: created.Bearer, IdempotencyKey: "hold-retained-user", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"hold-retained-person"}`)}
	if response, err := base.ExecuteManagedProvisioning(f.ctx, f.tenant, provision); err != nil || response.Status != 201 {
		t.Fatal("seed an actual retained directory user before deletion admission", err)
	}
	scope := finishManagedDeletionBulkScope(t, f, base, created)
	original := snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope))
	retained := snapshotManagedHoldRetainedState(t, f)
	allow := new(atomic.Bool)
	allow.Store(true)
	stalePolicy := new(atomic.Bool)
	want := ConnectionDeletionHoldRequest{Scope: scope, State: ConnectionDeletionHoldHeld, AuthorityRef: "case-reference-1", ReasonCode: "legal-review"}
	privacy := configuredPolicy(func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
		if ctx.Err() != nil || decision.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		request := decision.Request
		outcome := authorization.Deny
		if allow.Load() && request.Action == "privacy-administrator" &&
			request.Tenant == authorization.TenantID(f.tenant) && request.Subject.Kind == authorization.SubjectUser &&
			request.Subject.ID == authorization.SubjectID(f.actor) && request.Resource.Type == "scim_connection" &&
			request.Resource.ID == authorization.ResourceID(scope.Connection.ProviderConnectionID) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(want.Scope.CascadeID)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(want.Scope.Generation, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(want.ExpectedRevision, 10)) &&
			managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-state", string(want.State)) {
			outcome = authorization.Allow
		}
		revision := decision.PolicyRevision
		if stalePolicy.Load() {
			revision++
		}
		return authorization.Decision{Outcome: outcome, Revision: revision}, nil
	})
	service, err := base.WithConnectionDeletionHoldDecisions(privacy)
	if err != nil {
		t.Fatal("select separate exact privacy-administrator authority", err)
	}
	key := managedDeletionAuditRequestKey(t, "hold-decision-held")
	held, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, want, key)
	if err != nil || held.CommandID == "" || held.Revision != 1 || held.State != ConnectionDeletionHoldHeld {
		t.Fatal("record explicit held revision without Bulk or SSO prerequisites", err)
	}
	assertManagedHoldDecisionEffects(t, f, scope, held, 1)
	want.State = ConnectionDeletionHoldClear
	want.ExpectedRevision = 1
	denied, err := base.RecordConnectionDeletionHold(f.ctx, f.admin, want, managedDeletionAuditRequestKey(t, "hold-release-unselected"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionHoldResult{}) {
		t.Fatal("ordinary organization administrator released a hold without selected privacy authority", err)
	}
	allow.Store(false)
	denied, err = service.RecordConnectionDeletionHold(f.ctx, f.admin, want, managedDeletionAuditRequestKey(t, "hold-release-denied"))
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionHoldResult{}) {
		t.Fatal("current privacy policy denial released the hold", err)
	}
	assertManagedHoldDecisionEffects(t, f, scope, held, 1)
	allow.Store(true)
	stalePolicy.Store(true)
	denied, err = service.RecordConnectionDeletionHold(f.ctx, f.admin, want, managedDeletionAuditRequestKey(t, "hold-release-wrong-policy-revision"))
	stalePolicy.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionHoldResult{}) {
		t.Fatal("privacy allow for a different policy revision released the hold", err)
	}
	cleared, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, want, managedDeletionAuditRequestKey(t, "hold-release-authorized"))
	if err != nil || cleared.CommandID == "" || cleared.CommandID == held.CommandID || cleared.Revision != 2 || cleared.State != ConnectionDeletionHoldClear {
		t.Fatal("dedicated current privacy authority did not append clear revision two", err)
	}
	assertManagedHoldDecisionEffects(t, f, scope, cleared, 2)
	want.State, want.ExpectedRevision = ConnectionDeletionHoldHeld, 0
	for range 2 {
		replayed, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, want, key)
		if err != nil || replayed != held {
			t.Fatal("old exact retry adopted current clear revision instead of original held receipt", err)
		}
		assertManagedHoldDecisionEffects(t, f, scope, cleared, 2)
	}
	allow.Store(false)
	denied, err = service.RecordConnectionDeletionHold(f.ctx, f.admin, want, key)
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionHoldResult{}) {
		t.Fatal("committed replay disclosed the held receipt after privacy authority was revoked", err)
	}
	allow.Store(true)
	f.deny.Store(true)
	denied, err = service.RecordConnectionDeletionHold(f.ctx, f.admin, want, key)
	f.deny.Store(false)
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionHoldResult{}) {
		t.Fatal("dedicated privacy authority replaced current managed administrator policy on replay", err)
	}
	stale, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, want, managedDeletionAuditRequestKey(t, "hold-stale-revision"))
	if !errors.As(err, new(identity.ConflictError)) || stale != (ConnectionDeletionHoldResult{}) {
		t.Fatal("stale expected revision appended a decision or disclosed the current receipt", err)
	}
	want.ExpectedRevision = 2
	changed, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, want, key)
	if !errors.As(err, new(identity.ConflictError)) || changed != (ConnectionDeletionHoldResult{}) {
		t.Fatal("changed same-key revision reused an original committed hold receipt", err)
	}
	for _, test := range []struct {
		name   string
		change func(*ConnectionDeletionBulkScope)
	}{
		{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "other-hold-provider" }},
		{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
		{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
		{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
		{"aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
		{"trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			want.Scope = scope
			test.change(&want.Scope)
			out, err := service.RecordConnectionDeletionHold(f.ctx, f.admin, want, managedDeletionAuditRequestKey(t, "hold-wrong-"+strings.ReplaceAll(test.name, " ", "-")))
			if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionHoldResult{}) {
				t.Fatal("mismatched admission scope appended or disclosed a hold decision", err)
			}
			assertManagedHoldDecisionEffects(t, f, scope, cleared, 2)
		})
	}
	want.Scope, want.State, want.ExpectedRevision = scope, ConnectionDeletionHoldHeld, 0
	assertManagedHoldDecisionEffects(t, f, scope, cleared, 2)
	if snapshotManagedDeletionAuditOriginal(t, f, ConnectionDeletionAuditScope(scope)) != original {
		t.Fatal("hold decision changed original deletion admission, protected evidence or managed connection")
	}
	if snapshotManagedHoldRetainedState(t, f) != retained {
		t.Fatal("hold decision erased or changed retained directory state, canonical users or organization memberships")
	}
	assertManagedHoldDecisionPending(t, f, scope)
	response, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{Operation: scim.UserList, Credential: created.Bearer})
	assertManagedReadDenial(t, response, err, 401)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(f.tenant), string(f.organization), string(f.actor)); err != nil {
		t.Fatal("demote the real managed administrator before original hold receipt replay", err)
	}
	denied, err = service.RecordConnectionDeletionHold(f.ctx, f.admin, want, key)
	if !errors.As(err, new(identity.ForbiddenError)) || denied != (ConnectionDeletionHoldResult{}) {
		t.Fatal("dedicated privacy policy replaced current real organization administrator membership", err)
	}
	assertManagedHoldDecisionEffects(t, f, scope, cleared, 2)
	assertManagedHoldDecisionPending(t, f, scope)
}

func managedHoldDecisionAttribute(attributes authorization.Attributes, name authorization.AttributeName, want string) bool {
	value, ok := attributes[name].String()
	return ok && value == want
}

func assertManagedHoldDecisionEffects(t *testing.T, f *managedConnectionAdminFixture, scope ConnectionDeletionBulkScope, want ConnectionDeletionHoldResult, count int) {
	t.Helper()
	var revision uint64
	var state, command string
	var decisions, commands, audits, events, boundAudit, boundEvent int
	var validMetadata bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT d.revision,d.state,d.command_id,
 octet_length(d.authority_digest)=32 AND d.reason_code='legal-review' AND d.recorded_at<=clock_timestamp(),
 (SELECT count(*) FROM scim.connection_delete_hold_decisions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.hold-decision' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.hold-decision' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_hold.decided.v1'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.hold-decision' AND a.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_hold.decided.v1')
 FROM scim.connection_delete_hold_decisions d WHERE cascade_id=$1 AND generation=$2 ORDER BY revision DESC LIMIT 1`,
		string(scope.CascadeID), scope.Generation).Scan(&revision, &state, &command, &validMetadata, &decisions, &commands, &audits, &events, &boundAudit, &boundEvent); err != nil {
		t.Fatal("read persisted decision and its native command, audit and outbox bindings", err)
	}
	if revision != want.Revision || state != string(want.State) || command != string(want.CommandID) || !validMetadata ||
		decisions != count || commands != count || audits != count || events != count || boundAudit != 1 || boundEvent != 1 {
		t.Fatal("hold transition or retry lost exact receipt, purpose metadata or one native command/audit/outbox effect per revision")
	}
}

func assertManagedHoldDecisionPending(t *testing.T, f *managedConnectionAdminFixture, scope ConnectionDeletionBulkScope) {
	t.Helper()
	var pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state='deletion-pending' AND c.version=$3
 AND d.state='pending' AND d.legal_hold IS NULL AND d.trigger_event_id=$4
 FROM scim.connection_delete_cascades d JOIN scim.connections c USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2`, string(scope.CascadeID), scope.Generation, scope.AggregateVersion, scope.TriggerEventID).Scan(&pending); err != nil || !pending {
		t.Fatal("hold decision rewrote unknown original legal_hold or terminalized the pending deletion", err)
	}
}

func snapshotManagedHoldRetainedState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'directory_users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY to_jsonb(u)::text) FROM scim.users u),
 'canonical_users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m)
 )::text`).Scan(&state); err != nil {
		t.Fatal("snapshot retained directory, canonical user and membership state", err)
	}
	return state
}
