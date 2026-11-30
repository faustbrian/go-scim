//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/jackc/pgx/v5/pgconn"
)

type managedDeletionVerifierFixture struct {
	f                      *managedConnectionAdminFixture
	base                   *ManagedConnectionService
	service                *ManagedConnectionService
	created                ConnectionCreateResult
	scope                  ConnectionDeletionBulkScope
	proof                  identity.LifecycleAcknowledgementV1
	policy                 authorization.Service
	authorizedHoldRevision uint64
	allow                  bool
	stale                  bool
}

func newManagedDeletionVerifierFixture(t *testing.T) *managedDeletionVerifierFixture {
	t.Helper()
	f, base, created, scope, proof, _ := managedDeletionOrganizationAcknowledgementFixture(t)
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 82})
	installSource(t, f.ctx, f.pool, ConnectionDeletionVerifierDispositionMigrationSource{Version: 83, ValidationVersion: 84})
	auditKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(23, [32]byte{0x49, 0x65, 0x28})
	if err != nil {
		t.Fatal(err)
	}
	base, err = base.WithConnectionDeletionAuditAcknowledgements(23,
		map[uint32]identity.LifecycleAcknowledgementEvidenceKey{23: auditKey})
	if err != nil {
		t.Fatal("select the actual retained-audit consumer", err)
	}
	base, err = base.WithConnectionDeletionHoldDecisions(configuredPolicy(
		func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
			outcome := authorization.Deny
			request := decision.Request
			if request.Action == ConnectionDeletionPrivacyAdministrator &&
				request.Tenant == authorization.TenantID(f.tenant) && request.Subject.ID == authorization.SubjectID(f.actor) &&
				request.Resource.ID == authorization.ResourceID(scope.Connection.ProviderConnectionID) {
				outcome = authorization.Allow
			}
			return authorization.Decision{Outcome: outcome, Revision: decision.PolicyRevision}, ctx.Err()
		}))
	if err != nil {
		t.Fatal("select independent hold-decision authority", err)
	}
	v := &managedDeletionVerifierFixture{f: f, base: base, created: created, scope: scope, proof: proof, allow: true}
	v.policy = configuredPolicy(
		func(ctx context.Context, decision authorization.DecisionContext) (authorization.Decision, error) {
			if ctx.Err() != nil || decision.Validate() != nil {
				return authorization.Decision{}, authorization.ErrDecisionUnavailable
			}
			request := decision.Request
			outcome := authorization.Deny
			if v.allow && request.Action == ConnectionDeletionVerifierDispositionPermission &&
				request.Tenant == authorization.TenantID(f.tenant) && request.Subject.Kind == authorization.SubjectUser &&
				request.Subject.ID == authorization.SubjectID(f.actor) && request.Resource.Type == "scim_connection" &&
				request.Resource.ID == authorization.ResourceID(scope.Connection.ProviderConnectionID) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.cascade-id", string(scope.CascadeID)) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.generation", strconv.FormatUint(scope.Generation, 10)) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.organization", string(scope.Connection.OrganizationID)) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.provider", string(scope.Connection.ProviderID)) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.aggregate-version", strconv.FormatUint(scope.AggregateVersion, 10)) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.trigger-event", scope.TriggerEventID) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.hold-revision", strconv.FormatUint(v.authorizedHoldRevision, 10)) &&
				managedHoldDecisionAttribute(request.Resource.Attributes, "scim.material", "credential-verifier") {
				outcome = authorization.Allow
			}
			revision := decision.PolicyRevision
			if v.stale {
				revision++
			}
			return authorization.Decision{Outcome: outcome, Revision: revision}, nil
		})
	v.service, err = base.WithConnectionDeletionVerifierDisposition(v.policy)
	if err != nil {
		t.Fatal("select separate exact verifier-retention authority", err)
	}
	return v
}

func (v *managedDeletionVerifierFixture) recordHold(t *testing.T, expected uint64, state ConnectionDeletionHoldState, key string) ConnectionDeletionHoldResult {
	t.Helper()
	out, err := v.service.RecordConnectionDeletionHold(v.f.ctx, v.f.admin, ConnectionDeletionHoldRequest{
		Scope: v.scope, ExpectedRevision: expected, State: state, AuthorityRef: "verifier-retention-review", ReasonCode: "retention-review",
	}, managedDeletionAuditRequestKey(t, key))
	if err != nil || out.CommandID == "" || out.Revision != expected+1 || out.State != state {
		t.Fatal("append the real exact hold revision", err)
	}
	v.authorizedHoldRevision = out.Revision
	return out
}

func (v *managedDeletionVerifierFixture) finishPrerequisites(t *testing.T) {
	t.Helper()
	if _, err := v.service.ApplyConnectionDeletionSSOAcknowledgement(v.f.ctx, v.f.admin, v.scope, v.proof,
		managedDeletionAuditRequestKey(t, "verifier-accept-sso")); err != nil {
		t.Fatal("accept actual original SSO retirement", err)
	}
	if progress := advanceManagedDeletionOrganizationBulk(t, v.f, v.service, v.scope); !progress.Exhausted {
		t.Fatal("native original-scope Bulk checkpoint is not exhausted")
	}
	if _, err := v.service.AcknowledgeConnectionDeletionOrganization(v.f.ctx, v.f.admin, v.scope,
		managedDeletionAuditRequestKey(t, "verifier-preserve-organization")); err != nil {
		t.Fatal("acknowledge real local organization preservation", err)
	}
	if _, err := v.service.AcknowledgeConnectionDeletionAudit(v.f.ctx, v.f.admin, ConnectionDeletionAuditScope(v.scope),
		managedDeletionAuditRequestKey(t, "verifier-acknowledge-audit")); err != nil {
		t.Fatal("checkpoint the actual original protected audit", err)
	}
}

func TestManagedConnectionDeletionVerifierRequiresEveryNativeCheckpoint(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "verifier-prerequisite-clear")
	request := ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	assertRefused := func(key string) {
		t.Helper()
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		digests := snapshotManagedDeletionVerifierDigests(t, v.f)
		out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionVerifierDispositionResult{}) {
			t.Fatal("unfinished original cleanup authorized verifier disposal", err)
		}
		assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
		assertManagedDeletionVerifierEffects(t, v.f, v.scope, ConnectionDeletionVerifierDispositionResult{}, 0)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("missing prerequisite changed retained original or local state")
		}
	}
	assertRefused("verifier-before-any-checkpoint")
	if _, err := v.service.ApplyConnectionDeletionSSOAcknowledgement(v.f.ctx, v.f.admin, v.scope, v.proof,
		managedDeletionAuditRequestKey(t, "verifier-prerequisite-sso")); err != nil {
		t.Fatal(err)
	}
	assertRefused("verifier-before-bulk-organization-audit")
	if progress := advanceManagedDeletionOrganizationBulk(t, v.f, v.service, v.scope); !progress.Exhausted {
		t.Fatal("fixture did not establish native scoped exhaustion")
	}
	assertRefused("verifier-before-organization-audit")
	if _, err := v.service.AcknowledgeConnectionDeletionOrganization(v.f.ctx, v.f.admin, v.scope,
		managedDeletionAuditRequestKey(t, "verifier-prerequisite-organization")); err != nil {
		t.Fatal(err)
	}
	assertRefused("verifier-before-protected-audit")
	if _, err := v.service.AcknowledgeConnectionDeletionAudit(v.f.ctx, v.f.admin, ConnectionDeletionAuditScope(v.scope),
		managedDeletionAuditRequestKey(t, "verifier-prerequisite-audit")); err != nil {
		t.Fatal(err)
	}
	out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request,
		managedDeletionAuditRequestKey(t, "verifier-all-native-checkpoints"))
	if err != nil || out.CommandID == "" || out.HoldRevision != clear.Revision {
		t.Fatal("all actual prerequisites and current clear hold did not permit exact verifier disposal", err)
	}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, false)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, out, 1)
}

func TestManagedConnectionDeletionVerifierRefusesUnknownHeldAndStaleClear(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	v.finishPrerequisites(t)
	assertRefused := func(revision uint64, key string) {
		t.Helper()
		v.authorizedHoldRevision = revision
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		digests := snapshotManagedDeletionVerifierDigests(t, v.f)
		out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin,
			ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: revision}, managedDeletionAuditRequestKey(t, key))
		if err == nil || out != (ConnectionDeletionVerifierDispositionResult{}) {
			t.Fatal("unknown, held or stale clear observation authorized verifier disposal", err)
		}
		assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
		assertManagedDeletionVerifierEffects(t, v.f, v.scope, ConnectionDeletionVerifierDispositionResult{}, 0)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("refused hold observation changed retained state")
		}
	}
	assertRefused(0, "verifier-unknown-hold")
	held := v.recordHold(t, 0, ConnectionDeletionHoldHeld, "verifier-held-revision")
	assertRefused(held.Revision, "verifier-current-held")
	clear := v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "verifier-first-clear")
	assertRefused(held.Revision, "verifier-outdated-held")
	held = v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "verifier-renewed-held")
	assertRefused(clear.Revision, "verifier-stale-clear")
	assertRefused(held.Revision, "verifier-renewed-held-dispose")
	clear = v.recordHold(t, held.Revision, ConnectionDeletionHoldClear, "verifier-current-clear")
	out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin,
		ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision},
		managedDeletionAuditRequestKey(t, "verifier-current-clear-dispose"))
	if err != nil || out.CommandID == "" || out.HoldRevision != clear.Revision {
		t.Fatal("current explicit native clear decision did not permit disposal", err)
	}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, false)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, out, 1)
}

func TestManagedConnectionDeletionVerifierPreservesOriginalAndReplaysAfterNewerHold(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	sibling := admitManagedDeletionBulkScope(t, v.f, v.service, "verifier-pending-sibling")
	seedManagedDeletionBulkParent(t, v.f, sibling.Connection, managedDeletionBulkCommand(14), []string{"running"})
	live, err := v.service.ConnectionCreate(v.f.ctx,
		managedConnectionCreateRequest(t, v.f, "verifier-live-sibling", "verifier-live-sibling-create"))
	if err != nil {
		t.Fatal("create independently usable sibling", err)
	}
	if out, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: live.Bearer, IdempotencyKey: "verifier-retained-person", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"verifier-retained-person"}`),
	}); err != nil || out.Status != 201 {
		t.Fatal("provision actual local identity and SCIM resource to preserve", err)
	}
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "verifier-preserve-clear")
	request := ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	preserved := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	key := managedDeletionAuditRequestKey(t, "verifier-preserve-original")
	out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, key)
	if err != nil || out.CommandID == "" || out.HoldRevision != clear.Revision {
		t.Fatal("dispose only the exact retired credential verifier", err)
	}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, false)
	assertManagedDeletionVerifierPresent(t, v.f, sibling, true)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, out, 1)
	if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != preserved {
		t.Fatal("verifier disposal changed something other than the selected credential digest")
	}
	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "verifier-hold-after-disposal")
	v.authorizedHoldRevision = request.HoldRevision
	stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	for range 2 {
		reconstructed, err := v.base.WithConnectionDeletionVerifierDisposition(v.policy)
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := reconstructed.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, key)
		if err != nil || replayed != out {
			t.Fatal("exact historical retry adopted newer held revision or repeated disposal", err)
		}
		assertManagedDeletionVerifierEffects(t, v.f, v.scope, out, 1)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
			t.Fatal("historical retry changed retained original, newer hold or sibling state")
		}
	}
	if response, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant,
		scim.Request{Operation: scim.UserList, Credential: live.Bearer}); err != nil || response.Status != 200 {
		t.Fatal("disposing one retired verifier disabled an unrelated active sibling", err)
	}
	response, err := v.service.ExecuteManagedProvisioning(v.f.ctx, v.f.tenant,
		scim.Request{Operation: scim.UserList, Credential: v.created.Bearer})
	assertManagedReadDenial(t, response, err, 401)
	view, err := v.service.ConnectionGet(v.f.ctx, ConnectionGetRequest{
		Authentication: v.f.admin, ConnectionID: v.scope.Connection.ProviderConnectionID,
	})
	if err != nil || view.Version() != v.scope.AggregateVersion || view.Scope() != v.created.Connection.Scope() {
		t.Fatal("current administrator lost unchanged pending connection projection", err)
	}
	replayedDelete, err := v.service.ConnectionDelete(v.f.ctx, ConnectionDeleteRequest{
		Authentication: v.f.admin, Selector: scim.ConnectionDeleteRequest{
			ConnectionID: v.scope.Connection.ProviderConnectionID, ExpectedVersion: v.created.Connection.Version(),
		},
	})
	if err != nil || replayedDelete.Validate() != nil || string(replayedDelete.Deletion.Cascade.CascadeID) != string(v.scope.CascadeID) ||
		replayedDelete.Deletion.Cascade.Generation != v.scope.Generation || snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
		t.Fatal("verifier removal broke original deletion replay or replay repeated a retained effect", err)
	}
}

func TestManagedConnectionDeletionVerifierRequiresOriginalScopeAndCurrentRetentionAuthority(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "verifier-authority-clear")
	request := ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	key := managedDeletionAuditRequestKey(t, "verifier-authority-original")
	committed, denials := false, 0
	assertDenied := func(service *ManagedConnectionService, selected ConnectionDeletionVerifierDispositionRequest) {
		t.Helper()
		before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
		digests := snapshotManagedDeletionVerifierDigests(t, v.f)
		attemptKey := key
		if !committed {
			denials++
			attemptKey = managedDeletionAuditRequestKey(t, "verifier-authority-denied-"+strconv.Itoa(denials))
		}
		out, err := service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, selected, attemptKey)
		if !errors.As(err, new(identity.ForbiddenError)) || out != (ConnectionDeletionVerifierDispositionResult{}) {
			t.Fatal("missing exact current authority scrubbed or disclosed a verifier disposition", err)
		}
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
			t.Fatal("forbidden attempt changed retained state")
		}
	}
	assertScopeDenied := func() {
		t.Helper()
		for _, test := range []struct {
			name   string
			change func(*ConnectionDeletionBulkScope)
		}{
			{"tenant", func(s *ConnectionDeletionBulkScope) { s.Connection.TenantID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
			{"organization", func(s *ConnectionDeletionBulkScope) { s.Connection.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAg" }},
			{"provider", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "verifier-other-provider" }},
			{"connection", func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderConnectionID = "AAAAAAAAAAAAAAAAAAAAAw" }},
			{"cascade", func(s *ConnectionDeletionBulkScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAABA" }},
			{"generation", func(s *ConnectionDeletionBulkScope) { s.Generation++ }},
			{"aggregate version", func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ }},
			{"trigger", func(s *ConnectionDeletionBulkScope) { s.TriggerEventID = strings.Repeat("a", 64) }},
		} {
			t.Run(test.name, func(t *testing.T) {
				changed := request
				test.change(&changed.Scope)
				assertDenied(v.service, changed)
			})
		}
	}
	assertDenied(v.base, request)
	v.allow = false
	assertDenied(v.service, request)
	v.allow = true
	v.stale = true
	assertDenied(v.service, request)
	v.stale = false
	v.f.deny.Store(true)
	assertDenied(v.service, request)
	v.f.deny.Store(false)
	assertScopeDenied()
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, true)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, ConnectionDeletionVerifierDispositionResult{}, 0)
	out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, key)
	if err != nil || out.CommandID == "" {
		t.Fatal("prior authority denials prevented original authorized attempt", err)
	}
	committed = true
	v.allow = false
	assertDenied(v.service, request)
	v.allow = true
	v.f.deny.Store(true)
	assertDenied(v.service, request)
	v.f.deny.Store(false)
	assertScopeDenied()
	if _, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE organization.memberships
 SET role='member',version=version+1,authorization_version=authorization_version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(v.f.tenant), string(v.f.organization), string(v.f.actor)); err != nil {
		t.Fatal("demote actual current administrator before historical receipt retry", err)
	}
	assertDenied(v.service, request)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, out, 1)
}

type verifierDispositionCommitFaultConn struct{ *nativeFaultConn }

func (c *verifierDispositionCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_verifier_dispositions")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestManagedConnectionDeletionVerifierRecoversLostActualCommit(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "verifier-lost-commit-clear")
	request := ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision}
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, v.f, v.service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &verifierDispositionCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	key := managedDeletionAuditRequestKey(t, "verifier-lost-commit-original")
	out, err := uncertain.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, key)
	var unknown identity.UnknownCommitError
	if !errors.As(err, &unknown) || unknown.CommandID == "" || out != (ConnectionDeletionVerifierDispositionResult{}) || !fault.hit.Load() {
		t.Fatal("lost actual COMMIT response disclosed success or lost original native command custody", err)
	}
	want := ConnectionDeletionVerifierDispositionResult{CommandID: unknown.CommandID, HoldRevision: clear.Revision}
	assertManagedDeletionVerifierPresent(t, v.f, v.scope, false)
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, want, 1)
	v.recordHold(t, clear.Revision, ConnectionDeletionHoldHeld, "verifier-lost-commit-newer-hold")
	v.authorizedHoldRevision = request.HoldRevision
	stable := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	for range 2 {
		recovered, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin, request, key)
		if err != nil || recovered != want {
			t.Fatal("retry did not recover exact actually committed disposal after a newer hold", err)
		}
		assertManagedDeletionVerifierEffects(t, v.f, v.scope, want, 1)
		if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != stable {
			t.Fatal("unknown-commit recovery repeated scrub or changed retained original and newer hold")
		}
	}
}

func TestManagedConnectionDeletionVerifierMigrationPreservesPopulatedSupportedProfiles(t *testing.T) {
	f, service, pending, scope, _, _ := managedDeletionOrganizationAcknowledgementFixture(t)
	live, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f,
		"verifier-migration-live", "verifier-migration-live-create"))
	if err != nil {
		t.Fatal("create supported live binding before optional verifier migrations", err)
	}
	installSource(t, f.ctx, f.pool, ConnectionDeletionHoldDecisionMigrationSource{Version: 82})
	retained := snapshotManagedDeletionVerifierRetainedBeforeMigration(t, f)
	digests := snapshotManagedDeletionVerifierDigests(t, f)
	installSource(t, f.ctx, f.pool, ConnectionDeletionVerifierDispositionMigrationSource{Version: 83, ValidationVersion: 84})
	if snapshotManagedDeletionVerifierRetainedBeforeMigration(t, f) != retained || snapshotManagedDeletionVerifierDigests(t, f) != digests {
		t.Fatal("applying both migration steps changed populated live or pending bindings")
	}
	assertManagedDeletionVerifierPresent(t, f, scope, true)
	var validated bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_constraint
 WHERE conrelid='scim.connections'::regclass AND conname='connections_verifier_required_check'`).Scan(&validated); err != nil || !validated {
		t.Fatal("second forward migration did not validate the supported-profile verifier constraint", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = tx.Exec(f.ctx, `UPDATE scim.connections SET credential_digest=NULL
 WHERE tenant_id=$1 AND connection_id=$2 AND state='active'`, string(f.tenant), string(live.Connection.Scope().ProviderConnectionID))
	var constraint *pgconn.PgError
	if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "connections_verifier_required_check" {
		t.Fatal("optional NULL support allowed an active binding to lose its credential verifier", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal("rollback the rejected owned active-binding mutation", err)
	}
	if snapshotManagedDeletionVerifierDigests(t, f) != digests {
		t.Fatal("rejected active-row NULL mutation changed a live or pending verifier")
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant, scim.Request{
		Operation: scim.UserCreate, Credential: live.Bearer, IdempotencyKey: "verifier-migration-person", ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"verifier-migration-person"}`),
	}); err != nil || out.Status != 201 {
		t.Fatal("optional verifier schema broke real supported-profile provisioning", err)
	}
	if out, err := service.ExecuteManagedProvisioning(f.ctx, f.tenant,
		scim.Request{Operation: scim.UserList, Credential: live.Bearer}); err != nil || out.Status != 200 {
		t.Fatal("optional verifier schema broke existing live bearer reads", err)
	}
	if view, err := service.ConnectionGet(f.ctx, ConnectionGetRequest{
		Authentication: f.admin, ConnectionID: live.Connection.Scope().ProviderConnectionID,
	}); err != nil || view.Scope() != live.Connection.Scope() || view.Version() != live.Connection.Version() {
		t.Fatal("optional verifier schema changed existing managed profile reads", err)
	}
	assertManagedDeletionAuditPending(t, f, service, pending, ConnectionDeletionAuditScope(scope))
	assertManagedDeletionVerifierEffects(t, f, scope, ConnectionDeletionVerifierDispositionResult{}, 0)
}

func TestManagedConnectionDeletionVerifierRefusesNonpendingBinding(t *testing.T) {
	v := newManagedDeletionVerifierFixture(t)
	v.finishPrerequisites(t)
	clear := v.recordHold(t, 0, ConnectionDeletionHoldClear, "verifier-nonpending-clear")
	changed, err := v.f.pool.Raw().Exec(v.f.ctx, `UPDATE scim.connections SET state='revoked'
 WHERE tenant_id=$1 AND connection_id=$2 AND state='deletion-pending'`,
		string(v.f.tenant), string(v.scope.Connection.ProviderConnectionID))
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("install owned nonpending-binding fault after real prerequisites", err)
	}
	before := snapshotManagedDeletionVerifierRetained(t, v.f, v.scope)
	digests := snapshotManagedDeletionVerifierDigests(t, v.f)
	out, err := v.service.DisposeConnectionDeletionVerifier(v.f.ctx, v.f.admin,
		ConnectionDeletionVerifierDispositionRequest{Scope: v.scope, HoldRevision: clear.Revision},
		managedDeletionAuditRequestKey(t, "verifier-nonpending-original"))
	if err == nil || out != (ConnectionDeletionVerifierDispositionResult{}) {
		t.Fatal("retained checkpoints authorized verifier disposal outside the pending binding fence", err)
	}
	if snapshotManagedDeletionVerifierRetained(t, v.f, v.scope) != before || snapshotManagedDeletionVerifierDigests(t, v.f) != digests {
		t.Fatal("nonpending binding denial changed verifier or retained local state")
	}
	assertManagedDeletionVerifierEffects(t, v.f, v.scope, ConnectionDeletionVerifierDispositionResult{}, 0)
}

func snapshotManagedDeletionVerifierRetainedBeforeMigration(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d))::text`).Scan(&state); err != nil {
		t.Fatal("snapshot populated supported profiles before optional verifier migration", err)
	}
	return state
}

func snapshotManagedDeletionVerifierDigests(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(jsonb_agg(
 jsonb_build_array(tenant_id,connection_id,credential_digest) ORDER BY tenant_id,connection_id)::text,'[]')
 FROM scim.connections`).Scan(&state); err != nil {
		t.Fatal("snapshot exact retained verifier values without disclosing them", err)
	}
	return state
}

func assertManagedDeletionVerifierPresent(t *testing.T, f *managedConnectionAdminFixture, scope ConnectionDeletionBulkScope, want bool) {
	t.Helper()
	var present, pending bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.credential_digest IS NOT NULL,
 c.state='deletion-pending' AND c.version=d.aggregate_version AND c.command_id=d.command_id AND d.state='pending'
 FROM scim.connections c JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE d.cascade_id=$1 AND d.generation=$2`, string(scope.CascadeID), scope.Generation).Scan(&present, &pending); err != nil || present != want || !pending {
		t.Fatal("credential verifier presence or retained pending disabled state differs from the exact disposition contract", err)
	}
}

func assertManagedDeletionVerifierEffects(t *testing.T, f *managedConnectionAdminFixture, scope ConnectionDeletionBulkScope, want ConnectionDeletionVerifierDispositionResult, count int) {
	t.Helper()
	var checkpoints, commands, audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM scim.connection_delete_verifier_dispositions),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete.dispose-verifier' AND state='committed'),
 (SELECT count(*) FROM audit.records WHERE action='identity.scim.connection-delete.dispose-verifier' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='scim.connection_deletion_verifier.disposed.v1')`).
		Scan(&checkpoints, &commands, &audits, &events); err != nil || checkpoints != count || commands != count || audits != count || events != count {
		t.Fatal("verifier checkpoint, committed native command, successful audit and outbox did not occur exactly once together", err)
	}
	if count == 0 {
		return
	}
	var command string
	var revision uint64
	var boundCommand, boundAudit, boundEvent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT d.command_id,d.hold_revision,
 EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64')
  AND j.state='committed' AND j.purpose='identity.scim.connection-delete.dispose-verifier'),
 EXISTS(SELECT 1 FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id
  WHERE b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND a.action='identity.scim.connection-delete.dispose-verifier' AND a.outcome=1),
 EXISTS(SELECT 1 FROM public.identity_outbox_bindings b JOIN public.outbox_messages e ON e.id=b.effect_id
  WHERE b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND e.topic='scim.connection_deletion_verifier.disposed.v1')
 FROM scim.connection_delete_verifier_dispositions d WHERE d.cascade_id=$1 AND d.generation=$2`, string(scope.CascadeID), scope.Generation).
		Scan(&command, &revision, &boundCommand, &boundAudit, &boundEvent); err != nil || command != string(want.CommandID) || revision != want.HoldRevision || !boundCommand || !boundAudit || !boundEvent {
		t.Fatal("verifier receipt lost original exact hold revision or native command/audit/outbox binding", err)
	}
}

func snapshotManagedDeletionVerifierRetained(t *testing.T, f *managedConnectionAdminFixture, scope ConnectionDeletionBulkScope) string {
	t.Helper()
	var state string
	if err := f.pool.Raw().QueryRow(f.ctx, `WITH original AS (
 SELECT decode(translate(command_id,'-_','+/')||'==','base64') AS raw_command
 FROM scim.connection_delete_cascades WHERE cascade_id=$1 AND generation=$2)
 SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(CASE WHEN c.tenant_id=$3 AND c.connection_id=$4 THEN to_jsonb(c)-'credential_digest' ELSE to_jsonb(c) END ORDER BY tenant_id,connection_id) FROM scim.connections c),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades d),
 'holds',(SELECT jsonb_agg(to_jsonb(h) ORDER BY cascade_id,generation,revision) FROM scim.connection_delete_hold_decisions h),
 'identity',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,resource_id) FROM scim.users u),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY parent_id,ordinal) FROM scim.bulk_children c),
 'bulk_checkpoints',(SELECT jsonb_agg(to_jsonb(p) ORDER BY to_jsonb(p)::text) FROM scim.connection_delete_bulk_progress p),
 'sso',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_sso_acknowledgements a),
 'organization_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_organization_acknowledgements a),
 'audit_ack',(SELECT jsonb_agg(to_jsonb(a) ORDER BY cascade_id,generation) FROM scim.connection_delete_audit_acknowledgements a),
 'original_command',(SELECT to_jsonb(j) FROM identity.commands j JOIN original o ON j.command_id=o.raw_command),
 'original_audit_bindings',(SELECT jsonb_agg(to_jsonb(a) ORDER BY event_index) FROM audit.identity_command_bindings a JOIN original o ON a.command_id=o.raw_command),
 'original_audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id JOIN original o ON b.command_id=o.raw_command),
 'original_outbox_bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY effect_id) FROM public.identity_outbox_bindings b JOIN original o ON b.command_id=o.raw_command),
 'original_outbox',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM public.outbox_messages e JOIN public.identity_outbox_bindings b ON b.effect_id=e.id JOIN original o ON b.command_id=o.raw_command))::text`,
		string(scope.CascadeID), scope.Generation, string(scope.Connection.TenantID), string(scope.Connection.ProviderConnectionID)).Scan(&state); err != nil {
		t.Fatal("snapshot original history, disabled bindings, hold history, local identities and scoped siblings", err)
	}
	return state
}
