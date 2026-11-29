//go:build integration

package scimpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/pgconn"
)

// This native owner exercises borrowed Work and current human policy, not the
// SSO package's provider/cascade admission or consumer acknowledgement.
type connectionSettlementWorkOwner struct {
	fixture    *managedConnectionAdminFixture
	service    *ManagedConnectionService
	scope      SSOProviderConnectionSettlementScope
	current    organization.CredentialAuthorityObservation
	command    identity.Command
	result     SSOProviderConnectionSettlementProgress
	denyFinal  bool
	applyCalls int
	applyErr   error
	finalErr   error
}

func (*connectionSettlementWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return SSOProviderConnectionSettlementDescriptor()
}

func (*connectionSettlementWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{SSOProviderConnectionSettlementOperation()}
}

func (p *connectionSettlementWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *connectionSettlementWorkOwner) requireCurrentPolicy(ctx context.Context) error {
	decision, err := p.fixture.config.Authorization.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: 1,
		Request: authorization.Request{
			Subject:     authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.fixture.actor)},
			Action:      authorization.Action(SSOProviderConnectionSettlementOperation().OperationID),
			Resource:    authorization.Resource{Type: "sso.provider", ID: authorization.ResourceID(p.scope.Inventory.ProviderID)},
			Tenant:      authorization.TenantID(p.scope.Inventory.TenantID),
			Environment: authorization.Environment{Time: time.Now().UTC()},
		},
	})
	if err != nil {
		return err
	}
	if decision.Outcome != authorization.Allow || decision.Revision != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *connectionSettlementWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if err := p.requireCurrentPolicy(ctx); err != nil {
		p.applyErr = err
		return identity.FeatureReceipt{}, err
	}
	p.result, p.applyErr = p.service.AdvanceSSOProviderConnectionSettlement(ctx, w, p, command, p.scope, p.current)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedRevision, AfterVersion: p.result.Revision}, nil
}

func (p *connectionSettlementWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalErr = p.service.RequireSSOProviderConnectionSettlement(ctx, w, p, command, p.scope, p.current, p.result)
	if p.finalErr != nil {
		return p.finalErr
	}
	if p.denyFinal {
		p.fixture.deny.Store(true)
		defer p.fixture.deny.Store(false)
	}
	p.finalErr = p.requireCurrentPolicy(ctx)
	return p.finalErr
}

func (p *connectionSettlementWorkOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.service.RecoverSSOProviderConnectionSettlement(ctx, w, p, p.scope)
}

func connectionSettlementCommand(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, scope SSOProviderConnectionSettlementScope) (*connectionSettlementWorkOwner, *kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	p := &connectionSettlementWorkOwner{fixture: f, service: service, scope: scope}
	var err error
	p.current, err = service.organizations.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: f.tenant, OrganizationID: f.organization, ActorID: f.actor})
	if err != nil {
		t.Fatal("observe current human authority", err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, f.config.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := SSOProviderConnectionSettlementOperation()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: scope.Inventory.TenantID, UserID: f.actor, ActorID: identity.ActorID(f.actor), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "scim-connection-settlement", RecordID: scope.RecordID()}
	fields, err := scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "scim_connection_settlement"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(f.actor)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(scope.ExpectedRevision, 10), "aggregate.after_version": strconv.FormatUint(scope.ExpectedRevision+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := scope.Transition()
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return p, coordinator, plan
}

func connectionSettlementFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, SSOProviderConnectionSettlementScope) {
	t.Helper()
	f := newManagedConnectionAdminFixture(t)
	service, _ := newManagedConnectionWriteFixture(t, f)
	installSSOProviderConnectionAdmissionFenceFixture(t, f.nativeFixture)
	installSource(t, f.ctx, f.pool, SSOProviderConnectionSettlementMigrationSource{Version: 61})
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	return f, service, SSOProviderConnectionSettlementScope{
		Inventory: SSOProviderConnectionInventoryScope{TenantID: f.tenant, OrganizationID: f.organization, ProviderID: "settlement-work"},
		CascadeID: cascade, Generation: 1, Limit: 4,
	}
}

func admitConnectionSettlement(t *testing.T, f *managedConnectionAdminFixture, scope SSOProviderConnectionSettlementScope) {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion($1,$2,$3,1,1,$4)`,
		string(scope.Inventory.TenantID), string(scope.Inventory.OrganizationID), string(scope.Inventory.ProviderID), raw); err != nil {
		t.Fatal("admit exact provider deletion", err)
	}
}

func seedConfiguredSettlementConnection(t *testing.T, f *managedConnectionAdminFixture, scope SSOProviderConnectionSettlementScope, connection, state string) {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES($1,$2,$3,$4,'settlement-fixture',sha256('credential'),sha256('configuration'),1,$5,clock_timestamp()+interval '1 hour',1,1,$6,sha256('effect'))`,
		string(scope.Inventory.TenantID), string(scope.Inventory.OrganizationID), string(scope.Inventory.ProviderID), connection, state, string(command)); err != nil {
		t.Fatal("seed base configured connection state", err)
	}
}

func connectionSettlementHistoryCount(t *testing.T, f *managedConnectionAdminFixture) int {
	t.Helper()
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM scim.sso_provider_connection_settlement`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func connectionSettlementRetainedState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY tenant_id,organization_id,provider_id,connection_id) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,connection_id) FROM scim.managed_connections m),
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s)
 )::text`).Scan(&snapshot); err != nil {
		t.Fatal("capture retained connection and provider state without disclosing contents", err)
	}
	return snapshot
}

func TestSSOProviderConnectionSettlementNativeWorkEmptyTerminalReplayAndRetention(t *testing.T) {
	f, service, scope := connectionSettlementFixture(t)
	seedConfiguredSettlementConnection(t, f, SSOProviderConnectionSettlementScope{Inventory: SSOProviderConnectionInventoryScope{TenantID: f.tenant, OrganizationID: f.organization, ProviderID: "foreign-provider"}}, "foreign-active", "active")
	admitConnectionSettlement(t, f, scope)
	before := connectionSettlementRetainedState(t, f)
	p, coordinator, plan := connectionSettlementCommand(t, f, service, scope)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	spec, _ := p.command.Feature()
	want := SSOProviderConnectionSettlementProgress{Revision: 1, Exhausted: true, CommandID: spec.Binding.CommandID}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 || p.result != want {
		t.Fatal("exact empty guarded provider did not commit terminal progress", err, p.applyErr, p.finalErr)
	}
	scope.ExpectedRevision = 1
	observed, err := service.ObserveSSOProviderConnectionSettlement(f.ctx, scope)
	if err != nil || observed.Progress != want || len(observed.Targets) != 0 || connectionSettlementHistoryCount(t, f) != 1 {
		t.Fatal("empty terminal progress was not durable", err)
	}
	p.result = SSOProviderConnectionSettlementProgress{}
	replay, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature || p.applyCalls != 1 || connectionSettlementHistoryCount(t, f) != 1 {
		t.Fatal("same-command replay appended instead of returning the original result", err)
	}
	for _, query := range []string{
		`UPDATE scim.sso_provider_connection_settlement SET settled_count=settled_count`,
		`DELETE FROM scim.sso_provider_connection_settlement`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, query)
		var databaseError *pgconn.PgError
		if !errors.As(err, &databaseError) || databaseError.Code != "23514" || databaseError.ConstraintName != "scim_sso_provider_connection_settlement_guard" {
			t.Fatal("retained original settlement row was mutable", err)
		}
	}
	observed, err = service.ObserveSSOProviderConnectionSettlement(f.ctx, scope)
	if err != nil || observed.Progress != want || connectionSettlementHistoryCount(t, f) != 1 || connectionSettlementRetainedState(t, f) != before {
		t.Fatal("rejected retention writes damaged terminal history", err)
	}
}

type settlementCommitFaultConn struct{ *nativeFaultConn }

func (c *settlementCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.sso_provider_connection_settlement")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestSSOProviderConnectionSettlementNativeWorkRecoversLostCommit(t *testing.T) {
	f, service, scope := connectionSettlementFixture(t)
	admitConnectionSettlement(t, f, scope)
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(c *database.PoolConfig) error {
		c.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &settlementCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	native := *f.nativeFixture
	native.pool = uncertain.pool
	withFault := *f
	withFault.nativeFixture = &native
	p, coordinator, plan := connectionSettlementCommand(t, &withFault, uncertain, scope)
	unknown, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err == nil || unknown.Outcome != identity.CommitOutcomeUnknown || !fault.hit.Load() {
		t.Fatal("original settlement COMMIT acknowledgement was not lost", unknown.Outcome, err, p.applyErr, p.finalErr)
	}
	p.result = SSOProviderConnectionSettlementProgress{}
	recovered, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Feature == nil ||
		recovered.Feature.BeforeVersion != 0 || recovered.Feature.AfterVersion != 1 || p.applyCalls != 1 {
		t.Fatal("native command replay did not recover the one original progress commit", err)
	}
	want := SSOProviderConnectionSettlementProgress{Revision: 1, Exhausted: true, CommandID: recovered.Binding.CommandID}
	retained, err := service.ObserveSSOProviderConnectionSettlementResult(f.ctx, scope, recovered.Binding.CommandID)
	if err != nil || retained != want || connectionSettlementHistoryCount(t, f) != 1 {
		t.Fatal("lost reply did not retain exactly one original terminal record", err)
	}
}

func TestSSOProviderConnectionSettlementNativeWorkBoundedPrefixStopsAtActiveConnection(t *testing.T) {
	for _, kind := range []string{"configured", "managed"} {
		t.Run(kind, func(t *testing.T) {
			f, service, scope := connectionSettlementFixture(t)
			seedConfiguredSettlementConnection(t, f, scope, "!00-retired", "revoked")
			seedConfiguredSettlementConnection(t, f, scope, "!01-retired", "deleted")
			seedConfiguredSettlementConnection(t, f, scope, "~retired-after-active", "revoked")
			activeID := "!02-active-configured"
			if kind == "managed" {
				created, err := service.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, scope.Inventory.ProviderID, "settlement-active"))
				if err != nil {
					t.Fatal(err)
				}
				activeID = string(created.Connection.Scope().ProviderConnectionID)
			} else {
				seedConfiguredSettlementConnection(t, f, scope, activeID, "active")
			}
			admitConnectionSettlement(t, f, scope)
			before := connectionSettlementRetainedState(t, f)
			scope.Limit = 1
			first, coordinator, plan := connectionSettlementCommand(t, f, service, scope)
			original, err := executeDirectorySourceWork(f.ctx, coordinator, first.command, plan)
			if err != nil || original.Outcome != identity.CommitOutcomeCommitted || first.result.After != "!00-retired" || first.result.SettledCount != 1 || first.result.Exhausted {
				t.Fatal("full retired page crossed its bound or falsely exhausted", err)
			}
			scope.ExpectedRevision, scope.Limit = 1, 4
			next, nextCoordinator, nextPlan := connectionSettlementCommand(t, f, service, scope)
			result, err := executeDirectorySourceWork(f.ctx, nextCoordinator, next.command, nextPlan)
			if err != nil || result.Outcome != identity.CommitOutcomeCommitted || next.result.Revision != 2 || next.result.After != "!01-retired" || next.result.SettledCount != 2 || next.result.Exhausted {
				t.Fatal("progress skipped the middle active connection or lost its accumulated cursor/count", err)
			}
			scope.ExpectedRevision = 2
			observed, err := service.ObserveSSOProviderConnectionSettlement(f.ctx, scope)
			if err != nil || observed.Progress != next.result || len(observed.Targets) != 2 || observed.Targets[0].ConnectionID != activeID || !observed.Targets[0].Active || observed.Targets[0].Managed != (kind == "managed") || observed.Targets[1].ConnectionID != "~retired-after-active" {
				t.Fatal("durable progress hid the unresolved connection or its later retained sibling", err)
			}
			blocked, blockedCoordinator, blockedPlan := connectionSettlementCommand(t, f, service, scope)
			denied, err := executeDirectorySourceWork(f.ctx, blockedCoordinator, blocked.command, blockedPlan)
			if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || !errors.As(blocked.applyErr, new(identity.ConflictError)) || connectionSettlementHistoryCount(t, f) != 2 {
				t.Fatal("active-first continuation appended a false progress record", err)
			}
			first.result = SSOProviderConnectionSettlementProgress{}
			replay, err := executeDirectorySourceWork(f.ctx, coordinator, first.command, plan)
			if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || original.Feature == nil || *replay.Feature != *original.Feature || first.applyCalls != 1 || connectionSettlementHistoryCount(t, f) != 2 {
				t.Fatal("older original command replay appended or adopted the later revision", err)
			}
			firstSpec, _ := first.command.Feature()
			retained, err := service.ObserveSSOProviderConnectionSettlementResult(f.ctx, first.scope, firstSpec.Binding.CommandID)
			if err != nil || retained.Revision != 1 || retained.After != "!00-retired" || retained.SettledCount != 1 || retained.Exhausted || retained.CommandID != firstSpec.Binding.CommandID || connectionSettlementRetainedState(t, f) != before {
				t.Fatal("original progress custody was replaced by the later batch or settlement mutated retained source rows", err)
			}
		})
	}
}

func TestSSOProviderConnectionSettlementNativeWorkDenialsLeaveNoProgress(t *testing.T) {
	for _, mode := range []string{"active first", "wrong cascade", "disabled admission guard", "final policy denial"} {
		t.Run(mode, func(t *testing.T) {
			f, service, scope := connectionSettlementFixture(t)
			if mode == "active first" {
				seedConfiguredSettlementConnection(t, f, scope, "active-configured", "active")
			}
			admitConnectionSettlement(t, f, scope)
			if mode == "wrong cascade" {
				var err error
				scope.CascadeID, err = identity.NewCascadeID()
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "disabled admission guard" {
				if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE scim.connections DISABLE TRIGGER scim_provider_connection_admission_fence`); err != nil {
					t.Fatal(err)
				}
			}
			p, coordinator, plan := connectionSettlementCommand(t, f, service, scope)
			p.denyFinal = mode == "final policy denial"
			before := connectionSettlementRetainedState(t, f)
			result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted || connectionSettlementHistoryCount(t, f) != 0 || connectionSettlementRetainedState(t, f) != before {
				t.Fatal("denied settlement committed progress", err)
			}
			if p.denyFinal && (p.applyErr != nil || p.result.Revision != 1 || !p.result.Exhausted || !errors.As(p.finalErr, new(identity.ForbiddenError))) {
				t.Fatal("final policy denial did not roll back an actually appended successor", p.applyErr, p.finalErr)
			}
			if !p.denyFinal && p.applyErr == nil {
				t.Fatal("denial did not originate at the native settlement boundary")
			}
			switch mode {
			case "active first":
				if !errors.As(p.applyErr, new(identity.ConflictError)) {
					t.Fatal("active-first denial had an unrelated cause", p.applyErr)
				}
			case "wrong cascade":
				if !errors.As(p.applyErr, new(identity.ForbiddenError)) {
					t.Fatal("wrong-cascade denial had an unrelated cause", p.applyErr)
				}
			case "disabled admission guard":
				if !errors.As(p.applyErr, new(identity.UnavailableError)) {
					t.Fatal("disabled-guard denial had an unrelated cause", p.applyErr)
				}
			}
		})
	}
}
