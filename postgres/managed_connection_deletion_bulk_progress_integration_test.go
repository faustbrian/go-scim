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

type deletionBulkProgressWorkOwner struct {
	fixture       *managedConnectionAdminFixture
	service       *ManagedConnectionService
	scope         ConnectionDeletionBulkProgressScope
	current       organization.CredentialAuthorityObservation
	command       identity.Command
	result        ConnectionDeletionBulkProgress
	applyCalls    int
	recoveryCalls int
	applyErr      error
	finalErr      error
	denyFinal     bool
}

func (*deletionBulkProgressWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return ConnectionDeletionBulkProgressDescriptor()
}

func (*deletionBulkProgressWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{ConnectionDeletionBulkProgressOperation()}
}

func (p *deletionBulkProgressWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *deletionBulkProgressWorkOwner) requireCurrentPolicy(ctx context.Context) error {
	connection := p.scope.Inventory.Connection
	decision, err := p.fixture.config.Authorization.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: 1,
		Request: authorization.Request{
			Subject:     authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(p.fixture.actor)},
			Action:      authorization.Action(ConnectionDeletionBulkProgressOperation().OperationID),
			Resource:    authorization.Resource{Type: "scim.connection", ID: authorization.ResourceID(connection.ProviderConnectionID)},
			Tenant:      authorization.TenantID(connection.TenantID),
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

func (p *deletionBulkProgressWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if err := p.requireCurrentPolicy(ctx); err != nil {
		p.applyErr = err
		return identity.FeatureReceipt{}, err
	}
	p.result, p.applyErr = p.service.AdvanceConnectionDeletionBulkProgress(ctx, w, p, command, p.scope, p.current)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedRevision, AfterVersion: p.result.Revision}, nil
}

func (p *deletionBulkProgressWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalErr = p.service.RequireConnectionDeletionBulkProgress(ctx, w, p, command, p.scope, p.current, p.result)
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

func (p *deletionBulkProgressWorkOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	p.recoveryCalls++
	return p.service.RecoverConnectionDeletionBulkProgress(ctx, w, p, p.scope)
}

func deletionBulkProgressRecoveryInputs(command identity.Command) (identity.RecoveryQuery, authorization.DecisionContext) {
	spec, _ := command.Feature()
	binding := spec.Binding
	query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID,
		ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID, LinkMode: binding.LinkMode}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Subject: authorization.Subject{ID: authorization.SubjectID(binding.ActorID), Kind: binding.ActorKind},
		Tenant:  authorization.TenantID(binding.TenantID), Action: authorization.Action(binding.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)},
	}}
	return query, caller
}

func deletionBulkProgressCommand(t *testing.T, f *managedConnectionAdminFixture, service *ManagedConnectionService, scope ConnectionDeletionBulkProgressScope) (*deletionBulkProgressWorkOwner, *kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	p := &deletionBulkProgressWorkOwner{fixture: f, service: service, scope: scope}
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
	op := ConnectionDeletionBulkProgressOperation()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: scope.Inventory.Connection.TenantID, UserID: f.actor, ActorID: identity.ActorID(f.actor), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "scim-deletion-bulk-progress", RecordID: scope.RecordID()}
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
	const subject = "scim_connection_delete_bulk_progress"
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

func deletionBulkProgressFixture(t *testing.T) (*managedConnectionAdminFixture, *ManagedConnectionService, ConnectionDeletionBulkProgressScope) {
	t.Helper()
	f, service, inventory := managedDeletionBulkFixture(t)
	installSource(t, f.ctx, f.pool, ConnectionDeletionBulkProgressMigrationSource{Version: 63})
	return f, service, ConnectionDeletionBulkProgressScope{Inventory: inventory}
}

func deletionBulkProgressHistory(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY revision),'[]'::jsonb)::text FROM scim.connection_delete_bulk_progress p`).Scan(&snapshot); err != nil {
		t.Fatal("capture immutable deletion Bulk progress history", err)
	}
	return snapshot
}

func deletionBulkProgressRetainedState(t *testing.T, f *managedConnectionAdminFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(p) ORDER BY parent_id) FROM scim.bulk_requests p),
 'children',(SELECT jsonb_agg(to_jsonb(c) ORDER BY parent_id,ordinal) FROM scim.bulk_children c),
 'cascades',(SELECT jsonb_agg(to_jsonb(c) ORDER BY cascade_id,generation) FROM scim.connection_delete_cascades c),
 'connections',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM scim.connections c),
 'managed',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM scim.managed_connections m),
 'identities',(SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id) FROM identity.users u),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m)
 )::text`).Scan(&snapshot); err != nil {
		t.Fatal("capture retained Bulk evidence and nonterminal deletion state", err)
	}
	return snapshot
}

func TestConnectionDeletionBulkProgressNativeWorkStopsBeforeIncompleteParentAndResumes(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	first, blocked, last := managedDeletionBulkCommand(2), managedDeletionBulkCommand(3), managedDeletionBulkCommand(4)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, first, []string{"succeeded"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, blocked, []string{"running"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, last, []string{"failed"})
	sibling := admitManagedDeletionBulkScope(t, f, service, "bulk-progress-sibling")
	seedManagedDeletionBulkParent(t, f, sibling.Connection, managedDeletionBulkCommand(1), []string{"running"})
	before := deletionBulkProgressRetainedState(t, f)
	p, coordinator, plan := deletionBulkProgressCommand(t, f, service, scope)
	original, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	spec, _ := p.command.Feature()
	want := ConnectionDeletionBulkProgress{Revision: 1, After: first, BlockedOn: blocked, CommandID: spec.Binding.CommandID}
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted || original.Feature == nil || original.Feature.BeforeVersion != 0 || original.Feature.AfterVersion != 1 || p.result != want {
		t.Fatal("native Work skipped an incomplete parent or failed to persist its safe prefix", err, p.applyErr, p.finalErr, p.result)
	}
	observed, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory)
	if err != nil || observed != want || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("durable blocker was lost or progress changed retained parent/child or cascade state", observed, err)
	}
	history := deletionBulkProgressHistory(t, f)
	for _, query := range []string{
		`UPDATE scim.connection_delete_bulk_progress SET revision=revision`,
		`DELETE FROM scim.connection_delete_bulk_progress`,
		`TRUNCATE scim.connection_delete_bulk_progress`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, query)
		var databaseError *pgconn.PgError
		if !errors.As(err, &databaseError) || databaseError.Code != "23514" {
			t.Fatal("nonterminal progress facts were mutable", err)
		}
	}
	stale, staleCoordinator, stalePlan := deletionBulkProgressCommand(t, f, service, scope)
	denied, err := executeDirectorySourceWork(f.ctx, staleCoordinator, stale.command, stalePlan)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || !errors.As(stale.applyErr, new(identity.ConflictError)) || deletionBulkProgressHistory(t, f) != history {
		t.Fatal("stale expected revision appended or changed progress", err, stale.applyErr)
	}
	scope.ExpectedRevision = 1
	stalled, stalledCoordinator, stalledPlan := deletionBulkProgressCommand(t, f, service, scope)
	denied, err = executeDirectorySourceWork(f.ctx, stalledCoordinator, stalled.command, stalledPlan)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || !errors.As(stalled.applyErr, new(identity.ConflictError)) || deletionBulkProgressHistory(t, f) != history {
		t.Fatal("unchanged incomplete prefix created another revision", err, stalled.applyErr)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET status='succeeded',result_code=204,result_resource_id=command_id WHERE parent_id=$1`, string(blocked)); err != nil {
		t.Fatal("finish only the previously blocking retained child", err)
	}
	before = deletionBulkProgressRetainedState(t, f)
	next, nextCoordinator, nextPlan := deletionBulkProgressCommand(t, f, service, scope)
	advanced, err := executeDirectorySourceWork(f.ctx, nextCoordinator, next.command, nextPlan)
	nextSpec, _ := next.command.Feature()
	wantNext := ConnectionDeletionBulkProgress{Revision: 2, After: last, Exhausted: true, CommandID: nextSpec.Binding.CommandID}
	if err != nil || advanced.Outcome != identity.CommitOutcomeCommitted || next.result != wantNext {
		t.Fatal("terminal child did not release the retained blocker and later prefix", err, next.applyErr, next.finalErr, next.result)
	}
	observed, err = service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory)
	if err != nil || observed != wantNext || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("exhaustion changed retained Bulk evidence or acknowledged/finished the cascade", observed, err)
	}
	history = deletionBulkProgressHistory(t, f)
	p.result = ConnectionDeletionBulkProgress{}
	replayed, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.Feature == nil || *replayed.Feature != *original.Feature || p.applyCalls != 1 || deletionBulkProgressHistory(t, f) != history {
		t.Fatal("original command replay adopted later progress or reran the original mutation", err)
	}
	if observed, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || observed != wantNext {
		t.Fatal("old original command replay rewound current progress", observed, err)
	}
}

func TestConnectionDeletionBulkProgressNativeWorkCannotSkipIncompleteFirstParent(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	first, last := managedDeletionBulkCommand(1), managedDeletionBulkCommand(2)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, first, []string{"dependency-blocked"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, last, []string{"succeeded"})
	before := deletionBulkProgressRetainedState(t, f)
	p, coordinator, plan := deletionBulkProgressCommand(t, f, service, scope)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	spec, _ := p.command.Feature()
	want := ConnectionDeletionBulkProgress{Revision: 1, BlockedOn: first, CommandID: spec.Binding.CommandID}
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.result != want {
		t.Fatal("first incomplete parent was skipped or its durable blocker was not recorded", err, p.applyErr, p.finalErr, p.result)
	}
	if observed, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || observed != want || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("first-parent blocker was not durable and non-mutating", observed, err)
	}
}

type deletionBulkProgressCommitFaultConn struct{ *nativeFaultConn }

func (c *deletionBulkProgressCommitFaultConn) Write(wire []byte) (int, error) {
	if bytes.Contains(wire, []byte("INSERT INTO scim.connection_delete_bulk_progress")) {
		c.mutation.Store(true)
	}
	return c.nativeFaultConn.Write(wire)
}

func TestConnectionDeletionBulkProgressNativeWorkRecoversOriginalLostCommitAfterLaterProgress(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	first, blocked := managedDeletionBulkCommand(1), managedDeletionBulkCommand(2)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, first, []string{"succeeded"})
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, blocked, []string{"admitted"})
	fault := new(nativeCommitFault)
	uncertain := managedRotationOnPool(t, f, service, func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			connection, err := fault.dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &deletionBulkProgressCommitFaultConn{connection.(*nativeFaultConn)}, nil
		}
		return nil
	})
	native := *f.nativeFixture
	native.pool = uncertain.pool
	withFault := *f
	withFault.nativeFixture = &native
	p, coordinator, plan := deletionBulkProgressCommand(t, &withFault, uncertain, scope)
	unknown, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err == nil || unknown.Outcome != identity.CommitOutcomeUnknown || !fault.hit.Load() {
		t.Fatal("original Bulk progress COMMIT acknowledgement was not actually lost", unknown.Outcome, err, p.applyErr, p.finalErr)
	}
	originalSpec, _ := p.command.Feature()
	wantOriginal := ConnectionDeletionBulkProgress{Revision: 1, After: first, BlockedOn: blocked, CommandID: originalSpec.Binding.CommandID}
	if observed, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || observed != wantOriginal {
		t.Fatal("lost acknowledgement did not leave the exact committed original blocker", observed, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.bulk_children SET status='succeeded',result_code=204,result_resource_id=command_id WHERE parent_id=$1`, string(blocked)); err != nil {
		t.Fatal("release original blocker before recovery", err)
	}
	scope.ExpectedRevision = 1
	next, nextCoordinator, nextPlan := deletionBulkProgressCommand(t, f, service, scope)
	advanced, err := executeDirectorySourceWork(f.ctx, nextCoordinator, next.command, nextPlan)
	if err != nil || advanced.Outcome != identity.CommitOutcomeCommitted || next.result.Revision != 2 || next.result.After != blocked || !next.result.Exhausted {
		t.Fatal("later progress did not commit before original command recovery", err, next.applyErr, next.finalErr)
	}
	history := deletionBulkProgressHistory(t, f)
	before := deletionBulkProgressRetainedState(t, f)
	p.result = ConnectionDeletionBulkProgress{}
	query, caller := deletionBulkProgressRecoveryInputs(p.command)
	recovered, err := coordinator.RecoverFeatureCommand(f.ctx, query, caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Feature == nil || recovered.Feature.BeforeVersion != 0 || recovered.Feature.AfterVersion != 1 || recovered.Binding.CommandID != wantOriginal.CommandID || p.applyCalls != 1 {
		t.Fatal("recovery reconstructed current progress rather than the exact original committed command", err)
	}
	if observed, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || observed != next.result || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("original recovery changed retained history, current progress or nonterminal cascade state", observed, err)
	}
}

func TestConnectionDeletionBulkProgressNativeWorkRecoveryProvesReservedCommandDidNotCommit(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, managedDeletionBulkCommand(1), []string{"succeeded"})
	p, coordinator, plan := deletionBulkProgressCommand(t, f, service, scope)
	spec, _ := p.command.Feature()
	_, pending, err := coordinator.ReserveCommand(f.ctx, spec.Binding, p.command, plan)
	if err != nil || pending.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("reserve original progress command without applying its Work", err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(spec.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, raw); err != nil {
		t.Fatal("expire only the original fixture command lease", err)
	}
	history := deletionBulkProgressHistory(t, f)
	before := deletionBulkProgressRetainedState(t, f)
	query, caller := deletionBulkProgressRecoveryInputs(p.command)
	recovered, err := coordinator.RecoverFeatureCommand(f.ctx, query, caller)
	if !errors.As(err, new(identity.UnavailableError)) || recovered.Outcome != identity.CommitOutcomeNotCommitted || recovered.Feature == nil || recovered.Feature.BeforeVersion != 0 || recovered.Feature.AfterVersion != 0 || p.recoveryCalls != 1 || p.applyCalls != 0 {
		t.Fatal("native participant recovery fabricated a progress commit or reran original Work", recovered.Outcome, err, p.recoveryCalls)
	}
	if observed, err := service.ReadConnectionDeletionBulkProgress(f.ctx, scope.Inventory); err != nil || observed != (ConnectionDeletionBulkProgress{}) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("noncommit recovery advanced progress or changed retained Bulk/cascade facts", observed, err)
	}
}

func TestConnectionDeletionBulkProgressNativeWorkFinalPolicyDenialRollsBackProgress(t *testing.T) {
	f, service, scope := deletionBulkProgressFixture(t)
	seedManagedDeletionBulkParent(t, f, scope.Inventory.Connection, managedDeletionBulkCommand(1), []string{"succeeded"})
	p, coordinator, plan := deletionBulkProgressCommand(t, f, service, scope)
	p.denyFinal = true
	history := deletionBulkProgressHistory(t, f)
	before := deletionBulkProgressRetainedState(t, f)
	result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted || p.applyErr != nil || p.result.Revision != 1 || !errors.As(p.finalErr, new(identity.ForbiddenError)) || deletionBulkProgressHistory(t, f) != history || deletionBulkProgressRetainedState(t, f) != before {
		t.Fatal("final policy denial failed to roll back an actually appended Bulk successor", err, p.applyErr, p.finalErr)
	}
}
