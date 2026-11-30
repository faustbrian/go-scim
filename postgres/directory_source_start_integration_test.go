//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// This native owner tests source fencing, not SSO permission. Its local effect
// stands in for the SSO-owned generation insert in the same borrowed Work.
type directorySourceStartWorkOwner struct {
	groups      *GroupsService
	observation DirectorySourceObservation
	command     identity.Command
	mode        string
	applyCalls  int
	finalCalls  int
	applyErr    error
	finalErr    error
}

func (*directorySourceStartWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-start", Version: 1}
}

func (*directorySourceStartWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "sso", OperationID: "identity.sso.directory-sync-start", SchemaID: "sso-directory-sync-start-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}

func (p *directorySourceStartWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, ok := command.Feature()
	registration := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.FeatureOperations()[0]}
	lifecycle := kernel.LifecyclePlan{EventType: "sso.directory_sync.started.v1", BeforeVersion: 0, AfterVersion: 1}
	if !ok || command != p.command || spec.Operation != registration.Operation || plan.Feature == nil || *plan.Feature != registration ||
		plan.SubjectType != "directory_sync" || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *directorySourceStartWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.applyErr = p.groups.RequireDirectorySyncStartSource(ctx, w, p, command, p.observation)
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode == "original abort" {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 0, AfterVersion: 1}, nil
}

func (p *directorySourceStartWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if command != p.command {
		return identity.ForbiddenError{}
	}
	bindings, err := p.observation.Bindings()
	if err != nil {
		return err
	}
	switch p.mode {
	case "pending deletion at final fence":
		_, err = w.Exec(ctx, `UPDATE scim.connections SET state='deletion-pending',version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, scopeArgs(bindings.Scope)...)
	case "stale observation at final fence":
		_, err = w.Exec(ctx, `UPDATE identity.tenant_authorities SET version=version+1 WHERE tenant_id=$1`, string(bindings.Scope.TenantID))
	}
	if err != nil {
		return err
	}
	p.finalErr = p.groups.RequireDirectorySyncStartSource(ctx, w, p, command, p.observation)
	return p.finalErr
}

func (*directorySourceStartWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func directorySourceStartWorkCommand(t *testing.T, f *managedConnectionAdminFixture, managed *ManagedConnectionService, p *directorySourceStartWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	admin, err := managed.authenticateManagedAdmin(f.ctx, f.admin)
	if err != nil || admin.user != f.actor || admin.tenant != f.tenant {
		t.Fatal("authenticate the existing human administrator", err)
	}
	bindings, err := p.observation.Bindings()
	if err != nil || bindings.ActorID == identity.ActorID(admin.user) {
		t.Fatal("source provisioning actor must be distinct from the human administrator", err)
	}
	field, err := p.observation.Field()
	if err != nil {
		t.Fatal("retain the original source commitment before reservation", err)
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	fields := []identity.FeatureField{field,
		text("directory.source-id", bindings.Scope.ConnectionID),
		text("directory.provider-id", bindings.Scope.ProviderID),
		text("directory.organization-id", string(bindings.Scope.OrganizationID)),
	}
	switch p.mode {
	case "missing commitment":
		fields = fields[1:]
	case "wrong connection":
		fields[1].Value.Text = "another-connection"
	case "wrong provider":
		fields[2].Value.Text = "another-provider"
	case "wrong organization":
		fields[3].Value.Text = "another-organization"
	}
	coordinator, registry := directorySourceWorkCoordinator(t, f.nativeFixture, p)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: admin.tenant, UserID: admin.user, ActorID: identity.ActorID(admin.user), ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: 1,
		CorrelationID: "directory-source-start-test", RecordID: string(commandID)}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "directory_sync"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(admin.user)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: operation}, SubjectType: subject,
		Lifecycle: &kernel.LifecyclePlan{EventType: "sso.directory_sync.started.v1", BeforeVersion: 0, AfterVersion: 1},
		Audits: []kernel.AuditPlan{{EventType: operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestDirectorySyncStartSourceNativeWorkPreservesOriginalObservationAndAbort(t *testing.T) {
	for _, mode := range []string{"active source", "pending deletion", "stale original observation", "pending deletion at final fence", "stale observation at final fence", "original abort", "missing commitment", "wrong connection", "wrong provider", "wrong organization"} {
		t.Run(mode, func(t *testing.T) {
			f, managed := managedGroupCreateFixture(t)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "source-start-provider", "source-start-connection"))
			if err != nil {
				t.Fatal("create the real managed source", err)
			}
			source, err := managed.loadManagedProvisioning(f.ctx, f.tenant, created.Bearer)
			if err != nil {
				t.Fatal("load the exact configured managed runtime", err)
			}
			groups, err := NewGroupsService(source, 0)
			if err != nil {
				t.Fatal(err)
			}
			observation, err := groups.ObserveDirectorySource(f.ctx, source.config().Scope)
			if err != nil {
				t.Fatal("observe the active source before any deletion or drift", err)
			}
			owner := &directorySourceStartWorkOwner{groups: groups, observation: observation, mode: mode}
			coordinator, plan := directorySourceStartWorkCommand(t, f, managed, owner)
			scope := created.Connection.Scope()
			switch mode {
			case "pending deletion":
				deleted, err := managed.ConnectionDelete(f.ctx, ConnectionDeleteRequest{Authentication: f.admin,
					Selector: scim.ConnectionDeleteRequest{ConnectionID: scope.ProviderConnectionID, ExpectedVersion: created.Connection.Version()}})
				if err != nil || !deleted.Deletion.LocalAuthorityDenied {
					t.Fatal("admit the real pending deletion after the original observation", err)
				}
			case "stale original observation":
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.tenant_authorities SET version=version+1 WHERE tenant_id=$1`, string(f.tenant)); err != nil {
					t.Fatal("advance the original source's primary authority", err)
				}
			}
			result, err := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			wantEffects, wantFinal, wantClass := 0, 0, "denied"
			wantAuditOutcome := audit.OutcomeDenied
			if mode == "active source" {
				wantEffects, wantFinal, wantClass = 1, 1, ""
				wantAuditOutcome = audit.OutcomeSucceeded
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 {
					t.Fatal("active exact source rejected the human-admin start", result.Outcome, err)
				}
			} else {
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("denied or aborted start did not retain a known rollback", result.Outcome, err)
				}
				switch mode {
				case "pending deletion at final fence", "stale observation at final fence":
					wantFinal = 1
					if owner.applyErr != nil || !errors.As(owner.finalErr, new(identity.ForbiddenError)) {
						t.Fatal("original evidence was not rechecked by the actual final callback")
					}
				case "original abort":
					wantClass = "conflict"
					if owner.applyErr != nil || !errors.As(err, new(identity.ConflictError)) {
						t.Fatal("source fencing replaced the owner's original abort", err)
					}
				default:
					if !errors.As(owner.applyErr, new(identity.ForbiddenError)) {
						t.Fatal("invalid original source was not denied in the actual Apply callback")
					}
				}
			}
			spec, _ := owner.command.Feature()
			replay, replayErr := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			if replayErr != nil || replay.Validate() != nil || replay.Binding != spec.Binding || replay.Outcome != result.Outcome ||
				replay.Feature == nil || result.Feature == nil || *replay.Feature != *result.Feature || owner.applyCalls != 1 || owner.finalCalls != wantFinal {
				t.Fatal("exact retry replaced the original result or repeated native callbacks", replay.Outcome, replayErr)
			}
			var effects, committed, terminal, audits, events int
			err = f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM public.directory_source_test_effects),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE command_id=decode(translate($1,'-_','+/')||'==','base64') AND (state='committed' AND $2='' OR state='aborted' AND terminal_class=$2)),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=decode(translate($1,'-_','+/')||'==','base64') AND r.outcome=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=decode(translate($1,'-_','+/')||'==','base64'))`,
				string(spec.Binding.CommandID), wantClass, int16(wantAuditOutcome)).Scan(&effects, &committed, &terminal, &audits, &events)
			if err != nil || effects != wantEffects || committed != wantEffects || terminal != 1 || audits != 1 || events != wantEffects {
				t.Fatal("start source fence lost atomic generation effect, original journal, audit or lifecycle", effects, committed, terminal, audits, events, err)
			}
			if wantFinal == 1 && mode != "active source" {
				var restored bool
				err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state='active' AND c.version=1 AND t.version=1
 FROM scim.connections c JOIN identity.tenant_authorities t USING(tenant_id)
 WHERE c.tenant_id=$1 AND c.connection_id=$2`, string(f.tenant), string(scope.ProviderConnectionID)).Scan(&restored)
				if err != nil || !restored {
					t.Fatal("late source fault escaped the original start rollback", err)
				}
			}
		})
	}
}
