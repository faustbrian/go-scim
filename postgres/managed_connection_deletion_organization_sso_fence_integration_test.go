//go:build integration

package scimpostgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ssoOrganizationDeletionOwner stands in for the SSO owner's organization
// deletion acknowledgement: it runs the SCIM fence first, then the
// organization fence last, and commits only a harmless effect.
type ssoOrganizationDeletionOwner struct {
	cascade    *OrganizationDeletionConnectionCascade
	deletion   OrganizationDeletion
	scope      ConnectionDeletionBulkScope
	command    identity.Command
	mode       string
	managed    bool
	applyErr   error
	finalErr   error
	applyCalls int
}

var _ kernel.FeatureCommitContributor = (*ssoOrganizationDeletionOwner)(nil)

func (p *ssoOrganizationDeletionOwner) registration() kernel.FeatureRegistration {
	if p.mode == "administrator operation" {
		return kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion-acknowledge", Version: 1},
			Operation: identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion-acknowledge",
				SchemaID: "sso-directory-sync-scim-deletion-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
	}
	return kernel.SSOSCIMDeletionOrganizationDeletionRegistration()
}

func (p *ssoOrganizationDeletionOwner) Descriptor() kernel.ContributorDescriptor { return p.registration().Contributor }

func (p *ssoOrganizationDeletionOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration().Operation}
}

func (p *ssoOrganizationDeletionOwner) transition() kernel.LifecyclePlan {
	if p.mode == "administrator operation" {
		return kernel.LifecyclePlan{EventType: ssoOrganizationDeletionAcknowledgedEvent, AfterVersion: 1}
	}
	return kernel.LifecyclePlan{EventType: ssoOrganizationDeletionAcknowledgedEvent, BeforeVersion: p.scope.AggregateVersion, AfterVersion: p.scope.AggregateVersion}
}

func (p *ssoOrganizationDeletionOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	registration := p.registration()
	if command != p.command || plan.Feature == nil || *plan.Feature != registration || plan.Lifecycle == nil || *plan.Lifecycle != p.transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *ssoOrganizationDeletionOwner) require(ctx context.Context, w kernel.Work, command identity.Command) error {
	managed, err := p.cascade.RequirePendingDeletionForSSOAcknowledgement(ctx, w, p, command, p.deletion, p.scope)
	if err != nil {
		return err
	}
	p.managed = managed
	return p.cascade.RequireOrganizationDeletionForSSOAcknowledgement(ctx, w, p, p.deletion, p.scope)
}

func (p *ssoOrganizationDeletionOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if p.applyErr = p.require(ctx, w, command); p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	spec, _ := command.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.directory_source_test_effects(command_id) VALUES($1)`, string(spec.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	t := p.transition()
	return identity.FeatureReceipt{Operation: p.registration().Operation, BeforeVersion: t.BeforeVersion, AfterVersion: t.AfterVersion}, nil
}

func (p *ssoOrganizationDeletionOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.mode == "organization restored at final fence" {
		if _, err := w.Exec(ctx, `UPDATE organization.organizations SET state='active' WHERE tenant_id=$1 AND organization_id=$2`,
			string(p.scope.Connection.TenantID), string(p.scope.Connection.OrganizationID)); err != nil {
			return err
		}
	}
	p.finalErr = p.require(ctx, w, command)
	return p.finalErr
}

func (*ssoOrganizationDeletionOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func ssoOrganizationDeletionCommand(t *testing.T, f *managedConnectionAdminFixture, p *ssoOrganizationDeletionOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	fields, err := p.cascade.SSOAcknowledgementFields(p.deletion, p.scope)
	if err != nil {
		t.Fatal(err)
	}
	switch p.mode {
	case "missing field":
		fields = fields[1:]
	case "extra field":
		fields = append(fields, identity.FeatureField{Name: "unexpected", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "value"}})
	case "other organization deletion generation field":
		fields[len(fields)-1].Value.Uint64++
	}
	coordinator, registry := directorySourceWorkCoordinator(t, f.nativeFixture, p)
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	reg, transition := p.registration(), p.transition()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: p.scope.Connection.TenantID, ActorID: organizationDeletionTestActor,
		ActorKind: authorization.SubjectServiceAccount, OperationID: reg.Operation.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1,
		SchemaID: reg.Operation.SchemaID, SchemaVersion: reg.Operation.SchemaVersion, CorrelationID: "sso-organization-deletion-acknowledgement",
		RecordID: string(p.scope.Connection.ProviderConnectionID)}
	actorKind := audit.ActorService
	switch p.mode {
	case "other service actor":
		binding.ActorID = "other-reconciler"
	case "wrong record":
		binding.RecordID = "different-connection"
	case "administrator operation":
		binding.UserID, binding.ActorID, binding.ActorKind, actorKind = f.actor, identity.ActorID(f.actor), authorization.SubjectUser, audit.ActorHuman
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: reg.Operation, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "directory_sync"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: reg.Operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: actorKind, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(transition.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(transition.AfterVersion, 10),
			"retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, reg.Operation, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(),
		Feature: &reg, SubjectType: subject, Lifecycle: &transition,
		Audits: []kernel.AuditPlan{{EventType: reg.Operation.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

// SSO's organization deletion acknowledgement fences exactly: only the
// cascade's own service actor, on the exact connection at its unchanged
// version, with the exact deletion scope and organization deletion, while
// the connection deletion and the organization deletion are both pending.
// The fence reports whether the connection has a managed binding.
func TestOrganizationDeletionSSOAcknowledgementFencesExactly(t *testing.T) {
	for _, mode := range []string{
		"exact managed", "exact bootstrap", "other service actor", "wrong record", "administrator operation", "missing field", "extra field",
		"other organization deletion generation field", "other organization deletion", "organization restored at final fence",
	} {
		t.Run(mode, func(t *testing.T) {
			f, managed := managedGroupCreateFixture(t)
			installManagedDeletionAdmissionFixture(t, f.nativeFixture)
			created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "sso-org-deletion-provider", "sso-org-deletion-create"))
			if err != nil {
				t.Fatal(err)
			}
			scope := finishManagedDeletionBulkScope(t, f, managed, created)
			deletion := admitOrganizationDeletionFor(t, f, scope.Connection.TenantID, scope.Connection.OrganizationID)
			if mode == "other organization deletion" {
				deletion.Generation++
			}
			if mode == "exact bootstrap" {
				if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM scim.managed_connections WHERE tenant_id=$1 AND connection_id=$2`,
					string(scope.Connection.TenantID), string(scope.Connection.ProviderConnectionID)); err != nil {
					t.Fatal("stand in for a bootstrap connection", err)
				}
			}
			cascade, err := managed.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			owner := &ssoOrganizationDeletionOwner{cascade: cascade, deletion: deletion, scope: scope, mode: mode}
			coordinator, plan := ssoOrganizationDeletionCommand(t, f, owner)
			result, err := executeDirectorySourceWork(f.ctx, coordinator, owner.command, plan)
			var effects int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.directory_source_test_effects`).Scan(&effects); err != nil {
				t.Fatal(err)
			}
			if mode == "exact managed" || mode == "exact bootstrap" {
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.applyErr != nil || owner.finalErr != nil || effects != 1 ||
					owner.managed != (mode == "exact managed") {
					t.Fatal("the exact acknowledgement did not pass both fences", result.Outcome, err, owner.applyErr, owner.finalErr, owner.managed)
				}
				return
			}
			if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted || !errors.As(err, new(identity.ForbiddenError)) || effects != 0 {
				t.Fatal("a changed acknowledgement was not refused with a typed rollback", result.Outcome, err, effects)
			}
			if mode == "organization restored at final fence" {
				if owner.applyErr != nil || !errors.As(owner.finalErr, new(identity.ForbiddenError)) {
					t.Fatal("the restored organization was not refused at the final fence", owner.applyErr, owner.finalErr)
				}
			} else if !errors.As(owner.applyErr, new(identity.ForbiddenError)) {
				t.Fatal("the changed acknowledgement was not refused during Apply", owner.applyErr)
			}
		})
	}
}

// The lock-free observe refuses, before any command, an organization
// deletion other than the pending one and a connection deletion that is not pending at
// its exact scope.
func TestOrganizationDeletionSSOAcknowledgementObserveRefusesDefinitely(t *testing.T) {
	f, managed := managedGroupCreateFixture(t)
	installManagedDeletionAdmissionFixture(t, f.nativeFixture)
	created, err := managed.ConnectionCreate(f.ctx, managedConnectionCreateRequest(t, f, "sso-org-deletion-observe", "sso-org-deletion-observe-create"))
	if err != nil {
		t.Fatal(err)
	}
	scope := finishManagedDeletionBulkScope(t, f, managed, created)
	cascade, err := managed.WithOrganizationDeletionActor(organizationDeletionTestActor, organizationDeletionTestPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	deletion := admitOrganizationDeletionFor(t, f, scope.Connection.TenantID, scope.Connection.OrganizationID)
	other := OrganizationDeletion{CascadeID: "AAAAAAAAAAAAAAAAAAAAAg", Generation: 1}
	if err := cascade.ObserveSSOAcknowledgement(f.ctx, other, scope); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("another organization deletion passed the observe", err)
	}
	if err := cascade.ObserveSSOAcknowledgement(f.ctx, deletion, scope); err != nil {
		t.Fatal("the exact pending deletion did not pass the observe", err)
	}
	for name, change := range map[string]func(*ConnectionDeletionBulkScope){
		"other aggregate version": func(s *ConnectionDeletionBulkScope) { s.AggregateVersion++ },
		"other generation":        func(s *ConnectionDeletionBulkScope) { s.Generation++ },
		"other provider":          func(s *ConnectionDeletionBulkScope) { s.Connection.ProviderID = "other-provider" },
	} {
		changed := scope
		change(&changed)
		if err := cascade.ObserveSSOAcknowledgement(f.ctx, deletion, changed); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal(name, "passed the observe", err)
		}
	}
}
