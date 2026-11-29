//go:build integration

package scimpostgres

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type managedMembershipSourceRetirementPolicyWorkOwner struct {
	*managedMembershipRemovalPolicyWorkOwner
	mode string
}

func (p *managedMembershipSourceRetirementPolicyWorkOwner) Descriptor() kernel.ContributorDescriptor {
	if p.mode == "old registration" {
		return SSOProviderDeletionManagedMembershipRemovalDescriptor()
	}
	return SSOProviderDeletionManagedMembershipSourceRetirementDescriptor()
}

func (p *managedMembershipSourceRetirementPolicyWorkOwner) FeatureOperations() []identity.FeatureOperation {
	if p.mode == "old registration" {
		return []identity.FeatureOperation{SSOProviderDeletionManagedMembershipRemovalOperation()}
	}
	return []identity.FeatureOperation{SSOProviderDeletionManagedMembershipSourceRetirementOperation()}
}

func (p *managedMembershipSourceRetirementPolicyWorkOwner) transition() kernel.LifecyclePlan {
	if p.mode == "old registration" || p.mode == "last-source transition" {
		return p.originalScope.Transition()
	}
	return p.originalScope.SourceRetirementTransition()
}

func (p *managedMembershipSourceRetirementPolicyWorkOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedMembershipSourceRetirementPolicyWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	if p.mode == "new registration at old boundary" {
		p.applyErr = p.service.RequireSSOProviderDeletionManagedMembershipRemovalPolicy(ctx, w, p, command, p.scope)
	} else {
		p.applyErr = p.service.RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy(ctx, w, p, command, p.scope)
	}
	if p.applyErr != nil {
		return identity.FeatureReceipt{}, p.applyErr
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.originalScope.ContributionVersion, AfterVersion: p.originalScope.ContributionVersion + 1}, nil
}

func (p *managedMembershipSourceRetirementPolicyWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	p.finalCalls++
	if p.mode == "late source replacement" {
		_, err := w.Exec(ctx, `UPDATE scim.users SET generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
			string(p.scope.Scope.TenantID), string(p.scope.Scope.OrganizationID), string(p.scope.Scope.ProviderID), string(p.scope.Scope.ProviderConnectionID), p.scope.ResourceID)
		if err != nil {
			return err
		}
	}
	p.finalErr = p.service.RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy(ctx, w, p, command, p.scope)
	return p.finalErr
}

func managedMembershipSourceRetirementPolicyCommand(t *testing.T, f *managedConnectionAdminFixture, p *managedMembershipSourceRetirementPolicyWorkOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	p.originalScope = p.scope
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
	op := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID, TenantID: p.scope.Scope.TenantID, UserID: f.actor, ActorID: identity.ActorID(f.actor), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, PolicyID: f.config.PolicyID, PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "scim-managed-membership-source-policy", RecordID: p.scope.RecordID()}
	fields, err := p.scope.Fields()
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
	const subject = "scim_managed_membership_source_policy"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(f.actor)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(commandID), "aggregate.type": subject, "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(p.scope.ContributionVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ContributionVersion+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := p.transition()
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle,
		Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, plan
}

func TestSSOProviderDeletionManagedMembershipSourceRetirementPolicyNativeWork(t *testing.T) {
	for _, mode := range []string{"exact retained source", "old registration", "new registration at old boundary", "last-source transition", "cross-target", "changed retained source", "missing managed policy", "late source replacement"} {
		t.Run(mode, func(t *testing.T) {
			f, base := managedMembershipRemovalPolicyFixture(t, true)
			p := &managedMembershipSourceRetirementPolicyWorkOwner{managedMembershipRemovalPolicyWorkOwner: base, mode: mode}
			coordinator, plan := managedMembershipSourceRetirementPolicyCommand(t, f, p)
			switch mode {
			case "cross-target":
				p.scope.ResourceID = "foreign-retained-resource"
			case "changed retained source":
				_, err := f.pool.Raw().Exec(f.ctx, `UPDATE scim.users SET generation=generation+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
					string(p.scope.Scope.TenantID), string(p.scope.Scope.OrganizationID), string(p.scope.Scope.ProviderID), string(p.scope.Scope.ProviderConnectionID), p.scope.ResourceID)
				if err != nil {
					t.Fatal("replace exact retained source generation", err)
				}
			case "missing managed policy":
				_, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM scim.managed_connections
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
					string(p.scope.Scope.TenantID), string(p.scope.Scope.OrganizationID), string(p.scope.Scope.ProviderID), string(p.scope.Scope.ProviderConnectionID))
				if err != nil {
					t.Fatal("remove exact retained managed policy", err)
				}
			}
			before := managedMembershipRemovalPolicyRetainedState(t, f)
			result, err := executeDirectorySourceWork(f.ctx, coordinator, p.command, plan)
			if mode == "exact retained source" {
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != p.scope.ContributionVersion || result.Feature.AfterVersion != p.scope.ContributionVersion+1 || p.applyCalls != 1 || p.finalCalls != 1 || p.applyErr != nil || p.finalErr != nil {
					t.Fatal("exact original source-retirement Work did not admit current retained policy in Apply and final check", err, p.applyErr, p.finalErr)
				}
			} else {
				if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("foreign registration, target, source or policy committed source retirement")
				}
				if mode == "late source replacement" {
					if p.applyCalls != 1 || p.applyErr != nil || p.finalCalls != 1 || p.finalErr == nil {
						t.Fatal("changed final source did not reject after the initial policy succeeded", p.applyErr, p.finalErr)
					}
				} else if p.applyCalls != 1 || p.applyErr == nil || p.finalCalls != 0 {
					t.Fatal("wrong original authority was not rejected at Apply", p.applyErr, p.finalErr)
				}
			}
			if managedMembershipRemovalPolicyRetainedState(t, f) != before {
				t.Fatal("source-retirement policy mutated native source, provider, membership or held contribution history")
			}
		})
	}
}
