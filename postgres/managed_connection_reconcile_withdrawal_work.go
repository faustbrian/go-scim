package scimpostgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func (p *managedReconcileWithdrawalPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	registration := managedReconcileWithdrawalRegistration()
	marker := plan.SCIMManagedReconcileWithdrawal
	if command != p.command || plan.Feature == nil || *plan.Feature != registration || plan.SubjectType != "scim_user" || plan.Lifecycle != nil ||
		marker == nil || marker.ParentCommandID != p.input.ParentID || marker.Commitment != p.commitment || marker.ContributionVersion != p.input.ContributionVersion ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != registration.Operation.OperationID || !plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedReconcileWithdrawalPhase) compose() (*kernel.Coordinator, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{p.parent.writer.directory, audits, p})
	if err != nil {
		return nil, err
	}
	config := p.parent.writer.coordinator
	config.LeaseDuration = time.Minute
	return kernel.NewCoordinator(p.parent.service.pool, p.registry, config)
}

func (p *managedReconcileWithdrawalPhase) plan(c *kernel.Coordinator) (kernel.CommandPlan, error) {
	b, registration := p.binding(), managedReconcileWithdrawalRegistration()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.input.At, Action: registration.Operation.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "scim_user", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "scim_user", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(p.input.ContributionVersion, 10), "aggregate.after_version": strconv.FormatUint(p.input.ContributionVersion+1, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, "scim_user", record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return c.PrepareCommandPlan(b, p.command, kernel.CommandPlan{
		Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: "scim_user",
		SCIMManagedReconcileWithdrawal: &kernel.SCIMManagedReconcileWithdrawalPlan{ParentCommandID: p.input.ParentID, Commitment: p.commitment, ContributionVersion: p.input.ContributionVersion},
		Audits:                         []kernel.AuditPlan{{EventType: registration.Operation.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}},
	})
}

// The parent invokes this phase later using only its retained sole child. The
// kernel receipt, not a rescan or inactive contribution, decides prior commit.
func (p *managedReconcileWithdrawalPhase) execute(ctx context.Context) (identity.CommandResult, error) {
	c, err := p.compose()
	if err != nil {
		return identity.CommandResult{}, err
	}
	plan, err := p.plan(c)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := c.ReserveCommand(ctx, p.binding(), p.command, plan)
	if err != nil {
		return result, err
	}
	if reservation == (kernel.Reservation{}) {
		if result.Outcome == identity.CommitOutcomeCommitted {
			return p.disclose(ctx, result)
		}
		b := p.binding()
		query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
		result, err = c.RecoverFeatureCommand(ctx, query, p.parent.caller("identity.user", string(b.UserID)))
		if err != nil {
			return result, err
		}
		if result.Outcome == identity.CommitOutcomeCommitted {
			return p.disclose(ctx, result)
		}
		return result, identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	w, err := c.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer func() { _, _ = c.Abort(w, identity.UnavailableError{}) }()
	result, err = c.ApplyFeature(ctx, w, p.command)
	if err != nil {
		_, err = c.Abort(w, err)
		return result, err
	}
	result, err = c.Commit(w, result)
	if err != nil {
		return result, err
	}
	if result.Outcome != identity.CommitOutcomeCommitted {
		return result, identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	return p.disclose(ctx, result)
}

func (p *managedReconcileWithdrawalPhase) disclose(ctx context.Context, result identity.CommandResult) (identity.CommandResult, error) {
	if result.Binding != p.binding() || result.Outcome != identity.CommitOutcomeCommitted {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	if err := p.parent.requireWithdrawalOriginal(p.input); err != nil {
		return identity.CommandResult{}, err
	}
	fingerprint, err := managedCreateSessionFingerprint(p.parent.admin.session.Session)
	if err != nil || fingerprint != p.input.Authority.SessionFingerprint {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	observed, err := p.parent.service.organizations.RecoverSCIMManagedReconcileWithdrawalSuccessor(ctx, p.update, result)
	if err != nil {
		return identity.CommandResult{}, err
	}
	view := p.parent.view
	view.Organization.Version = observed.Version
	if err = p.parent.service.recheckManagedReconcileRead(ctx, p.parent.request.auth, p.parent.admin, view, p.parent.cookie, managedReconcilePermission); err != nil {
		return identity.CommandResult{}, err
	}
	if !time.Now().UTC().Before(p.input.Authority.ValidUntil) {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	return result, nil
}

func (p *managedReconcileWithdrawalPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding() || registration != managedReconcileWithdrawalRegistration() || lifecycle != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	original, fingerprint, err := w.SCIMManagedReconcileWithdrawalCommandIdentity(p)
	if err != nil || original != b || fingerprint == ([32]byte{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return p.parent.service.organizations.RecoverManagedSCIMReconcileMembershipWithdrawal(ctx, w, p, p.command, p.update)
}
