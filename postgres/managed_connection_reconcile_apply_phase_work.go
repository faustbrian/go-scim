package scimpostgres

import (
	"bytes"
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func (p *managedReconcileApplyPhase) compose() (*kernel.Coordinator, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{p.writer.directory, audits, p})
	if err != nil {
		return nil, err
	}
	config := p.writer.coordinator
	config.LeaseDuration = time.Minute
	return kernel.NewCoordinatorWithRequestKeys(p.service.pool, p.registry, config, p.keys)
}

func (p *managedReconcileApplyPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration() ||
		plan.SubjectType != managedCreateSubject || plan.SCIMReconcileApply == nil || *plan.SCIMReconcileApply != p.preparationPlan() || plan.Lifecycle != nil ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != managedReconcileApplyPreparedAction || !plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedReconcileApplyPhase) plan(coordinator *kernel.Coordinator) (kernel.CommandPlan, error) {
	b, op := p.binding(p.input), p.registration().Operation
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	version := strconv.FormatUint(p.input.Selector.ExpectedVersion, 10)
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.input.At, Action: managedReconcileApplyPreparedAction, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: managedCreateSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": managedCreateSubject, "aggregate.id": b.RecordID, "aggregate.before_version": version, "aggregate.after_version": version, "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, managedCreateSubject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	registration := p.registration()
	return coordinator.PrepareCommandPlan(b, p.command, kernel.CommandPlan{
		Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: managedCreateSubject, SCIMReconcileApply: p.preparationPlanPointer(),
		Audits: []kernel.AuditPlan{{EventType: managedReconcileApplyPreparedAction, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}},
	})
}

func (p *managedReconcileApplyPhase) execute(ctx context.Context, coordinator *kernel.Coordinator) error {
	plan, err := p.plan(coordinator)
	if err != nil {
		return err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, p.binding(p.input), p.command, plan)
	if err != nil {
		return err
	}
	if reservation == (kernel.Reservation{}) {
		return p.restoreCommittedPreparation(ctx, coordinator, result)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return err
	}
	defer func() { _, _ = coordinator.Abort(w, identity.UnavailableError{}) }()
	result, err = coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		_, err = coordinator.Abort(w, err)
		return err
	}
	result, err = coordinator.Commit(w, result)
	if err != nil {
		return err
	}
	if err := validateManagedReconcileApplyTerminal(p.binding(p.input), p.input.Selector.ExpectedVersion, result); err != nil {
		return err
	}
	p.committed = true
	return nil
}

func (p *managedReconcileApplyPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.applied {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.requireWorkAuthority(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireOriginalSelection(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || binding != p.binding(p.input) || fingerprint == ([32]byte{}) || generation == 0 {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	wire, _, err := managedReconcileApplyInputCandidate(p.input)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer clear(wire)
	if err := w.StageSCIMManagedReconcileApplyPreparation(p, wire); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.fingerprint, p.generation = fingerprint, generation
	p.applied = true
	version := p.input.Selector.ExpectedVersion
	return identity.FeatureReceipt{Operation: p.registration().Operation, BeforeVersion: version, AfterVersion: version}, nil
}

func (p *managedReconcileApplyPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command || !p.applied {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	if err := p.requireWorkAuthority(ctx, w); err != nil {
		return err
	}
	if err := p.requireOriginalSelection(ctx, w); err != nil {
		return err
	}
	wire, _, err := managedReconcileApplyInputCandidate(p.input)
	if err != nil {
		return err
	}
	defer clear(wire)
	return w.ConfirmSCIMManagedReconcileApplyPreparation(p, wire)
}

func (p *managedReconcileApplyPhase) requireWorkAuthority(ctx context.Context, w kernel.Work) error {
	if p.source == nil || p.cookie == nil {
		return identity.ForbiddenError{}
	}
	if err := requireManagedCreateAuthority(ctx, w, p, p.source, p.writer.config.SessionStorage, p.input.Authority, p.admin); err != nil {
		return err
	}
	if err := sessionpg.RequireCSRF(ctx, w, p.writer.config.SessionStorage, p.admin.session.Session, p.cookie.token, p.cookie.key); err != nil {
		return err
	}
	// Retain the native lock order: existing directory/session/organization
	// owner fences first, then the connection writer fence. Organization grant
	// writers lock the same owner row; native projection writers lock this
	// connection. Both remain stable while this Work observes and retains facts.
	rows, err := w.Query(ctx, managedTokenRevokeFenceSQL, scopeArgs(p.source.config().Scope)...)
	if err != nil {
		return err
	}
	var version, credential, epoch, orgCredential, commandID, policy, state string
	var digest, profile, effect, mappings []byte
	var expiry time.Time
	if !rows.Next() || rows.Scan(&version, &credential, &digest, &profile, &expiry, &epoch, &orgCredential, &commandID, &effect, &mappings, &policy, &state) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.ConflictError{}
	}
	rows.Close()
	x := p.input.Previous
	if version != strconv.FormatUint(p.input.Selector.ExpectedVersion, 10) || credential != string(x.Credential) || !bytes.Equal(digest, x.Digest[:]) || !bytes.Equal(profile, x.Profile[:]) || !expiry.Equal(x.Expiry) || epoch != strconv.FormatUint(x.ProvisioningEpoch, 10) || orgCredential != strconv.FormatUint(x.OrganizationCredentialVersion, 10) || commandID != string(x.CommandID) || !bytes.Equal(effect, x.Effect[:]) || !bytes.Equal(mappings, p.input.Mappings) || policy != managedRemoveMembership || state != "active" {
		return identity.ConflictError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if now.Before(p.input.At) || !now.Before(p.input.Authority.ValidUntil) || !now.Before(expiry) {
		return identity.ForbiddenError{}
	}
	return requireManagedTokenRevokeFreshness(p.admin, now)
}

func (p *managedReconcileApplyPhase) requireOriginalDisclosureAuthority(ctx context.Context) error {
	current, err := p.requireOriginalDisclosureSessionAuthority(ctx)
	if err != nil {
		return err
	}
	original := p.input.Authority
	if current.Organization.Version == original.Organization.Version {
		return nil
	}
	if p.input.Group != nil || p.input.GroupRepair != nil {
		// The SSO team-source child does not advance this organization epoch.
		// An unrelated owner change cannot be adopted by a Group retry.
		return identity.ForbiddenError{}
	}
	carried, err := p.committedWithdrawalSuccessor(ctx)
	if err != nil {
		return err
	}
	if err := validateManagedReconcileApplySuccessor(original.Organization, current.Organization, carried); err != nil {
		return err
	}
	view := p.view
	view.Organization.Version = carried.Version
	if err := p.service.recheckManagedReconcileRead(ctx, p.request.auth, p.admin, view, p.cookie, managedReconcilePermission); err != nil {
		return err
	}
	if !time.Now().UTC().Before(original.ValidUntil) {
		return identity.ForbiddenError{}
	}
	return nil
}
