package scimpostgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

func (p *managedReconcilePhase) compose() (*kernel.Coordinator, error) {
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

func (p *managedReconcilePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration() ||
		plan.SubjectType != managedCreateSubject || plan.SCIMReconcileDryRunVersion != p.input.Selector.ExpectedVersion || plan.Lifecycle != nil ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != managedReconcileAction || !plan.Audits[0].Required || plan.Audits[0].RetentionClass != "protected" {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedReconcilePhase) plan(coordinator *kernel.Coordinator) (kernel.CommandPlan, error) {
	b, op := p.binding(p.input), p.registration().Operation
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	version := strconv.FormatUint(p.input.Selector.ExpectedVersion, 10)
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.input.At, Action: managedReconcileAction, Outcome: audit.OutcomeSucceeded,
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
		Contributors: p.registry.Descriptors(), Feature: &registration, SubjectType: managedCreateSubject, SCIMReconcileDryRunVersion: p.input.Selector.ExpectedVersion,
		Audits: []kernel.AuditPlan{{EventType: managedReconcileAction, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}},
	})
}

func (p *managedReconcilePhase) execute(ctx context.Context, coordinator *kernel.Coordinator) error {
	plan, err := p.plan(coordinator)
	if err != nil {
		return err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, p.binding(p.input), p.command, plan)
	if err != nil {
		return err
	}
	if reservation == (kernel.Reservation{}) {
		if result.Outcome == identity.CommitOutcomeCommitted {
			return nil
		}
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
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
	if result.Outcome != identity.CommitOutcomeCommitted {
		return identity.UnknownCommitError{CommandID: p.input.CommandID}
	}
	return nil
}

func (p *managedReconcilePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.applied {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.requireWorkAuthority(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	result, err := p.readDryRunPage(ctx, w)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.storeResult(ctx, w, result); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	version := p.input.Selector.ExpectedVersion
	return identity.FeatureReceipt{Operation: p.registration().Operation, BeforeVersion: version, AfterVersion: version}, nil
}

func (p *managedReconcilePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command || !p.applied {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	if err := p.requireWorkAuthority(ctx, w); err != nil {
		return err
	}
	return p.confirmResult(ctx, w)
}

func (p *managedReconcilePhase) requireWorkAuthority(ctx context.Context, w kernel.Work) error {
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

func (p *managedReconcilePhase) readDryRunPage(ctx context.Context, w kernel.Work) (scim.ConnectionReconcileResult, error) {
	x := p.input
	position, ok := decodeManagedReconcileCursor(x.Scope, x.Selector, x.Configuration, x.Limits, p.service.config.CursorKey)
	if !ok {
		return scim.ConnectionReconcileResult{}, identity.ForbiddenError{}
	}
	mappings, err := decodeManagedMappings(x.Mappings, x.Limits)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	connection, err := scim.NewConnectionRecord(x.Scope, mappings, scim.RemoveMembership, x.Selector.ExpectedVersion)
	if err != nil {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	query := managedReconcileUserProjectionSQL
	if position.resourceType == "Group" {
		query = managedReconcileGroupProjectionSQL
	}
	args := append(scopeArgs(p.source.config().Scope), position.after, int(x.Selector.Limit)+1, x.Limits.SnapshotBytes)
	rows, err := w.Query(ctx, query, args...)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	page, err := scanManagedReconcileProjectionPage(ctx, rows, position.resourceType, position.after, int(x.Selector.Limit), x.Limits.SnapshotBytes)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	examined, err := boundedUint32(len(page.resources))
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	result := scim.ConnectionReconcileResult{Scope: x.Scope, ConnectionVersion: x.Selector.ExpectedVersion, Mode: scim.ConnectionReconcileDryRun, Examined: examined}
	if position.resourceType == "User" {
		classifications := make([]managedReconcileUserClassification, 0, len(page.resources))
		for _, projection := range page.resources {
			source, err := managedReconcileUserMembershipSource(p.admin, p.view, connection, projection)
			if err != nil {
				return scim.ConnectionReconcileResult{}, err
			}
			attribution, err := p.service.organizations.ObserveSCIMManagedReconcileDirectoryMembershipAttribution(ctx, w, p, p.command, source)
			classification := managedReconcileUserClassification{kind: managedReconcileUserMembershipConflict}
			if err != nil && !errors.Is(err, organization.ErrConflict) {
				return scim.ConnectionReconcileResult{}, managedReconcileUserObservationError(ctx, err)
			}
			if err == nil {
				if attribution.OrganizationVersion != x.Authority.Organization.Version || attribution.CredentialVersion != x.Authority.Organization.CredentialVersion {
					return scim.ConnectionReconcileResult{}, identity.ConflictError{}
				}
				classification, err = classifyManagedReconcileUserMembership(connection, projection, attribution)
			}
			if err != nil {
				return scim.ConnectionReconcileResult{}, err
			}
			classifications = append(classifications, classification)
		}
		result.Examined, result.Counts, err = countManagedReconcileUserClassifications(classifications)
		if err != nil {
			return scim.ConnectionReconcileResult{}, err
		}
	} else if p.group != nil {
		result.Counts, err = p.readGroupClassifications(ctx, w, page)
		if err != nil {
			return scim.ConnectionReconcileResult{}, err
		}
	} else {
		// This native profile has no Group-to-team source binding. Every
		// selected Group is unresolved, never an inferred create/remove action.
		result.Counts.Conflict = result.Examined
	}
	var next managedReconcilePosition
	if page.after != "" {
		next = managedReconcilePosition{resourceType: position.resourceType, after: page.after}
	} else if position.resourceType == "User" {
		next = managedReconcilePosition{resourceType: "Group"}
	}
	if next.resourceType != "" {
		result.NextCursor = encodeManagedReconcileCursor(x.Scope, x.Selector, x.Configuration, x.Limits, next, p.service.config.CursorKey)
		if result.NextCursor == "" {
			return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
		}
	}
	if err := result.Validate(x.Selector, x.Limits); err != nil {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	return result, nil
}

func (p *managedReconcilePhase) requireOriginalDisclosureAuthority(ctx context.Context) error {
	if err := p.recheckAdmin(ctx); err != nil {
		return err
	}
	current, err := captureManagedCreateAuthority(ctx, p.source, p.admin, p.view)
	if err != nil {
		return err
	}
	original := p.input.Authority
	if current.SessionFingerprint != original.SessionFingerprint || current.Directory != original.Directory || current.Credential != original.Credential || current.ActorPolicyVersion != original.ActorPolicyVersion || current.ProvisioningEpoch != original.ProvisioningEpoch || current.Organization.Version != original.Organization.Version || current.Organization.CredentialVersion != original.Organization.CredentialVersion || current.Organization.Actor != original.Organization.Actor {
		return identity.ForbiddenError{}
	}
	return nil
}
