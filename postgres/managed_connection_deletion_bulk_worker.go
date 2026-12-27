package scimpostgres

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const bulkWorkerSubject = "scim_connection_delete_bulk_progress"

// RunConnectionDeletionBulkProgress executes one checkpoint attempt for a
// pending deletion using a fresh native administrator session bearer with
// org:scim-write. The key identifies this attempt, never supplies authority
// or a cursor. Repeat an uncertain attempt with the same key and original
// session. After a known noncommit, use a new key for another attempt; the
// expected revision may be unchanged if a previously blocked child finished.
// No result is returned for an unknown commit or lost current authority.
// This does not drain children, acknowledge cleanup, or close the cascade.
func (s *ManagedConnectionService) RunConnectionDeletionBulkProgress(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionBulkProgressScope, key identity.IdempotencyKey) (ConnectionDeletionBulkProgress, error) {
	return s.runConnectionDeletionBulkProgress(ctx, adminDeletionCaller{auth: auth}, scope, key)
}

func (s *ManagedConnectionService) runConnectionDeletionBulkProgress(ctx context.Context, caller deletionCaller,
	scope ConnectionDeletionBulkProgressScope, key identity.IdempotencyKey) (ConnectionDeletionBulkProgress, error) {
	var zero ConnectionDeletionBulkProgress
	if ctx == nil || s == nil || s.writer == nil {
		return zero, ErrInvalidConfiguration
	}
	fields, err := scope.Fields()
	if err != nil {
		return zero, identity.InvalidInputError{Field: "scim_deletion_bulk_progress"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	p, err := caller.worker(ctx, s, scope)
	if err != nil {
		return zero, err
	}
	original, err := p.run(ctx, key, fields)
	if err != nil {
		return zero, err
	}
	revision, err := bigintArgument(scope.ExpectedRevision + 1)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	rows, err := s.pool.Raw().Query(ctx, connectionDeletionBulkProgressReadSQL,
		append(scope.Inventory.args(), revision)...)
	if err != nil {
		return zero, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	defer rows.Close()
	result, err := readConnectionDeletionBulkProgress(ctx, rows, nil)
	if err != nil || result.Revision != scope.ExpectedRevision+1 || result.CommandID != original.CommandID {
		return zero, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	if err := caller.recheck(ctx, p); err != nil {
		return zero, err
	}
	return result, nil
}

func (s *ManagedConnectionService) newManagedBulkCleanupWorker(ctx context.Context, auth organization.Authentication,
	scope ConnectionDeletionBulkProgressScope) (*managedBulkProgressWorker, error) {
	admin, err := s.authenticateManagedAdmin(ctx, auth)
	if err != nil {
		return nil, err
	}
	target := scope.Inventory.Connection
	if admin.tenant != target.TenantID {
		return nil, identity.ForbiddenError{}
	}
	if err := requireManagedTokenRevokeFreshness(admin, time.Now().UTC()); err != nil {
		return nil, err
	}
	view, err := s.authorizeManagedAdmin(ctx, admin, target.OrganizationID, managedDeletePermission)
	if err != nil {
		return nil, err
	}
	return &managedBulkProgressWorker{actor: managedDeletionActor{service: s, writer: s.writer(), admin: admin, view: view}, service: s, writer: s.writer(), scope: scope}, nil
}

func (p *managedBulkProgressWorker) run(ctx context.Context, key identity.IdempotencyKey, fields []identity.FeatureField) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	coordinator, err := p.compose()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	intent, err := identity.NewRequestIntent(append(fields[:len(fields):len(fields)],
		identity.FeatureField{Name: "configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.writer.config.Provisioning.ConfigurationID}}))
	if err != nil {
		return zero, err
	}
	op := p.registration().Operation
	binding, wire, err := coordinator.ResolvePreparedRequestKey(ctx, p.requestScope(), key, intent, p.admissionPolicy(), p.registration(), p)
	defer clear(wire)
	if err != nil {
		if p.preparationErr != nil {
			return zero, p.preparationErr
		}
		return zero, err
	}
	if err := p.openInput(ctx, binding, wire); err != nil {
		return zero, err
	}
	original := p.binding(p.input.CommandID)
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: original, Operation: op, Fields: fields})
	if err != nil {
		return zero, err
	}
	if err := p.execute(ctx, coordinator, original); err != nil {
		return zero, err
	}
	return original, nil
}

func (p *managedBulkProgressWorker) recheckDisclosure(ctx context.Context, auth organization.Authentication) error {
	return p.actor.recheck(ctx, auth)
}

type managedBulkProgressWorker struct {
	actor                            connectionDeletionPrincipal
	service                          *ManagedConnectionService
	writer                           *managedConnectionWriter
	scope                            ConnectionDeletionBulkProgressScope
	child                            *ConnectionDeletionUnstartedBulkChildScope
	abortedChild                     bool
	recoverGroup                     bool
	auditAck                         *managedDeletionAuditAck
	ssoAck                           *managedDeletionSSOAck
	organizationAck                  *managedDeletionOrganizationAck
	scimAck                          *managedDeletionSCIMAck
	settlement                       *managedDeletionSettlement
	holdDecision                     *managedDeletionHold
	verifierDisposition              bool
	mappingDisposition               bool
	externalIDDisposition            *ConnectionDeletionExternalIDDispositionRequest
	externalIDResult                 externalIDProgress
	bulkPreparationDisposition       *ConnectionDeletionBulkPreparationDispositionRequest
	bulkPreparationResult            ConnectionDeletionBulkPreparationDispositionResult
	standalonePreparationDisposition *ConnectionDeletionStandalonePreparationRequest
	registry                         *kernel.ContributorRegistry
	input                            bulkProgressWorkerInput
	command                          identity.Command
	result                           ConnectionDeletionBulkProgress
	preparationErr                   error
}

func (p *managedBulkProgressWorker) Descriptor() kernel.ContributorDescriptor {
	if p.actor.organizationDeletion() {
		return kernel.SCIMConnectionOrganizationDeletionDescriptor()
	}
	if p.standalonePreparationDisposition != nil {
		return kernel.SCIMStandalonePreparationDispositionDescriptor()
	}
	if p.bulkPreparationDisposition != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-bulk-preparation-disposition", Version: 1}
	}
	if p.externalIDDisposition != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-external-id-disposition", Version: 1}
	}
	if p.mappingDisposition {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-mapping-disposition", Version: 1}
	}
	if p.verifierDisposition {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-verifier-disposition", Version: 1}
	}
	if p.holdDecision != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-hold-decision", Version: 1}
	}
	if p.scimAck != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-scim-ack", Version: 1}
	}
	if p.settlement != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-settlement", Version: 1}
	}
	if p.organizationAck != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-organization-ack", Version: 1}
	}
	if p.ssoAck != nil {
		return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-sso-ack", Version: 1}
	}
	if p.auditAck != nil {
		return kernel.SCIMConnectionDeletionAuditAcknowledgementDescriptor()
	}
	if p.abortedChild {
		return kernel.SCIMDeletionAbortedBulkChildDescriptor()
	}
	if p.child != nil {
		return kernel.SCIMDeletionUnstartedBulkChildDescriptor()
	}
	return ConnectionDeletionBulkProgressDescriptor()
}

func (p *managedBulkProgressWorker) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

func (p *managedBulkProgressWorker) operation() identity.FeatureOperation {
	if p.actor.organizationDeletion() {
		return organizationDeletionStepOperation(p.organizationDeletionStep())
	}
	if p.standalonePreparationDisposition != nil {
		return kernel.SCIMStandalonePreparationDispositionOperation()
	}
	if p.bulkPreparationDisposition != nil {
		return connectionDeletionBulkPreparationOperation()
	}
	if p.externalIDDisposition != nil {
		return connectionDeletionExternalIDOperation()
	}
	if p.mappingDisposition {
		return connectionDeletionMappingOperation()
	}
	if p.verifierDisposition {
		return connectionDeletionVerifierOperation()
	}
	if p.holdDecision != nil {
		return connectionDeletionHoldOperation()
	}
	if p.scimAck != nil {
		return connectionDeletionSCIMOperation()
	}
	if p.settlement != nil {
		return connectionDeletionSettlementOperation()
	}
	if p.organizationAck != nil {
		return connectionDeletionOrganizationOperation()
	}
	if p.ssoAck != nil {
		return connectionDeletionSSOOperation()
	}
	if p.auditAck != nil {
		return kernel.SCIMConnectionDeletionAuditAcknowledgementOperation()
	}
	if p.abortedChild {
		return kernel.SCIMDeletionAbortedBulkChildOperation()
	}
	if p.child != nil {
		return kernel.SCIMDeletionUnstartedBulkChildOperation()
	}
	return ConnectionDeletionBulkProgressOperation()
}

func (p *managedBulkProgressWorker) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (p *managedBulkProgressWorker) requestScope() kernel.RequestKeyScope {
	_, actor, kind := p.actor.subject()
	return kernel.RequestKeyScope{TenantID: p.actor.tenant(), ActorID: actor,
		ActorKind: kind, Method: "POST", RouteID: p.operation().OperationID}
}

func (p *managedBulkProgressWorker) admissionPolicy() authorization.DecisionContext {
	scope := p.requestScope()
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(p.service.config.PolicyVersion),
		Request: authorization.Request{
			Subject: authorization.Subject{Kind: scope.ActorKind, ID: authorization.SubjectID(scope.ActorID)},
			Tenant:  authorization.TenantID(scope.TenantID), Action: authorization.Action(scope.RouteID),
			Resource:    authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}}
}

func (p *managedBulkProgressWorker) binding(id identity.CommandID) identity.CommandBinding {
	op := p.registration().Operation
	user, actor, kind := p.actor.subject()
	return identity.CommandBinding{CommandID: id, TenantID: p.actor.tenant(), UserID: user,
		ActorID: actor, ActorKind: kind,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: p.writer.config.Provisioning.PolicyID, PolicyVersion: p.service.config.PolicyVersion,
		CorrelationID: string(id), RecordID: p.recordID()}
}

func (p *managedBulkProgressWorker) recordID() string {
	if p.actor.organizationDeletion() {
		return string(p.scope.Inventory.Connection.ProviderConnectionID)
	}
	if p.ssoAck != nil || p.organizationAck != nil || p.scimAck != nil || p.settlement != nil || p.holdDecision != nil || p.verifierDisposition ||
		p.mappingDisposition || p.externalIDDisposition != nil || p.bulkPreparationDisposition != nil || p.standalonePreparationDisposition != nil {
		return string(p.scope.Inventory.Connection.ProviderConnectionID)
	}
	if p.auditAck != nil {
		return p.auditAck.original.ConnectionID
	}
	if p.child != nil {
		return p.child.recordID()
	}
	return p.scope.RecordID()
}

func (p *managedBulkProgressWorker) lifecycle() (string, kernel.LifecyclePlan) {
	if p.actor.organizationDeletion() {
		// The service actor records every step against the connection at its
		// unchanged version; settlement records the connection's deletion.
		version, step := p.scope.Inventory.AggregateVersion, p.organizationDeletionStep()
		if step == "settle" {
			return "scim_connection", kernel.LifecyclePlan{EventType: "scim_connection.deleted.v1", BeforeVersion: version, AfterVersion: version + 1}
		}
		return "scim_connection", kernel.LifecyclePlan{EventType: organizationDeletionStepEvent(step), BeforeVersion: version, AfterVersion: version}
	}
	if p.standalonePreparationDisposition != nil {
		return "scim_connection_deletion_standalone_preparation", kernel.LifecyclePlan{EventType: "scim.connection_deletion_standalone_preparation.disposed.v1", AfterVersion: 1}
	}
	if request := p.bulkPreparationDisposition; request != nil {
		return "scim_connection_deletion_bulk_preparations", kernel.LifecyclePlan{EventType: "scim.connection_deletion_bulk_preparations.progressed.v1",
			BeforeVersion: request.ExpectedRevision, AfterVersion: request.ExpectedRevision + 1}
	}
	if request := p.externalIDDisposition; request != nil {
		return "scim_connection_deletion_external_ids", kernel.LifecyclePlan{EventType: "scim.connection_deletion_external_ids.progressed.v1",
			BeforeVersion: request.ExpectedRevision, AfterVersion: request.ExpectedRevision + 1}
	}
	if p.mappingDisposition {
		return "scim_connection_deletion_mappings", kernel.LifecyclePlan{EventType: "scim.connection_deletion_mappings.disposed.v1", AfterVersion: 1}
	}
	if p.verifierDisposition {
		return "scim_connection_deletion_verifier", kernel.LifecyclePlan{EventType: "scim.connection_deletion_verifier.disposed.v1", AfterVersion: 1}
	}
	if p.holdDecision != nil {
		return "scim_connection_deletion_hold", kernel.LifecyclePlan{EventType: "scim.connection_deletion_hold.decided.v1",
			BeforeVersion: p.scope.ExpectedRevision, AfterVersion: p.scope.ExpectedRevision + 1}
	}
	if p.organizationAck != nil {
		return "scim_connection_deletion_organization", kernel.LifecyclePlan{EventType: "scim.connection_deletion_organization.acknowledged.v1", AfterVersion: 1}
	}
	if p.scimAck != nil {
		return "scim_connection_deletion_scim", kernel.LifecyclePlan{EventType: "scim.connection_deletion_scim.acknowledged.v1", AfterVersion: 1}
	}
	if p.settlement != nil {
		return "scim_connection", kernel.LifecyclePlan{EventType: "scim_connection.deleted.v1",
			BeforeVersion: p.scope.Inventory.AggregateVersion, AfterVersion: p.scope.Inventory.AggregateVersion + 1}
	}
	if p.ssoAck != nil {
		return "scim_connection_deletion_sso", kernel.LifecyclePlan{EventType: "scim.connection_deletion_sso.acknowledged.v1", AfterVersion: 1}
	}
	if p.auditAck != nil {
		return "scim_connection_deletion_audit", kernel.LifecyclePlan{EventType: "scim.connection_deletion_audit.acknowledged.v1", AfterVersion: 1}
	}
	if p.child != nil {
		subject := "scim_connection_delete_unstarted_bulk_child"
		if p.abortedChild {
			subject = "scim_connection_delete_aborted_bulk_child"
		}
		return subject, kernel.LifecyclePlan{EventType: "scim.connection_deletion_bulk_child_settled.v1", AfterVersion: 1}
	}
	return bulkWorkerSubject, p.scope.Transition()
}

func (p *managedBulkProgressWorker) compose() (*kernel.Coordinator, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	if p.auditAck != nil {
		p.auditAck.signer = audits
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	writer := p.writer
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{writer.directory, audits, outbox, p})
	if err != nil {
		return nil, err
	}
	config := writer.coordinator
	// The reservation cannot be taken over within the original proof window.
	config.LeaseDuration = time.Minute
	return kernel.NewCoordinatorWithRequestKeys(p.service.pool, p.registry, config, writer.keys)
}

func (p *managedBulkProgressWorker) plan(c *kernel.Coordinator, b identity.CommandBinding) (kernel.CommandPlan, error) {
	registration := p.registration()
	subject, transition := p.lifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, identity.UnavailableError{}
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.input.At, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: p.auditActorKind(), ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{
			"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(transition.BeforeVersion, 10),
			"aggregate.after_version":  strconv.FormatUint(transition.AfterVersion, 10), "retention.class": "protected",
		}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, subject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return c.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: p.registry.Descriptors(),
		Feature: &registration, SubjectType: subject, Lifecycle: &transition, Audits: []kernel.AuditPlan{{
			EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest,
		}}})
}

func (p *managedBulkProgressWorker) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	subject, transition := p.lifecycle()
	if command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != p.registration() ||
		plan.SubjectType != subject || plan.Lifecycle == nil || *plan.Lifecycle != transition ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != p.registration().Operation.OperationID || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedBulkProgressWorker) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.requireAuthority(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.standalonePreparationDisposition != nil {
		if err := p.applyStandalonePreparationDisposition(ctx, w, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.bulkPreparationDisposition != nil {
		if err := p.applyBulkPreparationDisposition(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.externalIDDisposition != nil {
		if err := p.applyExternalIDDisposition(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.mappingDisposition {
		if err := p.applyMappingDisposition(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.verifierDisposition {
		if err := p.applyVerifierDisposition(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.holdDecision != nil {
		if err := p.applyDeletionHold(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.organizationAck != nil {
		if err := p.applyDeletionOrganization(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.scimAck != nil {
		if err := p.applyDeletionSCIM(ctx, w, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.settlement != nil {
		if err := p.applyDeletionSettlement(ctx, w, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.ssoAck != nil {
		if err := p.applyDeletionSSO(ctx, w); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.auditAck != nil {
		if err := p.applyDeletionAudit(ctx, w, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	if p.child != nil {
		if err := p.settleChild(ctx, w, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
		return p.receipt(), nil
	}
	var next ConnectionDeletionBulkProgress
	var err error
	if p.actor.organizationDeletion() {
		next, err = p.service.advanceConnectionDeletionBulkProgress(ctx, w, p, command, p.scope, func() (identity.CommandBinding, error) {
			return p.service.requireOrganizationDeletionBulkProgressAuthority(ctx, w, p, command, p.scope)
		})
	} else {
		next, err = p.service.AdvanceConnectionDeletionBulkProgress(ctx, w, p, command, p.scope, p.input.Authority.Organization)
	}
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.result = next
	return p.receipt(), nil
}

func (p *managedBulkProgressWorker) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.requireAuthority(ctx, w); err != nil {
		return err
	}
	if p.standalonePreparationDisposition != nil {
		if err := p.requireDeletionDispositionAdmission(ctx, w); err != nil {
			return err
		}
		if err := w.RequireSCIMStandalonePatchPreparationErased(ctx, p, command, p.standalonePreparationDisposition.OriginalCommandID); err != nil {
			return err
		}
	} else if p.bulkPreparationDisposition != nil {
		if err := p.checkBulkPreparationDisposition(ctx, w); err != nil {
			return err
		}
	} else if p.externalIDDisposition != nil {
		if err := p.checkExternalIDDisposition(ctx, w); err != nil {
			return err
		}
	} else if p.mappingDisposition {
		if err := p.checkDeletionDisposition(ctx, w, connectionDeletionMappingCheckpointSQL); err != nil {
			return err
		}
	} else if p.verifierDisposition {
		if err := p.checkDeletionDisposition(ctx, w, connectionDeletionVerifierCheckpointSQL); err != nil {
			return err
		}
	} else if p.holdDecision != nil {
		if err := p.requireDeletionHold(ctx, w); err != nil {
			return err
		}
	} else if p.organizationAck != nil {
		if err := p.requireDeletionOrganization(ctx, w); err != nil {
			return err
		}
	} else if p.scimAck != nil {
		if err := p.requireDeletionSCIM(ctx, w, command); err != nil {
			return err
		}
	} else if p.settlement != nil {
		if err := p.requireDeletionSettlement(ctx, w, command); err != nil {
			return err
		}
	} else if p.ssoAck != nil {
		if err := p.requireDeletionSSO(ctx, w); err != nil {
			return err
		}
	} else if p.auditAck != nil {
		if err := p.requireDeletionAudit(ctx, w, command); err != nil {
			return err
		}
	} else if p.child != nil {
		if err := p.requireChildSettlement(ctx, w, command); err != nil {
			return err
		}
	} else {
		if err := p.requireBulkProgress(ctx, w, command); err != nil {
			return err
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.input.Authority.ValidUntil) {
		return identity.ForbiddenError{}
	}
	return p.actor.fresh(now)
}

func (p *managedBulkProgressWorker) requireAuthority(ctx context.Context, w kernel.Work) error {
	return p.actor.requireAuthority(ctx, w, p, p.binding(p.input.CommandID), p.input.At, p.input.Authority, nil)
}

func (p *managedBulkProgressWorker) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p.standalonePreparationDisposition != nil {
		return p.recoverStandalonePreparationDisposition(ctx, w)
	}
	if p.bulkPreparationDisposition != nil {
		return p.recoverBulkPreparationDisposition(ctx, w)
	}
	if p.externalIDDisposition != nil {
		return p.recoverExternalIDDisposition(ctx, w)
	}
	if p.mappingDisposition {
		return p.recoverDeletionDisposition(ctx, w, connectionDeletionMappingCheckpointSQL)
	}
	if p.verifierDisposition {
		return p.recoverDeletionDisposition(ctx, w, connectionDeletionVerifierCheckpointSQL)
	}
	if p.holdDecision != nil {
		return p.recoverDeletionHold(ctx, w)
	}
	if p.organizationAck != nil {
		return p.recoverDeletionOrganization(ctx, w)
	}
	if p.scimAck != nil {
		return p.recoverDeletionSCIM(ctx, w)
	}
	if p.settlement != nil {
		return p.recoverDeletionSettlement(ctx, w)
	}
	if p.ssoAck != nil {
		return p.recoverDeletionSSO(ctx, w)
	}
	if p.auditAck != nil {
		return p.recoverDeletionAudit(ctx, w)
	}
	if p.child != nil {
		return p.recoverChildSettlement(ctx, w)
	}
	return p.service.RecoverConnectionDeletionBulkProgress(ctx, w, p, p.scope)
}

func (p *managedBulkProgressWorker) receipt() identity.FeatureReceipt {
	_, transition := p.lifecycle()
	return identity.FeatureReceipt{Operation: p.registration().Operation,
		BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}
}

func (p *managedBulkProgressWorker) execute(ctx context.Context, c *kernel.Coordinator, binding identity.CommandBinding) error {
	plan, err := p.plan(c, binding)
	if err != nil {
		return err
	}
	reservation, result, err := c.ReserveCommand(ctx, binding, p.command, plan)
	if err != nil {
		return err
	}
	if reservation != (kernel.Reservation{}) {
		work, err := c.Begin(ctx, reservation)
		if err != nil {
			return err
		}
		defer func() { _, _ = c.Abort(work, identity.UnavailableError{}) }()
		applied, err := c.ApplyFeature(ctx, work, p.command)
		if err != nil {
			_, err = c.Abort(work, err)
			return err
		}
		result, err = c.Commit(work, applied)
		if err != nil {
			if (p.ssoAck != nil || p.organizationAck != nil || p.scimAck != nil || p.settlement != nil || p.holdDecision != nil || p.verifierDisposition ||
				p.mappingDisposition || p.externalIDDisposition != nil || p.bulkPreparationDisposition != nil || p.standalonePreparationDisposition != nil) &&
				result.Binding == binding && result.Outcome == identity.CommitOutcomeUnknown {
				return identity.UnknownCommitError{CommandID: binding.CommandID}
			}
			return err
		}
	}
	if result.Binding != binding || result.Validate() != nil {
		return identity.UnknownCommitError{CommandID: binding.CommandID}
	}
	switch result.Outcome {
	case identity.CommitOutcomeNotCommitted:
		return identity.NotCommittedError{CommandID: binding.CommandID}
	case identity.CommitOutcomeConflict:
		return identity.ConflictError{CommandID: binding.CommandID}
	case identity.CommitOutcomeInProgress:
		return identity.InProgressError{CommandID: binding.CommandID, RetryAfter: result.RetryAfter}
	case identity.CommitOutcomeCommitted:
		if result.Feature != nil && *result.Feature == p.receipt() {
			return nil
		}
	}
	return identity.UnknownCommitError{CommandID: binding.CommandID}
}

// organizationDeletionStep names the step this worker runs, as the
// organization deletion operations name it.
func (p *managedBulkProgressWorker) organizationDeletionStep() string {
	switch {
	case p.standalonePreparationDisposition != nil:
		return "dispose-standalone-preparation"
	case p.bulkPreparationDisposition != nil:
		return "dispose-bulk-preparations"
	case p.externalIDDisposition != nil:
		return "dispose-external-ids"
	case p.mappingDisposition:
		return "dispose-mappings"
	case p.verifierDisposition:
		return "dispose-verifier"
	case p.holdDecision != nil:
		return "hold-decision"
	case p.scimAck != nil:
		return "scim-ack"
	case p.settlement != nil:
		return "settle"
	case p.organizationAck != nil:
		return "organization-ack"
	case p.ssoAck != nil:
		return "sso-ack"
	case p.auditAck != nil:
		return "audit-ack"
	case p.abortedChild:
		return "bulk-child-settle-aborted"
	case p.child != nil:
		return "bulk-child-settle-unstarted"
	}
	return "bulk-progress"
}

// erasesConnectionData reports whether the step erases or finally retires
// connection data, which an organization deletion runs only while unheld.
// The hold decision records the connection unheld, so it needs it too.
func (p *managedBulkProgressWorker) erasesConnectionData() bool {
	switch p.organizationDeletionStep() {
	case "dispose-standalone-preparation", "dispose-bulk-preparations", "dispose-external-ids", "dispose-mappings", "dispose-verifier",
		"hold-decision", "bulk-child-settle-aborted", "bulk-child-settle-unstarted", "settle":
		return true
	}
	return false
}

func (p *managedBulkProgressWorker) auditActorKind() audit.ActorKind {
	if p.actor.organizationDeletion() {
		return audit.ActorService
	}
	return audit.ActorHuman
}

// organizationDeletionStepOperation is the organization deletion record
// operation of step.
func organizationDeletionStepOperation(step string) identity.FeatureOperation {
	for _, op := range identity.SCIMConnectionOrganizationDeletionOperations() {
		if op.OperationID == "identity.scim.connection-delete.organization-deletion."+step {
			return op
		}
	}
	return identity.FeatureOperation{}
}

// organizationDeletionStepEvent is the lifecycle event the kernel registers
// for an organization deletion step between admission and settlement.
func organizationDeletionStepEvent(step string) string {
	return "scim.connection.organization_deletion." + strings.ReplaceAll(step, "-", "_") + ".v1"
}

// requireBulkProgress rechecks the checkpoint at the commit fence under the
// worker's principal.
func (p *managedBulkProgressWorker) requireBulkProgress(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.actor.organizationDeletion() {
		return p.service.requireConnectionDeletionBulkProgress(ctx, w, p.scope, p.result, func() (identity.CommandBinding, error) {
			return p.service.requireOrganizationDeletionBulkProgressAuthority(ctx, w, p, command, p.scope)
		})
	}
	return p.service.RequireConnectionDeletionBulkProgress(ctx, w, p, command, p.scope, p.input.Authority.Organization, p.result)
}
