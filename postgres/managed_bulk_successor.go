package scimpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func (p *nativePhase) bulkExecutionOriginal() originalInput {
	input := p.original
	if version := p.bulk.executionOrganizationVersion; version != 0 {
		input.Admission.OrganizationVersion = version
	}
	return input
}

// Reconstruct only the effect-bearing prefix from validated persisted graph
// order. A successful child result is not proof of an Organization transition.
// The Organization owner authenticates the complete chain and never extends
// the original observation. The caller's separate current observations still
// govern disclosure and every child keeps the parent's unextended deadline.
func (p *nativePhase) restoreManagedBulkExecution(ctx context.Context, rows []bulkChildRow, results []scim.BulkChildResult) error {
	original, err := p.service.restoreAdmission(p.original.Admission, p.original.At)
	if err != nil || !liveConnection(ctx, original.connection) {
		return identity.ForbiddenError{}
	}
	var children []organizationpg.DirectorySourceCommittedChild
	targets := p.bulk.createTargets()
	for _, component := range p.bulk.components {
		for _, ordinal := range component.Operations {
			op, target, _ := p.bulk.selectChild(ordinal, targets)
			if results[ordinal].Status != scim.BulkChildSucceeded {
				continue
			}
			child := p.bulk.childExecution(p.original, rows[ordinal], p.bulk.children[ordinal], targets, op, target, 0)
			if !child.selectsManagedSuccessor() {
				continue
			}
			phase, err := p.readManagedBulkMutationPhase(ctx, child)
			if err != nil {
				return err
			}
			if phase.original.ManagedWithdrawal == nil {
				continue // Ordinary successful PUT/PATCH has no organization effect.
			}
			proof, err := phase.committedManagedBulkWithdrawal(ctx)
			if err != nil {
				return err
			}
			children = append(children, proof)
		}
	}
	if len(children) == 0 {
		if original.organization.Version != p.admission.organization.Version {
			return identity.ForbiddenError{}
		}
		return nil
	}
	successor, err := p.service.organizations.RecoverManagedSCIMDirectorySuccessorChain(ctx, original.organization, p.admission.organization, children)
	if err != nil {
		return identity.ForbiddenError{}
	}
	p.bulk.executionOrganizationVersion = successor.Version
	return nil
}

func (p *nativePhase) readManagedBulkMutationPhase(ctx context.Context, child *bulkChildExecution) (*nativePhase, error) {
	if !child.selectsManagedSuccessor() || child.row.Cyclic {
		return nil, identity.UnavailableError{}
	}
	phase := &nativePhase{service: p.service, bulkChild: child, admission: p.admission, intent: scim.WriteIntent{
		Operation: child.original.Operation, Scope: p.admission.connection.Scope, ResourceID: child.original.ID, IfMatch: child.ifMatch,
	}}
	input, ok, err := phase.readBulkMutationOriginal(ctx, p.original)
	if err != nil || !ok {
		return nil, identity.UnavailableError{}
	}
	// PATCH does not withdraw an already-inactive projection, even when other
	// attributes advance. Replace retains its full desired-state semantics.
	requiresWithdrawal := child.managedDelete || phase.inactive && (child.managedReplace || !inactiveProjection(input.Current))
	if input.ManagedWithdrawal == nil && requiresWithdrawal {
		return nil, identity.UnavailableError{}
	}
	phase.original = input
	return phase, nil
}

func (p *nativePhase) committedManagedBulkWithdrawal(ctx context.Context) (organizationpg.DirectorySourceCommittedChild, error) {
	operation := p.operation()
	var zero organizationpg.DirectorySourceCommittedChild
	c := p.service.config()
	user := p.originalUserID()
	coordinator, _, err := p.service.coordinator(p)
	if err != nil {
		return zero, err
	}
	query := identity.RecoveryQuery{
		CommandID: p.original.Command, TenantID: c.Scope.TenantID, UserID: user,
		ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID, RecordID: p.original.ID,
	}
	caller := p.service.caller(operation.OperationID, string(user), "identity.user")
	receipt, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
	if err != nil || receipt.Binding.CorrelationID != string(p.bulkChild.parent) || receipt.Feature == nil || receipt.Feature.Operation != operation {
		return zero, identity.ForbiddenError{}
	}
	source := p.managedSource(p.original.ID, user)
	if p.bulkChild.managedReplace {
		return organizationpg.NewManagedSCIMDirectoryCommittedReplaceChild(source, receipt)
	}
	if p.bulkChild.managedPatch {
		return organizationpg.NewManagedSCIMDirectoryCommittedPatchChild(source, receipt)
	}
	return organizationpg.NewManagedSCIMDirectoryCommittedChild(source, receipt)
}

func (p *nativePhase) checkManagedBulkMutationDisclosure(ctx context.Context, child *bulkChildExecution, result scim.BulkChildResult) error {
	phase, err := p.readManagedBulkMutationPhase(ctx, child)
	if err != nil {
		return err
	}
	if phase.original.ManagedWithdrawal == nil {
		return p.service.checkBulkChildDisclosure(ctx, phase.intent.Operation, result)
	}
	user, err := p.service.directory.Get(ctx, identity.GetUserQuery{
		TenantID: p.service.config().Scope.TenantID, UserID: phase.originalUserID(),
	})
	if err != nil || user.Status != identity.StatusActive {
		return identity.ForbiddenError{}
	}
	return nil
}
