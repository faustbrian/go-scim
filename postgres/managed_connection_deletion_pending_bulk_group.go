package scimpostgres

import (
	"context"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// RecoverAndSettleConnectionDeletionBulkGroupCreate closes an expired original
// Group-create journal and settles its exact ready acyclic child with 503, only
// when every original participant proves noncommit. The current administrator,
// both journals, both audits and the child/count mutation share the existing
// cleanup transaction. No provisioning authority is restored. A live lease or
// inconclusive evidence preserves original custody. As with other settlements,
// retry an uncertain result with the same key; a known failed attempt needs a
// new key. Install the existing optional settlement migration before use.
func (s *ManagedConnectionService) RecoverAndSettleConnectionDeletionBulkGroupCreate(ctx context.Context,
	auth organization.Authentication, scope ConnectionDeletionAbortedBulkChildScope,
	key identity.IdempotencyKey) (ConnectionDeletionAbortedBulkChildSettlement, error) {
	result, err := s.settleConnectionDeletionBulkChild(ctx, adminDeletionCaller{auth: auth}, ConnectionDeletionUnstartedBulkChildScope(scope), key, recoverAndSettleExpiredGroup)
	return ConnectionDeletionAbortedBulkChildSettlement(result), err
}

func (p *managedBulkProgressWorker) recoverPendingBulkGroupCreate(ctx context.Context, w kernel.Work, command identity.Command, allocation string) error {
	if allocation == "" {
		return identity.ForbiddenError{}
	}
	// This historical owner only answers the frozen Group-create evidence query.
	// It has no provisioning source, credential, request payload, or Apply path.
	group := &nativePhase{intent: scim.WriteIntent{Operation: scim.GroupCreate}}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return identity.UnavailableError{}
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return identity.UnavailableError{}
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{p.writer.directory, audits, outbox, group})
	if err != nil {
		return identity.UnavailableError{}
	}
	original, err := kernel.NewCoordinator(p.service.pool, registry, p.writer.coordinator)
	if err != nil {
		return identity.UnavailableError{}
	}
	return w.RecoverSCIMDeletionBulkGroupCreate(ctx, p, command, original, group, p.child.ParentID, p.child.ChildID, allocation)
}
