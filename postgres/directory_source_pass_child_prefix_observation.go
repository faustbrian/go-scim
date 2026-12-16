package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// RestoreDirectorySourcePassChildObservationAfterCommittedPrefix restores a
// child observation from prepared original Advance custody and 1..1000 exact
// authority-changing User/role children. The caller must independently
// authenticate their committed receipts through the kernel and supply the
// complete ordered prefix. Durable Organization effects must connect the
// original version to the current owner; unrelated owner or inventory changes
// deny. Only OrganizationVersion changes: scope, epoch, all other observations
// and the original cutoff remain unchanged. Inputs must not be mutated
// concurrently. Every error returns zero.
//
// Run before Work. Existing native owner reads are bounded by MaximumDuration,
// the caller and the original deadline. This captures no fresh source authority,
// reseals no cursor, writes no state and grants no child or synchronization
// permission. The child's exact registered Work must still enforce the restored
// source in Apply and at commit. Initial-selector custody is accepted through
// Advance preparation without widening ordinary cursor recovery purposes.
func (s *GroupsService) RestoreDirectorySourcePassChildObservationAfterCommittedPrefix(ctx context.Context, custody DirectorySourcePassAdvanceCustody, epoch DirectorySourceEpoch, prefix []organizationpg.DirectorySourceCommittedChild) (DirectorySourceObservation, error) {
	var zero DirectorySourceObservation
	original, err := s.RestoreDirectorySourcePassChildObservation(ctx, custody, epoch)
	if err != nil {
		return zero, err
	}
	if s.native.organizations == nil || s.native.pool == nil || len(prefix) == 0 || len(prefix) > 1000 {
		return zero, identity.ForbiddenError{}
	}
	bindings, err := original.bindings(ctx)
	if err != nil {
		return zero, err
	}
	scope := directorySuccessorScope(bindings)
	for _, child := range prefix {
		if !child.MatchesSource(scope) {
			return zero, identity.ForbiddenError{}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, s.native.config().MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, bindings.ValidUntil)
	defer finish()
	// As in sealed-cursor recovery, current authority is only the endpoint for
	// the durable child-chain comparison; its fresh times never replace custody.
	current, err := s.native.organizations.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{
		TenantID: bindings.Scope.TenantID, OrganizationID: bindings.Scope.OrganizationID,
	})
	if err != nil {
		if errors.Is(err, organization.ErrForbidden) {
			return zero, identity.ForbiddenError{}
		}
		return zero, err
	}
	successor, err := s.native.organizations.RecoverSSODirectorySourceSuccessorChain(ctx, original.admission.organization, current, prefix)
	if err != nil {
		if errors.Is(err, organization.ErrForbidden) {
			return zero, identity.ForbiddenError{}
		}
		return zero, err
	}
	original.admission.organization.Version = successor.Version
	if err := s.requireDirectorySourcePassCursorEpoch(ctx, original, epoch); err != nil {
		return zero, err
	}
	if _, err := original.bindings(ctx); err != nil {
		return zero, err
	}
	return original, nil
}
