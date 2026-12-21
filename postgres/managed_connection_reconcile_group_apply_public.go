package scimpostgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

func (r *ManagedConnectionCookieReconciler) applyGroupMembershipWithdrawal(ctx context.Context, request managedReconcileRequest, cookie *managedCookieAuthority) (scim.ConnectionReconcileResult, error) {
	preparation, err := r.service.prepareOriginalReconcileApplyCookie(ctx, request, cookie, r.groupWithdrawal)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	p := preparation.parent
	if p == nil || !p.committed || p.fingerprint == ([32]byte{}) || p.generation == 0 || p.input.Group == nil {
		return scim.ConnectionReconcileResult{}, identity.ForbiddenError{}
	}
	original := p.input.Group.Batch
	batch, err := original.batch()
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	result, err := r.groupWithdrawal.contributor.ApplyDirectoryDelta(ctx, batch)
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	checkpoint, err := result.NextCheckpoint(batch)
	if err != nil || checkpoint == ([32]byte{}) || checkpoint == original.Predecessor || len(result.ChildOutcomes) != 1 {
		return scim.ConnectionReconcileResult{}, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	scope := original.Scope
	target := organizationpg.DirectoryTeamGrantScope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID,
		ProviderID: organization.ID(scope.ProviderID), ConnectionID: organization.ID(scope.ProviderConnectionID),
		GroupID: organization.ID(original.Group), TeamID: original.Team, UserID: original.User}
	record, err := target.RecordID()
	if err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	receipt := result.ChildOutcomes[0]
	binding := receipt.Binding
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil ||
		receipt.Feature.Operation != sso.DirectoryTeamMembershipOperation() || binding.CommandID != original.CommandID ||
		binding.TenantID != scope.TenantID || binding.UserID != original.User || binding.RecordID != record ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.ActorID != p.source.config().ActorID ||
		receipt.Feature.BeforeVersion == 0 || receipt.Feature.BeforeVersion == math.MaxUint64 ||
		receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 {
		return scim.ConnectionReconcileResult{}, identity.ForbiddenError{}
	}
	if err := p.requireOriginalDisclosureAuthority(ctx); err != nil {
		return scim.ConnectionReconcileResult{}, err
	}
	out := scim.ConnectionReconcileResult{Scope: scope, ConnectionVersion: request.selector.ExpectedVersion,
		Mode: scim.ConnectionReconcileApply, Examined: 1, Counts: scim.ConnectionReconcileCounts{Remove: 1}}
	if out.Validate(request.selector, p.service.config.Limits) != nil {
		return scim.ConnectionReconcileResult{}, identity.UnavailableError{}
	}
	return out, nil
}
