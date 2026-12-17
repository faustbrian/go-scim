package scimpostgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// Organization authenticates the committed effect first. This final comparison
// permits only that one exact successor and keeps every original human and
// deadline field; it does not turn a detached observation into authority.
func validateManagedReconcileApplySuccessor(original, current, carried organization.CredentialAuthorityObservation) error {
	if carried.Version <= original.Version || carried.Version-original.Version != 1 {
		return identity.ForbiddenError{}
	}
	expected := original
	expected.Version = carried.Version
	if carried != expected || current.Version != carried.Version ||
		current.TenantID != original.TenantID || current.OrganizationID != original.OrganizationID ||
		current.CredentialVersion != original.CredentialVersion || current.Actor != original.Actor {
		return identity.ForbiddenError{}
	}
	return nil
}

// Before a terminal lookup, verify the original human/session/source/deadline
// and current permission without treating a different owner version as valid
// original authority. No original custody is disclosed by this check alone.
func (p *managedReconcileApplyPhase) requireOriginalDisclosureSessionAuthority(ctx context.Context) (managedCreateAuthority, error) {
	bad := func(err error) (managedCreateAuthority, error) { return managedCreateAuthority{}, err }
	if p == nil || p.input.Authority.ValidUntil.IsZero() || !time.Now().UTC().Before(p.input.Authority.ValidUntil) {
		return bad(identity.ForbiddenError{})
	}
	if err := p.recheckAdmin(ctx); err != nil {
		return bad(err)
	}
	current, err := captureManagedCreateAuthority(ctx, p.source, p.admin, p.view)
	if err != nil {
		return bad(err)
	}
	original := p.input.Authority
	if !time.Now().UTC().Before(original.ValidUntil) || current.Scope != original.Scope || current.Profile != original.Profile || current.ActorID != original.ActorID ||
		current.SessionFingerprint != original.SessionFingerprint || current.Directory != original.Directory ||
		current.Credential != original.Credential || current.ActorPolicyVersion != original.ActorPolicyVersion ||
		current.ProvisioningEpoch != original.ProvisioningEpoch ||
		current.Organization.CredentialVersion != original.Organization.CredentialVersion || current.Organization.Actor != original.Organization.Actor {
		return bad(identity.ForbiddenError{})
	}
	return current, nil
}

// This is read-only terminal carry. QueryCommand must first observe the exact
// sole child already committed. Only then may its retained native receipt be
// read; neither a pending command nor a generic audit can establish success.
func (p *managedReconcileApplyPhase) committedWithdrawalSuccessor(ctx context.Context) (organization.CredentialAuthorityObservation, error) {
	bad := func(err error) (organization.CredentialAuthorityObservation, error) {
		return organization.CredentialAuthorityObservation{}, err
	}
	original, err := (managedReconcileApplyPreparation{parent: p}).withdrawalOriginal()
	if err != nil {
		return bad(err)
	}
	child, err := newManagedReconcileWithdrawalPhase(p, original)
	if err != nil {
		return bad(err)
	}
	coordinator, err := child.compose()
	if err != nil {
		return bad(err)
	}
	binding := child.binding()
	query := identity.RecoveryQuery{
		CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID,
		ActorID: binding.ActorID, ActorKind: binding.ActorKind,
		OperationID: binding.OperationID, RecordID: binding.RecordID,
	}
	caller := p.caller("identity.user", string(binding.UserID))
	caller.Request.Action = authorization.Action(binding.OperationID)
	observed, err := coordinator.QueryCommand(ctx, query, caller)
	if err != nil {
		return bad(err)
	}
	operation := managedReconcileWithdrawalRegistration().Operation
	if observed.Outcome != identity.CommitOutcomeCommitted || observed.Binding != binding ||
		observed.Feature == nil || *observed.Feature != operation {
		return bad(identity.UnknownCommitError{CommandID: binding.CommandID})
	}
	// Terminal command state is immutable. This second native lookup cannot
	// reconcile a legally pending child: committed was established above.
	receipt, err := coordinator.RecoverFeatureCommand(ctx, query, caller)
	if err != nil {
		return bad(err)
	}
	if receipt.Validate() != nil || receipt.Binding != binding || receipt.Outcome != identity.CommitOutcomeCommitted ||
		receipt.Feature == nil || receipt.Feature.Operation != operation ||
		receipt.Feature.BeforeVersion != original.ContributionVersion || receipt.Feature.AfterVersion != original.ContributionVersion+1 {
		return bad(identity.ForbiddenError{})
	}
	return p.service.organizations.RecoverSCIMManagedReconcileWithdrawalSuccessor(ctx, child.update, receipt)
}
