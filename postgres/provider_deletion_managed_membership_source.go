package scimpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// SSOProviderDeletionManagedMembershipSourceRetirementOperation identifies the
// human SSO action withdrawing one exact managed SCIM contribution while the
// organization owner requires another current contribution to remain.
func SSOProviderDeletionManagedMembershipSourceRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.retire-scim-membership-source",
		SchemaID: "sso-provider-deletion-scim-membership-source-retirement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SSOProviderDeletionManagedMembershipSourceRetirementDescriptor identifies the
// SSO owner of current human/session, organization, and deletion authority.
func SSOProviderDeletionManagedMembershipSourceRetirementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-scim-membership-source-retirement", Version: 1}
}

// SourceRetirementTransition advances the same contribution stream without
// describing last-source membership removal. Invalid scope returns a zero plan.
// The organization owner alone may retire the contribution after checking a
// remaining current contribution under its canonical writer lock.
func (s SSOProviderDeletionManagedMembershipRemovalScope) SourceRetirementTransition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_directory_membership.source_retired.v1",
		BeforeVersion: s.ContributionVersion, AfterVersion: s.ContributionVersion + 1}
}

// RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy checks the
// retained RemoveMembership policy only inside the original source-retirement
// command. It does not admit the last-source membership-removal operation.
// The SSO owner must first establish current human/deletion authority and take
// canonical identity and organization locks. The organization owner separately
// requires another current contribution before retiring this exact source.
// Call in both Apply and final Work; failure must abort the original command.
// This read changes no membership, held history, session, or acknowledgement.
func (s *ManagedConnectionService) RequireSSOProviderDeletionManagedMembershipSourceRetirementPolicy(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, target SSOProviderDeletionManagedMembershipRemovalScope) error {
	if s == nil || s.pool == nil || ctx == nil || owner == nil || !target.valid() {
		return ErrInvalidConfiguration
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registered, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	if err != nil || !present || spec.Binding != binding || registered.Contributor != SSOProviderDeletionManagedMembershipSourceRetirementDescriptor() ||
		registered.Operation != SSOProviderDeletionManagedMembershipSourceRetirementOperation() || spec.Operation != registered.Operation || transition != target.SourceRetirementTransition() ||
		binding.TenantID != target.Scope.TenantID || binding.RecordID != target.RecordID() || binding.UserID == "" ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) {
		return identity.ForbiddenError{}
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok || !matchesSSOProviderManagedMembershipRemovalFields(target, spec.Fields) {
		return identity.ForbiddenError{}
	}
	return s.requireSSOProviderDeletionManagedMembershipRetainedPolicy(ctx, w, target)
}
