package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// WithSSOProviderDeletionFence selects immediate provider-deletion denial for
// managed provisioning and credential issuance. Install organization/postgres's
// ProviderRoleSourceDeletionMigrationSource on the same primary first and use
// this selected copy for all operations of the managed SSO profile.
//
// This does not change stored connection identity, add a route, or retire a
// credential. The original service is unchanged. Administrative reads of
// retained connection metadata remain available under their existing policy.
func (s *ManagedConnectionService) WithSSOProviderDeletionFence() (*ManagedConnectionService, error) {
	if s == nil || s.writer == nil || s.organizations == nil {
		return nil, ErrInvalidConfiguration
	}
	selected := *s
	writer := *s.writer()
	writer.fenceSSOProviderDeletion = true
	selected.writer = func() *managedConnectionWriter { return &writer }
	return &selected, nil
}

func (s *Service) requireLiveSSOProvider(ctx context.Context) error {
	if !s.fenceSSOProviderDeletion {
		return nil
	}
	scope := s.config().Scope
	return requireUndeletedSSOProvider(ctx, s.organizations, scope.TenantID, scope.OrganizationID, organization.ID(scope.ProviderID))
}

func (p *managedRotatePhase) requireLiveSSOProvider(ctx context.Context, input managedRotateInput) error {
	if !p.writer.fenceSSOProviderDeletion {
		return nil
	}
	scope := input.Scope
	return requireUndeletedSSOProvider(ctx, p.service.organizations, scope.TenantID, scope.OrganizationID, organization.ID(scope.ProviderID))
}

func requireUndeletedSSOProvider(ctx context.Context, repo *organizationpg.Repository, tenant identity.TenantID, org, provider organization.ID) error {
	deleted, err := repo.HasSSOProviderDeletion(ctx, tenant, org, provider)
	if err != nil || deleted {
		return identity.ForbiddenError{}
	}
	return nil
}
