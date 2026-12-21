package scimpostgres

import (
	"errors"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimorganization "github.com/faustbrian/go-scim/organization"
)

// classifyManagedReconcileGroupMembership compares one explicit mapped edge
// with its original exact native contribution. Inputs must come from the
// authenticated Group/User projection and organization Work observation; this
// detached comparison grants no permission, repair or freshness. In particular,
// an independent local membership never substitutes for the named source grant.
func classifyManagedReconcileGroupMembership(mapper scimorganization.DirectoryMapper, observation scimorganization.DirectoryGroupMappingObservation, source organizationpg.DirectoryTeamGrantScope, edge DirectoryGroupEdgeState, local organizationpg.DirectoryTeamMembershipObservation) (scimorganization.DirectoryMembershipDrift, error) {
	conflict := scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}
	target, err := mapper.SelectDirectoryGroupTarget(observation)
	if errors.Is(err, scimorganization.ErrMappingDenied) {
		return conflict, nil
	}
	if err != nil {
		return scimorganization.DirectoryMembershipDrift{}, err
	}
	if source.TenantID != observation.TenantID || source.OrganizationID != observation.OrganizationID ||
		string(source.ProviderID) != string(observation.ProviderID) || string(source.ConnectionID) != observation.ConnectionID ||
		string(source.GroupID) != observation.GroupID || source.TeamID != target.TeamID || source.UserID != target.UserID {
		return conflict, nil
	}
	observed := local.OrganizationVersion != 0 && local.CredentialVersion != 0 && local.MemberVersion != 0 &&
		local.MemberAuthorizationVersion != 0 && local.TeamVersion != 0 && local.UserVersion != 0 && (!local.Source || local.Version != 0)
	if !observed {
		return conflict, nil
	}
	var membership scimorganization.DirectorySourceMembership
	switch edge {
	case DirectoryGroupEdgePresent:
		membership = scimorganization.DirectorySourceMembershipPresent
	case DirectoryGroupEdgeAbsent:
		membership = scimorganization.DirectorySourceMembershipAbsent
	case DirectoryGroupEdgeInactiveUser:
		membership = scimorganization.DirectorySourceMembershipInactiveUser
	case DirectoryGroupEdgeUnproven:
		membership = scimorganization.DirectorySourceMembershipUnproven
	default:
		return scimorganization.DirectoryMembershipDrift{}, scimorganization.ErrInvalidMappingInput
	}
	return scimorganization.ClassifyDirectoryMembershipDrift(membership, scimorganization.DirectoryLocalMembership{Observed: true, Attributed: local.Source, Local: local.Local})
}
