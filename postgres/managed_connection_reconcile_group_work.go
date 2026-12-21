package scimpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimorganization "github.com/faustbrian/go-scim/organization"
)

func (p *managedReconcilePhase) readGroupClassifications(ctx context.Context, w kernel.Work, page managedReconcileProjectionPage) (scim.ConnectionReconcileCounts, error) {
	var counts scim.ConnectionReconcileCounts
	for _, projection := range page.resources {
		drift, err := p.readGroupClassification(ctx, w, projection)
		if err != nil {
			return scim.ConnectionReconcileCounts{}, err
		}
		switch drift.Kind {
		case scimorganization.DirectoryMembershipDriftInSync:
		case scimorganization.DirectoryMembershipDriftMissingSourceGrant:
			counts.Update++
		case scimorganization.DirectoryMembershipDriftUnexpectedSourceGrant:
			counts.Remove++
		case scimorganization.DirectoryMembershipDriftConflict:
			counts.Conflict++
		default:
			return scim.ConnectionReconcileCounts{}, identity.UnavailableError{}
		}
	}
	return counts, nil
}

func (p *managedReconcilePhase) readGroupClassification(ctx context.Context, w kernel.Work, projection managedReconcileProjection) (scimorganization.DirectoryMembershipDrift, error) {
	conflict := scimorganization.DirectoryMembershipDrift{Kind: scimorganization.DirectoryMembershipDriftConflict}
	g, x := p.group, p.input
	o := g.observation
	if projection.resourceID != o.GroupID {
		return conflict, nil
	}
	if x.Scope.TenantID != o.TenantID || x.Scope.OrganizationID != o.OrganizationID || string(x.Scope.ProviderID) != string(o.ProviderID) || string(x.Scope.ProviderConnectionID) != o.ConnectionID {
		return conflict, nil
	}
	groupWire, _, groupFound, groupDeleted, err := p.readGroupSourceResource(ctx, w, o.GroupID, true)
	if err != nil {
		return scimorganization.DirectoryMembershipDrift{}, err
	}
	defer clear(groupWire)
	if groupFound && !groupDeleted {
		group, err := directoryGroupEdgeResource(groupWire, o.GroupID, "Group")
		if err != nil || group.Version != projection.version {
			return scimorganization.DirectoryMembershipDrift{}, identity.ConflictError{}
		}
		members, err := directoryGroupEdgeMembers(group, p.source.config().BaseURL)
		if err != nil {
			return scimorganization.DirectoryMembershipDrift{}, err
		}
		// This selected profile owns exactly one configured direct membership,
		// not an approximation of an unbounded or partly mapped Group.
		if len(members) > 1 || len(members) == 1 && (members[0].Type != "User" || members[0].ResourceID != o.MemberID) {
			return conflict, nil
		}
	}
	userWire, user, userFound, userDeleted, err := p.readGroupSourceResource(ctx, w, o.MemberID, false)
	if err != nil {
		return scimorganization.DirectoryMembershipDrift{}, err
	}
	defer clear(userWire)
	// Role-edge absence deliberately precedes User activity in the shared role
	// helper. Reconciliation must retain activity separately: an inactive or
	// tombstoned User cannot prove safe source absence, even for an empty Group.
	userActive := false
	if userFound && !userDeleted {
		resource, err := directoryGroupEdgeResource(userWire, o.MemberID, "User")
		if err != nil {
			return scimorganization.DirectoryMembershipDrift{}, err
		}
		userActive, err = directoryGroupRoleUserActive(resource)
		if err != nil {
			return scimorganization.DirectoryMembershipDrift{}, err
		}
	}
	edge, err := classifyDirectoryGroupEdge(DirectoryGroupRoleEdge{GroupID: o.GroupID, MemberResourceID: o.MemberID, UserID: o.UserID}, p.source.config().BaseURL, groupFound, groupDeleted, groupWire, userFound, userDeleted, user, userWire)
	if err != nil {
		return scimorganization.DirectoryMembershipDrift{}, err
	}
	if !userActive || edge == DirectoryGroupEdgeUnproven || edge == DirectoryGroupEdgeInactiveUser {
		return conflict, nil
	}
	target, err := g.mapper.SelectDirectoryGroupTarget(o)
	if err != nil {
		return conflict, nil
	}
	source := organizationpg.DirectoryTeamGrantScope{TenantID: o.TenantID, OrganizationID: o.OrganizationID, ProviderID: organization.ID(o.ProviderID), ConnectionID: organization.ID(o.ConnectionID), GroupID: organization.ID(o.GroupID), TeamID: target.TeamID, UserID: target.UserID}
	local, err := p.service.organizations.ObserveSCIMManagedReconcileDirectoryTeamMembership(ctx, w, p, p.command, source)
	if err != nil {
		return scimorganization.DirectoryMembershipDrift{}, managedReconcileUserObservationError(ctx, err)
	}
	if local.OrganizationVersion != x.Authority.Organization.Version || local.CredentialVersion != x.Authority.Organization.CredentialVersion {
		return scimorganization.DirectoryMembershipDrift{}, identity.ConflictError{}
	}
	return classifyManagedReconcileGroupMembership(g.mapper, o, source, edge, local)
}

// Reuse the native exact-key bounded Group/User projection reads under the
// original Work's connection writer fence. No pool read or renewed observation
// can be substituted for that authenticated snapshot.
func (p *managedReconcilePhase) readGroupSourceResource(ctx context.Context, w kernel.Work, id string, group bool) ([]byte, string, bool, bool, error) {
	return readManagedReconcileGroupSourceResource(ctx, w, p.input.Scope, id, group)
}

func readManagedReconcileGroupSourceResource(ctx context.Context, w kernel.Work, x scim.ConnectionScope, id string, group bool) ([]byte, string, bool, bool, error) {
	query := directoryGroupEdgeUserSQL
	if group {
		query = directoryGroupEdgeGroupSQL
	}
	rows, err := w.Query(ctx, query, string(x.TenantID), string(x.OrganizationID), string(x.ProviderID), string(x.ProviderConnectionID), id)
	if err != nil {
		return nil, "", false, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, "", false, false, rows.Err()
	}
	var wire []byte
	var user string
	var deleted bool
	if group {
		err = rows.Scan(&wire, &deleted)
	} else {
		err = rows.Scan(&user, &wire, &deleted)
	}
	if err != nil || rows.Next() || rows.Err() != nil {
		clear(wire)
		return nil, "", false, false, identity.UnavailableError{}
	}
	return wire, user, true, deleted, nil
}
