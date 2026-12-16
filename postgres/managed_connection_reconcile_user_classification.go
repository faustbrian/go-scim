package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"

	scim "github.com/faustbrian/go-scim"
)

type managedReconcileUserClassificationKind uint8

const (
	managedReconcileUserMembershipInSync managedReconcileUserClassificationKind = iota + 1
	managedReconcileUserMembershipRemove
	managedReconcileUserMembershipConflict
)

type managedReconcileUserClassification struct {
	kind        managedReconcileUserClassificationKind
	localGrant  bool
	otherSource bool
}

// readManagedReconcileUserClassification observes one immutable selected tuple
// under the original administrator and connection scope. It does not refresh
// source custody, authenticate a cursor, rescan the User, or establish final
// Work authority. The native command owner must still fence the selected User
// revision and both owners before retaining or disclosing its result.
func (s *ManagedConnectionService) readManagedReconcileUserClassification(ctx context.Context, authentication organization.Authentication, actor managedAdmin, view organization.View, connection scim.ConnectionRecord, projection managedReconcileProjection) (managedReconcileUserClassification, error) {
	return s.readManagedReconcileUserClassificationTransport(ctx, authentication, actor, view, connection, projection, nil)
}

func (s *ManagedConnectionService) readManagedReconcileUserClassificationTransport(ctx context.Context, authentication organization.Authentication, actor managedAdmin, view organization.View, connection scim.ConnectionRecord, projection managedReconcileProjection, cookie *managedCookieAuthority) (managedReconcileUserClassification, error) {
	if s == nil || s.pool == nil || s.organizations == nil || ctx == nil || s.config.MaximumDuration <= 0 {
		return managedReconcileUserClassification{}, ErrInvalidConfiguration
	}
	if err := ctx.Err(); err != nil {
		return managedReconcileUserClassification{}, err
	}
	source, err := managedReconcileUserMembershipSource(actor, view, connection, projection)
	if err != nil {
		return managedReconcileUserClassification{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err := s.recheckManagedReconcileRead(ctx, authentication, actor, view, cookie, managedReconcilePermission); err != nil {
		return managedReconcileUserClassification{}, err
	}
	if err := s.requireManagedReconcileProjectionConnection(ctx, actor, view, connection); err != nil {
		return managedReconcileUserClassification{}, err
	}
	membership, err := s.organizations.ObserveManagedSCIMDirectoryMembership(ctx, source)
	if err != nil {
		return managedReconcileUserClassification{}, managedReconcileUserObservationError(ctx, err)
	}
	// The managed read intentionally treats a rebound resource as absence. The
	// attribution owner instead rejects that rebound and supplies Local,
	// OtherSource and owner versions; none can be inferred from member.Role.
	attribution, err := s.organizations.ObserveDirectoryMembershipAttribution(ctx, source)
	if err := ctx.Err(); err != nil {
		return managedReconcileUserClassification{}, err
	}
	result := managedReconcileUserClassification{kind: managedReconcileUserMembershipConflict}
	if err != nil && !errors.Is(err, organization.ErrConflict) {
		return managedReconcileUserClassification{}, managedReconcileUserObservationError(ctx, err)
	}
	if err == nil {
		if membership != attribution.Membership || attribution.OrganizationVersion != view.Organization.Version {
			return managedReconcileUserClassification{}, identity.ConflictError{}
		}
		result, err = classifyManagedReconcileUserMembership(connection, projection, attribution)
		if err != nil {
			return managedReconcileUserClassification{}, err
		}
	}
	if err := s.recheckManagedReconcileRead(ctx, authentication, actor, view, cookie, managedReconcilePermission); err != nil {
		return managedReconcileUserClassification{}, err
	}
	if err := s.requireManagedReconcileProjectionConnection(ctx, actor, view, connection); err != nil {
		return managedReconcileUserClassification{}, err
	}
	if err := ctx.Err(); err != nil {
		return managedReconcileUserClassification{}, err
	}
	return result, nil
}

func managedReconcileUserMembershipSource(actor managedAdmin, view organization.View, connection scim.ConnectionRecord, projection managedReconcileProjection) (organizationpg.DirectoryMembershipSource, error) {
	if connection.Version() == 0 || !validManagedReconcileUserProjection(projection) {
		return organizationpg.DirectoryMembershipSource{}, identity.InvalidInputError{Field: "reconciliation_user"}
	}
	scope := connection.Scope()
	owner, member := view.Organization, view.Actor
	if actor.tenant == "" || actor.user == "" || !owner.Active || owner.Version == 0 || !member.Active || member.Version == 0 || member.AuthorizationVersion == 0 ||
		(member.Role != organization.RoleOwner && member.Role != organization.RoleAdministrator) ||
		scope.TenantID != actor.tenant || scope.OrganizationID != owner.ID || owner.TenantID != actor.tenant ||
		member.TenantID != actor.tenant || member.OrganizationID != owner.ID || member.UserID != actor.user {
		return organizationpg.DirectoryMembershipSource{}, identity.ForbiddenError{}
	}
	return organizationpg.DirectoryMembershipSource{
		TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, UserID: projection.userID,
		ProviderID: organization.ID(scope.ProviderID), ConnectionID: organization.ID(scope.ProviderConnectionID), ResourceID: organization.ID(projection.resourceID),
	}, nil
}

func managedReconcileUserObservationError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, organization.ErrForbidden) {
		return identity.ForbiddenError{}
	}
	if errors.Is(err, organization.ErrConflict) {
		return identity.ConflictError{}
	}
	return identity.UnavailableError{}
}

// classifyManagedReconcileUserMembership compares only the selected User's
// current-incarnation membership contribution. The caller must obtain attribution
// through ObserveDirectoryMembershipAttribution with directoryMembershipOwnerSource
// for this exact connection, resource and native UserID, and fence both owner
// observations before retaining a result. Detached inputs confer no authority.
//
// Native managed withdrawal (managed_membership_withdrawal.go) retires only that
// contribution under RemoveMembership. A Remove proposal here therefore says
// nothing about effective membership, another grant, identity state or teams.
// Missing attribution never authorizes provisioning or adopting a local account.
func classifyManagedReconcileUserMembership(connection scim.ConnectionRecord, projection managedReconcileProjection, attribution organizationpg.DirectoryMembershipAttribution) (managedReconcileUserClassification, error) {
	if connection.Version() == 0 || !validManagedReconcileUserProjection(projection) {
		return managedReconcileUserClassification{}, identity.InvalidInputError{Field: "reconciliation_user"}
	}
	conflict := managedReconcileUserClassification{kind: managedReconcileUserMembershipConflict}
	if connection.MappingsDisposed() || connection.DeprovisionPolicy() != scim.RemoveMembership {
		return conflict, nil
	}
	if !validManagedReconcileUserAttribution(connection.Scope(), projection.userID, attribution) {
		return conflict, nil
	}
	result := managedReconcileUserClassification{
		kind: managedReconcileUserMembershipConflict, localGrant: attribution.Local, otherSource: attribution.OtherSource,
	}
	membership := attribution.Membership
	switch {
	case projection.deleted || projection.userActivity == managedReconcileUserInactive:
		if membership.ContributionActive {
			result.kind = managedReconcileUserMembershipRemove
		} else {
			result.kind = managedReconcileUserMembershipInSync
		}
	case projection.userActivity == managedReconcileUserActive:
		if membership.Member.Active && membership.ContributionActive {
			result.kind = managedReconcileUserMembershipInSync
		}
	}
	return result, nil
}

func validManagedReconcileUserProjection(projection managedReconcileProjection) bool {
	if _, err := identity.ParseSubjectID(projection.resourceID); err != nil || !directoryGroupRoleLocalID(string(projection.userID)) {
		return false
	}
	if projection.deleted {
		_, err := identity.ParseCommandID(string(projection.deletionCommand))
		return err == nil && projection.version == "" && projection.userActivity == managedReconcileUserActivityUnknown
	}
	if !nativeVersion(projection.version) || projection.deletionCommand != "" {
		return false
	}
	return projection.userActivity == managedReconcileUserActivityUnknown || projection.userActivity == managedReconcileUserActive || projection.userActivity == managedReconcileUserInactive
}

func validManagedReconcileUserAttribution(scope scim.ConnectionScope, user identity.UserID, attribution organizationpg.DirectoryMembershipAttribution) bool {
	if attribution.OrganizationVersion == 0 || attribution.CredentialVersion == 0 {
		return false
	}
	membership := attribution.Membership
	member := membership.Member
	if member.Version == 0 {
		return member == (organization.Member{}) && membership.ContributionVersion == 0 && !membership.ContributionActive && !attribution.Local && !attribution.OtherSource
	}
	if member.TenantID != scope.TenantID || member.OrganizationID != scope.OrganizationID || member.UserID != user || member.AuthorizationVersion == 0 || !member.Role.Valid() {
		return false
	}
	if membership.ContributionActive && membership.ContributionVersion == 0 {
		return false
	}
	if !member.Active {
		return !attribution.Local && !attribution.OtherSource
	}
	// These flags have the organization owner's exact semantics: Local is
	// active membership with no active directory source, not a second grant.
	return attribution.Local == (!membership.ContributionActive && !attribution.OtherSource)
}

// Count only this bounded page's mutually exclusive membership classifications.
// In-sync is examined but uncounted; unresolved source state is Conflict. The
// bound makes conversion and increments safe without accepting partial counts.
func countManagedReconcileUserClassifications(classifications []managedReconcileUserClassification) (uint32, scim.ConnectionReconcileCounts, error) {
	if len(classifications) > maximumManagedReconcileProjectionPage {
		return 0, scim.ConnectionReconcileCounts{}, identity.InvalidInputError{Field: "reconciliation_page"}
	}
	var counts scim.ConnectionReconcileCounts
	for _, classification := range classifications {
		switch classification.kind {
		case managedReconcileUserMembershipInSync:
		case managedReconcileUserMembershipRemove:
			counts.Remove++
		case managedReconcileUserMembershipConflict:
			counts.Conflict++
		default:
			return 0, scim.ConnectionReconcileCounts{}, identity.InvalidInputError{Field: "reconciliation_classification"}
		}
	}
	examined, err := boundedUint32(len(classifications))
	if err != nil {
		return 0, scim.ConnectionReconcileCounts{}, err
	}
	return examined, counts, nil
}
