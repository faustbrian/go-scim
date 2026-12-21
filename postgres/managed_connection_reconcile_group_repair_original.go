package scimpostgres

import (
	"context"
	"crypto/sha256"
	"math"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

// A distinct optional attachment keeps every retained User and Group withdrawal
// candidate unchanged. Its batch is always an Add; it cannot encode withdrawal.
type managedReconcileGroupRepairInput struct {
	ParentID                identity.CommandID
	Batch                   managedReconcileGroupBatch
	GroupDigest, UserDigest [32]byte
}

func (p *managedReconcileApplyPhase) validateOriginalGroupRepairChild(x managedReconcileApplyInput) error {
	c, policy := x.GroupRepair, p.groupRepair
	if policy == nil || c == nil || x.Group != nil || !reflect.ValueOf(x.Child).IsZero() || c.ParentID != x.CommandID ||
		c.Batch != policy.original || c.Batch.Scope != x.Scope || c.Batch.CommandID == x.CommandID ||
		x.Selector.Mode != scim.ConnectionReconcileApply || x.Selector.Limit != 1 || x.Selector.Cursor != "" ||
		x.Configuration != p.configuration() || c.GroupDigest == ([32]byte{}) || c.UserDigest == ([32]byte{}) {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(c.ParentID)); err != nil {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseSubjectID(string(c.Batch.User)); err != nil {
		return identity.ForbiddenError{}
	}
	if _, err := managedReconcileGroupRepairBatch(c.Batch); err != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedReconcileApplyPhase) selectOriginalGroupRepair(ctx context.Context, x managedReconcileApplyInput, source *Service) (*managedReconcileGroupRepairInput, error) {
	policy := p.groupRepair
	if policy == nil || policy.original.Scope != x.Scope || x.Selector.Cursor != "" {
		return nil, identity.ForbiddenError{}
	}
	args := append(scopeArgs(source.config().Scope), policy.original.Group)
	var group, user []byte
	var deleted, userDeleted bool
	var localUser string
	if err := p.service.pool.Raw().QueryRow(ctx, directoryGroupEdgeGroupSQL, args...).Scan(&group, &deleted); err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	defer clear(group)
	args[len(args)-1] = policy.original.Member
	if err := p.service.pool.Raw().QueryRow(ctx, directoryGroupEdgeUserSQL, args...).Scan(&localUser, &user, &userDeleted); err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	defer clear(user)
	candidate, err := managedReconcileGroupRepairSource(policy.original, source.config().BaseURL, group, deleted, user, userDeleted, localUser)
	if err != nil {
		return nil, err
	}
	candidate.ParentID = x.CommandID
	x.GroupRepair = &candidate
	if err := p.validateOriginalGroupRepairChild(x); err != nil {
		return nil, err
	}
	return &candidate, nil
}

func (p *managedReconcileApplyPhase) requireOriginalGroupRepairSelection(ctx context.Context, work kernel.Work) error {
	if err := p.validateOriginalGroupRepairChild(p.input); err != nil {
		return err
	}
	original := p.input.GroupRepair
	b := original.Batch
	group, _, found, deleted, err := readManagedReconcileGroupSourceResource(ctx, work, p.input.Scope, b.Group, true)
	if err != nil {
		return err
	}
	defer clear(group)
	if !found {
		return identity.ConflictError{}
	}
	user, localUser, found, userDeleted, err := readManagedReconcileGroupSourceResource(ctx, work, p.input.Scope, b.Member, false)
	if err != nil {
		return err
	}
	defer clear(user)
	if !found {
		return identity.ConflictError{}
	}
	current, err := managedReconcileGroupRepairSource(b, p.source.config().BaseURL, group, deleted, user, userDeleted, localUser)
	if err != nil {
		return err
	}
	current.ParentID = original.ParentID
	if current != *original {
		return identity.ConflictError{}
	}
	scope := organizationpg.DirectoryTeamGrantScope{TenantID: b.Scope.TenantID, OrganizationID: b.Scope.OrganizationID,
		ProviderID: organization.ID(b.Scope.ProviderID), ConnectionID: organization.ID(b.Scope.ProviderConnectionID),
		GroupID: organization.ID(b.Group), TeamID: b.Team, UserID: b.User}
	observed, err := p.service.organizations.ObserveSCIMManagedReconcileDirectoryTeamMembership(ctx, work, p, p.command, scope)
	if err != nil {
		return err
	}
	if observed.Source || observed.Version == math.MaxUint64 || observed.OrganizationVersion != p.input.Authority.Organization.Version ||
		observed.CredentialVersion != p.input.Authority.Organization.CredentialVersion {
		return identity.ConflictError{}
	}
	return nil
}

func managedReconcileGroupRepairSource(batch managedReconcileGroupBatch, baseURL string, group []byte, deleted bool, user []byte, userDeleted bool, localUser string) (managedReconcileGroupRepairInput, error) {
	bad := func(err error) (managedReconcileGroupRepairInput, error) {
		return managedReconcileGroupRepairInput{}, err
	}
	if deleted || userDeleted || localUser != string(batch.User) {
		return bad(identity.ConflictError{})
	}
	u, err := directoryGroupEdgeResource(user, batch.Member, "User")
	if err != nil {
		return bad(err)
	}
	active, err := directoryGroupRoleUserActive(u)
	if err != nil || !active {
		return bad(identity.ConflictError{})
	}
	g, err := directoryGroupEdgeResource(group, batch.Group, "Group")
	if err != nil {
		return bad(err)
	}
	members, err := directoryGroupEdgeMembers(g, baseURL)
	if err != nil || len(members) != 1 || members[0].Type != "User" || members[0].ResourceID != batch.Member {
		return bad(identity.ConflictError{})
	}
	input := managedReconcileGroupRepairInput{Batch: batch, GroupDigest: sha256.Sum256(group), UserDigest: sha256.Sum256(user)}
	edge, err := classifyDirectoryGroupEdge(DirectoryGroupRoleEdge{GroupID: batch.Group, MemberResourceID: batch.Member, UserID: batch.User}, baseURL,
		true, false, group, true, false, localUser, user)
	if err != nil || edge != DirectoryGroupEdgePresent {
		return bad(identity.ConflictError{})
	}
	return input, nil
}
