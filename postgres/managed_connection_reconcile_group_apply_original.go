package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// Group is an additive alternative to the existing User attachment. Omission
// keeps previously sealed User inputs and their canonical candidates unchanged.
// This preparation freezes source intent only; SSO owns current grant/version
// observation and the actual registered child effect in its separate Work.
type managedReconcileGroupApplyInput struct {
	ParentID                identity.CommandID
	Batch                   managedReconcileGroupBatch
	GroupDigest, UserDigest [32]byte
	GroupDeleted            bool
}

func (p *managedReconcileApplyPhase) configuration() string {
	base := p.writer.config.Provisioning.ConfigurationID
	if p.groupRepair != nil {
		return p.groupRepair.configuration(base)
	}
	if p.groupWithdrawal == nil {
		return base
	}
	return p.groupWithdrawal.configuration(base)
}

func (x managedReconcileApplyInput) selectedChild() (identity.CommandID, identity.UserID, string) {
	if x.GroupRepair != nil {
		return x.GroupRepair.Batch.CommandID, x.GroupRepair.Batch.User, x.GroupRepair.Batch.Group
	}
	if x.Group != nil {
		return x.Group.Batch.CommandID, x.Group.Batch.User, x.Group.Batch.Group
	}
	return x.Child.CommandID, x.Child.UserID, x.Child.ResourceID
}

func managedReconcileApplyInputCandidate(x managedReconcileApplyInput) ([]byte, [32]byte, error) {
	if x.GroupRepair != nil {
		wire, err := json.Marshal(x.GroupRepair)
		if err != nil || len(wire) > managedReconcileApplyMaximumInput {
			return nil, [32]byte{}, identity.UnavailableError{}
		}
		return wire, sha256.Sum256(wire), nil
	}
	if x.Group == nil {
		return managedReconcileApplyCandidate(x.Child)
	}
	wire, err := json.Marshal(x.Group)
	if err != nil || len(wire) > managedReconcileApplyMaximumInput {
		return nil, [32]byte{}, identity.UnavailableError{}
	}
	return wire, sha256.Sum256(wire), nil
}

func (p *managedReconcileApplyPhase) validateOriginalGroupChild(x managedReconcileApplyInput) error {
	group := p.groupWithdrawal
	c := x.Group
	if group == nil || c == nil || !reflect.ValueOf(x.Child).IsZero() || c.ParentID != x.CommandID ||
		c.Batch != group.original || c.Batch.Scope != x.Scope || c.Batch.CommandID == x.CommandID ||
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
	if _, err := c.Batch.batch(); err != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedReconcileApplyPhase) selectOriginalGroupWithdrawal(ctx context.Context, x managedReconcileApplyInput, source *Service) (*managedReconcileGroupApplyInput, error) {
	g := p.groupWithdrawal
	if g == nil || g.original.Scope != x.Scope || x.Selector.Cursor != "" {
		return nil, identity.ForbiddenError{}
	}
	args := append(scopeArgs(source.config().Scope), g.original.Group)
	var group, user []byte
	var deleted, userDeleted bool
	var localUser string
	if err := p.service.pool.Raw().QueryRow(ctx, directoryGroupEdgeGroupSQL, args...).Scan(&group, &deleted); err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	defer clear(group)
	args[len(args)-1] = g.original.Member
	if err := p.service.pool.Raw().QueryRow(ctx, directoryGroupEdgeUserSQL, args...).Scan(&localUser, &user, &userDeleted); err != nil {
		return nil, managedConnectionReadError(ctx, err)
	}
	defer clear(user)
	candidate, err := managedReconcileGroupWithdrawalSource(g.original, source.config().BaseURL, group, deleted, user, userDeleted, localUser)
	if err != nil {
		return nil, err
	}
	candidate.ParentID = x.CommandID
	x.Group = &candidate
	if err := p.validateOriginalGroupChild(x); err != nil {
		return nil, err
	}
	return &candidate, nil
}

func managedReconcileGroupWithdrawalSource(batch managedReconcileGroupBatch, baseURL string, group []byte, deleted bool, user []byte, userDeleted bool, localUser string) (managedReconcileGroupApplyInput, error) {
	bad := func(err error) (managedReconcileGroupApplyInput, error) {
		return managedReconcileGroupApplyInput{}, err
	}
	if localUser != string(batch.User) || userDeleted {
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
	if !deleted {
		g, err := directoryGroupEdgeResource(group, batch.Group, "Group")
		if err != nil {
			return bad(err)
		}
		members, err := directoryGroupEdgeMembers(g, baseURL)
		if err != nil || len(members) != 0 {
			return bad(identity.ConflictError{})
		}
	}
	// The shared edge classifier clears temporary resource buffers. Capture
	// their exact original commitments first, after bounded native reads.
	input := managedReconcileGroupApplyInput{Batch: batch, GroupDigest: sha256.Sum256(group), UserDigest: sha256.Sum256(user), GroupDeleted: deleted}
	edge, err := classifyDirectoryGroupEdge(DirectoryGroupRoleEdge{GroupID: batch.Group, MemberResourceID: batch.Member, UserID: batch.User}, baseURL,
		true, deleted, group, true, userDeleted, localUser, user)
	if err != nil || edge != DirectoryGroupEdgeAbsent {
		return bad(identity.ConflictError{})
	}
	return input, nil
}

func (p *managedReconcileApplyPhase) requireOriginalGroupSelection(ctx context.Context, work kernel.Work) error {
	if err := p.validateOriginalGroupChild(p.input); err != nil {
		return err
	}
	original := p.input.Group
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
	current, err := managedReconcileGroupWithdrawalSource(b, p.source.config().BaseURL, group, deleted, user, userDeleted, localUser)
	if err != nil {
		return err
	}
	current.ParentID = original.ParentID
	if current != *original {
		return identity.ConflictError{}
	}
	return nil
}
