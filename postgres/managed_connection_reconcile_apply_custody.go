package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const managedReconcileApplyPreparedAction = managedReconcileApplyAction + ".prepared"

func (p *managedReconcileApplyPhase) preparationPlan() kernel.SCIMManagedReconcileApplyPlan {
	x := p.input
	wire, digest, _ := managedReconcileApplyInputCandidate(x)
	clear(wire)
	child, user, resource := x.selectedChild()
	return kernel.SCIMManagedReconcileApplyPlan{ConnectionVersion: x.Selector.ExpectedVersion,
		OrganizationID: string(x.Scope.OrganizationID), ChildCommandID: child,
		ChildUserID: user, ChildResourceID: resource, CandidateDigest: digest}
}

func (p *managedReconcileApplyPhase) preparationPlanPointer() *kernel.SCIMManagedReconcileApplyPlan {
	plan := p.preparationPlan()
	return &plan
}

// Only the parent's real, native Work identity (or a proved committed recovery)
// may fill the execution copy's fingerprint. Matching JSON supplied by a caller
// is not sufficient. Neither this check nor preparation executes the child.
func (p *managedReconcileApplyPhase) requireWithdrawalOriginal(x managedReconcileWithdrawalInput) error {
	if p == nil || p.source == nil || p.command == (identity.Command{}) || !p.committed ||
		p.fingerprint == ([32]byte{}) || p.generation == 0 || x.ParentFingerprint != p.fingerprint ||
		x.ParentBinding != p.binding(p.input) {
		return identity.ForbiddenError{}
	}
	x.ParentFingerprint = [32]byte{}
	wire, _, err := managedReconcileApplyCandidate(x)
	if err != nil {
		return err
	}
	defer clear(wire)
	original, _, err := managedReconcileApplyCandidate(p.input.Child)
	if err != nil {
		return err
	}
	defer clear(original)
	if !bytes.Equal(wire, original) {
		return identity.ForbiddenError{}
	}
	return nil
}

// Parent Work already retains the native directory/session/organization locks,
// then the connection lock. Lock this exact selected projection next, then read
// only its same member incarnation/source under the retained organization lock.
func (p *managedReconcileApplyPhase) requireOriginalSelection(ctx context.Context, w kernel.Work) error {
	if p.input.GroupRepair != nil {
		return p.requireOriginalGroupRepairSelection(ctx, w)
	}
	if p.input.Group != nil {
		return p.requireOriginalGroupSelection(ctx, w)
	}
	if err := p.validateOriginalChild(p.input); err != nil {
		return err
	}
	c := p.input.Child
	var generation int64
	var user, command string
	var deleted bool
	var resource []byte
	args := append(scopeArgs(p.source.config().Scope), c.ResourceID, p.input.Limits.SnapshotBytes)
	rows, err := w.Query(ctx, managedReconcileApplyOriginalProjectionLockSQL, args...)
	if err != nil {
		return err
	}
	if !rows.Next() || rows.Scan(&generation, &user, &command, &deleted, &resource) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.ConflictError{}
	}
	rows.Close()
	defer clear(resource)
	if generation != c.Generation || user != string(c.UserID) || command != string(c.ProjectionCommand) ||
		deleted != c.Deleted || len(resource) == 0 || sha256.Sum256(resource) != c.ProjectionDigest {
		return identity.ConflictError{}
	}
	rows, err = w.Query(ctx, managedReconcileApplyOriginalContributionSQL, string(c.Scope.TenantID), string(c.Scope.OrganizationID), string(c.UserID), strconv.FormatUint(c.MemberVersion, 10), string(c.Scope.ProviderID), string(c.Scope.ProviderConnectionID), c.ResourceID)
	if err != nil {
		return err
	}
	var version, authority, contribution string
	var memberActive, sourceActive bool
	if !rows.Next() || rows.Scan(&version, &authority, &memberActive, &contribution, &sourceActive) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return identity.ConflictError{}
	}
	rows.Close()
	if !memberActive || !sourceActive || version != strconv.FormatUint(c.MemberVersion, 10) ||
		authority != strconv.FormatUint(c.MemberAuthority, 10) || contribution != strconv.FormatUint(c.ContributionVersion, 10) {
		return identity.ConflictError{}
	}
	return nil
}

const managedReconcileApplyOriginalProjectionLockSQL = managedReconcileApplyOriginalProjectionSQL + ` FOR UPDATE`

const managedReconcileApplyOriginalContributionSQL = `SELECT m.version::text,m.authorization_version::text,m.state='active',g.version::text,g.active
 FROM organization.memberships m JOIN organization.directory_membership_grants g
 ON g.tenant_id=m.tenant_id AND g.organization_id=m.organization_id AND g.user_id=m.user_id AND g.member_version=m.version
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id=$3 AND m.version=$4::numeric
 AND g.provider_id=$5 AND g.connection_id=$6 AND g.resource_id=$7`

func (p *managedReconcileApplyPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, lifecycle, err := w.FeatureScope(p)
	if err != nil || b != p.binding(p.input) || feature != p.registration() || lifecycle != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	original, fingerprint, err := w.SCIMManagedReconcileApplyCommandIdentity(p)
	if err != nil || original != b || fingerprint == ([32]byte{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This identifies the original claim, not an atomic committed preparation.
	// Do not turn the pre-Work sealed request key into a committed witness. The
	// already-terminal command path restores custody outside this callback.
	return kernel.RecoveryUnknown, identity.UnknownCommitError{CommandID: b.CommandID}
}
