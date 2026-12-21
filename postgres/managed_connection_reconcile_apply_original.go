package scimpostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

const managedReconcileApplyAction = "identity.scim.connection-reconcile-apply"

func managedReconcileApplyRegistration() kernel.FeatureRegistration {
	return kernel.SCIMManagedReconcileApplyRegistration()
}

// ParentFingerprint is learned from native Work only after this attachment
// has been sealed and its digest committed by the original parent command.
// Including it here would make the parent's fingerprint depend on itself.
func managedReconcileApplyCandidate(x managedReconcileWithdrawalInput) ([]byte, [32]byte, error) {
	if x.ParentFingerprint != ([32]byte{}) {
		return nil, [32]byte{}, identity.ForbiddenError{}
	}
	wire, err := json.Marshal(x)
	if err != nil || len(wire) > 32768 {
		return nil, [32]byte{}, identity.UnavailableError{}
	}
	return wire, sha256.Sum256(wire), nil
}

func managedReconcileApplyOriginalCommand(binding identity.CommandBinding, x managedReconcileApplyInput) (identity.Command, error) {
	op := managedReconcileApplyRegistration().Operation
	if x.GroupRepair != nil {
		op = kernel.SCIMManagedReconcileGroupAddRegistration().Operation
	}
	if binding.ValidateFor(op) != nil || binding.TenantID != x.Scope.TenantID ||
		binding.RecordID != string(x.Scope.ProviderConnectionID) || binding.CommandID != x.CommandID ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) ||
		x.Selector.Mode != scim.ConnectionReconcileApply || x.Selector.Limit != 1 {
		return identity.Command{}, identity.ForbiddenError{}
	}
	wire, digest, err := managedReconcileApplyInputCandidate(x)
	clear(wire)
	if err != nil {
		return identity.Command{}, err
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	child, user, resource := x.selectedChild()
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{
		text("organization", string(x.Scope.OrganizationID)), text("connection", string(x.Scope.ProviderConnectionID)),
		{Name: "expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: x.Selector.ExpectedVersion}},
		{Name: "mode", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(scim.ConnectionReconcileApply)}},
		text("provider", string(x.Scope.ProviderID)), text("child-command", string(child)),
		text("child-user", string(user)), text("child-resource", resource),
		{Name: "candidate", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
	}})
}

func (p *managedReconcileApplyPhase) validateOriginalChild(x managedReconcileApplyInput) error {
	if p.groupRepair != nil || x.GroupRepair != nil {
		return p.validateOriginalGroupRepairChild(x)
	}
	if p.groupWithdrawal != nil || x.Group != nil {
		return p.validateOriginalGroupChild(x)
	}
	c := x.Child
	if x.Selector.Mode != scim.ConnectionReconcileApply || x.Selector.Limit != 1 ||
		c.ParentBinding != p.binding(x) || c.ParentID != x.CommandID || c.CommandID == c.ParentID ||
		c.Scope != x.Scope || c.ConnectionVersion != x.Selector.ExpectedVersion || c.Previous != x.Previous ||
		!bytes.Equal(c.Mappings, x.Mappings) || c.At != x.At || c.Authority != x.Authority ||
		c.ParentFingerprint != ([32]byte{}) || c.Generation < 1 || c.Generation == math.MaxInt64 ||
		c.MemberVersion == 0 || c.MemberAuthority == 0 || c.ContributionVersion == 0 || c.ContributionVersion == math.MaxUint64 ||
		c.ProjectionDigest == ([32]byte{}) || c.Owner.Validate(organization.CredentialAuthorityQuery{TenantID: x.Scope.TenantID, OrganizationID: x.Scope.OrganizationID}, x.At) != nil ||
		c.Owner.Version != x.Authority.Organization.Version || c.Owner.CredentialVersion != x.Authority.Organization.CredentialVersion {
		return identity.ForbiddenError{}
	}
	position, ok := decodeManagedReconcileCursor(x.Scope, x.Selector, x.Configuration, x.Limits, p.service.config.CursorKey)
	if !ok || position.resourceType != "User" || c.ResourceID <= position.after || (c.NextAfter != "" && c.NextAfter != c.ResourceID) {
		return identity.ForbiddenError{}
	}
	for _, command := range []identity.CommandID{c.ParentID, c.CommandID, c.ProjectionCommand} {
		if _, err := identity.ParseCommandID(string(command)); err != nil {
			return identity.ForbiddenError{}
		}
	}
	for _, id := range []string{c.ResourceID, string(c.UserID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

// The first native keyed preparation reads one bounded User and then that exact
// primary key's incarnation. No dry-run result or caller-supplied generation is
// authority. Parent Work must lock and recheck this complete original before
// its protected preparation can commit; the child independently repeats it.
func (p *managedReconcileApplyPhase) selectOriginalWithdrawal(ctx context.Context, x managedReconcileApplyInput, source *Service) (managedReconcileWithdrawalInput, error) {
	bad := func(err error) (managedReconcileWithdrawalInput, error) {
		return managedReconcileWithdrawalInput{}, err
	}
	mappings, err := decodeManagedMappings(x.Mappings, x.Limits)
	if err != nil {
		return bad(err)
	}
	connection, err := scim.NewConnectionRecord(x.Scope, mappings, scim.RemoveMembership, x.Selector.ExpectedVersion)
	if err != nil {
		return bad(err)
	}
	position, ok := decodeManagedReconcileCursor(x.Scope, x.Selector, x.Configuration, x.Limits, p.service.config.CursorKey)
	if !ok || position.resourceType != "User" {
		return bad(identity.ForbiddenError{})
	}
	page, err := p.service.readManagedReconcileProjectionPageTransport(ctx, p.request.auth, p.admin, p.view, connection, "User", position.after, 1, p.cookie)
	if err != nil {
		return bad(err)
	}
	if len(page.resources) != 1 {
		return bad(identity.ConflictError{})
	}
	projection := page.resources[0]
	if !projection.deleted && projection.userActivity != managedReconcileUserInactive {
		return bad(identity.ConflictError{})
	}
	memberSource, err := managedReconcileUserMembershipSource(p.admin, p.view, connection, projection)
	if err != nil {
		return bad(err)
	}
	attribution, err := p.service.organizations.ObserveDirectoryMembershipAttribution(ctx, memberSource)
	if err != nil {
		return bad(managedReconcileUserObservationError(ctx, err))
	}
	classification, err := classifyManagedReconcileUserMembership(connection, projection, attribution)
	if err != nil {
		return bad(err)
	}
	if classification.kind != managedReconcileUserMembershipRemove || attribution.OrganizationVersion != x.Authority.Organization.Version || attribution.CredentialVersion != x.Authority.Organization.CredentialVersion {
		return bad(identity.ConflictError{})
	}
	// Retain the same native owner observation and original deadline. Dropping
	// the human-member projection is not a new read or a validity extension.
	owner := x.Authority.Organization
	owner.Actor = organization.Member{}
	c := managedReconcileWithdrawalInput{ParentID: x.CommandID, ParentBinding: p.binding(x), Scope: x.Scope,
		NextAfter:  page.after,
		ResourceID: projection.resourceID, UserID: projection.userID, Deleted: projection.deleted,
		ContributionVersion: attribution.Membership.ContributionVersion, MemberVersion: attribution.Membership.Member.Version, MemberAuthority: attribution.Membership.Member.AuthorizationVersion,
		ConnectionVersion: x.Selector.ExpectedVersion, Previous: x.Previous, Mappings: bytes.Clone(x.Mappings), At: x.At, Authority: x.Authority, Owner: owner}
	var resource []byte
	var user, command string
	var deleted bool
	args := append(scopeArgs(source.config().Scope), c.ResourceID, x.Limits.SnapshotBytes)
	err = p.service.pool.Raw().QueryRow(ctx, managedReconcileApplyOriginalProjectionSQL, args...).Scan(&c.Generation, &user, &command, &deleted, &resource)
	defer clear(resource)
	if err != nil {
		return bad(managedConnectionReadError(ctx, err))
	}
	if user != string(c.UserID) || deleted != c.Deleted || len(resource) == 0 {
		return bad(identity.ConflictError{})
	}
	if c.Deleted && (command != string(projection.deletionCommand) || !bytes.Equal(resource, []byte("null"))) {
		return bad(identity.ConflictError{})
	}
	if !c.Deleted {
		var live struct {
			ID         string
			Version    scim.Version
			Attributes struct {
				Active *bool `json:"active"`
			}
		}
		if json.Unmarshal(resource, &live) != nil || live.ID != c.ResourceID || live.Version != projection.version || live.Attributes.Active == nil || *live.Attributes.Active {
			return bad(identity.ConflictError{})
		}
	}
	c.ProjectionCommand, c.ProjectionDigest = identity.CommandID(command), sha256.Sum256(resource)
	c.CommandID, err = identity.NewCommandID()
	if err != nil {
		return bad(err)
	}
	x.Child = c
	if err = p.validateOriginalChild(x); err != nil {
		return bad(err)
	}
	return c, nil
}

const managedReconcileApplyOriginalProjectionSQL = `SELECT generation,user_id,command_id,deleted_at IS NOT NULL,
 CASE WHEN octet_length(resource) BETWEEN 1 AND $6 THEN resource END
 FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`
