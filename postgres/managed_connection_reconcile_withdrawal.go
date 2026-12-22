package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

// Only the parent's authenticated original retains this tuple. Construction
// alone is not parent admission and never reselects a current candidate.
type managedReconcileWithdrawalInput struct {
	ParentID, CommandID                                 identity.CommandID
	ParentBinding                                       identity.CommandBinding
	ParentFingerprint                                   [32]byte
	Scope                                               scim.ConnectionScope
	ResourceID                                          string
	UserID                                              identity.UserID
	Generation                                          int64
	ProjectionCommand                                   identity.CommandID
	Deleted                                             bool
	ProjectionDigest                                    [32]byte
	ContributionVersion, MemberVersion, MemberAuthority uint64
	ConnectionVersion                                   uint64
	Previous                                            managedRotateBinding
	Mappings                                            []byte
	At                                                  time.Time
	Authority                                           managedCreateAuthority
	Owner                                               organization.CredentialAuthorityObservation
	// Retain the original page lookahead in the existing protected candidate.
	// Omission preserves the canonical bytes of previously admitted originals.
	NextAfter string `json:",omitempty"`
}

func (x managedReconcileWithdrawalInput) validate() error {
	b := x.ParentBinding
	if x.ParentID == x.CommandID || x.ParentID != b.CommandID || b.TenantID != x.Scope.TenantID ||
		b.RecordID != string(x.Scope.ProviderConnectionID) || b.CorrelationID != string(x.ParentID) ||
		b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) ||
		x.Authority.ActorID != b.UserID || x.ParentFingerprint == ([32]byte{}) ||
		x.Generation < 1 || x.ContributionVersion == 0 || x.ContributionVersion == math.MaxUint64 ||
		x.MemberVersion == 0 || x.MemberAuthority == 0 || x.ConnectionVersion == 0 || !configuredID(string(x.Scope.ProviderID)) ||
		x.ProjectionDigest == ([32]byte{}) || len(x.Mappings) == 0 || x.At.IsZero() || !x.At.Before(x.Authority.ValidUntil) ||
		x.Authority.Scope != (scim.Scope{TenantID: x.Scope.TenantID, OrganizationID: x.Scope.OrganizationID, ProviderID: string(x.Scope.ProviderID), ConnectionID: string(x.Scope.ProviderConnectionID)}) {
		return identity.ForbiddenError{}
	}
	for _, id := range []identity.CommandID{x.ParentID, x.CommandID, x.ProjectionCommand} {
		if _, err := identity.ParseCommandID(string(id)); err != nil {
			return identity.ForbiddenError{}
		}
	}
	for _, id := range []string{string(x.Scope.TenantID), string(x.Scope.OrganizationID), string(x.Scope.ProviderConnectionID), x.ResourceID, string(x.UserID), string(b.UserID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

type managedReconcileWithdrawalPhase struct {
	parent     *managedReconcileApplyPhase
	input      managedReconcileWithdrawalInput
	command    identity.Command
	update     organizationpg.DirectoryMembershipUpdate
	commitment [32]byte
	registry   *kernel.ContributorRegistry
	effect     organizationpg.DirectoryMembershipEffect
	applied    bool
}

func managedReconcileWithdrawalRegistration() kernel.FeatureRegistration {
	return kernel.SCIMManagedReconcileWithdrawalRegistration()
}
func (*managedReconcileWithdrawalPhase) Descriptor() kernel.ContributorDescriptor {
	return managedReconcileWithdrawalRegistration().Contributor
}
func (*managedReconcileWithdrawalPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{managedReconcileWithdrawalRegistration().Operation}
}

func (x managedReconcileWithdrawalInput) source() organizationpg.DirectoryMembershipSource {
	return organizationpg.DirectoryMembershipSource{TenantID: x.Scope.TenantID, OrganizationID: x.Scope.OrganizationID, UserID: x.UserID, ProviderID: organization.ID(x.Scope.ProviderID), ConnectionID: organization.ID(x.Scope.ProviderConnectionID), ResourceID: organization.ID(x.ResourceID)}
}

func (x managedReconcileWithdrawalInput) membershipUpdate() (organizationpg.DirectoryMembershipUpdate, error) {
	if err := x.validate(); err != nil {
		return organizationpg.DirectoryMembershipUpdate{}, err
	}
	wire, err := json.Marshal(x.Authority)
	if err != nil {
		return organizationpg.DirectoryMembershipUpdate{}, identity.UnavailableError{}
	}
	return organizationpg.NewManagedSCIMReconcileMembershipWithdrawal(organizationpg.DirectoryMembershipInput{
		Source: x.source(), ActorID: x.ParentBinding.ActorID, Organization: x.Owner,
		MemberVersion: x.MemberVersion, MemberAuthorizationVersion: x.MemberAuthority, ExpectedVersion: x.ContributionVersion, Action: organizationpg.DirectoryMembershipWithdraw,
	}, organizationpg.ManagedSCIMReconcileWithdrawalCustody{
		ParentCommandID: x.ParentID, ChildCommandID: x.CommandID, ProjectionCommandID: x.ProjectionCommand,
		ParentFingerprint: x.ParentFingerprint, SourceAuthority: sha256.Sum256(wire), MappingDigest: sha256.Sum256(x.Mappings), ProjectionDigest: x.ProjectionDigest,
		ConnectionVersion: x.ConnectionVersion, ResourceGeneration: uint64(x.Generation), Deleted: x.Deleted, Inactive: !x.Deleted, Administrator: x.Authority.Organization, // #nosec G115 -- validate rejects Generation < 1.
	})
}

func (p *managedReconcileWithdrawalPhase) binding() identity.CommandBinding {
	x := p.input
	b := x.ParentBinding
	op := managedReconcileWithdrawalRegistration().Operation
	b.CommandID, b.UserID, b.RecordID, b.CorrelationID = x.CommandID, x.UserID, x.ResourceID, string(x.ParentID)
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return b
}

func newManagedReconcileWithdrawalPhase(parent *managedReconcileApplyPhase, x managedReconcileWithdrawalInput) (*managedReconcileWithdrawalPhase, error) {
	if parent == nil || parent.source == nil || parent.cookie == nil || x.validate() != nil {
		return nil, identity.ForbiddenError{}
	}
	if err := parent.requireWithdrawalOriginal(x); err != nil {
		return nil, err
	}
	update, err := x.membershipUpdate()
	if err != nil {
		return nil, err
	}
	field, err := update.Field()
	if err != nil || field.Name != managedMembershipField || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 {
		return nil, identity.ForbiddenError{}
	}
	p := &managedReconcileWithdrawalPhase{parent: parent, input: x, update: update, commitment: [32]byte(field.Value.Bytes)}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding(), Operation: managedReconcileWithdrawalRegistration().Operation, Fields: []identity.FeatureField{field}})
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *managedReconcileWithdrawalPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if command != p.command || p.applied {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.parent.requireWithdrawalOriginal(p.input); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireDirectory(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	locked, err := p.parent.service.organizations.LockDirectoryMembershipUpdate(ctx, w, p, command, p.update)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = p.requireAuthority(ctx, w, false); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = p.requireProjection(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.effect, err = p.parent.service.organizations.ApplyDirectoryMembershipUpdate(ctx, w, p, command, p.update, locked)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = p.parent.service.organizations.RecordDirectoryMembershipSuccessor(ctx, w, p, command, p.effect); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: managedReconcileWithdrawalRegistration().Operation, BeforeVersion: p.input.ContributionVersion, AfterVersion: p.input.ContributionVersion + 1}, nil
}

func (p *managedReconcileWithdrawalPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command || !p.applied {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	if err := p.parent.requireWithdrawalOriginal(p.input); err != nil {
		return err
	}
	if err := p.requireAuthority(ctx, w, true); err != nil {
		return err
	}
	if err := p.requireProjection(ctx, w); err != nil {
		return err
	}
	return p.parent.service.organizations.RequireDirectoryMembershipEffect(ctx, w, p, command, p.update, p.effect)
}
