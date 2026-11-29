package scimpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
)

// SSOProviderDeletionManagedMembershipRemovalScope binds the retained SCIM
// source to one organization membership contribution. ConnectionVersion is
// the revoked connection's version. ResourceVersion is the retained SCIM User
// generation; MemberVersion and ContributionVersion describe the separate
// organization-owned incarnation and contribution. None establishes authority.
type SSOProviderDeletionManagedMembershipRemovalScope struct {
	Scope               scim.ConnectionScope
	CascadeID           identity.CascadeID
	CascadeGeneration   uint64
	ResourceID          string
	UserID              identity.UserID
	ConnectionVersion   uint64
	ResourceVersion     uint64
	MemberVersion       uint64
	ContributionVersion uint64
}

func (s SSOProviderDeletionManagedMembershipRemovalScope) valid() bool {
	_, cascadeErr := identity.ParseCascadeID(string(s.CascadeID))
	if cascadeErr != nil || s.CascadeGeneration == 0 || s.ConnectionVersion == 0 || s.ResourceVersion == 0 || s.ResourceVersion > math.MaxInt64 || s.MemberVersion == 0 ||
		s.ContributionVersion == 0 || s.ContributionVersion == math.MaxUint64 || !configuredID(s.ResourceID) || !configuredID(string(s.UserID)) ||
		!configuredID(string(s.Scope.ProviderID)) {
		return false
	}
	for _, id := range []string{string(s.Scope.TenantID), string(s.Scope.OrganizationID), string(s.Scope.ProviderConnectionID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return false
		}
	}
	return true
}

// RecordID identifies the contribution's incarnation and stream. Invalid scope
// returns an empty record. This identifier is not authorization or a receipt.
func (s SSOProviderDeletionManagedMembershipRemovalScope) RecordID() string {
	if !s.valid() {
		return ""
	}
	input := strings.Join([]string{"sso-provider-deletion-managed-membership-removal-v1", string(s.Scope.TenantID), string(s.Scope.OrganizationID),
		string(s.Scope.ProviderID), string(s.Scope.ProviderConnectionID), s.ResourceID, string(s.UserID), strconv.FormatUint(s.MemberVersion, 10)}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return hex.EncodeToString(digest[:])
}

// SSOProviderDeletionManagedMembershipRemovalOperation identifies the human SSO
// provider-deletion action for exactly one managed membership removal.
func SSOProviderDeletionManagedMembershipRemovalOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.remove-scim-membership",
		SchemaID: "sso-provider-deletion-scim-membership-removal-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SSOProviderDeletionManagedMembershipRemovalDescriptor identifies the owner
// responsible for current human/session, organization, and deletion authority.
func SSOProviderDeletionManagedMembershipRemovalDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-scim-membership-removal", Version: 1}
}

// Transition advances only the selected contribution. Invalid scope returns
// a zero plan. Only the organization owner may apply the membership effect.
func (s SSOProviderDeletionManagedMembershipRemovalScope) Transition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_directory_membership.removed.v1",
		BeforeVersion: s.ContributionVersion, AfterVersion: s.ContributionVersion + 1}
}

// Fields binds the retained source and expected versions to the immutable
// command. Additional owner fields may coexist but cannot replace these.
func (s SSOProviderDeletionManagedMembershipRemovalScope) Fields() ([]identity.FeatureField, error) {
	if !s.valid() {
		return nil, identity.InvalidInputError{Field: "scim_membership_removal"}
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{
		text("provider.scim-membership-removal-tenant", string(s.Scope.TenantID)), text("provider.organization", string(s.Scope.OrganizationID)),
		text("provider.id", string(s.Scope.ProviderID)), text("provider.deletion-cascade", string(s.CascadeID)), number("provider.deletion-generation", s.CascadeGeneration),
		text("provider.scim-connection", string(s.Scope.ProviderConnectionID)), number("provider.scim-connection-version", s.ConnectionVersion),
		text("provider.scim-membership-resource", s.ResourceID), text("provider.scim-membership-user", string(s.UserID)),
		number("provider.scim-membership-resource-version", s.ResourceVersion), number("provider.membership-incarnation", s.MemberVersion),
		number("provider.membership-grant-version", s.ContributionVersion),
	}, nil
}

// RequireSSOProviderDeletionManagedMembershipRemovalPolicy checks retained
// SCIM policy inside the original registered command. The owner must first
// take its canonical identity and organization locks and establish current
// human and deletion authority. Call before and after the organization owns
// its provisional effect; any failure must abort the original Work. This read
// does not itself remove membership, revoke a session, or acknowledge SCIM.
func (s *ManagedConnectionService) RequireSSOProviderDeletionManagedMembershipRemovalPolicy(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, target SSOProviderDeletionManagedMembershipRemovalScope) error {
	if s == nil || s.pool == nil || ctx == nil || owner == nil || !target.valid() {
		return ErrInvalidConfiguration
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registered, transition, err := w.FeatureScope(owner)
	spec, present := command.Feature()
	if err != nil || !present || spec.Binding != binding || registered.Contributor != SSOProviderDeletionManagedMembershipRemovalDescriptor() ||
		registered.Operation != SSOProviderDeletionManagedMembershipRemovalOperation() || spec.Operation != registered.Operation || transition != target.Transition() ||
		binding.TenantID != target.Scope.TenantID || binding.RecordID != target.RecordID() || binding.UserID == "" ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) {
		return identity.ForbiddenError{}
	}
	if _, ok := owner.(kernel.FeatureCommitContributor); !ok || !matchesSSOProviderManagedMembershipRemovalFields(target, spec.Fields) {
		return identity.ForbiddenError{}
	}
	return s.requireSSOProviderDeletionManagedMembershipRetainedPolicy(ctx, w, target)
}

func (s *ManagedConnectionService) requireSSOProviderDeletionManagedMembershipRetainedPolicy(ctx context.Context, w kernel.Work,
	target SSOProviderDeletionManagedMembershipRemovalScope) error {
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	rows, err := w.Query(ctx, ssoProviderManagedMembershipRemovalSQL, target.policyArgs()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var policy string
	if err := rows.Scan(&policy); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if policy != managedRemoveMembership {
		return identity.ForbiddenError{}
	}
	return nil
}

func matchesSSOProviderManagedMembershipRemovalFields(target SSOProviderDeletionManagedMembershipRemovalScope, fields []identity.FeatureField) bool {
	want, err := target.Fields()
	if err != nil {
		return false
	}
	for _, expected := range want {
		found := false
		for _, actual := range fields {
			if actual.Name != expected.Name {
				continue
			}
			if found || !reflect.DeepEqual(actual.Value, expected.Value) {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

func (s SSOProviderDeletionManagedMembershipRemovalScope) policyArgs() []any {
	cascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	return []any{string(s.Scope.TenantID), string(s.Scope.OrganizationID), string(s.Scope.ProviderID), string(s.Scope.ProviderConnectionID),
		s.ResourceID, string(s.UserID), strconv.FormatUint(s.ConnectionVersion, 10), strconv.FormatUint(s.ResourceVersion, 10), cascade}
}

// An absent or unbound native User is not evidence of the original policy.
// Retain the exact native rows throughout withdrawal, even when the User row
// was already tombstoned. Payload or credential material is not read.
const ssoProviderManagedMembershipRemovalSQL = `SELECT m.deprovision_policy
 FROM scim.connections c
 JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.users u USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN organization.provider_role_sources p USING(tenant_id,organization_id,provider_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4
 AND u.resource_id=$5 AND u.user_id=$6 AND c.state='revoked' AND c.version=$7::numeric AND u.generation=$8::bigint
 AND NOT p.active AND p.deletion_cascade_id=$9
 FOR SHARE OF c,m,u,p`
