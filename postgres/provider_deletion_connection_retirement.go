package scimpostgres

import (
	"context"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

// SSOProviderDeletionConnectionRetirementScope selects one exact managed SCIM
// connection in an admitted provider deletion. It grants no provider authority:
// the SSO owner must fence its current provider, cascade and policy in the same
// Work. ExpectedVersion is the connection's current version, not the provider's.
type SSOProviderDeletionConnectionRetirementScope struct {
	// Scope is the exact retained native managed connection identity.
	Scope scim.ConnectionScope
	// CascadeID identifies the original admitted enterprise provider deletion.
	CascadeID identity.CascadeID
	// CascadeGeneration identifies that deletion's frozen consumer generation.
	CascadeGeneration uint64
	// ExpectedVersion must match the active connection before retirement.
	ExpectedVersion uint64
}

// SSOProviderDeletionConnectionRetirementResult reports only the exact native
// connection successor. It is not provider-wide exhaustion, erasure or a signed
// consumer acknowledgement. Recover original outcomes from the command's native
// coordinator journal, never from the connection's latest version or state.
type SSOProviderDeletionConnectionRetirementResult struct {
	// Version is the retired connection's resulting version.
	Version uint64
}

// SSOProviderDeletionConnectionRetirementOperation selects the SSO-owned command.
// Its RecordID is the exact connection ID for connection-subject lifecycle and
// audit events, or the admitted cascade ID for existing cascade-bound callers.
// Its actor is the current user.
func SSOProviderDeletionConnectionRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.retire-scim-connection",
		SchemaID: "sso-provider-deletion-scim-connection-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionConnectionRetirementDescriptor identifies the trusted SSO
// contributor responsible for current deletion admission and the final fence.
func SSOProviderDeletionConnectionRetirementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-scim-connection-retirement", Version: 1}
}

// Transition returns the connection successor only. Invalid scopes have no plan.
func (s SSOProviderDeletionConnectionRetirementScope) Transition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "scim.provider_connection.retired.v1", BeforeVersion: s.ExpectedVersion, AfterVersion: s.ExpectedVersion + 1}
}

func (s SSOProviderDeletionConnectionRetirementScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	if err != nil || s.CascadeGeneration == 0 || s.ExpectedVersion == 0 || s.ExpectedVersion == math.MaxUint64 {
		return false
	}
	for _, id := range []string{string(s.Scope.TenantID), string(s.Scope.OrganizationID), string(s.Scope.ProviderConnectionID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return false
		}
	}
	provider := string(s.Scope.ProviderID)
	return boundedASCII(provider, 1, 128) && !strings.ContainsAny(provider, "/\\?#")
}

// Fields binds every target and cascade dimension to the immutable command.
// Additional SSO authority fields may coexist; none of these may be replaced.
func (s SSOProviderDeletionConnectionRetirementScope) Fields() ([]identity.FeatureField, error) {
	if !s.valid() {
		return nil, identity.InvalidInputError{Field: "scim_connection_retirement"}
	}
	return []identity.FeatureField{
		{Name: "provider.scim-retirement-tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.TenantID)}},
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.OrganizationID)}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.ProviderID)}},
		{Name: "provider.deletion-cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: "provider.deletion-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.CascadeGeneration}},
		{Name: "provider.scim-connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.ProviderConnectionID)}},
		{Name: "provider.scim-connection-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.ExpectedVersion}},
	}, nil
}

func matchesSSOProviderConnectionRetirementCommand(command identity.Command, s SSOProviderDeletionConnectionRetirementScope) bool {
	want, err := s.Fields()
	spec, ok := command.Feature()
	if err != nil || !ok || spec.Operation != SSOProviderDeletionConnectionRetirementOperation() ||
		spec.Binding.TenantID != s.Scope.TenantID ||
		spec.Binding.UserID == "" || spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.ActorID != identity.ActorID(spec.Binding.UserID) {
		return false
	}
	if spec.Binding.RecordID != string(s.CascadeID) && spec.Binding.RecordID != string(s.Scope.ProviderConnectionID) {
		return false
	}
	for _, field := range want {
		found := false
		for _, actual := range spec.Fields {
			if actual.Name == field.Name {
				if found || !reflect.DeepEqual(actual.Value, field.Value) {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// RetireSSOProviderConnection borrows the SSO owner's exact command-bound Apply
// Work. The owner must authenticate, authorize and fence the admitted provider
// deletion before calling, then call RequireSSOProviderConnectionRetirement in
// its final check. Current organization/member authority is fenced here after
// identity/session locks, before the exact native connection lock.
//
// Only active to revoked and version+1 change. Credential digests, original
// command/effect markers, mappings, Users, Groups and memberships are retained.
// No command, transaction or replay owner is created: abort on every error and
// recover unknown outcomes through the invoking coordinator's original journal.
func (s *ManagedConnectionService) RetireSSOProviderConnection(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, scope SSOProviderDeletionConnectionRetirementScope, current organization.CredentialAuthorityObservation) (SSOProviderDeletionConnectionRetirementResult, error) {
	var zero SSOProviderDeletionConnectionRetirementResult
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	if err := s.requireSSOProviderConnectionRetirementAuthority(ctx, w, owner, command, scope, current); err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err := requireSSOProviderRetirementConnection(ctx, w, scope, scope.ExpectedVersion, "active"); err != nil {
		return zero, err
	}
	args := ssoProviderRetirementConnectionArgs(scope)
	args = append(args, strconv.FormatUint(scope.ExpectedVersion, 10))
	count, err := w.Exec(ctx, retireSSOProviderConnectionSQL, args...)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return SSOProviderDeletionConnectionRetirementResult{Version: scope.ExpectedVersion + 1}, nil
}

// RequireSSOProviderConnectionRetirement fences the exact retired successor and
// original current-member observation inside the owner's final Work check. It
// cannot renew authority freshness or prove another command's original result.
// The owner must separately retain its provider/cascade/hold/policy fence.
func (s *ManagedConnectionService) RequireSSOProviderConnectionRetirement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, scope SSOProviderDeletionConnectionRetirementScope, current organization.CredentialAuthorityObservation) error {
	if err := s.requireSSOProviderConnectionRetirementAuthority(ctx, w, owner, command, scope, current); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	return requireSSOProviderRetirementConnection(ctx, w, scope, scope.ExpectedVersion+1, "revoked")
}

func (s *ManagedConnectionService) requireSSOProviderConnectionRetirementAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, scope SSOProviderDeletionConnectionRetirementScope, current organization.CredentialAuthorityObservation) error {
	if s == nil || s.pool == nil || s.organizations == nil || ctx == nil || owner == nil || !scope.valid() {
		return ErrInvalidConfiguration
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registered, lifecycle, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	if err != nil || registered.Contributor != SSOProviderDeletionConnectionRetirementDescriptor() ||
		registered.Operation != SSOProviderDeletionConnectionRetirementOperation() || lifecycle != scope.Transition() ||
		!ok || spec.Binding != binding || !matchesSSOProviderConnectionRetirementCommand(command, scope) || binding.TenantID != scope.Scope.TenantID ||
		current.TenantID != scope.Scope.TenantID || current.OrganizationID != scope.Scope.OrganizationID ||
		current.Actor.UserID == "" || identity.ActorID(current.Actor.UserID) != binding.ActorID {
		return identity.ForbiddenError{}
	}
	return s.organizations.RequireCredentialAuthority(ctx, w, owner, current)
}

func ssoProviderRetirementConnectionArgs(scope SSOProviderDeletionConnectionRetirementScope) []any {
	return []any{string(scope.Scope.TenantID), string(scope.Scope.OrganizationID), string(scope.Scope.ProviderID), string(scope.Scope.ProviderConnectionID)}
}

func requireSSOProviderRetirementConnection(ctx context.Context, w kernel.Work, scope SSOProviderDeletionConnectionRetirementScope, version uint64, state string) error {
	rows, err := w.Query(ctx, lockSSOProviderRetirementConnectionSQL, ssoProviderRetirementConnectionArgs(scope)...)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer rows.Close()
	var actualVersion, actualState string
	if !rows.Next() || rows.Scan(&actualVersion, &actualState) != nil || rows.Next() || rows.Err() != nil ||
		actualVersion != strconv.FormatUint(version, 10) || actualState != state {
		return identity.ConflictError{}
	}
	return nil
}

const lockSSOProviderRetirementConnectionSQL = `SELECT c.version::text,c.state
FROM scim.connections c JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4
FOR UPDATE OF c FOR SHARE OF m`

// Existing native SCIM authority checks require active under this same row
// lock (authority.go). Retaining predecessor command/effect and credential
// fields preserves historical custody; the kernel journal owns this command.
const retireSSOProviderConnectionSQL = `UPDATE scim.connections SET state='revoked',version=version+1
WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
AND version=$5::numeric AND state='active'`
