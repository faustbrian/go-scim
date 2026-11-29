package scimpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"

	scim "github.com/faustbrian/go-scim"
)

// SSOProviderDeletionManagedMembershipTargetScope names an exact retained
// native User and the permanent provider-deletion tombstone. The SSO owner
// must authorize that deletion before preparing its original command.
type SSOProviderDeletionManagedMembershipTargetScope struct {
	Scope      scim.ConnectionScope
	CascadeID  identity.CascadeID
	ResourceID string
	UserID     identity.UserID
}

func (s SSOProviderDeletionManagedMembershipTargetScope) valid() bool {
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return false
	}
	if !configuredID(s.ResourceID) || !configuredID(string(s.UserID)) || !configuredID(string(s.Scope.ProviderID)) {
		return false
	}
	for _, id := range []string{string(s.Scope.TenantID), string(s.Scope.OrganizationID), string(s.Scope.ProviderConnectionID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return false
		}
	}
	return true
}

func (s SSOProviderDeletionManagedMembershipTargetScope) args() []any {
	cascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	return []any{string(s.Scope.TenantID), string(s.Scope.OrganizationID), string(s.Scope.ProviderID), string(s.Scope.ProviderConnectionID),
		s.ResourceID, string(s.UserID), cascade}
}

// SSOProviderDeletionManagedMembershipTarget contains only native retained
// generations. It is a detached preparation read, not authority, an effect
// receipt, or evidence that a missing contribution can be acknowledged.
type SSOProviderDeletionManagedMembershipTarget struct {
	ConnectionVersion uint64
	ResourceVersion   uint64
}

// ObserveSSOProviderDeletionManagedMembershipTarget reads one exact revoked
// managed connection and retained User under RemoveMembership policy. A User
// tombstone remains eligible when its binding is exact; absent, active, or
// foreign native state is denied rather than inferred to be a completed no-op.
// No credentials, payloads, provider IO, or writes are involved. The original
// authorized command must independently recheck both versions and policy with
// RequireSSOProviderDeletionManagedMembershipRemovalPolicy in its Work.
func (s *ManagedConnectionService) ObserveSSOProviderDeletionManagedMembershipTarget(ctx context.Context,
	scope SSOProviderDeletionManagedMembershipTargetScope) (SSOProviderDeletionManagedMembershipTarget, error) {
	var zero SSOProviderDeletionManagedMembershipTarget
	if s == nil || s.pool == nil || ctx == nil || !scope.valid() {
		return zero, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()

	var connectionVersion, policy string
	var resourceVersion int64
	err := s.pool.Raw().QueryRow(ctx, ssoProviderManagedMembershipTargetSQL, scope.args()...).Scan(&connectionVersion, &resourceVersion, &policy)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if policy != managedRemoveMembership {
		return zero, identity.ForbiddenError{}
	}
	version, err := strconv.ParseUint(connectionVersion, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != connectionVersion || resourceVersion <= 0 || ctx.Err() != nil {
		return zero, identity.UnavailableError{}
	}
	return SSOProviderDeletionManagedMembershipTarget{ConnectionVersion: version, ResourceVersion: uint64(resourceVersion)}, nil
}

// Match the native policy boundary without reading payload or credential
// material. Preparation holds no locks across the later protected command.
const ssoProviderManagedMembershipTargetSQL = `SELECT c.version::text,u.generation,m.deprovision_policy
 FROM scim.connections c
 JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN scim.users u USING(tenant_id,organization_id,provider_id,connection_id)
 JOIN organization.provider_role_sources p USING(tenant_id,organization_id,provider_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4
 AND u.resource_id=$5 AND u.user_id=$6 AND c.state='revoked'
 AND NOT p.active AND p.deletion_cascade_id=$7`
