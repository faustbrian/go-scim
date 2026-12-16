package scimpostgres

import (
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ConfiguredDirectorySourceActor selects the immutable configured service actor
// for exactly scope, including tenant, organization, provider and connection.
// It performs no IO, observes no authority and does not check or renew source
// custody or credential expiry. The result grants no permission: the caller
// must independently authorize its operation and retain all required Work fences.
// It needs no protocol adapter and is safe for concurrent calls on a configured
// owner. Missing or malformed configuration returns ErrInvalidConfiguration;
// any different scope returns identity.ForbiddenError. Errors return no actor.
func (s *GroupsService) ConfiguredDirectorySourceActor(scope scim.Scope) (identity.ActorID, error) {
	if s == nil || s.native == nil || s.native.config == nil {
		return "", ErrInvalidConfiguration
	}
	c := s.native.config()
	for _, value := range []string{string(c.Scope.TenantID), string(c.Scope.OrganizationID), c.Scope.ProviderID, c.Scope.ConnectionID, string(c.ActorID)} {
		if !configuredID(value) {
			return "", ErrInvalidConfiguration
		}
	}
	if !nativeAuditScopeID(string(c.Scope.TenantID)) || !nativeAuditScopeID(c.Scope.ConnectionID) {
		return "", ErrInvalidConfiguration
	}
	if scope != c.Scope {
		return "", identity.ForbiddenError{}
	}
	return c.ActorID, nil
}
