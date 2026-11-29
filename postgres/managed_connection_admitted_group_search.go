package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ExecuteManagedAdmittedGroupSearch selects only GroupSearch for an actual
// issued current managed bearer in the exact tenant. A synchronous gate is
// required; other operations return 501 and invalid composition returns 503.
// maximumMembers is trusted deployment configuration with NewGroupsService's
// explicit 0..scim.DefaultGroupMembers semantics; zero permits only empty Groups.
// The existing Groups migration must be installed before selecting this profile.
//
// Request and gate are borrowed only for this bounded call. Current native bearer
// and operation authority plus bounded SearchRequest/Group query validation
// precede one gate, before the existing scoped primary snapshot and projection.
// The gate receives only the private configured service-account client and
// tenant, must honor ctx and retain no invocation/context or detached work.
// The root owns original deadlines, redacted denials/retry metadata, descendant
// reentry and final disclosure fences. No SQL, migration, translation, HTTP
// route, mixed/User search or write is added; ordinary provisioning and admitted
// Group Get/List remain unchanged.
func (s *ManagedConnectionService) ExecuteManagedAdmittedGroupSearch(ctx context.Context, tenant identity.TenantID, request scim.Request, maximumMembers int, admit scim.ProtocolAdmission) (scim.Response, error) {
	if s == nil || ctx == nil || s.writer == nil || admit == nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	if request.Operation != scim.GroupSearch {
		return scim.Response{}, scim.NewError(501, "")
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	source, err := s.loadManagedProvisioning(ctx, tenant, request.Credential)
	if err != nil {
		var denied identity.ForbiddenError
		if errors.As(err, &denied) {
			return scim.Response{}, scim.NewError(401, "")
		}
		return scim.Response{}, scim.NewError(503, "")
	}
	groups, err := NewGroupsService(source, maximumMembers)
	if err != nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	return source.executeProtocol(ctx, request, func(ctx context.Context, request scim.Request) (scim.Response, error) {
		return groups.protocol.ExecuteAdmittedSearch(ctx, request, func(ctx context.Context) *scim.Error {
			configured := source.config()
			return admit(ctx, scim.ProtocolClient{ID: configured.ActorID, TenantID: configured.Scope.TenantID})
		})
	})
}
