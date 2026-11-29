package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ExecuteManagedAdmittedUserSearch explicitly selects only UserSearch for an
// actual issued managed bearer in the exact tenant. A nonnil synchronous gate
// is required; other operations return 501 and missing composition returns 503.
// Existing managed provisioning and admitted Get/List remain unchanged.
//
// The request and gate are borrowed only for this bounded call. Current native
// bearer/operation authority and existing bounded SearchRequest/query validation
// precede its one invocation, before any User resource read or disclosure. The
// gate receives only the selected service's private configured service-account
// client and tenant, not request-selected identity or bearer material. It must
// honor ctx, retain no invocation/context and start no detached work. The root
// protocol owns original authority/deadlines, redacted denials/retry metadata,
// descendant-context reentry and final disclosure fences. The existing primary
// snapshot and root filter/sort/page/projection are reused without new SQL or
// translation. This adds no mixed/Group search, HTTP route, quota owner or write.
func (s *ManagedConnectionService) ExecuteManagedAdmittedUserSearch(ctx context.Context, tenant identity.TenantID, request scim.Request, admit scim.ProtocolAdmission) (scim.Response, error) {
	if s == nil || ctx == nil || s.writer == nil || admit == nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	if request.Operation != scim.UserSearch {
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
	return source.executeProtocol(ctx, request, func(ctx context.Context, request scim.Request) (scim.Response, error) {
		return source.protocol.ExecuteAdmittedSearch(ctx, request, func(ctx context.Context) *scim.Error {
			configured := source.config()
			return admit(ctx, scim.ProtocolClient{ID: configured.ActorID, TenantID: configured.Scope.TenantID})
		})
	})
}
