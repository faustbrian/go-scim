package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ExecuteManagedAdmittedDiscovery selects only Schema and ResourceType list/get
// for an issued managed bearer in its exact tenant. Both User and Group
// policies must allow the operation before one synchronous gate receives the
// configured client and tenant. The existing combined catalog owns validation,
// rendering, and lookup; a valid lookup miss consumes admission. Success and
// not-found require both original policies and current native authority before
// disclosure. maximumMembers is the trusted Group configuration; zero permits
// only empty Groups. This operation does not read resource payloads, write,
// select ServiceProviderConfig, or enable Bulk.
//
// Request and gate are borrowed for this bounded call. The gate must honor its
// original deadline and retain no context or detached work.
func (s *ManagedConnectionService) ExecuteManagedAdmittedDiscovery(ctx context.Context, tenant identity.TenantID, request scim.Request, maximumMembers int, admit scim.ProtocolAdmission) (scim.Response, error) {
	if s == nil || ctx == nil || s.writer == nil || admit == nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	if !managedCatalogOperation(request.Operation) {
		return scim.Response{}, scim.NewError(501, "")
	}
	if maximumMembers < 0 || maximumMembers > scim.DefaultGroupMembers {
		return scim.Response{}, scim.NewError(503, "")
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

	configured := source.config()
	users := &protocolBridge{service: source}
	groups := &protocolBridge{service: source, groups: true}
	policy := managedCatalogAuthorizer{service: source}
	combined, err := scim.NewCombinedService(scim.CombinedConfig{
		UserStore: users, UserMapper: users, GroupStore: groups, GroupMapper: groups,
		Authenticator: users, Authorizer: policy, Limits: configured.Limits,
		GroupMembers: maximumMembers, BaseURL: configured.BaseURL, RequestTimeout: configured.MaximumDuration,
	})
	if err != nil {
		return scim.Response{}, scim.NewError(503, "")
	}

	return source.executeProtocol(ctx, request, func(ctx context.Context, input scim.Request) (scim.Response, error) {
		response, err := combined.ExecuteAdmittedDiscovery(ctx, input, func(ctx context.Context) *scim.Error {
			return admit(ctx, scim.ProtocolClient{ID: configured.ActorID, TenantID: configured.Scope.TenantID})
		})
		if err != nil {
			var denial *scim.Error
			if !errors.As(err, &denial) || denial == nil || denial.StatusCode() != 404 {
				return scim.Response{}, err
			}
		}
		// Catalog rendering does not read a resource, so it cannot inherit the
		// resource readers' post-query authority check. Fence both data and a
		// looked-up miss here, without reauthenticating or renewing freshness.
		i, invocationErr := currentInvocation(ctx)
		if invocationErr != nil || !liveConnection(ctx, i.connection) {
			return scim.Response{}, scim.NewError(503, "")
		}
		disclosure, cancel := context.WithDeadline(ctx, i.connection.AuthorityValidUntil)
		defer cancel()
		policyErr := policy.Authorize(disclosure, i.connection, input.Operation, input.ResourceID)
		if policyErr != nil {
			if disclosure.Err() != nil {
				return scim.Response{}, scim.NewError(503, "")
			}
			return scim.Response{}, scim.NewError(403, "")
		}
		authorityErr := source.recheckRead(disclosure, i)
		if disclosure.Err() != nil {
			return scim.Response{}, scim.NewError(503, "")
		}
		if authorityErr != nil {
			return scim.Response{}, scim.NewError(403, "")
		}
		return response, err
	})
}

func managedCatalogOperation(operation scim.Operation) bool {
	switch operation {
	case scim.SchemasList, scim.SchemaGet, scim.ResourceTypesList, scim.ResourceTypeGet:
		return true
	default:
		return false
	}
}

type managedCatalogAuthorizer struct{ service *Service }

func (a managedCatalogAuthorizer) Authorize(ctx context.Context, connection scim.Connection, operation scim.Operation, target string) error {
	i, err := currentInvocation(ctx)
	if err != nil || connection != i.connection || !liveConnection(ctx, connection) || !managedCatalogOperation(operation) {
		return identity.ForbiddenError{}
	}
	if err := a.service.decide(ctx, string(operation), target, "identity.scim.user"); err != nil {
		return err
	}
	if !liveConnection(ctx, connection) {
		return identity.ForbiddenError{}
	}
	return a.service.decide(ctx, string(operation), target, "identity.scim.group")
}
