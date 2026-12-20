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
	return s.executeManagedDiscovery(ctx, tenant, request, maximumMembers, nil, admit)
}

// ExecuteManagedAdmittedServiceProviderConfig reads the selected capabilities
// for an issued managed bearer in its exact tenant. Use a
// selection derived from the mounted routes and the same trusted Group
// member limit as those routes. Both User and Group policies authorize the
// exact operation before one synchronous admission and are checked again
// with the original native authority before disclosure. The effective page
// limit comes from this connection. No resource or command is read or written.
// The request and gate are borrowed for this bounded call as in
// ExecuteManagedAdmittedDiscovery; this call mounts no Bulk or catalog route.
func (s *ManagedConnectionService) ExecuteManagedAdmittedServiceProviderConfig(ctx context.Context, tenant identity.TenantID, request scim.Request, maximumMembers int, capabilities scim.ServiceProviderCapabilities, admit scim.ProtocolAdmission) (scim.Response, error) {
	return s.executeManagedDiscovery(ctx, tenant, request, maximumMembers, &capabilities, admit)
}

func (s *ManagedConnectionService) executeManagedDiscovery(ctx context.Context, tenant identity.TenantID, request scim.Request, maximumMembers int, capabilities *scim.ServiceProviderCapabilities, admit scim.ProtocolAdmission) (scim.Response, error) {
	if s == nil || ctx == nil || s.writer == nil || admit == nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	providerConfig := capabilities != nil
	if !managedDiscoveryOperation(request.Operation, providerConfig) {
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
	policy := managedDiscoveryAuthorizer{service: source, providerConfig: providerConfig}
	config := scim.CombinedConfig{
		UserStore: users, UserMapper: users, GroupStore: groups, GroupMapper: groups,
		Authenticator: users, Authorizer: policy, Limits: configured.Limits,
		GroupMembers: maximumMembers, BaseURL: configured.BaseURL, RequestTimeout: configured.MaximumDuration,
		UserExtensions: configured.Extensions,
	}
	if providerConfig {
		// A selection may advertise mixed Search. Bind the same real owner as
		// mixed Search uses; the discovery call never invokes that snapshot.
		config.RootSnapshotter = managedRootSearchBridge{service: source}
	}
	combined, err := scim.NewCombinedService(config)
	if err != nil {
		return scim.Response{}, scim.NewError(503, "")
	}

	gate := func(ctx context.Context) *scim.Error {
		return admit(ctx, scim.ProtocolClient{ID: configured.ActorID, TenantID: configured.Scope.TenantID})
	}
	return source.executeProtocol(ctx, request, func(ctx context.Context, input scim.Request) (response scim.Response, err error) {
		if providerConfig {
			response, err = combined.ExecuteAdmittedServiceProviderConfig(ctx, input, *capabilities, gate)
		} else {
			response, err = combined.ExecuteAdmittedDiscovery(ctx, input, gate)
		}
		if err != nil {
			var denial *scim.Error
			if providerConfig || !errors.As(err, &denial) || denial == nil || denial.StatusCode() != 404 {
				return scim.Response{}, err
			}
		}
		// Discovery rendering does not read a resource, so it cannot inherit the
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

func managedDiscoveryOperation(operation scim.Operation, providerConfig bool) bool {
	if providerConfig {
		return operation == scim.ServiceProviderConfig
	}
	switch operation {
	case scim.SchemasList, scim.SchemaGet, scim.ResourceTypesList, scim.ResourceTypeGet:
		return true
	default:
		return false
	}
}

type managedDiscoveryAuthorizer struct {
	service        *Service
	providerConfig bool
}

func (a managedDiscoveryAuthorizer) Authorize(ctx context.Context, connection scim.Connection, operation scim.Operation, target string) error {
	i, err := currentInvocation(ctx)
	if err != nil || connection != i.connection || !liveConnection(ctx, connection) || !managedDiscoveryOperation(operation, a.providerConfig) {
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
