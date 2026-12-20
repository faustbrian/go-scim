package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ExecuteManagedAdmittedRootSearch selects only mixed root Search for an
// issued current managed bearer in the exact tenant. Both User and Group
// policies must allow the root operation. The synchronous gate receives the
// configured client and tenant after native authority and bounded planning,
// before one cross-resource snapshot. maximumMembers is trusted Group
// configuration; zero permits only empty Groups. The selected Group history
// must be installed. Individual User and Group searches remain separate.
//
// Inputs and admission are borrowed for this bounded call. The gate must
// honor its original deadline, retain no state or context, and do no detached
// work. No mutation, fallback, cache or second admission is selected.
func (s *ManagedConnectionService) ExecuteManagedAdmittedRootSearch(ctx context.Context, tenant identity.TenantID, request scim.Request, maximumMembers int, admit scim.ProtocolAdmission) (scim.Response, error) {
	if s == nil || ctx == nil || s.writer == nil || admit == nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	if request.Operation != scim.Search {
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
	root := managedRootSearchBridge{service: source}
	combined, err := scim.NewCombinedService(scim.CombinedConfig{
		UserStore: users, UserMapper: users, GroupStore: groups, GroupMapper: groups,
		RootSnapshotter: root, Authenticator: users, Authorizer: root,
		Limits: configured.Limits, GroupMembers: maximumMembers,
		BaseURL: configured.BaseURL, RequestTimeout: configured.MaximumDuration,
		UserExtensions: configured.Extensions,
	})
	if err != nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	return source.executeProtocol(ctx, request, func(ctx context.Context, input scim.Request) (scim.Response, error) {
		return combined.ExecuteAdmittedSearch(ctx, input, func(ctx context.Context) *scim.Error {
			return admit(ctx, scim.ProtocolClient{ID: configured.ActorID, TenantID: configured.Scope.TenantID})
		})
	})
}

type managedRootSearchBridge struct{ service *Service }

func (b managedRootSearchBridge) Authorize(ctx context.Context, connection scim.Connection, operation scim.Operation, target string) error {
	i, err := currentInvocation(ctx)
	if err != nil || connection != i.connection || !liveConnection(ctx, connection) || operation != scim.Search || target != "" {
		return identity.ForbiddenError{}
	}
	// Ordinary User Search cannot authorize Group disclosure. The same root
	// action needs a decision for each partition both before and after the read.
	if err := b.service.decide(ctx, string(operation), "", "identity.scim.user"); err != nil {
		return err
	}
	if !liveConnection(ctx, connection) {
		return identity.ForbiddenError{}
	}
	return b.service.decide(ctx, string(operation), "", "identity.scim.group")
}
