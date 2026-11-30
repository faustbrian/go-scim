package scimpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
)

// ManagedGroupBulkPolicy holds trusted deployment limits, not request inputs. Use
// the same policy across retries and executors for a connection. MaximumMembers
// has NewGroupsService's semantics; Request and Response select the existing
// native Bulk input and output limits.
type ManagedGroupBulkPolicy struct {
	MaximumMembers int
	Request        scim.BulkPolicy
	Response       scim.BulkResponsePolicy
}

// ExecuteManagedGroupBulkProtocol runs Group Bulk for an issued managed bearer
// in the exact tenant. The bearer selects the persisted active
// connection; neither request data nor the gate can substitute that authority.
// User children are not selected. This method does not enable an HTTP route
// or advertise discovery.
//
// The request and required admission gate are borrowed for this call only. The
// gate runs once after current Bulk authorization, before work or replay. The
// native executor controls scope, deadlines, child effects and result disclosure.
// An interrupted request may already have committed children; retry with the
// original body and key. A retired bearer cannot read a terminal result.
func (s *ManagedConnectionService) ExecuteManagedGroupBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedGroupBulkPolicy, admit scim.ProtocolAdmission) ([]byte, error) {
	if s == nil || ctx == nil || s.writer == nil || admit == nil {
		return nil, scim.NewError(503, "")
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	native, err := s.loadManagedProvisioning(ctx, tenant, request.Credential)
	if err != nil {
		var denied identity.ForbiddenError
		if errors.As(err, &denied) {
			return nil, scim.NewError(401, "")
		}
		return nil, scim.NewError(503, "")
	}
	groups, err := NewGroupsService(native, policy.MaximumMembers)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	// Mixed Bulk does not apply the managed User withdrawal path. Leave User
	// children disabled at the existing Group planner, before durable admission.
	graph, err := NewGroupBulkService(groups, policy.Request, policy.Response)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	return (&BulkService{graph: graph}).ExecuteBulkProtocol(ctx, request, admit)
}
