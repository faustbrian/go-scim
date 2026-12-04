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
	return s.executeManagedBulkProtocol(ctx, tenant, request, policy, managedBulkGroups, admit)
}

// ExecuteManagedGroupAndUserDeleteBulkProtocol selects managed Groups and
// acyclic User DELETE through the same admission and durable Bulk executor.
// For each User DELETE, SCIM tombstone, directory-source withdrawal and the
// child checkpoint share the original Work. Other User writes are unselected.
// The configured original policy and Organization successor schema must remain
// available for retries. The method does not enable HTTP or discovery.
func (s *ManagedConnectionService) ExecuteManagedGroupAndUserDeleteBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedGroupBulkPolicy, admit scim.ProtocolAdmission) ([]byte, error) {
	return s.executeManagedBulkProtocol(ctx, tenant, request, policy, managedBulkGroupsAndUserDelete, admit)
}

type managedBulkSelection uint8

const (
	managedBulkGroups managedBulkSelection = iota
	managedBulkGroupsAndUserDelete
)

func (s *ManagedConnectionService) executeManagedBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedGroupBulkPolicy, selection managedBulkSelection, admit scim.ProtocolAdmission) ([]byte, error) {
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
	graph, err := NewGroupBulkService(groups, policy.Request, policy.Response)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	graph.managedUserDelete = selection == managedBulkGroupsAndUserDelete
	return (&BulkService{graph: graph}).ExecuteBulkProtocol(ctx, request, admit)
}
