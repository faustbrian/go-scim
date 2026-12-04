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
	return s.ExecuteManagedBulkProtocol(ctx, tenant, request, ManagedBulkPolicy{Group: policy}, admit)
}

// ExecuteManagedGroupAndUserDeleteBulkProtocol selects managed Groups and
// acyclic User DELETE through the same admission and durable Bulk executor.
// For each User DELETE, SCIM tombstone, directory-source withdrawal and the
// child checkpoint share the original Work. Other User writes are unselected.
// The configured original policy and Organization successor schema must remain
// available for retries. The method does not enable HTTP or discovery.
func (s *ManagedConnectionService) ExecuteManagedGroupAndUserDeleteBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedGroupBulkPolicy, admit scim.ProtocolAdmission) ([]byte, error) {
	return s.ExecuteManagedBulkProtocol(ctx, tenant, request, ManagedBulkPolicy{Group: policy, UserDelete: true}, admit)
}

// ManagedBulkPolicy enables only the selected acyclic User operations as well
// as Group operations. Group supplies the bounds for the entire request. User
// POST creates the identity and SCIM projection but grants no organization
// membership. User DELETE requires the Organization successor history. Keep
// the applicable operation and limit policy available for original retries.
type ManagedBulkPolicy struct {
	Group      ManagedGroupBulkPolicy
	UserCreate bool
	UserDelete bool
}

// ExecuteManagedBulkProtocol runs the explicitly selected native managed Bulk
// operations for the issued bearer and trusted tenant. The same borrowed
// admission gate and durable retry behavior as ExecuteManagedGroupBulkProtocol
// apply. Adding an operation does not change the identity of already admitted
// requests that use only the previously selected operations. User PUT, PATCH
// and cycles involving Users are not selected. No HTTP or discovery is mounted.
func (s *ManagedConnectionService) ExecuteManagedBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedBulkPolicy, admit scim.ProtocolAdmission) ([]byte, error) {
	return s.executeManagedBulkProtocol(ctx, tenant, request, policy, ManagedBulkUserMutations{}, admit)
}

// ExecuteManagedBulkWithUserReplaceProtocol additionally selects acyclic User
// PUT with a strong original child version and full writable replacement data.
// Explicit inactive replacements retire only their exact directory source in
// the same Work. Apply the optional Organization Replace successor history
// before enabling this profile; a later child uses only the exact committed
// successor without renewing admission. POST and DELETE retain their options;
// User PATCH and cycles remain unsupported. No HTTP or discovery is mounted.
func (s *ManagedConnectionService) ExecuteManagedBulkWithUserReplaceProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedBulkPolicy, admit scim.ProtocolAdmission) ([]byte, error) {
	return s.executeManagedBulkProtocol(ctx, tenant, request, policy, ManagedBulkUserMutations{Replace: true}, admit)
}

// ManagedBulkUserMutations independently selects acyclic conditional User PUT
// and PATCH. Neither selection enables POST or DELETE; those remain controlled
// by ManagedBulkPolicy. Keep the same applicable selections on every executor
// and retry. The zero value selects neither mutation.
type ManagedBulkUserMutations struct {
	Replace bool
	Patch   bool
}

// ExecuteManagedBulkWithUserMutationsProtocol selects the requested native User
// mutations alongside the operations in policy. PATCH carries its complete
// canonical intent and strong original version into the admitted child Work.
// An advancing deactivation retires only its exact source; already-inactive
// projections retain standalone PATCH semantics. Install the optional
// Organization PATCH successor expansion after DELETE and Replace before
// selecting PATCH. Recovery uses only committed successors within the original
// admission deadline. Cycles involving Users, HTTP and discovery are not enabled.
func (s *ManagedConnectionService) ExecuteManagedBulkWithUserMutationsProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedBulkPolicy, users ManagedBulkUserMutations, admit scim.ProtocolAdmission) ([]byte, error) {
	return s.executeManagedBulkProtocol(ctx, tenant, request, policy, users, admit)
}

func (s *ManagedConnectionService) executeManagedBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, policy ManagedBulkPolicy, users ManagedBulkUserMutations, admit scim.ProtocolAdmission) ([]byte, error) {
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
	groups, err := NewGroupsService(native, policy.Group.MaximumMembers)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	graph, err := NewGroupBulkService(groups, policy.Group.Request, policy.Group.Response)
	if err != nil {
		return nil, scim.NewError(503, "")
	}
	graph.managedUserCreate, graph.managedUserDelete = policy.UserCreate, policy.UserDelete
	graph.managedUserReplace, graph.managedUserPatch = users.Replace, users.Patch
	return (&BulkService{graph: graph}).ExecuteBulkProtocol(ctx, request, admit)
}
