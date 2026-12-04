package scim

import "context"

// ServiceProviderCapabilities describes an explicitly selected route set.
// Group-only Bulk requires NewServiceProviderCapabilitiesWithGroupBulk. The
// zero value is invalid; construct an empty selection to advertise no resource
// capabilities. A selection holds no request or authority state.
type ServiceProviderCapabilities struct {
	selected   bool
	patch      bool
	query      bool
	etag       bool
	rootSearch bool
	groupBulk  BulkPolicy
}

// NewServiceProviderCapabilities derives capabilities from the actual mounted
// resource and catalog operations supplied by trusted composition. It rejects
// duplicate operations and any operation outside the supported User, Group,
// root Search and Schema/ResourceType catalog set. Catalog routes do not add
// resource capabilities. Operations are borrowed only for this call.
func NewServiceProviderCapabilities(operations ...Operation) (ServiceProviderCapabilities, error) {
	profile := ServiceProviderCapabilities{selected: true}
	seen := make(map[Operation]struct{})
	for _, operation := range operations {
		if _, exists := seen[operation]; exists {
			return ServiceProviderCapabilities{}, failure(400, "invalidValue")
		}
		switch operation {
		case SchemasList, SchemaGet, ResourceTypesList, ResourceTypeGet:
		case UserPatch, GroupPatch:
			profile.patch, profile.etag = true, true
		case UserList, GroupList, UserSearch, GroupSearch:
			profile.query, profile.etag = true, true
		case Search:
			profile.query, profile.etag, profile.rootSearch = true, true, true
		case UserCreate, UserGet, UserReplace, UserDelete, GroupCreate, GroupGet, GroupReplace, GroupDelete:
			profile.etag = true
		default:
			return ServiceProviderCapabilities{}, failure(400, "invalidValue")
		}
		seen[operation] = struct{}{}
	}
	return profile, nil
}

// NewServiceProviderCapabilitiesWithGroupBulk describes an explicitly mounted
// Group-only Bulk executor together with the selected resource and catalog
// operations. Exactly one Bulk operation is required. All other operations
// obey NewServiceProviderCapabilities validation. The policy must be valid and
// must be the effective policy of that same executor, not a discovery-only
// setting. Group Bulk children support PATCH and ETags; filtering and sorting
// are advertised only for separately selected list or Search operations.
//
// This immutable selection enables no routes, execution or authority and makes
// no User or mixed-resource Bulk claim. Inputs are borrowed only for this call.
func NewServiceProviderCapabilitiesWithGroupBulk(policy BulkPolicy, operations ...Operation) (ServiceProviderCapabilities, error) {
	if !policy.valid() {
		return ServiceProviderCapabilities{}, failure(400, "invalidValue")
	}
	resourceAndCatalogOperations := make([]Operation, 0, len(operations))
	bulkSelected := false
	for _, operation := range operations {
		if operation != Bulk {
			resourceAndCatalogOperations = append(resourceAndCatalogOperations, operation)
			continue
		}
		if bulkSelected {
			return ServiceProviderCapabilities{}, failure(400, "invalidValue")
		}
		bulkSelected = true
	}
	if !bulkSelected {
		return ServiceProviderCapabilities{}, failure(400, "invalidValue")
	}
	profile, err := NewServiceProviderCapabilities(resourceAndCatalogOperations...)
	if err != nil {
		return ServiceProviderCapabilities{}, err
	}
	profile.groupBulk = policy
	profile.patch, profile.etag = true, true
	return profile, nil
}

// GroupBulkPolicy returns a detached copy of the explicitly selected Group-only
// Bulk executor's policy, or zero when Group Bulk was not selected. It makes no
// User or mixed-resource Bulk claim.
func (p ServiceProviderCapabilities) GroupBulkPolicy() BulkPolicy { return p.groupBulk }

// SupportsPatch reports whether resource PATCH or Group Bulk was selected.
func (p ServiceProviderCapabilities) SupportsPatch() bool { return p.patch }

// SupportsFilterAndSort reports whether a list or Search operation was
// selected. In this profile, every such operation offers both features.
func (p ServiceProviderCapabilities) SupportsFilterAndSort() bool { return p.query }

// SupportsETag reports whether a selected resource operation or Group Bulk uses
// resource versions, whether on a representation or as a write precondition.
func (p ServiceProviderCapabilities) SupportsETag() bool { return p.etag }

// ExecuteAdmittedServiceProviderConfig reports only the selected capabilities
// with the service's effective limits, documentation URI and
// bearer scheme. It does not mount or execute the described routes. Root
// Search can be selected only when this service has a RootSnapshotter.
//
// Only a targetless ServiceProviderConfig request with no body, query,
// If-Match or request key is admitted. The current bearer and exact operation
// authorization precede a single synchronous gate. The gate, remaining
// authority budget, reentry denial and disclosure rules match
// ExecuteAdmittedDiscovery. No Store or mapper is consulted; ordinary and
// Bulk ServiceProviderConfig execution remain independent.
func (s *CombinedService) ExecuteAdmittedServiceProviderConfig(ctx context.Context, request Request, profile ServiceProviderCapabilities, admit func(context.Context) *Error) (Response, error) {
	if markAdmissionReentry(ctx) {
		return Response{}, failure(503, "")
	}
	if s == nil || s.users == nil || s.groups == nil || s.users.service == nil || s.groups.service == nil || admit == nil {
		return Response{}, failure(503, "")
	}
	if request.Operation != ServiceProviderConfig {
		return Response{}, failure(501, "")
	}
	if !profile.selected || profile.rootSearch && s.users.service.rootSearchUnavailable {
		return Response{}, failure(400, "invalidValue")
	}
	if profile.GroupBulkPolicy().MaxPayloadBytes > s.users.service.config.Limits.BodyBytes {
		return Response{}, failure(400, "invalidValue")
	}
	selected := *s.users.service
	selected.providerCapabilities = profile
	return selected.executeWithUsersAdmission(ctx, request, guardUsersWriteAdmission(admit))
}
