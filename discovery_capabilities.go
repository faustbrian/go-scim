package scim

import "context"

// ServiceProviderCapabilities describes an explicitly selected no-Bulk route
// set. The zero value is invalid; construct an empty selection to advertise
// no resource capabilities. A selection holds no request or authority state.
type ServiceProviderCapabilities struct {
	selected   bool
	patch      bool
	query      bool
	etag       bool
	rootSearch bool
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

// SupportsPatch reports whether a resource PATCH operation was selected.
func (p ServiceProviderCapabilities) SupportsPatch() bool { return p.patch }

// SupportsFilterAndSort reports whether a list or Search operation was
// selected. In this profile, every such operation offers both features.
func (p ServiceProviderCapabilities) SupportsFilterAndSort() bool { return p.query }

// SupportsETag reports whether a selected resource operation uses resource
// versions, whether on a representation or as a write precondition.
func (p ServiceProviderCapabilities) SupportsETag() bool { return p.etag }

// ExecuteAdmittedServiceProviderConfig reports only the selected no-Bulk
// capabilities with the service's effective limits, documentation URI and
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
	selected := *s.users.service
	selected.providerCapabilities = profile
	return selected.executeWithUsersAdmission(ctx, request, guardUsersWriteAdmission(admit))
}
