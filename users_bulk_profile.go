package scim

import "context"

// BulkUserCoreProfile selects a fixed User core for Bulk planning and execution.
// It does not select authority, extensions or durable admission.
type BulkUserCoreProfile uint8

const (
	// BulkUserCoreV1 retains the original pre-addresses Bulk core.
	BulkUserCoreV1 BulkUserCoreProfile = iota
	// BulkUserAddressesV1 adds only standard addresses to BulkUserCoreV1.
	BulkUserAddressesV1
	// BulkUserEmploymentV1 adds title and userType to BulkUserAddressesV1.
	// It remains fixed independently of future ordinary User schema growth.
	BulkUserEmploymentV1
)

// ExecuteBulkChildWithProfile executes a User child under an explicitly fixed
// core. Native owners must retain this selection with their original admission.
func (s *UsersService) ExecuteBulkChildWithProfile(ctx context.Context, request Request, profile BulkUserCoreProfile) (Response, error) {
	return s.executeBulkChild(ctx, request, profile)
}

func bulkUserProfile() resourceProfile {
	profile := userProfile()
	profile.schema.Attributes = bulkUserCoreAttributes()
	return profile
}

func bulkUserProfileFor(core BulkUserCoreProfile) (resourceProfile, bool) {
	profile := bulkUserProfile()
	switch core {
	case BulkUserCoreV1:
	case BulkUserAddressesV1:
		profile.schema.Attributes = bulkUserAddressesAttributes()
	case BulkUserEmploymentV1:
		profile.schema.Attributes = bulkUserEmploymentAttributes()
	default:
		return resourceProfile{}, false
	}
	return profile, true
}

// ExecuteBulkChild executes one User create/replace/PATCH/delete using the
// original Bulk core schema and the same configured extensions, authenticator,
// authorizer, mapper, Store and original deadline/receipt rules as Execute.
// New ordinary attributes such as addresses remain unselected for Bulk.
//
// This selects only schema interpretation, not a parent, child identity,
// transaction, current authority or admission. A native Bulk owner must retain
// all of that custody separately. Inputs are borrowed synchronously as for
// Execute. Other operations return 501; nil/zero services return 503. Stored
// resources outside the original Bulk core profile fail closed, not truncated.
func (s *UsersService) ExecuteBulkChild(ctx context.Context, request Request) (Response, error) {
	return s.executeBulkChild(ctx, request, BulkUserCoreV1)
}

func (s *UsersService) executeBulkChild(ctx context.Context, request Request, core BulkUserCoreProfile) (Response, error) {
	if markAdmissionReentry(ctx) {
		return Response{}, failure(503, "")
	}
	if s == nil || s.service == nil {
		return Response{}, failure(503, "")
	}
	profile, valid := bulkUserProfileFor(core)
	if !valid {
		return Response{}, failure(400, "invalidValue")
	}
	switch request.Operation {
	case UserCreate, UserReplace, UserPatch, UserDelete:
	case ServiceProviderConfig, SchemasList, SchemaGet, ResourceTypesList, ResourceTypeGet,
		UserGet, UserList, UserSearch, Search, GroupCreate, GroupGet, GroupReplace,
		GroupPatch, GroupDelete, GroupList, GroupSearch, Bulk:
		return Response{}, failure(501, "")
	default:
		return Response{}, failure(501, "")
	}
	selected := *s.service
	selected.profile = profile
	return selected.execute(ctx, request)
}
