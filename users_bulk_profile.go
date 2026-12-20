package scim

import "context"

func bulkUserProfile() resourceProfile {
	profile := userProfile()
	profile.schema.Attributes = bulkUserCoreAttributes()
	return profile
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
	if markAdmissionReentry(ctx) {
		return Response{}, failure(503, "")
	}
	if s == nil || s.service == nil {
		return Response{}, failure(503, "")
	}
	switch request.Operation {
	case UserCreate, UserReplace, UserPatch, UserDelete:
	default:
		return Response{}, failure(501, "")
	}
	selected := *s.service
	selected.profile = bulkUserProfile()
	return selected.execute(ctx, request)
}
